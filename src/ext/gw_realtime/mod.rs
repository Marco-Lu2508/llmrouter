//! Port von app/ext/gw_realtime.py – Realtime-API (WebSocket) /v1/realtime mit Abrechnung + Admin-Seiten.
//!
//! * Nur Modelle mit hinterlegter Realtime-Preisliste (Tabelle realtime_models).
//! * Auth: Bearer, x-api-key oder Subprotokoll `openai-insecure-api-key.<key>`.
//! * Token-Modelle (z. B. gpt-realtime-2.1): jedes Server-Event response.done wird abgerechnet.
//! * Minute-Modelle (GPT-Live aktiv/Standby, Translate, Live-Transcribe): Sitzungszeit wird
//!   serverseitig gemessen, einmalig am Ende gebucht (sekundengenau, auf ganze Sekunden aufgerundet).
//!   Client-Pfade: /v1/realtime (Token + GPT-Live), /v1/realtime/translations (Translate);
//!   Upstream-Pfade laut offizieller Doku: Token /realtime, GPT-Live /live/sessions,
//!   Translate /realtime/translations, Transkription /realtime?intent=transcription.
//! * Verbindungen max. 60 min (MAX_SECONDS, Tests dürfen senken).
mod admin;
pub mod price;
mod session;

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::Router;
use axum::extract::ws::WebSocketUpgrade;
use axum::response::Response;
use axum::routing::{get, post};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::ReqInfo;
use price::{Prices, parse_prices};

/// Höchstdauer einer Verbindung in Sekunden (Tests dürfen sie senken).
pub static MAX_SECONDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(3600);
/// Abstand der Sperr-Prüfung in laufenden Sitzungen in Sekunden (Tests dürfen ihn senken).
pub static RECHECK_S: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(30);
pub const DRAIN_S: f64 = 5.0;
pub const MAX_CONN_PER_USER: i64 = 4;

/// Laufende Verbindungen je Nutzer.
pub static CONN: LazyLock<Mutex<HashMap<i64, i64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/realtime", get(realtime))
        .route("/api/v1/realtime", get(realtime))
        .route("/v1/realtime/translations", get(realtime_translate))
        .route("/api/v1/realtime/translations", get(realtime_translate))
        .route("/admin/realtime", get(admin::admin_realtime))
        .route("/admin/realtime/save", post(admin::admin_save))
        .route("/admin/realtime/{rid}/delete", post(admin::admin_delete))
}

/// Welche Sitzungs-Variante ein Handshake wählt: Token-Gespräch, GPT-Live, Übersetzung oder Transkription.
/// Client-Wunsch per Pfad/Query, sonst entscheidet die Tarif-Art des Modells (Minute-Modelle laufen
/// ueber ihre eigenen Upstream-Pfade; ein Token-Modell auf dem Translate-Pfad wird abgelehnt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Conversation,
    Live,
    Translate,
    Transcription,
}

fn variant_of(req: &ReqInfo, path_hint: bool) -> Variant {
    if path_hint {
        return Variant::Translate;
    }
    if req.query_param("intent").map(|v| v.eq_ignore_ascii_case("transcription")).unwrap_or(false) {
        return Variant::Transcription;
    }
    Variant::Conversation
}

/// Modell + Provider für einen Namen (Slug, Upstream-Modell oder Kurzname), nur sichtbare Provider.
/// Kandidat 1: LIKE-Wildcards ('%', '_', '\') im Namen escapen, sonst "%" als Name trifft alles.
pub fn find_model(name: &str, user: &Row) -> Option<Row> {
    if name.is_empty() {
        return None;
    }
    let esc: String = name.chars().flat_map(|c| match c {
        '%' => vec!['\\', '%'],
        '_' => vec!['\\', '_'],
        '\\' => vec!['\\', '\\'],
        _ => vec![c],
    }).collect();
    let like = format!("%/{esc}");
    let mut rows = db::q(
        "SELECT rm.*, p.name pname, p.base_url, p.api_key_enc, p.enabled penabled, p.type ptype, p.owner_user_id powner, \
         p.geo pgeo, p.region pregion, p.geo_also pgeo_also, p.zdr pzdr \
         FROM realtime_models rm JOIN providers p ON p.id=rm.provider_id WHERE rm.enabled=1 \
         AND (rm.slug=? OR rm.upstream_model=? OR rm.slug LIKE ? ESCAPE '\\')",
        &[&name, &name, &like],
    );
    let uid = user.i64("id");
    rows.retain(|r| r.bool("penabled") && r.str("ptype") == "openai" && (r.get("powner").is_none_or(Value::is_null) || r.i64("powner") == uid));
    rows.sort_by_key(|r| (r.str("slug") != name, r.i64("id")));
    rows.into_iter().next()
}

/// Alle Kandidaten für einen Namen (wie `find_model`, ohne Auswahl) – für Geo-Durchlauf (P3).
pub fn find_models(name: &str, user: &Row) -> Vec<Row> {
    if name.is_empty() {
        return Vec::new();
    }
    let esc: String = name.chars().flat_map(|c| match c {
        '%' => vec!['\\', '%'],
        '_' => vec!['\\', '_'],
        '\\' => vec!['\\', '\\'],
        _ => vec![c],
    }).collect();
    let like = format!("%/{esc}");
    let mut rows = db::q(
        "SELECT rm.*, p.name pname, p.base_url, p.api_key_enc, p.enabled penabled, p.type ptype, p.owner_user_id powner, \
         p.geo pgeo, p.region pregion, p.geo_also pgeo_also, p.zdr pzdr \
         FROM realtime_models rm JOIN providers p ON p.id=rm.provider_id WHERE rm.enabled=1 \
         AND (rm.slug=? OR rm.upstream_model=? OR rm.slug LIKE ? ESCAPE '\\')",
        &[&name, &name, &like],
    );
    let uid = user.i64("id");
    rows.retain(|r| r.bool("penabled") && r.str("ptype") == "openai" && (r.get("powner").is_none_or(Value::is_null) || r.i64("powner") == uid));
    rows.sort_by_key(|r| (r.str("slug") != name, r.i64("id")));
    rows
}

const URL_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'_').remove(b'.').remove(b'-').remove(b'~');

pub fn ws_url_for(base_url: &str, upstream_model: &str, variant: Variant) -> String {
    let b = base_url.trim_end_matches('/');
    let b = if let Some(r) = b.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = b.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        b.to_string()
    };
    let enc = utf8_percent_encode(upstream_model, URL_SET);
    match variant {
        // GPT-Live: WS ohne Query, Modell kommt in session.start (offizielle Doku).
        Variant::Live => format!("{b}/live/sessions"),
        Variant::Translate => format!("{b}/realtime/translations?model={enc}"),
        Variant::Transcription => format!("{b}/realtime?intent=transcription"),
        Variant::Conversation => format!("{b}/realtime?model={enc}"),
    }
}

pub fn ws_url(base_url: &str, upstream_model: &str) -> String {
    ws_url_for(base_url, upstream_model, Variant::Conversation)
}

pub fn err_event(msg: &str, code: &str) -> String {
    let ms = (db::now() * 1000.0) as i64;
    crate::pyjson::dumps_opts(
        &json!({"type": "error", "event_id": format!("evt_lr_{ms}"), "error": {"type": "invalid_request_error", "code": code, "message": msg}}),
        true,
        false,
    )
}

/// API-Key aus Authorization / x-api-key / Subprotokoll.
fn ws_key(req: &ReqInfo, subs: &[String]) -> String {
    let h = req.header("authorization").unwrap_or("");
    if h.len() >= 7 && h[..7].eq_ignore_ascii_case("bearer ") {
        return h[7..].trim().to_string();
    }
    if let Some(k) = req.header("x-api-key").filter(|k| !k.is_empty()) {
        return k.trim().to_string();
    }
    subs.iter().find_map(|s| s.strip_prefix("openai-insecure-api-key.")).map(|s| s.trim().to_string()).unwrap_or_default()
}

pub struct Checked {
    pub key: Row,
    pub user: Row,
    pub rt: Row,
    pub prices: Prices,
    pub variant: Variant,
    pub conn_guard: Option<ConnGuard>,
}

/// RAII-Zähler für gleichzeitige Realtime-Verbindungen eines Nutzers (atomar vor Upgrade reserviert).
pub struct ConnGuard(i64);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut m = CONN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = m.get_mut(&self.0) {
            *e = (*e - 1).max(0);
            if *e == 0 {
                m.remove(&self.0);
            }
        }
    }
}

/// → Ok(Checked) oder Err((Meldung, Code)).
fn check(req: &ReqInfo, subs: &[String], path_translate: bool) -> Result<Checked, (String, &'static str)> {
    let Some((key, user)) = core::key::lookup_key(&ws_key(req, subs)) else {
        return Err(("Ungültiger API-Key".into(), "invalid_api_key"));
    };
    let name = req.query_param("model").unwrap_or("").trim().to_string();
    // Kandidaten einmal laden; zuerst nach Datenresidenz filtern, dann Preise/Gate/model_rule auf
    // genau dem gewählten Kandidaten `rt` prüfen (nie `prices`/`slug` von `rt0` mit anderem `rt`).
    let cands = find_models(&name, &user);
    if cands.is_empty() {
        let short: String = name.chars().take(80).collect();
        return Err((
            format!("Modell '{short}' ist für die Realtime-API nicht freigeschaltet (der Admin muss eine Realtime-Preisliste hinterlegen)."),
            "model_not_found",
        ));
    }
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&req.headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
    let ep = crate::core::endpoints::current();
    let geo_cands: Vec<&Row> = cands
        .iter()
        .filter(|r| {
            if let Some(e) = &ep
                && !e.provider_ok(r.i64("provider_id"), r.opt_i64("pzdr").unwrap_or(0))
            {
                return false;
            }
            if duties.conflict || duties.unknown {
                return false;
            }
            let prim = r.opt_str("pgeo").filter(|s| !s.trim().is_empty()).map(str::to_string)
                .or_else(|| r.opt_str("pregion").filter(|s| !s.trim().is_empty()).map(|p| core::geo::geo_of_region(p).to_string()));
            core::geo::satisfies_all(&duties, prim.as_deref(), r.opt_str("pgeo_also"))
        })
        .collect();
    if geo_cands.is_empty() {
        let first_slug = cands[0].str("slug");
        let g = duties.label();
        let msg = if duties.conflict || duties.unknown {
            format!("Kein Anbieter erfüllt die Datenresidenz für '{first_slug}' (widersprüchliche Pflichten)")
        } else {
            format!("Kein Anbieter erfüllt die Datenresidenz {g} für '{first_slug}'")
        };
        return Err((msg, "no_endpoints"));
    }
    let mut chosen: Option<(Row, String, Prices)> = None;
    let mut last_err: Option<(String, &'static str)> = None;
    for r in geo_cands {
        let slug = r.str("slug").to_string();
        let Some(prices) = parse_prices(&Value::from(r.str("prices"))) else {
            last_err = Some((format!("Realtime-Preise für '{slug}' sind unvollständig – Modell gesperrt."), "model_not_priced"));
            continue;
        };
        if let Err(d) = core::gate::gate(&key, &user, core::gate::Use::Infer, Some(&slug), false) {
            let code = match d.kind {
                "key_expired" => "key_expired",
                "model_not_allowed" => "model_not_allowed",
                "payment_required" => "payment_required",
                "management_key" => "management_key",
                "sso_login_required" => "sso_login_required",
                _ => "limit_exceeded",
            };
            last_err = Some((d.why, code));
            continue;
        }
        if let Err(d) = core::models::model_rule(Some(&user), &slug) {
            last_err = Some((d.message, "model_not_allowed"));
            continue;
        }
        // v3-Policies (CEL-Regeln, Projekt-/Tag-/Modell-Budgets, required_params, Loop-Breaker) auch auf /v1/realtime!
        let rt_body = serde_json::json!({"model": slug});
        if let Err((st, msg)) = crate::ext::v3::enforce_request_policies(&user, &key, &req.headers, &rt_body, &slug, 0.0) {
            last_err = Some((msg, if st == 429 { "rate_limit_exceeded" } else { "policy_blocked" }));
            continue;
        }
        chosen = Some((r.clone(), slug, prices));
        break;
    }
    let Some((rt, slug, prices)) = chosen else {
        return Err(last_err.unwrap_or_else(|| ("Modell nicht verfügbar".into(), "model_not_found")));
    };
    let uid = user.i64("id");
    let conn_guard = {
        let mut m = CONN.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.get(&uid).copied().unwrap_or(0);
        if n >= MAX_CONN_PER_USER {
            return Err((format!("Höchstens {MAX_CONN_PER_USER} gleichzeitige Realtime-Verbindungen"), "rate_limit_exceeded"));
        }
        *m.entry(uid).or_insert(0) += 1;
        Some(ConnGuard(uid))
    };
    // Variante nach Tarif-Art + Client-Wunsch (Pfad/Query). Kein belegter Tarif → oben gesperrt;
    // hier nur noch die unpassenden Kombinationen mit klarer Meldung ablehnen.
    let hint = variant_of(req, path_translate);
    let upstream = rt.str("upstream_model").to_lowercase();
    let variant = match prices.kind {
        "live_minutes" => {
            if hint == Variant::Translate {
                return Err((format!("'{slug}' ist ein GPT-Live-Modell – bitte /v1/realtime verwenden"), "model_not_supported"));
            }
            Variant::Live
        }
        "minutes" => {
            if hint == Variant::Translate {
                Variant::Translate
            } else if hint == Variant::Transcription || upstream.contains("transcri") {
                Variant::Transcription
            } else if upstream.contains("translat") {
                Variant::Translate
            } else {
                Variant::Conversation
            }
        }
        _ => {
            if hint == Variant::Translate {
                return Err((format!("'{slug}' ist kein Übersetzungs-Modell"), "model_not_supported"));
            }
            if hint == Variant::Transcription {
                return Err((
                    "Transkriptions-Sessions sind nur mit einem Minuten-Tarif (z. B. gpt-live-transcribe) verfügbar".into(),
                    "feature_not_available",
                ));
            }
            Variant::Conversation
        }
    };
    Ok(Checked { key, user, rt, prices, variant, conn_guard })
}

/// Limits mit frischen Zeilen aus der DB erneut prüfen (inkl. Ephemeral-Sub-Key-Ablauf/Widerruf/Budget!).
pub fn limits_ok(key: &Row, user: &Row) -> (bool, String) {
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        let kh = key.str("key_hash");
        let Some(ek) = db::q1("SELECT revoked_at, expires_at, max_cost, used_cost FROM ephemeral_keys WHERE key_hash=?", &[&kh]) else {
            return (false, "Ephemeral Key nicht gefunden".into());
        };
        if ek.opt_f64("revoked_at").is_some() {
            return (false, "Ephemeral Key wurde widerrufen".into());
        }
        if ek.f64("expires_at") <= db::now() {
            return (false, "Ephemeral Key ist abgelaufen".into());
        }
        if let Some(mc) = ek.opt_f64("max_cost").filter(|m| m.is_finite() && *m >= 0.0)
            && ek.f64("used_cost") >= mc
        {
            return (false, "Ephemeral-Key-Kostenlimit erreicht".into());
        }
    }
    match core::gate::gate_fresh(key.i64("id"), user.i64("id"), core::gate::Use::Infer, None, false) {
        Ok(_) => (true, String::new()),
        Err(d) => (false, d.why),
    }
}

async fn realtime(ws: WebSocketUpgrade, req: ReqInfo) -> Response {
    upgrade(ws, req, false).await
}

/// Übersetzungs-Sessions (Client-Pfad wie offiziell: /v1/realtime/translations).
async fn realtime_translate(ws: WebSocketUpgrade, req: ReqInfo) -> Response {
    upgrade(ws, req, true).await
}

async fn upgrade(ws: WebSocketUpgrade, req: ReqInfo, path_translate: bool) -> Response {
    let subs: Vec<String> = req
        .header("sec-websocket-protocol")
        .map(|h| h.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let beta = req.header("openai-beta").is_some_and(|h| h.to_lowercase().contains("realtime")) || subs.iter().any(|s| s.starts_with("openai-beta.realtime"));
    let res = check(&req, &subs, path_translate);
    // R5-3: Client-Frames hart auf die Upstream-Grenze (32 MB) deckeln statt axum-Defaults
    ws.max_message_size(32 << 20).max_frame_size(32 << 20).protocols(["realtime"]).on_upgrade({
        // Endpoint-Regeln, Client-IP & vollständigen v3::ReqCtx (ephemeral_key_hash, tags, project_id!) auch in der Sitzung!
        let ep = crate::core::endpoints::current();
        let cip = crate::ui::client_ip(&req);
        let ctx_snap = crate::ext::v3::current_ctx_arc().map(|c| c.lock().clone());
        let eph_kh = res.as_ref().ok().filter(|c| crate::ext::v3::ephemeral::is_ephemeral_key_row(&c.key)).map(|c| c.key.str("key_hash").to_string());
        move |sock| {
            crate::core::endpoints::scope(ep, crate::ext::security_ext::CLIENT_IP.scope(cip, async move {
                if let Some(arc) = crate::ext::v3::current_ctx_arc() {
                    let mut g = arc.lock();
                    if let Some(snap) = ctx_snap {
                        g.tags = snap.tags;
                        g.project_id = snap.project_id;
                    }
                    if let Some(kh) = eph_kh {
                        g.ephemeral_key_hash = Some(kh);
                    }
                }
                session::run(sock, res, beta).await;
            }))
        }
    })
}
