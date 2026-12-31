//! Chat-Seite, Chat-API und Medien-Playground (pages.py: chat_page … media_playground_video_content).
use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use super::{cache, error_page, route_row};
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::proxy::{self, Rq};
use crate::security::{compare_digest, hash_key, new_api_key};
use crate::state::AppState;
use crate::ui::{self, ReqInfo, alogo_html, current, json_value, need_user};
use crate::{media, reasoning, tiers};

pub const MEDIA_PG: &[(&str, &str, &str)] = &[
    ("image", "Bild", "image"), ("video", "Video", "video"), ("speech", "Sprachausgabe", "audio"),
    ("transcription", "Transkription", "file"), ("rerank", "Rerank", "list"),
];

/// Reiter der Ansicht „Erzeugen“. 3D und Audio gibt es nur als Auftrag (genmedia), sie kommen im Browser dazu.
const STUDIO_TABS: &[(&str, &str, &str)] = &[
    ("image", "Bild", "image"), ("video", "Video", "video"), ("3d", "3D", "cube"), ("audio", "Audio", "audio"),
    ("speech", "Sprachausgabe", "audio"), ("transcription", "Transkription", "file"), ("rerank", "Rerank", "list"),
];

fn is_media_kind(k: &str) -> bool {
    MEDIA_PG.iter().any(|(a, _, _)| *a == k)
}

/// Modelle einer Medienart samt passenden Routen – eine Routen-Abfrage für alle.
/// `host` = Geo-Host der Seite (leer = kein Host-Zwang); Pflicht-Filter zentral wie bei /v1/models.
pub fn media_models(kind: &str, user: Option<&Row>) -> Vec<(Row, Vec<Route>)> {
    media_models_host(kind, user, "")
}

pub fn media_models_host(kind: &str, user: Option<&Row>, host: &str) -> Vec<(Row, Vec<Route>)> {
    let permitted = core::models::permitted_filter(user);
    let duties = crate::proxy::prepare::effective_with_host_duties(user, None, None, host);
    let mut routes = super::bulk::routes_by_model(user);
    let mut out = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1 AND output_modalities=? ORDER BY name", &[&kind]) {
        if !permitted(m.str("slug")) {
            continue;
        }
        let (rs, _why) = crate::proxy::prepare::geo_filter_duties(routes.remove(&m.i64("id")).unwrap_or_default(), &duties, None);
        let rs: Vec<Route> = rs
            .into_iter()
            .filter(|r| media::pricing(&route_row(r)).and_then(|p| p.get("kind").and_then(J::as_str).map(|k| k == kind)).unwrap_or(false))
            .collect();
        if !rs.is_empty() {
            out.push((m, rs));
        }
    }
    out
}

/// Günstigste Kopfzeile (Preis, Einheit) über alle Routen (`min(..., key=(x[0] is None, x[0] or 0))`).
pub fn min_head(rs: &[Route]) -> (Option<f64>, String) {
    let mut best: Option<(Option<f64>, String)> = None;
    for r in rs {
        let h = media::headline(&media::pricing(&route_row(r)).unwrap_or_default());
        let k = |x: &(Option<f64>, String)| (x.0.is_none(), x.0.unwrap_or(0.0));
        let better = match &best {
            None => true,
            Some(b) => k(&h) < k(b),
        };
        if better {
            best = Some(h);
        }
    }
    best.unwrap_or((None, String::new()))
}

/// Reasoning-Steuerung eines Modells für den Chat, vereinigt über ALLE für den Nutzer erreichbaren Routen: der Router
/// setzt je Route auf die nächstmögliche Stufe (`reasoning::clamp`), angeboten wird also, was irgendeine Route kann.
/// Standard und „standardmäßig aus“ kommen von der günstigsten Route (die nimmt der Router zuerst).
/// Routen ohne steuerbares Reasoning (weder Stufen noch Abschalten noch Schalter) zählen nicht → `None`.
pub fn chat_reasoning(rs: &[Route]) -> Option<J> {
    let steer = |v: &J| {
        v.get("levels").and_then(J::as_array).is_some_and(|a| !a.is_empty())
            || v.get("can_off").and_then(J::as_bool).unwrap_or(false)
            || v.get("mode").and_then(J::as_str) == Some("toggle")
    };
    let mut by_price: Vec<&Route> = rs.iter().collect();
    by_price.sort_by(|a, b| core::routing::route_price(a).partial_cmp(&core::routing::route_price(b)).unwrap_or(std::cmp::Ordering::Equal));
    let all: Vec<J> = by_price.iter().filter_map(|r| reasoning::levels(Some(r))).filter(steer).collect();
    let first = all.first()?;
    let has = |v: &J, l: &str| v.get("levels").and_then(J::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some(l)));
    let levels: Vec<&str> = reasoning::tables::ORDER.iter().copied().filter(|l| *l != "none" && all.iter().any(|v| has(v, l))).collect();
    let can_off = all.iter().any(|v| v.get("can_off").and_then(J::as_bool).unwrap_or(false));
    let mode = if levels.is_empty() { "toggle" } else { "effort" };
    let mut out = json!({"mode": mode, "levels": levels, "can_off": can_off,
                         "default": first.get("default").cloned().unwrap_or(J::Null), "always": !can_off});
    if first.get("default_off").and_then(J::as_bool).unwrap_or(false) {
        out["default_off"] = json!(true);
    }
    Some(out)
}

/// Modelle für den Chat: nur Text-Chat-Modelle (keine Bild-/Video-/Audio-/Rerank-/Embedding-Modelle – die können
/// keine Chat-Completions), meistgenutzte zuerst. Je Modell: Reasoning-Stufen, Service-Tiers (∩ Freigabe), Bilder.
pub fn chat_models(cat: &super::catalog::Catalog, u: &Row) -> Vec<J> {
    let mut rows: Vec<&Row> = cat.rows.iter().filter(|r| r.str("kind") == "chat").collect();
    let tk = |r: &Row| r.get("tokens7").and_then(J::as_f64).unwrap_or(0.0);
    rows.sort_by(|a, b| {
        tk(b).partial_cmp(&tk(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.str("name").to_lowercase().cmp(&b.str("name").to_lowercase()))
    });
    let allowed_t = core::models::allowed_tiers_for(Some(u));
    rows.iter()
        .map(|r| {
            let id = r.get("id").and_then(J::as_i64).unwrap_or(0);
            let rs = cat.routes.get(&id).cloned().unwrap_or_default();
            let tv: Vec<&str> = tiers::TIERS
                .iter()
                .copied()
                .filter(|t| *t != "standard" && allowed_t.contains(*t) && rs.iter().any(|x| tiers::factors(x, t, None).is_some()))
                .collect();
            let mods: Vec<&str> = r.get("modalities").and_then(J::as_array).map(|a| a.iter().filter_map(J::as_str).collect()).unwrap_or_default();
            json!({"slug": r.get("slug"), "name": r.get("name"), "author": r.get("author"), "logo": alogo_html(Some(r.str("author")), 18, false),
                   "pin": r.get("price_in"), "pout": r.get("price_out"), "ctx": r.get("ctx").and_then(J::as_f64).filter(|x| *x != 0.0).map(|x| x as i64).unwrap_or(0),
                   "rl": chat_reasoning(&rs), "tools": r.get("tools"), "img": mods.contains(&"image"), "tiers": tv})
        })
        .collect()
}

/// GET /chat
pub async fn chat_page(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let cat = cache::catalog_for_host(Some(&u), &host);
    let (ok, why) = core::access_state(&u);
    let q = |k: &str| req.query_param(k).unwrap_or("").to_string();
    let models_q = q("models");
    let pre_src = if models_q.is_empty() { q("model") } else { models_q };
    let pre: Vec<&str> = pre_src.split(',').map(str::trim).filter(|x| !x.is_empty()).take(4).collect();
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("pre".into(), json_value(json!(pre)));
    c.insert("ok".into(), Value::from(ok));
    c.insert("why".into(), Value::from(why));
    c.insert("uid".into(), Value::from(u.i64("id")));
    c.insert("chat_models".into(), json_value(J::Array(chat_models(&cat, &u))));
    let view = match req.query_param("view") {
        Some(v @ ("create" | "library" | "cast" | "board")) => v,
        _ if req.path == "/playground" => "create",
        _ => "chat",
    };
    c.insert("view".into(), Value::from(view));
    create_ctx(&req, &u, &mut c);
    ui::render_v(&req, "chat.html", Some(&u), Some(&s), 200, c)
}

fn rq_of(req: &ReqInfo) -> Rq {
    Rq { headers: req.headers.clone(), path: req.path.clone(), query: req.query.clone() }
}

/// Playground-Key (inaktiv, nur für die Session) holen oder anlegen (`_pg_key`).
/// Bewusst unabhängig von der Key-Regel (`keys_self_service`/`max_keys_per_user`): der Key ist inaktiv,
/// sein Rohwert wird nie gespeichert oder angezeigt – er ist außerhalb der eingeloggten Web-Sitzung nicht
/// nutzbar, also keine Umgehung. Jeder Aufruf läuft trotzdem durch `gate` (Sperren, Limits, Modell-Regeln).
fn pg_key(u: &Row) -> Option<Row> {
    let uid = u.i64("id");
    if let Some(k) = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]) {
        return Some(k);
    }
    let kid = db::tx(|c| {
        db::ex_on(
            c,
            "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,?,0,?)",
            &[&db::ids::next(c, db::ids::Kind::Key)?, &uid, &"Playground", &"(Web-Chat)", &hash_key(&new_api_key()), &db::now()],
        )
    })
    .ok()?;
    db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid])
}

/// POST /api/chat – Playground: Session statt API-Key; derselbe Proxy (Freigabe, Limits, Messung).
/// Fehler immer als JSON (401 statt Login-Redirect, 403 bei CSRF/IP) – der Chat zeigt sie direkt an.
pub async fn chat_api(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (k, u) = match pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let raw = match axum::body::to_bytes(body, proxy::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return proxy::err("openai", 413, &format!("Request zu groß (max. {} MB)", proxy::MAX_BODY / 1_000_000), None).into_response(),
    };
    proxy::handle(&st, &rq_of(&info), "openai", "chat", Some((k, u)), None, Some(&raw), None).await.into_response()
}

/// GET /api/chat/generation?id=gen-… – Kosten und Messwerte einer eigenen Antwort (Session statt API-Key).
/// Beim Streaming nimmt der Router die Kosten aus dem Usage-Chunk (abgerechnet wird erst nach dem Stream-Ende),
/// der Chat holt sie danach hier ab. Wartet bis ~3 s auf die Abrechnungszeile; nur Zeilen des eigenen Nutzers,
/// auch abgebrochene (499) – die kosten ebenfalls.
pub async fn chat_generation(req: ReqInfo) -> Response {
    let Some((u, _s)) = current(&req) else {
        return proxy::err("openai", 401, "Nicht angemeldet – bitte neu anmelden", None).into_response();
    };
    let id = req.query_param("id").unwrap_or("").trim().to_string();
    if id.is_empty() || id.len() > 80 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return proxy::err("openai", 400, "Ungültige Generation-ID", None).into_response();
    }
    let uid = u.i64("id");
    let mut row = db::q1("SELECT * FROM usage WHERE gen_id=? AND user_id=? ORDER BY id DESC LIMIT 1", &[&id, &uid]);
    if row.is_none() {
        // Je Nutzer höchstens so viele wie der Chat Modelle gleichzeitig fragt: Erfundene IDs halten nur die eigenen Plätze
        // besetzt. Wer keinen bekommt, erhält 404 und fragt später noch einmal.
        static WAITING: std::sync::LazyLock<crate::bounded::PerUser> = std::sync::LazyLock::new(|| crate::bounded::PerUser::new(4));
        static GEN_POLL_SEM: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(64));
        if id.starts_with("gen")
            && let Some(_slot) = WAITING.acquire(uid)
            && let Ok(_permit) = GEN_POLL_SEM.try_acquire()
        {
            for i in 0..12 {
                if i > 0 {
                    row = db::q1("SELECT * FROM usage WHERE gen_id=? AND user_id=? ORDER BY id DESC LIMIT 1", &[&id, &uid]);
                    if row.is_some() {
                        break;
                    }
                }
                if i == 11 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    let Some(r) = row else {
        return proxy::err("openai", 404, "Generation nicht gefunden", None).into_response();
    };
    let g = |k: &str| r.get(k).cloned().unwrap_or(J::Null);
    let pname = r.str("provider").to_string();
    let label = db::q1("SELECT label FROM providers WHERE name=?", &[&pname])
        .and_then(|p| p.opt_str("label").filter(|l| !l.trim().is_empty()).map(str::to_string))
        .unwrap_or_else(|| pname.clone());
    super::json_resp(
        200,
        &json!({"id": g("gen_id"), "model": g("model"), "provider": label, "provider_name": pname, "status": g("status"),
                "cost": g("cost"), "service_tier": g("service_tier"), "prompt_tokens": g("prompt_tokens"),
                "completion_tokens": g("completion_tokens"), "reasoning_tokens": g("reasoning_tokens"), "cached_tokens": g("cached_tokens"),
                "ttft_ms": g("ttft_ms"), "gen_ms": g("gen_ms"), "tps": g("tps"), "finish_reason": g("finish_reason")}),
    )
}

/// GET /playground – ältere Adresse derselben Seite, öffnet „Erzeugen“.
pub async fn media_playground(req: ReqInfo) -> Response {
    chat_page(req).await
}

/// Angaben für die Ansicht „Erzeugen“ (klassische Medienmodelle, letzte Videos, vorgewählte Art).
fn create_ctx(req: &ReqInfo, u: &Row, c: &mut BTreeMap<String, Value>) {
    let model = req.query_param("model").unwrap_or("").to_string();
    let mut kind = req.query_param("kind").unwrap_or("image").to_string();
    if !model.is_empty()
        && let Some(m0) = db::q1("SELECT output_modalities om FROM models WHERE slug=?", &[&model])
        && is_media_kind(m0.str("om"))
    {
        kind = m0.str("om").to_string();
    }
    if !STUDIO_TABS.iter().any(|(k, _, _)| *k == kind) {
        kind = "image".into();
    }
    let mut data = serde_json::Map::new();
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    for (k, _, _) in MEDIA_PG {
        let mut rows: Vec<J> = Vec::new();
        for (m, rs) in media_models_host(k, Some(u), &host) {
            let mp = media::pricing(&route_row(&rs[0])).unwrap_or_default();
            let hl = min_head(&rs);
            let mut params = serde_json::Map::new();
            for r in &rs {
                if let Some(J::Object(p)) = media::pricing(&route_row(r)).and_then(|p| p.get("params").cloned()) {
                    for (pk, pv) in p {
                        params.entry(pk).or_insert(pv);
                    }
                }
            }
            if *k == "video" {
                params = ["durations", "resolutions", "aspect_ratios", "frame_images", "audio", "sizes"]
                    .iter()
                    .map(|x| (x.to_string(), mp.get(*x).cloned().unwrap_or(J::Null)))
                    .collect();
            }
            let slug = m.str("slug");
            let author = m.opt_str("author").filter(|a| !a.is_empty()).map(String::from).unwrap_or_else(|| slug.split('/').next().unwrap_or("").to_string());
            rows.push(json!({"slug": slug, "name": m.opt_str("name").filter(|n| !n.is_empty()).unwrap_or(slug), "author": author,
                             "price": hl.0, "unit": hl.1, "params": params, "logo": alogo_html(Some(&author), 18, false)}));
        }
        data.insert(k.to_string(), J::Array(rows));
    }
    let vids = db::q("SELECT * FROM videos WHERE user_id=? ORDER BY created_at DESC LIMIT 12", &[&u.i64("id")]);
    c.insert("kind".into(), Value::from(kind.clone()));
    c.insert("tabs".into(), json_value(J::Array(STUDIO_TABS.iter().map(|(k, l, i)| json!([k, crate::ui::msgs::msg(l), i])).collect())));
    c.insert("vids".into(), json_value(J::Array(vids.into_iter().map(J::Object).collect())));
    c.insert("pg".into(), json_value(json!({"models": data, "kind": kind, "pre": model})));
}

/// Session + CSRF-Header (POST) statt API-Key; danach dieselben Prüfungen wie die API (`_pg_auth`):
/// IP-Allowlist des Playground-Keys und zentrale Key-Prüfung – für Chat und Medien-Playground gleich.
fn pg_auth(req: &ReqInfo) -> Result<(Row, Row), Response> {
    let Some((u, s)) = current(req) else {
        return Err(proxy::err("openai", 401, "Nicht angemeldet – bitte neu anmelden", None).into_response());
    };
    if req.method != axum::http::Method::GET && !compare_digest(req.header("x-csrf-token").unwrap_or("").as_bytes(), s.csrf.as_bytes()) {
        return Err(proxy::err("openai", 403, "CSRF-Token ungültig – Seite neu laden", None).into_response());
    }
    let Some(k) = pg_key(&u) else {
        return Err(proxy::err("openai", 500, "Playground-Key fehlt", None).into_response());
    };
    // feat-security: IP-Allowlist direkt (hier ist die Client-IP aus ReqInfo bekannt, ohne Layer-Kontext).
    if let Some(deny) = crate::ext::security_ext::ip_deny(&k, &crate::ui::client_ip(req)) {
        return Err(deny);
    }
    // R8-6: zentrale Key-Prüfung wie in der API (Team-/Org-Sperren inklusive)
    if let Err(d) = core::gate::gate(&k, &u, core::gate::Use::Playground, None, false) {
        return Err(proxy::err("openai", d.status, &d.why, Some(d.kind)).into_response());
    }
    Ok((k, u))
}

/// POST /api/media/{what}
pub async fn media_playground_api(State(st): State<AppState>, Path(what): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let auth = match pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let raw: Bytes = match axum::body::to_bytes(body, 60_000_000).await {
        Ok(b) => b,
        Err(_) => return proxy::err("openai", 413, "Request zu groß", None).into_response(),
    };
    let rq = rq_of(&info);
    use crate::{media_api as ma, media_video as mv};
    match what.as_str() {
        "images" => ma::images(st, rq, auth, raw).await,
        "edits" => ma::image_edits(st, rq, auth, raw).await,
        "speech" => ma::speech(st, rq, auth, raw).await,
        "transcriptions" => ma::transcriptions(st, rq, auth, raw).await,
        "rerank" => ma::rerank(st, rq, auth, raw).await,
        "videos" => mv::create_video(st, rq, auth, raw).await,
        _ => proxy::err("openai", 404, "Unbekannt", None).into_response(),
    }
}

/// GET /api/media/videos/{vid}
pub async fn media_playground_video(State(st): State<AppState>, Path(vid): Path<String>, req: ReqInfo) -> Response {
    let auth = match pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    crate::media_video::get_video(st, rq_of(&req), auth, vid).await
}

/// GET /api/media/videos/{vid}/content
pub async fn media_playground_video_content(State(st): State<AppState>, Path(vid): Path<String>, req: ReqInfo) -> Response {
    let auth = match pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let index = match req.query_param("index") {
        None => 0,
        Some(i) => match i.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => return error_page(&req, None, None, 422, "Fehler 422", "Ungültiger Index"),
        },
    };
    crate::media_video::video_content(st, rq_of(&req), auth, vid, index).await
}
