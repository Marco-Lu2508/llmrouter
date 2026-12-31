//! OpenAI Responses WebSocket Mode (`GET /v1/responses` als Upgrade): Der Router reicht die Verbindung
//! nur an die native OpenAI-Direkt-Route durch – kein Nachbau, keine Übersetzung. Auth, Datenresidenz,
//! Ownership, Limits und Reservierung je `response.create`; Abrechnung je Turn exakt wie im HTTP-Pfad
//! (`api_format: "responses>responses_ws"`), inklusive Tool-Gebühren und Abbruch-Schätzung (nie 0 $).
use std::collections::HashSet;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsErr, Message as TMsg};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::native::{bill_f, check_file_ownership, native_payload, prepare_native_gate, validate};
use super::{PREV_ID_HINT, is_azure, is_native};
use crate::core;
use crate::core::Route;
use crate::core::limits::Ticket;
use crate::db::{self, Row, RowExt};
use crate::proxy::billing::{bill_tokens, cost_cols, cost_details};
use crate::proxy::util::{pystr, truthy};
use crate::state::AppState;
use crate::ui::ReqInfo;

type Up = WebSocketStream<MaybeTlsStream<TcpStream>>;
type UpTx = SplitSink<Up, TMsg>;
type UpRx = SplitStream<Up>;
type ClTx = tokio::sync::Mutex<SplitSink<WebSocket, Message>>;

/// Höchstdauer einer Verbindung (OpenAI: 60 min). Tests dürfen sie senken.
pub static MAX_SECONDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(3600);
/// Max. Frame-/Nachrichten-Größe (Client wie Upstream).
pub const MAX_FRAME: usize = 16 << 20;
/// Höchstens gleichzeitig offene Turns je Verbindung (Verhalten wie Realtime-Sitzungen).
const MAX_OPEN_TURNS: usize = 4;

/// Schlüssel aus Authorization, x-api-key oder Subprotokoll `openai-insecure-api-key.<key>` (wie Realtime).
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

fn err_text(msg: &str, code: &str) -> String {
    json!({"type": "error", "error": {"type": "invalid_request_error", "code": code, "message": msg}}).to_string()
}

/// Fehler-Event senden und Verbindung mit Code schließen (Grund höchstens 120 Byte).
async fn reject(tx: &ClTx, msg: &str, code: &str, close: u16) {
    let mut reason = String::new();
    for ch in msg.chars() {
        if reason.len() + ch.len_utf8() > 120 {
            break;
        }
        reason.push(ch);
    }
    let mut t = tx.lock().await;
    if t.send(Message::Text(err_text(msg, code).into())).await.is_ok() {
        let _ = t.send(Message::Close(Some(CloseFrame { code: close, reason: reason.into() }))).await;
    }
}

fn owns_prev(user: &Row, rid: &str) -> bool {
    !rid.is_empty() && db::q1("SELECT 1 FROM usage WHERE gen_id=? AND user_id=? LIMIT 1", &[&rid, &user.i64("id")]).is_some()
}

fn native_prev(user: &Row, rid: &str) -> bool {
    if db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? AND user_id=? LIMIT 1", &[&rid, &user.i64("id")]).is_some() {
        return true;
    }
    db::q1(
        "SELECT 1 FROM usage WHERE gen_id=? AND user_id=? AND api_format IN ('responses>responses','responses>responses_ws') LIMIT 1",
        &[&rid, &user.i64("id")],
    )
    .is_some()
}

/// Geplanter Turn: Route + Modell + Reservierung (erst nach allen Gates gebaut).
struct Plan {
    route: Route,
    slug: String,
    model: Row,
    payload: Value,
    tier: Option<String>,
    ticket: Option<Ticket>,
    eph_guard: Option<std::sync::Arc<crate::ext::v3::ephemeral::EphGuard>>,
    budget: std::sync::Arc<crate::ext::v3::BudgetHolds>,
    canary_tok: Option<String>,
    /// Gesperrte Begriffe für die Antwort
    terms: crate::ext::gw_guard::Terms,
    want_stream: bool,
    t0: f64,
}

/// Fehler eines Turns: Meldung + Code für das Error-Event.
struct TurnErr {
    msg: String,
    code: &'static str,
}

impl TurnErr {
    fn new(msg: String, code: &'static str) -> Self {
        Self { msg, code }
    }
}

/// Alle Gates für ein `response.create` – Reihenfolge wie im HTTP-Pfad vor dem Upstream-Call:
/// Modell-Regeln, Limit-Gate, Datenresidenz, nur OpenAI direkt, native Gates, Ownership, Reservierung.
#[allow(clippy::too_many_arguments)]
async fn prepare_turn(
    st: &AppState,
    key: &Row,
    user: &Row,
    headers: &axum::http::HeaderMap,
    host: &str,
    sub_geo: Option<&'static str>,
    b: &Value,
    betas: Option<&str>,
) -> Result<Plan, TurnErr> {
    let bad = |m: String| TurnErr::new(m, "invalid_request_error");
    if !b.is_object() {
        return Err(bad("response.create braucht ein JSON-Objekt".into()));
    }
    let model_name = b.get("model").map(pystr).unwrap_or_default();
    if model_name.is_empty() {
        return Err(bad("Feld 'model' fehlt".into()));
    }
    if model_name.ends_with(":batch") {
        return Err(bad(format!("'{model_name}' ist eine Batch-Variante – nur über POST /v1/batches")));
    }
    let Some((model, _variant, suffix_geo)) = core::models::resolve_model_ex(&model_name) else {
        return Err(TurnErr::new(format!("Unbekanntes Modell '{model_name}'. Liste: GET /v1/models"), "model_not_found"));
    };
    let slug = model.str("slug").to_string();
    if let Err(d) = core::models::model_rule(Some(user), &slug) {
        return Err(TurnErr::new(d.message, "model_not_allowed"));
    }
    // Zentrale v3-Policy-Kette auch im Responses-WebSocket mit den echten Handshake-Headern & Kostenschätzung!
    let routes_est = core::routing::routes_for(model.i64("id"), None, Some(user));
    let est_pol = core::limits::est_request_candidates(b, Some(&routes_est)).0;
    if let Err((st, msg)) = crate::ext::v3::enforce_request_policies(user, key, headers, b, &slug, est_pol) {
        return Err(TurnErr::new(msg, if st == 429 { "rate_limit_exceeded" } else { "policy_blocked" }));
    }
    // Die Budget-Reservierung gehört diesem Turn, nicht der Verbindung: Ein zweiter kann schon warten, während der erste läuft.
    let budget = std::sync::Arc::new(crate::ext::v3::take_budgets());
    // Frisches Key-Gate je Turn (inkl. Ephemeral allowed_models + Limit/Ablauf/Widerruf!).
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(key)
        && let Some(am) = key.opt_str("allowed_models").filter(|s| !s.is_empty())
    {
        let lst: Vec<String> = serde_json::from_str::<Vec<Value>>(am)
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        if !lst.is_empty() && !lst.iter().any(|m| crate::autorouter::glob_match(m, &slug)) {
            return Err(TurnErr::new(format!("Modell '{slug}' ist für diesen Ephemeral Key nicht freigegeben"), "model_not_allowed"));
        }
    }
    let fresh = match core::gate::gate_fresh(key.i64("id"), user.i64("id"), core::gate::Use::Infer, Some(&slug), false) {
        Ok(x) => x,
        Err(d) => {
            let code = if d.status == 429 { "rate_limit_exceeded" } else if d.kind == "payment_required" || d.kind == "budget_exceeded" { "insufficient_quota" } else { d.kind };
            return Err(TurnErr::new(d.why, code));
        }
    };
    // Ab hier zählt der heutige Stand von Key und Nutzer (z. B. eine nachträglich gesetzte Geo-Pflicht), nicht der vom Handshake.
    let fresh = if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        crate::ext::v3::ephemeral::lookup_hash(key.str("key_hash").to_string()).ok_or_else(|| TurnErr::new("Ephemeral Key ist nicht mehr gültig".into(), "invalid_api_key"))?
    } else {
        fresh
    };
    let (key, user) = (&fresh.0, &fresh.1);
    // Request-Form + Ownership wie im HTTP-Pfad (fremde IDs nie an OpenAI).
    if let Some(w) = validate(b) {
        return Err(bad(w));
    }
    if let Some(w) = check_file_ownership(user.i64("id"), b) {
        return Err(bad(w));
    }
    if let Some(p) = b.get("previous_response_id").filter(|v| truthy(Some(v))).map(pystr) {
        if !owns_prev(user, &p) {
            return Err(bad("previous_response_id unbekannt (oder gehört nicht zu deinem Account)".into()));
        }
        if !native_prev(user, &p) {
            return Err(bad(format!("Diese Antwort lief nicht über OpenAI und ist nirgends gespeichert. {PREV_ID_HINT}")));
        }
    }
    // Datenresidenz: Host-Pflicht + Suffix (`resolve_model_ex`) + X-LR-Geo + Nutzer-/Key-Pflicht.
    let hdr_wish = b.get("_lr_geo_wish").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let wish_joined: Option<String> = {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(w) = hdr_wish { parts.push(w); }
        if let Some(g) = sub_geo { parts.push(g); }
        if let Some(g) = suffix_geo { parts.push(g); }
        if parts.is_empty() { None } else { Some(parts.join(",")) }
    };
    let eff_duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish_joined.as_deref(), host);
    let eff_conflict = eff_duties.conflict || eff_duties.unknown;
    let all = core::routing::routes_for(model.i64("id"), None, Some(user));
    let (mut routes, _why) = crate::proxy::prepare::geo_filter_duties(all, &eff_duties, None);
    if eff_conflict || (eff_duties.is_restricted() && routes.is_empty()) {
        return Err(TurnErr::new(eff_duties.no_route(&slug), "no_endpoints"));
    }
    // Operator-Regel: der Router baut nichts nach – nur OpenAI direkt nativ.
    let azure = routes.iter().any(is_azure);
    routes.retain(|r| is_native(r) && !is_azure(r));
    // Strikter No-Fallback (Header/Key/Nutzer/Provider): nur die erste Route – kein stiller Wechsel.
    let strict = crate::proxy::prepare::no_fallback_any(None, b, Some(key), Some(user))
        || routes.first().is_some_and(|r| r.pno_fb);
    if strict {
        routes.truncate(1);
    }
    if routes.is_empty() {
        let msg = if azure {
            format!("Responses WebSocket geht nur bei OpenAI direkt – Azure ist nicht belegt (für '{slug}' nicht verfügbar)")
        } else {
            format!("Responses WebSocket geht nur bei OpenAI direkt – für '{slug}' gibt es keine native OpenAI-Route")
        };
        return Err(TurnErr::new(msg, "feature_not_available"));
    }
    let route = routes[0].clone();
    if let Some(cid) = b.get("conversation").filter(|v| truthy(Some(v))).map(pystr) {
        match crate::oai_conv::conversation_check(user.i64("id"), &cid, &routes) {
            Ok(_) => {}
            Err((_, m)) => return Err(bad(m)),
        }
    }
    if let Some(e) = prepare_native_gate(&route, b) {
        return Err(bad(e));
    }
    // Erst jetzt zählt der Request auf den Sub-Key: Abgelehnte Turns kosten kein Kontingent. Vor den Guardrails, weil die
    // Moderation schon Arbeit macht.
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(key)
        && let Err((st, msg)) = crate::ext::v3::ephemeral::consume_request(key.str("key_hash"))
    {
        return Err(TurnErr::new(msg, if st == 429 { "rate_limit_exceeded" } else { "insufficient_quota" }));
    }
    // Guardrails wie im HTTP-Pfad (guard in routes.rs).
    let (checked, ge) = crate::proxy::hooks::check_input(st, user, key, b.clone(), "openai", "responses").await;
    if let Some(ge) = ge {
        let code = if ge.kind.as_deref() == Some("rate_limit") { "rate_limit_exceeded" } else { "invalid_request_error" };
        return Err(TurnErr::new(ge.message, code));
    }
    let tier = crate::tiers::parse(&checked, "openai");
    let mut payload = native_payload(&checked, &route, tier.as_deref());
    // v3: Canary-Token in `instructions` injizieren (nur wenn canary_firewall_on=1).
    let canary_tok = if db::get_setting("canary_firewall_on") == "1" {
        let t = crate::ext::v3::canary::new_token();
        crate::ext::v3::canary::inject_responses(&mut payload, &t);
        Some(t)
    } else {
        None
    };
    if let Some(o) = payload.as_object_mut() {
        o.insert("stream".into(), json!(true));
    }
    let want_stream = truthy(checked.get("stream"));
    // Ephemeral-In-Flight-Guard für den gesamten Turn (Parallel-Spend-TOCTOU-Schutz!).
    let eph_guard = if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        let est_c = core::limits::est_request_candidates(&checked, Some(&routes)).0;
        match crate::ext::v3::ephemeral::try_reserve_inflight(key.str("key_hash"), est_c) {
            Ok(g) => Some(std::sync::Arc::new(g)),
            Err((_sc, msg)) => return Err(TurnErr::new(msg, "insufficient_quota")),
        }
    } else {
        None
    };
    // Reservierung gegen die gewählte Route (Limits inkl. Gebühren-Schätzung).
    let (ok, why, ticket) = core::limits::reserve_candidates(user, &checked, Some(&routes), Some(key));
    if !ok {
        return Err(TurnErr::new(why, "rate_limit_exceeded"));
    }
    let _ = betas;
    Ok(Plan { route, slug, model, payload, tier, ticket, eph_guard, budget, canary_tok, terms: crate::ext::v3::output_guard::terms(user, key), want_stream, t0: crate::proxy::util::now() })
}

/// WS-URL aus der Route: https→wss, http→ws, `{base}/responses`.
fn ws_url(route: &Route) -> String {
    let b = route.base_url.trim_end_matches('/');
    let b = if let Some(r) = b.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = b.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        b.to_string()
    };
    format!("{b}/responses")
}

/// Interne Verbindung zum Anbieter öffnen (`Authorization: Bearer <provider_key>`, Beta des Clients).
async fn connect_upstream(route: &Route, beta: Option<&str>) -> Result<Up, String> {
    let url = ws_url(route);
    let mut req = url.as_str().into_client_request().map_err(|_| "Upstream-URL ungültig".to_string())?;
    // Zugangsdaten wie im HTTP-Weg (OAuth-Token, Pool-Key): Der hinterlegte Wert kann eine JSON-Konfiguration samt Secret sein.
    let hdrs = crate::proxy::credentials::fixed_headers(route, None).await;
    if let Some((_, auth)) = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        && let Ok(v) = auth.parse()
    {
        req.headers_mut().insert("Authorization", v);
    }
    if let Some(beta) = beta.filter(|b| !b.is_empty())
        && let Ok(v) = beta.parse()
    {
        req.headers_mut().insert("OpenAI-Beta", v);
    }
    let cfg = WebSocketConfig::default().max_message_size(Some(MAX_FRAME)).max_frame_size(Some(MAX_FRAME));
    match tokio::time::timeout(Duration::from_secs(15), tokio_tungstenite::connect_async_with_config(req, Some(cfg), false)).await {
        Err(_) => Err("TimeoutError".into()),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(WsErr::Http(r))) => Err(format!("HTTP {}", r.status().as_u16())),
        Ok(Err(WsErr::Io(_))) => Err("OSError".into()),
        Ok(Err(_)) => Err("InvalidHandshake".into()),
    }
}

/// Laufender Turn: Zähler für die Abrechnung (Antwort-ID, Verbrauch, Gebühren, Zeichen).
#[derive(Default)]
struct TurnAcc {
    started: bool,
    rid: String,
    usage: Option<Value>,
    rtier: Option<String>,
    finish: Option<String>,
    ntools: i64,
    chars: i64,
    stream_fees: crate::core::fees::StreamFees,
    final_output: Option<Value>,
    billed: bool,
    guard_win: Option<crate::ext::v3::output_guard::ResponsesGuard>,
    guard_blocked: Option<String>,
    /// Events, die warten, bis ein möglicher gesperrter Begriff am Textende entschieden ist
    held: Vec<String>,
}

struct Sess {
    key: Row,
    user: Row,
    headers: axum::http::HeaderMap,
    host: String,
    sub_geo: Option<&'static str>,
    /// Strikter No-Fallback (Header/Key/Nutzer): nur die erste native Route, kein Wechsel.
    no_fallback: bool,
    /// Geo-Wunsch aus `X-LR-Geo` (Handshake), falls gesetzt.
    geo_wish: Option<String>,
    beta: Option<String>,
    open: HashSet<String>,
    current: Option<TurnAcc>,
    pending: Option<Plan>,
    slot: Option<(Plan, Value)>,
    stop: Option<String>,
}

impl Sess {
    /// Usage-Zeile eines Turns schreiben: completed-Usage exakt, sonst konservative
    /// Schätzung aus Prompt + gesehenen Zeichen + gesehenen Tool-Gebühren – nie 0 $.
    fn book(&mut self, plan: &Plan, req: &Value, clean: bool) {
        let cur = match self.current.take() {
            Some(c) if !c.billed => c,
            _ => {
                core::release(plan.ticket.clone());
                return;
            }
        };
        let has_usage = cur.usage.as_ref().is_some_and(|u| truthy(Some(u)));
        let fees = {
            let mut sf = cur.stream_fees.clone();
            let resp_obj = cur.final_output.as_ref().map(|o| {
                let mut r = json!({});
                if let Some(u) = cur.usage.as_ref() {
                    r["usage"] = u.clone();
                }
                r["output"] = o.clone();
                r
            });
            match resp_obj.as_ref() {
                Some(r) => sf.finish(r, Some(req), core::now_ts()),
                None => sf.fees.clone(),
            }
        };
        let asecs = super::native::audio_seconds(req);
        let (pt, ct, st, mut cb, src) = if has_usage {
            let (pt, ct, st, cb) = bill_f(&plan.route, cur.usage.as_ref(), plan.t0, plan.tier.as_deref(), cur.rtier.as_deref(), 1.0, &asecs);
            (pt, ct, st, cb, "provider")
        } else {
            let prompt = crate::proxy::stream::prompt_obj(req);
            let (pt, ct, src) = bill_tokens(&plan.route, false, 0, 0, cur.chars, if clean { 200 } else { 499 }, None, prompt.as_ref());
            let cb = core::cost::cost_breakdown_r(&plan.route, pt, ct, 0, 0, 0, Some(plan.t0), false, Some("standard"));
            (pt, ct, "standard".to_string(), cb, src)
        };
        cb = core::cost::apply_fees(cb, &fees);
        let gid = if cur.rid.is_empty() { super::new_id("resp") } else { cur.rid.clone() };
        let mut row = Row::new();
        row.insert("user_id".into(), json!(self.user.i64("id")));
        row.insert("key_id".into(), json!(self.key.i64("id")));
        row.insert("model".into(), json!(plan.slug));
        row.insert("route_id".into(), json!(plan.route.route_id));
        row.insert("provider".into(), json!(plan.route.pname));
        row.insert("upstream_model".into(), json!(plan.route.upstream_model));
        row.insert("api_format".into(), json!("responses>responses_ws"));
        row.insert("stream".into(), json!(1));
        row.insert("gen_id".into(), json!(gid));
        row.insert("prompt_tokens".into(), json!(pt));
        row.insert("completion_tokens".into(), json!(ct));
        row.insert("status".into(), json!(if clean { 200 } else { 499 }));
        row.insert("service_tier".into(), json!(st));
        row.insert("tool_calls".into(), json!(cur.ntools));
        row.insert("finish_reason".into(), cur.finish.clone().map(Value::from).unwrap_or(Value::Null));
        row.insert("latency_ms".into(), json!(((crate::proxy::util::now() - plan.t0) * 1000.0) as i64));
        row.insert("cost_src".into(), json!(src));
        if !clean && !has_usage {
            row.insert("error".into(), json!("Antwort ohne Abschluss abgebrochen – geschätzt"));
        }
        row.extend(cost_cols(&cb));
        row.extend(fees.cols());
        core::record_usage(row);
        core::release(plan.ticket.clone());
    }

    /// Ein Upstream-Text-Frame: Zähler führen, Slug einsetzen, ggf. cost/cost_details
    /// ins Abschluss-Event schreiben. Gibt die zu sendenden Events zurück.
    fn on_upstream(&mut self, plan: &Plan, req: &Value, text: &str) -> Vec<String> {
        let Ok(mut ev) = serde_json::from_str::<Value>(text) else { return vec![] };
        let ty = ev.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        let Some(cur) = self.current.as_mut() else { return vec![] };
        cur.started = true;
        // v3: Output-Guardrail + Canary-Firewall im Responses-WebSocket!
        let guard_on = crate::ext::v3::output_guard::enabled() || plan.canary_tok.is_some();
        if guard_on && cur.guard_win.is_none() {
            cur.guard_win = Some(crate::ext::v3::output_guard::ResponsesGuard::new(plan.canary_tok.clone(), plan.terms.clone()));
        }
        if ["response.output_text.delta", "response.reasoning_summary_text.delta", "response.reasoning_text.delta", "response.function_call_arguments.delta", "response.refusal.delta"].contains(&ty.as_str())
            && let Some(d_txt) = ev.get("delta").and_then(Value::as_str)
        {
            cur.chars += d_txt.chars().count() as i64;
        }
        if let Some(win) = cur.guard_win.as_mut()
            && let Err(reason) = win.event(&ev)
        {
            crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses ws blocked: {reason}"));
            cur.guard_blocked = Some(reason);
            return vec![err_text("Antwort durch Output-Guardrail blockiert", "content_filter")];
        }
        if ty == "response.output_item.added"
            && let Some(item) = ev.get("item").cloned()
        {
            if item.get("type").and_then(Value::as_str) == Some("function_call") {
                cur.ntools += 1;
            }
            let (ws, ci, sh) = crate::core::fees::oai_fee_params(req);
            cur.stream_fees.on_item(&item, ws, ci, sh, core::now_ts());
        }
        if ty == "response.created"
            && let Some(id) = ev.get("response").and_then(|r| r.get("id")).and_then(Value::as_str)
        {
            cur.rid = id.to_string();
            self.open.insert(id.to_string());
        }
        let terminal = ["response.completed", "response.incomplete", "response.failed"].contains(&ty.as_str());
        if let Some(r) = ev.get_mut("response").filter(|r| r.as_object().is_some_and(|o| !o.is_empty())) {
            if let Some(id) = r.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                cur.rid = id.to_string();
            }
            r["model"] = json!(plan.slug);
            if let Some(tier) = r.get("service_tier").filter(|v| truthy(Some(v))) {
                cur.rtier = tier.as_str().map(String::from);
            }
            if terminal {
                cur.usage = r.get("usage").filter(|v| !v.is_null()).cloned();
                cur.final_output = r.get("output").cloned();
                cur.finish = r.get("status").and_then(Value::as_str).map(String::from);
            }
        }
        if terminal {
            if let Some(win) = &cur.guard_win
                && let Err(reason) = win.end(ev.get_mut("response"))
            {
                crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses ws blocked: {reason}"));
                cur.guard_blocked = Some(reason);
                self.open.remove(&cur.rid);
                return vec![err_text("Antwort durch Output-Guardrail blockiert", "content_filter")];
            }
            // cost/cost_details ins Event schreiben (exakt wie finish_json im HTTP-Pfad).
            let usage = cur.usage.clone();
            let fees = {
                let mut sf = cur.stream_fees.clone();
                let resp_obj = cur.final_output.as_ref().map(|o| {
                    let mut r = json!({});
                    if let Some(u) = usage.as_ref() {
                        r["usage"] = u.clone();
                    }
                    r["output"] = o.clone();
                    r
                });
                match resp_obj.as_ref() {
                    Some(r) => sf.finish(r, Some(req), core::now_ts()),
                    None => sf.fees.clone(),
                }
            };
            let asecs = super::native::audio_seconds(req);
            let (pt, ct, _st, mut cb) = bill_f(&plan.route, usage.as_ref(), plan.t0, plan.tier.as_deref(), cur.rtier.as_deref(), 1.0, &asecs);
            let _ = (pt, ct);
            cb = core::cost::apply_fees(cb, &fees);
            if let Some(r) = ev.get_mut("response").filter(|r| r.as_object().is_some_and(|o| !o.is_empty()))
                && r.get("usage").is_some_and(Value::is_object)
            {
                r["usage"]["cost"] = json!((cb.total * 1e8).round() / 1e8);
                r["usage"]["cost_details"] = cost_details(&cb);
                r["usage"]["fee_details"] = fees.details();
            }
            self.open.remove(&cur.rid);
        }
        cur.held.push(ev.to_string());
        if !terminal && cur.guard_win.as_ref().is_some_and(|w| w.pending()) { vec![] } else { std::mem::take(&mut cur.held) }
    }
}

/// (Plan-Klon, Request-Klon) aus dem Slot – für borrow-freie Aufrufe von `on_upstream`.
trait ClonePlanReq {
    fn clone_plan_req(&self) -> (Plan, Value);
}

impl ClonePlanReq for (Plan, Value) {
    fn clone_plan_req(&self) -> (Plan, Value) {
        (self.0.clone_plan(), self.1.clone())
    }
}

impl Plan {
    fn clone_plan(&self) -> Plan {
        Plan {
            route: self.route.clone(),
            slug: self.slug.clone(),
            model: self.model.clone(),
            payload: self.payload.clone(),
            tier: self.tier.clone(),
            ticket: self.ticket.clone(),
            eph_guard: self.eph_guard.clone(),
            budget: self.budget.clone(),
            canary_tok: self.canary_tok.clone(),
            terms: self.terms.clone(),
            want_stream: self.want_stream,
            t0: self.t0,
        }
    }
}

/// Client-Frame verarbeiten: response.create durch alle Gates, bei Fehler Error-Event (nie Upstream).
async fn on_client_text(
    st: &AppState,
    tx: &ClTx,
    sess: &mut Sess,
    text: &str,
) {
    let Ok(ev) = serde_json::from_str::<Value>(text) else {
        let _ = tx.lock().await.send(Message::Text(err_text("Kein gültiges JSON", "invalid_request_error").into())).await;
        return;
    };
    match ev.get("type").and_then(Value::as_str) {
        Some("response.create") => {
            if sess.pending.is_some() {
                let _ = tx.lock().await.send(Message::Text(err_text("Ein vorheriger Turn wartet noch auf Versand – kurz warten", "rate_limit_exceeded").into())).await;
                return;
            }
            if sess.open.len() + usize::from(sess.slot.is_some()) >= MAX_OPEN_TURNS {
                let _ = tx.lock().await.send(Message::Text(err_text("Zu viele offene Antworten in dieser Verbindung", "rate_limit_exceeded").into())).await;
                return;
            }
            if sess.stop.is_some() {
                let _ = tx.lock().await.send(Message::Text(err_text("Limit erreicht – Verbindung wird beendet", "rate_limit_exceeded").into())).await;
                return;
            }
            // Client-_lr_*-Felder entfernen, dann Host/Wunsch/No-Fallback serverseitig stempeln.
            let mut ev2 = ev.clone();
            if let Some(o) = ev2.as_object_mut() {
                o.retain(|k, _| !k.starts_with("_lr"));
                o.insert("_lr_host".into(), json!(&sess.host));
                if let Some(w) = &sess.geo_wish {
                    o.insert("_lr_geo_wish".into(), json!(w));
                }
                o.insert("_lr_no_fallback".into(), json!(sess.no_fallback));
            }
            match prepare_turn(st, &sess.key, &sess.user, &sess.headers, &sess.host, sess.sub_geo, &ev2, sess.beta.as_deref()).await {
                Ok(plan) => {
                    sess.pending = Some(plan);
                }
                Err(e) => {
                    let _ = tx.lock().await.send(Message::Text(err_text(&e.msg, e.code).into())).await;
                }
            }
        }
        Some("response.cancel") => {
            // Abbrechen erledigt die Sitzungslogik (Drain + Buchung des offenen Turns).
        }
        _ => {
            let _ = tx.lock().await.send(Message::Text(err_text("Nur response.create wird unterstützt", "invalid_request_error").into())).await;
        }
    }
}

/// Ein Schritt der Sitzungslogik: ausstehenden Turn senden oder einen Upstream-Frame weiterleiten.
/// Gibt "ok", "client", "upstream" oder "limit" zurück.
async fn step_up(
    up: &mut Option<(UpTx, UpRx)>,
    tx: &ClTx,
    sess: &mut Sess,
    st: &AppState,
) -> &'static str {
    if up.is_none() {
        if let Some(plan) = sess.pending.take() {
            match connect_upstream(&plan.route, sess.beta.as_deref()).await {
                Ok(w) => {
                    let (tx2, rx2) = w.split();
                    *up = Some((tx2, rx2));
                    sess.pending = Some(plan);
                }
                Err(why) => {
                    core::release(plan.ticket);
                    let _ = tx.lock().await.send(Message::Text(err_text(&format!("Responses-Anbieter nicht erreichbar ({why})"), "upstream_error").into())).await;
                }
            }
        }
        return "ok";
    }
    // Kein expect (panic=abort): Ohne Upstream-Verbindung ist nichts zu tun.
    let Some((up_tx, up_rx)) = up.as_mut() else { return "ok" };
    if sess.pending.is_some() && sess.slot.is_none() {
        let Some(plan) = sess.pending.take() else {
            let _ = tx.lock().await.send(Message::Text(err_text("Interner Fehler: ausstehender Turn fehlt", "server_error").into())).await;
            return "upstream";
        };
        let mut payload = plan.payload.clone();
        if let Err(be) = super::native::bridge_payload(st, &mut payload, &plan.route).await {
            sess.current = Some(TurnAcc::default());
            sess.book(&plan, &plan.payload, false);
            let _ = tx.lock().await.send(Message::Text(err_text(&format!("Datei-Brücke: {be}"), "upstream_error").into())).await;
            return "ok";
        }
        sess.current = Some(TurnAcc::default());
        sess.slot = Some((plan, payload.clone()));
        let mut frame = serde_json::Map::new();
        frame.insert("type".into(), json!("response.create"));
        if let Some(o) = payload.as_object() {
            for (k, v) in o {
                frame.insert(k.clone(), v.clone());
            }
        }
        if up_tx.send(TMsg::Text(Value::Object(frame).to_string().into())).await.is_err() {
            return "upstream";
        }
        return "ok";
    }
    match up_rx.next().await {
        None | Some(Err(_)) | Some(Ok(TMsg::Close(_))) => "upstream",
        Some(Ok(TMsg::Text(t))) => {
            let out = match sess.slot.as_ref() {
                Some(slot) => {
                    let (plan, req) = slot.clone_plan_req();
                    sess.on_upstream(&plan, &req, t.as_str())
                }
                None => vec![t.to_string()],
            };
            for o in out {
                if tx.lock().await.send(Message::Text(o.into())).await.is_err() {
                    return "client";
                }
            }
            if sess.current.as_ref().is_some_and(|c| c.guard_blocked.is_some()) {
                if let Some((p, r)) = sess.slot.take() {
                    sess.book(&p, &r, false);
                }
                sess.stop = Some("Antwort durch Output-Guardrail blockiert".into());
                return "guardrail";
            }
            let finished = sess.current.as_ref().is_some_and(|c| {
                c.usage.is_some() || c.final_output.is_some() || matches!(c.finish.as_deref(), Some("completed" | "incomplete" | "failed"))
            }) && sess.slot.is_some()
                && sess.current.as_ref().is_some_and(|c| matches!(c.finish.as_deref(), Some("completed" | "incomplete" | "failed")));
    if finished {
        let Some((p, r)) = sess.slot.take() else {
            let _ = tx.lock().await.send(Message::Text(err_text("Interner Fehler: Turn-Slot fehlt", "server_error").into())).await;
            return "upstream";
        };
        sess.book(&p, &r, true);
        if crate::ext::v3::ephemeral::is_ephemeral_key_row(&sess.key) {
            let kh = sess.key.str("key_hash");
            let ek = crate::db::q1("SELECT revoked_at, expires_at, max_cost, used_cost FROM ephemeral_keys WHERE key_hash=?", &[&kh]);
            let bad = match ek {
                None => Some("Ephemeral Key nicht gefunden".to_string()),
                Some(r) if r.opt_f64("revoked_at").is_some() => Some("Ephemeral Key wurde widerrufen".to_string()),
                Some(r) if r.f64("expires_at") <= crate::db::now() => Some("Ephemeral Key ist abgelaufen".to_string()),
                Some(r) if r.opt_f64("max_cost").filter(|m| m.is_finite() && *m >= 0.0).is_some_and(|mc| r.f64("used_cost") >= mc) => Some("Ephemeral-Key-Kostenlimit erreicht".to_string()),
                _ => None,
            };
            if let Some(why) = bad {
                sess.stop = Some(why);
                return "limit";
            }
        }
        if let Err(d) = core::gate::gate_fresh(sess.key.i64("id"), sess.user.i64("id"), core::gate::Use::Infer, None, false) {
            sess.stop = Some(d.why);
            return "limit";
        }
    }
            "ok"
        }
        Some(Ok(TMsg::Binary(b))) => {
            if tx.lock().await.send(Message::Binary(b)).await.is_err() {
                "client"
            } else {
                "ok"
            }
        }
        Some(Ok(_)) => "ok",
    }
}

/// Sitzung führen: Client-Frames, Upstream-Frames, Höchstdauer (60 min) und Limit-Prüfung.
/// Bei Abbruch mit offenem Turn: kurz drainen (response.cancel), dann konservativ buchen – nie 0 $.
async fn session(st: AppState, sock: WebSocket, mut sess: Sess) {
    let (cl_tx, mut cl_rx) = sock.split();
    let tx: ClTx = tokio::sync::Mutex::new(cl_tx);
    let mut up: Option<(UpTx, UpRx)> = None;
    let max_s = MAX_SECONDS.load(std::sync::atomic::Ordering::Relaxed);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(max_s.max(1));
    let reason: &'static str = loop {
        tokio::select! {
            biased;
            msg = cl_rx.next() => {
                match msg {
                    Some(Ok(Message::Text(t))) => on_client_text(&st, &tx, &mut sess, t.as_str()).await,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "client",
                    Some(Ok(Message::Binary(b))) => {
                        if let Some((up_tx, _)) = up.as_mut()
                            && up_tx.send(TMsg::Binary(b)).await.is_err() { break "upstream"; }
                    }
                    Some(Ok(_)) => {}
                }
            }
            r = step_up(&mut up, &tx, &mut sess, &st), if up.is_some() || sess.pending.is_some() => {
                if r != "ok" { break r; }
            }
            _ = tokio::time::sleep_until(deadline) => break "timeout",
        }
    };
    // Offenen Turn abbrechen/drainen und immer buchen (nie 0 $).
    let has_open = sess.slot.is_some() || sess.current.is_some() || sess.pending.is_some();
    if has_open && reason != "upstream" && reason != "guardrail" {
        if let Some(plan) = sess.pending.take() {
            core::release(plan.ticket);
        }
        if let Some((up_tx, _)) = up.as_mut()
            && sess.slot.is_some()
        {
            let _ = up_tx.send(TMsg::Text(r#"{"type":"response.cancel"}"#.into())).await;
            let drain_end = tokio::time::Instant::now() + Duration::from_secs(2);
            if let Some((_, up_rx)) = up.as_mut() {
                while tokio::time::Instant::now() < drain_end {
                    match tokio::time::timeout(Duration::from_millis(200), up_rx.next()).await {
                        Ok(Some(Ok(TMsg::Text(t)))) => {
                            let out = match sess.slot.as_ref() {
                                Some(slot) => {
                                    let (plan, req) = slot.clone_plan_req();
                                    sess.on_upstream(&plan, &req, t.as_str())
                                }
                                None => vec![t.to_string()],
                            };
                            let done = sess.current.as_ref().is_some_and(|c| matches!(c.finish.as_deref(), Some("completed" | "incomplete" | "failed")));
                            for o in out.into_iter().filter(|_| reason != "client") {
                                let _ = tx.lock().await.send(Message::Text(o.into())).await;
                            }
                            if done {
                                break;
                            }
                        }
                        Ok(Some(Ok(_))) => {}
                        _ => break,
                    }
                }
            }
        }
    }
    if let Some((plan, req)) = sess.slot.take() {
        sess.book(&plan, &req, false);
    }
    if let Some(plan) = sess.pending.take() {
        core::release(plan.ticket);
    }
    if let Some((mut up_tx, _)) = up.take() {
        let _ = up_tx.close().await;
    }
    match reason {
        "client" | "upstream" => {}
        "timeout" => {
            let mins = (MAX_SECONDS.load(std::sync::atomic::Ordering::Relaxed) / 60).max(1);
            reject(&tx, &format!("Verbindung nach {mins} min beendet (Höchstdauer)"), "session_expired", 1000).await;
        }
        "guardrail" => {
            let why = sess.stop.clone().unwrap_or_else(|| "Antwort durch Output-Guardrail blockiert".into());
            reject(&tx, &why, "content_filter", 1008).await;
        }
        _ => {
            let why = sess.stop.clone().unwrap_or_else(|| "Limit erreicht".into());
            reject(&tx, &why, "rate_limit_exceeded", 1008).await;
        }
    }
}

/// GET-Upgrade-Handler: Auth beim Handshake (Bearer / x-api-key / Subprotokoll).
/// Verbindungsstart ohne Modell – Gates je `response.create` in der Sitzung.
pub async fn upgrade(State(st): State<AppState>, ws: WebSocketUpgrade, req: ReqInfo) -> Response {
    let subs: Vec<String> = req
        .header("sec-websocket-protocol")
        .map(|h| h.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let raw = ws_key(&req, &subs);
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let sub_geo = subs.iter().find_map(|s| match s.as_str() {
        "eu" => Some("eu"),
        "us" => Some("us"),
        "global" => Some("global"),
        "local" => Some("local"),
        _ => None,
    });
    let beta = req.header("openai-beta").map(|s| s.to_string());
    // Handshake: nur Key-Grundprüfung (aktiv/nicht abgelaufen/Management gesperrt).
    // Das Kosten-Limit prüft je Turn frisch (`gate_fresh` in `prepare_turn`) – sonst wäre
    // ein bereits erreichtes Limit ein generischer Handshake-Fehler statt 429/Quota.
    let client_ip = crate::ui::client_ip(&req);
    let auth = core::key::lookup_key(&raw).filter(|(key, user)| {
        key.bool("active")
            && !key.bool("admin_disabled")
            && !core::gate::is_expired(key)
            && !crate::ext::api_extra::is_mgmt(key)
            && !key.bool("team_disabled")
            && !key.bool("org_disabled")
            && crate::core::access_state(user).0
            && !user.bool("blocked")
    });
    const MAX_WS_CONN_PER_USER: i64 = 4;
    static WS_CONN: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i64, i64>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    struct WsConnGuard(i64);
    impl Drop for WsConnGuard {
        fn drop(&mut self) {
            let mut m = WS_CONN.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = m.get_mut(&self.0) {
                *v = (*v - 1).max(0);
                if *v == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
    let (sess, conn_guard) = match auth {
        Some((key, user)) => {
            use axum::response::IntoResponse;
            if let Some(allow) = key.opt_str("ip_allowlist").filter(|s| !s.trim().is_empty())
                && !crate::ext::security_ext::ip::allowed(&client_ip, allow)
            {
                return (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(json!({"error": {"message": "IP-Adresse nicht in der Allowlist dieses Keys", "type": "invalid_request_error"}})),
                ).into_response();
            }
            let uid = user.i64("id");
            {
                let mut m = WS_CONN.lock().unwrap_or_else(|e| e.into_inner());
                let cur = m.get(&uid).copied().unwrap_or(0);
                if cur >= MAX_WS_CONN_PER_USER {
                    return (
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(json!({"error": {"message": format!("Höchstens {MAX_WS_CONN_PER_USER} gleichzeitige Responses-WebSocket-Verbindungen"), "type": "rate_limit_exceeded"}})),
                    ).into_response();
                }
                *m.entry(uid).or_insert(0) += 1;
            }
            let s = Sess {
                key: key.clone(),
                user: user.clone(),
                headers: req.headers.clone(),
                host,
                sub_geo,
                no_fallback: crate::proxy::prepare::no_fallback_any(Some(&req.headers), &serde_json::json!({}), Some(&key), Some(&user)),
                geo_wish: crate::proxy::prepare::geo_wish_of(&req.headers),
                beta,
                open: HashSet::new(),
                current: None,
                pending: None,
                slot: None,
                stop: None,
            };
            (s, WsConnGuard(uid))
        }
        None => {
            // Auth vor Upgrade: fehlender/ungültiger Key wird mit 401 abgelehnt (kein unauthentifiziertes 101-Upgrade-DoS!).
            use axum::response::IntoResponse;
            let rk = crate::ui::session::rate_key_ip(&client_ip);
            let bucket = format!("ws_auth:{rk}");
            if crate::ui::throttled(&bucket, 60, 60.0) {
                return (
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(json!({"error": {"message": "Zu viele ungültige API-Key-Versuche – kurz warten", "type": "rate_limit_exceeded"}})),
                ).into_response();
            }
            crate::ui::hit(&bucket);
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": {"message": "Ungültiger API-Key", "type": "invalid_api_key"}})),
            ).into_response();
        }
    };
    // Endpoint-Regeln, Client-IP & v3::ReqCtx (inkl. ephemeral_key_hash!) auch in der Sitzung!
    let ep = crate::core::endpoints::current();
    let eph_kh = if crate::ext::v3::ephemeral::is_ephemeral_key_row(&sess.key) {
        Some(sess.key.str("key_hash").to_string())
    } else {
        None
    };
    ws.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME).on_upgrade(move |sock| {
        crate::ext::security_ext::CLIENT_IP.scope(client_ip, crate::core::endpoints::scope(ep, async move {
            if let Some(kh) = eph_kh
                && let Some(arc) = crate::ext::v3::current_ctx_arc()
            {
                arc.lock().ephemeral_key_hash = Some(kh);
            }
            let _conn_guard = conn_guard;
            session(st, sock, sess).await;
        }))
    })
}
