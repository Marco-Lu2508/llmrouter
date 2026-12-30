//! A2A Agent Gateway (`/api/agents`, `/a2a/{id}/rpc`).
//!
//! Registriert externe/interne A2A-Agents über ihre Agent-Card-URL (SSRF-sicher via
//! `net::public::fetch_limited`), speichert per-Key `agent_grants` und proxied JSON-RPC
//! inkl. `read_limited`-Schutz.

use axum::Json;
use axum::extract::{Path, Request, State};
use crate::state::AppState;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::{admit, authenticate_check, authenticate_use};
use crate::proxy::util::{Rq, read_limited};
use crate::{net, security};

use super::admin_auth::{AdminJson, is_admin_key};

const MAX_AGENT_CARD_BYTES: usize = 512 * 1024;
const MAX_AGENT_RESP_BYTES: usize = 8 * 1024 * 1024;

/// GET /api/agents — listet registrierte A2A-Agents.
pub async fn list_agents(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let is_admin = is_admin_key(&k, &user);
    let rows = if is_admin {
        db::q("SELECT id, slug, name, endpoint_url, enabled, created_at FROM a2a_agents ORDER BY slug", &[])
    } else {
        db::q(
            "SELECT a.id, a.slug, a.name, '' AS endpoint_url, a.enabled, a.created_at \
             FROM a2a_agents a JOIN a2a_grants g ON g.agent_id=a.id WHERE a.enabled=1 AND g.key_id=? ORDER BY a.slug",
            &[&k.i64("id")],
        )
    };
    let data: Vec<Value> = rows
        .into_iter()
        .filter(|r| is_admin || super::access_groups::allows_agent(k.i64("id"), user.i64("id"), r.str("slug")))
        .map(|r| {
            let mut obj = json!({
                "id": r.i64("id"),
                "slug": r.str("slug"),
                "name": r.str("name"),
                "enabled": r.i64("enabled") == 1,
            });
            if is_admin {
                obj["endpoint_url"] = json!(r.str("endpoint_url"));
            }
            obj
        })
        .collect();
    (StatusCode::OK, Json(json!({"data": data}))).into_response()
}

pub fn valid_slug(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// POST /api/agents — Admin registriert einen Agent (inkl. optionalem SSRF-sicheren Card-Fetch).
pub async fn register_agent(AdminJson(user, v): AdminJson) -> Response {
    let slug = v.get("slug").and_then(Value::as_str).unwrap_or("").trim();
    let endpoint_url = v.get("endpoint_url").and_then(Value::as_str).unwrap_or("").trim();
    if !valid_slug(slug) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiger slug"}}))).into_response();
    }
    let Ok(u) = url::Url::parse(endpoint_url) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige endpoint_url"}}))).into_response();
    };
    if net::public::check_url(&u).is_err() {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "endpoint_url durch SSRF-Schutz blockiert"}}))).into_response();
    }
    let mut card_json = "{}".to_string();
    if let Some(card_url) = v.get("agent_card_url").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        let Ok(cu) = url::Url::parse(card_url) else {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige agent_card_url"}}))).into_response();
        };
        if let Some((raw_card, _ct)) = net::public::fetch_limited(net::public::Source::Config, &cu, &[], MAX_AGENT_CARD_BYTES).await
            && serde_json::from_slice::<Value>(&raw_card).is_ok()
        {
            card_json = String::from_utf8_lossy(&raw_card).into_owned();
        } else {
            return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Agent-Card konnte nicht sicher geladen werden"}}))).into_response();
        }
    }
    let name = v.get("name").and_then(Value::as_str).unwrap_or(slug).chars().take(120).collect::<String>();
    if let Err(why) = parse_auth_header(v.get("auth_header").and_then(Value::as_str).unwrap_or("")) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": format!("auth_header: {why}")}}))).into_response();
    }
    let auth_enc = v
        .get("auth_header")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(security::encrypt)
        .unwrap_or_default();
    let id = match super::admin_ui::written(db::try_ex(
        "INSERT INTO a2a_agents(slug, name, endpoint_url, auth_header_enc, card_json, enabled, created_at) VALUES(?,?,?,?,?,1,?)",
        &[&slug, &name, &endpoint_url, &auth_enc, &card_json, &db::now()],
    ), "Agent-Slug existiert bereits") {
        Ok(id) => id,
        Err(r) => return r,
    };
    db::audit("a2a_agent_create", json!({"id": id, "slug": slug}), Some(user.i64("id")));
    (StatusCode::CREATED, Json(json!({"id": id, "slug": slug, "name": name}))).into_response()
}

/// Darf der Key diesen Agent aufrufen? Eine Prüfung für JSON-RPC und gRPC.
/// Admins mit regulärem Key brauchen keine Freigabe; alle anderen brauchen einen Grant **und** die Access Group.
pub fn may_invoke(key: &db::Row, user: &db::Row, agent: &db::Row) -> Result<(), &'static str> {
    if super::ephemeral::is_ephemeral_key_row(key) {
        return Err("Ephemeral Keys erben keine A2A-Agent-Freigaben");
    }
    if user.str("role") == "admin" {
        return Ok(());
    }
    let granted = db::q1("SELECT 1 FROM a2a_grants WHERE agent_id=? AND key_id=?", &[&agent.i64("id"), &key.i64("id")]).is_some();
    if granted && super::access_groups::allows_agent(key.i64("id"), user.i64("id"), agent.str("slug")) {
        Ok(())
    } else {
        Err("Key besitzt keine Freigabe für diesen Agent")
    }
}

/// Erfüllen die A2A-Agents die Datenresidenz- und ZDR-Pflichten des Requests? Unklare Pflichten sperren.
pub fn check_residency(key: &db::Row, user: &db::Row, wish: Option<&str>, host: &str) -> Result<(), &'static str> {
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
    super::residency::check(super::residency::Service::A2a, &duties).map_err(|(_, why)| why)
}

/// POST /a2a/{slug}/rpc — JSON-RPC-Proxy zu einem freigegebenen A2A-Agent.
pub async fn rpc_proxy(State(st): State<AppState>, Path(slug): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Some(agent) = db::q1("SELECT * FROM a2a_agents WHERE slug=? AND enabled=1", &[&slug]) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Agent nicht gefunden"}}))).into_response();
    };
    if let Err(why) = may_invoke(&key, &user, &agent) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": why}}))).into_response();
    }
    let raw_in = match axum::body::to_bytes(body, 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let parsed_in: Value = match serde_json::from_slice(&raw_in) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON-RPC"}}))).into_response(),
    };
    let host = crate::proxy::prepare::request_host_of(&parts.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
    if let Err(why) = check_residency(&key, &user, wish.as_deref(), &host) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": why}}))).into_response();
    }
    if let Err(e) = admit(&key, &user, "openai") {
        return e.into_response();
    }
    // Wrap in Objekt, damit walk::texts/walk_json_strings auch JSON-Arrays (z. B. JSON-RPC-Batches) vollständig scannt!
    let mut probe = json!({"input": {"_wrap": parsed_in}, "_lr_host": host});
    if let Some(w) = &wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "a2a").await;
    if let Some(ge) = ge {
        return (StatusCode::from_u16(ge.status as u16).unwrap_or(StatusCode::BAD_REQUEST), Json(json!({"error": {"message": ge.message}}))).into_response();
    }
    // JSON-Struktur erhalten (maskierte Felder wieder sauber als JSON serialisieren)!
    let fwd_body = checked.pointer("/input/_wrap").and_then(|v| serde_json::to_vec(v).ok()).unwrap_or_else(|| raw_in.to_vec());
    match call_agent(&agent, &user, &key, fwd_body).await {
        Ok(Reply { status, body }) => {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            match body {
                AgentBody::Json(v) => (code, Json(v)).into_response(),
                AgentBody::Events(t) => (code, [("content-type", "text/event-stream")], t).into_response(),
                AgentBody::Empty => code.into_response(),
            }
        }
        Err(e) => {
            let (code, msg) = e.http();
            (code, Json(json!({"error": {"message": msg}}))).into_response()
        }
    }
}

pub struct Reply {
    pub status: u16,
    pub body: AgentBody,
}

pub enum AgentBody {
    Json(Value),
    /// `message/stream`: gesammelte SSE-Antwort.
    Events(String),
    Empty,
}

pub enum CallErr {
    Url,
    Blocked,
    Auth(&'static str),
    Unreachable,
    TooLarge,
    /// Kein JSON (z. B. HTML-Fehlerseite eines Proxys), mit dem Status des Agents.
    NotJson(u16),
    /// Output-Guardrails haben die Antwort gesperrt.
    Guard(String),
}

impl CallErr {
    pub fn http(&self) -> (StatusCode, String) {
        match self {
            CallErr::Url => (StatusCode::BAD_GATEWAY, "Agent-URL ungültig".into()),
            CallErr::Blocked => (StatusCode::FORBIDDEN, "Agent-Ziel durch SSRF-Schutz blockiert".into()),
            CallErr::Auth(why) => (StatusCode::BAD_GATEWAY, format!("Auth-Header des Agents: {why}")),
            CallErr::Unreachable => (StatusCode::BAD_GATEWAY, "A2A-Upstream nicht erreichbar".into()),
            CallErr::TooLarge => (StatusCode::BAD_GATEWAY, "A2A-Antwort zu groß".into()),
            CallErr::NotJson(st) => (StatusCode::BAD_GATEWAY, format!("Agent hat kein JSON geliefert (Status {st})")),
            CallErr::Guard(why) => (StatusCode::FORBIDDEN, format!("Antwort durch Output-Guardrail blockiert: {why}")),
        }
    }
}

/// Auth-Header eines Agents: `Name: Wert`, oder nur `Bearer …`/`Basic …` für `Authorization`.
pub fn parse_auth_header(raw: &str) -> Result<Option<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let bare = ["bearer ", "basic "].iter().any(|p| raw.to_ascii_lowercase().starts_with(p));
    let (name, value) = if bare { ("authorization", raw) } else { raw.split_once(':').ok_or("erwartet „Name: Wert“")? };
    let name = reqwest::header::HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| "Name ungültig")?;
    let mut value = reqwest::header::HeaderValue::from_str(value.trim()).map_err(|_| "Wert enthält ungültige Zeichen")?;
    value.set_sensitive(true);
    Ok(Some((name, value)))
}

/// Ruft einen Agent auf, protokolliert Status und Dauer und prüft die Antwort – gemeinsam für JSON-RPC und gRPC.
pub async fn call_agent(agent: &db::Row, user: &db::Row, key: &db::Row, body: Vec<u8>) -> Result<Reply, CallErr> {
    let u = url::Url::parse(agent.str("endpoint_url")).map_err(|_| CallErr::Url)?;
    net::public::check_url(&u).map_err(|_| CallErr::Blocked)?;
    let mut rb = net::public::client().post(u).timeout(std::time::Duration::from_secs(30)).header("content-type", "application/json").body(body);
    if let Some((n, v)) = parse_auth_header(&security::decrypt(agent.opt_str("auth_header_enc"))).map_err(CallErr::Auth)? {
        rb = rb.header(n, v);
    }
    let t0 = std::time::Instant::now();
    let log = |status: u16| {
        db::ex(
            "INSERT INTO a2a_logs(ts, agent_id, user_id, key_id, status, ms) VALUES(?,?,?,?,?,?)",
            &[&db::now(), &agent.i64("id"), &user.i64("id"), &key.i64("id"), &(status as i64), &(t0.elapsed().as_millis() as i64)],
        );
    };
    let Ok(resp) = rb.send().await else {
        log(502);
        return Err(CallErr::Unreachable);
    };
    let status = resp.status().as_u16();
    let ctype = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let raw = read_limited(resp, MAX_AGENT_RESP_BYTES).await;
    log(status);
    let raw = raw.map_err(|_| CallErr::TooLarge)?;
    let terms = super::output_guard::terms(user, key);
    let body = if raw.iter().all(u8::is_ascii_whitespace) {
        AgentBody::Empty
    } else if ctype.starts_with("text/event-stream") {
        AgentBody::Events(guard_events(&String::from_utf8_lossy(&raw), &terms).map_err(CallErr::Guard)?)
    } else {
        let mut v: Value = serde_json::from_slice(&raw).map_err(|_| CallErr::NotJson(status))?;
        super::output_guard::check_json(&mut v, &terms).map_err(CallErr::Guard)?;
        AgentBody::Json(v)
    };
    Ok(Reply { status, body })
}

/// Output-Guardrails auf eine gesammelte SSE-Antwort. Geprüft wird über alle Events hinweg; Kommentare und unbekannte
/// Felder entfallen, `event`/`id`/`retry` nur in der üblichen Form. Unveränderte Daten bleiben Zeichen für Zeichen gleich.
pub fn guard_events(text: &str, terms: &crate::ext::gw_guard::Terms) -> Result<String, String> {
    use super::output_guard;
    if !output_guard::enabled() {
        return Ok(text.to_string());
    }
    // SSE erlaubt \r\n, \n und \r als Zeilenende
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n").replace('\r', "\n");
    let mut heads: Vec<String> = Vec::new();
    let mut raws: Vec<Option<String>> = Vec::new();
    for block in text.split("\n\n") {
        let (mut head, mut data) = (String::new(), None::<String>);
        for line in block.split('\n') {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            let plain = |max: usize| (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b));
            match field {
                "data" => match &mut data {
                    Some(d) => {
                        d.push('\n');
                        d.push_str(value);
                    }
                    None => data = Some(value.to_string()),
                },
                "event" | "id" if plain(128) && matches!(output_guard::check_text(value, None, terms, true, false), output_guard::OutAction::Allow(_)) => {
                    head.push_str(&format!("{field}: {value}\n"));
                }
                "retry" if value.len() <= 9 && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => head.push_str(&format!("retry: {value}\n")),
                _ => {}
            }
        }
        if !head.is_empty() || data.is_some() {
            heads.push(head);
            raws.push(data);
        }
    }
    // Daten ohne JSON (z. B. `[DONE]` oder reiner Text) als Text prüfen
    let parsed: Vec<(bool, Value)> = raws
        .iter()
        .map(|d| match d {
            Some(d) => serde_json::from_str(d).map_or_else(|_| (false, json!(d)), |v| (true, v)),
            None => (true, Value::Null),
        })
        .collect();
    let (is_json, before): (Vec<bool>, Vec<Value>) = parsed.into_iter().unzip();
    let mut docs = before.clone();
    output_guard::check_docs(&mut docs, terms)?;
    let mut out = String::with_capacity(text.len());
    for (i, head) in heads.iter().enumerate() {
        out.push_str(head);
        if let Some(raw) = &raws[i] {
            let new = match &docs[i] {
                v if *v == before[i] => raw.clone(),
                Value::String(s) if !is_json[i] => s.clone(),
                v => v.to_string(),
            };
            for l in new.split('\n') {
                out.push_str("data: ");
                out.push_str(l);
                out.push('\n');
            }
        }
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_headers() {
        assert!(parse_auth_header("  ").unwrap().is_none());
        let (n, v) = parse_auth_header("X-Api-Key: a:b").unwrap().unwrap();
        assert_eq!((n.as_str(), v.to_str().unwrap()), ("x-api-key", "a:b"));
        assert_eq!(parse_auth_header("Bearer abc").unwrap().unwrap().0.as_str(), "authorization");
        for bad in ["geheim", "Na me: x", "X-Key: a\nb"] {
            assert!(parse_auth_header(bad).is_err(), "{bad}");
        }
    }
}
