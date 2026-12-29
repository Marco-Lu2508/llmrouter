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
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::{Rq, read_limited};
use crate::{net, security};

const MAX_AGENT_CARD_BYTES: usize = 512 * 1024;
const MAX_AGENT_RESP_BYTES: usize = 8 * 1024 * 1024;

/// GET /api/agents — listet registrierte A2A-Agents.
pub async fn list_agents(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let is_admin = !super::ephemeral::is_ephemeral_key_row(&k) && user.str("role") == "admin";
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
pub async fn register_agent(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) || user.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Admin erforderlich (keine Ephemeral Keys)"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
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
        if let Some((raw_card, _ct)) = net::public::fetch_limited(&cu, &[], MAX_AGENT_CARD_BYTES).await
            && serde_json::from_slice::<Value>(&raw_card).is_ok()
        {
            card_json = String::from_utf8_lossy(&raw_card).into_owned();
        } else {
            return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Agent-Card konnte nicht sicher geladen werden"}}))).into_response();
        }
    }
    let name = v.get("name").and_then(Value::as_str).unwrap_or(slug).chars().take(120).collect::<String>();
    let auth_enc = v
        .get("auth_header")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(security::encrypt)
        .unwrap_or_default();
    let id = db::ex(
        "INSERT INTO a2a_agents(slug, name, endpoint_url, auth_header_enc, card_json, enabled, created_at) VALUES(?,?,?,?,?,1,?)",
        &[&slug, &name, &endpoint_url, &auth_enc, &card_json, &db::now()],
    );
    if id <= 0 {
        return (StatusCode::CONFLICT, Json(json!({"error": {"message": "Agent-Slug existiert bereits"}}))).into_response();
    }
    db::audit("a2a_agent_create", json!({"id": id, "slug": slug}), Some(user.i64("id")));
    (StatusCode::CREATED, Json(json!({"id": id, "slug": slug, "name": name}))).into_response()
}

/// POST /a2a/{slug}/rpc — JSON-RPC-Proxy zu einem freigegebenen A2A-Agent.
pub async fn rpc_proxy(State(st): State<AppState>, Path(slug): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Infer, true) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Some(agent) = db::q1("SELECT * FROM a2a_agents WHERE slug=? AND enabled=1", &[&slug]) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Agent nicht gefunden"}}))).into_response();
    };
    if super::ephemeral::is_ephemeral_key_row(&key) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys erben keine A2A-Agent-Freigaben"}}))).into_response();
    }
    if user.str("role") == "admin" {
        // Admin mit regulärem Key darf ohne Grant
    } else if db::q1("SELECT 1 FROM a2a_grants WHERE agent_id=? AND key_id=?", &[&agent.i64("id"), &key.i64("id")]).is_none()
        || !super::access_groups::allows_agent(key.i64("id"), user.i64("id"), &slug)
    {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Key besitzt keine Freigabe für diesen Agent"}}))).into_response();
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
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
    if duties.unknown || duties.conflict {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige Datenresidenz"}}))).into_response();
    }
    let agent_geo = db::get_setting("a2a_default_geo");
    let ag = if agent_geo.trim().is_empty() { "global" } else { agent_geo.trim() };
    let geo_ok = match duties.canon().as_str() {
        "local" => ag == "local",
        "eu" => matches!(ag, "eu" | "local"),
        "eu+local" => ag == "local",
        "" => true,
        other => ag == other,
    };
    if duties.is_restricted() && !geo_ok {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "A2A-Agent verletzt Datenresidenz-Pflicht"}}))).into_response();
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
    let Ok(u) = url::Url::parse(agent.str("endpoint_url")) else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Agent-URL ungültig"}}))).into_response();
    };
    if net::public::check_url(&u).is_err() {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Agent-Ziel durch SSRF-Schutz blockiert"}}))).into_response();
    }
    let client = crate::net::public::client();
    let mut rb = client.post(agent.str("endpoint_url")).timeout(std::time::Duration::from_secs(30)).header("content-type", "application/json").body(fwd_body);
    let auth = security::decrypt(agent.opt_str("auth_header_enc"));
    if let Some((hn, hv)) = auth.split_once(':') {
        rb = rb.header(hn.trim(), hv.trim());
    }
    let t0 = std::time::Instant::now();
    let Ok(resp) = rb.send().await else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "A2A-Upstream nicht erreichbar"}}))).into_response();
    };
    let code = resp.status().as_u16();
    let Ok(bytes) = read_limited(resp, MAX_AGENT_RESP_BYTES).await else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "A2A-Antwort zu groß"}}))).into_response();
    };
    let ms = t0.elapsed().as_millis() as i64;
    db::ex(
        "INSERT INTO a2a_logs(ts, agent_id, user_id, key_id, status, ms) VALUES(?,?,?,?,?,?)",
        &[&db::now(), &agent.i64("id"), &user.i64("id"), &key.i64("id"), &(code as i64), &ms],
    );
    (StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY), [("content-type", "application/json")], bytes).into_response()
}
