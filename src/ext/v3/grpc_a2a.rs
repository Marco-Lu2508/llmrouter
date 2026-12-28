//! Echtes gRPC-Framing (`POST /a2a.v1.AgentService/{method}`) für das A2A-Gateway.
//!
//! Implementiert das standardkonforme Length-Prefixed-gRPC-Wire-Format:
//! `[compressed: u8][length: u32 BE][payload: length bytes]`.
//! Fail-Closed: `compressed == 1` wird abgelehnt (Zip-Bomb-Schutz), Max-Frame 4 MB.

use axum::extract::{Path, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

const MAX_GRPC_FRAME: usize = 4 * 1024 * 1024;

/// Dekodiert einen einzelnen unkomprimierten gRPC-Length-Prefixed-Frame.
pub fn decode_frame(bytes: &[u8]) -> Result<&[u8], &'static str> {
    if bytes.len() < 5 {
        return Err("gRPC-Frame zu kurz (< 5 Bytes)");
    }
    let compressed = bytes[0];
    if compressed != 0 {
        return Err("Komprimierte gRPC-Frames sind deaktiviert");
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if len > MAX_GRPC_FRAME {
        return Err("gRPC-Frame überschreitet Limit (4 MB)");
    }
    if bytes.len() != 5 + len {
        return Err("gRPC-Frame-Länge inkonsistent");
    }
    Ok(&bytes[5..])
}

/// Kodiert ein Payload als unkomprimierten gRPC-Frame.
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn grpc_response(grpc_status: &str, payload: &[u8]) -> Response {
    let mut r = Response::new(axum::body::Body::from(encode_frame(payload)));
    *r.status_mut() = StatusCode::OK;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    if let Ok(hv) = HeaderValue::from_str(grpc_status) {
        r.headers_mut().insert("grpc-status", hv);
    }
    r
}

/// POST /a2a.v1.AgentService/{method}
pub async fn handle_grpc(axum::extract::State(app_st): axum::extract::State<crate::AppState>, Path(method): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Infer, true) {
        Ok(a) => a,
        Err(_) => return grpc_response("16", b"{\"error\":\"unauthenticated\"}"),
    };
    let raw = match axum::body::to_bytes(body, MAX_GRPC_FRAME + 5).await {
        Ok(b) => b,
        Err(_) => return grpc_response("8", b"{\"error\":\"resource_exhausted\"}"),
    };
    let payload = match decode_frame(&raw) {
        Ok(p) => p,
        Err(_) => return grpc_response("3", b"{\"error\":\"invalid_argument\"}"),
    };
    let reply = match method.as_str() {
        "Ping" => json!({"ok": true, "user_id": user.get("id").cloned().unwrap_or(Value::Null), "protocol": "a2a.v1"}),
        "Echo" => json!({"bytes": payload.len(), "text": String::from_utf8_lossy(payload)}),
        "Invoke" => {
            let Ok(v) = serde_json::from_slice::<Value>(payload) else {
                return grpc_response("3", b"{\"error\":\"invalid_json\"}");
            };
            let slug = v.get("agent").and_then(Value::as_str).unwrap_or("");
            let Some(agent) = crate::db::q1("SELECT * FROM a2a_agents WHERE slug=? AND enabled=1", &[&slug]) else {
                return grpc_response("5", b"{\"error\":\"agent_not_found\"}");
            };
            if super::ephemeral::is_ephemeral_key_row(&_k) {
                return grpc_response("7", b"{\"error\":\"ephemeral_keys_cannot_invoke_a2a\"}");
            }
            let is_admin = crate::db::RowExt::str(&user, "role") == "admin";
            let kid = crate::db::RowExt::i64(&_k, "id");
            if !is_admin && crate::db::q1("SELECT 1 FROM a2a_grants WHERE agent_id=? AND key_id=?", &[&crate::db::RowExt::i64(&agent, "id"), &kid]).is_none() {
                return grpc_response("7", b"{\"error\":\"permission_denied\"}");
            }
            // Datenresidenz prüfen (fail-closed bei local/eu)
            let host = crate::proxy::prepare::request_host_of(&parts.headers);
            let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
            let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&_k), wish.as_deref(), &host);
            let agent_geo = crate::db::get_setting("a2a_default_geo");
            let ag = if agent_geo.trim().is_empty() { "global" } else { agent_geo.trim() };
            let geo_ok = match duties.canon().as_str() {
                "local" | "eu+local" => ag == "local",
                "eu" => matches!(ag, "eu" | "local"),
                "" => true,
                other => ag == other,
            };
            if duties.unknown || duties.conflict || (duties.is_restricted() && !geo_ok) {
                return grpc_response("7", b"{\"error\":\"data_residency_violation\"}");
            }
            // Wrap in Objekt, damit walk::texts/walk_json_strings auch JSON-Arrays vollständig scannt!
            let body_raw = v.get("payload").cloned().unwrap_or_else(|| json!({}));
            let mut probe = json!({"input": {"_wrap": body_raw}, "_lr_host": host});
            if let Some(w) = &wish {
                probe["_lr_geo_wish"] = json!(w);
            }
            let (checked, ge) = crate::proxy::hooks::check_input(&app_st, &user, &_k, probe, "openai", "a2a").await;
            if let Some(ge) = ge {
                return grpc_response("3", serde_json::json!({"error": ge.message}).to_string().as_bytes());
            }
            let body_out = checked.pointer("/input/_wrap").cloned().unwrap_or_else(|| json!({}));
            let Ok(u) = url::Url::parse(crate::db::RowExt::str(&agent, "endpoint_url")) else {
                return grpc_response("13", b"{\"error\":\"invalid_agent_url\"}");
            };
            if crate::net::public::check_url(&u).is_err() {
                return grpc_response("7", b"{\"error\":\"ssrf_blocked\"}");
            }
            let mut rb = crate::net::public::client().post(u).timeout(std::time::Duration::from_secs(30)).json(&body_out);
            let auth_hdr = crate::security::decrypt(crate::db::RowExt::opt_str(&agent, "auth_header_enc"));
            if let Some((hn, hv)) = auth_hdr.split_once(':') {
                rb = rb.header(hn.trim(), hv.trim());
            }
            let Ok(resp) = rb.send().await else {
                return grpc_response("14", b"{\"error\":\"agent_unreachable\"}");
            };
            let st = resp.status().as_u16();
            let Ok(rb) = crate::proxy::util::read_limited(resp, MAX_GRPC_FRAME).await else {
                return grpc_response("8", b"{\"error\":\"agent_response_too_large\"}");
            };
            crate::db::ex(
                "INSERT INTO a2a_logs(ts, agent_id, user_id, key_id, status, ms) VALUES(?,?,?,?,?,0)",
                &[&crate::db::now(), &crate::db::RowExt::i64(&agent, "id"), &crate::db::RowExt::i64(&user, "id"), &kid, &(st as i64)],
            );
            let parsed: Value = serde_json::from_slice(&rb).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&rb)}));
            json!({"status": st, "result": parsed})
        }
        _ => return grpc_response("12", b"{\"error\":\"unimplemented\"}"),
    };
    grpc_response("0", serde_json::to_vec(&reply).unwrap_or_default().as_slice())
}
