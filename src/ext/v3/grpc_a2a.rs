//! Echtes gRPC-Framing (`POST /a2a.v1.AgentService/{method}`) für das A2A-Gateway.
//!
//! Implementiert das standardkonforme Length-Prefixed-gRPC-Wire-Format:
//! `[compressed: u8][length: u32 BE][payload: length bytes]`.
//! Fail-Closed: `compressed == 1` wird abgelehnt (Zip-Bomb-Schutz), Max-Frame 4 MB.

use axum::extract::{Path, Request};
use axum::http::{HeaderMap, HeaderValue, Version, header};
use axum::response::Response;
use http_body::Frame;
use http_body_util::StreamBody;
use serde_json::{Value, json};

use crate::proxy::handle::{admit, authenticate_check};
use crate::proxy::util::Rq;

use super::a2a::{AgentBody, CallErr, call_agent};

const MAX_GRPC_FRAME: usize = 4 * 1024 * 1024;
/// Echo reflektiert höchstens so viele Bytes zurück (statt bis zum vollen 4-MB-Frame).
const MAX_ECHO_BYTES: usize = 64 * 1024;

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

/// Antwort mit Status im HTTP/2-Trailer, wie gRPC ihn verlangt. HTTP/1.1 kennt hier keine Trailer – dort steht er im Header.
fn grpc_response(version: Version, grpc_status: &str, payload: &[u8]) -> Response {
    let mut status = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(grpc_status) {
        status.insert("grpc-status", v);
    }
    if grpc_status != "0"
        && let Some(m) = serde_json::from_slice::<Value>(payload).ok().and_then(|v| v["error"].as_str().map(str::to_string))
        && let Ok(v) = HeaderValue::from_str(&percent_encoding::utf8_percent_encode(&m, GRPC_MESSAGE).to_string())
    {
        status.insert("grpc-message", v);
    }
    let data = encode_frame(payload);
    let mut r = if version == Version::HTTP_2 {
        let frames = [Ok::<_, std::convert::Infallible>(Frame::data(bytes::Bytes::from(data))), Ok(Frame::trailers(status))];
        Response::new(axum::body::Body::new(StreamBody::new(futures::stream::iter(frames))))
    } else {
        let mut r = Response::new(axum::body::Body::from(data));
        r.headers_mut().extend(status);
        r
    };
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    r
}

/// Zeichen, die `grpc-message` nicht roh enthalten darf.
const GRPC_MESSAGE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS.add(b'%');

/// POST /a2a.v1.AgentService/{method}
pub async fn handle_grpc(axum::extract::State(app_st): axum::extract::State<crate::AppState>, Path(method): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let grpc_response = |status: &str, payload: &[u8]| grpc_response(parts.version, status, payload);
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, "openai") {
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
    // Reine Health-/Reflection-Checks sind die einzige Ausnahme vom Limit-Zähler.
    let is_pure_check = payload.iter().all(|b| b.is_ascii_whitespace()) && matches!(method.as_str(), "Ping" | "HealthCheck" | "Reflection");
    if !is_pure_check
        && admit(&key, &user, "openai").is_err()
    {
        return grpc_response("8", b"{\"error\":\"rate_limited\"}");
    }
    let reply = match method.as_str() {
        "Ping" => json!({"ok": true, "user_id": user.get("id").cloned().unwrap_or(Value::Null), "protocol": "a2a.v1"}),
        "Echo" => {
            if payload.len() > MAX_ECHO_BYTES {
                return grpc_response("8", b"{\"error\":\"resource_exhausted\"}");
            }
            json!({"bytes": payload.len(), "text": String::from_utf8_lossy(payload)})
        }
        "Invoke" => {
            let Ok(v) = serde_json::from_slice::<Value>(payload) else {
                return grpc_response("3", b"{\"error\":\"invalid_json\"}");
            };
            let slug = v.get("agent").and_then(Value::as_str).unwrap_or("");
            let Some(agent) = crate::db::q1("SELECT * FROM a2a_agents WHERE slug=? AND enabled=1", &[&slug]) else {
                return grpc_response("5", b"{\"error\":\"agent_not_found\"}");
            };
            if super::a2a::may_invoke(&key, &user, &agent).is_err() {
                return grpc_response("7", b"{\"error\":\"permission_denied\"}");
            }
            let host = crate::proxy::prepare::request_host_of(&parts.headers);
            let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
            if super::a2a::check_residency(&key, &user, wish.as_deref(), &host).is_err() {
                return grpc_response("7", b"{\"error\":\"data_residency_violation\"}");
            }
            // Medien-/Budget-/CEL-Regeln wie beim JSON-RPC-Pfad – Name `a2a/<slug>` (admit lief oben schon).
            if super::enforce_media_policies(&user, &key, &parts.headers, &v, &format!("a2a/{slug}"), 0.0).is_err() {
                return grpc_response("7", b"{\"error\":\"policy_denied\"}");
            }
            // Wrap in Objekt, damit walk::texts/walk_json_strings auch JSON-Arrays vollständig scannt!
            let body_raw = v.get("payload").cloned().unwrap_or_else(|| json!({}));
            let mut probe = json!({"input": {"_wrap": body_raw}, "_lr_host": host});
            if let Some(w) = &wish {
                probe["_lr_geo_wish"] = json!(w);
            }
            let (checked, ge) = crate::proxy::hooks::check_input(&app_st, &user, &key, probe, "openai", "a2a").await;
            if let Some(ge) = ge {
                return grpc_response("3", serde_json::json!({"error": ge.message}).to_string().as_bytes());
            }
            let body_out = checked.pointer("/input/_wrap").cloned().unwrap_or_else(|| json!({}));
            let reply = match call_agent(&agent, &user, &key, serde_json::to_vec(&body_out).unwrap_or_default()).await {
                Ok(r) => r,
                Err(e) => {
                    let (code, error) = match e {
                        CallErr::Url => ("13", "invalid_agent_url"),
                        CallErr::Auth(_) => ("13", "invalid_agent_auth"),
                        CallErr::NotJson(_) => ("13", "agent_response_not_json"),
                        CallErr::Blocked => ("7", "ssrf_blocked"),
                        CallErr::Guard(_) => ("7", "output_blocked"),
                        CallErr::Unreachable => ("14", "agent_unreachable"),
                        CallErr::TooLarge => ("8", "agent_response_too_large"),
                    };
                    return grpc_response(code, json!({"error": error, "message": e.http().1}).to_string().as_bytes());
                }
            };
            super::a2a::record_a2a_usage(&user, &key, slug, reply.status);
            let result = match reply.body {
                AgentBody::Json(v) => v,
                AgentBody::Events(t) => json!({"raw": t}),
                AgentBody::Empty => Value::Null,
            };
            json!({"status": reply.status, "result": result})
        }
        _ => return grpc_response("12", b"{\"error\":\"unimplemented\"}"),
    };
    grpc_response("0", serde_json::to_vec(&reply).unwrap_or_default().as_slice())
}
