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
pub async fn handle_grpc(Path(method): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Read, true) {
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
        _ => return grpc_response("12", b"{\"error\":\"unimplemented\"}"),
    };
    grpc_response("0", serde_json::to_vec(&reply).unwrap_or_default().as_slice())
}
