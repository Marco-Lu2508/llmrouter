//! /static (eingebettetes app/static, ETag) und /static/logos/orx (Verzeichnis zur Laufzeit von Platte).
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::assets::Static;

fn etag_of(hash: &[u8; 32]) -> String {
    format!("\"{}\"", hex::encode(&hash[..16]))
}

/// GET /static/{pfad}: eingebettete Datei mit ETag (304 bei If-None-Match), Cache-Control setzt die Middleware.
pub async fn serve(Path(path): Path<String>, headers: HeaderMap) -> Response {
    let Some(f) = Static::get(&path) else { return StatusCode::NOT_FOUND.into_response() };
    let etag = etag_of(&f.metadata.sha256_hash());
    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    let mut h = HeaderMap::new();
    if let Ok(v) = etag.parse() {
        h.insert(header::ETAG, v);
    }
    let inm = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).unwrap_or("");
    if inm.split(',').any(|t| t.trim() == etag || t.trim() == "*") {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    if let Ok(v) = mime.essence_str().parse() {
        h.insert(header::CONTENT_TYPE, v);
    }
    let body: Vec<u8> = f.data.into_owned();
    (StatusCode::OK, h, body).into_response()
}

pub fn router<S: Clone + Send + Sync + 'static>() -> axum::Router<S> {
    axum::Router::new().route("/static/{*path}", get(serve))
}
