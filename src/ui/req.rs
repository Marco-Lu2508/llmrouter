//! Request-Sicht für UI-Code (ersetzt Starlette-`Request`): Methode, Pfad, Query, Header, Cookies, Peer.
use std::collections::HashMap;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{HeaderMap, Method, request::Parts};

#[derive(Debug, Clone)]
pub struct ReqInfo {
    pub method: Method,
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Roher Query-String (Starlette `str(request.query_params)`)
    pub raw_query: String,
    pub headers: HeaderMap,
    pub scheme: String,
    /// Host-Header (Starlette: `request.url.netloc`)
    pub netloc: String,
    pub peer: Option<SocketAddr>,
}

/// `application/x-www-form-urlencoded` bzw. Query-String → Paare (wie `parse_qsl`, Werte dekodiert).
pub fn parse_urlencoded(s: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(s).map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

impl ReqInfo {
    pub fn from_parts(p: &Parts) -> ReqInfo {
        let netloc = p
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .or_else(|| p.uri.authority().map(|a| a.to_string()))
            .unwrap_or_default();
        ReqInfo {
            method: p.method.clone(),
            path: p.uri.path().to_string(),
            query: parse_urlencoded(p.uri.query().unwrap_or("").as_bytes()),
            raw_query: p.uri.query().unwrap_or("").to_string(),
            headers: p.headers.clone(),
            scheme: p.uri.scheme_str().unwrap_or("http").to_string(),
            netloc,
            peer: p.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0),
        }
    }

    pub fn query_string(&self) -> &str {
        &self.raw_query
    }

    /// Header (Name klein) als &str; fehlend/ungültig → None.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Erster Query-Parameter (Starlette `query_params.get`).
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// Cookies aus allen `Cookie`-Headern.
    pub fn cookies(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for h in self.headers.get_all("cookie") {
            if let Ok(s) = h.to_str() {
                for part in s.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        out.entry(k.trim().to_string()).or_insert_with(|| v.trim().trim_matches('"').to_string());
                    }
                }
            }
        }
        out
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies().remove(name)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ReqInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(ReqInfo::from_parts(parts))
    }
}
