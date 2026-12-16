//! Ziel-Konfiguration aus den Settings `obs_*` (gecacht, 10 s). Secrets nur für eingeschaltete Ziele entschlüsseln.
//! Port von `cfg`, `_parse_headers`, `_invalidate` aus app/ext/observe.py.
use parking_lot::Mutex;
use serde_json::Value;
use std::time::Instant;

use crate::db::{self, RowExt};
use crate::security;

pub const CFG_TTL_SECS: f64 = 10.0;

#[derive(Clone, Debug, Default)]
pub struct Webhook {
    pub on: bool,
    pub url: String,
    pub secret: String,
}

#[derive(Clone, Debug, Default)]
pub struct Langfuse {
    pub on: bool,
    pub host: String,
    pub public_key: String,
    pub secret_key: String,
    /// true = Legacy-Ingestion-API, false = OTel-Endpoint (Python: mode "legacy" / "otel").
    pub legacy: bool,
    pub environment: String,
}

#[derive(Clone, Debug, Default)]
pub struct Otel {
    pub on: bool,
    pub endpoint: String,
    /// Header in Einfügereihenfolge (Python-dict).
    pub headers: Vec<(String, String)>,
    pub service: String,
}

#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub webhook: Webhook,
    pub langfuse: Langfuse,
    pub otel: Otel,
    /// Nutzer-E-Mail im Export (Schalter `obs_send_email`).
    pub email: bool,
}

static CACHE: Mutex<Option<(Instant, Cfg)>> = Mutex::new(None);

/// Aktuelle Konfiguration. `force` entschlüsselt alle Secrets (für Test-Ereignisse) und umgeht den Cache.
pub fn cfg(force: bool) -> Cfg {
    if !force {
        let g = CACHE.lock();
        if let Some((ts, c)) = g.as_ref()
            && ts.elapsed().as_secs_f64() < CFG_TTL_SECS
        {
            return c.clone();
        }
    }
    let c = load(force);
    if !force {
        *CACHE.lock() = Some((Instant::now(), c.clone()));
    }
    c
}

/// Cache verwerfen (nach Speichern im Admin).
pub fn invalidate() {
    *CACHE.lock() = None;
}

fn load(force: bool) -> Cfg {
    let st: std::collections::HashMap<String, String> = db::q("SELECT k, v FROM settings WHERE k LIKE 'obs\\_%' ESCAPE '\\'", &[])
        .into_iter()
        .map(|r| (r.str("k").to_string(), r.str("v").to_string()))
        .collect();
    let g = |k: &str| st.get(k).cloned().unwrap_or_default();
    let dec = |k: &str, want: bool| if want && !g(k).is_empty() { security::decrypt(Some(&g(k))) } else { String::new() };

    let wh_url = g("obs_webhook_url").trim().to_string();
    let lf_host = g("obs_langfuse_host").trim().trim_end_matches('/').to_string();
    let lf_pk = g("obs_langfuse_public_key").trim().to_string();
    let ot_ep = g("obs_otel_endpoint").trim().trim_end_matches('/').to_string();
    let wh_on = g("obs_webhook_on") == "1" && !wh_url.is_empty();
    // Python: `(on and host and pk) or force`
    let lf_want = (g("obs_langfuse_on") == "1" && !lf_host.is_empty() && !lf_pk.is_empty()) || force;
    let ot_on = g("obs_otel_on") == "1" && !ot_ep.is_empty();
    let lf_sk = dec("obs_langfuse_secret_enc", lf_want);
    let headers = parse_json_headers(&dec("obs_otel_headers_enc", ot_on || force));
    let wh_secret = dec("obs_webhook_secret_enc", wh_on || force);

    Cfg {
        webhook: Webhook { on: wh_on, url: wh_url, secret: wh_secret },
        langfuse: Langfuse {
            on: g("obs_langfuse_on") == "1" && !lf_host.is_empty() && !lf_pk.is_empty() && !lf_sk.is_empty(),
            host: lf_host,
            public_key: lf_pk,
            secret_key: lf_sk,
            legacy: g("obs_langfuse_mode") == "legacy",
            environment: g("obs_langfuse_env").trim().to_string(),
        },
        otel: Otel {
            on: ot_on,
            endpoint: ot_ep,
            headers,
            service: {
                let s = g("obs_otel_service").trim().to_string();
                if s.is_empty() { crate::brand::PRODUCT.into() } else { s }
            },
        },
        email: g("obs_send_email") == "1",
    }
}

/// Entschlüsseltes JSON-Objekt der OTel-Header → Paare; ungültiges JSON → keine Header (wie Python `ValueError`).
pub fn parse_json_headers(raw: &str) -> Vec<(String, String)> {
    let raw = if raw.is_empty() { "{}" } else { raw };
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => m
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
            .collect(),
        _ => Vec::new(),
    }
}

/// „Name: Wert“ je Zeile oder OTEL-Stil „k=v,k2=v2“ → Paare (Einfügereihenfolge, späterer Wert gewinnt).
pub fn parse_headers(text: &str) -> Vec<(String, String)> {
    let text = text.trim();
    let mut out: Vec<(String, String)> = Vec::new();
    if text.is_empty() {
        return out;
    }
    let mut lines: Vec<String> = text
        .replace('\r', "")
        .split('\n')
        .filter(|x| !x.trim().is_empty())
        .map(String::from)
        .collect();
    if lines.len() == 1 && !lines[0].contains(':') && lines[0].contains('=') {
        lines = lines[0].split(',').map(String::from).collect();
    }
    for ln in lines {
        // Python: sep = ":" wenn ":" vorkommt und (kein "=" oder ":" vor "="), sonst "="
        let sep = match (ln.find(':'), ln.find('=')) {
            (Some(c), Some(e)) if c < e => ':',
            (Some(_), None) => ':',
            _ => '=',
        };
        let (k, v) = match ln.split_once(sep) {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (ln.trim(), ""),
        };
        let valid = !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_') && !v.contains('\n');
        if valid {
            if let Some(slot) = out.iter_mut().find(|(kk, _)| kk == k) {
                slot.1 = v.to_string();
            } else {
                out.push((k.to_string(), v.to_string()));
            }
        }
    }
    out
}
