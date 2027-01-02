//! Port von admin.fetch_upstream_models + admin.reasoning_caps_from (app/admin.py).
//! GET <base>/models beim Provider – kostenlos, kein Modell-Call.

use std::time::Duration;

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::state::AppState;

/// Python-Truthiness für JSON-Werte (None/false/0/""/[]/{} sind falsch).
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python `a or b or c`: erster truthy Wert, sonst der letzte.
fn or_chain(vals: &[Value]) -> Value {
    vals.iter().find(|v| truthy(v)).cloned().unwrap_or_else(|| vals.last().cloned().unwrap_or(Value::Null))
}

/// Python `float(x or 0)` für Zahl- oder Zahlstring-Felder.
fn pyfloat(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Python `num(v)`: nur echte Zahlen → f64, sonst None.
fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    }
}

fn obj(v: Option<&Value>) -> Option<&serde_json::Map<String, Value>> {
    v.and_then(Value::as_object)
}

/// admin.reasoning_caps_from(m): Anthropic /v1/models → kompakte Thinking-Fähigkeiten (JSON-Text).
pub fn reasoning_caps_from(m: &Value) -> Option<String> {
    let c = obj(m.get("capabilities"));
    // Python: thinking muss ein nicht-leeres Objekt sein (`if not th`), sonst None
    obj(c.and_then(|c| c.get("thinking"))).filter(|o| !o.is_empty())?;
    let ty = c.and_then(|c| c.get("thinking")).and_then(|t| t.get("types")).cloned().unwrap_or(json!({}));
    let ok = |d: &Value, k: &str| obj(d.get(k)).is_some_and(|o| o.get("supported").is_some_and(truthy));
    let ef = c.and_then(|c| c.get("effort")).cloned().unwrap_or(json!({}));
    let efforts: Vec<String> = ["low", "medium", "high", "xhigh", "max"]
        .into_iter()
        .filter(|e| ef.get("supported").is_some_and(truthy) && ok(&ef, e))
        .map(|e| format!("\"{e}\""))
        .collect();
    let b = |x: bool| if x { "true" } else { "false" };
    Some(format!(
        "{{\"enabled\": {}, \"adaptive\": {}, \"disabled\": {}, {}\"efforts\": [{}]}}",
        b(ok(&ty, "enabled")),
        b(ok(&ty, "adaptive")),
        b(ok(&ty, "disabled")),
        // Nennt die API den Typ nicht, ergänzt ihn `an_caps` nach der Modellversion.
        if ty.get("between_tools").is_some() { format!("\"between_tools\": {}, ", b(ok(&ty, "between_tools"))) } else { String::new() },
        efforts.join(", ")
    ))
}

/// admin.fetch_upstream_models(p) → (Modelle, Fehlertext). Fehler → ([], Text), nie Panik.
pub async fn fetch_upstream_models(state: &AppState, p: &Row) -> (Vec<Value>, Option<String>) {
    let client = &state.0.client;
    let base = p.str("base_url").to_string();
    let ptype = p.str("type").to_string();
    if ptype == "bedrock" {
        let key = crate::security::decrypt(p.opt_str("api_key_enc"));
        return crate::bedrock::list_models(client, &key, &base).await;
    }
    if ptype == "vertex" {
        return (crate::vertex::list_models(&base), None); // Vertex hat keine Liste mit Preisen
    }
    if ptype == "azure" {
        let plain = crate::security::decrypt(p.opt_str("api_key_enc"));
        let region = crate::azure::deployments::provider_region(client, p, &plain).await.unwrap_or_default();
        return crate::azure::list_deployments(client, &plain, &region).await;
    }
    if ptype == "kiro" {
        let key = crate::security::decrypt(p.opt_str("api_key_enc"));
        let (items, ferr, good_base, arn) = crate::kiro::models::list_models(client, Some(&key), &base).await;
        if let Some(gb) = good_base.as_deref().filter(|g| !g.is_empty())
            && (gb != base || arn.as_deref() != p.opt_str("kiro_profile_arn"))
        {
            db::ex(
                "UPDATE providers SET base_url=?, kiro_profile_arn=? WHERE id=?",
                &[&gb, &arn, &p.i64("id")],
            );
        }
        return (items, ferr);
    }
    let mut url = base.trim_end_matches('/').to_string() + "/models";
    if ptype == "anthropic" {
        url.push_str("?limit=1000");
    }
    // provider_headers liefert Paare; in HeaderMap umwandeln (ungültige Namen/Werte überspringen).
    let mut hm = reqwest::header::HeaderMap::new();
    for (k, v) in crate::proxy::credentials::provider_headers(p, None).await {
        if let (Ok(n), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(&v),
        ) {
            hm.insert(n, val);
        }
    }
    let resp = client
        .get(&url)
        .headers(hm)
        .timeout(Duration::from_secs(30))
        .send()
        .await;
    let r = match resp {
        Ok(r) => r,
        Err(ex) => return (Vec::new(), Some(format!("HTTPError: {ex}"))),
    };
    let status = r.status().as_u16();
    let text = String::from_utf8_lossy(&crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await.unwrap_or_default()).into_owned();
    if status >= 400 {
        let head: String = text.chars().take(300).collect();
        return (Vec::new(), Some(format!("HTTP {status}: {head}")));
    }
    let d: Value = match serde_json::from_str(&text) {
        Ok(d) => d,
        Err(_) => return (Vec::new(), Some("Antwort ist kein JSON".to_string())),
    };
    // Python: data = d.get("data", d) if dict else d; Nicht-Listen ergeben keine Modelle.
    let data = match &d {
        Value::Object(o) => o.get("data").cloned().unwrap_or(d.clone()),
        other => other.clone(),
    };
    let list = match data {
        Value::Array(a) => a,
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for m in &list {
        let Some(mo) = m.as_object() else { continue };
        let idv = mo.get("id").cloned().unwrap_or(Value::Null);
        if !truthy(&idv) {
            continue;
        }
        let mut mid = match &idv {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if let Some(rest) = mid.strip_prefix("models/") {
            mid = rest.to_string();
        }
        let pr = mo.get("pricing").and_then(Value::as_object).cloned().unwrap_or_default();
        let md = obj(mo.get("metadata")).cloned().unwrap_or_default();
        let mp = md.get("pricing").and_then(Value::as_object).cloned().unwrap_or_default();
        let g = |k: &str| mo.get(k).cloned().unwrap_or(Value::Null);
        let gm = |k: &str| md.get(k).cloned().unwrap_or(Value::Null);
        let ctx = or_chain(&[g("context_length"), g("max_input_tokens"), gm("context_length")]);
        let mut caps = reasoning_caps_from(m);
        let pin = if pr.is_empty() { None } else { Some(pyfloat(pr.get("prompt")) * 1e6) };
        let pout = if pr.is_empty() { None } else { Some(pyfloat(pr.get("completion")) * 1e6) };
        let mut pcr: Option<f64> = None;
        let (mut pin, mut pout) = (pin, pout);
        if !mp.is_empty() {
            // DeepInfra-Stil: $/1M direkt, Listenpreis OHNE Aktionsrabatt
            pin = num(mp.get("input_tokens"));
            pout = num(mp.get("output_tokens"));
            pcr = num(mp.get("cache_read_tokens"));
        }
        let tags = md.get("tags").cloned().unwrap_or(Value::Null);
        let tag_list: Vec<String> = tags
            .as_array()
            .map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let mut kind: Value = Value::Null;
        if !tag_list.is_empty() {
            let has = |t: &str| tag_list.iter().any(|x| x == t);
            kind = Value::String(if has("chat") { "chat" } else if has("embed") { "embed" } else { "other" }.into());
            if has("chat") && caps.is_none() {
                caps = Some(format!(
                    "{{\"effort\": {}, \"reasoning\": {}}}",
                    has("reasoning_effort"),
                    has("reasoning")
                ));
            }
        }
        out.push(json!({
            "id": mid,
            "name": or_chain(&[g("display_name"), g("name")]),
            "ctx": ctx,
            "caps": caps,
            "pin": pin,
            "pout": pout,
            "pcr": pcr,
            "desc": or_chain(&[g("description"), gm("description")]),
            "tags": tags,
            "discount": num(md.get("discount")),
            "kind": kind,
        }));
    }
    (out, None)
}
