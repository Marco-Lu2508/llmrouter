//! Modellliste (kostenlos, kein Modell-Call): Port von `list_models` und `_profile_arn` aus app/kiro.py.
use std::time::Duration;

use serde_json::{Value, json};

use super::{ORIGIN, REGIONS, headers, norm};

/// (items, error, funktionierende_base_url, profile_arn)
pub type ListResult = (Vec<Value>, Option<String>, Option<String>, Option<String>);

/// Fehler je Region (Python: `_Http` bzw. generische Exception).
enum Fail {
    Http { status: u16, text: String },
    Net(String),
}

/// Python-Wahrheitswert eines JSON-Werts.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `str(x)` für JSON-Werte (Strings unverändert, sonst Repräsentation).
pub(crate) fn str_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `https://q.<region>.amazonaws.com` → `<region>` (wie Python `split("//")[1].split(".")[1]`).
fn region_of_base(b: &str) -> String {
    b.split("//").nth(1).and_then(|h| h.split('.').nth(1)).unwrap_or("").to_string()
}

/// Ähnliche Fehlernamen wie Python-Exception-Typen (ConnectError/ReadTimeout …).
fn net_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

/// URL-Umschreiber (Tests leiten die festen AWS-Hosts auf einen Fake-Upstream um; Produktion: Identität).
pub type UrlMap<'a> = &'a (dyn Fn(&str) -> String + Send + Sync);

fn same(u: &str) -> String {
    u.to_string()
}

/// Eine Seite `ListAvailableModels` holen und als JSON liefern.
async fn fetch_page(client: &reqwest::Client, key: Option<&str>, b: &str, tok: Option<&str>, map: UrlMap<'_>) -> Result<Value, Fail> {
    // Query manuell kodieren (reqwest-Feature `query` ist nicht aktiviert)
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let mut url = format!("{b}/ListAvailableModels?origin={}&maxResults=50", enc(ORIGIN));
    if let Some(t) = tok {
        url.push_str(&format!("&nextToken={}", enc(t)));
    }
    let mut rb = client.get(map(&url)).timeout(Duration::from_secs(20));
    for (k, v) in headers(key, None, "application/json") {
        rb = rb.header(k, v);
    }
    let r = rb.send().await.map_err(|e| Fail::Net(net_name(&e).to_string()))?;
    let status = r.status().as_u16();
    let text = String::from_utf8_lossy(&crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.map_err(Fail::Net)?).into_owned();
    if status >= 400 {
        return Err(Fail::Http { status, text: text.chars().take(200).collect() });
    }
    serde_json::from_str(&text).map_err(|_| Fail::Net("JSONDecodeError".to_string()))
}

/// Ein Modell-Objekt aus `ListAvailableModels` → Modell-Item (wie Python `list_models`).
fn to_item(m: &Value) -> Option<Value> {
    let obj = m.as_object()?;
    let mid = obj
        .get("modelId")
        .filter(|v| truthy(v))
        .or_else(|| obj.get("id").filter(|v| truthy(v)))?;
    let lim = obj.get("tokenLimits").filter(|v| v.is_object());
    let lim_get = |k: &str| lim.and_then(|l| l.get(k)).cloned().unwrap_or(Value::Null);
    let name = obj.get("modelName").filter(|v| truthy(v)).cloned().unwrap_or(Value::Null);
    let types: Vec<String> = obj
        .get("supportedInputTypes")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|t| str_of(t).to_uppercase()).collect())
        .unwrap_or_default();
    Some(json!({
        "id": str_of(mid),
        "name": name,
        "ctx": lim_get("maxInputTokens"),
        "max_out": lim_get("maxOutputTokens"),
        "caps": null,
        "pin": null,
        "pout": null,
        "pcr": null,
        "desc": obj.get("description").cloned().unwrap_or(Value::Null),
        "tags": null,
        "discount": null,
        "kind": "chat",
        "images": types.iter().any(|t| t == "IMAGE"),
        "rate": obj.get("rateMultiplier").cloned().unwrap_or(Value::Null),
    }))
}

/// Modelle + Region + Profile-ARN. Probiert die eingetragene Region zuerst, dann die andere.
pub async fn list_models(client: &reqwest::Client, key: Option<&str>, base_url: &str) -> ListResult {
    list_models_via(client, key, base_url, &same).await
}

/// Wie `list_models`, aber mit URL-Umschreiber (Fake-Upstream in Tests).
pub async fn list_models_via(client: &reqwest::Client, key: Option<&str>, base_url: &str, map: UrlMap<'_>) -> ListResult {
    let base = norm(base_url).to_string();
    let mut cands = vec![base.clone()];
    for r in REGIONS {
        let c = format!("https://q.{r}.amazonaws.com");
        if c != base {
            cands.push(c);
        }
    }
    let mut errors: Vec<String> = Vec::new();
    'cands: for b in cands {
        let mut items: Vec<Value> = Vec::new();
        let mut tok: Option<String> = None;
        for _ in 0..20 {
            let d = match fetch_page(client, key, &b, tok.as_deref(), map).await {
                Ok(d) => d,
                Err(Fail::Http { status, text }) => {
                    errors.push(format!("{}: HTTP {status} {text}", region_of_base(&b)));
                    continue 'cands;
                }
                Err(Fail::Net(name)) => {
                    errors.push(format!("{b}: {name}"));
                    continue 'cands;
                }
            };
            let list = d
                .get("models")
                .filter(|v| truthy(v))
                .or_else(|| d.get("availableModels"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            items.extend(list.iter().filter_map(to_item));
            tok = d.get("nextToken").filter(|v| truthy(v)).map(str_of);
            if tok.is_none() {
                break;
            }
        }
        // Duplikate nach id entfernen, Reihenfolge behalten
        let mut seen = std::collections::HashSet::new();
        let out: Vec<Value> = items
            .into_iter()
            .filter(|it| seen.insert(it["id"].as_str().unwrap_or_default().to_string()))
            .collect();
        let arn = profile_arn_via(client, key, &b, map).await;
        return (out, None, Some(b), arn);
    }
    (
        Vec::new(),
        Some(format!(
            "Kiro lehnt den Key ab bzw. ist nicht erreichbar – {}",
            errors.join("; ")
        )),
        None,
        None,
    )
}

/// Optional (AWS verweigert das meist für API-Keys) – kostenlos. Fehler → None.
pub async fn profile_arn(client: &reqwest::Client, key: Option<&str>, base: &str) -> Option<String> {
    profile_arn_via(client, key, base, &same).await
}

/// Wie `profile_arn`, mit URL-Umschreiber.
pub async fn profile_arn_via(client: &reqwest::Client, key: Option<&str>, base: &str, map: UrlMap<'_>) -> Option<String> {
    let body = crate::pyjson::dumps(&json!({"maxResults": 10}));
    let mut rb = client.post(map(base)).body(body).timeout(Duration::from_secs(15));
    for (k, v) in headers(
        key,
        Some("AmazonCodeWhispererService.ListAvailableProfiles"),
        "application/json",
    ) {
        rb = rb.header(k, v);
    }
    let r = rb.send().await.ok()?;
    if r.status().as_u16() >= 400 {
        return None;
    }
    let region = region_of_base(base);
    let d: Value = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok())?;
    let ps: Vec<&Value> = d
        .get("profiles")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter(|p| p.is_object()).collect())
        .unwrap_or_default();
    let best = ps
        .iter()
        .find(|p| arn_of(p).contains(&format!(":{region}:")))
        .or(ps.first());
    let arn = arn_of(best?);
    if arn.is_empty() { None } else { Some(arn) }
}

/// `str(p.get("arn") or p.get("profileArn") or "")`.
fn arn_of(p: &Value) -> String {
    p.get("arn")
        .filter(|v| truthy(v))
        .or_else(|| p.get("profileArn").filter(|v| truthy(v)))
        .map(str_of)
        .unwrap_or_default()
}
