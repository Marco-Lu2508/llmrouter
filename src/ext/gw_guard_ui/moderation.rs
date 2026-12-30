//! POST /v1/moderations (und /api/v1/moderations) – Port von gw_guard_ui.moderations.
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::response::Response;
use serde_json::{Map, Value, json};

use crate::core;
use crate::db::{Row, RowExt};
use crate::ext::gw_guard::check::{DEFAULT_MOD_MODEL, MOD_MODELS, moderation_provider_geo_wish};
use crate::ext::v3;
use crate::proxy::handle::{admit, authenticate_check};
use crate::proxy::util::{pystr, redact, truthy};
use crate::proxy::{self, Rq};
use crate::state::AppState;

/// Eingabe gültig: String, nicht-leere Liste von Strings oder Teilen mit type text|image_url.
fn valid_input(inp: &Value) -> bool {
    match inp {
        Value::String(_) => true,
        Value::Array(a) if !a.is_empty() => a.iter().all(|x| {
            x.is_string() || (x.is_object() && matches!(x.get("type").and_then(Value::as_str), Some("text" | "image_url")))
        }),
        _ => false,
    }
}

fn err(status: u16, msg: &str) -> Response {
    proxy::err("openai", status, msg, None).into_response()
}

/// Netzfehlerklasse wie der Python-Name der Ausnahme.
fn net_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

fn log_row(user_id: i64, key_id: i64, model: &str, provider: &str) -> Row {
    let mut m = Map::new();
    m.insert("user_id".into(), json!(user_id));
    m.insert("key_id".into(), json!(key_id));
    m.insert("model".into(), json!(format!("openai/{model}")));
    m.insert("provider".into(), json!(provider));
    m.insert("upstream_model".into(), json!(model));
    m.insert("api_format".into(), json!("moderation"));
    m.insert("prompt_tokens".into(), json!(0));
    m.insert("completion_tokens".into(), json!(0));
    m.insert("cost".into(), json!(0));
    m.insert("stream".into(), json!(0));
    m
}

/// POST /v1/moderations. Erst alles prüfen, dann zählt der Request (`admit`): Abgelehntes kostet kein Kontingent.
pub async fn moderations(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(body, proxy::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err(413, &format!("Request zu groß (max. {} MB)", proxy::MAX_BODY / 1_000_000)),
    };
    let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
        return err(400, "Body ist kein gültiges JSON");
    };
    let Some(inp) = body.as_object().and_then(|o| o.get("input")) else {
        return err(400, "Feld 'input' fehlt");
    };
    if !valid_input(inp) {
        return err(
            400,
            "Feld 'input' muss ein String, eine Liste von Strings oder eine Liste von Teilen ({type: text|image_url}) sein",
        );
    }
    let raw_model = body.get("model").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_else(|| DEFAULT_MOD_MODEL.into());
    let mut model = raw_model.trim().to_string();
    if let Some(rest) = model.strip_prefix("openai/") {
        model = rest.to_string();
    }
    if !MOD_MODELS.iter().any(|p| model.starts_with(p)) {
        return err(
            400,
            &format!("Unbekanntes Moderationsmodell '{model}' – erlaubt: omni-moderation-latest, omni-moderation-*, text-moderation-*"),
        );
    }
    // Rechte und Regeln unter dem Namen, der auch in den Logs steht
    let slug = format!("openai/{model}");
    if !v3::access_groups::key_allows_model(&key, &slug) {
        return err(403, &format!("Die Access Group erlaubt {slug} nicht"));
    }
    if let Err((status, why)) = v3::enforce_media_policies(&user, &key, &parts.headers, &body, &slug, 0.0) {
        return err(status, &crate::brand::msg(&why));
    }
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let Some(p) = moderation_provider_geo_wish(Some(&user), Some(&key), &host, wish.as_deref(), false) else {
        return err(
            503,
            "Moderation nicht verfügbar: Es ist kein passender aktivierter OpenAI-Provider (api.openai.com) eingerichtet. Bitte den Admin fragen.",
        );
    };
    // R4-8: Moderation zählt gegen Key-Limit/RPM wie Inferenz (der Aufrufer trägt das Limit)
    if let Err(e) = admit(&key, &user, "openai") {
        return e.into_response();
    }
    let provider = p.str("name").to_string();
    let mut log = log_row(user.i64("id"), key.i64("id"), &model, &provider);
    let t0 = Instant::now();
    let elapsed = |t: Instant| t.elapsed().as_millis() as i64;

    let url = format!("{}/moderations", p.str("base_url").trim_end_matches('/'));
    let mut up = st.client.post(url).timeout(Duration::from_secs(60)).json(&json!({"model": model, "input": inp}));
    for (k, v) in crate::proxy::credentials::fixed_provider_headers(&p).await {
        up = up.header(k, v);
    }
    let r = match up.send().await {
        Ok(r) => r,
        Err(ex) => {
            log.insert("status".into(), json!(599));
            log.insert("latency_ms".into(), json!(elapsed(t0)));
            log.insert("error".into(), json!(format!("Netzfehler {}", net_name(&ex))));
            core::record_usage(log);
            return err(502, "Moderation: Anbieter nicht erreichbar");
        }
    };
    let status = r.status().as_u16();
    let ms = elapsed(t0);
    let bytes = match proxy::util::read_limited(r, 4 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err(502, "Moderation: Antwort zu groß oder fehlerhaft"),
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let data: Option<Value> = serde_json::from_str::<Value>(&text).ok().filter(Value::is_object);

    if proxy::PROVIDER_ACCOUNT.contains(&status) {
        log.insert("status".into(), json!(status));
        log.insert("latency_ms".into(), json!(ms));
        log.insert("error".into(), json!("Provider-Konto/Key abgelehnt"));
        core::record_usage(log);
        return err(502, "Moderation: Anbieter hat den Request abgelehnt (Admin informiert)");
    }
    if status != 200 || data.is_none() {
        let msg = data
            .as_ref()
            .and_then(|d| d.get("error"))
            .and_then(Value::as_object)
            .and_then(|e| e.get("message"))
            .map(pystr)
            .unwrap_or_default();
        let detail: String = if msg.is_empty() { text.chars().take(300).collect() } else { msg.clone() };
        log.insert("status".into(), json!(status));
        log.insert("latency_ms".into(), json!(ms));
        log.insert("error".into(), json!(redact(&detail).chars().take(400).collect::<String>()));
        core::record_usage(log);
        let code = if (400..600).contains(&status) { status } else { 502 };
        let suffix = if msg.is_empty() { String::new() } else { format!(": {}", redact(&msg).chars().take(300).collect::<String>()) };
        return err(code, &format!("Moderation fehlgeschlagen{suffix}"));
    }
    let data = data.unwrap_or(Value::Null);
    let gen_id: String = data.get("id").map(pystr).unwrap_or_default().chars().take(100).collect();
    log.insert("gen_id".into(), if gen_id.is_empty() { Value::Null } else { json!(gen_id) });
    log.insert("status".into(), json!(200));
    log.insert("latency_ms".into(), json!(ms));
    core::record_usage(log);
    proxy::util::json_response(200, &data, &[])
}
