//! Port von app/presets.py: gespeicherte Modell-/Provider-/Parameter-Kombis, die man per `@preset/<slug>` nutzt,
//! plus Settings-Seite `/settings/presets`.
//!
//! Aufruf: `"model": "@preset/<slug>"`, `"model": "<modell>@preset/<slug>"` oder `"preset": "<slug>"`.
//! Regel: Was im Request steht, gewinnt; `provider` wird feldweise zusammengeführt; ein System-Prompt aus dem
//! Preset kommt VOR einen vorhandenen System-Prompt.

use std::sync::LazyLock;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use axum::routing::{get, post};
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::pyjson;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::session::{go, need_user};
use crate::ui::{self, ReqInfo};

/// Erlaubte Preset-Parameter (wie `PARAMS` in presets.py).
pub const PARAMS: &[&str] = &[
    "temperature", "top_p", "top_k", "max_tokens", "frequency_penalty", "presence_penalty", "repetition_penalty",
    "min_p", "seed", "stop", "reasoning", "reasoning_effort", "service_tier", "transforms", "response_format",
    "parallel_tool_calls", "verbosity", "plugins",
];

static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,62}$").expect("SLUG_RE ist ein konstantes Muster"));

/// Python-Wahrheitswert eines JSON-Werts (null/false/0/""/[]/{} → falsy).
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `str(v or "")` für einen optionalen JSON-Wert: falsy → "", Strings unverändert.
fn str_of(v: Option<&Value>) -> String {
    match v {
        Some(x) if truthy(x) => match x {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        },
        _ => String::new(),
    }
}

/// Preset-Zeile per Slug (Python `get`).
pub fn find(user_id: i64, slug: &str) -> Option<Row> {
    db::q1("SELECT * FROM presets WHERE user_id=? AND slug=?", &[&user_id, &slug])
}

/// `json.loads(row["config"] or "{}")` als Objekt; ungültiges JSON (oder kein Objekt) → leer.
fn cfg_of(r: &Row) -> Map<String, Value> {
    let raw = r.opt_str("config").filter(|s| !s.is_empty()).unwrap_or("{}");
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(o)) => o,
        _ => Map::new(),
    }
}

/// `'x/y@preset/abc'` → ("x/y", Some("abc")); `'@preset/abc'` → ("", Some("abc")); sonst (model, None).
pub fn split(model: &str) -> (String, Option<String>) {
    let Some(i) = model.find("@preset/") else {
        return (model.to_string(), None);
    };
    let base = &model[..i];
    let slug = &model[i + "@preset/".len()..];
    (base.to_string(), Some(slug.trim().to_lowercase()))
}

/// System-Prompt aus dem Preset VOR einen vorhandenen System-Prompt setzen (`_system_first`).
fn system_first(body: &mut Map<String, Value>, text: &str, in_fmt: &str, endpoint: &str) {
    if text.is_empty() {
        return;
    }
    if endpoint == "responses" {
        let ins = body.get("instructions").cloned().unwrap_or(Value::Null);
        let tail = if truthy(&ins) { format!("\n\n{}", str_of(Some(&ins))) } else { String::new() };
        body.insert("instructions".into(), Value::String(format!("{text}{tail}")));
    } else if in_fmt == "anthropic" {
        match body.get("system").cloned() {
            Some(Value::Array(mut s)) => {
                let mut v = vec![json!({"type": "text", "text": text})];
                v.append(&mut s);
                body.insert("system".into(), Value::Array(v));
            }
            other => {
                let s = other.unwrap_or(Value::Null);
                let tail = if truthy(&s) { format!("\n\n{}", str_of(Some(&s))) } else { String::new() };
                body.insert("system".into(), Value::String(format!("{text}{tail}")));
            }
        }
    } else {
        let mut msgs = vec![json!({"role": "system", "content": text})];
        if let Some(Value::Array(m)) = body.get("messages") {
            msgs.extend(m.iter().cloned());
        }
        body.insert("messages".into(), Value::Array(msgs));
    }
}

/// Preset auf den Request anwenden → (neuer Body, Fehlermeldung|None). Ohne Preset unverändert.
pub fn apply(body: Value, user: Option<&Row>, in_fmt: &str, endpoint: &str) -> (Value, Option<String>) {
    let (base, slug) = split(&str_of(body.get("model")));
    let mut slug = slug.unwrap_or_default();
    if slug.is_empty()
        && let Some(p) = body.get("preset").and_then(Value::as_str)
        && !p.trim().is_empty()
    {
        let low = p.trim().to_lowercase();
        slug = low.strip_prefix("@preset/").unwrap_or(&low).to_string();
    }
    if slug.is_empty() {
        return (body, None);
    }
    let Some(user) = user else {
        return (body, Some("Presets brauchen einen API-Key".into()));
    };
    let Some(row) = find(user.i64("id"), &slug) else {
        return (body, Some(format!("Preset '{slug}' gibt es nicht (anlegen unter /settings/presets)")));
    };
    let cfg = cfg_of(&row);
    let mut b = match body.as_object() {
        Some(o) => o.clone(),
        None => return (body, None),
    };
    b.remove("preset");
    let model = if base.is_empty() { str_of(cfg.get("model")) } else { base };
    if model.is_empty() {
        return (
            body,
            Some(format!("Preset '{slug}' hat kein Modell – gib eins an: \"<modell>@preset/{slug}\"")),
        );
    }
    b.insert("model".into(), Value::String(model));
    if let Some(m) = cfg.get("models").filter(|v| truthy(v))
        && !b.get("models").is_some_and(truthy)
    {
        b.insert("models".into(), m.clone());
    }
    if let Some(cp) = cfg.get("provider").and_then(Value::as_object) {
        // feldweise: Request-Felder überschreiben Preset-Felder, neue Felder hängen hinten an
        let mut merged = cp.clone();
        if let Some(rp) = b.get("provider").and_then(Value::as_object) {
            for (k, v) in rp {
                merged.insert(k.clone(), v.clone());
            }
        }
        b.insert("provider".into(), Value::Object(merged));
    }
    if let Some(ps) = cfg.get("params").and_then(Value::as_object) {
        for (k, v) in ps {
            if PARAMS.contains(&k.as_str()) && b.get(k).is_none_or(Value::is_null) {
                b.insert(k.clone(), v.clone());
            }
        }
    }
    let sys = str_of(cfg.get("system")).trim().to_string();
    system_first(&mut b, &sys, in_fmt, endpoint);
    db::ex(
        "UPDATE presets SET uses=COALESCE(uses,0)+1, last_used_at=? WHERE id=?",
        &[&db::now(), &row.i64("id")],
    );
    b.insert("_lr_preset".into(), Value::String(slug));
    (Value::Object(b), None)
}

// ---------- UI ----------

/// `f.get(k)`: letzter Wert gewinnt (wie Starlette `FormData.get`).
fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// `str(f.get(k) or "")`.
fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// Kommagetrennte bzw. zeilenweise Liste (`_csv`).
fn csv(v: &str) -> Vec<String> {
    v.replace('\n', ",").split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// Zahl aus Formularfeld (Komma als Dezimaltrenner); leer/ungültig → None (`_num`).
fn num(v: &str) -> Option<f64> {
    let t = v.trim();
    if t.is_empty() {
        return None;
    }
    t.replace(',', ".").parse::<f64>().ok()
}

/// Formular → Preset-Config (`_cfg_from_form`). Fehler → deutsche Meldung.
fn cfg_from_form(f: &[(String, String)]) -> Result<Map<String, Value>, String> {
    let mut prov = Map::new();
    if let Some(s) = fget(f, "sort").filter(|s| matches!(*s, "price" | "throughput" | "latency")) {
        prov.insert("sort".into(), json!(s));
    }
    for k in ["order", "only", "ignore"] {
        let l = csv(&fstr(f, k));
        if !l.is_empty() {
            prov.insert(k.into(), json!(l));
        }
    }
    if fget(f, "allow_fallbacks") == Some("0") {
        prov.insert("allow_fallbacks".into(), json!(false));
    }
    if fget(f, "data_collection") == Some("deny") {
        prov.insert("data_collection".into(), json!("deny"));
    }
    if fget(f, "zdr") == Some("1") {
        prov.insert("zdr".into(), json!(true));
    }
    if fget(f, "require_parameters") == Some("1") {
        prov.insert("require_parameters".into(), json!(true));
    }
    let mut mp = Map::new();
    for k in ["prompt", "completion"] {
        if let Some(v) = num(&fstr(f, &format!("max_{k}"))) {
            mp.insert(k.into(), json!(v));
        }
    }
    if !mp.is_empty() {
        prov.insert("max_price".into(), Value::Object(mp));
    }
    let raw = fstr(f, "params");
    let raw = raw.trim();
    let params: Map<String, Value> = if raw.is_empty() {
        Map::new()
    } else {
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(o)) => o,
            _ => return Err("Parameter müssen ein JSON-Objekt sein, z. B. {\"temperature\": 0.2}".into()),
        }
    };
    let bad: Vec<&str> = params.keys().map(String::as_str).filter(|k| !PARAMS.contains(k)).collect();
    if !bad.is_empty() {
        return Err(format!("Unbekannte Parameter: {} (erlaubt: {})", bad.join(", "), PARAMS.join(", ")));
    }
    let mut cfg = Map::new();
    cfg.insert("model".into(), json!(fstr(f, "model").trim()));
    cfg.insert("models".into(), json!(csv(&fstr(f, "models"))));
    cfg.insert("provider".into(), Value::Object(prov));
    cfg.insert("params".into(), Value::Object(params));
    cfg.insert("system".into(), json!(fstr(f, "system")));
    Ok(cfg.into_iter().filter(|(_, v)| truthy(v)).collect())
}

/// GET /settings/presets
async fn page(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows = Vec::new();
    for r in db::q("SELECT * FROM presets WHERE user_id=? ORDER BY slug", &[&u.i64("id")]) {
        let cfg = cfg_of(&r);
        let params = cfg.get("params").cloned().unwrap_or(Value::Null);
        let json_s = if truthy(&params) { pyjson::dumps_opts(&params, false, false) } else { String::new() };
        rows.push(json!({"r": r, "cfg": cfg, "json": json_s}));
    }
    let cur = match req.query_param("edit") {
        Some(e) => rows.iter().find(|x| x["r"]["slug"].as_str() == Some(e)).cloned().unwrap_or(Value::Null),
        None => Value::Null,
    };
    let models: Vec<Value> = db::q("SELECT slug FROM models WHERE enabled=1 ORDER BY slug", &[])
        .iter()
        .map(|m| json!(m.str("slug")))
        .collect();
    let mut ctx = Row::new();
    ctx.insert("rows".into(), Value::Array(rows));
    ctx.insert("cur".into(), cur);
    ctx.insert("models".into(), Value::Array(models));
    ui::render(&req, "settings/presets.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/presets – anlegen oder aktualisieren.
async fn save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let slug = fstr(&f, "slug").trim().to_lowercase();
    if !SLUG_RE.is_match(&slug) {
        return go("/settings/presets", None, Some("Name: nur a–z, 0–9, Punkt, Minus, Unterstrich (max. 63)"));
    }
    let cfg = match cfg_from_form(&f) {
        Ok(c) => c,
        Err(why) => return go(&format!("/settings/presets?edit={slug}"), None, Some(&why)),
    };
    if let Some(m) = cfg.get("model").and_then(Value::as_str).filter(|m| !m.is_empty())
        && crate::core::models::resolve_model(m).is_none()
    {
        return go(&format!("/settings/presets?edit={slug}"), None, Some(&format!("Unbekanntes Modell '{m}'")));
    }
    let now = db::now();
    let uid = u.i64("id");
    let name_in = fstr(&f, "name");
    let name_src = if name_in.is_empty() { slug.clone() } else { name_in };
    let name: String = name_src.chars().take(80).collect();
    let config = pyjson::dumps_opts(&Value::Object(cfg), false, false);
    if let Some(old) = find(uid, &slug) {
        db::ex("UPDATE presets SET name=?, config=?, updated_at=? WHERE id=?", &[&name, &config, &now, &old.i64("id")]);
    } else {
        let n = db::q1("SELECT COUNT(*) n FROM presets WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
        if n >= 200 {
            return go("/settings/presets", None, Some("Maximal 200 Presets"));
        }
        db::ex(
            "INSERT INTO presets(user_id, slug, name, config, created_at, updated_at) VALUES(?,?,?,?,?,?)",
            &[&uid, &slug, &name, &config, &now, &now],
        );
    }
    go("/settings/presets", Some(&format!("Preset @preset/{slug} gespeichert")), None)
}

/// POST /settings/presets/{slug}/delete
async fn delete(req: ReqInfo, Path(slug): Path<String>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    db::ex("DELETE FROM presets WHERE user_id=? AND slug=?", &[&u.i64("id"), &slug]);
    go("/settings/presets", Some("Preset gelöscht"), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/presets", get(page).post(save))
        .route("/settings/presets/{slug}/delete", post(delete))
}
