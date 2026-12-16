//! Admin-Seiten der Realtime-Modelle: /admin/realtime, /save, /{rid}/delete.
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

use super::price::{MINUTE_FIELDS, PRICE_FIELDS, REQUIRED, kind_of_prices, parse_prices};
use crate::db::{self, Row, RowExt};
use crate::pyjson::dumps;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

const TPL: &str = "ext/gateway_extra/admin_realtime.html";

static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$").unwrap_or_else(|_| Regex::new("a^").expect("regex")));
static UPM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$").unwrap_or_else(|_| Regex::new("a^").expect("regex")));

pub fn price_label(k: &str) -> &'static str {
    match k {
        "text_in" => "Text Input",
        "text_cached_in" => "Text Input (Cache)",
        "text_out" => "Text Output",
        "audio_in" => "Audio Input",
        "audio_cached_in" => "Audio Input (Cache)",
        "audio_out" => "Audio Output",
        "per_minute" => "Preis je Minute ($)",
        "per_active_minute" => "Aktiv je Minute ($, GPT-Live)",
        "per_standby_minute" => "Standby je Minute ($, GPT-Live)",
        _ => "Bild Input",
    }
}

pub fn minute_label(k: &str) -> &'static str {
    match k {
        "per_minute" => "je Minute",
        "per_active_minute" => "aktiv je Minute",
        _ => "Standby je Minute",
    }
}

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// GET /admin/realtime
pub async fn admin_realtime(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows: Vec<Value> = Vec::new();
    for r in db::q(
        "SELECT rm.*, p.name pname, p.label plabel, p.owner_user_id powner FROM realtime_models rm \
         LEFT JOIN providers p ON p.id=rm.provider_id ORDER BY rm.slug",
        &[],
    ) {
        let raw = r.opt_str("prices").unwrap_or("");
        let mut d: Row = r.clone();
        let p = serde_json::from_str::<Value>(if raw.is_empty() { "{}" } else { raw }).unwrap_or_else(|_| json!({}));
        d.insert("p".into(), p);
        d.insert("ok".into(), json!(parse_prices(&Value::from(raw)).is_some()));
        let kind = kind_of_prices(&Value::from(raw)).unwrap_or("");
        d.insert("kind".into(), json!(kind));
        let since = db::now() - 30.0 * 86400.0;
        let slug = r.str("slug").to_string();
        let n = db::q1(
            "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c FROM usage WHERE api_format='realtime' AND model=? AND ts>?",
            &[&slug, &since],
        )
        .map(Value::Object)
        .unwrap_or(Value::Null);
        d.insert("n".into(), n);
        rows.push(Value::Object(d));
    }
    let provs = db::q(
        "SELECT id, name, label, base_url, owner_user_id FROM providers WHERE type='openai' AND via_id IS NULL ORDER BY name",
        &[],
    );
    let plabel: Map<String, Value> = PRICE_FIELDS
        .iter()
        .copied()
        .chain(MINUTE_FIELDS.iter().copied())
        .map(|k| (k.to_string(), json!(price_label(k))))
        .collect();
    let mlabel: Map<String, Value> = MINUTE_FIELDS.iter().map(|k| (k.to_string(), json!(minute_label(k)))).collect();
    let mut c = Row::new();
    c.insert("rows".into(), Value::Array(rows));
    c.insert("provs".into(), Value::Array(provs.into_iter().map(Value::Object).collect()));
    c.insert("fields".into(), json!(PRICE_FIELDS));
    c.insert("mfields".into(), json!(MINUTE_FIELDS));
    c.insert("plabel".into(), Value::Object(plabel));
    c.insert("mlabel".into(), Value::Object(mlabel));
    c.insert("required".into(), json!(REQUIRED));
    ui::render(&req, TPL, Some(&u), Some(&s), 200, c)
}

fn bad(msg: &str) -> Response {
    ui::go("/admin/realtime", None, Some(msg))
}

/// POST /admin/realtime/save
pub async fn admin_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rid = fstr(&f, "id").trim().to_string();
    let slug = fstr(&f, "slug").trim().to_string();
    let upm = fstr(&f, "upstream_model").trim().to_string();
    if !SLUG_RE.is_match(&slug) {
        return bad("Slug im Format autor/modell, z. B. openai/gpt-realtime");
    }
    if !UPM_RE.is_match(&upm) {
        return bad("Upstream-Modell ungültig");
    }
    let pid = fstr(&f, "provider_id");
    let pid_n: Option<i64> = if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) { pid.parse().ok() } else { None };
    let Some(pid_n) = pid_n.filter(|p| db::q1("SELECT 1 FROM providers WHERE id=? AND type='openai'", &[p]).is_some()) else {
        return bad("Bitte einen OpenAI-Provider wählen");
    };
    let mut prices = Map::new();
    let all_fields: Vec<&str> = PRICE_FIELDS.iter().copied().chain(MINUTE_FIELDS).collect();
    for &k in &all_fields {
        let v = fstr(&f, k).trim().replace(',', ".");
        if v.is_empty() {
            continue;
        }
        let Ok(x) = v.parse::<f64>() else { return bad(&format!("{}: keine Zahl", price_label(k))) };
        if !x.is_finite() || x < 0.0 || x > 100000.0 {
            return bad(&format!("{}: ungültig", price_label(k)));
        }
        prices.insert(k.to_string(), json!(x));
    }
    let prices = Value::Object(prices);
    if parse_prices(&prices).is_none() {
        return bad("Pflichtpreise fehlen: Token-Tarif (Text/Audio In und Out > 0) oder Minute-Tarif (je Minute bzw. aktiv + Standby, z. B. GPT-Live 0.05/0.02, Translate 0.034, Transcribe 0.017)");
    }
    let fee_raw = fstr(&f, "fee_pct");
    let fee = (if fee_raw.is_empty() { "5.5".to_string() } else { fee_raw }).replace(',', ".").parse::<f64>().unwrap_or(5.5);
    if !fee.is_finite() || !(0.0..=100.0).contains(&fee) {
        return bad("Aufschlag 0–100 %");
    }
    if let Some(dup) = db::q1("SELECT id FROM realtime_models WHERE slug=?", &[&slug])
        && dup.i64("id").to_string() != rid {
            return bad(&format!("„{slug}“ gibt es schon"));
        }
    let pj = dumps(&prices);
    let en = fget(&f, "enabled").is_some_and(|v| !v.is_empty()) as i64;
    let rid_n: Option<i64> = if !rid.is_empty() && rid.chars().all(|c| c.is_ascii_digit()) { rid.parse().ok() } else { None };
    match rid_n {
        Some(id) => {
            db::ex(
                "UPDATE realtime_models SET slug=?, provider_id=?, upstream_model=?, prices=?, fee_pct=?, enabled=? WHERE id=?",
                &[&slug, &pid_n, &upm, &pj, &fee, &en, &id],
            );
        }
        None => {
            db::ex(
                "INSERT INTO realtime_models(slug, provider_id, upstream_model, prices, fee_pct, enabled, created_at) VALUES(?,?,?,?,?,?,?)",
                &[&slug, &pid_n, &upm, &pj, &fee, &en, &db::now()],
            );
        }
    }
    db::audit("realtime_model_save", json!({"slug": slug}), Some(u.i64("id")));
    ui::go("/admin/realtime", Some(&format!("Realtime-Modell „{slug}“ gespeichert")), None)
}

/// POST /admin/realtime/{rid}/delete
pub async fn admin_delete(req: ReqInfo, Path(rid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(r) = db::q1("SELECT slug FROM realtime_models WHERE id=?", &[&rid]) {
        db::ex("DELETE FROM realtime_models WHERE id=?", &[&rid]);
        db::audit("realtime_model_delete", json!({"slug": r.str("slug")}), Some(u.i64("id")));
    }
    ui::go("/admin/realtime", Some("Realtime-Modell gelöscht"), None)
}
