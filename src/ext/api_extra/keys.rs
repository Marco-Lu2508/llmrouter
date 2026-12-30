//! Keys-API (Provisioning) per Management-Key: /api/v1/keys (auch /v1/keys) – Liste, Anlegen, Lesen, Ändern, Löschen.
//! Management-Keys können keine weiteren Management-Keys anlegen; nie wird der Roh-Key nach dem Anlegen erneut ausgegeben.
use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};

use super::{MAX_KEYS, PAGE};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::proxy::util::raw_key;
use crate::proxy::{Rq, err};
use crate::security::{hash_key, new_api_key};
use crate::state::AppState;

/// Ausgabe-Zeit wie Python `_iso` (UTC, Millisekunden, „Z“); None bei 0/fehlend.
pub fn iso(ts: f64) -> Option<String> {
    if ts == 0.0 {
        return None;
    }
    let dt = chrono::DateTime::from_timestamp(ts.floor() as i64, ((ts.fract()) * 1e9) as u32)?;
    Some(format!("{}Z", dt.format("%Y-%m-%dT%H:%M:%S%.3f")))
}

/// Einstellungen in Keys-API-Form (OpenRouter-Stil); Roh-Key wird nie ausgegeben.
pub fn key_json(k: &Row) -> Value {
    let lim = k.opt_f64("limit_cost");
    let ku = core::key_usage(k);
    let reset = k.opt_str("limit_reset").filter(|s| !s.is_empty()).unwrap_or("never");
    let remaining = lim.map(|l| (l - ku.f64("cost")).max(0.0));
    let usage_for = |period: &str| -> f64 {
        let since = core::key_period_start(period, None);
        db::q1(
            "SELECT COALESCE(SUM(cost),0) c FROM usage WHERE key_id=? AND ts>=? AND (status<400 OR completion_tokens>0)",
            &[&k.i64("id"), &since],
        )
        .map(|r| r.f64("c"))
        .unwrap_or(0.0)
    };
    let usage_all = db::q1(
        "SELECT COALESCE(SUM(cost),0) c FROM usage WHERE key_id=? AND ts>=0 AND (status<400 OR completion_tokens>0)",
        &[&k.i64("id")],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    json!({
        "hash": k.str("key_hash"),
        "name": k.str("name"),
        "label": k.str("prefix"),
        "disabled": !k.bool("active"),
        "limit": lim,
        "limit_remaining": remaining,
        "limit_reset": if reset == "never" { Value::Null } else { json!(reset) },
        "include_byok_in_limit": false,
        "endpoints": core::endpoints::key_slugs(k.opt_str("endpoints")),
        "usage": usage_all,
        "usage_daily": usage_for("daily"),
        "usage_weekly": usage_for("weekly"),
        "usage_monthly": usage_for("monthly"),
        "created_at": iso(k.f64("created_at")),
        "updated_at": iso(k.f64("updated_at")),
        "expires_at": iso(k.f64("expires_at")),
    })
}

/// Fehlerantwort im OpenAI-Format mit optionalem Typ (wie Python `_err(..., typ)`).
pub fn err_typed(status: u16, msg: &str, typ: Option<&str>) -> Response {
    err("openai", status, msg, typ).into_response()
}

/// Management-Key prüfen → (key, user) oder Fehler-Response (401 ungültig/abgelaufen, 403 kein Management-Key).
/// M4: Org-/Team-Sperren und Stale-Login gelten auch hier (`org::key_check` + Team-Check) – ein gesperrter
/// Nutzer darf per Management-Key keine Keys verwalten/anlegen. `gate(Use::Infer)` verbietet Mgmt-Keys
/// selbst, darum die Einzelprüfungen direkt (wie in `gate` für Infer/Files/Pass/Playground).
pub fn mgmt_auth(rq: &Rq) -> Result<(Row, Row), Response> {
    let Some((key, user)) = core::key::lookup_key(&raw_key(rq)) else {
        return Err(err_typed(401, "Ungültiger API-Key", Some("invalid_api_key")));
    };
    if key.opt_f64("expires_at").is_some_and(|e| db::now() >= e) {
        return Err(err_typed(401, "API-Key abgelaufen", Some("key_expired")));
    }
    if key.bool("admin_disabled") || key.bool("org_disabled") || key.bool("team_disabled") {
        return Err(err_typed(403, "API-Key ist gesperrt", Some("key_disabled")));
    }
    if !key.bool("is_mgmt") {
        return Err(err_typed(
            403,
            "Für die Keys-API brauchst du einen Management-Key (Einstellungen → API-Keys → „Management-Key“ anhaken).",
            Some("forbidden"),
        ));
    }
    if let Some(ip) = crate::ext::security_ext::current_ip() {
        let raw = key.opt_str("ip_allowlist").unwrap_or("");
        if !raw.trim().is_empty() && !crate::ext::security_ext::ip::allowed(&ip, raw) {
            return Err(err_typed(403, "IP-Adresse nicht in der Allowlist dieses API-Keys", Some("ip_not_allowed")));
        }
    }
    // M4: Team- und Org-Sperren (inkl. Stale-Login) wie auf dem Inferenz-Weg.
    let (ok, st, why) = crate::ext::teams::check(&key, &user);
    if !ok {
        return Err(err_typed(st, &crate::brand::msg(&why), Some("limit_exceeded")));
    }
    let (ok, st, why) = crate::ext::org::key_check(&key, &user);
    if !ok {
        let kind = match st {
            401 => "sso_login_required",
            402 => "budget_exceeded",
            _ => "key_disabled",
        };
        return Err(err_typed(st, &why, Some(kind)));
    }
    core::key::touch_key(key.i64("id"));
    Ok((key, user))
}

/// Eigene Key-Zeile des Nutzers per Hash (keine Management-Keys, nicht der interne Playground-Key).
pub fn own_key(user: &Row, h: &str) -> Option<Row> {
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return None;
    }
    db::q1(
        "SELECT * FROM api_keys WHERE key_hash=? AND user_id=? AND COALESCE(is_mgmt,0)=0 AND name!='Playground'",
        &[&h, &user.i64("id")],
    )
}

/// JSON-Body als Objekt (400 bei kaputtem JSON oder Nicht-Objekt).
pub async fn json_body(body: axum::body::Body) -> Result<Map<String, Value>, Response> {
    let bytes = axum::body::to_bytes(body, 1_000_000)
        .await
        .map_err(|_| err_typed(400, "Body ist kein gültiges JSON", None))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Err(_) => Err(err_typed(400, "Body ist kein gültiges JSON", None)),
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(err_typed(400, "Body muss ein JSON-Objekt sein", None)),
    }
}

/// Limit (USD): None/"" = kein Limit; sonst Zahl > 0 und < 1e9.
pub fn parse_limit(v: Option<&Value>) -> Result<Option<f64>, &'static str> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::Bool(_)) => Err("limit muss eine Zahl (USD) sein"),
        Some(Value::Number(n)) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if (f > 0.0) && (f < 1e9) { Ok(Some(f)) } else { Err("limit muss > 0 sein (oder null für kein Limit)") }
        }
        Some(Value::String(s)) => match s.trim().parse::<f64>() {
            Ok(f) if f > 0.0 && f < 1e9 => Ok(Some(f)),
            Ok(_) => Err("limit muss > 0 sein (oder null für kein Limit)"),
            Err(_) => Err("limit muss eine Zahl (USD) sein"),
        },
        Some(_) => Err("limit muss eine Zahl (USD) sein"),
    }
}

/// limit_reset: null | daily | weekly | monthly (sonst Fehler); „never“ wird als null akzeptiert wie in Python RESET_IN.
pub fn parse_reset(v: Option<&Value>) -> Result<Option<&'static str>, &'static str> {
    const MSG: &str = "limit_reset muss daily, weekly, monthly oder null sein";
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => match s.as_str() {
            "daily" => Ok(Some("daily")),
            "weekly" => Ok(Some("weekly")),
            "monthly" => Ok(Some("monthly")),
            _ => Err(MSG),
        },
        Some(_) => Err(MSG),
    }
}

/// expires_at: ISO-8601 (mit oder ohne Zone, „Z“ erlaubt) in der Zukunft → Unix-Zeit; leer/null → None.
pub fn parse_exp(v: Option<&Value>) -> Result<Option<f64>, &'static str> {
    const MSG: &str = "expires_at muss ein ISO-8601-Zeitpunkt sein (z. B. 2027-01-31T23:59:59Z)";
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => return Ok(None),
        Some(Value::String(s)) => s.trim().replace('Z', "+00:00"),
        Some(_) => return Err(MSG),
    };
    let ts = if let Ok(d) = chrono::DateTime::parse_from_rfc3339(&s) {
        d.timestamp() as f64
    } else if let Ok(n) = chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S") {
        n.and_utc().timestamp() as f64
    } else {
        return Err(MSG);
    };
    if ts <= db::now() {
        return Err("expires_at liegt in der Vergangenheit");
    }
    Ok(Some(ts))
}

async fn keys_list(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_, user) = match mgmt_auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let q = |n: &str| rq.qp(n).unwrap_or("").to_string();
    let offset = q("offset").trim().parse::<i64>().unwrap_or(0).max(0);
    let incl = matches!(q("include_disabled").to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    let sql = format!(
        "SELECT * FROM api_keys WHERE user_id=? AND COALESCE(is_mgmt,0)=0 AND name!='Playground'{} ORDER BY id DESC LIMIT ? OFFSET ?",
        if incl { "" } else { " AND active=1" }
    );
    let rows = db::q(&sql, &[&user.i64("id"), &PAGE, &offset]);
    axum::Json(json!({"data": rows.iter().map(key_json).collect::<Vec<_>>()})).into_response()
}

pub fn router() -> Router<AppState> {
    use super::keys_write as w;
    Router::new()
        .route("/api/v1/keys", get(keys_list).post(w::keys_create))
        .route("/v1/keys", get(keys_list).post(w::keys_create))
        .route("/api/v1/keys/{h}", get(w::keys_get).patch(w::keys_patch).delete(w::keys_delete))
        .route("/v1/keys/{h}", get(w::keys_get).patch(w::keys_patch).delete(w::keys_delete))
        .route("/api/v1/credits", get(w::credits))
        .route("/v1/credits", get(w::credits))
}

/// Hilfs-Import für die Schreib-Routen (in `keys_write.rs`): gleiche Konstanten/Helfer.
pub fn new_key_raw() -> (String, String) {
    let raw = new_api_key();
    let h = hash_key(&raw);
    (raw, h)
}

pub fn no_store(resp: Response) -> Response {
    let mut resp = resp;
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub const MAX_KEYS_PER_USER: i64 = MAX_KEYS;
pub fn status_created() -> StatusCode {
    StatusCode::CREATED
}
