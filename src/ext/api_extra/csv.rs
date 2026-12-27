//! CSV-Export: GET /settings/activity.csv (eigene Aktivität) und GET /admin/logs.csv (Admin, alle Nutzer).
//! UTF-8 mit BOM, Komma, CRLF, gestreamt in Blöcken à 2000 Zeilen, max. 200 000 Zeilen, Formel-Injection entschärft.
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::TimeZone;
use chrono_tz::Europe::Berlin;
use serde_json::Value;

use super::CSV_MAX;
use crate::db::{self, Row, RowExt};
use crate::proxy::Rq;
use crate::state::AppState;
use crate::ui::{ReqInfo, need_user};

pub const CSV_COLS: &[&str] = &[
    "zeit", "modell", "provider", "app", "status", "prompt_tokens", "cached_tokens", "cache_write_tokens",
    "completion_tokens", "reasoning_tokens", "kosten_usd", "tps", "ttft_ms", "latenz_ms", "route_why", "route_note",
    "gen_id",
];
/// Spalten, deren Inhalt von außen kommt (Formel-Injection verhindern).
const TEXT_COLS: &[&str] = &["modell", "provider", "app", "route_why", "route_note", "gen_id", "nutzer"];

/// Excel/LibreOffice-Formeln unterbinden: Werte mit =, +, -, @, Tab, CR oder | (auch nach Leerraum)
/// bekommen ein führendes Hochkomma.
fn safe_text(v: &str) -> String {
    if v.trim_start_matches([' ', '\u{a0}'])
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'))
    {
        format!("'{v}")
    } else {
        v.to_string()
    }
}

/// Zahl wie Python: Float mit bis zu 10 Nachkommastellen ohne überflüssige Nullen; optional auf `digits` gerundet.
fn num(v: &Value, digits: Option<usize>) -> String {
    match v {
        Value::Null => String::new(),
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap_or(0.0);
            let s = match digits {
                Some(d) => format!("{f:.d$}"),
                None => format!("{f:.10}"),
            };
            let t = s.trim_end_matches('0').trim_end_matches('.');
            if t.is_empty() { "0".into() } else { t.to_string() }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Eine CSV-Zeile (Spaltenliste `cols`, mit oder ohne „nutzer“).
fn csv_row(r: &Row, cols: &[&str]) -> Vec<String> {
    cols.iter()
        .map(|&c| {
            let v = match c {
                "zeit" => {
                    let ts = r.f64("ts");
                    let dt = chrono::DateTime::from_timestamp(ts.floor() as i64, 0)
                        .map(|d| Berlin.from_utc_datetime(&d.naive_utc()));
                    dt.map(|d| d.format("%Y-%m-%dT%H:%M:%S%:z").to_string()).unwrap_or_default()
                }
                "kosten_usd" => num(r.get("cost").unwrap_or(&Value::Null), None),
                "tps" => r.opt_f64("tps").map(|f| num(&Value::from(f), Some(2))).unwrap_or_default(),
                "modell" => r.str("model").to_string(),
                "provider" => r.str("provider").to_string(),
                "app" => r.str("app_name").to_string(),
                "route_why" => r.str("route_why").to_string(),
                "route_note" => r.str("route_note").to_string(),
                "gen_id" => r.str("gen_id").to_string(),
                "nutzer" => r.str("email").to_string(),
                "latenz_ms" => num(r.get("latency_ms").unwrap_or(&Value::Null), None),
                "ttft_ms" => num(r.get("ttft_ms").unwrap_or(&Value::Null), None),
                "status" => num(r.get("status").unwrap_or(&Value::Null), None),
                "prompt_tokens" => num(r.get("prompt_tokens").unwrap_or(&Value::Null), None),
                "cached_tokens" => num(r.get("cached_tokens").unwrap_or(&Value::Null), None),
                "cache_write_tokens" => num(r.get("cache_write_tokens").unwrap_or(&Value::Null), None),
                "completion_tokens" => num(r.get("completion_tokens").unwrap_or(&Value::Null), None),
                "reasoning_tokens" => num(r.get("reasoning_tokens").unwrap_or(&Value::Null), None),
                _ => String::new(),
            };
            if TEXT_COLS.contains(&c) { safe_text(&v) } else { v }
        })
        .collect()
}

/// CSV-Zeile mit CRLF-Abschluss und RFC-4180-Quoting (Felder mit , " oder Zeilenumbruch).
fn line(fields: &[String]) -> String {
    let mut out = fields
        .iter()
        .map(|f| {
            if f.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", f.replace('"', "\"\""))
            } else {
                f.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    out
}

/// CSV-Antwort: Datei-Name mit Berlin-Datum, gestreamt aus einer Liste bereits gelesener Zeilen.
fn csv_response(base: &str, rows: Vec<Row>, cols: &'static [&'static str]) -> Response {
    let fname = format!("{base}-{}.csv", chrono::Utc::now().with_timezone(&Berlin).format("%Y-%m-%d"));
    let mut body = String::from("\u{feff}");
    body.push_str(&line(&cols.iter().map(|c| c.to_string()).collect::<Vec<_>>()));
    for r in rows.iter().take(CSV_MAX as usize) {
        body.push_str(&line(&csv_row(r, cols)));
    }
    let mut resp = Response::new(Body::from(body));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// Spalten mit „nutzer“ direkt nach „zeit“ (Admin-Export).
fn cols_with_user() -> &'static [&'static str] {
    static C: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        let mut v = vec!["zeit", "nutzer"];
        v.extend_from_slice(&CSV_COLS[1..]);
        v
    });
    &C
}

/// Eigene Aktivität der letzten 1/7/30/90 Tage (Default 30), optional Modell/Key-Filter, neueste zuerst.
async fn activity_csv(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let (u, _) = match need_user_req(&parts, false) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rq = Rq::from_parts(&parts);
    let days = rq.qp("days").and_then(|d| d.parse::<i64>().ok()).filter(|d| [1, 7, 30, 90].contains(d)).unwrap_or(30);
    let mut where_ = vec!["user_id=?".to_string(), "ts>=?".to_string()];
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(u.i64("id")), Box::new(db::now() - (days * 86400) as f64)];
    if let Some(m) = rq.qp("model").filter(|s| !s.is_empty()) {
        where_.push("model=?".into());
        args.push(Box::new(m.to_string()));
    }
    if let Some(k) = rq.qp("key").and_then(|k| k.parse::<i64>().ok()).filter(|k| *k != 0) {
        where_.push("key_id=?".into());
        args.push(Box::new(k));
    }
    let sql = format!("SELECT * FROM usage WHERE {} ORDER BY id DESC LIMIT {}", where_.join(" AND "), CSV_MAX);
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let rows = db::try_q(&sql, &refs[..]).unwrap_or_default();
    csv_response(&format!("{}-aktivitaet", crate::brand::slug()), rows, CSV_COLS)
}

/// Admin-Logs (alle Nutzer): Filter Nutzer, Modell, Provider, nur Fehler.
async fn admin_logs_csv(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    if let Err(e) = need_user_req(&parts, true) {
        return e;
    }
    let rq = Rq::from_parts(&parts);
    let strict = crate::ext::org::strict_cost_privacy();
    let mut where_ = vec!["1=1".to_string()];
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![];
    if !strict
        && let Some(u) = rq.qp("user").and_then(|s| s.parse::<i64>().ok()).filter(|u| *u != 0)
    {
        where_.push("x.user_id=?".into());
        args.push(Box::new(u));
    }
    if let Some(m) = rq.qp("model").filter(|s| !s.is_empty()) {
        where_.push("x.model=?".into());
        args.push(Box::new(m.to_string()));
    }
    if let Some(p) = rq.qp("provider").filter(|s| !s.is_empty()) {
        where_.push("x.provider=?".into());
        args.push(Box::new(p.to_string()));
    }
    if matches!(rq.qp("errors").unwrap_or("0"), "1" | "true" | "yes") {
        where_.push(format!("x.status>=400 AND x.status<>499 AND {} IS NULL", crate::core::RESCUED_BY_SQL));
    }
    let sql = if strict {
        format!("SELECT x.*, '' email FROM usage x WHERE {} ORDER BY x.id DESC LIMIT {}", where_.join(" AND "), CSV_MAX)
    } else {
        format!(
            "SELECT x.*, u.email FROM usage x LEFT JOIN users u ON u.id=x.user_id WHERE {} ORDER BY x.id DESC LIMIT {}",
            where_.join(" AND "),
            CSV_MAX
        )
    };
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let rows = db::try_q(&sql, &refs[..]).unwrap_or_default();
    let cols = if strict { CSV_COLS } else { cols_with_user() };
    csv_response(&format!("{}-logs", crate::brand::slug()), rows, cols)
}

/// Session-Prüfung (Admin optional) → (user, sess) oder Fehler-Antwort.
fn need_user_req(parts: &axum::http::request::Parts, admin: bool) -> Result<(Row, ()), Response> {
    let ri = ReqInfo::from_parts(parts);
    need_user(&ri, admin, None).map(|(u, _)| (u, ())).map_err(|e| e.into_response())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/activity.csv", get(activity_csv))
        .route("/admin/logs.csv", get(admin_logs_csv))
}
