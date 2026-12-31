//! CSV-Export: GET /settings/activity.csv (eigene Aktivität) und GET /admin/logs.csv (Admin, alle Nutzer).
//! UTF-8 mit BOM, Komma, CRLF, gestreamt in Blöcken à 2000 Zeilen, max. 200 000 Zeilen, Formel-Injection entschärft.
//! Die Zeilen werden blockweise per Keyset-Paginierung (`id < ?` bei DESC) aus der DB gelesen und über einen
//! begrenzten Kanal ans HTTP-Streaming gegeben: konstanter Speicher, kein Dauerverbindungs-Halten beim
//! langsamen Client, und der id-Anker (max. id zu Beginn) hält den Export snapshots-konsistent.
use axum::Router;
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

/// CSV-Antwort: Datei-Name mit Berlin-Datum, Body gestreamt aus dem Kanal `rx`.
fn csv_response(base: &str, rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>) -> Response {
    let fname = format!("{base}-{}.csv", chrono::Utc::now().with_timezone(&Berlin).format("%Y-%m-%d"));
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = Response::new(axum::body::Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// Argument-Wert für die Block-Abfragen (nur die im Export genutzten Typen, alle `Send`).
#[derive(Clone)]
enum CsvArg {
    I(i64),
    F(f64),
    S(String),
}

impl rusqlite::ToSql for CsvArg {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(rusqlite::types::ToSqlOutput::Owned(match self {
            CsvArg::I(v) => rusqlite::types::Value::Integer(*v),
            CsvArg::F(v) => rusqlite::types::Value::Real(*v),
            CsvArg::S(v) => rusqlite::types::Value::Text(v.clone()),
        }))
    }
}

/// Blockweise aus der DB lesen (Keyset: `x.id < ?`, DESC) und in den Kanal schreiben:
/// konstanter Speicher, die DB-Verbindung wird je Block nur kurz gehalten, der begrenzte
/// Kanal (8 Blöcke) bremst den Produzenten, wenn der Client langsam ist. Zu Beginn wird der
/// Anker `MAX(x.id)` mit denselben Filtern gelesen – alle Blöcke bleiben `<= bound`, der
/// Export ist snapshots-konsistent (neuere Zeilen kommen nicht mehr hinein).
async fn stream_blocks(
    tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    select_cols: String,
    from_where: String,
    filter_args: Vec<CsvArg>,
    cols: &'static [&'static str],
) {
    let mut head = String::from("\u{feff}");
    head.push_str(&line(&cols.iter().map(|c| c.to_string()).collect::<Vec<_>>()));
    if tx.send(Ok(bytes::Bytes::from(head))).await.is_err() {
        return;
    }
    // Anker: größte passende id zu Beginn (kurze Abfrage auf dem Blocking-Pool).
    let bound: Option<i64> = {
        let sql = format!("SELECT MAX(x.id) m {from_where}");
        let a0 = filter_args.clone();
        db::blocking(move || {
            let r: Vec<&dyn rusqlite::ToSql> = a0.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
            db::try_q1(&sql, &r[..]).ok().flatten().and_then(|row| row.opt_i64("m"))
        })
        .await
    };
    let Some(bound) = bound else { return };
    let mut last_id: Option<i64> = None;
    let mut sent: i64 = 0;
    loop {
        if sent >= CSV_MAX {
            break;
        }
        let want = (CSV_MAX - sent).min(2000);
        let mut page_args: Vec<CsvArg> = filter_args.clone();
        let (extra, cursor) = match last_id {
            Some(lid) => (" AND x.id<?", lid),
            None => (" AND x.id<=?", bound),
        };
        page_args.push(CsvArg::I(cursor));
        let sql = format!("SELECT {select_cols} {from_where}{extra} ORDER BY x.id DESC LIMIT {want}");
        let page = db::blocking(move || {
            let r: Vec<&dyn rusqlite::ToSql> = page_args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
            db::try_q(&sql, &r[..])
        })
        .await;
        // Abbrechen: Eine still gekürzte Datei sähe vollständig aus.
        let rows: Vec<Row> = match page {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                return;
            }
        };
        if rows.is_empty() {
            break;
        }
        let mut chunk = String::new();
        for r in &rows {
            chunk.push_str(&line(&csv_row(r, cols)));
            last_id = Some(r.i64("id"));
        }
        sent += rows.len() as i64;
        if tx.send(Ok(bytes::Bytes::from(chunk))).await.is_err() {
            return; // Client weg – abbrechen statt weiterzulesen
        }
        if (rows.len() as i64) < want {
            break;
        }
    }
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
    let mut where_ = vec!["x.user_id=?".to_string(), "x.ts>=?".to_string()];
    let mut args: Vec<CsvArg> = vec![CsvArg::I(u.i64("id")), CsvArg::F(db::now() - (days * 86400) as f64)];
    if let Some(m) = rq.qp("model").filter(|s| !s.is_empty()) {
        where_.push("x.model=?".into());
        args.push(CsvArg::S(m.to_string()));
    }
    if let Some(k) = rq.qp("key").and_then(|k| k.parse::<i64>().ok()).filter(|k| *k != 0) {
        where_.push("x.key_id=?".into());
        args.push(CsvArg::I(k));
    }
    let from_where = format!("FROM usage x WHERE {}", where_.join(" AND "));
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(stream_blocks(tx, "x.*, '' email".to_string(), from_where, args, CSV_COLS));
    csv_response(&format!("{}-aktivitaet", crate::brand::slug()), rx)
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
    let mut args: Vec<CsvArg> = vec![];
    if !strict
        && let Some(u) = rq.qp("user").and_then(|s| s.parse::<i64>().ok()).filter(|u| *u != 0)
    {
        where_.push("x.user_id=?".into());
        args.push(CsvArg::I(u));
    }
    if let Some(m) = rq.qp("model").filter(|s| !s.is_empty()) {
        where_.push("x.model=?".into());
        args.push(CsvArg::S(m.to_string()));
    }
    if let Some(p) = rq.qp("provider").filter(|s| !s.is_empty()) {
        where_.push("x.provider=?".into());
        args.push(CsvArg::S(p.to_string()));
    }
    if matches!(rq.qp("errors").unwrap_or("0"), "1" | "true" | "yes") {
        where_.push(format!("x.status>=400 AND x.status<>499 AND {} IS NULL", crate::core::RESCUED_BY_SQL));
    }
    let (select_cols, from_where) = if strict {
        ("x.*, '' email".to_string(), format!("FROM usage x WHERE {}", where_.join(" AND ")))
    } else {
        (
            "x.*, u.email".to_string(),
            format!("FROM usage x LEFT JOIN users u ON u.id=x.user_id WHERE {}", where_.join(" AND ")),
        )
    };
    let cols = if strict { CSV_COLS } else { cols_with_user() };
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(stream_blocks(tx, select_cols, from_where, args, cols));
    csv_response(&format!("{}-logs", crate::brand::slug()), rx)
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
