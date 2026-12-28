//! Logs (`/admin/logs`): Nutzungszeilen mit Filtern (Nutzer, Modell, Provider, Zeitraum,
//! nur Fehler), Live-KPI-Summary über denselben Ausschnitt und seitenweise Ansicht.

use axum::response::Response;
use serde_json::json;

use super::helpers::{admin, ctx};
use crate::core::RESCUED_BY_SQL as RESCUED;
use crate::db::{self, RowExt};
use crate::ui::req::ReqInfo;

const PER_PAGE: i64 = 100;

/// GET /admin/logs?user=&model=&provider=&errors=&page=&from=YYYY-MM-DD&to=YYYY-MM-DD
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let strict = crate::ext::org::strict_cost_privacy();
    let f_user = if strict { 0 } else { req.query_param("user").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0) };
    let f_model = req.query_param("model").unwrap_or("").to_string();
    let f_provider = req.query_param("provider").unwrap_or("").to_string();
    let f_errors = req.query_param("errors").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let page_no = req.query_param("page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1).max(1);
    let f_from = req.query_param("from").unwrap_or("").to_string();
    let f_to = req.query_param("to").unwrap_or("").to_string();
    let from_ts = parse_day_start(&f_from);
    // `to` ist inklusiv: bis zum Ende des Tages (nächster Tag 00:00, exklusiv)
    let to_ts = parse_day_start(&f_to).map(|t| t + 86400.0);

    // WHERE-Klausel wie Python: nur feste Fragmente, alle Werte gebunden
    let mut wh = vec!["1=1".to_string()];
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    if f_user != 0 {
        wh.push("x.user_id=?".into());
        args.push(f_user.into());
    }
    if !f_model.is_empty() {
        wh.push("x.model=?".into());
        args.push(f_model.clone().into());
    }
    if !f_provider.is_empty() {
        wh.push("x.provider=?".into());
        args.push(f_provider.clone().into());
    }
    if f_errors != 0 {
        // nur echte Ausfälle: Fehlversuche, nach denen ein anderer Anbieter die Anfrage erfolgreich beantwortet hat, zählen nicht
        wh.push(format!("x.status>=400 AND x.status<>499 AND {RESCUED} IS NULL"));
    }
    if let Some(t) = from_ts {
        wh.push("x.ts>=?".into());
        args.push(t.into());
    }
    if let Some(t) = to_ts {
        wh.push("x.ts<?".into());
        args.push(t.into());
    }
    let w = wh.join(" AND ");
    let arg_refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();

    let mut page_args = arg_refs.clone();
    let lim = PER_PAGE;
    let off = (page_no - 1) * PER_PAGE;
    page_args.push(&lim);
    page_args.push(&off);
    let rows = if strict {
        db::q(
            &format!("SELECT x.*, NULL user_id, NULL key_id, COALESCE(d.name,'') dept_name, '' email, CASE WHEN x.status>=400 THEN {RESCUED} END rescued_by FROM usage x LEFT JOIN departments d ON d.id=x.department_id WHERE {w} ORDER BY x.ts DESC, x.id DESC LIMIT ? OFFSET ?"),
            &page_args,
        )
    } else {
        db::q(
            &format!("SELECT x.*, u.email, CASE WHEN x.status>=400 THEN {RESCUED} END rescued_by FROM usage x LEFT JOIN users u ON u.id=x.user_id WHERE {w} ORDER BY x.ts DESC, x.id DESC LIMIT ? OFFSET ?"),
            &page_args,
        )
    };
    let total = db::q1(&format!("SELECT COUNT(*) n FROM usage x WHERE {w}"), &arg_refs).map(|r| r.i64("n")).unwrap_or(0);

    // KPI-Summary über genau denselben WHERE-Ausschnitt (Gesamt-Kosten, Treffer, Ø RPM/TPM)
    let sum = db::q1(
        &format!(
            "SELECT COUNT(*) n, COALESCE(SUM(x.cost),0) c, COALESCE(SUM(x.prompt_tokens+x.completion_tokens),0) t, COALESCE(MIN(x.ts),0) mn, COALESCE(MAX(x.ts),0) mx FROM usage x WHERE {w}"
        ),
        &arg_refs,
    )
    .unwrap_or_default();
    let span_min = ((sum.f64("mx") - sum.f64("mn")) / 60.0).max(1.0);
    let summary = json!({
        "cost": sum.f64("c"),
        "hits": sum.i64("n"),
        "tokens": sum.i64("t"),
        "rpm": sum.i64("n") as f64 / span_min,
        "tpm": sum.i64("t") as f64 / span_min,
    });

    // Autor je Modell-Slug für die Model-Pills (Logo/Initialen im Template)
    let mut author_by: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for r in db::q("SELECT slug, author FROM models WHERE author IS NOT NULL AND author!=''", &[]) {
        author_by.insert(r.str("slug").to_string(), r.str("author").to_string());
    }
    let slug_of = |slug: &str| slug.rsplit('/').next().unwrap_or(slug).to_string();
    let rows_scored: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let model = r.str("model").to_string();
            let author = author_by.get(model.as_str()).cloned().unwrap_or_else(|| slug_of(&model));
            let mut v = serde_json::to_value(r).unwrap_or(serde_json::Value::Null);
            if let Some(o) = v.as_object_mut() {
                let _ = o.insert("_author".into(), json!(author));
                let _ = o.insert("_initial".into(), json!(if strict { 0 } else { initial_color(r.opt_i64("user_id").unwrap_or(0)) }));
                if strict {
                    o.remove("user_id");
                    o.remove("key_id");
                }
            }
            v
        })
        .collect();

    let users = if strict { Vec::new() } else { db::q("SELECT id, email FROM users ORDER BY email", &[]) };
    let models = db::q("SELECT DISTINCT model FROM usage ORDER BY model", &[]);
    let provs = db::q("SELECT DISTINCT provider FROM usage WHERE provider IS NOT NULL ORDER BY provider", &[]);
    let c = ctx(vec![
        ("rows", serde_json::Value::Array(rows_scored)),
        ("total", json!(total)),
        ("page", json!(page_no)),
        ("per", json!(PER_PAGE)),
        ("f_user", json!(f_user)),
        ("f_model", json!(f_model)),
        ("f_provider", json!(f_provider)),
        ("f_errors", json!(f_errors)),
        ("f_from", json!(f_from)),
        ("f_to", json!(f_to)),
        ("summary", summary),
        ("users", super::helpers::arr(users)),
        ("models", super::helpers::arr(models)),
        ("provs", super::helpers::arr(provs)),
    ]);
    super::helpers::page(&req, &u, &s, "admin/logs.html", c)
}

/// `YYYY-MM-DD` (App-Zeitzone) → Unix-Zeit des Tagesanfangs; leer/ungültig → `None`.
fn parse_day_start(s: &str) -> Option<f64> {
    use chrono::NaiveDate;
    let d = NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok()?;
    let tz = crate::config::tz();
    let dt = d.and_hms_opt(0, 0, 0)?.and_local_timezone(tz).single()?;
    Some(dt.timestamp() as f64)
}

/// Deterministische Avatar-Farbe aus der User-ID (6 ruhige Töne, Template nutzt den Index).
fn initial_color(uid: i64) -> i64 {
    if uid <= 0 { 0 } else { uid % 6 }
}
