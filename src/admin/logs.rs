//! Logs (`/admin/logs`): Nutzungszeilen mit Filtern (Nutzer, Modell, Provider, nur Fehler) und Seitenweise Ansicht.

use axum::response::Response;
use serde_json::json;

use super::helpers::{admin, ctx};
use crate::core::RESCUED_BY_SQL as RESCUED;
use crate::db::{self, RowExt};
use crate::ui::req::ReqInfo;

const PER_PAGE: i64 = 100;

/// GET /admin/logs?user=&model=&provider=&errors=&page=
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let f_user = req.query_param("user").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let f_model = req.query_param("model").unwrap_or("").to_string();
    let f_provider = req.query_param("provider").unwrap_or("").to_string();
    let f_errors = req.query_param("errors").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let page_no = req.query_param("page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1).max(1);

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
    let w = wh.join(" AND ");
    let arg_refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();

    let mut page_args = arg_refs.clone();
    let lim = PER_PAGE;
    let off = (page_no - 1) * PER_PAGE;
    page_args.push(&lim);
    page_args.push(&off);
    let rows = db::q(
        &format!("SELECT x.*, u.email, CASE WHEN x.status>=400 THEN {RESCUED} END rescued_by FROM usage x LEFT JOIN users u ON u.id=x.user_id WHERE {w} ORDER BY x.id DESC LIMIT ? OFFSET ?"),
        &page_args,
    );
    let total = db::q1(&format!("SELECT COUNT(*) n FROM usage x WHERE {w}"), &arg_refs).map(|r| r.i64("n")).unwrap_or(0);

    let users = db::q("SELECT id, email FROM users ORDER BY email", &[]);
    let models = db::q("SELECT DISTINCT model FROM usage ORDER BY model", &[]);
    let provs = db::q("SELECT DISTINCT provider FROM usage WHERE provider IS NOT NULL ORDER BY provider", &[]);
    let c = ctx(vec![
        ("rows", super::helpers::arr(rows)),
        ("total", json!(total)),
        ("page", json!(page_no)),
        ("per", json!(PER_PAGE)),
        ("f_user", json!(f_user)),
        ("f_model", json!(f_model)),
        ("f_provider", json!(f_provider)),
        ("f_errors", json!(f_errors)),
        ("users", super::helpers::arr(users)),
        ("models", super::helpers::arr(models)),
        ("provs", super::helpers::arr(provs)),
    ]);
    super::helpers::page(&req, &u, &s, "admin/logs.html", c)
}
