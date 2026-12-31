//! GET /org/export.csv – Kosten je Abteilung/Nutzer/Modell für den eigenen Bereich.
//! Format: Semikolon-getrennt mit UTF-8-BOM (Excel DE), Kosten mit Dezimalpunkt. Zellen, die mit
//! `= + - @` oder Tab/CR beginnen (CSV-Injektion), bekommen ein `'` vorangestellt.

use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

use super::helpers;
use crate::core;
use crate::db::{self, RowExt};
use crate::ext::org::{budget, model, scope, scope::sql_in};
use crate::ui::{ReqInfo, need_user};

fn cell(s: &str) -> String {
    let mut v = s.to_string();
    // Formel-Präfixe auch nach führendem Leerraum (Excel/LibreOffice ignorieren ihn beim Erkennen)
    if v.trim_start_matches([' ', '\u{a0}']).chars().next().is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|')) {
        v = format!("'{v}");
    }
    if v.contains([';', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

fn num_cost(v: f64) -> String {
    format!("{:.2}", v)
}

/// GET /org/export.csv?m=YYYY-MM[&d=ID]
pub async fn export_csv(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !crate::ext::org::departments_on() {
        return helpers::not_found(&req, &u, &s);
    }
    let sc = scope(&u);
    if !sc.any() {
        return helpers::not_found(&req, &u, &s);
    }
    let month = helpers::month_param(&req);
    let sub_in: Option<String> = match req.query_param("d").and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(d) => {
            if model::get(d).is_none() || !sc.can_view(d) {
                return helpers::not_found(&req, &u, &s);
            }
            Some(sql_in(&model::subtree(d)))
        }
        None => None,
    };
    let view = sc.sql_view("x.department_id");
    let dept_cond = sub_in.map(|i| format!("AND x.department_id IN {i}")).unwrap_or_default();
    let billed = budget::OK_ROWS;
    let detail = helpers::detail_allowed(&sc);

    let mut out = String::from("\u{feff}"); // UTF-8-BOM für Excel
    if detail {
        out.push_str("Abteilung;Kostenstelle;E-Mail;Name;Modell;Requests;Prompt-Tokens;Completion-Tokens;Kosten USD;Kosten EUR\r\n");
        let rows = db::q(
            &format!(
                "SELECT COALESCE(d.name,'') dn, COALESCE(d.cost_center,'') cc, COALESCE(us.email,'') em, \
                 COALESCE(us.name,'') un, x.model ml, COUNT(*) n, COALESCE(SUM(x.prompt_tokens),0) pt, \
                 COALESCE(SUM(x.completion_tokens),0) ct, COALESCE(SUM(x.cost),0) c \
                 FROM usage x JOIN users us ON us.id=x.user_id LEFT JOIN departments d ON d.id=x.department_id \
                 WHERE {view} {dept_cond} AND x.month=? AND {} \
                 GROUP BY x.department_id, x.user_id, x.model ORDER BY dn, em, ml",
                billed.replace("status", "x.status").replace("completion_tokens", "x.completion_tokens")
            ),
            &[&month],
        );
        for r in rows {
            let dept = if r.str("dn").is_empty() { "ohne Abteilung".to_string() } else { r.str("dn").to_string() };
            out.push_str(&[
                cell(&dept),
                cell(r.str("cc")),
                cell(r.str("em")),
                cell(r.str("un")),
                cell(r.str("ml")),
                r.i64("n").to_string(),
                r.i64("pt").to_string(),
                r.i64("ct").to_string(),
                num_cost(r.f64("c")),
                num_cost(core::usd_to_eur(r.f64("c"))),
            ].join(";"));
            out.push_str("\r\n");
        }
    } else {
        out.push_str("Abteilung;Kostenstelle;Modell;Requests;Prompt-Tokens;Completion-Tokens;Kosten USD;Kosten EUR\r\n");
        let rows = db::q(
            &format!(
                "SELECT x.department_id did, COALESCE(d.name,'') dn, COALESCE(d.cost_center,'') cc, x.model ml, COUNT(*) n, \
                 COALESCE(SUM(x.prompt_tokens),0) pt, COALESCE(SUM(x.completion_tokens),0) ct, COALESCE(SUM(x.cost),0) c \
                 FROM usage x LEFT JOIN departments d ON d.id=x.department_id \
                 WHERE {view} {dept_cond} AND x.month=? AND {} \
                 GROUP BY x.department_id, x.model ORDER BY dn, ml",
                billed.replace("status", "x.status").replace("completion_tokens", "x.completion_tokens")
            ),
            &[&month],
        );
        // Datenschutz-Modus: Zeilen kleiner Abteilungen (weniger als `org_min_group` Personen direkt) auslassen
        let min = helpers::min_group(&sc);
        let mut sizes: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        let mut skipped = 0;
        for r in rows {
            if min > 0
                && let Some(did) = r.opt_i64("did")
            {
                let n = *sizes.entry(did).or_insert_with(|| helpers::members_in(&[did]));
                if n < min {
                    skipped += 1;
                    continue;
                }
            }
            let dept = if r.str("dn").is_empty() { "ohne Abteilung".to_string() } else { r.str("dn").to_string() };
            out.push_str(&[
                cell(&dept),
                cell(r.str("cc")),
                cell(r.str("ml")),
                r.i64("n").to_string(),
                r.i64("pt").to_string(),
                r.i64("ct").to_string(),
                num_cost(r.f64("c")),
                num_cost(core::usd_to_eur(r.f64("c"))),
            ].join(";"));
            out.push_str("\r\n");
        }
        if skipped > 0 {
            out.push_str(&cell(&format!("({skipped} Zeilen von Abteilungen mit weniger als {min} Personen ausgelassen)")));
            out.push_str("\r\n");
        }
    }

    let mut resp = out.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"org-kosten-{month}.csv\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}
