//! Admin-Seite `/admin/studio`: Abgleich, Aufbewahrung, Freigabe-Schwelle und
//! höchste Laufkosten (Punkt 24). Forms mit CSRF wie bei genmedia; Schreiben mit Audit.
use axum::Router;
use axum::body::Bytes;

use axum::response::Response;
use axum::routing::get;
use serde_json::json;

use crate::db::{self, RowExt};
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

const TPL: &str = "ext/studio/admin.html";

fn fg(f: &[(String, String)], k: &str) -> String {
    f.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// GET /admin/studio
async fn admin_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut ctx = db::Row::new();
    ctx.insert("sync_global".into(), json!(db::get_setting(super::syncdata::SETTING_GLOBAL)));
    ctx.insert("sync_retention".into(), json!(db::get_setting(super::syncdata::SETTING_RETENTION)));
    ctx.insert("run_retention".into(), json!(db::get_setting(super::runs::SETTING_RUN_RETENTION)));
    ctx.insert("confirm_usd".into(), json!(db::get_setting(super::runs::SETTING_CONFIRM_USD)));
    ctx.insert("max_run_cost".into(), json!(db::get_setting(super::runs::SETTING_MAX_RUN_COST)));
    let _ = u.i64("id");
    ui::render(&req, TPL, Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/studio/settings
async fn settings_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let csrf = f.iter().find(|(k, _)| k == "csrf").map(|(_, v)| v.as_str());
    let (u, _s) = match ui::need_user(&req, true, csrf) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let sync_global = if f.iter().any(|(k, _)| k == "sync_global") { "1" } else { "0" };
    db::set_setting(super::syncdata::SETTING_GLOBAL, sync_global);
    let save_days = |key: &str, field: &str| {
        let v = fg(&f, field);
        if !v.trim().is_empty()
            && let Ok(n) = v.trim().parse::<f64>()
        {
            db::set_setting(key, &n.max(0.0).to_string());
        }
    };
    save_days(super::syncdata::SETTING_RETENTION, "sync_retention_days");
    save_days(super::runs::SETTING_RUN_RETENTION, "run_retention_days");
    for (field, key) in [("confirm_usd", super::runs::SETTING_CONFIRM_USD), ("max_run_cost_usd", super::runs::SETTING_MAX_RUN_COST)] {
        let v = fg(&f, field);
        if let Ok(n) = v.trim().parse::<f64>()
            && n.is_finite()
        {
            db::set_setting(key, &n.max(0.0).to_string());
        } else if v.trim().is_empty() {
            db::set_setting(key, "");
        }
    }
    db::audit(
        "studio_settings",
        json!({
            "sync_global": sync_global,
            "sync_retention_days": fg(&f, "sync_retention_days"),
            "run_retention_days": fg(&f, "run_retention_days"),
            "confirm_usd": fg(&f, "confirm_usd"),
            "max_run_cost_usd": fg(&f, "max_run_cost_usd"),
        }),
        Some(u.i64("id")),
    );
    ui::go("/admin/studio", Some("Einstellungen gespeichert"), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/studio", get(admin_page))
        .route("/admin/studio/settings", axum::routing::post(settings_save))
        .layer(axum::extract::DefaultBodyLimit::disable())
}

