//! Admin-Seiten dieses Moduls: Colab-Preise (Admin → Compute) und die
//! Admin-MCP-Einstellungen. Formulare mit CSRF wie in `gw_mcp::pages`;
//! Schreibzugriffe mit `db::audit`.

use axum::Router;
use axum::body::Bytes;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}
fn g(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").trim().to_string()
}

/// GET /admin/compute/colab — CU-Preise und Kurs (Admin).
async fn colab_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rates: Vec<Value> = super::rates().iter().map(|r| Value::Object(r.clone())).collect();
    let mut ctx = Row::new();
    ctx.insert("rates".into(), json!(rates));
    ctx.insert("usd_per_unit".into(), json!(db::get_setting("mcp_colab_usd_per_unit")));
    ctx.insert("idle_seconds".into(), json!(db::get_setting("mcp_colab_idle_seconds")));
    ui::render(&req, "ext/mcpx_builtin/colab_admin.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/compute/colab/save — Rate/Kurs/Schalter speichern (nur Admin).
async fn colab_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/compute/colab", None, Some(m));
    // Rate anlegen oder bearbeiten (rate_id gesetzt = Zeile aktualisieren).
    let acc = g(&f, "accelerator");
    let form = g(&f, "form");
    let units_raw = g(&f, "units_per_hour");
    if !acc.is_empty() || !form.is_empty() || !units_raw.is_empty() {
        if acc.is_empty() || form.is_empty() {
            return err("Beschleuniger und Form sind Pflicht");
        }
        let units: f64 = match units_raw.replace(',', ".").parse::<f64>() {
            Ok(v) if v > 0.0 && v.is_finite() => v,
            _ => return err("CU je Stunde muss eine Zahl > 0 sein"),
        };
        match fget(&f, "rate_id").and_then(|v| v.trim().parse::<i64>().ok()).filter(|v| *v > 0) {
            Some(rid) => {
                db::ex("UPDATE mcpx_colab_rates SET accelerator=?, form=?, units_per_hour=?, updated_at=? WHERE id=?",
                       &[&acc, &form, &units, &db::now(), &rid]);
                db::audit("mcp_colab_rate_edit", json!({"id": rid, "accelerator": acc, "form": form, "units_per_hour": units}), Some(u.i64("id")));
            }
            None => {
                super::set_rate(&acc, &form, units);
                db::audit("mcp_colab_rate", json!({"accelerator": acc, "form": form, "units_per_hour": units}), Some(u.i64("id")));
            }
        }
    }
    // Kurs USD je CU nur ändern, wenn das Feld im Hauptformular vorkommt
    // (Inline-Bearbeiten darf den Kurs nicht leeren).
    if fget(&f, "usd_per_unit").is_some() {
        let rate = g(&f, "usd_per_unit");
        if !rate.is_empty() {
            match rate.replace(',', ".").parse::<f64>() {
                Ok(v) if v >= 0.0 && v.is_finite() => db::set_setting("mcp_colab_usd_per_unit", &v.to_string()),
                _ => return err("USD je CU muss eine Zahl >= 0 sein"),
            }
        } else {
            db::set_setting("mcp_colab_usd_per_unit", "");
        }
    }
    let idle = g(&f, "idle_seconds");
    if !idle.is_empty() {
        match idle.parse::<i64>() {
            Ok(v) if v > 0 => db::set_setting("mcp_colab_idle_seconds", &v.to_string()),
            _ => return err("Leerlauf-Sekunden muss eine ganze Zahl > 0 sein"),
        }
    }
    db::audit("mcp_colab_settings", json!({"usd_per_unit": db::get_setting("mcp_colab_usd_per_unit")}), Some(u.i64("id")));
    ui::go("/admin/compute/colab", Some("Colab-Preise gespeichert"), None)
}

/// POST /admin/compute/colab/delete — Rate löschen (nur Admin).
async fn colab_delete(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rid: i64 = match g(&f, "rate_id").parse() {
        Ok(v) => v,
        Err(_) => return ui::go("/admin/compute/colab", None, Some("Rate nicht gefunden")),
    };
    let n = db::ex_count("DELETE FROM mcpx_colab_rates WHERE id=?", &[&rid]);
    if n == 0 {
        return ui::go("/admin/compute/colab", None, Some("Rate nicht gefunden"));
    }
    db::audit("mcp_colab_rate_delete", json!({"id": rid}), Some(u.i64("id")));
    ui::go("/admin/compute/colab", Some("Rate gelöscht"), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/compute/colab", get(colab_page))
        .route("/admin/compute/colab/save", post(colab_save))
        .route("/admin/compute/colab/delete", post(colab_delete))
}
