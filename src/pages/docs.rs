//! /docs, /docs/clients und /docs/admin (Admin-Anleitung, nur für Admins).
use std::collections::BTreeMap;

use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use crate::db::RowExt;
use crate::ui::{self, ReqInfo, current, json_value, public_base};
use crate::{core, harnesses};

fn geo_hosts_ctx() -> Vec<J> {
    // Basis-URL je Geo-Host: Scheme aus public_url (sonst https), Host aus der Einstellung.
    let pu = crate::db::get_setting("public_url");
    let scheme = if pu.trim().starts_with("http://") { "http" } else { "https" };
    core::geo::geo_hosts()
        .iter()
        .map(|(h, g)| json!({"host": h, "geo": g, "label": g.to_uppercase(), "url": format!("{scheme}://{h}")}))
        .collect()
}

/// GET /docs
pub async fn docs(req: ReqInfo) -> Response {
    let cur = current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    ui::render(&req, "docs.html", u, s, 200, super::ctx_of(vec![("max_parallel", json!(core::max_parallel())), ("geo_hosts", json!(geo_hosts_ctx()))]))
}

/// GET /docs/admin – Admin-Anleitung. Nur Admins; alle anderen erhalten 404
/// (die Existenz der Seite wird nicht verraten, wie bei fremden Ressourcen).
pub async fn docs_admin(req: ReqInfo) -> Response {
    let cur = current(&req);
    match &cur {
        Some((u, _)) if u.str("role") == "admin" => {}
        _ => {
            let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
            return super::error_page(&req, u, s, 404, "Seite nicht gefunden", "Diese Seite gibt es nicht.");
        }
    }
    let (u, s) = cur.as_ref().map(|c| (&c.0, &c.1)).unwrap();
    ui::render(&req, "docs_admin.html", Some(u), Some(s), 200, super::ctx_of(vec![("geo_hosts", json!(geo_hosts_ctx()))]))
}

/// GET /docs/clients
pub async fn docs_clients(req: ReqInfo) -> Response {
    let cur = current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let site = crate::brand::site_name();
    let items: Vec<J> = harnesses::catalog(&public_base(&req), &site).into_iter().map(J::Object).collect();
    let cats: Vec<J> = harnesses::cats().into_iter().map(|(a, b, c)| json!([a, b, c])).collect();
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("items".into(), json_value(J::Array(items)));
    c.insert("cats".into(), json_value(J::Array(cats)));
    c.insert("api_label".into(), json_value(J::Object(harnesses::api_label().clone())));
    c.insert("status_label".into(), json_value(J::Object(harnesses::status_label().clone())));
    c.insert("geo_hosts".into(), json_value(J::Array(geo_hosts_ctx())));
    ui::render_v(&req, "docs_clients.html", u, s, 200, c)
}
