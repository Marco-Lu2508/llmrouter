//! Einstellungen (`/admin/settings`): Anzeige, Speichern mit Validierung (MwSt, Cache-Rate, Parallelität, Tarif),
//! Artificial-Analysis-Key und manuelle AA-Zuordnung je Modell.

use std::sync::LazyLock;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use regex::Regex;
use serde_json::{Value, json};

use super::helpers::{admin, arr, ctx, err_go, fget, fstr, ok_go};
use crate::aa;
use crate::db::{self, RowExt};
use crate::state::AppState;
use crate::ui::req::{ReqInfo, parse_urlencoded};

static AA_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_\-\.]{10,200}$").expect("AA_KEY_RE ist ein konstantes Muster"));
static VAT_FROM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^20\d\d-(0[1-9]|1[0-2])$").expect("VAT_FROM_RE ist ein konstantes Muster"));

/// Python-artige Formatierung von `"%g" % v` für den MwSt-Satz (gespeichert als Text).
fn fmt_g(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// GET /admin/settings
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let keys = [
        "site_name", "org_mode", "registration_open", "login_required", "grace_days", "billing_mode", "fee_currency", "price_currency", "default_sort",
        "public_url", "route_cache_rate", "vat_pct", "vat_from", "max_parallel", "response_cache", "rcache_embed_model",
        "default_required_geo", "keys_self_service", "max_keys_per_user", "geo_hosts",
    ];
    let mut cfg = serde_json::Map::new();
    for k in keys {
        let v = if k == "org_mode" {
            if crate::ext::org::org_mode_enabled() { "1".to_string() } else { "0".to_string() }
        } else {
            db::get_setting(k)
        };
        cfg.insert(k.to_string(), json!(v));
    }
    let last = db::get_setting("aa_last_fetch").parse::<f64>().ok().filter(|v| *v != 0.0);
    let result: Value = serde_json::from_str(&db::get_setting("aa_last_result")).unwrap_or_else(|_| json!({}));
    let aa_info = json!({
        "has_key": aa::has_key(),
        "last": last,
        "result": result,
        "unmatched": arr(db::q("SELECT slug FROM models WHERE enabled=1 AND aa_intel IS NULL ORDER BY slug", &[])),
    });
    let c = ctx(vec![
        ("cfg", Value::Object(cfg)),
        ("geos", json!(crate::core::geo::GEOS.iter().map(|g| json!({"v": g, "l": g.to_uppercase()})).collect::<Vec<_>>())),
        ("aa", aa_info),
        ("audit", arr(db::q("SELECT a.*, u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 50", &[]))),
    ]);
    super::helpers::page(&req, &u, &s, "admin/settings.html", c)
}

/// POST /admin/settings – allgemeine Einstellungen speichern.
pub async fn save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let site = fstr(&f, "site_name");
    let site = if site.is_empty() { crate::brand::DEFAULT_NAME.to_string() } else { site };
    db::set_setting("site_name", &site.trim().chars().take(40).collect::<String>());
    // Organisationsmodus nur ändern, wenn das Formular das Feld (über Hidden-Marker) mitgeschickt hat
    if fget(&f, "org_mode_present").is_some() || fget(&f, "org_mode").is_some() {
        let on = fget(&f, "org_mode").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on"));
        db::set_setting("org_mode", if on { "1" } else { "0" });
    }
    db::set_setting("registration_open", if fget(&f, "registration_open").is_some_and(|v| !v.is_empty()) { "1" } else { "0" });
    db::set_setting("login_required", if fget(&f, "login_required").is_some_and(|v| !v.is_empty()) { "1" } else { "0" });
    // grace_days: nur Ziffern, auf 0..28 begrenzt; sonst unverändert (Python: `pass` bei ValueError)
    let gd = fstr(&f, "grace_days");
    if !gd.is_empty() && gd.chars().all(|c| c.is_ascii_digit()) {
        let v: i64 = gd.parse::<i64>().unwrap_or(0).clamp(0, 28);
        db::set_setting("grace_days", &v.to_string());
    }
    let mode = match fget(&f, "billing_mode") {
        Some("prepaid") => "prepaid",
        Some("internal") => "internal",
        _ => "postpaid",
    };
    db::set_setting("billing_mode", mode);
    let fee_cur = fget(&f, "fee_currency").map(str::to_string).unwrap_or_else(|| "€".into());
    db::set_setting("fee_currency", fee_cur.trim().chars().take(4).collect::<String>().as_str());
    let price_cur = fget(&f, "price_currency").map(str::to_string).unwrap_or_else(|| "$".into());
    db::set_setting("price_currency", price_cur.trim().chars().take(4).collect::<String>().as_str());
    let ds = fget(&f, "default_sort").unwrap_or("price");
    let ds = if matches!(ds, "price" | "throughput" | "latency" | "priority") { ds } else { "price" };
    db::set_setting("default_sort", ds);
    // route_cache_rate: Zahl (Komma erlaubt), auf 0..100 begrenzt; ungültig → 95
    let cr = fget(&f, "route_cache_rate").unwrap_or("95").replace(',', ".");
    let cr = cr.trim().parse::<f64>().map(|v| v.trunc().clamp(0.0, 100.0) as i64).unwrap_or(95);
    db::set_setting("route_cache_rate", &cr.to_string());
    if let Some(rc) = fget(&f, "response_cache").filter(|v| matches!(*v, "off" | "optin" | "on")) {
        db::set_setting("response_cache", rc);
    }
    if let Some(em) = fget(&f, "rcache_embed_model") {
        db::set_setting("rcache_embed_model", &em.trim().chars().take(120).collect::<String>());
    }
    if let Some(mp) = fget(&f, "max_parallel")
        && let Ok(v) = mp.replace(',', ".").trim().parse::<f64>()
    {
        db::set_setting("max_parallel", &(v.trunc().clamp(1.0, 1000.0) as i64).to_string());
    }
    let public = fstr(&f, "public_url").trim().trim_end_matches('/').to_string();
    db::set_setting("public_url", &public);

    // MwSt: Feld fehlt → bisherigen Satz behalten
    let vat_raw = match fget(&f, "vat_pct") {
        Some(v) => v.to_string(),
        None => db::get_setting("vat_pct"),
    };
    let vat_raw = if vat_raw.is_empty() { "0".to_string() } else { vat_raw };
    let Some(vp) = vat_raw.replace(',', ".").trim().parse::<f64>().ok().filter(|v| !v.is_nan()) else {
        return err_go("/admin/settings", "MwSt-Satz ungültig");
    };
    if !(0.0..100.0).contains(&vp) {
        return err_go("/admin/settings", "MwSt-Satz muss zwischen 0 und 99 % liegen");
    }
    let old = (db::get_setting("vat_pct"), db::get_setting("vat_from"));
    db::set_setting("vat_pct", &fmt_g(vp));
    let vf = fstr(&f, "vat_from").trim().to_string();
    if VAT_FROM_RE.is_match(&vf) {
        db::set_setting("vat_from", &vf);
    }
    let new = (db::get_setting("vat_pct"), db::get_setting("vat_from"));
    if old != new {
        db::audit("vat_change", json!({"from": old, "to": new}), Some(u.i64("id")));
    }
    // Datenresidenz-Pflicht (global) + Key-Selbstbedienung + Max-Keys (ent-pol).
    if let Some(v) = fget(&f, "default_required_geo") {
        let t = v.trim().to_lowercase();
        if t.is_empty() {
            db::set_setting("default_required_geo", "");
        } else if let Some(g) = crate::core::geo::norm(&t) {
            db::set_setting("default_required_geo", g);
        } else {
            return err_go("/admin/settings", &format!("Unbekannte Datenresidenz „{v}“"));
        }
    }
    if let Some(v) = fget(&f, "keys_self_service") {
        db::set_setting("keys_self_service", if v.trim().is_empty() || v.trim() == "1" { "1" } else { "0" });
    }
    if let Some(v) = fget(&f, "max_keys_per_user") {
        let t = v.trim();
        if t.is_empty() {
            db::set_setting("max_keys_per_user", "");
        } else if let Ok(n) = t.parse::<i64>() {
            if !(1..=10000).contains(&n) {
                return err_go("/admin/settings", "Max. Keys muss zwischen 1 und 10000 liegen (leer = unbegrenzt)");
            }
            db::set_setting("max_keys_per_user", &n.to_string());
        } else {
            return err_go("/admin/settings", "Max. Keys muss eine ganze Zahl sein (leer = unbegrenzt)");
        }
    }
    if let Some(v) = fget(&f, "geo_hosts") {
        match crate::core::geo::parse_geo_hosts(v) {
            Ok(norm) => db::set_setting("geo_hosts", &norm),
            Err(e) => return err_go("/admin/settings", &e),
        }
    }
    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    crate::core::models::invalidate_rule_cache();
    db::audit("settings_save", json!({}), Some(u.i64("id")));
    // Seiten-Cache leeren: z. B. „Nur für angemeldete Nutzer“ soll sofort greifen
    crate::web::pagecache::clear();
    ok_go("/admin/settings", "Gespeichert")
}

/// POST /admin/settings/aa – AA-Key setzen/entfernen und Scores abrufen.
pub async fn aa_save(State(state): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let k = fstr(&f, "aa_key").trim().to_string();
    if fget(&f, "remove").is_some_and(|v| !v.is_empty()) {
        aa::set_key("");
        db::ex("UPDATE models SET aa_intel=NULL, aa_coding=NULL, aa_agentic=NULL", &[]);
        db::audit("aa_key_removed", json!({}), Some(u.i64("id")));
        return ok_go("/admin/settings", "Artificial-Analysis-Key entfernt");
    }
    if !k.is_empty() {
        if !AA_KEY_RE.is_match(&k) {
            return err_go("/admin/settings", "Key-Format ungültig");
        }
        aa::set_key(&k);
        db::audit("aa_key_set", json!({}), Some(u.i64("id")));
    }
    let (n, err) = aa::fetch(&state.0.client).await;
    if let Some(e) = err {
        return err_go("/admin/settings", &format!("Artificial Analysis: {e}"));
    }
    ok_go("/admin/settings", &format!("Scores aktualisiert – {n} Modelle zugeordnet"))
}

/// POST /admin/models/{mid}/aa – manuelle AA-Zuordnung (Slug-Override).
pub async fn model_aa(State(state): State<AppState>, req: ReqInfo, Path(mid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let v: Option<String> = {
        let t: String = fstr(&f, "aa_slug").trim().chars().take(120).collect();
        if t.is_empty() { None } else { Some(t) }
    };
    db::ex("UPDATE models SET aa_slug_override=? WHERE id=?", &[&v, &mid]);
    if aa::has_key() {
        let _ = aa::fetch(&state.0.client).await;
    }
    ok_go(&format!("/admin/models/{mid}"), "Zuordnung gespeichert")
}
