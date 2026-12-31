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
use crate::core::features::{self, Module};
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
        "site_name", "registration_open", "login_required", "strict_origin", "grace_days", "billing_mode", "fee_currency", "price_currency", "default_sort",
        "public_url", "route_cache_rate", "vat_pct", "vat_from", "max_parallel", "response_cache", "rcache_embed_model",
        "default_required_geo", "keys_self_service", "max_keys_per_user", "default_lang", "codes_enabled", "privacy_hide_user_costs",
        "org_user_detail", "org_min_group",
    ];
    let mut cfg = serde_json::Map::new();
    for k in keys {
        cfg.insert(k.to_string(), json!(db::get_setting(k)));
    }
    let modules: Vec<Value> = Module::ALL
        .iter()
        .map(|m| {
            json!({
                "id": m.id(),
                "key": m.key(),
                "set": db::get_setting(m.key()).trim() == "1",
                "in_use": m.in_use(),
                "on": features::module_on(*m),
                "url": m.admin_url(),
            })
        })
        .collect();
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
        ("modules", Value::Array(modules)),
        ("endpoints", json!(crate::core::endpoints::all_json(&crate::ui::public_base(&req)))),
        ("geos", json!(crate::core::geo::GEOS.iter().map(|g| json!({"v": g, "l": g.to_uppercase()})).collect::<Vec<_>>())),
        ("aa", aa_info),
        ("audit", arr(db::q("SELECT a.*, u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 50", &[]))),
    ]);
    super::helpers::page(&req, &u, &s, "admin/settings.html", c)
}

/// POST /admin/settings – allgemeine Einstellungen speichern.
/// Reihenfolge (P2 #15): ALLES erst validieren und in eine Liste sammeln, DANN schreiben –
/// ein Validierungsfehler darf nie halb gespeicherte Einstellungen hinterlassen (vorher wurden
/// SITE/Modus/Währung… schon geschrieben, wenn erst der MwSt-/Geo-/Key-Fehler auftrat).
pub async fn save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    // --- Validierung zuerst (kein Schreiben vor diesem Block) --------------------------------------
    let site = fstr(&f, "site_name");
    let site = if site.is_empty() { crate::brand::DEFAULT_NAME.to_string() } else { site };
    let site_v: String = site.trim().chars().take(40).collect();
    // Neues Formular (`form_v=2`): fehlende Schalter heißen „aus“. Ältere/teilweise Formulare (Skripte, Tests)
    // ändern nur die Schalter, die sie mitschicken.
    let full_form = fget(&f, "form_v").is_some_and(|v| v.trim() == "2");
    let switch = |k: &str| -> Option<&'static str> {
        match fget(&f, k) {
            Some(v) => Some(if v.is_empty() || v == "0" { "0" } else { "1" }),
            None if full_form => Some("0"),
            None => None,
        }
    };
    let codes_v = switch("codes_enabled");
    let privacy_v = switch("privacy_hide_user_costs");
    let detail_v = switch("org_user_detail");
    let mods_v: Vec<(&'static str, Option<&'static str>)> = Module::ALL.iter().map(|m| (m.key(), switch(m.key()))).collect();
    let min_group_v: Option<String> = match fget(&f, "org_min_group").map(str::trim) {
        None => None,
        Some("") => Some("3".to_string()),
        Some(v) => match v.parse::<i64>() {
            Ok(n) if (0..=1000).contains(&n) => Some(n.to_string()),
            _ => return err_go("/admin/settings", "Mindestgröße: ganze Zahl von 0 bis 1000"),
        },
    };
    let reg_open = fget(&f, "registration_open").is_some_and(|v| !v.is_empty());
    let login_req = fget(&f, "login_required").is_some_and(|v| !v.is_empty());
    // grace_days: nur Ziffern, auf 0..28 begrenzt; sonst unverändert (Python: `pass` bei ValueError)
    let gd_v: Option<String> = {
        let gd = fstr(&f, "grace_days");
        if !gd.is_empty() && gd.chars().all(|c| c.is_ascii_digit()) {
            Some(gd.parse::<i64>().unwrap_or(0).clamp(0, 28).to_string())
        } else {
            None
        }
    };
    let mode = match fget(&f, "billing_mode") {
        Some("prepaid") => "prepaid",
        Some("internal") => "internal",
        _ => "postpaid",
    };
    let fee_cur_v: String = fget(&f, "fee_currency").unwrap_or("€").trim().chars().take(4).collect();
    let price_cur_v: String = fget(&f, "price_currency").unwrap_or("$").trim().chars().take(4).collect();
    let ds_raw = fget(&f, "default_sort").unwrap_or("price");
    let ds_v = if matches!(ds_raw, "price" | "throughput" | "latency" | "priority") { ds_raw } else { "price" };
    // route_cache_rate: Dezimalen erhalten (vorher trunc() auf ganze Prozent) – ungültig → 95.
    let cr_raw = fget(&f, "route_cache_rate").unwrap_or("95").replace(',', ".");
    let cr_v: String = match cr_raw.trim().parse::<f64>() {
        Ok(v) if v.is_finite() => {
            let c = v.clamp(0.0, 100.0);
            if c.fract() == 0.0 { format!("{}", c as i64) } else { format!("{c}") }
        }
        _ => "95".to_string(),
    };
    let resp_cache_v: Option<String> =
        fget(&f, "response_cache").filter(|v| matches!(*v, "off" | "optin" | "on")).map(str::to_string);
    let rcache_model_v: Option<String> = fget(&f, "rcache_embed_model").map(|em| em.trim().chars().take(120).collect::<String>());
    let max_par_v: Option<String> = match fget(&f, "max_parallel") {
        Some(mp) => match mp.replace(',', ".").trim().parse::<f64>() {
            Ok(v) if v.is_finite() => Some((v.trunc().clamp(1.0, 1000.0) as i64).to_string()),
            _ => None,
        },
        None => None,
    };
    let public_v: String = match crate::proxy::util::validate_public_url(&fstr(&f, "public_url")) {
        Ok(v) => v,
        Err(e) => return err_go("/admin/settings", &e),
    };
    // „Nur über die öffentliche Adresse“: nie so speichern, dass sich der Admin gerade selbst aussperrt
    let strict_origin = fget(&f, "strict_origin").is_some_and(|v| !v.is_empty());
    if strict_origin {
        let want = url::Url::parse(&public_v).ok().map(|u| u.origin().ascii_serialization());
        if want.is_none() {
            return err_go("/admin/settings", "Dafür zuerst die öffentliche URL eintragen");
        }
        if req.header("origin").is_some_and(|o| Some(o) != want.as_deref()) {
            return err_go("/admin/settings", "Diese Seite dafür über die öffentliche URL öffnen – sonst sperrst du dich aus");
        }
    }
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
    let vat_pct_v = fmt_g(vp);
    let vf_v: Option<String> = {
        let vf = fstr(&f, "vat_from").trim().to_string();
        if VAT_FROM_RE.is_match(&vf) { Some(vf) } else { None }
    };
    // Datenresidenz-Pflicht (global)
    let geo_v: Option<String> = match fget(&f, "default_required_geo") {
        None => None,
        Some(v) => {
            let t = v.trim().to_lowercase();
            if t.is_empty() {
                Some(String::new())
            } else if let Some(g) = crate::core::geo::norm(&t) {
                Some(g.to_string())
            } else {
                return err_go("/admin/settings", &format!("Unbekannte Datenresidenz „{v}“"));
            }
        }
    };
    // Altes Auswahlfeld: "1"/"" = ja, "0" = nein. Neuer Schalter: fehlt im vollen Formular = aus.
    let keys_ss_v: Option<String> = match fget(&f, "keys_self_service") {
        Some(v) => Some(if v.trim() == "0" { "0" } else { "1" }.to_string()),
        None if full_form => Some("0".to_string()),
        None => None,
    };
    let max_keys_v: Option<String> = match fget(&f, "max_keys_per_user") {
        None => None,
        Some(v) => {
            let t = v.trim();
            if t.is_empty() {
                Some(String::new())
            } else if let Ok(n) = t.parse::<i64>() {
                if !(1..=10000).contains(&n) {
                    return err_go("/admin/settings", "Max. Keys muss zwischen 1 und 10000 liegen (leer = unbegrenzt)");
                }
                Some(n.to_string())
            } else {
                return err_go("/admin/settings", "Max. Keys muss eine ganze Zahl sein (leer = unbegrenzt)");
            }
        }
    };

    // Standardsprache (Feld fehlt → unverändert; nur de/en)
    let lang_v: Option<&str> = fget(&f, "default_lang").map(|v| if v.trim().eq_ignore_ascii_case("en") { "en" } else { "de" });
    // Deklarativ verwaltete Einstellungen werden nicht überschrieben (Sperre).
    {
        let managed_keys: Vec<&str> = ["site_name", "default_lang", "registration_open", "login_required", "strict_origin", "grace_days", "billing_mode", "fee_currency", "price_currency", "default_sort", "route_cache_rate", "response_cache", "rcache_embed_model", "max_parallel", "public_url", "vat_pct", "vat_from", "default_required_geo", "keys_self_service", "max_keys_per_user", "org_min_group"]
            .into_iter()
            .filter(|k| crate::ext::v3::declarative::is_managed("setting", k))
            .collect();
        if !managed_keys.is_empty() {
            return err_go("/admin/settings", &crate::ext::v3::declarative::managed_msg("setting", &managed_keys.join(", ")));
        }
    }
    // --- Schreiben (alle Prüfungen bestanden) -------------------------------------------------------
    db::set_setting("site_name", &site_v);
    if let Some(v) = lang_v {
        db::set_setting("default_lang", v);
    }
    let mut changed_flags = serde_json::Map::new();
    for (k, v) in mods_v.iter().copied().chain([("codes_enabled", codes_v), ("privacy_hide_user_costs", privacy_v), ("org_user_detail", detail_v)]) {
        if let Some(v) = v {
            if db::get_setting(k) != v {
                changed_flags.insert(k.to_string(), json!(v));
            }
            db::set_setting(k, v);
        }
    }
    if let Some(v) = &min_group_v {
        db::set_setting("org_min_group", v);
    }
    db::set_setting("registration_open", if reg_open { "1" } else { "0" });
    db::set_setting("login_required", if login_req { "1" } else { "0" });
    db::set_setting("strict_origin", if strict_origin { "1" } else { "0" });
    if let Some(v) = &gd_v {
        db::set_setting("grace_days", v);
    }
    db::set_setting("billing_mode", mode);
    db::set_setting("fee_currency", &fee_cur_v);
    db::set_setting("price_currency", &price_cur_v);
    db::set_setting("default_sort", ds_v);
    db::set_setting("route_cache_rate", &cr_v);
    if let Some(v) = &resp_cache_v {
        db::set_setting("response_cache", v);
    }
    if let Some(v) = &rcache_model_v {
        db::set_setting("rcache_embed_model", v);
    }
    if let Some(v) = &max_par_v {
        db::set_setting("max_parallel", v);
    }
    db::set_setting("public_url", &public_v);
    let old = (db::get_setting("vat_pct"), db::get_setting("vat_from"));
    db::set_setting("vat_pct", &vat_pct_v);
    if let Some(v) = &vf_v {
        db::set_setting("vat_from", v);
    }
    let new = (db::get_setting("vat_pct"), db::get_setting("vat_from"));
    if old != new {
        db::audit("vat_change", json!({"from": old, "to": new}), Some(u.i64("id")));
    }
    if let Some(v) = &geo_v {
        db::set_setting("default_required_geo", v);
    }
    if let Some(v) = &keys_ss_v {
        db::set_setting("keys_self_service", v);
    }
    if let Some(v) = &max_keys_v {
        db::set_setting("max_keys_per_user", v);
    }

    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    crate::core::models::invalidate_rule_cache();
    db::audit("settings_save", json!({"flags": changed_flags}), Some(u.i64("id")));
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
