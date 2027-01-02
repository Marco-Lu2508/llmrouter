//! Public & Private Route Controls (z. B. `/admin` nur aus internen Netzen) und die
//! Admin-Ansicht der adaptiven Verteilung (`/admin/routing`).

use std::net::IpAddr;


/// Prüft, ob eine IP ein privates/lokales/WireGuard-Netz ist (entpackt IPv4-mapped IPv6).
pub fn is_private_ip(ip_s: &str) -> bool {
    let Ok(ip) = ip_s.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    }
}

fn is_admin_path(path: &str) -> bool {
    path.starts_with("/admin")
        || path.starts_with("/api/v1/admin")
        || path.starts_with("/docs/admin")
        || path.starts_with("/api/agents")
        || path.starts_with("/internal/")
        || path.starts_with("/metrics")
        || path.starts_with("/scim/")
        || path.starts_with("/passthrough/")
}

/// Globale Middleware für `admin_private_only=1` (läuft nach `client_ip_layer`).
pub async fn route_control_layer(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let path = req.uri().path();
    if is_admin_path(path) && !allowed(path, crate::ext::security_ext::current_ip().as_deref().unwrap_or("")) {
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": {"message": "Admin-Zugriff nur aus internem Netz erlaubt"}})),
        ));
    }
    next.run(req).await
}

/// Prüft, ob `path` für `client_ip` nach `admin_private_only`-Einstellung erreichbar ist.
pub fn allowed(path: &str, client_ip: &str) -> bool {
    if is_admin_path(path) && db::get_setting("admin_private_only") == "1" {
        return is_private_ip(client_ip);
    }
    true
}

// --- Adaptive Routing: Admin-Ansicht (/admin/routing) ---------------------------------------

// Dieser Teil der Datei zeigt die Gewichte der adaptiven Verteilung und die
// Schalter (global, je Modell, Erkundung, Preis-Toleranz, Cache-Grenzen).
// Reine Anzeige + Formular mit CSRF; Schreibzugriffe laufen über `db::audit`.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::core::Route;
use crate::core::adaptive;
use crate::db::{self, Row, RowExt};
use crate::ui::{self, ReqInfo};

fn admin_or_deny(info: &ReqInfo) -> Result<(Row, crate::security::Session), Response> {
    let (u, s) = ui::need_user(info, true, None)?;
    if u.str("role") != "admin" {
        return Err((StatusCode::FORBIDDEN, "Admin erforderlich").into_response());
    }
    Ok((u, s))
}

fn route_rows() -> Vec<Value> {
    let now = db::now();
    let p = adaptive::params();
    let rs: Vec<Route> = db::q(
        "SELECT r.id route_id, r.provider_id, r.upstream_model, r.priority, r.weight, \
         p.name pname, m.slug mslug FROM routes r JOIN providers p ON p.id=r.provider_id \
         JOIN models m ON m.id=r.model_id WHERE r.enabled=1 AND p.enabled=1 ORDER BY m.slug, r.priority, r.id LIMIT 500",
        &[],
    )
    .iter()
    .map(Route::from_row)
    .collect();
    adaptive::views(&rs, now, &p)
        .into_iter()
        .map(|v| {
            let r = rs.iter().find(|x| x.route_id == v.route_id);
            json!({
                "route_id": v.route_id,
                "provider": r.map(|x| x.pname.clone()).unwrap_or_default(),
                "model": r.map(|x| x.mslug.clone()).unwrap_or_default(),
                "upstream": r.map(|x| x.upstream_model.clone()).unwrap_or_default(),
                "share": format!("{:.1}", v.share_pct),
                "weight": format!("{:.2}", v.weight),
                "samples": format!("{:.0}", v.samples),
                "err": format!("{:.0} %", v.err_rate * 100.0),
                "ttft": v.ttft_ms.map(|t| format!("{t:.0} ms")).unwrap_or_else(|| "–".into()),
                "tps": v.tps.map(|t| format!("{t:.1}")).unwrap_or_else(|| "–".into()),
                "cooling": v.cooling,
                "cold": v.cold,
                "n429": format!("{:.1}", v.n429),
            })
        })
        .collect()
}

fn key_rows() -> Vec<Value> {
    let now = db::now();
    let p = adaptive::params();
    adaptive::known_keys()
        .into_iter()
        .map(|(pid, kid)| {
            let (w, cold) = adaptive::key_weight(pid, kid, now, &p);
            let ent = adaptive::key_ent(pid, kid, now, &p);
            let label = db::q1("SELECT label FROM provider_keys WHERE id=?", &[&kid]).and_then(|r| r.opt_str("label").map(str::to_string)).unwrap_or_default();
            let pname = db::q1("SELECT name FROM providers WHERE id=?", &[&pid]).and_then(|r| r.opt_str("name").map(str::to_string)).unwrap_or_default();
            json!({
                "provider": pname,
                "key_id": kid,
                "label": if kid == 0 { "Primär".to_string() } else { label },
                "weight": format!("{w:.2}"),
                "samples": format!("{:.0}", ent.map(|e| e.eff).unwrap_or(0.0)),
                "err": format!("{:.0} %", ent.map(|e| e.err).unwrap_or(0.0) * 100.0),
                "cooling": ent.is_some_and(|e| e.cool_until > now),
                "cold": cold,
            })
        })
        .collect()
}

fn ctx(info: &ReqInfo) -> Map<String, Value> {
    let _ = info;
    let mut m: Map<String, Value> = Map::new();
    m.insert("title".into(), json!("Routing"));
    m.insert("active".into(), json!("routing"));
    m.insert(
        "cfg".into(),
        json!({
            "routing_mode": db::get_setting("routing_mode"),
            "adaptive_price_tolerance": db::get_setting("adaptive_price_tolerance"),
            "adaptive_explore_pct": db::get_setting("adaptive_explore_pct"),
            "adaptive_half_life_s": db::get_setting("adaptive_half_life_s"),
            "adaptive_min_samples": db::get_setting("adaptive_min_samples"),
            "rcache_max_ttl_s": db::get_setting("rcache_max_ttl_s"),
            "rcache_min_threshold": db::get_setting("rcache_min_threshold"),
            "response_cache": db::get_setting("response_cache"),
        }),
    );
    m.insert("rows".into(), json!(route_rows()));
    m.insert("keys".into(), json!(key_rows()));
    m.insert("mode".into(), json!(format!("{:?}", adaptive::global_mode())));
    m
}

/// GET /admin/routing – Gewichte und Schalter.
pub async fn page(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (u, s) = match admin_or_deny(&info) {
        Ok(v) => v,
        Err(r) => return r,
    };
    ui::render(&info, "ext/v3/routing.html", Some(&u), Some(&s), 200, ctx(&info))
}

/// POST /admin/routing – Einstellungen speichern (CSRF, auditiert).
pub async fn save(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Formular zu groß").into_response(),
    };
    let pairs: std::collections::HashMap<String, String> = url::form_urlencoded::parse(&bytes).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let (u, s) = match ui::need_user(&info, true, pairs.get("csrf").map(String::as_str)) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if u.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, "Admin erforderlich").into_response();
    }
    let get = |k: &str| pairs.get(k).map(|x| x.trim().to_string());
    let mut changed: Vec<Value> = Vec::new();
    let save_setting = |k: &str, v: &str, changed: &mut Vec<Value>| {
        db::set_setting(k, v);
        changed.push(json!(k));
    };
    if let Some(rm) = get("routing_mode")
        && matches!(rm.as_str(), "" | "default" | "off" | "adaptive" | "keys" | "both")
    {
        save_setting("routing_mode", &rm, &mut changed);
    }
    // Ungültiges nie still verwerfen: Der alte Wert bleibt, und die Seite nennt das Feld.
    let mut bad: Vec<Value> = Vec::new();
    let mut bad_model = String::new();
    for (k, lo, hi) in [
        ("adaptive_price_tolerance", 0.0, 100.0),
        ("adaptive_explore_pct", 0.0, 50.0),
        ("adaptive_half_life_s", 30.0, 86_400.0),
        ("adaptive_min_samples", 1.0, 10_000.0),
        ("rcache_min_threshold", 0.8, 0.9999),
        ("rcache_max_ttl_s", 10.0, 2_592_000.0),
    ] {
        let Some(raw) = get(k).map(|r| r.replace(',', ".")) else { continue };
        let whole = !matches!(k, "adaptive_min_samples" | "rcache_max_ttl_s") || raw.parse::<i64>().is_ok();
        match raw.parse::<f64>() {
            Ok(v) if whole && (lo..=hi).contains(&v) => save_setting(k, &raw, &mut changed),
            _ => bad.push(json!(k)),
        }
    }
    // Schalter je Modell: slug + Modus (leer = global zurücksetzen).
    if let (Some(slug), Some(mmode)) = (get("model_slug").filter(|s| !s.is_empty()), get("model_mode"))
        && matches!(mmode.as_str(), "" | "off" | "adaptive" | "keys" | "both")
    {
        let v: Option<String> = (!mmode.is_empty()).then(|| mmode.clone());
        if db::ex_count("UPDATE models SET adaptive_mode=? WHERE slug=?", &[&v, &slug]) == 0 {
            bad_model = slug.clone();
        } else {
            changed.push(json!(format!("model:{slug}")));
        }
    }
    db::audit("adaptive_routing_save", json!({ "fields": changed }), Some(u.i64("id")));
    let mut c = ctx(&info);
    if bad.is_empty() && bad_model.is_empty() {
        c.insert("msg".into(), json!("Gespeichert."));
    }
    c.insert("bad".into(), json!(bad));
    c.insert("bad_model".into(), json!(bad_model));
    ui::render(&info, "ext/v3/routing.html", Some(&u), Some(&s), 200, c)
}
