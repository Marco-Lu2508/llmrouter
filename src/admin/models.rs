//! Modelle & Routen: Liste, Anlegen, Detail, Bearbeiten, Löschen, Bulk, Zusammenführen, Routen (Provider-Zuordnung).

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use chrono::{NaiveDate, TimeZone, Utc};
use serde_json::{Map, Value, json};

use super::helpers::{Form, admin, arr, ctx, err_go, fall, fget, fstr, ok_go, opt_float, page, parse_int};
use crate::core;
use crate::core::stats::route_stats;
use crate::db::{self, Row, RowExt};
use crate::ui::req::{ReqInfo, parse_urlencoded};

/// `or`-Free-Route (OpenRouter-Gratis-Endpoint): Preis 0 ist hier sachlich richtig.
fn is_or_free(upstream: &str, ptype: &str) -> bool {
    ptype == "openrouter" && crate::openrouter::free::is_free_up(upstream)
}

/// Spalten, die `price_lock` schützt (wie im Trigger `route_price_lock`).
const PRICE_COLS: [&str; 9] = [
    "price_in", "price_out", "price_cache_read", "price_cache_write", "long_threshold", "price_in_long", "price_out_long", "price_cache_read_long",
    "price_cache_write_long",
];

/// Preis-Eingabe einer Route lesen: `Ok(None)` = Feld leer (nicht angegeben), `Ok(Some(v))` =
/// gültige Zahl, `Err` = ungültige Eingabe. Leere/ungültige Preise dürfen NIE still zu 0 werden.
fn parse_route_price(f: &Form, k: &str) -> Result<Option<f64>, String> {
    let raw = fstr(f, k);
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match opt_float(t) {
        Some(v) if v.is_finite() && v >= 0.0 => Ok(Some(v)),
        _ => Err(format!("Preis {k} ungültig: „{raw}“ (Zahl ≥ 0 erwartet)")),
    }
}

/// Prüft (pin, pout) einer NICHT freien Route: beide müssen > 0 sein, sonst Fehlertext.
/// Explizites `0` ist nur mit OR-Free-Endpoint bzw. freiem Feld erlaubt (siehe Aufrufer).
fn priced_or_error(pin: Option<f64>, pout: Option<f64>, free_ok: bool) -> Result<(f64, f64), String> {
    match (pin, pout) {
        (Some(a), Some(b)) if a > 0.0 && b > 0.0 => Ok((a, b)),
        (None | Some(0.0), None | Some(0.0)) if free_ok => Ok((0.0, 0.0)),
        _ => Err(
            "Preise fehlen oder sind 0 – bitte Input-/Output-Preis > 0 eintragen \
             (0 nur für OR-Free-Endpoints bzw. mit Häkchen „kostenlos“)"
                .into(),
        ),
    }
}

/// `int(s)` wenn nicht leer, sonst None (Python: `int(x) if x.strip() else None`).
fn opt_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() { None } else { parse_int(t) }
}

/// Datum `JJJJ-MM-TT` → 00:00 UTC als Unix-Zeit (Python `strptime(...).replace(tzinfo=utc)`).
fn utc_midnight(s: &str) -> Option<f64> {
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    Some(Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0)?).timestamp() as f64)
}

/// GET /admin/models?q=…
pub async fn list(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let q = req.query_param("q").unwrap_or("").to_string();
    let rows: Vec<Row> = db::q(
        "SELECT m.*, (SELECT GROUP_CONCAT(p.name, ', ') FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.model_id=m.id) provs, \
         (SELECT COUNT(*) FROM routes r WHERE r.model_id=m.id) nroutes FROM models m ORDER BY slug",
        &[],
    )
    .into_iter()
    .filter(|r| q.is_empty() || format!("{} {}", r.str("slug"), r.opt_str("name").unwrap_or("")).to_lowercase().contains(&q.to_lowercase()))
    .collect();
    let providers = db::q("SELECT * FROM providers ORDER BY name", &[]);
    let c = ctx(vec![("rows", arr(rows)), ("q", json!(q)), ("providers", arr(providers))]);
    page(&req, &u, &s, "admin/models.html", c)
}

/// POST /admin/models – neues Modell (optional mit erster Route).
/// Preise der ersten Route werden VOR dem Anlegen des Modells validiert: eine aktivierte Route
/// mit 0/0-Preis rechnete kostenlos ab – das darf nie still passieren (explizites 0 nur für
/// OR-Free-Endpoints bzw. mit „kostenlos“-Feld).
pub async fn create(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let slug = core::models::clean_slug(fget(&f, "slug"));
    let Some(slug) = slug else {
        return err_go("/admin/models", "Slug im Format autor/modell (a–z, 0–9, . _ - :), z. B. openai/gpt-5");
    };
    if db::q1("SELECT 1 FROM models WHERE slug=?", &[&slug]).is_some() {
        return err_go("/admin/models", "Slug existiert schon");
    }
    let name = fstr(&f, "name").trim().to_string();
    let name = if name.is_empty() { slug.clone() } else { name };
    let author = slug.split('/').next().unwrap_or("").to_string();
    let provider_id = parse_int(&fstr(&f, "provider_id")).unwrap_or(0);
    // Erstroute: Preise validieren, BEVOR das Modell angelegt wird (sonst bliebe ein halb
    // angelegtes Modell mit 0/0-Preis-Route zurück).
    let first_route: Option<(i64, String, f64, f64, Option<i64>)> = if provider_id != 0 {
        let up_in = fstr(&f, "upstream_model").trim().to_string();
        let up = if up_in.is_empty() { slug.rsplit('/').next().unwrap_or("").to_string() } else { up_in };
        let ptype = db::q1("SELECT type FROM providers WHERE id=?", &[&provider_id]).map(|r| r.str("type").to_string()).unwrap_or_default();
        let free_ok = super::helpers::fbool(&f, "free") || is_or_free(&up, &ptype);
        let pin_in = match parse_route_price(&f, "price_in") {
            Ok(v) => v,
            Err(e) => return err_go("/admin/models", &e),
        };
        let pout_in = match parse_route_price(&f, "price_out") {
            Ok(v) => v,
            Err(e) => return err_go("/admin/models", &e),
        };
        let (pin, pout) = match priced_or_error(pin_in, pout_in, free_ok) {
            Ok(v) => v,
            Err(e) => return err_go("/admin/models", &e),
        };
        let ctx_len = opt_int(&fstr(&f, "context_length"));
        Some((provider_id, up, pin, pout, ctx_len))
    } else {
        None
    };
    let mid = db::ex(
        "INSERT INTO models(slug, name, author, enabled, created_at) VALUES(?,?,?,1,?)",
        &[&slug, &name, &author, &db::now()],
    );
    if let Some((pid, up, pin, pout, ctx_len)) = first_route {
        db::ex(
            "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, context_length) VALUES(?,?,?,?,?,?)",
            &[&mid, &pid, &up, &pin, &pout, &ctx_len],
        );
    }
    let _ = u;
    ok_go(&format!("/admin/models/{mid}"), "Modell angelegt")
}

/// GET /admin/models/{mid}
pub async fn detail(req: ReqInfo, Path(mid): Path<i64>) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(m) = db::q1("SELECT * FROM models WHERE id=?", &[&mid]) else {
        return err_go("/admin/models", "Modell nicht gefunden");
    };
    let routes = db::q(
        "SELECT r.*, p.name pname, p.type ptype, p.enabled penabled FROM routes r JOIN providers p ON p.id=r.provider_id \
         WHERE r.model_id=? ORDER BY r.priority, r.id",
        &[&mid],
    );
    let mut stats = Map::new();
    for r in &routes {
        stats.insert(r.i64("id").to_string(), route_stats_json(r.i64("id")));
    }
    let providers = db::q("SELECT * FROM providers ORDER BY name", &[]);
    let c = ctx(vec![
        ("m", Value::Object(m)),
        ("routes", arr(routes)),
        ("providers", arr(providers)),
    ]);
    let mut c = super::tuples::ctx_mj(c);
    c.insert("stats".into(), super::tuples::IdMap::from_json(stats));
    super::helpers::page_v(&req, &u, &s, "admin/model.html", c)
}

/// `RouteStats` als JSON-Objekt mit denselben Feldnamen wie im Python-Dict.
fn route_stats_json(rid: i64) -> Value {
    let st = route_stats(rid);
    json!({
        "requests": st.requests, "tps": st.tps, "tps_now": st.tps_now, "latency_ms": st.latency_json(),
        "uptime": st.uptime, "counted": st.counted, "ok": st.ok, "fail_streak": st.fail_streak,
        "last_fail_ts": st.last_fail_ts, "last_ok": st.last_ok, "fail_lat": st.fail_lat,
    })
}

/// POST /admin/models/{mid} – Stammdaten.
pub async fn update(req: ReqInfo, Path(mid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(m) = crate::ext::v3::declarative::locked_id("model", mid) {
        return err_go(&format!("/admin/models/{mid}"), &m);
    }
    let here = format!("/admin/models/{mid}");
    let slug = core::models::clean_slug(fget(&f, "slug"));
    let Some(slug) = slug else {
        return err_go(&here, "Ungültiger Slug (autor/modell, a–z, 0–9, . _ - :)");
    };
    let name: String = fstr(&f, "name").trim().chars().take(120).collect();
    let name = if name.is_empty() { slug.clone() } else { name };
    let author_in: String = fstr(&f, "author").trim().chars().take(60).collect();
    let author = if author_in.is_empty() { slug.split('/').next().unwrap_or("").to_string() } else { author_in };
    let desc = fstr(&f, "description").trim().to_string();
    let desc_v: Option<String> = if desc.is_empty() { None } else { Some(desc) };
    let al = fstr(&f, "aliases").trim().to_string();
    let al_v: Option<String> = if al.is_empty() { None } else { Some(al) };
    let im = fstr(&f, "input_modalities").trim().to_string();
    let im = if im.is_empty() { "text".to_string() } else { im };
    let enabled = fbool_int(&f, "enabled");
    // Ohne Feld (API-Posts) bleibt der Bestand.
    let subs = match fget(&f, "fallback_models").map(|v| core::models::check_substitutes(&slug, mid, v)) {
        Some(Err(why)) => return err_go(&here, &why),
        Some(Ok(v)) => Some(v),
        None => None,
    };
    let old_slug = db::q1("SELECT slug FROM models WHERE id=?", &[&mid]).map(|r| r.str("slug").to_string());
    db::ex(
        "UPDATE models SET slug=?, name=?, author=?, description=?, aliases=?, input_modalities=?, enabled=? WHERE id=?",
        &[&slug, &name, &author, &desc_v, &al_v, &im, &enabled, &mid],
    );
    if let Some(v) = &subs {
        db::ex("UPDATE models SET fallback_models=? WHERE id=?", &[v, &mid]);
    }
    if let Some(old) = old_slug.filter(|o| *o != slug) {
        core::models::rename_substitute(&old, &slug);
    }
    let rel = fstr(&f, "released_at").trim().to_string();
    let rel_v: Option<String> = if rel.is_empty() { None } else { Some(rel) };
    let sp = fstr(&f, "supported_params").trim().to_string();
    let sp_v: Option<String> = if sp.is_empty() { None } else { Some(sp) };
    db::ex("UPDATE models SET released_at=?, supported_params=? WHERE id=?", &[&rel_v, &sp_v, &mid]);
    ok_go(&here, "Gespeichert")
}

fn fbool_int(f: &[(String, String)], k: &str) -> i64 {
    super::helpers::fbool(f, k) as i64
}

/// POST /admin/models/{mid}/delete
pub async fn delete(req: ReqInfo, Path(mid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(m) = crate::ext::v3::declarative::locked_id("model", mid) {
        return err_go("/admin/models", &m);
    }
    db::ex("DELETE FROM models WHERE id=?", &[&mid]);
    ok_go("/admin/models", "Modell gelöscht")
}

/// POST /admin/models/bulk – Aktivieren/Deaktivieren/Löschen mehrerer Modelle.
pub async fn bulk(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let ids: Vec<i64> = fall(&f, "sel").into_iter().filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())).filter_map(|v| v.parse().ok()).collect();
    let locked_ids: Vec<i64> = ids.iter().copied().filter(|i| crate::ext::v3::declarative::is_managed_id("model", *i)).collect();
    if !locked_ids.is_empty() {
        return err_go("/admin/models", &crate::ext::v3::declarative::managed_msg("model", &locked_ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")));
    }
    let action = fstr(&f, "action");
    if ids.is_empty() {
        return err_go("/admin/models", "Nichts ausgewählt");
    }
    let ph = vec!["?"; ids.len()].join(",");
    let args: Vec<&dyn rusqlite::ToSql> = ids.iter().map(|i| i as &dyn rusqlite::ToSql).collect();
    match action.as_str() {
        "enable" => {
            db::ex_count(&format!("UPDATE models SET enabled=1 WHERE id IN ({ph})"), &args);
        }
        "disable" => {
            db::ex_count(&format!("UPDATE models SET enabled=0 WHERE id IN ({ph})"), &args);
        }
        "delete" => {
            db::ex_count(&format!("DELETE FROM models WHERE id IN ({ph})"), &args);
        }
        _ => {}
    }
    ok_go("/admin/models", &format!("{} Modell(e): {action}", ids.len()))
}

/// POST /admin/models/{mid}/merge – doppeltes Modell in ein anderes zusammenführen.
pub async fn merge(req: ReqInfo, Path(mid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let into = fstr(&f, "into");
    let here = format!("/admin/models/{mid}");
    if let Some(m) = crate::ext::v3::declarative::locked_id("model", mid) {
        return err_go(&here, &m);
    }
    let Some(dst) = db::q1("SELECT * FROM models WHERE slug=?", &[&into.trim()]) else {
        return err_go(&here, "Ziel-Modell nicht gefunden – genauen Slug angeben");
    };
    match core::models::merge_models(mid, dst.i64("id")) {
        Err(e) => err_go(&here, &e),
        Ok((moved, _)) => {
            db::audit("model_merge", json!({"from": mid, "into": dst.str("slug"), "moved": moved}), Some(u.i64("id")));
            ok_go(&format!("/admin/models/{}", dst.i64("id")), &format!("Zusammengeführt: {moved} Provider übernommen"))
        }
    }
}

/// POST /admin/models/{mid}/routes – Provider zu einem Modell hinzufügen.
/// Die Route wird aktiviert angelegt – Preise müssen daher > 0 sein (0 nur OR-Free bzw. „kostenlos“).
pub async fn route_add(req: ReqInfo, Path(mid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let here = format!("/admin/models/{mid}");
    let pid = parse_int(&fstr(&f, "provider_id"));
    let up = fstr(&f, "upstream_model");
    let (Some(pid), false) = (pid, up.is_empty()) else {
        return err_go(&here, "Pflichtfeld fehlt");
    };
    let ptype = db::q1("SELECT type FROM providers WHERE id=?", &[&pid]).map(|r| r.str("type").to_string()).unwrap_or_default();
    let free_ok = super::helpers::fbool(&f, "free") || is_or_free(up.trim(), &ptype);
    let pin_in = match parse_route_price(&f, "price_in") {
        Ok(v) => v,
        Err(e) => return err_go(&here, &e),
    };
    let pout_in = match parse_route_price(&f, "price_out") {
        Ok(v) => v,
        Err(e) => return err_go(&here, &e),
    };
    let (pin, pout) = match priced_or_error(pin_in, pout_in, free_ok) {
        Ok(v) => v,
        Err(e) => return err_go(&here, &e),
    };
    let ctx_len = opt_int(&fstr(&f, "context_length"));
    let max_out = opt_int(&fstr(&f, "max_output"));
    let prio = parse_int(&fstr(&f, "priority")).unwrap_or(0);
    db::ex(
        "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, context_length, max_output, priority, enabled) \
         VALUES(?,?,?,?,?,?,?,?,1)",
        &[&mid, &pid, &up.trim(), &pin, &pout, &ctx_len, &max_out, &prio],
    );
    ok_go(&here, "Provider hinzugefügt")
}

/// POST /admin/routes/{rid} – Route bearbeiten (Preise, Cache, Langer Kontext, Preisänderung ab Datum).
/// Eine AKTIVIERTE Route darf nicht auf 0/0-Preise gesetzt werden (würde kostenlos abrechnen) –
/// Deaktivierte Routen dürfen 0 behalten (z. B. beim Deaktivieren vor dem Preis-Erfinden). Erlaubt
/// bleibt 0/0 bei OR-Free-Endpoints bzw. explizitem „kostenlos“-Feld. Leere Felder behalten die
/// bestehenden Preise (kein stilles 0).
pub async fn route_update(req: ReqInfo, Path(rid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(r) = db::q1("SELECT * FROM routes WHERE id=?", &[&rid]) else {
        return err_go("/admin/models", "Route nicht gefunden");
    };
    {
        let mk = db::q1("SELECT slug FROM models WHERE id=?", &[&r.i64("model_id")]).map(|x| x.str("slug").to_string()).unwrap_or_default();
        let pk = db::q1("SELECT name FROM providers WHERE id=?", &[&r.i64("provider_id")]).map(|x| x.str("name").to_string()).unwrap_or_default();
        let rkey = format!("{mk}|{pk}|{}", r.str("upstream_model"));
        if let Some(m) = crate::ext::v3::declarative::locked("route", &rkey) {
            return err_go(&format!("/admin/models/{}", r.i64("model_id")), &m);
        }
    }
    let mid = r.i64("model_id");
    let here = format!("/admin/models/{mid}");
    // Preise validieren, BEVOR irgendetwas geschrieben wird (halbe Updates vermeiden).
    let enabled_new = super::helpers::fbool(&f, "enabled") as i64;
    let ptype = db::q1("SELECT type FROM providers WHERE id=?", &[&r.i64("provider_id")]).map(|x| x.str("type").to_string()).unwrap_or_default();
    let up_new = fstr(&f, "upstream_model").trim().to_string();
    let free_ok = super::helpers::fbool(&f, "free") || is_or_free(&up_new, &ptype);
    let pin_in = match parse_route_price(&f, "price_in") {
        Ok(v) => v,
        Err(e) => return err_go(&here, &e),
    };
    let pout_in = match parse_route_price(&f, "price_out") {
        Ok(v) => v,
        Err(e) => return err_go(&here, &e),
    };
    let pin_eff = pin_in.unwrap_or_else(|| r.f64("price_in"));
    let pout_eff = pout_in.unwrap_or_else(|| r.f64("price_out"));
    let (pin, pout) = if enabled_new != 0 {
        match priced_or_error(Some(pin_eff), Some(pout_eff), free_ok) {
            Ok(v) => v,
            Err(e) => return err_go(&here, &e),
        }
    } else {
        (pin_eff.max(0.0), pout_eff.max(0.0))
    };
    db::ex("UPDATE routes SET price_lock=0 WHERE id=?", &[&rid]); // sonst hielte der Trigger den alten Preis fest
    db::ex(
        "UPDATE routes SET upstream_model=?, price_in=?, price_out=?, context_length=?, max_output=?, priority=?, enabled=? WHERE id=?",
        &[
            &fstr(&f, "upstream_model").trim(), &pin, &pout,
            &opt_int(&fstr(&f, "context_length")), &opt_int(&fstr(&f, "max_output")),
            &parse_int(&fstr(&f, "priority")).unwrap_or(0), &(super::helpers::fbool(&f, "enabled") as i64), &rid,
        ],
    );
    db::ex(
        "UPDATE routes SET price_cache_read=?, price_cache_write=? WHERE id=?",
        &[&opt_float(&fstr(&f, "price_cache_read")), &opt_float(&fstr(&f, "price_cache_write")), &rid],
    );
    let thr = opt_float(&fstr(&f, "long_threshold")).filter(|t| *t != 0.0);
    let lg = |k: &str| -> Option<f64> { if thr.is_some() { opt_float(&fstr(&f, k)) } else { None } };
    db::ex(
        "UPDATE routes SET long_threshold=?, price_in_long=?, price_out_long=?, price_cache_read_long=?, price_cache_write_long=? WHERE id=?",
        &[
            &thr.map(|t| t as i64), &lg("price_in_long"), &lg("price_out_long"),
            &lg("price_cache_read_long"), &lg("price_cache_write_long"), &rid,
        ],
    );
    // Ein geänderter Preis ist ein eigener Preis. Das Formular zeigt nur sechs Stellen: Rundung ist keine Änderung.
    let after = db::q1("SELECT * FROM routes WHERE id=?", &[&rid]).unwrap_or_default();
    let own = PRICE_COLS.iter().any(|c| {
        let (a, b) = (r.opt_f64(c).unwrap_or(0.0), after.opt_f64(c).unwrap_or(0.0));
        (a - b).abs() > 1e-5 * a.abs().max(b.abs())
    });
    let keep = if fget(&f, "price_lock_form").is_some() { super::helpers::fbool(&f, "price_lock") } else { r.i64("price_lock") != 0 };
    if own || keep {
        db::ex("UPDATE routes SET price_lock=1, discount=NULL WHERE id=?", &[&rid]);
    } else if ptype == "vertex" {
        crate::vertex::sync(); // gleich wieder Googles Preis
    }
    let change_raw = fstr(&f, "price_change_date");
    let at: Option<f64> = if change_raw.trim().is_empty() {
        None
    } else {
        match utc_midnight(change_raw.trim()) {
            Some(t) => Some(t),
            None => return err_go(&here, "Datum der Preisänderung: JJJJ-MM-TT"),
        }
    };
    let nin = if at.is_some() { opt_float(&fstr(&f, "price_in_next")) } else { None };
    let nout = if nin.is_some() { opt_float(&fstr(&f, "price_out_next")) } else { None };
    let ncr = if nin.is_some() { opt_float(&fstr(&f, "price_cache_read_next")) } else { None };
    let ncw = if nin.is_some() { opt_float(&fstr(&f, "price_cache_write_next")) } else { None };
    db::ex(
        "UPDATE routes SET price_change_at=?, price_in_next=?, price_out_next=?, price_cache_read_next=?, price_cache_write_next=? WHERE id=?",
        &[&if nin.is_some() { at } else { None }, &nin, &nout, &ncr, &ncw, &rid],
    );
    ok_go(&here, if own { "Route gespeichert. Dein Preis bleibt, der automatische Abgleich ändert ihn nicht mehr." } else { "Route gespeichert" })
}

/// POST /admin/routes/{rid}/delete
pub async fn route_delete(req: ReqInfo, Path(rid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(r0) = db::q1("SELECT r.upstream_model AS up, m.slug AS ms, p.name AS pn FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id WHERE r.id=?", &[&rid]) {
        let rkey = format!("{}|{}|{}", r0.str("ms"), r0.str("pn"), r0.str("up"));
        if let Some(m) = crate::ext::v3::declarative::locked("route", &rkey) {
            return err_go("/admin/models", &m);
        }
    }
    let r = db::q1("SELECT model_id FROM routes WHERE id=?", &[&rid]);
    db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
    let url = match r {
        Some(r) => format!("/admin/models/{}", r.i64("model_id")),
        None => "/admin/models".to_string(),
    };
    ok_go(&url, "Route gelöscht")
}

#[allow(dead_code)]
fn _keep(_: Row, _: Option<Value>) {}
