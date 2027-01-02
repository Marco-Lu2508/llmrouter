//! Provider-Aktionen: OpenRouter-Seite & Abgleich, Ein-/Ausschalten, Löschen, Preis-Abgleich (Reprice).

use std::collections::BTreeSet;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::helpers::{admin, ctx, err_go, fall, fget, fstr, ok_go, page, parse_float, parse_int};
use crate::catalog;
use crate::db::{self, Row, RowExt};
use crate::openrouter;
use crate::state::AppState;
use crate::ui::req::{ReqInfo, parse_urlencoded};
use crate::{admin_upstream, bedrock, provider_sync};

/// OpenRouter-Zugang (Haupt-Provider vom Typ openrouter).
fn or_provider(pid: i64) -> Option<Row> {
    db::q1("SELECT * FROM providers WHERE id=? AND type='openrouter' AND via_id IS NULL", &[&pid])
}

/// GET /admin/providers/{pid}/openrouter
pub async fn or_page(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = or_provider(pid) else {
        return err_go("/admin/providers", "OpenRouter-Zugang nicht gefunden");
    };
    let key = p.opt_str("api_key_enc").filter(|v| !v.is_empty()).map(|v| crate::security::decrypt(Some(v)));
    let (info, kerr, cred) = match &key {
        Some(k) => {
            let (info, kerr) = openrouter::account::check_key(&state.0.client, k).await;
            let cred = if kerr.is_none() { openrouter::account::credits(&state.0.client, k).await } else { None };
            (info, kerr, cred)
        }
        None => (None, Some("Noch kein Key eingetragen".to_string()), None),
    };
    let st = openrouter::stats(&p);
    let excl = openrouter::excluded(&p);
    let kids: Vec<Row> = db::q(
        "SELECT p.*, (SELECT COUNT(*) FROM routes r WHERE r.provider_id=p.id AND r.enabled=1) nr, \
         (SELECT COUNT(DISTINCT r.model_id) FROM routes r WHERE r.provider_id=p.id AND r.enabled=1) nm \
         FROM providers p WHERE p.via_id=?",
        &[&pid],
    );
    let kids_by: std::collections::HashMap<String, Row> =
        kids.into_iter()
            .filter_map(|c| {
                let k = c.opt_str("or_slug")?.to_string();
                Some((k, c))
            })
            .collect();
    let stat_provs = st.get("providers").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut slugs: BTreeSet<String> = stat_provs.keys().cloned().collect();
    slugs.extend(kids_by.keys().cloned());
    slugs.extend(excl.iter().cloned());
    let direct = openrouter::default_exclude();
    let mut prov: Vec<(bool, i64, String, Value)> = Vec::new();
    for slug in &slugs {
        let x = stat_provs.get(slug);
        let c = kids_by.get(slug);
        let name = c
            .and_then(|c| c.opt_str("label").filter(|l| !l.is_empty()).map(str::to_string))
            .or_else(|| x.and_then(|x| x.get("name")).and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| slug.clone());
        let routes = c.map(|c| c.i64("nr")).unwrap_or(0);
        let is_excl = excl.contains(slug);
        let row = json!({
            "slug": slug, "name": name,
            "endpoints": x.and_then(|x| x.get("endpoints")).cloned().unwrap_or(json!(0)),
            "routes": routes, "models": c.map(|c| c.i64("nm")).unwrap_or(0),
            "excluded": is_excl, "direct": direct.contains(slug),
            "pname": c.map(|c| c.str("name").to_string()).unwrap_or_else(|| slug.clone()),
        });
        prov.push((is_excl, routes, name.to_lowercase(), row));
    }
    // Python: sort by (excluded, -routes, name.lower())
    prov.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    let prov: Vec<Value> = prov.into_iter().map(|t| t.3).collect();
    let fee = openrouter::fee_pct(p.opt_f64("fee_pct"));
    let c = ctx(vec![
        ("p", Value::Object(p.clone())),
        ("info", info.map(Value::Object).unwrap_or(Value::Null)),
        ("kerr", json!(kerr)),
        ("cred", cred.map(Value::Object).unwrap_or(Value::Null)),
        ("st", Value::Object(st)),
        ("prov", Value::Array(prov)),
        ("running", json!(openrouter::sync::running(pid))),
        ("fee", json!(fee)),
        ("oo", Value::Object(openrouter::opts(&p))),
    ]);
    page(&req, &u, &s, "admin/openrouter.html", c)
}

/// POST /admin/providers/{pid}/openrouter – Ausschlüsse, Umfang, Gebühr, Optionen speichern.
pub async fn or_save(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = or_provider(pid) else {
        return err_go("/admin/providers", "OpenRouter-Zugang nicht gefunden");
    };
    let known: BTreeSet<String> = fall(&f, "known").into_iter().map(str::to_string).collect();
    let inc: BTreeSet<String> = fall(&f, "inc").into_iter().map(str::to_string).collect();
    let excl: Vec<String> = known.difference(&inc).cloned().collect();
    let scope = if fget(&f, "scope") == Some("existing") { "existing" } else { "all" };
    let fee_in = fstr(&f, "fee_pct").replace(',', ".");
    let fee_src = if fee_in.trim().is_empty() { p.opt_f64("fee_pct") } else { parse_float(&fee_in).or(p.opt_f64("fee_pct")) };
    let fee = openrouter::fee_pct(fee_src);
    let no4bit = super::helpers::fbool(&f, "no4bit");
    let oo = json!({"no4bit": no4bit});
    let excl_json = serde_json::to_string(&excl).unwrap_or_else(|_| "[]".into());
    db::ex(
        "UPDATE providers SET or_exclude=?, or_scope=?, fee_pct=?, or_opts=? WHERE id=?",
        &[&excl_json, &scope, &fee, &oo.to_string(), &pid],
    );
    db::audit(
        "openrouter_settings",
        json!({"excluded": excl, "scope": scope, "fee": fee, "no4bit": no4bit}),
        Some(u.i64("id")),
    );
    let started = p.bool("enabled") && p.opt_str("api_key_enc").is_some_and(|v| !v.is_empty())
        && openrouter::sync::start(state.clone(), pid);
    let msg = if started { "Gespeichert – Abgleich läuft" } else { "Gespeichert" };
    ok_go(&format!("/admin/providers/{pid}/openrouter"), msg)
}

/// POST /admin/providers/{pid}/openrouter/sync – Abgleich sofort anstoßen.
pub async fn or_sync(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let here = format!("/admin/providers/{pid}/openrouter");
    let Some(p) = or_provider(pid) else {
        return err_go("/admin/providers", "OpenRouter-Zugang nicht gefunden");
    };
    if p.opt_str("api_key_enc").is_none_or(|v| v.is_empty()) {
        return err_go(&here, "Erst einen Key eintragen");
    }
    if !p.bool("enabled") {
        return err_go(&here, "Zugang ist deaktiviert (Not-Aus) – erst aktivieren");
    }
    let ok = openrouter::sync::start(state.clone(), pid);
    ok_go(&here, if ok { "Abgleich läuft (≈ 1 Minute)" } else { "Abgleich läuft schon" })
}

/// POST /admin/providers/{pid}/toggle – Provider ein-/ausschalten (Not-Aus).
pub async fn toggle(req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(m) = db::q1("SELECT name FROM providers WHERE id=?", &[&pid]).and_then(|r| crate::ext::v3::declarative::locked("provider", r.str("name"))) {
        return err_go("/admin/providers", &m);
    }
    db::ex("UPDATE providers SET enabled=1-enabled WHERE id=?", &[&pid]);
    db::audit("provider_toggle", json!({"id": pid}), Some(u.i64("id")));
    ok_go("/admin/providers", "Provider umgeschaltet")
}

/// POST /admin/providers/{pid}/delete – Provider mit Routen löschen (OpenRouter-Kinder mit).
pub async fn delete(req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT name, label FROM providers WHERE id=?", &[&pid]) else {
        return err_go("/admin/providers", "Provider nicht gefunden");
    };
    if let Some(m) = crate::ext::v3::declarative::locked("provider", p.str("name")) {
        return err_go("/admin/providers", &m);
    }
    for ch in db::q("SELECT id FROM providers WHERE via_id=?", &[&pid]) {
        db::ex("DELETE FROM routes WHERE provider_id=?", &[&ch.i64("id")]);
        db::ex("DELETE FROM providers WHERE id=?", &[&ch.i64("id")]);
        crate::funds::forget(ch.i64("id"));
    }
    db::ex("DELETE FROM routes WHERE provider_id=?", &[&pid]);
    db::ex("DELETE FROM providers WHERE id=?", &[&pid]);
    crate::funds::forget(pid);
    // Modelle ohne Provider mit entfernen (Verbrauchsdaten in usage bleiben erhalten)
    db::ex("DELETE FROM models WHERE id NOT IN (SELECT model_id FROM routes)", &[]);
    db::audit("provider_delete", json!({"id": pid, "name": p.str("name")}), Some(u.i64("id")));
    let label = p.opt_str("label").filter(|l| !l.is_empty()).unwrap_or(p.str("name"));
    ok_go("/admin/providers", &format!("{label} gelöscht"))
}

/// POST /admin/providers/{pid}/reprice – Routen mit aktuellen Katalogpreisen aktualisieren (Marge in %).
pub async fn reprice(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let margin_raw = fget(&f, "margin").filter(|v| !v.is_empty()).unwrap_or("0");
    let Some(margin) = parse_float(margin_raw) else {
        return err_go("/admin/providers", "Marge ungültig");
    };
    let mf = 1.0 + margin / 100.0;
    let m2 = |v: Option<f64>| v.map(|x| x * mf);
    let cat = catalog::load(&state).await;
    let p = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]);
    if p.as_ref().is_some_and(|p| p.str("type") == "kiro") {
        return ok_go(
            "/admin/providers",
            "Kiro rechnet in Credits pro Request ab, nicht pro Token – keine Listenpreise zum Abgleichen",
        );
    }
    if p.as_ref().is_some_and(|p| p.str("type") == "bedrock") {
        let res: Value = bedrock::sync_prices(&state.0.client).await;
        let routes = res.get("routes").and_then(Value::as_i64).unwrap_or(0);
        let changes = res.get("price_changes").and_then(Value::as_i64).unwrap_or(0);
        db::audit("provider_reprice", json!({"provider": pid, "routes": routes}), Some(u.i64("id")));
        return ok_go(
            "/admin/providers",
            &format!("{routes} Bedrock-Preise aus der AWS-Preisliste geprüft, {changes} geändert"),
        );
    }
    if p.as_ref().is_some_and(|p| p.str("type") == "azure") {
        let res: Value = crate::azure::sync_prices(&state.0.client).await;
        let routes = res.get("routes").and_then(Value::as_i64).unwrap_or(0);
        let changes = res.get("price_changes").and_then(Value::as_i64).unwrap_or(0);
        db::audit("provider_reprice", json!({"provider": pid, "routes": routes}), Some(u.i64("id")));
        return ok_go(
            "/admin/providers",
            &format!("{routes} Azure-Preise aus der Retail-API geprüft, {changes} geändert"),
        );
    }
    if p.as_ref().is_some_and(|p| p.str("type") == "vertex") {
        let res = crate::vertex::sync();
        let n = res["updated"].as_i64().unwrap_or(0) + res["new"].as_i64().unwrap_or(0);
        db::audit("provider_reprice", json!({"provider": pid, "routes": n}), Some(u.i64("id")));
        return ok_go("/admin/providers", &format!("{n} Vertex-Preise nach Googles Preisliste gesetzt"));
    }
    let ups: Vec<Value> = match &p {
        Some(p) => admin_upstream::fetch_upstream_models(&state, p).await.0,
        None => Vec::new(),
    };
    // Provider mit eigenen Preisen (DeepInfra-Stil) → diese gelten
    let own: std::collections::HashMap<String, &Value> = ups
        .iter()
        .filter(|x| nonempty(x.get("tags")) && x.get("pin").is_some_and(|v| !v.is_null()))
        .filter_map(|x| x.get("id").and_then(Value::as_str).map(|id| (id.to_string(), x)))
        .collect();
    let mut n = 0i64;
    for r in db::q("SELECT r.id, m.slug, r.upstream_model FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=?", &[&pid]) {
        let up = r.str("upstream_model");
        if let Some(o) = own.get(up) {
            let pin = o.get("pin").and_then(Value::as_f64).unwrap_or(0.0);
            let pout_raw = if o.get("kind").and_then(Value::as_str) == Some("embed") {
                0.0
            } else {
                o.get("pout").and_then(Value::as_f64).unwrap_or(0.0)
            };
            let pcr = o.get("pcr").and_then(Value::as_f64);
            db::ex(
                "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=NULL, long_threshold=NULL, \
                 price_in_long=NULL, price_out_long=NULL, price_cache_read_long=NULL, price_cache_write_long=NULL WHERE id=?",
                &[&(pin * mf), &(pout_raw * mf), &m2(pcr), &r.i64("id")],
            );
            n += 1;
            continue;
        }
        let slug = r.str("slug");
        let Some(c) = cat.by_slug.get(slug).cloned().or_else(|| catalog::match_in(&cat, up)) else {
            continue;
        };
        db::ex(
            "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=?, long_threshold=?, price_in_long=?, \
             price_out_long=?, price_cache_read_long=?, price_cache_write_long=? WHERE id=?",
            &[
                &(c.f64("price_in") * mf), &(c.f64("price_out") * mf),
                &m2(c.opt_f64("price_cache_read")), &m2(c.opt_f64("price_cache_write")),
                &c.opt_i64("long_threshold"), &m2(c.opt_f64("price_in_long")), &m2(c.opt_f64("price_out_long")),
                &m2(c.opt_f64("price_cache_read_long")), &m2(c.opt_f64("price_cache_write_long")), &r.i64("id"),
            ],
        );
        n += 1;
    }
    provider_sync::sync_deepinfra(&state).await;
    db::audit("provider_reprice", json!({"provider": pid, "routes": n, "factor": mf}), Some(u.i64("id")));
    ok_go("/admin/providers", &format!("{n} Preise aktualisiert"))
}

/// Ist ein JSON-Wert truthy (Python-Semantik)?
pub fn nonempty(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

// --- Multi-Key-Pooling + Provider-Test (feat-routing) --------------------------------------

/// POST /admin/providers/{pid}/keys – Pool-Key hinzufügen (verschlüsselt, nur Admin + CSRF).
pub async fn pool_key_add(req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if db::q1("SELECT 1 FROM providers WHERE id=?", &[&pid]).is_none() {
        return err_go("/admin/providers", "Provider nicht gefunden");
    }
    let plain = fstr(&f, "api_key");
    let weight = parse_int(&fstr(&f, "weight")).unwrap_or(1).clamp(1, 1000);
    match crate::provider_keys::add_key(pid, &fstr(&f, "label"), &plain, weight) {
        Ok(_) => {
            db::audit("provider_key_add", json!({"provider": pid, "weight": weight}), Some(u.i64("id")));
            ok_go("/admin/providers", "Pool-Key hinzugefügt")
        }
        Err(e) => err_go("/admin/providers", &e),
    }
}

/// POST /admin/providers/{pid}/keys/{kid}/toggle – Pool-Key ein-/ausschalten.
pub async fn pool_key_toggle(req: ReqInfo, Path((pid, kid)): Path<(i64, i64)>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if db::q1("SELECT 1 FROM provider_keys WHERE id=? AND provider_id=?", &[&kid, &pid]).is_none() {
        return err_go("/admin/providers", "Pool-Key nicht gefunden");
    }
    crate::provider_keys::toggle_key(kid);
    db::audit("provider_key_toggle", json!({"provider": pid, "key": kid}), Some(u.i64("id")));
    ok_go("/admin/providers", "Pool-Key umgeschaltet")
}

/// POST /admin/providers/{pid}/keys/{kid}/delete – Pool-Key löschen.
pub async fn pool_key_delete(req: ReqInfo, Path((pid, kid)): Path<(i64, i64)>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if db::q1("SELECT 1 FROM provider_keys WHERE id=? AND provider_id=?", &[&kid, &pid]).is_none() {
        return err_go("/admin/providers", "Pool-Key nicht gefunden");
    }
    crate::provider_keys::delete_key(kid);
    db::audit("provider_key_delete", json!({"provider": pid, "key": kid}), Some(u.i64("id")));
    ok_go("/admin/providers", "Pool-Key gelöscht")
}

/// POST /admin/providers/{pid}/test – kostenloser Konnektivitäts- & Auth-Check als JSON.
/// Kein Inferenz-Call (nur GET /models bzw. Token-/Config-Check), CSRF per Formularfeld
/// oder `x-csrf-token`-Header (für den „Testen“-Button im UI).
pub async fn provider_test(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"ok": false, "status": 404, "latency_ms": 0, "models": 0, "message": "Provider nicht gefunden"}))).into_response();
    };
    let t = crate::provider_keys::test_provider(&state, &p).await;
    db::audit("provider_test", json!({"provider": pid, "ok": t.ok, "status": t.status, "models": t.models}), Some(u.i64("id")));
    axum::Json(json!({
        "ok": t.ok,
        "status": t.status,
        "latency_ms": t.latency_ms,
        "models": t.models,
        "message": t.message,
    }))
    .into_response()
}
