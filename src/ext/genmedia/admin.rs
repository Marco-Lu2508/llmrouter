//! Admin-Seite `/admin/genmedia`: Anbieter anlegen (Typ, Schlüssel, Standort/ZDR),
//! Modelle aus dem Anbieter-Katalog übernehmen, Preise und Fähigkeiten prüfen/ändern.
//! Alles landet als normale `providers`/`models`/`routes` – Budgets, Endpoints,
//! Access Groups und Statistik gelten sofort. Schreibzugriffe mit `db::audit`, Formulare
//! mit CSRF wie in `gw_mcp::pages`. Schlüssel werden nur als „gesetzt“ gezeigt.
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::caps::{self, Caps};
use crate::ext::genmedia::driver::driver_for;
use crate::security::encrypt;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

const TPL: &str = "ext/genmedia/admin.html";

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}
fn fg(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").trim().to_string()
}
fn mp_of(route: &Row) -> serde_json::Map<String, Value> {
    crate::media::pricing(route).unwrap_or_default()
}

fn provider_row(r: &Row) -> Value {
    let mut d = r.clone();
    let has_key = !r.str("api_key_enc").trim().is_empty();
    d.insert("has_key".into(), json!(has_key));
    d.remove("api_key_enc");
    let extra: Value = serde_json::from_str(r.str("extra_headers")).unwrap_or(Value::Null);
    let wh = extra.get("webhook_secret").and_then(Value::as_str).unwrap_or("");
    d.insert("has_webhook_secret".into(), json!(!wh.is_empty()));
    // Modelle dieser Route (nur genmedia) als JSON-Text für die Anzeige.
    Value::Object(d)
}

fn route_view(r: &Row) -> Value {
    let mp = mp_of(r);
    let caps_v = mp.get("gen_caps").cloned().unwrap_or(Value::Null);
    let price = mp.get("gen_price").cloned().unwrap_or(Value::Null);
    json!({
        "id": r.i64("id"), "upstream_model": r.str("upstream_model"),
        "model_slug": r.str("mslug"), "model_name": r.str("mname"),
        "enabled": r.i64("enabled"), "gen_caps": caps_v, "gen_price": price,
        "gen_caps_text": if caps_v.is_null() { String::new() } else { crate::pyjson::dumps(&caps_v) },
        "gen_price_text": if price.is_null() { String::new() } else { crate::pyjson::dumps(&price) },
    })
}

/// GET /admin/genmedia
async fn admin_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let providers: Vec<Value> = db::q("SELECT * FROM providers ORDER BY name", &[]).iter().map(provider_row).collect();
    let routes: Vec<Value> = db::q(
        "SELECT r.id, r.upstream_model, r.enabled, r.media_pricing, r.provider_id, m.slug mslug, m.name mname \\
         FROM routes r JOIN models m ON m.id=r.model_id WHERE COALESCE(r.media_pricing,'') LIKE '%gen_caps%' ORDER BY m.slug, r.upstream_model",
        &[],
    )
    .iter()
    .map(route_view)
    .collect();
    let drivers: Vec<Value> = crate::ext::genmedia::driver::known_drivers().iter().map(|d| json!({"id": d})).collect();
    let mut ctx = Row::new();
    ctx.insert("providers".into(), json!(providers));
    ctx.insert("routes".into(), json!(routes));
    ctx.insert("drivers".into(), json!(drivers));
    ctx.insert("storage_mb".into(), json!(db::get_setting("genmedia_storage_mb")));
    ctx.insert("retention_days".into(), json!(db::get_setting("genmedia_retention_days")));
    ui::render(&req, TPL, Some(&u), Some(&s), 200, ctx)
}

fn provider_route(pid: i64) -> Option<Row> {
    db::q1("SELECT * FROM providers WHERE id=?", &[&pid])
}

/// POST /admin/genmedia/provider/save – Anbieter anlegen/bearbeiten (Typ, Schlüssel, Standort/ZDR).
async fn provider_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/genmedia", None, Some(m));
    let id_s = fg(&f, "id");
    let pid: Option<i64> = if id_s.is_empty() { None } else { id_s.parse().ok() };
    let name = fg(&f, "name").to_lowercase();
    let label = fg(&f, "label");
    let ty = fg(&f, "type");
    let base_url = fg(&f, "base_url").trim_end_matches('/').to_string();
    let region = fg(&f, "region");
    let zdr_s = fg(&f, "zdr");
    let zdr: i64 = if zdr_s == "1" { 1 } else { 0 };
    let enabled: i64 = if fget(&f, "enabled").is_some_and(|v| !v.is_empty()) { 1 } else { 0 };
    let fee_s = fg(&f, "fee_pct");
    let fee: Option<f64> = if fee_s.is_empty() { None } else { fee_s.parse().ok() };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return err("Name: nur a–z, 0–9, - und _");
    }
    if driver_for(&ty).is_none() {
        return err("Unbekannter Treiber-Typ (erlaubt: higgsfield, fal, replicate)");
    }
    let Ok(parsed) = url::Url::parse(&base_url) else {
        return err("Basis-URL ist ungültig");
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return err("Basis-URL muss mit https:// beginnen");
    }
    if let Err(why) = crate::net::public::check_url(&parsed) {
        return err(&format!("Basis-URL-Ziel ist nicht erlaubt ({why})"));
    }
    let api_key = fg(&f, "api_key");
    let wh_secret = fg(&f, "webhook_secret");
    let now = db::now();
    let label_opt = (!label.is_empty()).then(|| label.clone());
    let region_opt = (!region.is_empty()).then(|| region.clone());
    if let Some(pid) = pid {
        let Some(old) = provider_route(pid) else { return err("Anbieter nicht gefunden") };
        if let Some(dup) = db::q1("SELECT id FROM providers WHERE name=?", &[&name])
            && dup.i64("id") != pid
        {
            return err(&format!("Name „{name}“ ist schon vergeben"));
        }
        db::ex(
            "UPDATE providers SET name=?, label=?, type=?, base_url=?, region=?, zdr=?, enabled=? WHERE id=?",
            &[&name, &label_opt, &ty, &base_url, &region_opt, &zdr, &enabled, &pid],
        );
        if fee.is_some() {
            db::ex("UPDATE providers SET fee_pct=? WHERE id=?", &[&fee, &pid]);
        }
        if !api_key.is_empty() {
            db::ex("UPDATE providers SET api_key_enc=?, key_hint=? WHERE id=?", &[&encrypt(&api_key), &crate::security::hint(&api_key), &pid]);
        } else if fget(&f, "clear_key").is_some_and(|v| !v.is_empty()) {
            db::ex("UPDATE providers SET api_key_enc=NULL, key_hint=NULL WHERE id=?", &[&pid]);
        }
        // extra_headers: webhook_secret pflegen, Rest behalten.
        let mut extra: serde_json::Map<String, Value> = serde_json::from_str::<Value>(old.str("extra_headers")).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default();
        if !wh_secret.is_empty() {
            extra.insert("webhook_secret".into(), json!(wh_secret));
        } else if fget(&f, "clear_webhook_secret").is_some_and(|v| !v.is_empty()) {
            extra.remove("webhook_secret");
        }
        db::ex("UPDATE providers SET extra_headers=? WHERE id=?", &[&crate::pyjson::dumps(&Value::Object(extra)), &pid]);
        db::audit("genmedia_provider_save", json!({"name": name, "type": ty}), Some(u.i64("id")));
    } else {
        if db::q1("SELECT id FROM providers WHERE name=?", &[&name]).is_some() {
            return err(&format!("Name „{name}“ ist schon vergeben"));
        }
        let enc: Option<String> = (!api_key.is_empty()).then(|| encrypt(&api_key));
        let hint: Option<String> = (!api_key.is_empty()).then(|| crate::security::hint(&api_key));
        let mut extra = serde_json::Map::new();
        if !wh_secret.is_empty() {
            extra.insert("webhook_secret".into(), json!(wh_secret));
        }
        db::ex(
            "INSERT INTO providers(name, label, type, base_url, api_key_enc, key_hint, extra_headers, enabled, region, zdr, fee_pct, batch_api, batch_factor, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            &[&name, &label_opt, &ty, &base_url, &enc, &hint, &crate::pyjson::dumps(&Value::Object(extra)), &enabled, &region_opt, &zdr, &fee, &"local", &1.0, &now],
        );
        db::audit("genmedia_provider_save", json!({"name": name, "type": ty}), Some(u.i64("id")));
    }
    ui::go("/admin/genmedia", Some(&format!("Anbieter „{name}“ gespeichert")), None)
}

/// POST /admin/genmedia/provider/{id}/delete
async fn provider_delete(Path(pid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(r) = provider_route(pid) {
        // Routen/Modelle hängen an der Provider-Zeile (ON DELETE CASCADE der Fremdschlüssel):
        // zuerst vorhandene genmedia-Routen deaktivieren statt still zu löschen.
        db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&pid]);
        db::ex("DELETE FROM providers WHERE id=?", &[&pid]);
        db::audit("genmedia_provider_delete", json!({"name": r.str("name")}), Some(u.i64("id")));
    }
    ui::go("/admin/genmedia", Some("Anbieter gelöscht"), None)
}

/// POST /admin/genmedia/provider/{id}/import – Modelle aus dem Anbieter-Katalog übernehmen.
async fn provider_import(State(st): State<AppState>, Path(pid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let _ = &st;
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/genmedia", None, Some(m));
    let Some(p) = provider_route(pid) else { return err("Anbieter nicht gefunden") };
    let Some(driver) = driver_for(p.str("type")) else { return err("Kein Treiber für diesen Anbieter-Typ eingerichtet") };
    // Routen-Zeile für driver.models (treiber braucht nur Basis-URL/Key/Fee).
    let route = {
        let mut r = Row::new();
        r.insert("provider_id".into(), json!(pid));
        r.insert("base_url".into(), json!(p.str("base_url")));
        r.insert("api_key_enc".into(), p.get("api_key_enc").cloned().unwrap_or(Value::Null));
        r.insert("type".into(), json!(p.str("type")));
        r
    };
    let models = match driver.models(&route).await {
        Ok(m) => m,
        Err(e) => return err(&format!("Katalog konnte nicht geladen werden: {}", e.message)),
    };
    if models.is_empty() {
        return err("Der Anbieter lieferte keine Modelle");
    }
    let mut added = 0usize;
    for m in &models {
        // Slug: Anbieter-Modell direkt (enthält oft owner/name) – sonst Präfix.
        let slug = if m.upstream_id.contains('/') { m.upstream_id.clone() } else { format!("{}/{name}", driver.id(), name = p.str("name")) };
        let caps_opt = m.caps.clone();
        let Some(caps_obj) = caps_opt else {
            // Ohne Schema nur Route ohne gen_caps anlegen (Admin trägt sie danach ein).
            continue;
        };
        let kind = caps_obj.kind.as_str();
        let output_mod = caps_obj.kind.modality();
        let (mid, _created) = ensure_model(&slug, m.name.as_deref(), caps_obj.kind, output_mod, m.description.as_deref());
        let mut mp = serde_json::Map::new();
        mp.insert("kind".into(), json!(kind));
        mp.insert("api".into(), json!(driver.id()));
        mp.insert("gen_caps".into(), serde_json::to_value(&caps_obj).unwrap_or(Value::Null));
        if let Some(gp) = &m.gen_price {
            mp.insert("gen_price".into(), gp.clone());
        }
        let mp_s = crate::media_direct::dumps_sorted(&Value::Object(mp));
        let existing = db::q1(
            "SELECT id FROM routes WHERE provider_id=? AND model_id=? AND upstream_model=?",
            &[&pid, &mid, &m.upstream_id],
        );
        if let Some(ex) = existing {
            db::ex("UPDATE routes SET media_pricing=? WHERE id=?", &[&mp_s, &ex.i64("id")]);
        } else {
            db::ex(
                "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, media_pricing) VALUES(?,?,?,0,1,0,0,?)",
                &[&mid, &pid, &m.upstream_id, &mp_s],
            );
            added += 1;
        }
    }
    db::audit("genmedia_provider_import", json!({"provider": p.str("name"), "added": added, "seen": models.len()}), Some(u.i64("id")));
    ui::go("/admin/genmedia", Some(&format!("Katalog übernommen: {added} neue Routen ({} gesehen)", models.len())), None)
}

fn ensure_model(slug: &str, name: Option<&str>, kind: crate::ext::genmedia::caps::MediaKind, output_mod: &str, desc: Option<&str>) -> (i64, bool) {
    if let Some(m) = db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        return (m.i64("id"), false);
    }
    let author = slug.split('/').next().unwrap_or("");
    let inputs = match kind {
        crate::ext::genmedia::caps::MediaKind::Image => "text,image",
        _ => "text,image,video,audio",
    };
    let id = db::ex(
        "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
        &[&slug, &name.unwrap_or(slug), &author, &desc.unwrap_or(""), &db::now(), &output_mod, &inputs],
    );
    (id, true)
}

/// POST /admin/genmedia/route/{id}/caps – Fähigkeiten/Preis einer Route speichern.
async fn route_caps_save(Path(rid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/genmedia", None, Some(m));
    let Some(r) = db::q1("SELECT * FROM routes WHERE id=?", &[&rid]) else { return err("Route nicht gefunden") };
    if let Some(m) = crate::ext::v3::declarative::locked_id("route", rid) {
        return err(&m);
    }
    let caps_txt = fg(&f, "gen_caps");
    let price_txt = fg(&f, "gen_price");
    let enabled: i64 = if fget(&f, "enabled").is_some_and(|v| !v.is_empty()) { 1 } else { 0 };
    let caps_v: Value = if caps_txt.is_empty() {
        Value::Null
    } else {
        match serde_json::from_str::<Value>(&caps_txt) {
            Ok(v) => v,
            Err(_) => return err("Fähigkeiten sind kein gültiges JSON"),
        }
    };
    if !caps_v.is_null()
        && let Err(e) = serde_json::from_value::<Caps>(caps_v.clone())
    {
        return err(&format!("Fähigkeiten sind ungültig: {e}"));
    }
    let price_v: Value = if price_txt.is_empty() {
        Value::Null
    } else {
        match serde_json::from_str::<Value>(&price_txt) {
            Ok(v) => v,
            Err(_) => return err("Preisregel ist kein gültiges JSON"),
        }
    };
    if !price_v.is_null() {
        let amt = price_v.get("amount").and_then(Value::as_f64);
        let per = price_v.get("per").and_then(Value::as_str).unwrap_or("");
        if amt.is_none_or(|a| a.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater)) || !matches!(per, "request" | "second" | "image" | "predict_second") {
            return err("Preisregel: {\"amount\": >0, \"per\": \"request|second|image|predict_second\"}");
        }
    }
    let mut mp = mp_of(&r);
    if caps_v.is_null() {
        mp.remove("gen_caps");
    } else {
        mp.insert("gen_caps".into(), caps_v);
    }
    if price_v.is_null() {
        mp.remove("gen_price");
    } else {
        mp.insert("gen_price".into(), price_v);
    }
    if !mp.contains_key("api") {
        mp.insert("api".into(), json!(""));
    }
    db::ex(
        "UPDATE routes SET media_pricing=?, enabled=? WHERE id=?",
        &[&crate::media_direct::dumps_sorted(&Value::Object(mp)), &enabled, &rid],
    );
    db::audit("genmedia_route_save", json!({"route_id": rid}), Some(u.i64("id")));
    ui::go("/admin/genmedia", Some("Route gespeichert"), None)
}

/// POST /admin/genmedia/settings – Speicher-Grenze + Aufbewahrung.
async fn settings_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mb = fg(&f, "storage_mb");
    let days = fg(&f, "retention_days");
    if let Ok(n) = mb.parse::<i64>() {
        db::set_setting("genmedia_storage_mb", &n.max(0).to_string());
    }
    if let Ok(n) = days.parse::<f64>() {
        db::set_setting("genmedia_retention_days", &n.max(0.0).to_string());
    }
    db::audit("genmedia_settings", json!({"storage_mb": mb, "retention_days": days}), Some(u.i64("id")));
    let _ = caps::Caps::default;
    ui::go("/admin/genmedia", Some("Einstellungen gespeichert"), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/genmedia", get(admin_page))
        .route("/admin/genmedia/provider/save", post(provider_save))
        .route("/admin/genmedia/provider/{id}/delete", post(provider_delete))
        .route("/admin/genmedia/provider/{id}/import", post(provider_import))
        .route("/admin/genmedia/route/{id}/caps", post(route_caps_save))
        .route("/admin/genmedia/settings", post(settings_save))
}
