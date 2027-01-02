//! Interne Medien-Schnittstelle für Chat und eingebaute MCP-Werkzeuge.
//!
//! `estimate/start/status/cancel` führen exakt dieselben Prüfungen aus wie die
//! HTTP-Handler (Auth liegt beim Aufrufer: Key/Nutzer sind bereits geprüft),
//! damit kein zweiter, abweichender Preis-/Rechtepfad entsteht.
//! Die HTTP-Handler in `routes.rs` sind dünne Adapter auf diese Funktionen.
use std::sync::Arc;

use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::caps::{self, Caps, validate_request};
use crate::ext::genmedia::driver::{GenDriver, GenRequest, JobStatus, driver_for_route};
use crate::ext::genmedia::store;
use crate::ext::genmedia::worker;
use crate::media_api::bill;
use crate::proxy::handle::admit;
use crate::state::AppState;
use crate::ext::genmedia::caps::CheckedRequest;

/// Kontext eines Aufrufs (von HTTP oder intern gesetzt).
#[derive(Clone)]
pub struct Ctx {
    pub state: AppState,
    pub key: Row,
    pub user: Row,
    pub headers: HeaderMap,
    pub host: String,
    pub geo_wish: Option<String>,
    pub app_name: Option<String>,
}

impl Ctx {
    pub fn new(state: AppState, key: Row, user: Row, headers: HeaderMap) -> Ctx {
        let host = crate::proxy::prepare::request_host_of(&headers);
        let geo_wish = crate::proxy::prepare::geo_wish_of(&headers);
        Ctx { state, key, user, headers, host, geo_wish, app_name: None }
    }
}

/// Fehler der internen Schnittstelle: (HTTP-Status, Meldung, Fehlercode).
pub type ApiError = (u16, String, String);

/// Ergebnis eines Starts (HTTP 201/202-Antwort oder Fehler wie HTTP).
pub struct StartOutcome {
    pub job: Row,
    pub created: bool,
}

fn model_routes(ctx: &Ctx, slug: &str) -> Result<(Row, Vec<Row>), ApiError> {
    let slug = slug.trim();
    if slug.is_empty() {
        return Err((400, "Feld 'model' fehlt".into(), "invalid_request_error".into()));
    }
    let Some((model, _)) = crate::core::models::resolve_model(slug) else {
        return Err((404, format!("Unbekanntes Modell '{slug}'"), "model_not_found".into()));
    };
    let mslug = model.str("slug").to_string();
    if let Err(d) = crate::core::models::model_rule(Some(&ctx.user), &mslug) {
        return Err((403, d.message, "forbidden".into()));
    }
    // Zählt nicht: Das macht `start` beim Zulassen. Sonst kostete eine Generierung zwei Anfragen des Limits.
    let (ok, st, why) = crate::core::key_state(&ctx.key, Some(&mslug), false);
    if !ok {
        return Err((st, crate::brand::msg(&why).to_owned(), if why.contains("Minute") { "rate_limited".to_string() } else { "limit_exceeded".to_string() }));
    }
    let all = crate::core::routing::routes_for(model.i64("id"), None, Some(&ctx.user));
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&ctx.user), Some(&ctx.key), ctx.geo_wish.as_deref(), &ctx.host);
    let (filtered, _) = crate::proxy::prepare::geo_filter_duties(all, &duties, None);
    let rs: Vec<Row> = filtered.iter().map(crate::proxy::util::route_row).filter(|r| Caps::of_route(r).is_some()).collect();
    if rs.is_empty() {
        if duties.is_restricted() {
            return Err((404, duties.no_route(&mslug), "no_endpoints".into()));
        }
        return Err((503, format!("Für '{mslug}' ist gerade kein Provider verfügbar"), "no_endpoints".into()));
    }
    Ok((model, rs))
}

fn order_routes(routes: &[Row], body: &Value) -> Vec<Row> {
    let secs0 = body.get("duration").and_then(Value::as_f64).unwrap_or(0.0);
    let mut keyed: Vec<(f64, Row)> = routes
        .iter()
        .map(|r| (caps::estimate_from_rule(r, 1, secs0, None).unwrap_or(f64::INFINITY), r.clone()))
        .collect();
    keyed.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut ordered: Vec<Row> = keyed.into_iter().map(|(_, r)| r).collect();
    if let Some(prefs) = body.get("provider").filter(|p| p.is_object()) {
        let hit = |r: &Row, xs: &Value| -> bool {
            let want: Vec<String> = match xs {
                Value::Array(a) => a.iter().filter_map(Value::as_str).map(|s| s.to_lowercase()).collect(),
                _ => vec![],
            };
            let (tag, slug) = (crate::media_api::tag_of(r).to_lowercase(), crate::media_api::slug_of(r).to_lowercase());
            want.contains(&tag) || want.contains(&slug) || want.contains(&r.str("pname").to_lowercase())
        };
        if let Some(only) = prefs.get("only") {
            ordered.retain(|r| hit(r, only));
        }
        if let Some(ig) = prefs.get("ignore") {
            ordered.retain(|r| !hit(r, ig));
        }
        if prefs.get("allow_fallbacks").and_then(Value::as_bool) == Some(false) {
            ordered.truncate(1);
        }
    }
    ordered
}

fn secs_of(body: &Value, checked: &CheckedRequest) -> f64 {
    for k in ["duration", "seconds", "length"] {
        if let Some(v) = checked.params.get(k).and_then(Value::as_f64) {
            return v;
        }
        if let Some(v) = body.get(k).and_then(Value::as_f64) {
            return v;
        }
    }
    0.0
}

fn build_greq(model_slug: &str, route: &Row, caps: &Caps, checked: &CheckedRequest) -> GenRequest {
    GenRequest {
        model_slug: model_slug.to_string(),
        upstream_model: route.str("upstream_model").to_string(),
        mode: checked.mode.as_str().to_string(),
        prompt: checked.prompt.clone(),
        params: Value::Object(checked.params.clone()),
        inputs: checked
            .inputs
            .iter()
            .map(|(role, url)| crate::ext::genmedia::driver::GenInput { role: role.clone(), url: url.clone(), field: caps.input_role(role).and_then(|r| (!r.field.is_empty()).then(|| r.field.clone())) })
            .collect(),
        caps: caps.clone(),
    }
}

/// Gesamtschätzung (Obergrenze, inkl. Gebühr) für eine Route/Anfrage.
/// Anbieter-Schätzung zuerst, sonst Preisregel; unbekannt/ungültig = None/Err.
pub async fn estimate_for_driver(driver: &dyn GenDriver, route: &Row, greq: &GenRequest, secs: f64, n: i64) -> Result<Option<f64>, String> {
    caps::gen_price_checked(route)?;
    if let Some(est) = driver.estimate(route, greq).await
        && est > 0.0
        && est.is_finite()
    {
        return Ok(Some(caps::with_fee(route, est * n.max(1) as f64)));
    }
    match caps::estimate_from_rule(route, n, secs, None) {
        Some(b) => Ok(Some(caps::with_fee(route, b))),
        None => Ok(None),
    }
}

fn storage_precheck(user_id: i64) -> Result<(), ApiError> {
    let lim = store::storage_limit_bytes();
    if lim > 0 && store::user_storage_bytes(user_id) >= lim {
        return Err((429, "Speicher-Kontingent für Medien-Ergebnisse erreicht — bitte alte Ergebnisse löschen oder warten, bis die Aufbewahrung abläuft".into(), "storage_full".into()));
    }
    Ok(())
}

/// Schätzung ohne Start (kostet nichts). Preis der besten passenden Route.
pub async fn estimate(ctx: &Ctx, body: &Value) -> Result<Value, ApiError> {
    let model_slug = body.get("model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let (model, routes) = model_routes(ctx, &model_slug)?;
    let mslug = model.str("slug").to_string();
    let mut best: Option<(f64, Row)> = None;
    for r in &routes {
        let Some(c) = Caps::of_route(r) else { continue };
        let mut checked = validate_request(&c, body).map_err(|e| (400, e, "invalid_request_error".into()))?;
        // Der Anbieter soll nur rechnen: Eigene Dateien sind noch nicht hochgeladen und gehen ihn hier nichts an.
        for (_, url) in checked.inputs.iter_mut().filter(|(_, u)| !u.starts_with("https://")) {
            *url = "https://example.com/input.png".into();
        }
        let Some(driver) = driver_for_route(r) else { continue };
        let greq = build_greq(&mslug, r, &c, &checked);
        let secs = secs_of(body, &checked);
        match estimate_for_driver(driver.as_ref(), r, &greq, secs, checked.n).await {
            Ok(Some(est)) => {
                if best.as_ref().is_none_or(|(b, _)| est < *b) {
                    best = Some((est, r.clone()));
                }
            }
            Ok(None) => {}
            Err(e) => return Err((422, e, "invalid_price_rule".into())),
        }
    }
    match best {
        Some((est, r)) => Ok(json!({
            "model": mslug, "estimated_cost": est, "currency": "USD",
            "provider": r.str("pname"), "driver": route_driver_id(&r),
        })),
        None => Err((402, "Preis für dieses Modell ist nicht hinterlegt".into(), "price_unknown".into())),
    }
}

/// Eigene Eingaben für den Anbieter bereitstellen (Fix2 Punkt 9):
/// - `gen_…/content/n` und `{public_url}/v1/media/generations/…`: Datei aus dem
///   eigenen Speicher lesen (nur eigener Besitz, vorher in check_input_urls geprüft)
///   und über `driver.upload_input` hochladen → Anbieter-URL/data-URI.
/// - `file_…`: eigene Upload-Datei (files.content) lesen und hochladen.
/// - `data:image/…;base64,…` bis 10 MB: dekodieren und hochladen (kleinere direkt,
///   Replicate nur < 1 MB).
/// - signierte eigene https-URL (signed_content_url): wird direkt verwendet.
///   Fremde https-URLs bleiben unverändert (Anbieter lädt selbst).
pub async fn materialize_inputs(driver: &dyn GenDriver, route: &Row, user_id: i64, inputs: &[(String, String)]) -> Result<Vec<(String, String)>, ApiError> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (role, url) in inputs {
        let up = upload_for_input(driver, route, user_id, url).await?;
        out.push((role.clone(), up));
    }
    Ok(out)
}

async fn upload_for_input(driver: &dyn GenDriver, route: &Row, user_id: i64, url: &str) -> Result<String, ApiError> {
    let u = url.trim();
    // data:-Bilder bis 10 MB hochladen (dekodiert), größere ablehnen.
    if let Some(rest) = u.strip_prefix("data:") {
        let (ct, b64) = match rest.split_once(";base64,") {
            Some((c, b)) => (c.to_string(), b),
            None => return Err((400, "data:-Eingabe muss base64-kodiert sein".into(), "invalid_request_error".into())),
        };
        if !ct.starts_with("image/") && !ct.starts_with("video/") && !ct.starts_with("audio/") {
            return Err((400, "data:-Eingabe: nur Bild/Video/Audio erlaubt".into(), "invalid_request_error".into()));
        }
        use crate::ext::genmedia::driver::{B64Error, decode_b64};
        let bytes = decode_b64(b64, 10 * 1024 * 1024).map_err(|e| match e {
            B64Error::TooBig => (413, "data:-Eingabe zu groß (max. 10 MB)".to_string(), "invalid_request_error".to_string()),
            B64Error::Invalid => (400, "data:-Eingabe ist kein gültiges Base64".to_string(), "invalid_request_error".to_string()),
        })?;
        return driver.upload_input(route, &bytes, &ct).await.map_err(|e| (e.status.clamp(400, 599), e.message, "upstream_error".to_string()));
    }
    // Eigene genmedia-Ergebnisse: gen_<id>/content/<n> oder volle eigene Adresse.
    if let Some((job_id, n)) = parse_own_content_ref(u) {
        let job = store::job_by_id(&job_id).ok_or((400, "Eingabe verweist auf unbekannten Job".to_string(), "invalid_request_error".to_string()))?;
        if job.i64("user_id") != user_id {
            return Err((403, "Eingabe gehört nicht zu deinem Account".into(), "forbidden".into()));
        }
        let outs = store::copied_outputs(&job_id);
        let Some(o) = outs.iter().find(|x| x.i64("idx") == n) else {
            return Err((410, "Eingabedatei ist nicht mehr verfügbar".into(), "invalid_request_error".into()));
        };
        let bytes = tokio::fs::read(o.str("file_path")).await.map_err(|_| (410, "Eingabedatei ist nicht lesbar".to_string(), "invalid_request_error".to_string()))?;
        if bytes.len() > 200_000_000 {
            return Err((413, "Eingabedatei zu groß".into(), "invalid_request_error".into()));
        }
        let ct = o.str("content_type").to_string();
        return driver.upload_input(route, &bytes, &ct).await.map_err(|e| (e.status.clamp(400, 599), e.message, "upstream_error".to_string()));
    }
    // Eigene Uploads (files.content, nur eigener Besitz).
    if u.starts_with("file_") {
        // Blob über die Connection lesen (Row trägt BLOBs nicht als Value) — nur eigener Besitz.
        let bytes: Vec<u8> = db::with_conn(|c| {
            Ok(c.query_row("SELECT content FROM files WHERE id=? AND user_id=?", rusqlite::params![u, user_id], |r| {
                Ok(r.get_ref(0)?.as_bytes().ok().map(<[u8]>::to_vec))
            })
            .ok()
            .flatten()
            .unwrap_or_default())
        })
        .unwrap_or_default();
        if bytes.is_empty() {
            return Err((410, "Upload ist leer oder nicht mehr verfügbar".into(), "invalid_request_error".into()));
        }
        if bytes.len() > 200_000_000 {
            return Err((413, "Eingabedatei zu groß".into(), "invalid_request_error".into()));
        }
        let ct = sniff_image_ct(&bytes).unwrap_or("application/octet-stream").to_string();
        return driver.upload_input(route, &bytes, &ct).await.map_err(|e| (e.status.clamp(400, 599), e.message, "upstream_error".to_string()));
    }
    // Alles andere (fremde https, signierte eigene Adresse) unverändert.
    Ok(u.to_string())
}

/// Eigene Ergebnis-Referenz parsen: `gen_<id>/content/<n>` oder volle eigene
/// Adresse `{public_url}/v1/media/generations/<id>/content/<n>(?…)` oder
/// signierte URL mit exp/sig (wird hier nur erkannt, nicht hochgeladen).
fn parse_own_content_ref(u: &str) -> Option<(String, i64)> {
    if let Some(rest) = u.strip_prefix("gen_") {
        let (jid, n) = rest.split_once("/content/")?;
        return Some((format!("gen_{jid}"), n.split(['?', '#']).next()?.parse().ok()?));
    }
    if u.contains("/v1/media/generations/") {
        let after = u.split("/v1/media/generations/").nth(1)?;
        let (jid, n) = after.split_once("/content/")?;
        // Vollständige Adresse mit unbekannter Kennung gehört einem anderen Server: wie jede fremde Adresse behandeln.
        if u.starts_with("http") && store::job_by_id(jid).is_none() {
            return None;
        }
        return Some((jid.to_string(), n.split(['?', '#']).next()?.parse().ok()?));
    }
    None
}

fn sniff_image_ct(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.len() >= 3 && b[0] == 0xFF && b[1] == 0xD8 {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF8") {
        Some("image/gif")
    } else if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        Some("audio/wav")
    } else if b.len() >= 12 && &b[4..8] == b"ftyp" {
        Some("video/mp4")
    } else {
        None
    }
}

/// Eingabe-URLs prüfen (FIX Punkt 13): eigene genmedia-Inhalte und eigene Uploads
/// sind als Eingabe erlaubt (signierte öffentliche Adresse bzw. Upload beim Anbieter
/// ist Sache des Treibers — hier wird nur geprüft). Fremde: nur https über
/// `net::public::check_url`; `data:`/http/private werden abgelehnt (data:-URLs
/// kleiner Bilder erlaubt der Besitzer selbst — wir lehnen sie ab, weil der
/// Anbieter sie sonst ungeprüft von fremden Servern laden müsste).
pub fn check_input_urls(user_id: i64, inputs: &[(String, String)]) -> Result<Vec<(String, String)>, ApiError> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (role, url) in inputs {
        let u = url.trim();
        if let Some((job_id, n_i)) = parse_own_content_ref(u) {
            let job = store::job_by_id(&job_id).ok_or((400, format!("Eingabe '{role}' verweist auf unbekannten Job"), "invalid_request_error".into()))?;
            if job.i64("user_id") != user_id {
                return Err((403, format!("Eingabe '{role}' gehört nicht zu deinem Account"), "forbidden".into()));
            }
            if job.str("status") != "completed" {
                return Err((409, format!("Eingabe '{role}' ist noch nicht fertig (Status: {})", job.str("status")), "invalid_request_error".into()));
            }
            if store::copied_outputs(&job_id).iter().all(|o| o.i64("idx") != n_i) {
                return Err((410, format!("Eingabe '{role}' ist nicht mehr verfügbar"), "invalid_request_error".into()));
            }
            out.push((role.clone(), signed_content_url(&job_id, n_i).unwrap_or_else(|| u.to_string())));
            continue;
        }
        if u.starts_with("file_") {
            if crate::oai_store::common::own_file(user_id, u) {
                // Upload beim Anbieter: Treiber bekommt die eigene Datei-ID als
                // Referenz — der Upload selbst erfolgt in der Anbieter-Integration
                // (hier nur die Eigentumsprüfung).
                out.push((role.clone(), u.to_string()));
                continue;
            }
            return Err((400, format!("Eingabe '{role}' ist ein unbekannter Upload (bitte mit POST /v1/files hochladen)"), "invalid_request_error".into()));
        }
        if u.starts_with("data:") {
            // data:-Bilder (bis 10 MB, in materialize_inputs geprüft/hochgeladen) sind erlaubt;
            // alles andere an data: (Text, Skripte) bleibt abgelehnt.
            let ct = u.strip_prefix("data:").and_then(|r| r.split(';').next()).unwrap_or("");
            if ct.starts_with("image/") || ct.starts_with("video/") || ct.starts_with("audio/") {
                out.push((role.clone(), u.to_string()));
                continue;
            }
            return Err((400, format!("Eingabe '{role}': data:-URLs nur für Bild/Video/Audio bis 10 MB"), "invalid_request_error".into()));
        }
        let parsed = url::Url::parse(u).map_err(|_| (400, format!("Eingabe '{role}' ist keine gültige URL: {u}"), "invalid_request_error".into()))?;
        if crate::net::public::check_foreign_url(&parsed).is_err() {
            return Err((400, format!("Eingabe '{role}' ist nicht erlaubt (nur öffentliche https-Adressen)"), "invalid_request_error".into()));
        }
        out.push((role.clone(), u.to_string()));
    }
    Ok(out)
}

/// Kurzlebige signierte öffentliche Adresse für eine eigene kopierte Datei.
/// Ohne gesetzte `public_url` (https) gibt es keine solche Adresse → None;
/// der Treiber bekommt dann die interne Referenz und muss sie nicht laden können
/// (Aufrufer prüfen vorher; die Eingabe bleibt trotzdem gültig für interne Pfade).
pub fn signed_content_url(job_id: &str, n: i64) -> Option<String> {
    let pu = db::get_setting("public_url").trim().trim_end_matches('/').to_string();
    if pu.is_empty() || !pu.starts_with("https://") {
        return None;
    }
    let exp = (db::now() + 3600.0) as i64;
    let sig = crate::security::hash_key(&format!("genmedia-content|{job_id}|{n}|{exp}"));
    Some(format!("{pu}/v1/media/generations/{job_id}/content/{n}?exp={exp}&sig={sig}"))
}

/// Signatur einer solchen Adresse prüfen (für die öffentliche Eingabe-Route).
pub fn verify_signed_content(job_id: &str, n: i64, exp: i64, sig: &str) -> bool {
    if exp < db::now() as i64 {
        return false;
    }
    let expect = crate::security::hash_key(&format!("genmedia-content|{job_id}|{n}|{exp}"));
    crate::security::compare_digest(expect.as_bytes(), sig.as_bytes())
}

fn idem_hash_of(body: &Value) -> String {
    crate::security::hash_key(&crate::pyjson::dumps(body))
}

/// Webhook-Adresse nur mit gesetzter https-`public_url` (FIX Punkt 9).
pub fn webhook_url_for(driver_id: &str) -> Option<String> {
    let pu = db::get_setting("public_url").trim().trim_end_matches('/').to_string();
    if pu.is_empty() || !pu.starts_with("https://") {
        return None;
    }
    Some(format!("{pu}/v1/media/webhooks/{driver_id}"))
}

/// Generischen Start ausführen (HTTP und intern identisch):
/// Rechte → Aufnahme der Eingaben → Schätzung → Policies → Guardrails → Reserve → admit →
/// Job-Zeile → Submit in eigener Task (Client-Abbruch killt den Submit nicht).
/// Idempotenz wird VOR Reserve/admit geprüft (parallele gleiche Keys: vorhandener Job).
pub async fn start(ctx: &Ctx, body_in: &Value, idem_key_hdr: Option<&str>) -> Result<StartOutcome, ApiError> {
    start_reserved(ctx, body_in, idem_key_hdr, 0.0).await
}

/// Wie `start`; `held` Dollar hat der Aufrufer für diesen Auftrag schon reserviert und hält sie, bis der Start zurückkommt.
/// Nur was darüber hinausgeht, wird hier noch geprüft.
pub async fn start_reserved(ctx: &Ctx, body_in: &Value, idem_key_hdr: Option<&str>, held: f64) -> Result<StartOutcome, ApiError> {
    let mut body_v = body_in.clone();
    if let Some(o) = body_v.as_object_mut() {
        for k in ["_lr_host", "_lr_geo_wish", "_lr_no_fallback"] {
            o.remove(k);
        }
    }
    // Idempotenz DIREKT nach dem Body prüfen (Fix2 Punkt 7): Eine Wiederholung
    // bekommt ihren Job zurück, auch wenn Budget/Limits inzwischen voll sind —
    // kein Reserve/admit/Guardrail vorher. (Früher stand die Prüfung NACH reserve.)
    let idem_key_pre = idem_key_hdr.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 255).map(str::to_string);
    let idem_hash_pre = idem_key_pre.as_ref().map(|_| idem_hash_of(&body_v));
    if let Some(ik) = &idem_key_pre
        && let Some(ex) = store::job_by_idem(ctx.user.i64("id"), ik)
    {
        if ex.opt_str("idem_hash").unwrap_or("") == idem_hash_pre.as_deref().unwrap_or("") {
            return Ok(StartOutcome { job: ex, created: false });
        }
        return Err((409, "Idempotency-Key wurde schon mit anderem Body verwendet".into(), "idempotency_conflict".into()));
    }
    let model_slug = body_v.get("model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let (model, routes) = model_routes(ctx, &model_slug)?;
    let mslug = model.str("slug").to_string();
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key) {
        return Err((403, "Ephemeral Keys dürfen keine asynchronen Medien-Jobs starten".into(), "forbidden".into()));
    }
    let ordered = order_routes(&routes, &body_v);
    if ordered.is_empty() {
        return Err((400, "Kein Provider passt zu deinen provider-Vorgaben".into(), "invalid_request_error".into()));
    }
    let route = ordered[0].clone();
    let caps_r = Caps::of_route(&route).ok_or((503, format!("Für '{mslug}' ist gerade kein Provider verfügbar"), "no_endpoints".into()))?;
    let checked0 = validate_request(&caps_r, &body_v).map_err(|e| (400, e, "invalid_request_error".into()))?;
    // Eingabe-URLs prüfen (eigene gen_/file_-Referenzen auflösen, fremde nur öffentlich).
    let checked_inputs = check_input_urls(ctx.user.i64("id"), &checked0.inputs)?;
    let checked = CheckedRequest { mode: checked0.mode, prompt: checked0.prompt.clone(), params: checked0.params.clone(), inputs: checked_inputs, n: checked0.n };
    let secs = secs_of(&body_v, &checked);
    // n muss beim Anbieter ankommen: Treiber unterstützt n nur über einen
    // einschlägigen Parameter (num_images/n/outputs) oder mehrere Jobs;
    // aktuell senden alle Treiber n als Parameter, wenn die Caps ihn führen —
    // fehlt er in den Caps und n>1, ablehnen statt still 1 zu liefern.
    if checked.n > 1 && caps_r.param("n").is_none() && caps_r.param("num_images").is_none() && caps_r.param("num_outputs").is_none() && caps_r.max_outputs == 0 {
        return Err((400, format!("'n' = {} wird von diesem Modell nicht unterstützt (höchstens 1 Ergebnis je Auftrag)", checked.n), "invalid_request_error".into()));
    }
    if checked.n > 1 && caps_r.max_outputs > 0 && checked.n > caps_r.max_outputs {
        return Err((400, format!("'n' darf höchstens {} sein", caps_r.max_outputs), "invalid_request_error".into()));
    }
    let driver = driver_for_route(&route).ok_or((503, "Kein Treiber für diesen Provider eingerichtet".to_string(), "no_endpoints".into()))?;
    // Eigene Eingaben für DIESEN Anbieter hochladen/bereitstellen (Fix2 Punkt 9):
    // gen_/file_/data:-Eingaben werden zu Anbieter-URLs, fremde https bleiben.
    let uploaded_inputs = materialize_inputs(driver.as_ref(), &route, ctx.user.i64("id"), &checked.inputs).await?;
    let checked = CheckedRequest { mode: checked.mode, prompt: checked.prompt.clone(), params: checked.params.clone(), inputs: uploaded_inputs, n: checked.n };
    let greq0 = build_greq(&mslug, &route, &caps_r, &checked);
    let est_total = match estimate_for_driver(driver.as_ref(), &route, &greq0, secs, checked.n).await {
        Ok(Some(e)) if e > 0.0 => e,
        Ok(_) => return Err((402, "Preis für dieses Modell ist nicht hinterlegt – Anfrage kann nicht gestartet werden".into(), "price_unknown".into())),
        Err(e) => return Err((422, e, "invalid_price_rule".into())),
    };
    // Policy-Meldung des Moduls durchreichen (nicht auf "Policy abgelehnt (st)" stutzen).
    crate::ext::v3::enforce_media_policies(&ctx.user, &ctx.key, &ctx.headers, &body_v, &mslug, est_total)
        .map_err(|(st, why)| (st, why, if st == 402 { "budget_exceeded".into() } else { "policy_block".into() }))?;
    // Guardrails VOR Reserve (maskierter Prompt zählt).
    let mut probe = body_v.clone();
    if let Some(o) = probe.as_object_mut() {
        o.insert("_lr_host".into(), json!(ctx.host));
        if let Some(w) = &ctx.geo_wish {
            o.insert("_lr_geo_wish".into(), json!(w));
        }
    }
    let (checked_body, ge) = crate::proxy::hooks::check_input(&ctx.state, &ctx.user, &ctx.key, probe, "openai", "media").await;
    if let Some(ge) = ge {
        return Err((u16::try_from(ge.status).unwrap_or(400), ge.message, ge.kind.unwrap_or_else(|| "guardrail".to_string())));
    }
    let masked_prompt = checked_body.get("prompt").and_then(Value::as_str).map(str::to_string).or_else(|| checked.prompt.clone());
    let mut greq = greq0;
    greq.prompt = masked_prompt;

    // (Idempotenz wurde oben direkt nach dem Body geprüft; hier nur die Werte übernehmen.)
    let idem_key = idem_key_pre;
    let idem_hash = idem_hash_pre;
    // Speicher-Kontingent vor dem Start prüfen (429 statt späterem kostenlosen Abbruch).
    storage_precheck(ctx.user.i64("id"))?;
    let (ok, why, _guard) = if est_total <= held { (true, String::new(), None) } else { bill::reserve(&ctx.user, &ctx.key, est_total - held.max(0.0)) };
    if !ok {
        return Err((429, crate::brand::msg(&why).to_owned(), "limit_exceeded".into()));
    }
    if let Err(e) = admit(&ctx.key, &ctx.user, "openai") {
        drop(_guard);
        let st = e.status();
        return Err((st, "Request-Limit erreicht".into(), "rate_limited".into()));
    }
    if let Some(ik) = &idem_key
        && let Some(ex) = store::job_by_idem(ctx.user.i64("id"), ik)
    {
            drop(_guard);
            if ex.opt_str("idem_hash").unwrap_or("") == idem_hash.as_deref().unwrap_or("") {
                return Ok(StartOutcome { job: ex, created: false });
            }
            return Err((409, "Idempotency-Key wurde schon mit anderem Body verwendet".into(), "idempotency_conflict".into()));
    }
    let driver_id = route_driver_id(&route);
    let wh_url = webhook_url_for(&driver_id);
    let job_id = store::new_job_id();
    let stored_request = json!({
        "model": mslug, "mode": checked.mode.as_str(), "prompt": greq.prompt,
        "params": greq.params, "inputs": greq.inputs.iter().map(|i| json!({"role": i.role, "url": i.url})).collect::<Vec<_>>(),
        "n": checked.n,
    });
    let est_base = caps::estimate_from_rule(&route, checked.n, secs, None);
    if !store::insert_job(
        &job_id,
        ctx.user.i64("id"),
        Some(ctx.key.i64("id")),
        &mslug,
        route.i64("route_id"),
        route.i64("provider_id"),
        &driver_id,
        route.str("upstream_model"),
        checked.mode.as_str(),
        greq.prompt.as_deref(),
        &greq.params,
        &stored_request,
        &[],
        est_total,
        idem_key.as_deref(),
        idem_hash.as_deref(),
        wh_url.as_deref(),
        caps_r.kind.as_str(),
        checked.n,
        (secs > 0.0).then_some(secs),
        est_base,
    ) {
        // Paralleler gleicher Idempotenz-Key hat gewonnen (Unique-Index) → selben Job geben.
        if let Some(ik) = &idem_key
            && let Some(ex) = store::job_by_idem(ctx.user.i64("id"), ik)
        {
            drop(_guard);
            if ex.opt_str("idem_hash").unwrap_or("") == idem_hash.as_deref().unwrap_or("") {
                return Ok(StartOutcome { job: ex, created: false });
            }
            return Err((409, "Idempotency-Key wurde schon mit anderem Body verwendet".into(), "idempotency_conflict".into()));
        }
        drop(_guard);
        return Err((500, "Job konnte nicht angelegt werden".into(), "api_error".into()));
    }
    // Sende-Fenster setzen: Resubmit darf frühestens nach 90 s übernehmen (Fix2 Punkt 3);
    // submit_started_at markiert "senden läuft oder lief" für cancel (Punkt 2).
    db::ex(
        "UPDATE genmedia_jobs SET submit_started_at=?, next_submit_at=? WHERE id=?",
        &[&db::now(), &(db::now() + 90.0), &job_id],
    );
    drop(_guard); // Job-Zeile (est_cost) trägt die Reservierung
    db::audit("genmedia_create", json!({"id": job_id, "model": mslug, "est": est_total, "driver": driver_id}), Some(ctx.user.i64("id")));
    // Submit in eigener Task: Client-Abbruch killt den Submit nicht (Job ohne ID).
    // Upstream-Idempotenz ist IMMER die Job-ID (Fix Punkt 3: nie der Nutzer-Key).
    let (route_c, greq_c, driver_c) = (route.clone(), greq.clone(), driver.clone());
    let jid_c = job_id.clone();
    let wh_c = wh_url.clone();
    tokio::spawn(async move {
        match driver_c.submit(&route_c, &greq_c, &jid_c, wh_c.as_deref()).await {
            Ok(out) => {
                store::set_submitted(&jid_c, &out.upstream_id, out.status, db::now() + out.retry_after.unwrap_or(5.0), out.expires_at);
                if out.status.is_final()
                    && let Ok(upd) = driver_c.status(&route_c, &out.upstream_id).await
                    && let Some(j) = store::job_by_id(&jid_c)
                {
                    worker::apply_update(&j, upd).await;
                }
            }
            Err(e) if e.accepted => {
                // Unklar: Worker sendet (Higgsfield) erneut bzw. bucht nach Frist.
                store::touch_status(&jid_c, JobStatus::Queued, None, Some(&e.message), Some(db::now() + 30.0));
            }
            Err(e) => {
                if let Some(j) = store::job_by_id(&jid_c) {
                    let upd = crate::ext::genmedia::driver::StatusUpdate { status: JobStatus::Failed, error: Some(e.message.clone()), ..Default::default() };
                    worker::apply_update(&j, upd).await;
                }
            }
        }
    });
    let job = store::job_by_id(&job_id).unwrap_or_default();
    Ok(StartOutcome { job, created: true })
}

fn route_driver_id(route: &Row) -> String {
    let ty = route.str("type");
    if ty.is_empty() {
        route.str("pkind").to_string()
    } else {
        ty.to_string()
    }
}

/// Job lesen (HTTP-Pfad: frischen Stand pollen, wenn der Worker noch nicht dran war).
/// Eigentum: nur eigene Jobs; Ephemeral-Sub-Keys sehen fremde Jobs ihres Eltern-Keys nicht.
pub async fn status(ctx: &Ctx, id: &str) -> Result<Row, ApiError> {
    let v = own_visible(ctx, id)?;
    let mut cur = v.clone();
    let st = cur.str("status").to_string();
    if !matches!(st.as_str(), "completed" | "failed" | "blocked" | "canceled" | "expired")
        && ctx.key.str("id") != "0"
    {
        let checked = cur.opt_f64("checked_at").filter(|c| *c != 0.0);
        let due = cur.opt_f64("next_poll_at").filter(|c| *c != 0.0).is_none_or(|t| db::now() >= t) || checked.is_none_or(|c| db::now() - c >= 5.0);
        if due && cur.opt_str("upstream_id").is_some_and(|s| !s.is_empty()) {
            worker::poll_job(cur).await;
            cur = store::job_by_id(id).unwrap_or(v);
        }
    }
    Ok(cur)
}

/// Eigentumsprüfung inkl. Ephemeral-Regel: Ein Sub-Key darf Jobs seines
/// Eltern-Keys nicht lesen/abbrechen (nur der Key, der den Job startete, bzw.
/// ein normaler Key desselben Nutzers).
pub fn own_visible(ctx: &Ctx, id: &str) -> Result<Row, ApiError> {
    let v = store::own_job(ctx.user.i64("id"), id).ok_or((404, "Job nicht gefunden".into(), "not_found".into()))?;
    // Sub-Keys starten keine Aufträge. Ihre `id` ist die des Eltern-Keys, ein Vergleich damit gäbe dessen Aufträge frei.
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key) {
        return Err((404, "Job nicht gefunden".into(), "not_found".into()));
    }
    Ok(v)
}

/// Abbrechen: nur bestätigter Anbieter-Abbruch erstattet; sonst `cancel_requested`
/// merken, Job bleibt offen und wird normal abgeschlossen (409 mit Meldung).
/// Nach bestätigtem Abbruch wird der Endzustand beim Anbieter abgefragt
/// (fal/Replicate können trotzdem fertig werden oder Rechenzeit berechnen).
pub async fn cancel(ctx: &Ctx, id: &str) -> Result<Row, ApiError> {
    let v = own_visible(ctx, id)?;
    let status = v.str("status").to_string();
    if matches!(status.as_str(), "completed" | "failed" | "blocked" | "canceled" | "expired") {
        // Endstatus ohne Buchung (Altstand): Worker/Reparatur schließt ab.
        return Ok(v);
    }
    let up_id = v.opt_str("upstream_id").map(str::to_string).filter(|s| !s.is_empty());
    let (route, driver) = (worker::route_of(&v), crate::ext::genmedia::driver::driver_for(v.str("driver")));
    if let (Some(up), route, Some(driver)) = (&up_id, &route, &driver) {
        match driver.cancel(route, up).await {
            Ok(()) => {
                // Anbieter hat bestätigt — Endzustand abfragen (kann trotzdem fertig sein).
                let upd = match driver.status(route, up).await {
                    Ok(u) => u,
                    Err(_) => crate::ext::genmedia::driver::StatusUpdate { status: JobStatus::Canceled, error: Some("Vom Nutzer abgebrochen".into()), ..Default::default() },
                };
                if upd.status.is_final() {
                    worker::apply_update(&v, upd).await;
                } else {
                    // Läuft trotz Cancel weiter: als canceled-Wunsch merken, normal pollen.
                    store::mark_cancel_requested(id, "Abbruch bestätigt, läuft aber weiter");
                }
                return Ok(store::job_by_id(id).unwrap_or(v));
            }
            Err(e) => {
                // Nicht bestätigt (z. B. Higgsfield schon gestartet): NICHT erstatten.
                store::mark_cancel_requested(id, &e.message);
                return Err((409, format!("Abbrechen wurde vom Anbieter nicht bestätigt ({}) — der Auftrag läuft weiter und wird normal abgeschlossen, sobald er fertig ist", e.message), "cancel_rejected".into()));
            }
        }
    }
    // Keine upstream_id: Der Submit kann in der eigenen Task noch laufen (bis 60 s)
    // oder unklar sein — lokal erstatten würde Geld verschenken (Fix2 Punkt 2).
    // Nur wenn sicher nie gesendet wurde (submit_started_at leer), sofort abbrechen;
    // sonst Abbruch vormerken und senden, sobald die ID da ist (Worker arbeitet ab).
    let started = v.opt_f64("submit_started_at").filter(|x| *x != 0.0).is_some();
    if !started {
        let upd = crate::ext::genmedia::driver::StatusUpdate { status: JobStatus::Canceled, error: Some("Vom Nutzer abgebrochen".into()), ..Default::default() };
        worker::apply_update(&v, upd).await;
        return Ok(store::job_by_id(id).unwrap_or(v));
    }
    store::mark_cancel_requested(id, "Abbruch während der Einreichung vorgemerkt");
    Err((202, "Abbruch vorgemerkt — sobald der Auftrag beim Anbieter angekommen ist, wird er abgebrochen; wird er trotzdem fertig, wird er normal abgerechnet".into(), "cancel_pending".into()))
}

/// `GenRequest` aus einer gespeicherten Job-Zeile wiederaufbauen (Worker-Resubmit).
pub fn rebuild_request(job: &Row, route: &Row) -> Option<GenRequest> {
    let caps: Caps = Caps::of_route(route)?;
    let req_v: Value = serde_json::from_str(job.str("request")).ok()?;
    let params: Value = serde_json::from_str(job.str("params")).unwrap_or(json!({}));
    let mut inputs = Vec::new();
    if let Some(arr) = req_v.get("inputs").and_then(Value::as_array) {
        for it in arr {
            inputs.push(crate::ext::genmedia::driver::GenInput {
                role: it.get("role").and_then(Value::as_str).unwrap_or("").to_string(),
                url: it.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
                field: None,
            });
        }
    }
    let greq = GenRequest {
        model_slug: job.str("model").to_string(),
        upstream_model: route.str("upstream_model").to_string(),
        mode: job.str("mode").to_string(),
        prompt: job.opt_str("prompt").map(str::to_string),
        params,
        inputs,
        caps,
    };
    Some(greq)
}

pub fn driver_arc(route: &Row) -> Option<Arc<dyn GenDriver>> {
    driver_for_route(route)
}
