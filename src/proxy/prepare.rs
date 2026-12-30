//! `prepare`: Modell, Freigaben, Routen, Service-Tier, Budget → Routenliste für die Versuchsschleife.
use std::collections::HashMap;

use serde_json::{Value, json};

use super::decision::Decision;
use super::fields::py_int;
use super::tools::{count_images, has_audio_input, has_image_input, wants_json, or_can, params_ok, req_params, signed_thinking};
use super::upstream::{ACCOUNT_DOWN, IMG_TROUBLE, RATE_COOL};
use super::util::{err, group, now, pystr, truthy, Rsp};
use crate::core::conv::Ctx;
use crate::core::limits::Ticket;
use crate::core::order::OrderMeta;
use crate::core::stats::CACHE_MIN_TOKENS;
use crate::core::{self, Route};
use crate::db::{Row, RowExt};
use crate::{kiro, reasoning, tiers, transforms};

pub const MAX_REJECT_HOPS: usize = 2;

/// Ergebnis von `prepare`.
pub struct Prepared {
    pub model: Row,
    pub routes: Vec<Route>,
    pub body: Value,
    pub ticket: Option<Ticket>,
    pub decision: Decision,
    pub cctx: Option<Ctx>,
}

/// Ablehnung durch den Router selbst (Parallel-Limit, Key-Limit, Prompt zu lang) → in Aktivität/Logs sichtbar.
pub fn log_reject(user: &Row, key: Option<&Row>, slug: &str, status: i64, why: &str, body: &Value) {
    let cut: String = why.chars().take(400).collect();
    let stream = truthy(body.get("stream"));
    let mut kw = Row::new();
    kw.insert("user_id".into(), json!(user.i64("id")));
    kw.insert("key_id".into(), key.map(|k| json!(k.i64("id"))).unwrap_or(Value::Null));
    kw.insert("model".into(), json!(slug));
    kw.insert("provider".into(), json!(crate::brand::SELF_PROVIDER));
    kw.insert("status".into(), json!(status));
    kw.insert("error".into(), json!(cut));
    kw.insert("route_why".into(), json!("limit"));
    kw.insert("route_note".into(), json!(cut));
    kw.insert("cost".into(), json!(0));
    kw.insert("prompt_tokens".into(), json!(0));
    kw.insert("completion_tokens".into(), json!(0));
    kw.insert("stream".into(), json!(i64::from(stream)));
    core::record_usage(kw);
}

fn chk_for_responses(body: &Value) -> Value {
    let msgs = match body.get("input") {
        Some(i @ Value::Array(_)) => i.clone(),
        other => json!([{"content": other.cloned().unwrap_or(Value::Null)}]),
    };
    let mut c = body.clone();
    c["messages"] = msgs;
    c["max_tokens"] = body.get("max_output_tokens").cloned().unwrap_or(Value::Null);
    c
}

fn set(body: &mut Value, k: &str, v: Value) {
    if let Some(o) = body.as_object_mut() {
        o.insert(k.to_string(), v);
    }
}

fn limit_of(r: &Route) -> Option<i64> {
    [r.context_length, r.max_prompt].into_iter().flatten().filter(|x| *x != 0).min()
}

/// Host eines Requests aus HeaderMap (für Medien/Realtime/Batch/Autorouter/Models). Kam der Request über einen
/// eigenen Endpoint (interner Header von `web::pathfix`), ist es dessen synthetischer Host `<slug>.ep.invalid` –
/// damit Pflichten des Endpoints überall greifen, wo der Host ankommt (auch gespeichert in Hintergrund-Jobs).
pub fn request_host_of(headers: &axum::http::HeaderMap) -> String {
    if let Some(slug) = headers.get(crate::core::endpoints::HEADER).and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty()) {
        return format!("{}{}", slug.to_ascii_lowercase(), crate::core::endpoints::SYNTH);
    }
    let secret = crate::config::get().proxy_secret.clone();
    let via_proxy = !secret.is_empty()
        && headers.get("x-lr-proxy").and_then(|v| v.to_str().ok()).is_some_and(|v| crate::security::compare_digest(v.as_bytes(), secret.as_bytes()));
    let raw = if via_proxy {
        headers.get("x-forwarded-host").and_then(|v| v.to_str().ok()).map(|s| s.split(',').next().unwrap_or("").trim().to_string()).filter(|s| !s.is_empty())
    } else {
        None
    }
    .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()).map(str::to_string))
    .unwrap_or_default();
    core::geo::host_only(&raw)
}

/// Client-Geo-Wunsch aus dem Header `X-LR-Geo` (z. B. `eu`, `local`, `eu,local`).
/// Leer/unbekannt wird vom Aufrufer als Fehler behandelt (handle validiert) – nie still ignoriert.
pub fn geo_wish_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers.get("x-lr-geo").and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Strikter No-Fallback aus dem Header `X-LR-No-Fallback` (`1`/`true` = an; alles andere = aus).
pub fn no_fallback_of(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("x-lr-no-fallback")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

/// No-Fallback aus Header/Body/Key/Nutzer vereinen (irgendeine Quelle an = strikt).
/// Zusätzlich gilt `provider.allow_fallbacks == false` bzw. `providers.no_fallback`
/// in `order_routes` (dort gekürzt), Body `_lr_no_fallback` ist serverseitig gesetzt.
pub fn no_fallback_any(headers: Option<&axum::http::HeaderMap>, body: &Value, key: Option<&Row>, user: Option<&Row>) -> bool {
    let from_header = headers.is_some_and(no_fallback_of);
    let from_body = matches!(body.get("_lr_no_fallback"), Some(Value::Bool(true)))
        || matches!(body.get("provider").and_then(|p| p.get("allow_fallbacks")), Some(Value::Bool(false)));
    let from_key = key.and_then(|k| k.opt_i64("no_fallback")).unwrap_or(0) != 0;
    let from_user = user.and_then(|u| u.opt_i64("no_fallback")).unwrap_or(0) != 0;
    from_header || from_body || from_key || from_user
}

/// Alle Client-`_lr_*`-Felder aus einem Body streichen (nie vom Client übernehmen – sie sind intern).
pub fn strip_client_lr(body: &mut Value) {
    if let Some(o) = body.as_object_mut() {
        o.retain(|k, _| !k.starts_with("_lr_"));
    }
}

/// Aktuellen Host als Zusatz-Pflicht in eine bestehende Pflichtenliste einmischen (Stufe 2).
/// Liefert (wirksame Geo, Konflikt) inkl. aller Quellen + Host.
pub fn effective_with_host(user: Option<&Row>, key: Option<&Row>, wish: Option<&str>, host: &str) -> (Option<&'static str>, bool) {
    let (base, conflict) = core::geo::effective_with_client(user, key, wish);
    if conflict {
        return (None, true);
    }
    let Some(hg) = core::geo::host_required_geo(host) else { return (base, false) };
    match base {
        None => (Some(hg), false),
        Some(b) if b == hg => (Some(b), false),
        Some(_) => (None, true),
    }
}

/// Wie `effective_with_host`, aber als Duties-Menge (Paar `{eu,local}` bleibt exakt erhalten):
/// Host-Pflicht wird per `combine_duties` eingemischt (Paar-Bildung erlaubt, sonst Konflikt).
/// Dazu kommen die Endpoints, auf die der Key festgelegt ist.
pub fn effective_with_host_duties(user: Option<&Row>, key: Option<&Row>, wish: Option<&str>, host: &str) -> core::geo::Duties {
    core::geo::with_key_endpoints(geo_duties(user, key, wish, host), key, host)
}

fn geo_duties(user: Option<&Row>, key: Option<&Row>, wish: Option<&str>, host: &str) -> core::geo::Duties {
    let base = core::geo::effective_duties_with(user, key, wish);
    if base.conflict || base.unknown {
        return base;
    }
    let Some(hg) = core::geo::host_required_geo(host) else { return base };
    if !base.is_restricted() {
        return core::geo::duties_of(hg);
    }
    // Basis + Host vereinen (eu-Node + local-Host = Paar; us + eu-Host = Konflikt).
    let raw_base: Option<&str> = match (base.eu, base.local, base.single) {
        (true, true, _) => Some("eu,local"),
        (true, false, _) => Some("eu"),
        (false, true, _) => Some("local"),
        (false, false, Some(g)) => Some(g),
        _ => None,
    };
    core::geo::combine_duties(&[raw_base, Some(hg)])
}

/// Alle Datenresidenz-Wünsche eines Bodys: Header (`_lr_geo_wish`), `provider.data_residency` und Modell-Suffixe wie
/// `:eu` – auch die der Fallback-Modelle, denn der Text ist für alle derselbe.
pub fn body_wish(body: &Value) -> Option<String> {
    let mut w: Vec<String> = Vec::new();
    w.extend(body.get("_lr_geo_wish").map(pystr));
    w.extend(body.pointer("/provider/data_residency").filter(|v| !v.is_null()).map(pystr));
    w.extend(super::handle::model_candidates(body).iter().filter_map(|m| core::models::peel_suffixes(m).2.map(str::to_string)));
    w.retain(|x| !x.trim().is_empty());
    (!w.is_empty()).then(|| w.join(","))
}

/// Pflichten für Text, der den Router schon vor `prepare` verlässt (Guardrails, Moderation):
/// (Datenresidenz, Zero Data Retention verlangt).
pub fn body_duties(user: Option<&Row>, key: Option<&Row>, body: &Value) -> (core::geo::Duties, bool) {
    let host = body.get("_lr_host").and_then(Value::as_str).unwrap_or("");
    let ep = core::endpoints::current().or_else(|| core::endpoints::by_host(host));
    let host = if host.is_empty() { ep.as_ref().map(|e| e.synthetic_host()).unwrap_or_default() } else { host.to_string() };
    let zdr = ep.is_some_and(|e| e.zdr) || body.pointer("/provider/zdr") == Some(&Value::Bool(true));
    let duties = effective_with_host_duties(user, key, body_wish(body).as_deref(), &host);
    let zdr = zdr || duties.zdr();
    (duties, zdr)
}

/// Kann eine Route die Duties-Pflicht erfüllen? (Primär-Geo + `geo_also`.)
pub fn route_satisfies_duties(r: &Route, duties: &core::geo::Duties) -> bool {
    core::geo::base_satisfied(duties, core::geo::route_geo(r).as_deref(), r.pgeo_also.as_deref()) && core::geo::admit_route(duties, r).is_some()
}

/// Routen nach wirksamer Geo filtern. `geo` = wirksame Pflicht (None = alle); `conflict` = nichts erfüllt sie.
/// Gibt (gefilterte Routen, why_out-Einträge) zurück. Auch `region`-Wunsch (exakt auf pregion/pgeo) wird hier geehrt,
/// wenn `wish_region` gesetzt ist.
pub fn geo_filter(routes: Vec<Route>, geo: Option<&'static str>, conflict: bool, wish_region: Option<&str>) -> (Vec<Route>, std::collections::HashMap<i64, String>) {
    let duties = if conflict {
        core::geo::Duties { conflict: true, ..Default::default() }
    } else {
        match geo {
            Some(g) => core::geo::duties_of(g),
            None => core::geo::Duties::none(),
        }
    };
    geo_filter_duties(routes, &duties, wish_region)
}

/// Wie `geo_filter`, aber mit Duties-Menge (Paar `{eu,local}`, `geo_also` für lokal-im-EU-Raum).
/// Die Einzel-Geo-Signatur oben delegiert hierher – Verhalten für einfache Geos unverändert.
pub fn geo_filter_duties(routes: Vec<Route>, duties: &core::geo::Duties, wish_region: Option<&str>) -> (Vec<Route>, std::collections::HashMap<i64, String>) {
    let conflict = duties.conflict || duties.unknown;
    let mut why: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    let label = format!("Datenresidenz {}", duties.label());
    let mut out: Vec<Route> = Vec::new();
    // Eigener Endpoint: Anbieter-Auswahl und ZDR gelten an jedem Eingang, der Routen nach Pflichten filtert.
    let ep = crate::core::endpoints::current();
    for mut r in routes {
        if let Some(e) = &ep
            && let Err(reason) = e.route_ok(&r)
        {
            why.insert(r.route_id, reason);
            continue;
        }
        let rg = core::geo::route_geo(&r);
        let ok_geo = if conflict {
            false
        } else {
            core::geo::base_satisfied(duties, rg.as_deref(), r.pgeo_also.as_deref())
        };
        let ok_region = match wish_region.map(str::trim).filter(|s| !s.is_empty()) {
            None => true,
            Some(w) => {
                let wl = w.to_lowercase();
                r.pregion.as_deref().is_some_and(|p| p.to_lowercase() == wl)
                    || rg.as_deref().is_some_and(|g| g.to_lowercase() == wl)
                    || core::geo::norm(w).is_some_and(|g| rg.as_deref() == Some(g))
            }
        };
        if ok_geo && ok_region {
            // Key auf Endpoints festgelegt: Der erste, der die Route zulässt, bestimmt ihren Platz.
            match core::geo::admit_route(duties, &r) {
                Some((tier, via)) => {
                    r.ep_tier = tier;
                    r.ep = via;
                    out.push(r);
                }
                None => {
                    why.insert(r.route_id, "nicht über die Endpoints dieses API-Keys".to_string());
                }
            }
        } else {
            let reason = if conflict {
                format!("{label} (widersprüchliche Pflichten – kein Anbieter erfüllt sie)")
            } else if !ok_geo {
                format!("{label} nicht erfüllt")
            } else {
                format!("andere Region als gewünscht ({})", wish_region.unwrap_or(""))
            };
            why.insert(r.route_id, reason);
        }
    }
    out.sort_by_key(|r| r.ep_tier);
    (out, why)
}

/// Modell, Freigaben, Routen, Service-Tier, Budget. Err = fertige Fehlerantwort.
/// Ohne Request-Kontext (Hintergrund-Jobs) gelten die Regeln des Endpoints, dessen Host im Body steht.
pub fn prepare(in_fmt: &str, endpoint: &str, key: &Row, user: &Row, body: Value) -> Result<Prepared, Rsp> {
    if crate::core::endpoints::current().is_none()
        && let Some(ep) = body.get("_lr_host").and_then(Value::as_str).and_then(crate::core::endpoints::by_host)
    {
        return crate::core::endpoints::sync_scope(Some(ep), || prepare_in(in_fmt, endpoint, key, user, body));
    }
    prepare_in(in_fmt, endpoint, key, user, body)
}

fn prepare_in(in_fmt: &str, endpoint: &str, key: &Row, user: &Row, mut body: Value) -> Result<Prepared, Rsp> {
    let uid = user.i64("id");
    // Endpoint mit Zero Data Retention: wie `provider.zdr: true` vom Client (geht auch an OpenRouter mit).
    // Nicht-Objekt-`provider` (z. B. null/Array/String) überschreiben, damit ZDR nie unterdrückt werden kann.
    let host = body.get("_lr_host").and_then(Value::as_str).unwrap_or("");
    let key_zdr = core::endpoints::of_key(key, host).is_some_and(|v| !v.is_empty() && v.iter().all(|e| e.zdr));
    if (key_zdr || crate::core::endpoints::current().is_some_and(|e| e.zdr))
        && let Some(o) = body.as_object_mut()
    {
        match o.get_mut("provider").and_then(Value::as_object_mut) {
            Some(po) => {
                po.insert("zdr".into(), Value::Bool(true));
            }
            None => {
                o.insert("provider".into(), serde_json::json!({"zdr": true}));
            }
        }
    }
    let model_name = body.get("model").map(pystr).unwrap_or_default();
    let mut chk = if endpoint == "responses" { chk_for_responses(&body) } else { Value::Null };
    if model_name.ends_with(":batch") {
        return Err(err(
            in_fmt,
            400,
            &format!(
                "'{model_name}' ist eine Batch-Variante – nur über POST /v1/batches (Basis-Modell ohne ':batch' geht auch, der Router nimmt automatisch den günstigsten Batch-Anbieter)"
            ),
            Some("invalid_request_error"),
        ));
    }
    let mut web: Option<Value> = None; // Websuche wie OpenRouter: ":online", plugins [{"id": "web"}], web_search_options
    let mut model_name = model_name;
    if let Some(stripped) = model_name.strip_suffix(":online") {
        model_name = stripped.to_string();
        set(&mut body, "model", json!(model_name));
        web = Some(json!([{"id": "web"}]));
    }
    if let Some(Value::Array(pl)) = body.get("plugins") {
        let wp: Vec<Value> = pl
            .iter()
            .filter(|x| x.is_object() && x.get("id").and_then(Value::as_str) == Some("web") && x.get("enabled") != Some(&Value::Bool(false)))
            .cloned()
            .collect();
        if !wp.is_empty() {
            web = Some(Value::Array(wp));
        }
    }
    if web.is_some() && endpoint != "chat" {
        return Err(err(in_fmt, 400, "Websuche (:online / plugins web) geht über /v1/chat/completions und /v1/messages", Some("unsupported_input")));
    }
    let Some((model, variant, suffix_geo)) = core::models::resolve_model_ex(&model_name) else {
        return Err(err(in_fmt, 404, &format!("Unbekanntes Modell '{model_name}'. Liste: GET /v1/models"), Some("model_not_found")));
    };
    let slug = model.str("slug").to_string();
    let audio = has_audio_input(if endpoint == "responses" { &chk } else { &body });
    if audio && !(in_fmt == "openai" && endpoint == "chat") {
        return Err(err(in_fmt, 400, "Audio geht nur über POST /v1/chat/completions (OpenAI-Format)", Some("unsupported_input")));
    }
    if let Err(d) = core::models::model_rule(Some(user), &slug) {
        return Err(err(in_fmt, 403, &d.message, None));
    }
    let (ok, st, why) = core::key_state(key, Some(&slug), true);
    if !ok {
        log_reject(user, Some(key), &slug, i64::from(st), &crate::brand::msg(&why), &body);
        let code = if why.contains("Minute") { "rate_limited" } else { "limit_exceeded" };
        return Err(err(in_fmt, st, &crate::brand::msg(&why), Some(code)));
    }
    let ptype = if endpoint == "embeddings" { Some("openai") } else { None };
    let prefs: Option<Value> = body.get("provider").filter(|v| v.is_object()).cloned();
    let pr = prefs.clone().unwrap_or_else(|| json!({}));
    let tier: Option<String> = if endpoint != "embeddings" { tiers::parse(&body, in_fmt) } else { None };
    let mut prof = core::stats::request_profile(Some(&slug), Some(if endpoint == "responses" { &chk } else { &body }), endpoint, Some(uid));
    let ck = core::sticky::conv_key(Some(uid), &slug, Some(&body), endpoint);
    let cctx: Option<Ctx> = if endpoint != "embeddings" {
        Some(core::sticky::conv_context(Some(uid), Some(&slug), Some(if endpoint == "responses" { &chk } else { &body }), endpoint, ck.as_deref()))
    } else {
        None
    };
    let has_order = truthy(pr.get("order"));
    let order_tier = tier.as_deref().filter(|t| !matches!(*t, "standard" | "invalid"));
    let use_ctx = match &cctx {
        Some(c) if !has_order && prof.prefix >= CACHE_MIN_TOKENS => Some(c),
        _ => None,
    };
    // Datenresidenz (ent-pol): wirksame Pflicht + Client-Wünsche + Host. Filter VOR order_routes,
    // damit pin_first/Sticky/Probe nie eine gesperrte Route anrühren. Client darf nur verschärfen.
    // Wünsche: Header `X-LR-Geo` (serverseitig als `_lr_geo_wish` im Body), Body `data_residency`,
    // Modell-Suffix (`:eu`, `:local`, …). Unbekannt/unvereinbar = Konflikt (fail-closed, nie still droppen).
    let wish_body = pr.get("data_residency").map(pystr).filter(|s| !s.trim().is_empty());
    let wish_hdr = body.get("_lr_geo_wish").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let wish_region = pr.get("region").map(pystr).filter(|s| !s.trim().is_empty());
    let host_hdr = body.get("_lr_host").and_then(Value::as_str).unwrap_or("").to_string();
    let req_host = if !host_hdr.is_empty() { core::geo::host_only(&host_hdr) } else { String::new() };
    // Alle Wünsche als Duties vereinen; unbekannt → Konflikt (nichts erfüllt sie).
    let mut wish_parts: Vec<Option<String>> = Vec::new();
    if let Some(w) = &wish_hdr {
        wish_parts.push(Some(w.clone()));
    }
    if let Some(w) = &wish_body {
        wish_parts.push(Some(w.clone()));
    }
    if let Some(g) = suffix_geo {
        wish_parts.push(Some(g.to_string()));
    }
    let wish_duties = if wish_parts.is_empty() {
        core::geo::Duties::none()
    } else {
        let refs: Vec<Option<&str>> = wish_parts.iter().map(|o| o.as_deref()).collect();
        core::geo::combine_duties(&refs)
    };
    let eff_duties = if wish_duties.conflict || wish_duties.unknown {
        // Unbekannter/unvereinbarer Wunsch: fail-closed (Konflikt), Pflicht bleibt als Meldung sichtbar.
        let mut d = wish_duties;
        d.unknown = true;
        d
    } else {
        // Einzel-Wunsch als Rohtext an effective_with_host_duties (Paar "eu,local" bleibt erhalten).
        let wish_raw: Option<String> = if wish_duties.is_restricted() {
            Some(match (wish_duties.eu, wish_duties.local, wish_duties.single) {
                (true, true, _) => "eu,local".to_string(),
                (true, false, _) => "eu".to_string(),
                (false, true, _) => "local".to_string(),
                (false, false, Some(g)) => g.to_string(),
                _ => String::new(),
            })
        } else {
            None
        };
        effective_with_host_duties(Some(user), Some(key), wish_raw.as_deref(), &req_host)
    };
    let eff_conflict = eff_duties.conflict || eff_duties.unknown;
    let (eff_geo, _): (Option<&'static str>, bool) = if eff_conflict || (eff_duties.eu && eff_duties.local) {
        (None, eff_conflict)
    } else if eff_duties.eu {
        (Some("eu"), false)
    } else if eff_duties.local {
        (Some("local"), false)
    } else {
        (eff_duties.single, false)
    };
    // Suffix-Geo wirkt wie ein Client-Wunsch: sie darf die Pflicht nie lockern (effective_* oben),
    // aber ein konkretes Region-Feld bleibt exakter Filter.
    let (geo_routes, geo_why) = geo_filter_duties(
        core::routing::routes_for(model.i64("id"), ptype, Some(user)),
        &eff_duties,
        wish_region.as_deref(),
    );
    if geo_routes.is_empty() && (eff_duties.is_restricted() || wish_region.is_some()) {
        let msg = if wish_region.is_some() && !eff_duties.is_restricted() {
            format!("Kein Anbieter erfüllt die Datenresidenz für '{slug}' (Region {})", wish_region.as_deref().unwrap_or(""))
        } else {
            eff_duties.no_route(&slug)
        };
        return Err(err(in_fmt, 404, &msg, Some("no_endpoints")));
    }
    if geo_routes.is_empty()
        && let Some(e) = crate::core::endpoints::current().filter(|e| e.restricts_providers())
    {
        let msg = format!("Kein Anbieter für '{slug}' über den Endpoint {} freigegeben", e.name);
        return Err(err(in_fmt, 404, &msg, Some("no_endpoints")));
    }
    let _ = eff_geo;
    // Strikter No-Fallback: Header/Body/Key/Nutzer (allow_fallbacks:false + providers.no_fallback
    // kürzt order_routes zusätzlich). Client-_lr_*-Felder wurden beim Eintritt gestrichtet;
    // die vom Server gesetzten `_lr_no_fallback`/`_lr_geo_wish` hier wieder serverseitig setzen.
    let no_fallback = no_fallback_any(None, &body, Some(key), Some(user));
    set(&mut body, "_lr_no_fallback", json!(no_fallback));
    if let Some(pr2) = prefs.clone() {
        let _ = pr2;
    }
    let (mut routes, meta): (Vec<Route>, crate::core::order::OrderMeta) = core::order::order_routes(
        geo_routes,
        &crate::core::order::OrderOpts { sort: variant, prefs: prefs.as_ref(), prof: Some(&prof), tier: order_tier, warm_route: None, probe: true, ctx: use_ctx, no_fallback },
    );
    let mut signer_used: Option<i64> = None;
    let signer = match &cctx {
        Some(c) if !has_order && signed_thinking(&body, Some(uid)) => c.warm,
        _ => None,
    };
    if let Some(sg) = signer
        && !routes.is_empty()
        && routes[0].route_id != sg
        && let Some(pos) = routes.iter().position(|r| r.route_id == sg && r.ep_tier == routes[0].ep_tier)
        && !meta.sick.contains(&sg)
    {
        let w = routes.remove(pos);
        routes.insert(0, w);
        signer_used = Some(sg);
    }
    let base: Vec<Route> = routes.clone();
    let mut why_out: HashMap<i64, String> = geo_why; // route_id → warum nicht (Geo-Sperren sichtbar)
    for r in &routes {
        if r.ptype == "openrouter" && !or_can(r, &body) {
            why_out.insert(r.route_id, if truthy(body.get("tools")) { "kann keine Tools" } else { "kein Structured Output" }.into());
        }
    }
    if web.is_some() {
        // Websuche rechnet OpenRouter ab (usage.cost) – direkte Provider können sie nicht abrechnen
        for r in &routes {
            if r.ptype != "openrouter" {
                why_out.entry(r.route_id).or_insert_with(|| "keine Websuche (nur über OpenRouter)".into());
            }
        }
        if !routes.iter().any(|r| !why_out.contains_key(&r.route_id)) {
            return Err(err(in_fmt, 400, &format!("Websuche ist für '{slug}' nicht verfügbar (kein Anbieter über OpenRouter)"), Some("unsupported_input")));
        }
    }
    if pr.get("require_parameters") == Some(&Value::Bool(true)) {
        let need = req_params(&body);
        for r in &routes {
            if !why_out.contains_key(&r.route_id) && !params_ok(r, &need) {
                why_out.insert(r.route_id, "kann nicht alle Parameter (require_parameters)".into());
            }
        }
    }
    let dc_deny = pr.get("data_collection").map(pystr).is_some_and(|s| s.to_lowercase() == "deny");
    let zdr = pr.get("zdr") == Some(&Value::Bool(true));
    for r in &routes {
        // Gratis-Endpoints dürfen Prompts speichern/zum Training nutzen → nie bei deny/zdr
        if (dc_deny || zdr) && r.is_free() && !why_out.contains_key(&r.route_id) {
            why_out.insert(r.route_id, "Gratis-Endpoint (Datennutzung möglich)".into());
            continue;
        }
        // OpenRouter-Anbieter prüft OpenRouter selbst (Flags gehen mit)
        if why_out.contains_key(&r.route_id) || r.ptype == "openrouter" {
            continue;
        }
        if dc_deny && r.pdc.as_deref().unwrap_or("").to_lowercase() != "deny" {
            why_out.insert(r.route_id, "Datennutzung nicht ausgeschlossen (data_collection=deny)".into());
        } else if zdr && !r.pzdr.is_some_and(|z| z != 0) {
            why_out.insert(r.route_id, "keine Zero Data Retention (zdr)".into());
        }
    }
    if wants_json(&body, endpoint) {
        // Kiro kennt kein response_format – würde still als Freitext antworten
        let kr: Vec<&Route> = routes.iter().filter(|r| r.ptype == "kiro").collect();
        for r in &kr {
            why_out.entry(r.route_id).or_insert_with(|| "kein Structured Output".into());
        }
        if !kr.is_empty() && routes.iter().all(|r| why_out.contains_key(&r.route_id)) {
            return Err(err(in_fmt, 400, &format!("Structured Output (JSON-Format) geht für '{slug}' bei keinem Anbieter"), Some("unsupported_input")));
        }
    }
    routes.retain(|r| !why_out.contains_key(&r.route_id));
    if routes.is_empty() && (truthy(pr.get("max_price")) || truthy(pr.get("require_parameters")) || dc_deny || zdr || truthy(pr.get("only")) || truthy(pr.get("ignore"))) {
        return Err(err(
            in_fmt,
            404,
            &format!("Kein Provider für '{slug}' erfüllt die provider-Vorgaben (max_price/require_parameters/data_collection/zdr/only/ignore)"),
            Some("no_endpoints"),
        ));
    }
    if audio {
        // Audio-Tokens kosten mehr als Text: nur OpenRouter (≥ usage.cost) oder Routen mit Audio-Tarif
        routes.retain(|r| r.ptype == "openrouter" || r.audio_ok.is_some_and(|a| a != 0));
        if routes.is_empty() {
            return Err(err(in_fmt, 400, &format!("Audio wird für '{slug}' nicht unterstützt (kein Anbieter mit Audio-Abrechnung)"), Some("unsupported_input")));
        }
    }
    let has_img = has_image_input(if endpoint == "responses" { &chk } else { &body });
    if has_img {
        // Reine Text-Upstreams (LR_PLAIN_UPSTREAMS) können nur Text; Kiro nimmt Bilder nur bei Claude
        routes.retain(|r| reasoning::style(r) != "plain" && !(r.ptype == "kiro" && !kiro::supports_images(&r.upstream_model)));
    }
    let mut mo_info: Option<transforms::Info> = None;
    let mut orig: Option<Value> = None; // Original-Body, falls middle-out `body` ersetzt hat (nur für non-responses relevant)
    if endpoint != "embeddings" && !routes.is_empty() {
        let lims: Vec<Option<i64>> = routes.iter().map(limit_of).collect();
        let all_lim = lims.iter().all(Option::is_some);
        let mx = lims.iter().flatten().copied().max().unwrap_or(0);
        if all_lim && (prof.prompt as f64) > (mx as f64) * 0.97 && transforms::enabled(&body, Some(mx)) {
            // middle-out (OpenRouter): Mitte des Verlaufs weglassen statt mit „zu lang“ abzubrechen
            let cap = ["max_tokens", "max_completion_tokens", "max_output_tokens"]
                .iter()
                .find_map(|k| body.get(*k).filter(|v| truthy(Some(v))))
                .and_then(py_int)
                .unwrap_or(0);
            let reserve_out = cap.min(mx / 4);
            let target = (((mx - reserve_out) as f64) * 0.95) as i64 - 256;
            let (nb, info) = transforms::apply(&body, endpoint, &slug, target);
            orig = Some(std::mem::replace(&mut body, nb)); // Python: `chk` zeigt weiter auf den Original-Body
            mo_info = Some(info);
            if endpoint == "responses" {
                chk = chk_for_responses(&body);
            }
            prof = core::stats::request_profile(Some(&slug), Some(if endpoint == "responses" { &chk } else { &body }), endpoint, Some(uid));
        }
        if all_lim && (prof.prompt as f64) > (mx as f64) * 1.2 + 2000.0 {
            let msg = format!(
                "Prompt zu lang für '{slug}': ca. {} Tokens, der größte Kontext liegt bei {} Tokens. Bitte kürzen oder den Verlauf komprimieren.",
                group(prof.prompt),
                group(mx)
            )
            .replace(',', ".");
            log_reject(user, Some(key), &slug, 400, &msg, &body);
            return Err(err(in_fmt, 400, &msg, Some("context_length_exceeded")));
        }
        let fit: Vec<Route> = routes.iter().filter(|r| limit_of(r).is_none_or(|l| prof.prompt <= l)).cloned().collect();
        if !fit.is_empty() {
            for r in &routes {
                if !fit.iter().any(|f| f.route_id == r.route_id) {
                    why_out.insert(r.route_id, "Kontext zu klein".into());
                }
            }
            routes = fit;
        }
        let cur = if endpoint == "responses" { &chk } else { orig.as_ref().unwrap_or(&body) };
        let nbytes = if routes.iter().any(|r| r.max_body.is_some_and(|m| m != 0)) { crate::pyjson::dumps(cur).chars().count() as f64 } else { 0.0 };
        let nimg = count_images(cur);
        let too_big = |r: &Route| r.max_body.is_some_and(|m| m != 0) && nbytes >= (r.max_body.unwrap_or(0) as f64) * 0.9;
        let too_many = |r: &Route| nimg != 0 && r.max_images.is_some_and(|m| m != 0) && nimg > r.max_images.unwrap_or(0);
        let small: Vec<Route> = routes.iter().filter(|r| !too_big(r) && !too_many(r)).cloned().collect();
        if !small.is_empty() && small.len() < routes.len() {
            for r in &routes {
                if !small.iter().any(|s| s.route_id == r.route_id) {
                    let w = if nimg != 0 && r.max_images.is_some_and(|m| m != 0) && nimg > r.max_images.unwrap_or(0) { "zu viele Bilder für diesen Anbieter" } else { "Request zu groß für diesen Anbieter" };
                    why_out.insert(r.route_id, w.into());
                }
            }
            routes = small;
        }
        if has_image_input(cur) {
            let pics: Vec<Route> = routes.iter().filter(|r| !r.no_images.is_some_and(|n| n != 0.0)).cloned().collect();
            if !pics.is_empty() {
                for r in &routes {
                    if !pics.iter().any(|p| p.route_id == r.route_id) {
                        why_out.insert(r.route_id, "nimmt keine Bilder".into());
                    }
                }
                routes = pics;
            }
            if !has_order {
                // hat zuletzt Bilder abgelehnt → nur noch als Reserve
                let t = now();
                let trouble = IMG_TROUBLE.lock().clone();
                for r in &routes {
                    if trouble.get(&r.route_id).copied().unwrap_or(0.0) > t {
                        why_out.insert(r.route_id, "lehnte zuletzt Bilder ab, nur Reserve".into());
                    }
                }
                routes.sort_by_key(|r| trouble.get(&r.route_id).copied().unwrap_or(0.0) > t);
            }
        }
    }
    if !routes.is_empty() && !has_order {
        // gerade rate-limited → erst die anderen (spart je einen Roundtrip)
        let t = now();
        let cool = RATE_COOL.lock().clone();
        for r in &routes {
            if cool.get(&r.route_id).copied().unwrap_or(0.0) > t {
                why_out.insert(r.route_id, "gerade überlastet (429), kurze Pause".into());
            }
        }
        routes.sort_by_key(|r| cool.get(&r.route_id).copied().unwrap_or(0.0) > t);
    }
    if !routes.is_empty() {
        let t = now();
        let down = ACCOUNT_DOWN.lock().clone();
        for r in &routes {
            if down.get(&r.provider_id).copied().unwrap_or(0.0) > t {
                why_out.insert(r.route_id, "Provider-Konto gerade gesperrt (Guthaben/Key), nur Reserve".into());
            }
        }
        routes.sort_by_key(|r| down.get(&r.provider_id).copied().unwrap_or(0.0) > t);
    }
    for r in &routes {
        if meta.sick.contains(&r.route_id) {
            why_out.entry(r.route_id).or_insert_with(|| meta.sick_why.get(&r.route_id).cloned().unwrap_or_else(|| "gerade gestört".into()));
        }
    }
    let ctx_used = use_ctx.cloned();
    super::prepare2::finish(PrepIn { in_fmt, endpoint, key, user, body, chk, model, variant, tier, web, routes, base, why_out, meta, cctx, signer_used, prof_raw: prof.raw, ck, mo_info, slug, ctx_used })
}

pub(super) struct PrepIn<'a> {
    pub(super) in_fmt: &'a str,
    pub(super) endpoint: &'a str,
    pub(super) key: &'a Row,
    pub(super) user: &'a Row,
    pub(super) body: Value,
    pub(super) chk: Value,
    pub(super) model: Row,
    pub(super) variant: Option<&'static str>,
    pub(super) tier: Option<String>,
    pub(super) web: Option<Value>,
    pub(super) routes: Vec<Route>,
    pub(super) base: Vec<Route>,
    pub(super) why_out: HashMap<i64, String>,
    pub(super) meta: OrderMeta,
    pub(super) cctx: Option<Ctx>,
    pub(super) signer_used: Option<i64>,
    pub(super) prof_raw: i64,
    pub(super) ck: Option<String>,
    pub(super) mo_info: Option<transforms::Info>,
    pub(super) slug: String,
    pub(super) ctx_used: Option<Ctx>,
}
