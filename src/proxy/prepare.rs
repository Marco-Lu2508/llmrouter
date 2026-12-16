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

/// Host eines Requests aus HeaderMap (für Medien/Realtime/Batch/Autorouter/Models).
pub fn request_host_of(headers: &axum::http::HeaderMap) -> String {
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

/// Routen nach wirksamer Geo filtern. `geo` = wirksame Pflicht (None = alle); `conflict` = nichts erfüllt sie.
/// Gibt (gefilterte Routen, why_out-Einträge) zurück. Auch `region`-Wunsch (exakt auf pregion/pgeo) wird hier geehrt,
/// wenn `wish_region` gesetzt ist.
pub fn geo_filter(routes: Vec<Route>, geo: Option<&'static str>, conflict: bool, wish_region: Option<&str>) -> (Vec<Route>, std::collections::HashMap<i64, String>) {
    let mut why: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    let label = geo.map(|g| format!("Datenresidenz {g}")).unwrap_or_else(|| "Datenresidenz".to_string());
    let mut out: Vec<Route> = Vec::new();
    for r in routes {
        let rg = core::geo::route_geo(&r);
        let ok_geo = if conflict {
            false
        } else {
            core::geo::satisfies(geo, rg.as_deref())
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
            out.push(r);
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
    (out, why)
}

/// Modell, Freigaben, Routen, Service-Tier, Budget. Err = fertige Fehlerantwort.
pub fn prepare(in_fmt: &str, endpoint: &str, key: &Row, user: &Row, mut body: Value) -> Result<Prepared, Rsp> {
    let uid = user.i64("id");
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
    // Datenresidenz (ent-pol): wirksame Pflicht + Client-Wunsch + Host. Filter VOR order_routes,
    // damit pin_first/Sticky/Probe nie eine gesperrte Route anrühren. Client darf nur verschärfen.
    let wish_geo = pr.get("data_residency").map(pystr).filter(|s| !s.trim().is_empty());
    let wish_region = pr.get("region").map(pystr).filter(|s| !s.trim().is_empty());
    let host_hdr = body.get("_lr_host").and_then(Value::as_str).unwrap_or("").to_string();
    let req_host = if !host_hdr.is_empty() { core::geo::host_only(&host_hdr) } else { String::new() };
    let (eff_geo, eff_conflict) = effective_with_host(Some(user), Some(key), wish_geo.as_deref().or(suffix_geo), &req_host);
    // Suffix-Geo wirkt wie ein Client-Wunsch: sie darf die Pflicht nie lockern (effective_* oben),
    // aber ein konkretes Region-Feld bleibt exakter Filter.
    let (geo_routes, geo_why) = geo_filter(
        core::routing::routes_for(model.i64("id"), ptype, Some(user)),
        eff_geo,
        eff_conflict,
        wish_region.as_deref(),
    );
    if geo_routes.is_empty() && (eff_geo.is_some() || eff_conflict || wish_region.is_some()) {
        let geo_label = eff_geo.unwrap_or("eu");
        let msg = if eff_conflict {
            format!("Kein Anbieter erfüllt die Datenresidenz für '{slug}' (widersprüchliche Pflichten)")
        } else {
            format!("Kein Anbieter erfüllt die Datenresidenz {geo_label} für '{slug}'")
        };
        return Err(err(in_fmt, 404, &msg, Some("no_endpoints")));
    }
    let (mut routes, meta): (Vec<Route>, crate::core::order::OrderMeta) = core::order::order_routes(
        geo_routes,
        &crate::core::order::OrderOpts { sort: variant, prefs: prefs.as_ref(), prof: Some(&prof), tier: order_tier, warm_route: None, probe: true, ctx: use_ctx },
    );
    let mut signer_used: Option<i64> = None;
    let signer = match &cctx {
        Some(c) if !has_order && signed_thinking(&body, Some(uid)) => c.warm,
        _ => None,
    };
    if let Some(sg) = signer
        && !routes.is_empty()
        && routes[0].route_id != sg
        && let Some(pos) = routes.iter().position(|r| r.route_id == sg)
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
