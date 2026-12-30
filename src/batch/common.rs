//! Gemeinsame Helfer für Batch-API und Worker: Limits, Auth-Prüfung je Item, Routenwahl, Body-Lesen.
use axum::body::Body;
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::Value;

use crate::core::models::{model_rule, resolve_model};
use crate::core::order::{OrderOpts, order_routes};
use crate::core::prices::or_batch_prices;
use crate::core::routing::{self, routes_for};
use crate::core::stats::{est_cost, request_profile, route_stats};
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::proxy;
use crate::tiers;
use crate::translate::util::pystr;

pub const MAX_ITEMS: usize = 5000;
/// Header-Liste eines Upstream-Requests (Betas via `take_extra_betas`).
pub type Hdrs = Vec<(String, String)>;
pub const MAX_FILE: usize = 100_000_000;
pub const MAX_JSON: usize = 32_000_000;
pub const MAX_USER_FILES: i64 = 50;
pub const MAX_USER_BYTES: i64 = 500_000_000;
pub const POLL_EVERY: f64 = 30.0;
pub const LOCAL_PARALLEL: usize = 2;
pub const WINDOW: f64 = 24.0 * 3600.0;

pub fn now() -> f64 {
    core::now_ts()
}

/// `prefix_<24 hex>` wie Python `_oid`.
pub fn oid(prefix: &str) -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &hex[..24])
}

/// Fehlerantwort im Format der API (OpenAI/Anthropic).
pub fn err_resp(fmt: &str, status: u16, msg: &str) -> Response {
    proxy::err(fmt, status, msg, None).into_response()
}

/// JSON-Antwort mit Status 200.
pub fn ok_json(v: Value) -> Response {
    proxy::Rsp::json(200, v).into_response()
}

/// `check_item{_host}`: wirksame Datenresidenz (mit Host) für Annahme und Worker-Re-Checks.
/// Liefert (Geo-Pflicht, Konflikt) – dieselbe Rechnung wie die Live-Vorbereitung.
pub fn effective_geo(user: Option<&Row>, key: Option<&Row>, host: &str) -> (Option<&'static str>, bool) {
    crate::proxy::prepare::effective_with_host(user, key, None, host)
}

/// Gespeicherter Host eines Batches (Annahmezeit) – leer bei Alt-Batches ohne Host-Spalte.
pub fn batch_host(b: &Row) -> String {
    b.opt_str("lr_host").unwrap_or("").to_string()
}

/// Gespeicherte wirksame Geo-Pflicht eines Batches (Annahmezeit). `Some("")` = Pflicht war leer/unbekannt.
pub fn batch_geo(b: &Row) -> Option<String> {
    b.opt_str("lr_geo").map(str::to_string)
}

/// Strikter No-Fallback dieses Batches (Annahmezeit festgehalten): nur die gespeicherte
/// Route zählt, kein Wechsel auf andere Routen/Anbieter (Worker + Einreichung).
pub fn batch_no_fallback(b: &Row) -> bool {
    b.opt_i64("lr_no_fallback").unwrap_or(0) != 0
}

/// Prüft eine Route gegen die bei der Annahme gespeicherte Datenresidenz (Duties inkl. geo_also).
pub fn route_geo_ok(b: &Row, route: &Route) -> bool {
    let want = batch_geo(b).filter(|g| !g.is_empty());
    match want.as_deref() {
        Some("conflict") => false,
        // `eu|local`: Der Key durfte bei der Annahme über mehrere Endpoints laufen – einer davon muss passen.
        Some(w) => w.split('|').any(|w| {
            let d = crate::core::geo::duties_of(w);
            crate::core::geo::satisfies_all(&d, crate::core::geo::route_geo(route).as_deref(), route.pgeo_also.as_deref())
        }),
        None => true,
    }
}

/// Meldung eines Items, dessen Route die Vorgaben nicht mehr erfüllt.
pub const NOT_ALLOWED: &str = "kein Provider erfüllt die Datenresidenz oder die Regeln des Endpoints";

/// Darf die gespeicherte Route eines Batches jetzt noch benutzt werden? Es gelten die Pflicht der Annahme, die heutige von
/// Nutzer und Key (mit dem Host der Annahme) und die heutigen Regeln des Endpoints, über den der Batch kam.
pub fn route_allowed(b: &Row, route: &Route) -> bool {
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&b.i64("user_id")]);
    let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&b.i64("key_id")]);
    let host = batch_host(b);
    let duties = crate::proxy::prepare::effective_with_host_duties(user.as_ref(), key.as_ref(), None, &host);
    route_geo_ok(b, route)
        && crate::proxy::prepare::route_satisfies_duties(route, &duties)
        && core::endpoints::by_host(&host).is_none_or(|e| e.allows_model(&route.mslug) && e.route_ok(route).is_ok())
}

/// No-Fallback eines Batches aus Zeile/Key/Nutzer (Annahme + Worker gleich rechnen).
pub fn effective_no_fallback(b: Option<&Row>, user: Option<&Row>, key: Option<&Row>) -> bool {
    let from_batch = b.is_some_and(batch_no_fallback);
    let from_key = key.and_then(|k| k.opt_i64("no_fallback")).unwrap_or(0) != 0;
    let from_user = user.and_then(|u| u.opt_i64("no_fallback")).unwrap_or(0) != 0;
    from_batch || from_key || from_user
}

/// Wie `check_item`, ohne Host (Alt-Aufrufer/Tests).
pub fn check_item(user: &Row, key: &Row, model_slug: &str) -> Result<Row, String> {
    check_item_host(user, key, model_slug, "")
}

pub fn check_item_host(user: &Row, key: &Row, model_slug: &str, host: &str) -> Result<Row, String> {
    check_item_host_wish(user, key, model_slug, host, None)
}

/// Modell-Slug prüfen (Freigabe, Key-Status) wie `_check_item`, mit Host-Pflicht & `X-LR-Geo`.
pub fn check_item_host_wish(user: &Row, key: &Row, model_slug: &str, host: &str, wish: Option<&str>) -> Result<Row, String> {
    // OpenRouter-Schreibweise der Batch-Variante → Basismodell
    let slug = model_slug.strip_suffix(":batch").unwrap_or(model_slug);
    let Some((model, _)) = resolve_model(slug) else {
        return Err(format!("Unbekanntes Modell '{slug}'"));
    };
    let mslug = model.str("slug").to_string();
    if let Err(d) = model_rule(Some(user), &mslug) {
        return Err(d.message);
    }
    // Datenresidenz (ent-pol): Item nur, wenn eine passende Route existiert (kein Fallback über die Grenze).
    {
        let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
        if duties.conflict || duties.unknown || duties.is_restricted() {
            let rs = routes_for(model.i64("id"), None, Some(user));
            let (f, _w) = crate::proxy::prepare::geo_filter_duties(rs, &duties, None);
            if f.is_empty() {
                return Err(duties.no_route(&mslug));
            }
        }
    }
    let (ok, _, why) = core::key_state(key, Some(&mslug), false);
    if !ok {
        return Err(why);
    }
    Ok(model)
}

/// OpenRouter-Route mit Batch-Variante (`:batch`-Preise vom Sync).
pub fn or_batch(r: &Route) -> bool {
    r.ptype == "openrouter" && or_batch_prices(r).is_some()
}

/// Native Batch-API dieses Providers (gleicher Typ wie Batch-API) oder OpenRouter-Batch.
pub fn native(r: &Route) -> bool {
    (matches!(r.batch_api.as_str(), "openai" | "anthropic") && r.batch_api == r.ptype) || or_batch(r)
}

/// Rabattfaktor eines Routen-Batch (1.0 ohne native Batch-API). Python: `float(batch_factor or 1)`.
pub fn batch_factor(r: &Route) -> f64 {
    if or_batch(r) {
        return 1.0; // absolute Preise; Budget-Schätzung bleibt beim Normalpreis
    }
    if native(r) {
        if r.batch_factor == 0.0 { 1.0 } else { r.batch_factor }
    } else {
        1.0
    }
}

/// Route für ein Item wählen (`_pick_route`): Batch-fähig bevorzugt, danach günstigster effektiver Batch-Preis.
pub fn pick_route(model: &Row, endpoint: &str, body: Option<&Value>) -> Option<Route> {
    pick_route_host(model, endpoint, body, None, None, "")
}

/// Wie `pick_route`, mit Geo-Pflicht (Nutzer/Key/Host) – gefiltert VOR der Reihenfolge.
pub fn pick_route_host(model: &Row, endpoint: &str, body: Option<&Value>, user: Option<&Row>, key: Option<&Row>, host: &str) -> Option<Route> {
    pick_route_host_wish(model, endpoint, body, user, key, host, None)
}

/// Wie `pick_route_host`, inkl. `X-LR-Geo` und `*_duties`.
pub fn pick_route_host_wish(model: &Row, endpoint: &str, body: Option<&Value>, user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>) -> Option<Route> {
    let ptype = if endpoint == "embeddings" { Some("openai") } else { None };
    let strict = key.and_then(|k| k.opt_i64("no_fallback")).unwrap_or(0) != 0
        || user.and_then(|u| u.opt_i64("no_fallback")).unwrap_or(0) != 0;
    let opts = OrderOpts { sort: Some("price"), prefs: None, prof: None, tier: None, warm_route: None, probe: false, ctx: None, no_fallback: strict };
    let duties = crate::proxy::prepare::effective_with_host_duties(user, key, wish, host);
    let (geo_rs, _why) = crate::proxy::prepare::geo_filter_duties(routes_for(model.i64("id"), ptype, user), &duties, None);
    let (routes, _) = order_routes(geo_rs, &opts);
    let rs: Vec<Route> = routes
        .into_iter()
        .filter(|r| {
            let ba = if r.batch_api.is_empty() { "local" } else { r.batch_api.as_str() };
            ba != "off" && (tiers::factors(r, "standard", None).is_some() || (r.batch_only() && or_batch(r)))
        })
        .collect();
    if rs.is_empty() {
        return None;
    }
    // Profil DIESES Items; Cache-Treffer zwischen Batch-Items sind nicht planbar → ohne Cache rechnen
    let kind = if endpoint == "embeddings" { "embeddings" } else { "chat" };
    let mut prof = request_profile(Some(model.str("slug")), body, kind, None);
    prof.rate = 0.0;
    let t = now();
    let mut best: Option<((i64, i64), f64, Route)> = None;
    for r in rs {
        let st = route_stats(r.route_id);
        let sick = match st.last_fail_ts.filter(|t| *t != 0.0) {
            Some(ts) if st.fail_streak >= 3 && t - ts < 600.0 => 1,
            _ => 0,
        };
        let v = est_cost(&r, &prof, None, false, true) * 1e6;
        let c = (v * 1e6).round() / 1e6; // Python: round(est * 1e6, 6)
        let better = match &best {
            None => true,
            Some((bs, bc, _)) => ((sick, r.ep_tier), c) < (*bs, *bc),
        };
        if better {
            best = Some(((sick, r.ep_tier), c, r));
        }
    }
    best.map(|(_, _, r)| r)
}

/// Item-Body gegen Gebührensätze/Tier/Geo validieren (H3): Was der Router nicht sicher
/// abrechnen kann, wird bei der Annahme mit klarer 400-Meldung abgelehnt – nie still
/// gratis durchlassen. Rueckgabe: Fehlertext (ohne custom_id-Praefix) oder Ok.
pub fn validate_item_pricing(api: &str, endpoint: &str, body: &Value, route: &Route) -> Result<(), String> {
    // Service-Tier aus dem Item-Body: nur Tiers mit Tarif auf dieser Route (wie prepare2)
    if endpoint != "embeddings" {
        let in_fmt = if endpoint == "responses" { "openai" } else { api };
        if let Some(t) = tiers::parse(body, in_fmt) {
            if t == "invalid" {
                return Err("Unbekanntes service_tier – erlaubt: standard, flex, fast (priority), ultrafast".into());
            }
            if t != "standard" && tiers::factors(route, &t, None).is_none() {
                return Err(format!("service_tier '{t}' wird für diese Route nicht angeboten – Gebühr wäre nicht belegt"));
            }
        }
    }
    // Anthropic-Gebuehren: inference_geo + Server-Tools wie im Live-Pfad (build_upstream lehnt
    // Unabrechenbares schon ab – hier zusaetzlich der Batch-Vertrag: Server-Tools nur auf
    // Familien mit belegten Saetzen, sonst 400 statt Gratis-Lauf)
    if route.ptype == "anthropic" && endpoint != "responses" {
        if crate::proxy::fields::reject_geo_us(body, route).is_some() {
            return Err("inference_geo \"us\" wird für diesen Anbieter nicht unterstützt (nur Anthropic direkt, 1,1x belegt) – bitte ohne inference_geo (global) anfragen".into());
        }
        let fees = crate::proxy::fields::fee_tool_types(body);
        if !fees.is_empty() {
            let fam = crate::core::fees::family(route);
            let ok = match fam {
                crate::core::fees::Family::AnthropicDirect => true,
                crate::core::fees::Family::Vertex => fees.iter().all(|t| t.starts_with("web_search")),
                _ => false,
            };
            if !ok {
                return Err(format!("Server-Tool(s) {} werden für diesen Anbieter nicht abgerechnet (keine belegten Gebührensätze) – bitte Anthropic-direkt-Route nutzen", fees.join(", ")));
            }
        }
        if let Some(am) = crate::core::fees::advisor_model_of(Some(body))
            && am != route.upstream_model
            && db::q1(
                "SELECT 1 FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.upstream_model=? AND r.enabled=1 AND p.enabled=1 AND p.name=? LIMIT 1",
                &[&am, &route.pname],
            ).is_none()
        {
            return Err(format!("Advisor-Modell '{am}' hat keine Route beim Anbieter – Iterations-Kosten wären nicht belegt"));
        }
    }
    // OpenAI-Chat-Batch mit Hosted-Tools (web_search/code_interpreter/...): Chat-Completions
    // kennen keine Hosted-Tools – build_upstream wirft sie schon mit 400 weg; hier explizit,
    // damit kein stilles Wegfallen entsteht.
    if endpoint == "chat" && route.ptype == "openai" {
        let hosted = crate::proxy::fields::fee_tool_types(body);
        if !hosted.is_empty() {
            return Err(format!("Hosted-Tool(s) {} werden im Chat-Batch nicht unterstützt – bitte über /v1/responses oder ohne Tool anfragen", hosted.join(", ")));
        }
    }
    Ok(())
}

/// Body lesen und als JSON-Objekt validieren (`_read_json`). Größenlimit über Content-Length und Stream.
pub async fn read_json(headers: &HeaderMap, body: Body, fmt: &str) -> Result<Value, Response> {
    const TOO_BIG: &str = "Request zu groß (max. 32 MB)";
    let cl = headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    if cl > MAX_JSON {
        return Err(err_resp(fmt, 413, TOO_BIG));
    }
    let raw = match axum::body::to_bytes(body, MAX_JSON).await {
        Ok(b) => b,
        Err(_) => return Err(err_resp(fmt, 413, TOO_BIG)),
    };
    let v: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return Err(err_resp(fmt, 400, "Body ist kein gültiges JSON")),
    };
    if !v.is_object() {
        return Err(err_resp(fmt, 400, "Body muss ein JSON-Objekt sein"));
    }
    Ok(v)
}

/// Upstream-Body eines Items für Logs/Abrechnung, mit `stream` entfernt (Python `body.pop("stream")`).
pub fn item_body(v: &Value) -> Value {
    let mut b = v.clone();
    if let Some(m) = b.as_object_mut() {
        m.remove("stream");
    }
    b
}

/// Modell-Name aus einem Item-Body als String (Python `str(body["model"])`).
pub fn model_name(body: &Value) -> String {
    pystr(body.get("model").unwrap_or(&Value::Null))
}

pub fn is_truthy(v: Option<&Value>) -> bool {
    crate::proxy::util::truthy(v)
}

pub fn json_or_null(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or(Value::Null)
}

/// Auth wie `_auth`: Ok((key, user)) oder fertige Fehlerantwort.
pub fn auth(rq: &proxy::util::Rq, fmt: &str) -> Result<(Row, Row), Response> {
    proxy::authenticate(rq, fmt).map_err(|e| e.into_response())
}

/// Python `_file_obj`: Datei-Objekt in der API-Feldreihenfolge.
pub fn file_obj(r: &Row) -> Value {
    serde_json::json!({
        "id": r.str("id"), "object": "file", "bytes": r.i64("bytes"), "created_at": r.f64("created_at") as i64,
        "filename": r.str("filename"), "purpose": r.str("purpose"), "status": "processed"
    })
}

/// Route mit Provider-/Modell-Feldern laden (Python `_route`). None, wenn die Route fehlt.
pub fn route_of(rid: i64) -> Option<Route> {
    let sql = format!(
        "SELECT r.*, r.id route_id, p.name pname, p.label plabel, {} ptype, {} base_url, \
         COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, \
         p.token_field, p.stream_usage, p.cache_key, COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
         p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, p.region pregion, COALESCE(r.geo, p.geo) pgeo \
         , CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
         , m.slug mslug, p.zdr pzdr, p.type pkind \
         FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id \
         JOIN models m ON m.id=r.model_id WHERE r.id=?",
        routing::PTYPE_SQL,
        routing::BASE_SQL
    );
    db::q(&sql, &[&rid]).first().map(Route::from_row)
}

/// Upstream-Body eines Items (Python `_upstream_body`): gespeicherten Request über den Proxy-Bau schicken, Stream-Felder raus.
/// Responses-Zeilen (ent-conv): Payload wie Live-Responses bauen (nativ oder Chat-Übersetzung).
pub fn upstream_body(api: &str, endpoint: &str, it: &Row, route: &Route) -> Option<(String, Value)> {
    upstream_body_hdrs(api, endpoint, it, route).map(|(u, p, _)| (u, p))
}

/// Wie `upstream_body`, liefert zusaetzlich die Header (Betas aus `__betas` wie im Live-Pfad,
/// s. M6: `take_extra_betas` – das Fremdfeld darf nie im Body an den Anbieter gehen).
pub fn upstream_body_hdrs(api: &str, endpoint: &str, it: &Row, route: &Route) -> Option<(String, Value, Hdrs)> {
    let body: Value = serde_json::from_str(it.str("request")).ok()?;
    if endpoint == "responses" {
        let (url, mut payload) = super::responses::responses_upstream_body(&body, route).ok()?;
        if let Some(o) = payload.as_object_mut() {
            o.remove("stream");
            o.remove("stream_options");
        }
        return Some((url, payload, Vec::new()));
    }
    let (url, mut payload) = proxy::build_upstream(api, &body, route, endpoint, None).ok()?;
    if let Some(o) = payload.as_object_mut() {
        o.remove("stream");
        o.remove("stream_options");
    }
    // M6: __betas in Header uebernehmen (wie take_extra_betas im Live-Pfad) – nie als Fremdfeld senden.
    let mut hdrs = Vec::new();
    proxy::upstream::take_extra_betas(&mut payload, &mut hdrs);
    Some((url, payload, hdrs))
}

/// Hilfsfunktion: Header-Liste auf einen reqwest-Request anwenden.
pub fn with_headers(mut rb: reqwest::RequestBuilder, hdrs: &[(String, String)]) -> reqwest::RequestBuilder {
    for (k, v) in hdrs {
        rb = rb.header(k.as_str(), v.as_str());
    }
    rb
}

/// Fehlertext eines Upstream-Fehlers, geschwärzt und auf 200 Zeichen gekürzt (Python `_redact(...)[:200]`).
pub fn upstream_err_text(raw: &[u8]) -> String {
    let msg = crate::translate::resp::upstream_error_message(raw);
    let red = proxy::util::redact(&msg);
    red.chars().take(200).collect()
}

/// OpenRouter: GET nach dem Einreichen liefert kurz 404 – so lange als „noch nicht sichtbar“ werten (Sekunden).
pub const OR_NOT_VISIBLE: f64 = 900.0;
