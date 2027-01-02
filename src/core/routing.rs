//! Port von core.py: Routen-Auswahl (routes_for, order_routes), Gesundheit (sick, Probe), Routen-Helfer.
//! Gesprächs-Rechnung (conv_costs, Kurven, Sticky) liegt in `conv.rs`.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use parking_lot::Mutex;

use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::stats::RouteStats;
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};

pub const PROBE_EVERY: f64 = 600.0;
pub const PROBE_MAX_FAIL_MS: f64 = 10_000.0;
pub const OWN_BAD_UPTIME: f64 = 0.5;
pub const OWN_BAD_MIN: i64 = 5;
pub const FRESH_OK_S: f64 = 1800.0;
pub const STICKY_MARGIN: f64 = 0.25;

/// Letzter Probe-Zeitpunkt je Route.
pub(crate) static PROBE: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Probe-Zeitpunkte leeren (Tests: Python `_probe.clear()`).
pub fn clear_probe() {
    PROBE.lock().clear();
}

/// Aktive Routen eines Modells. Private Provider (owner_user_id) nur für ihren Besitzer.
pub fn routes_for(model_id: i64, provider_type: Option<&str>, user: Option<&Row>) -> Vec<Route> {
    // Cache je (Modell, Typ, Nutzer), gültig solange sich keine Katalog-Tabelle (models/routes/providers/settings) geändert hat
    // (`db::gen_catalog` zählt jede Schreib-Abfrage über die DB-Helfer) – spart pro Proxy-Request den 6-Tabellen-Join.
    type Key = (i64, Option<String>, i64); // (Modell, Provider-Typ, Nutzer)
    static CACHE: std::sync::LazyLock<dashmap::DashMap<Key, (u64, Vec<Route>)>> = std::sync::LazyLock::new(dashmap::DashMap::new);
    let uid = user.map(|u| u.i64("id")).unwrap_or(-1);
    let key = (model_id, provider_type.map(String::from), uid);
    let gen_ = db::gen_catalog();
    if let Some(e) = CACHE.get(&key)
        && e.0 == gen_
    {
        return e.1.clone();
    }
    let rs = routes_for_uncached(model_id, provider_type, uid);
    if CACHE.len() > 4000 {
        CACHE.clear();
    }
    CACHE.insert(key, (gen_, rs.clone()));
    rs
}

fn routes_for_uncached(model_id: i64, provider_type: Option<&str>, uid: i64) -> Vec<Route> {
    let mut sql = format!(
        "SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, {PTYPE_SQL} ptype, {BASE_SQL} base_url, \
         COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, \
         p.token_field, p.stream_usage, p.cache_key, COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
         p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, m.slug mslug, \
         p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo \
         , r.geo rgeo, CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
         FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
         WHERE r.model_id=? AND r.enabled=1 AND p.enabled=1 AND {VIA_OK} AND {FUNDS_OK} \
         AND (p.owner_user_id IS NULL OR p.owner_user_id=?)"
    );
    sql.push_str(" ORDER BY r.priority, r.id");
    match provider_type {
        Some(pt) => db::q(&sql.replacen(" ORDER BY", &format!(" AND {PTYPE_SQL}=? ORDER BY"), 1), &[&model_id, &uid, &pt]),
        None => db::q(&sql, &[&model_id, &uid]),
    }
    .iter()
    .map(|row| {
        let mut r = Route::from_row(row);
        // Routen-Geo überschreibt Anbieter-Geo ganz: geo_also des Anbieters gilt dann nicht (SQL oben
        // leert es bereits; hier defensiv für Zeilen ohne SQL-Auswahl, z. B. Tests).
        if row.opt_str("rgeo").is_some_and(|g| !g.trim().is_empty()) {
            r.pgeo_also = None;
        }
        r
    })
    .collect()
}

/// SQL-Fragmente (wie core.py): Provider-Typ, Basis-URL, Zugang aktiv, Konto mit Guthaben.
/// Azure: Dialekt je Route über `routes.upstream_api` (Marker `azure-anthropic` für Messages,
/// sonst OpenAI-v1); Vertex: nach der Modell-ID (s. `crate::vertex`) – bestehende Werte (`responses`) kollidieren nicht. BASE = Host + /openai/v1 bzw. /anthropic/v1.
pub const PTYPE_SQL: &str = "CASE WHEN p.type='bedrock' AND r.upstream_model LIKE '%anthropic.%' THEN 'anthropic' \
     WHEN p.type='bedrock' THEN 'openai' \
     WHEN p.type='azure' AND (r.upstream_api='azure-anthropic' OR (r.upstream_api IS NULL AND r.upstream_model LIKE '%claude%')) THEN 'anthropic' \
     WHEN p.type='azure' THEN 'openai' \
     WHEN p.type='vertex' AND r.upstream_model LIKE 'claude-%' THEN 'anthropic' \
     WHEN p.type='vertex' THEN 'openai' ELSE p.type END";
pub const BASE_SQL: &str = "CASE WHEN p.type='bedrock' AND r.upstream_model LIKE '%anthropic.%' THEN p.base_url || '/anthropic/v1' \
     WHEN p.type='bedrock' THEN p.base_url || '/openai/v1' \
     WHEN p.type='azure' AND (r.upstream_api='azure-anthropic' OR (r.upstream_api IS NULL AND r.upstream_model LIKE '%claude%')) THEN p.base_url || '/anthropic/v1' \
     WHEN p.type='azure' THEN p.base_url || '/openai/v1' \
     WHEN p.type='vertex' AND r.upstream_model LIKE 'claude-%' THEN p.base_url || '/publishers/anthropic' \
     WHEN p.type='vertex' AND r.upstream_model LIKE 'muse-%' THEN p.base_url || '/publishers/meta/v1' \
     WHEN p.type='vertex' AND r.upstream_model LIKE 'gpt-%' THEN p.base_url || '/publishers/openai/v1' \
     WHEN p.type='vertex' THEN REPLACE(p.base_url, '/v1/projects/', '/v1beta1/projects/') || '/endpoints/openapi' ELSE p.base_url END";
pub const VIA_OK: &str = "(p.via_id IS NULL OR (pv.enabled=1 AND pv.api_key_enc IS NOT NULL))";
pub const FUNDS_OK: &str = "(COALESCE(p.funds_ok, 1)=1 AND (p.via_id IS NULL OR COALESCE(pv.funds_ok, 1)=1))";

/// Modell nur über private Routen anderer Nutzer → für `user` unsichtbar.
pub fn hidden_for(model_id: i64, user: Option<&Row>) -> bool {
    let uid = user.map(|u| u.i64("id")).unwrap_or(-1);
    let rs = db::q(
        &format!(
            "SELECT p.owner_user_id o FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id \
             WHERE r.model_id=? AND r.enabled=1 AND p.enabled=1 AND {VIA_OK}"
        ),
        &[&model_id],
    );
    !rs.is_empty() && rs.iter().all(|r| r.opt_i64("o").is_some_and(|o| o != uid))
}

/// Für Abfragen ohne Join auf den Zugang (Provider-Listen): Kinder nur bei aktivem Zugang, den Zugang selbst nie zeigen.
pub const PUBLIC_PROVIDER: &str = "(via_id IS NULL OR via_id IN (SELECT id FROM providers WHERE enabled=1 AND api_key_enc IS NOT NULL)) \
     AND NOT (type='openrouter' AND via_id IS NULL)";

/// Private Provider (z. B. Firmen-Zugänge) dürfen in öffentlichen Statistiken/Rankings nicht auftauchen.
pub const PUBLIC_USAGE: &str = " AND COALESCE(provider,'') NOT IN (SELECT name FROM providers WHERE owner_user_id IS NOT NULL)";

/// Namen, unter denen ein Client die Route in provider.order/only/ignore meinen kann.
pub fn pkeys(r: &Route) -> HashSet<String> {
    let mut ks = HashSet::new();
    ks.insert(r.pname.to_lowercase());
    if r.pkind == "vertex" {
        ks.extend(crate::vertex::old_name(&r.pname.to_lowercase(), &r.upstream_model));
    }
    if r.ptype == "openrouter"
        && let Some((_, tag)) = r.upstream_model.split_once('@') {
            let tag = tag.to_lowercase();
            let head = tag.split('/').next().unwrap_or("").to_string();
            ks.insert(tag);
            ks.insert(head);
        }
    ks
}

/// Abo-Provider „immer zuerst“ (Qwen Token Plan).
pub fn pin_first(r: &Route) -> i64 {
    r.ppin
}

/// 1 = bei gleichem Preis zuerst (Abo mit festen Kosten).
pub fn tie_prefer(r: &Route) -> i64 {
    r.ptie
}

/// Erfolgsquote/Status: warum die Route nach hinten gehört, oder None wenn gesund.
pub fn sick_reason(r: &Route, s: &RouteStats) -> Option<String> {
    let now = now_ts();
    if s.fail_streak >= 3 && s.last_fail_ts.is_some_and(|t| now - t < 120.0) {
        return Some("gerade mehrere Fehler in Folge".into());
    }
    if s.counted >= OWN_BAD_MIN && s.uptime.is_some_and(|u| u < OWN_BAD_UPTIME) && s.fail_streak > 0 {
        return Some(format!("liefert bei uns kaum (24 h: {} von {} ok)", s.ok, s.counted));
    }
    let st = r.or_status;
    let up = r.or_uptime;
    if st.is_some_and(|x| x < 0.0) || up.is_some_and(|x| x < 70.0) {
        if s.last_ok.is_some_and(|t| now - t < FRESH_OK_S) && s.fail_streak == 0 {
            return None; // lief bei uns eben noch – der OpenRouter-Status ist veraltet
        }
        return Some("laut OpenRouter gestört".into());
    }
    None
}

/// 1 = nach hinten (siehe sick_reason).
pub fn route_sick(r: &Route, s: &RouteStats) -> i64 {
    sick_reason(r, s).is_some() as i64
}

/// Gestörte Route wieder testen? Nur bei schnellen Fehlern und ≥ PROBE_EVERY seit dem letzten Versuch.
pub fn probe_due(r: &Route, s: &RouteStats) -> bool {
    let now = now_ts();
    if s.fail_streak >= 3 && s.last_fail_ts.is_some_and(|t| now - t < 120.0) {
        return false;
    }
    match s.fail_lat {
        Some(fl) if fl <= PROBE_MAX_FAIL_MS => {}
        _ => return false,
    }
    let last = PROBE.lock().get(&r.route_id).copied().unwrap_or(0.0).max(s.last_fail_ts.unwrap_or(0.0));
    now - last >= PROBE_EVERY
}

/// Fürs Routing: Preis dieses Requests (typisch Modell-Profil), für Anzeige/Modellseite.
pub fn route_price(r: &Route) -> f64 {
    let p = effective_prices_r(r, 0, None, false, None);
    let v = p.in_ * 0.75 + p.out * 0.25;
    if r.has_only() { v + 1e6 } else { v }
}

/// Die Route, an die ein typischer Request bei Standard-Routing (price) geht.
pub fn preferred_route(routes: &[Route]) -> Option<Route> {
    let rs: Vec<Route> = routes.iter().filter(|r| !r.has_only()).cloned().collect();
    if rs.is_empty() {
        return None;
    }
    let (ordered, _) = order_routes(rs, &OrderOpts { sort: Some("price"), ..Default::default() });
    ordered.into_iter().next()
}

pub use crate::core::order::{order_routes, OrderMeta, OrderOpts};
