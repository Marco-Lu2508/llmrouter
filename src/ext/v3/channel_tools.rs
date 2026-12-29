//! Channel-Affinity (Sticky-Pinning), Adaptive Load Balancing & `ignore_provider_cost`.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::RwLock;

#[derive(Debug, Clone, Default)]
struct RouteHealth {
    samples: u64,
    errors: u64,
    ewma_ttft_ms: f64,
}

static HEALTH: LazyLock<RwLock<HashMap<i64, RouteHealth>>> = LazyLock::new(|| RwLock::new(HashMap::new()));
static AFFINITY: LazyLock<RwLock<HashMap<String, (i64, f64)>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

const MAX_HEALTH_ENTRIES: usize = 4_096;

/// Meldet ein Ergebnis einer Route für das adaptive Load Balancing.
pub fn record_route_stat(route_id: i64, ok: bool, ttft_ms: Option<f64>) {
    let mut map = HEALTH.write();
    if map.len() >= MAX_HEALTH_ENTRIES && !map.contains_key(&route_id)
        && let Some(drop_id) = map.iter().min_by_key(|(_, v)| v.samples).map(|(k, _)| *k)
    {
        map.remove(&drop_id);
    }
    let st = map.entry(route_id).or_default();
    st.samples = st.samples.saturating_add(1);
    if !ok {
        st.errors = st.errors.saturating_add(1);
    }
    if let Some(t) = ttft_ms.filter(|x| x.is_finite() && *x > 0.0) {
        st.ewma_ttft_ms = if st.ewma_ttft_ms <= 0.0 { t } else { 0.8 * st.ewma_ttft_ms + 0.2 * t };
    }
}

/// Berechnet einen dynamischen Health-Score (höher = besser) für Adaptive LB.
pub fn route_score(route_id: i64) -> f64 {
    let map = HEALTH.read();
    let Some(st) = map.get(&route_id) else {
        return 1.0;
    };
    let err_rate = if st.samples == 0 { 0.0 } else { st.errors as f64 / st.samples as f64 };
    let lat_penalty = if st.ewma_ttft_ms > 0.0 { 1.0 / (1.0 + st.ewma_ttft_ms / 2000.0) } else { 1.0 };
    (1.0 - err_rate).max(0.05) * lat_penalty
}

/// Liest die zuletzt gemessene EWMA-TTFT einer Route (für `X-LR-Max-TTFT-Ms`).
pub fn route_ttft_ms(route_id: i64) -> Option<f64> {
    let map = HEALTH.read();
    map.get(&route_id).map(|s| s.ewma_ttft_ms).filter(|x| *x > 0.0)
}

/// Setzt Sticky-Kanal-Affinität (`scope` z. B. `user:1:model` oder `session:abc`).
pub fn pin_channel(scope: &str, route_id: i64, ttl_s: f64, now: f64) {
    let mut map = AFFINITY.write();
    if map.len() > 50_000 {
        map.retain(|_, (_, exp)| *exp > now);
    }
    map.insert(scope.to_string(), (route_id, now + if ttl_s.is_finite() { ttl_s } else { 300.0 }.clamp(10.0, 3600.0)));
}

/// Holt den gepinnten Kanal, sofern noch nicht abgelaufen.
pub fn pinned_channel(scope: &str, now: f64) -> Option<i64> {
    let map = AFFINITY.read();
    map.get(scope).filter(|(_, exp)| *exp > now).map(|(rid, _)| *rid)
}
