//! Portierte Python-Tests (tests/test_app.py) – Teile, die nur Sync/Preise/Routing betreffen, laufen hier gegen den
//! Fake-OpenRouter; Seiten-/Proxy-/Batch-API-Teile sind als TODO(W3/W6) markiert.

#[path = "data.rs"]
pub mod data;
#[path = "free.rs"]
mod free;
#[path = "media_models.rs"]
mod media_models;
#[path = "real.rs"]
mod real;
#[path = "real2.rs"]
mod real2;

use llmrouter::core::Route;
use llmrouter::db::{self, Row, RowExt};
use serde_json::{json, Value};

/// Route als Zeile (Tier-/Preis-Funktionen nehmen `Row`): Serialisierung nutzt dieselben Feldnamen wie `from_row`.
pub fn rrow(r: &Route) -> Row {
    serde_json::to_value(r).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

/// Aktive Routen eines Modells (Python `core.routes_for(mid)`).
pub fn routes_for(mid: i64) -> Vec<Route> {
    llmrouter::core::routing::routes_for(mid, None, None)
}

pub fn pnames(rs: &[Route]) -> Vec<String> {
    rs.iter().map(|r| r.pname.clone()).collect()
}

/// Zeile einer Route über `upstream_model`.
pub fn route_by_up(up: &str) -> Option<Row> {
    db::q1("SELECT * FROM routes WHERE upstream_model=?", &[&up])
}

pub fn slug_id(slug: &str) -> i64 {
    db::q1("SELECT id FROM models WHERE slug=?", &[&slug]).map(|r| r.i64("id")).unwrap_or(0)
}

/// JSON-Spalte einer Zeile.
pub fn j(r: &Row, col: &str) -> Value {
    serde_json::from_str(r.str(col)).unwrap_or(Value::Null)
}

pub type Shared = std::sync::Arc<parking_lot::Mutex<crate::fake::Fake>>;

/// Laufender Fake-OpenRouter + Eltern-Zugang `<parent_name>` (Gebühr 5,5 %). → (Upstream, Fake-Daten, Eltern-ID)
pub async fn setup(fk: crate::fake::Fake, parent_name: &str, or_exclude: Option<&str>) -> (crate::common::FakeUpstream, Shared, i64) {
    let fk = std::sync::Arc::new(parking_lot::Mutex::new(fk));
    let up = crate::common::FakeUpstream::spawn(crate::fake::router(fk.clone())).await;
    crate::fake::set_env(&up.base, 1);
    let base = format!("{}/or/api/v1", up.base);
    let pid = db::ex(
        "INSERT INTO providers(name, label, type, base_url, api_key_enc, enabled, created_at, fee_pct, or_exclude, batch_api, batch_factor) \
         VALUES(?,'OpenRouter','openrouter',?,'x',1,0,5.5,?,'local',1)",
        &[&parent_name, &base, &or_exclude],
    );
    (up, fk, pid)
}

/// `run_sync(pid)` des Python-Tests: einen Zugang abgleichen → Ergebnis-Map.
pub async fn run_sync(pid: i64) -> Row {
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let res = llmrouter::openrouter::sync::sync(&state, Some(pid)).await;
    res[&pid.to_string()].as_object().cloned().unwrap_or_default()
}

/// Port von `test_provider_alias_match`.
#[test]
fn test_provider_alias_match() {
    use llmrouter::catalog::{match_entry, Cat};
    let mut by_slug = std::collections::HashMap::new();
    let mut e = Row::new();
    e.insert("slug".into(), json!("deepseek/deepseek-v4.1-flash-1017"));
    by_slug.insert("deepseek/deepseek-v4.1-flash-1017".to_string(), e);
    let cat = Cat { ts: 0.0, by_norm: Default::default(), by_slug };
    let m = match_entry(&cat, "deepseek-flash").expect("Alias-Treffer");
    assert_eq!(m["slug"], "deepseek/deepseek-v4.1-flash-1017");
}
