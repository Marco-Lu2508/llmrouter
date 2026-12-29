//! Live-Shadow-Traffic & Replay-Benchmarking (A/B ohne Nutzer-Risiko).
//!
//! Spiegelt einen konfigurierbaren Prozent-Anteil asynchron im Hintergrund gegen ein Zielmodell. Der gespiegelte Request
//! unterliegt denselben Pflichten wie das Original: Endpoint-Regeln (ZDR, Anbieter-Auswahl), Datenresidenz aus Key,
//! Nutzer, Host und `X-LR-Geo` sowie die Geo der Route, die das Original tatsächlich bedient hat.
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::ledger::Hold;
use crate::core::{self, geo};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::now;
use crate::state::AppState;

/// Höchstens so viele Shadow-Requests gleichzeitig; ist alles belegt, entfällt der Vergleich.
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

/// Darf ein Request, den eine Route in `served` bedient hat, an ein Ziel in `target` gespiegelt werden?
/// Beide Werte dürfen Geo (`eu`) oder Region (`europe-west3`) sein. EU- und lokale Requests verlassen ihren Raum nie;
/// unbekannte Regionsnamen gelten als „nur lokal“. Weitere Pflichten (z. B. `us`) setzt `prepare` über Key/Host/Header durch.
pub fn geo_compatible(served: &str, target: &str) -> bool {
    let target = class(target);
    match class(served) {
        Some("global") => true,
        Some("eu") => matches!(target, Some("eu" | "local")),
        Some("local") | None => target == Some("local"),
        Some(_) => target.is_some(),
    }
}

/// Geo-Klasse eines Geo- oder Regionsnamens; None = unbekannt. `eu+local` ist die strengere der beiden: `local`.
fn class(s: &str) -> Option<&'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Some("global");
    }
    if s.contains(['+', ',']) {
        let d = geo::duties_of(s);
        return if d.unknown || d.conflict {
            None
        } else if d.local {
            Some("local")
        } else {
            Some(if d.eu { "eu" } else { d.single.unwrap_or("global") })
        };
    }
    geo::norm(s).or_else(|| Some(geo::geo_of_region(s)).filter(|g| *g != "global"))
}

/// Entscheidet deterministisch (pro Request-Hash), ob gesampelt wird (`0.0..=100.0 %`).
pub fn should_sample(req_id: &str, pct: f64) -> bool {
    if !pct.is_finite() || pct <= 0.0 {
        return false;
    }
    if pct >= 100.0 {
        return true;
    }
    let mut h: u64 = 14695981039346656037;
    for b in req_id.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    let bucket = (h % 10_000) as f64 / 100.0;
    bucket < pct
}

/// Zeichnet ein abgeschlossenes Shadow-Vergleichsergebnis auf.
#[allow(clippy::too_many_arguments)]
pub fn record_result(
    primary_model: &str,
    shadow_model: &str,
    primary_ms: i64,
    shadow_ms: i64,
    primary_cost: f64,
    shadow_cost: f64,
    shadow_status: i64,
) {
    db::ex(
        "INSERT INTO shadow_results(ts, primary_model, shadow_model, primary_ms, shadow_ms, primary_cost, shadow_cost, shadow_status) \
         VALUES(?,?,?,?,?,?,?,?)",
        &[&db::now(), &primary_model, &shadow_model, &primary_ms, &shadow_ms, &primary_cost, &shadow_cost, &shadow_status],
    );
}

pub struct Rule {
    pub target_model: String,
    pub target_geo: String,
    pub sample_pct: f64,
    /// 0 = unbegrenzt (nur Altbestand, neue Regeln brauchen ein Limit)
    pub max_daily_cost: f64,
}

/// Aktive Shadow-Regel für ein Modell, sofern ihr Ziel zur Geo des Originals passt.
pub fn matching_rule(model_slug: &str, served_geo: &str) -> Option<Rule> {
    let r = db::q1(
        "SELECT target_model, target_geo, sample_pct, max_daily_cost FROM shadow_rules WHERE source_model=? AND enabled=1 LIMIT 1",
        &[&model_slug],
    )?;
    geo_compatible(served_geo, r.str("target_geo")).then(|| Rule {
        target_model: r.str("target_model").to_string(),
        target_geo: r.str("target_geo").to_string(),
        sample_pct: r.f64("sample_pct"),
        max_daily_cost: r.f64("max_daily_cost"),
    })
}

/// Gibt es überhaupt eine aktive Regel? (Erspart die Kopie des Bodys, wenn niemand Shadow nutzt.)
pub fn any_rule() -> bool {
    db::q1("SELECT 1 FROM shadow_rules WHERE enabled=1 LIMIT 1", &[]).is_some()
}

fn spent_today(target_model: &str) -> f64 {
    let day_start = db::now() - (db::now() % 86400.0);
    db::q1("SELECT COALESCE(SUM(shadow_cost), 0) AS s FROM shadow_results WHERE shadow_model=? AND ts >= ?", &[&target_model, &day_start])
        .map(|r| r.f64("s"))
        .unwrap_or(0.0)
}

/// Erfüllt diese Route sowohl die Geo des Originals als auch die in der Regel zugesagte Ziel-Geo?
fn route_ok(r: &core::Route, served_geo: &str, target_geo: &str) -> bool {
    let rg = geo::route_geo(r);
    geo_compatible(served_geo, rg.as_deref().unwrap_or("")) && geo::satisfies_all(&geo::duties_of(target_geo), rg.as_deref(), r.pgeo_also.as_deref())
}

/// Bereits beantworteter Request, der gespiegelt werden soll.
pub struct Primary<'a> {
    pub key: &'a Row,
    pub user: &'a Row,
    /// Body wie vor `prepare` (ohne Canary-Marker), mit den internen Feldern für Host und Geo-Wunsch
    pub body: Value,
    pub model: &'a str,
    pub served_geo: &'a str,
    pub gen_id: &'a str,
    pub ms: i64,
    pub cost: f64,
}

/// Startet den Vergleich im Hintergrund, wenn eine Regel passt. Blockiert den Request nie.
pub fn mirror(state: &AppState, p: Primary<'_>) {
    let Some(rule) = matching_rule(p.model, p.served_geo).filter(|r| should_sample(p.gen_id, r.sample_pct)) else { return };
    let Ok(permit) = SLOTS.clone().try_acquire_owned() else { return };
    let mut body = p.body;
    crate::proxy::stages::switch_model(&mut body, &rule.target_model);
    body["stream"] = json!(false);
    let (state, key, user, model, served) = (state.clone(), p.key.clone(), p.user.clone(), p.model.to_string(), p.served_geo.to_string());
    let (ms, cost) = (p.ms, p.cost);
    // Eigener Endpoint gilt auch hier; ohne `scope` sähe `prepare` weder ZDR noch die Anbieter-Auswahl.
    tokio::spawn(core::endpoints::scope(core::endpoints::current(), async move {
        let _permit = permit;
        run(&state, &key, &user, body, &rule, &model, &served, ms, cost).await;
    }));
}

#[allow(clippy::too_many_arguments)]
async fn run(state: &AppState, key: &Row, user: &Row, body: Value, rule: &Rule, model: &str, served_geo: &str, ms: i64, cost: f64) {
    let started = now();
    let Ok(pr) = crate::proxy::prepare::prepare("openai", "chat", key, user, body) else { return };
    // prepare() reserviert Slot + Budget: ohne Wächter blieben beide nach jedem Shadow-Request für immer belegt.
    let _slot = core::limits::SlotGuard::new(pr.ticket);
    let Some(route) = pr.routes.into_iter().find(|r| route_ok(r, served_geo, &rule.target_geo)) else { return };
    let est = core::limits::est_request_candidates(&pr.body, Some(std::slice::from_ref(&route))).0;
    let mut hold = Hold::default();
    let others = hold.add(format!("shadow:{}", rule.target_model), est);
    if rule.max_daily_cost > 0.0 && spent_today(&rule.target_model) + others >= rule.max_daily_cost {
        return;
    }
    let Ok((url, payload)) = crate::proxy::upstream::build_upstream("openai", &pr.body, &route, "chat", None) else { return };
    let plain = crate::security::decrypt(route.api_key_enc.as_deref());
    let mut rb = state.client.post(&url).timeout(Duration::from_secs(30)).json(&payload);
    for (k, v) in crate::proxy::upstream::route_headers_key(&route, None, Some(plain.as_str()).filter(|p| !p.is_empty())) {
        rb = rb.header(&k, &v);
    }
    let (status, shadow_cost) = match rb.send().await {
        Ok(resp) => {
            let code = i64::from(resp.status().as_u16());
            let bytes = crate::proxy::util::read_limited(resp, 2 * 1024 * 1024).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let tok = |p: &str| v.pointer(p).and_then(Value::as_f64).unwrap_or(0.0);
            (code, (tok("/usage/prompt_tokens") * route.price_in + tok("/usage/completion_tokens") * route.price_out) / 1_000_000.0)
        }
        Err(_) => (502, 0.0),
    };
    let shadow_ms = ((now() - started) * 1000.0).max(0.0) as i64;
    record_result(model, &rule.target_model, ms, shadow_ms, cost, shadow_cost, status);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_count_as_their_geo() {
        for eu in ["eu", "europe-west3", "eu-central-1", "germanywestcentral", " EU "] {
            assert!(!geo_compatible(eu, "global"), "{eu} darf nicht nach global");
            assert!(!geo_compatible(eu, "us-east-1"), "{eu}");
            assert!(geo_compatible(eu, "eu") && geo_compatible(eu, "local"), "{eu}");
        }
        for local in ["local", "eu+local", "eu,local", "rechenzentrum-7"] {
            assert!(!geo_compatible(local, "eu") && !geo_compatible(local, "global") && geo_compatible(local, "local"), "{local}");
        }
        assert!(geo_compatible("", "global") && geo_compatible("global", "eu") && geo_compatible("us", "global"));
    }
}
