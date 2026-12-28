//! Live-Shadow-Traffic & Replay-Benchmarking (A/B ohne Nutzer-Risiko).
//!
//! Spiegelt einen konfigurierbaren Prozent-Anteil asynchron im Hintergrund gegen eine
//! Ziel-Route — **ausschließlich innerhalb derselben Datenresidenz** (strikter Check vor Spawn!).

use crate::db::{self, RowExt};

/// Prüft, ob eine Shadow-Regel dieselbe oder strengere Datenresidenz wie die Primär-Route erfüllt.
pub fn geo_compatible(primary_geo: &str, shadow_geo: &str) -> bool {
    match primary_geo {
        "local" => shadow_geo == "local",
        "eu" => matches!(shadow_geo, "eu" | "local"),
        "eu+local" => shadow_geo == "local",
        _ => true,
    }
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

/// Lädt aktive Shadow-Regel für ein Modell (mit strikter Geo-Prüfung!).
pub fn matching_rule(model_slug: &str, primary_geo: &str) -> Option<(String, f64, f64)> {
    let row = db::q1(
        "SELECT target_model, target_geo, sample_pct, max_daily_cost FROM shadow_rules WHERE source_model=? AND enabled=1 LIMIT 1",
        &[&model_slug],
    )?;
    if !geo_compatible(primary_geo, row.str("target_geo")) {
        return None;
    }
    let cap = row.f64("max_daily_cost");
    if cap > 0.0 {
        let day_start = db::now() - (db::now() % 86400.0);
        let spent = db::q1(
            "SELECT COALESCE(SUM(shadow_cost), 0) AS s FROM shadow_results WHERE shadow_model=? AND ts >= ?",
            &[&row.str("target_model"), &day_start],
        )
        .map(|r| r.f64("s"))
        .unwrap_or(0.0);
        if spent >= cap {
            return None;
        }
    }
    Some((row.str("target_model").to_string(), row.f64("sample_pct"), cap))
}
