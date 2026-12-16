//! DB-Abzug nach jedem Schritt – Gegenstück zu dump_db() in tests/fixtures/gen_w4_sync_vectors.py.
use llmrouter::db::{self, RowExt};
use llmrouter::openrouter::util::now;
use serde_json::{Map, Value, json};

const ROUTE_COLS: &str = "upstream_model,enabled,price_in,price_out,price_cache_read,price_cache_write,long_threshold,price_in_long,price_out_long,\
price_cache_read_long,price_cache_write_long,context_length,max_output,time_pricing_route,quant,price_key,discount,\
discount_checked,tier_rates,reasoning_caps,deprecated_at,replaced_by,sync_off,media_pricing";
const USAGE_COLS: &str = "user_id,model,provider,cost,status,route_why,cost_src,error,ts,month,prompt_tokens,completion_tokens";

/// Zeiten nahe „jetzt“ → "NOW" (Läufe sind nie am selben Zeitpunkt).
fn nn(v: Value) -> Value {
    match v.as_f64() {
        Some(x) if v.is_number() && (x - now()).abs() < 3600.0 => json!("NOW"),
        _ => v,
    }
}

fn pick(r: &db::Row, cols: &str) -> Map<String, Value> {
    cols.split(',').map(|k| (k.to_string(), r.get(k).cloned().unwrap_or(Value::Null))).collect()
}

/// Buchungszeilen, Tagesabgleich, Zählerstände, Audit, Routen, direct_gaps.
pub fn dump_db() -> Value {
    let usage: Vec<Value> = db::q("SELECT * FROM usage WHERE model='manual' ORDER BY id", &[])
        .iter()
        .map(|r| Value::Object(pick(r, USAGE_COLS)))
        .collect();
    let days: Vec<Value> = db::q(
        "SELECT p.name, d.* FROM provider_days d JOIN providers p ON p.id=d.provider_id ORDER BY p.name, d.day",
        &[],
    )
    .iter()
    .map(|r| {
        let mut m = pick(r, "day,real,ours,diff,booked,note,done_at");
        m.insert("done_at".into(), nn(r.get("done_at").cloned().unwrap_or(Value::Null)));
        m.insert("p".into(), json!(r.str("name")));
        Value::Object(m)
    })
    .collect();
    let meter: Vec<Value> = db::q(
        "SELECT p.name, m.ts, m.total FROM provider_meter m JOIN providers p ON p.id=m.provider_id ORDER BY p.name, m.ts, m.total",
        &[],
    )
    .iter()
    .map(|r| json!({"p": r.str("name"), "ts": nn(r.get("ts").cloned().unwrap_or(Value::Null)), "total": r.get("total")}))
    .collect();
    let audit: Vec<Value> = db::q("SELECT action, detail FROM audit ORDER BY id", &[])
        .iter()
        .map(|r| json!({"action": r.str("action"), "detail": r.get("detail")}))
        .collect();
    let routes: Vec<Value> = db::q(
        "SELECT m.slug AS slug, p.name AS provider, r.* FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id \
         ORDER BY m.slug, r.upstream_model, p.name",
        &[],
    )
    .iter()
    .map(|r| {
        let mut m = pick(r, &format!("slug,provider,{ROUTE_COLS}"));
        for k in ["discount_checked", "sync_off"] {
            let v = m.remove(k).unwrap_or(Value::Null);
            m.insert(k.into(), nn(v));
        }
        if let Some(Value::String(mp)) = m.get("media_pricing").cloned() {
            let re = regex::Regex::new(r#""di_ts": ([0-9.e+-]+)"#).expect("regex");
            let out = re.replace_all(&mp, |c: &regex::Captures| {
                if c[1].parse::<f64>().is_ok_and(|x| (x - now()).abs() < 3600.0) { "\"di_ts\": \"NOW\"".to_string() } else { c[0].to_string() }
            });
            m.insert("media_pricing".into(), json!(out.to_string()));
        }
        Value::Object(m)
    })
    .collect();
    let mut gaps: Value = serde_json::from_str(&db::get_setting("direct_gaps")).unwrap_or_else(|_| json!({}));
    if let Some(ts) = gaps.get("ts").cloned() {
        gaps["ts"] = nn(ts);
    }
    json!({"usage": usage, "days": days, "meter": meter, "audit": audit, "routes": routes, "gaps": gaps})
}

/// Alle Tabellen, die die Szenarien füllen, leeren (Python reset_db()).
pub fn reset_db() {
    for t in ["usage", "routes", "models", "providers", "users", "provider_days", "provider_meter", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    db::ex("DELETE FROM settings WHERE k='direct_gaps'", &[]);
    llmrouter::billing_sync::clear_kind_cache();
}
