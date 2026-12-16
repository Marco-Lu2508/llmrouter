//! Preis- und Routen-Werte (Python `per_m`, `route_values`, `_dec`).

use serde_json::Value;

use super::dec::Dec;

/// `$/Token` (String von OpenRouter) → `$/1M` inkl. Gebühr, auf 4 Stellen aufgerundet. ≤0/ungültig → None.
pub fn per_m(v: Option<&Value>, f: Dec) -> Option<f64> {
    let d = dec_of(v)?;
    if !d.is_pos() {
        return None;
    }
    let scaled = d.scale_by_pow10(6)?.times(f)?;
    Some(scaled.ceil_to_f64(4))
}

/// Zahl oder numerischer String → Dec (Python `Decimal(str(x))`). None bei fehlend/ungültig.
pub fn dec_of(v: Option<&Value>) -> Option<Dec> {
    match v? {
        Value::Number(n) => Dec::parse(&n.to_string()),
        Value::String(s) => Dec::parse(s),
        _ => None,
    }
}

/// Endpoint → Routen-Spalten (Preise inkl. Gebühr, aufgerundet). Python `route_values`.
pub fn route_values(e: &Value, f: Dec) -> serde_json::Map<String, Value> {
    use serde_json::Map;
    let pr = e.get("pricing").cloned().unwrap_or(Value::Null);
    // Denk-Tokens teurer? → der höhere Preis (completion vs. internal_reasoning)
    let out_p = ["completion", "internal_reasoning"]
        .iter()
        .filter(|k| per_m(pr.get(**k), Dec::new(1, 0)).is_some())
        .filter_map(|k| dec_of(pr.get(*k)))
        .max_by(|a, b| a.cmp_val(b));
    let num = |x: Option<f64>| x.map(Value::from).unwrap_or(Value::Null);
    let mut v = Map::new();
    v.insert("price_in".into(), num(per_m(pr.get("prompt"), f)));
    v.insert("price_out".into(), num(out_p.and_then(|d| per_m_dec(d, f))));
    v.insert("price_cache_read".into(), num(per_m(pr.get("input_cache_read"), f)));
    v.insert("price_cache_write".into(), num(per_m(pr.get("input_cache_write"), f)));
    for k in ["long_threshold", "price_in_long", "price_out_long", "price_cache_read_long", "price_cache_write_long"] {
        v.insert(k.into(), Value::Null);
    }
    let ov: Vec<&Value> = pr
        .get("overrides")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|o| o.is_object() && truthy_v(o.get("min_prompt_tokens")) && truthy_v(o.get("prompt")))
                .collect()
        })
        .unwrap_or_default();
    if let Some(o) = ov.iter().copied().min_by_key(|x| num_i(x.get("min_prompt_tokens"))) {
        v.insert("long_threshold".into(), Value::from(num_i(o.get("min_prompt_tokens"))));
        v.insert("price_in_long".into(), num(per_m(o.get("prompt"), f)));
        // price_out_long = per_m(…) or v["price_out"]
        let pol = per_m(o.get("completion"), f).or_else(|| v.get("price_out").and_then(Value::as_f64));
        v.insert("price_out_long".into(), num(pol));
        v.insert("price_cache_read_long".into(), num(per_m(o.get("input_cache_read"), f)));
        v.insert("price_cache_write_long".into(), num(per_m(o.get("input_cache_write"), f)));
    }
    let q = pr_str(e, "quantization").to_lowercase();
    v.insert("quant".into(), if q.is_empty() || q == "unknown" { Value::Null } else { Value::from(q) });
    v.insert("context_length".into(), int_or_null(e.get("context_length")));
    v.insert("max_output".into(), int_or_null(e.get("max_completion_tokens")));
    let params: std::collections::BTreeSet<String> = e
        .get("supported_parameters")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect())
        .unwrap_or_default();
    v.insert("params".into(), Value::from(crate::pyjson::dumps(&Value::from(params.into_iter().collect::<Vec<_>>()))));
    // Zeitpreise: Basis = Höchstpreis, Rabatt über den Zeittarif der Route
    let (tp, base) = super::timeprice::time_pricing(&pr);
    if let Some(base) = base {
        for (col, i) in [("price_in", 0usize), ("price_out", 1), ("price_cache_read", 2)] {
            if let Some(b) = base[i].and_then(|d| per_m_dec(d, f)) {
                let cur = v.get(col).and_then(Value::as_f64).unwrap_or(0.0);
                v.insert(col.into(), Value::from(cur.max(b)));
            }
        }
    }
    let tpj = tp.map(|t| Value::from(crate::pyjson::dumps_opts(&t, true, false))).unwrap_or(Value::Null);
    v.insert("time_pricing_route".into(), tpj);
    // nur Anzeige: der Preis enthält den Rabatt schon
    let disc = super::timeprice::dec(pr.get("discount")).filter(|d| d.is_pos() && d.cmp_val(&Dec::new(1, 0)).is_lt());
    v.insert("or_discount".into(), disc.map(|d| Value::from(d.to_f64())).unwrap_or(Value::Null));
    let st = e.get("status").and_then(Value::as_f64).map(|x| Value::from(x as i64));
    v.insert("or_status".into(), st.unwrap_or(Value::Null));
    let up = e.get("uptime_last_30m").and_then(Value::as_f64).map(Value::from);
    v.insert("or_uptime".into(), up.unwrap_or(Value::Null));
    let ic = match e.get("supports_implicit_caching") {
        None | Some(Value::Null) => Value::Null,
        Some(x) => Value::from(truthy_v(Some(x)) as i64),
    };
    v.insert("implicit_cache".into(), ic);
    let mp = int_or_null(e.get("max_prompt_tokens"));
    v.insert("max_prompt".into(), mp);
    v
}

/// Python-Wahrheitswert für einzelne Felder (fehlend, null, "", 0 → falsch).
fn truthy_v(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::Bool(b)) => *b,
    }
}

/// Zahl aus JSON (Zahl oder numerischer String) → i64; sonst 0.
fn num_i(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().map(|f| f as i64).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<f64>().map(|f| f as i64).unwrap_or(0),
        _ => 0,
    }
}

/// Positive Ganzzahl oder null (Python `int(x) if x else None`).
fn int_or_null(v: Option<&Value>) -> Value {
    let n = num_i(v);
    if n != 0 { Value::from(n) } else { Value::Null }
}

fn pr_str<'a>(e: &'a Value, k: &str) -> &'a str {
    e.get(k).and_then(Value::as_str).unwrap_or("")
}

/// $/Token-Dezimal → $/1M inkl. Gebühr (wie `per_m`, für bereits geparste Werte).
pub fn per_m_dec(d: Dec, f: Dec) -> Option<f64> {
    if !d.is_pos() {
        return None;
    }
    Some(d.scale_by_pow10(6)?.times(f)?.ceil_to_f64(4))
}
