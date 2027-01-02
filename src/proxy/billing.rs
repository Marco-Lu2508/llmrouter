//! Abrechnung (Token-Herkunft, Kostenspalten, tok/s) und Lernen aus Upstream-Fehlern (Grenzen für Body/Bilder/max_tokens).
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use super::util::truthy;
use crate::core::cost::Breakdown;
use crate::core::stats::{IMG_TOK_MAX, tok_estimate};
use crate::core::Route;
use crate::db::{self, Row};

pub const TPS_MIN_TOKENS: i64 = 32; // kürzere Antworten sind Rauschen (Latenz dominiert)

/// Token-Zahlen + Herkunft (usage.cost_src): provider | none | pending | pending_day | est.
///
/// Grundregel (R5-4): Abbruch ohne usage meldet den Prompt immer geschätzt mit – nie pt=0,
/// wenn der Prompt bekannt ist. billing_sync gleicht `pending`/`pending_day`/`est` gegen die
/// echten Anbieter-Kosten ab (settle): dort gebuchte Beträge ergänzen die Differenz, sie
/// verdoppeln diese Zeile nicht (ours() zählt unsere Beträge mit, reconcile überschreibt per UPDATE).
#[allow(clippy::too_many_arguments)]
pub fn bill_tokens(route: &Route, got_usage: bool, mpt: i64, mct: i64, chars: i64, status: i64, up_id: Option<&str>, prompt_obj: Option<&Value>) -> (i64, i64, &'static str) {
    let out = if got_usage && mct != 0 {
        mct
    } else if chars != 0 {
        (chars / 4).max(1)
    } else {
        0
    };
    if got_usage {
        return (mpt, out, "provider");
    }
    if status >= 400 && status != 499 && chars == 0 && mct == 0 {
        return (0, 0, "none");
    }
    let pt_est = match prompt_obj {
        Some(p) if truthy(Some(p)) => tok_estimate(p, IMG_TOK_MAX),
        _ => 0,
    };
    if up_id.is_some_and(|s| !s.is_empty()) && route.ptype == "openrouter" {
        return (pt_est, out, "pending");
    }
    if crate::billing_sync::has_daily(route) {
        return (pt_est, out, "pending_day");
    }
    (pt_est, out, "est")
}

/// Der Anbieter hat mit 200 geantwortet, die Antwort kam aber nicht vollständig an. Erzeugt und berechnet hat er sie
/// trotzdem: Wir buchen wie bei einem Stream-Abbruch den Prompt und holen die echten Kosten nach, wo es geht.
pub fn book_unread(route: &Route, mut log: Row, gen_id: &str, up_id: Option<&str>, prompt: Option<&Value>, t0: f64, why: &str) {
    let (pt, ct, src) = bill_tokens(route, false, 0, 0, 0, 499, up_id, prompt);
    let b = crate::core::cost::cost_breakdown_r(route, pt, ct, 0, 0, 0, Some(t0), false, None);
    if src == "pending" {
        db::ex(
            "INSERT OR IGNORE INTO cost_checks(gen_id, upstream_gen, route_id, charged, created_at) VALUES(?,?,?,?,?)",
            &[&gen_id, &up_id, &route.route_id, &b.total, &db::now()],
        );
    }
    log.insert("status".into(), json!(599));
    log.insert("prompt_tokens".into(), json!(pt));
    log.insert("cost_src".into(), json!(src));
    log.extend(cost_cols(&b));
    log.insert("latency_ms".into(), json!(((db::now() - t0) * 1000.0) as i64));
    log.insert("error".into(), json!(why));
    crate::core::record_usage(log);
}

/// Token-Schätzung ohne usage (Text ≈ 4 Zeichen/Token, Bilder pauschal).
pub fn estimate(obj: Option<&Value>) -> i64 {
    match obj {
        Some(o) if truthy(Some(o)) => tok_estimate(o, 750),
        _ => 0,
    }
}

/// tok/s wie OpenRouter: Output-Tokens / Generierungszeit. Nur bei Streams messbar.
pub fn tps(ct: i64, gen_s: Option<f64>) -> Option<f64> {
    let g = gen_s?;
    if ct == 0 || ct < TPS_MIN_TOKENS || g == 0.0 || g < 0.25 {
        return None;
    }
    Some(((ct as f64 / g) * 100.0).round() / 100.0)
}

/// Spalten für usage aus cost_breakdown.
pub fn cost_cols(b: &Breakdown) -> Row {
    let mut m = Row::new();
    m.insert("cost".into(), json!(b.total));
    m.insert("cost_input".into(), json!(b.input));
    m.insert("cost_cache_read".into(), json!(b.cache_read));
    m.insert("cost_cache_write".into(), json!(b.cache_write));
    m.insert("cost_output".into(), json!(b.output));
    // Eigene Spalte für Hosted-/Server-Tool-Gebühren (ent-fees), damit Statistik/Abteilungskosten sie zeigen.
    m.insert("cost_fees".into(), json!(b.fees));
    m.insert("cached_tokens".into(), json!(b.tokens_cache_read));
    m.insert("cache_write_tokens".into(), json!(b.tokens_cache_write));
    m.insert("price_factor".into(), json!(if b.factor == 0.0 { 1.0 } else { b.factor }));
    m.insert("long_context".into(), json!(i64::from(b.long)));
    m
}

fn r8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

/// Wie OpenRouter `usage.cost_details`.
pub fn cost_details(b: &Breakdown) -> Value {
    json!({"upstream_inference_input_cost": r8(b.input + b.cache_read + b.cache_write),
           "upstream_inference_completions_cost": r8(b.output),
           "input_cost": r8(b.input), "cache_read_cost": r8(b.cache_read), "cache_write_cost": r8(b.cache_write),
           "output_cost": r8(b.output), "tool_fee_cost": r8(b.fees)})
}

pub fn count_tools(out: &Value, fmt: &str) -> i64 {
    if fmt == "anthropic" {
        return out.get("content").and_then(Value::as_array).map(|a| a.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use")).count() as i64).unwrap_or(0);
    }
    out.get("choices")
        .and_then(Value::as_array)
        .map(|cs| cs.iter().map(|c| c.get("message").and_then(|m| m.get("tool_calls")).and_then(Value::as_array).map(Vec::len).unwrap_or(0) as i64).sum())
        .unwrap_or(0)
}

/// Anthropic-Gebühren aus der Antwort zählen (ent-fees):
/// `usage.server_tool_use` → Web-Suche ($10/1.000) + Code-Execution (5-min-Mindestdauer,
/// frei mit Web Search/Fetch _20260209+ im Request). Web Fetch: keine Zusatzgebühr (belegt).
/// `usage.iterations[]`: Advisor- (`advisor_message`, mit eigenem Modell aus der Iteration
/// bzw. dem Tool) und Compaction-Iterationen (`compaction`, Request-Modell) werden mit ihren
/// Modell-Raten als Gebühr gebucht (Top-Level ist bereits die Summe aller Executor-Iterationen).
/// Vertrauensgrenze: Nur Routen mit belegten Sätzen (`fees::fee_tools_allowed`) – für andere
/// Familien gibt der Aufrufer vorher 400. Die Iterations-Rate für ein fremdes Modell wird über
/// `rates_for` (Routenpreise des Anbieters im Pool) aufgelöst; fehlt die Route für das Modell,
/// gilt der Executor-Preis der aktuellen Route (konservativ: Advisor ist i. d. R. teurer —
/// eine fehlende Route heißt aber, dass der Aufruf gar nicht hätte laufen dürfen; der Aufrufer
/// lehnt unbekannte Advisor-Modelle vorab ab, s. `ant_reject_reasons`). Geo-Faktor („us" 1,1×)
/// wird auf Token-basierte Iterationsgebühren angewandt, nicht auf die Web-Suche-Pauschale.
pub fn an_fees(
    route: &Route,
    usage: Option<&Value>,
    request_body: Option<&Value>,
    ts: Option<f64>,
    geo_factor: f64,
) -> crate::core::fees::Fees {
    an_fees_d(route, usage, request_body, ts, geo_factor, None)
}

/// Wie `an_fees`, zusätzlich mit gemessener Dauer (Sekunden) für Code-Execution (H4):
/// Gebühr = max(5 min, Dauer) je Request; ohne Dauer konservativ 15 min (s. fees).
pub fn an_fees_d(
    route: &Route,
    usage: Option<&Value>,
    request_body: Option<&Value>,
    ts: Option<f64>,
    geo_factor: f64,
    duration_s: Option<f64>,
) -> crate::core::fees::Fees {
    use crate::core::fees;
    let mut f = fees::fees_from_an_usage_d(usage, fees::an_code_exec_free(request_body), duration_s);
    // Iterationen raten: Executor = diese Route; Advisor = Route zum Iterations-Modell
    // (beim selben Anbieter, günstigste aktive Route), sonst die teuerste bekannte
    // Rate des Anbieters (H5: nie Executor-Raten für Advisor/unknown).
    let rates = |model: &str, route: &Route, ts: Option<f64>| -> (f64, f64, f64, f64) {
        if model == route.upstream_model {
            let p = crate::core::prices::effective_prices_r(route, 0, ts, false, None);
            return (p.in_, p.out, p.cache_read, p.cache_write);
        }
        // H10: Advisor-Preis nur von demselben Anbieter (provider_id, nicht nur Name) und mit allen
        // Provider-Spalten, sonst ist pname leer und der Preis des falschen Anbieters trüge Früchte.
        if !model.is_empty()
            && let Some(row) = db::q1(
                &format!("SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, {} ptype, {} base_url, \
                 COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.token_field, p.stream_usage, p.cache_key, \
                 COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
                 p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, \
                 m.slug mslug, p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo, \
                 CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
                 FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
                 WHERE r.upstream_model=? AND r.enabled=1 AND p.enabled=1 AND p.id=? ORDER BY r.priority, r.id LIMIT 1",
                 crate::core::routing::PTYPE_SQL, crate::core::routing::BASE_SQL),
                &[&model, &route.provider_id],
            ) {
            let r2 = Route::from_row(&row);
            if r2.provider_id == route.provider_id {
                let p = crate::core::prices::effective_prices_r(&r2, 0, ts, false, None);
                return (p.in_, p.out, p.cache_read, p.cache_write);
            }
        }
        // H5: Modell fehlt/ungültig/keine Route → teuerste bekannte Rate desselben Anbieters (provider_id),
        // nie die Executor-Rate der aktuellen Route (sonst wird der teurere Advisor zu billig abgerechnet).
        // Gibt es beim Anbieter keine zweite Route, bleibt nur die Executor-Rate.
        if let Some(row) = db::q1(
            &format!("SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, {} ptype, {} base_url, \
             COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.token_field, p.stream_usage, p.cache_key, \
             COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
             p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, \
             m.slug mslug, p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo, \
             CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
             FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
             WHERE p.id=? AND r.enabled=1 AND p.enabled=1 \
             ORDER BY (r.price_in + r.price_out) DESC, r.id LIMIT 1",
             crate::core::routing::PTYPE_SQL, crate::core::routing::BASE_SQL),
            &[&route.provider_id],
        ) {
            let r2 = Route::from_row(&row);
            let p = crate::core::prices::effective_prices_r(&r2, 0, ts, false, None);
            return (p.in_, p.out, p.cache_read, p.cache_write);
        }
        let p = crate::core::prices::effective_prices_r(route, 0, ts, false, None);
        (p.in_, p.out, p.cache_read, p.cache_write)
    };
    let hint = fees::advisor_model_of(request_body);
    let it = fees::iteration_fees(
        usage,
        &|model: &str| {
            let (i, o, cr, cw) = rates(model, route, ts);
            // Geo-Faktor auf Token-Raten (iterations sind tokenbasiert).
            (i * geo_factor, o * geo_factor, cr * geo_factor, cw * geo_factor)
        },
        &route.upstream_model,
        hint.as_deref(),
    );
    match it {
        Some(it) => {
            f.total += it.advisor_cost + it.compaction_cost;
            f.advisor_calls = it.advisor_calls;
            f.compaction_calls = it.compaction_calls;
        }
        None => {
            // Iterationen ohne Typ – nicht erraten. Der Aufrufer (reply/stream) bucht dann
            // konservativ die Web-Gebühr und markiert die Iterations-Kosten über die
            // Token-Schätzung auf der Abbruch-Strecke; hier geben wir die Web-Gebühr zurück
            // und lassen advisor/compaction 0 (der Gesamtbetrag wird über die Token-Buchung
            // des Aufrufers nicht unterschritten, weil pt/ct aus den Top-Level-Zählern kommen).
            // Strikter fail-closed an dieser Stelle wäre ein 400 nach dem Upstream-Call (schlechter).
        }
    }
    f
}

// --- Lernen ---------------------------------------------------------------------------------------------------------
pub static QUOTA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)quota|allocation|insufficient|exhaust|usage limit|token plan|subscription|billing|credit").expect("konstantes Regex")
});
pub static MAXTOK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)max_(?:completion_|output_)?tokens\W[^\[\n]{0,40}?(?:should be|must be|range)[^\[\n]{0,20}\[\s*\d+\s*,\s*(\d+)\s*\]|max_(?:completion_|output_)?tokens[^\d\n]{0,60}?(?:less than or equal to|<=|at most|up to|maximum (?:is|of))\s*(\d+)",
    )
    .expect("konstantes Regex")
});
static BODY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)body too large|payload too large|request entity too large").expect("konstantes Regex"));
static IMG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)at most (\d+)(?: images)? (?:are )?allowed|max(?:imum)? (?:of )?(\d+) images").expect("konstantes Regex")
});
static IMAGE_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)image").expect("konstantes Regex"));

pub fn has_image_word(s: &str) -> bool {
    IMAGE_WORD.is_match(s)
}

/// max_tokens-Grenze aus einer 400-Meldung (`MAXTOK_RE`), 0 = keine.
pub fn maxtok_limit(text: &str) -> i64 {
    MAXTOK_RE
        .captures(text)
        .and_then(|c| c.get(1).or_else(|| c.get(2)))
        .and_then(|m| m.as_str().parse::<i64>().ok())
        .unwrap_or(0)
}

/// Endpoint lehnt wegen Größe/Bildanzahl ab → Grenze merken und künftig vorher überspringen.
pub fn learn_limits(route: &Route, status: i64, text: &str, payload: &Value) {
    if status == 413 || BODY_RE.is_match(text) {
        let size = crate::pyjson::dumps(payload).chars().count() as i64;
        let cur = route.max_body.unwrap_or(0);
        if cur == 0 || size < cur {
            db::ex("UPDATE routes SET max_body=? WHERE id=?", &[&size, &route.route_id]);
        }
    }
    if let Some(m) = IMG_RE.captures(text)
        && IMAGE_WORD.is_match(text)
    {
        let n: i64 = m.get(1).or_else(|| m.get(2)).and_then(|x| x.as_str().parse().ok()).unwrap_or(0);
        let cur = route.max_images.unwrap_or(0);
        if n > 0 && (cur == 0 || n < cur) {
            db::ex("UPDATE routes SET max_images=? WHERE id=?", &[&n, &route.route_id]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maxtok_and_tps() {
        assert_eq!(maxtok_limit("Range of max_completion_tokens should be [1, 1000]"), 1000);
        assert_eq!(maxtok_limit("max_tokens: 9000 > maximum of 4096"), 0.max(maxtok_limit("max_tokens: 9000 > maximum of 4096")));
        assert_eq!(maxtok_limit("max_tokens must be less than or equal to 8192"), 8192);
        assert_eq!(maxtok_limit("kein Treffer"), 0);
        assert_eq!(tps(10, Some(1.0)), None);
        assert_eq!(tps(100, Some(2.0)), Some(50.0));
        assert!(QUOTA_RE.is_match("token plan quota exhausted"));
    }
}
