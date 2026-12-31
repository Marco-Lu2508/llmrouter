//! Preise, Kostenformel und Client-Event-Prüfung der Realtime-API (parse_prices, cost_of, transcription_cost, sanitize).
use serde_json::{Map, Value};

use crate::proxy::util::truthy;
use crate::pyjson::dumps_opts;
use crate::ui::pyfmt::round_py;

pub const PRICE_FIELDS: [&str; 7] = ["text_in", "text_cached_in", "text_out", "audio_in", "audio_cached_in", "audio_out", "image_in"];
pub const REQUIRED: [&str; 4] = ["text_in", "text_out", "audio_in", "audio_out"];
pub const TRANSCRIBE_PER_MIN: f64 = 0.02;

/// Minute-Felder der Preislisten ($ pro Minute, offizielle Preisseite).
pub const MINUTE_FIELDS: [&str; 3] = ["per_minute", "per_active_minute", "per_standby_minute"];

/// Tarif-Art einer Preisliste: Token-Formel, GPT-Live (aktiv/Standby) oder je Minute.
/// None = kein belegter Tarif → Modell bleibt gesperrt.
pub fn kind_of_prices(raw: &Value) -> Option<&'static str> {
    let obj = match raw {
        Value::String(s) => serde_json::from_str::<Value>(s).ok()?.as_object()?.clone(),
        Value::Object(o) => o.clone(),
        _ => return None,
    };
    let pos = |k: &str| parse_prices_num(&obj, k).is_some_and(|x| x > 0.0);
    // Minute-Tarife gewinnen vor Token-Feldern: eine Live-/Translate-Liste hat keine Token-Preise,
    // und eine versehentlich gemischte Liste darf nie zur (falschen) Token-Formel fallen.
    if pos("per_active_minute") && pos("per_standby_minute") {
        return Some("live_minutes");
    }
    if pos("per_minute") {
        return Some("minutes");
    }
    if REQUIRED.iter().all(|k| pos(k)) {
        return Some("tokens");
    }
    None
}

fn parse_prices_num(p: &Map<String, Value>, k: &str) -> Option<f64> {
    let v = p.get(k)?;
    if matches!(v, Value::Null) || matches!(v, Value::String(s) if s.is_empty()) {
        return None;
    }
    let x = py_float(v)?;
    if !x.is_finite() || x < 0.0 {
        return None;
    }
    Some(x)
}

/// Vollständige Preisliste in $/1M Token bzw. $/Minute (je nach `kind`).
#[derive(Clone, Debug, PartialEq)]
pub struct Prices {
    /// "tokens" | "minutes" | "live_minutes"
    pub kind: &'static str,
    /// $ pro Minute ("minutes" bzw. Aktiv-Rate bei "live_minutes").
    pub per_minute: f64,
    /// $ pro Minute aktiv (GPT-Live).
    pub per_active_minute: f64,
    /// $ pro Minute Standby (GPT-Live).
    pub per_standby_minute: f64,
    pub text_in: f64,
    pub text_cached_in: f64,
    pub text_out: f64,
    pub audio_in: f64,
    pub audio_cached_in: f64,
    pub audio_out: f64,
    pub image_in: f64,
}

/// Python `float(v)` für JSON-Werte (None bei Fehler).
fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(*b as i64 as f64),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// → vollständige Preisliste oder None, wenn Pflichtpreise fehlen. Fehlende optionale Preise konservativ.
/// Minute-Tarife (gpt-live-1.1 aktiv $0.05/Standby $0.02, gpt-realtime-translate $0.034,
/// gpt-live-transcribe $0.017 je Minute – offizielle Preisseite) haben keine Token-Pflichtpreise.
pub fn parse_prices(raw: &Value) -> Option<Prices> {
    let kind = kind_of_prices(raw)?;
    let parsed;
    let p: &Map<String, Value> = match raw {
        Value::String(s) => {
            parsed = serde_json::from_str::<Value>(s).ok()?;
            parsed.as_object()?
        }
        Value::Object(o) => o,
        Value::Null => {
            parsed = Value::Object(Map::new());
            parsed.as_object()?
        }
        _ => return None,
    };
    // Ungültige (negative/nicht-endliche) Werte in irgendeinem Preis-Feld → gesperrt.
    let mut all_price_fields: Vec<&str> = Vec::new();
    all_price_fields.extend(PRICE_FIELDS.iter().copied());
    all_price_fields.extend(MINUTE_FIELDS.iter().copied());
    for &k in &all_price_fields {
        if let Some(x) = py_float(p.get(k).unwrap_or(&Value::Null))
            && (!x.is_finite() || x < 0.0)
        {
            return None;
        }
    }
    let per_minute = parse_prices_num(p, "per_minute").unwrap_or(0.0);
    let per_active = parse_prices_num(p, "per_active_minute").unwrap_or(0.0);
    let per_standby = parse_prices_num(p, "per_standby_minute").unwrap_or(0.0);
    if kind == "tokens" {
        let get = |k: &str| parse_prices_num(p, k);
        for k in REQUIRED {
            if !get(k).is_some_and(|x| x > 0.0) {
                return None;
            }
        }
        let (ti, to, ai, ao) = (get("text_in")?, get("text_out")?, get("audio_in")?, get("audio_out")?);
        return Some(Prices {
            kind,
            per_minute,
            per_active_minute: per_active,
            per_standby_minute: per_standby,
            text_in: ti,
            text_cached_in: get("text_cached_in").unwrap_or(ti),
            text_out: to,
            audio_in: ai,
            audio_cached_in: get("audio_cached_in").unwrap_or(ai),
            audio_out: ao,
            image_in: get("image_in").filter(|x| *x != 0.0).unwrap_or(ti.max(ai)),
        });
    }
    // Minute-Tarife: Token-Felder bleiben 0 (werden nie zur Formel – kind entscheidet in session.rs).
    Some(Prices {
        kind,
        per_minute: if kind == "live_minutes" { per_active } else { per_minute },
        per_active_minute: per_active,
        per_standby_minute: per_standby,
        text_in: 0.0,
        text_cached_in: 0.0,
        text_out: 0.0,
        audio_in: 0.0,
        audio_cached_in: 0.0,
        audio_out: 0.0,
        image_in: 0.0,
    })
}

/// Python `max(0, int(v or 0))`.
fn ival(v: Option<&Value>) -> i64 {
    let n = match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)).unwrap_or(0),
        Some(Value::Bool(b)) => *b as i64,
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    };
    n.max(0)
}

/// `math.ceil(round(x * 1e10, 4)) / 1e10`
fn ceil10(x: f64) -> f64 {
    round_py(x * 1e10, 4).ceil() / 1e10
}

/// Ergebnis einer Abrechnung (Spalten der usage-Tabelle).
#[derive(Clone, Debug, PartialEq)]
pub struct Cost {
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cached_tokens: i64,
    pub cost_input: f64,
    pub cost_cache_read: f64,
    pub cost_output: f64,
    pub cost: f64,
}

fn obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(Value::as_object)
}

fn factor(fee_pct: f64) -> f64 {
    1.0 + fee_pct.max(0.0) / 100.0
}

/// Kosten eines response.done-Events: unaufgeschlüsselte Tokens zum teuersten Preis, Cache nur bei Details.
pub fn cost_of(usage: &Value, pr: &Prices, fee_pct: f64) -> Cost {
    let empty = Map::new();
    let u = usage.as_object().unwrap_or(&empty);
    let (inp, out) = (ival(u.get("input_tokens")), ival(u.get("output_tokens")));
    let itd = obj(u.get("input_token_details")).unwrap_or(&empty);
    let otd = obj(u.get("output_token_details")).unwrap_or(&empty);
    let (t_in, a_in, i_in) = (ival(itd.get("text_tokens")), ival(itd.get("audio_tokens")), ival(itd.get("image_tokens")));
    let cd = obj(itd.get("cached_tokens_details")).unwrap_or(&empty);
    let c_t = ival(cd.get("text_tokens")).min(t_in);
    let c_a = ival(cd.get("audio_tokens")).min(a_in);
    let c_i = ival(cd.get("image_tokens")).min(i_in);
    let rest_in = (inp - (t_in + a_in + i_in)).max(0);
    let pin_max = pr.text_in.max(pr.audio_in).max(pr.image_in);
    let c_input = (t_in - c_t) as f64 * pr.text_in + (a_in - c_a) as f64 * pr.audio_in + (i_in - c_i) as f64 * pr.image_in + rest_in as f64 * pin_max;
    let c_cache = c_t as f64 * pr.text_cached_in + c_a as f64 * pr.audio_cached_in + c_i as f64 * pr.image_in;
    let (o_t, o_a) = (ival(otd.get("text_tokens")), ival(otd.get("audio_tokens")));
    let rest_out = (out - (o_t + o_a)).max(0);
    let c_out = o_t as f64 * pr.text_out + o_a as f64 * pr.audio_out + rest_out as f64 * pr.text_out.max(pr.audio_out);
    let f = factor(fee_pct);
    let (ci, cc, co) = (ceil10(c_input / 1e6 * f), ceil10(c_cache / 1e6 * f), ceil10(c_out / 1e6 * f));
    Cost {
        prompt_tokens: inp.max(t_in + a_in + i_in),
        completion_tokens: out.max(o_t + o_a),
        cached_tokens: c_t + c_a + c_i,
        cost_input: ci,
        cost_cache_read: cc,
        cost_output: co,
        cost: round_py(ci + cc + co, 10),
    }
}

/// Kosten einer Eingabe-Transkription (Dauer oder Tokens); None ohne Verbrauch.
/// Nur fuer Token-Tarife: Minute-Transkription laeuft ueber `minute_cost` (Sitzungszeit, s. session.rs).
pub fn transcription_cost(usage: Option<&Value>, pr: &Prices, fee_pct: f64) -> Option<Cost> {
    if pr.kind != "tokens" {
        return None;
    }
    let u = usage?.as_object()?;
    let f = factor(fee_pct);
    if u.get("type").and_then(Value::as_str) == Some("duration") {
        let sec = u.get("seconds").filter(|v| truthy(Some(v))).and_then(py_float).unwrap_or(0.0).max(0.0);
        let c = ceil10(sec / 60.0 * TRANSCRIBE_PER_MIN * f);
        return Some(Cost { prompt_tokens: 0, completion_tokens: 0, cached_tokens: 0, cost_input: c, cost_cache_read: 0.0, cost_output: 0.0, cost: c });
    }
    let (inp, out) = (ival(u.get("input_tokens")), ival(u.get("output_tokens")));
    if inp == 0 && out == 0 {
        return None;
    }
    let ci = ceil10(inp as f64 * pr.audio_in.max(pr.text_in) / 1e6 * f);
    let co = ceil10(out as f64 * pr.text_out.max(pr.audio_out) / 1e6 * f);
    Some(Cost { prompt_tokens: inp, completion_tokens: out, cached_tokens: 0, cost_input: ci, cost_cache_read: 0.0, cost_output: co, cost: round_py(ci + co, 10) })
}

/// Kosten eines Minuten-Tarifs: Sekunden werden auf ganze Sekunden aufgerundet (nie weniger),
/// dann je Sekunde zum Minutensatz. `active_s` = aktive Zeit, `standby_s` = Standby-Zeit
/// (bei "minutes" ist standby_s 0). None ohne Verbrauch oder bei Token-Tarif.
pub fn minute_cost(kind: &str, per_minute: f64, per_standby_minute: f64, active_s: f64, standby_s: f64, fee_pct: f64) -> Option<Cost> {
    if kind != "minutes" && kind != "live_minutes" {
        return None;
    }
    let a = if active_s.is_finite() && active_s > 0.0 { active_s.ceil() as i64 } else { 0 };
    let sby = if standby_s.is_finite() && standby_s > 0.0 { standby_s.ceil() as i64 } else { 0 };
    if a == 0 && sby == 0 {
        return None;
    }
    let f = factor(fee_pct);
    let ci = ceil10(a as f64 / 60.0 * per_minute * f);
    let co = ceil10(sby as f64 / 60.0 * per_standby_minute * f);
    Some(Cost {
        prompt_tokens: a,
        completion_tokens: sby,
        cached_tokens: 0,
        cost_input: ci,
        cost_cache_read: 0.0,
        cost_output: co,
        cost: round_py(ci + co, 10),
    })
}

const NO_TRANSCRIBE: &str = "Transkriptions-Sessions sind hier nicht verfügbar (nicht abrechenbar).";
const NO_INPUT_TRANSCRIBE: &str = "Eingabe-Transkription ist hier nicht verfügbar (nicht abrechenbar) – Feld entfernt.";

/// Client-Event prüfen → (weiterzuleitender Text oder None, Warnung oder None).
/// `token_tariff`: nur Token-Tarife verlieren Transkriptions-Sessions (nicht abrechenbar);
/// Minute-Transkription (gpt-live-transcribe) ist ueber die Sitzungszeit abrechenbar und darf durch.
pub fn sanitize(txt: &str) -> (Option<String>, Option<String>) {
    sanitize_for(txt, true)
}

pub fn sanitize_for(txt: &str, token_tariff: bool) -> (Option<String>, Option<String>) {
    // Mit Backslash immer lesen: `session\u002eupdate` ist dasselbe wie `session.update`.
    if !txt.contains('\\') && !txt.contains("session.update") && !txt.contains("transcription_session") {
        return (Some(txt.to_string()), None);
    }
    let Ok(mut d) = serde_json::from_str::<Value>(txt) else { return (Some(txt.to_string()), None) };
    let Some(o) = d.as_object_mut() else { return (Some(txt.to_string()), None) };
    let t = o.get("type").and_then(Value::as_str).map(str::to_string);
    if t.as_deref() == Some("transcription_session.update") {
        if token_tariff {
            return (None, Some(NO_TRANSCRIBE.into()));
        }
        return (Some(txt.to_string()), None);
    }
    if t.as_deref() != Some("session.update") || !o.get("session").is_some_and(Value::is_object) {
        return (Some(txt.to_string()), None);
    }
    let mut warn = None;
    let mut changed = false;
    if let Some(s) = o.get_mut("session").and_then(Value::as_object_mut) {
        if s.get("type").and_then(Value::as_str) == Some("transcription") && token_tariff {
            return (None, Some(NO_TRANSCRIBE.into()));
        }
        if s.shift_remove("model").is_some() {
            changed = true;
        }
        if truthy(s.get("input_audio_transcription")) {
            s.insert("input_audio_transcription".into(), Value::Null);
            warn = Some(NO_INPUT_TRANSCRIBE.to_string());
        }
        if let Some(inp) = s.get_mut("audio").and_then(Value::as_object_mut).and_then(|a| a.get_mut("input")).and_then(Value::as_object_mut)
            && truthy(inp.get("transcription")) {
                inp.insert("transcription".into(), Value::Null);
                warn = Some(NO_INPUT_TRANSCRIBE.to_string());
            }
    }
    let out = if changed || warn.is_some() { dumps_opts(&d, true, false) } else { txt.to_string() };
    (Some(out), warn)
}
