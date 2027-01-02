//! Port von app/translate.py – OpenAI Chat Completions ↔ Anthropic Messages (Requests, Antworten, Streams).
//! Aufteilung: `util` (Helfer), `reasoning` (Thinking-Mapping), `req` (Requests), `resp` (Antworten), `stream` (SSE).
pub mod req;
pub mod resp;
pub mod stream;
pub mod util;

use serde_json::{Value, json};

use self::util::sget;

pub use self::req::{an_schema, an_to_oa_request, oa_to_an_request};
pub use self::resp::{
    an_to_oa_response, an_usage, an_usage_out, cache_counts, oa_to_an_response, oa_usage, oa_usage_out,
    one_reasoning_field, upstream_error_message,
};
pub use self::stream::{
    AnToAnStream, AnToOaStream, Ctx, Meter, OaOpts, OaToAnStream, OaToOaStream, Out, SseParser, StreamConv, parse_all,
    sse_frame_raw,
};

pub const STOP_AN2OA: &[(&str, &str)] = &[
    ("end_turn", "stop"),
    ("max_tokens", "length"),
    ("tool_use", "tool_calls"),
    ("stop_sequence", "stop"),
    ("pause_turn", "stop"),
    ("refusal", "content_filter"),
];
pub const STOP_OA2AN: &[(&str, &str)] = &[
    ("stop", "end_turn"),
    ("length", "max_tokens"),
    ("tool_calls", "tool_use"),
    ("function_call", "tool_use"),
    ("content_filter", "refusal"),
];
pub const EFFORT_BUDGET: &[(&str, i64)] = &[
    ("minimal", 1024),
    ("low", 2048),
    ("medium", 8192),
    ("high", 16000),
    ("xhigh", 32000),
    ("max", 64000),
];
pub const EFFORTS: &[&str] = &["low", "medium", "high", "xhigh", "max"];

/// Felder, die nur OpenRouter/dieser Router kennen – nie an Upstreams schicken.
pub const OR_ONLY: &[&str] = &[
    "provider", "transforms", "route", "models", "usage", "plugins", "reasoning", "user_id", "web_search_options",
];

/// Python `dict.get(k)` auf Strings aus den Tabellen.
pub fn lookup<'a>(table: &[(&str, &'a str)], k: &str) -> Option<&'a str> {
    table.iter().find(|(a, _)| *a == k).map(|(_, b)| *b)
}

pub fn effort_budget(k: &str) -> Option<i64> {
    EFFORT_BUDGET.iter().find(|(a, _)| *a == k).map(|(_, b)| *b)
}

/// Thinking-Fähigkeiten eines Claude-Modells. Quelle: `reasoning_caps`-JSON (Models-API
/// `capabilities.thinking`), sonst Heuristik nach Doc-Tabelle (Thinking-Doc):
/// - ≥5.5 bzw. Fable/Mythos 5.x: nur adaptive (enabled/between_tools/disabled = 400);
///   Sonnet 5.5 zusätzlich between_tools (disabled bleibt 400), Haiku 5.5/Opus 5 disabled
///   nur bis high effort – das fängt `fix_an_thinking` über den effort ab.
/// - Sonnet 5: disabled ok. 4.7/4.8: adaptive+disabled. 4.6: enabled(deprecated)+adaptive+disabled.
/// - <4.6: enabled+disabled.
pub fn an_caps(upstream_model: &str, caps_json: Option<&str>) -> Value {
    if let Some(s) = caps_json.filter(|s| !s.is_empty())
        && let Ok(c) = serde_json::from_str::<Value>(s)
            && c.is_object() && c.get("adaptive").is_some() {
                let mut c = c;
                // between_tools aus der Doc-Heuristik ergänzen, wenn Caps ihn nicht führen
                if c.get("between_tools").is_none() {
                    let bt = matches!(model_kind(upstream_model), ModelKind::Sonnet55);
                    c["between_tools"] = Value::Bool(bt);
                }
                return c;
            }
    let (major, minor) = parse_claude_version(&upstream_model.replace('.', "-")).unwrap_or((5, 0));
    match model_kind(upstream_model) {
        ModelKind::Sonnet55 => return json!({"enabled": false, "adaptive": true, "disabled": false, "between_tools": true, "efforts": EFFORTS}),
        ModelKind::AdaptiveOnly => {
            return json!({"enabled": false, "adaptive": true, "disabled": false, "between_tools": false, "efforts": EFFORTS})
        }
        ModelKind::Haiku55 | ModelKind::Opus5 => {
            // disabled nur ≤high effort – fix_an_thinking klemmt den effort dafür auf high
            return json!({"enabled": false, "adaptive": true, "disabled": true, "between_tools": false, "efforts": EFFORTS});
        }
        ModelKind::Sonnet5 => {
            return json!({"enabled": false, "adaptive": true, "disabled": true, "between_tools": false, "efforts": EFFORTS});
        }
        ModelKind::Other => {}
    }
    if (major, minor) >= (4, 7) {
        return json!({"enabled": false, "adaptive": true, "disabled": true, "between_tools": false, "efforts": EFFORTS});
    }
    if (major, minor) >= (4, 6) {
        return json!({"enabled": true, "adaptive": true, "disabled": true, "between_tools": false, "efforts": ["low", "medium", "high", "max"]});
    }
    json!({"enabled": true, "adaptive": false, "disabled": true, "between_tools": false, "efforts": []})
}

/// Was ein Claude-Modell außer dem Denken noch ablehnt (Thinking-Referenz „Sampling parameters“, Tool-Doku „Forced tool use“).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnLimits {
    /// Keine freien Sampling-Werte (ab 4.7).
    pub no_sampling: bool,
    /// `temperature` und `top_p` nie zusammen (ab 4.5).
    pub one_sampling: bool,
    /// Ein Tool-Aufruf lässt sich nicht erzwingen: `tool_choice` nur `auto`/`none`.
    pub no_forced_tool: bool,
}

/// Grenzen eines Modells; fremde Modelle mit Anthropic-Schnittstelle haben keine.
pub fn an_limits(model: &str) -> AnLimits {
    let m = model.to_lowercase().replace(['.', '_'], "-");
    let named = ["fable-", "mythos-"].iter().any(|k| m.contains(k));
    let Some(v) = parse_claude_version(&m) else {
        return AnLimits { no_sampling: named, one_sampling: named, no_forced_tool: false };
    };
    AnLimits {
        no_sampling: named || v >= (4, 7),
        one_sampling: named || v >= (4, 5),
        no_forced_tool: if named { v >= (5, 1) } else { v >= (5, 5) && !m.contains("haiku") },
    }
}

#[derive(Clone, Copy)]
enum ModelKind {
    Sonnet55,
    AdaptiveOnly,
    Haiku55,
    Opus5,
    Sonnet5,
    Other,
}

/// Modelllinie aus dem Upstream-Namen (Doc-Tabelle Thinking). Reihenfolge wichtig:
/// „5-5“/„5.5“ vor dem generischen 5.x-Zweig.
fn model_kind(upstream_model: &str) -> ModelKind {
    let m = upstream_model.to_lowercase();
    if m.contains("sonnet-5-5") || m.contains("sonnet-5.5") || m.contains("sonnet_5_5") {
        return ModelKind::Sonnet55;
    }
    if m.contains("haiku-5-5") || m.contains("haiku-5.5") || m.contains("haiku_5_5") {
        return ModelKind::Haiku55;
    }
    // Denken lässt sich nicht abschalten: `disabled` und `between_tools` geben 400 (Migration-Guides 5.6).
    if ["opus-5-5", "opus-5.5", "opus_5_5", "opus-5-6", "opus-5.6", "opus_5_6", "sonnet-5-6", "sonnet-5.6", "sonnet_5_6"].iter().any(|k| m.contains(k)) {
        return ModelKind::AdaptiveOnly;
    }
    if m.contains("fable-5") || m.contains("mythos-5") || m.contains("fable_5") || m.contains("mythos_5") {
        return ModelKind::AdaptiveOnly;
    }
    if m.contains("opus-5") || m.contains("opus_5") {
        return ModelKind::Opus5;
    }
    if m.contains("sonnet-5") || m.contains("sonnet_5") {
        return ModelKind::Sonnet5;
    }
    ModelKind::Other
}

/// Version eines Claude-Modells, auch mit Punkt geschrieben (`claude-opus-5.6`).
pub fn claude_version(model: &str) -> Option<(i64, i64)> {
    parse_claude_version(&model.replace('.', "-"))
}

/// Port von `re.search(r"claude-(?:[a-z]+-)?(\d+)(?:-(\d))?(?:-|$)", model)`.
fn parse_claude_version(model: &str) -> Option<(i64, i64)> {
    let pos = model.find("claude-")?;
    let rest = &model[pos + "claude-".len()..];
    // optionaler Wortteil aus Kleinbuchstaben und „-“ (z. B. „sonnet-“)
    let mut s = rest;
    let letters: usize = s.chars().take_while(|c| c.is_ascii_lowercase()).count();
    if letters > 0 && s[letters..].starts_with('-') {
        let cand = &s[letters + 1..];
        if cand.starts_with(|c: char| c.is_ascii_digit()) {
            s = cand;
        }
    }
    let major: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if major.is_empty() {
        return None;
    }
    let after = &s[major.len()..];
    let minor = match after.strip_prefix('-') {
        Some(m) if m.starts_with(|c: char| c.is_ascii_digit()) => {
            let d = m.chars().next().unwrap_or('0');
            let next = m.chars().nth(1);
            if next.is_none_or(|c| c == '-') { d.to_digit(10).unwrap_or(0) as i64 } else { 0 }
        }
        _ => 0,
    };
    Some((major.parse().ok()?, minor))
}

/// Port von `_clamp_effort`: nach unten ausweichen (nie teurer als gewünscht).
pub fn clamp_effort(e: Option<&str>, allowed: &[String]) -> Option<String> {
    let e = e.filter(|s| !s.is_empty())?;
    if allowed.is_empty() {
        return None;
    }
    let e = match e {
        "minimal" | "none" => "low",
        other => other,
    };
    if allowed.iter().any(|a| a == e) {
        return Some(e.to_string());
    }
    let i = EFFORTS.iter().position(|x| *x == e).unwrap_or(2);
    for j in (0..=i).rev() {
        if allowed.iter().any(|a| a == EFFORTS[j]) {
            return Some(EFFORTS[j].to_string());
        }
    }
    Some(allowed[0].clone())
}

/// Python `re.sub`-freie Helfer: Zahl aus Wert (int oder numerischer String), sonst None.
pub fn caps_list(caps: &Value) -> Vec<String> {
    sget(caps, "efforts")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

pub fn sse(data: &Value, event: Option<&str>) -> Vec<u8> {
    let body = data.to_string();
    let mut s = String::new();
    if let Some(e) = event {
        s.push_str("event: ");
        s.push_str(e);
        s.push('\n');
    }
    s.push_str("data: ");
    s.push_str(&body);
    s.push_str("\n\n");
    s.into_bytes()
}

/// Rohstring als SSE-Daten (Python: `sse(str)`).
pub fn sse_raw(body: &str, event: Option<&str>) -> Vec<u8> {
    let mut s = String::new();
    if let Some(e) = event {
        s.push_str("event: ");
        s.push_str(e);
        s.push('\n');
    }
    s.push_str("data: ");
    s.push_str(body);
    s.push_str("\n\n");
    s.into_bytes()
}
