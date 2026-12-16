//! Port von `spec`, `_from_budget`, `clamp` aus app/reasoning.py.
use serde_json::Value;

use super::tables::{BUDGET_TO_EFFORT, ORDER};

/// Was der Client will: Stufe, explizit aus, Denkspur ausschließen.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Spec {
    pub effort: Option<String>,
    pub off: bool,
    pub exclude: bool,
}

/// Python-Truthiness für JSON-Werte (None/false/0/""/[]/{} sind falsch).
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Python `int(x)` für JSON-Werte; None bei TypeError/ValueError.
pub fn int_of(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

static NULL: Value = Value::Null;

/// `d.get(k)` wenn es ein Dict ist, sonst leeres Objekt-Ersatz (Python: `x if isinstance(x, dict) else {}`).
pub fn sub<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).filter(|x| x.is_object()).unwrap_or(&NULL)
}

/// Python `_from_budget`: Token-Budget → Stufe. Ungültig/fehlend → "medium".
pub fn from_budget(b: Option<&Value>) -> String {
    let Some(b) = int_of(b) else {
        return "medium".into();
    };
    for (lim, e) in BUDGET_TO_EFFORT {
        if b < *lim {
            return (*e).into();
        }
    }
    "max".into()
}

/// Python `spec`: liest Reasoning-Wünsche aus dem eingehenden Body (anthropic oder OpenAI-Stil).
pub fn spec(body: &Value, in_fmt: &str) -> Spec {
    let mut out = Spec::default();
    if in_fmt == "anthropic" {
        let th = sub(body, "thinking");
        let oc = sub(body, "output_config");
        let th_type = th.get("type").and_then(Value::as_str);
        if th_type == Some("disabled") {
            out.off = true;
        } else if th_type == Some("enabled") {
            out.effort = Some(from_budget(th.get("budget_tokens")));
        } else if let Some(e) = oc.get("effort").and_then(Value::as_str).filter(|e| ORDER.contains(e)) {
            out.effort = Some(e.to_string());
        } else if th_type == Some("adaptive") {
            out.effort = Some("high".into());
        }
        return out;
    }
    let r = sub(body, "reasoning");
    let th = sub(body, "thinking"); // DeepSeek/MiMo-Stil direkt
    // Python: `body.get("reasoning_effort") or r.get("effort")` (truthy-Fallback)
    let e_val = if truthy(body.get("reasoning_effort")) { body.get("reasoning_effort") } else { r.get("effort") };
    let e = e_val.and_then(Value::as_str).unwrap_or("");
    out.exclude = truthy(r.get("exclude"));
    let r_disabled = r.get("enabled") == Some(&Value::Bool(false));
    if e == "none" || r_disabled || th.get("type").and_then(Value::as_str) == Some("disabled") {
        out.off = true;
    } else if ORDER.contains(&e) {
        out.effort = Some(e.to_string());
    } else if truthy(r.get("max_tokens")) {
        out.effort = Some(from_budget(r.get("max_tokens")));
    } else if truthy(r.get("enabled")) || th.get("type").and_then(Value::as_str) == Some("enabled") {
        out.effort = Some("medium".into());
    }
    out
}

/// Python `clamp`: nicht unterstützte Stufe → nächstniedrigere unterstützte (nie teurer); sonst die niedrigste.
pub fn clamp(effort: &str, allowed: Option<&[String]>) -> Option<String> {
    let allowed = allowed.filter(|a| !a.is_empty())?;
    if allowed.iter().any(|a| a == effort) {
        return Some(effort.to_string());
    }
    let real: Vec<&String> = allowed.iter().filter(|a| a.as_str() != "none").collect();
    let first = real.first()?;
    let i = ORDER.iter().position(|x| *x == effort).unwrap_or_else(|| ORDER.iter().position(|x| *x == "medium").unwrap_or(0));
    for e in ORDER[..i].iter().rev() {
        if real.iter().any(|r| r.as_str() == *e) {
            return Some((*e).to_string());
        }
    }
    Some((*first).clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spec_openai_und_anthropic_fälle() {
        assert_eq!(spec(&json!({"reasoning_effort": "high"}), "openai").effort.as_deref(), Some("high"));
        assert!(spec(&json!({"reasoning": {"enabled": false}}), "openai").off);
        assert_eq!(spec(&json!({"reasoning": {"max_tokens": 5000}}), "openai").effort.as_deref(), Some("medium")); // wie Python _from_budget
        assert_eq!(spec(&json!({"thinking": {"type": "enabled"}}), "openai").effort.as_deref(), Some("medium"));
        assert_eq!(spec(&json!({"thinking": {"type": "enabled", "budget_tokens": 70000}}), "anthropic").effort.as_deref(), Some("max"));
        assert_eq!(spec(&json!({"output_config": {"effort": "xhigh"}}), "anthropic").effort.as_deref(), Some("xhigh"));
        assert!(spec(&json!({"thinking": {"type": "disabled"}}), "anthropic").off);
    }

    #[test]
    fn clamp_nie_teurer() {
        let a: Vec<String> = ["low", "high"].iter().map(|s| s.to_string()).collect();
        assert_eq!(clamp("max", Some(&a)).as_deref(), Some("high"));
        assert_eq!(clamp("medium", Some(&a)).as_deref(), Some("low"));
        assert_eq!(clamp("minimal", Some(&a)).as_deref(), Some("low"));
        assert_eq!(clamp("high", None), None);
    }
}
