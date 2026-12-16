//! Port von `fit_budget` aus app/reasoning.py: Qwen-Standard-thinking_budget unter max_tokens drücken.
use serde_json::{Map, Value};

use super::info::style;
use super::spec::{int_of, truthy};
use super::tables::{lookup, QWEN_DEFAULT_BUDGET, QWEN_LEVELS};
use crate::core::route::Route;

/// Python `fit_budget`: nur Qwen-Modelle auf Qwen-Dialekt. Nach dem Kappen von max_tokens aufrufen.
pub fn fit_budget(p: &mut Map<String, Value>, route: &Route) {
    if style(route) != "qwen" || p.get("enable_thinking") == Some(&Value::Bool(false)) {
        return;
    }
    let up = route.upstream_model.to_lowercase();
    if !up.starts_with("qwen") {
        return;
    }
    // Python: int(p.get("max_completion_tokens") or p.get("max_tokens") or 0)
    let mt_raw = if truthy(p.get("max_completion_tokens")) { p.get("max_completion_tokens") } else { p.get("max_tokens") };
    let Some(mt) = int_of(mt_raw).filter(|m| *m != 0) else {
        return;
    };
    // Python: b = int(thinking_budget) bzw. Standard; Fehler → Standard
    let b = p.get("thinking_budget").and_then(|v| int_of(Some(v))).unwrap_or(QWEN_DEFAULT_BUDGET);
    if b < mt {
        return;
    }
    let lv = lookup(QWEN_LEVELS, &up);
    let can_off = lv.is_none_or(|(_, off, _)| off);
    if mt < 1024 && !truthy(p.get("enable_thinking")) && can_off {
        // Mini-Antwort (Titel, Ping): Denken passt nicht ins Budget
        p.insert("enable_thinking".into(), Value::Bool(false));
        p.remove("reasoning_effort");
        p.remove("thinking_budget");
    } else if mt >= 2 {
        p.insert("thinking_budget".into(), Value::from(mt - 1));
    }
}
