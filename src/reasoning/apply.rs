//! Port von `apply_oa`, `_fix_history`, `normalize_out` aus app/reasoning.py: Reasoning-Felder im Upstream-Payload setzen.
use serde_json::{json, Map, Value};

use super::info::{model_info, style};
use super::spec::{clamp, spec, truthy, Spec};
use super::tables::{lookup, KEEPS_REASONING_CONTENT, QWEN_LEVELS};
use crate::core::route::Route;

/// Python `_fix_history`: Denkspur früherer Turns je Provider anpassen (DeepSeek/MiMo brauchen `reasoning_content`).
fn fix_history(p: &mut Map<String, Value>, st: &str) {
    if st == "openrouter" {
        return; // OpenRouter braucht reasoning/reasoning_details zurück (Signaturen, Tool-Loops)
    }
    let Some(Value::Array(msgs)) = p.get_mut("messages") else {
        return;
    };
    for m in msgs.iter_mut() {
        let Some(m) = m.as_object_mut() else {
            continue;
        };
        if m.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        if KEEPS_REASONING_CONTENT.contains(&st) {
            if !truthy(m.get("reasoning_content")) {
                let text = m.get("reasoning").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                if let Some(text) = text {
                    m.insert("reasoning_content".into(), Value::String(text));
                }
            }
            m.remove("reasoning");
        } else {
            m.remove("reasoning");
            m.remove("reasoning_content");
        }
        m.remove("reasoning_details");
    }
}

/// Python `apply_oa`: setzt die Reasoning-Felder in `p` passend zu Provider-Dialekt + Modell. Gibt den Client-Wunsch zurück.
pub fn apply_oa(p: &mut Map<String, Value>, body: &Value, in_fmt: &str, route: &Route) -> Spec {
    let st = style(route);
    let s = spec(body, in_fmt);
    p.remove("reasoning_effort");
    p.remove("thinking");
    let info = model_info(route, st);
    fix_history(p, st);
    if !info.supported {
        return s; // Nicht-Reasoning-Modell (gpt-4.1, 4o …): nichts senden
    }
    let eff = info.efforts.as_deref();
    let up = route.upstream_model.as_str();
    if st == "bedrock" && !up.contains("gpt-oss") {
        return s; // Qwen/GLM/MiniMax … auf Bedrock: Felder nicht dokumentiert → nichts senden
    }
    match st {
        "qwen" => {
            // QwenCloud: enable_thinking + reasoning_effort (pro Modell)
            let lv = lookup(QWEN_LEVELS, &up.to_lowercase());
            if s.off {
                match lv {
                    Some((levels, false, _)) => {
                        // Denken nicht abschaltbar → so wenig wie möglich
                        p.insert("reasoning_effort".into(), json!(levels[0]));
                    }
                    _ => {
                        p.insert("enable_thinking".into(), Value::Bool(false));
                    }
                }
            } else if let Some(effort) = s.effort.as_deref() {
                p.insert("enable_thinking".into(), Value::Bool(true));
                let allowed: Option<Vec<String>> = lv.map(|(levels, _, _)| levels.iter().map(|x| x.to_string()).collect());
                if let Some(e) = clamp(effort, allowed.as_deref()) {
                    p.insert("reasoning_effort".into(), json!(e));
                }
            }
        }
        "zai" | "tencent" => {
            // nur Schalter thinking.type
            if s.off && !info.mandatory {
                p.insert("thinking".into(), json!({"type": "disabled"}));
            } else if s.effort.is_some() {
                p.insert("thinking".into(), json!({"type": "enabled"}));
            }
        }
        "ling" | "plain" => {}
        "openrouter" => {
            // einheitliches reasoning-Objekt, OpenRouter übersetzt je Anbieter
            if s.off {
                let has_none = eff.is_some_and(|e| e.iter().any(|x| x == "none"));
                if has_none && !info.mandatory {
                    p.insert("reasoning".into(), json!({"effort": "none"}));
                } else if let Some(low) = eff.and_then(|e| e.iter().find(|x| x.as_str() != "none")) {
                    // Denken nicht abschaltbar → so wenig wie möglich
                    p.insert("reasoning".into(), json!({"effort": low}));
                }
            } else if let Some(effort) = s.effort.as_deref().filter(|_| eff.is_some())
                && let Some(e) = clamp(effort, eff.map(|x| x.to_vec()).as_deref()).filter(|e| e != "none")
            {
                p.insert("reasoning".into(), json!({"effort": e}));
            }
        }
        "mimo" | "deepseek" => {
            if s.off {
                p.insert("thinking".into(), json!({"type": "disabled"}));
            } else if let Some(effort) = s.effort.as_deref() {
                p.insert("thinking".into(), json!({"type": "enabled"}));
                if let Some(e) = clamp(effort, eff.map(|x| x.to_vec()).as_deref()).filter(|e| e != "none") {
                    p.insert("reasoning_effort".into(), json!(e));
                }
            }
        }
        _ => {
            if s.off {
                let has_none = eff.is_some_and(|e| e.iter().any(|x| x == "none"));
                if has_none && !info.mandatory {
                    p.insert("reasoning_effort".into(), json!("none"));
                } else if let Some(low) = eff.and_then(|e| e.iter().find(|x| x.as_str() != "none")) {
                    // Denken nicht abschaltbar → so wenig wie möglich
                    p.insert("reasoning_effort".into(), json!(low));
                }
            } else if let Some(effort) = s.effort.as_deref()
                && let Some(e) = clamp(effort, eff.map(|x| x.to_vec()).as_deref())
            {
                p.insert("reasoning_effort".into(), json!(e));
            }
        }
    }
    s
}

/// Python `normalize_out`: Antwort/Delta-Nachricht unter `key` normalisieren. `exclude` → alle Reasoning-Felder weg.
pub fn normalize_out(obj: &mut Value, exclude: bool, key: &str) {
    let Some(Value::Array(choices)) = obj.get_mut("choices") else {
        return;
    };
    for ch in choices.iter_mut() {
        let Some(m) = ch.get_mut(key) else {
            continue;
        };
        if !m.is_object() {
            continue;
        }
        if exclude {
            if let Some(o) = m.as_object_mut() {
                o.remove("reasoning");
                o.remove("reasoning_content");
                o.remove("reasoning_details");
            }
        } else {
            crate::translate::resp::one_reasoning_field(m);
        }
    }
}
