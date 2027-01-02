//! `build_request`: OpenAI-Chat-Body → Kiro-Body (Port aus app/kiro.py). History muss mit user beginnen und abwechseln;
//! Tool-Uses/-Results werden paarweise geprüft.
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::models::{str_of, truthy};
use super::request::{Turn, assistant_turn, cap_images, images_of, merge_into, spec, text_of, tool_result};
use super::{EFFORTS, EMPTY, ORIGIN, TOOL, Thinking, supports_images};

/// Python `int(x)` für Token-Limits: Zahl oder numerischer String, sonst None.
fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Python `isinstance(x, (int, float))` → f64 (bool zählt wie in Python als int).
fn num_of(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Reasoning-Stufe aus `rspec` (`off`/`effort`) → Kiro-Stufe oder None.
fn effort_of(rspec: Option<&Value>) -> Option<String> {
    let r = rspec?;
    if truthy(r.get("off").unwrap_or(&Value::Null)) {
        return None;
    }
    let e = r.get("effort").map(str_of).unwrap_or_default().to_lowercase();
    if e.is_empty() || e == "none" {
        return None;
    }
    let e = if e == "minimal" { "low".to_string() } else { e };
    Some(if EFFORTS.contains(&e.as_str()) { e } else { "high".to_string() })
}

/// Einen Turn → `userInputMessage`-Objekt (wie Python `user_msg`).
fn user_msg(t: &Turn, model: &str, system: &str, first: bool) -> Value {
    let mut text = t.text.clone();
    if first && !system.is_empty() {
        text = format!("{system}\n\n{text}").trim().to_string();
    }
    let content = if !text.is_empty() {
        text
    } else if !t.results.is_empty() {
        TOOL.to_string()
    } else {
        EMPTY.to_string()
    };
    let mut um = json!({"content": content, "modelId": model, "origin": ORIGIN});
    if !t.images.is_empty() {
        um["images"] = Value::Array(t.images.clone());
    }
    if !t.results.is_empty() {
        um["userInputMessageContext"] = json!({"toolResults": t.results});
    }
    json!({"userInputMessage": um})
}

/// Bereinigt Turns: Platzhalter, Tool-Paare, verwaiste Results, Bildbudget.
fn normalize(turns: &mut Vec<Turn>) {
    if turns.last().is_none_or(|t| t.role != "user") {
        turns.push(Turn { text: "Continue.".into(), ..Turn::user("") });
    }
    if turns[0].role != "user" {
        turns.insert(0, Turn::user(EMPTY));
    }
    // Uses ohne Result im nächsten User-Turn → als Text; Results ohne Use → als Text
    for i in 0..turns.len() {
        if turns[i].role != "assistant" || turns[i].uses.is_empty() {
            continue;
        }
        let got: Vec<String> = turns
            .get(i + 1)
            .map(|n| n.results.iter().map(|r| str_of(&r["toolUseId"])).collect())
            .unwrap_or_default();
        let uses = std::mem::take(&mut turns[i].uses);
        let mut keep = Vec::new();
        for u in uses {
            if got.contains(&str_of(&u["toolUseId"])) {
                keep.push(u);
            } else {
                let input = crate::pyjson::dumps(&u["input"]);
                let input: String = input.chars().take(2000).collect();
                let t = &mut turns[i].text;
                *t = format!("{}\n[Tool-Aufruf {}: {}]", t, str_of(&u["name"]), input).trim().to_string();
            }
        }
        turns[i].uses = keep;
    }
    for i in 0..turns.len() {
        if turns[i].role != "user" || turns[i].results.is_empty() {
            continue;
        }
        let ok: Vec<String> = if i > 0 && turns[i - 1].role == "assistant" {
            turns[i - 1].uses.iter().map(|u| str_of(&u["toolUseId"])).collect()
        } else {
            Vec::new()
        };
        let (kept, orphan): (Vec<Value>, Vec<Value>) = std::mem::take(&mut turns[i].results)
            .into_iter()
            .partition(|r| ok.contains(&str_of(&r["toolUseId"])));
        if !orphan.is_empty() {
            let mut parts = vec![turns[i].text.clone()];
            for r in &orphan {
                let body: String = str_of(&r["content"][0]["text"]).chars().take(4000).collect();
                parts.push(format!("[Tool-Ergebnis {}]: {}", str_of(&r["toolUseId"]), body));
            }
            turns[i].text = parts.join("\n\n").trim().to_string();
        }
        turns[i].results = kept;
    }
    cap_images(turns);
}

/// OpenAI-Chat-Body (`oa`) → Kiro-Body. `images_ok` None = Modellregel (Claude).
pub fn build_request(
    oa: &Value,
    upstream_model: &str,
    max_output: Option<i64>,
    rspec: Option<&Value>,
    profile_arn: Option<&str>,
    images_ok: Option<bool>,
) -> Value {
    let model = upstream_model;
    let img_ok = images_ok.unwrap_or_else(|| supports_images(model));
    let msgs: Vec<&Value> = oa
        .get("messages")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter(|m| m.is_object()).collect())
        .unwrap_or_default();
    let system = msgs
        .iter()
        .filter(|m| matches!(m.get("role").and_then(|r| r.as_str()), Some("system" | "developer")))
        .map(|m| text_of(m.get("content")))
        .collect::<Vec<_>>()
        .join("\n\n")
        .trim()
        .to_string();

    let mut turns: Vec<Turn> = Vec::new();
    for m in msgs {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
        let t = match role {
            "system" | "developer" => continue,
            "tool" => Turn { role: "user", text: String::new(), images: vec![], results: vec![tool_result(m)], uses: vec![] },
            "user" => {
                let (mut imgs, mut notes) = images_of(m.get("content"));
                if !img_ok && !imgs.is_empty() {
                    notes.push(format!("[{} Bild(er) – {model} nimmt bei Kiro keine Bilder an]", imgs.len()));
                    imgs.clear();
                }
                let mut parts = vec![text_of(m.get("content"))];
                parts.extend(notes);
                Turn { role: "user", text: parts.join("\n").trim().to_string(), images: imgs, results: vec![], uses: vec![] }
            }
            "assistant" => assistant_turn(m),
            _ => continue,
        };
        match turns.last_mut() {
            Some(prev) if prev.role == t.role => merge_into(prev, t),
            _ => turns.push(t),
        }
    }
    normalize(&mut turns);

    // Tool-Definitionen; Platzhalter für in der History benutzte Tools (sonst lehnt Kiro ab).
    let mut specs: IndexMap<String, Value> = IndexMap::new();
    for tool in oa.get("tools").and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(fn_) = tool.get("function").filter(|f| f.is_object()) else { continue };
        let name = fn_.get("name").filter(|v| truthy(v)).map(str_of);
        if let Some(name) = name {
            let desc = fn_.get("description").filter(|v| truthy(v)).map(str_of);
            specs.insert(name.clone(), spec(&name, desc.as_deref(), fn_.get("parameters")));
        }
    }
    for t in &turns {
        for u in &t.uses {
            let name = str_of(&u["name"]);
            if !name.is_empty() && !specs.contains_key(&name) {
                specs.insert(name.clone(), spec(&name, None, None));
            }
        }
    }

    let mut history = Vec::new();
    let n = turns.len();
    for (i, t) in turns[..n - 1].iter().enumerate() {
        if t.role == "user" {
            history.push(user_msg(t, model, &system, i == 0));
        } else {
            let content = if !t.text.is_empty() {
                t.text.clone()
            } else if !t.uses.is_empty() {
                "(tool call)".to_string()
            } else {
                "(empty)".to_string()
            };
            let mut am = json!({"content": content});
            if !t.uses.is_empty() {
                am["toolUses"] = Value::Array(t.uses.clone());
            }
            history.push(json!({"assistantResponseMessage": am}));
        }
    }
    let mut cur = user_msg(&turns[n - 1], model, &system, n == 1);
    if !specs.is_empty() {
        let ctx = cur["userInputMessage"]
            .as_object_mut()
            .map(|um| um.entry("userInputMessageContext").or_insert_with(|| json!({})));
        if let Some(ctx) = ctx {
            ctx["tools"] = Value::Array(specs.into_values().collect());
        }
    }
    let mut state = json!({
        "chatTriggerType": "MANUAL",
        "conversationId": uuid::Uuid::new_v4().to_string(),
        "currentMessage": cur,
    });
    if !history.is_empty() {
        state["history"] = Value::Array(history);
    }
    let mut body = json!({"conversationState": state});
    if let Some(arn) = profile_arn.filter(|s| !s.is_empty()) {
        body["profileArn"] = json!(arn);
    }

    // Max-Tokens: Request-Wert, gedeckelt durch max_output
    let mut mx = oa
        .get("max_completion_tokens")
        .filter(|v| truthy(v))
        .or_else(|| oa.get("max_tokens").filter(|v| truthy(v)))
        .and_then(int_of)
        .filter(|v| *v != 0);
    if let Some(mo) = max_output.filter(|v| *v != 0) {
        mx = Some(mx.unwrap_or(mo).min(mo));
    }
    let mut inf = serde_json::Map::new();
    if let Some(m) = mx {
        inf.insert("maxTokens".into(), json!(m));
    }

    let think = super::thinking(model);
    let eff = effort_of(rspec).and_then(|e| {
        let have: Vec<String> = super::efforts(model).into_iter().map(String::from).collect();
        crate::translate::clamp_effort(Some(&e), &have)
    });
    if let (Some(e), Some(Thinking::Adaptive)) = (eff.as_ref(), think) {
        let mut f = json!({
            "output_config": {"effort": e},
            "thinking": {"type": "adaptive", "display": "summarized"},
        });
        if let Some(m) = mx {
            f["max_tokens"] = json!(m);
        }
        body["additionalModelRequestFields"] = f;
    } else if let (Some(e), Some(Thinking::Native)) = (eff.as_ref(), think) {
        body["additionalModelRequestFields"] = json!({"reasoning": {"effort": e}});
    } else {
        // Sampling nur ohne Denk-Modus und nur, wo das Modell es annimmt.
        let lim = crate::translate::an_limits(model);
        let t = num_of(oa.get("temperature")).filter(|_| !lim.no_sampling);
        if let Some(t) = t {
            inf.insert("temperature".into(), json!(t));
        }
        if let Some(p) = num_of(oa.get("top_p")).filter(|_| !lim.no_sampling && !(lim.one_sampling && t.is_some())) {
            inf.insert("topP".into(), json!(p));
        }
    }
    if !inf.is_empty() {
        body["inferenceConfig"] = Value::Object(inf);
    }
    body
}
