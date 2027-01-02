//! Hosted-Tools entfernen, Thinking-Umschreibung, Bild-/Audio-Erkennung, Parameter-Prüfungen, signierte Denkspur.
use std::collections::HashSet;

use serde_json::{Map, Value, json};

use super::fields::{CLIENT_TOOLS, int_or0};
use super::util::{pystr, truthy};
use crate::core::Route;
use crate::translate as tr;

/// Python `body.get(k) or {}` für verschachtelte Objekte.
fn obj<'a>(v: &'a Value, k: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    match v.get(k) {
        Some(x) if x.is_object() => x,
        _ => &NULL,
    }
}

/// OpenAI-`shell` mit Container bei OpenAI (`environment.type` = container_auto/container_reference …): kostet eine
/// Container-Gebühr pro Session, die in `usage` nicht auftaucht → wie ein Hosted Tool behandeln (nicht durchreichen).
/// Nur `environment.type: "local"` (Client führt aus) bzw. ein fehlendes `environment` (wird auf local gesetzt) ist ok.
pub fn is_hosted_shell(t: &Value) -> bool {
    if t.get("type").and_then(Value::as_str) != Some("shell") {
        return false;
    }
    match t.get("environment") {
        None | Some(Value::Null) => false,
        Some(env) => env.get("type").and_then(Value::as_str) != Some("local"),
    }
}

/// Gebührenfreie Hosted-Tools (Responses): `clock` (keine Preiszeile, nur Token) und
/// `video_read` (Doku: „No additional fee per call“) – saubere Klassifikation statt
/// Maskierung in `routes.rs` (ent-fees). Sie laufen nur nativ (s. `native_only_field_hit`).
pub const FEE_FREE_HOSTED_TOOLS: &[&str] = &["clock", "video_read"];

/// Gebührenpflichtige Hosted-Tools, die der Router jetzt aus der Antwort zählt (ent-fees):
/// Web-Suche (Calls), Code Interpreter + Hosted Shell (Container-Sessions),
/// Bild-Generation (Bild-Tokens). Remote-MCP (nur Tokens, Guide belegt) ist gebührenfrei
/// und daher in `FEE_FREE_HOSTED_TOOLS` nicht enthalten – es ist über `mcp` erlaubt.
/// `file_search` (ent-vs): $2,50/1k je Call aus `file_search_call`-Items gezählt,
/// läuft nur nativ mit eigenen Store-IDs (Gate in `oai_store::gates`).
/// Nicht enthalten: `computer_use_preview`/`computer` (Gebühr unbestätigt → weiter 400).
pub const FEE_HOSTED_TOOLS: &[&str] = &["web_search", "web_search_preview", "code_interpreter", "image_generation", "mcp", "file_search"];

/// Ist dieses Responses-Tool ein Hosted-Tool, das der Anbieter selbst ausführt und das
/// der Router abrechnet (ent-fees)? `shell` mit Container-Environment zählt als Container-Tool.
pub fn is_fee_hosted_tool(t: &Value) -> bool {
    match t.get("type").and_then(Value::as_str) {
        Some(ty) if FEE_HOSTED_TOOLS.contains(&ty) => true,
        Some("shell") => is_hosted_shell(t),
        _ => false,
    }
}

/// fmt: openai | anthropic | responses → (Body, entfernte Typen, Fehlertext).
/// Anthropic: Gebührenträchtige Server-Tools (web_search/code_execution/advisor) bleiben
/// jetzt für native Routen mit belegten Sätzen – die Gebühr wird aus der Antwort gezählt
/// (ent-fees; Routen ohne Beleg lehnt `build_upstream` mit 400 ab). Web-Fetch (gebührenfrei),
/// MCP-Connector (keine Zusatzgebühr belegt) und Client-Tools bleiben für native Routen.
/// Antwort-Übersetzung (→ OpenAI) behandelt computer/browser/tool_search separat mit 400.
pub fn drop_hosted_tools(body: &Value, fmt: &str) -> (Value, Vec<String>, Option<String>) {
    let tools = match body.get("tools") {
        Some(Value::Array(t)) if !t.is_empty() => t,
        _ => return (body.clone(), vec![], None),
    };
    let hosted = |t: &Value| -> bool {
        if !t.is_object() {
            return true;
        }
        let ty = t.get("type").map(|v| if v.is_null() { "None".to_string() } else { pystr(v) });
        let ty = match ty {
            Some(s) if truthy(t.get("type")) => s,
            _ => String::new(),
        };
        match fmt {
            // ent-fees: Anthropic-Server-Tools werden nicht mehr gedroppt (Gebühr wird gezählt).
            "anthropic" => false,
            "responses" => {
                if FEE_FREE_HOSTED_TOOLS.contains(&ty.as_str()) || is_fee_hosted_tool(t) {
                    false
                } else {
                    // `shell` mit lokalem Environment ist ein Client-Tool (CLIENT_TOOLS);
                    // `shell` mit Container ist jetzt abrechenbar (s. is_fee_hosted_tool).
                    !CLIENT_TOOLS.contains(&ty.as_str())
                }
            }
            _ => !(ty.is_empty() || ty == "function"),
        }
    };
    let keep: Vec<Value> = tools.iter().filter(|t| !hosted(t)).cloned().collect();
    let gone: Vec<&Value> = tools.iter().filter(|t| hosted(t)).collect();
    if gone.is_empty() {
        return (body.clone(), vec![], None);
    }
    let mut types: Vec<String> = gone
        .iter()
        .map(|t| if t.is_object() { t.get("type").map(pystr).unwrap_or_else(|| "None".into()) } else { pystr(t) })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    types.sort();
    let names: HashSet<String> = gone
        .iter()
        .filter(|t| t.is_object() && truthy(t.get("name")))
        .map(|t| pystr(&t["name"]))
        .collect();
    let tc = body.get("tool_choice");
    let mut forced: Option<String> = None;
    match tc {
        Some(Value::Object(o)) => {
            let tct = o.get("type").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_default();
            let tname = o.get("name").and_then(Value::as_str).unwrap_or("");
            let fname = o.get("function").and_then(|f| f.get("name")).and_then(Value::as_str).unwrap_or("");
            if fmt == "anthropic" && tct == "tool" && names.contains(tname) {
                forced = Some(tname.to_string());
            } else if types.contains(&tct) {
                forced = Some(tct);
            } else if tct == "function" && fmt == "openai" && names.contains(fname) {
                forced = Some(fname.to_string());
            } else if tct == "any" && keep.is_empty() {
                forced = types.first().cloned();
            }
        }
        Some(Value::String(s)) if s == "required" && keep.is_empty() => forced = types.first().cloned(),
        _ => {}
    }
    if let Some(f) = forced {
        let msg = if fmt == "anthropic" {
            format!(
                "Server-Tool '{f}' ({}) wird nicht ausgeführt: Anbieter-Gebühren (Suche/Container/Inferenz) sind im Router nicht abgerechnet. Eigene Funktionen und Client-Tools (bash/text_editor/memory/computer) gehen.",
                types.join(", ")
            )
        } else {
            format!(
                "tool_choice erzwingt '{f}' – Hosted Tools ({}) rechnet der Anbieter außerhalb der Token-Preise ab, der Router führt sie nicht aus. Eigene Funktionen gehen.",
                types.join(", ")
            )
        };
        return (body.clone(), types, Some(msg));
    }
    let mut nb = body.clone();
    if keep.is_empty() {
        if let Some(o) = nb.as_object_mut() {
            for k in ["tools", "tool_choice", "parallel_tool_calls"] {
                o.shift_remove(k);
            }
        }
    } else {
        nb["tools"] = Value::Array(keep);
    }
    (nb, types, None)
}

/// Ältere SDKs schicken thinking.type=enabled+budget_tokens; aktuelle Modelle (≥5.x,
/// Opus 5.5/Fable/Mythos) lehnen das ab → adaptive+effort (und umgekehrt auf <4.6).
/// `between_tools`: nur wo das Modell es kann (z. B. Sonnet 5.5 bei ≤high effort, Doc);
/// sonst auf adaptive abbilden statt 400. `disabled` nur bei effort ≤high, wo das Modell
/// es einschränkt (Haiku 5.5/Opus 5) – sonst Feld entfernen (lieber Default als 400).
pub fn fix_an_thinking(p: &mut Map<String, Value>, caps: &Value) {
    let Some(th) = p.get("thinking").filter(|t| t.is_object()).cloned() else { return };
    let t = th.get("type").and_then(Value::as_str).unwrap_or("");
    let cap = |k: &str| truthy(caps.get(k));
    let efforts = tr::caps_list(caps);
    let cur_effort = p
        .get("output_config")
        .and_then(Value::as_object)
        .and_then(|o| o.get("effort"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if t == "enabled" && !cap("enabled") && cap("adaptive") {
        let b = int_or0(th.get("budget_tokens"));
        let e = if b < 4096 { "low" } else if b < 16000 { "medium" } else if b < 32000 { "high" } else { "xhigh" };
        let mut nt = Map::new();
        nt.insert("type".into(), json!("adaptive"));
        if truthy(th.get("display")) {
            nt.insert("display".into(), th["display"].clone());
        }
        if truthy(th.get("block_binding")) {
            nt.insert("block_binding".into(), th["block_binding"].clone());
        }
        p.insert("thinking".into(), Value::Object(nt));
        let mut oc = p.get("output_config").and_then(Value::as_object).cloned().unwrap_or_default();
        if !oc.contains_key("effort") {
            let eff = tr::clamp_effort(Some(e), &efforts).unwrap_or_else(|| "high".into());
            oc.insert("effort".into(), Value::String(eff));
        }
        p.insert("output_config".into(), Value::Object(oc));
    } else if t == "between_tools" && !cap("between_tools") {
        // Modell kennt between_tools nicht (z. B. Opus 5.5) → adaptive statt 400, display/block_binding erhalten
        let mut nt = Map::new();
        nt.insert("type".into(), json!("adaptive"));
        if truthy(th.get("display")) {
            nt.insert("display".into(), th["display"].clone());
        }
        if truthy(th.get("block_binding")) {
            nt.insert("block_binding".into(), th["block_binding"].clone());
        }
        p.insert("thinking".into(), Value::Object(nt));
    } else if t == "adaptive" && !cap("adaptive") && cap("enabled") {
        let e = obj_get_str(p.get("output_config"), "effort").unwrap_or_else(|| "high".into());
        let mut b = tr::effort_budget(&e).unwrap_or(16000);
        let capn = int_or0(caps.get("max_output"));
        if capn != 0 {
            b = b.min(1024.max(capn - 4096));
        }
        p.insert("thinking".into(), json!({"type": "enabled", "budget_tokens": b}));
        if int_or0(p.get("max_tokens")) <= b {
            p.insert("max_tokens".into(), Value::from(b + 4096));
        }
        if capn != 0 && int_or0(p.get("max_tokens")) > capn {
            p.insert("max_tokens".into(), Value::from(capn));
        }
    } else if t == "disabled" && !cap("disabled") {
        p.shift_remove("thinking"); // Modell denkt immer → Default statt 400
    } else if t == "disabled" && cap("disabled") && (cur_effort == "xhigh" || cur_effort == "max") {
        // Haiku 5.5 / Opus 5: disabled nur bis high effort (Doc) → auf high klemmen, disabled behalten
        if let Some(oc) = p.get_mut("output_config").and_then(Value::as_object_mut) {
            oc.insert("effort".into(), json!("high"));
        }
    }
    if let Some(Value::Object(oc)) = p.get("output_config")
        && oc.contains_key("effort")
    {
        let cur = oc.get("effort").and_then(Value::as_str);
        let e = tr::clamp_effort(cur, &efforts);
        let mut oc = oc.clone();
        match e {
            Some(e) => {
                oc.insert("effort".into(), Value::String(e));
                p.insert("output_config".into(), Value::Object(oc));
            }
            None => {
                oc.shift_remove("effort");
                if oc.is_empty() {
                    p.shift_remove("output_config");
                } else {
                    p.insert("output_config".into(), Value::Object(oc));
                }
            }
        }
    }
}

/// Felder anpassen, die das Claude-Modell mit 400 ablehnen würde: Sampling-Werte und erzwungene Tool-Aufrufe.
/// Läuft nach `fix_an_thinking` über den fertigen Body, also für beide Eingangsformate.
pub fn fix_an_limits(p: &mut Map<String, Value>, model: &str) {
    let lim = tr::an_limits(model);
    let th = p.get("thinking").and_then(|t| t.get("type")).and_then(Value::as_str).unwrap_or("");
    let manual = th == "enabled";
    if lim.no_sampling {
        for k in ["temperature", "top_p", "top_k"] {
            p.shift_remove(k);
        }
    } else if lim.one_sampling {
        if manual || th == "adaptive" {
            // Beim Denken sind nur die Standardwerte erlaubt.
            p.shift_remove("top_k");
            p.shift_remove("temperature");
            if p.get("top_p").and_then(Value::as_f64).is_some_and(|v| !(0.95..=1.0).contains(&v)) {
                p.shift_remove("top_p");
            }
        } else if p.contains_key("temperature") {
            p.shift_remove("top_p");
        }
    }
    let kind = p.get("tool_choice").and_then(|t| t.get("type")).and_then(Value::as_str).unwrap_or("").to_string();
    if !(lim.no_forced_tool || manual) || !matches!(kind.as_str(), "any" | "tool") {
        return;
    }
    // Statt des Zwangs eine Anweisung, wie es die Doku als Ersatz nennt.
    let Some(tc) = p.get_mut("tool_choice").and_then(Value::as_object_mut) else { return };
    let hint = match tc.shift_remove("name") {
        Some(Value::String(n)) => format!("Use the {n} tool in your response."),
        _ => "Use one of the provided tools in your response.".to_string(),
    };
    tc.insert("type".into(), json!("auto"));
    match p.get_mut("system") {
        Some(Value::Array(a)) => a.push(json!({"type": "text", "text": hint})),
        Some(Value::String(s)) if !s.is_empty() => *s = format!("{s}\n\n{hint}"),
        _ => {
            p.insert("system".into(), json!(hint));
        }
    }
}

fn obj_get_str(v: Option<&Value>, k: &str) -> Option<String> {
    v?.get(k).filter(|x| truthy(Some(x))).map(pystr)
}

/// `body.reasoning.exclude`
pub fn excl(body: &Value) -> bool {
    obj(body, "reasoning").get("exclude").is_some_and(|v| truthy(Some(v)))
}

// --- Parameter-Prüfung (require_parameters) ------------------------------------------------------------------------
const REQ_PARAMS: &[(&str, &str)] = &[
    ("tools", "tools"), ("tool_choice", "tool_choice"), ("temperature", "temperature"), ("top_p", "top_p"), ("top_k", "top_k"),
    ("seed", "seed"), ("stop", "stop"), ("frequency_penalty", "frequency_penalty"), ("presence_penalty", "presence_penalty"),
    ("repetition_penalty", "repetition_penalty"), ("min_p", "min_p"), ("top_a", "top_a"), ("logprobs", "logprobs"),
    ("top_logprobs", "top_logprobs"), ("logit_bias", "logit_bias"), ("reasoning", "reasoning"), ("reasoning_effort", "reasoning"),
    ("include_reasoning", "include_reasoning"), ("web_search_options", "web_search_options"),
    ("parallel_tool_calls", "parallel_tool_calls"), ("max_tokens", "max_tokens"), ("max_completion_tokens", "max_tokens"),
];

pub fn req_params(body: &Value) -> HashSet<String> {
    let mut out: HashSet<String> =
        REQ_PARAMS.iter().filter(|(k, _)| body.get(*k).is_some_and(|v| !v.is_null())).map(|(_, v)| v.to_string()).collect();
    let rf = obj(body, "response_format");
    if rf.get("type").and_then(Value::as_str) == Some("json_schema") {
        out.insert("structured_outputs".into());
    } else if truthy(Some(rf)) {
        out.insert("response_format".into());
    }
    out
}

/// Kann die Route ALLE Parameter? Endpoint-Liste (OpenRouter), sonst Modell-Liste, sonst ja.
pub fn params_ok(route: &Route, need: &HashSet<String>) -> bool {
    let mut prm: HashSet<String> = HashSet::new();
    if let Some(raw) = route.params.as_deref().filter(|s| !s.is_empty())
        && let Ok(Value::Array(a)) = serde_json::from_str::<Value>(raw)
    {
        prm = a.iter().map(pystr).collect();
    }
    if prm.is_empty()
        && let Some(msp) = route.supported_params.as_deref().filter(|s| !s.is_empty())
    {
        prm = msp.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    }
    if prm.is_empty() {
        return true;
    }
    let mut need = need.clone();
    if need.contains("structured_outputs") && prm.contains("response_format") && !prm.contains("structured_outputs") {
        need.remove("structured_outputs");
        need.insert("response_format".into());
    }
    prm.insert("max_tokens".into());
    need.is_subset(&prm)
}

/// Kann dieser OpenRouter-Endpoint, was der Request braucht?
pub fn or_can(route: &Route, body: &Value) -> bool {
    let raw = route.params.as_deref().filter(|s| !s.is_empty()).unwrap_or("null");
    let prm: HashSet<String> = match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(a)) => a.iter().map(pystr).collect(),
        Ok(_) => HashSet::new(),
        Err(_) => return true,
    };
    if prm.is_empty() {
        return true;
    }
    if truthy(body.get("tools")) && !prm.contains("tools") {
        return false;
    }
    let rf = obj(body, "response_format");
    // json_schema verlangt Unterstützung für strukturierte Ausgaben; alle anderen Formate gehen
    rf.get("type").and_then(Value::as_str) != Some("json_schema")
        || prm.contains("structured_outputs")
        || prm.contains("response_format")
}

// --- Inhalte erkennen -----------------------------------------------------------------------------------------------
fn walk_count(o: &Value, n: &mut i64) {
    match o {
        Value::Object(m) => {
            let ty = m.get("type").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_default();
            if ["image_url", "image", "input_image"].contains(&ty.as_str()) {
                *n += 1;
                return;
            }
            for v in m.values() {
                if v.is_object() || v.is_array() {
                    walk_count(v, n);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| walk_count(v, n)),
        _ => {}
    }
}

/// Anzahl Bilder in OpenAI-/Anthropic-/Responses-Requests.
pub fn count_images(body: &Value) -> i64 {
    let mut n = 0;
    for k in ["messages", "input"] {
        if let Some(v) = body.get(k) {
            walk_count(v, &mut n);
        }
    }
    n
}

fn walk_img(o: &Value) -> bool {
    match o {
        Value::Object(m) => {
            let ty = m.get("type").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_default();
            if ["image_url", "image", "input_image"].contains(&ty.as_str()) || m.contains_key("image_url") {
                return true;
            }
            m.values().any(|v| (v.is_object() || v.is_array()) && walk_img(v))
        }
        Value::Array(a) => a.iter().any(walk_img),
        _ => false,
    }
}

pub fn has_image_input(body: &Value) -> bool {
    ["messages", "input"].iter().any(|k| body.get(*k).is_some_and(walk_img))
}

fn walk_audio(o: &Value) -> bool {
    match o {
        Value::Object(m) => {
            let ty = m.get("type").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_default();
            if ty == "input_audio" || ty == "audio" || m.contains_key("input_audio") {
                return true;
            }
            for k in ["url", "file_data", "data", "media_type", "mime_type", "format"] {
                if let Some(Value::String(s)) = m.get(k) {
                    let l = s.to_lowercase();
                    if l.starts_with("audio/") || l.starts_with("data:audio") {
                        return true;
                    }
                }
            }
            m.values().any(|v| (v.is_object() || v.is_array()) && walk_audio(v))
        }
        Value::Array(a) => a.iter().any(walk_audio),
        _ => false,
    }
}

pub fn has_audio_input(body: &Value) -> bool {
    ["messages", "input"].iter().any(|k| body.get(*k).is_some_and(walk_audio))
        || body.get("modalities").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some("audio")))
}

/// Verlangt der Request JSON-/Schema-Ausgabe?
pub fn wants_json(body: &Value, endpoint: &str) -> bool {
    if let Some(rf) = body.get("response_format").filter(|v| v.is_object())
        && matches!(rf.get("type").and_then(Value::as_str), Some("json_schema" | "json_object"))
    {
        return true;
    }
    if body.get("output_config").and_then(|o| o.get("format")).is_some_and(Value::is_object) {
        return true;
    }
    if endpoint == "responses"
        && let Some(f) = body.get("text").and_then(|t| t.get("format")).filter(|f| f.is_object())
    {
        return matches!(f.get("type").and_then(Value::as_str), Some("json_schema" | "json_object"));
    }
    false
}

/// Steckt im Verlauf eine signierte Denkspur (mitgeschickt oder von uns wiederherstellbar)?
pub fn signed_thinking(body: &Value, user_id: Option<i64>) -> bool {
    let msgs = match (body.get("messages"), body.get("input")) {
        (Some(Value::Array(m)), _) => m.clone(),
        (_, Some(Value::Array(m))) => m.clone(),
        _ => vec![],
    };
    for m in &msgs {
        if !m.is_object() || m.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        let content = m.get("content").and_then(Value::as_array);
        if truthy(m.get("reasoning_details"))
            || content.is_some_and(|c| {
                c.iter().any(|b| b.is_object() && matches!(b.get("type").and_then(Value::as_str), Some("thinking" | "redacted_thinking")))
            })
        {
            return true;
        }
        let mut ids: Vec<Value> = m
            .get("tool_calls")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter(|t| t.is_object()).map(|t| t.get("id").cloned().unwrap_or(Value::Null)).collect())
            .unwrap_or_default();
        if let Some(c) = content {
            ids.extend(c.iter().filter(|b| b.is_object() && b.get("type").and_then(Value::as_str) == Some("tool_use")).map(|b| b.get("id").cloned().unwrap_or(Value::Null)));
        }
        if ids.iter().filter(|t| truthy(Some(t))).any(|t| crate::thoughts::recall(user_id, &pystr(t)).is_some()) {
            return true;
        }
    }
    false
}
