//! Antwort: Kiro-Events → OpenAI-Chunks / chat.completion (Port von `_State`, `_handle`, `oa_events`, `collect`).
use serde_json::{Value, json};

use super::models::truthy;
use super::stream::{EventStream, HVal};
use super::{CREDIT_USD, KiroError};

/// `json.dumps(v, separators=(",",":"))` mit ensure_ascii (Python-Default) – für Tool-Argumente.
fn compact_ascii(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) > 0x7e {
            let mut b = [0u16; 2];
            for u in c.encode_utf16(&mut b) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Zustand einer Antwort (Python `_State`).
pub struct State {
    pub model: String,
    pub ctx: Option<i64>,
    pub bill: bool,
    pub id: String,
    pub created: i64,
    /// toolUseId → (index, name, args)
    pub tools: Vec<(String, usize, String, String)>,
    pub credits: f64,
    pub tok_in: Option<i64>,
    pub tok_out: Option<i64>,
    pub cache_r: Option<i64>,
    pub cache_w: Option<i64>,
    pub ctx_pct: Option<f64>,
    pub sent_role: bool,
    pub text: String,
    pub reasoning: String,
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// Erster Treffer aus den Kandidaten (Python `_num(*vals)`: nur Nicht-Bool-Zahlen), sonst der Fallback.
fn pick(vals: &[Option<&Value>], fallback: Option<i64>) -> Option<i64> {
    for v in vals {
        if let Some(Value::Number(n)) = v
            && let Some(f) = n.as_f64()
        {
            return Some(f as i64);
        }
    }
    fallback
}

impl State {
    pub fn new(model: &str, ctx: Option<i64>, bill: bool) -> State {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        State {
            model: model.to_string(),
            ctx,
            bill,
            id: format!("chatcmpl-{}", &uuid::Uuid::new_v4().simple().to_string()[..24]),
            created: now,
            tools: Vec::new(),
            credits: 0.0,
            tok_in: None,
            tok_out: None,
            cache_r: None,
            cache_w: None,
            ctx_pct: None,
            sent_role: false,
            text: String::new(),
            reasoning: String::new(),
        }
    }

    /// Ein Chunk-JSON (Python `chunk`). `delta`/`finish`/`usage` optional.
    pub fn chunk(&self, delta: Option<Value>, finish: Option<&str>, usage: Option<Value>) -> String {
        let choices = if delta.is_none() && finish.is_none() {
            json!([])
        } else {
            json!([{"index": 0, "delta": delta.unwrap_or(json!({})), "finish_reason": finish}])
        };
        let mut d = json!({
            "id": self.id,
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "choices": choices,
        });
        if let Some(u) = usage {
            d["usage"] = u;
        }
        crate::pyjson::dumps_opts(&d, false, false)
    }

    /// Erstes Delta bekommt `role: assistant` (Python `role`).
    pub fn role(&mut self, mut delta: Value) -> Value {
        if !self.sent_role {
            self.sent_role = true;
            let mut out = json!({"role": "assistant"});
            if let (Some(o), Some(d)) = (out.as_object_mut(), delta.as_object_mut()) {
                for (k, v) in std::mem::take(d) {
                    o.insert(k, v);
                }
            }
            return out;
        }
        delta
    }

    /// Usage-Objekt (Python `usage`). Bedrock-Stil: Input ohne Cache-Anteile → Summe.
    pub fn usage(&self, pt_fallback: i64, ct_fallback: i64) -> Value {
        let rd = self.cache_r.unwrap_or(0);
        let wr = self.cache_w.unwrap_or(0);
        let pt = if let Some(tin) = self.tok_in {
            tin + rd + wr
        } else if let (Some(p), Some(c)) = (self.ctx_pct, self.ctx) {
            if p != 0.0 && c != 0 { (p * c as f64 / 100.0) as i64 } else { pt_fallback }
        } else {
            pt_fallback
        };
        let ct = self.tok_out.unwrap_or(ct_fallback);
        let mut u = json!({
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": pt + ct,
            "prompt_tokens_details": {"cached_tokens": rd},
        });
        if wr != 0 {
            u["prompt_tokens_details"]["cache_write_tokens"] = json!(wr);
        }
        if !self.bill {
            u["kiro_credits"] = json!(round(self.credits, 4));
        } else if self.credits > 0.0 {
            u["estimated_cost"] = json!(round(self.credits * CREDIT_USD, 8));
        }
        u
    }
}

/// Python `round(x, n)` (vereinfacht: auf n Nachkommastellen).
pub fn round(x: f64, n: i32) -> f64 {
    let f = 10f64.powi(n);
    (x * f).round() / f
}

/// Ein Frame → OpenAI-Chunk-JSONs (Python `_handle`). Fehler-Frames → `KiroError`.
pub fn handle(st: &mut State, hdr: &[(String, HVal)], payload: &[u8]) -> Result<Vec<String>, KiroError> {
    let get = |k: &str| hdr.iter().find(|(n, _)| n == k).map(|(_, v)| v);
    let mt = get(":message-type").and_then(|v| v.as_str()).unwrap_or("event").to_string();
    if mt == "exception" || mt == "error" {
        let p: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
        let msg = p.get("message").filter(|v| truthy(v)).map(super::models::str_of);
        let name = get(":exception-type")
            .or_else(|| get(":error-code"))
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| "Fehler".into());
        let tail = msg
            .or_else(|| get(":error-message").and_then(|v| v.as_str()).map(String::from))
            .unwrap_or_else(|| String::from_utf8_lossy(&payload[..payload.len().min(200)]).into_owned());
        return Err(KiroError(format!("{name}: {tail}")));
    }
    let ev = get(":event-type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let p: Value = if payload.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(payload) {
            Ok(v) => v,
            Err(_) => json!({}),
        }
    };
    if !p.is_object() {
        return Ok(vec![]);
    }
    let mut out = Vec::new();
    match ev.as_str() {
        "assistantResponseEvent" => {
            if let Some(c) = p.get("content").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                st.text.push_str(c);
                let d = st.role(json!({"content": c}));
                out.push(st.chunk(Some(d), None, None));
            }
        }
        _ if ev == "reasoningContentEvent" || p.get("reasoningText").is_some() => {
            let rt = p.get("reasoningText").filter(|v| v.is_object()).unwrap_or(&p);
            if let Some(txt) = rt.get("text").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                st.reasoning.push_str(txt);
                let d = st.role(json!({"reasoning": txt}));
                out.push(st.chunk(Some(d), None, None));
            }
        }
        "toolUseEvent" => tool_event(st, &p, &mut out),
        "meteringEvent" => {
            if let Some(v) = num(p.get("usage")) {
                st.credits += v;
            }
        }
        "contextUsageEvent" => {
            if let Some(v) = num(p.get("contextUsagePercentage")).filter(|v| *v != 0.0) {
                st.ctx_pct = Some(v);
            }
        }
        "metadataEvent" | "metricsEvent" | "messageMetadataEvent" => meta_event(st, &p),
        "invalidStateEvent" => {
            let why = p.get("message").or_else(|| p.get("reason")).map(super::models::str_of).unwrap_or_default();
            return Err(KiroError(format!("invalidState: {why}")));
        }
        _ => {}
    }
    Ok(out)
}

/// `toolUseEvent`: erster Frame eröffnet den Tool-Call, weitere hängen Argument-Fragmente an.
fn tool_event(st: &mut State, p: &Value, out: &mut Vec<String>) {
    let tid = p.get("toolUseId").map(super::models::str_of).unwrap_or_default();
    let frag = match p.get("input") {
        Some(v @ (Value::Object(_) | Value::Array(_))) => compact_ascii(v),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        // Python `str(frag or "")`: falsy → "", True → "True", Zahlen wie repr
        Some(Value::Bool(b)) => if *b { "True".to_string() } else { String::new() },
        Some(v @ Value::Number(_)) => if truthy(v) { crate::pyjson::dumps(v) } else { String::new() },
    };
    let idx = match st.tools.iter().position(|(id, ..)| *id == tid) {
        Some(i) => i,
        None => {
            let name = p.get("name").map(super::models::str_of).unwrap_or_default();
            let index = st.tools.len();
            let id = if tid.is_empty() { format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]) } else { tid.clone() };
            st.tools.push((tid.clone(), index, name.clone(), String::new()));
            let d = st.role(json!({"tool_calls": [{"index": index, "id": id, "type": "function",
                                                  "function": {"name": name, "arguments": frag}}]}));
            out.push(st.chunk(Some(d), None, None));
            st.tools[index].3.push_str(&frag);
            return;
        }
    };
    if !frag.is_empty() {
        let index = st.tools[idx].1;
        out.push(st.chunk(Some(json!({"tool_calls": [{"index": index, "function": {"arguments": frag}}]})), None, None));
    }
    st.tools[idx].3.push_str(&frag);
}

/// Token-Zähler aus Metadaten-Events übernehmen (Python-Fallbacks in `_num`).
fn meta_event(st: &mut State, p: &Value) {
    let m = p
        .get("usage")
        .filter(|v| truthy(v))
        .or_else(|| p.get("tokenUsage").filter(|v| truthy(v)))
        .or_else(|| p.get("metadataEvent").and_then(|e| e.get("usage")).filter(|v| truthy(v)))
        .or_else(|| p.get("metricsEvent").filter(|v| truthy(v)))
        .unwrap_or(p);
    if !m.is_object() {
        return;
    }
    st.tok_in = pick(&[m.get("inputTokens"), m.get("uncachedInputTokens"), m.get("prompt_tokens")], st.tok_in);
    st.tok_out = pick(&[m.get("outputTokens"), m.get("completion_tokens")], st.tok_out);
    st.cache_r = pick(
        &[m.get("cacheReadInputTokens"), m.get("cacheReadTokens"), m.get("cache_read_input_tokens")],
        st.cache_r,
    );
    st.cache_w = pick(
        &[m.get("cacheWriteInputTokens"), m.get("cacheWriteTokens"), m.get("cache_creation_input_tokens")],
        st.cache_w,
    );
}

/// Ganzer EventStream (nicht gestreamt) → OpenAI `chat.completion`. `KiroError` bei Fehler-Events oder
/// unvollständigem Stream.
pub fn collect(raw: &[u8], model: &str, ctx: Option<i64>, bill: bool, pt_fallback: i64) -> Result<Value, KiroError> {
    let mut st = State::new(model, ctx, bill);
    let mut es = EventStream::new();
    for (hdr, payload) in es.feed(raw)? {
        handle(&mut st, &hdr, &payload)?;
    }
    if !es.buf.is_empty() {
        return Err(KiroError("Kiro-Antwort unvollständig".into()));
    }
    let mut msg = json!({"role": "assistant", "content": if st.text.is_empty() { Value::Null } else { json!(st.text) }});
    if !st.reasoning.is_empty() {
        msg["reasoning"] = json!(st.reasoning);
    }
    if !st.tools.is_empty() {
        let calls: Vec<Value> = st
            .tools
            .iter()
            .enumerate()
            .map(|(i, (tid, _, name, args))| {
                json!({
                    "id": if tid.is_empty() { format!("call_{i}") } else { tid.clone() },
                    "type": "function",
                    "function": {"name": name, "arguments": if args.is_empty() { "{}".to_string() } else { args.clone() }},
                })
            })
            .collect();
        msg["tool_calls"] = Value::Array(calls);
    }
    let args_len: usize = st.tools.iter().map(|t| t.3.chars().count()).sum();
    let ct_fb = std::cmp::max(
        1,
        (st.text.chars().count() + st.reasoning.chars().count() + args_len) as i64 / 4,
    );
    Ok(json!({
        "id": st.id,
        "object": "chat.completion",
        "created": st.created,
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": if st.tools.is_empty() { "stop" } else { "tool_calls" }}],
        "usage": st.usage(pt_fallback, ct_fb),
    }))
}
