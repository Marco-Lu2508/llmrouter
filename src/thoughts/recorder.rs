//! Mitschreiben einer Antwort (Recorder).
use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

use super::details::merge_detail;
use super::store::put;
use crate::translate::util::{as_int, id_str, sget, sstr, truthy};

/// Sammelt Denkspur + Tool-Call-IDs einer Antwort (Stream oder komplett) und legt sie bei `save()` ab.
#[derive(Default)]
pub struct Recorder {
    pub uid: Option<i64>,
    /// Anthropic: content-index → thinking/redacted_thinking-Block
    pub an: BTreeMap<i64, Value>,
    det: BTreeMap<i64, Map<String, Value>>,
    /// Klartext-Denkspur (DeepSeek/MiMo brauchen reasoning_content zurück)
    pub text: Vec<String>,
    pub tools: Vec<String>,
    tool_by_idx: HashMap<i64, String>,
    /// Gemini: tool_call_id → thought_signature
    pub gsig: Map<String, Value>,
    saved: bool,
}

fn or_empty(v: Option<&Value>) -> Value {
    match v {
        Some(x) if truthy(Some(x)) => x.clone(),
        _ => json!(""),
    }
}

impl Recorder {
    pub fn new(uid: Option<i64>) -> Self {
        Recorder { uid, ..Default::default() }
    }

    /// Anthropic-Stream-Event.
    pub fn an_event(&mut self, d: &Value) {
        let t = sstr(sget(d, "type"));
        let i = as_int(sget(d, "index"));
        match t.as_str() {
            "content_block_start" => {
                let cb = sget(d, "content_block").cloned().unwrap_or_else(|| json!({}));
                match sstr(sget(&cb, "type")).as_str() {
                    "thinking" => {
                        self.an.insert(i, json!({"type": "thinking", "thinking": or_empty(sget(&cb, "thinking")),
                                                  "signature": or_empty(sget(&cb, "signature"))}));
                    }
                    "redacted_thinking" => {
                        self.an.insert(i, json!({"type": "redacted_thinking", "data": or_empty(sget(&cb, "data"))}));
                    }
                    "tool_use" if truthy(sget(&cb, "id")) => {
                        self.tools.push(id_str(sget(&cb, "id").unwrap_or(&Value::Null)));
                    }
                    _ => {}
                }
            }
            "content_block_delta" => {
                if let Some(block) = self.an.get_mut(&i) {
                    let dd = sget(d, "delta").cloned().unwrap_or_else(|| json!({}));
                    match sstr(sget(&dd, "type")).as_str() {
                        "thinking_delta" => {
                            let prev = sstr(block.get("thinking"));
                            block["thinking"] = Value::String(prev + &sstr(sget(&dd, "thinking")));
                        }
                        "signature_delta" => {
                            block["signature"] = Value::String(sstr(sget(&dd, "signature")));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// Vollständige Anthropic-Antwort (content-Array).
    pub fn an_message(&mut self, content: &[Value]) {
        for (k, b) in content.iter().enumerate() {
            match sstr(sget(b, "type")).as_str() {
                "thinking" | "redacted_thinking" => {
                    self.an.insert(k as i64, b.clone());
                }
                "tool_use" if truthy(sget(b, "id")) => {
                    self.tools.push(id_str(sget(b, "id").unwrap_or(&Value::Null)));
                }
                _ => {}
            }
        }
    }

    /// OpenAI-Delta bzw. -Nachricht.
    pub fn oa_part(&mut self, m: &Value) {
        if !m.is_object() {
            return;
        }
        if let Some(Value::Array(arr)) = sget(m, "reasoning_details") {
            for (pos, d) in arr.iter().enumerate() {
                if d.is_object() {
                    merge_detail(&mut self.det, d, pos);
                }
            }
        }
        let r = if truthy(sget(m, "reasoning")) { sget(m, "reasoning") } else { sget(m, "reasoning_content") };
        if let Some(s) = r.and_then(Value::as_str)
            && !s.is_empty() {
                self.text.push(s.to_string());
            }
        if let Some(Value::Array(tcs)) = sget(m, "tool_calls") {
            for (pos, tc) in tcs.iter().enumerate() {
                if !tc.is_object() {
                    continue;
                }
                let idx = if sget(tc, "index").is_some() { as_int(sget(tc, "index")) } else { pos as i64 };
                if truthy(sget(tc, "id")) {
                    let id = id_str(sget(tc, "id").unwrap_or(&Value::Null));
                    self.tool_by_idx.insert(idx, id.clone());
                    if !self.tools.contains(&id) {
                        self.tools.push(id);
                    }
                }
                let sig = sget(tc, "extra_content")
                    .and_then(|e| sget(e, "google"))
                    .and_then(|g| sget(g, "thought_signature"))
                    .filter(|v| truthy(Some(v)))
                    .cloned();
                let tid = match sget(tc, "id") {
                    Some(v) if truthy(Some(v)) => Some(id_str(v)),
                    _ => self.tool_by_idx.get(&idx).cloned(),
                };
                if let (Some(sig), Some(tid)) = (sig, tid) {
                    self.gsig.insert(tid, sig);
                }
            }
        }
    }

    pub fn details(&self) -> Vec<Value> {
        self.det.values().map(|m| Value::Object(m.clone())).collect()
    }

    /// Legt die Denkspur für alle Tool-Call-IDs dieser Antwort ab (nur einmal, nur mit uid).
    pub fn save(&mut self) {
        if self.saved || self.tools.is_empty() {
            return;
        }
        let Some(uid) = self.uid else { return };
        self.saved = true;
        let an: Vec<Value> = self.an.values().cloned().collect();
        let or = self.details();
        let text: String = self.text.concat();
        if an.is_empty() && or.is_empty() && text.is_empty() && self.gsig.is_empty() {
            return;
        }
        let entry = json!({"an": an, "or": or, "text": text, "g": Value::Object(self.gsig.clone())});
        for t in self.tools.clone() {
            put((Some(uid), t), entry.clone());
        }
    }
}
