//! Port von `responses_events_to_chat`: Responses-SSE → Chat-Completions-Chunks als (event, data) – inkrementell,
//! Zustand in `RespToChat` (Chunk-Grenzen löst der SseParser davor).
use serde_json::{Value, json};

use super::convert::{finish_r, usage_r2c};
use crate::proxy::util::truthy;
use crate::translate::util::now_secs;

/// Responses-SSE → Chat-Completions-Chunks als (event, data) – für die vorhandenen Stream-Konverter.
pub struct RespToChat {
    base: Value,
    tool_idx: Vec<(String, usize)>,
    pub done: bool,
    finished: bool,
}

pub type Ev = (Option<String>, String);

impl Default for RespToChat {
    fn default() -> Self {
        Self::new()
    }
}

impl RespToChat {
    pub fn new() -> Self {
        RespToChat {
            base: json!({"id": "r", "object": "chat.completion.chunk", "created": now_secs(), "model": "x"}),
            tool_idx: Vec::new(),
            done: false,
            finished: false,
        }
    }

    fn chunk(&self, delta: Value, finish: Option<&str>, extra: Option<(&str, &Value)>) -> Ev {
        let mut b = self.base.clone();
        if let Some((k, v)) = extra {
            b[k] = v.clone();
        }
        b["choices"] = json!([{"index": 0, "delta": delta, "finish_reason": finish}]);
        (None, b.to_string())
    }

    /// Erstes Chunk (Rolle) – vor dem ersten Upstream-Event.
    pub fn start(&mut self) -> Vec<Ev> {
        vec![self.chunk(json!({"role": "assistant", "content": ""}), None, None)]
    }

    pub fn push(&mut self, ev: Option<&str>, data: &str) -> Vec<Ev> {
        let mut out = Vec::new();
        if self.done {
            return out;
        }
        let Ok(d) = serde_json::from_str::<Value>(data) else { return out };
        let t = d.get("type").filter(|v| truthy(Some(v))).and_then(Value::as_str).or(ev).unwrap_or("").to_string();
        let ds = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        match t.as_str() {
            "response.output_text.delta" => out.push(self.chunk(json!({"content": ds("delta")}), None, None)),
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                out.push(self.chunk(json!({"reasoning": ds("delta")}), None, None))
            }
            "response.output_item.added" if d.get("item").and_then(|i| i.get("type")).and_then(Value::as_str) == Some("function_call") => {
                let it = &d["item"];
                let key = it.get("id").filter(|v| truthy(Some(v))).or_else(|| it.get("call_id").filter(|v| truthy(Some(v)))).and_then(Value::as_str).map(String::from).unwrap_or_else(|| self.tool_idx.len().to_string());
                let i = match self.tool_idx.iter().find(|(k, _)| *k == key) {
                    Some((_, i)) => *i,
                    None => {
                        let n = self.tool_idx.len();
                        self.tool_idx.push((key, n));
                        n
                    }
                };
                out.push(self.chunk(
                    json!({"tool_calls": [{"index": i, "id": it.get("call_id").cloned().unwrap_or(Value::Null), "type": "function",
                        "function": {"name": it.get("name").cloned().unwrap_or(json!("")), "arguments": ""}}]}),
                    None,
                    None,
                ));
            }
            "response.function_call_arguments.delta" => {
                let id = ds("item_id");
                let i = self.tool_idx.iter().find(|(k, _)| *k == id).map(|(_, i)| *i).unwrap_or(0);
                out.push(self.chunk(json!({"tool_calls": [{"index": i, "function": {"arguments": ds("delta")}}]}), None, None));
            }
            "response.completed" | "response.incomplete" => {
                let r = d.get("response").filter(|v| truthy(Some(v))).cloned().unwrap_or_else(|| json!({}));
                let tier = r.get("service_tier").filter(|v| truthy(Some(v))).cloned();
                out.push(self.chunk(json!({}), Some(finish_r(&r)), tier.as_ref().map(|t| ("service_tier", t))));
                let mut b = self.base.clone();
                if let Some(t) = &tier {
                    b["service_tier"] = t.clone();
                }
                b["choices"] = json!([]);
                b["usage"] = usage_r2c(r.get("usage"));
                out.push((None, b.to_string()));
                self.done = true;
            }
            "response.failed" | "error" => {
                let e = d.get("response").and_then(|r| r.get("error")).filter(|v| truthy(Some(v))).or_else(|| d.get("error").filter(|v| truthy(Some(v)))).cloned().unwrap_or_else(|| d.clone());
                let m = e.get("message").cloned().unwrap_or(json!("Upstream-Fehler"));
                out.push((None, json!({"error": {"message": m, "code": 502}}).to_string()));
                self.done = true;
            }
            _ => {}
        }
        out
    }

    pub fn finish(&mut self) -> Vec<Ev> {
        if self.finished {
            return vec![];
        }
        self.finished = true;
        vec![(None, "[DONE]".to_string())]
    }
}
