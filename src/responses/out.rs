//! Port von app/responses.py (Teil „Chat → Responses“): Antwort-Umsetzung und Stream-Umsetzer (Chat-SSE → Responses-SSE).
use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{Map, Value, json};

use super::convert::usage_c2r;
use super::new_id;
use super::request::NsMap;
use crate::proxy::util::truthy;
use crate::translate::stream::SseParser;
use crate::translate::util::now_secs;

/// `_resp_obj`
pub fn resp_obj(rid: &str, model: &str, status: &str, output: Vec<Value>, usage: Option<Value>, finish: Option<&str>, tier: Option<&Value>) -> Value {
    let mut o = json!({"id": rid, "object": "response", "created_at": now_secs(), "status": status, "model": model, "output": output,
        "usage": usage, "error": null,
        "incomplete_details": if finish == Some("length") { json!({"reason": "max_output_tokens"}) } else { Value::Null },
        "parallel_tool_calls": true, "store": false});
    if let Some(t) = tier.filter(|t| truthy(Some(t))) {
        o["service_tier"] = t.clone();
    }
    o
}

/// `_fc_name`: flachgeklopften Funktionsnamen zurück auf name + namespace.
fn fc_name(name: &Value, nsmap: Option<&NsMap>) -> Vec<(&'static str, Value)> {
    if let Some(n) = name.as_str()
        && let Some((ns, f)) = nsmap.and_then(|m| m.get(n))
    {
        return vec![("name", json!(f)), ("namespace", json!(ns))];
    }
    vec![("name", name.clone())]
}

pub fn chat_to_responses_response(c: &Value, model: &str, nsmap: Option<&NsMap>) -> Value {
    let empty = json!({});
    let ch = c.get("choices").and_then(Value::as_array).and_then(|a| a.first()).filter(|x| truthy(Some(x))).unwrap_or(&empty);
    let m = ch.get("message").filter(|x| truthy(Some(x))).unwrap_or(&empty);
    let mut out = Vec::new();
    if truthy(m.get("reasoning")) {
        out.push(json!({"id": new_id("rs"), "type": "reasoning", "summary": [{"type": "summary_text", "text": m["reasoning"]}]}));
    }
    if truthy(m.get("content")) {
        out.push(json!({"id": new_id("msg"), "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": m["content"], "annotations": []}]}));
    }
    for tc in m.get("tool_calls").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        let f = tc.get("function").filter(|x| truthy(Some(x))).unwrap_or(&empty);
        let mut it = Map::new();
        it.insert("id".into(), json!(new_id("fc")));
        it.insert("type".into(), json!("function_call"));
        it.insert("status".into(), json!("completed"));
        it.insert("call_id".into(), tc.get("id").cloned().unwrap_or(Value::Null));
        for (k, v) in fc_name(f.get("name").unwrap_or(&Value::Null), nsmap) {
            it.insert(k.into(), v);
        }
        it.insert("arguments".into(), if truthy(f.get("arguments")) { f["arguments"].clone() } else { json!("{}") });
        out.push(Value::Object(it));
    }
    let fin = ch.get("finish_reason").and_then(Value::as_str);
    let rid = if truthy(c.get("id")) { c["id"].as_str().map(String::from).unwrap_or_else(|| crate::proxy::util::pystr(&c["id"])) } else { new_id("resp") };
    resp_obj(&rid, model, if fin == Some("length") { "incomplete" } else { "completed" }, out, usage_c2r(c.get("usage")), fin, c.get("service_tier"))
}

#[derive(PartialEq)]
enum Kind {
    Reasoning,
    Message,
    Tool,
}

struct Item {
    kind: Kind,
    id: String,
    idx: usize,
    call_id: Value,
    name: Value,
    namespace: Option<Value>,
    arguments: String,
}

/// Zustand des Umsetzers Chat-SSE → Responses-SSE (Events als fertige SSE-Frames).
pub struct ChatToResp {
    rid: String,
    model: String,
    nsmap: Option<NsMap>,
    seq: i64,
    out: Vec<Item>,
    msg: Option<usize>,
    rs: Option<usize>,
    tools: Vec<(i64, usize)>,
    usage: Option<Value>,
    finish: Option<String>,
    tier: Option<Value>,
    text: String,
    reas: String,
    failed: Option<Value>,
    pub done: bool,
}

impl ChatToResp {
    pub fn new(model: &str, nsmap: Option<NsMap>) -> Self {
        ChatToResp {
            rid: new_id("resp"),
            model: model.into(),
            nsmap,
            seq: 0,
            out: Vec::new(),
            msg: None,
            rs: None,
            tools: Vec::new(),
            usage: None,
            finish: None,
            tier: None,
            text: String::new(),
            reas: String::new(),
            failed: None,
            done: false,
        }
    }

    fn ev(&mut self, t: &str, kw: Vec<(&str, Value)>) -> Vec<u8> {
        self.seq += 1;
        let mut m = Map::new();
        m.insert("type".into(), json!(t));
        m.insert("sequence_number".into(), json!(self.seq));
        for (k, v) in kw {
            m.insert(k.into(), v);
        }
        crate::translate::sse(&Value::Object(m), Some(t))
    }

    /// Eingangs-Events `response.created` + `response.in_progress`.
    pub fn start(&mut self) -> Vec<Vec<u8>> {
        let r = resp_obj(&self.rid, &self.model, "in_progress", vec![], None, None, None);
        vec![self.ev("response.created", vec![("response", r.clone())]), self.ev("response.in_progress", vec![("response", r)])]
    }

    fn new_item(&mut self, kind: Kind, prefix: &str) -> usize {
        let idx = self.out.len();
        self.out.push(Item { kind, id: new_id(prefix), idx, call_id: Value::Null, name: Value::Null, namespace: None, arguments: String::new() });
        idx
    }

    /// Ein Chat-SSE-Datenevent verarbeiten.
    pub fn push(&mut self, data: &str) -> Vec<Vec<u8>> {
        let mut o = Vec::new();
        if self.done {
            return o;
        }
        if data.trim() == "[DONE]" {
            self.done = true;
            return o;
        }
        let Ok(d) = serde_json::from_str::<Value>(data) else { return o };
        if !d.is_object() {
            return o;
        }
        if d.get("error").is_some() && !truthy(d.get("choices")) {
            let msg = d.get("error").filter(|e| e.is_object()).and_then(|e| e.get("message")).cloned().unwrap_or_else(|| json!("Upstream-Fehler"));
            self.failed = Some(msg);
            self.done = true;
            return o;
        }
        if truthy(d.get("service_tier")) {
            self.tier = d.get("service_tier").cloned();
        }
        if truthy(d.get("usage")) {
            self.usage = d.get("usage").cloned();
        }
        for chx in d.get("choices").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
            let dl = chx.get("delta").filter(|x| x.is_object()).cloned().unwrap_or_else(|| json!({}));
            let rs = if truthy(dl.get("reasoning")) { dl.get("reasoning") } else { dl.get("reasoning_content") };
            if let Some(rs) = rs.and_then(Value::as_str).filter(|s| !s.is_empty()) {
                self.reasoning_delta(rs, &mut o);
            }
            if let Some(c) = dl.get("content").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                self.text_delta(c, &mut o);
            }
            for tc in dl.get("tool_calls").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                self.tool_delta(tc, &mut o);
            }
            if let Some(f) = chx.get("finish_reason").filter(|v| truthy(Some(v))) {
                self.finish = Some(f.as_str().map(String::from).unwrap_or_else(|| crate::proxy::util::pystr(f)));
            }
        }
        o
    }

    fn reasoning_delta(&mut self, rs: &str, o: &mut Vec<Vec<u8>>) {
        let i = match self.rs {
            Some(i) => i,
            None => {
                let i = self.new_item(Kind::Reasoning, "rs");
                self.rs = Some(i);
                let (id, idx) = (self.out[i].id.clone(), self.out[i].idx);
                o.push(self.ev("response.output_item.added", vec![("output_index", json!(idx)), ("item", json!({"id": id, "type": "reasoning", "summary": []}))]));
                o.push(self.ev("response.reasoning_summary_part.added", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("summary_index", json!(0)), ("part", json!({"type": "summary_text", "text": ""}))]));
                i
            }
        };
        self.reas.push_str(rs);
        let (id, idx) = (self.out[i].id.clone(), self.out[i].idx);
        o.push(self.ev("response.reasoning_summary_text.delta", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("summary_index", json!(0)), ("delta", json!(rs))]));
    }

    fn text_delta(&mut self, c: &str, o: &mut Vec<Vec<u8>>) {
        let i = match self.msg {
            Some(i) => i,
            None => {
                let i = self.new_item(Kind::Message, "msg");
                self.msg = Some(i);
                let (id, idx) = (self.out[i].id.clone(), self.out[i].idx);
                o.push(self.ev("response.output_item.added", vec![("output_index", json!(idx)),
                    ("item", json!({"id": id, "type": "message", "status": "in_progress", "role": "assistant", "content": []}))]));
                o.push(self.ev("response.content_part.added", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("content_index", json!(0)),
                    ("part", json!({"type": "output_text", "text": "", "annotations": []}))]));
                i
            }
        };
        self.text.push_str(c);
        let (id, idx) = (self.out[i].id.clone(), self.out[i].idx);
        o.push(self.ev("response.output_text.delta", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("content_index", json!(0)), ("delta", json!(c))]));
    }

    fn tool_delta(&mut self, tc: &Value, o: &mut Vec<Vec<u8>>) {
        let ti = tc.get("index").and_then(Value::as_i64).unwrap_or(0);
        let f = tc.get("function").filter(|x| x.is_object()).cloned().unwrap_or_else(|| json!({}));
        let pos = match self.tools.iter().find(|(k, _)| *k == ti) {
            Some((_, p)) => *p,
            None => {
                let p = self.new_item(Kind::Tool, "fc");
                self.tools.push((ti, p));
                let nm = if truthy(f.get("name")) { f["name"].clone() } else { json!("") };
                let fcn = fc_name(&nm, self.nsmap.as_ref());
                let call_id = if truthy(tc.get("id")) { tc["id"].clone() } else { json!(new_id("call")) };
                let it = &mut self.out[p];
                it.call_id = call_id;
                it.name = fcn[0].1.clone();
                it.namespace = fcn.get(1).map(|x| x.1.clone());
                let mut item = Map::new();
                item.insert("id".into(), json!(it.id));
                item.insert("type".into(), json!("function_call"));
                item.insert("status".into(), json!("in_progress"));
                item.insert("call_id".into(), it.call_id.clone());
                item.insert("name".into(), it.name.clone());
                if let Some(ns) = &it.namespace {
                    item.insert("namespace".into(), ns.clone());
                }
                item.insert("arguments".into(), json!(""));
                let idx = it.idx;
                o.push(self.ev("response.output_item.added", vec![("output_index", json!(idx)), ("item", Value::Object(item))]));
                p
            }
        };
        if let Some(a) = f.get("arguments").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            self.out[pos].arguments.push_str(a);
            let (id, idx) = (self.out[pos].id.clone(), self.out[pos].idx);
            o.push(self.ev("response.function_call_arguments.delta", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("delta", json!(a))]));
        }
    }

    /// Abschluss: Upstream-Ende bzw. [DONE] → `.done`-Events + `response.completed|incomplete` (oder `response.failed`).
    pub fn finish(&mut self) -> Vec<Vec<u8>> {
        let mut o = Vec::new();
        if let Some(msg) = self.failed.take() {
            let mut r = resp_obj(&self.rid, &self.model, "failed", vec![], None, None, None);
            r["error"] = json!({"code": "server_error", "message": msg});
            o.push(self.ev("error", vec![("code", json!("server_error")), ("message", msg)]));
            o.push(self.ev("response.failed", vec![("response", r)]));
            return o;
        }
        let mut final_items = Vec::new();
        for n in 0..self.out.len() {
            let (id, idx) = (self.out[n].id.clone(), self.out[n].idx);
            let item = match self.out[n].kind {
                Kind::Reasoning => {
                    let t = self.reas.clone();
                    o.push(self.ev("response.reasoning_summary_text.done", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("summary_index", json!(0)), ("text", json!(t))]));
                    o.push(self.ev("response.reasoning_summary_part.done", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("summary_index", json!(0)),
                        ("part", json!({"type": "summary_text", "text": t}))]));
                    json!({"id": id, "type": "reasoning", "summary": [{"type": "summary_text", "text": t}]})
                }
                Kind::Message => {
                    let t = self.text.clone();
                    let part = json!({"type": "output_text", "text": t, "annotations": []});
                    o.push(self.ev("response.output_text.done", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("content_index", json!(0)), ("text", json!(t))]));
                    o.push(self.ev("response.content_part.done", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("content_index", json!(0)), ("part", part.clone())]));
                    json!({"id": id, "type": "message", "status": "completed", "role": "assistant", "content": [part]})
                }
                Kind::Tool => {
                    let it = &self.out[n];
                    let args = if it.arguments.is_empty() { "{}".to_string() } else { it.arguments.clone() };
                    let mut m = Map::new();
                    m.insert("id".into(), json!(id));
                    m.insert("type".into(), json!("function_call"));
                    m.insert("status".into(), json!("completed"));
                    m.insert("call_id".into(), it.call_id.clone());
                    m.insert("name".into(), it.name.clone());
                    if let Some(ns) = it.namespace.as_ref().filter(|n| truthy(Some(n))) {
                        m.insert("namespace".into(), ns.clone());
                    }
                    m.insert("arguments".into(), json!(args));
                    o.push(self.ev("response.function_call_arguments.done", vec![("item_id", json!(id)), ("output_index", json!(idx)), ("arguments", json!(args))]));
                    Value::Object(m)
                }
            };
            final_items.push(item.clone());
            o.push(self.ev("response.output_item.done", vec![("output_index", json!(idx)), ("item", item)]));
        }
        let status = if self.finish.as_deref() == Some("length") { "incomplete" } else { "completed" };
        let r = resp_obj(&self.rid, &self.model, status, final_items, usage_c2r(self.usage.as_ref()), self.finish.as_deref(), self.tier.as_ref());
        o.push(self.ev(&format!("response.{status}"), vec![("response", r)]));
        o
    }
}

/// Chat-SSE-Bytes (aus der eigenen Pipeline) → Responses-SSE-Bytes, ohne Pufferung (Frame für Frame).
pub fn chat_stream_to_responses<S, E>(mut src: S, model: String, nsmap: Option<NsMap>) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        let mut c = ChatToResp::new(&model, nsmap);
        let mut p = SseParser::new();
        for f in c.start() { yield Ok(Bytes::from(f)); }
        'outer: while let Some(chunk) = src.next().await {
            let Ok(b) = chunk else { return };
            let evs = match p.push(&b) {
                Ok(evs) => evs,
                Err(why) => {
                    // Über großes Event: als Fehler-Event schließen statt weiter zu puffern.
                    for f in c.push(&json!({"error": {"message": why}}).to_string()) { yield Ok(Bytes::from(f)); }
                    break 'outer;
                }
            };
            for (_ev, data) in evs {
                for f in c.push(&data) { yield Ok(Bytes::from(f)); }
                if c.done { break 'outer; }
            }
        }
        if !c.done && let Some((_ev, data)) = p.finish() {
            for f in c.push(&data) { yield Ok(Bytes::from(f)); }
        }
        for f in c.finish() { yield Ok(Bytes::from(f)); }
    }
}
