//! Anthropic-SSE → OpenAI-Chunks (Port von `an_stream_to_oa`). Denkblöcke gehen am Blockende komplett (mit Signatur)
//! als `reasoning_details` raus.
use std::collections::HashMap;

use serde_json::{Value, json};

use super::{Ctx, Out, StreamConv, event_type, frame, obj};
use crate::thoughts::an_to_details;
use crate::translate::resp::{an_usage, oa_usage_out};
use crate::translate::stream::meter::has_input_counters;
use crate::translate::util::{as_int, clen, now_secs, or_chain, pystr, sget, sstr, truthy};
use crate::translate::{STOP_AN2OA, lookup};

pub struct AnToOaStream {
    model: String,
    gen_id: String,
    include_usage: bool,
    provider: Option<String>,
    th_pos: HashMap<i64, i64>,
    created: i64,
    tool_idx: HashMap<i64, i64>,
    sent_role: bool,
    done: bool,
    tail_done: bool,
}

impl AnToOaStream {
    pub fn new(model: &str, gen_id: &str, include_usage: bool, provider: Option<&str>) -> Self {
        AnToOaStream {
            model: model.into(),
            gen_id: gen_id.into(),
            include_usage,
            provider: provider.filter(|p| !p.is_empty()).map(str::to_string),
            th_pos: HashMap::new(),
            created: now_secs(),
            tool_idx: HashMap::new(),
            sent_role: false,
            done: false,
            tail_done: false,
        }
    }

    fn base(&self) -> Value {
        let mut b = json!({"id": self.gen_id, "object": "chat.completion.chunk", "created": self.created, "model": self.model});
        if let Some(p) = &self.provider {
            b["provider"] = json!(p);
        }
        b
    }

    fn chunk(&self, delta: Value, finish: Option<&str>) -> Vec<u8> {
        let mut c = self.base();
        c["choices"] = json!([{"index": 0, "delta": delta, "finish_reason": finish}]);
        frame(&c, None)
    }

    /// Alles nach der Schleife des Python-Generators: Denkspur sichern, finaler Chunk, optional Usage, `[DONE]`.
    fn tail(&mut self, ctx: &mut Ctx<'_>, out: &mut Out) {
        if self.tail_done {
            return;
        }
        self.tail_done = true;
        self.done = true;
        if ctx.meter.finish.as_deref() != Some("error") {
            ctx.rec.save();
        }
        let finish = ctx.meter.finish.clone().filter(|f| !f.is_empty()).unwrap_or_else(|| "stop".into());
        out.push(self.chunk(json!({}), Some(&finish)));
        if self.include_usage {
            let m = &ctx.meter;
            let mut c = self.base();
            c["choices"] = json!([]);
            c["usage"] = oa_usage_out(m.pt, m.ct, m.cached, m.cache_write + m.cache_write_1h);
            out.push(frame(&c, None));
        }
        out.push(b"data: [DONE]\n\n".to_vec());
    }
}

impl StreamConv for AnToOaStream {
    fn push(&mut self, ev: Option<&str>, data: &str, ctx: &mut Ctx<'_>) -> Out {
        let mut out: Out = Vec::new();
        if self.done {
            return out;
        }
        let Ok(d) = serde_json::from_str::<Value>(data) else { return out };
        if !d.is_object() {
            return out;
        }
        let t = event_type(&d, ev);
        let idx = as_int(sget(&d, "index"));
        ctx.rec.an_event(&d);
        let now = ctx.now;
        if t == "content_block_start" && matches!(sstr(sget(obj(&d, "content_block"), "type")).as_str(), "thinking" | "redacted_thinking") {
            let n = self.th_pos.len() as i64;
            self.th_pos.insert(idx, n);
        }
        if t == "content_block_stop"
            && let Some(pos) = self.th_pos.get(&idx).copied()
            && let Some(block) = ctx.rec.an.get(&idx)
            && let Some(mut first) = an_to_details(std::slice::from_ref(block)).into_iter().next()
        {
            first["index"] = json!(pos);
            out.push(self.chunk(json!({"reasoning_details": [first]}), None));
        }
        match t.as_str() {
            "message_start" => {
                let mut u = sget(obj(&d, "message"), "usage").filter(|v| truthy(Some(v))).cloned().unwrap_or_else(|| json!({}));
                ctx.meter.pt = an_usage(&u).0;
                // M5: got_usage nur mit echten Input-Zählern (sonst Prompt-Schätzung).
                ctx.meter.got_usage = has_input_counters(&u);
                ctx.meter.caches(Some(&mut u));
                if !self.sent_role {
                    self.sent_role = true;
                    out.push(self.chunk(json!({"role": "assistant", "content": ""}), None));
                }
            }
            "content_block_start" => {
                let cb = obj(&d, "content_block");
                // K4: server_tool_use-Blöcke als Untergrenze zählen (Abbruch vor Delta).
                if sstr(sget(cb, "type")) == "server_tool_use" {
                    ctx.meter.on_server_tool_block(&sstr(sget(cb, "name")));
                }
                if sstr(sget(cb, "type")) == "tool_use" {
                    ctx.meter.tools += 1;
                    let i = self.tool_idx.len() as i64;
                    self.tool_idx.insert(idx, i);
                    let name = sstr(sget(cb, "name"));
                    let n = clen(&name);
                    ctx.meter.out(n, now);
                    (ctx.live)(n);
                    let id = sget(cb, "id").cloned().unwrap_or(Value::Null);
                    out.push(self.chunk(
                        json!({"tool_calls": [{"index": i, "id": id, "type": "function", "function": {"name": sget(cb, "name").cloned().unwrap_or(Value::Null), "arguments": ""}}]}),
                        None,
                    ));
                }
            }
            "content_block_delta" => {
                let dd = obj(&d, "delta");
                let (key, shape) = match sstr(sget(dd, "type")).as_str() {
                    "text_delta" => ("text", 0),
                    "thinking_delta" => ("thinking", 1),
                    "input_json_delta" => ("partial_json", 2),
                    _ => ("", 3),
                };
                if shape != 3 {
                    let s = sstr(sget(dd, key));
                    let n = clen(&s);
                    ctx.meter.out(n, now);
                    (ctx.live)(n);
                    let delta = match shape {
                        0 => json!({"content": s}),
                        1 => json!({"reasoning": s}),
                        _ => json!({"tool_calls": [{"index": self.tool_idx.get(&idx).copied().unwrap_or(0), "function": {"arguments": s}}]}),
                    };
                    out.push(self.chunk(delta, None));
                }
            }
            "message_delta" => {
                let mut u = sget(&d, "usage").filter(|v| truthy(Some(v))).cloned().unwrap_or_else(|| json!({}));
                if let Some(o) = sget(&u, "output_tokens").filter(|v| !v.is_null()) {
                    ctx.meter.ct = as_int(Some(o));
                }
                if truthy(sget(&u, "input_tokens")) {
                    ctx.meter.pt = an_usage(&u).0;
                }
                ctx.meter.caches(Some(&mut u));
                if let Some(sr) = sget(obj(&d, "delta"), "stop_reason").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    ctx.meter.finish = Some(lookup(STOP_AN2OA, sr).unwrap_or("stop").to_string());
                }
            }
            "message_stop" => self.tail(ctx, &mut out),
            "error" => {
                let e = obj(&d, "error");
                ctx.meter.finish = Some("error".into());
                let msg = or_chain(&[sget(e, "message")]).map(pystr).unwrap_or_else(|| "Upstream-Fehler".into());
                let typ = or_chain(&[sget(e, "type")]).map(pystr).unwrap_or_else(|| "upstream_error".into());
                out.push(frame(&json!({"error": {"message": msg, "type": typ, "code": 502}}), None));
                self.tail(ctx, &mut out);
            }
            _ => {}
        }
        out
    }

    fn finish(&mut self, ctx: &mut Ctx<'_>) -> Out {
        let mut out = Vec::new();
        self.tail(ctx, &mut out);
        out
    }

    fn done(&self) -> bool {
        self.done
    }
}
