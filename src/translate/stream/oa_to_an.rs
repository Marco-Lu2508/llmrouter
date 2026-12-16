//! OpenAI-SSE → Anthropic-Events (Port von `oa_stream_to_an`). Signierte Claude-Denkspur (OpenRouter
//! `reasoning_details`) → thinking-Blöcke.
use std::collections::HashMap;

use serde_json::{Value, json};

use super::{Ctx, Out, StreamConv, frame, obj};
use crate::translate::resp::{an_usage_out, oa_usage};
use crate::translate::util::{as_int, clen, new_tool_id, or_chain, pystr, sget, sstr, truthy};
use crate::translate::{STOP_OA2AN, lookup};

pub struct OaToAnStream {
    model: String,
    gen_id: String,
    idx: i64,
    cur: Option<String>,
    th_idx: Option<i64>,
    tool_map: HashMap<i64, i64>,
    done: bool,
    tail_done: bool,
}

impl OaToAnStream {
    pub fn new(model: &str, gen_id: &str) -> Self {
        OaToAnStream {
            model: model.into(),
            gen_id: gen_id.into(),
            idx: -1,
            cur: None,
            th_idx: None,
            tool_map: HashMap::new(),
            done: false,
            tail_done: false,
        }
    }

    /// Blockwechsel (`start` im Python-Original): vorherigen Block schließen, neuen starten – ein einziger Chunk.
    fn start_block(&mut self, kind: &str, block: Value) -> Vec<u8> {
        let mut out = Vec::new();
        if self.cur.is_some() {
            out.extend(crate::translate::sse(&json!({"type": "content_block_stop", "index": self.idx}), Some("content_block_stop")));
        }
        self.idx += 1;
        self.cur = Some(kind.to_string());
        out.extend(crate::translate::sse(
            &json!({"type": "content_block_start", "index": self.idx, "content_block": block}),
            Some("content_block_start"),
        ));
        out
    }

    fn delta(&self, delta: Value) -> Vec<u8> {
        frame(&json!({"type": "content_block_delta", "index": self.idx, "delta": delta}), Some("content_block_delta"))
    }

    /// Nach der Schleife: Block schließen, Denkspur sichern, `message_delta`, `message_stop`.
    fn tail(&mut self, ctx: &mut Ctx<'_>, out: &mut Out) {
        if self.tail_done {
            return;
        }
        self.tail_done = true;
        self.done = true;
        if self.cur.is_some() {
            out.push(frame(&json!({"type": "content_block_stop", "index": self.idx}), Some("content_block_stop")));
        }
        ctx.rec.save();
        let m = &ctx.meter;
        let ct = if m.got_usage { m.ct } else { (m.chars / 4).max(1) };
        let stop = lookup(STOP_OA2AN, m.finish.as_deref().unwrap_or("")).unwrap_or("end_turn");
        out.push(frame(
            &json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": Value::Null},
                    "usage": an_usage_out(m.pt, ct, m.cached, m.cache_write + m.cache_write_1h)}),
            Some("message_delta"),
        ));
        out.push(frame(&json!({"type": "message_stop"}), Some("message_stop")));
    }

    fn reasoning_details(&mut self, dets: &[Value], out: &mut Out) {
        for (pos, det) in dets.iter().enumerate() {
            if !det.is_object() || !sstr(sget(det, "format")).starts_with("anthropic") {
                continue;
            }
            let di = if sget(det, "index").is_some() { as_int(sget(det, "index")) } else { pos as i64 };
            let dtype = sstr(sget(det, "type"));
            if dtype == "reasoning.encrypted" && truthy(sget(det, "data")) {
                let b = self.start_block(&format!("red{di}"), json!({"type": "redacted_thinking", "data": sget(det, "data").cloned().unwrap_or(Value::Null)}));
                out.push(b);
                self.th_idx = None;
            } else if dtype == "reasoning.text" {
                if self.cur.as_deref() != Some("thinking") || self.th_idx != Some(di) {
                    let b = self.start_block("thinking", json!({"type": "thinking", "thinking": "", "signature": ""}));
                    out.push(b);
                    self.th_idx = Some(di);
                }
                if truthy(sget(det, "text")) {
                    out.push(self.delta(json!({"type": "thinking_delta", "thinking": sget(det, "text").cloned().unwrap_or(Value::Null)})));
                }
                if truthy(sget(det, "signature")) {
                    out.push(self.delta(json!({"type": "signature_delta", "signature": sget(det, "signature").cloned().unwrap_or(Value::Null)})));
                }
            }
        }
    }
}

impl StreamConv for OaToAnStream {
    /// Erstes Frame (`message_start`) – kommt vor dem ersten Upstream-Event.
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Out {
        vec![frame(
            &json!({"type": "message_start", "message": {"id": self.gen_id, "type": "message", "role": "assistant", "model": self.model,
                                                        "content": [], "stop_reason": Value::Null, "stop_sequence": Value::Null,
                                                        "usage": {"input_tokens": 0, "output_tokens": 0}}}),
            Some("message_start"),
        )]
    }

    fn push(&mut self, _ev: Option<&str>, data: &str, ctx: &mut Ctx<'_>) -> Out {
        let mut out: Out = Vec::new();
        if self.done {
            return out;
        }
        if data.trim() == "[DONE]" {
            self.tail(ctx, &mut out);
            return out;
        }
        let Ok(mut d) = serde_json::from_str::<Value>(data) else { return out };
        if !d.is_object() {
            return out;
        }
        let now = ctx.now;
        if sget(&d, "error").is_some() && !truthy(sget(&d, "choices")) {
            let msg = match sget(&d, "error") {
                Some(e) if e.is_object() => or_chain(&[sget(e, "message")]).map(pystr),
                Some(other) => Some(pystr(other)),
                None => None,
            }
            .unwrap_or_else(|| "Upstream-Fehler".into());
            ctx.meter.finish = Some("error".into());
            out.push(frame(&json!({"type": "error", "error": {"type": "api_error", "message": msg}}), Some("error")));
            // Python: `return` – weder content_block_stop noch message_delta/message_stop
            self.done = true;
            self.tail_done = true;
            return out;
        }
        if truthy(sget(&d, "service_tier")) {
            ctx.meter.tier = Some(pystr(sget(&d, "service_tier").unwrap_or(&Value::Null)));
        }
        if truthy(sget(&d, "usage")) {
            let (pt, ct) = oa_usage(&d["usage"]);
            ctx.meter.pt = pt;
            ctx.meter.ct = ct;
            ctx.meter.caches(d.get_mut("usage"));
            ctx.meter.got_usage = true;
        }
        let Some(choices) = sget(&d, "choices").and_then(Value::as_array) else { return out };
        for ch in choices {
            let dl = obj(ch, "delta");
            ctx.rec.oa_part(dl);
            if let Some(dets) = sget(dl, "reasoning_details").and_then(Value::as_array) {
                self.reasoning_details(dets, &mut out);
            }
            let txt = sstr(sget(dl, "content"));
            if !txt.is_empty() {
                if self.cur.as_deref() != Some("text") {
                    let b = self.start_block("text", json!({"type": "text", "text": ""}));
                    out.push(b);
                }
                let n = clen(&txt);
                ctx.meter.out(n, now);
                (ctx.live)(n);
                out.push(self.delta(json!({"type": "text_delta", "text": txt})));
            }
            let rs = sstr(or_chain(&[sget(dl, "reasoning"), sget(dl, "reasoning_content")]));
            if !rs.is_empty() {
                // zählt für tok/s, wird aber nicht als thinking-Block (ohne Signatur) ausgegeben
                let n = clen(&rs);
                ctx.meter.out(n, now);
                (ctx.live)(n);
            }
            if let Some(tcs) = sget(dl, "tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let i = as_int(sget(tc, "index"));
                    let f = obj(tc, "function");
                    if !self.tool_map.contains_key(&i) {
                        let n = self.tool_map.len() as i64;
                        self.tool_map.insert(i, n);
                        ctx.meter.tools += 1;
                        let id = if truthy(sget(tc, "id")) { sget(tc, "id").cloned().unwrap_or(Value::Null) } else { json!(new_tool_id()) };
                        let b = self.start_block(
                            &format!("tool{i}"),
                            json!({"type": "tool_use", "id": id, "name": sget(f, "name").cloned().unwrap_or_else(|| json!("")), "input": {}}),
                        );
                        out.push(b);
                    }
                    let args = sstr(sget(f, "arguments"));
                    if !args.is_empty() {
                        let n = clen(&args);
                        ctx.meter.out(n, now);
                        (ctx.live)(n);
                        out.push(self.delta(json!({"type": "input_json_delta", "partial_json": args})));
                    }
                }
            }
            if truthy(sget(ch, "finish_reason")) {
                ctx.meter.finish = Some(pystr(sget(ch, "finish_reason").unwrap_or(&Value::Null)));
            }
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
