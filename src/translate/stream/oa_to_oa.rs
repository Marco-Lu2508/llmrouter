//! OpenAI-SSE → OpenAI-SSE: Pass-Through mit Messung, eigene ID/Modellname (Port von `oa_stream_to_oa`).
use serde_json::{Value, json};

use super::{Ctx, Out, StreamConv, frame, obj};
use crate::translate::resp::{oa_usage, one_reasoning_field};
use crate::translate::util::{clen, or_chain, pystr, sget, sstr, truthy};

pub struct OaOpts<'a> {
    pub include_usage: bool,
    pub exclude: bool,
    pub provider: Option<&'a str>,
}

pub struct OaToOaStream {
    model: String,
    gen_id: String,
    include_usage: bool,
    exclude: bool,
    provider: Option<String>,
    done: bool,
    tail_done: bool,
}

impl OaToOaStream {
    pub fn new(model: &str, gen_id: &str, opts: OaOpts<'_>) -> Self {
        OaToOaStream {
            model: model.into(),
            gen_id: gen_id.into(),
            include_usage: opts.include_usage,
            exclude: opts.exclude,
            provider: opts.provider.filter(|p| !p.is_empty()).map(str::to_string),
            done: false,
            tail_done: false,
        }
    }

    fn tail(&mut self, ctx: &mut Ctx<'_>, out: &mut Out) {
        if self.tail_done {
            return;
        }
        self.tail_done = true;
        self.done = true;
        if ctx.meter.finish.as_deref() != Some("error") {
            ctx.rec.save();
        }
        out.push(b"data: [DONE]\n\n".to_vec());
    }
}

impl StreamConv for OaToOaStream {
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
            ctx.meter.finish = Some("error".into());
            out.push(frame(&d, None));
            return out;
        }
        if truthy(sget(&d, "service_tier")) {
            ctx.meter.tier = Some(pystr(sget(&d, "service_tier").unwrap_or(&Value::Null)));
        }
        // `u = d.get("usage")`: wird von `caches` an Ort und Stelle bereinigt (cost & Co. verschwinden aus der Ausgabe)
        let has_usage = truthy(sget(&d, "usage"));
        if has_usage {
            let (pt, ct) = oa_usage(&d["usage"]);
            ctx.meter.pt = pt;
            ctx.meter.ct = ct;
            ctx.meter.caches(d.get_mut("usage"));
            ctx.meter.got_usage = true;
        }
        let mut n: i64 = 0;
        if let Some(chs) = sget(&d, "choices").and_then(Value::as_array) {
            for ch in chs {
                let dl = obj(ch, "delta");
                ctx.rec.oa_part(dl);
                n += clen(&sstr(sget(dl, "content")));
                n += clen(&sstr(or_chain(&[sget(dl, "reasoning"), sget(dl, "reasoning_content")])));
                if let Some(tcs) = sget(dl, "tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        let f = obj(tc, "function");
                        n += clen(&sstr(sget(f, "arguments"))) + clen(&sstr(sget(f, "name")));
                        if truthy(sget(tc, "id")) {
                            ctx.meter.tools += 1;
                        }
                    }
                }
                if truthy(sget(ch, "finish_reason")) {
                    ctx.meter.finish = Some(pystr(sget(ch, "finish_reason").unwrap_or(&Value::Null)));
                }
            }
        }
        ctx.meter.out(n, now);
        (ctx.live)(n);
        d["id"] = json!(self.gen_id);
        d["model"] = json!(self.model);
        if let Some(p) = &self.provider {
            d["provider"] = json!(p);
        }
        if let Some(Value::Array(chs)) = d.get_mut("choices") {
            for ch in chs.iter_mut() {
                if let Some(dl) = ch.get_mut("delta").filter(|v| v.is_object()) {
                    if self.exclude {
                        if let Some(o) = dl.as_object_mut() {
                            o.shift_remove("reasoning");
                            o.shift_remove("reasoning_content");
                            o.shift_remove("reasoning_details");
                        }
                    } else {
                        one_reasoning_field(dl);
                    }
                }
            }
        }
        if !truthy(sget(&d, "choices")) && has_usage && !self.include_usage {
            return out;
        }
        if has_usage && !self.include_usage
            && let Some(o) = d.as_object_mut()
        {
            o.shift_remove("usage");
        }
        out.push(frame(&d, None));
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
