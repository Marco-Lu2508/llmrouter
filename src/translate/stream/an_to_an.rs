//! Anthropic → Anthropic: Pass-Through mit Messung (Port von `an_stream_to_an`).
use serde_json::Value;

use super::{Ctx, Out, StreamConv, event_type, frame, obj, usage_of};
use crate::translate::resp::an_usage;
use crate::translate::stream::meter::has_input_counters;
use crate::translate::util::{as_int, clen, or_chain, pystr, sget, sstr, truthy};
use crate::translate::{STOP_AN2OA, lookup};
use serde_json::json;

pub struct AnToAnStream {
    model: String,
    gen_id: String,
    done: bool,
}

impl AnToAnStream {
    pub fn new(model: &str, gen_id: &str) -> Self {
        AnToAnStream { model: model.into(), gen_id: gen_id.into(), done: false }
    }
}

impl StreamConv for AnToAnStream {
    fn push(&mut self, ev: Option<&str>, data: &str, ctx: &mut Ctx<'_>) -> Out {
        if self.done {
            return Vec::new();
        }
        let Ok(mut d) = serde_json::from_str::<Value>(data) else { return Vec::new() };
        if !d.is_object() {
            return Vec::new();
        }
        let Ctx { meter, live, rec, now } = ctx;
        let now = *now;
        let t = event_type(&d, ev);
        rec.an_event(&d);
        if t == "message_stop" {
            rec.save();
        }
        let mut scratch = Value::Null;
        match t.as_str() {
            "message_start" => {
                // `msg = d.get("message") or {}` – nur ein nicht leeres Objekt wird im Event verändert
                let live_msg = d.get("message").is_some_and(|m| m.as_object().is_some_and(|o| !o.is_empty()));
                if live_msg {
                    let msg = &mut d["message"];
                    let u = usage_of(msg, &mut scratch);
                    meter.pt = an_usage(u).0;
                    meter.caches(Some(u));
                    // M5: got_usage nur mit echten Input-Zählern – leere Usage schätzt.
                    meter.got_usage = has_input_counters(u);
                    msg["id"] = json!(self.gen_id);
                    msg["model"] = json!(self.model);
                } else {
                    // M5: ohne Message/Usage bleibt got_usage offen → Schätzung (bill_tokens).
                    meter.pt = 0;
                }
            }
            "content_block_start" => {
                let cb = obj(&d, "content_block");
                let ty = sstr(sget(cb, "type"));
                // K4: server_tool_use-Blöcke als Untergrenze zählen (Abbruch vor Delta).
                if ty == "server_tool_use" {
                    meter.on_server_tool_block(&sstr(sget(cb, "name")));
                }
                let is_tool = ty == "tool_use";
                let n = if is_tool { clen(&sstr(sget(cb, "name"))) } else { 0 };
                meter.tools += i64::from(is_tool);
                meter.out(n, now);
                live(n);
            }
            "content_block_delta" => {
                let dd = obj(&d, "delta");
                let s = or_chain(&[sget(dd, "text"), sget(dd, "thinking"), sget(dd, "partial_json")]).map(pystr).unwrap_or_default();
                let n = clen(&s);
                meter.out(n, now);
                live(n);
            }
            "message_delta" => {
                let sr = sget(obj(&d, "delta"), "stop_reason").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                let u = usage_of(&mut d, &mut scratch);
                if let Some(o) = sget(u, "output_tokens").filter(|v| !v.is_null()) {
                    meter.ct = as_int(Some(o));
                }
                if truthy(sget(u, "input_tokens")) {
                    meter.pt = an_usage(u).0;
                }
                meter.caches(Some(u));
                if let Some(sr) = sr {
                    meter.finish = Some(lookup(STOP_AN2OA, &sr).unwrap_or("stop").to_string());
                }
            }
            "error" => meter.finish = Some("error".into()),
            _ => {}
        }
        if t == "message_stop" || t == "error" {
            self.done = true;
        }
        vec![frame(&d, Some(&t))]
    }

    fn finish(&mut self, _ctx: &mut Ctx<'_>) -> Out {
        self.done = true;
        Vec::new()
    }

    fn done(&self) -> bool {
        self.done
    }
}
