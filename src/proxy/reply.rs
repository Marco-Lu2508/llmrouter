//! Nicht-Stream-Antwort: Upstream-JSON → Client-Format, Kosten, usage-Zeile.
use serde_json::{Value, json};

use super::billing::{cost_cols, cost_details, count_tools, estimate};
use super::tools::excl;
use super::util::{err, plabel, redact, truthy, Reply, Rsp};
use crate::core::stats::{IMG_TOK_MAX, tok_estimate};
use crate::core::{self, Route};
use crate::db::Row;
use crate::thoughts::Recorder;
use crate::translate as tr;
use crate::{kiro, reasoning, tiers};

pub struct JsonIn<'a> {
    pub in_fmt: &'a str,
    pub endpoint: &'a str,
    pub route: &'a Route,
    pub body: &'a Value,
    pub slug: &'a str,
    pub gen_id: &'a str,
    pub user_id: i64,
    pub raw: &'a [u8],
    pub gemini_tier: Option<String>,
    pub tier: Option<&'a str>,
    pub via_resp: bool,
    pub t0: f64,
    pub lat: f64,
}

fn row(kv: &[(&str, Value)]) -> Row {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn first_choice(data: &Value) -> Value {
    data.get("choices").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or_else(|| json!({}))
}

/// Verarbeitet eine erfolgreiche Nicht-Stream-Antwort; `log` ist die Basis der usage-Zeile.
pub fn finish_json(i: JsonIn, mut log: Row) -> Rsp {
    let JsonIn { in_fmt, endpoint, route, body, slug, gen_id, user_id, raw, gemini_tier, tier, via_resp, t0, lat } = i;
    let parsed: Result<Value, String> = if route.ptype == "kiro" {
        let est = estimate(body.get("messages"));
        kiro::collect(raw, slug, route.context_length, route.powner.is_none(), est).map_err(|e| e.to_string())
    } else {
        match serde_json::from_slice::<Value>(raw) {
            Ok(v) if v.is_object() => Ok(v),
            _ => Err("Upstream lieferte kein JSON".to_string()),
        }
    };
    let mut data = match parsed {
        Ok(d) if via_resp => crate::responses::responses_to_chat(&d, &route.upstream_model),
        Ok(d) => d,
        Err(why) => {
            core::live::live_end(gen_id, row(&[("status", json!(502))]));
            let mut kw = log;
            kw.insert("status".into(), json!(502));
            kw.insert("latency_ms".into(), json!((lat * 1000.0) as i64));
            kw.insert("error".into(), json!(why.chars().take(800).collect::<String>()));
            core::record_usage(kw);
            let w: String = redact(&why).chars().take(300).collect();
            return err(in_fmt, 502, &format!("Upstream {}: {w}", route.pname), None);
        }
    };
    let usage = data.get("usage").cloned();
    let (pt, ct, finish, mut out);
    if endpoint == "embeddings" {
        let u = usage.clone().unwrap_or(Value::Null);
        pt = match u.get("prompt_tokens").filter(|v| truthy(Some(v))).and_then(Value::as_i64) {
            Some(n) => n,
            None => estimate(body.get("input")),
        };
        ct = 0;
        finish = None;
        data["model"] = json!(slug);
        out = data.clone();
    } else if route.ptype == "anthropic" {
        let an_u = usage.clone().filter(truthy_v);
        let (p, c) = tr::an_usage(&an_u.clone().unwrap_or_else(|| json!({})));
        let (mut p, mut c) = (p, c);
        if an_u.is_none() {
            // M5: Antwort ohne usage (Fremd-Proxy) – wie im OpenAI-Zweig schätzen,
            // als Schätzung markieren (nie 0 $ Prompt).
            p = body.get("messages").map(|m| tok_estimate(m, IMG_TOK_MAX)).unwrap_or(0);
            c = estimate(data.get("content"));
            log.insert("cost_src".into(), json!("est"));
        }
        pt = p;
        ct = c;
        finish = data.get("stop_reason").and_then(Value::as_str).map(String::from);
        let mut rec = Recorder::new(Some(user_id));
        if in_fmt == "anthropic" {
            data["id"] = json!(gen_id);
            data["model"] = json!(slug);
            let content = data.get("content").and_then(Value::as_array).cloned().unwrap_or_default();
            rec.an_message(&content);
            rec.save();
            out = data.clone();
        } else {
            out = tr::an_to_oa_response(&data, slug, gen_id, Some(&mut rec));
            out["provider"] = json!(plabel(route));
            out["system_fingerprint"] = Value::Null;
            reasoning::normalize_out(&mut out, excl(body), "message");
        }
    } else {
        let u = usage.clone().filter(truthy_v);
        let (p, c) = tr::oa_usage(&u.clone().unwrap_or_else(|| json!({})));
        let (mut p, mut c) = (p, c);
        if u.is_none() {
            // Antwort ohne usage (selten): Obergrenze, als Schätzung markiert
            p = body.get("messages").map(|m| tok_estimate(m, IMG_TOK_MAX)).unwrap_or(0);
            c = estimate(first_choice(&data).get("message"));
            log.insert("cost_src".into(), json!("est"));
        }
        pt = p;
        ct = c;
        finish = first_choice(&data).get("finish_reason").and_then(Value::as_str).map(String::from);
        let mut rec = Recorder::new(Some(user_id));
        if in_fmt == "anthropic" {
            out = tr::oa_to_an_response(&data, slug, gen_id, Some(&mut rec));
        } else {
            let msg = first_choice(&data).get("message").cloned().unwrap_or_else(|| json!({}));
            rec.oa_part(&msg);
            rec.save();
            data["id"] = json!(gen_id);
            data["model"] = json!(slug);
            data["provider"] = json!(plabel(route));
            if data.get("system_fingerprint").is_none() {
                data["system_fingerprint"] = Value::Null; // OpenAI-SDKs erwarten das Feld (null erlaubt)
            }
            reasoning::normalize_out(&mut data, excl(body), "message");
            out = data.clone();
        }
    }
    let ntools = count_tools(&out, in_fmt);
    let (rd, w5, w1) = tr::cache_counts(usage.as_ref());
    let rep = data
        .get("service_tier")
        .filter(|v| truthy(Some(v)))
        .and_then(Value::as_str)
        .map(String::from)
        .or(gemini_tier)
        .or_else(|| usage.as_ref().and_then(|u| u.get("speed")).filter(|v| truthy(Some(v))).and_then(Value::as_str).map(String::from));
    let stier = match tier {
        Some(t) if t != "standard" => tiers::served(rep.as_deref(), Some(t)),
        _ => "standard".to_string(),
    };
    let b = core::cost::cost_breakdown_r(route, pt, ct, rd, w5, w1, Some(t0), false, Some(&stier));
    // Gebühren (ent-fees): Anthropic-Antwort (server_tool_use + iterations) bzw. Geo-Faktor 1,1×.
    let geo_f = if route.ptype == "anthropic" {
        crate::core::fees::geo_us_factor_of(body).unwrap_or(1.0)
    } else { 1.0 };
    let fees = if route.ptype == "anthropic" {
        // H4: gemessene Request-Dauer (lat) als Untergrenze der Code-Execution-Zeit.
        super::billing::an_fees_d(route, usage.as_ref(), Some(body), Some(t0), geo_f, Some(lat))
    } else { crate::core::fees::Fees::default() };
    let b = core::cost::apply_fees(b, &fees);
    let b = core::cost::apply_geo_us(b, geo_f);
    let upc = core::upstream_cost(route, usage.as_ref().unwrap_or(&Value::Null));
    let b = core::floor_upstream(b, upc);
    if in_fmt == "openai" && out.get("usage").is_some_and(Value::is_object) {
        let u = &mut out["usage"];
        if let Some(o) = u.as_object_mut() {
            o.shift_remove("estimated_cost");
            o.shift_remove("is_byok");
        }
        u["cost"] = json!((b.total * 1e8).round() / 1e8);
        u["cost_details"] = cost_details(&b);
        if rd != 0 || w5 != 0 || w1 != 0 {
            if !u.get("prompt_tokens_details").is_some_and(Value::is_object) {
                u["prompt_tokens_details"] = json!({});
            }
            u["prompt_tokens_details"]["cached_tokens"] = json!(rd);
            if w5 + w1 != 0 {
                u["prompt_tokens_details"]["cache_write_tokens"] = json!(w5 + w1);
            }
        }
    }
    let mut kw = log;
    kw.insert("prompt_tokens".into(), json!(pt));
    kw.insert("completion_tokens".into(), json!(ct));
    kw.insert("status".into(), json!(200));
    kw.insert("latency_ms".into(), json!((lat * 1000.0) as i64));
    kw.insert("gen_ms".into(), Value::Null); // ohne Stream keine Trennung Wartezeit/Generierung → kein tok/s
    kw.insert("tps".into(), Value::Null);
    kw.insert("upstream_cost".into(), upc.map(Value::from).unwrap_or(Value::Null));
    kw.insert("finish_reason".into(), finish.map(Value::from).unwrap_or(Value::Null));
    kw.insert("tool_calls".into(), json!(ntools));
    kw.insert("service_tier".into(), json!(stier));
    kw.extend(cost_cols(&b));
    kw.extend(fees.cols());
    core::record_usage(kw);
    core::live::live_end(gen_id, row(&[("tokens", json!(ct)), ("tps", Value::Null), ("status", json!(200))]));
    let mut headers = vec![("x-llmrouter-provider".into(), route.pname.clone()), ("x-generation-id".into(), gen_id.to_string())];
    if let Some(g) = crate::core::geo::route_geo(route) {
        headers.push(("x-llmrouter-geo".into(), g));
    }
    Rsp::Json(Reply { status: 200, body: out, headers })
}

fn truthy_v(v: &Value) -> bool {
    truthy(Some(v))
}
