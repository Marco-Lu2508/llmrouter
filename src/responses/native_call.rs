//! Port von `_native` (app/responses.py): Responses-Request an die OpenAI-API durchreichen, Antwort/Stream unverändert
//! zurück (nur `model` wird auf den Slug gesetzt), Abrechnung nach dem letzten Chunk bzw. beim Abbruch (Drop-Wächter).
use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures::StreamExt;
use parking_lot::Mutex;
use serde_json::{Value, json};

use super::background;
use super::native::{bill, bill_f, native_payload};
use super::new_id;
use crate::core::cost::cost_breakdown_r;
use crate::core::limits::Ticket;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::proxy::billing::{bill_tokens, cost_cols, cost_details, tps};
use crate::proxy::stream::err_name;
use crate::proxy::cache_key;
use crate::proxy::util::{Reply, Rsp, err, now, redact, redact_cut, truthy};
use crate::proxy::RETRY_STATUS;
use crate::state::AppState;
use crate::translate::{self as tr, Meter, SseParser};
use crate::tiers;

/// → Fertige Antwort, oder „nächste Route“ mit (Status, Meldung).
pub enum Native {
    Done(Rsp),
    /// Job wurde angelegt + Ticket uebernommen (M9): Aufrufer darf SlotGuard entwaffnen.
    DoneBg(Rsp),
    Next(u16, String),
}

pub struct NativeCall<'a> {
    pub state: &'a AppState,
    pub body: &'a Value,
    pub slug: &'a str,
    pub route: &'a Route,
    pub key: &'a Row,
    pub user: &'a Row,
    pub ticket: Option<Ticket>,
    pub tier: Option<&'a str>,
    pub app_name: Option<&'a str>,
    pub app_url: Option<&'a str>,
}

fn r8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

fn opt_s(s: Option<&str>) -> Value {
    s.map(Value::from).unwrap_or(Value::Null)
}

fn row(kv: &[(&str, Value)]) -> Row {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn lossy(raw: &[u8], n: usize) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(n)]).into_owned()
}

fn ms(t: f64) -> i64 {
    (t * 1000.0) as i64
}

/// Zustand, den Stream-Körper und Drop-Wächter teilen.
#[derive(Clone)]
struct Acc {
    meter: Meter,
    rid: String,
    usage: Option<Value>,
    rtier: Option<String>,
    status: i64,
    finish: Option<String>,
    ntools: i64,
    stream_fees: crate::core::fees::StreamFees,
    final_output: Option<Value>,
    /// (Web-Suche-Preis, Container-GB code_interpreter, Container-GB shell) aus dem Request
    fee_params: (f64, f64, f64),
    /// Kam schon ein Upstream-Event an? Dann ist der Stream angebrochen trotzdem zu buchen
    /// (Anbieter hat ggf. generiert) – wie `upstream_seen` im Chat-Stream.
    upstream_seen: bool,
}

struct Bill {
    route: Route,
    log: Row,
    t0: f64,
    tier: Option<String>,
    local_id: String,
    ticket: Option<Ticket>,
    input: Option<Value>,
}

struct Guard {
    bill: Option<Bill>,
    acc: Arc<Mutex<Acc>>,
    started: bool,
}

impl Guard {
    fn take(&mut self) -> Option<impl FnOnce() + Send + 'static> {
        let bill = self.bill.take()?;
        let acc = self.acc.lock().clone();
        Some(move || run_bill(bill, acc))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let Some(bill) = self.bill.take() else { return };
        let seen = self.acc.lock().upstream_seen;
        if !self.started && !seen {
            // Client vor dem ersten Byte weg UND kein Upstream-Event → Generator lief nie:
            // Reservierung + Live freigeben, keine usage-Zeile (keine falsche 499).
            core::release(bill.ticket);
            core::live::live_end(&bill.local_id, row(&[("status", json!(499))]));
            return;
        }
        let mut acc = self.acc.lock().clone();
        // Was bis hierhin kam (oder der Anbieter schon lieferte), kostet trotzdem.
        acc.status = if acc.meter.chars != 0 || seen { 200 } else { 499 };
        let job = move || run_bill(bill, acc);
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(crate::core::endpoints::bind(job));
            }
            Err(_) => job(),
        }
    }
}

/// Der `finally`-Block des Streams: Kosten buchen, Live-Anzeige beenden, Reservierung freigeben.
fn run_bill(b: Bill, a: Acc) {
    let Bill { route, mut log, t0, tier, local_id, ticket, input } = b;
    let Acc { meter: m, rid, usage, rtier, status, finish, ntools, stream_fees, final_output, .. } = a;
    let tier_s = tier.as_deref();
    let has_usage = usage.as_ref().is_some_and(|u| truthy(Some(u)));
    let fees = {
        let mut sf = stream_fees;
        let resp_obj = final_output.as_ref().map(|o| {
            let mut r = json!({});
            if let Some(u) = usage.as_ref() { r["usage"] = u.clone(); }
            r["output"] = o.clone();
            r
        });
        match resp_obj.as_ref() {
            Some(r) => sf.finish(r, input.as_ref(), crate::core::now_ts()),
            None => sf.fees.clone(),
        }
    };
    let (pt, ct, st, cb) = if has_usage {
        let (pt, ct, st, mut cb) = bill(&route, usage.as_ref(), t0, tier_s, rtier.as_deref());
        cb = crate::core::cost::apply_fees(cb, &fees);
        (pt, ct, st, cb)
    } else {
        // Abbruch ohne Usage-Event: echte Zahlen nachträglich (Tagesabgleich) bzw. Obergrenze
        let st = match tier_s {
            Some(t) if !t.is_empty() && t != "standard" => tiers::served(rtier.as_deref(), Some(t)),
            _ => "standard".to_string(),
        };
        let (pt, ct, src) = bill_tokens(&route, false, 0, 0, m.chars, status, None, input.as_ref());
        log.insert("cost_src".into(), json!(src));
        let cb0 = cost_breakdown_r(&route, pt, ct, 0, 0, 0, Some(t0), false, Some(&st));
        // H2: Gebuehren auch im Abbruchzweig in `cost` (nicht nur fee_cost-Spalte).
        let cb = crate::core::cost::apply_fees(cb0, &fees);
        (pt, ct, st, cb)
    };
    let g0 = m.start.or(m.first);
    let gen_s = match (g0, m.last) {
        (Some(g), Some(l)) if l > g => Some(l - g),
        _ => None,
    };
    let tps_v = if has_usage { tps(ct, gen_s) } else { None };
    let mut kw = log;
    kw.insert("gen_id".into(), json!(rid));
    kw.insert("prompt_tokens".into(), json!(pt));
    kw.insert("completion_tokens".into(), json!(ct));
    kw.insert("status".into(), json!(status));
    kw.insert("tool_calls".into(), json!(ntools));
    kw.insert("service_tier".into(), json!(st));
    kw.extend(cost_cols(&cb));
    kw.extend(fees.cols());
    kw.insert("latency_ms".into(), json!(ms(now() - t0)));
    kw.insert("ttft_ms".into(), m.first.map(|f| json!(ms(f - t0))).unwrap_or(Value::Null));
    kw.insert("gen_ms".into(), gen_s.filter(|g| *g != 0.0).map(|g| json!(ms(g))).unwrap_or(Value::Null));
    kw.insert("tps".into(), tps_v.map(Value::from).unwrap_or(Value::Null));
    kw.insert("finish_reason".into(), finish.map(Value::from).unwrap_or(Value::Null));
    core::record_usage(kw);
    core::live::live_end(&local_id, row(&[("tokens", json!(ct)), ("tps", tps_v.map(Value::from).unwrap_or(Value::Null)), ("status", json!(status))]));
    core::release(ticket);
}

/// Ein Upstream-Event: messen, `model` auf den Slug setzen, unverändert weiterreichen (→ SSE-Frame oder None).
fn on_event(acc: &Mutex<Acc>, live_id: &str, slug: &str, ev: Option<String>, data: &str) -> Option<Vec<u8>> {
    {
        let mut a = acc.lock();
        if a.meter.start.is_none() {
            a.meter.start = Some(now());
        }
    }
    let mut d: Value = serde_json::from_str(data).ok().filter(Value::is_object)?;
    acc.lock().upstream_seen = true;
    let t: String = match d.get("type").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(t) => t.to_string(),
        None => ev.clone().unwrap_or_default(),
    };
    let mut a = acc.lock();
    let mut n = 0i64;
    if ["response.output_text.delta", "response.reasoning_summary_text.delta", "response.reasoning_text.delta", "response.function_call_arguments.delta", "response.refusal.delta"].contains(&t.as_str()) {
        n = d.get("delta").and_then(Value::as_str).map(|s| s.chars().count() as i64).unwrap_or(0);
    } else if t == "response.output_item.added" && d.get("item").and_then(|i| i.get("type")).and_then(Value::as_str) == Some("function_call") {
        a.ntools += 1;
    }
    if n != 0 {
        a.meter.out(n, now());
        core::live::live_tick(live_id, n);
    }
    if d.get("type").and_then(Value::as_str) == Some("response.output_item.added")
        && let Some(item) = d.get("item").cloned()
    {
        let (ws, ci, sh) = a.fee_params;
        a.stream_fees.on_item(&item, ws, ci, sh, crate::core::now_ts());
    }
    if let Some(r) = d.get_mut("response").filter(|r| r.as_object().is_some_and(|o| !o.is_empty())) {
        if let Some(id) = r.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            a.rid = id.to_string();
        }
        r["model"] = json!(slug);
        if let Some(tier) = r.get("service_tier").filter(|v| truthy(Some(v))) {
            a.rtier = tier.as_str().map(String::from);
        }
        if ["response.completed", "response.incomplete", "response.failed"].contains(&t.as_str()) {
            a.usage = r.get("usage").filter(|v| !v.is_null()).cloned();
            a.final_output = r.get("output").cloned();
            a.finish = r.get("status").and_then(Value::as_str).map(String::from);
            if t == "response.failed" {
                a.status = 502;
            }
        }
    }
    drop(a);
    let name = ev.filter(|e| !e.is_empty()).unwrap_or(t);
    Some(tr::sse(&d, Some(name.as_str()).filter(|s| !s.is_empty())))
}

pub async fn call(c: NativeCall<'_>) -> Native {
    let (route, b, slug) = (c.route, c.body, c.slug);
    let url = format!("{}/responses", route.base_url.trim_end_matches('/'));
    let mut payload = native_payload(b, route, c.tier);
    // fix-files Datei-Brücke: Router-file_ids → Upstream-IDs (einmalig hochladen).
    // Schlägt der Upload fehl, nie die lokale ID an OpenAI senden → nächste Route (Next).
    if let Err(e) = super::native::bridge_payload(c.state, &mut payload, route).await {
        return Native::Next(502, format!("{}: Datei-Brücke: {e}", route.pname));
    }
    let stream = truthy(b.get("stream"));
    let local_id = new_id("resp");
    let log = row(&[
        ("user_id", json!(c.user.i64("id"))),
        ("key_id", json!(c.key.i64("id"))),
        ("model", json!(slug)),
        ("route_id", json!(route.route_id)),
        ("provider", json!(route.pname)),
        ("upstream_model", json!(route.upstream_model)),
        ("api_format", json!("responses>responses")),
        ("stream", json!(i64::from(stream))),
        ("app_name", opt_s(c.app_name)),
        ("app_url", opt_s(c.app_url)),
    ]);
    let t0 = now();
    let hdrs = crate::proxy::credentials::fixed_headers(route, None).await;
    let sent = match cache_key::post(&c.state.client, &url, hdrs, &mut payload, b, route).await {
        Ok(r) => r,
        Err(ex) => {
            let m = format!("{}: {}", route.pname, err_name(&ex));
            let mut kw = log;
            kw.insert("gen_id".into(), json!(local_id));
            kw.insert("status".into(), json!(599));
            kw.insert("latency_ms".into(), json!(ms(now() - t0)));
            kw.insert("error".into(), json!(m));
            core::record_usage(kw);
            return Native::Next(502, m);
        }
    };
    let resp = match sent {
        cache_key::Sent::Ok(r) => r,
        cache_key::Sent::Failed(status, raw) => {
            let msg = tr::upstream_error_message(&raw);
            let msg = redact_cut(&msg, 1000);
            let mut kw = log;
            kw.insert("gen_id".into(), json!(local_id));
            kw.insert("status".into(), json!(status));
            kw.insert("latency_ms".into(), json!(ms(now() - t0)));
            kw.insert("error".into(), json!(redact_cut(&lossy(&raw, 2000), 500)));
            core::record_usage(kw);
            if RETRY_STATUS.contains(&status) {
                return Native::Next(status, format!("{}: {msg}", route.pname));
            }
            if status == 401 || status == 402 || status == 403 {
                return Native::Done(err("openai", 502, &format!("Provider {} hat den Request abgelehnt – bitte Admin informieren", route.pname), None));
            }
            let t: String = redact(&msg).chars().take(1000).collect();
            let body = json!({"error": {"message": format!("Upstream {} ({status}): {t}", route.pname), "type": "invalid_request_error", "code": status}});
            return Native::Done(Rsp::json(if status < 500 { status } else { 502 }, body));
        }
    };
    core::live::live_start(
        &local_id,
        row(&[("model", json!(slug)), ("provider", json!(route.pname)), ("user", json!(c.user.str("email"))), ("uid", json!(c.user.i64("id"))), ("stream", json!(stream))]),
    );
    if !stream {
        return finish_json(&c, resp, log, local_id, t0).await;
    }
    // K2: Background+Stream nativ bauen (Job beim ersten response.created, s. stream_resp).
    // Marker fuer M9 (Ticket im Job): Aufrufer entwaffnet den SlotGuard.
    if background::wants_background(b) {
        let mut rsp = Rsp::Stream(stream_resp(&c, resp, log, local_id, t0));
        rsp.set_header("x-llmrouter-bg", "1");
        return Native::DoneBg(rsp);
    }
    Native::Done(Rsp::Stream(stream_resp(&c, resp, log, local_id, t0)))
}

async fn finish_json(c: &NativeCall<'_>, resp: reqwest::Response, log: Row, local_id: String, t0: f64) -> Native {
    let (route, slug) = (c.route, c.slug);
    let raw = match crate::proxy::util::read_limited(resp, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(m0) => {
            let m = format!("{}: {}", route.pname, m0);
            core::live::live_end(&local_id, row(&[("status", json!(502))]));
            let mut kw = log;
            kw.insert("gen_id".into(), json!(local_id));
            kw.insert("status".into(), json!(599));
            kw.insert("latency_ms".into(), json!(ms(now() - t0)));
            kw.insert("error".into(), json!(m));
            core::record_usage(kw);
            return Native::Next(502, m);
        }
    };
    let Some(mut data) = serde_json::from_slice::<Value>(&raw).ok().filter(Value::is_object) else {
        core::live::live_end(&local_id, row(&[("status", json!(502))]));
        return Native::Done(err("openai", 502, &format!("Upstream {} lieferte kein JSON", route.pname), None));
    };
    let fees = crate::core::fees::fees_from_oai_response(&data, Some(c.body), crate::core::now_ts());
    let (pt, ct, st, cb) = {
        let asecs = super::native::audio_seconds(c.body);
        let f = if super::background::wants_background(c.body) { super::background::window_factor(c.body) } else { 1.0 };
        let (pt, ct, st, mut cb) = bill_f(route, data.get("usage"), t0, c.tier, data.get("service_tier").and_then(Value::as_str), f, &asecs);
        cb = crate::core::cost::apply_fees(cb, &fees);
        (pt, ct, st, cb)
    };
    if data.get("usage").is_some_and(Value::is_object) {
        data["usage"]["cost"] = json!(r8(cb.total));
        data["usage"]["cost_details"] = cost_details(&cb);
        data["usage"]["fee_details"] = fees.details();
    }
    data["model"] = json!(slug);
    let ntools = data.get("output").and_then(Value::as_array).map(|o| o.iter().filter(|i| i.get("type").and_then(Value::as_str) == Some("function_call")).count()).unwrap_or(0);
    let gid = match data.get("id").filter(|v| truthy(Some(v))) {
        Some(v) => v.as_str().map(String::from).unwrap_or_else(|| crate::proxy::util::pystr(v)),
        None => local_id.clone(),
    };
    // Background: Start-Antwort (queued/in_progress) NICHT buchen – Job anlegen, Poller/GET bucht terminal.
    // Sofort-completed ohne stream darf erst buchen, wenn der Job existiert (gleicher Pfad, kein Doppel).
    // K5: Anlage ueber create_job_f (Fensterfaktor + Preis-Snapshot). M9: DoneBg signalisiert
    // dem Aufrufer die Ticket-Uebernahme (SlotGuard wird entwaffnet, kein Doppel-Release).
    if background::wants_background(c.body) {
        let st = data.get("status").and_then(Value::as_str).unwrap_or("");
        let asecs = super::native::audio_seconds(c.body);
        background::create_job_f(&gid, c.user, c.key, route, slug, c.ticket.clone(), asecs.iter().sum::<f64>(), background::window_factor(c.body));
        if background::is_terminal(st) && let Some(j) = background::job_of(&gid) {
            let _ = background::book_terminal(&j, &data);
        }
        core::live::live_end(&local_id, row(&[("tokens", json!(ct)), ("status", json!(200))]));
        let headers = vec![("x-llmrouter-provider".to_string(), route.pname.clone()), ("x-generation-id".to_string(), gid)];
        return Native::DoneBg(Rsp::Json(Reply { status: 200, body: data, headers }));
    }
    let mut kw = log;
    kw.insert("gen_id".into(), json!(gid));
    kw.insert("prompt_tokens".into(), json!(pt));
    kw.insert("completion_tokens".into(), json!(ct));
    kw.insert("status".into(), json!(200));
    kw.insert("latency_ms".into(), json!(ms(now() - t0)));
    kw.insert("finish_reason".into(), data.get("status").cloned().unwrap_or(Value::Null));
    kw.insert("tool_calls".into(), json!(ntools));
    kw.insert("service_tier".into(), json!(st));
    kw.extend(cost_cols(&cb));
    kw.extend(fees.cols());
    core::record_usage(kw);
    core::live::live_end(&local_id, row(&[("tokens", json!(ct)), ("status", json!(200))]));
    let headers = vec![("x-llmrouter-provider".to_string(), route.pname.clone()), ("x-generation-id".to_string(), gid)];
    Native::Done(Rsp::Json(Reply { status: 200, body: data, headers }))
}

/// Background-Stream (K2): beim ersten `response.created` Job anlegen (Fensterfaktor,
/// Route, Preis-Snapshot), Stream-Eigenbuchung unterdruecken; Abschluss/Abbruch bucht
/// ausschliesslich book_terminal (Claim). Liefert true, wenn ein Job angelegt wurde.
#[allow(clippy::too_many_arguments)]
fn maybe_bg_job_on_created(
    acc: &Arc<Mutex<Acc>>, route: &Route, slug: &str, user: &Row, key: &Row,
    ticket: Option<Ticket>, is_bg: bool, factor: f64, audio_secs: f64,
) -> bool {
    if !is_bg {
        return false;
    }
    let rid = acc.lock().rid.clone();
    if rid.is_empty() || rid.starts_with("resp_") && db::q1("SELECT 1 FROM bg_jobs WHERE response_id=?", &[&rid]).is_some() {
        return true;
    }
    let existed_before = db::q1("SELECT 1 FROM bg_jobs WHERE response_id=?", &[&rid]).is_some();
    if !existed_before {
        background::create_job_f(&rid, user, key, route, slug, ticket, audio_secs, factor);
    }
    existed_before || db::q1("SELECT 1 FROM bg_jobs WHERE response_id=?", &[&rid]).is_some()
}

fn stream_resp(c: &NativeCall<'_>, resp: reqwest::Response, mut log: Row, local_id: String, t0: f64) -> Response {
    let (route, slug) = (c.route, c.slug.to_string());
    // Endpoint jetzt festhalten: die Buchung am Stream-Ende läuft außerhalb des Request-Kontexts
    if let Some(e) = crate::core::endpoints::current().or_else(|| route.ep.clone()) {
        log.insert("endpoint".into(), json!(e.slug));
    }
    let acc = Arc::new(Mutex::new(Acc { meter: Meter::new(t0), rid: local_id.clone(), usage: None, rtier: None, status: 200, finish: None, ntools: 0,
        stream_fees: Default::default(), final_output: None, fee_params: crate::core::fees::oai_fee_params(c.body), upstream_seen: false }));
    let is_bg = background::wants_background(c.body);
    let bg_factor = if is_bg { background::window_factor(c.body) } else { 1.0 };
    let bg_audio: f64 = super::native::audio_seconds(c.body).into_iter().sum();
    // Clone fuer die Stream-Closure (Job-Anlage beim ersten response.created, K2).
    let bg_route = route.clone();
    let bg_slug = slug.clone();
    let bg_user = c.user.clone();
    let bg_key = c.key.clone();
    let bg_ticket = c.ticket.clone();
    let bill = Bill { route: route.clone(), log, t0, tier: c.tier.map(String::from), local_id: local_id.clone(), ticket: c.ticket.clone(), input: crate::proxy::stream::prompt_obj(c.body) };
    let mut guard = Guard { bill: Some(bill), acc: acc.clone(), started: false };
    let mut src = resp.bytes_stream();
    let mut bg_job_done = false;
    let body_stream = async_stream::stream! {
        guard.started = true;
        let mut p = SseParser::new();
        let mut clean = true;
        while let Some(chunk) = src.next().await {
            match chunk {
                Ok(b) => {
                    let evs = match p.push(&b) {
                        Ok(evs) => evs,
                        Err(why) => {
                            // Über großes Event: Fehler-Event wie bei einem Stream-Abbruch, danach sauber enden.
                            clean = false;
                            acc.lock().status = 502;
                            yield Ok(Bytes::from(tr::sse(&json!({"type": "error", "code": "server_error", "message": why}), Some("error"))));
                            break;
                        }
                    };
                    for (ev, data) in evs {
                        let frame = on_event(&acc, &local_id, &slug, ev.clone(), &data);
                        // K2: Job beim ersten response.created anlegen (id jetzt in Acc).
                        if is_bg && !bg_job_done
                            && (data.contains("response.created") || ev.as_deref() == Some("response.created"))
                            && maybe_bg_job_on_created(&acc, &bg_route, &bg_slug, &bg_user, &bg_key, bg_ticket.clone(), is_bg, bg_factor, bg_audio)
                        {
                            bg_job_done = true;
                        }
                        if let Some(f) = frame {
                            yield Ok::<Bytes, std::io::Error>(Bytes::from(f));
                        }
                    }
                }
                Err(e) => {
                    clean = false;
                    acc.lock().status = 502;
                    let m = format!("Stream abgebrochen: {}", err_name(&e));
                    yield Ok(Bytes::from(tr::sse(&json!({"type": "error", "code": "server_error", "message": m}), Some("error"))));
                    break;
                }
            }
        }
        if clean && let Some((ev, data)) = p.finish() {
            let frame = on_event(&acc, &local_id, &slug, ev.clone(), &data);
            if is_bg && !bg_job_done
                && (data.contains("response.created") || ev.as_deref() == Some("response.created"))
                && maybe_bg_job_on_created(&acc, &bg_route, &bg_slug, &bg_user, &bg_key, bg_ticket, is_bg, bg_factor, bg_audio)
            {
                bg_job_done = true;
            }
            if let Some(f) = frame {
                yield Ok(Bytes::from(f));
            }
        }
        if is_bg && bg_job_done {
            // K2: Eigenbuchung unterdruecken – ausschliesslich book_terminal (Claim).
            // Abschluss: finales Response-Objekt aus Acc; Abbruch: Job bleibt offen,
            // Poller/GET bucht terminal (nie Schaetzung, nie 0).
            let (rid2, usage2, out2) = {
                let a = acc.lock();
                (a.rid.clone(), a.usage.clone(), a.final_output.clone())
            };
            if !rid2.is_empty()
                && let Some(job_row) = background::job_of(&rid2)
            {
                    let status2 = if usage2.is_some() { "completed" } else { "in_progress" };
                    let mut fin = json!({"id": rid2, "status": status2, "model": bg_route.upstream_model});
                    if let Some(u) = usage2 {
                        fin["usage"] = u;
                    }
                    if let Some(o) = out2 {
                        fin["output"] = o;
                    }
                    if background::is_terminal(status2) {
                        let _ = background::book_terminal(&job_row, &fin);
                    } else {
                        background::touch_job(job_row.str("response_id"), status2);
                    }
            }
            // Ticket bleibt im Job (Poller gibt frei); Guard ohne Buchung verwerfen.
            // (Zuweisung loeschen, damit Drop die Buchung nicht ausloest – take() unten.)
            let _ = guard.take();
            core::live::live_end(&local_id, row(&[("status", json!(200))]));
        } else if let Some(job) = guard.take() {
            let _ = db::blocking(job).await;
        }
    };
    let mut b = Response::builder()
        .status(200)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no");
    if let Ok(v) = axum::http::HeaderValue::from_bytes(route.pname.as_bytes()) {
        b = b.header("x-llmrouter-provider", v);
    }
    b.body(Body::from_stream(body_stream)).unwrap_or_default()
}
