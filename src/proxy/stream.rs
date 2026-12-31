//! Streaming ohne Pufferung: erstes Event vorab prüfen (peek), Events chunkweise durch die Stream-Konverter reichen,
//! Abrechnung NACH dem letzten Chunk (bzw. beim Abbruch des Clients über den Drop-Wächter).
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures::stream::{self, BoxStream};
use futures::{Stream, StreamExt};
use parking_lot::Mutex;
use serde_json::{Value, json};

use super::billing::{bill_tokens, cost_cols, tps};
use crate::responses::RespToChat;
use super::util::{plabel, truthy, now, Reply};
use crate::core::limits::Ticket;
use crate::core::{self, Route};
use crate::db::{self, Row};
use crate::thoughts::Recorder;
use crate::translate as tr;
use crate::translate::stream::{Ctx, Meter, OaOpts, SseParser, StreamConv};
use crate::{kiro, tiers};

pub const PEEK_S: f64 = 20.0; // so lange vor dem Weiterleiten auf das erste Event warten (danach normal streamen)
/// R5-9: Peek puffert höchstens so viele Bytes, bevor ohne erstes Event normal weitergestreamt wird.
pub const PEEK_MAX_BYTES: usize = 4 * 1024 * 1024;

pub type ByteStream = BoxStream<'static, Result<Bytes, reqwest::Error>>;
type Ev = (Option<String>, String);
type EvStream = BoxStream<'static, Result<Ev, String>>;

/// Prompt-Objekt für die Abbruch-Schätzung (`Bill.messages`): messages-Speicher UND Responses
/// (`input`/`instructions`/`tools`/`system`/`prompt`) abdecken – nie leer, wenn ein Prompt existiert.
/// M10: `tools` immer und ein separates Top-Level-`system` auch neben `messages` mitschätzen,
/// ohne Doppelzählung, wenn eine Übersetzung `system` schon in die System-Nachricht verschoben hat.
pub fn prompt_obj(body: &Value) -> Option<Value> {
    let sys_text = |v: &Value| -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .filter_map(|b| b.get("text").and_then(Value::as_str).or_else(|| b.as_str()))
                .collect::<Vec<_>>()
                .join(""),
            _ => String::new(),
        }
    };
    let messages_have_system = |msgs: &Value, want: &str| -> bool {
        !want.is_empty()
            && msgs.as_array().is_some_and(|ms| {
                ms.iter().any(|m| {
                    matches!(m.get("role").and_then(Value::as_str), Some("system" | "developer")) && sys_text(m.get("content").unwrap_or(&Value::Null)) == want
                })
            })
    };
    for k in ["messages", "input", "prompt"] {
        if let Some(v) = body.get(k).filter(|v| !v.is_null()) {
            if k == "input" {
                // Responses: instructions + tools mitschätzen (sonst pt zu niedrig)
                let mut a: Vec<Value> = match v.clone() {
                    Value::Array(arr) => arr,
                    other => vec![other],
                };
                for ek in ["instructions", "tools"] {
                    if let Some(e) = body.get(ek).filter(|x| !x.is_null()) {
                        a.push(e.clone());
                    }
                }
                return Some(Value::Array(a));
            }
            // messages/prompt: tools + separates system additiv anhängen (tok_estimate zählt die Baum-Länge).
            let mut a: Vec<Value> = match v.clone() {
                Value::Array(arr) => arr,
                other => vec![other],
            };
            if let Some(mem) = body.get("system").filter(|x| !x.is_null())
                && !messages_have_system(v, &sys_text(mem))
            {
                a.push(mem.clone());
            }
            if let Some(tools) = body.get("tools").filter(|x| !x.is_null()) {
                a.push(tools.clone());
            }
            return Some(Value::Array(a));
        }
    }
    // Kein messages/input/prompt: system (und tools dazu) als Prompt nehmen.
    let sys = body.get("system").filter(|v| !v.is_null());
    let tools = body.get("tools").filter(|v| !v.is_null());
    match (sys, tools) {
        (Some(s), Some(t)) => Some(Value::Array(vec![s.clone(), t.clone()])),
        (Some(s), None) => Some(s.clone()),
        (None, Some(t)) => Some(t.clone()),
        (None, None) => None,
    }
}

/// Name der Fehlerklasse wie `type(ex).__name__` in httpx.
pub fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_connect() && e.is_timeout() {
        "ConnectTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_decode() || e.is_body() {
        "ReadError"
    } else {
        "RemoteProtocolError"
    }
}

/// Ergebnis von `peek`: ok=false → 200, aber sofort ein Fehler-Event.
pub struct Peek {
    pub ok: bool,
    pub why: Option<String>,
    pub src: ByteStream,
    pub up_id: Option<String>,
    /// Wurde schon ein erstes Daten-Event gelesen? (R5-4: dann darf ein Abbruch vor dem ersten
    /// Client-Byte keine freie Fahrt sein – der Anbieter hat ggf. schon generiert.)
    pub seen_event: bool,
}

/// Erstes Daten-Event lesen, BEVOR der Stream an den Client geht. Nie abbrechen: nach PEEK_S ohne Event wird normal
/// weitergestreamt (Abbrüche kosten bei vielen Anbietern trotzdem).
pub async fn peek(resp: reqwest::Response) -> Peek {
    let mut s: ByteStream = resp.bytes_stream().boxed();
    let mut buf: Vec<Result<Bytes, reqwest::Error>> = Vec::new();
    // O(n)-Scan: `seen` wächst nur, `scan_from` ist monoton – kein erneutes Parsen aller Bytes je Chunk
    // (früher O(n²) per from_utf8_lossy + replace auf dem Gesamtpuffer bei jedem Chunk).
    let mut seen: Vec<u8> = Vec::new();
    let mut scan_from: usize = 0;
    let deadline = std::time::Instant::now() + Duration::from_secs_f64(PEEK_S);
    let mut first: Option<Vec<u8>> = None;
    let mut ended = false;
    while first.is_none() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, s.next()).await {
            Err(_) => break,
            Ok(None) => {
                ended = true;
                break;
            }
            Ok(Some(Err(e))) => {
                buf.push(Err(e));
                ended = true;
                break;
            }
            Ok(Some(Ok(b))) => {
                seen.extend_from_slice(&b);
                buf.push(Ok(b));
                first = first_data_from(&seen, &mut scan_from);
                // R5-9: Puffer deckeln – ohne erstes Event geht es danach normal weiter (nichts wird verworfen).
                if first.is_none() && seen.len() >= PEEK_MAX_BYTES {
                    break;
                }
            }
        }
    }
    let (mut up_id, mut why) = (None, None);
    if let Some(f) = &first
        && let Ok(ev) = serde_json::from_slice::<Value>(f)
        && ev.is_object()
    {
        let id = ev.get("id").and_then(Value::as_str).unwrap_or("");
        up_id = id.starts_with("gen-").then(|| id.to_string());
        let ch0 = ev.get("choices").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or_else(|| json!({}));
        let d0 = ch0.get("delta").cloned().unwrap_or_else(|| json!({}));
        if truthy(ev.get("error"))
            || (ch0.get("finish_reason").and_then(Value::as_str) == Some("error") && !truthy(d0.get("content")) && !truthy(d0.get("tool_calls")))
        {
            let e = ev.get("error").cloned().unwrap_or_else(|| json!({}));
            let m = if e.is_object() {
                e.get("message").map(super::util::pystr).unwrap_or_default()
            } else {
                let t = super::util::pystr(&e);
                if t.is_empty() { "error".to_string() } else { t }
            };
            why = Some(format!("Fehler-Event vor Antwortbeginn: {m}"));
        }
    }
    if why.is_some() {
        return Peek { ok: false, why, src: stream::empty().boxed(), up_id, seen_event: first.is_some() };
    }
    let head = stream::iter(buf);
    let src: ByteStream = if ended { head.boxed() } else { head.chain(s).boxed() };
    Peek { ok: true, why: None, src, up_id, seen_event: first.is_some() }
}

/// Erstes `data:`-Event (nicht `[DONE]`) direkt im Byte-Slice suchen (`\r\n\r\n` oder `\n\n`).
/// `from` bleibt ein exakter Roh-Byte-Offset in `seen` (kein UTF-8-Lossy/CRLF-Offset-Drift).
fn first_data_from(seen: &[u8], from: &mut usize) -> Option<Vec<u8>> {
    let start = (*from).min(seen.len());
    let window_start = start.saturating_sub(3);
    let mut pos = window_start;
    while pos < seen.len() {
        let rest = &seen[pos..];
        let delim = rest
            .windows(2)
            .enumerate()
            .find_map(|(i, w)| {
                if w == b"\n\n" {
                    Some((i, 2))
                } else if i + 3 < rest.len() && &rest[i..i + 4] == b"\r\n\r\n" {
                    Some((i, 4))
                } else {
                    None
                }
            });
        let Some((rel, dlen)) = delim else { break };
        let block = &rest[..rel];
        pos += rel + dlen;
        *from = pos;
        let text = String::from_utf8_lossy(block);
        let data: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim_start)
            .collect();
        let joined = data.join("\n");
        if !joined.is_empty() && joined.trim() != "[DONE]" {
            return Some(joined.into_bytes());
        }
    }
    None
}

// Entfernter Hilfs-Wrapper `first_data` (`first_data_from` direkt genutzt).

/// Upstream-Bytes → (event, data); am Ende der Rest.
fn sse_events(mut src: ByteStream) -> EvStream {
    async_stream::stream! {
        let mut p = SseParser::new();
        while let Some(c) = src.next().await {
            match c {
                Ok(b) => match p.push(&b) {
                    Ok(evs) => { for ev in evs { yield Ok(ev); } }
                    // Über großes Event: sauberer Fehler-Event statt RAM zu füllen; Meter/Buchung laufen weiter (sent = billed).
                    Err(why) => { yield Err(why.to_string()); return; }
                },
                Err(e) => { yield Err(err_name(&e).to_string()); return; }
            }
        }
        if let Some(ev) = p.finish() { yield Ok(ev); }
    }
    .boxed()
}

fn responses_events(mut inner: EvStream) -> EvStream {
    async_stream::stream! {
        let mut r = RespToChat::new();
        for ev in r.start() { yield Ok(ev); }
        while let Some(x) = inner.next().await {
            match x {
                Ok((e, d)) => {
                    for o in r.push(e.as_deref(), &d) { yield Ok(o); }
                    if r.done { break; }
                }
                Err(e) => { yield Err(e); return; }
            }
        }
        for o in r.finish() { yield Ok(o); }
    }
    .boxed()
}

/// Alles, was die Abrechnung nach dem Stream braucht.
pub struct Bill {
    pub route: Route,
    pub log: Row,
    pub t0: f64,
    pub messages: Option<Value>,
    pub up_id: Option<String>,
    pub tier: Option<String>,
    pub gen_id: String,
    pub ticket: Option<Ticket>,
    /// Hatte der Upstream schon ein erstes Event geliefert (via peek gelesen)? Dann ist der Stream
    /// angebrochen/abgebrochen trotzdem zu buchen (R5-4) – `started=false` allein reicht nicht.
    pub upstream_seen: bool,
    /// Request-Body für Gebühren/Geo (ent-fees); None = keine Gebühren-Kontext.
    pub fee_body: Option<Value>,
}

/// Wächter: bucht auch dann, wenn der Client mitten im Stream weg ist (Drop des Streams).
pub struct Guard {
    bill: Option<Bill>,
    meter: Arc<Mutex<Meter>>,
    started: bool,
}

impl Guard {
    /// Nur für Tests: Wächter ohne Stream-Poll (started bleibt falsch).
    #[doc(hidden)]
    pub fn new_for_test(bill: Bill, meter: Arc<Mutex<Meter>>) -> Self {
        Self { bill: Some(bill), meter, started: false }
    }
    /// Abrechnung als Closure (DB-Arbeit gehört in `spawn_blocking`).
    fn take(&mut self, status: i64, errtxt: Option<String>) -> Option<impl FnOnce() + Send + 'static> {
        let bill = self.bill.take()?;
        let meter = self.meter.lock().clone();
        Some(move || run_bill(bill, meter, status, errtxt))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let Some(bill) = self.bill.take() else { return };
        if !self.started && !bill.upstream_seen {
            // Client vor dem ersten Byte weg UND Upstream hat noch nichts geliefert → Generator lief nie:
            // Reservierung + Live freigeben (keine usage-Zeile). Hat peek schon ein Event gelesen
            // (upstream_seen), hat der Anbieter ggf. generiert → volle Schätz-Buchung (R5-4).
            core::release(bill.ticket);
            core::live::live_end(&bill.gen_id, row(&[("status", json!(499))]));
            return;
        }
        let meter = self.meter.lock().clone();
        // Client hat abgebrochen: was bis hierhin generiert wurde, kostet trotzdem → als 200 verbuchen.
        // Ohne Meter-Output, aber mit gelesenem Upstream-Event (peek): Schätzbuchung über bill_tokens.
        let status = if meter.chars != 0 || meter.ct != 0 || bill.upstream_seen { 200 } else { 499 };
        let job = move || run_bill(bill, meter, status, Some("Client hat die Verbindung getrennt".into()));
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(crate::core::endpoints::bind(job));
            }
            Err(_) => job(),
        }
    }
}

fn row(kv: &[(&str, Value)]) -> Row {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

/// Request-Body für Gebühren/Geo aus dem Meter (ent-fees) – der Bill trägt ihn separat;
/// diese Hilfsfunktion existiert nur für die Meter-Strecke ohne Bill-Kontext (Tests).
#[allow(dead_code)]
fn body_for_fees(m: &Meter) -> Option<&Value> { m.fee_body.as_ref() }

/// Die Abrechnung des Streams (Python `finally`-Block in `_stream`).
fn run_bill(b: Bill, meter: Meter, mut status: i64, mut errtxt: Option<String>) {
    let Bill { route, log, t0, messages, up_id, tier, gen_id, ticket, upstream_seen: _, fee_body } = b;
    if meter.finish.as_deref() == Some("error") && status == 200 {
        status = 502;
        errtxt = Some("Fehler-Event im Stream".into());
    }
    let end = now();
    let (pt, ct, src) = bill_tokens(&route, meter.got_usage, meter.pt, meter.ct, meter.chars, status, up_id.as_deref(), messages.as_ref());
    let g0 = meter.start.or(meter.first);
    let gen_s = match (g0, meter.last) {
        (Some(g), Some(l)) if l > g => Some(l - g),
        _ => None,
    };
    let tps_v = if meter.got_usage { tps(ct, gen_s) } else { None }; // nur mit echter Token-Zahl messen
    let stier = match tier.as_deref() {
        Some(t) if t != "standard" => tiers::served(meter.tier.as_deref(), Some(t)),
        _ => "standard".to_string(),
    };
    let b = core::cost::cost_breakdown_r(&route, pt, ct, meter.cached, meter.cache_write, meter.cache_write_1h, Some(t0), false, Some(&stier));
    // Gebühren (ent-fees): aus der (letzten) Usage des Streams – auch bei Abbruch ohne
    // message_delta bleibt stehen, was der Meter gesehen hat (server_tool_use/iterations).
    let (fees, b) = if route.ptype == "anthropic" {
        let geo_f = fee_body.as_ref().map(|b| crate::core::fees::geo_us_factor_of(b).unwrap_or(1.0)).unwrap_or(1.0);
        // H4: Stream-Dauer (end − t0) als Untergrenze der Code-Execution-Zeit.
        let f = super::billing::an_fees_d(&route, meter.usage.clone().as_ref(), fee_body.as_ref(), Some(t0), geo_f, Some((end - t0).max(0.0)));
        let b = core::cost::apply_fees(b, &f);
        let b = core::cost::apply_geo_us(b, geo_f);
        (f, b)
    } else { (crate::core::fees::Fees::default(), b) };
    let b = core::floor_upstream(b, meter.upstream_cost);
    if src == "pending" {
        // keine usage (Abbruch/Fehler) → echte Kosten holt reconcile über OpenRouter /generation
        db::ex(
            "INSERT OR IGNORE INTO cost_checks(gen_id, upstream_gen, route_id, charged, created_at) VALUES(?,?,?,?,?)",
            &[&gen_id, &up_id, &route.route_id, &b.total, &now()],
        );
    }
    let mut kw = log;
    kw.insert("prompt_tokens".into(), json!(pt));
    kw.insert("completion_tokens".into(), json!(ct));
    kw.insert("status".into(), json!(status));
    kw.insert("tool_calls".into(), json!(meter.tools));
    kw.insert("service_tier".into(), json!(stier));
    kw.insert("cost_src".into(), json!(src));
    kw.insert("upstream_cost".into(), meter.upstream_cost.map(Value::from).unwrap_or(Value::Null));
    kw.extend(cost_cols(&b));
    kw.extend(fees.cols());
    kw.insert("latency_ms".into(), json!(((end - t0) * 1000.0) as i64));
    kw.insert("ttft_ms".into(), meter.first.map(|f| json!(((f - t0) * 1000.0) as i64)).unwrap_or(Value::Null));
    kw.insert("gen_ms".into(), gen_s.filter(|g| *g != 0.0).map(|g| json!((g * 1000.0) as i64)).unwrap_or(Value::Null));
    kw.insert("tps".into(), tps_v.map(Value::from).unwrap_or(Value::Null));
    kw.insert("finish_reason".into(), meter.finish.clone().map(Value::from).unwrap_or(Value::Null));
    kw.insert("error".into(), errtxt.map(Value::from).unwrap_or(Value::Null));
    core::record_usage(kw);
    core::live::live_end(&gen_id, row(&[("tokens", json!(ct)), ("tps", tps_v.map(Value::from).unwrap_or(Value::Null)), ("status", json!(status))]));
    core::release(ticket);
}

/// Parameter für den Stream einer Route.
pub struct StreamIn {
    pub resp_headers_tier: Option<String>,
    pub in_fmt: String,
    pub slug: String,
    pub want_usage: bool,
    pub exclude: bool,
    pub via_resp: bool,
    pub uid: Option<i64>,
    pub bill: Bill,
}

fn make_conv(in_fmt: &str, route: &Route, slug: &str, gen_id: &str, want_usage: bool, exclude: bool) -> Box<dyn StreamConv + Send> {
    let label = plabel(route);
    match (route.ptype == "anthropic", in_fmt == "anthropic") {
        (true, true) => Box::new(tr::AnToAnStream::new(slug, gen_id)),
        (true, false) => Box::new(tr::AnToOaStream::new(slug, gen_id, want_usage, Some(&label))),
        (false, true) => Box::new(tr::OaToAnStream::new(slug, gen_id)),
        (false, false) => Box::new(tr::OaToOaStream::new(slug, gen_id, OaOpts { include_usage: want_usage, exclude, provider: Some(&label) })),
    }
}

/// Streaming-Antwort: Chunk für Chunk durchreichen, Messung über den Meter, Abrechnung nach dem letzten Chunk.
pub fn stream_response(src: ByteStream, si: StreamIn) -> Response {
    let StreamIn { resp_headers_tier, in_fmt, slug, want_usage, exclude, via_resp, uid, bill } = si;
    let route = bill.route.clone();
    let gen_id = bill.gen_id.clone();
    let t0 = bill.t0;
    let mut m = Meter::new(t0);
    m.tier = resp_headers_tier;
    if route.ptype == "openrouter" {
        m.or_fee = Some(crate::core::or_factor(route.or_fee));
    }
    let meter = Arc::new(Mutex::new(m));
    let mut events: EvStream = if route.ptype == "kiro" {
        let es = kiro::oa_events(src, slug.clone(), route.context_length, route.powner.is_none());
        Box::pin(es.map(|d| Ok((None, d)))) as Pin<Box<dyn Stream<Item = Result<Ev, String>> + Send>>
    } else {
        sse_events(src)
    };
    if via_resp {
        events = responses_events(events);
    }
    let mut conv = make_conv(&in_fmt, &route, &slug, &gen_id, want_usage, exclude);
    let pname = route.pname.clone();
    // Guard VOR async_stream! bauen und als Arc mitnehmen: bricht der Client vor dem
    // ersten Poll ab (Stream wird nie angefangen), fällt das Arc auf 0 und Drop gibt
    // Ticket/Live frei – früher enthielt der Generator `guard` und wurde dann nie
    // konstruiert (async_stream baut den Body erst beim ersten Poll) → Slot-Leck.
    let guard = Arc::new(Mutex::new(Guard { bill: Some(bill), meter: meter.clone(), started: false }));
    let gid = gen_id.clone();
    let guard2 = guard.clone();
    let body_stream = async_stream::stream! {
        // Erst der erste Poll zählt: Ein nie gepollter Stream (Client vor dem ersten Byte weg) darf
        // ohne Upstream-Event keine 499-Buchung auslösen (s. Guard::drop) – upstream_seen bleibt maßgeblich.
        guard2.lock().started = true;
        // `guard2` lebt im Stream-Future; bei Abbruch/Drop vor dem Ende räumt `Guard::drop` auf.
        let mut rec = Recorder::new(uid);
        let mut live = { let g = gid.clone(); move |n: i64| core::live::live_tick(&g, n) };
        let mut status = 200i64;
        let mut errtxt: Option<String> = None;
        if via_resp { meter.lock().start = Some(now()); }
        let out = { let mut m = meter.lock(); let mut ctx = Ctx { meter: &mut m, live: &mut live, rec: &mut rec, now: now() }; conv.start(&mut ctx) };
        for c in out { yield Ok::<Bytes, std::io::Error>(Bytes::from(c)); }
        loop {
            match events.next().await {
                None => {
                    let out = { let mut m = meter.lock(); let mut ctx = Ctx { meter: &mut m, live: &mut live, rec: &mut rec, now: now() }; conv.finish(&mut ctx) };
                    for c in out { yield Ok(Bytes::from(c)); }
                    break;
                }
                Some(Ok((ev, data))) => {
                    let out = {
                        let t = now();
                        let mut m = meter.lock();
                        if m.start.is_none() { m.start = Some(t); }
                        let mut ctx = Ctx { meter: &mut m, live: &mut live, rec: &mut rec, now: t };
                        conv.push(ev.as_deref(), &data, &mut ctx)
                    };
                    for c in out { yield Ok(Bytes::from(c)); }
                    if conv.done() {
                        let out = { let mut m = meter.lock(); let mut ctx = Ctx { meter: &mut m, live: &mut live, rec: &mut rec, now: now() }; conv.finish(&mut ctx) };
                        for c in out { yield Ok(Bytes::from(c)); }
                        break;
                    }
                }
                Some(Err(name)) => {
                    let t = format!("Stream abgebrochen: {name}");
                    status = 502;
                    let frame = if in_fmt == "anthropic" {
                        tr::sse(&json!({"type": "error", "error": {"type": "api_error", "message": t}}), Some("error"))
                    } else {
                        tr::sse(&json!({"error": {"message": t, "code": 502}}), None)
                    };
                    errtxt = Some(t);
                    yield Ok(Bytes::from(frame));
                    break;
                }
            }
        }
        // Abrechnung erst jetzt – alle Chunks sind schon beim Client
        let job = guard2.lock().take(status, errtxt);
        if let Some(job) = job {
            let _ = db::blocking(job).await;
        }
    };
    let mut b = Response::builder()
        .status(200)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no")
        .header("x-generation-id", gen_id.as_str());
    if let Ok(v) = axum::http::HeaderValue::from_bytes(pname.as_bytes()) {
        b = b.header("x-llmrouter-provider", v);
    }
    if let Some(g) = crate::core::geo::route_geo(&route) {
        b = b.header("x-llmrouter-geo", g);
    }
    b.body(Body::from_stream(body_stream)).unwrap_or_default()
}

/// Gespeicherte Antwort als Stream ausspielen (Cache-Treffer, Cache-Miss mit stream=true).
pub fn replay_stream(chunks: Vec<Vec<u8>>, headers: &[(String, String)]) -> Response {
    let mut b = Response::builder().status(200).header("content-type", "text/event-stream; charset=utf-8");
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (axum::http::HeaderName::from_bytes(k.as_bytes()), axum::http::HeaderValue::from_str(v)) {
            b = b.header(n, val);
        }
    }
    let s = stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, std::io::Error>(Bytes::from(c))));
    b.body(Body::from_stream(s)).unwrap_or_default()
}

#[allow(dead_code)]
fn _reply_type(_: Reply) {}
