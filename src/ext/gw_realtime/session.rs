//! WebSocket-Sitzung: axum-Client ↔ tokio-tungstenite-Upstream, ohne Pufferung, mit Abrechnung je response.done.
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsErr, Message as TMsg};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::guard::{RtGuard, Verdict};
use super::price::{Prices, cost_of, minute_cost, sanitize_for, transcription_cost};
use super::{Checked, DRAIN_S, MAX_SECONDS, RECHECK_S, Variant, err_event, limits_ok, ws_url_for};
use crate::core;
use crate::db::{Row, RowExt};
use crate::ext::v3::output_guard;

type Up = WebSocketStream<MaybeTlsStream<TcpStream>>;
type UpTx = SplitSink<Up, TMsg>;
type UpRx = SplitStream<Up>;
type ClTx = tokio::sync::Mutex<SplitSink<WebSocket, Message>>;

#[derive(Default)]
struct Inner {
    open: HashMap<String, Instant>,
    billed: HashSet<String>,
    stop: Option<String>,
    /// Minute-Tarif: Sitzungszeit serverseitig (aktiv/Standby), Start = Verbindungsaufbau.
    started: Option<Instant>,
    standby_since: Option<Instant>,
    active_s: f64,
    standby_s: f64,
    /// Bereits gebuchte kumulierte Sekunden (K1: Delta-Buchung ohne Rundungs-Akkumulation).
    booked_active_s: f64,
    booked_standby_s: f64,
    billed_seq: u64,
}

struct Shared {
    key: Row,
    user: Row,
    rt: Row,
    prices: Prices,
    variant: Variant,
    fee: f64,
    inner: Mutex<Inner>,
    /// `None`: Output-Guardrails sind aus.
    guard: Option<Mutex<RtGuard>>,
}

fn s(v: Option<&Value>) -> String {
    match v {
        Some(Value::Null) | None => String::new(),
        Some(x) => crate::proxy::util::pystr(x),
    }
}

fn cut(x: &str, n: usize) -> String {
    x.chars().take(n).collect()
}

impl Shared {
    fn base_row(&self) -> Row {
        let mut m = Row::new();
        m.insert("user_id".into(), json!(self.user.i64("id")));
        m.insert("key_id".into(), json!(self.key.i64("id")));
        m.insert("model".into(), json!(self.rt.str("slug")));
        m.insert("provider".into(), json!(self.rt.str("pname")));
        m.insert("upstream_model".into(), json!(self.rt.str("upstream_model")));
        m.insert("api_format".into(), json!("realtime"));
        m.insert("stream".into(), json!(1));
        m
    }

    fn open_len(&self) -> usize {
        self.inner.lock().map(|i| i.open.len()).unwrap_or(0)
    }

    fn variant(&self) -> Variant {
        self.variant
    }

    fn is_minute(&self) -> bool {
        self.prices.kind != "tokens"
    }

    /// Sitzungszeit bis `jetzt` in (aktiv, Standby) Sekunden – nur Minute-Tarife.
    /// `&mut Inner`, damit der laufende Abschnitt in den Zaehler wandert (kein Doppelzaehlen).
    fn accrue(&self, i: &mut Inner) {
        if !self.is_minute() {
            return;
        }
        let now = Instant::now();
        if let Some(t) = i.standby_since {
            i.standby_s += now.duration_since(t).as_secs_f64();
            i.standby_since = Some(now);
        } else if let Some(t) = i.started {
            // Aktiver Abschnitt laeuft seit `started`, solange kein Standby offen ist:
            // wir zaehlen inaktiv laufend mit (started bleibt der letzte Buchungs-Anker).
            i.active_s += now.duration_since(t).as_secs_f64();
            i.started = Some(now);
        }
    }

    /// Standby beginnen/enden (Inference pausiert). Events: session.paused / session.resumed.
    fn set_standby(&self, on: bool) {
        if !self.is_minute() || self.prices.kind != "live_minutes" {
            return;
        }
        let Ok(mut i) = self.inner.lock() else { return };
        self.accrue(&mut i);
        if on {
            if i.standby_since.is_none() {
                i.standby_since = Some(Instant::now());
            }
        } else if i.standby_since.take().is_some() {
            i.started = Some(Instant::now());
        }
    }

    /// Minute-Sitzung laufend als Delta der kumulierten Kosten buchen (K1).
    /// Kumulierte Sekunden aufrunden, daraus kumulierte Kosten, minus bereits gebucht –
    /// keine Rundungs-Akkumulation, nie eine Minute gratis. Tick = Delta, Ende = Rest.
    fn book_minutes(&self, reason: &str) {
        self.book_minutes_inner(reason, false);
    }

    fn book_minutes_final(&self, reason: &str) {
        self.book_minutes_inner(reason, true);
    }

    fn book_minutes_inner(&self, reason: &str, final_: bool) {
        if !self.is_minute() {
            return;
        }
        let fr = cut(reason, 30);
        let (total, prev, d_prompt, d_standby, latency_ms) = {
            let Ok(mut i) = self.inner.lock() else { return };
            self.accrue(&mut i);
            let Some(total_c) = minute_cost(self.prices.kind, self.prices.per_minute, self.prices.per_standby_minute, i.active_s, i.standby_s, self.fee) else { return };
            let prev_c = minute_cost(self.prices.kind, self.prices.per_minute, self.prices.per_standby_minute, i.booked_active_s, i.booked_standby_s, self.fee);
            let prev_cost = prev_c.as_ref().map(|c| c.cost).unwrap_or(0.0);
            let prev_pt = prev_c.as_ref().map(|c| c.prompt_tokens).unwrap_or(0);
            let prev_ct = prev_c.as_ref().map(|c| c.completion_tokens).unwrap_or(0);
            let delta = total_c.cost - prev_cost;
            if delta <= 0.0 {
                return;
            }
            let _ = final_;
            let (dp, ds) = ((total_c.prompt_tokens - prev_pt).max(0), (total_c.completion_tokens - prev_ct).max(0));
            let lat = ((i.active_s + i.standby_s) * 1000.0) as i64;
            i.booked_active_s = i.active_s;
            i.booked_standby_s = i.standby_s;
            (delta, prev_cost, dp, ds, lat)
        };
        let _ = prev;
        let mut row = self.base_row();
        row.insert("status".into(), json!(200));
        row.insert("latency_ms".into(), json!(latency_ms));
        row.insert("finish_reason".into(), if fr.is_empty() { Value::Null } else { json!(fr) });
        row.insert("prompt_tokens".into(), json!(d_prompt));
        row.insert("completion_tokens".into(), json!(d_standby));
        row.insert("cached_tokens".into(), json!(0));
        row.insert("cost_input".into(), json!(total));
        row.insert("cost_cache_read".into(), json!(0.0));
        row.insert("cost_output".into(), json!(0.0));
        row.insert("cost".into(), json!(total));
        core::record_usage(row);
    }

    /// Eine Abrechnung als usage-Zeile schreiben.
    fn book(&self, ev: &Value, response: bool) {
        if self.is_minute() {
            // Minute-Tarife buchen nur ueber Sitzungszeit (book_minutes) – nie ueber Tokens.
            return;
        }
        let (rid, t0, c, fr): (String, Option<Instant>, _, Option<String>) = if response {
            let r = ev.get("response").filter(|v| crate::proxy::util::truthy(Some(v)));
            let raw_id = s(r.and_then(|r| r.get("id")));
            // H6: leere response.id bekommt einen eindeutigen Schluessel (Zaehler+Zeit),
            // damit nicht alle Antworten ohne ID auf "" kollidieren (Dedup).
            let t0 = {
                let Ok(mut i) = self.inner.lock() else { return };
                let rid_key = if raw_id.is_empty() {
                    i.billed_seq = i.billed_seq.wrapping_add(1);
                    format!("noid:{}:{}", i.billed_seq, crate::db::now() as i64)
                } else {
                    raw_id.clone()
                };
                if i.billed.contains(&rid_key) {
                    return;
                }
                i.billed.insert(rid_key.clone());
                i.open.remove(&raw_id)
            };
            let rid = if raw_id.is_empty() {
                let Ok(mut i) = self.inner.lock() else { return };
                i.billed_seq = i.billed_seq.wrapping_add(1);
                format!("noid:{}", i.billed_seq)
            } else {
                raw_id
            };
            let usage = r.and_then(|r| r.get("usage")).cloned().unwrap_or(Value::Null);
            let fr = cut(&s(r.and_then(|r| r.get("status"))), 30);
            (rid, t0, cost_of(&usage, &self.prices, self.fee), (!fr.is_empty()).then_some(fr))
        } else {
            let Some(c) = transcription_cost(ev.get("usage"), &self.prices, self.fee) else { return };
            (format!("{}:transcription", cut(&s(ev.get("item_id")), 60)), None, c, Some("transcription".into()))
        };
        let mut row = self.base_row();
        let gid = cut(&rid, 100);
        row.insert("gen_id".into(), if gid.is_empty() { Value::Null } else { json!(gid) });
        row.insert("status".into(), json!(200));
        row.insert("latency_ms".into(), t0.map(|t| json!(t.elapsed().as_millis() as i64)).unwrap_or(Value::Null));
        row.insert("finish_reason".into(), fr.map(Value::from).unwrap_or(Value::Null));
        row.insert("prompt_tokens".into(), json!(c.prompt_tokens));
        row.insert("completion_tokens".into(), json!(c.completion_tokens));
        row.insert("cached_tokens".into(), json!(c.cached_tokens));
        row.insert("cost_input".into(), json!(c.cost_input));
        row.insert("cost_cache_read".into(), json!(c.cost_cache_read));
        row.insert("cost_output".into(), json!(c.cost_output));
        row.insert("cost".into(), json!(c.cost));
        core::record_usage(row);
    }

    /// Upstream-Nachricht auswerten (ganze Nachricht durchsuchen – Feldreihenfolge ist nicht garantiert).
    fn on_upstream(&self, m: &str) {
        // Minute-Tarife: Standby-Umschaltung auch aus Server-Events uebernehmen.
        if self.is_minute()
            && (m.contains("session.paused") || m.contains("session.resumed"))
            && let Ok(ev) = serde_json::from_str::<Value>(m)
        {
            match ev.get("type").and_then(Value::as_str) {
                Some("session.paused") => self.set_standby(true),
                Some("session.resumed") => self.set_standby(false),
                _ => {}
            }
        }
        if !m.contains("response.done") && !m.contains("response.created") && !m.contains("transcription.completed") {
            return;
        }
        let Ok(ev) = serde_json::from_str::<Value>(m) else { return };
        match ev.get("type").and_then(Value::as_str) {
            Some("response.created") => {
                let rid = s(ev.get("response").and_then(|r| r.get("id")));
                if let Ok(mut i) = self.inner.lock() {
                    i.open.insert(rid, Instant::now());
                }
            }
            Some("response.done") => {
                self.book(&ev, true);
                let (ok, why) = limits_ok(&self.key, &self.user);
                if !ok
                    && let Ok(mut i) = self.inner.lock() {
                        i.stop = Some(why);
                    }
            }
            Some("conversation.item.input_audio_transcription.completed") => self.book(&ev, false),
            _ => {}
        }
    }

    /// Was der Client von einem Event des Anbieters bekommt.
    fn deliver(&self, raw: &str) -> Verdict {
        match &self.guard {
            Some(g) => g.lock().unwrap_or_else(|e| e.into_inner()).event(raw),
            None => Verdict { send: vec![raw.to_string()], ..Default::default() },
        }
    }

    fn stopped(&self) -> bool {
        self.inner.lock().map(|i| i.stop.is_some()).unwrap_or(false)
    }
}

/// Prüft eingehende Realtime-Client-Nachrichten gegen aktive PII-/Blocked-Term-/Längen-Guardrails.
fn check_c2u_guardrails(user: &Row, key: &Row, raw: &str) -> Result<Option<String>, String> {
    if crate::ext::gw_guard::store::rows().is_empty() {
        return Ok(None);
    }
    let cfg = crate::ext::gw_guard::config::effective(Some(user), Some(key));
    if !crate::ext::gw_guard::config::active(&cfg) {
        return Ok(None);
    }
    let Ok(mut v) = serde_json::from_str::<Value>(raw) else {
        return Ok(None);
    };
    let mut changed = false;
    let mut total_chars = 0usize;
    let mut block_kinds: Vec<String> = Vec::new();
    let mut mask_kinds: Vec<String> = Vec::new();
    for (k, act) in &cfg.pii {
        if act == "block" {
            block_kinds.push(k.clone());
        } else if act == "mask" {
            mask_kinds.push(k.clone());
        }
    }
    let block_refs: Vec<&str> = block_kinds.iter().map(String::as_str).collect();
    let mask_refs: Vec<&str> = mask_kinds.iter().map(String::as_str).collect();
    let terms_low: Vec<String> = cfg.blocked_terms.iter().map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty()).collect();

    fn walk_text(
        val: &mut Value,
        total_chars: &mut usize,
        max_chars: Option<i64>,
        terms: &[String],
        block_kinds: &[&str],
        mask_kinds: &[&str],
        changed: &mut bool,
    ) -> Result<(), String> {
        match val {
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if matches!(k.as_str(), "text" | "instructions" | "transcript" | "output" | "arguments")
                        && let Some(s) = x.as_str().map(str::to_string)
                    {
                        *total_chars += s.chars().count();
                        if let Some(mx) = max_chars && *total_chars as i64 > mx {
                            return Err(format!("Guardrail: Eingabe zu lang ({total_chars} > {mx} Zeichen)."));
                        }
                        let low = s.to_lowercase();
                        for t in terms {
                            if low.contains(t) {
                                return Err("Guardrail: Nachricht enthält einen gesperrten Begriff.".into());
                            }
                        }
                        if !block_kinds.is_empty() {
                            let (_, hits) = crate::ext::gw_guard::pii::scan(&s, block_kinds);
                            if !hits.is_empty() {
                                return Err("Guardrail: Nachricht enthält blockierte sensible Daten (PII).".into());
                            }
                        }
                        if !mask_kinds.is_empty() {
                            let (masked, hits) = crate::ext::gw_guard::pii::scan(&s, mask_kinds);
                            if !hits.is_empty() {
                                *x = Value::String(masked);
                                *changed = true;
                            }
                        }
                    } else {
                        walk_text(x, total_chars, max_chars, terms, block_kinds, mask_kinds, changed)?;
                    }
                }
            }
            Value::Array(a) => {
                for x in a.iter_mut() {
                    walk_text(x, total_chars, max_chars, terms, block_kinds, mask_kinds, changed)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    walk_text(&mut v, &mut total_chars, cfg.max_input_chars, &terms_low, &block_refs, &mask_refs, &mut changed)?;
    if changed {
        Ok(serde_json::to_string(&v).ok())
    } else {
        Ok(None)
    }
}

/// Fehlerevent senden und mit Code schließen (Grund höchstens 120 Byte).
async fn reject(tx: &ClTx, msg: &str, code: &str, close: u16) {
    let mut reason = String::new();
    for ch in msg.chars() {
        if reason.len() + ch.len_utf8() > 120 {
            break;
        }
        reason.push(ch);
    }
    let mut t = tx.lock().await;
    if t.send(Message::Text(err_event(msg, code).into())).await.is_ok() {
        let _ = t.send(Message::Close(Some(CloseFrame { code: close, reason: reason.into() }))).await;
    }
}

/// Höchstens so viele gleichzeitig offene Antworten je Sitzung (R5-3).
const MAX_OPEN_RESPONSES: usize = 4;

/// JSON in einem Binär-Frame gilt wie ein Text-Frame, sonst käme es an allen Prüfungen vorbei.
fn json_text(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b).ok().filter(|t| serde_json::from_str::<Value>(t).is_ok_and(|v| v.is_object()))
}

/// Client → Upstream. Rückgabe immer "client" (Ende, Abbruch oder Sendefehler).
/// `cancels`: Antworten, die der Output-Guard gesperrt hat.
async fn c2u(rx: &mut SplitStream<WebSocket>, cl_tx: &ClTx, up_tx: &mut UpTx, mut cancels: UnboundedReceiver<String>, sh: &Shared) -> &'static str {
    loop {
        let msg = tokio::select! {
            m = rx.next() => m,
            Some(id) = cancels.recv() => {
                if up_tx.send(TMsg::Text(json!({"type": "response.cancel", "response_id": id}).to_string().into())).await.is_err() {
                    return "client";
                }
                continue;
            }
        };
        let msg = match msg {
            Some(Ok(Message::Binary(b))) => match json_text(&b) {
                Some(t) => Some(Ok(Message::Text(t.into()))),
                None => Some(Ok(Message::Binary(b))),
            },
            m => m,
        };
        match msg {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return "client",
            Some(Ok(Message::Text(t))) => {
                // R5-3: offene Antworten pro Sitzung deckeln
                let creates = serde_json::from_str::<Value>(t.as_str())
                    .ok()
                    .and_then(|v| v.get("type").and_then(Value::as_str).map(|x| x == "response.create"))
                    .unwrap_or(false);
                if creates && sh.open_len() >= MAX_OPEN_RESPONSES {
                    if cl_tx
                        .lock()
                        .await
                        .send(Message::Text(err_event("Zu viele offene Antworten in dieser Sitzung", "rate_limit_exceeded").into()))
                        .await
                        .is_err()
                    {
                        return "client";
                    }
                    continue;
                }
                // Client-gesendete session.paused/session.resumed dürfen den Standby-Tarif
                // nicht selbst umschalten (Billing-Downgrade-Schutz); nur echte Server-Events
                // in `on_upstream()` schalten den Standby-Modus.
                let (out, warn) = sanitize_for(t.as_str(), sh.prices.kind == "tokens");
                if let Some(w) = warn
                    && cl_tx.lock().await.send(Message::Text(err_event(&w, "llmrouter_feature_disabled").into())).await.is_err() {
                        return "client";
                    }
                if let Some(o) = out {
                    let final_out = match check_c2u_guardrails(&sh.user, &sh.key, &o) {
                        Ok(Some(masked)) => masked,
                        Ok(None) => o,
                        Err(msg) => {
                            if cl_tx.lock().await.send(Message::Text(err_event(&msg, "content_filter").into())).await.is_err() {
                                return "client";
                            }
                            continue;
                        }
                    };
                    if up_tx.send(TMsg::Text(final_out.into())).await.is_err() {
                        return "client";
                    }
                }
            }
            Some(Ok(Message::Binary(b))) => {
                if up_tx.send(TMsg::Binary(b)).await.is_err() {
                    return "client";
                }
            }
            Some(Ok(_)) => {}
        }
    }
}

/// Upstream → Client. "upstream" bei Ende/Fehler, "limit" wenn nach einer Abrechnung ein Limit greift, "guard" wenn der
/// Output-Guard die Sitzung beendet.
async fn u2c(rx: &mut UpRx, cl_tx: &ClTx, cancels: UnboundedSender<String>, sh: &Shared) -> &'static str {
    loop {
        let msg = match rx.next().await {
            None | Some(Err(_)) | Some(Ok(TMsg::Close(_))) => return "upstream",
            Some(Ok(m)) => m,
        };
        let raw = match &msg {
            TMsg::Text(t) => Some(t.as_str()),
            TMsg::Binary(b) => json_text(b),
            _ => continue,
        };
        if let Some(raw) = raw {
            sh.on_upstream(raw);
            let v = sh.deliver(raw);
            for t in v.send {
                if cl_tx.lock().await.send(Message::Text(t.into())).await.is_err() {
                    return "upstream";
                }
            }
            if let Some(id) = v.cancel {
                let _ = cancels.send(id);
            }
            if v.stop {
                return "guard";
            }
        } else if let TMsg::Binary(b) = msg
            && cl_tx.lock().await.send(Message::Binary(b)).await.is_err()
        {
            return "upstream";
        }
        if sh.stopped() {
            return "limit";
        }
    }
}

async fn connect(c: &Checked, beta: bool) -> Result<Up, (String, Option<u16>)> {
    let base_raw = c.rt.str("base_url");
    let bu = url::Url::parse(base_raw).map_err(|_| ("InvalidURL".to_string(), None))?;
    if crate::net::public::check_url(&bu).is_err() {
        return Err(("BlockedURL".to_string(), Some(403)));
    }
    let host = bu.host_str().ok_or(("InvalidURL".to_string(), None))?;
    let lookup_host_s = host.trim_start_matches('[').trim_end_matches(']');
    let port = bu.port_or_known_default().unwrap_or(if bu.scheme() == "https" { 443 } else { 80 });
    // DNS-Rebinding-Schutz: einmalig auflösen, jede IP prüfen und direkt zur geprüften SocketAddr verbinden!
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((lookup_host_s, port)),
    )
    .await
    .map_err(|_| ("TimeoutError".to_string(), None))?
    .map_err(|_| ("OSError".to_string(), None))?
    .collect();
    if addrs.is_empty() {
        return Err(("OSError".to_string(), None));
    }
    let free = crate::net::public::host_allowed(host);
    if addrs.iter().any(|a| !crate::net::public::addr_ok(a.ip(), free)) {
        return Err(("BlockedURL".to_string(), Some(403)));
    }
    let safe_addr = addrs[0];
    let url = ws_url_for(base_raw, c.rt.str("upstream_model"), c.variant);
    let mut req = url.as_str().into_client_request().map_err(|_| ("InvalidURL".to_string(), None))?;
    let key = match crate::proxy::credentials::fixed_key(c.rt.i64("provider_id"), c.rt.opt_str("api_key_enc")).await {
        Ok(k) => k,
        Err(why) => return Err((why, Some(502))),
    };
    if let Ok(v) = format!("Bearer {key}").parse() {
        req.headers_mut().insert("Authorization", v);
    }
    if beta {
        req.headers_mut().insert("OpenAI-Beta", "realtime=v1".parse().map_err(|_| ("InvalidHeader".to_string(), None))?);
    }
    let cfg = WebSocketConfig::default().max_message_size(Some(32 << 20)).max_frame_size(Some(32 << 20));
    let tcp = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(safe_addr))
        .await
        .map_err(|_| ("TimeoutError".to_string(), None))?
        .map_err(|_| ("OSError".to_string(), None))?;
    match tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::client_async_tls_with_config(req, tcp, Some(cfg), None),
    )
    .await
    {
        Err(_) => Err(("TimeoutError".into(), None)),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(WsErr::Http(r))) => Err(("InvalidStatus".into(), Some(r.status().as_u16()))),
        Ok(Err(WsErr::Io(_))) => Err(("OSError".into(), None)),
        Ok(Err(_)) => Err(("InvalidHandshake".into(), None)),
    }
}

/// Einstieg nach dem Upgrade: prüfen, Upstream verbinden, Sitzung führen.
pub async fn run(sock: WebSocket, res: Result<Checked, (String, &'static str)>, beta: bool) {
    let (cl_tx, cl_rx) = sock.split();
    let cl_tx: ClTx = tokio::sync::Mutex::new(cl_tx);
    let mut c = match res {
        Ok(c) => c,
        Err((m, code)) => return reject(&cl_tx, &m, code, 1008).await,
    };
    let _conn_guard = c.conn_guard.take();
    let t_start = Instant::now();
    session(cl_tx, cl_rx, c, beta, t_start).await;
}

async fn session(cl_tx: ClTx, mut cl_rx: SplitStream<WebSocket>, c: Checked, beta: bool, t_start: Instant) {
    let up = match connect(&c, beta).await {
        Ok(u) => u,
        Err((name, st)) => {
            let mut row = Row::new();
            row.insert("user_id".into(), json!(c.user.i64("id")));
            row.insert("key_id".into(), json!(c.key.i64("id")));
            row.insert("model".into(), json!(c.rt.str("slug")));
            row.insert("provider".into(), json!(c.rt.str("pname")));
            row.insert("upstream_model".into(), json!(c.rt.str("upstream_model")));
            row.insert("api_format".into(), json!("realtime"));
            row.insert("stream".into(), json!(1));
            row.insert("status".into(), json!(502));
            row.insert("cost".into(), json!(0));
            row.insert("prompt_tokens".into(), json!(0));
            row.insert("completion_tokens".into(), json!(0));
            let what = st.map(|x| x.to_string()).unwrap_or(name);
            row.insert("error".into(), json!(format!("Upstream-Verbindung fehlgeschlagen ({what})")));
            core::record_usage(row);
            let suffix = st.map(|x| format!(" (HTTP {x})")).unwrap_or_default();
            return reject(&cl_tx, &format!("Realtime-Anbieter nicht erreichbar oder hat abgelehnt{suffix}"), "upstream_error", 1011).await;
        }
    };
    core::key::touch_key(c.key.i64("id"));
    let fee = c.rt.opt_f64("fee_pct").unwrap_or(5.5);
    let variant = c.variant;
    let mut inner = Inner::default();
    if c.prices.kind != "tokens" {
        inner.started = Some(Instant::now());
    }
    // Externe Ausgabe-Regeln koennen im Realtime-Strom nicht abschnittsweise laufen:
    // Session ablehnen statt ungeprueft zu streamen (fail-closed).
    if crate::ext::v3::ext_guardrails::has_output_rules(c.user.i64("id")) {
        let _ = reject(&cl_tx, "Externe Ausgabe-Guardrails werden für Realtime nicht unterstützt – Session abgelehnt", "guardrail_unsupported", 1008).await;
        return;
    }
    let guard = output_guard::enabled().then(|| Mutex::new(RtGuard::new(output_guard::terms(&c.user, &c.key))));
    let sh = Shared { key: c.key, user: c.user, rt: c.rt, prices: c.prices, variant, fee, inner: Mutex::new(inner), guard };
    let (mut up_tx, mut up_rx) = up.split();
    // GPT-Live startet offiziell mit `session.start` (Modell im Body, kein Query-Parameter).
    // Der Client sieht denselben Ablauf wie bei Token-Sitzungen (session.created des Upstreams
    // bzw. session.started) – wir senden nur die Start-Nachricht an den Anbieter.
    if variant == Variant::Live {
        let start = json!({"type": "session.start", "session": {"model": sh.rt.str("upstream_model")}});
        if up_tx.send(TMsg::Text(start.to_string().into())).await.is_err() {
            sh.book_minutes("upstream_error");
            return;
        }
        debug_assert!(sh.variant() == Variant::Live);
    }
    // Transkriptions-Sessions (Minute-Tarif): vor der ersten Nachricht die Session-Form setzen,
    // damit der Anbieter die Transkription des Upstream-Modells nutzt (offizielle Doku).
    if variant == Variant::Transcription || variant == Variant::Translate {
        let _ = up_tx.send(TMsg::Text(r#"{"type":"session.update","session":{"type":"transcription"}}"#.into())).await;
    }
    let remaining = Duration::from_secs(MAX_SECONDS.load(std::sync::atomic::Ordering::Relaxed)).saturating_sub(t_start.elapsed()).max(Duration::from_secs(1));
    let deadline = tokio::time::Instant::now() + remaining; // fest: Die Schleife unten läuft bei jeder Prüfung neu an
    let reason = {
        let (cancel_tx, cancel_rx) = tokio::sync::mpsc::unbounded_channel();
        let c2u_f = c2u(&mut cl_rx, &cl_tx, &mut up_tx, cancel_rx, &sh);
        let u2c_f = u2c(&mut up_rx, &cl_tx, cancel_tx, &sh);
        tokio::pin!(c2u_f);
        tokio::pin!(u2c_f);
        // Sperren gelten auch in laufenden Sitzungen: höchstens alle RECHECK_S Sekunden frisch prüfen
        let mut tick = tokio::time::interval(Duration::from_secs(RECHECK_S.load(std::sync::atomic::Ordering::Relaxed).max(1)));
        tick.tick().await; // sofortigen ersten Tick verwerfen
        loop {
            tokio::select! {
                r = &mut c2u_f => break r,
                r = &mut u2c_f => break r,
                _ = tokio::time::sleep_until(deadline) => break "timeout",
                _ = tick.tick() => {
                    // Erst buchen, dann prüfen: So sieht `limits_ok` die Zeit bis jetzt, auch bei Sub-Key- und Monatslimit.
                    sh.book_minutes("limit");
                    let (ok, why) = limits_ok(&sh.key, &sh.user);
                    if !ok {
                        if let Ok(mut i) = sh.inner.lock() {
                            i.stop = Some(why);
                        }
                        break "limit";
                    }
                }
            }
        }
    };
    finish(&cl_tx, &mut up_tx, &mut up_rx, reason, &sh).await;
}

async fn finish(cl_tx: &ClTx, up_tx: &mut UpTx, up_rx: &mut UpRx, reason: &'static str, sh: &Shared) {
    // Laufende Antworten abbrechen und auf response.done warten → OpenAI berechnet sie, wir auch
    if sh.open_len() > 0 && reason != "upstream" && up_tx.send(TMsg::Text(r#"{"type": "response.cancel"}"#.into())).await.is_ok() {
        let deadline = Instant::now() + Duration::from_secs_f64(DRAIN_S);
        while sh.open_len() > 0 {
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(50));
            if Instant::now() >= deadline {
                break;
            }
            match tokio::time::timeout(left, up_rx.next()).await {
                Ok(Some(Ok(TMsg::Text(t)))) => {
                    sh.on_upstream(t.as_str());
                    if reason != "client" {
                        for t in sh.deliver(t.as_str()).send {
                            let _ = cl_tx.lock().await.send(Message::Text(t.into())).await;
                        }
                    }
                }
                Ok(Some(Ok(_))) => {}
                _ => break,
            }
        }
    }
    // Minute-Tarife: Restzeit einmalig buchen (Tick-Deltas + Endrest = volle Sitzung, K1).
    // Bei Token-Tarifen bleibt es bei der response.done-Buchung oben.
    if sh.is_minute() {
        sh.book_minutes_final(reason);
    }
    let open_ids: Vec<String> = sh.inner.lock().unwrap_or_else(|e| e.into_inner()).open.keys().cloned().collect();
    let n = open_ids.len();
    if n > 0 && !sh.is_minute() {
        // H6: Offene Antworten ohne response.done konservativ schätzen statt 0 $.
        // Mindestens: geoeffnete Dauer (s) als Prompt-Sekunden +1 s je Antwort; sonst
        // Reservierungs-Schaetzung aus der Sitzungsdauer. Nie still 0 $ schreiben.
        for rid in &open_ids {
            let opened_at = sh.inner.lock().unwrap_or_else(|e| e.into_inner()).open.get(rid).copied();
            let secs = opened_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(1.0).max(1.0);
            let usage_est = json!({"input_tokens": (secs * 50.0) as i64 + 100, "output_tokens": 50});
            let c = cost_of(&usage_est, &sh.prices, sh.fee);
            let mut row = sh.base_row();
            let gid = cut(rid, 100);
            row.insert("gen_id".into(), if gid.is_empty() { Value::Null } else { json!(gid) });
            row.insert("status".into(), json!(499));
            row.insert("prompt_tokens".into(), json!(c.prompt_tokens));
            row.insert("completion_tokens".into(), json!(c.completion_tokens));
            row.insert("cached_tokens".into(), json!(c.cached_tokens));
            row.insert("cost_input".into(), json!(c.cost_input));
            row.insert("cost_cache_read".into(), json!(c.cost_cache_read));
            row.insert("cost_output".into(), json!(c.cost_output));
            row.insert("cost".into(), json!(c.cost));
            row.insert("error".into(), json!("Antwort ohne response.done beendet – geschaetzt"));
            core::record_usage(row);
        }
    }
    let _ = up_tx.close().await;
    match reason {
        "client" => {}
        "upstream" => {
            let _ = cl_tx.lock().await.send(Message::Close(Some(CloseFrame { code: 1000, reason: "".into() }))).await;
        }
        _ => {
            let why = sh.inner.lock().ok().and_then(|i| i.stop.clone()).unwrap_or_default();
            let max = MAX_SECONDS.load(std::sync::atomic::Ordering::Relaxed);
            let (msg, code, close) = if reason == "timeout" {
                (format!("Verbindung nach {} min beendet (Höchstdauer)", (max / 60).max(1)), "session_expired", 1000)
            } else if reason == "guard" {
                ("Antwort durch Output-Guardrail blockiert".to_string(), "content_filter", 1008)
            } else {
                (why, "limit_exceeded", 1008) // Meldung kommt fertig aus der zentralen Prüfung
            };
            reject(cl_tx, &msg, code, close).await;
        }
    }
}
