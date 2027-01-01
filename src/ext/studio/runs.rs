//! Agent-Loop: Läufe in der DB, Ereignisse mit laufender Nummer, Freigaben,
//! Nachholen verpasster Ereignisse, Abbruch und Neustart-Verhalten.
//!
//! Jeder Modell-Schritt läuft gestreamt über `proxy::handle` (Budget,
//! Guardrails, Buchung wie sonst); Text wird laufend als `delta`/`reasoning`
//! in die DB geschrieben (höchstens alle 60 ms eine Zeile). Werkzeug-Ergebnisse
//! sind fremde Daten: sie werden als `tool`-Nachricht angehängt, nie als
//! System-Text, und je Ergebnis längenbegrenzt. Ereignisse und der Verlauf
//! liegen verschlüsselt in der DB; Leser werden über `Notify` geweckt.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::db::{self, Row, RowExt};
use crate::ext::mcpx::catalog::{self as mcatalog, ToolOutcome, ToolRef};
use crate::proxy::util::{Rsp, Rq};
use crate::state::AppState;

use super::auth::new_id;
use super::cost as scost;

/// Höchste Schritte je Lauf (Standard 8, Obergrenze 25).
pub const MAX_STEPS_HARD: i64 = 25;
/// Längengrenze je Werkzeug-Ergebnis (Zeichen) – fremde Daten nie unbegrenzt.
pub const TOOL_RESULT_MAX: usize = 8000;
/// Höchstzahl gleichzeitiger Läufe je Nutzer (Rest → 429).
pub const MAX_RUNS_PER_USER: i64 = 8; // bis zu vier Modelle nebeneinander, in zwei Chats
/// Wartezeit auf eine menschliche Freigabe (danach gilt der Aufruf als abgelehnt).
pub const APPROVAL_WAIT_S: f64 = 600.0;
/// Einstellung: Freigabe-Schwelle für Medien-Aufträge im Chat (USD, Standard 0.50).
pub const SETTING_CONFIRM_USD: &str = "studio_confirm_usd";
/// Einstellung: höchste Laufkosten, wenn der Aufruf keine Obergrenze setzt (USD, 0 = keine).
pub const SETTING_MAX_RUN_COST: &str = "studio_max_run_cost_usd";
/// Einstellung: Aufbewahrung der Läufe in Tagen (Standard 30, 0 = nie löschen).
pub const SETTING_RUN_RETENTION: &str = "studio_run_retention_days";

/// Freigabe-Schwelle für `router__generate_*` im Chat.
pub fn confirm_threshold() -> f64 {
    db::get_setting(SETTING_CONFIRM_USD).parse::<f64>().ok().filter(|x| *x > 0.0 && x.is_finite()).unwrap_or(0.50)
}

/// Obergrenze der Laufkosten aus den Einstellungen (None = keine).
pub fn max_run_cost_setting() -> Option<f64> {
    db::get_setting(SETTING_MAX_RUN_COST).parse::<f64>().ok().filter(|x| *x > 0.0 && x.is_finite())
}

/// Aufbewahrung der Läufe in Tagen (Einstellung, sonst 30).
pub fn run_retention_days() -> f64 {
    db::get_setting(SETTING_RUN_RETENTION).parse::<f64>().ok().filter(|x| x.is_finite()).map(|x| x.max(0.0)).unwrap_or(30.0)
}

/// Knotenkennung dieses Prozesses (Läufe anderer Knoten beim Start nicht anfassen).
pub fn node_id() -> &'static str {
    static NODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NODE.get_or_init(|| {
        std::env::var("HOSTNAME").ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| format!("node-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]))
    })
    .as_str()
}

static RUN_NOTIFY: std::sync::LazyLock<Notify> = std::sync::LazyLock::new(Notify::new);

fn wake_readers() {
    RUN_NOTIFY.notify_waiters();
}

/// Lauf-Zustand.
pub fn run_row(id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_runs WHERE id=?", &[&id])
}

/// Eigener Lauf (fremd = None → 404 beim Aufrufer).
pub fn own_run(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_runs WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Anzeige-Form eines Laufs (Vertrag: `id` ist die Lauf-ID).
pub fn run_json(r: &Row) -> Value {
    json!({
        "id": r.str("id"), "model": r.str("model"), "status": r.str("status"),
        "max_steps": r.i64("max_steps"), "max_cost_usd": r.opt_f64("max_cost_usd"),
        "spent_usd": r.f64("spent_usd"), "conversation_id": r.opt_str("conversation_id"),
        "error": r.opt_str("error"), "created_at": r.f64("created_at"),
        "updated_at": r.f64("updated_at"), "ended_at": r.opt_f64("ended_at"),
    })
}

/// Ereignis-Form (eine Zeile aus `studio_run_events`; Payload entschlüsselt).
pub fn event_json(r: &Row) -> Value {
    let payload = decode_payload(r);
    json!({"seq": r.i64("seq"), "kind": r.str("kind"), "payload": payload, "created_at": r.f64("created_at")})
}

fn decode_payload(r: &Row) -> Value {
    let enc = r.opt_str("payload_enc").filter(|s| !s.trim().is_empty());
    let text = match enc {
        Some(e) => crate::security::decrypt(Some(e)),
        None => r.str("payload").to_string(),
    };
    if text.trim().is_empty() {
        return json!({});
    }
    serde_json::from_str(&text).unwrap_or_else(|_| json!({}))
}

/// Verlauf eines Laufs (verschlüsselt) lesen.
pub fn load_messages(run_id: &str) -> Value {
    let Some(r) = run_row(run_id) else { return json!([]) };
    let enc = r.opt_str("messages_enc").filter(|s| !s.trim().is_empty());
    let text = match enc {
        Some(e) => crate::security::decrypt(Some(e)),
        None => r.str("messages").to_string(),
    };
    serde_json::from_str(&text).unwrap_or_else(|_| json!([]))
}

fn store_messages(run_id: &str, messages: &Value) {
    let enc = crate::security::encrypt(&messages.to_string());
    db::ex("UPDATE studio_runs SET messages_enc=?, updated_at=? WHERE id=?", &[&enc, &db::now(), &run_id]);
}

/// Ereignisse ab `after` lesen (Nachholen nach Neuladen / zweitem Gerät).
pub fn events_after(run_id: &str, after: i64, limit: i64) -> Vec<Row> {
    db::q(
        "SELECT * FROM studio_run_events WHERE run_id=? AND seq>? ORDER BY seq LIMIT ?",
        &[&run_id, &after.max(0), &limit.clamp(1, 1000)],
    )
}

/// Lauf anlegen (Zustand und Verlauf verschlüsselt in der DB). Gibt die Lauf-ID zurück.
#[allow(clippy::too_many_arguments)]
pub fn create_run(uid: i64, key_id: i64, model: &str, messages: &Value, tools: &[String], max_steps: i64, max_cost: Option<f64>, conversation_id: Option<&str>) -> String {
    let id = new_id("run_");
    let now = db::now();
    let enc = crate::security::encrypt(&messages.to_string());
    db::ex(
        "INSERT INTO studio_runs(id, user_id, key_id, model, status, messages_enc, tools_enabled, max_steps, max_cost_usd, conversation_id, node_id, created_at, updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &id,
            &uid,
            &key_id,
            &model.to_string(),
            &"running",
            &enc,
            &json!(tools).to_string(),
            &max_steps.clamp(1, MAX_STEPS_HARD),
            &max_cost,
            &conversation_id.map(str::to_string),
            &node_id().to_string(),
            &now,
            &now,
        ],
    );
    id
}

/// Ereignis mit nächster Nummer anhängen (Payload verschlüsselt; atomar über MAX+1).
pub fn append_event(run_id: &str, kind: &str, payload: &Value) -> i64 {
    let plain = payload.to_string();
    let enc = crate::security::encrypt(&plain);
    let seq = db::tx(|c| {
        let cur: i64 = c.query_row("SELECT COALESCE(MAX(seq),0) FROM studio_run_events WHERE run_id=?", [run_id], |r| r.get(0)).unwrap_or(0);
        let next = cur + 1;
        c.execute(
            "INSERT INTO studio_run_events(run_id, seq, kind, payload, payload_enc, created_at) VALUES(?,?,?,?,?,?)",
            rusqlite::params![run_id, next, kind, "", enc, db::now()],
        )?;
        Ok::<i64, rusqlite::Error>(next)
    })
    .unwrap_or(0);
    db::ex("UPDATE studio_runs SET updated_at=? WHERE id=?", &[&db::now(), &run_id]);
    if seq > 0 {
        wake_readers();
    }
    seq
}

/// Ausgegebenen Betrag fortschreiben.
fn add_spent(run_id: &str, delta: f64) {
    if delta > 0.0 {
        db::ex("UPDATE studio_runs SET spent_usd=spent_usd+?, updated_at=? WHERE id=?", &[&delta, &db::now(), &run_id]);
    }
}

/// Abbruch vormerken: laufenden Modell-Strom und noch nicht gestartete Werkzeuge stoppen.
pub fn request_cancel(run_id: &str) -> bool {
    let hit = db::ex_count(
        "UPDATE studio_runs SET status='canceled', ended_at=?, updated_at=? WHERE id=? AND status IN ('running','waiting_approval')",
        &[&db::now(), &db::now(), &run_id],
    ) > 0;
    wake_readers();
    hit
}

fn is_canceled(run_id: &str) -> bool {
    run_row(run_id).is_none_or(|r| r.str("status") == "canceled")
}

/// Kehrt zurück, sobald der Lauf abgebrochen ist (sofort auf diesem Knoten, sonst binnen einer halben Sekunde).
async fn canceled(run_id: &str) {
    loop {
        let wake = RUN_NOTIFY.notified();
        if is_canceled(run_id) {
            return;
        }
        let _woken = tokio::time::timeout(Duration::from_millis(500), wake).await;
    }
}

/// Beim Serverstart: Läufe dieses Knotens als unterbrochen markieren, nie von selbst wiederholen (sie haben schon Geld
/// gekostet). Läufe verschwundener Knoten (Container mit neuem Namen) erkennt man daran, dass sich nichts mehr rührt.
pub fn mark_interrupted_on_start() {
    let stale = db::now() - APPROVAL_WAIT_S - 300.0;
    for r in db::q("SELECT id FROM studio_runs WHERE status IN ('running','waiting_approval') AND (node_id=? OR updated_at<?)", &[&node_id().to_string(), &stale]) {
        finish_run(r.str("id"), "interrupted", Some(("interrupted".into(), "Der Server wurde neu gestartet, der Lauf wurde nicht fortgesetzt".into())));
    }
}

/// Läufe nach Aufbewahrung aufräumen (beendete Läufe älter als die Grenze).
pub fn prune_old_runs() {
    let days = run_retention_days();
    if days <= 0.0 {
        return;
    }
    let cutoff = db::now() - days * 86400.0;
    let n = db::ex_count(
        "DELETE FROM studio_runs WHERE status IN ('done','error','canceled','interrupted') AND COALESCE(ended_at, updated_at, created_at)<?",
        &[&cutoff],
    );
    if n > 0 {
        tracing::warn!("Studio: {n} alte Läufe gelöscht");
    }
}

/// Lauf-Kontext (Host, Geo-Wunsch, Tags, Projekt) – wird beim Start gespeichert und im Loop wiederhergestellt.
#[derive(Clone)]
pub struct RunCtx {
    pub st: AppState,
    pub key: Row,
    pub user: Row,
    pub headers: HeaderMap,
    pub host: String,
    pub wish: Option<String>,
    pub cache: Arc<mcatalog::Cache>,
}

impl RunCtx {
    pub fn new(st: AppState, key: Row, user: Row, headers: HeaderMap) -> RunCtx {
        let host = crate::proxy::prepare::request_host_of(&headers);
        let wish = crate::proxy::prepare::geo_wish_of(&headers);
        let key = super::auth::activate_playground(&key);
        RunCtx { st, key, user, headers, host, wish, cache: Arc::new(mcatalog::Cache::default()) }
    }

    fn rq(&self) -> Rq {
        Rq { headers: self.headers.clone(), path: "/api/studio/chat".into(), query: Vec::new() }
    }

    pub(crate) fn mcpx_ctx(&self, approval: Option<String>) -> mcatalog::Ctx {
        mcatalog::Ctx {
            st: self.st.clone(),
            key: self.key.clone(),
            user: self.user.clone(),
            headers: Some(self.headers.clone()),
            host: self.host.clone(),
            wish: self.wish.clone(),
            approval_id: approval,
            endpoint: "/api/studio/chat".into(),
            cache: self.cache.clone(),
        }
    }
}

/// Gespeicherter Request-Kontext eines Laufs (wie `skills::pipeline::stored_ctx`).
pub struct StoredCtx {
    pub headers: HeaderMap,
    pub host: String,
    pub wish: Option<String>,
    pub tags: Vec<String>,
    pub project_id: i64,
    /// Slug des eigenen Endpoints, leer ohne.
    pub endpoint: String,
}

/// Kontext dieser Anfrage zum Aufheben. Das Projekt muss dem Nutzer offenstehen und alle `models` erlauben, sonst ließe sich
/// auf ein fremdes Projekt buchen.
pub fn capture_ctx(headers: &HeaderMap, user: &Row, models: &[String]) -> Result<StoredCtx, (u16, String)> {
    let host = crate::proxy::prepare::request_host_of(headers);
    let wish = crate::proxy::prepare::geo_wish_of(headers);
    let tags: Vec<String> = headers
        .get("x-lr-tags")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect())
        .unwrap_or_default();
    let project_ref = headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut project_id = 0;
    for m in models {
        project_id = crate::ext::v3::finops::check_project_access(user.i64("id"), user.str("role") == "admin", project_ref, m)?.unwrap_or(0);
    }
    let endpoint = crate::core::endpoints::current().map(|e| e.slug.clone()).unwrap_or_default();
    let mut hdrs = headers.clone();
    if !hdrs.contains_key("host")
        && let Ok(v) = HeaderValue::from_str(&host)
    {
        hdrs.insert("host", v);
    }
    Ok(StoredCtx { headers: hdrs, host, wish, tags, project_id, endpoint })
}

pub fn stored_ctx_of(r: &Row) -> StoredCtx {
    let host = r.str("lr_host").to_string();
    let geo = r.opt_str("lr_geo").filter(|s| !s.trim().is_empty()).map(str::to_string);
    let tags: Vec<String> = serde_json::from_str(r.str("lr_tags")).unwrap_or_default();
    let mut headers = HeaderMap::new();
    if !host.is_empty()
        && let Ok(v) = HeaderValue::from_str(&host)
    {
        headers.insert("host", v);
    }
    if let Some(g) = &geo
        && let Ok(v) = HeaderValue::from_str(g)
    {
        headers.insert("x-lr-geo", v);
    }
    if !tags.is_empty()
        && let Ok(v) = HeaderValue::from_str(&tags.join(","))
    {
        headers.insert("x-lr-tags", v);
    }
    let project_id = r.i64("lr_project");
    if project_id > 0
        && let Ok(v) = HeaderValue::from_str(&project_id.to_string())
    {
        headers.insert("x-lr-project", v);
    }
    // Der interne Kopf wie bei einem Aufruf über `/<slug>/…`: So gelten die Regeln auch, wenn der Endpoint umgezogen ist.
    let endpoint = r.str("lr_endpoint").to_string();
    if !endpoint.is_empty()
        && let Ok(v) = HeaderValue::from_str(&endpoint)
    {
        headers.insert(crate::core::endpoints::HEADER, v);
    }
    StoredCtx { headers, host, wish: geo, tags, project_id, endpoint }
}

/// Im gespeicherten Kontext ausführen (Endpoint-Regeln, Geo, Tags, Projekt wie im Request). `Err`, wenn es den Endpoint nicht
/// mehr gibt: Ohne ihn liefe der Rest ohne seine Geo- und ZDR-Regeln weiter.
pub async fn with_stored_ctx<Fut: std::future::Future>(sc: &StoredCtx, fut: Fut) -> Result<Fut::Output, String> {
    use crate::core::endpoints;
    let ep = if sc.endpoint.is_empty() { endpoints::by_host(&sc.host) } else { endpoints::by_slug(&sc.endpoint).filter(|e| e.enabled) };
    if ep.is_none() && !sc.endpoint.is_empty() {
        return Err("Der Endpoint dieses Laufs ist gelöscht oder ausgeschaltet".into());
    }
    let v3ctx = crate::ext::v3::ctx_of(sc.tags.clone(), sc.project_id);
    Ok(endpoints::scope(ep, crate::ext::v3::scope_with(v3ctx, fut)).await)
}

/// Längste Zeile im Antwort-Strom; ein Bild steht als Base64 in einer Zeile.
const MAX_LINE: usize = 32 << 20;
/// So viel Text, Denkprozess und Werkzeug-Argumente nimmt ein Schritt an. Alles davon landet im gespeicherten Lauf.
const MAX_ANSWER: usize = 4 << 20;

/// Eine Modell-Antwort gestreamt einlesen.
#[derive(Default)]
struct StepOut {
    text: String,
    /// Bytes aus Text, Denkprozess und Werkzeug-Argumenten
    size: usize,
    calls: Vec<Value>, // {id, name, arguments, bad_args?}
    usage_in: i64,
    usage_out: i64,
    error: Option<(u16, String)>,
    gen_id: String,
}

/// Modell-Schritt streamen; Text geht laufend als Ereignis hinaus (höchstens alle 60 ms eine DB-Zeile). Den Abbruch
/// erledigt der Aufrufer: Er lässt diese Future fallen, damit endet auch die Verbindung zum Anbieter.
async fn ask_model_stream<Fut>(run_id: &str, fut: Fut) -> StepOut
where
    Fut: std::future::Future<Output = Rsp>,
{
    let mut out = StepOut::default();
    match fut.await {
        Rsp::Json(rep) => {
            if rep.status >= 400 {
                let msg = rep.body.pointer("/error/message").and_then(Value::as_str).unwrap_or("Modell-Antwort fehlgeschlagen").to_string();
                out.error = Some((rep.status, crate::proxy::util::redact_cut(&msg, 1000)));
                return out;
            }
            out.gen_id = rep.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-generation-id")).map(|(_, v)| v.clone()).unwrap_or_default();
            // Ganze Antwort wie ein einziges Stück behandeln: ein Weg für Text, Denkprozess und Werkzeuge.
            let mut v = rep.body;
            if let Some(m) = v.pointer("/choices/0/message").cloned() {
                v["choices"][0]["delta"] = m;
            }
            let (mut text, mut reason, mut calls) = (String::new(), String::new(), BTreeMap::new());
            absorb_delta(&v, &mut out, &mut calls, &mut text, &mut reason);
            flush(run_id, &mut text, &mut reason);
            finish_calls(calls, &mut out);
        }
        Rsp::Stream(r) => {
            let (parts, body) = r.into_parts();
            out.gen_id = parts.headers.get("x-generation-id").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            if parts.status.as_u16() >= 400 {
                let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
                let msg = serde_json::from_slice::<Value>(&raw).ok().and_then(|v| v.pointer("/error/message").and_then(Value::as_str).map(str::to_string));
                out.error = Some((parts.status.as_u16(), crate::proxy::util::redact_cut(&msg.unwrap_or_else(|| "Modell-Antwort fehlgeschlagen".into()), 1000)));
                return out;
            }
            let mut body = body.into_data_stream();
            let (mut text, mut reason, mut calls) = (String::new(), String::new(), BTreeMap::new());
            // Erst ganze Zeilen in Text wandeln: Ein Stück kann mitten in einem Umlaut enden.
            let (mut buf, mut scanned): (Vec<u8>, usize) = (Vec::new(), 0);
            let mut last = std::time::Instant::now();
            loop {
                let chunk = body.next().await;
                match &chunk {
                    Some(Ok(b)) => buf.extend_from_slice(b),
                    Some(Err(_)) => out.error = Some((502, "Die Verbindung zum Anbieter ist abgerissen".into())),
                    None => buf.push(b'\n'),
                }
                while let Some(nl) = buf[scanned..].iter().position(|c| *c == b'\n') {
                    let line: Vec<u8> = buf.drain(..=scanned + nl).collect();
                    scanned = 0;
                    let line = String::from_utf8_lossy(&line);
                    let Some(d) = line.trim().strip_prefix("data:").map(str::trim).filter(|d| !d.is_empty() && *d != "[DONE]") else { continue };
                    let Ok(v) = serde_json::from_str::<Value>(d) else { continue };
                    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                        let msg = e.get("message").and_then(Value::as_str).or_else(|| e.as_str()).unwrap_or("Fehler beim Anbieter");
                        out.error = Some((e.get("code").and_then(Value::as_u64).and_then(|c| u16::try_from(c).ok()).unwrap_or(502), crate::proxy::util::redact_cut(msg, 1000)));
                    }
                    absorb_delta(&v, &mut out, &mut calls, &mut text, &mut reason);
                }
                scanned = buf.len();
                if out.error.is_none() && (buf.len() > MAX_LINE || out.size > MAX_ANSWER) {
                    out.error = Some((502, "Die Antwort des Modells ist zu groß".into()));
                }
                let end = out.error.is_some() || !matches!(chunk, Some(Ok(_)));
                if end || last.elapsed() >= Duration::from_millis(60) {
                    flush(run_id, &mut text, &mut reason);
                    last = std::time::Instant::now();
                }
                if end {
                    break;
                }
            }
            finish_calls(calls, &mut out);
        }
    }
    out
}

/// Gesammelten Text als Ereignisse schreiben.
fn flush(run_id: &str, text: &mut String, reason: &mut String) {
    for (kind, t) in [("reasoning", reason), ("delta", text)] {
        if !t.is_empty() {
            append_event(run_id, kind, &json!({"text": std::mem::take(t)}));
        }
    }
}

fn absorb_delta(v: &Value, out: &mut StepOut, by_index: &mut BTreeMap<i64, Value>, buf_text: &mut String, buf_reason: &mut String) {
    // Manche Anbieter schicken den Verbrauch in jedem Stück fortlaufend mit: der letzte Stand zählt.
    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
        out.usage_in = u.get("prompt_tokens").and_then(Value::as_i64).unwrap_or(out.usage_in);
        out.usage_out = u.get("completion_tokens").and_then(Value::as_i64).unwrap_or(out.usage_out);
    }
    let Some(choice) = v.pointer("/choices/0") else { return };
    let delta = choice.get("delta").cloned().unwrap_or(Value::Null);
    if let Some(c) = delta.get("content").and_then(Value::as_str) {
        out.size += c.len();
        out.text.push_str(c);
        buf_text.push_str(c);
    }
    // Beide Felder tragen denselben Text, je nach Anbieter ist eins davon gesetzt.
    if let Some(t) = ["reasoning_content", "reasoning"].iter().find_map(|k| delta.get(k).and_then(Value::as_str).filter(|t| !t.is_empty())) {
        out.size += t.len();
        buf_reason.push_str(t);
    }
    if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
        for (n, tc) in tcs.iter().enumerate() {
            out.size += 64 + tc.to_string().len();
            if out.size > MAX_ANSWER {
                return; // der Aufrufer bricht ab
            }
            let idx = tc.get("index").and_then(Value::as_i64).unwrap_or(n as i64);
            let e = by_index.entry(idx).or_insert_with(|| json!({"id": "", "name": "", "arguments": ""}));
            if let Some(id) = tc.get("id").and_then(Value::as_str)
                && !id.is_empty()
            {
                e["id"] = json!(id);
            }
            if let Some(n) = tc.pointer("/function/name").and_then(Value::as_str)
                && !n.is_empty()
            {
                e["name"] = json!(n);
            }
            if let (Some(a), Value::String(s)) = (tc.pointer("/function/arguments").and_then(Value::as_str), &mut e["arguments"]) {
                s.push_str(a);
            }
        }
    }
}

fn finish_calls(by_index: BTreeMap<i64, Value>, out: &mut StepOut) {
    for (i, tc) in by_index {
        let name = tc["name"].as_str().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let id = tc["id"].as_str().filter(|x| !x.is_empty()).map_or_else(|| format!("call_{i}_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]), str::to_string);
        let raw = tc["arguments"].as_str().unwrap_or("").trim();
        // Kaputte Argumente nie als „keine Argumente“ ausführen.
        let (args, bad) = match serde_json::from_str::<Value>(if raw.is_empty() { "{}" } else { raw }) {
            Ok(v) if v.is_object() => (v, false),
            _ => (json!({}), true),
        };
        out.calls.push(json!({"id": id, "name": name, "arguments": args, "bad_args": bad}));
    }
}

/// Gebuchter Betrag eines Schritts aus der Verbrauchszeile (`gen_id` der Antwort). Gebucht wird kurz nach dem Strom-Ende.
async fn booked_cost(gen_id: &str, uid: i64) -> Option<f64> {
    if gen_id.trim().is_empty() {
        return None;
    }
    for i in 0..20u64 {
        if let Some(r) = db::q1("SELECT cost FROM usage WHERE gen_id=? AND user_id=? ORDER BY id DESC LIMIT 1", &[&gen_id, &uid]) {
            return Some(r.f64("cost"));
        }
        tokio::time::sleep(Duration::from_millis(10 + i * 10)).await;
    }
    None
}

/// Kosten-Obergrenze des Laufs prüfen (vor jedem Schritt und Werkzeug-Aufruf).
fn over_budget(run: &Row, extra: f64) -> bool {
    match run.opt_f64("max_cost_usd").filter(|x| *x > 0.0) {
        Some(cap) => run.f64("spent_usd") + extra > cap,
        None => false,
    }
}

/// Teuerster möglicher Schritt (Obergrenze-Prüfung vor dem Start): teuerste Route, Ausgabe bis `max_out`.
fn worst_step_cost(ctx: &RunCtx, model: &str, est_in: i64, max_out: Option<i64>) -> f64 {
    token_cost(ctx, model, est_in, max_out.unwrap_or(4000).clamp(1, 4000), true)
}

fn token_cost(ctx: &RunCtx, model: &str, tin: i64, tout: i64, worst: bool) -> f64 {
    let Some(m) = scost::resolve(model) else { return 0.0 };
    let routes = crate::core::routing::routes_for(m.i64("id"), None, Some(&ctx.user));
    let mut best: Option<f64> = None;
    for r in &routes {
        let p = crate::core::prices::effective_prices_r(r, tin, None, false, None);
        if p.in_ <= 0.0 && p.out <= 0.0 {
            continue;
        }
        let c = (tin as f64 * p.in_ + tout as f64 * p.out) / 1_000_000.0;
        best = Some(match best {
            None => c,
            Some(b) => {
                if worst {
                    b.max(c)
                } else {
                    b.min(c)
                }
            }
        });
    }
    best.unwrap_or(0.0)
}

/// Kosten-Schätzung eines Werkzeug-Aufrufs für Anzeige und Obergrenze.
/// MCP-Werkzeuge: Preisregel des Servers. Medien: Anbieter-Schätzung.
/// Unbekannt bleibt None (Vertrag `est_usd|null`) und zählt nicht als 0.
async fn tool_estimate(ctx: &RunCtx, name: &str, args: &Value, read_only: bool) -> Option<f64> {
    let (alias, tool) = name.split_once("__")?;
    if alias == "router" && crate::ext::mcpx::catalog::local_server("router").is_some() {
        if tool.starts_with("generate_") {
            return crate::ext::mcpx_builtin::router::estimate(&ctx.mcpx_ctx(None), tool, args).await;
        }
        return read_only.then_some(0.0);
    }
    let srv = db::q1("SELECT * FROM mcp_servers WHERE name=? AND enabled=1", &[&alias])?;
    crate::ext::mcpx::billing::price_for(&srv, tool).map(|p| p.reserve_usd())
}

/// Werkzeuge eines Laufs. Sind es viele, sieht das Modell zuerst nur die Suche; Gefundenes kommt als echtes Werkzeug dazu.
struct Tools {
    all: Vec<ToolRef>,
    active: Vec<String>,
    searching: bool,
}

/// Ab so vielen Werkzeugen wird gesucht statt alles in den Kontext zu legen.
const MAX_DIRECT_TOOLS: usize = 40;
const SEARCH_TOOL: &str = "search_tools";

impl Tools {
    fn find(&self, name: &str) -> Option<&ToolRef> {
        self.all.iter().find(|t| t.fq == name)
    }

    fn defs(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self.active.iter().filter_map(|n| self.find(n)).map(|t| openai_tool(&t.fq, &t.def)).collect();
        if self.searching {
            out.push(openai_tool(SEARCH_TOOL, &json!({
                "description": format!("Find tools by keyword ({} available). Matching tools can be called directly afterwards.", self.all.len()),
                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
            })));
        }
        out
    }

    fn search(&mut self, query: &str) -> String {
        let hits: Vec<(String, String)> = crate::ext::mcpx::search::search(&self.all, query, 10)
            .into_iter()
            .map(|(_, t)| (t.fq.clone(), t.def.get("description").and_then(Value::as_str).unwrap_or("").chars().take(200).collect()))
            .collect();
        if hits.is_empty() {
            return "Nichts gefunden".into();
        }
        for (n, _) in &hits {
            // Zuletzt Gefundenes bleibt, die Liste wächst nicht unbegrenzt.
            self.active.retain(|a| a != n);
            self.active.push(n.clone());
        }
        let over = self.active.len().saturating_sub(MAX_DIRECT_TOOLS);
        self.active.drain(..over);
        hits.iter().map(|(n, d)| format!("{n}: {d}")).collect::<Vec<_>>().join("\n")
    }
}

async fn offer_tools(ctx: &RunCtx, enabled: &[String]) -> Tools {
    let mut all: Vec<ToolRef> = Vec::new();
    if !enabled.is_empty() {
        all = crate::ext::mcpx::aggregate::bundle(&ctx.mcpx_ctx(None)).await.search_refs();
        all.retain(|t| enabled.contains(&t.alias));
    }
    let searching = all.len() > MAX_DIRECT_TOOLS;
    let active = if searching { Vec::new() } else { all.iter().map(|t| t.fq.clone()).collect() };
    Tools { all, active, searching }
}

fn openai_tool(name: &str, def: &Value) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": name,
            "description": def.get("description").and_then(Value::as_str).unwrap_or(""),
            "parameters": def.get("inputSchema").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}})),
        }
    })
}

/// Ergebnis-Text eines Werkzeugs begrenzen und als Text für die `tool`-Nachricht formen.
fn tool_text(result: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(content) = result.get("content").and_then(Value::as_array) {
        for c in content {
            match c.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = c.get("text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    }
                }
                Some("image" | "audio") => parts.push("[Ergebnis erzeugt, der Nutzer sieht es bereits]".into()),
                _ => parts.push(c.to_string()),
            }
        }
    }
    if parts.is_empty() {
        if let Some(sc) = result.get("structuredContent") {
            parts.push(sc.to_string());
        } else {
            parts.push(result.to_string());
        }
    }
    let joined = parts.join("\n");
    if joined.chars().count() > TOOL_RESULT_MAX {
        let cut: String = joined.chars().take(TOOL_RESULT_MAX).collect();
        format!("{cut}\n… (gekürzt)")
    } else {
        joined
    }
}

/// Medien eines Werkzeug-Ergebnisses als Vertragseinträge `{kind,url,mime,ref}`: Router-Adressen laufen über die
/// Sitzung, mitgelieferte Daten (Base64) kommen in die eigene Mediathek. Fremde Adressen werden nie eingebettet.
fn media_entries(uid: i64, result: &Value, tool_name: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let sc = result.get("structuredContent").unwrap_or(&Value::Null);
    let urls = sc.get("content_urls").and_then(Value::as_array).into_iter().flatten().chain(sc.get("url")).filter_map(Value::as_str);
    for u in urls {
        let Some(rf) = u.find("gen_").map(|i| &u[i..]) else { continue };
        let rf = rf.split(['?', '#']).next().unwrap_or(rf);
        let Some((job, n)) = rf.split_once("/content/") else { continue };
        if n.parse::<u32>().is_err() || crate::ext::genmedia::store::own_job(uid, job).is_none() {
            continue;
        }
        let kind = media_kind_of(job, tool_name);
        out.push(json!({"kind": kind, "url": format!("/api/studio/media/{job}/content/{n}"), "mime": mime_for_kind(&kind, u), "ref": rf}));
    }
    for c in result.get("content").and_then(Value::as_array).into_iter().flatten() {
        if !matches!(c.get("type").and_then(Value::as_str), Some("image" | "audio")) {
            continue;
        }
        let Some(data) = c.get("data").and_then(Value::as_str) else { continue };
        let Ok(bytes) = crate::ext::genmedia::driver::decode_b64(data, super::attachments::MAX_BYTES) else { continue };
        if let Ok(a) = super::assets::store_asset(uid, "ergebnis", &bytes, "tool") {
            let j = super::library::asset_json(&a);
            out.push(json!({"kind": j["kind"], "url": j["url"], "mime": j["mime"], "ref": j["ref"]}));
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|m| seen.insert(m["url"].as_str().unwrap_or("").to_string()));
    out
}

/// Art eines Medien-Auftrags aus dem Auftrag selbst, sonst aus dem Werkzeugnamen.
fn media_kind_of(job_id: &str, tool_name: &str) -> String {
    if let Some(k) = crate::ext::genmedia::store::job_by_id(job_id).map(|j| j.str("media_kind").to_string()).filter(|k| !k.is_empty()) {
        return k;
    }
    ["video", "audio", "3d"].into_iter().find(|k| tool_name.contains(k)).unwrap_or("image").into()
}

fn mime_for_kind(kind: &str, url: &str) -> String {
    let low = url.to_ascii_lowercase();
    if low.ends_with(".mp4") || kind == "video" {
        return "video/mp4".into();
    }
    if low.ends_with(".webm") {
        return "video/webm".into();
    }
    if low.ends_with(".mp3") || kind == "audio" {
        return "audio/mpeg".into();
    }
    if low.ends_with(".glb") || kind == "3d" {
        return "model/gltf-binary".into();
    }
    if low.ends_with(".jpg") || low.ends_with(".jpeg") {
        return "image/jpeg".into();
    }
    if low.ends_with(".webp") {
        return "image/webp".into();
    }
    "image/png".into()
}

/// Kurzer Text für das Modell (nie Base64, nie lange URLs).
fn media_model_text(entries: &[Value]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut s = String::from("Erzeugte Medien");
    for m in entries {
        s.push_str(&format!(" [{}: {}]", m["kind"].as_str().unwrap_or("image"), m["ref"].as_str().unwrap_or("")));
    }
    s
}

/// Ist ein Werkzeug rein lesend (dann dürfen mehrere parallel laufen)?
/// Lauf beenden: Zustand setzen und genau ein `done` als letztes Ereignis schreiben.
fn finish_run(run_id: &str, status: &str, err: Option<(String, String)>) {
    let text = err.as_ref().map(|(c, m)| format!("{c}: {m}"));
    let now = db::now();
    db::ex(
        "UPDATE studio_runs SET status=?, error=?, pending=NULL, ended_at=?, updated_at=? WHERE id=? AND status IN ('running','waiting_approval')",
        &[&status, &text, &now, &now, &run_id],
    );
    // Der Nutzer kann im selben Moment abgebrochen haben: Es gilt, was in der DB steht.
    let row = run_row(run_id).unwrap_or_default();
    let err = err.filter(|_| row.str("status") == status).map(|(c, m)| json!({"code": c, "message": m}));
    if db::q1("SELECT 1 x FROM studio_run_events WHERE run_id=? AND kind='done'", &[&run_id]).is_none() {
        append_event(run_id, "done", &json!({"status": row.str("status"), "spent_usd": row.f64("spent_usd"), "error": err}));
    }
}

/// Was ein Lauf außer Modell und Verlauf braucht.
pub struct RunOpts {
    pub skill_text: Option<String>,
    /// temperature, max_tokens, reasoning, service_tier – Bedeutung wie bei /v1/chat/completions.
    pub extra: serde_json::Map<String, Value>,
    pub endpoint: Option<std::sync::Arc<crate::core::endpoints::Endpoint>>,
    pub tags: Vec<String>,
    pub project_id: i64,
}

/// Lauf in eigener Task ausführen: im Endpoint der Anfrage, mit ihren Tags und ihrem Projekt.
pub fn spawn_run(ctx: RunCtx, run_id: String, messages: Vec<Value>, opts: RunOpts) {
    tokio::spawn(async move {
        let v3ctx = crate::ext::v3::ctx_of(opts.tags.clone(), opts.project_id);
        let ep = opts.endpoint.clone();
        let work = async {
            let (status, err) = tokio::select! {
                r = drive(&ctx, &run_id, messages, &opts) => r,
                () = canceled(&run_id) => ("canceled", None),
            };
            finish_run(&run_id, status, err);
        };
        crate::core::endpoints::scope(ep, crate::ext::v3::scope_with(v3ctx, work)).await;
    });
}

type End = (&'static str, Option<(String, String)>);

fn fail(code: &str, msg: impl Into<String>) -> End {
    ("error", Some((code.into(), msg.into())))
}

/// Schleife aus Modell-Schritt und Werkzeugen. Wird sie fallen gelassen, stoppen Modell-Strom und Werkzeuge.
async fn drive(ctx: &RunCtx, run_id: &str, mut messages: Vec<Value>, opts: &RunOpts) -> End {
    let Some(run) = run_row(run_id) else { return fail("not_found", "Lauf nicht gefunden") };
    let model = run.str("model").to_string();
    let max_steps = run.i64("max_steps").clamp(1, MAX_STEPS_HARD);
    let uid = ctx.user.i64("id");
    if let Some(t) = opts.skill_text.as_deref().filter(|t| !t.trim().is_empty()) {
        messages.insert(0, json!({"role": "system", "content": t}));
    }
    let enabled: Vec<String> = serde_json::from_str(run.str("tools_enabled")).unwrap_or_default();
    let mut tools = offer_tools(ctx, &enabled).await;
    for step in 1..=max_steps {
        store_messages(run_id, &json!(messages));
        append_event(run_id, "step", &json!({"step": step, "max_steps": max_steps}));
        let run = run_row(run_id).unwrap_or_default();
        let max_out = opts.extra.get("max_tokens").and_then(Value::as_i64);
        if over_budget(&run, worst_step_cost(ctx, &model, scost::estimate_tokens(&messages), max_out)) {
            return fail("max_cost", "Kosten-Obergrenze dieses Laufs erreicht");
        }
        let mut body = json!({"model": model, "messages": messages, "stream": true, "stream_options": {"include_usage": true}});
        for (k, v) in &opts.extra {
            body[k] = v.clone();
        }
        let defs = tools.defs();
        if !defs.is_empty() {
            body["tools"] = json!(defs);
        }
        let rq = ctx.rq();
        let out = ask_model_stream(run_id, crate::proxy::handle(&ctx.st, &rq, "openai", "chat", Some((ctx.key.clone(), ctx.user.clone())), Some(body), None, None)).await;
        let cost = match booked_cost(&out.gen_id, uid).await {
            Some(c) => c,
            None => token_cost(ctx, &model, out.usage_in, out.usage_out, true),
        };
        add_spent(run_id, cost);
        append_event(run_id, "cost", &json!({"spent_usd": run_row(run_id).map_or(0.0, |r| r.f64("spent_usd"))}));
        if let Some((status, msg)) = out.error {
            return fail(if status == 402 { "budget_exceeded" } else { "model_error" }, msg);
        }
        let mut answer = json!({"role": "assistant", "content": if out.text.is_empty() { Value::Null } else { json!(out.text) }});
        if out.calls.is_empty() {
            messages.push(answer);
            store_messages(run_id, &json!(messages));
            return ("done", None);
        }
        answer["tool_calls"] = out.calls.iter().map(|c| json!({"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["arguments"].to_string()}})).collect();
        messages.push(answer);
        // Rein lesende Aufrufe laufen nebeneinander, alles andere der Reihe nach (Freigaben, Wirkung aufeinander).
        let calls: Vec<Call> = out.calls.iter().map(|c| Call::of(c, &tools)).collect();
        let found: Vec<Option<String>> =
            calls.iter().map(|c| (tools.searching && c.name == SEARCH_TOOL).then(|| tools.search(c.args["query"].as_str().unwrap_or("")))).collect();
        let calls: Vec<Call> = calls.into_iter().zip(found).map(|(c, found)| Call { found, ..c }).collect();
        let texts: Vec<String> = if calls.iter().all(|c| c.read_only) {
            futures::future::join_all(calls.iter().map(|c| run_call(ctx, run_id, c))).await
        } else {
            let mut t = Vec::with_capacity(calls.len());
            for c in &calls {
                t.push(run_call(ctx, run_id, c).await);
            }
            t
        };
        for (c, t) in calls.iter().zip(texts) {
            messages.push(json!({"role": "tool", "tool_call_id": c.id, "content": t}));
        }
    }
    fail("max_steps", format!("Obergrenze von {max_steps} Schritten erreicht"))
}

/// Ein Werkzeug-Aufruf des Modells.
struct Call {
    id: String,
    name: String,
    title: String,
    args: Value,
    read_only: bool,
    bad_args: bool,
    /// Für diesen Lauf eingeschaltet? Das Modell darf nichts aufrufen, was der Nutzer nicht gewählt hat.
    known: bool,
    /// Antwort der Werkzeug-Suche (läuft ohne Anbieter).
    found: Option<String>,
}

impl Call {
    fn of(c: &Value, tools: &Tools) -> Call {
        let name = c["name"].as_str().unwrap_or("").to_string();
        let search = tools.searching && name == SEARCH_TOOL;
        let def = tools.find(&name).map(|t| &t.def);
        let title = def.and_then(|d| d.get("title").or_else(|| d.pointer("/annotations/title"))).and_then(Value::as_str).filter(|t| !t.trim().is_empty());
        Call {
            id: c["id"].as_str().unwrap_or("").to_string(),
            title: title.unwrap_or(split_name(&name).1).to_string(),
            read_only: search || def.is_some_and(|d| d.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true))),
            known: search || def.is_some(),
            found: None,
            args: c["arguments"].clone(),
            bad_args: c["bad_args"].as_bool().unwrap_or(false),
            name,
        }
    }
}

fn set_status(run_id: &str, call: &Call, status: &str, message: Option<&str>, login_url: Option<&str>) {
    append_event(run_id, "tool_status", &json!({"call_id": call.id, "status": status, "message": message, "login_url": login_url}));
}

/// Aufruf ohne Ausführung oder mit Fehler abschließen. Das Modell bekommt den Text und kann weitermachen.
fn no_result(run_id: &str, call: &Call, status: &str, msg: &str, login_url: Option<&str>) -> String {
    append_event(run_id, "tool_result", &json!({"call_id": call.id, "text": msg, "is_error": true, "cost_usd": 0.0, "media": []}));
    set_status(run_id, call, status, Some(msg), login_url);
    msg.to_string()
}

/// Einen Aufruf vollständig abwickeln (Ankündigung, Kostengrenze, Freigabe, Ausführung). Ergebnis: Text für das Modell.
async fn run_call(ctx: &RunCtx, run_id: &str, call: &Call) -> String {
    let est = if call.known && call.found.is_none() { tool_estimate(ctx, &call.name, &call.args, call.read_only).await } else { Some(0.0) };
    let (server, tool) = split_name(&call.name);
    append_event(
        run_id,
        "tool_call",
        &json!({"call_id": call.id, "name": call.name, "server": server, "tool": tool, "title": call.title, "arguments": call.args, "est_usd": est, "read_only": call.read_only}),
    );
    if !call.known {
        return no_result(run_id, call, "error", "Dieses Werkzeug ist in diesem Chat nicht eingeschaltet", None);
    }
    if let Some(text) = &call.found {
        return finish_call(ctx.user.i64("id"), run_id, call, &json!({"content": [{"type": "text", "text": text}]}), 0.0);
    }
    if call.bad_args {
        return no_result(run_id, call, "error", "Die Argumente waren kein gültiges JSON-Objekt, der Aufruf wurde nicht ausgeführt", None);
    }
    if run_row(run_id).is_some_and(|r| over_budget(&r, est.unwrap_or(0.0))) {
        return no_result(run_id, call, "over_budget", "Kosten-Obergrenze dieses Laufs erreicht, der Aufruf wurde nicht ausgeführt", None);
    }
    let mut approval: Option<String> = None;
    // Teure Medien-Aufträge bestätigen lassen, auch wenn der Admin für den Router selbst keine Schwelle gesetzt hat.
    let mut asked = false;
    if call.name.starts_with("router__generate_") && est.is_none_or(|e| e > confirm_threshold()) {
        let id = new_id("sappr_");
        if let Some(text) = ask_user(run_id, call, &id, est, db::now() + APPROVAL_WAIT_S).await {
            return text;
        }
        asked = true;
    }
    set_status(run_id, call, "running", None, None);
    loop {
        match mcatalog::call(&ctx.mcpx_ctx(approval.clone()), &call.name, call.args.clone()).await {
            ToolOutcome::NeedsApproval { approval_id, .. } => {
                if approval.is_some() {
                    return no_result(run_id, call, "error", "Die Freigabe ließ sich nicht einlösen, der Aufruf wurde nicht ausgeführt", None);
                }
                // Eben erst hat der Nutzer genau diesem Aufruf zugestimmt: nicht zweimal fragen.
                if asked && crate::ext::mcpx::approval::decide(&approval_id, ctx.user.i64("id"), true) {
                    approval = Some(approval_id);
                    continue;
                }
                let expires = db::q1("SELECT expires_at FROM mcp_approvals WHERE id=?", &[&approval_id]).map_or(db::now() + APPROVAL_WAIT_S, |r| r.f64("expires_at"));
                if let Some(text) = ask_user(run_id, call, &approval_id, est, expires).await {
                    return text;
                }
                approval = Some(approval_id);
            }
            ToolOutcome::NeedsLogin { url } => {
                let link = if url.starts_with('/') { url } else { "/settings/connections".to_string() };
                return no_result(run_id, call, "needs_login", "Für diesen Dienst ist erst eine Anmeldung nötig. Der Nutzer sieht dafür einen Knopf.", Some(&link));
            }
            ToolOutcome::Err { message, .. } => return no_result(run_id, call, "error", &crate::proxy::util::redact_cut(&message, 2000), None),
            ToolOutcome::Ok { result, cost } => return finish_call(ctx.user.i64("id"), run_id, call, &result, cost),
        }
    }
}

/// Nutzer fragen. `None` = erlaubt, sonst der Text für das Modell.
async fn ask_user(run_id: &str, call: &Call, approval_id: &str, est: Option<f64>, expires: f64) -> Option<String> {
    let pend = json!({"approval_id": approval_id, "call_id": call.id, "decision": Value::Null, "expires_at": expires});
    db::ex("UPDATE studio_runs SET status='waiting_approval', pending=?, updated_at=? WHERE id=? AND status='running'", &[&pend.to_string(), &db::now(), &run_id]);
    let (server, _) = split_name(&call.name);
    set_status(run_id, call, "waiting_approval", None, None);
    append_event(
        run_id,
        "approval_required",
        &json!({"call_id": call.id, "approval_id": approval_id, "name": call.name, "server": server, "title": call.title, "arguments": call.args, "est_usd": est, "expires_at": expires}),
    );
    let verdict = loop {
        let wake = RUN_NOTIFY.notified();
        let pending = run_row(run_id).and_then(|r| serde_json::from_str::<Value>(r.str("pending")).ok()).unwrap_or_default();
        match pending["decision"].as_str() {
            Some("approved") => break Some(true),
            Some("denied") => break Some(false),
            _ if db::now() >= expires => break None,
            _ => {}
        }
        let _woken = tokio::time::timeout(Duration::from_secs(1), wake).await;
    };
    db::ex("UPDATE studio_runs SET status='running', pending=NULL, updated_at=? WHERE id=? AND status='waiting_approval'", &[&db::now(), &run_id]);
    match verdict {
        Some(true) => {
            set_status(run_id, call, "approved", None, None);
            None
        }
        Some(false) => Some(no_result(run_id, call, "denied", "Vom Nutzer abgelehnt, der Aufruf wurde nicht ausgeführt und kostet nichts", None)),
        None => Some(no_result(run_id, call, "denied", "Die Freigabe ist abgelaufen, der Aufruf wurde nicht ausgeführt und kostet nichts", None)),
    }
}

/// Entscheidung des Nutzers eintragen. `false`, wenn nichts (mehr) offen ist oder die ID nicht passt.
pub fn decide(uid: i64, run: &Row, approval_id: Option<&str>, approve: bool) -> bool {
    let Ok(mut p) = serde_json::from_str::<Value>(run.str("pending")) else { return false };
    let id = p["approval_id"].as_str().unwrap_or("").to_string();
    if run.str("status") != "waiting_approval" || !p["decision"].is_null() || approval_id.is_some_and(|a| a != id) {
        return false;
    }
    if !id.starts_with("sappr_") && !crate::ext::mcpx::approval::decide(&id, uid, approve) {
        return false;
    }
    p["decision"] = json!(if approve { "approved" } else { "denied" });
    let hit = db::ex_count("UPDATE studio_runs SET pending=?, updated_at=? WHERE id=? AND status='waiting_approval' AND pending=?", &[&p.to_string(), &db::now(), &run.str("id"), &run.str("pending")]) > 0;
    wake_readers();
    hit
}

fn finish_call(uid: i64, run_id: &str, call: &Call, result: &Value, cost: f64) -> String {
    let is_err = result.get("isError") == Some(&Value::Bool(true));
    let job = result.pointer("/structuredContent/id").and_then(Value::as_str).filter(|j| crate::ext::genmedia::store::own_job(uid, j).is_some());
    let mut text = tool_text(result);
    let mut cost = cost;
    if let Some(j) = job {
        let row = crate::ext::genmedia::store::job_by_id(j).unwrap_or_default();
        // Abgerechnet wird erst am Ende; für die Obergrenze des Laufs zählt so lange die Schätzung.
        if call.name.starts_with("router__generate_") && cost <= 0.0 && row.str("booking_state") == "open" {
            cost = row.opt_f64("est_cost").unwrap_or(0.0);
        }
        append_event(run_id, "media_job", &json!({"call_id": call.id, "job_id": j, "media_kind": media_kind_of(j, &call.name), "model": row.str("model"), "status": row.str("status")}));
        text.push_str("\n(Der Nutzer sieht den Auftrag und das fertige Ergebnis von selbst. Nicht wiederholt nachfragen.)");
    }
    let media = media_entries(uid, result, &call.name);
    if !media.is_empty() {
        text = format!("{text}\n{}", media_model_text(&media));
    }
    add_spent(run_id, cost);
    append_event(run_id, "tool_result", &json!({"call_id": call.id, "text": text, "is_error": is_err, "cost_usd": cost, "media": media}));
    set_status(run_id, call, if is_err { "error" } else { "done" }, None, None);
    append_event(run_id, "cost", &json!({"spent_usd": run_row(run_id).map_or(0.0, |r| r.f64("spent_usd"))}));
    text
}

fn split_name(name: &str) -> (&str, &str) {
    name.split_once("__").unwrap_or(("", name))
}

/// SSE-Antwort: Ereignisse aus der DB streamen, Leser über `Notify` wecken
/// (DB-Abfrage nur als Rückfall für andere Knoten alle 2 s).
pub fn stream_response(run_id: String, after: i64, mut watch: super::auth::Watch) -> Response {
    let stream = async_stream::stream! {
        let (mut cur, mut quiet) = (after, 0u32);
        while watch.ok() {
            // Erst anmelden, dann lesen: Was dazwischen kommt, weckt trotzdem.
            let wake = RUN_NOTIFY.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            let rows = events_after(&run_id, cur, 200);
            let mut end = false;
            for r in &rows {
                cur = r.i64("seq");
                end = r.str("kind") == "done";
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!("id: {cur}\nevent: {}\ndata: {}\n\n", r.str("kind"), event_json(r))));
            }
            if end {
                break;
            }
            if !rows.is_empty() {
                quiet = 0;
                continue;
            }
            quiet += 1;
            // Beendet, aber ohne neues Ereignis: Der Leser kannte schon alles, oder der Knoten ist weg.
            let over = run_row(&run_id).is_none_or(|r| !matches!(r.str("status"), "running" | "waiting_approval"));
            if over && quiet > 3 {
                break;
            }
            if quiet.is_multiple_of(8) {
                yield Ok(bytes::Bytes::from(": keepalive\n\n"));
            }
            let _woken = tokio::time::timeout(Duration::from_secs(2), wake).await;
        }
    };
    let mut resp = Response::new(Body::from_stream(stream));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(axum::http::HeaderName::from_static("x-accel-buffering"), HeaderValue::from_static("no"));
    resp
}

/// Laufende Läufe eines Nutzers zählen (Begrenzung).
pub fn running_count(uid: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM studio_runs WHERE user_id=? AND status IN ('running','waiting_approval')", &[&uid]).map(|r| r.i64("n")).unwrap_or(0)
}
