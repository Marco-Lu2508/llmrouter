//! Entwurf → Prüfung → Endfassung mit echten Medien-Jobs.
//!
//! Je Versuch: optionaler Planner (Chat) verfeinert den Prompt, das günstige
//! Entwurf-Modell (Medien-Job über `genmedia::api`) rendert einen Entwurf, das
//! Prüf-Modell (Vision-Chat) sieht die echte Ergebnisdatei aus dem eigenen
//! Speicher (als `data:`-Teil) samt Prüfliste. Bei Bestehen (wahlweise erst
//! nach Bestätigung) läuft die Endfassung; ihr Job-Ende entscheidet über
//! `completed`/`failed`. Alle Schritte laufen über die normalen Wege
//! (`genmedia::api`, Chat-`handle`) mit demselben Key — Rechte, Budgets und
//! Buchung gelten überall. Zustand, Lease, Idempotenz-Kennungen und
//! Auftrags-Kontext (Host, Geo-Wunsch, Tags, Projekt) stehen in der DB, damit
//! Neustarts und mehrere Knoten denselben Lauf sicher weiterführen.
//!
//! Fehler-Einteilung: endgültig (fehlendes/unerlaubtes Modell, unbekannter
//! Preis, Budget-Deckel, Job endgültig fehlgeschlagen) → `failed`/
//! `budget_exceeded`; vorübergehend (Anbieter-Fehler, Timeout) → `next_at`
//! mit Abstand und `retries`-Obergrenze. Bezahlte Schritte laufen nie
//! endlos: jeder bezahlte Aufruf hat eine Idempotenz-Kennung
//! (`pipe_<id>:plan:<n>`, `pipe_<id>:draft:<n>`, `pipe_<id>:final`) und die
//! Job-ID wird vor dem nächsten Schritt gespeichert.

use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::skills::compile::{self, Family};
use crate::state::AppState;

/// Zustände einer Pipeline.
pub const PHASES: &[&str] = &[
    "planning",
    "drafting",
    "checking",
    "awaiting_confirmation",
    "finalizing",
    "checking_final",
    "completed",
    "failed",
    "canceled",
    "budget_exceeded",
];
pub const TERMINAL: &[&str] = &["completed", "failed", "canceled", "budget_exceeded"];
/// Lease-Dauer je Schritt (Sekunden); lange Schritte verlängern die Sperre.
pub const LEASE_SECS: f64 = 120.0;
/// Höchstzahl vorübergehender Wiederholungen je Schritt.
pub const MAX_STEP_RETRIES: i64 = 5;
/// Abstand zwischen Wiederholungen (Sekunden), wächst mit der Zahl.
pub const RETRY_BASE_SECS: f64 = 15.0;
/// Größendeckel für eine als `data:`-Teil an das Prüf-Modell geschickte Datei.
pub const MAX_CHECK_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// So viele Ausgaben eines Jobs sieht der Prüfer höchstens.
const MAX_CHECK_OUTPUTS: usize = 4;

fn is_terminal(p: &str) -> bool {
    TERMINAL.contains(&p)
}

/// Kontext eines Laufs beim Anlegen (HTTP). Der Worker rekonstruiert ihn aus
/// den gespeicherten Spalten (`lr_host`, `lr_geo`, Tags, Projekt).
#[derive(Clone)]
pub struct PipeCtx {
    pub state: AppState,
    pub key: Row,
    pub user: Row,
    pub headers: axum::http::HeaderMap,
}

impl PipeCtx {
    pub fn new(state: AppState, key: Row, user: Row, headers: axum::http::HeaderMap) -> PipeCtx {
        PipeCtx { state, key, user, headers }
    }
    fn genmedia(&self) -> crate::ext::genmedia::api::Ctx {
        crate::ext::genmedia::api::Ctx::new(self.state.clone(), self.key.clone(), self.user.clone(), self.headers.clone())
    }
}

/// Fehler der Pipeline (HTTP-Status, Meldung, Fehlercode) — wie `ApiError` im genmedia-Modul.
pub type PipeError = (u16, String, String);

fn pe(st: u16, msg: &str, code: &str) -> PipeError {
    (st, msg.to_string(), code.to_string())
}

fn permanent(st: u16, msg: &str) -> PipeError {
    pe(st, msg, "invalid_request_error")
}

/// Pipeline-Zeile lesen (nur eigene; Sub-Keys sehen keine).
pub fn own_pipeline(ctx: &PipeCtx, id: &str) -> Result<Row, PipeError> {
    // Sub-Keys starten keine Pipelines. Ihre `id` ist die des Eltern-Keys, ein Vergleich damit gäbe dessen Läufe frei.
    let sub = crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key);
    db::q1("SELECT * FROM skill_pipelines WHERE id=? AND user_id=?", &[&id, &ctx.user.i64("id")])
        .filter(|_| !sub)
        .ok_or_else(|| pe(404, "Pipeline nicht gefunden", "not_found"))
}

fn get_by_id(id: &str) -> Option<Row> {
    db::q1("SELECT * FROM skill_pipelines WHERE id=?", &[&id])
}

fn new_pipeline_id() -> String {
    format!("pipe_{}", &uuid::Uuid::new_v4().simple().to_string()[..16])
}

fn parse_json(s: &str, d: Value) -> Value {
    serde_json::from_str(s).unwrap_or(d)
}

/// Öffentliche Ansicht einer Pipeline.
pub fn pipeline_public(r: &Row) -> Value {
    json!({
        "id": r.str("id"),
        "status": r.str("status"),
        "phase": r.str("phase"),
        "attempt": r.i64("attempt"),
        "max_attempts": r.i64("max_attempts"),
        "planner_model": r.opt_str("planner_model"),
        "draft_model": r.str("draft_model"),
        "check_model": r.str("check_model"),
        "final_model": r.str("final_model"),
        "check_final": r.i64("check_final") == 1,
        "final_check": parse_json(r.str("final_check"), Value::Null),
        "max_cost": r.opt_f64("max_cost"),
        "spent_cost": r.f64("spent_cost"),
        "est_cost": r.opt_f64("est_cost"),
        "checklist": parse_json(r.str("checklist"), json!([])),
        "last_check": parse_json(r.str("last_check"), Value::Null),
        "draft_prompt": r.opt_str("draft_prompt"),
        "draft_job_id": r.opt_str("draft_job_id"),
        "final_job_id": r.opt_str("final_job_id"),
        "use_draft_as": r.opt_str("use_draft_as"),
        "error": r.opt_str("error"),
        "created_at": r.f64("created_at"),
        "updated_at": r.f64("updated_at"),
    })
}

// ---------------------------------------------------------------------------
// Lease (eigene Sperre je Lauf, bedingtes UPDATE, überlebt Neustarts)
// ---------------------------------------------------------------------------

fn lease_owner() -> String {
    // Knoten + Prozess: mehrere Worker auf demselben oder verschiedenen
    // Rechnern sehen dieselbe Zeile und gewinnen nur einmal.
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "local".into());
    format!("{host}:{}", std::process::id())
}

/// Sperre übernehmen: nur wenn frei oder abgelaufen (bedingtes UPDATE).
fn try_lease(id: &str, owner: &str) -> bool {
    let now = db::now();
    db::ex_count(
        "UPDATE skill_pipelines SET lease_owner=?, lease_until=?, updated_at=? WHERE id=? AND (lease_owner IS NULL OR lease_owner='' OR lease_until IS NULL OR lease_until<=?)",
        &[&owner, &(now + LEASE_SECS), &now, &id, &now],
    ) == 1
}

/// Lease während eines langen Schritts verlängern (nur für den Besitzer).
fn extend_lease(id: &str, owner: &str) {
    db::ex(
        "UPDATE skill_pipelines SET lease_until=? WHERE id=? AND lease_owner=?",
        &[&(db::now() + LEASE_SECS), &id, &owner],
    );
}

/// Lease freigeben (nur für den Besitzer).
fn release_lease(id: &str, owner: &str) {
    db::ex("UPDATE skill_pipelines SET lease_owner=NULL, lease_until=NULL WHERE id=? AND lease_owner=?", &[&id, &owner]);
}

/// Phase wechseln. Beendete Läufe bleiben beendet: Bricht der Nutzer ab, während ein Schritt noch arbeitet, darf dessen
/// Ergebnis den Abbruch nicht überschreiben.
fn set_phase(id: &str, phase: &str, extra: &[(&str, Value)]) -> bool {
    set_phase_spent(id, phase, 0.0, extra)
}

/// Wie `set_phase`, mit den Kosten des Schritts im selben UPDATE (ein Absturz dazwischen zählte sie sonst doppelt).
fn set_phase_spent(id: &str, phase: &str, spent: f64, extra: &[(&str, Value)]) -> bool {
    // Felder sind feste interne Namen (kein Nutzereingang) — SQL ist sicher.
    let mut sets: Vec<String> = vec!["phase=?".into(), "updated_at=?".into()];
    let mut params: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Text(phase.to_string()), rusqlite::types::Value::Real(db::now())];
    for (k, v) in extra {
        sets.push(format!("{k}=?"));
        params.push(sqlval_of(v));
    }
    if spent.is_finite() && spent > 0.0 {
        sets.push("spent_cost=spent_cost+?".into());
        params.push(rusqlite::types::Value::Real(spent));
    }
    let sql = format!("UPDATE skill_pipelines SET {} WHERE id=? AND phase NOT IN ('completed','failed','canceled','budget_exceeded')", sets.join(", "));
    params.push(rusqlite::types::Value::Text(id.to_string()));
    let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
    db::try_ex_count(&sql, &refs).unwrap_or(0) > 0
}

fn sqlval_of(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else if let Some(f) = n.as_f64() {
                rusqlite::types::Value::Real(f)
            } else {
                rusqlite::types::Value::Text(v.to_string())
            }
        }
        Value::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        Value::Null => rusqlite::types::Value::Null,
        _ => rusqlite::types::Value::Text(crate::pyjson::dumps(v)),
    }
}

fn spend_row(id: &str, add: f64) -> f64 {
    if add.is_finite() && add > 0.0 {
        db::ex("UPDATE skill_pipelines SET spent_cost=spent_cost+?2, updated_at=?3 WHERE id=?1", &[&id, &add, &db::now()]);
    }
    get_by_id(id).map(|r| r.f64("spent_cost")).unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// Fehler-Einteilung: endgültig vs. vorübergehend
// ---------------------------------------------------------------------------

/// Endgültige Fehler beenden die Pipeline; vorübergehende werden mit Abstand
/// und Obergrenze wiederholt (`next_at`, `retries`).
enum StepOutcome {
    Done,
    /// Endgültiger Fehler — Meldung und Phase stehen bereits in der DB-Zeile.
    Fail,
}

fn is_permanent_status(st: u16) -> bool {
    // 4xx ist endgültig (falsche Anfrage, kein Preis, verboten, Datei weg); nur diese drei lohnen einen neuen Versuch.
    (400..500).contains(&st) && !matches!(st, 408 | 425 | 429)
}

fn is_budget_error(e: &PipeError) -> bool {
    e.2 == "budget_exceeded" || e.0 == 402
}

/// Fehler verarbeiten: endgültig → `failed`/`budget_exceeded`, sonst
/// Wiederholung mit Abstand (`retries` zählen, Obergrenze `MAX_STEP_RETRIES`).
/// Bezahlte Schritte (Medien-Jobs) werden nie ohne Idempotenz wiederholt —
/// sie hängen an der gespeicherten Job-ID, nicht an dieser Schleife.
fn handle_step_error(id: &str, e: &PipeError, phase_back: &str) -> StepOutcome {
    if is_budget_error(e) {
        set_phase(id, "budget_exceeded", &[("status", json!("failed")), ("error", json!(e.1))]);
        return StepOutcome::Fail;
    }
    if is_permanent_status(e.0) {
        set_phase(id, "failed", &[("status", json!("failed")), ("error", json!(e.1))]);
        return StepOutcome::Fail;
    }
    let r = get_by_id(id);
    let retries = r.as_ref().map(|x| x.i64("retries")).unwrap_or(0) + 1;
    if retries > MAX_STEP_RETRIES {
        set_phase(id, "failed", &[("status", json!("failed")), ("error", json!(format!("Schritt nach {MAX_STEP_RETRIES} Wiederholungen gescheitert: {}", e.1))), ("retries", json!(retries))]);
        return StepOutcome::Fail;
    }
    let wait = RETRY_BASE_SECS * (retries as f64);
    set_phase(id, phase_back, &[("next_at", json!(db::now() + wait)), ("retries", json!(retries)), ("error", json!(e.1))]);
    StepOutcome::Done
}

fn reset_retries(id: &str) {
    db::ex("UPDATE skill_pipelines SET retries=0, next_at=NULL, updated_at=? WHERE id=?", &[&db::now(), &id]);
}

// ---------------------------------------------------------------------------
// Auftrags-Kontext (Host, Geo-Wunsch, Tags, Projekt) — beim Anlegen speichern,
// in jedem Schritt wiederherstellen (Vorbild `batch`/`endpoints::scope`).
// ---------------------------------------------------------------------------

struct StoredCtx {
    headers: axum::http::HeaderMap,
    host: String,
    tags: Vec<String>,
    project_id: i64,
}

fn stored_ctx(r: &Row) -> StoredCtx {
    let host = r.str("lr_host");
    let geo = r.opt_str("lr_geo").filter(|s| !s.is_empty()).map(str::to_string);
    let tags: Vec<String> = serde_json::from_str(r.str("lr_tags")).unwrap_or_default();
    let mut headers = axum::http::HeaderMap::new();
    if !host.is_empty()
        && let Ok(v) = axum::http::HeaderValue::from_str(host)
    {
        headers.insert("host", v);
    }
    if let Some(g) = &geo
        && let Ok(v) = axum::http::HeaderValue::from_str(g)
    {
        headers.insert("x-lr-geo", v);
    }
    if !tags.is_empty()
        && let Ok(v) = axum::http::HeaderValue::from_str(&tags.join(","))
    {
        headers.insert("x-lr-tags", v);
    }
    let project_id = r.i64("lr_project");
    if project_id > 0
        && let Ok(v) = axum::http::HeaderValue::from_str(&project_id.to_string())
    {
        headers.insert("x-lr-project", v);
    }
    StoredCtx { headers, host: host.to_string(), tags, project_id }
}

/// Schritt im gespeicherten Kontext ausführen: Endpoint-Regeln, Tags und Projekt gelten wie bei der Anfrage. Der Kontext
/// muss beim Ausführen anliegen, nicht nur beim Erzeugen der Future.
async fn with_stored_ctx<Fut>(r: &Row, fut: Fut) -> Result<(), PipeError>
where
    Fut: std::future::Future<Output = Result<(), PipeError>>,
{
    let sc = stored_ctx(r);
    let ep = crate::core::endpoints::by_host(&sc.host);
    if ep.is_none() && r.i64("lr_endpoint") > 0 {
        return Err(pe(403, "Der Endpoint dieses Laufs ist gelöscht oder ausgeschaltet", "forbidden"));
    }
    let v3ctx = crate::ext::v3::ctx_of(sc.tags, sc.project_id);
    crate::core::endpoints::scope(ep, crate::ext::v3::scope_with(v3ctx, fut)).await
}

// ---------------------------------------------------------------------------
// Schätzung und Buchung (echte Beträge, keine Schätz-Buchung)
// ---------------------------------------------------------------------------

async fn estimate_chat(_ctx: &PipeCtx, model: &str, prompt_chars: usize) -> Result<f64, PipeError> {
    // Teuerste Routen-Kandidaten des Modells als Preisgrundlage (wie im
    // Responses-Pfad) — ohne Route gibt es keinen Preis (402/404, nie kostenlos).
    let routes = model_chat_routes(model);
    if routes.is_empty() {
        return Err(pe(404, &format!("Unbekanntes Modell '{model}'"), "model_not_found"));
    }
    let est = crate::core::limits::est_request_candidates(
        &json!({"model": model, "max_tokens": 2000, "messages": [{"role": "user", "content": "x".repeat(prompt_chars.min(20_000))}]}),
        Some(&routes),
    )
    .0;
    if est.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        return Err(pe(402, &format!("Preis für das Prüf-/Entwurf-Modell '{model}' ist nicht hinterlegt"), "price_unknown"));
    }
    Ok(est)
}

fn model_chat_routes(model: &str) -> Vec<crate::core::Route> {
    let Some((mrow, _)) = crate::core::models::resolve_model(model) else {
        return Vec::new();
    };
    crate::core::routing::routes_for(mrow.i64("id"), None, None)
}

async fn estimate_media(ctx: &PipeCtx, body: &Value) -> Result<f64, PipeError> {
    let gm = ctx.genmedia();
    let v = crate::ext::genmedia::api::estimate(&gm, body).await.map_err(|e| (e.0, e.1.clone(), e.2.clone()))?;
    v.get("estimated_cost")
        .and_then(Value::as_f64)
        .filter(|x| *x > 0.0)
        .ok_or_else(|| pe(402, "Preis für das End-Modell ist nicht hinterlegt", "price_unknown"))
}

/// Echte Kosten eines Chat-Aufrufs aus der Verbrauchszeile (gen_id des Replies).
fn chat_cost_booked(reply_body: &Value, fallback_est: f64) -> f64 {
    if let Some(gid) = reply_body.get("id").and_then(Value::as_str)
        && let Some(u) = db::q1("SELECT cost FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1", &[&gid])
        && u.opt_f64("cost").is_some_and(|c| c > 0.0)
    {
        return u.f64("cost");
    }
    fallback_est
}

/// Gebuchte Kosten eines beendeten Medien-Jobs. Ohne Buchung (erstattet, nie gestartet) ist es nichts, nie die Schätzung.
fn job_cost_booked(job_id: &str) -> f64 {
    db::q1("SELECT SUM(cost) c FROM usage WHERE gen_id=?", &[&job_id]).map_or(0.0, |u| u.f64("c")).max(0.0)
}

fn check_cost_against_budget(r: &Row, est: f64) -> Result<(), PipeError> {
    if let Some(mc) = r.opt_f64("max_cost")
        && r.f64("spent_cost") + est > mc
    {
        return Err(pe(402, "Höchstkosten würden überschritten", "budget_exceeded"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Chat über den normalen Weg (Planner/Prüfer) — mit echter Buchung
// ---------------------------------------------------------------------------

async fn chat_once(ctx: &PipeCtx, model: &str, messages: Vec<Value>, max_tokens: i64, est: f64, pipe_id: &str) -> Result<String, PipeError> {
    let body = json!({"model": model, "messages": messages, "stream": false, "max_tokens": max_tokens, "temperature": 0.2});
    let rq = crate::proxy::util::Rq { headers: ctx.headers.clone(), path: "/v1/chat/completions".into(), query: vec![] };
    let resp = crate::proxy::handle::handle(&ctx.state, &rq, "openai", "chat", Some((ctx.key.clone(), ctx.user.clone())), Some(body), None, None).await;
    match resp {
        crate::proxy::util::Rsp::Json(rep) => {
            if rep.status >= 400 {
                let m = rep.body.get("error").and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("Anbieter-Fehler").to_string();
                return Err((rep.status, m, "upstream_error".to_string()));
            }
            // Echten Betrag aus der Verbrauchszeile verbuchen (nicht die Schätzung).
            let booked = chat_cost_booked(&rep.body, est);
            spend_row(pipe_id, booked);
            let text = rep
                .body
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(text)
        }
        crate::proxy::util::Rsp::Stream(_) => Err(pe(502, "Unerwarteter Stream vom Chat-Weg", "upstream_error")),
    }
}

// ---------------------------------------------------------------------------
// Medien-Job warten (echter Endzustand, Kosten aus der Buchung)
// ---------------------------------------------------------------------------

enum JobWait {
    Done,
    Failed(String),
    /// Vorübergehend: noch nicht fertig / Anbieter antwortet nicht.
    Pending,
}

/// Einen gestarteten Job bis zum Endzustand verfolgen: **nur lesen**.
/// Pollen/Kopieren/Buchen macht der genmedia-Worker (Hintergrund-Loop bzw.
/// `run_once` des Aufrufers) — kein Poll-Trigger von hier, sonst lägen
/// Submit-Task, Poll und Copy in einem Task und der Lauf hinge.
async fn await_job(_ctx: &PipeCtx, job_id: &str, owner: &str, pipe_id: &str) -> JobWait {
    match crate::ext::genmedia::store::job_by_id(job_id) {
        Some(job) => {
            let st = job.str("status").to_string();
            match st.as_str() {
                "completed" => JobWait::Done,
                "failed" | "blocked" | "expired" => JobWait::Failed(job.opt_str("error").unwrap_or("Medien-Job fehlgeschlagen").to_string()),
                "canceled" => JobWait::Failed("Medien-Job wurde abgebrochen".into()),
                _ => {
                    extend_lease(pipe_id, owner);
                    JobWait::Pending
                }
            }
        }
        None => JobWait::Failed("Medien-Job nicht gefunden".into()),
    }
}

/// Kam der Abbruch, während der Job gerade startete? Dann kannte er die Job-ID noch nicht: hier nachholen.
async fn stop_if_canceled(ctx: &PipeCtx, id: &str, job_id: &str) -> bool {
    if !get_by_id(id).is_some_and(|r| r.str("phase") == "canceled") {
        return false;
    }
    if let Err(e) = crate::ext::genmedia::api::cancel(&ctx.genmedia(), job_id).await {
        tracing::warn!("Medien-Lauf {id}: Job {job_id} läuft nach Abbruch weiter: {}", e.1);
    }
    true
}

async fn genmedia_start(ctx: &PipeCtx, body: &Value, idem: &str) -> Result<crate::ext::genmedia::api::StartOutcome, PipeError> {
    let gm = ctx.genmedia();
    crate::ext::genmedia::api::start(&gm, body, Some(idem)).await.map_err(|e| (e.0, e.1.clone(), e.2.clone()))
}

// ---------------------------------------------------------------------------
// Prüfergebnis parsen
// ---------------------------------------------------------------------------

fn extract_json_object(text: &str) -> Option<Map<String, Value>> {
    let start = text.find('{')?;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in text[start..].char_indices() {
        match c {
            '"' if !esc => in_str = !in_str,
            '\\' if in_str => esc = !esc,
            '{' | '[' if !in_str => depth += 1,
            '}' | ']' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    let slice = &text[start..start + i + c.len_utf8()];
                    return serde_json::from_str::<Map<String, Value>>(slice).ok();
                }
            }
            _ => esc = false,
        }
    }
    None
}

/// Prüfergebnis parsen. Unlesbar → „nicht bestanden“ (nie Freigabe).
pub fn parse_check(text: &str) -> Value {
    match extract_json_object(text) {
        Some(m) => {
            let passed = m.get("passed").and_then(Value::as_bool).unwrap_or(false);
            json!({
                "passed": passed,
                "defects": m.get("defects").cloned().unwrap_or(json!([])),
                "hint": m.get("hint").and_then(Value::as_str).unwrap_or(""),
                "raw": text.chars().take(4000).collect::<String>(),
            })
        }
        None => json!({"passed": false, "defects": ["Prüfer-Antwort war kein lesbares JSON"], "hint": "Antwort als JSON mit passed/defects/hint liefern", "raw": text.chars().take(4000).collect::<String>()}),
    }
}

// ---------------------------------------------------------------------------
// Vision-Eingaben: echte Dateien aus dem eigenen Speicher
// ---------------------------------------------------------------------------

fn model_modalities(model: &str) -> Vec<String> {
    let Some((mrow, _)) = crate::core::models::resolve_model(model) else {
        return Vec::new();
    };
    mrow.opt_str("input_modalities")
        .unwrap_or("text")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn can_see_images(model: &str) -> bool {
    model_modalities(model).iter().any(|x| x == "image")
}

fn can_see_video(model: &str) -> bool {
    model_modalities(model).iter().any(|x| x == "video")
}

/// Ergebnisdatei eines Jobs lesen (eigener Speicher). `idx` = Ausgabe-Nummer.
async fn read_output_bytes(job_id: &str, idx: i64) -> Result<(Vec<u8>, String), PipeError> {
    let outs = crate::ext::genmedia::store::copied_outputs(job_id);
    let Some(o) = outs.iter().find(|x| x.i64("idx") == idx) else {
        return Err(pe(410, &format!("Ergebnis {idx} des Jobs {job_id} ist nicht verfügbar"), "invalid_request_error"));
    };
    // Vor dem Lesen: Ein Video kann Hunderte MB haben.
    let size = tokio::fs::metadata(o.str("file_path")).await.map_or(0, |m| m.len());
    if size > MAX_CHECK_IMAGE_BYTES as u64 {
        return Err(pe(413, &format!("Ergebnis {idx} ist zu groß für die Vision-Prüfung (max. {} MB)", MAX_CHECK_IMAGE_BYTES >> 20), "invalid_request_error"));
    }
    let bytes = tokio::fs::read(o.str("file_path")).await.map_err(|_| pe(410, "Ergebnisdatei ist nicht lesbar", "invalid_request_error"))?;
    Ok((bytes, o.str("content_type").to_string()))
}

fn sniff_ct(bytes: &[u8], fallback: &str) -> String {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png".into()
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        "image/jpeg".into()
    } else if bytes.starts_with(b"GIF8") {
        "image/gif".into()
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp".into()
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        "video/mp4".into()
    } else if fallback.is_empty() {
        "application/octet-stream".into()
    } else {
        fallback.to_string()
    }
}

/// Bild als `data:`-Teil für die Vision-Anfrage (echte Bytes, kein Link).
/// Zu große Dateien werden abgelehnt statt verkürzt (kein stilles Verlieren).
fn image_part(bytes: &[u8], filename_hint: &str) -> Result<Value, PipeError> {
    if bytes.len() > MAX_CHECK_IMAGE_BYTES {
        return Err(pe(413, &format!("Prüfbild '{filename_hint}' zu groß für die Vision-Prüfung (max. {} Bytes)", MAX_CHECK_IMAGE_BYTES), "invalid_request_error"));
    }
    use base64::Engine;
    let ct = sniff_ct(bytes, "");
    if !ct.starts_with("image/") {
        return Err(pe(400, &format!("Ergebnis '{filename_hint}' ist kein Bild ({ct})"), "invalid_request_error"));
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    Ok(json!({"type": "image_url", "image_url": {"url": format!("data:{ct};base64,{b64}")}}))
}

/// Video-Datei als `data:`-Teil (nur wenn das Prüf-Modell Video annimmt).
fn video_part(bytes: &[u8], filename_hint: &str) -> Result<Value, PipeError> {
    if bytes.len() > MAX_CHECK_IMAGE_BYTES {
        return Err(pe(413, &format!("Prüfvideo '{filename_hint}' zu groß für die Vision-Prüfung (max. {} Bytes)", MAX_CHECK_IMAGE_BYTES), "invalid_request_error"));
    }
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    Ok(json!({"type": "video_url", "video_url": {"url": format!("data:video/mp4;base64,{b64}")}}))
}

// ---------------------------------------------------------------------------
// Rechte-Prüfung und Anlage
// ---------------------------------------------------------------------------

fn has_chat_permission(ctx: &PipeCtx, model: &str) -> Result<(), PipeError> {
    if model.trim().is_empty() {
        return Err(permanent(400, "Modell fehlt"));
    }
    let Some((mrow, _)) = crate::core::models::resolve_model(model) else {
        return Err(pe(404, &format!("Unbekanntes Modell '{model}'"), "model_not_found"));
    };
    if let Err(d) = crate::core::models::model_rule(Some(&ctx.user), mrow.str("slug")) {
        return Err(pe(403, &d.message, "forbidden"));
    }
    let (ok, st, why) = crate::core::key_state(&ctx.key, Some(mrow.str("slug")), false);
    if !ok {
        return Err(pe(st, &crate::brand::msg(&why), "limit_exceeded"));
    }
    Ok(())
}

fn caps_for_model(model: &str) -> Option<crate::ext::genmedia::caps::Caps> {
    let (mrow, _) = crate::core::models::resolve_model(model)?;
    let routes = crate::core::routing::routes_for(mrow.i64("id"), None, None);
    for r in &routes {
        let rr = crate::proxy::util::route_row(r);
        if let Some(c) = crate::ext::genmedia::caps::Caps::of_route(&rr) {
            return Some(c);
        }
    }
    None
}

/// Ob das Entwurf-Modell als Medien-Modell taugt (Caps vorhanden).
fn media_caps_ok(model: &str) -> Result<crate::ext::genmedia::caps::Caps, PipeError> {
    caps_for_model(model).ok_or_else(|| pe(400, &format!("Modell '{model}' ist kein Medien-Modell (keine Fähigkeiten hinterlegt) — draft_model/final_model müssen Medien-Modelle sein"), "model_not_found"))
}

/// Pipeline anlegen (Validierung aller Modelle + Gesamtschätzung + Kontext speichern).
pub async fn create(ctx: &PipeCtx, body: &Value) -> Result<Row, PipeError> {
    // Sub-Keys: wie `genmedia::api::start` ablehnen (asynchrone Läufe mit
    // eigenem Key-Stand/Fallback wären sonst uneinheitlich).
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key) {
        return Err(pe(403, "Ephemeral Keys dürfen keine Medien-Pipelines starten", "forbidden"));
    }
    let g = |k: &str| body.get(k).filter(|v| !v.is_null());
    let planner_model = g("planner_model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let draft_model = g("draft_model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let check_model = g("check_model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let final_model = g("final_model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if draft_model.is_empty() || check_model.is_empty() || final_model.is_empty() {
        return Err(permanent(400, "draft_model, check_model und final_model sind Pflicht (draft_model/final_model sind Medien-Modelle)"));
    }
    // Entwurf und Endfassung sind Medien-Modelle (Jobs), der Prüfer ein Chat-Modell.
    let draft_caps = media_caps_ok(&draft_model)?;
    let final_caps = media_caps_ok(&final_model)?;
    has_chat_permission(ctx, &check_model)?;
    if !planner_model.is_empty() {
        has_chat_permission(ctx, &planner_model)?;
    }
    // Der Prüfer muss sehen können, was er prüft. Ersatzweise erzeugte Einzelbilder sagen nichts über das Video aus.
    use crate::ext::genmedia::caps::MediaKind;
    let check_final = g("check_final").and_then(Value::as_bool).unwrap_or(false);
    for (what, caps, on) in [("Entwurf", &draft_caps, true), ("Endfassung", &final_caps, check_final)] {
        match caps.kind {
            _ if !on => {}
            MediaKind::Image if can_see_images(&check_model) => {}
            MediaKind::Video if can_see_video(&check_model) => {}
            MediaKind::Video => {
                return Err(permanent(400, &format!("Prüf-Modell '{check_model}' kann keine Videos annehmen ({what}). Entweder ein Modell mit Video-Eingabe wählen oder als Entwurf ein Bild-Modell nehmen und es mit use_draft_as als Start-Frame weitergeben.")));
            }
            MediaKind::Image => {
                return Err(permanent(400, &format!("Prüf-Modell '{check_model}' kann keine Bilder annehmen ({what}).")));
            }
            _ => return Err(permanent(400, &format!("{what}: Nur Bilder und Videos lassen sich automatisch prüfen."))),
        }
    }
    let max_cost = g("max_cost").and_then(Value::as_f64);
    let max_attempts_v = g("max_attempts").and_then(Value::as_i64).unwrap_or(3);
    if !(1..=10).contains(&max_attempts_v) {
        return Err(permanent(400, "max_attempts muss zwischen 1 und 10 liegen"));
    }
    let checklist: Vec<Value> = g("checklist").and_then(Value::as_array).cloned().unwrap_or_default();
    if checklist.len() > 50 {
        return Err(permanent(400, "checklist darf höchstens 50 Punkte haben"));
    }
    let require_confirmation = g("require_confirmation").and_then(Value::as_bool).unwrap_or(false);
    let use_draft_as = g("use_draft_as").and_then(Value::as_str).map(str::to_string).filter(|s| !s.trim().is_empty());
    if let Some(role) = &use_draft_as
        && !final_caps.inputs.iter().any(|i| json!(i.role) == json!(role))
    {
        return Err(permanent(400, &format!("Das End-Modell '{final_model}' nimmt keine Eingabe '{role}' an (use_draft_as)")));
    }
    let shot_v = g("shot").cloned().unwrap_or(json!({}));
    let media_body = g("media").cloned().unwrap_or(json!({}));
    let draft_media_body = g("draft_media").cloned().unwrap_or(json!({}));
    let prompt_for_draft = g("prompt").and_then(Value::as_str).unwrap_or("").to_string();

    // --- Gesamtschätzung: alle Versuche (Planung + Entwurf + Prüfung) + Endfassung
    let mut est_total = 0.0;
    let per_attempt = {
        let mut s = 0.0;
        if !planner_model.is_empty() {
            s += estimate_chat(ctx, &planner_model, prompt_for_draft.len() + 4096).await?;
        }
        let mut dm = media_body_for(&draft_media_body, &draft_model, &prompt_for_draft, &shot_v);
        if dm.get("prompt").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty())
            && let Some(o) = dm.as_object_mut()
        {
            o.insert("prompt".into(), json!("Entwurf"));
        }
        s += estimate_media(ctx, &dm).await?;
        s += estimate_chat(ctx, &check_model, 16384).await?;
        s
    };
    est_total += per_attempt * (max_attempts_v as f64);
    let final_media = media_body_for(&media_body, &final_model, &prompt_for_draft, &shot_v);
    let mut fm = final_media.clone();
    if fm.get("prompt").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty())
        && let Some(o) = fm.as_object_mut()
    {
        o.insert("prompt".into(), json!("Endfassung"));
    }
    est_total += estimate_media(ctx, &fm).await?;
    if check_final {
        est_total += estimate_chat(ctx, &check_model, 16384).await?;
    }
    if let Some(mc) = max_cost {
        if mc.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) || !mc.is_finite() {
            return Err(permanent(400, "max_cost muss positiv sein"));
        }
        if est_total > mc {
            return Err(pe(402, &format!("Geschätzte Gesamtkosten ({est_total:.4} USD) überschreiten max_cost ({mc:.4} USD) — alle {} Versuche plus Endfassung eingerechnet", max_attempts_v), "budget_exceeded"));
        }
    }

    // Auftrags-Kontext speichern (Host, Geo-Wunsch, Tags, Projekt) — der
    // Worker stellt ihn in jedem Schritt wieder her.
    let host = crate::proxy::prepare::request_host_of(&ctx.headers);
    let geo_wish = crate::proxy::prepare::geo_wish_of(&ctx.headers);
    let tags = crate::ext::v3::finops::extract_tags(&ctx.headers, body);
    let project_ref = ctx.headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let project_id = crate::ext::v3::finops::check_project_access(ctx.user.i64("id"), ctx.user.str("role") == "admin" && !crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key), &project_ref, &draft_model)
        .map_err(|e| pe(e.0, &e.1, "invalid_request_error"))?
        .unwrap_or(0);

    let id = new_pipeline_id();
    let now = db::now();
    let ok = db::ex(
        "INSERT INTO skill_pipelines(id,user_id,key_id,status,phase,planner_model,draft_model,check_model,final_model,checklist,shot,media,draft_media,prompt,max_cost,spent_cost,est_cost,attempt,max_attempts,require_confirmation,check_final,use_draft_as,lr_host,lr_geo,lr_tags,lr_project,lr_endpoint,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &id,
            &ctx.user.i64("id"),
            &ctx.key.i64("id"),
            &"running",
            &initial_phase(&planner_model),
            &planner_model,
            &draft_model,
            &check_model,
            &final_model,
            &crate::pyjson::dumps(&Value::Array(checklist)),
            &crate::pyjson::dumps(&shot_v),
            &crate::pyjson::dumps(&final_media),
            &crate::pyjson::dumps(&draft_media_body),
            &prompt_for_draft,
            &max_cost,
            &0.0,
            &est_total,
            &1,
            &max_attempts_v,
            &i64::from(require_confirmation),
            &i64::from(check_final),
            &use_draft_as,
            &host,
            &geo_wish,
            &crate::pyjson::dumps(&json!(tags)),
            &project_id,
            &i64::from(crate::core::endpoints::by_host(&host).is_some()),
            &now,
            &now,
        ],
    );
    if ok == 0 {
        return Err(pe(500, "Pipeline konnte nicht angelegt werden", "api_error"));
    }
    get_by_id(&id).ok_or_else(|| pe(500, "Pipeline nicht gefunden", "api_error"))
}

fn initial_phase(planner_model: &str) -> &'static str {
    if planner_model.is_empty() {
        "drafting"
    } else {
        "planning"
    }
}

/// Medien-Body mit Modell, Prompt (aus `prompt` oder kompiliertem Shot) bauen.
fn media_body_for(media_in: &Value, model: &str, prompt: &str, shot_v: &Value) -> Value {
    let mut m = media_in.clone();
    if !m.is_object() {
        m = json!({});
    }
    if let Some(o) = m.as_object_mut() {
        o.entry("model").or_insert_with(|| json!(model));
        if o.get("prompt").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
            let p = if !prompt.trim().is_empty() {
                prompt.to_string()
            } else if shot_v.as_object().is_some_and(|x| !x.is_empty()) {
                let shot = compile::shot_from_value(shot_v);
                if shot.subject.trim().is_empty() {
                    String::new()
                } else {
                    let caps0 = caps_for_model(model).unwrap_or_default();
                    let fam = Family::detect(&caps0, model);
                    compile::compile(&shot, &caps0, fam).prompt
                }
            } else {
                String::new()
            };
            if !p.trim().is_empty() {
                o.insert("prompt".into(), json!(p));
            }
        }
    }
    m
}

// ---------------------------------------------------------------------------
// Schritte (jeder mit Lease; Fehler über handle_step_error eingeteilt)
// ---------------------------------------------------------------------------

async fn step(ctx: &PipeCtx, id: &str) -> Result<Row, PipeError> {
    let r = get_by_id(id).ok_or_else(|| pe(404, "Pipeline nicht gefunden", "not_found"))?;
    let phase = r.str("phase").to_string();
    if is_terminal(&phase) || phase == "awaiting_confirmation" {
        return Ok(r);
    }
    // Fälligkeit (vorübergehende Wiederholung mit Abstand) respektieren.
    if let Some(next_at) = r.opt_f64("next_at").filter(|x| *x != 0.0)
        && db::now() < next_at
    {
        return Ok(r);
    }
    // Key/Nutzer-Lebenszyklus prüfen: gelöschter/gesperrter/abgelaufener Key
    // oder deaktivierter Nutzer beendet den Lauf (kein ewiges Offenbleiben).
    if let Err(e) = key_user_alive(&r) {
        set_phase(id, "failed", &[("status", json!("failed")), ("error", json!(e.1))]);
        return Ok(get_by_id(id).unwrap_or(r));
    }
    let owner = lease_owner();
    if !try_lease(id, &owner) {
        // Ein anderer Worker/Knoten arbeitet gerade an diesem Lauf.
        return Ok(get_by_id(id).unwrap_or(r));
    }
    let _lease_guard = LeaseGuard { id: id.to_string(), owner: owner.clone() };
    let r = get_by_id(id).unwrap_or(r);
    let result = {
        let work = with_stored_ctx(&r, step_inner(ctx, id, &owner));
        futures::pin_mut!(work);
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs_f64(LEASE_SECS / 4.0), &mut work).await {
                Ok(r) => break r,
                Err(_) => extend_lease(id, &owner),
            }
        }
    };
    match result {
        Ok(()) => Ok(get_by_id(id).unwrap_or(r)),
        Err(e) => {
            handle_step_error(id, &e, &phase);
            Ok(get_by_id(id).unwrap_or(r))
        }
    }
}

struct LeaseGuard {
    id: String,
    owner: String,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        release_lease(&self.id, &self.owner);
    }
}

fn key_user_alive(r: &Row) -> Result<(), PipeError> {
    let Some(key) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&r.i64("key_id")]) else {
        return Err(pe(403, "Der auslösende API-Key existiert nicht mehr — Pipeline beendet", "forbidden"));
    };
    if crate::core::key::locked(&key) {
        return Err(pe(403, "Der auslösende API-Key ist deaktiviert — Pipeline beendet", "forbidden"));
    }
    if let Some(exp) = key.opt_f64("expires_at").filter(|x| *x != 0.0)
        && db::now() > exp
    {
        return Err(pe(403, "Der auslösende API-Key ist abgelaufen — Pipeline beendet", "forbidden"));
    }
    let Some(_user) = db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&r.i64("user_id")]) else {
        return Err(pe(403, "Der Kontoinhaber ist nicht (mehr) aktiv — Pipeline beendet", "forbidden"));
    };
    // Frische Zeilen für die Schritte (Rechte/Budgets gelten zum Laufzeitpunkt).
    Ok(())
}

/// Frische Key-/Nutzer-Zeilen für einen Schritt laden (nach Lease).
fn fresh_ctx(state: &AppState, r: &Row, headers: axum::http::HeaderMap) -> Result<PipeCtx, PipeError> {
    let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&r.i64("key_id")]).ok_or_else(|| pe(403, "API-Key existiert nicht mehr", "forbidden"))?;
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&r.i64("user_id")]).ok_or_else(|| pe(403, "Nutzer existiert nicht mehr", "forbidden"))?;
    Ok(PipeCtx::new(state.clone(), key, user, headers))
}

async fn step_inner(ctx: &PipeCtx, id: &str, owner: &str) -> Result<(), PipeError> {
    let r = get_by_id(id).ok_or_else(|| pe(404, "Pipeline nicht gefunden", "not_found"))?;
    let phase = r.str("phase").to_string();
    // Frischer Kontext je Schritt (Key/Nutzer aktuell, Header aus der DB).
    let sc = stored_ctx(&r);
    let sctx = fresh_ctx(&ctx.state, &r, sc.headers.clone())?;
    match phase.as_str() {
        "planning" => run_planning(&sctx, id, owner, &r).await,
        "drafting" => run_draft(&sctx, id, owner, &r).await,
        "checking" => run_check(&sctx, id, &r).await,
        "awaiting_confirmation" => Ok(()),
        "finalizing" => run_final(&sctx, id, owner, &r).await,
        "checking_final" => run_check_final(&sctx, id).await,
        other => Err(pe(409, &format!("Unbekannte Phase '{other}'"), "conflict")),
    }
}

/// Planner (Chat): Prompt verfeinern / ShotSpec zu Text machen.
async fn run_planning(ctx: &PipeCtx, id: &str, _owner: &str, r: &Row) -> Result<(), PipeError> {
    let planner = r.str("planner_model");
    if planner.is_empty() {
        set_phase(id, "drafting", &[]);
        return Ok(());
    }
    let base = r.str("prompt");
    let shot_v = parse_json(r.str("shot"), json!({}));
    let mut instruction = if base.trim().is_empty() {
        "Schreibe einen präzisen Bild-/Video-Prompt. Antworte nur mit dem Prompt-Text.".to_string()
    } else {
        base.to_string()
    };
    if shot_v.as_object().is_some_and(|o| !o.is_empty()) {
        instruction.push_str(&format!("\nShot: {}", crate::pyjson::dumps(&shot_v)));
    }
    let attempt = r.i64("attempt");
    if attempt > 1 {
        let last = parse_json(r.str("last_check"), json!({}));
        if let Some(hint) = last.get("hint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            instruction.push_str(&format!("\nHinweis aus der letzten Prüfung: {hint}"));
        }
    }
    let est = estimate_chat(ctx, planner, instruction.len() + 4096).await?;
    check_cost_against_budget(r, est)?;
    // Chat hat keine Idempotenz-Kennung — Wiederholungen laufen über
    // retries/next_at und die Budget-Prüfung vor jedem Aufruf.
    let text = chat_once(ctx, planner, vec![json!({"role": "user", "content": instruction})], 2000, est, id).await?;
    let out = text.trim().to_string();
    if out.is_empty() {
        return Err(pe(502, "Planer-Modell hat keinen Text geliefert", "upstream_error"));
    }
    db::ex("UPDATE skill_pipelines SET draft_prompt=?2, updated_at=?3 WHERE id=?1", &[&id, &out, &db::now()]);
    reset_retries(id);
    set_phase(id, "drafting", &[]);
    Ok(())
}

/// Entwurf (Medien-Job): starten (Idempotenz!), Job-ID speichern, bis zum
/// Endzustand warten. Bei Neustart wird der vorhandene Job weiterverfolgt.
async fn run_draft(ctx: &PipeCtx, id: &str, owner: &str, r: &Row) -> Result<(), PipeError> {
    let attempt = r.i64("attempt");
    let idem = format!("{id}:draft:{attempt}");
    // Prompt: Planner-Text (draft_prompt) oder Anfrage-Prompt oder kompilierter Shot.
    let prompt_text = r
        .opt_str("draft_prompt")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r.str("prompt"))
        .to_string();
    let draft_media = parse_json(r.str("draft_media"), json!({}));
    let shot_v = parse_json(r.str("shot"), json!({}));
    let mut body = media_body_for(&draft_media, r.str("draft_model"), &prompt_text, &shot_v);
    if body.get("prompt").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
        return Err(permanent(400, "Kein Prompt für den Entwurf vorhanden (prompt oder shot.subject nötig)"));
    }
    if let Some(o) = body.as_object_mut() {
        o.insert("model".into(), json!(r.str("draft_model")));
    }

    // Vorhandenen Job weiterverfolgen (Neustart/DB-Zustand), sonst starten.
    let job_id = match r.opt_str("draft_job_id").filter(|s| !s.trim().is_empty()) {
        Some(j) => j.to_string(),
        None => {
            let est = estimate_media(ctx, &body).await?;
            check_cost_against_budget(r, est)?;
            let out = genmedia_start(ctx, &body, &idem).await?;
            let job = out.job.str("id").to_string();
            // Job-ID VOR dem Warten speichern (Absturz-Sicherheit).
            db::ex("UPDATE skill_pipelines SET draft_job_id=?, draft_job_attempt=?, updated_at=? WHERE id=?", &[&job, &attempt, &db::now(), &id]);
            if stop_if_canceled(ctx, id, &job).await {
                return Ok(());
            }
            job
        }
    };
    match await_job(ctx, &job_id, owner, id).await {
        JobWait::Done => {
            reset_retries(id);
            set_phase_spent(id, "checking", job_cost_booked(&job_id), &[]);
            Ok(())
        }
        JobWait::Failed(msg) => {
            set_phase_spent(id, "failed", job_cost_booked(&job_id), &[("status", json!("failed")), ("error", json!(msg))]);
            Ok(())
        }
        JobWait::Pending => Ok(()), // nächster Worker-Lauf verfolgt weiter (Lease läuft ab)
    }
}

/// Prüfung (Vision): echte Ergebnisdatei(en) mit der Prüfliste an das
/// Prüf-Modell, Videos als ganze Datei.
async fn run_check(ctx: &PipeCtx, id: &str, r: &Row) -> Result<(), PipeError> {
    let job_id = r.opt_str("draft_job_id").ok_or_else(|| permanent(409, "Kein Entwurf-Job vorhanden"))?;
    let verdict = check_job(ctx, id, r, job_id).await?;
    db::ex("UPDATE skill_pipelines SET last_check=?2, updated_at=?3 WHERE id=?1", &[&id, &crate::pyjson::dumps(&verdict), &db::now()]);
    if verdict.get("passed").and_then(Value::as_bool) == Some(true) {
        reset_retries(id);
        if r.i64("require_confirmation") == 1 {
            set_phase(id, "awaiting_confirmation", &[]);
        } else {
            set_phase(id, "finalizing", &[]);
        }
        Ok(())
    } else {
        advance_attempt(id)
    }
}

async fn check_job(ctx: &PipeCtx, id: &str, r: &Row, job_id: &str) -> Result<Value, PipeError> {
    let checklist: Vec<Value> = parse_json(r.str("checklist"), json!([])).as_array().cloned().unwrap_or_default();
    let list_text: Vec<String> = checklist.iter().filter_map(Value::as_str).map(|s| format!("- {s}")).collect();
    let list_joined = if list_text.is_empty() { "(keine)".to_string() } else { list_text.join("\n") };
    let sys = "Du bist ein strenger Prüfer für Bilder und Videos. Antworte ausschließlich mit einem JSON-Objekt: {\"passed\": true|false, \"defects\": [\"…\"], \"hint\": \"…\"}. Unlesbares gilt als nicht bestanden.";
    let check_model = r.str("check_model");
    let outs = crate::ext::genmedia::store::copied_outputs(job_id);
    if outs.is_empty() {
        return Err(pe(410, &format!("Der Job {job_id} hat kein Ergebnis gespeichert"), "invalid_request_error"));
    }
    let mut parts = vec![json!({"type": "text", "text": format!("Prüfe das Ergebnis gegen diese Checkliste:\n{list_joined}")})];
    // Alle Ausgaben des Jobs, nicht nur die erste.
    for o in outs.iter().take(MAX_CHECK_OUTPUTS) {
        let (bytes, ct) = read_output_bytes(job_id, o.i64("idx")).await?;
        let video = sniff_ct(&bytes, &ct).starts_with("video/");
        if (video && !can_see_video(check_model)) || (!video && !can_see_images(check_model)) {
            return Err(permanent(400, &format!("Prüf-Modell '{check_model}' kann das Ergebnis nicht sehen (braucht image- oder video-Eingabe)")));
        }
        parts.push(if video { video_part(&bytes, job_id)? } else { image_part(&bytes, job_id)? });
    }
    let est = estimate_chat(ctx, check_model, 16384).await?;
    check_cost_against_budget(r, est)?;
    // Antwortet der Prüfer nicht, wird nur die Prüfung wiederholt. Als „nicht bestanden“ gewertet, kostete jeder
    // Ausfall einen neuen Entwurf.
    let reply = chat_once(ctx, check_model, vec![json!({"role": "system", "content": sys}), json!({"role": "user", "content": parts})], 800, est, id).await?;
    Ok(parse_check(&reply))
}

fn advance_attempt(id: &str) -> Result<(), PipeError> {
    let r = get_by_id(id).ok_or_else(|| pe(404, "Pipeline nicht gefunden", "not_found"))?;
    let attempt = r.i64("attempt");
    let maxa = r.i64("max_attempts");
    if attempt >= maxa {
        set_phase(id, "failed", &[("status", json!("failed")), ("error", json!(format!("Prüfung nach {maxa} Versuchen nicht bestanden"))), ("attempt", json!(attempt))]);
    } else {
        // Nächster Versuch: alten Draft-Job verwerfen (neue Idempotenz-Kennung). Ohne Planer kommt der Hinweis des
        // Prüfers direkt in den Prompt, sonst würde derselbe Entwurf noch einmal bezahlt.
        let mut next = vec![("attempt", json!(attempt + 1)), ("draft_job_id", Value::Null)];
        let hint = parse_json(r.str("last_check"), json!({})).get("hint").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if r.str("planner_model").is_empty() && !hint.is_empty() && !r.str("prompt").trim().is_empty() {
            next.push(("draft_prompt", json!(format!("{}\n{hint}", r.str("prompt")))));
        }
        set_phase(id, initial_phase(r.str("planner_model")), &next);
        reset_retries(id);
    }
    Ok(())
}

/// Endfassung: Job starten (Idempotenz `pipe:final`), bis zum Endzustand
/// warten. Erst dann `completed` — bei Fehlschlag `failed` mit gebuchten Kosten.
async fn run_final(ctx: &PipeCtx, id: &str, owner: &str, r: &Row) -> Result<(), PipeError> {
    let idem = format!("{id}:final");
    let prompt_text = r.opt_str("draft_prompt").filter(|s| !s.trim().is_empty()).unwrap_or_else(|| r.str("prompt")).to_string();
    let media_in = parse_json(r.str("media"), json!({}));
    let shot_v = parse_json(r.str("shot"), json!({}));
    let mut body = media_body_for(&media_in, r.str("final_model"), &prompt_text, &shot_v);
    if let Some(o) = body.as_object_mut() {
        o.insert("model".into(), json!(r.str("final_model")));
        if !prompt_text.trim().is_empty() {
            o.insert("prompt".into(), json!(prompt_text));
        }
        // Geprüften Entwurf als Start/Referenz mitschicken (auf Wunsch).
        if let Some(role) = r.opt_str("use_draft_as").filter(|s| !s.trim().is_empty())
            && let Some(djid) = r.opt_str("draft_job_id")
        {
            let inputs = o.entry("inputs").or_insert_with(|| json!([]));
            if let Some(arr) = inputs.as_array_mut() {
                arr.push(json!({"role": role, "url": format!("{djid}/content/0")}));
            }
        }
    }
    if body.get("prompt").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
        // Shot-Kompilat als Prompt (falls kein Draft-Text).
        let shot = compile::shot_from_value(&shot_v);
        if !shot.subject.trim().is_empty() {
            let caps0 = caps_for_model(r.str("final_model")).unwrap_or_default();
            let fam = Family::detect(&caps0, r.str("final_model"));
            let compiled = compile::compile(&shot, &caps0, fam);
            if let Some(o) = body.as_object_mut() {
                o.insert("prompt".into(), json!(compiled.prompt));
            }
        }
    }
    if body.get("prompt").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
        return Err(permanent(400, "Kein Prompt für die Endfassung vorhanden"));
    }
    let job_id = match r.opt_str("final_job_id").filter(|s| !s.trim().is_empty()) {
        Some(j) => j.to_string(),
        None => {
            let est = estimate_media(ctx, &body).await?;
            check_cost_against_budget(r, est)?;
            let out = genmedia_start(ctx, &body, &idem).await?;
            let job = out.job.str("id").to_string();
            // Job-ID VOR dem Warten speichern (Absturz-Sicherheit, kein Doppel-Render).
            db::ex("UPDATE skill_pipelines SET final_job_id=?2, updated_at=?3 WHERE id=?1", &[&id, &job, &db::now()]);
            if stop_if_canceled(ctx, id, &job).await {
                return Ok(());
            }
            job
        }
    };
    match await_job(ctx, &job_id, owner, id).await {
        JobWait::Done => {
            reset_retries(id);
            let cost = job_cost_booked(&job_id);
            if r.i64("check_final") == 1 {
                set_phase_spent(id, "checking_final", cost, &[]);
            } else {
                set_phase_spent(id, "completed", cost, &[("status", json!("completed")), ("error", Value::Null)]);
            }
            Ok(())
        }
        JobWait::Failed(msg) => {
            set_phase_spent(id, "failed", job_cost_booked(&job_id), &[("status", json!("failed")), ("error", json!(msg))]);
            Ok(())
        }
        JobWait::Pending => Ok(()),
    }
}

/// Optionale Prüfung der Endfassung (nur Meldung, kein zweiter Render).
async fn run_check_final(ctx: &PipeCtx, id: &str) -> Result<(), PipeError> {
    let r = get_by_id(id).ok_or_else(|| pe(404, "Pipeline nicht gefunden", "not_found"))?;
    let job_id = r.opt_str("final_job_id").ok_or_else(|| permanent(409, "Kein Endfassungs-Job vorhanden"))?;
    let verdict = check_job(ctx, id, &r, job_id).await?;
    db::ex("UPDATE skill_pipelines SET final_check=?2, updated_at=?3 WHERE id=?1", &[&id, &crate::pyjson::dumps(&verdict), &db::now()]);
    set_phase(id, "completed", &[("status", json!("completed")), ("error", Value::Null)]);
    Ok(())
}

/// Bestätigung für die teure Endfassung (`awaiting_confirmation` → `finalizing`).
/// Bedingtes UPDATE auf die Phase (kein Lease nötig, der Lauf wartet).
pub async fn confirm(ctx: &PipeCtx, id: &str) -> Result<Row, PipeError> {
    let r = own_pipeline(ctx, id)?;
    if r.str("phase") != "awaiting_confirmation" {
        return Err(pe(409, &format!("Pipeline wartet nicht auf Bestätigung (Phase: {})", r.str("phase")), "conflict"));
    }
    let n = db::ex_count(
        "UPDATE skill_pipelines SET phase='finalizing', updated_at=? WHERE id=? AND phase='awaiting_confirmation'",
        &[&db::now(), &id],
    );
    if n != 1 {
        return Err(pe(409, "Pipeline wurde gerade von einem anderen Schritt übernommen", "conflict"));
    }
    Ok(get_by_id(id).unwrap_or(r))
}

/// Abbrechen: laufenden Entwurf- und Endjob über genmedia abbrechen.
/// Anbieter-Ablehnung (409) wird als Meldung in der Pipeline vermerkt
/// („läuft weiter und wird berechnet“) — die Pipeline wird trotzdem
/// abgebrochen (der Job läuft anbieter­seitig weiter und wird gebucht).
pub async fn cancel(ctx: &PipeCtx, id: &str) -> Result<Row, PipeError> {
    let r = own_pipeline(ctx, id)?;
    if is_terminal(r.str("phase")) {
        return Ok(r);
    }
    let sc = stored_ctx(&r);
    let sctx = fresh_ctx(&ctx.state, &r, sc.headers).unwrap_or_else(|_| PipeCtx::new(ctx.state.clone(), ctx.key.clone(), ctx.user.clone(), ctx.headers.clone()));
    let gm = sctx.genmedia();
    let mut notes: Vec<String> = Vec::new();
    for col in ["draft_job_id", "final_job_id"] {
        let running = |j: &str| crate::ext::genmedia::store::job_by_id(j).is_some_and(|x| !matches!(x.str("status"), "completed" | "failed" | "blocked" | "canceled" | "expired"));
        if let Some(jid) = r.opt_str(col).filter(|s| running(s)) {
            match crate::ext::genmedia::api::cancel(&gm, jid).await {
                Ok(_) => notes.push(format!("{col} abgebrochen")),
                Err(e) if e.0 == 409 => notes.push(format!("{col}: läuft weiter und wird berechnet ({})", e.1)),
                Err(e) if e.0 == 202 => notes.push(format!("{col}: Abbruch vorgemerkt ({})", e.1)),
                Err(e) => notes.push(format!("{col}: {}", e.1)),
            }
        }
    }
    let err_note = if notes.is_empty() {
        "Vom Nutzer abgebrochen".to_string()
    } else {
        format!("Vom Nutzer abgebrochen — {}", notes.join("; "))
    };
    // Lease freigeben, damit der Abbruch sofort greift (kein Schritt läuft weiter).
    db::ex("UPDATE skill_pipelines SET lease_owner=NULL, lease_until=NULL WHERE id=?", &[&id]);
    db::ex_count(
        "UPDATE skill_pipelines SET phase='canceled', status='canceled', error=?, updated_at=? WHERE id=? AND phase NOT IN ('completed','failed','canceled','budget_exceeded')",
        &[&err_note, &db::now(), &id],
    );
    Ok(get_by_id(id).unwrap_or(r))
}

/// Hintergrund-Lauf: fällige Pipelines weiterführen. Gelöschte/gesperrte
/// Keys oder Nutzer beenden ihren Lauf (kein ewiges Offenbleiben).
pub async fn run_once(state: AppState) -> usize {
    let now = db::now();
    let rows = db::q(
        "SELECT * FROM skill_pipelines WHERE phase NOT IN ('completed','failed','canceled','budget_exceeded','awaiting_confirmation') AND (next_at IS NULL OR next_at<=?) ORDER BY updated_at LIMIT 50",
        &[&now],
    );
    use futures::StreamExt as _;
    // Ein langer Prüfschritt soll die anderen Läufe nicht aufhalten.
    futures::stream::iter(rows)
        .map(|r| {
            let state = state.clone();
            async move {
                let id = r.str("id").to_string();
                if let Err(e) = key_user_alive(&r) {
                    set_phase(&id, "failed", &[("status", json!("failed")), ("error", json!(e.1))]);
                    return 0;
                }
                let Ok(ctx) = fresh_ctx(&state, &r, axum::http::HeaderMap::new()) else { return 0 };
                usize::from(step(&ctx, &id).await.is_ok())
            }
        })
        .buffer_unordered(8)
        .fold(0, |a, b| async move { a + b })
        .await
}

/// Einen Schritt ausführen (für Tests und den Worker mit eigenem Lease).
pub async fn step_once(state: AppState, key: Row, user: Row, headers: axum::http::HeaderMap, id: &str) -> Result<Row, PipeError> {
    let ctx = PipeCtx::new(state, key, user, headers);
    own_pipeline(&ctx, id)?;
    step(&ctx, id).await
}