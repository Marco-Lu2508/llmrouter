//! Persistenz: Jobs, Ausgaben, eigener Speicher (Verzeichnis neben der DB).
//!
//! - Speicher-Grenze je Nutzer und Löschalter kommen aus den Einstellungen
//!   (`genmedia_storage_mb`, `genmedia_retention_days`, 0 = unbegrenzt).
//! - Ein Job ist genau einmal gebucht (`booking_state`: open → booked/refunded,
//!   Übergang per `UPDATE … WHERE booking_state='open'`).
//! - Offene Jobs (queued/in_progress, noch nicht gebucht) zählen in
//!   `media_api::bill::reserve` über [`open_jobs_cost`] mit.
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::driver::{JobStatus, OutputRef};

/// Verzeichnis neben der DB-Datei (`<db-dir>/genmedia/`); Env `LR_GENMEDIA_DIR` überschreibt.
pub fn storage_dir() -> PathBuf {
    if let Ok(d) = std::env::var("LR_GENMEDIA_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d.trim());
    }
    let dbp = db::db_path();
    let dir = Path::new(&dbp).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    dir.join("genmedia")
}

pub fn ensure_storage() {
    let _ = std::fs::create_dir_all(storage_dir());
}

/// Speicher-Grenze je Nutzer in Bytes (0 = unbegrenzt).
pub fn storage_limit_bytes() -> i64 {
    let mb: i64 = db::get_setting("genmedia_storage_mb").parse().unwrap_or(2048);
    if mb <= 0 { 0 } else { mb * 1024 * 1024 }
}

/// Aufbewahrung in Tagen (0 = unbegrenzt). Danach werden kopierte Dateien gelöscht.
pub fn retention_days() -> f64 {
    db::get_setting("genmedia_retention_days").parse::<f64>().unwrap_or(30.0).max(0.0)
}

/// Belegte Bytes eines Nutzers: kopierte Ausgaben seiner Jobs und eigene Dateien in der Mediathek.
pub fn user_storage_bytes(uid: i64) -> i64 {
    db::q1(
        "SELECT (SELECT COALESCE(SUM(o.bytes),0) FROM genmedia_outputs o JOIN genmedia_jobs j ON j.id=o.job_id WHERE j.user_id=?1) \
         + (SELECT COALESCE(SUM(bytes),0) FROM studio_assets WHERE user_id=?1 AND source<>'genmedia') b",
        &[&uid],
    )
    .map_or(0, |r| r.i64("b"))
}

/// Genügt der Platz für `add_bytes` weitere Bytes beim Nutzer?
pub fn storage_fits(uid: i64, add_bytes: i64) -> bool {
    add_bytes.max(0) <= storage_room(uid)
}

/// Freie Bytes beim Nutzer (ohne Grenze: `i64::MAX`).
pub fn storage_room(uid: i64) -> i64 {
    let lim = storage_limit_bytes();
    if lim <= 0 { i64::MAX } else { lim - user_storage_bytes(uid) }
}

/// Dateiname für eine kopierte Ausgabe (sicher, keine Pfadteile aus der URL).
pub fn safe_file_name(job_id: &str, idx: i64, fallback: &str, url: &str) -> String {
    let from = if !fallback.trim().is_empty() {
        fallback.trim().to_string()
    } else {
        url.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("").to_string()
    };
    let name: String = from
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect::<String>()
        .trim_matches('.')
        .chars()
        .take(80)
        .collect();
    let name = if name.is_empty() { "ausgabe".to_string() } else { name };
    format!("{job_id}_{idx}_{name}")
}

/// Pfad einer kopierten Ausgabe (job_id/idx sind unsere eigenen Werte).
pub fn output_path(job_id: &str, idx: i64, file_name: &str) -> PathBuf {
    storage_dir().join(safe_file_name(job_id, idx, file_name, ""))
}

pub fn new_job_id() -> String {
    format!("gen_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

/// Job-Zeile anlegen (vor dem Anbieter-Aufruf, Status `queued`, Reservierung offen).
#[allow(clippy::too_many_arguments)]
pub fn insert_job(
    id: &str,
    user_id: i64,
    key_id: Option<i64>,
    model: &str,
    route_id: i64,
    provider_id: i64,
    driver: &str,
    upstream_model: &str,
    mode: &str,
    prompt: Option<&str>,
    params: &Value,
    request: &Value,
    outputs: &[OutputRef],
    est_cost: f64,
    idem_key: Option<&str>,
    idem_hash: Option<&str>,
    webhook_url: Option<&str>,
    media_kind: &str,
    n: i64,
    secs: Option<f64>,
    est_base: Option<f64>,
) -> bool {
    let now = db::now();
    let outs: Vec<Value> = outputs
        .iter()
        .map(|o| json!({"url": o.url, "content_type": o.content_type, "file_name": o.file_name}))
        .collect();
    let (tags, project) = crate::ext::v3::current_ctx_arc().map_or((Vec::new(), 0), |c| {
        let g = c.lock();
        (g.tags.clone(), g.project_id)
    });
    db::ex_count(
        "INSERT OR IGNORE INTO genmedia_jobs(id, user_id, key_id, model, route_id, provider_id, driver, upstream_model, status, mode, prompt, params, request, outputs, est_cost, booking_state, idem_key, idem_hash, webhook_url, created_at, updated_at, checked_at, media_kind, n, secs, est_base, lr_endpoint, lr_tags, lr_project) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &id,
            &user_id,
            &key_id,
            &model,
            &route_id,
            &provider_id,
            &driver,
            &upstream_model,
            &JobStatus::Queued.as_str(),
            &mode,
            &prompt,
            &crate::pyjson::dumps(params),
            &crate::pyjson::dumps(request),
            &crate::pyjson::dumps(&Value::Array(outs)),
            &est_cost,
            &"open",
            &idem_key,
            &idem_hash,
            &webhook_url,
            &now,
            &now,
            &now,
            &media_kind,
            &n.max(1),
            &secs,
            &est_base,
            &crate::core::endpoints::current().map(|e| e.slug.clone()),
            &json!(tags).to_string(),
            &project,
        ],
    ) > 0
}

/// Job laden (ohne Eigentümer-Zwang – Aufrufer prüfen `user_id`).
pub fn job_by_id(id: &str) -> Option<Row> {
    db::q1("SELECT * FROM genmedia_jobs WHERE id=?", &[&id])
}

/// Job eines Nutzers laden (fremd = None → 404 beim Aufrufer).
pub fn own_job(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM genmedia_jobs WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Nach Idempotenz-Schlüssel suchen (gleicher Nutzer).
pub fn job_by_idem(uid: i64, idem_key: &str) -> Option<Row> {
    db::q1("SELECT * FROM genmedia_jobs WHERE user_id=? AND idem_key=?", &[&uid, &idem_key])
}

/// Status/Fortschritt eines offenen Jobs fortschreiben (nur wenn noch offen).
/// Endzustände werden hier NICHT gesetzt (sonst ginge die Buchung bei Absturz
/// verloren) — dafür gibt es `finalize_tx` (Status + Booking + usage atomar).
pub fn touch_status(id: &str, status: JobStatus, progress: Option<f64>, error: Option<&str>, next_poll_at: Option<f64>) -> bool {
    let st = if status.is_final() { JobStatus::InProgress } else { status };
    db::ex_count(
        "UPDATE genmedia_jobs SET status=?, progress=?, error=COALESCE(?, error), next_poll_at=COALESCE(?, next_poll_at), checked_at=?, updated_at=? WHERE id=? AND booking_state='open'",
        &[&st.as_str(), &progress, &error, &next_poll_at, &db::now(), &db::now(), &id],
    ) > 0
}

/// Abbruch vormerken (Nutzer wollte abbrechen, Anbieter hat nicht bestätigt):
/// Status bleibt offen, der Worker versucht weiter/pollt den Endzustand.
pub fn mark_cancel_requested(id: &str, msg: &str) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET cancel_requested=1, cancel_msg=COALESCE(?, cancel_msg), next_poll_at=?, updated_at=? WHERE id=? AND booking_state='open'",
        &[&msg, &db::now(), &db::now(), &id],
    ) > 0
}

/// Submit-Versuch zählen und nächsten Termin setzen (unklarer Ausgang).
pub fn bump_submit_attempt(id: &str, next_submit_at: f64) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET submit_attempts=submit_attempts+1, next_submit_at=?, updated_at=? WHERE id=? AND booking_state='open' AND (upstream_id IS NULL OR upstream_id='')",
        &[&next_submit_at, &db::now(), &id],
    ) > 0
}

/// Upstream-ID + Startzeit nach erfolgreichem Submit setzen.
pub fn set_submitted(id: &str, upstream_id: &str, status: JobStatus, next_poll_at: f64, expires_hint: Option<f64>) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET upstream_id=?, status=CASE WHEN status IN ('completed','failed','blocked','canceled','expired') THEN status ELSE ? END, submitted_at=COALESCE(submitted_at, ?), next_poll_at=?, expires_hint=COALESCE(?, expires_hint), updated_at=? WHERE id=? AND booking_state='open'",
        &[&upstream_id, &status.as_str(), &db::now(), &next_poll_at, &expires_hint, &db::now(), &id],
    ) > 0
}

/// Anbieter-Ausgaben (noch nicht kopiert) fortschreiben.
pub fn set_outputs(id: &str, outputs: &[OutputRef]) {
    let outs: Vec<Value> = outputs
        .iter()
        .map(|o| json!({"url": o.url, "content_type": o.content_type, "file_name": o.file_name}))
        .collect();
    db::ex("UPDATE genmedia_jobs SET outputs=?, updated_at=? WHERE id=?", &[&crate::pyjson::dumps(&Value::Array(outs)), &db::now(), &id]);
}

/// Gespeicherte Anbieter-Ausgaben lesen.
pub fn outputs_of(v: &Row) -> Vec<OutputRef> {
    serde_json::from_str::<Vec<Value>>(v.str("outputs")).unwrap_or_default()
        .iter()
        .map(|o| OutputRef {
            url: o.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
            content_type: o.get("content_type").and_then(Value::as_str).map(str::to_string),
            file_name: o.get("file_name").and_then(Value::as_str).map(str::to_string),
        })
        .filter(|o| !o.url.is_empty())
        .collect()
}

/// Kopierte Ausgabe eintragen (nach erfolgreichem Download in den eigenen Speicher).
pub fn record_copied(job_id: &str, idx: i64, file_path: &str, content_type: &str, file_name: Option<&str>, bytes: i64) {
    db::ex(
        "INSERT OR REPLACE INTO genmedia_outputs(job_id, idx, file_path, content_type, file_name, bytes, created_at) VALUES(?,?,?,?,?,?,?)",
        &[&job_id, &idx, &file_path, &content_type, &file_name, &bytes, &db::now()],
    );
}

/// Kopierte Ausgaben eines Jobs (nach Index).
pub fn copied_outputs(job_id: &str) -> Vec<Row> {
    db::q("SELECT * FROM genmedia_outputs WHERE job_id=? ORDER BY idx", &[&job_id])
}

/// Buchungs-Übergang genau einmal: `open` → Zielzustand. True nur für den Gewinner.
pub fn claim_booking(id: &str, target: &str, cost: Option<f64>, upstream_cost: Option<f64>, units: Option<f64>, error: Option<&str>) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET booking_state=?, cost=COALESCE(?, cost), upstream_cost=COALESCE(?, upstream_cost), units=COALESCE(?, units), error=COALESCE(?, error), ended_at=?, updated_at=? WHERE id=? AND booking_state='open'",
        &[&target, &cost, &upstream_cost, &units, &error, &db::now(), &db::now(), &id],
    ) > 0
}

/// Offene Schätzung eines Nutzers (für `media_api::bill::reserve`).
pub fn open_jobs_cost(uid: i64) -> f64 {
    db::q1(
        "SELECT COALESCE(SUM(est_cost),0) c FROM genmedia_jobs WHERE user_id=? AND booking_state='open' AND status NOT IN ('failed','blocked','canceled','expired')",
        &[&uid],
    )
    .map_or(0.0, |r| r.f64("c"))
}

/// Webhook-Ereignis einmalig vormerken (Dedupe). True = neu.
pub fn claim_webhook_event(event_id: &str, driver: &str, job_id: Option<&str>) -> bool {
    db::ex_count(
        "INSERT OR IGNORE INTO genmedia_webhook_events(event_id, driver, job_id, created_at) VALUES(?,?,?,?)",
        &[&event_id, &driver, &job_id, &db::now()],
    ) > 0
}

/// Job zur Upstream-ID finden (Webhook-Zuordnung).
pub fn job_by_upstream(driver: &str, upstream_id: &str) -> Option<Row> {
    db::q1("SELECT * FROM genmedia_jobs WHERE driver=? AND upstream_id=? ORDER BY created_at DESC LIMIT 1", &[&driver, &upstream_id])
}

/// Alle kopierten Dateien eines Jobs löschen (Nutzer-Löschung, Ablauf, Admin).
pub fn delete_copies(job_id: &str) {
    for o in copied_outputs(job_id) {
        let _ = std::fs::remove_file(o.str("file_path"));
    }
    db::ex("DELETE FROM genmedia_outputs WHERE job_id=?", &[&job_id]);
}

/// Alle kopierten Dateien eines Nutzers löschen (vor der Nutzer-Löschung aufrufen;
/// die Zeilen fallen danach per ON DELETE CASCADE mit weg).
pub fn delete_user_copies(uid: i64) {
    for j in db::q("SELECT id FROM genmedia_jobs WHERE user_id=?", &[&uid]) {
        delete_copies(j.str("id"));
    }
}

/// Abgelaufene kopierte Dateien löschen (Aufbewahrung aus den Einstellungen).
pub fn cleanup_expired() -> usize {
    let days = retention_days();
    if days <= 0.0 {
        return 0;
    }
    let cutoff = db::now() - days * 86400.0;
    let mut n = 0;
    // Was in Besetzung, Storyboard oder als Favorit gebraucht wird, bleibt.
    let keep = crate::ext::studio::library::referenced_job_ids();
    for o in db::q("SELECT job_id, file_path FROM genmedia_outputs WHERE created_at<?", &[&cutoff]) {
        if keep.contains(o.str("job_id")) {
            continue;
        }
        if std::fs::remove_file(o.str("file_path")).is_ok() {
            n += 1;
        }
        db::ex("DELETE FROM genmedia_outputs WHERE job_id=? AND file_path=?", &[&o.str("job_id"), &o.str("file_path")]);
    }
    n
}

/// Abschluss atomar: Endstatus + booking_state + usage-Zeile in EINER Transaktion.
/// Gewinner ist, wer `booking_state='open'` bedingt übernimmt; erst wenn das
/// UPDATE gegriffen hat, wird die usage-Zeile in derselben Transaktion geschrieben.
/// `usage_row` = vorbereitete Einträge (core::cost::prepare_usage_row separat aufrufen —
/// hier wird nur inserted, damit Claim und Buchung nicht auseinanderfallen).
#[allow(clippy::too_many_arguments)]
pub fn finalize_tx(
    id: &str,
    status: JobStatus,
    target: &str,
    cost: Option<f64>,
    upstream_cost: Option<f64>,
    units: Option<f64>,
    error: Option<&str>,
    final_outputs: Option<&[OutputRef]>,
    usage_row: Option<&Row>,
) -> bool {
    let now = db::now();
    let outs_s = final_outputs.map(|o| {
        crate::pyjson::dumps(&Value::Array(
            o.iter().map(|x| json!({"url": x.url, "content_type": x.content_type, "file_name": x.file_name})).collect::<Vec<_>>(),
        ))
    });
    let mut usage_kw: Option<Row> = None;
    let mut changed = false;
    let tx_res = db::tx(|tx| {
        let n = tx.execute(
            "UPDATE genmedia_jobs SET status=?3, booking_state=?9, cost=COALESCE(?4, cost), upstream_cost=COALESCE(?5, upstream_cost),              units=COALESCE(?6, units), error=COALESCE(?7, error), outputs=COALESCE(?8, outputs), ended_at=?1, updated_at=?1              WHERE id=?2 AND booking_state='open'",
            rusqlite::params![&now, &id, &status.as_str(), &cost, &upstream_cost, &units, &error, &outs_s, &target],
        )?;
        if n == 0 {
            return Ok(());
        }
        changed = true;
        if let Some(row) = usage_row {
            // Wie `record_usage_on` (Batch): gleiche Vorbereitung und INSERT, Hooks erst nach Commit.
            let mut kw = row.clone();
            crate::core::cost::prepare_usage_row(&mut kw);
            let (sql, vals) = crate::core::cost::usage_insert(&kw);
            let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
            let uid = tx.execute(&sql, refs.as_slice())? as i64;
            kw.insert("id".into(), Value::from(uid));
            usage_kw = Some(kw);
        }
        Ok(())
    });
    // Gewonnen hat nur, wer die Zeile selbst umgestellt hat und dessen Transaktion durchging.
    let won = tx_res.is_ok() && changed;
    // Hooks genau einmal nach erfolgreichem Commit (Budgets, Sub-Keys, Alarme, Statistik) —
    // wie `core::cost::record_usage`/`after_usage_on_tx` der Batch-Buchung.
    if won
        && let Some(kw) = &usage_kw
    {
        crate::core::stats::invalidate_route(kw.opt_i64("route_id"));
        let job = job_by_id(id).unwrap_or_default();
        let ctx = crate::ext::v3::ctx_of(serde_json::from_str(job.str("lr_tags")).unwrap_or_default(), job.i64("lr_project"));
        crate::ext::v3::run_with_ctx(Some(ctx), || crate::ext::on_usage(&Value::Object(kw.clone())));
    }
    won
}

/// Offene Jobs, deren Endstatus schon in einer früheren Version ohne Buchung
/// geschrieben wurde (Reparatur): booking_state='open' UND Endstatus.
pub fn stranded_final_jobs(limit: i64) -> Vec<Row> {
    db::q(
        "SELECT * FROM genmedia_jobs WHERE booking_state='open' AND status IN ('completed','failed','blocked','canceled','expired') ORDER BY created_at LIMIT ?",
        &[&limit],
    )
}

/// Alte Webhook-Ereignisse aufräumen (Dedupe-Fenster).
pub fn cleanup_webhook_events(older_than: f64) -> usize {
    db::ex_count("DELETE FROM genmedia_webhook_events WHERE created_at<?", &[&older_than])
}

/// Submit-Übernahme per bedingtem UPDATE (mehrere Knoten/Tasks senden nie doppelt):
/// setzt submit_started_at + nächsten Termin, nur wenn noch kein Start läuft.
pub fn claim_submit(id: &str, next_submit_at: f64) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET submit_started_at=COALESCE(submit_started_at, ?), next_submit_at=?, submit_attempts=submit_attempts+1, updated_at=?          WHERE id=? AND booking_state='open' AND (upstream_id IS NULL OR upstream_id='')          AND (next_submit_at IS NULL OR next_submit_at<=?)",
        &[&db::now(), &next_submit_at, &db::now(), &id, &db::now()],
    ) > 0
}

/// Kopierzustand fortschreiben (F5): none|pending|done|failed + nächster Versuch.
pub fn set_copy_state(id: &str, state: &str, next_at: Option<f64>, error: Option<&str>) -> bool {
    db::ex_count(
        "UPDATE genmedia_jobs SET copy_state=?, copy_next_at=COALESCE(?, copy_next_at), copy_error=COALESCE(?, copy_error), updated_at=? WHERE id=?",
        &[&state, &next_at, &error, &db::now(), &id],
    ) > 0
}

/// Jobs, deren Ergebnis-Dateien noch zu kopieren sind (copy_state pending) und fällig.
pub fn copy_pending(limit: i64) -> Vec<Row> {
    db::q(
        "SELECT * FROM genmedia_jobs WHERE copy_state='pending' AND (copy_next_at IS NULL OR copy_next_at<=?) ORDER BY created_at LIMIT ?",
        &[&db::now(), &limit],
    )
}

/// Bytes aller kopierten Ausgaben eines Jobs (Kontingent zählt die Job-Summe).
pub fn job_storage_bytes(job_id: &str) -> i64 {
    db::q1("SELECT COALESCE(SUM(bytes),0) b FROM genmedia_outputs WHERE job_id=?", &[&job_id]).map_or(0, |r| r.i64("b"))
}
