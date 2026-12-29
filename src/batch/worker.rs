//! Worker (Python `_loop`, `run_once`, `_process`, `_recover`): pro offenem Batch ein eigener Task, Fehler je Batch abgefangen.
use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::common::{LOCAL_PARALLEL, POLL_EVERY, now};
use super::objs::counts;
use super::{finalize, local, poll, recover_submit, submit};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;

/// Wecker (Python `_wake`): wird von Anlage/Cancel gesetzt.
pub static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

static APP: OnceLock<AppState> = OnceLock::new();
static TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
/// Laufende Batch-Tasks nach Batch-ID (Python `_running`).
pub static RUNNING: LazyLock<Mutex<HashMap<String, JoinHandle<()>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Worker sofort einen Durchlauf machen lassen.
pub fn kick() {
    WAKE.notify_one();
}

/// batch.start(): Worker-Schleife starten (idempotent).
pub fn start(state: AppState) {
    let _ = APP.set(state);
    let mut t = TASK.lock();
    if t.as_ref().is_none_or(|h| h.is_finished()) {
        *t = Some(tokio::spawn(loop_()));
    }
}

/// batch.stop(): Schleife abbrechen.
pub async fn stop() {
    if let Some(h) = TASK.lock().take() {
        h.abort();
    }
}

async fn loop_() {
    loop {
        run_once().await;
        tokio::select! {
            _ = WAKE.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs_f64(POLL_EVERY)) => {}
        }
    }
}

/// Ein Durchlauf: jeder offene Batch bekommt seinen Task; wartet bis zu 20 s auf schnelle Arbeit.
pub async fn run_once() {
    let Some(app) = APP.get().cloned() else { return };
    run_once_with(&app).await;
}

/// Wie `run_once`, aber mit explizitem App-State (Tests laufen ohne `start`).
pub async fn run_once_with(app: &AppState) {
    recover();
    super::create::release_finished();
    recover_submit::resolve_orphans(app).await;
    let open = db::q(
        "SELECT * FROM batches WHERE status IN ('validating','in_progress','cancelling','finalizing') ORDER BY created_at",
        &[],
    );
    let mut started: Vec<String> = Vec::new();
    for b in open {
        let bid = b.str("id").to_string();
        if b.str("status") == "validating" {
            db::ex("UPDATE batches SET status='in_progress', in_progress_at=? WHERE id=?", &[&now(), &bid]);
        } else if b.opt_f64("in_progress_at").unwrap_or(0.0) == 0.0 {
            db::ex("UPDATE batches SET in_progress_at=? WHERE id=?", &[&now(), &bid]);
        }
        let mut run = RUNNING.lock();
        if run.get(&bid).is_some_and(|h| !h.is_finished()) {
            continue;
        }
        let app2 = app.clone();
        let bid2 = bid.clone();
        run.insert(bid.clone(), tokio::spawn(async move { safe_process(&app2, &bid2).await }));
        started.push(bid);
    }
    // schnelle Arbeit (Tests, kleine Batches) abwarten; lange Läufe laufen im Hintergrund weiter
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let all_done = {
            let run = RUNNING.lock();
            started.iter().all(|b| run.get(b).is_none_or(|h| h.is_finished()))
        };
        if all_done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    RUNNING.lock().retain(|_, t| !t.is_finished());
}

/// Fehler pro Batch abfangen und protokollieren (Panics bleiben im Task, der Worker läuft weiter).
async fn safe_process(app: &AppState, bid: &str) {
    let Some(b) = db::q1("SELECT * FROM batches WHERE id=?", &[&bid]) else { return };
    let res = tokio::spawn({
        let app = app.clone();
        async move { process(&app, &b).await }
    })
    .await;
    if res.is_err() {
        db::audit("batch_error", serde_json::json!({"batch": bid, "error": "panic"}).to_string(), None);
    }
}

/// Nach Neustart/Absturz hängende Zustände auflösen (Python `_recover`, K3-scharf).
fn recover() {
    let stale = now() - 1800.0;
    let running: Vec<String> = RUNNING.lock().keys().cloned().collect();
    for it in db::q(
        "SELECT bi.id, bi.batch_id FROM batch_items bi WHERE bi.status='running' AND bi.updated_at<?",
        &[&stale],
    ) {
        if !running.iter().any(|b| b == it.str("batch_id")) {
            // K3: Gebuchte Items (usage_id) NIE zurueck auf pending – kein zweiter
            // Upstream-Call, keine Doppelbuchung. Nur ungebuchte laufen erneut.
            db::ex("UPDATE batch_items SET status='pending', job_id=-1, updated_at=? WHERE id=? AND usage_id IS NULL", &[&now(), &it.i64("id")]);
        }
    }
    // Verwaiste Claims (Crash zwischen Claim und Commit ist in der TX unmoeglich;
    // Alt-Stand/Rest): alte `claimed_at` ohne usage_id zurueck auf pending, damit
    // der Poller/Lokalpfad sie erneut buchen kann (genau einmal, TX-gesichert).
    db::ex(
        "UPDATE batch_items SET status='pending', claimed_at=NULL, updated_at=? WHERE claimed_at IS NOT NULL AND claimed_at<? AND usage_id IS NULL AND status IN ('submitted','running')",
        &[&now(), &(now() - 1800.0)],
    );
    // Abgebrochene native Einreichungen loest `resolve_orphans` auf (async, im
    // Durchlauf) – hier bewusst KEIN blindes `failed` ohne Finder-Versuch mehr.
}

/// Ein Batch-Durchlauf (Python `_process`).
async fn process(app: &AppState, b: &Row) {
    let bid = b.str("id").to_string();
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&b.i64("user_id")]);
    let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&b.i64("key_id")]);
    if user.is_none() || key.is_none() {
        db::ex("UPDATE batch_items SET status='canceled' WHERE batch_id=? AND status='pending'", &[&bid]);
    }
    // Ablauf: offene Items verfallen, laufende Upstream-Jobs werden abgebrochen
    let expires = b.opt_f64("expires_at").unwrap_or(0.0);
    if expires != 0.0 && now() > expires {
        db::ex(
            "UPDATE batch_items SET status='expired', updated_at=? WHERE batch_id=? AND status IN ('pending','running')",
            &[&now(), &bid],
        );
        let jobs = db::q("SELECT * FROM batch_jobs WHERE batch_id=? AND status IN ('submitted','in_progress')", &[&bid]);
        for j in jobs {
            poll::cancel_native(app, &j).await;
        }
    }
    // Zugang weg (aktiv/Ablauf/Limit/Freigabe, Team-/Org-Sperren) → restliche Items als Fehler,
    // keine weiteren Upstream-Calls (R4-2). Frische Zeilen je Durchlauf (vor jedem Chunk).
    let mut blocked: Option<String> = None;
    if b.str("status") != "cancelling"
        && let Err(d) = core::gate::gate_fresh(b.i64("key_id"), b.i64("user_id"), core::gate::Use::Infer, None, false)
    {
        blocked = Some(d.why);
    }
    if let Some(why) = blocked {
        let res = serde_json::json!({"type": "permission_error", "message": why}).to_string();
        db::ex(
            "UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE batch_id=? AND status='pending'",
            &[&res, &now(), &bid],
        );
    } else {
        // 1) native Upstream-Batches einreichen (pro Provider / OpenRouter-Route)
        submit::submit_pending(app, b).await;
        // 2) lokal abarbeiten – Häppchen mit Zeitbudget, damit Cancel/Ablauf zeitnah greifen
        if let (Some(u), Some(k)) = (&user, &key) {
            local::run_chunk(app, b, u, k, LOCAL_PARALLEL * 5).await;
        }
    }
    // 3) laufende Upstream-Jobs pollen / abbrechen
    let cur = db::q1("SELECT status FROM batches WHERE id=?", &[&bid]).map(|r| r.str("status").to_string()).unwrap_or_default();
    let jobs = db::q(
        "SELECT * FROM batch_jobs WHERE batch_id=? AND status IN ('submitted','in_progress','canceling')",
        &[&bid],
    );
    for j in jobs {
        if cur == "cancelling" && j.str("status") != "canceling" {
            poll::cancel_native(app, &j).await;
        }
        let checked = j.opt_f64("checked_at").unwrap_or(0.0);
        if checked == 0.0 || now() - checked >= POLL_EVERY - 1.0 {
            poll::poll_native(app, b, &j).await;
        }
    }
    // 4) fertig?
    if counts(&bid).open == 0
        && let Some(nb) = db::q1("SELECT * FROM batches WHERE id=?", &[&bid])
    {
        finalize::finalize(&nb);
    }
}
