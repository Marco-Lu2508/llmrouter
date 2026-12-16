//! Hintergrund-Worker: verwaiste DeepInfra-Jobs beenden, Video-Polling, Kosten-Nachprüfung (reconcile_once).
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use tokio::task::JoinHandle;

use super::{FINAL, POLL_EVERY, poll::poll};
use crate::db::{self, RowExt};
use crate::media_api::reconcile_once;
use crate::media_direct as md;
use crate::state::AppState;

static TASK: LazyLock<Mutex<Option<JoinHandle<()>>>> = LazyLock::new(|| Mutex::new(None));

/// Ein Durchlauf des Workers.
pub async fn run_once(st: &AppState) {
    let now = db::now();
    let lost = db::q(
        "SELECT id, user_id, model FROM videos WHERE upstream_id LIKE 'di-%' AND booked=0 AND status NOT IN ('completed','failed','cancelled','expired') AND created_at<?",
        &[&(now - 60.0)],
    );
    for v in lost {
        if !md::is_running(v.str("id")) {
            let n = db::ex_count(
                "UPDATE videos SET status='failed', error='Abgebrochen (Neustart während der Erstellung)', ended_at=?, booked=1, cost=0 WHERE id=? AND booked=0",
                &[&now, &v.str("id")],
            );
            if n > 0 {
                db::audit("video_direct_lost", json!({"id": v.str("id"), "model": v.str("model")}), Some(v.i64("user_id")));
            }
        }
    }
    let open = db::q(
        "SELECT * FROM videos WHERE status NOT IN ('completed','failed','cancelled','expired') AND (checked_at IS NULL OR checked_at<?) ORDER BY created_at LIMIT 50",
        &[&(now - POLL_EVERY)],
    );
    for v in open {
        let (id, created) = (v.str("id").to_string(), v.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or(now));
        poll(st, v).await;
        if now - created > 4.0 * 86400.0 {
            // Vertex braucht bis 96 h – danach aufgeben
            let ph = FINAL.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql = format!("UPDATE videos SET status='expired', error='Zeitüberschreitung beim Provider', ended_at=? WHERE id=? AND status NOT IN ({ph})");
            let mut args: Vec<&dyn rusqlite::ToSql> = vec![&now, &id];
            for f in FINAL {
                args.push(f);
            }
            db::ex(&sql, &args);
        }
    }
    reconcile_once(&st.client, 40).await;
}

async fn run_loop(st: AppState) {
    loop {
        run_once(&st).await;
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// Lifespan: Video-Jobs + Kosten-Nachprüfung starten.
pub fn start(st: AppState) {
    let mut g = TASK.lock();
    if g.as_ref().is_none_or(JoinHandle::is_finished) {
        *g = Some(tokio::spawn(run_loop(st)));
    }
}

pub async fn stop() {
    if let Some(h) = TASK.lock().take() {
        h.abort();
    }
}
