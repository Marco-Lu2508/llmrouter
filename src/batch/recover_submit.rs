//! Wiederanlauf fuer abgebrochene native Einreichungen (K3/E1): `submitting`-Jobs
//! werden NIE blind erneut eingereicht (Doppelzahlung). Bekannte Upstream-ID ->
//! weiter pollen; unbekannt -> ueber Metadaten wiederfinden, wo der Anbieter sie
//! laut Doku kann (OpenAI: `metadata.lr_submit_token` + `GET /batches`); sonst Items
//! mit klarer Meldung als fehlgeschlagen markieren statt doppelt zu zahlen.
use serde_json::Value;

use super::common::{now, route_of, with_headers};
use crate::db::{self, Row, RowExt};
use crate::state::AppState;

const FINDER_SECS: f64 = 600.0;
const MAX_LIST_PAGES: usize = 10;

/// Ein abgebrochener `submitting`-Job (oder ein `submitted`-Job, dessen Items noch
/// `pending` sind – Crash zwischen Persistenz und Items-Update, K3).
pub struct OrphanJob {
    pub job_id: i64,
    pub batch_id: String,
    pub kind: String,
    pub provider_id: i64,
    pub route_id: i64,
    pub upstream_id: String,
    pub token: String,
    pub created_at: f64,
}

fn load_orphans() -> Vec<OrphanJob> {
    let mut out = Vec::new();
    // 1) submitting-Jobs ohne Upstream-ID, aelter als die Finder-Frist
    for j in db::q(
        "SELECT * FROM batch_jobs WHERE status='submitting' AND (upstream_id IS NULL OR upstream_id='') AND created_at<?",
        &[&(now() - FINDER_SECS)],
    ) {
        out.push(OrphanJob {
            job_id: j.i64("id"), batch_id: j.str("batch_id").to_string(), kind: j.str("kind").to_string(),
            provider_id: j.i64("provider_id"), route_id: j.opt_i64("route_id").unwrap_or(0),
            upstream_id: j.str("upstream_id").to_string(), token: j.str("submit_token").to_string(),
            created_at: j.f64("created_at"),
        });
    }
    // 2) submitted-Jobs mit bekannter ID, deren Items noch pending sind (Crash-Fenster)
    for j in db::q(
        "SELECT bj.* FROM batch_jobs bj WHERE bj.status='submitted' AND bj.upstream_id IS NOT NULL AND bj.upstream_id<>'' AND EXISTS (SELECT 1 FROM batch_items bi WHERE bi.batch_id=bj.batch_id AND bi.status='pending' AND bi.usage_id IS NULL)",

        &[],
    ) {
        out.push(OrphanJob {
            job_id: j.i64("id"), batch_id: j.str("batch_id").to_string(), kind: j.str("kind").to_string(),
            provider_id: j.i64("provider_id"), route_id: j.opt_i64("route_id").unwrap_or(0),
            upstream_id: j.str("upstream_id").to_string(), token: j.str("submit_token").to_string(),
            created_at: j.f64("created_at"),
        });
    }
    out
}

/// Alle verwaisten Einreichungen aufloesen (aus `worker::recover`, vor dem Pollen).
pub async fn resolve_orphans(app: &AppState) {
    for o in load_orphans() {
        if !o.upstream_id.is_empty() {
            // Bekannte ID: Items auf submitted heben, der normale Poller macht weiter.
            db::ex(
                "UPDATE batch_items SET status='submitted', job_id=?, updated_at=? WHERE batch_id=? AND job_id=? AND status='pending' AND usage_id IS NULL",
                &[&o.job_id, &now(), &o.batch_id, &o.job_id],
            );
            db::ex(
                "UPDATE batch_items SET status='submitted', job_id=?, updated_at=? WHERE batch_id=? AND (job_id IS NULL OR job_id=0) AND status='pending' AND usage_id IS NULL",
                &[&o.job_id, &now(), &o.batch_id],
            );
            continue;
        }
        // Unbekannte ID: Wiederfindung versuchen, wo die Doku es erlaubt.
        match find_upstream(app, &o).await {
            Some(up) => {
                let n = db::ex_count(
                    "UPDATE batch_jobs SET upstream_id=?, status='submitted', checked_at=? WHERE id=? AND status='submitting'",
                    &[&up, &now(), &o.job_id],
                );
                if n > 0 {
                    db::ex(
                        "UPDATE batch_items SET status='submitted', job_id=?, updated_at=? WHERE batch_id=? AND (job_id IS NULL OR job_id=0) AND status='pending' AND usage_id IS NULL",
                        &[&o.job_id, &now(), &o.batch_id],
                    );
                    db::audit("batch_submit_gefunden", serde_json::json!({"batch": o.batch_id, "job": o.job_id}).to_string(), None);
                }
            }
            None => {
                // Nicht wiedergefunden: NIE blind neu einreichen (Doppelzahlung),
                // NIE blind lokal (Anbieter koennte schon belastet haben) – Items
                // als fehlgeschlagen markieren (Operator zahlt nie doppelt).
                let res = serde_json::json!({"type": "api_error", "message": "Native Einreichung abgebrochen – Upstream-Batch konnte nicht wiedergefunden werden; das Item wurde NICHT erneut eingereicht (keine Doppelzahlung). Bitte neu anfragen."}).to_string();
                db::ex(
                    "UPDATE batch_jobs SET status='failed', error='Einreichung abgebrochen, Upstream-Batch nicht wiedergefunden (keine Doppeleinreichung)' WHERE id=? AND status='submitting'",
                    &[&o.job_id],
                );
                db::ex(
                    "UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE batch_id=? AND (job_id IS NULL OR job_id=0) AND status='pending' AND usage_id IS NULL",
                    &[&res, &now(), &o.batch_id],
                );
                db::audit("batch_submit_verloren", serde_json::json!({"batch": o.batch_id, "job": o.job_id}).to_string(), None);
            }
        }
    }
}

/// Upstream-Batch ueber Metadaten wiederfinden (nur OpenAI laut Doku:
/// `metadata` am Create + `GET /batches` mit Pagination). Anthropic-Create kennt
/// kein metadata-Feld und die Liste echot keine Params – dort ehrlich `None`.
async fn find_upstream(app: &AppState, o: &OrphanJob) -> Option<String> {
    if o.kind == "anthropic" || o.token.is_empty() {
        return None;
    }
    let (base, hdr) = if o.kind == "openrouter" {
        let r = route_of(o.route_id)?;
        (r.base_url.trim_end_matches('/').to_string(), crate::proxy::credentials::fixed_headers(&r, None).await)
    } else {
        let p = db::q1("SELECT * FROM providers WHERE id=?", &[&o.provider_id])?;
        (p.str("base_url").trim_end_matches('/').to_string(), crate::proxy::credentials::fixed_provider_headers(&p).await)
    };
    let mut after: Option<String> = None;
    for _ in 0..MAX_LIST_PAGES {
        let mut url = format!("{base}/batches?limit=100");
        if let Some(a) = &after {
            url.push_str(&format!("&after={a}"));
        }
        let Ok(r) = with_headers(app.client.get(&url), &hdr).timeout(std::time::Duration::from_secs(60)).send().await else {
            return None;
        };
        if r.status().as_u16() >= 400 {
            return None;
        }
        let Ok(raw) = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await else { return None };
        let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return None };
        let data = d.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
        for b in &data {
            let meta_ok = b.get("metadata").and_then(|m| m.get("lr_submit_token")).and_then(Value::as_str) == Some(o.token.as_str());
            if meta_ok
                && let Some(id) = b.get("id").and_then(Value::as_str)
            {
                return Some(id.to_string());
            }
        }
        let has_more = d.get("has_more").and_then(Value::as_bool) == Some(true);
        let last = data.last().and_then(|b| b.get("id")).and_then(Value::as_str).map(str::to_string);
        if !has_more {
            break;
        }
        after = last;
    }
    None
}

/// Zeile laden (Helfer fuer Tests/Diagnose).
pub fn job_row(job_id: i64) -> Option<Row> {
    db::q1("SELECT * FROM batch_jobs WHERE id=?", &[&job_id])
}
