//! Upstream-Jobs pollen und abbrechen (Python `_poll_native`, `_cancel_native`).
//! Ergebnisse werden über `book::book_item` gebucht; Fehler im Upstream lassen den Job für den nächsten Lauf offen.
use serde_json::Value;

use super::book::book_item;
use super::common::now;
use super::poll_or::poll_openrouter;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;

/// Upstream-Job abfragen (Python `_poll_native`). Nicht erreichbar/Fehler → unverändert, später erneut.
pub async fn poll_native(app: &AppState, b: &Row, j: &Row) {
    if j.str("kind") == "openrouter" {
        return poll_openrouter(app, b, j).await;
    }
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&j.i64("provider_id")]) else { return };
    let upstream = j.str("upstream_id").to_string();
    if upstream.is_empty() {
        return;
    }
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let base = p.str("base_url").trim_end_matches('/').to_string();
    db::ex("UPDATE batch_jobs SET checked_at=? WHERE id=?", &[&now(), &j.i64("id")]);
    let kind = j.str("kind").to_string();
    if kind == "anthropic" {
        let Ok(r) = super::common::with_headers(app.client.get(format!("{base}/messages/batches/{upstream}")), &hdr)
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await
        else {
            return;
        };
        if r.status().as_u16() >= 400 {
            return;
        }
        let Ok(raw) = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await else { return };
        let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return };
        if d.get("processing_status").and_then(Value::as_str) != Some("ended") {
            db::ex("UPDATE batch_jobs SET status='in_progress' WHERE id=?", &[&j.i64("id")]);
            return;
        }
        // results_url nur übernehmen, wenn sie zum Provider gehört (kein Key an fremde Hosts)
        let ru = d.get("results_url").and_then(Value::as_str).unwrap_or("").to_string();
        let ru = if ru.starts_with(&format!("{base}/")) { ru } else { format!("{base}/messages/batches/{upstream}/results") };
        let Ok(rr) = super::common::with_headers(app.client.get(&ru), &hdr).timeout(std::time::Duration::from_secs(300)).send().await else {
            return;
        };
        if rr.status().as_u16() >= 400 {
            return;
        }
        let Ok(raw) = crate::proxy::util::read_limited(rr, 64 * 1024 * 1024).await else { return };
        let text = String::from_utf8_lossy(&raw).into_owned();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(o) = serde_json::from_str::<Value>(line) else { continue };
            if !o.is_object() {
                continue;
            }
            let res = o.get("result").filter(|v| v.is_object()).cloned().unwrap_or(Value::Null);
            let typ = res.get("type").and_then(Value::as_str).unwrap_or("").to_string();
            let cid = o.get("custom_id").and_then(Value::as_str).unwrap_or("").to_string();
            book_item(b, j, &cid, &typ, res.get("message"), res.get("error"), "anthropic");
        }
    } else {
        let Ok(r) = super::common::with_headers(app.client.get(format!("{base}/batches/{upstream}")), &hdr)
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await
        else {
            return;
        };
        if r.status().as_u16() >= 400 {
            return;
        }
        let Ok(raw) = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await else { return };
        let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return };
        let st = d.get("status").and_then(Value::as_str).unwrap_or("").to_string();
        if !matches!(st.as_str(), "completed" | "failed" | "expired" | "cancelled") {
            db::ex("UPDATE batch_jobs SET status='in_progress' WHERE id=?", &[&j.i64("id")]);
            return;
        }
        for key in ["output_file_id", "error_file_id"] {
            let Some(fid) = d.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) else { continue };
            let Ok(fr) = super::common::with_headers(app.client.get(format!("{base}/files/{fid}/content")), &hdr)
                .timeout(std::time::Duration::from_secs(300))
                .send()
                .await
            else {
                return;
            };
            if fr.status().as_u16() >= 400 {
                return;
            }
            let Ok(raw) = crate::proxy::util::read_limited(fr, 64 * 1024 * 1024).await else { return };
            let text = String::from_utf8_lossy(&raw).into_owned();
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let Ok(o) = serde_json::from_str::<Value>(line) else { continue };
                if !o.is_object() {
                    continue;
                }
                let resp = o.get("response").filter(|v| v.is_object()).cloned().unwrap_or(Value::Null);
                let ok = resp.get("status_code").and_then(Value::as_u64) == Some(200) && o.get("error").is_none_or(Value::is_null);
                let cid = o.get("custom_id").and_then(Value::as_str).unwrap_or("").to_string();
                let body = resp.get("body").cloned();
                let err = o.get("error").cloned().or_else(|| body.as_ref().and_then(|b| b.get("error").cloned()));
                let typ = if ok { "succeeded" } else { "errored" };
                book_item(b, j, &cid, typ, if ok { body.as_ref() } else { None }, err.as_ref(), "openai");
            }
        }
        if matches!(st.as_str(), "expired" | "cancelled" | "failed") {
            let s = match st.as_str() {
                "expired" => "expired",
                "cancelled" => "canceled",
                _ => "errored",
            };
            db::ex(
                "UPDATE batch_items SET status=?, updated_at=? WHERE job_id=? AND status='submitted'",
                &[&s, &now(), &j.i64("id")],
            );
        }
    }
    db::ex("UPDATE batch_jobs SET status='done' WHERE id=?", &[&j.i64("id")]);
    db::ex(
        "UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE job_id=? AND status='submitted'",
        &[
            &serde_json::json!({"type": "api_error", "message": "Kein Ergebnis vom Provider"}).to_string(),
            &now(),
            &j.i64("id"),
        ],
    );
}

/// Upstream-Job abbrechen (Python `_cancel_native`). OpenRouter hat keinen Cancel: weiter pollen.
pub async fn cancel_native(app: &AppState, j: &Row) {
    if j.str("kind") == "openrouter" {
        db::ex("UPDATE batch_jobs SET status='canceling' WHERE id=?", &[&j.i64("id")]);
        return;
    }
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&j.i64("provider_id")]) else { return };
    let upstream = j.str("upstream_id").to_string();
    if upstream.is_empty() {
        return;
    }
    let base = p.str("base_url").trim_end_matches('/').to_string();
    let path = if j.str("kind") == "anthropic" {
        format!("{base}/messages/batches/{upstream}/cancel")
    } else {
        format!("{base}/batches/{upstream}/cancel")
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let _ = super::common::with_headers(app.client.post(path), &hdr).timeout(std::time::Duration::from_secs(60)).send().await;
    db::ex("UPDATE batch_jobs SET status='canceling' WHERE id=?", &[&j.i64("id")]);
}
