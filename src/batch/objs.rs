//! Batch-Objekte für die API-Antworten (Python `_counts`, `_oa_obj`, `_an_obj`, `_iso`) und Cancel (`_request_cancel`).
use serde_json::{Map, Value, json};

use super::common::now;
use crate::db::{self, Row, RowExt};

/// Python `_counts`: Zähler je Item-Status eines Batches.
#[derive(Default, Clone, Copy)]
pub struct Counts {
    pub total: i64,
    pub ok: i64,
    pub bad: i64,
    pub canc: i64,
    pub exp: i64,
    pub err: i64,
    pub open: i64,
}

pub fn counts(bid: &str) -> Counts {
    let r = db::q1(
        "SELECT COUNT(*) total, SUM(status='succeeded') ok, SUM(status IN ('errored','expired','canceled')) bad, \
         SUM(status='canceled') canc, SUM(status='expired') exp, SUM(status='errored') err, \
         SUM(status IN ('pending','submitted','running')) open FROM batch_items WHERE batch_id=?",
        &[&bid],
    )
    .unwrap_or_default();
    Counts {
        total: r.i64("total"),
        ok: r.i64("ok"),
        bad: r.i64("bad"),
        canc: r.i64("canc"),
        exp: r.i64("exp"),
        err: r.i64("err"),
        open: r.i64("open"),
    }
}

/// Python `int(x) if x else None`.
fn ts_opt(b: &Row, col: &str) -> Option<i64> {
    b.opt_f64(col).filter(|v| *v != 0.0).map(|v| v as i64)
}

/// Python `_iso`: UTC-Zeitstempel `YYYY-MM-DDTHH:MM:SSZ` oder None.
pub fn iso(ts: Option<f64>) -> Value {
    match ts.filter(|v| *v != 0.0) {
        Some(t) => {
            let dt = chrono::DateTime::from_timestamp(t as i64, 0).unwrap_or_default();
            Value::String(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        }
        None => Value::Null,
    }
}

fn round6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

/// OpenAI-Batch-Objekt (`_oa_obj`).
pub fn oa_obj(b: &Row) -> Value {
    let c = counts(b.str("id"));
    let st = b.str("status");
    let endpoint = match b.str("endpoint") {
        "chat" => "/v1/chat/completions",
        "responses" => "/v1/responses",
        _ => "/v1/embeddings",
    };
    let errors = if b.str("error").is_empty() {
        Value::Null
    } else {
        json!({"object": "list", "data": [{"code": "batch_error", "message": b.str("error")}]})
    };
    let meta_raw = b.str("metadata");
    let meta: Value = serde_json::from_str(if meta_raw.is_empty() { "{}" } else { meta_raw }).unwrap_or(Value::Null);
    let meta_out = match &meta {
        Value::Object(o) if !o.is_empty() => meta.clone(),
        Value::Null => Value::Null,
        Value::Object(_) => Value::Null,
        other => other.clone(),
    };
    let ended = ts_opt(b, "ended_at");
    let mut o = Map::new();
    o.insert("id".into(), json!(b.str("id")));
    o.insert("object".into(), json!("batch"));
    o.insert("endpoint".into(), json!(endpoint));
    o.insert("errors".into(), errors);
    o.insert("input_file_id".into(), b.get("input_file_id").cloned().unwrap_or(Value::Null));
    o.insert("completion_window".into(), json!("24h"));
    o.insert("status".into(), json!(st));
    o.insert("output_file_id".into(), b.get("output_file_id").cloned().unwrap_or(Value::Null));
    o.insert("error_file_id".into(), b.get("error_file_id").cloned().unwrap_or(Value::Null));
    o.insert("created_at".into(), json!(b.f64("created_at") as i64));
    o.insert("in_progress_at".into(), json!(ts_opt(b, "in_progress_at")));
    o.insert("expires_at".into(), json!(ts_opt(b, "expires_at")));
    o.insert("completed_at".into(), json!(if st == "completed" { ended } else { None }));
    o.insert("failed_at".into(), json!(if st == "failed" { ended } else { None }));
    o.insert("cancelled_at".into(), json!(if st == "cancelled" { ended } else { None }));
    o.insert("request_counts".into(), json!({"total": c.total, "completed": c.ok, "failed": c.bad}));
    o.insert("metadata".into(), meta_out);
    o.insert("usage".into(), json!({"cost": round6(b.f64("cost"))}));
    Value::Object(o)
}

/// Anthropic-Message-Batch-Objekt (`_an_obj`). `base` = öffentliche Basis-URL für results_url.
pub fn an_obj(b: &Row, base: &str) -> Value {
    let c = counts(b.str("id"));
    let st = match b.str("status") {
        "in_progress" | "validating" | "finalizing" => "in_progress",
        "cancelling" => "canceling",
        "completed" | "failed" | "cancelled" | "expired" => "ended",
        _ => "in_progress",
    };
    let id = b.str("id");
    let results_url = if st == "ended" { json!(format!("{base}/v1/messages/batches/{id}/results")) } else { Value::Null };
    json!({
        "id": id,
        "type": "message_batch",
        "processing_status": st,
        "request_counts": {"processing": c.open, "succeeded": c.ok, "errored": c.err, "canceled": c.canc, "expired": c.exp},
        "ended_at": iso(ts_opt(b, "ended_at").map(|v| v as f64)),
        "created_at": iso(Some(b.f64("created_at"))),
        "expires_at": iso(ts_opt(b, "expires_at").map(|v| v as f64)),
        "cancel_initiated_at": iso(ts_opt(b, "cancel_at").map(|v| v as f64)),
        "archived_at": Value::Null,
        "results_url": results_url,
    })
}

/// Python `_request_cancel`: laufende Batches → `cancelling`, offene Items → `canceled`, Worker wecken.
pub fn request_cancel(b: &Row) {
    let st = b.str("status");
    if matches!(st, "completed" | "failed" | "cancelled" | "expired") {
        return;
    }
    let bid = b.str("id");
    let now_ts = now();
    db::ex("UPDATE batches SET status='cancelling', cancel_at=? WHERE id=?", &[&now_ts, &bid]);
    db::ex(
        "UPDATE batch_items SET status='canceled', updated_at=? WHERE batch_id=? AND status='pending'",
        &[&now_ts, &bid],
    );
    super::worker::kick();
}
