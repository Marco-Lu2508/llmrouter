//! Batch abschließen (Python `_finalize`): Endstatus, Gesamtkosten, Ergebnis- und Fehlerdatei (OpenAI-Format).
use serde_json::{Value, json};

use super::common::{now, oid};
use super::objs::counts;
use crate::db::{self, Row, RowExt};

/// Python `_finalize`: setzt den Endstatus, sofern der Batch noch nicht beendet ist.
pub fn finalize(b: &Row) {
    if matches!(b.str("status"), "completed" | "failed" | "cancelled" | "expired") {
        return;
    }
    let bid = b.str("id").to_string();
    let cost = db::q1("SELECT COALESCE(SUM(cost),0) c FROM batch_items WHERE batch_id=?", &[&bid]).map(|r| r.f64("c")).unwrap_or(0.0);
    let c = counts(&bid);
    let status = if b.str("status") == "cancelling" {
        "cancelled"
    } else if c.exp > 0 && c.ok == 0 {
        "expired"
    } else if c.ok == 0 && c.total > 0 {
        "failed"
    } else {
        "completed"
    };
    let (mut out_id, mut err_id): (Option<String>, Option<String>) = (None, None);
    if b.str("api") == "openai" {
        let (mut ok_lines, mut bad_lines): (Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new());
        for it in db::q("SELECT * FROM batch_items WHERE batch_id=? ORDER BY id", &[&bid]) {
            let res: Value = it
                .opt_str("result")
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(Value::Null);
            let rid = format!("req_{}", &uuid::Uuid::new_v4().simple().to_string()[..20]);
            if it.str("status") == "succeeded" {
                ok_lines.push(json!({"id": rid, "custom_id": it.str("custom_id"),
                    "response": {"status_code": 200, "request_id": rid, "body": res}, "error": null}));
            } else {
                // Python: (res or {}).get("message") bei dict, sonst str(res)
                let message = match &res {
                    Value::Object(o) => o.get("message").cloned().unwrap_or(Value::Null),
                    Value::Null => json!("None"),
                    other => json!(crate::translate::util::pystr(other)),
                };
                bad_lines.push(json!({"id": rid, "custom_id": it.str("custom_id"), "response": null,
                    "error": {"code": it.str("status"), "message": message}}));
            }
        }
        for (lines, kind) in [(ok_lines, "out"), (bad_lines, "err")] {
            if lines.is_empty() {
                continue;
            }
            let content = lines.iter().map(crate::pyjson::dumps).collect::<Vec<_>>().join("\n") + "\n";
            let fid = oid("file");
            let bytes = content.len() as i64;
            let fname = format!("{bid}_{kind}.jsonl");
            db::ex(
                "INSERT INTO files(id, user_id, purpose, filename, bytes, content, created_at) VALUES(?,?,?,?,?,?,?)",
                &[&fid, &b.i64("user_id"), &"batch_output", &fname, &bytes, &content.into_bytes(), &now()],
            );
            if kind == "out" {
                out_id = Some(fid);
            } else {
                err_id = Some(fid);
            }
        }
    }
    db::ex(
        "UPDATE batches SET status=?, ended_at=?, cost=?, output_file_id=?, error_file_id=? WHERE id=?",
        &[&status, &now(), &cost, &out_id, &err_id, &bid],
    );
}
