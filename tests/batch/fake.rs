//! Fake-Anbieter mit Batch-Endpunkten (OpenAI /files, /batches; Anthropic /messages/batches) für tests/batch.rs.
//! Gegenstück zur Python-Fixture in tests/test_app.py. Chat-Completions liefern `ok-oa` (lokaler Pfad),
//! Batch-Ergebnisse liefern `batch-oa` / `batch-an`.
use axum::Json;
use axum::Router;
use axum::extract::Path;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

pub fn router() -> Router {
    Router::new()
        .route("/oaB/v1/chat/completions", post(oa_chat))
        .route("/oaB/v1/files", post(oa_files))
        .route("/oaB/v1/files/{fid}/content", get(oa_file_content))
        .route("/oaB/v1/batches", post(oa_batch_create))
        .route("/oaB/v1/batches/{id}", get(oa_batch_get))
        .route("/anB/v1/messages/batches", post(an_batch_create))
        .route("/anB/v1/messages/batches/{id}", get(an_batch_get))
        .route("/anB/v1/messages/batches/{id}/results", get(an_batch_results))
}

/// Lokaler Chat-Pfad: feste Antwort `ok-oa`, Usage 1000/100.
async fn oa_chat() -> Json<Value> {
    Json(json!({"id": "x", "model": "gpt-x", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-oa"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 100}}))
}

async fn oa_files() -> Json<Value> {
    Json(json!({"id": "file-in", "object": "file"}))
}

async fn oa_batch_create() -> Json<Value> {
    Json(json!({"id": "bat_up1", "object": "batch", "status": "validating"}))
}

async fn oa_batch_get(Path(_id): Path<String>) -> Json<Value> {
    Json(json!({"id": "bat_up1", "object": "batch", "status": "completed", "output_file_id": "file-out", "error_file_id": null}))
}

/// Ergebnis-JSONL: je Request eine Zeile mit `batch-oa`, Usage 1000/100 (Preisprüfung in der Test-Rechnung).
async fn oa_file_content(Path(_fid): Path<String>) -> Response {
    let mut out = String::new();
    for cid in ["r0", "r1", "r2"] {
        let line = json!({"id": format!("req_{cid}"), "custom_id": cid,
            "response": {"status_code": 200, "request_id": format!("req_{cid}"),
                "body": {"id": format!("gen-{cid}"), "model": "gpt-x",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "batch-oa"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1000, "completion_tokens": 100}}},
            "error": null});
        out.push_str(&line.to_string());
        out.push('\n');
    }
    ([("content-type", "application/jsonl")], out).into_response()
}

async fn an_batch_create() -> Json<Value> {
    Json(json!({"id": "msgb_1", "type": "message_batch", "processing_status": "in_progress"}))
}

async fn an_batch_get(Path(_id): Path<String>) -> Json<Value> {
    Json(json!({"id": "msgb_1", "type": "message_batch", "processing_status": "ended"}))
}

async fn an_batch_results(Path(_id): Path<String>) -> Response {
    let line = json!({"custom_id": "a1", "result": {"type": "succeeded", "message": {"id": "msg_1", "type": "message", "role": "assistant",
        "model": "claude-sonnet-4-5", "content": [{"type": "text", "text": "batch-an"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5}}}});
    ([("content-type", "application/jsonl")], format!("{line}\n")).into_response()
}
