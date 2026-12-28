//! Ownership der Anthropic-Dateien (`an_files`): Datei-ID → Nutzer/Key/Anbieter-Konto.
//! Fremde/unbekannte IDs → 404 (bzw. 400 in Messages), nie upstream.

use axum::response::Response;
use serde_json::{Value, json};

use crate::batch::common::err_resp;
use crate::db::{self, Row, RowExt};

/// Aktive Eigentümer-Zeile einer Datei (falls bekannt).
pub fn owner_of(file_id: &str) -> Option<Row> {
    db::q1("SELECT * FROM an_files WHERE file_id=? AND state='active'", &[&file_id])
}

/// Eigene aktive Datei oder 404-Antwort (nie upstream für fremde IDs).
pub fn owned_by(file_id: &str, user_id: i64) -> Result<Row, Response> {
    db::q1(
        "SELECT * FROM an_files WHERE file_id=? AND user_id=? AND state='active'",
        &[&file_id, &user_id],
    )
    .ok_or_else(|| err_resp("anthropic", 404, "Datei nicht gefunden"))
}

/// Nach erfolgreichem Upload: Besitzer + Metadaten eintragen (ID = Upstream-ID).
#[allow(clippy::too_many_arguments)]
pub fn register_meta(file_id: &str, user_id: i64, key_id: i64, provider_id: i64, filename: &str, mime_type: &str, size_bytes: i64, now: f64) {
    db::ex(
        "INSERT OR REPLACE INTO an_files(file_id, user_id, key_id, provider_id, filename, mime_type, size_bytes, state, created_at) \
         VALUES(?,?,?,?,?,?,?,?,?)",
        &[&file_id, &user_id, &key_id, &provider_id, &filename, &mime_type, &size_bytes, &"active", &now],
    );
}

/// Nach erfolgreichem Upload: Besitzer eintragen (ID = Upstream-ID).
pub fn register(file_id: &str, user_id: i64, key_id: i64, provider_id: i64, now: f64) {
    register_meta(file_id, user_id, key_id, provider_id, "", "", 0, now);
}

/// Nach erfolgreichem Löschen upstream: lokal als gelöscht markieren (Referenzen → 400).
pub fn remove(file_id: &str) {
    db::ex("UPDATE an_files SET state='deleted' WHERE file_id=?", &[&file_id]);
}

/// Alle aktiven eigenen Dateien (Liste, neueste zuerst).
pub fn list_for_user(user_id: i64) -> Vec<Row> {
    db::q(
        "SELECT * FROM an_files WHERE user_id=? AND state='active' ORDER BY created_at DESC",
        &[&user_id],
    )
}

/// Metadaten-Form einer eigenen Datei für die Liste (lokale Felder; Upstream frischt an_get).
pub fn meta_of(r: &Row) -> Value {
    json!({
        "id": r.str("file_id"),
        "type": "file",
        "filename": r.str("filename"),
        "mime_type": r.str("mime_type"),
        "size_bytes": r.i64("size_bytes"),
        "created_at": crate::batch::objs::iso(Some(r.f64("created_at"))),
        "downloadable": false,
        "expires_at": null,
    })
}
