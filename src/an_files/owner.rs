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

/// Ablauf merken: Danach löscht Anthropic die Datei, ohne dass wir davon erfahren.
pub fn set_expiry(file_id: &str, at: f64) {
    db::ex("UPDATE an_files SET expires_at=? WHERE file_id=?", &[&at, &file_id]);
}

/// Anzahl und Größe der Dateien, die das Kontingent belegen.
pub fn usage_of(user_id: i64) -> (i64, i64) {
    db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(size_bytes),0) b FROM an_files WHERE user_id=? AND state='active' AND COALESCE(expires_at, 9e15)>?",
        &[&user_id, &db::now()],
    )
    .map_or((0, 0), |r| (r.i64("n"), r.i64("b")))
}

/// Alle aktiven eigenen Dateien (Liste, neueste zuerst), ohne abgelaufene.
pub fn list_for_user(user_id: i64) -> Vec<Row> {
    db::q(
        "SELECT * FROM an_files WHERE user_id=? AND state='active' AND COALESCE(expires_at, 9e15)>? ORDER BY created_at DESC",
        &[&user_id, &db::now()],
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
        "expires_at": crate::batch::objs::iso(r.opt_f64("expires_at")),
    })
}
