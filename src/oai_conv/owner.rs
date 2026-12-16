//! Owner-Tabelle der OpenAI-Conversations (`conv_owners`): Conversation-ID → Nutzer/Key/Anbieter-Konto.
//! Fremde oder unbekannte IDs liefern `None` → Handler antworten 404 und rufen den Anbieter nie auf.

use crate::db::{self, Row, RowExt};

/// Eigentümer-Zeile einer Conversation (oder None, wenn sie uns unbekannt ist).
pub fn owner_of(conv_id: &str) -> Option<Row> {
    db::q1("SELECT * FROM conv_owners WHERE conversation_id=?", &[&conv_id])
}

/// Gehört die Conversation dem Nutzer? (Provider-ID je nach Bedarf mitlesen.)
pub fn owned_by(conv_id: &str, user_id: i64) -> Option<Row> {
    db::q1(
        "SELECT * FROM conv_owners WHERE conversation_id=? AND user_id=?",
        &[&conv_id, &user_id],
    )
}

/// Nach erfolgreichem Anlegen am Anbieter: Besitzer eintragen.
pub fn register(conv_id: &str, user_id: i64, key_id: i64, provider_id: i64, now: f64) {
    db::ex(
        "INSERT OR REPLACE INTO conv_owners(conversation_id, user_id, key_id, provider_id, created_at, updated_at) \
         VALUES(?,?,?,?,?,?)",
        &[&conv_id, &user_id, &key_id, &provider_id, &now, &now],
    );
}

/// Nach erfolgreichem Update/Item-Einfügen: Zeitstempel pflegen.
pub fn touch(conv_id: &str, now: f64) {
    db::ex("UPDATE conv_owners SET updated_at=? WHERE conversation_id=?", &[&now, &conv_id]);
}

/// Nach erfolgreichem Löschen am Anbieter: Ownership entfernen (danach 404 ohne Upstream-Call).
pub fn remove(conv_id: &str) {
    db::ex("DELETE FROM conv_owners WHERE conversation_id=?", &[&conv_id]);
}

/// Listen-Antwort über `data` (OpenAI-Listenform, Cursor `after` = Conversation-ID).
/// Nur eigene Conversations; Reihenfolge wie angelegt (neueste zuerst).
pub fn list_for_user(user_id: i64, limit: i64, after: Option<&str>) -> Vec<Row> {
    match after.filter(|s| !s.is_empty()) {
        Some(after) => match owned_by(after, user_id) {
            Some(o) => db::q(
                "SELECT * FROM conv_owners WHERE user_id=? AND created_at<? ORDER BY created_at DESC LIMIT ?",
                &[&user_id, &o.f64("created_at"), &limit],
            ),
            None => db::q(
                "SELECT * FROM conv_owners WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
                &[&user_id, &limit],
            ),
        },
        None => db::q(
            "SELECT * FROM conv_owners WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            &[&user_id, &limit],
        ),
    }
}

/// Metadaten-Form einer eigenen Conversation für die Liste (id/created_at, Anbieter-Form).
pub fn row_id(r: &Row) -> String {
    r.str("conversation_id").to_string()
}
