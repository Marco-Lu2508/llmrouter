//! Freiwilliger Abgleich von Unterhaltungen zwischen Geräten.
//! Schalter je Nutzer (Standard aus – dann bleibt alles im Browser wie heute)
//! und global abschaltbar. Inhalte liegen verschlüsselt in der DB.
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

use super::auth::{cut, new_id};

/// Einstellung: globaler Schalter (Admin, Standard aus = Abgleich gesperrt).
pub const SETTING_GLOBAL: &str = "studio_sync_global";
/// Einstellung: Aufbewahrung in Tagen (0 = nie löschen). Fallback auf die
/// vorhandene Einstellung `log_retention_days`, wenn sie gesetzt ist.
pub const SETTING_RETENTION: &str = "studio_sync_retention_days";
/// Höchste Zahl Unterhaltungen je Nutzer.
pub const MAX_CONVERSATIONS: i64 = 500;
/// Höchstzahl Nachrichten je Unterhaltung.
pub const MAX_MESSAGES: i64 = 2000;
/// Obergrenze für `data` je Unterhaltung (Zeichen des JSON-Texts, ~4 MB).
pub const MAX_DATA_CHARS: usize = 4_000_000;

/// Alle Unterhaltungen eines Nutzers zusammen (Klartext-Bytes).
pub const MAX_USER_BYTES: i64 = 256 << 20;

/// Größe dieses Stands in Bytes. `Err`, wenn er allein oder mit den übrigen Unterhaltungen zu groß ist.
fn fits(uid: i64, id: &str, messages: &[Value], data: Option<&Value>, kept: i64) -> Result<i64, String> {
    let text: usize = messages.iter().map(|m| m.to_string().len()).sum();
    if text > MAX_DATA_CHARS {
        return Err("Feld 'messages' zu groß (max. 4 MB)".into());
    }
    let size = i64::try_from(text).unwrap_or(i64::MAX) + data.map_or(kept, |d| i64::try_from(d.to_string().len()).unwrap_or(i64::MAX));
    let other = db::q1("SELECT COALESCE(SUM(bytes),0) n FROM studio_conversations WHERE user_id=? AND id<>?", &[&uid, &id]).map_or(0, |r| r.i64("n"));
    if other + size > MAX_USER_BYTES {
        return Err("Speicher für Chats ist voll – bitte alte Chats löschen".into());
    }
    Ok(size)
}

/// Ist der Abgleich global erlaubt? Standard aus (opt-in je Nutzer zusätzlich).
pub fn global_allowed() -> bool {
    db::get_setting(SETTING_GLOBAL).trim() == "1"
}

/// Schalter je Nutzer (Standard aus).
pub fn user_on(uid: i64) -> bool {
    db::q1("SELECT studio_sync_on FROM users WHERE id=?", &[&uid]).map(|r| r.bool("studio_sync_on")).unwrap_or(false)
}

/// Schalter setzen (nur wenn global erlaubt; sonst Fehler).
pub fn set_user_on(uid: i64, on: bool) -> Result<(), String> {
    if on && !global_allowed() {
        return Err("Abgleich ist global nicht aktiviert".into());
    }
    db::ex("UPDATE users SET studio_sync_on=? WHERE id=?", &[&i64::from(on), &uid]);
    Ok(())
}

/// Darf der Nutzer den Abgleich nutzen (global an UND eigener Schalter an)?
pub fn sync_on(uid: i64) -> bool {
    global_allowed() && user_on(uid)
}

/// Aufbewahrung in Tagen für synchronisierte Unterhaltungen.
pub fn retention_days() -> f64 {
    let own = db::get_setting(SETTING_RETENTION).trim().to_string();
    if !own.is_empty()
        && let Ok(d) = own.parse::<f64>() {
            return d.max(0.0);
        }
    // Vorhandene Aufbewahrung übernehmen (Log-Aufbewahrung), sonst nie löschen.
    db::get_setting("log_retention_days").parse::<f64>().unwrap_or(0.0).max(0.0)
}

/// Unterhaltung laden (nur eigene).
pub fn own_conv(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_conversations WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Anzeige-Form ohne Inhalte (Inhalte nur über den Detail-Abruf).
pub fn conv_json(r: &Row) -> Value {
    json!({
        "id": r.str("id"), "title": r.str("title"), "rev": r.i64("rev"),
        "created_at": r.f64("created_at"), "updated_at": r.f64("updated_at"),
    })
}

/// Nachricht entschlüsseln (gibt das gespeicherte JSON zurück; leer bei Fehler).
pub fn decode_message(content_enc: &str) -> Value {
    let plain = crate::security::decrypt(Some(content_enc));
    serde_json::from_str(&plain).unwrap_or_else(|_| json!({"text": plain}))
}

/// Unterhaltung mit Nachrichten laden (für den Browser-Abgleich).
pub fn conv_detail(uid: i64, id: &str) -> Option<Value> {
    let c = own_conv(uid, id)?;
    let rows = db::q("SELECT * FROM studio_messages WHERE conversation_id=? ORDER BY ord, created_at", &[&id]);
    let messages: Vec<Value> = rows
        .iter()
        .map(|m| {
            let mut v = decode_message(m.str("content_enc"));
            if let Some(o) = v.as_object_mut() {
                o.insert("id".into(), json!(m.str("id")));
                o.insert("ord".into(), json!(m.f64("ord")));
            }
            v
        })
        .collect();
    let mut out = conv_json(&c);
    out["messages"] = Value::Array(messages);
    if let Some(data) = conv_data(&c) {
        out["data"] = data;
    }
    Some(out)
}


/// Client gewählte Unterhaltungs-ID (Vertrag): `[A-Za-z0-9_-]{8,64}`.
pub fn valid_client_id(s: &str) -> bool {
    let t = s.trim();
    (8..=64).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Freies JSON-Objekt `data` aus dem Body lesen und begrenzen.
pub fn data_of(body: &Value) -> Result<Option<Value>, String> {
    match body.get("data") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let text = v.to_string();
            if text.chars().count() > MAX_DATA_CHARS {
                return Err("Feld 'data' zu groß (max. 4 MB)".into());
            }
            Ok(Some(v.clone()))
        }
    }
}

/// Verschlüsseltes `data` einer Unterhaltung lesen (None = kein freies Objekt).
pub fn conv_data(r: &Row) -> Option<Value> {
    let enc = r.opt_str("data_enc").filter(|s| !s.trim().is_empty())?;
    let plain = crate::security::decrypt(Some(enc));
    serde_json::from_str(&plain).ok()
}

/// Unterhaltung anlegen oder mit `rev` fortschreiben (Konflikt → neuerer Stand).
/// Gibt `(Zeile, Konflikt-Stand)` zurück: bei Konflikt ist die Zeile der neuere Stand.
pub fn upsert_conv(uid: i64, body: &Value) -> Result<(Row, Option<Value>), String> {
    let id_in = body.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let title = cut(body.get("title").and_then(Value::as_str).unwrap_or("").trim(), 200);
    let rev_in = body.get("rev").and_then(Value::as_f64).map(|f| f as i64);
    let messages = body.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
    let data = data_of(body)?;
    if messages.len() > MAX_MESSAGES as usize {
        return Err(format!("Höchstens {MAX_MESSAGES} Nachrichten je Unterhaltung"));
    }
    if messages.is_empty() && data.is_none() && id_in.is_empty() {
        return Err("Feld 'messages' oder 'data' fehlt".into());
    }
    let now = db::now();
    let data_enc = data.as_ref().map(|v| crate::security::encrypt(&v.to_string()));
    let first_data = data_enc.clone().unwrap_or_default();
    // Ohne neues `data` bleibt das gespeicherte und zählt weiter.
    let kept = own_conv(uid, &id_in).and_then(|r| conv_data(&r)).map_or(0, |d| i64::try_from(d.to_string().len()).unwrap_or(i64::MAX));
    let bytes = fits(uid, &id_in, &messages, data.as_ref(), kept)?;
    if id_in.is_empty() {
        let n = db::q1("SELECT COUNT(*) n FROM studio_conversations WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
        if n >= MAX_CONVERSATIONS {
            return Err(format!("Höchstens {MAX_CONVERSATIONS} Unterhaltungen"));
        }
        let id = new_id("conv_");
        db::ex(
            "INSERT INTO studio_conversations(id, user_id, title, rev, data_enc, bytes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
            &[&id, &uid, &title, &1, &first_data, &bytes, &now, &now],
        );
        replace_messages(&id, &messages);
        let row = own_conv(uid, &id).ok_or_else(|| "Unterhaltung konnte nicht angelegt werden".to_string())?;
        return Ok((row, None));
    }
    // ID vorhanden: eigene → fortfahren; fremde → NOT_FOUND (Aufrufer macht 404); freie ID → anlegen.
    if own_conv(uid, &id_in).is_none() {
        if db::q1("SELECT id FROM studio_conversations WHERE id=?", &[&id_in]).is_some() {
            return Err("NOT_FOUND".into());
        }
        if !valid_client_id(&id_in) {
            return Err("Ungültige Unterhaltungs-ID (8-64 Zeichen [A-Za-z0-9_-])".into());
        }
        let n = db::q1("SELECT COUNT(*) n FROM studio_conversations WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
        if n >= MAX_CONVERSATIONS {
            return Err(format!("Höchstens {MAX_CONVERSATIONS} Unterhaltungen"));
        }
        db::ex(
            "INSERT INTO studio_conversations(id, user_id, title, rev, data_enc, bytes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
            &[&id_in, &uid, &title, &1, &first_data, &bytes, &now, &now],
        );
        replace_messages(&id_in, &messages);
        let row = own_conv(uid, &id_in).ok_or_else(|| "Unterhaltung konnte nicht angelegt werden".to_string())?;
        return Ok((row, None));
    }
    let cur = own_conv(uid, &id_in).ok_or_else(|| "Unterhaltung nicht gefunden".to_string())?;
    let cur_rev = cur.i64("rev");
    // Nur wer den aktuellen Stand kennt, darf ihn ersetzen (ohne `rev` kennt ihn niemand).
    let conflict = || {
        let row = own_conv(uid, &id_in).unwrap_or_default();
        let newer = conv_detail(uid, &id_in).unwrap_or_else(|| conv_json(&row));
        (row, Some(newer))
    };
    if rev_in != Some(cur_rev) {
        return Ok(conflict());
    }
    let new_rev = cur_rev + 1;
    let n = match &data_enc {
        Some(enc) => {
            db::ex_count(
                "UPDATE studio_conversations SET title=?, rev=?, data_enc=?, bytes=?, updated_at=? WHERE id=? AND user_id=? AND rev=?",
                &[&title, &new_rev, &enc, &bytes, &now, &id_in, &uid, &cur_rev],
            )
        }
        None => {
            db::ex_count(
                "UPDATE studio_conversations SET title=?, rev=?, bytes=?, updated_at=? WHERE id=? AND user_id=? AND rev=?",
                &[&title, &new_rev, &bytes, &now, &id_in, &uid, &cur_rev],
            )
        }
    };
    // Zwei Geräte im selben Moment: Der Zweite bekommt den neuen Stand statt ihn zu überschreiben.
    if n == 0 {
        return Ok(conflict());
    }
    replace_messages(&id_in, &messages);
    let row = own_conv(uid, &id_in).ok_or_else(|| "Unterhaltung nicht gefunden".to_string())?;
    Ok((row, None))
}

/// Nachrichten einer Unterhaltung verschlüsselt ersetzen.
fn replace_messages(conv_id: &str, messages: &[Value]) {
    db::ex("DELETE FROM studio_messages WHERE conversation_id=?", &[&conv_id]);
    for (i, m) in messages.iter().enumerate() {
        let mid = m.get("id").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string).unwrap_or_else(|| new_id("msg_"));
        let plain = m.to_string();
        db::ex(
            "INSERT OR REPLACE INTO studio_messages(id, conversation_id, ord, content_enc, created_at) VALUES(?,?,?,?,?)",
            &[&mid, &conv_id, &(i as i64), &crate::security::encrypt(&plain), &db::now()],
        );
    }
}

/// Unterhaltung löschen (nur eigene; Nachrichten fallen per Fremdschlüssel mit).
pub fn delete_conv(uid: i64, id: &str) -> bool {
    db::ex_count("DELETE FROM studio_conversations WHERE id=? AND user_id=?", &[&id, &uid]) > 0
}

/// Alles löschen und Abgleich ausschalten („alles löschen und Abgleich aus“).
pub fn delete_all_and_off(uid: i64) {
    db::ex("DELETE FROM studio_conversations WHERE user_id=?", &[&uid]);
    db::ex("UPDATE users SET studio_sync_on=0 WHERE id=?", &[&uid]);
}

/// Liste mit Suche über den Titel.
pub fn list_convs(uid: i64, q: Option<&str>) -> Vec<Row> {
    match q.filter(|s| !s.trim().is_empty()) {
        Some(q) => db::q(
            "SELECT * FROM studio_conversations WHERE user_id=? AND title LIKE ? ORDER BY updated_at DESC LIMIT ?",
            &[&uid, &format!("%{q}%"), &MAX_CONVERSATIONS],
        ),
        None => db::q("SELECT * FROM studio_conversations WHERE user_id=? ORDER BY updated_at DESC LIMIT ?", &[&uid, &MAX_CONVERSATIONS]),
    }
}

/// Abgelaufene Unterhaltungen löschen (Aufbewahrung). Nur wenn der Abgleich an ist.
pub fn prune_expired() -> usize {
    if !global_allowed() {
        return 0;
    }
    let days = retention_days();
    if days <= 0.0 {
        return 0;
    }
    let cutoff = db::now() - days * 86400.0;
    db::ex_count("DELETE FROM studio_conversations WHERE updated_at<?", &[&cutoff])
}

/// Aufbewahrung beim Start einmal anwenden.
pub fn prune_on_start() {
    let n = prune_expired();
    if n > 0 {
        tracing::warn!("Studio-Abgleich: {n} abgelaufene Unterhaltungen gelöscht");
    }
}
