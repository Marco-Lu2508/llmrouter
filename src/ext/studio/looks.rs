//! Looks: speicherbare Kamera-/Licht-Voreinstellungen (privat oder Team).
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::teams::check as team_check;

use super::auth::{cut, new_id};

/// Sichtbarkeiten eines Looks.
pub const VISIBILITIES: &[&str] = &["private", "team"];

/// Looks je Nutzer.
pub const MAX_PER_USER: i64 = 200;

/// Zeile eines Looks laden (sichtbar: eigener oder Team-Look eines eigenen Teams).
pub fn visible_look(uid: i64, id: &str) -> Option<Row> {
    let r = db::q1("SELECT * FROM studio_looks WHERE id=?", &[&id])?;
    can_read(uid, &r).then_some(r)
}

/// Darf der Nutzer diesen Look lesen?
pub fn can_read(uid: i64, r: &Row) -> bool {
    if r.i64("user_id") == uid {
        return true;
    }
    if r.str("visibility") == "team" {
        let tid = r.opt_i64("team_id").unwrap_or(0);
        return tid > 0 && team_check::member_role(tid, uid).is_some();
    }
    false
}

/// Anzeige-Form.
pub fn look_json(r: &Row) -> Value {
    json!({
        "id": r.str("id"), "name": r.str("name"), "visibility": r.str("visibility"),
        "team_id": r.opt_i64("team_id"), "user_id": r.f64("user_id"),
        "camera": r.str("camera"), "lens": r.str("lens"), "light": r.str("light"),
        "movement": r.str("movement"), "color": r.str("color"), "negative": r.str("negative"),
        "created_at": r.f64("created_at"), "updated_at": r.f64("updated_at"),
        "mine": true,
    })
}

/// Anzeige-Form mit Besitz-Flag (Fremde Team-Looks sind lesbar, nicht schreibbar).
pub fn look_json_for(uid: i64, r: &Row) -> Value {
    let mut v = look_json(r);
    v["mine"] = json!(r.i64("user_id") == uid);
    v
}

/// Look anlegen/aktualisieren. Team-Looks nur für Teams, denen der Nutzer angehört.
pub fn upsert(uid: i64, body: &Value) -> Result<Row, String> {
    let id_in = body.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let name = cut(body.get("name").and_then(Value::as_str).unwrap_or("").trim(), 120);
    if name.is_empty() {
        return Err("Feld 'name' fehlt".into());
    }
    let visibility = body.get("visibility").and_then(Value::as_str).unwrap_or("private").trim().to_string();
    if !VISIBILITIES.contains(&visibility.as_str()) {
        return Err("visibility muss private oder team sein".into());
    }
    let team_id = body.get("team_id").and_then(Value::as_i64).filter(|t| *t > 0);
    if visibility == "team" {
        match team_id {
            Some(t) if team_check::member_role(t, uid).is_some() => {}
            _ => return Err("Team-Look braucht ein Team, dem du angehörst".into()),
        }
    }
    let f = |k: &str| cut(body.get(k).and_then(Value::as_str).unwrap_or(""), 1000);
    let (camera, lens, light, movement, color, negative) = (f("camera"), f("lens"), f("light"), f("movement"), f("color"), f("negative"));
    let now = db::now();
    if !id_in.is_empty() {
        let cur = db::q1("SELECT * FROM studio_looks WHERE id=? AND user_id=?", &[&id_in, &uid]).ok_or_else(|| "Look nicht gefunden".to_string())?;
        let _ = cur;
        db::ex(
            "UPDATE studio_looks SET name=?, visibility=?, team_id=?, camera=?, lens=?, light=?, movement=?, color=?, negative=?, updated_at=? WHERE id=? AND user_id=?",
            &[&name, &visibility, &team_id, &camera, &lens, &light, &movement, &color, &negative, &now, &id_in, &uid],
        );
        return db::q1("SELECT * FROM studio_looks WHERE id=?", &[&id_in]).ok_or_else(|| "Look nicht gefunden".to_string());
    }
    let id = new_id("look_");
    let n = db::ex_count(
        "INSERT INTO studio_looks(id, user_id, name, visibility, team_id, camera, lens, light, movement, color, negative, created_at, updated_at) \
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12 WHERE (SELECT COUNT(*) FROM studio_looks WHERE user_id=?2) < ?13",
        &[&id, &uid, &name, &visibility, &team_id, &camera, &lens, &light, &movement, &color, &negative, &now, &MAX_PER_USER],
    );
    if n == 0 {
        return Err(format!("Höchstens {MAX_PER_USER} Looks"));
    }
    db::q1("SELECT * FROM studio_looks WHERE id=?", &[&id]).ok_or_else(|| "Look konnte nicht angelegt werden".to_string())
}

/// Look löschen (nur eigener).
pub fn remove(uid: i64, id: &str) -> bool {
    db::ex_count("DELETE FROM studio_looks WHERE id=? AND user_id=?", &[&id, &uid]) > 0
}

/// Alle sichtbaren Looks des Nutzers (eigene + Team).
pub fn visible_for(uid: i64) -> Vec<Row> {
    let mut rows = db::q("SELECT * FROM studio_looks WHERE user_id=? ORDER BY name", &[&uid]);
    let team_rows = db::q(
        "SELECT l.* FROM studio_looks l JOIN team_members m ON m.team_id=l.team_id \
         WHERE l.visibility='team' AND m.user_id=? AND l.user_id<>? ORDER BY l.name",
        &[&uid, &uid],
    );
    rows.extend(team_rows);
    rows
}

/// Prompt-Zusatz eines Looks (für Storyboard-Aufnahmen).
pub fn prompt_hint(r: &Row) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (label, v) in [("Kamera", r.str("camera")), ("Objektiv", r.str("lens")), ("Licht", r.str("light")), ("Bewegung", r.str("movement")), ("Farbe", r.str("color"))] {
        if !v.trim().is_empty() {
            parts.push(format!("{label}: {}", v.trim()));
        }
    }
    parts.join(", ")
}
