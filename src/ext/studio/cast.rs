//! Besetzung (Charaktere, Requisiten, Orte): Name, Beschreibung, bis zu 8 Referenzbilder.
//! In Prompts als `@name` nutzbar – [`expand_prompt`] setzt die Beschreibung ein und
//! sammelt Referenzen als `ref`s (der Aufrufer sendet sie als Bild-Teile).
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

use super::auth::{cut, new_id};

/// Höchste Zahl Referenzbilder je Besetzungseintrag.
pub const MAX_REFS: usize = 8;
/// Längengrenzen für Namen und Beschreibung.
pub const MAX_NAME: usize = 80;
pub const MAX_DESC: usize = 4000;
/// Längster Verweis: eine Kennung oder eine https-Adresse, nie der Inhalt selbst.
pub const MAX_REF_LEN: usize = 4096;
/// Einträge je Nutzer.
pub const MAX_PER_USER: i64 = 200;

/// Zeile eines Besetzungseintrags (nur eigene; fremd = None → 404 beim Aufrufer).
pub fn own_cast(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_cast WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Anzeige-Form (Referenzen als JSON-Werte).
pub fn cast_json(r: &Row) -> Value {
    let refs: Value = serde_json::from_str(r.str("refs")).unwrap_or_else(|_| json!([]));
    json!({
        "id": r.str("id"), "kind": r.str("kind"), "name": r.str("name"),
        "description": r.str("description"), "refs": refs,
        "created_at": r.f64("created_at"), "updated_at": r.f64("updated_at"),
    })
}

/// Gültiger `ref` (Vertrag): `att_…`, `asset_…`, `gen_…/content/n` oder https.
pub fn valid_ref(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > MAX_REF_LEN {
        return false;
    }
    if t.starts_with("att_") || t.starts_with("asset_") {
        return t.len() > 4 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    }
    if t.starts_with("gen_") {
        return t.contains("/content/");
    }
    t.starts_with("https://")
}

/// Eintrag anlegen/aktualisieren. `Err(meldung)` bei ungültigen Angaben.
/// Nur gültige `ref`s werden gespeichert.
pub fn upsert(uid: i64, body: &Value) -> Result<Row, String> {
    let id_in = body.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("character").trim().to_string();
    if !["character", "prop", "place"].contains(&kind.as_str()) {
        return Err("kind muss character, prop oder place sein".into());
    }
    let name = cut(body.get("name").and_then(Value::as_str).unwrap_or("").trim(), MAX_NAME);
    // Der Name steht als `@Name` im Text: ein Wort, je Nutzer nur einmal.
    let name = name.split_whitespace().collect::<Vec<_>>().join("_");
    if name.is_empty() {
        return Err("Feld 'name' fehlt".into());
    }
    if !name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
        return Err("Der Name darf nur Buchstaben, Ziffern, _ und - enthalten".into());
    }
    if all_for(uid).iter().any(|e| e.str("id") != id_in && e.str("name").to_lowercase() == name.to_lowercase()) {
        return Err(format!("@{name} gibt es schon"));
    }
    let desc = cut(body.get("description").and_then(Value::as_str).unwrap_or(""), MAX_DESC);
    let mut refs: Vec<Value> = Vec::new();
    if let Some(a) = body.get("refs").and_then(Value::as_array) {
        for it in a.iter().take(MAX_REFS) {
            let Some(s) = it.as_str() else { continue };
            let s = s.trim();
            if s.len() > MAX_REF_LEN {
                return Err("Verweis zu lang (max. 4096 Zeichen)".into());
            }
            if !valid_ref(s) || super::contract::resolve_ref_for_input(uid, s).is_none() {
                return Err("Ein Referenzbild wurde nicht gefunden".into());
            }
            refs.push(json!(s));
        }
    }
    let now = db::now();
    if !id_in.is_empty() {
        match own_cast(uid, &id_in) {
            Some(_) => {
                db::ex(
                    "UPDATE studio_cast SET kind=?, name=?, description=?, refs=?, updated_at=? WHERE id=? AND user_id=?",
                    &[&kind, &name, &desc, &serde_json::json!(refs).to_string(), &now, &id_in, &uid],
                );
                return own_cast(uid, &id_in).ok_or_else(|| "Eintrag nicht gefunden".to_string());
            }
            None => return Err("Eintrag nicht gefunden".into()),
        }
    }
    let id = new_id("cast_");
    let n = db::ex_count(
        "INSERT INTO studio_cast(id, user_id, kind, name, description, refs, created_at, updated_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?7 \
         WHERE (SELECT COUNT(*) FROM studio_cast WHERE user_id=?2) < ?8",
        &[&id, &uid, &kind, &name, &desc, &serde_json::json!(refs).to_string(), &now, &MAX_PER_USER],
    );
    if n == 0 {
        return Err(format!("Höchstens {MAX_PER_USER} Einträge in der Besetzung"));
    }
    own_cast(uid, &id).ok_or_else(|| "Eintrag konnte nicht angelegt werden".into())
}

/// Eintrag löschen (nur eigener). True, wenn eine Zeile weg ist.
pub fn remove(uid: i64, id: &str) -> bool {
    db::ex_count("DELETE FROM studio_cast WHERE id=? AND user_id=?", &[&id, &uid]) > 0
}

/// Alle Einträge des Nutzers (für `@name`-Auflösung und Listen).
pub fn all_for(uid: i64) -> Vec<Row> {
    db::q("SELECT * FROM studio_cast WHERE user_id=? ORDER BY name", &[&uid])
}

/// Ergebnis der Prompt-Erweiterung.
pub struct Expanded {
    /// Prompt-Text mit eingesetzten Beschreibungen (`@name` → „Name (Beschreibung)“).
    pub text: String,
    /// Referenz-Verweise (`ref`s) in Reihenfolge – als Bild-Teile zu senden.
    pub refs: Vec<String>,
    /// Angesprochene, aber unbekannte Namen (bleiben unverändert im Text).
    pub unknown: Vec<String>,
    /// Namen, die ersetzt wurden.
    pub used: Vec<String>,
}

/// `@name` im Text durch „Name (Beschreibung)“ ersetzen und Referenzen sammeln.
/// Wortgrenze beachten: `@Anna` ersetzt nicht den Anfang von `@Annabell`,
/// wenn es `Anna` gibt, `Annabell` aber nicht.
pub fn expand_prompt(uid: i64, prompt: &str) -> Expanded {
    let entries = all_for(uid);
    let mut out_text = String::with_capacity(prompt.len());
    let mut refs: Vec<String> = Vec::new();
    let mut used: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let chars: Vec<(usize, char)> = prompt.char_indices().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i].1;
        // Kein `@Name`, sondern Teil einer E-Mail-Adresse.
        let glued = i > 0 && chars[i - 1].1.is_alphanumeric();
        if ch != '@' || glued {
            out_text.push(ch);
            i += 1;
            continue;
        }
        // Namen lesen (Buchstaben, Ziffern, `_`, `-`).
        let mut j = i + 1;
        let mut name = String::new();
        while j < chars.len() {
            let c = chars[j].1;
            if c.is_alphanumeric() || c == '_' || c == '-' {
                name.push(c);
                j += 1;
            } else {
                break;
            }
        }
        if name.is_empty() {
            out_text.push('@');
            i += 1;
            continue;
        }
        match entries.iter().find(|e| e.str("name").trim().to_lowercase() == name.to_lowercase()) {
            Some(e) => {
                let ename = e.str("name").trim().to_string();
                let desc = e.str("description").trim().to_string();
                if desc.is_empty() {
                    out_text.push_str(&ename);
                } else {
                    out_text.push_str(&format!("{ename} ({desc})"));
                }
                used.push(ename);
                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(e.str("refs")) {
                    for it in arr.iter().take(MAX_REFS) {
                        if let Some(s) = it.as_str().filter(|x| valid_ref(x)) {
                            let s = s.trim().to_string();
                            if !refs.contains(&s) {
                                refs.push(s);
                            }
                        }
                    }
                }
            }
            None => {
                out_text.push('@');
                out_text.push_str(&name);
                if !unknown.contains(&name) {
                    unknown.push(name.clone());
                }
            }
        }
        i = j;
    }
    Expanded { text: out_text, refs, unknown, used }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_replaces_longest_first_and_collects_unknown() {
        let ex = expand_prompt(-1, "Hallo @Anna und @AnnaMaria");
        assert_eq!(ex.text, "Hallo @Anna und @AnnaMaria");
        assert!(ex.unknown.contains(&"Anna".to_string()));
        assert!(ex.used.is_empty());
        assert!(ex.refs.is_empty());
    }

    #[test]
    fn valid_ref_accepts_contract_forms() {
        assert!(valid_ref("att_abc123"));
        assert!(valid_ref("asset_xyz-1"));
        assert!(valid_ref("gen_abc/content/0"));
        assert!(valid_ref("https://example.org/a.png"));
        assert!(!valid_ref("gen_abc"));
        assert!(!valid_ref("foo"));
        assert!(!valid_ref(&"x".repeat(MAX_REF_LEN + 1)));
    }
}
