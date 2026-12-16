//! Abteilungen: Anlegen, Baum (Teilbaum/Vorfahren), Zuordnung von Nutzern, Cache für die Usage-Stempelung.
use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

use crate::db::{self, Row, RowExt};

const USER_DEPT_TTL: f64 = 60.0;
const MAX_DEPTH: usize = 20;

/// Nutzer → (Zeitpunkt, Abteilung)
type DeptCache = HashMap<i64, (f64, Option<i64>)>;

static USER_DEPT: LazyLock<Mutex<DeptCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn get(id: i64) -> Option<Row> {
    db::q1("SELECT * FROM departments WHERE id=?", &[&id])
}

pub fn list() -> Vec<Row> {
    db::q("SELECT * FROM departments ORDER BY name COLLATE NOCASE, id", &[])
}

/// Name prüfen und säubern: 1–80 Zeichen, keine Steuerzeichen, keine spitzen Klammern.
pub fn clean_name(name: &str) -> Option<String> {
    let n: String = name.chars().filter(|c| !c.is_control() && *c != '<' && *c != '>').collect::<String>().trim().chars().take(80).collect();
    (!n.is_empty()).then_some(n)
}

/// URL-Kurzname aus dem Namen (ä→ae …, sonst nur a–z, 0–9, -).
pub fn slugify(name: &str) -> String {
    let mut s = String::new();
    for ch in name.to_lowercase().chars() {
        match ch {
            'ä' => s.push_str("ae"),
            'ö' => s.push_str("oe"),
            'ü' => s.push_str("ue"),
            'ß' => s.push_str("ss"),
            c if c.is_ascii_alphanumeric() => s.push(c),
            _ => {
                if !s.ends_with('-') {
                    s.push('-')
                }
            }
        }
    }
    let s: String = s.trim_matches('-').chars().take(60).collect();
    let s = s.trim_end_matches('-').to_string();
    if s.is_empty() { "abteilung".into() } else { s }
}

/// Freier Slug (Suffix -2, -3 …).
fn free_slug(base: &str) -> String {
    let mut slug = base.to_string();
    let mut i = 2;
    while db::q1("SELECT 1 x FROM departments WHERE slug=?", &[&slug]).is_some() {
        slug = format!("{base}-{i}");
        i += 1;
    }
    slug
}

/// Abteilung anlegen. `parent` muss existieren. → neue ID.
pub fn create(name: &str, parent: Option<i64>, cost_center: Option<&str>) -> Result<i64, String> {
    create_ext(name, parent, cost_center, None)
}

fn create_ext(name: &str, parent: Option<i64>, cost_center: Option<&str>, ext_key: Option<&str>) -> Result<i64, String> {
    let Some(name) = clean_name(name) else {
        return Err("Name fehlt oder ist ungültig".into());
    };
    if let Some(p) = parent {
        if get(p).is_none() {
            return Err("Übergeordnete Abteilung gibt es nicht".into());
        }
        if ancestors(p).len() + 1 > MAX_DEPTH {
            return Err(format!("Abteilungsbaum zu tief (höchstens {MAX_DEPTH} Ebenen)"));
        }
    }
    let cc: Option<String> = cost_center.map(|c| c.trim().chars().filter(|c| !c.is_control()).take(40).collect::<String>()).filter(|c| !c.is_empty());
    let slug = free_slug(&slugify(&name));
    let id = db::try_ex(
        "INSERT INTO departments(name, slug, parent_id, cost_center, ext_key, created_at) VALUES(?,?,?,?,?,?)",
        &[&name, &slug, &parent, &cc, &ext_key, &db::now()],
    )
    .map_err(|e| format!("Abteilung konnte nicht angelegt werden ({e})"))?;
    db::audit("dept_create", serde_json::json!({"id": id, "name": name}), None);
    Ok(id)
}

/// Abteilung zu einem IdP-Attributwert: Treffer per `ext_key` oder Name (ohne Groß/Klein), sonst ggf. anlegen.
pub fn find_or_create(name: &str, autocreate: bool) -> Option<i64> {
    let name = clean_name(name)?;
    let key = name.to_lowercase();
    if let Some(r) = db::q1("SELECT id FROM departments WHERE ext_key=? OR name=? COLLATE NOCASE ORDER BY id LIMIT 1", &[&key, &name]) {
        return Some(r.i64("id"));
    }
    if !autocreate {
        return None;
    }
    match create_ext(&name, None, None, Some(&key)) {
        Ok(id) => Some(id),
        // Gleichzeitig angelegt (UNIQUE ext_key) → vorhandene nehmen
        Err(_) => db::q1("SELECT id FROM departments WHERE ext_key=?", &[&key]).map(|r| r.i64("id")),
    }
}

/// `ext_key` eines OU-DNs: `ou:` + normalisierter DN (findet die Abteilung auch nach Umbenennung wieder).
pub fn ou_ext_key(ou_dn_norm: &str) -> String {
    format!("ou:{}", ou_dn_norm.trim())
}

fn by_ext_key(key: &str) -> Option<i64> {
    db::q1("SELECT id FROM departments WHERE ext_key=?", &[&key]).map(|r| r.i64("id"))
}

fn find_by_name_in_level(name: &str, parent: Option<i64>) -> Option<i64> {
    let row = match parent {
        Some(p) => db::q1("SELECT id FROM departments WHERE parent_id=? AND name=? COLLATE NOCASE ORDER BY id LIMIT 1", &[&p, &name]),
        None => db::q1("SELECT id FROM departments WHERE parent_id IS NULL AND name=? COLLATE NOCASE ORDER BY id LIMIT 1", &[&name]),
    };
    row.map(|r| r.i64("id"))
}

/// Abteilung entlang einer OU-Kette finden/ablegen – der OU-Pfad in `model.rs`.
///
/// `chain` = (normalisierter OU-DN, Klartextname) von oben nach unten,
/// höchstens die ersten 20 Ebenen (`MAX_DEPTH`).
/// Je Ebene: Treffer per `ext_key` (`ou:<dn>`), sonst eindeutiger Name auf derselben
/// Eltern-Ebene; neu angelegt wird nur mit `autocreate`. Bei Autocreate wird eine
/// vorhandene Abteilung an die OU-Elternebene gehängt (Umbenennung im Router bleibt,
/// nur die Hierarchie folgt der OU-Struktur) – nie in einen Zyklus.
/// Gibt die tiefste gefundene oder angelegte Ebene zurück (None = keine).
pub fn dept_for_ou_chain(chain: &[(String, String)], autocreate: bool) -> Option<i64> {
    let mut parent: Option<i64> = None;
    let mut found: Option<i64> = None;
    for (dn_norm, raw_name) in chain.iter().take(MAX_DEPTH) {
        let Some(name) = clean_name(raw_name) else { continue };
        let key = ou_ext_key(dn_norm);
        let mut hit = by_ext_key(&key).or_else(|| find_by_name_in_level(&name, parent));
        if hit.is_none() {
            if !autocreate {
                parent = None;
                continue;
            }
            hit = match create_ext(&name, parent, None, Some(&key)) {
                Ok(id) => Some(id),
                Err(_) => by_ext_key(&key),
            };
        } else if autocreate && let Some(id) = hit
            && parent != get(id).and_then(|r| r.opt_i64("parent_id"))
        {
            let bad = parent.map(|p| p == id || subtree(id).contains(&p)).unwrap_or(false);
            if !bad {
                let _ = set_parent(id, parent);
            }
        }
        match hit {
            Some(id) => {
                parent = Some(id);
                found = Some(id);
            }
            None => parent = None,
        }
    }
    found
}

/// Abteilung + alle Unterabteilungen (zyklensicher).
pub fn subtree(id: i64) -> Vec<i64> {
    let rows = db::q(
        "WITH RECURSIVE t(id, d) AS (SELECT id, 0 FROM departments WHERE id=? \
         UNION SELECT c.id, t.d+1 FROM departments c JOIN t ON c.parent_id=t.id WHERE t.d < 20) SELECT DISTINCT id FROM t",
        &[&id],
    );
    rows.iter().map(|r| r.i64("id")).collect()
}

/// Ebenen unterhalb einer Abteilung (0 = keine Unterabteilungen).
fn height(id: i64) -> usize {
    db::q1(
        "WITH RECURSIVE t(id, d) AS (SELECT id, 0 FROM departments WHERE id=? \
         UNION SELECT c.id, t.d+1 FROM departments c JOIN t ON c.parent_id=t.id WHERE t.d < 40) SELECT MAX(d) h FROM t",
        &[&id],
    )
    .map(|r| r.i64("h").max(0) as usize)
    .unwrap_or(0)
}

/// Abteilung + alle übergeordneten (zyklensicher), nächste zuerst.
pub fn ancestors(id: i64) -> Vec<i64> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut cur = Some(id);
    while let Some(d) = cur {
        if !seen.insert(d) || out.len() >= MAX_DEPTH {
            break;
        }
        let Some(r) = get(d) else { break };
        out.push(d);
        cur = r.opt_i64("parent_id");
    }
    out
}

/// Übergeordnete Abteilung setzen; Zyklen ablehnen.
pub fn set_parent(id: i64, parent: Option<i64>) -> Result<(), String> {
    if let Some(p) = parent {
        if p == id || subtree(id).contains(&p) {
            return Err("Eine Abteilung kann nicht unter sich selbst hängen".into());
        }
        if get(p).is_none() {
            return Err("Übergeordnete Abteilung gibt es nicht".into());
        }
        // alle Ebenen müssen in Scope-/Budget-Auswertung (höchstens MAX_DEPTH) sichtbar bleiben
        if ancestors(p).len() + 1 + height(id) > MAX_DEPTH {
            return Err(format!("Abteilungsbaum zu tief (höchstens {MAX_DEPTH} Ebenen)"));
        }
    }
    db::ex("UPDATE departments SET parent_id=? WHERE id=?", &[&parent, &id]);
    invalidate();
    crate::ext::org::budget::invalidate();
    Ok(())
}

/// Abteilung löschen: Nutzer verlieren die Zuordnung, Unterabteilungen rücken eine Ebene hoch,
/// Usage-Zeilen behalten die alte ID (Historie; Anzeige „gelöschte Abteilung“).
pub fn delete(id: i64) {
    let parent = get(id).and_then(|r| r.opt_i64("parent_id"));
    db::ex("UPDATE departments SET parent_id=? WHERE parent_id=?", &[&parent, &id]);
    db::ex("UPDATE users SET department_id=NULL, dept_src=NULL WHERE department_id=?", &[&id]);
    db::ex("DELETE FROM departments WHERE id=?", &[&id]);
    invalidate();
    crate::ext::org::budget::invalidate();
}

/// Abteilung eines Nutzers setzen (`src` = manual | idp:<id>). Hatte der Nutzer vorher keine Abteilung, werden seine
/// ungestempelten Usage-Zeilen nachgetragen (er gehörte vorher nirgendwohin).
pub fn set_user_dept(uid: i64, dept: Option<i64>, src: &str) {
    let before = db::q1("SELECT department_id FROM users WHERE id=?", &[&uid]).and_then(|r| r.opt_i64("department_id"));
    let src_v: Option<&str> = if dept.is_some() || src == "manual" { Some(src) } else { None };
    db::ex("UPDATE users SET department_id=?, dept_src=? WHERE id=?", &[&dept, &src_v, &uid]);
    // Erstzuordnung: nur den laufenden Monat nachstempeln (Budget stimmt ab sofort). Ältere Monate bleiben ohne
    // Abteilung – Abteilungs-Admins sollen keine Verläufe aus der Zeit vor der Mitgliedschaft sehen.
    if before.is_none()
        && let Some(d) = dept
    {
        let m = crate::core::month_of(None);
        db::ex("UPDATE usage SET department_id=? WHERE user_id=? AND department_id IS NULL AND month=?", &[&d, &uid, &m]);
    }
    if before != dept {
        db::audit("dept_member", serde_json::json!({"user": uid, "from": before, "to": dept, "src": src}), None);
    }
    USER_DEPT.lock().unwrap_or_else(|e| e.into_inner()).remove(&uid);
    crate::ext::org::budget::invalidate();
}

/// Abteilung eines Nutzers (60-s-Cache) – für die Stempelung in `core::record_usage`.
pub fn user_dept_cached(uid: i64) -> Option<i64> {
    let now = db::now();
    if let Some((ts, d)) = USER_DEPT.lock().unwrap_or_else(|e| e.into_inner()).get(&uid).copied()
        && now - ts < USER_DEPT_TTL
    {
        return d;
    }
    let d = db::q1("SELECT department_id FROM users WHERE id=?", &[&uid]).and_then(|r| r.opt_i64("department_id"));
    let mut c = USER_DEPT.lock().unwrap_or_else(|e| e.into_inner());
    if c.len() > 50_000 {
        c.clear();
    }
    c.insert(uid, (now, d));
    d
}

pub fn invalidate() {
    USER_DEPT.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Entwicklung & Forschung"), "entwicklung-forschung");
        assert_eq!(slugify("Größe/Übersee"), "groesse-uebersee");
        assert_eq!(slugify("***"), "abteilung");
        assert_eq!(slugify(&"x".repeat(100)).len(), 60);
    }

    #[test]
    fn names() {
        assert_eq!(clean_name("  IT <b> \n"), Some("IT b".into()));
        assert_eq!(clean_name(" \t"), None);
    }
}
