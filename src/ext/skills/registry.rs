//! Skill-Registry: Datensätze mit Fassungen (Rollback), Referenzen, Modellrollen,
//! erlaubte Werkzeuge und Eingabe-Variablen. Sichtbarkeit privat / Team / alle.
//! Zusätzlich `resolve` für die Chat-/Responses-Pipeline und den eingebauten
//! MCP-Server (Prompts/Ressourcen) — Rechte werden dort als Schnittmenge mit
//! Key, Sub-Key und Endpoint angewendet; ein Skill erweitert nie Rechte.

use rusqlite::{OptionalExtension, TransactionBehavior};
use serde_json::{Map, Value, json};

use crate::core::key_state;
use crate::db::{self, Row, RowExt};
use crate::ext::v3::prompts::render;

/// Erlaubte Modellrollen.
pub const ROLES: &[&str] = &["planner", "vision_qa", "image", "video", "audio", "3d"];
/// Höchstzahl Fassungen je Skill (alte fallen weg, aktive bleibt).
pub const MAX_VERSIONS: i64 = 100;
/// Höchstzahl Referenzen je Fassung.
pub const MAX_REFS: usize = 50;
/// Größen-Deckel je Referenz und gesamt (Zeichen).
pub const MAX_REF_CHARS: usize = 64 * 1024;
pub const MAX_TOTAL_REF_CHARS: usize = 256 * 1024;
/// Deckel für Anweisungstext + gerenderten Text.
pub const MAX_INSTRUCTIONS_CHARS: usize = 512 * 1024;

/// Gelesener Skill (aktive Fassung).
#[derive(Debug, Clone)]
pub struct Skill {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub visibility: String,
    pub owner_id: i64,
    pub team_id: Option<i64>,
    /// Aktive Fassung (für Rollback/Einstellung).
    pub version: i64,
    /// Hat der Nutzer Schreibrecht auf diesen Skill?
    pub can_write: bool,
}

/// Eine Fassung vollständig (genau das, was `resolve` braucht).
#[derive(Debug, Clone)]
pub struct SkillVersion {
    pub version: i64,
    pub instructions: String,
    pub model_roles: Map<String, Value>,
    pub tools: Vec<String>,
    pub variables: Vec<Value>,
    pub references: Vec<(String, String)>,
}

/// Aufgelöster Skill für einen Aufruf: Anweisungstext, Modellrollen (schon auf
/// Key/Sub-Key/Endpoint geschnitten) und Werkzeugliste (ebenfalls geschnitten).
#[derive(Debug, Clone)]
pub struct ResolvedSkill {
    pub slug: String,
    pub name: String,
    pub version: i64,
    /// Gerenderter Anweisungstext inkl. Referenzen (nach Variablen-Ersatz).
    pub instructions: String,
    /// Rolle → Modell-Slug (nur Rollen, die der Key wirklich darf).
    pub model_roles: Map<String, Value>,
    /// Erlaubte Werkzeuge (Skill ∩ gewünschte ∩ Endpoint/Key).
    pub tools: Vec<String>,
    /// Referenzen (Name, Text) der aktiven Fassung.
    pub references: Vec<(String, String)>,
    /// Variablen, die der Aufruf liefern muss (aus der Fassung).
    pub variables: Vec<Value>,
}

/// Fehler der Registry (HTTP-Status, deutsche Meldung).
pub type SkillError = (u16, String);

fn err(st: u16, msg: &str) -> SkillError {
    (st, msg.to_string())
}

/// Team-Zugehörigkeit des Nutzers (für `visibility=team`).
pub fn user_team_ids(uid: i64) -> Vec<i64> {
    db::q("SELECT team_id FROM team_members WHERE user_id=?", &[&uid]).iter().map(|r| r.i64("team_id")).collect()
}

fn is_admin(user: &Row) -> bool {
    user.str("role") == "admin"
}

/// Sichtbarkeit prüfen: privat (nur Besitzer), Team (Mitglieder), alle (jeder
/// angemeldete Nutzer). Admins sehen alles (wie bei `prompts.rs`).
pub fn can_read(user: &Row, sk: &Row) -> bool {
    let uid = user.i64("id");
    if is_admin(user) || sk.i64("owner_id") == uid {
        return true;
    }
    match sk.str("visibility") {
        "all" => true,
        "team" => {
            let tid = sk.opt_i64("team_id").unwrap_or(0);
            tid > 0 && user_team_ids(uid).contains(&tid)
        }
        _ => false,
    }
}

fn can_write(user: &Row, sk: &Row) -> bool {
    is_admin(user) || sk.i64("owner_id") == user.i64("id")
}

fn parse_map(s: &str) -> Map<String, Value> {
    serde_json::from_str::<Value>(s).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

fn parse_arr(s: &str) -> Vec<Value> {
    serde_json::from_str::<Value>(s).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default()
}

fn refs_of(version: &SkillVersion) -> Vec<(String, String)> {
    version.references.clone()
}

/// Skill-Zeile lesen (slug oder numerische ID, nur wenn sichtbar — sonst 404,
/// nie „existiert, aber fremd“ verraten).
pub fn skill_row_for(user: &Row, slug_or_id: &str) -> Option<Row> {
    let s = slug_or_id.trim();
    if s.is_empty() {
        return None;
    }
    let row = db::q1(
        "SELECT * FROM skills WHERE slug=?1 OR CAST(id AS TEXT)=?1 ORDER BY owner_id<>?2, slug<>?1, id LIMIT 1",
        &[&s, &user.i64("id")],
    )?;
    can_read(user, &row).then_some(row)
}

fn version_row(skill_id: i64, version: Option<i64>) -> Option<Row> {
    match version {
        Some(v) => db::q1("SELECT * FROM skill_versions WHERE skill_id=? AND version=?", &[&skill_id, &v]),
        None => db::q1(
            "SELECT * FROM skill_versions WHERE skill_id=? AND is_active=1 ORDER BY version DESC LIMIT 1",
            &[&skill_id],
        )
        .or_else(|| db::q1("SELECT * FROM skill_versions WHERE skill_id=? ORDER BY version DESC LIMIT 1", &[&skill_id])),
    }
}

fn to_version(r: &Row) -> SkillVersion {
    let refs: Vec<Value> = parse_arr(r.str("refs"));
    let references: Vec<(String, String)> = refs
        .iter()
        .filter_map(|v| {
            let n = v.get("name").and_then(Value::as_str)?.trim().to_string();
            let t = v.get("text").and_then(Value::as_str).unwrap_or("").to_string();
            (!n.is_empty()).then_some((n, t))
        })
        .collect();
    SkillVersion {
        version: r.i64("version"),
        instructions: r.str("instructions").to_string(),
        model_roles: parse_map(r.str("model_roles")),
        tools: parse_arr(r.str("tools")).iter().filter_map(Value::as_str).map(str::to_string).collect(),
        variables: parse_arr(r.str("variables")),
        references,
    }
}

/// Öffentliche Skill-Karte (Listen-/Detailantwort, ohne Referenzen-Volltext).
pub fn skill_public(user: &Row, r: &Row) -> Value {
    let act = version_row(r.i64("id"), None);
    let latest: i64 = db::q1("SELECT COALESCE(MAX(version),0) v FROM skill_versions WHERE skill_id=?", &[&r.i64("id")]).map(|x| x.i64("v")).unwrap_or(0);
    json!({
        "id": r.i64("id"),
        "slug": r.str("slug"),
        "name": r.str("name"),
        "description": r.str("description"),
        "visibility": r.str("visibility"),
        "owner_id": r.i64("owner_id"),
        "team_id": r.opt_i64("team_id"),
        "version": act.as_ref().map(|a| a.i64("version")),
        "latest_version": latest,
        "can_write": can_write(user, r),
        "model_roles": act.as_ref().map(|a| parse_map(a.str("model_roles"))).unwrap_or_default(),
        "tools": act.as_ref().map(|a| parse_arr(a.str("tools"))).unwrap_or_default(),
    })
}

/// Liste: eigene + Team + alle (für Admins alles). Optional `?team=1` nur Team.
pub fn list_for(user: &Row) -> Vec<Value> {
    let mut rows: Vec<Row> = db::q("SELECT * FROM skills ORDER BY slug", &[]);
    rows.retain(|r| can_read(user, r));
    rows.iter().map(|r| skill_public(user, r)).collect()
}

/// Vollständige Fassung lesen (Anweisungen + Referenzen), wenn sichtbar.
pub fn get_version(user: &Row, slug_or_id: &str, version: Option<i64>) -> Result<(Skill, SkillVersion), SkillError> {
    let sk = skill_row_for(user, slug_or_id).ok_or_else(|| err(404, "Skill nicht gefunden"))?;
    let vr = version_row(sk.i64("id"), version).ok_or_else(|| err(404, "Skill-Version nicht gefunden"))?;
    let v = to_version(&vr);
    Ok((
        Skill {
            id: sk.i64("id"),
            slug: sk.str("slug").to_string(),
            name: sk.str("name").to_string(),
            description: sk.str("description").to_string(),
            visibility: sk.str("visibility").to_string(),
            owner_id: sk.i64("owner_id"),
            team_id: sk.opt_i64("team_id"),
            version: v.version,
            can_write: can_write(user, &sk),
        },
        v,
    ))
}

/// Eingabe einer Fassung prüfen (Größen, Rollen, Referenzen).
fn validate_version(instructions: &str, model_roles: &Map<String, Value>, tools: &[String], variables: &[Value], references: &[(String, String)]) -> Result<(), SkillError> {
    if instructions.trim().is_empty() {
        return Err(err(400, "Anweisungen fehlen"));
    }
    if instructions.chars().count() > MAX_INSTRUCTIONS_CHARS {
        return Err(err(400, "Anweisungen zu lang"));
    }
    for (role, model) in model_roles {
        if !ROLES.contains(&role.as_str()) {
            return Err(err(400, &format!("Unbekannte Modellrolle '{role}' (erlaubt: {})", ROLES.join(", "))));
        }
        if let Some(m) = model.as_str() {
            if m.trim().is_empty() || m.chars().count() > 200 {
                return Err(err(400, &format!("Modell für Rolle '{role}' ungültig")));
            }
        } else if !model.is_null() {
            return Err(err(400, &format!("Modell für Rolle '{role}' muss ein Text sein")));
        }
    }
    if tools.len() > 200 || tools.iter().any(|t| t.trim().is_empty() || t.chars().count() > 128) {
        return Err(err(400, "Werkzeugliste ungültig (max. 200, je max. 128 Zeichen)"));
    }
    if variables.len() > 100 {
        return Err(err(400, "Zu viele Eingabe-Variablen (max. 100)"));
    }
    if references.len() > MAX_REFS {
        return Err(err(400, &format!("Zu viele Referenzen (höchstens {MAX_REFS})")));
    }
    let mut total = 0usize;
    for (n, t) in references {
        if n.trim().is_empty() || n.chars().count() > 200 {
            return Err(err(400, "Referenz-Name ungültig"));
        }
        if t.chars().count() > MAX_REF_CHARS {
            return Err(err(400, &format!("Referenz '{n}' zu groß (höchstens {MAX_REF_CHARS} Zeichen)")));
        }
        total += t.chars().count();
        if total > MAX_TOTAL_REF_CHARS {
            return Err(err(400, "Referenzen zusammen zu groß"));
        }
    }
    Ok(())
}

/// Fassungs-Eingabe aus JSON lesen.
pub struct VersionInput {
    pub instructions: String,
    pub model_roles: Map<String, Value>,
    pub tools: Vec<String>,
    pub variables: Vec<Value>,
    pub references: Vec<(String, String)>,
}

impl VersionInput {
    pub fn from_value(v: &Value) -> VersionInput {
        let references: Vec<(String, String)> = v
            .get("references")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|it| {
                        let n = it.get("name").and_then(Value::as_str)?.trim().to_string();
                        let t = it.get("text").and_then(Value::as_str).unwrap_or("").to_string();
                        (!n.is_empty()).then_some((n, t))
                    })
                    .collect()
            })
            .unwrap_or_default();
        VersionInput {
            instructions: v.get("instructions").and_then(Value::as_str).unwrap_or("").to_string(),
            model_roles: v.get("model_roles").and_then(Value::as_object).cloned().unwrap_or_default(),
            tools: v
                .get("tools")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default(),
            variables: v.get("variables").and_then(Value::as_array).cloned().unwrap_or_default(),
            references,
        }
    }
}

/// Skill anlegen oder neue Fassung speichern (atomar). `visibility=all` nur Admin.
/// Gibt (Skill-Karte, neue Versionsnummer) zurück.
#[allow(clippy::too_many_arguments)]
pub fn upsert(user: &Row, slug_in: &str, name: Option<String>, description: Option<String>, visibility: Option<&str>, team_id: Option<i64>, input: &VersionInput, promote: bool) -> Result<(Value, i64), SkillError> {
    let slug = slug_in.trim();
    if slug.is_empty() || slug.len() > 80 || !slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return Err(err(400, "Ungültiger Slug"));
    }
    validate_version(&input.instructions, &input.model_roles, &input.tools, &input.variables, &input.references)?;
    let vis = visibility.unwrap_or("private");
    if !matches!(vis, "private" | "team" | "all") {
        return Err(err(400, "Sichtbarkeit muss private, team oder all sein"));
    }
    if vis == "all" && !is_admin(user) {
        return Err(err(403, "Nur Admins dürfen einen Skill für alle freigeben"));
    }
    let uid = user.i64("id");
    let now = db::now();
    let refs_json = crate::pyjson::dumps(&json!(input.references.iter().map(|(n, t)| json!({"name": n, "text": t})).collect::<Vec<_>>()));
    let roles_json = crate::pyjson::dumps(&Value::Object(input.model_roles.clone()));
    let tools_json = crate::pyjson::dumps(&json!(input.tools));
    let vars_json = crate::pyjson::dumps(&Value::Array(input.variables.clone()));

    let res: Result<(i64, i64), SkillError> = (|| {
        let mut conn = db::conn().map_err(|_| err(500, "DB-Fehler"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| err(500, "DB-Fehler"))?;
        let existing: Option<(i64, i64, Option<i64>, String)> = tx
            .query_row("SELECT id, owner_id, team_id, visibility FROM skills WHERE slug=?1 ORDER BY owner_id<>?2, id LIMIT 1", rusqlite::params![slug, uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()
            .map_err(|_| err(500, "DB-Fehler"))?;
        let writable = match &existing {
            None => true,
            Some((_, owner, _, _)) => *owner == uid || is_admin(user),
        };
        if !writable {
            return Err(err(404, "Skill nicht gefunden"));
        }
        let team = if vis == "team" { team_id.filter(|x| *x > 0).or(existing.as_ref().and_then(|e| e.2)) } else { None };
        if vis == "team" && team.is_none() {
            return Err(err(400, "Team-Skill braucht eine Team-ID (team_id)"));
        }
        if vis == "team" && !is_admin(user) {
            let tid = team.unwrap_or(0);
            if tid > 0 && !user_team_ids(uid).contains(&tid) {
                return Err(err(403, "Du bist kein Mitglied dieses Teams"));
            }
        }
        let pid = match &existing {
            Some((id, _, _, _)) => {
                tx.execute(
                    "UPDATE skills SET name=COALESCE(?2,name), description=COALESCE(?3,description), visibility=?4, team_id=?5, updated_at=?6 WHERE id=?1",
                    rusqlite::params![id, name, description, vis, team, now],
                )
                .map_err(|_| err(500, "DB-Fehler"))?;
                *id
            }
            None => {
                let cnt: i64 = tx.query_row("SELECT COUNT(*) FROM skills WHERE owner_id=?", [uid], |r| r.get::<_, i64>(0)).unwrap_or(0);
                if cnt >= 200 && !is_admin(user) {
                    return Err(err(429, "Maximal 200 Skills pro Nutzer"));
                }
                tx.execute(
                    "INSERT INTO skills(slug,name,description,visibility,owner_id,team_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    rusqlite::params![slug, name.as_deref().unwrap_or(slug), description.as_deref().unwrap_or(""), vis, uid, team, now, now],
                )
                .map_err(|_| err(500, "DB-Fehler"))?;
                tx.last_insert_rowid()
            }
        };
        let next_ver: i64 = tx.query_row("SELECT COALESCE(MAX(version),0)+1 FROM skill_versions WHERE skill_id=?", [pid], |r| r.get::<_, i64>(0)).unwrap_or(1);
        if promote {
            tx.execute("UPDATE skill_versions SET is_active=0 WHERE skill_id=?", [pid]).map_err(|_| err(500, "DB-Fehler"))?;
        }
        tx.execute(
            "INSERT INTO skill_versions(skill_id,version,instructions,model_roles,tools,variables,refs,is_active,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![pid, next_ver, input.instructions, roles_json, tools_json, vars_json, refs_json, i64::from(promote), uid, now],
        )
        .map_err(|_| err(500, "DB-Fehler"))?;
        prune_versions(&tx, pid, next_ver)?;
        tx.commit().map_err(|_| err(500, "DB-Fehler"))?;
        Ok((pid, next_ver))
    })();
    let (pid, ver) = res?;
    let row = db::q1("SELECT * FROM skills WHERE id=?", &[&pid]).ok_or_else(|| err(500, "DB-Fehler"))?;
    Ok((skill_public(user, &row), ver))
}

fn prune_versions(tx: &rusqlite::Transaction, pid: i64, keep_new: i64) -> Result<(), SkillError> {
    let count: i64 = tx.query_row("SELECT COUNT(*) FROM skill_versions WHERE skill_id=?", [pid], |r| r.get::<_, i64>(0)).unwrap_or(0);
    let excess = count - MAX_VERSIONS;
    if excess <= 0 {
        return Ok(());
    }
    let mut stmt = tx
        .prepare("SELECT version FROM skill_versions WHERE skill_id=? AND is_active=0 AND version<>? ORDER BY version ASC LIMIT ?")
        .map_err(|_| err(500, "DB-Fehler"))?;
    let mut drop_v: Vec<i64> = Vec::new();
    {
        let mut rows = stmt.query(rusqlite::params![pid, keep_new, excess]).map_err(|_| err(500, "DB-Fehler"))?;
        while let Some(r) = rows.next().map_err(|_| err(500, "DB-Fehler"))? {
            drop_v.push(r.get::<_, i64>(0).map_err(|_| err(500, "DB-Fehler"))?);
        }
    }
    drop(stmt);
    for v in drop_v {
        tx.execute("DELETE FROM skill_versions WHERE skill_id=? AND version=? AND is_active=0", rusqlite::params![pid, v]).map_err(|_| err(500, "DB-Fehler"))?;
    }
    Ok(())
}

/// Fassungen auflisten (Versionen + aktiv-Markierung).
pub fn list_versions(user: &Row, slug_or_id: &str) -> Result<Vec<Value>, SkillError> {
    let sk = skill_row_for(user, slug_or_id).ok_or_else(|| err(404, "Skill nicht gefunden"))?;
    Ok(db::q("SELECT version, is_active, created_by, created_at FROM skill_versions WHERE skill_id=? ORDER BY version DESC", &[&sk.i64("id")])
        .iter()
        .map(|r| json!({"version": r.i64("version"), "is_active": r.i64("is_active") == 1, "created_by": r.i64("created_by"), "created_at": r.f64("created_at")}))
        .collect())
}

/// Rollback: ältere Fassung wieder aktiv setzen (nur Besitzer/Admin).
pub fn rollback(user: &Row, slug_or_id: &str, target: i64) -> Result<i64, SkillError> {
    let sk = skill_row_for(user, slug_or_id).ok_or_else(|| err(404, "Skill nicht gefunden"))?;
    if !can_write(user, &sk) {
        return Err(err(403, "Nur der Besitzer darf zurückrollen"));
    }
    if db::q1("SELECT 1 FROM skill_versions WHERE skill_id=? AND version=?", &[&sk.i64("id"), &target]).is_none() {
        return Err(err(404, "Version nicht gefunden"));
    }
    let mut conn = db::conn().map_err(|_| err(500, "DB-Fehler"))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| err(500, "DB-Fehler"))?;
    tx.execute("UPDATE skill_versions SET is_active=0 WHERE skill_id=?", [sk.i64("id")]).map_err(|_| err(500, "DB-Fehler"))?;
    tx.execute("UPDATE skill_versions SET is_active=1 WHERE skill_id=? AND version=?", rusqlite::params![sk.i64("id"), target]).map_err(|_| err(500, "DB-Fehler"))?;
    tx.commit().map_err(|_| err(500, "DB-Fehler"))?;
    Ok(target)
}

/// Skill löschen (nur Besitzer/Admin; Fassungen per CASCADE mit weg).
pub fn delete_skill(user: &Row, slug_or_id: &str) -> Result<(), SkillError> {
    let sk = skill_row_for(user, slug_or_id).ok_or_else(|| err(404, "Skill nicht gefunden"))?;
    if !can_write(user, &sk) {
        return Err(err(403, "Nur der Besitzer darf löschen"));
    }
    db::ex("DELETE FROM skills WHERE id=?", &[&sk.i64("id")]);
    Ok(())
}

/// Modell-Schnittmenge: Modell der Rolle muss vom Key erlaubt sein
/// (`allowed_models` inkl. Wildcards über `key_state`-Logik), als Sub-Key nur
/// innerhalb der Eltern-Erlaubnis, und — wenn ein Endpoint gesetzt ist — vom
/// Endpoint erlaubt. Kein Modell → Rolle fällt weg (Skill erweitert nie Rechte).
pub fn intersect_role_model(key: &Row, role_model: &str, endpoint_allows: Option<&(dyn Fn(&str) -> bool + Send + Sync)>) -> Option<String> {
    let m = role_model.trim();
    if m.is_empty() {
        return None;
    }
    let (ok, _, _) = key_state(key, Some(m), false);
    if !ok {
        return None;
    }
    if let Some(f) = endpoint_allows
        && !f(m)
    {
        return None;
    }
    Some(m.to_string())
}

/// Werkzeug-Schnittmenge: Skill-Tools ∩ gewünschte Tools (leer = alle Skill-Tools).
pub fn intersect_tools(skill_tools: &[String], wanted: &[String]) -> Vec<String> {
    if wanted.is_empty() {
        return skill_tools.to_vec();
    }
    skill_tools.iter().filter(|t| wanted.iter().any(|w| w == *t)).cloned().collect()
}

/// Skill für einen Aufruf auflösen: Anweisungen rendern (Variablen), Referenzen
/// anhängen, Modellrollen und Werkzeuge auf Key/Sub-Key/Endpoint schneiden.
/// Der aufrufende Pfad (Chat/MCP) muss den gerenderten Text danach durch die
/// Eingabeprüfung (Guardrails) schicken — hier passiert das bewusst nicht,
/// damit `resolve` rein lesend bleibt und testbar ist.
pub fn resolve(ctx: &ResolveCtx, slug: &str, vars: &Map<String, Value>) -> Result<ResolvedSkill, String> {
    let sk = skill_row_for(&ctx.user, slug).ok_or_else(|| "Skill nicht gefunden".to_string())?;
    let vr = version_row(sk.i64("id"), ctx.version).ok_or_else(|| "Skill-Version nicht gefunden".to_string())?;
    let v = to_version(&vr);
    // Variablen: Pflicht-Variablen aus der Fassung müssen geliefert sein.
    for var in &v.variables {
        if let Some(name) = var.get("name").and_then(Value::as_str)
            && var.get("required").and_then(Value::as_bool) == Some(true)
            && !vars.contains_key(name)
        {
            return Err(format!("Skill-Variable '{name}' fehlt"));
        }
    }
    let rendered = render(&v.instructions, vars)?;
    let mut text = rendered;
    for (n, t) in &v.references {
        text.push_str(&format!("\n\n--- Referenz: {n} ---\n{t}"));
    }
    if text.chars().count() > MAX_INSTRUCTIONS_CHARS {
        return Err("Skill-Text überschreitet Größenlimit".into());
    }
    let mut roles = Map::new();
    for (role, model) in &v.model_roles {
        if let Some(m) = model.as_str()
            && let Some(kept) = intersect_role_model(&ctx.key, m, ctx.endpoint_allows.as_deref())
        {
            roles.insert(role.clone(), json!(kept));
        }
    }
    Ok(ResolvedSkill {
        slug: sk.str("slug").to_string(),
        name: sk.str("name").to_string(),
        version: v.version,
        instructions: text,
        model_roles: roles,
        tools: intersect_tools(&v.tools, &ctx.wanted_tools),
        references: refs_of(&v),
        variables: v.variables,
    })
}

pub type EndpointAllows = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Kontext für [`resolve`] (Key/Nutzer/Wünsche des Aufrufs).
#[derive(Clone)]
pub struct ResolveCtx {
    pub key: Row,
    pub user: Row,
    /// Gewünschte Werkzeuge (leer = alle des Skills).
    pub wanted_tools: Vec<String>,
    /// Optionale Endpoint-Erlaubnis (Modell-Slug → erlaubt?).
    pub endpoint_allows: Option<EndpointAllows>,
    /// Bestimmte Fassung (None = aktive).
    pub version: Option<i64>,
}

impl ResolveCtx {
    pub fn new(key: Row, user: Row) -> ResolveCtx {
        ResolveCtx { key, user, wanted_tools: Vec::new(), endpoint_allows: None, version: None }
    }
}
