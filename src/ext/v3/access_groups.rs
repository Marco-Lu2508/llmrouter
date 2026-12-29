//! Access Groups — wiederverwendbare Gruppen aus Modellen + MCP-Servern + A2A-Agents.
//!
//! Eine Gruppe erlaubt genau das, was in ihr steht: Eine leere Liste erlaubt nichts, `*` erlaubt alles.

use serde_json::Value;

use crate::db::{self, RowExt};

#[derive(Debug, Clone, Default)]
pub struct AccessGroup {
    pub name: String,
    pub models: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub agents: Vec<String>,
}

fn parse_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .map(|a| a.into_iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Lädt eine Access Group aus `access_groups`.
pub fn get(name: &str) -> Option<AccessGroup> {
    let r = db::q1("SELECT name, models_json, mcp_json, agents_json FROM access_groups WHERE name=?", &[&name])?;
    Some(AccessGroup {
        name: r.str("name").to_string(),
        models: parse_list(r.str("models_json")),
        mcp_servers: parse_list(r.str("mcp_json")),
        agents: parse_list(r.str("agents_json")),
    })
}

/// Zuweisung eines Keys/Nutzers zu einer Access Group.
enum Assigned {
    /// Keine Gruppe zugewiesen → keine Einschränkung.
    None,
    Group(AccessGroup),
    /// Zugewiesene Gruppe existiert nicht (mehr) → alles sperren, statt die Einschränkung still zu verlieren.
    Missing,
}

fn setting_key(target: Target) -> String {
    match target {
        Target::Key(id) => format!("access_group_key_{id}"),
        Target::User(id) => format!("access_group_user_{id}"),
    }
}

/// Ziel einer Zuweisung (Key-Zuweisung geht vor Nutzer-Zuweisung).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Key(i64),
    User(i64),
}

impl Target {
    /// `key:7` / `user:3`
    pub fn parse(s: &str) -> Option<Target> {
        let (kind, id) = s.trim().split_once(':')?;
        let id = id.trim().parse::<i64>().ok().filter(|i| *i > 0)?;
        match kind.trim() {
            "key" => Some(Target::Key(id)),
            "user" => Some(Target::User(id)),
            _ => None,
        }
    }

    pub fn exists(self) -> bool {
        match self {
            Target::Key(id) => db::q1("SELECT 1 FROM api_keys WHERE id=?", &[&id]).is_some(),
            Target::User(id) => db::q1("SELECT 1 FROM users WHERE id=?", &[&id]).is_some(),
        }
    }
}

/// Weist eine (existierende) Gruppe zu.
pub fn assign(target: Target, group: &str) {
    db::set_setting(&setting_key(target), group);
}

/// Hebt eine Zuweisung auf; `false`, wenn keine bestand.
pub fn unassign(target: Target) -> bool {
    db::ex_count("DELETE FROM settings WHERE k=?", &[&setting_key(target)]) > 0
}

/// Alle Zuweisungen als `(target, gruppe)`, z. B. `("key:7", "devs")`.
pub fn assignments() -> Vec<(String, String)> {
    db::q("SELECT k, v FROM settings WHERE (k GLOB 'access_group_key_*' OR k GLOB 'access_group_user_*') AND v != '' ORDER BY k", &[])
        .into_iter()
        .filter_map(|r| {
            let (kind, id) = r.str("k").strip_prefix("access_group_")?.split_once('_')?;
            Some((format!("{kind}:{id}"), r.str("v").trim().to_string()))
        })
        .collect()
}

fn group_for(key_id: i64, user_id: i64) -> Assigned {
    for t in [Target::Key(key_id), Target::User(user_id)] {
        let name = db::get_setting(&setting_key(t));
        if !name.trim().is_empty() {
            return get(name.trim()).map_or(Assigned::Missing, Assigned::Group);
        }
    }
    Assigned::None
}

fn matches_any(list: &[String], item: &str) -> bool {
    list.iter().any(|p| p == "*" || crate::autorouter::glob_match(p, item))
}

fn allows(key_id: i64, user_id: i64, item: &str, list: impl Fn(&AccessGroup) -> &[String]) -> bool {
    match group_for(key_id, user_id) {
        Assigned::None => true,
        Assigned::Group(g) => matches_any(list(&g), item),
        Assigned::Missing => false,
    }
}

/// Prüft, ob ein Key/User das Modell laut zugewiesener Access Group nutzen darf.
pub fn allows_model(key_id: i64, user_id: i64, model: &str) -> bool {
    allows(key_id, user_id, model, |g| &g.models)
}

/// Wie `allows_model`, aber mit Key-Zeile und Admin-Ausnahme (nur reguläre Admin-Keys, nie Ephemeral Keys).
/// Läuft in `key_state()` und gilt damit für jeden Endpunkt, der ein Modell auflöst.
pub fn key_allows_model(key: &db::Row, model: &str) -> bool {
    let (kid, uid) = (key.i64("id"), key.i64("user_id"));
    allows_model(kid, uid, model)
        || (!super::ephemeral::is_ephemeral_key_row(key)
            && db::q1("SELECT role FROM users WHERE id=?", &[&uid]).is_some_and(|u| u.str("role") == "admin"))
}

/// Prüft, ob ein Key/User den MCP-Server laut zugewiesener Access Group nutzen darf.
pub fn allows_mcp(key_id: i64, user_id: i64, server_name: &str) -> bool {
    allows(key_id, user_id, server_name, |g| &g.mcp_servers)
}

/// Prüft, ob ein Key/User den A2A-Agent laut zugewiesener Access Group nutzen darf.
pub fn allows_agent(key_id: i64, user_id: i64, slug: &str) -> bool {
    allows(key_id, user_id, slug, |g| &g.agents)
}

/// Bis v2.9.38 hieß eine leere Liste „alles erlaubt“. Bestehende Gruppen bekommen dafür einmalig ein sichtbares `*`,
/// damit nach dem Update niemand ausgesperrt ist und die Freigabe in der Oberfläche auffällt.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    const DONE: &str = "access_groups_explicit";
    if db::q1_on(c, "SELECT 1 FROM settings WHERE k=?", &[&DONE])?.is_some() {
        return Ok(());
    }
    for col in ["models_json", "mcp_json", "agents_json"] {
        c.execute(&format!("UPDATE access_groups SET {col}='[\"*\"]' WHERE TRIM(COALESCE({col},'')) IN ('', '[]')"), [])?;
    }
    c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES(?, '1')", [DONE])?;
    Ok(())
}

/// Speichert/aktualisiert eine Access Group.
pub fn upsert(name: &str, models: &[String], mcp: &[String], agents: &[String]) {
    let mj = serde_json::to_string(models).unwrap_or_else(|_| "[]".into());
    let mc = serde_json::to_string(mcp).unwrap_or_else(|_| "[]".into());
    let ag = serde_json::to_string(agents).unwrap_or_else(|_| "[]".into());
    db::ex(
        "INSERT INTO access_groups(name, models_json, mcp_json, agents_json, updated_at) VALUES(?,?,?,?,?) \
         ON CONFLICT(name) DO UPDATE SET models_json=excluded.models_json, mcp_json=excluded.mcp_json, agents_json=excluded.agents_json, updated_at=excluded.updated_at",
        &[&name, &mj, &mc, &ag, &db::now()],
    );
}
