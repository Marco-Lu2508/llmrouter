//! Serverseitiges versioniertes Prompt-Management (`prompts` + `prompt_versions`).
//!
//! Unterstützt `{{var}}`-Substitution (nur echte Schlüssel, mit Größenlimit gegen DoS),
//! Versionierung (`v1`, `v2`, ...), Rollback auf frühere Version (`is_prod = 1`) und
//! Auflösung in Chat-/Responses-Anfragen (`prompt: {id, version, variables}`).

use axum::Json;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use regex::Regex;
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

static VAR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}").expect("var regex"));
const MAX_RENDERED_CHARS: usize = 64 * 1024;
/// Höchstens so viele Versionen je Prompt: ältere (außer der aktiven `is_prod`) fallen weg (Storage-DoS-Deckel).
pub const MAX_VERSIONS: i64 = 100;

/// Substituiert `{{var}}` in einem Prompt-Template mit **sofortigem Größenabbruch** (kein OOM-Bomb!).
pub fn render(template: &str, vars: &Map<String, Value>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len().min(MAX_RENDERED_CHARS));
    let mut last = 0usize;
    for caps in VAR_RE.captures_iter(template) {
        let m = caps.get(0).expect("match");
        let lit = &template[last..m.start()];
        if out.len() + lit.len() > MAX_RENDERED_CHARS {
            return Err("Gerenderter Prompt überschreitet Größenlimit (64 KB)".into());
        }
        out.push_str(lit);
        let name = &caps[1];
        let val = match vars.get(name) {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => return Err(format!("Prompt-Variable '{name}' fehlt")),
        };
        if out.len() + val.len() > MAX_RENDERED_CHARS {
            return Err("Gerenderter Prompt überschreitet Größenlimit (64 KB)".into());
        }
        out.push_str(&val);
        last = m.end();
    }
    let tail = &template[last..];
    if out.len() + tail.len() > MAX_RENDERED_CHARS {
        return Err("Gerenderter Prompt überschreitet Größenlimit (64 KB)".into());
    }
    out.push_str(tail);
    Ok(out)
}

/// Slugs sind je Nutzer eindeutig. Bis v2.9.40 galten sie global: Ein Nutzer konnte fremde Namen blockieren und an der
/// Fehlermeldung erkennen. SQLite kann den Constraint nicht ändern, also zieht die Tabelle einmalig um.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    const OLD: &str = "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='prompts' AND sql LIKE '%slug TEXT UNIQUE%')";
    let old = || c.query_row(OLD, [], |r| r.get::<_, bool>(0));
    if !old()? {
        return Ok(());
    }
    // Ohne das würde DROP TABLE über den Fremdschlüssel alle Versionen mitlöschen (wirkt nur außerhalb einer Transaktion).
    c.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")?;
    let moved = old().and_then(|still_old| {
        if !still_old {
            return Ok(()); // ein anderer Prozess war schneller
        }
        c.execute_batch(
            "CREATE TABLE prompts_v2(id INTEGER PRIMARY KEY, slug TEXT NOT NULL, name TEXT NOT NULL, user_id INTEGER NOT NULL, \
               is_public INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, UNIQUE(user_id, slug)); \
             INSERT INTO prompts_v2(id, slug, name, user_id, is_public, created_at) SELECT id, slug, name, user_id, is_public, created_at FROM prompts; \
             DROP TABLE prompts; \
             ALTER TABLE prompts_v2 RENAME TO prompts;",
        )
    });
    let end = c.execute_batch(if moved.is_ok() { "COMMIT" } else { "ROLLBACK" });
    c.execute_batch("PRAGMA foreign_keys=ON")?;
    moved.and(end)
}

/// Löst `prompt: {slug/id, version?, variables?}` für `user_id` auf. Eigene Prompts gehen vor öffentlichen, Slug vor ID.
pub fn resolve_for_user(user_id: i64, spec: &Value) -> Result<String, String> {
    let id_or_slug = spec.get("id").and_then(Value::as_str).or_else(|| spec.get("slug").and_then(Value::as_str)).ok_or("prompt.id fehlt")?;
    let p = db::q1(
        "SELECT id FROM prompts WHERE (slug=?1 OR CAST(id AS TEXT)=?1) AND (user_id=?2 OR is_public=1) \
         ORDER BY user_id<>?2, slug<>?1, id LIMIT 1",
        &[&id_or_slug, &user_id],
    )
    .ok_or("Prompt nicht gefunden")?;
    let pid = p.i64("id");
    let ver = spec.get("version").and_then(Value::as_i64);
    let pv = match ver {
        Some(v) => db::q1("SELECT template FROM prompt_versions WHERE prompt_id=? AND version=?", &[&pid, &v]),
        None => db::q1("SELECT template FROM prompt_versions WHERE prompt_id=? AND is_prod=1 ORDER BY version DESC LIMIT 1", &[&pid]),
    }
    .ok_or("Prompt-Version nicht gefunden")?;
    let empty = Map::new();
    let vars = spec.get("variables").and_then(Value::as_object).unwrap_or(&empty);
    render(pv.str("template"), vars)
}

/// GET /api/v1/prompts — listet eigene und öffentliche Prompts.
pub async fn list_handler(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let rows = db::q(
        "SELECT p.id, p.slug, p.name, p.is_public, p.created_at, \
                (SELECT MAX(version) FROM prompt_versions v WHERE v.prompt_id=p.id) AS latest_version, \
                (SELECT version FROM prompt_versions v WHERE v.prompt_id=p.id AND v.is_prod=1 ORDER BY version DESC LIMIT 1) AS prod_version \
         FROM prompts p WHERE p.user_id=? OR p.is_public=1 ORDER BY p.slug",
        &[&user.i64("id")],
    );
    let data: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.i64("id"),
                "slug": r.str("slug"),
                "name": r.str("name"),
                "is_public": r.i64("is_public") == 1,
                "latest_version": r.opt_i64("latest_version"),
                "prod_version": r.opt_i64("prod_version"),
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({"data": data}))).into_response()
}

/// POST /api/v1/prompts — legt einen Prompt oder eine neue Version an (atomar).
pub async fn upsert_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine Prompts ändern"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 128 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let slug = v.get("slug").and_then(Value::as_str).unwrap_or("").trim();
    let template = v.get("template").and_then(Value::as_str).unwrap_or("");
    if slug.is_empty() || slug.len() > 80 || !slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiger slug"}}))).into_response();
    }
    if template.is_empty() || template.len() > MAX_RENDERED_CHARS {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges template"}}))).into_response();
    }
    // Beim Ändern gilt nur, was im Request steht; `is_public` setzen nur Admins.
    let is_admin = user.str("role") == "admin";
    // Optionaler Owner (`owner_id`/`owner`-E-Mail): Admins adressieren damit eindeutig einen öffentlichen
    // Prompt eines anderen Owners, statt versehentlich den eigenen privaten gleichen Namens zu treffen.
    let owner_id: Option<i64> = if is_admin {
        v.get("owner_id").and_then(Value::as_i64).filter(|x| *x > 0).or_else(|| {
            v.get("owner")
                .and_then(Value::as_str)
                .and_then(|mail| db::q1("SELECT id FROM users WHERE LOWER(email)=LOWER(?)", &[&mail.trim()]))
                .map(|r| r.i64("id"))
        })
    } else {
        None
    };
    let name: Option<String> = v.get("name").and_then(Value::as_str).map(|n| n.chars().take(120).collect());
    let is_public: Option<bool> = v.get("is_public").and_then(Value::as_bool).filter(|_| is_admin);
    let promote = v.get("promote").and_then(Value::as_bool).unwrap_or(true);
    let uid = user.i64("id");
    let now = db::now();

    let res: Result<(i64, i64), (StatusCode, &'static str)> = (|| {
        let mut conn = db::conn().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let db_err = |_: rusqlite::Error| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler");
        // Eigener Prompt geht vor – außer ein expliziter Owner wurde angegeben: dann gilt genau dessen
        // Zeile (nur öffentliche oder eigene; fremde private bleiben unauffindbar).
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM prompts WHERE slug=?1 AND ((?4 IS NOT NULL AND user_id=?4 AND (user_id=?2 OR is_public=1)) OR (?4 IS NULL AND (user_id=?2 OR (?3 AND is_public=1)))) ORDER BY user_id<>?2, id LIMIT 1",
                rusqlite::params![slug, uid, is_admin, owner_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        // Expliziter Owner, aber kein erreichbarer Prompt dort: 404 statt versehentlich einen eigenen
        // gleichen Namens anzulegen (der an UNIQUE(user_id, slug) scheitern würde).
        if owner_id.is_some() && existing.is_none() {
            return Err((StatusCode::NOT_FOUND, "Prompt nicht gefunden"));
        }
        if is_public == Some(true) {
            let taken: bool = tx
                .query_row("SELECT EXISTS(SELECT 1 FROM prompts WHERE slug=?1 AND is_public=1 AND id IS NOT ?2)", rusqlite::params![slug, existing], |r| r.get(0))
                .map_err(db_err)?;
            if taken {
                return Err((StatusCode::CONFLICT, "Es gibt schon einen öffentlichen Prompt mit diesem Slug"));
            }
        }
        let pid = match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE prompts SET name=COALESCE(?2, name), is_public=COALESCE(?3, is_public) WHERE id=?1",
                    rusqlite::params![id, name, is_public],
                )
                .map_err(db_err)?;
                id
            }
            None => {
                let cnt: i64 = tx.query_row("SELECT COUNT(*) FROM prompts WHERE user_id=?", [uid], |r| r.get(0)).map_err(db_err)?;
                if cnt >= 100 && !is_admin {
                    return Err((StatusCode::TOO_MANY_REQUESTS, "Maximal 100 Prompts pro Nutzer"));
                }
                tx.execute(
                    "INSERT INTO prompts(slug, name, user_id, is_public, created_at) VALUES(?,?,?,?,?)",
                    rusqlite::params![slug, name.as_deref().unwrap_or(slug), uid, is_public.unwrap_or(false), now],
                )
                .map_err(db_err)?;
                tx.last_insert_rowid()
            }
        };
        let next_ver: i64 = tx
            .query_row("SELECT COALESCE(MAX(version), 0) + 1 FROM prompt_versions WHERE prompt_id=?", [pid], |r| r.get(0))
            .unwrap_or(1);
        if promote {
            tx.execute("UPDATE prompt_versions SET is_prod=0 WHERE prompt_id=?", [pid]).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        }
        tx.execute(
            "INSERT INTO prompt_versions(prompt_id, version, template, is_prod, created_by, created_at) VALUES(?,?,?,?,?,?)",
            rusqlite::params![pid, next_ver, template, i64::from(promote), uid, now],
        )
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        // Deckel: überzählige alte Versionen löschen, die aktive (`is_prod`) und die neue bleiben immer.
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM prompt_versions WHERE prompt_id=?", [pid], |r| r.get::<_, i64>(0))
            .unwrap_or(0);
        let excess = count - MAX_VERSIONS;
        if excess > 0 {
            // Älteste löscht man zeilenweise vorab (`DELETE ... LIMIT` kennt SQLite nicht):
            // Kandidaten sind die ältesten Nicht-Prod-Versionen außer der gerade angelegten.
            let mut stmt = tx
                .prepare(
                    "SELECT version FROM prompt_versions WHERE prompt_id=? AND is_prod=0 AND version<>? ORDER BY version ASC LIMIT ?",
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
            let mut drop_versions: Vec<i64> = Vec::new();
            {
                let mut rows = stmt.query(rusqlite::params![pid, next_ver, excess]).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
                while let Some(r) = rows.next().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))? {
                    drop_versions.push(r.get::<_, i64>(0).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?);
                }
            }
            drop(stmt);
            for v in drop_versions {
                tx.execute("DELETE FROM prompt_versions WHERE prompt_id=? AND version=? AND is_prod=0", rusqlite::params![pid, v])
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
            }
        }
        tx.commit().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        Ok((pid, next_ver))
    })();
    match res {
        Ok((pid, ver)) => (StatusCode::CREATED, Json(json!({"id": pid, "slug": slug, "version": ver, "prod": promote}))).into_response(),
        Err((st, msg)) => (st, Json(json!({"error": {"message": msg}}))).into_response(),
    }
}

/// POST /api/v1/prompts/{slug}/rollback — setzt `is_prod=1` auf eine ältere Version.
pub async fn rollback_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine Prompts zurückrollen"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 16 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    let target_ver = match v.get("version").and_then(Value::as_i64) {
        Some(x) if x > 0 => x,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "version fehlt"}}))).into_response(),
    };
    // Fremde private Prompts melden wie nicht vorhandene 404. Admins erreichen sie über die ID, öffentliche auch per Slug.
    let Some(p) = db::q1(
        "SELECT id, slug FROM prompts WHERE (slug=?1 AND (user_id=?2 OR (?3 AND is_public=1))) OR (CAST(id AS TEXT)=?1 AND (user_id=?2 OR ?3)) \
         ORDER BY user_id<>?2, slug<>?1, id LIMIT 1",
        &[&slug, &user.i64("id"), &(user.str("role") == "admin")],
    ) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Prompt nicht gefunden"}}))).into_response();
    };
    let slug = p.str("slug");
    let pid = p.i64("id");
    if db::q1("SELECT 1 FROM prompt_versions WHERE prompt_id=? AND version=?", &[&pid, &target_ver]).is_none() {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Version nicht gefunden"}}))).into_response();
    }
    let Ok(mut conn) = db::conn() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "DB-Fehler"}}))).into_response();
    };
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "DB-Fehler"}}))).into_response();
    };
    if tx.execute("UPDATE prompt_versions SET is_prod=0 WHERE prompt_id=?", [pid]).is_err()
        || tx.execute("UPDATE prompt_versions SET is_prod=1 WHERE prompt_id=? AND version=?", rusqlite::params![pid, target_ver]).is_err()
        || tx.commit().is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "Rollback fehlgeschlagen"}}))).into_response();
    }
    (StatusCode::OK, Json(json!({"slug": slug, "prod_version": target_ver}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_keeps_prompts_and_versions() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys=ON; \
             CREATE TABLE prompts(id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, user_id INTEGER NOT NULL, \
               is_public INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL); \
             CREATE TABLE prompt_versions(id INTEGER PRIMARY KEY, prompt_id INTEGER NOT NULL REFERENCES prompts(id) ON DELETE CASCADE, version INTEGER); \
             INSERT INTO prompts VALUES(7, 's', 'n', 1, 1, 5.0); INSERT INTO prompt_versions VALUES(1, 7, 1), (2, 7, 2);",
        )
        .unwrap();
        for _ in 0..2 {
            migrate(&c).unwrap();
        }
        let n = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(n("SELECT COUNT(*) FROM prompt_versions"), 2);
        assert_eq!(n("SELECT id FROM prompts WHERE slug='s' AND is_public=1"), 7);
        c.execute("INSERT INTO prompts(slug, name, user_id, created_at) VALUES('s', 'n', 2, 1.0)", []).unwrap();
        assert!(c.execute("INSERT INTO prompts(slug, name, user_id, created_at) VALUES('s', 'n', 2, 1.0)", []).is_err());
        // Fremdschlüssel greifen wieder und zeigen auf die neue Tabelle
        c.execute("DELETE FROM prompts WHERE id=7", []).unwrap();
        assert_eq!(n("SELECT COUNT(*) FROM prompt_versions"), 0);
    }
}
