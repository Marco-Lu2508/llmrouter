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
use rusqlite::TransactionBehavior;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

static VAR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}").expect("var regex"));
const MAX_RENDERED_CHARS: usize = 64 * 1024;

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

/// Löst `prompt: {slug/id, version?, variables?}` aus der DB für `user_id` auf.
pub fn resolve_for_user(user_id: i64, spec: &Value) -> Result<String, String> {
    let id_or_slug = spec.get("id").and_then(Value::as_str).or_else(|| spec.get("slug").and_then(Value::as_str)).ok_or("prompt.id fehlt")?;
    let p = db::q1(
        "SELECT id FROM prompts WHERE (slug=? OR CAST(id AS TEXT)=?) AND (user_id=? OR is_public=1) LIMIT 1",
        &[&id_or_slug, &id_or_slug, &user_id],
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
    let (k, user) = match authenticate_use(&rq, "openai", Use::Infer, false) {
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
    let name = v.get("name").and_then(Value::as_str).unwrap_or(slug).chars().take(120).collect::<String>();
    let is_public = i64::from(v.get("is_public").and_then(Value::as_bool).unwrap_or(false) && user.str("role") == "admin");
    let promote = v.get("promote").and_then(Value::as_bool).unwrap_or(true);
    let uid = user.i64("id");
    let now = db::now();

    let res: Result<(i64, i64), (StatusCode, &'static str)> = (|| {
        let mut conn = db::conn().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let existing: Option<(i64, i64)> = tx
            .query_row("SELECT id, user_id FROM prompts WHERE slug=?", [slug], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok();
        let pid = match existing {
            Some((id, owner)) if owner == uid || user.str("role") == "admin" => id,
            Some(_) => return Err((StatusCode::FORBIDDEN, "Prompt gehört einem anderen Nutzer")),
            None => {
                let cnt: i64 = tx.query_row("SELECT COUNT(*) FROM prompts WHERE user_id=?", [uid], |r| r.get(0)).unwrap_or(0);
                if cnt >= 100 && user.str("role") != "admin" {
                    return Err((StatusCode::TOO_MANY_REQUESTS, "Maximal 100 Prompts pro Nutzer"));
                }
                tx.execute(
                    "INSERT INTO prompts(slug, name, user_id, is_public, created_at) VALUES(?,?,?,?,?)",
                    rusqlite::params![slug, name, uid, is_public, now],
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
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
    let (k, user) = match authenticate_use(&rq, "openai", Use::Infer, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine Prompts zurückrollen"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 16 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    let target_ver = match v.get("version").and_then(Value::as_i64) {
        Some(x) if x > 0 => x,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "version fehlt"}}))).into_response(),
    };
    let Some(p) = db::q1("SELECT id, user_id FROM prompts WHERE slug=?", &[&slug]) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Prompt nicht gefunden"}}))).into_response();
    };
    if p.i64("user_id") != user.i64("id") && user.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Kein Zugriff"}}))).into_response();
    }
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
