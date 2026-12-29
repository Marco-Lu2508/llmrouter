//! Team-Key-Anlage (Python: teams.py `team_key_create` + pages.py `_key_opts`).
//! `key_opts` ist eine lokale Kopie der Validierung aus pages.py, bis w6-pages sie stellt.
use std::time::{SystemTime, UNIX_EPOCH};

use axum::response::Response;
use serde_json::json;

use super::check::forget_key_team;
use super::settings::num;
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::security;
use crate::ui::{go, ReqInfo};

/// Ergebnis der Key-Optionen (Python-Dict `o`).
pub struct KeyOpts {
    pub expires_at: Option<f64>,
    pub limit_cost: Option<f64>,
    pub limit_tokens: Option<i64>,
    pub limit_reset: String,
    pub rpm: Option<i64>,
    pub tpm: Option<i64>,
    pub allowed_models: Option<String>,
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Formularfelder → Key-Einstellungen. Fehler → Python-Meldung (wie `_key_opts`).
pub fn key_opts(form: &[(String, String)]) -> Result<KeyOpts, String> {
    let get = |k: &str| -> String {
        form.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.clone()).unwrap_or_default()
    };
    let bad = || "Ungültige Eingabe bei Limit/Ablauf (Zahlen > 0)".to_string();
    let ev = get("expires").trim().to_string();
    let expires_at = if ["1d", "7d", "30d", "90d", "365d"].contains(&ev.as_str()) {
        let days: f64 = ev[..ev.len() - 1].parse().map_err(|_| bad())?;
        Some(now() + days * 86400.0)
    } else if ev == "date" {
        return Err("Bitte ein Ablaufdatum wählen".into());
    } else if !ev.is_empty() && ev != "keep" {
        // Datum (YYYY-MM-DD) aus dem Browser: Ablauf am Ende dieses Tages in der Zeitzone des Nutzers.
        let tzname: String = {
            let t = get("tz");
            if t.is_empty() { "Europe/Berlin".into() } else { t.chars().take(64).collect() }
        };
        let tz: chrono_tz::Tz = tzname.parse().unwrap_or(chrono_tz::Europe::Berlin);
        let d = chrono::NaiveDate::parse_from_str(&ev, "%Y-%m-%d").map_err(|_| bad())?;
        let end = d
            .succ_opt()
            .and_then(|n| n.and_hms_opt(0, 0, 0))
            .and_then(|dt| chrono::TimeZone::from_local_datetime(&tz, &dt).single())
            .ok_or_else(bad)?;
        let ts = end.timestamp() as f64;
        if ts <= now() {
            return Err("Ablaufdatum liegt in der Vergangenheit".into());
        }
        Some(ts)
    } else {
        None
    };
    let mut reset = {
        let r = get("limit_reset");
        if r.is_empty() { "never".to_string() } else { r }
    };
    if !core::KEY_RESETS.iter().any(|(k, _)| *k == reset) {
        reset = "never".into();
    }
    let known: std::collections::HashSet<String> =
        db::q("SELECT slug FROM models", &[]).iter().map(|r| r.str("slug").to_string()).collect();
    let models: Vec<String> = form
        .iter()
        .filter(|(k, v)| k == "models" && !v.is_empty() && known.contains(v))
        .map(|(_, v)| v.clone())
        .take(200)
        .collect();
    let limit_cost = num(&get("limit_cost"), false).map_err(|_| bad())?.and_then(|v| v.as_f64());
    let limit_tokens = num(&get("limit_tokens"), true).map_err(|_| bad())?.and_then(|v| v.as_i64());
    let rpm = num(&get("rpm"), true).map_err(|_| bad())?.and_then(|v| v.as_i64());
    let tpm = num(&get("tpm"), true).map_err(|_| bad())?.and_then(|v| v.as_i64());
    if rpm.is_some_and(|r| r > 10000) {
        return Err("Rate-Limit max. 10000/min".into());
    }
    if tpm.is_some_and(|t| t > 100_000_000) {
        return Err("Token-Limit max. 100.000.000 Tokens/min".into());
    }
    let allowed_models = if models.is_empty() { None } else { Some(json!(models).to_string()) };
    Ok(KeyOpts { expires_at, limit_cost, limit_tokens, limit_reset: reset, rpm, tpm, allowed_models })
}

/// POST-Teil der Team-Key-Anlage (Python `team_key_create` ab „if not role“). Roh-Key nur in dieser Antwort.
#[allow(clippy::too_many_arguments)]
pub async fn create_team_key(
    req: ReqInfo,
    tid: i64,
    f: Vec<(String, String)>,
    u: Row,
    t: Row,
    role: Option<String>,
    manage: bool,
    _back: String,
) -> Response {
    let uid = u.i64("id");
    // Key-Erstellungs-Regel (ent-pol): Regel des Erstellers (u), inkl. max_keys.
    if let Err(e) = crate::core::geo::check_key_create(&u) {
        return go(&back_path(tid), None, Some(&e));
    }
    if db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0) >= 25 {
        return go(&back_path(tid), None, Some("Maximal 25 Keys pro Nutzer"));
    }
    let o = match key_opts(&f) {
        Ok(o) => o,
        Err(e) => return go(&back_path(tid), None, Some(&e)),
    };
    let kname = {
        let n: String = f.iter().rev().find(|(k, _)| k == "name").map(|(_, v)| v.trim().chars().take(60).collect()).unwrap_or_default();
        if n.is_empty() { format!("{}-Key", t.str("name")) } else { n }
    };
    let kname = if kname.to_lowercase() == "playground" { "Playground (Team)".to_string() } else { kname };
    let raw = security::new_api_key();
    let prefix = format!("{}…{}", &raw[..13], &raw[raw.len() - 4..]);
    let geo_in = f.iter().rev().find(|(k, _)| k == "required_geo").map(|(_, v)| v.clone()).unwrap_or_default();
    let key_geo: Option<String> = match crate::core::geo::check_key_geo_set(&u, &geo_in) {
        Ok(g) => g.map(str::to_string),
        Err(e) => return go(&back_path(tid), None, Some(&e)),
    };
    let (_, _, dyn_max) = crate::core::geo::key_create_allowed(&u);
    let max_k = dyn_max.map(|m| m.min(25)).unwrap_or(25);
    let kid = match (|| -> Result<i64, String> {
        let mut conn = db::conn().map_err(|_| "Datenbankfehler".to_string())?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_| "Datenbankfehler".to_string())?;
        let n = db::q1_on(
            &tx,
            "SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND NOT (name='Playground' AND prefix='(Web-Chat)')",
            &[&uid],
        )
        .ok()
        .flatten()
        .map(|r| r.i64("n"))
        .unwrap_or(0);
        if n >= max_k {
            return Err(format!("Maximal {max_k} Keys pro Nutzer"));
        }
        let new_id = db::ids::next(&tx, db::ids::Kind::Key).map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        let kid = db::ex_on(
            &tx,
            "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at, expires_at, limit_cost, limit_tokens, \
             limit_reset, rpm, tpm, allowed_models, team_id, required_geo) VALUES(?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?)",
            &[&new_id, &uid, &kname, &prefix, &security::hash_key(&raw), &now(), &o.expires_at, &o.limit_cost, &o.limit_tokens,
              &o.limit_reset, &o.rpm, &o.tpm, &o.allowed_models, &tid, &key_geo],
        )
        .map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        tx.commit().map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        Ok(kid)
    })() {
        Ok(k) => k,
        Err(e) => return go(&back_path(tid), None, Some(&e)),
    };
    forget_key_team(kid);
    db::audit("team_key_create", json!({"team": tid, "key": kid, "name": kname}).to_string(), Some(uid));
    super::settings_detail::team_render_with_key(&req, &u, &t, &role, manage, &raw)
}

fn back_path(tid: i64) -> String {
    format!("/settings/teams/{tid}")
}
