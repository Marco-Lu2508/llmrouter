//! Ephemeral Scoped Sub-Keys (Capability Tokens für Sub-Agenten).
//!
//! Ein normaler `sk-lr-...`-Key darf über `POST /v1/keys/ephemeral` kurzlebige Sub-Keys
//! (`sk-lr-e-...`) ausstellen, die strikt enger als der Parent-Key sind:
//! - TTL `60..=86400` Sekunden
//! - harte `max_requests` / `max_cost` Limits (atomar per `BEGIN IMMEDIATE`)
//! - Schnittmenge aus `allowed_models`
//! - `required_geo` mindestens so streng wie der Parent-Key
//! - `allowed_mcp_tools` Glob-Liste
//! - Ephemeral Keys dürfen NIEMALS weitere Ephemeral Keys erstellen (keine Eskalation!).
//! - Widerruf/Deaktivierung des Parent-Keys deaktiviert sofort alle seine Sub-Keys.

use axum::Json;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::TransactionBehavior;
use serde_json::{Value, json};

use crate::autorouter::glob_match;
use crate::core::gate::Use;
use crate::core::geo;
use crate::db::{self, Row, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;
use crate::security;

use super::ledger::{self, Hold};

pub const EPHEMERAL_PREFIX: &str = "sk-lr-e-";

/// Erzeugt einen neuen Ephemeral-Key-Rohwert (256 Bit aus dem System-Zufall).
fn gen_token() -> String {
    format!("{EPHEMERAL_PREFIX}{}", security::token_hex(32))
}

/// Prüft, ob ein Roh-Key ein Ephemeral Sub-Key ist.
pub fn is_ephemeral_raw(raw: &str) -> bool {
    raw.starts_with(EPHEMERAL_PREFIX)
}

/// Prüft, ob `parent_id` ein Ephemeral Sub-Key ist (über `api_keys`-Lookup).
pub fn is_ephemeral_key_row(k: &Row) -> bool {
    k.str("prefix").starts_with("sk-lr-e-") || k.opt_i64("parent_key_id").is_some_and(|x| x > 0)
}

/// `ephemeral_keys.id` zu einem Sub-Key-Hash – seine Zeile trägt sonst nur die ID des Eltern-Keys.
pub fn id_of(key_hash: &str) -> Option<i64> {
    db::q1("SELECT id FROM ephemeral_keys WHERE key_hash=?", &[&key_hash]).map(|r| r.i64("id"))
}

/// Parst `api_keys.allowed_models` (JSON-Array, Legacy-CSV-Fallback).
pub fn key_models_of(k: &Row) -> Option<Vec<String>> {
    let raw = k.opt_str("allowed_models").unwrap_or("").trim();
    if raw.is_empty() {
        return None;
    }
    let list: Vec<String> = if let Ok(v) = serde_json::from_str::<Vec<String>>(raw) {
        v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    } else {
        raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };
    if list.is_empty() { None } else { Some(list) }
}

/// Erlaubt `outer` alles, was `inner` erlaubt? Enthält `inner` selbst Wildcards, zählt nur Gleichheit oder ein
/// `outer` der Form `präfix*`, dessen Präfix am Anfang von `inner` steht – im Zweifel „nein“ (keine Wildcard-Eskalation).
fn covers(outer: &str, inner: &str) -> bool {
    if outer == inner {
        return true;
    }
    if !inner.contains(['*', '?', '[']) {
        return glob_match(outer, inner);
    }
    outer.strip_suffix('*').is_some_and(|pre| !pre.contains(['*', '?', '[']) && inner.split(['*', '?', '[']).next().unwrap_or("").starts_with(pre))
}

/// Passt auf kein Modell: steht für „Schnittmenge leer“ (eine leere Liste hieße sonst „alles erlaubt“).
const NO_MODEL: &str = "(kein Modell erlaubt)";

/// Was heute noch gilt, wenn sich die Freigaben des Parent-Keys nach dem Ausstellen geändert haben.
fn live_models(parent: Option<Vec<String>>, child: Option<Vec<String>>) -> Option<Vec<String>> {
    let (p, c) = match (parent, child) {
        (None, x) | (x, None) => return x,
        (Some(p), Some(c)) => (p, c),
    };
    let mut out: Vec<String> = c.iter().filter(|m| p.iter().any(|pm| covers(pm, m))).cloned().collect();
    out.extend(p.iter().filter(|pm| c.iter().any(|m| covers(m, pm))).cloned());
    out.sort();
    out.dedup();
    if out.is_empty() {
        out.push(NO_MODEL.into());
    }
    Some(out)
}

/// Schnittmenge zweier Modell-Allowlists (`None` = unbeschränkt).
fn intersect_models(parent: Option<Vec<String>>, child: Option<Vec<String>>) -> Result<Option<Vec<String>>, String> {
    match (parent, child) {
        (None, c) => Ok(c),
        (Some(p), None) => Ok(Some(p)),
        (Some(p), Some(c)) => {
            if c.is_empty() {
                return Ok(Some(p));
            }
            let mut out = Vec::new();
            for m in c {
                if !p.iter().any(|pm| covers(pm, &m)) {
                    return Err(format!("Modell '{m}' ist im Parent-Key nicht erlaubt"));
                }
                out.push(m);
            }
            Ok(Some(out))
        }
    }
}

fn parse_models_opt(v: Option<&Value>) -> Option<Vec<String>> {
    let arr = v?.as_array()?;
    let list: Vec<String> = arr.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if list.is_empty() { None } else { Some(list) }
}

/// POST /v1/keys/ephemeral — stellt einen streng eingegrenzten Sub-Key aus.
pub async fn create_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    if is_ephemeral_raw(&crate::proxy::util::raw_key(&rq)) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine weiteren Sub-Keys erstellen"}}))).into_response();
    }
    let (parent_key, user) = match authenticate_use(&rq, "openai", Use::Infer, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if user.str("role") != "admin"
        && let Err(msg) = crate::core::geo::check_key_create(&user)
    {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": msg}}))).into_response();
    }
    if is_ephemeral_key_row(&parent_key) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine weiteren Sub-Keys erstellen"}}))).into_response();
    }
    if parent_key.i64("is_mgmt") == 1 {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Management-Keys dürfen keine Ephemeral Inferenz-Keys erstellen"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };

    let ttl = v.get("ttl_seconds").and_then(Value::as_i64).unwrap_or(900);
    if !(60..=86_400).contains(&ttl) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "ttl_seconds muss zwischen 60 und 86400 liegen"}}))).into_response();
    }
    let max_requests = v.get("max_requests").and_then(Value::as_i64).unwrap_or(20);
    if !(1..=10_000).contains(&max_requests) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "max_requests muss zwischen 1 und 10000 liegen"}}))).into_response();
    }
    let max_cost = v.get("max_cost").and_then(Value::as_f64).unwrap_or(0.50);
    if !max_cost.is_finite() || max_cost <= 0.0 || max_cost > 1000.0 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "max_cost muss > 0 und <= 1000 sein"}}))).into_response();
    }
    // Wenn Parent ein Limit hat, darf der Sub-Key nie höher sein.
    let parent_lim = parent_key.opt_f64("limit_cost");
    let effective_cost = match parent_lim {
        Some(pl) if pl > 0.0 => max_cost.min(pl),
        _ => max_cost,
    };

    // Modell-Schnittmenge mit Parent-Key erzwingen.
    let parent_models = key_models_of(&parent_key);
    let child_models = match intersect_models(parent_models, parse_models_opt(v.get("allowed_models"))) {
        Ok(m) => m,
        Err(msg) => return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": msg}}))).into_response(),
    };
    let models_json = child_models.map(|m| serde_json::to_string(&m).unwrap_or_default()).unwrap_or_default();

    // Datenresidenz darf nur gleich oder strenger als Parent-Key sein.
    let parent_geo = parent_key.opt_str("required_geo").unwrap_or("");
    let req_geo_raw = v.get("required_geo").and_then(Value::as_str).unwrap_or("").trim();
    let req_geo = if req_geo_raw.is_empty() {
        parent_geo.to_string()
    } else {
        let d_child = geo::duties_of(req_geo_raw);
        if d_child.unknown || d_child.conflict {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Unbekannte required_geo"}}))).into_response();
        }
        let d_both = geo::duties_of(&format!("{parent_geo}+{req_geo_raw}"));
        if d_both.conflict {
            return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "required_geo widerspricht der Parent-Key-Pflicht"}}))).into_response();
        }
        d_both.canon().to_string()
    };

    let mcp_tools = v
        .get("allowed_mcp_tools")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mcp_tools_json = serde_json::to_string(&mcp_tools).unwrap_or_else(|_| "[]".into());

    let raw = gen_token();
    let key_hash = security::hash_key(&raw);
    let prefix = format!("{EPHEMERAL_PREFIX}{}", &raw[EPHEMERAL_PREFIX.len()..EPHEMERAL_PREFIX.len() + 6]);
    let now = db::now();
    let expires_at = now + ttl as f64;
    let uid = user.i64("id");
    let pid = parent_key.i64("id");
    let ip_allow = parent_key.opt_str("ip_allowlist").unwrap_or("").to_string();

    // Ok(None) = zu viele aktive Sub-Keys
    let id = match (|| -> Result<Option<i64>, String> {
        let mut conn = db::conn().map_err(|e| e.to_string())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let active_children: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM ephemeral_keys WHERE parent_key_id=? AND revoked_at IS NULL AND expires_at > ?",
                rusqlite::params![pid, now],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if active_children >= 50 {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO ephemeral_keys(parent_key_id, user_id, key_hash, prefix, max_requests, used_requests, \
             max_cost, used_cost, allowed_models, required_geo, allowed_mcp_tools, ip_allowlist, expires_at, created_at) \
             VALUES(?,?,?,?,?,0,?,0.0,?,?,?,?,?,?)",
            rusqlite::params![pid, uid, key_hash, prefix, max_requests, effective_cost, models_json, req_geo, mcp_tools_json, ip_allow, expires_at, now],
        )
        .map_err(|e| e.to_string())?;
        let eid = tx.last_insert_rowid();
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(eid))
    })() {
        Ok(Some(eid)) => eid,
        Ok(None) => return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": {"message": "Maximal 50 aktive Ephemeral Sub-Keys pro Parent-Key"}}))).into_response(),
        Err(e) => {
            tracing::error!("Ephemeral Sub-Key nicht angelegt: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "DB-Fehler"}}))).into_response();
        }
    };

    db::audit("ephemeral_key_create", format!("eph={id} parent={pid} ttl={ttl} max_req={max_requests} max_cost={effective_cost}"), Some(uid));

    (
        StatusCode::CREATED,
        [("cache-control", "no-store")],
        Json(json!({
            "id": id,
            "key": raw,
            "prefix": prefix,
            "expires_at": expires_at,
            "max_requests": max_requests,
            "max_cost": effective_cost,
            "allowed_models": serde_json::from_str::<Value>(&models_json).unwrap_or(Value::Null),
            "required_geo": req_geo,
            "allowed_mcp_tools": mcp_tools,
        })),
    )
        .into_response()
}

/// DELETE /v1/keys/ephemeral/{id} — widerruft einen eigenen Ephemeral Sub-Key.
pub async fn revoke_handler(Path(id): Path<i64>, req: Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if is_ephemeral_key_row(&k) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine Sub-Keys widerrufen"}}))).into_response();
    }
    let n = db::ex_count(
        "UPDATE ephemeral_keys SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL",
        &[&db::now(), &id, &user.i64("id")],
    );
    if n == 0 {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Sub-Key nicht gefunden"}}))).into_response();
    }
    (StatusCode::OK, Json(json!({"id": id, "revoked": true}))).into_response()
}

/// Reservierung laufender Kosten eines Ephemeral Sub-Keys (gibt beim `Drop` frei).
pub struct EphGuard {
    _hold: Hold,
}

/// Reserviert `est_cost` gegen `used_cost + laufende + est_cost <= max_cost` (auch bei parallelen Requests und
/// Admin-Parent-Keys). Erst reservieren, dann den Stand lesen – siehe `ledger`.
pub fn try_reserve_inflight(key_hash: &str, est_cost: f64) -> Result<EphGuard, (u16, String)> {
    let est = ledger::clean(est_cost);
    let mut hold = Hold::default();
    let others = hold.add(format!("eph:{key_hash}"), est);
    let Some(ek) = db::q1("SELECT revoked_at, expires_at, max_cost, used_cost FROM ephemeral_keys WHERE key_hash=?", &[&key_hash]) else {
        return Err((401, "Ephemeral Key nicht gefunden".into()));
    };
    if ek.opt_f64("revoked_at").is_some() {
        return Err((401, "Ephemeral Key wurde widerrufen".into()));
    }
    if ek.f64("expires_at") <= db::now() {
        return Err((401, "Ephemeral Key ist abgelaufen".into()));
    }
    if let Some(mc) = ek.opt_f64("max_cost").filter(|m| m.is_finite() && *m >= 0.0)
        && ek.f64("used_cost") + others + est > mc
    {
        return Err((429, format!("Würde das Ephemeral-Key-Kostenlimit überschreiten (geschätzt bis {est:.4} $) – max_tokens setzen oder senken")));
    }
    Ok(EphGuard { _hold: hold })
}

/// Prüft und reserviert atomar 1 Request auf einem Ephemeral Sub-Key.
/// Liefert `Ok(())` oder `Err((status, msg))`.
pub fn consume_request(key_hash: &str) -> Result<(), (u16, String)> {
    let now = db::now();
    let mut conn = db::conn().map_err(|_| (500, "DB-Fehler".into()))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| (500, "DB-Fehler".into()))?;
    let row = tx.query_row(
        "SELECT e.id, e.max_requests, e.used_requests, e.max_cost, e.used_cost, e.expires_at, e.revoked_at, p.active \
         FROM ephemeral_keys e JOIN api_keys p ON p.id = e.parent_key_id \
         WHERE e.key_hash=?",
        [key_hash],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, Option<f64>>(6)?,
                r.get::<_, i64>(7)?,
            ))
        },
    );
    let (id, max_r, used_r, max_c, used_c, exp, rev, p_active) = match row {
        Ok(r) => r,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Err((401, "Ephemeral Sub-Key ungültig".into())),
        Err(_) => return Err((500, "DB-Fehler".into())),
    };
    if rev.is_some() || p_active != 1 {
        return Err((401, "Ephemeral Sub-Key oder Parent-Key widerrufen".into()));
    }
    if now >= exp {
        return Err((401, "Ephemeral Sub-Key abgelaufen".into()));
    }
    if used_r >= max_r {
        return Err((429, "Ephemeral Sub-Key Request-Limit erreicht".into()));
    }
    if used_c >= max_c {
        return Err((402, "Ephemeral Sub-Key Kosten-Limit erreicht".into()));
    }
    tx.execute("UPDATE ephemeral_keys SET used_requests = used_requests + 1 WHERE id=?", [id])
        .map_err(|_| (500, "DB-Fehler".into()))?;
    tx.commit().map_err(|_| (500, "DB-Fehler".into()))?;
    Ok(())
}

/// Verbucht tatsächliche Kosten atomar auf dem Ephemeral Sub-Key.
pub fn record_cost(key_hash: &str, cost: f64) {
    if !cost.is_finite() || cost <= 0.0 {
        return;
    }
    db::ex("UPDATE ephemeral_keys SET used_cost = used_cost + ? WHERE key_hash=?", &[&cost, &key_hash]);
}

/// Prüft, ob ein Ephemeral Sub-Key in `ephemeral_keys` existiert, und baut eine synthetische
/// `api_keys`-kompatible `Row` für die zentrale `gate()`-Pipeline.
pub fn lookup_row(raw: &str) -> Option<(Row, Row)> {
    if !is_ephemeral_raw(raw) {
        return None;
    }
    lookup_hash(security::hash_key(raw))
}

/// Wie `lookup_row` über den Hash – lädt den heutigen Stand für lang laufende Sitzungen (WebSocket) neu.
pub fn lookup_hash(h: String) -> Option<(Row, Row)> {
    let now = db::now();
    let erow = db::q1(
        "SELECT e.*, \
                p.active AS p_active, p.admin_disabled AS p_admin_disabled, p.org_disabled AS p_org_disabled, \
                p.team_disabled AS p_team_disabled, p.team_id AS p_team_id, p.no_fallback AS p_no_fallback, \
                p.rpm AS p_rpm, p.tpm AS p_tpm, p.limit_tokens AS p_limit_tokens, p.expires_at AS p_expires_at, \
                p.limit_cost AS p_limit_cost, p.limit_reset AS p_limit_reset, p.allowed_models AS p_allowed_models, \
                p.required_geo AS p_required_geo, p.ip_allowlist AS p_ip_allowlist, p.endpoints AS p_endpoints \
         FROM ephemeral_keys e \
         JOIN api_keys p ON p.id = e.parent_key_id \
         WHERE e.key_hash=? AND e.revoked_at IS NULL AND p.active=1 AND e.expires_at > ?",
        &[&h, &now],
    )?;
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&erow.i64("user_id")])?;
    if !user.bool("active") {
        return None;
    }
    let p_exp = erow.opt_f64("p_expires_at").filter(|x| x.is_finite() && *x > 0.0);
    let eff_exp = match p_exp {
        Some(pe) => pe.min(erow.f64("expires_at")),
        None => erow.f64("expires_at"),
    };
    if now >= eff_exp {
        return None;
    }
    let mut k = Row::new();
    k.insert("id".into(), Value::from(erow.i64("parent_key_id")));
    k.insert("user_id".into(), Value::from(erow.i64("user_id")));
    k.insert("name".into(), Value::from("Ephemeral Sub-Key"));
    k.insert("prefix".into(), Value::from(erow.str("prefix")));
    k.insert("key_hash".into(), Value::from(h));
    k.insert("active".into(), Value::from(1));
    k.insert("is_mgmt".into(), Value::from(0));
    k.insert("parent_key_id".into(), Value::from(erow.i64("parent_key_id")));
    // Parent-Sperren & Limits strikt vererben!
    k.insert("admin_disabled".into(), Value::from(erow.i64("p_admin_disabled")));
    k.insert("org_disabled".into(), Value::from(erow.i64("p_org_disabled")));
    k.insert("team_disabled".into(), Value::from(erow.i64("p_team_disabled")));
    if let Some(tid) = erow.opt_i64("p_team_id") {
        k.insert("team_id".into(), Value::from(tid));
    }
    k.insert("no_fallback".into(), Value::from(erow.i64("p_no_fallback")));
    if let Some(v) = erow.opt_i64("p_rpm") {
        k.insert("rpm".into(), Value::from(v));
    }
    if let Some(v) = erow.opt_i64("p_tpm") {
        k.insert("tpm".into(), Value::from(v));
    }
    if let Some(v) = erow.opt_i64("p_limit_tokens") {
        k.insert("limit_tokens".into(), Value::from(v));
    }
    // Parent-Kostenlimit vererben; das eigene max_cost-Limit wird separat über used_cost in consume_request() geprüft!
    if let Some(v) = erow.opt_f64("p_limit_cost") {
        k.insert("limit_cost".into(), Value::from(v));
    }
    if let Some(v) = erow.opt_str("p_limit_reset") {
        k.insert("limit_reset".into(), Value::from(v));
    }
    k.insert("expires_at".into(), Value::from(eff_exp));
    // Einschränkungen immer mit dem heutigen Stand des Parent-Keys schneiden: Wird er nachträglich enger gefasst, gilt
    // das sofort auch für laufende Sub-Keys.
    let list = |col: &str| {
        let mut r = Row::new();
        r.insert("allowed_models".into(), Value::from(erow.opt_str(col).unwrap_or("")));
        key_models_of(&r)
    };
    if let Some(m) = live_models(list("p_allowed_models"), list("allowed_models")) {
        k.insert("allowed_models".into(), Value::from(serde_json::to_string(&m).unwrap_or_else(|_| format!("[\"{NO_MODEL}\"]"))));
    }
    let geos: Vec<&str> = ["p_required_geo", "required_geo"].iter().filter_map(|c| erow.opt_str(c)).map(str::trim).filter(|g| !g.is_empty()).collect();
    if !geos.is_empty() {
        // Widersprüche (z. B. `eu+us`) bleiben stehen – die Geo-Prüfung lehnt sie ab, statt eine Pflicht zu verlieren.
        let both = geos.join("+");
        let d = geo::duties_of(&both);
        k.insert("required_geo".into(), Value::from(if d.unknown || d.conflict { both } else { d.canon().to_string() }));
    }
    if let Some(v) = erow.opt_str("p_endpoints") {
        k.insert("endpoints".into(), Value::from(v));
    }
    // Eine eigene IP-Liste hat der Sub-Key nicht (beim Ausstellen nur kopiert) → es gilt die des Parent-Keys.
    if let Some(ip) = erow.opt_str("p_ip_allowlist").filter(|s| !s.trim().is_empty()) {
        k.insert("ip_allowlist".into(), Value::from(ip));
    }
    Some((k, user))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_models_narrow_with_the_parent() {
        let l = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(live_models(None, None), None);
        assert_eq!(live_models(l(&["a/x"]), None), l(&["a/x"]));
        assert_eq!(live_models(None, l(&["a/*"])), l(&["a/*"]));
        assert_eq!(live_models(l(&["a/*"]), l(&["a/x", "b/y"])), l(&["a/x"]));
        // Parent wurde enger als das Muster des Sub-Keys
        assert_eq!(live_models(l(&["a/x"]), l(&["a/*"])), l(&["a/x"]));
        assert_eq!(live_models(l(&["b/*"]), l(&["a/*"])), l(&[NO_MODEL]));
        assert!(!glob_match(NO_MODEL, "a/x"));
    }

    #[test]
    fn token_has_256_bits() {
        let (a, b) = (gen_token(), gen_token());
        assert_eq!(a.len(), EPHEMERAL_PREFIX.len() + 64);
        assert_ne!(a, b);
    }
}
