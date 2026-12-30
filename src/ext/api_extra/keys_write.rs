//! Keys-API Schreib-Routen (Port von api_extra.py): POST /keys, GET/PATCH/DELETE /keys/{h}, GET /credits.
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::MAX_KEYS;
use super::keys::{err_typed, json_body, key_json, mgmt_auth, new_key_raw, no_store, own_key, parse_exp, parse_limit, parse_reset};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::proxy::Rq;

fn key_row_by_id(id: i64) -> Row {
    db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]).unwrap_or_default()
}

fn not_found() -> Response {
    err_typed(404, "Key nicht gefunden", Some("not_found"))
}

/// Name wie Python `str(x or "").strip()[:60]` (60 Zeichen).
fn clean_name(v: Option<&Value>) -> String {
    let s = match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(o) => crate::proxy::util::pystr(o),
    };
    s.trim().chars().take(60).collect()
}

fn truthy(m: &serde_json::Map<String, Value>, k: &str) -> bool {
    crate::proxy::util::truthy(m.get(k))
}

/// Reset normalisieren: null/leer/"never" → "never" (Gesamtlimit ohne Reset).
pub(crate) fn normalize_reset(v: Option<&str>) -> &'static str {
    match v {
        Some("daily") => "daily",
        Some("weekly") => "weekly",
        Some("monthly") => "monthly",
        _ => "never",
    }
}

fn reset_rank(r: &str) -> i64 {
    // Höherer Rang = längerer Zeitraum = weniger Freigabe pro Zeit.
    match r {
        "daily" => 1,
        "weekly" => 2,
        "monthly" => 3,
        _ => 4, // never
    }
}

/// Verbessert der Wechsel von `cur` nach `want` die effektive Freigabe?
/// (kürzerer Reset oder never → periodisch = mehr Budget je Zeit)
pub(crate) fn reset_improves(cur: &str, want: &str) -> bool {
    reset_rank(want) < reset_rank(cur)
}

pub async fn keys_create(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_, user) = match mgmt_auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let b = match json_body(body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let name = clean_name(b.get("name"));
    if name.is_empty() {
        return err_typed(400, "name fehlt", None);
    }
    if name.to_lowercase() == "playground" {
        return err_typed(400, "Der Name 'Playground' ist reserviert", None);
    }
    if truthy(&b, "is_management") || truthy(&b, "is_mgmt") || truthy(&b, "management") {
        return err_typed(403, "Management-Keys können per API keine weiteren Management-Keys anlegen", Some("forbidden"));
    }
    let lim = parse_limit(b.get("limit"));
    let reset = parse_reset(b.get("limit_reset"));
    let exp = parse_exp(b.get("expires_at"));
    if let Some(msg) = [lim.as_ref().err(), reset.as_ref().err(), exp.as_ref().err()].into_iter().flatten().next() {
        return err_typed(400, msg, None);
    }
    // Key-Erstellungs-Regel (ent-pol): Selbstbedienung/Abteilung + max_keys (Admin immer – mgmt_auth ist ohnehin Key-Auth).
    if let Err(e) = crate::core::geo::check_key_create(&user) {
        return err_typed(403, &e, Some("forbidden"));
    }
    let key_geo_in = b.get("required_geo").and_then(Value::as_str).unwrap_or("").to_string();
    let key_geo: Option<String> = match crate::core::geo::check_key_geo_set(&user, &key_geo_in) {
        Ok(g) => g.map(str::to_string),
        Err(e) => return err_typed(400, &e, None),
    };
    let eps = match core::endpoints::check_key_slugs(&user, None, b.get("endpoints")) {
        Ok(v) => v,
        Err(e) => return err_typed(400, &e, None),
    };
    // feat-security: IP-Allowlist (streng validiert, ungültig → 400)
    let ip_allow: Option<String> = if b.contains_key("ip_allowlist") {
        let raw = b.get("ip_allowlist").and_then(Value::as_str).unwrap_or("");
        match crate::ext::security_ext::ip::parse_allowlist(raw) {
            Ok(nets) if nets.is_empty() => None,
            Ok(nets) => Some(crate::ext::security_ext::ip::format_allowlist(&nets)),
            Err(e) => return err_typed(400, &e, None),
        }
    } else {
        None
    };
    let (raw, hash) = new_key_raw();
    let now = db::now();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len().saturating_sub(4)..]);
    let reset_s = reset.ok().flatten().unwrap_or("never");
    let (lim, exp) = (lim.ok().flatten(), exp.ok().flatten());
    let uid = user.i64("id");
    let (_, _, dyn_max) = crate::core::geo::key_create_allowed(&user);
    let max_k = dyn_max.map(|m| m.min(MAX_KEYS)).unwrap_or(MAX_KEYS);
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
            return Err(format!("Maximal {max_k} Keys pro Account"));
        }
        let new_id = db::ids::next(&tx, db::ids::Kind::Key).map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        let kid = db::ex_on(
            &tx,
            "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at, updated_at, expires_at, limit_cost,\
             limit_reset, is_mgmt, required_geo, ip_allowlist, endpoints) VALUES(?,?,?,?,?,1,?,?,?,?,?,0,?,?,?)",
            &[&new_id, &uid, &name, &prefix, &hash, &now, &now, &exp, &lim, &reset_s, &key_geo, &ip_allow, &eps],
        )
        .map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        tx.commit().map_err(|_| "Key konnte nicht angelegt werden".to_string())?;
        Ok(kid)
    })() {
        Ok(k) => k,
        Err(e) => return err_typed(400, &e, None),
    };
    db::audit("key_create_api", json!({"name": name}), Some(user.i64("id")));
    let k = key_row_by_id(kid);
    let mut resp = (StatusCode::CREATED, axum::Json(json!({"data": key_json(&k), "key": raw}))).into_response();
    resp = no_store(resp);
    resp
}

pub async fn keys_get(Path(h): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_, user) = match mgmt_auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match own_key(&user, &h) {
        Some(k) => axum::Json(json!({"data": key_json(&k)})).into_response(),
        None => not_found(),
    }
}

pub async fn keys_delete(Path(h): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_, user) = match mgmt_auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(k) = own_key(&user, &h) else {
        return not_found();
    };
    db::ex("DELETE FROM api_keys WHERE id=?", &[&k.i64("id")]);
    db::audit("key_delete_api", json!({"id": k.i64("id")}), Some(user.i64("id")));
    axum::Json(json!({"deleted": true})).into_response()
}

/// PATCH /keys/{h}: name, disabled, limit, limit_reset, expires_at ändern.
pub async fn keys_patch(Path(h): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_, user) = match mgmt_auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(k) = own_key(&user, &h) else {
        return not_found();
    };
    let b = match json_body(body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let eps = match b.contains_key("endpoints").then(|| core::endpoints::check_key_slugs(&user, k.opt_str("endpoints"), b.get("endpoints"))) {
        Some(Err(e)) => return err_typed(400, &e, None),
        Some(Ok(v)) => Some(v),
        None => None,
    };
    // M4/Kandidat 6: Bei gesperrter Selbstbedienung keine Verbesserungen (Limit höher/ohne, Ablauf
    // später/ohne, Reaktivierung) – Verschlechterungen/Sperren bleiben erlaubt. Admins ausgenommen.
    let (self_allowed, _msg, _max) = crate::core::geo::key_create_allowed(&user);
    let locked = !self_allowed;
    if locked {
        let cur_limit = k.opt_f64("limit_cost");
        let cur_exp = k.opt_f64("expires_at").filter(|e| *e != 0.0);
        let cur_active = k.bool("active");
        let improves_limit = b.contains_key("limit")
            && parse_limit(b.get("limit")).map(|want| match (cur_limit, want) {
                (Some(cur), Some(w)) => w > cur,
                (Some(_), None) => true,
                _ => false,
            }).unwrap_or(false);
        let improves_exp = b.contains_key("expires_at")
            && parse_exp(b.get("expires_at")).map(|want| match (cur_exp, want) {
                (Some(cur), Some(w)) => w > cur,
                (Some(_), None) => true,
                _ => false,
            }).unwrap_or(false);
        let improves_active = b.get("disabled") == Some(&Value::Bool(false)) && !cur_active;
        // F-02: limit_reset-Wechsel, der das Gesamtlimit verbessert (never → daily
        // u. a.), ist im Lock ebenfalls eine Verbesserung → 403. Erlaubt bleiben
        // nur Verschlechterungen (periodisch → never/null) und Gleichstand.
        let improves_reset = b.contains_key("limit_reset")
            && parse_reset(b.get("limit_reset")).map(|want| {
                let cur = normalize_reset(k.opt_str("limit_reset"));
                let w = normalize_reset(want);
                reset_improves(cur, w)
            }).unwrap_or(false);
        // feat-security: IP-Allowlist im Lock nicht lockern → 403 (verschärfen erlaubt)
        let improves_ip = if b.contains_key("ip_allowlist") {
            let raw = b.get("ip_allowlist").and_then(Value::as_str).unwrap_or("");
            crate::ext::security_ext::ip::allowlist_relaxed(k.opt_str("ip_allowlist").unwrap_or(""), raw)
        } else {
            false
        };
        // required_geo im Lock nicht lockern oder leeren → 403.
        let improves_geo = if b.contains_key("required_geo") {
            let cur_geo = k.opt_str("required_geo").unwrap_or("").trim().to_lowercase();
            let want_geo = b.get("required_geo").and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
            !cur_geo.is_empty() && cur_geo != want_geo
        } else {
            false
        };
        if improves_limit || improves_exp || improves_active || improves_reset || improves_ip || improves_geo || eps.as_ref().is_some_and(|w| core::endpoints::key_choice_relaxed(k.opt_str("endpoints"), w.as_deref())) {
            return err_typed(403, "Key-Selbstbedienung ist für deinen Account gesperrt – Limits, Ablauf, Reset, Geo-Bindung, Endpoints, IP-Allowlist und Reaktivierung kann nur ein Admin ändern", Some("forbidden"));
        }
    }
    let mut sets: Vec<&str> = vec![];
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![];
    if b.contains_key("name") {
        let n = clean_name(b.get("name"));
        if n.is_empty() || n.to_lowercase() == "playground" {
            return err_typed(400, "name ungültig", None);
        }
        sets.push("name=?");
        args.push(Box::new(n));
    }
    if let Some(d) = b.get("disabled") {
        let Value::Bool(d) = d else {
            return err_typed(400, "disabled muss true oder false sein", None);
        };
        if !*d && user.str("role") != "admin" {
            if k.bool("admin_disabled") {
                return err_typed(403, "Dieser Key wurde von einem Admin gesperrt", Some("forbidden"));
            }
            if k.bool("team_disabled") {
                return err_typed(403, "Dieser Key wurde von einem Team-Admin gesperrt", Some("forbidden"));
            }
            if k.bool("org_disabled") {
                return err_typed(403, "Dieser Key wurde von deiner Organisation gesperrt", Some("forbidden"));
            }
        }
        sets.push("active=?");
        args.push(Box::new(if *d { 0i64 } else { 1i64 }));
    }
    if b.contains_key("limit") {
        match parse_limit(b.get("limit")) {
            Ok(l) => {
                sets.push("limit_cost=?");
                args.push(Box::new(l));
            }
            Err(m) => return err_typed(400, m, None),
        }
    }
    if b.contains_key("limit_reset") {
        match parse_reset(b.get("limit_reset")) {
            Ok(r) => {
                sets.push("limit_reset=?");
                args.push(Box::new(r.unwrap_or("never").to_string()));
            }
            Err(m) => return err_typed(400, m, None),
        }
    }
    if b.contains_key("expires_at") {
        match parse_exp(b.get("expires_at")) {
            Ok(e) => {
                sets.push("expires_at=?");
                args.push(Box::new(e));
            }
            Err(m) => return err_typed(400, m, None),
        }
    }
    if b.contains_key("required_geo") {
        let want = b.get("required_geo").and_then(Value::as_str).unwrap_or("");
        match crate::core::geo::check_key_geo_set(&user, want) {
            Ok(g) => { sets.push("required_geo=?"); args.push(Box::new(g.map(str::to_string))); }
            Err(e) => return err_typed(400, &e, None),
        }
    }
    if let Some(v) = eps {
        sets.push("endpoints=?");
        args.push(Box::new(v));
    }
    if b.contains_key("ip_allowlist") {
        let raw = b.get("ip_allowlist").and_then(Value::as_str).unwrap_or("");
        match crate::ext::security_ext::ip::parse_allowlist(raw) {
            Ok(nets) if nets.is_empty() => { sets.push("ip_allowlist=?"); args.push(Box::new(Option::<String>::None)); }
            Ok(nets) => { sets.push("ip_allowlist=?"); args.push(Box::new(Some(crate::ext::security_ext::ip::format_allowlist(&nets)))); }
            Err(e) => return err_typed(400, &e, None),
        }
    }
    if !sets.is_empty() {
        let sql = format!("UPDATE api_keys SET {}, updated_at=? WHERE id=?", sets.join(", "));
        args.push(Box::new(db::now()));
        args.push(Box::new(k.i64("id")));
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a.as_ref()).collect();
        db::ex(&sql, &refs);
        let mut fields: Vec<&str> = ["name", "disabled", "limit", "limit_reset", "expires_at", "ip_allowlist", "endpoints"]
            .into_iter()
            .filter(|f| b.contains_key(*f))
            .collect();
        fields.sort();
        db::audit("key_edit_api", json!({"id": k.i64("id"), "fields": fields}), Some(user.i64("id")));
    }
    axum::Json(json!({"data": key_json(&key_row_by_id(k.i64("id")))})).into_response()
}

/// credits_for: postpaid – Gesamtverbrauch vs. bezahlter Verbrauch.
pub fn credits_for(user: &Row) -> Value {
    let billed = "(status<400 OR completion_tokens>0)";
    let uid = user.i64("id");
    let tot_live = db::q1(&format!("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND {billed}"), &[&uid])
        .map(|r| r.f64("c"))
        .unwrap_or(0.0);
    let tot_arch = db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage_archive_monthly WHERE user_id=?", &[&uid])
        .map(|r| r.f64("c"))
        .unwrap_or(0.0);
    let tot = tot_live + tot_arch;
    let paid_live = db::q1(
        &format!("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND {billed} AND month IN (SELECT month FROM payments WHERE user_id=?)"),
        &[&uid, &uid],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    let paid_arch = db::q1(
        "SELECT COALESCE(SUM(cost),0) c FROM usage_archive_monthly WHERE user_id=? AND month IN (SELECT month FROM payments WHERE user_id=?)",
        &[&uid, &uid],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    let paid = paid_live + paid_arch;
    let eur = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid]).map(|r| r.f64("s")).unwrap_or(0.0);
    let r = |x: f64, d: i32| {
        let m = 10f64.powi(d);
        (x * m).round() / m
    };
    json!({"total_credits": r(paid, 10), "total_usage": r(tot, 10), "open_usage": r((tot - paid).max(0.0), 10),
           "paid_eur": r(eur, 2), "billing_mode": core::billing_mode()})
}

pub async fn credits(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let Some((key, user)) = core::key::lookup_key(&crate::proxy::util::raw_key(&rq)) else {
        return err_typed(401, "Ungültiger API-Key", Some("invalid_api_key"));
    };
    if key.opt_f64("expires_at").is_some_and(|e| db::now() >= e) {
        return err_typed(401, "API-Key abgelaufen", Some("key_expired"));
    }
    if let Some(ip) = crate::ext::security_ext::current_ip() {
        let raw = key.opt_str("ip_allowlist").unwrap_or("");
        if !raw.trim().is_empty() && !crate::ext::security_ext::ip::allowed(&ip, raw) {
            return err_typed(403, "IP-Adresse nicht in der Allowlist dieses API-Keys", Some("ip_not_allowed"));
        }
    }
    axum::Json(json!({"data": credits_for(&user)})).into_response()
}
