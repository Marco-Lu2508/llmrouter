//! API-Keys des Nutzers (/settings/keys …).
use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use chrono::{Days, NaiveDate, TimeZone};
use minijinja::Value;
use serde_json::{Value as J, json};

use super::{Form, no_store, redirect_code};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::security::{Session, hash_key, new_api_key};
use crate::ui::{self, ReqInfo, go, json_value, need_user};

/// GET /keys → /settings/keys
pub async fn keys_legacy() -> Response {
    redirect_code("/settings/keys", 301)
}

/// GET /settings/keys
pub async fn keys_page(req: ReqInfo) -> Response {
    match need_user(&req, false, None) {
        Err(e) => e,
        Ok((u, s)) => render_keys(&req, &u, &s, None),
    }
}

/// `{id: wert}` mit Ganzzahl-Schlüsseln (Templates schlagen mit `k.id` nach).
fn int_map(items: Vec<(i64, J)>) -> Value {
    Value::from(items.into_iter().map(|(k, v)| (Value::from(k), json_value(v))).collect::<std::collections::BTreeMap<Value, Value>>())
}

fn geos() -> Vec<J> {
    let pair = json!({"v": "eu+local", "l": "EU + LOCAL"});
    crate::core::geo::GEOS.iter().map(|g| json!({"v": g, "l": g.to_uppercase()})).chain([pair]).collect()
}

fn render_keys(req: &ReqInfo, u: &Row, s: &Session, new_key: Option<&str>) -> Response {
    let (ok, why) = core::access_state(u);
    let uid = u.i64("id");
    let keys = db::q("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC", &[&uid]);
    let kstate: Vec<(i64, J)> = keys
        .iter()
        .map(|k| {
            let (kok, st, why) = core::key_state(k, None, false);
            (k.i64("id"), json!([[kok, st, why], core::key_usage(k)]))
        })
        .collect();
    let permitted = core::models::permitted_filter(Some(u));
    let mlist: Vec<String> = db::q("SELECT id, slug FROM models WHERE enabled=1 ORDER BY slug", &[])
        .iter()
        .filter(|r| permitted(r.str("slug")) && !core::routing::hidden_for(r.i64("id"), Some(u)))
        .map(|r| r.str("slug").to_string())
        .chain(crate::ext::v3::active_services())
        .collect();
    let kmodels: Vec<(i64, J)> = keys
        .iter()
        .map(|k| {
            let v = k.opt_str("allowed_models").filter(|s| !s.is_empty()).and_then(|s| serde_json::from_str::<J>(s).ok());
            (k.i64("id"), if k.opt_str("allowed_models").is_some_and(|s| !s.is_empty()) { v.unwrap_or(json!([])) } else { json!([]) })
        })
        .collect();
    let keps: Vec<(i64, J)> = keys
        .iter()
        .filter_map(|k| core::endpoints::key_ids(k.opt_str("endpoints")).map(|ids| (k.i64("id"), json!({"opts": core::endpoints::options(u, &ids), "ids": ids}))))
        .collect();
    let usage: Vec<(i64, J)> = db::q(
        "SELECT key_id, COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage \
         WHERE user_id=? AND month=? AND status<400 GROUP BY key_id",
        &[&uid, &core::month_of(None)],
    )
    .into_iter()
    .filter(|r| r.opt_i64("key_id").is_some())
    .map(|r| (r.i64("key_id"), J::Object(r)))
    .collect();
    let resets: serde_json::Map<String, J> = core::KEY_RESETS.iter().map(|(k, v)| (k.to_string(), json!(crate::ui::msgs::msg(v)))).collect();
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("keys".into(), json_value(J::Array(keys.into_iter().map(J::Object).collect())));
    c.insert("kusage".into(), int_map(usage));
    c.insert("ok".into(), Value::from(ok));
    c.insert("why".into(), Value::from(why));
    c.insert("new_key".into(), new_key.map(Value::from).unwrap_or(Value::from(())));
    c.insert("kstate".into(), int_map(kstate));
    c.insert("mlist".into(), json_value(json!(mlist)));
    c.insert("kmodels".into(), int_map(kmodels));
    c.insert("resets".into(), json_value(J::Object(resets)));
    let (can_create, _why_create, max_keys) = crate::core::geo::key_create_allowed(u);
    c.insert("can_create_keys".into(), Value::from(can_create));
    c.insert("max_keys".into(), max_keys.map(Value::from).unwrap_or(Value::from(())));
    let (eff_geo, eff_conflict) = crate::core::geo::effective_required(Some(u), None);
    c.insert("eff_geo".into(), eff_geo.map(Value::from).unwrap_or(Value::from(())));
    c.insert("eff_conflict".into(), Value::from(eff_conflict));
    c.insert("geos".into(), json_value(J::Array(geos())));
    c.insert("endpoints".into(), json_value(J::Array(crate::core::endpoints::public_json(&ui::public_base(req)))));
    c.insert("ep_opts".into(), json_value(json!(core::endpoints::options(u, &[]))));
    c.insert("keps".into(), int_map(keps));
    let r = ui::render_v(req, "settings/keys.html", Some(u), Some(s), 200, c);
    if new_key.is_some() { no_store(r) } else { r }
}

/// Key-Einstellungen aus dem Formular (eigene Keys und Team-Keys).
pub struct Opts {
    pub required_geo: Option<String>,
    pub ip_allowlist: Option<String>,
    pub expires_at: Option<f64>,
    pub limit_cost: Option<f64>,
    pub limit_tokens: Option<i64>,
    pub limit_reset: String,
    pub rpm: Option<i64>,
    pub tpm: Option<i64>,
    pub allowed_models: Option<String>,
    /// Gewählte Endpoints in Reihenfolge; None = Formular ohne diese Auswahl
    pub endpoints: Option<Vec<i64>>,
    // Strikter No-Failover-Modus: Request bleibt beim gewählten lokalen Anbieter (kein Cloud-Fallback).
    pub no_fallback: bool,
    /// Admin-MCP-Schalter am Key (nur Admins dürfen ihn setzen; Standard aus).
    pub mcp_admin: Option<bool>,
}

const BAD: &str = "Ungültige Eingabe bei Limit/Ablauf (Zahlen > 0)";

/// `num(k)` aus `_key_opts`: leer → None, sonst 0 < f < 1e12.
fn num(f: &Form, k: &str) -> Result<Option<f64>, ()> {
    let v = f.s(k).trim().replace(',', ".").replace('_', "");
    if v.is_empty() {
        return Ok(None);
    }
    let x: f64 = v.parse().map_err(|_| ())?;
    if !(0.0 < x && x < 1e12) {
        return Err(());
    }
    Ok(Some(x))
}

/// Formularfelder → Key-Einstellungen (validiert). Leere Felder = kein Limit.
pub fn key_opts(f: &Form) -> Result<Opts, String> {
    let bad = || BAD.to_string();
    let now = db::now();
    let ev = f.s("expires").trim();
    let mut exp = None;
    if matches!(ev, "1d" | "7d" | "30d" | "90d" | "365d") {
        let n: f64 = ev[..ev.len() - 1].parse().unwrap_or(0.0);
        exp = Some(now + n * 86400.0);
    } else if ev == "date" {
        return Err("Bitte ein Ablaufdatum wählen".into());
    } else if !ev.is_empty() && ev != "keep" {
        // Datum (YYYY-MM-DD): Ablauf am ENDE dieses Tages in der Zeitzone des Nutzers (IANA, DST-sicher)
        let tzs: String = { let t = f.s("tz"); if t.is_empty() { "Europe/Berlin".to_string() } else { t.chars().take(64).collect() } };
        let tz: chrono_tz::Tz = tzs.parse().unwrap_or_else(|_| crate::config::tz());
        let d = NaiveDate::parse_from_str(ev, "%Y-%m-%d").map_err(|_| bad())?;
        let next = d.checked_add_days(Days::new(1)).ok_or_else(bad)?;
        let midnight = next.and_hms_opt(0, 0, 0).ok_or_else(bad)?;
        // Manche Zonen stellen um Mitternacht um: 00:00 gibt es dann zweimal (die erste gilt) oder gar nicht (dann 01:00)
        let t = [midnight, midnight + chrono::Duration::hours(1)].iter().find_map(|m| tz.from_local_datetime(m).earliest()).ok_or_else(bad)?;
        let e = t.timestamp() as f64;
        if e <= now {
            return Err("Ablaufdatum liegt in der Vergangenheit".into());
        }
        exp = Some(e);
    }
    let mut reset = f.s("limit_reset").to_string();
    if reset.is_empty() || !core::KEY_RESETS.iter().any(|(k, _)| *k == reset) {
        reset = "never".into();
    }
    let known: std::collections::HashSet<String> = db::q("SELECT slug FROM models", &[]).iter().map(|r| r.str("slug").to_string()).collect();
    let models: Vec<&str> = f.getlist("models").into_iter().filter(|m| known.contains(*m) || crate::ext::v3::is_service(m)).take(200).collect();
    let o = Opts {
        required_geo: {
            let g = f.s("required_geo");
            if g.trim().is_empty() { None } else { Some(g.trim().to_string()) }
        },
        ip_allowlist: {
            // feat-security: IP-Allowlist streng validieren (ungültige CIDR → klare Fehlermeldung).
            let raw = f.s("ip_allowlist");
            match crate::ext::security_ext::ip::parse_allowlist(raw) {
                Ok(nets) if nets.is_empty() => None,
                Ok(nets) => Some(crate::ext::security_ext::ip::format_allowlist(&nets)),
                Err(e) => return Err(e),
            }
        },
        expires_at: exp,
        limit_cost: num(f, "limit_cost").map_err(|_| bad())?,
        limit_tokens: num(f, "limit_tokens").map_err(|_| bad())?.map(|x| x as i64),
        limit_reset: reset,
        rpm: num(f, "rpm").map_err(|_| bad())?.map(|x| x as i64),
        tpm: num(f, "tpm").map_err(|_| bad())?.map(|x| x as i64),
        allowed_models: if models.is_empty() { None } else { Some(crate::pyjson::dumps_opts(&json!(models), false, false)) },
        endpoints: f.get("endpoint").is_some().then(|| f.getlist("endpoint").into_iter().filter_map(|v| v.trim().parse().ok()).collect()),
        no_fallback: f.get("no_fallback").is_some_and(|v| !v.is_empty()),
        mcp_admin: f.get("mcp_admin").is_some_and(|v| !v.is_empty()).then_some(true),
    };
    if o.rpm.is_some_and(|r| r > 10000) {
        return Err("Rate-Limit max. 10000/min".into());
    }
    if o.tpm.is_some_and(|t| t > 100_000_000) {
        return Err("Token-Limit max. 100.000.000 Tokens/min".into());
    }
    Ok(o)
}

/// Frisch angelegter Key; `raw` darf nur in dieser einen Antwort stehen.
pub struct NewKey {
    pub id: i64,
    pub name: String,
    pub raw: String,
}

/// Legt einen Key für `u` an, auf Wunsch als Team-Key. Err = Meldung für das Formular.
pub fn insert_key(u: &Row, name: &str, default_name: &str, o: &Opts, mgmt: bool, team: Option<i64>) -> Result<NewKey, String> {
    let mut kname: String = name.trim().chars().take(60).collect();
    if kname.is_empty() {
        kname = default_name.into();
    }
    if kname.to_lowercase() == "playground" {
        kname = if team.is_some() { "Playground (Team)" } else { "Playground (eigener)" }.into();
    }
    // Pflicht-Geo des neuen Keys: Nutzer darf nur verschärfen (Admin alles).
    let key_geo = core::geo::check_key_geo_set(u, o.required_geo.as_deref().unwrap_or(""))?.map(str::to_string);
    let eps = core::endpoints::check_key_choice(u, None, o.endpoints.as_deref().unwrap_or_default())?;
    let (_, _, max_keys) = core::geo::key_create_allowed(u);
    let (uid, now, raw) = (u.i64("id"), db::now(), new_api_key());
    let chars: Vec<char> = raw.chars().collect();
    let prefix = format!("{}…{}", chars[..13.min(chars.len())].iter().collect::<String>(), chars[chars.len().saturating_sub(4)..].iter().collect::<String>());
    let failed = || "Key konnte nicht angelegt werden".to_string();
    let mut conn = db::conn().map_err(|_| "Datenbankfehler".to_string())?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_| "Datenbankfehler".to_string())?;
    core::geo::check_key_quota(&tx, uid, max_keys)?;
    let new_id = db::ids::next(&tx, db::ids::Kind::Key).map_err(|_| failed())?;
    // Admin-MCP-Schalter nur für Admin-Nutzer (Formular zeigt ihn nur Admins).
    let mcp_admin_v = if u.str("role") == "admin" && o.mcp_admin == Some(true) { 1i64 } else { 0i64 };
    let id = db::ex_on(
        &tx,
        "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at, updated_at, expires_at, limit_cost, limit_tokens, \
         limit_reset, rpm, tpm, allowed_models, is_mgmt, required_geo, ip_allowlist, endpoints, no_fallback, team_id, mcp_admin) \
         VALUES(?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&new_id, &uid, &kname, &prefix, &hash_key(&raw), &now, &now, &o.expires_at, &o.limit_cost, &o.limit_tokens, &o.limit_reset, &o.rpm, &o.tpm,
          &o.allowed_models, &i64::from(mgmt), &key_geo, &o.ip_allowlist, &eps, &i64::from(o.no_fallback), &team, &mcp_admin_v],
    )
    .map_err(|_| failed())?;
    tx.commit().map_err(|_| failed())?;
    Ok(NewKey { id, name: kname, raw })
}

/// POST /keys, /settings/keys
pub async fn key_create(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    // Key-Erstellungs-Regel (ent-pol): Selbstbedienung/Abteilung + max_keys.
    if let Err(e) = crate::core::geo::check_key_create(&u) {
        return go("/settings/keys", None, Some(&e));
    }
    // Key-Obergrenze: check_key_create gilt bereits (Admin-Einstellung max_keys_per_user +
    // Abteilungs-Maxima, Admin unbegrenzt). Keine feste Zusatzgrenze hier – sonst würde ein
    // höher konfiguriertes Limit (z. B. 100) still bei 25 gekappt (P2 #13).
    let o = match key_opts(&f) {
        Ok(o) => o,
        Err(bad) => return go("/settings/keys", None, Some(&bad)),
    };
    let mgmt = f.get("is_mgmt").is_some_and(|v| !v.is_empty());
    let new = match insert_key(&u, f.s("name"), "Key", &o, mgmt, None) {
        Ok(k) => k,
        Err(e) => return go("/settings/keys", None, Some(&e)),
    };
    let detail = if mgmt { json!({"name": new.name, "mgmt": true}) } else { json!({"name": new.name}) };
    db::audit("key_create", detail, Some(uid));
    render_keys(&req, &u, &s, Some(&new.raw))
}

/// POST /settings/keys/{kid}/edit
pub async fn key_edit(req: ReqInfo, Path(kid): Path<String>, body: Bytes) -> Response {
    let Ok(kid) = kid.parse::<i64>() else {
        return super::json_resp(422, &json!({"detail": [{"type": "int_parsing", "loc": ["path", "kid"], "msg": "Input should be a valid integer, unable to parse string as an integer", "input": kid}]}));
    };
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let Some(k) = db::q1("SELECT * FROM api_keys WHERE id=? AND user_id=? AND name!='Playground'", &[&kid, &uid]) else {
        return go("/settings/keys", None, Some("Key nicht gefunden"));
    };
    let mut o = match key_opts(&f) {
        Ok(o) => o,
        Err(bad) => return go("/settings/keys", None, Some(&bad)),
    };
    if f.s("expires") == "keep" {
        o.expires_at = k.opt_f64("expires_at");
    }
    let cur_eps = k.opt_str("endpoints");
    let eps = match &o.endpoints {
        None => cur_eps.map(str::to_string),
        Some(ids) => match core::endpoints::check_key_choice(&u, cur_eps, ids) {
            Ok(v) => v,
            Err(e) => return go("/settings/keys", None, Some(&e)),
        },
    };
    // Kandidat 6: Bei gesperrter Selbstbedienung keine Verbesserungen im UI-Edit (Limit/Ablauf/RPM/TPM
    // höher/ohne, Ablauf später/entfernt). Sperren/Verschärfen und Umbenennen bleiben erlaubt.
    {
        let (allowed, _m, _mx) = crate::core::geo::key_create_allowed(&u);
        if !allowed {
            let improves = |cur: Option<f64>, want: Option<f64>| match (cur, want) {
                (Some(c), Some(w)) => w > c,
                (Some(_), None) => true,
                _ => false,
            };
            let better = improves(k.opt_f64("limit_cost"), o.limit_cost)
                || improves(k.opt_f64("expires_at").filter(|e| *e != 0.0), o.expires_at)
                || improves(k.opt_i64("limit_tokens").map(|v| v as f64), o.limit_tokens.map(|v| v as f64))
                || improves(k.opt_i64("rpm").map(|v| v as f64), o.rpm.map(|v| v as f64))
                || improves(k.opt_i64("tpm").map(|v| v as f64), o.tpm.map(|v| v as f64))
                // F-02: limit_reset-Verbesserung (never → daily u. a.) im Lock sperren;
                // nur Verschlechterung (→ never) und Gleichstand sind erlaubt.
                || crate::ext::api_extra::keys_write::reset_improves(
                    crate::ext::api_extra::keys_write::normalize_reset(k.opt_str("limit_reset")),
                    crate::ext::api_extra::keys_write::normalize_reset(Some(o.limit_reset.as_str())),
                )
                // feat-security: IP-Allowlist im Lock nicht lockern (entfernen/erweitern verboten,
                // verschärfen erlaubt). Ein Eintrag mehr = Erweiterung.
                || crate::ext::security_ext::ip::allowlist_relaxed(k.opt_str("ip_allowlist").unwrap_or(""), o.ip_allowlist.as_deref().unwrap_or(""))
                // allowed_models im Lock nicht lockern (leeren = alle erlaubt oder neue Modelle hinzufügen verboten).
                || models_relaxed(k.opt_str("allowed_models"), o.allowed_models.as_deref())
                // no_fallback im Lock nicht abschalten.
                || (k.opt_i64("no_fallback").unwrap_or(0) != 0 && !o.no_fallback)
                || core::endpoints::key_choice_relaxed(cur_eps, eps.as_deref())
                // required_geo im Lock nicht lockern oder entfernen.
                || core::geo::key_geo_relaxed(k.opt_str("required_geo").unwrap_or(""), o.required_geo.as_deref().unwrap_or(""));
            if better {
                return go("/settings/keys", None, Some("Key-Selbstbedienung ist gesperrt – Limits, Ablauf, erlaubte Modelle, Geo-Bindung, Endpoints, No-Fallback und IP-Allowlist kann nur ein Admin lockern"));
            }
        }
    }
    let nm_in: String = f.s("name").trim().chars().take(60).collect();
    let name = if f.s("name").trim().to_lowercase() != "playground" {
        if nm_in.is_empty() { k.str("name").to_string() } else { nm_in }
    } else {
        k.str("name").to_string()
    };
    let key_geo: Option<String> = match crate::core::geo::check_key_geo_set(&u, o.required_geo.as_deref().unwrap_or("")) {
        Ok(g) => g.map(str::to_string),
        Err(e) => return go("/settings/keys", None, Some(&e)),
    };
    let mcp_admin_v = if u.str("role") == "admin" {
        if o.mcp_admin == Some(true) { 1i64 } else { 0i64 }
    } else {
        k.i64("mcp_admin")
    };
    db::ex(
        "UPDATE api_keys SET name=?, expires_at=?, limit_cost=?, limit_tokens=?, limit_reset=?, rpm=?, tpm=?, allowed_models=?, updated_at=?, required_geo=?, ip_allowlist=?, endpoints=?, no_fallback=?, mcp_admin=? WHERE id=?",
        &[&name, &o.expires_at, &o.limit_cost, &o.limit_tokens, &o.limit_reset, &o.rpm, &o.tpm, &o.allowed_models, &db::now(), &key_geo, &o.ip_allowlist, &eps, &i64::from(o.no_fallback), &mcp_admin_v, &kid],
    );
    db::audit("key_edit", json!({"id": kid}), Some(uid));
    go("/settings/keys", Some("Key gespeichert"), None)
}

fn kid_of(kid: &str) -> Result<i64, Response> {
    kid.parse::<i64>().map_err(|_| {
        super::json_resp(422, &json!({"detail": [{"type": "int_parsing", "loc": ["path", "kid"], "msg": "Input should be a valid integer, unable to parse string as an integer", "input": kid}]}))
    })
}

/// True, wenn `want` die bestehende `allowed_models`-Einschränkung lockert (z. B. leert oder Einträge ergänzt).
fn models_relaxed(cur_raw: Option<&str>, want_raw: Option<&str>) -> bool {
    let parse = |raw: Option<&str>| -> Vec<String> {
        raw.and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let cur = parse(cur_raw);
    if cur.is_empty() {
        return false; // bisher unbeschränkt → jedes neue Set verschärft höchstens
    }
    let want = parse(want_raw);
    if want.is_empty() {
        return true; // Einschränkung komplett entfernt
    }
    let cur_set: std::collections::HashSet<&str> = cur.iter().map(String::as_str).collect();
    want.iter().any(|w| !cur_set.contains(w.as_str()))
}

/// POST /keys/{kid}/toggle, /settings/keys/{kid}/toggle
pub async fn key_toggle(req: ReqInfo, Path(kid): Path<String>, body: Bytes) -> Response {
    let kid = match kid_of(&kid) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(k) = db::q1("SELECT * FROM api_keys WHERE id=? AND user_id=? AND name!='Playground'", &[&kid, &u.i64("id")]) else {
        return go("/settings/keys", None, Some("Key nicht gefunden"));
    };
    if !k.bool("active") {
        if k.bool("admin_disabled") {
            return go("/settings/keys", None, Some("Dieser Key wurde von einem Admin gesperrt"));
        }
        if k.bool("team_disabled") {
            return go("/settings/keys", None, Some("Dieser Key wurde von einem Team-Admin gesperrt"));
        }
        if k.bool("org_disabled") {
            return go("/settings/keys", None, Some("Dieser Key wurde von deiner Organisation gesperrt"));
        }
        let (allowed, _, _) = crate::core::geo::key_create_allowed(&u);
        if !allowed {
            return go("/settings/keys", None, Some("Key-Selbstbedienung ist gesperrt – Reaktivierung nur durch einen Admin"));
        }
    }
    db::ex("UPDATE api_keys SET active=1-active WHERE id=? AND user_id=? AND name!='Playground'", &[&kid, &u.i64("id")]);
    go("/settings/keys", Some("Key umgeschaltet"), None)
}

/// POST /keys/{kid}/delete, /settings/keys/{kid}/delete
pub async fn key_delete(req: ReqInfo, Path(kid): Path<String>, body: Bytes) -> Response {
    let kid = match kid_of(&kid) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    db::ex("DELETE FROM api_keys WHERE id=? AND user_id=? AND name!='Playground'", &[&kid, &u.i64("id")]);
    db::audit("key_delete", json!({"id": kid}), Some(u.i64("id")));
    go("/settings/keys", Some("Key gelöscht"), None)
}
