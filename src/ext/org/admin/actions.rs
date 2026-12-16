//! Aktionen für /admin/org: Abteilungen anlegen/bearbeiten/löschen, Mitglieder, Abteilungsrollen, Einstellung.

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::json;

use super::{fget, fstr, opt_cost, opt_tokens, warn_pct};
use crate::db::{self, RowExt};
use crate::ext::org::{budget, model};
use crate::ui::{ReqInfo, go, need_user};

type Form = Vec<(String, String)>;

fn guard(req: &ReqInfo, f: &Form) -> Result<crate::db::Row, Response> {
    match need_user(req, true, fget(f, "csrf")) {
        Ok((u, _s)) => Ok(u),
        Err(e) => Err(e),
    }
}

fn ok(msg: &str) -> Response {
    go("/admin/org", Some(msg), None)
}

fn err(msg: &str) -> Response {
    go("/admin/org", None, Some(msg))
}

fn parent_of(f: &Form) -> Result<Option<i64>, String> {
    let t = fstr(f, "parent_id");
    let t = t.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<i64>().map(Some).map_err(|_| "Übergeordnete Abteilung ungültig".to_string())
}

fn clean_cc(f: &Form) -> Option<String> {
    let s: String = fstr(f, "cost_center").chars().filter(|c| !c.is_control()).take(40).collect();
    let s = s.trim();
    if s.is_empty() { None } else { Some(s.to_string()) }
}

/// Modell-Regeln aus dem Formular lesen (Mehrfachauswahl + Muster-Textfelder) und validieren.
/// Feldnamen: `allowed_models`/`blocked_models` (Auswahl) + `allowed_models_text`/`blocked_models_text` (Muster).
type DeptRules = (Option<String>, Option<String>, Option<String>);

/// Geo-/Key-Regeln einer Abteilung aus dem Formular: (required_geo, keys_self_service, max_keys).
type DeptGeo = (Option<String>, Option<String>, Option<i64>);

fn dept_geo_rules(f: &Form) -> Result<DeptGeo, String> {
    let g = fstr(f, "required_geo");
    let gt = g.trim().to_lowercase();
    let geo: Option<String> = if gt.is_empty() {
        None
    } else if let Some(x) = crate::core::geo::norm(&gt) {
        Some(x.to_string())
    } else {
        return Err(format!("Unbekannte Datenresidenz „{g}“"));
    };
    let kss_raw = fstr(f, "keys_self_service_dept");
    let kss_t = kss_raw.trim();
    let kss: Option<String> = if kss_t.is_empty() { None } else if matches!(kss_t, "0" | "1") { Some(kss_t.to_string()) } else { return Err("Keys-Selbstbedienung: erlauben, verbieten oder erben wählen".into()) };
    let mk_raw = fstr(f, "max_keys_dept");
    let mk_t = mk_raw.trim();
    let mk: Option<i64> = if mk_t.is_empty() {
        None
    } else if let Ok(n) = mk_t.parse::<i64>() {
        if !(1..=10000).contains(&n) {
            return Err("Max. Keys je Abteilung muss zwischen 1 und 10000 liegen (leer = erben)".into());
        }
        Some(n)
    } else {
        return Err("Max. Keys je Abteilung muss eine ganze Zahl sein (leer = erben)".into());
    };
    Ok((geo, kss, mk))
}

fn dept_rules(f: &Form) -> Result<DeptRules, String> {
    let mut allow_raw: Vec<String> = f.iter().filter(|(k, _)| k == "allowed_models").map(|(_, v)| v.clone()).filter(|v| !v.is_empty()).collect();
    allow_raw.extend(crate::core::models::parse_patterns(&fstr(f, "allowed_models_text")));
    let allow = crate::core::models::validate_patterns(&allow_raw)?;
    let mut block_raw: Vec<String> = f.iter().filter(|(k, _)| k == "blocked_models").map(|(_, v)| v.clone()).filter(|v| !v.is_empty()).collect();
    block_raw.extend(crate::core::models::parse_patterns(&fstr(f, "blocked_models_text")));
    let block = crate::core::models::validate_patterns(&block_raw)?;
    let mut tiers: Vec<&str> = vec!["standard"];
    for (k, v) in f.iter().filter(|(k, _)| k == "allowed_tiers") {
        let _ = k;
        if matches!(v.as_str(), "flex" | "fast" | "ultrafast") && !tiers.contains(&v.as_str()) {
            tiers.push(v.as_str());
        }
    }
    let tiers_v: Option<String> = if tiers.len() > 1 || f.iter().any(|(k, _)| k == "allowed_tiers") {
        Some(serde_json::json!(tiers).to_string())
    } else {
        None
    };
    Ok((
        crate::core::models::patterns_json(&allow),
        crate::core::models::patterns_json(&block),
        tiers_v,
    ))
}

/// POST /admin/org/depts
pub async fn dept_create(req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let parent = match parent_of(&f) {
        Ok(p) => p,
        Err(e) => return err(&e),
    };
    let (dallow, dblock, dtiers) = match dept_rules(&f) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    let (dgeo, dkss, dmk) = match dept_geo_rules(&f) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    match model::create(&fstr(&f, "name"), parent, clean_cc(&f).as_deref()) {
        Ok(id) => {
            db::ex(
                "UPDATE departments SET allowed_models=?, blocked_models=?, allowed_tiers=?, required_geo=?, keys_self_service=?, max_keys_per_user=? WHERE id=?",
                &[&dallow, &dblock, &dtiers, &dgeo, &dkss, &dmk, &id],
            );
            crate::core::models::invalidate_rule_cache();
            crate::proxy::models::invalidate();
            crate::pages::cache::invalidate();
            db::audit("org_dept_create", json!({"dept": id}), Some(u.i64("id")));
            ok("Abteilung angelegt")
        }
        Err(e) => err(&e),
    }
}

/// POST /admin/org/depts/{id} – Name, Eltern, Kostenstelle und Budget.
pub async fn dept_update(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(dept) = model::get(id) else {
        return err("Abteilung nicht gefunden");
    };
    let Some(name) = model::clean_name(&fstr(&f, "name")) else {
        return err("Name fehlt oder ist ungültig");
    };
    let parent = match parent_of(&f) {
        Ok(p) => p,
        Err(e) => return err(&e),
    };
    // erst alles prüfen, dann schreiben (kein halbes Speichern bei ungültigem Budget)
    let cost = match opt_cost(&fstr(&f, "monthly_cost_limit")) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    let tokens = match opt_tokens(&fstr(&f, "monthly_token_limit")) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    let warn = match warn_pct(&fstr(&f, "budget_warn_pct"), dept.i64("budget_warn_pct")) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    let (dallow, dblock, dtiers) = match dept_rules(&f) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    let (dgeo, dkss, dmk) = match dept_geo_rules(&f) {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    if let Err(e) = model::set_parent(id, parent) {
        return err(&e);
    }
    db::ex(
        "UPDATE departments SET name=?, cost_center=?, monthly_cost_limit=?, monthly_token_limit=?, budget_warn_pct=?, allowed_models=?, blocked_models=?, allowed_tiers=?, required_geo=?, keys_self_service=?, max_keys_per_user=? WHERE id=?",
        &[&name, &clean_cc(&f), &cost, &tokens, &warn, &dallow, &dblock, &dtiers, &dgeo, &dkss, &dmk, &id],
    );
    budget::invalidate();
    crate::core::models::invalidate_rule_cache();
    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    db::audit("org_dept_update", json!({"dept": id}), Some(u.i64("id")));
    ok("Abteilung gespeichert")
}

/// POST /admin/org/depts/{id}/delete
pub async fn dept_delete(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if model::get(id).is_none() {
        return err("Abteilung nicht gefunden");
    }
    model::delete(id);
    db::audit("org_dept_delete", json!({"dept": id}), Some(u.i64("id")));
    ok("Abteilung gelöscht")
}

fn resolve_user(f: &Form) -> Option<i64> {
    if let Some(uid) = fget(f, "user_id").and_then(|v| v.trim().parse::<i64>().ok()).filter(|v| *v > 0)
        && db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_some()
    {
        return Some(uid);
    }
    let email = fstr(f, "email").trim().to_lowercase();
    if email.is_empty() {
        return None;
    }
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|r| r.i64("id"))
}

/// POST /admin/org/depts/{id}/members – Nutzer per Auswahl (user_id) oder E-Mail zuordnen.
pub async fn member_add(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if model::get(id).is_none() {
        return err("Abteilung nicht gefunden");
    }
    let Some(uid) = resolve_user(&f) else {
        return err("Nutzer nicht gefunden – Auswahl oder E-Mail prüfen");
    };
    model::set_user_dept(uid, Some(id), "manual");
    db::audit("org_member_add", json!({"dept": id, "user": uid}), Some(u.i64("id")));
    ok("Nutzer zugeordnet")
}

/// POST /admin/org/depts/{id}/members/remove
pub async fn member_remove(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(uid) = resolve_user(&f) else {
        return err("Nutzer nicht gefunden");
    };
    let cur = db::q1("SELECT department_id FROM users WHERE id=?", &[&uid]).and_then(|r| r.opt_i64("department_id"));
    if cur != Some(id) {
        return err("Dieser Nutzer ist nicht in dieser Abteilung");
    }
    model::set_user_dept(uid, None, "manual");
    db::audit("org_member_remove", json!({"dept": id, "user": uid}), Some(u.i64("id")));
    ok("Nutzer entfernt")
}

/// POST /admin/org/roles – Abteilungsrolle vergeben (Quelle wird `manual`).
pub async fn role_add(req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (Some(uid), Some(did)) = (
        fget(&f, "user_id").and_then(|v| v.trim().parse::<i64>().ok()),
        fget(&f, "department_id").and_then(|v| v.trim().parse::<i64>().ok()),
    ) else {
        return err("Nutzer und Abteilung wählen");
    };
    let role = fstr(&f, "role");
    if !matches!(role.as_str(), "manager" | "viewer") {
        return err("Rolle muss Abteilungs-Admin oder Kosten ansehen sein");
    }
    if db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_none() || model::get(did).is_none() {
        return err("Nutzer oder Abteilung nicht gefunden");
    }
    db::ex(
        "INSERT INTO dept_roles(user_id, department_id, role, source, created_at) VALUES(?,?,?,'manual',?) \
         ON CONFLICT(user_id, department_id, role) DO UPDATE SET source='manual'",
        &[&uid, &did, &role, &db::now()],
    );
    db::audit("org_role_add", json!({"user": uid, "dept": did, "role": role}), Some(u.i64("id")));
    ok("Abteilungsrolle vergeben")
}

/// POST /admin/org/roles/delete – nur `source='manual'`; IdP-Rollen bleiben (Pill „aus IdP“).
pub async fn role_delete(req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (Some(uid), Some(did)) = (
        fget(&f, "user_id").and_then(|v| v.trim().parse::<i64>().ok()),
        fget(&f, "department_id").and_then(|v| v.trim().parse::<i64>().ok()),
    ) else {
        return err("Nutzer und Abteilung wählen");
    };
    let role = fstr(&f, "role");
    let Some(row) = db::q1("SELECT source FROM dept_roles WHERE user_id=? AND department_id=? AND role=?", &[&uid, &did, &role]) else {
        return err("Rolle nicht gefunden");
    };
    if row.str("source") != "manual" {
        return err("Diese Rolle kommt vom Identitätsanbieter und kann hier nicht gelöscht werden");
    }
    db::ex("DELETE FROM dept_roles WHERE user_id=? AND department_id=? AND role=? AND source='manual'", &[&uid, &did, &role]);
    db::audit("org_role_delete", json!({"user": uid, "dept": did, "role": role}), Some(u.i64("id")));
    ok("Abteilungsrolle entfernt")
}

/// POST /admin/org/settings – Einzelauswertung (`org_user_detail`) an/aus.
pub async fn settings_save(req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let u = match guard(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let on = fget(&f, "org_user_detail").is_some_and(|v| !v.is_empty());
    let min = match fget(&f, "org_min_group").map(str::trim) {
        None | Some("") => 3,
        Some(v) => match v.parse::<i64>() {
            Ok(n) if (0..=1000).contains(&n) => n,
            _ => return err("Mindestgröße: ganze Zahl von 0 bis 1000"),
        },
    };
    db::set_setting("org_user_detail", if on { "1" } else { "0" });
    db::set_setting("org_min_group", &min.to_string());
    db::audit("org_settings", json!({"org_user_detail": on, "org_min_group": min}), Some(u.i64("id")));
    ok("Einstellungen gespeichert")
}
