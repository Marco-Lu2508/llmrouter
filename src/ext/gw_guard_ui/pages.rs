//! Admin-/Settings-Seiten der Guardrails (Port von admin_guardrails*, settings_guardrails*, `_own_scope`).
use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::response::Response;
use serde_json::{Value, json};

use super::{eff_value, fget, fstr, form_cfg, raw_row, render_page, scope_label, stats};
use crate::db::{self, RowExt};
use crate::ext::gw_guard::check::moderation_provider;
use crate::ext::gw_guard::config::{effective, parent_effective};
use crate::ext::gw_guard::store;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

fn rows_json(rows: Vec<db::Row>) -> Value {
    Value::Array(rows.into_iter().map(Value::Object).collect())
}

/// GET /admin/guardrails
pub async fn admin_guardrails(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows = Vec::new();
    for r in db::q("SELECT * FROM guardrails WHERE scope!='global' ORDER BY updated_at DESC", &[]) {
        let scope = r.str("scope").to_string();
        if let Some(mut x) = raw_row(&scope) {
            let (label, uid) = scope_label(&scope);
            x.insert("label".into(), json!(label));
            x.insert("uid".into(), json!(uid));
            rows.push(Value::Object(x));
        }
    }
    let users = db::q("SELECT id, email FROM users ORDER BY email", &[]);
    let keys = db::q(
        "SELECT k.id, k.name, k.prefix, u.email FROM api_keys k JOIN users u ON u.id=k.user_id \
         WHERE COALESCE(k.name,'')!='Playground' ORDER BY u.email, k.id",
        &[],
    );
    let events = db::q(
        "SELECT e.*, u.email FROM guardrail_events e LEFT JOIN users u ON u.id=e.user_id ORDER BY e.id DESC LIMIT 50",
        &[],
    );
    let provs = db::q(
        "SELECT id, name, label, base_url, owner_user_id FROM providers WHERE type='openai' AND enabled=1 \
         AND via_id IS NULL AND owner_user_id IS NULL ORDER BY name",
        &[],
    );
    let auto = moderation_provider(None);
    let glob = raw_row("global").map(Value::Object).unwrap_or_else(|| json!({"cfg": {}}));
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("glob".into(), glob);
    c.insert("rows".into(), Value::Array(rows));
    c.insert("users".into(), rows_json(users));
    c.insert("keys".into(), rows_json(keys));
    c.insert("events".into(), rows_json(events));
    c.insert("stats".into(), Value::Object(stats(None)));
    c.insert("provs".into(), rows_json(provs));
    c.insert("mod_setting".into(), json!(db::get_setting("gw_moderation_provider")));
    c.insert("mod_auto".into(), auto.map(|a| json!(a.str("name"))).unwrap_or(Value::Null));
    c.insert("eff".into(), eff_value(&effective(None, None)));
    render_page(&req, "admin_guardrails.html", &u, &s, c)
}

/// POST /admin/guardrails/save
pub async fn admin_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut scope = fstr(&f, "scope").trim().to_string();
    if scope == "new" {
        let typ = fstr(&f, "target");
        if typ.starts_with("user:") || typ.starts_with("key:") {
            scope = typ;
        }
    }
    let (typ, sid) = scope.split_once(':').unwrap_or((scope.as_str(), ""));
    if scope != "global" {
        let digits = !sid.is_empty() && sid.chars().all(|c| c.is_ascii_digit());
        if !matches!(typ, "user" | "key") || !digits {
            return ui::go("/admin/guardrails", None, Some("Bitte einen Nutzer oder Key wählen"));
        }
        let tbl = if typ == "user" { "users" } else { "api_keys" };
        let id: i64 = sid.parse().unwrap_or(-1);
        if db::q1(&format!("SELECT 1 FROM {tbl} WHERE id=?"), &[&id]).is_none() {
            return ui::go("/admin/guardrails", None, Some("Nutzer/Key nicht gefunden"));
        }
    }
    store::save(&scope, &form_cfg(&f), true, Some(u.i64("id")));
    db::audit("guardrails_save", json!({"scope": scope}), Some(u.i64("id")));
    ui::go("/admin/guardrails", Some("Guardrails gespeichert"), None)
}

/// POST /admin/guardrails/delete
pub async fn admin_delete(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let scope = fstr(&f, "scope");
    if !scope.is_empty() && scope != "global" {
        store::delete(&scope);
        db::audit("guardrails_delete", json!({"scope": scope}), Some(u.i64("id")));
    }
    ui::go("/admin/guardrails", Some("Override entfernt"), None)
}

/// POST /admin/guardrails/moderation
pub async fn admin_mod(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    if let Err(e) = ui::need_user(&req, true, fget(&f, "csrf")) {
        return e;
    }
    let name = fstr(&f, "provider").trim().to_string();
    if !name.is_empty()
        && db::q1("SELECT 1 FROM providers WHERE name=? AND type='openai' AND owner_user_id IS NULL", &[&name]).is_none()
    {
        return ui::go("/admin/guardrails", None, Some("Provider nicht gefunden (nur öffentliche OpenAI-Provider)"));
    }
    db::set_setting("gw_moderation_provider", &name);
    ui::go("/admin/guardrails", Some("Moderations-Provider gespeichert"), None)
}

/// Gehört die Ebene dem Nutzer (eigene Nutzer-Ebene oder eigener Key)?
fn own_scope(uid: i64, scope: &str) -> bool {
    let (typ, sid) = scope.split_once(':').unwrap_or((scope, ""));
    match typ {
        "user" => sid == uid.to_string(),
        "key" if !sid.is_empty() && sid.chars().all(|c| c.is_ascii_digit()) => {
            let kid: i64 = sid.parse().unwrap_or(-1);
            db::q1("SELECT 1 FROM api_keys WHERE id=? AND user_id=?", &[&kid, &uid]).is_some()
        }
        _ => false,
    }
}

/// GET /settings/guardrails
pub async fn settings_guardrails(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let keys = db::q(
        "SELECT id, name, prefix, active FROM api_keys WHERE user_id=? AND COALESCE(name,'')!='Playground' ORDER BY id",
        &[&uid],
    );
    let me_scope = format!("user:{uid}");
    let mut krows = Vec::new();
    for k in keys {
        let sc = format!("key:{}", k.i64("id"));
        krows.push(json!({
            "k": Value::Object(k.clone()),
            "raw": raw_row(&sc).map(Value::Object).unwrap_or(Value::Null),
            "parent": eff_value(&parent_effective(&sc, Some(uid))),
            "eff": eff_value(&effective(Some(&u), Some(&k))),
            "scope": sc,
        }));
    }
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("mine".into(), raw_row(&me_scope).map(Value::Object).unwrap_or(Value::Null));
    c.insert("parent".into(), eff_value(&parent_effective(&me_scope, Some(uid))));
    c.insert("me_scope".into(), json!(me_scope));
    c.insert("eff".into(), eff_value(&effective(Some(&u), None)));
    c.insert("krows".into(), Value::Array(krows));
    c.insert("stats".into(), Value::Object(stats(Some(uid))));
    render_page(&req, "settings_guardrails.html", &u, &s, c)
}

/// POST /settings/guardrails/save
pub async fn settings_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let scope = fstr(&f, "scope");
    if !own_scope(u.i64("id"), &scope) {
        return ui::go("/settings/guardrails", None, Some("Nicht erlaubt"));
    }
    if raw_row(&scope).is_some_and(|r| r.get("by_admin").and_then(Value::as_bool) == Some(true)) {
        return ui::go("/settings/guardrails", None, Some("Diese Einstellung hat der Admin festgelegt"));
    }
    store::save(&scope, &form_cfg(&f), false, Some(u.i64("id")));
    ui::go("/settings/guardrails", Some("Guardrails gespeichert – sie verschärfen die Vorgaben des Admins"), None)
}

/// POST /settings/guardrails/delete
pub async fn settings_delete(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let scope = fstr(&f, "scope");
    let cur = raw_row(&scope);
    let by_admin = cur.as_ref().is_some_and(|r| r.get("by_admin").and_then(Value::as_bool) == Some(true));
    if !own_scope(u.i64("id"), &scope) || cur.is_none() || by_admin {
        return ui::go("/settings/guardrails", None, Some("Nicht erlaubt"));
    }
    store::delete(&scope);
    ui::go("/settings/guardrails", Some("Eigene Guardrails entfernt"), None)
}
