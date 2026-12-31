//! Admin-Oberfläche für Identitätsanbieter: /admin/idp (Liste, Anlegen, Bearbeiten, Testen, Löschen).
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{Value, json};

use super::presets;
use super::{Idp, by_id, lines, list, valid_slug};
use crate::db::{self, Row, RowExt};
use crate::security::{self, Session};
use crate::state::AppState;
use crate::ui::{self, ReqInfo, go, render};

type Form = [(String, String)];
fn fget<'a>(f: &'a Form, k: &str) -> Option<&'a str> { f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str()) }
fn fstr(f: &Form, k: &str) -> String { fget(f, k).unwrap_or("").to_string() }
fn admin_guard(req: &ReqInfo, form: Option<&Form>) -> Result<(Row, Session), axum::response::Response> {
    let csrf = form.and_then(|f| fget(f, "csrf"));
    ui::need_user(req, true, csrf)
}

fn form_of(body: &Bytes) -> Vec<(String, String)> {
    ui::req::parse_urlencoded(body.as_ref())
}

fn user_count(idp_id: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM user_identities WHERE idp_id=?", &[&idp_id]).map(|r| r.i64("n")).unwrap_or(0)
}

fn last_login(idp_id: i64) -> Option<f64> {
    db::q1("SELECT MAX(last_login_at) m FROM user_identities WHERE idp_id=?", &[&idp_id]).and_then(|r| {
        match r.get("m") {
            Some(Value::Number(n)) => n.as_f64(),
            _ => None,
        }
    })
}

fn list_ctx() -> Row {
    let mut rows: Vec<Value> = vec![];
    for i in list(false) {
        let mut j = i.public_json();
        if let Value::Object(m) = &mut j {
            m.insert("users".into(), json!(user_count(i.id)));
            m.insert("last_login".into(), last_login(i.id).map(|t| json!(t)).unwrap_or(Value::Null));
            if let Some(p) = presets::LIST.iter().find(|(k, p, _, _)| *k == i.kind && *p == i.preset) {
                m.insert("preset_label".into(), json!(p.2));
            }
        }
        rows.push(j);
    }
    let mut ctx = Row::new();
    ctx.insert("rows".into(), Value::Array(rows));
    ctx.insert("presets".into(), presets::as_json());
    ctx.insert("password_login".into(), json!(db::get_setting("password_login") != "0"));
    ctx.insert("password_login_allowed".into(), json!(super::password_login_allowed()));
    ctx.insert("has_provider".into(), json!(!list(true).is_empty()));
    ctx.insert("hint".into(), json!(hint_text()));
    ctx
}

fn hint_text() -> String {
    presets::LIST.iter().map(|(_, _, l, h)| format!("{l}: {h}")).collect::<Vec<_>>().join(" · ")
}

/// GET /admin/idp
async fn list_page(req: ReqInfo) -> Response {
    let (u, s) = match admin_guard(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    render(&req, "ext/idp/admin_list.html", Some(&u), Some(&s), 200, list_ctx())
}

/// POST /admin/idp – neuer Anbieter (Typ+Vorlage, Name, Kurzname). → Bearbeiten-Seite.
async fn create_page(req: ReqInfo, body: Bytes) -> Response {
    let f = form_of(&body);
    let (u, _s) = match admin_guard(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let kind = fstr(&f, "kind");
    let preset = fstr(&f, "preset");
    let label = fstr(&f, "label");
    let slug = fstr(&f, "slug");
    if !valid_slug(&slug) {
        return go("/admin/idp", None, Some("Kurzname nur a–z, 0–9 und -, höchstens 40 Zeichen"));
    }
    match super::create(&kind, &preset, &label, &slug) {
        Ok(id) => {
            db::audit("idp_create", json!({"idp": id, "kind": kind, "preset": preset, "label": label}), Some(u.i64("id")));
            go(&format!("/admin/idp/{id}"), Some("Anbieter angelegt – jetzt Einstellungen eintragen"), None)
        }
        Err(e) => go("/admin/idp", None, Some(&e)),
    }
}

/// POST /admin/idp/password-login – Einstellung „Passwort-Login für Nicht-Admins erlauben“.
async fn password_login_save(req: ReqInfo, body: Bytes) -> Response {
    let f = form_of(&body);
    let (u, _s) = match admin_guard(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let on = fget(&f, "password_login").is_some();
    db::set_setting("password_login", if on { "1" } else { "0" });
    db::audit("idp_password_login", json!({"password_login": on}), Some(u.i64("id")));
    go("/admin/idp", Some("Einstellung gespeichert"), None)
}

fn preset_hint(idp: &Idp) -> String {
    presets::LIST.iter().find(|(k, p, _, _)| *k == idp.kind && *p == idp.preset).map(|(_, _, _, h)| h.to_string()).unwrap_or_default()
}

fn edit_ctx(req: &ReqInfo, idp: &Idp) -> Row {
    let mut ctx = Row::new();
    let base = ui::public_base(req);
    let redirect_uri = if idp.kind == "oidc" {
        format!("{}/auth/oidc/{}/callback", base.trim_end_matches('/'), idp.slug)
    } else {
        String::new()
    };
    ctx.insert("i".into(), idp.public_json());
    ctx.insert("preset_hint".into(), json!(preset_hint(idp)));
    ctx.insert("redirect_uri".into(), json!(redirect_uri));
    ctx.insert("ldap_status".into(), super::ldap::status_json(idp));
    ctx.insert("scim_status".into(), super::scim::status_json(idp));
    ctx.insert("base_url".into(), json!(base));
    // ohne feste öffentliche URL käme die Callback-Adresse aus dem Host-Header → Warnung im Formular
    ctx.insert("public_url_missing".into(), json!(crate::db::get_setting("public_url").trim().is_empty()));
    ctx
}

/// GET /admin/idp/{id}
async fn edit_page(req: ReqInfo, Path(id): Path<i64>) -> Response {
    let (u, s) = match admin_guard(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(idp) = by_id(id) else {
        return go("/admin/idp", None, Some("Anbieter nicht gefunden"));
    };
    render(&req, "ext/idp/admin_edit.html", Some(&u), Some(&s), 200, edit_ctx(&req, &idp))
}

fn parse_domains(raw: &str) -> Result<String, String> {
    let mut out: Vec<String> = vec![];
    for part in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let d = part.trim().trim_start_matches('@').to_lowercase();
        if d.is_empty() { continue; }
        if !is_domain(&d) {
            return Err(format!("Ungültige Domain „{d}“ (Beispiel: firma.de)"));
        }
        out.push(d);
    }
    if out.len() > 50 { return Err("Höchstens 50 Domains".into()); }
    Ok(out.join(", "))
}

fn is_domain(d: &str) -> bool {
    let parts: Vec<&str> = d.split('.').collect();
    parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && p.len() <= 63 && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}

fn parse_bool(f: &[(String, String)], k: &str) -> bool {
    fget(f, k).is_some_and(|v| !v.is_empty() && v != "0")
}

fn bounded_int(f: &[(String, String)], k: &str, default: i64, lo: i64, hi: i64, name: &str) -> Result<i64, String> {
    let raw = fstr(f, k);
    let raw = raw.trim();
    if raw.is_empty() { return Ok(default); }
    let v: i64 = raw.parse().map_err(|_| format!("{name} muss eine ganze Zahl sein"))?;
    if v < lo || v > hi {
        return Err(format!("{name} muss zwischen {lo} und {hi} liegen"));
    }
    Ok(v)
}

/// POST /admin/idp/{id} – speichern.
async fn save_page(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = form_of(&body);
    let (u, _s) = match admin_guard(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let admin_uid = u.i64("id");
    let Some(cur) = by_id(id) else {
        return go("/admin/idp", None, Some("Anbieter nicht gefunden"));
    };
    let back = format!("/admin/idp/{id}");
    let label: String = fstr(&f, "label").chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(60).collect();
    if label.is_empty() {
        return go(&back, None, Some("Name fehlt"));
    }
    let domains = match parse_domains(&fstr(&f, "domains")) {
        Ok(d) => d,
        Err(e) => return go(&back, None, Some(&e)),
    };
    let rg_raw = fstr(&f, "required_groups");
    if rg_raw.chars().count() > 5000 {
        return go(&back, None, Some("Freigegebene Gruppen sind zu lang"));
    }
    let _ = lines(&rg_raw);
    if lines(&rg_raw).iter().any(|l| l.chars().count() > 500) {
        return go(&back, None, Some("Eine Gruppe ist zu lang (höchstens 500 Zeichen)"));
    }
    let key_age = match bounded_int(&f, "key_max_age_days", cur.key_max_age_days, 0, 3650, "Key-Alter (Tage)") {
        Ok(v) => v,
        Err(e) => return go(&back, None, Some(&e)),
    };
    let position = match bounded_int(&f, "position", cur.position, -1000, 1000, "Position") {
        Ok(v) => v,
        Err(e) => return go(&back, None, Some(&e)),
    };

    // Typ-Teil
    let (config, secret_opt) = if cur.kind == "oidc" {
        match super::oidc::parse_form(&f, Some(&cur)) {
            Ok(v) => v,
            Err(e) => return go(&back, None, Some(&e)),
        }
    } else {
        match super::ldap::parse_form(&f, Some(&cur)) {
            Ok(v) => v,
            Err(e) => return go(&back, None, Some(&e)),
        }
    };
    let secret_enc: String = match &secret_opt {
        Some(s) if s.is_empty() => String::new(),
        Some(s) => security::encrypt(s),
        None => cur.secret_enc.clone(),
    };
    let enabled = parse_bool(&f, "enabled");
    if enabled && cur.kind == "oidc" {
        let issuer = config.get("issuer").and_then(Value::as_str).unwrap_or("");
        let cid = config.get("client_id").and_then(Value::as_str).unwrap_or("");
        if issuer.trim().is_empty() || cid.trim().is_empty() {
            return go(&back, None, Some("Zum Aktivieren Issuer-URL und Client-ID eintragen"));
        }
    }
    let now = db::now();
    let updated = db::ex_count(
        "UPDATE idps SET label=?, enabled=?, position=?, autocreate=?, link_by_email=?, trust_unverified=?, domains=?, \
         required_groups=?, sync_groups=?, dept_attr=?, dept_autocreate=?, key_max_age_days=?, config=?, secret_enc=?, updated_at=? WHERE id=?",
        &[
            &label,
            &(enabled as i64),
            &position,
            &(parse_bool(&f, "autocreate") as i64),
            &(parse_bool(&f, "link_by_email") as i64),
            &(parse_bool(&f, "trust_unverified") as i64),
            &domains,
            &rg_raw.trim().to_string(),
            &(parse_bool(&f, "sync_groups") as i64),
            &(parse_bool(&f, "dept_attr") as i64),
            &(parse_bool(&f, "dept_autocreate") as i64),
            &key_age,
            &config.to_string(),
            &secret_enc,
            &now,
            &id,
        ],
    );
    if updated == 0 {
        return go(&back, None, Some("Speichern fehlgeschlagen"));
    }
    // M17: „Zertifikat nicht prüfen" ist eine ausdrückliche Admin-Entscheidung (Standard aus) – sie bleibt
    // erlaubt, wird aber beim Speichern audited, damit ein späterer Blick ins Log zeigt, wer das Risiko eingegangen
    // ist (und wo ein veralteter Haken noch offen ist). Ein Fehler beim Auditieren darf das Speichern nicht brechen.
    if cur.kind == "ldap" {
        let tls_new = config.get("tls_insecure").and_then(Value::as_bool).unwrap_or(false);
        let tls_old = cur.cfg_bool("tls_insecure");
        if tls_new != tls_old {
            db::audit(
                "ldap_tls_insecure_change",
                json!({"idp": id, "from": tls_old, "to": tls_new, "slug": cur.slug}),
                Some(admin_uid),
            );
            if tls_new {
                tracing::warn!(
                    "LDAP-IdP '{}' ({}): Zertifikat wird NICHT geprüft (tls_insecure) – Passwörter sind im Netz abgreifbar",
                    cur.slug,
                    id
                );
            }
        }
    }
    // Neuer Issuer = anderer Aussteller der `sub`-Werte: alte Anmelde-Verknüpfungen gelten nicht mehr
    // (sonst könnte ein anderer Anbieter mit gleichem `sub` fremde Konten übernehmen). SCIM-Datensätze bleiben.
    let mut reset = 0;
    if cur.kind == "oidc" {
        let norm = |v: &str| v.trim().trim_end_matches('/').to_string();
        let old_iss = norm(&cur.cfg_str("issuer"));
        let new_iss = norm(config.get("issuer").and_then(Value::as_str).unwrap_or(""));
        if !old_iss.is_empty() && old_iss != new_iss {
            reset = db::ex_count("DELETE FROM user_identities WHERE idp_id=? AND subject NOT LIKE 'scim:%'", &[&id]);
            db::audit("idp_issuer_changed", json!({"idp": id, "from": old_iss, "to": new_iss, "unlinked": reset}), Some(u.i64("id")));
        }
    }
    super::oidc::disc::clear_caches();
    db::audit(
        "idp_update",
        json!({"idp": id, "slug": cur.slug, "kind": cur.kind, "enabled": enabled}),
        Some(u.i64("id")),
    );
    if reset > 0 {
        return go(&back, Some(&format!("Gespeichert – Issuer geändert, {reset} Verknüpfung(en) zurückgesetzt")), None);
    }
    go(&back, Some("Gespeichert"), None)
}

/// POST /admin/idp/{id}/test
async fn test_page(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = form_of(&body);
    let (_u, _s) = match admin_guard(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(idp) = by_id(id) else {
        return go("/admin/idp", None, Some("Anbieter nicht gefunden"));
    };
    let back = format!("/admin/idp/{id}");
    let res = if idp.kind == "oidc" {
        super::oidc::test(&idp).await
    } else {
        super::ldap::test(&idp).await
    };
    match res {
        Ok(m) => go(&back, Some(&m), None),
        Err(e) => go(&back, None, Some(&format!("Test fehlgeschlagen: {e}"))),
    }
}

/// POST /admin/idp/{id}/delete – Nutzer bleiben, Identitäten des IdP werden gelöscht.
async fn delete_page(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = form_of(&body);
    let (u, _s) = match admin_guard(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(idp) = by_id(id) else {
        return go("/admin/idp", None, Some("Anbieter nicht gefunden"));
    };
    db::ex("DELETE FROM user_identities WHERE idp_id=?", &[&id]);
    db::ex("DELETE FROM idps WHERE id=?", &[&id]);
    super::oidc::disc::clear_caches();
    db::audit("idp_delete", json!({"idp": id, "slug": idp.slug, "label": idp.label}), Some(u.i64("id")));
    go("/admin/idp", Some(&format!("Anbieter „{}“ gelöscht", idp.label)), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/idp", get(list_page).post(create_page))
        .route("/admin/idp/password-login", post(password_login_save))
        .route("/admin/idp/{id}", get(edit_page).post(save_page))
        .route("/admin/idp/{id}/test", post(test_page))
        .route("/admin/idp/{id}/delete", post(delete_page))
}
