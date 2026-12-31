//! Seiten: Admin (`/admin/compute`: Vorlagen pflegen, alle Sitzungen, Not-Aus) und Nutzer (`/settings/compute`: eigene Sitzungen, Kosten live).
//! Formulare mit CSRF wie in `src/ext/gw_mcp/pages.rs`; Anbieter-Schlüssel nur als „gesetzt“ anzeigen.
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::security::encrypt;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

use super::providers;
use super::sessions;
use super::store;

const TPL_ADMIN: &str = "ext/compute/admin_compute.html";
const TPL_USER: &str = "ext/compute/settings_compute.html";

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

fn g(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").trim().to_string()
}

/// GET /admin/compute
async fn admin_compute(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows: Vec<Value> = vec![];
    for mut t in db::q("SELECT * FROM compute_templates ORDER BY provider, name", &[]) {
        t.insert("ports_list".into(), json!(store::template_ports(&t)));
        t.insert("allowed_users".into(), json!(store::id_list(t.opt_str("allowed_user_ids"))));
        t.insert("allowed_teams".into(), json!(store::id_list(t.opt_str("allowed_team_ids"))));
        // Umgebung nie im Klartext anzeigen: nur „gesetzt" (Anzahl Schlüssel).
        let env_keys = store::template_env(&t).len();
        t.insert("env_set".into(), json!(env_keys > 0));
        t.insert("env_keys".into(), json!(env_keys));
        t.remove("environment_enc");
        t.insert("environment".into(), json!(if env_keys > 0 { "…" } else { "" }));
        rows.push(Value::Object(t));
    }
    let mut sess: Vec<Value> = vec![];
    for srow in db::q(
        "SELECT s.*, u.email AS owner_email FROM compute_sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.deleted_at IS NULL ORDER BY s.created_at DESC LIMIT 100",
        &[],
    ) {
        let mut v = store::session_json(&srow);
        if let Value::Object(o) = &mut v {
            o.insert("owner_email".into(), json!(srow.opt_str("owner_email")));
            o.insert("user_id".into(), json!(srow.i64("user_id")));
        }
        sess.push(v);
    }
    let users: Vec<Value> = db::q("SELECT id, email, role FROM users ORDER BY email", &[]).into_iter().map(Value::Object).collect();
    let keys_set: Vec<Value> = store::PROVIDERS
        .iter()
        .map(|p| {
            let has = !providers::api_key_of(p).is_empty();
            json!({"provider": p, "set": has})
        })
        .collect();
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ctx.insert("sessions".into(), json!(sess));
    ctx.insert("users".into(), json!(users));
    ctx.insert("providers".into(), json!(store::PROVIDERS));
    ctx.insert("keys_set".into(), json!(keys_set));
    ctx.insert("base".into(), json!(ui::public_base(&req)));
    ui::render(&req, TPL_ADMIN, Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/compute/save – Vorlage anlegen/ändern (nur Admin, mit CSRF + Audit).
async fn admin_compute_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/compute", None, Some(m));
    let provider = g(&f, "provider");
    if !store::known_provider(&provider) {
        return err("Anbieter ungültig");
    }
    let name = g(&f, "name");
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return err("Name: nur a–z, 0–9, -, _ und . (max. 64 Zeichen)");
    }
    let label: String = g(&f, "label").chars().take(80).collect();
    let gpu = g(&f, "gpu");
    let image = g(&f, "image");
    if gpu.is_empty() || image.is_empty() {
        return err("GPU und Image sind Pflicht");
    }
    let command = g(&f, "command");
    let parse_f = |k: &str, dflt: f64| g(&f, k).parse::<f64>().unwrap_or(dflt);
    let parse_i = |k: &str, dflt: i64| g(&f, k).parse::<i64>().unwrap_or(dflt);
    let ports_raw = g(&f, "ports");
    let ports: Vec<u16> = ports_raw
        .split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .collect();
    let ports_json = crate::pyjson::dumps(&json!(ports));
    let health_path = {
        let h = g(&f, "health_path");
        if h.is_empty() { "/health".to_string() } else if h.starts_with('/') { h } else { format!("/{h}") }
    };
    let max_price = parse_f("max_price_per_hour", 0.0).max(0.0);
    let max_seconds = parse_i("max_seconds", 3600).max(0);
    let idle_seconds = parse_i("idle_seconds", 900).max(0);
    let disk_gb = parse_f("disk_gb", 20.0).max(1.0);
    let region: String = g(&f, "region").chars().take(80).collect();
    let geo_in = g(&f, "geo");
    let geo = if geo_in.is_empty() { "global".to_string() } else { geo_in.to_lowercase() };
    if crate::core::geo::norm(&geo).is_none() {
        return err("Standort/ZDR: unbekannte Geo");
    }
    let zdr = if fget(&f, "zdr").is_some_and(|v| !v.is_empty()) { 1 } else { 0 };
    let model: String = g(&f, "model").chars().take(120).collect();
    let extra_raw = g(&f, "extra");
    let extra_json = if extra_raw.is_empty() {
        "{}".to_string()
    } else {
        match serde_json::from_str::<Value>(&extra_raw) {
            Ok(v) if v.is_object() => crate::pyjson::dumps(&v),
            _ => return err("Zusatzfelder müssen ein JSON-Objekt sein"),
        }
    };
    // Umgebung: kann Geheimnisse enthalten → verschlüsselt speichern, im Formular nur „gesetzt" anzeigen.
    // Leeres Feld beim Aendern bedeutet „behalten" (wie bei Schluesseln) – die UPDATE-Variante unten
    // ohne environment_enc erreicht das.
    let env_raw = g(&f, "environment");
    let env_json = "{}".to_string(); // Klartext wird nicht mehr gespeichert (nur enc).
    let mut env_enc_new = String::new();
    if !env_raw.is_empty() {
        match serde_json::from_str::<Value>(&env_raw) {
            Ok(v) if v.is_object() => {
                let map: std::collections::HashMap<String, String> = v
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                env_enc_new = super::store::encrypt_env(&map);
            }
            _ => return err("Umgebung muss ein JSON-Objekt sein"),
        }
    }
    let mut allowed_users: Vec<i64> = f
        .iter()
        .filter(|(k, v)| k == "allowed_user_ids" && !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        .filter_map(|(_, v)| v.parse().ok())
        .collect();
    allowed_users.sort_unstable();
    allowed_users.dedup();
    let mut allowed_teams: Vec<i64> = f
        .iter()
        .filter(|(k, v)| k == "allowed_team_ids" && !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        .filter_map(|(_, v)| v.parse().ok())
        .collect();
    for part in g(&f, "allowed_team_ids_text").split(',') {
        if let Ok(n) = part.trim().parse::<i64>()
            && n > 0
        {
            allowed_teams.push(n);
        }
    }
    allowed_teams.sort_unstable();
    allowed_teams.dedup();
    let users_json = crate::pyjson::dumps(&json!(allowed_users));
    let teams_json = crate::pyjson::dumps(&json!(allowed_teams));
    let now = db::now();
    let sid = g(&f, "id");
    let api_key = g(&f, "api_key");
    if !sid.is_empty() && sid.chars().all(|c| c.is_ascii_digit()) {
        let sid_n: i64 = sid.parse().unwrap_or(0);
        if env_enc_new.is_empty() {
            // Umgebung unverändert lassen (Feld leer = behalten).
            db::ex(
                "UPDATE compute_templates SET name=?, label=?, provider=?, gpu=?, image=?, command=?, ports=?, disk_gb=?, \
                 health_path=?, max_price_per_hour=?, max_seconds=?, idle_seconds=?, region=?, geo=?, zdr=?, model=?, extra=?, \
                 allowed_user_ids=?, allowed_team_ids=?, updated_at=? WHERE id=?",
                &[
                    &name, &label, &provider, &gpu, &image, &command, &ports_json, &disk_gb, &health_path, &max_price,
                    &max_seconds, &idle_seconds, &region, &geo, &zdr, &model, &extra_json, &users_json, &teams_json, &now, &sid_n,
                ],
            );
        } else {
            db::ex(
                "UPDATE compute_templates SET name=?, label=?, provider=?, gpu=?, image=?, command=?, environment=?, environment_enc=?, ports=?, disk_gb=?, \
                 health_path=?, max_price_per_hour=?, max_seconds=?, idle_seconds=?, region=?, geo=?, zdr=?, model=?, extra=?, \
                 allowed_user_ids=?, allowed_team_ids=?, updated_at=? WHERE id=?",
                &[
                    &name, &label, &provider, &gpu, &image, &command, &env_json, &env_enc_new, &ports_json, &disk_gb, &health_path, &max_price,
                    &max_seconds, &idle_seconds, &region, &geo, &zdr, &model, &extra_json, &users_json, &teams_json, &now, &sid_n,
                ],
            );
        }
        if !api_key.is_empty() {
            db::ex(
                "UPDATE settings SET v=? WHERE k=?",
                &[&encrypt(&api_key), &format!("compute_{provider}_api_key_enc")],
            );
            if db::q1("SELECT 1 FROM settings WHERE k=?", &[&format!("compute_{provider}_api_key_enc")]).is_none() {
                db::ex("INSERT INTO settings(k, v) VALUES(?,?)", &[&format!("compute_{provider}_api_key_enc"), &encrypt(&api_key)]);
            }
        }
        db::audit("compute_template_save", json!({"name": name, "provider": provider}), Some(u.i64("id")));
        return ui::go("/admin/compute", Some(&format!("Vorlage „{name}“ gespeichert")), None);
    }
    if db::q1("SELECT id FROM compute_templates WHERE provider=? AND name=?", &[&provider, &name]).is_some() {
        return err(&format!("Name „{name}“ ist für diesen Anbieter schon vergeben"));
    }
    db::ex(
        "INSERT INTO compute_templates(name, label, provider, gpu, image, command, environment, environment_enc, ports, disk_gb, health_path, \
         max_price_per_hour, max_seconds, idle_seconds, region, geo, zdr, model, extra, allowed_user_ids, allowed_team_ids, created_at, updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &name, &label, &provider, &gpu, &image, &command, &env_json, &env_enc_new, &ports_json, &disk_gb, &health_path, &max_price, &max_seconds,
            &idle_seconds, &region, &geo, &zdr, &model, &extra_json, &users_json, &teams_json, &now, &now,
        ],
    );
    if !api_key.is_empty() {
        let k = format!("compute_{provider}_api_key_enc");
        if db::q1("SELECT 1 FROM settings WHERE k=?", &[&k]).is_some() {
            db::ex("UPDATE settings SET v=? WHERE k=?", &[&encrypt(&api_key), &k]);
        } else {
            db::ex("INSERT INTO settings(k, v) VALUES(?,?)", &[&k, &encrypt(&api_key)]);
        }
    }
    db::audit("compute_template_create", json!({"name": name, "provider": provider}), Some(u.i64("id")));
    ui::go("/admin/compute", Some(&format!("Vorlage „{name}“ angelegt")), None)
}

/// POST /admin/compute/{tid}/delete
async fn admin_compute_delete(Path(tid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(r) = db::q1("SELECT name FROM compute_templates WHERE id=?", &[&tid]) {
        let active = db::q1("SELECT COUNT(*) n FROM compute_sessions WHERE template_id=? AND status IN ('starting','running','stopping')", &[&tid])
            .map(|x| x.i64("n"))
            .unwrap_or(0);
        if active > 0 {
            return ui::go("/admin/compute", None, Some("Vorlage hat noch laufende Sitzungen – erst stoppen, dann löschen"));
        }
        db::ex("DELETE FROM compute_templates WHERE id=?", &[&tid]);
        db::audit("compute_template_delete", json!({"name": r.str("name")}), Some(u.i64("id")));
    }
    ui::go("/admin/compute", Some("Vorlage gelöscht"), None)
}

/// POST /admin/compute/sessions/{sid}/stop – Not-Aus für eine Sitzung (Admin).
async fn admin_session_stop(State(_st): State<AppState>, Path(sid): Path<String>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(s) = store::session_by_id(&sid) {
        sessions::request_stop(&s, "admin");
        db::audit("compute_session_stop", json!({"session": sid, "provider": s.str("provider")}), Some(u.i64("id")));
    }
    ui::go("/admin/compute", Some("Stopp ausgelöst – die Abrechnung endet mit der Bestätigung des Anbieters"), None)
}

/// POST /admin/compute/killall – Not-Aus für alle laufenden Sitzungen (Admin).
async fn admin_killall(State(_st): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let n = db::ex_count(
        "UPDATE compute_sessions SET status='stopping', stop_reason='admin', stop_attempts=stop_attempts+1, stop_requested_at=COALESCE(stop_requested_at, ?) \
         WHERE status IN ('starting','running') AND deleted_at IS NULL",
        &[&db::now()],
    );
    db::audit("compute_killall", json!({"sessions": n}), Some(u.i64("id")));
    ui::go("/admin/compute", Some(&format!("Not-Aus für {n} Sitzung(en) ausgelöst")), None)
}

/// GET /settings/compute – eigene Sitzungen, Kosten live, Start aus erlaubten Vorlagen.
async fn settings_compute(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let templates: Vec<Value> = db::q("SELECT * FROM compute_templates ORDER BY provider, name", &[])
        .into_iter()
        .filter(|t| store::may_use_template(&u, t))
        .map(|t| json!({"id": t.i64("id"), "name": t.str("name"), "label": t.opt_str("label"), "provider": t.str("provider"), "gpu": t.str("gpu"), "max_price_per_hour": t.f64("max_price_per_hour"), "max_seconds": t.i64("max_seconds")}))
        .collect();
    let sess: Vec<Value> = db::q("SELECT * FROM compute_sessions WHERE user_id=? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 100", &[&u.i64("id")])
        .iter()
        .map(store::session_json)
        .collect();
    let mut ctx = Row::new();
    ctx.insert("templates".into(), json!(templates));
    ctx.insert("sessions".into(), json!(sess));
    ctx.insert("base".into(), json!(ui::public_base(&req)));
    ui::render(&req, TPL_USER, Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/compute/{sid}/stop – eigene Sitzung stoppen.
async fn settings_stop(State(_st): State<AppState>, Path(sid): Path<String>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(s) = db::q1("SELECT * FROM compute_sessions WHERE id=? AND user_id=?", &[&sid, &u.i64("id")]) {
        sessions::request_stop(&s, "user");
    }
    ui::go("/settings/compute", Some("Stopp ausgelöst"), None)
}

/// POST /settings/compute/start – eigene Sitzung aus einer erlaubten Vorlage starten (wie die API, per Formular).
async fn settings_start(State(st): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let tid: i64 = g(&f, "template_id").parse().unwrap_or(0);
    let err = |m: &str| ui::go("/settings/compute", None, Some(m));
    if tid <= 0 {
        return err("Vorlage fehlt");
    }
    let Some(t) = db::q1("SELECT * FROM compute_templates WHERE id=?", &[&tid]) else {
        return err("Vorlage nicht gefunden");
    };
    if !store::may_use_template(&u, &t) {
        return err("Vorlage für dich nicht freigegeben");
    }
    // Interner Key des Nutzers für die Abrechnung: erster aktiver eigener Key, sonst ohne Key buchen.
    let key = db::q1("SELECT * FROM api_keys WHERE user_id=? AND active=1 ORDER BY id LIMIT 1", &[&u.i64("id")]).unwrap_or_else(|| {
        let mut r = Row::new();
        r.insert("id".into(), json!(0));
        r
    });
    let spec0 = sessions::spec_of_template(&t, "", "");
    let drv0 = sessions::driver_for(&t, &st);
    let (p0, s0, t0) = match sessions::fetch_offer(&t, &spec0, drv0.as_ref()).await {
        Ok(Some(p)) if p.0 > 0.0 => p,
        _ => return err("Kein Angebot mit bekanntem Preis für diese Vorlage"),
    };
    match sessions::start_session(&st, &u, &key, &t, "", p0, s0, t0).await {
        Ok(_) => ui::go("/settings/compute", Some("Sitzung gestartet – sie ist gleich unter deinen Sitzungen sichtbar"), None),
        Err((_st2, msg)) => err(&msg),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/compute", get(admin_compute))
        .route("/admin/compute/save", post(admin_compute_save))
        .route("/admin/compute/{tid}/delete", post(admin_compute_delete))
        .route("/admin/compute/sessions/{sid}/stop", post(admin_session_stop))
        .route("/admin/compute/killall", post(admin_killall))
        .route("/settings/compute", get(settings_compute))
        .route("/settings/compute/start", post(settings_start))
        .route("/settings/compute/{sid}/stop", post(settings_stop))
}
