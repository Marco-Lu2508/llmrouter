//! Seiten und Abläufe: Anmeldeseite je Nutzer, OAuth-Start und -Rückkehr.
//!
//! Die Anmeldedaten (Verifier, Issuer, Client) liegen serverseitig in `mcpx_oauth_flows` unter einer
//! zufälligen Kennung; das Cookie trägt nur diese Kennung plus `state` zur Bindung. `state` ist
//! einmalig (`once_tokens`) und an die Sitzung gebunden. Der Callback prüft Modus und Rolle erneut.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{Value, json};

use super::credentials;
use super::{discovery, oauth, presets};
use crate::db::{self, Row, RowExt};
use crate::security;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

pub const COOKIE: &str = "lr_mcpx_oauth";
pub const TTL: f64 = 600.0;
const TPL_CONNECTIONS: &str = "ext/mcpx/connections.html";
const MAX_CODE: usize = 4096;

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

fn b64e(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn pairs_query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().copied()).finish()
}

/// `redirect_uri` nur aus der Einstellung `public_url` (nie aus dem Host-Header).
pub fn redirect_uri_for() -> Result<String, String> {
    let base = oauth::public_base();
    if base.is_empty() {
        return Err("Für die OAuth-Anmeldung fehlt die öffentliche URL (Einstellung public_url)".into());
    }
    Ok(format!("{base}/settings/connections/oauth/callback"))
}

fn cookie_name() -> String {
    crate::config::cookie_name(COOKIE)
}

fn set_pack_cookie(r: &mut Response, flow_id: &str, state: &str) {
    // Nur die zufällige Kennung und der state reisen im Cookie – kein Secret, kein Verifier.
    let payload = format!("{flow_id}:{state}");
    let tok = security::encrypt(&payload);
    let secure = ui::secure_cookies();
    let cname = cookie_name();
    let path = if secure { "/" } else { "/settings/connections" };
    let sec = if secure { "; Secure" } else { "" };
    let c = format!("{cname}={tok}; Path={path}; Max-Age={}; HttpOnly; SameSite=Lax{sec}", TTL as i64);
    if let Ok(h) = c.parse() {
        r.headers_mut().append(SET_COOKIE, h);
    }
}

fn clear_pack_cookie(r: &mut Response) {
    let secure = ui::secure_cookies();
    let cname = cookie_name();
    let sec = if secure { "; Secure" } else { "" };
    for p in ["/", "/settings/connections"] {
        for n in [&cname, &COOKIE.to_string()] {
            let v = format!("{n}=; Path={p}; Max-Age=0; HttpOnly; SameSite=Lax{sec}");
            if let Ok(h) = v.parse() {
                r.headers_mut().append(SET_COOKIE, h);
            }
        }
    }
}

/// Cookie lesen (ohne Verbrauch): liefert (flow_id, state). Einmal-Verbrauch läuft über die DB-Zeile.
fn pack_read(tok: Option<&str>) -> Option<(String, String)> {
    let tok = tok?;
    if tok.is_empty() || tok.len() > 6000 {
        return None;
    }
    let raw = security::decrypt(Some(tok));
    let (a, b) = raw.split_once(':')?;
    if a.is_empty() || b.is_empty() {
        return None;
    }
    Some((a.to_string(), b.to_string()))
}

fn server_row(slug: &str) -> Option<Row> {
    db::q1("SELECT * FROM mcp_servers WHERE name=?", &[&slug])
}

fn may_use_server(srv: &Row, user: &Row) -> bool {
    crate::ext::gw_mcp::may_use(srv, user)
}

fn conn_uid(srv: &Row, user: &Row) -> i64 {
    if credentials::mode_of(srv) == "oauth_org" { 0 } else { user.i64("id") }
}

fn start_url(srv: &Row) -> String {
    format!("/settings/connections/{}/connect", srv.str("name"))
}

fn fail_conn(msg: &str) -> Response {
    ui::go("/settings/connections", None, Some(msg))
}

/// GET /settings/connections
async fn connections(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows: Vec<Value> = Vec::new();
    for srv in db::q("SELECT * FROM mcp_servers WHERE enabled=1 ORDER BY name", &[]) {
        if !may_use_server(&srv, &u) {
            continue;
        }
        let sid = srv.i64("id");
        let mode = credentials::mode_of(&srv);
        let cuid = conn_uid(&srv, &u);
        let conn = credentials::connection_view(sid, cuid);
        let mut d = json!({
            "id": sid,
            "name": srv.str("name"),
            "label": srv.str("label"),
            "mode": mode,
            "conn": conn,
        });
        if mode == "oauth_org" || mode == "oauth_user" {
            d["start_url"] = json!(start_url(&srv));
            d["disconnect_url"] = json!(format!("/settings/connections/{}/disconnect", srv.str("name")));
        }
        rows.push(d);
    }
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ctx.insert("presets".into(), json!(presets::presets_json()));
    ui::render(&req, TPL_CONNECTIONS, Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/connections/{name}/disconnect
async fn disconnect(req: ReqInfo, Path(name): Path<String>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(srv) = server_row(&name) else { return fail_conn("MCP-Server nicht gefunden") };
    let cuid = conn_uid(&srv, &u);
    // Org-Verbindungen darf nur ein Admin trennen.
    if cuid == 0 && u.str("role") != "admin" {
        return fail_conn("Nur ein Admin kann die gemeinsame Verbindung trennen");
    }
    credentials::disconnect(srv.i64("id"), cuid).await;
    db::audit("mcp_connection_disconnect", json!({"server": name}), Some(u.i64("id")));
    ui::go("/settings/connections", Some("Verbindung getrennt"), None)
}

/// POST /settings/connections/{name}/connect – OAuth-Start. Nur mit CSRF-Token: Er schreibt in die Datenbank, setzt das
/// Cookie und fragt fremde Server.
async fn connect(State(_st): State<AppState>, req: ReqInfo, Path(name): Path<String>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, Some(fget(&f, "csrf").unwrap_or(""))) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(srv) = server_row(&name) else { return fail_conn("MCP-Server nicht gefunden") };
    if !may_use_server(&srv, &u) {
        return fail_conn("MCP-Server für dich nicht freigegeben");
    }
    let mode = credentials::mode_of(&srv);
    if mode != "oauth_user" && mode != "oauth_org" {
        return fail_conn("Dieser Server nutzt kein OAuth");
    }
    if mode == "oauth_org" && u.str("role") != "admin" {
        return fail_conn("Nur ein Admin kann die gemeinsame Verbindung anlegen");
    }
    let cuid = conn_uid(&srv, &u);
    let ruri = match redirect_uri_for() {
        Ok(x) => x,
        Err(m) => return ui::go("/settings/connections", None, Some(&m)),
    };
    let server_url = srv.str("url").to_string();
    let disc = match discovery::discover_server(&server_url).await {
        Ok(d) => d,
        Err(m) => return ui::go("/settings/connections", None, Some(&format!("Erkennung fehlgeschlagen: {m}"))),
    };
    let auth_row = credentials::auth_row(srv.i64("id"));
    let preset_id = auth_row.as_ref().map(|r| r.str("oauth_client_id").to_string()).unwrap_or_default();
    let preset_secret_raw = auth_row.as_ref().map(|r| security::decrypt(r.opt_str("oauth_client_secret_enc"))).unwrap_or_default();
    let existing_dcr = credentials::connection_label(srv.i64("id"), cuid).and_then(|c| {
        if c.str("client_kind") != "dcr" || c.str("client_id").is_empty() {
            return None;
        }
        // Nur bei gleichem Issuer wiederverwenden; abgelaufenes Secret oder falsche redirect_uri
        // erzwingen eine Neu-Registrierung (sonst hängt die Verbindung in „neu anmelden“).
        if c.str("issuer").trim_end_matches('/') != disc.issuer.trim_end_matches('/') {
            return None;
        }
        if let Some(exp) = c.opt_f64("client_secret_expires_at")
            && exp <= db::now()
        {
            return None;
        }
        let stored_uri = c.str("redirect_uri").to_string();
        if !stored_uri.is_empty() && stored_uri != ruri {
            return None;
        }
        Some((c.str("client_id").to_string(), security::decrypt(c.opt_str("client_secret_enc"))))
    });
    let cid = match oauth::resolve_client(&preset_id, &preset_secret_raw, &disc.as_doc, &ruri, existing_dcr).await {
        Ok(c) => c,
        Err(m) => return ui::go("/settings/connections", None, Some(&m)),
    };
    let challenge_ep = disc.as_doc.get("authorization_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    if !discovery::url_ok(&challenge_ep) {
        return fail_conn("Authorization-Server ohne erlaubte Autorisierungsadresse");
    }
    // Issuer-Bindung des Admin-Secrets: Nur setzen, wenn leer; bei Abweichung ablehnen, bis ein
    // Admin die Client-Daten neu speichert (dann wird `issuer` im Formular geleert).
    if !preset_id.trim().is_empty() {
        let bound = auth_row.as_ref().map(|r| r.str("issuer").trim().trim_end_matches('/').to_string()).unwrap_or_default();
        if bound.is_empty() {
            db::ex("UPDATE mcpx_server_auth SET issuer=? WHERE server_id=?", &[&disc.issuer, &srv.i64("id")]);
        } else if bound != disc.issuer.trim_end_matches('/') {
            return fail_conn("Authorization Server hat seine Adresse geändert – ein Admin muss die Client-Daten neu speichern");
        }
    }
    let scopes = {
        let from_auth = auth_row.as_ref().map(|r| r.str("oauth_scopes").trim().to_string()).unwrap_or_default();
        if !from_auth.is_empty() {
            from_auth
        } else if !disc.challenge_scopes.trim().is_empty() {
            disc.challenge_scopes.clone()
        } else {
            disc.resource_doc
                .get("scopes_supported")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(" "))
                .unwrap_or_default()
        }
    };
    let state = security::token_urlsafe(24);
    let verifier = security::token_urlsafe(48);
    let challenge = b64e(&<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    let supports_iss = disc.as_doc.get("authorization_response_iss_parameter_supported").and_then(Value::as_bool).unwrap_or(false);
    let flow_id = security::token_urlsafe(24);
    let exp = db::now() + TTL;
    // Abgebrochene Anmeldungen aufräumen, sonst wächst die Tabelle mit jedem Versuch.
    db::ex("DELETE FROM mcpx_oauth_flows WHERE expires_at<?", &[&db::now()]);
    // Ablauf-Daten serverseitig; im Cookie nur die Kennung (kein Secret des Admins beim Nutzer).
    db::ex(
        "INSERT INTO mcpx_oauth_flows(flow_id, slug, state, verifier, issuer, resource, redirect_uri, client_id, client_secret_enc, client_kind, client_auth_method, client_secret_expires_at, scopes, iss_supported, cuid, uid, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &flow_id,
            &name,
            &state,
            &verifier,
            &disc.issuer,
            &disc.resource,
            &ruri,
            &cid.client_id,
            &security::encrypt(&cid.client_secret),
            &cid.kind,
            &cid.auth_method,
            &cid.secret_expires_at,
            &scopes,
            &(supports_iss as i64),
            &cuid,
            &u.i64("id"),
            &exp,
        ],
    );
    let mut pairs: Vec<(&str, String)> = vec![
        ("response_type", "code".into()),
        ("client_id", cid.client_id.clone()),
        ("redirect_uri", ruri.clone()),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256".into()),
        ("resource", disc.resource.clone()),
        ("state", state.clone()),
    ];
    if !scopes.trim().is_empty() {
        pairs.push(("scope", scopes.clone()));
    }
    // Eingetragenen Issuer beim Server festhalten (Bindung des Admin-Secrets, Punkt 5).
    if !preset_id.trim().is_empty() {
        db::ex("UPDATE mcpx_server_auth SET issuer=? WHERE server_id=? AND (issuer IS NULL OR issuer='')", &[&disc.issuer, &srv.i64("id")]);
    }
    let query = pairs_query(&pairs.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>());
    let sep = if challenge_ep.contains('?') { "&" } else { "?" };
    let mut r = leave_to(&format!("{challenge_ep}{sep}{query}"));
    set_pack_cookie(&mut r, &flow_id, &state);
    r.headers_mut().insert(CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    r
}

/// Weiter zur Anmeldeseite des Dienstes. Eine 303-Antwort auf das Formular verböte die CSP (`form-action 'self'` gilt auch für
/// Weiterleitungen), `Refresh` ist eine gewöhnliche Navigation.
fn leave_to(url: &str) -> Response {
    let to = ui::redirect(url, axum::http::StatusCode::SEE_OTHER).headers().get(axum::http::header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut r = ui::session::html_response(
        &format!("<!doctype html><meta charset=utf-8><title>LLM Router</title><p><a href=\"{}\">Weiter zur Anmeldung / Continue to sign-in</a></p>", ui::fmt::escape(&to)),
        axum::http::StatusCode::OK,
    );
    if let Ok(v) = format!("0; url={to}").parse() {
        r.headers_mut().insert("refresh", v);
    }
    r
}

#[derive(serde::Deserialize, Default)]
struct CallbackQ {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    iss: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

/// GET /settings/connections/oauth/callback
async fn callback(_st: State<AppState>, req: ReqInfo, Query(q): Query<CallbackQ>) -> Response {
    let (u, _s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let cname = cookie_name();
    let do_fail = |msg: &str| -> Response {
        let mut r = fail_conn(msg);
        clear_pack_cookie(&mut r);
        r
    };
    let Some((flow_id, cookie_state)) = pack_read(req.cookie(&cname).as_deref()) else {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut verbinden");
    };
    // Flow atomar verbrauchen: DELETE … RETURNING in einem Schritt (kein SELECT-then-DELETE-Fenster).
    let flow_opt: Option<crate::db::Row> = db::with_conn(|c| {
        let mut stmt = c.prepare("DELETE FROM mcpx_oauth_flows WHERE flow_id=? AND expires_at>=? RETURNING *")?;
        let cols: Vec<String> = (0..stmt.column_count()).map(|i| stmt.column_name(i).map(|s| s.to_string()).unwrap_or_default()).collect();
        let now = db::now();
        let mut rows = stmt.query(rusqlite::params![flow_id, now])?;
        let Some(row) = rows.next()? else { return Ok(None) };
        let mut out = crate::db::Row::new();
        for (i, name) in cols.iter().enumerate() {
            out.insert(name.clone(), crate::db::value_of(row.get_ref(i)?));
        }
        Ok(Some(out))
    })
    .ok()
    .flatten();
    let Some(flow) = flow_opt else {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut verbinden");
    };
    if !security::compare_digest(cookie_state.as_bytes(), flow.str("state").as_bytes()) {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut verbinden");
    }
    let slug = flow.str("slug").to_string();
    let st_s = flow.str("state").to_string();
    let uid_expect: i64 = flow.i64("uid");
    let cuid: i64 = flow.i64("cuid");
    if uid_expect != u.i64("id") {
        return do_fail("Anmeldung gehört zu einer anderen Sitzung – bitte erneut verbinden");
    }
    if q.state.is_empty() || !security::compare_digest(st_s.as_bytes(), q.state.as_bytes()) {
        return do_fail("Falscher state – bitte erneut verbinden");
    }
    let iss_expect = flow.str("issuer").to_string();
    let iss_sup = flow.i64("iss_supported") != 0;
    if !q.iss.is_empty() && q.iss != iss_expect {
        return do_fail("Falscher Issuer – bitte erneut verbinden");
    }
    if q.iss.is_empty() && iss_sup {
        return do_fail("Issuer fehlt in der Antwort – bitte erneut verbinden");
    }
    if !q.error.is_empty() {
        let src = if q.error_description.is_empty() { q.error.as_str() } else { q.error_description.as_str() };
        let why: String = src.chars().filter(|c| c.is_alphanumeric() || " .,:;()-_".contains(*c)).take(120).collect();
        return do_fail(&format!("Anmeldung beim Anbieter abgebrochen: {why}"));
    }
    if q.code.is_empty() || q.code.len() > MAX_CODE {
        return do_fail("Kein Autorisierungscode erhalten");
    }
    let Some(srv) = server_row(&slug) else { return do_fail("MCP-Server nicht gefunden") };
    if !may_use_server(&srv, &u) {
        return do_fail("MCP-Server für dich nicht freigegeben");
    }
    // Modus und Rolle erneut prüfen: Wechselt der Modus oder verliert der Admin die Rolle,
    // darf keine (Org-)Verbindung entstehen.
    let mode_now = credentials::mode_of(&srv);
    if mode_now != "oauth_user" && mode_now != "oauth_org" {
        return do_fail("Dieser Server nutzt kein OAuth");
    }
    let cuid_now = conn_uid(&srv, &u);
    if cuid_now != cuid {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut verbinden");
    }
    if mode_now == "oauth_org" && u.str("role") != "admin" {
        return do_fail("Nur ein Admin kann die gemeinsame Verbindung anlegen");
    }
    let verifier = flow.str("verifier").to_string();
    let ruri = flow.str("redirect_uri").to_string();
    let resource = flow.str("resource").to_string();
    let cid = oauth::ClientId {
        client_id: flow.str("client_id").to_string(),
        client_secret: security::decrypt(flow.opt_str("client_secret_enc")),
        kind: match flow.str("client_kind") {
            "preset" => "preset",
            "dcr" => "dcr",
            _ => "cimd",
        },
        meta_url: flow.str("client_id").to_string(),
        auth_method: flow.str("client_auth_method").to_string(),
        secret_expires_at: flow.opt_f64("client_secret_expires_at"),
    };
    let Some(as_doc) = oauth::as_doc_for(&iss_expect).await else {
        return do_fail("Authorization-Server nicht erreichbar");
    };
    let reply = match oauth::exchange_code(&q.code, &verifier, &ruri, &resource, &as_doc, &cid).await {
        Ok(r) => r,
        Err(m) => return do_fail(&format!("Token-Tausch fehlgeschlagen: {m}")),
    };
    let scopes = {
        let granted = reply.scopes.clone();
        if !granted.is_empty() {
            granted
        } else {
            flow.str("scopes").to_string()
        }
    };
    let now = db::now();
    db::ex(
        "INSERT INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, client_secret_enc, client_kind, client_auth_method, client_secret_expires_at, redirect_uri, access_token_enc, refresh_token_enc, access_expires_at, status, created_at, updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'connected',?,?) \
         ON CONFLICT(server_id, user_id) DO UPDATE SET issuer=excluded.issuer, resource=excluded.resource, scopes=excluded.scopes, client_id=excluded.client_id, client_secret_enc=excluded.client_secret_enc, client_kind=excluded.client_kind, client_auth_method=excluded.client_auth_method, client_secret_expires_at=excluded.client_secret_expires_at, redirect_uri=excluded.redirect_uri, access_token_enc=excluded.access_token_enc, refresh_token_enc=excluded.refresh_token_enc, access_expires_at=excluded.access_expires_at, status='connected', refresh_wait_until=NULL, refresh_locked_at=NULL, updated_at=excluded.updated_at",
        &[
            &srv.i64("id"),
            &cuid,
            &iss_expect,
            &resource,
            &scopes,
            &cid.client_id,
            &security::encrypt(&cid.client_secret),
            &cid.kind,
            &cid.auth_method,
            &cid.secret_expires_at,
            &ruri,
            &security::encrypt(&reply.access),
            &security::encrypt(&reply.refresh),
            &reply.expires_at,
            &now,
            &now,
        ],
    );
    credentials::save_meta(srv.i64("id"), &iss_expect, &resource, &json!({"resource_doc": Value::Null, "as_doc": as_doc}));
    db::audit("mcp_connection_connect", json!({"server": srv.str("name"), "mode": credentials::mode_of(&srv)}), Some(u.i64("id")));
    let mut r = ui::go("/settings/connections", Some("Verbunden"), None);
    clear_pack_cookie(&mut r);
    r
}

/// Öffentliches CIMD-Dokument unter der eigenen Adresse (kein Login nötig, nur der Client selbst).
async fn cimd_doc() -> Response {
    let doc = oauth::cimd_document();
    axum::Json(Value::Object(doc)).into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/connections", get(connections))
        .route("/settings/connections/{name}/connect", post(connect))
        .route("/settings/connections/{name}/disconnect", post(disconnect))
        .route("/settings/connections/oauth/callback", get(callback))
        .route("/mcp/oauth/client.json", get(cimd_doc))
}

/// Admins-Formularteil für das Gateway: Makrotext aus der Vorlage (Einbindung per `include_str!`
/// ist nicht nötig – das Gateway bindet `mcpx_admin_form` aus `app/templates/ext/mcpx/` ein).
pub const TPL_ADMIN_FORM: &str = "ext/mcpx/admin_form.html";
