//! Zugangsdaten je MCP-Server: fester Header, BYOT (eigene Token je Request) und OAuth-Verbindungen.
//!
//! `headers_for` ist die Schnittstelle für das Gateway: je nach Modus des Servers kommen die passenden
//! Header zurück. OAuth: Erneuerung vor Ablauf und nach 401, je Verbindung nur eine Erneuerung
//! gleichzeitig (bedingtes UPDATE als Sperre), rotierende Refresh-Tokens atomar speichern. Nur
//! `invalid_grant`/`invalid_client` beenden die Verbindung (`needs_login`); Netzfehler, 5xx und
//! Metadaten-Ausfälle sind `Unavailable` mit Wartezeit – das noch gültige Token bleibt nutzbar.

use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::security;
use crate::state::AppState;

use super::{discovery, oauth};

/// Kurz vor Ablauf eines Access-Tokens erneuern (Sekunden).
const REFRESH_SKEW: f64 = 60.0;
/// Sperre für eine laufende Erneuerung (Timestamp).
const LOCK_S: f64 = 30.0;
/// Wartezeit nach einem vorübergehenden Fehler, bevor erneut erneuert wird (Sekunden).
const TRANSIENT_WAIT_S: f64 = 30.0;

/// Fehler der Zugangsdaten. `NeedsLogin` führt zur Anmeldeseite des Servers (`url` ist die lokale Seite).
#[derive(Debug, Clone)]
pub enum CredError {
    NeedsLogin { url: String },
    Denied(String),
    Unavailable(String),
}

impl std::fmt::Display for CredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredError::NeedsLogin { url } => write!(f, "Anmeldung nötig: {url}"),
            CredError::Denied(m) => write!(f, "{m}"),
            CredError::Unavailable(m) => write!(f, "{m}"),
        }
    }
}

pub fn mode_of(srv: &Row) -> String {
    // Modus steht in der eigenen Tabelle; ohne Zeile gilt der heutige feste Header als Standard.
    let mid = srv.i64("id");
    match db::q1("SELECT mode FROM mcpx_server_auth WHERE server_id=?", &[&mid]) {
        Some(r) => {
            let m = r.str("mode").trim().to_string();
            if m.is_empty() { "header".into() } else { m }
        }
        None => "header".into(),
    }
}

pub fn auth_row(server_id: i64) -> Option<Row> {
    db::q1("SELECT * FROM mcpx_server_auth WHERE server_id=?", &[&server_id])
}

fn conn_key(srv: &Row, user: &Row) -> (i64, i64) {
    // oauth_org: eine Verbindung für alle (user_id 0); oauth_user: je Nutzer eine.
    let mode = mode_of(srv);
    let uid = if mode == "oauth_org" { 0 } else { user.i64("id") };
    (srv.i64("id"), uid)
}

pub fn connection_label(server_id: i64, user_id: i64) -> Option<Row> {
    db::q1(
        "SELECT * FROM mcpx_connections WHERE server_id=? AND user_id=?",
        &[&server_id, &user_id],
    )
}

fn needs_login(srv: &Row) -> CredError {
    CredError::NeedsLogin { url: format!("/settings/connections?server={}", srv.str("name")) }
}

/// Header aus dem heutigen festen `auth_header_enc`-Feld (wie bisher).
fn fixed_header(srv: &Row) -> Vec<(String, String)> {
    let raw = security::decrypt(srv.opt_str("auth_header_enc"));
    if let Some((n, v)) = raw.split_once(':') {
        let (n, v) = (n.trim(), v.trim());
        if !n.is_empty() && !v.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return vec![(n.to_string(), v.to_string())];
        }
    }
    Vec::new()
}

/// BYOT: Header `x-mcp-ALIAS-HEADER` je Request, nur erlaubte Namen, nie speichern oder loggen.
/// Bindestriche statt Unterstriche (nginx verwirft Unterstriche in der Voreinstellung); der
/// Vergleich läuft exakt gegen Alias plus Name. Verbotene Namen werden nie durchgereicht.
pub fn byot_forbidden(name: &str) -> bool {
    // Hop-by-Hop- und andere fest gebundene Header (RFC 9110 §7.6.1) plus Host/Content-Length/Session.
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "mcp-session-id"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-type"
            | "accept"
            | "authorization-x-mcp"
    )
}

/// Drahtname eines BYOT-Headers: Alias und Name kleinschreiben, `_` zu `-` (nginx verwirft
/// Unterstriche in der Voreinstellung).
pub fn byot_wire(alias: &str, name: &str) -> String {
    format!(
        "x-mcp-{}-{}",
        alias.trim().to_ascii_lowercase().replace('_', "-"),
        name.trim().to_ascii_lowercase().replace('_', "-")
    )
}

/// Ob ein BYOT-Drahtname zwischen zwei VERSCHIEDENEN Servern mehrdeutig wäre:
/// `a`+`b-c` gegen `a-b`+`c` ergibt denselben Draht. Geprüft wird gegen alle anderen
/// BYOT-Server (deren Alias und erlaubte Namen bereits gespeichert sind).
pub fn byot_ambiguous(alias: &str, names: &[String]) -> bool {
    // Gleiche Liste doppelt (zwei gleiche Namen) ist ebenfalls ein Fehler.
    let mut seen = std::collections::HashSet::new();
    for n in names {
        if !seen.insert(n.trim().to_ascii_lowercase()) {
            return true;
        }
    }
    let alias_wire = alias.trim().to_ascii_lowercase().replace('_', "-");
    let own: Vec<String> = names.iter().map(|n| byot_wire(&alias_wire, n)).collect();
    // Alle anderen Server mit BYOT-Modus und ihren Namen.
    for r in db::q(
        "SELECT s.name AS sname, a.byot_headers FROM mcp_servers s JOIN mcpx_server_auth a ON a.server_id=s.id WHERE a.mode='byot' AND s.name<>?",
        &[&alias],
    ) {
        let other_alias = r.str("sname").to_string();
        for other_name in split_list(r.str("byot_headers")) {
            if own.contains(&byot_wire(&other_alias, &other_name)) {
                return true;
            }
        }
    }
    false
}

fn byot_headers(srv: &Row, req: Option<&HeaderMap>) -> Result<Vec<(String, String)>, CredError> {
    let Some(req) = req else {
        return Err(needs_login(srv));
    };
    let Some(row) = auth_row(srv.i64("id")) else { return Ok(Vec::new()) };
    let allowed: Vec<String> = split_list(row.str("byot_headers"));
    let alias = srv.str("name").to_ascii_lowercase();
    let mut out = Vec::new();
    for name in &allowed {
        let hname = name.trim();
        if hname.is_empty() || !hname.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            continue;
        }
        if byot_forbidden(hname) {
            continue;
        }
        let wire = byot_wire(&alias, hname);
        if let Some(v) = req.get(wire.as_str()).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
            if v.chars().any(|c| (c as u32) < 32) {
                return Err(CredError::Denied("BYOT-Header enthält ungültige Zeichen".into()));
            }
            out.push((hname.to_string(), v.to_string()));
        }
    }
    if out.is_empty() {
        return Err(needs_login(srv));
    }
    Ok(out)
}

pub fn split_list(s: &str) -> Vec<String> {
    s.split([',', '\n', ';']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

/// Zugangsdaten-Header für einen Aufruf an den Upstream. Reihenfolge der Prüfung bleibt beim Aufrufer.
pub async fn headers_for(
    _st: &AppState,
    srv: &Row,
    user: &Row,
    req: Option<&HeaderMap>,
) -> Result<Vec<(String, String)>, CredError> {
    match mode_of(srv).as_str() {
        "none" => Ok(Vec::new()),
        "byot" => byot_headers(srv, req),
        "oauth_org" | "oauth_user" => oauth_headers(srv, user).await,
        _ => Ok(fixed_header(srv)),
    }
}

/// Nach einem 401 des Upstreams einmal erneuern; `true`, wenn danach ein gültiges Token vorliegt.
pub async fn refresh_after_401(_st: &AppState, srv: &Row, user: &Row) -> bool {
    let mode = mode_of(srv);
    if mode != "oauth_org" && mode != "oauth_user" {
        return false;
    }
    let (sid, uid) = conn_key(srv, user);
    match try_refresh(sid, uid).await {
        Ok(()) => true,
        Err(_) => false,
    }
}

/// Ob ein Token als noch nutzbar gilt: Status verbunden und (Ablauf unbekannt oder nicht abgelaufen).
fn token_usable(conn: &Row, now: f64) -> bool {
    if conn.str("status") != "connected" {
        return false;
    }
    if security::decrypt(conn.opt_str("access_token_enc")).is_empty() {
        return false;
    }
    match conn.opt_f64("access_expires_at") {
        // `access_expires_at` NULL = Ablauf unbekannt (kein `expires_in` vom Anbieter): bis 401 nutzen.
        None => true,
        Some(exp) => exp - now > REFRESH_SKEW,
    }
}

async fn oauth_headers(srv: &Row, user: &Row) -> Result<Vec<(String, String)>, CredError> {
    let (sid, uid) = conn_key(srv, user);
    let Some(conn) = connection_label(sid, uid) else { return Err(needs_login(srv)) };
    if conn.str("status") != "connected" {
        return Err(needs_login(srv));
    }
    // Token nur an die Adresse senden, für die es ausgestellt wurde: Ändert der Admin die
    // Server-URL, passt `resource` nicht mehr – dann neu anmelden statt fremd zu senden.
    if discovery::normalize_resource(conn.str("resource")) != discovery::normalize_resource(srv.str("url")) {
        return Err(needs_login(srv));
    }
    let now = db::now();
    // Noch gültiges Token (auch in den letzten 60 s vor Ablauf oder ohne Refresh-Token) nie
    // verweigern: Erneuerung ist freiwillig, solange das Token gilt; erst nach echtem Ablauf
    // (oder ohne Refresh-Token bei Ablauf) gilt NeedsLogin/Unavailable.
    let still_valid = match conn.opt_f64("access_expires_at") {
        None => !security::decrypt(conn.opt_str("access_token_enc")).is_empty(),
        Some(exp) => exp > now && !security::decrypt(conn.opt_str("access_token_enc")).is_empty(),
    };
    if token_usable(&conn, now) {
        let access = security::decrypt(conn.opt_str("access_token_enc"));
        return Ok(vec![("authorization".into(), format!("Bearer {access}"))]);
    }
    // Ohne Refresh-Token: bis zum echten Ablauf nutzen (oben), danach NeedsLogin – kein 60-s-Frühschluss.
    if security::decrypt(conn.opt_str("refresh_token_enc")).is_empty() {
        if still_valid {
            let access = security::decrypt(conn.opt_str("access_token_enc"));
            return Ok(vec![("authorization".into(), format!("Bearer {access}"))]);
        }
        return Err(needs_login(srv));
    }
    // Abgelaufen (bekannter Ablauf) oder Wartezeit nach einem vorübergehenden Fehler: erneuern.
    if let Some(until) = conn.opt_f64("refresh_wait_until")
        && until > now
    {
        // Noch gültiges Token darf in der Wartezeit weitergenutzt werden (auch in den letzten 60 s).
        if still_valid {
            let access = security::decrypt(conn.opt_str("access_token_enc"));
            return Ok(vec![("authorization".into(), format!("Bearer {access}"))]);
        }
        return Err(CredError::Unavailable("Erneuerung vorübergehend nicht möglich – bitte später erneut versuchen".into()));
    }
    match try_refresh(sid, uid).await {
        Ok(()) => {
            let Some(conn2) = connection_label(sid, uid) else { return Err(needs_login(srv)) };
            let access = security::decrypt(conn2.opt_str("access_token_enc"));
            if access.is_empty() {
                Err(needs_login(srv))
            } else {
                Ok(vec![("authorization".into(), format!("Bearer {access}"))])
            }
        }
        Err(CredError::NeedsLogin { .. }) => Err(needs_login(srv)),
        Err(CredError::Unavailable(_)) => {
            // Erneuerung vorübergehend gescheitert, Token aber noch gültig: nutzen statt verweigern.
            let Some(conn2) = connection_label(sid, uid) else { return Err(needs_login(srv)) };
            let access = security::decrypt(conn2.opt_str("access_token_enc"));
            let exp_ok = match conn2.opt_f64("access_expires_at") {
                None => true,
                Some(exp) => exp > db::now(),
            };
            if !access.is_empty() && exp_ok {
                Ok(vec![("authorization".into(), format!("Bearer {access}"))])
            } else {
                Err(CredError::Unavailable("Erneuerung vorübergehend nicht möglich – bitte später erneut versuchen".into()))
            }
        }
        Err(e) => Err(e),
    }
}

/// Version einer Verbindung (für den Vergleich, ob ein Wartender wirklich ein neues Token sieht).
fn conn_version(conn: &Row) -> (String, f64) {
    (
        conn.opt_str("access_token_enc").unwrap_or("").to_string(),
        conn.opt_f64("updated_at").unwrap_or(0.0),
    )
}

/// Erneuerung unter Sperre: nur ein gleichzeitiger Versuch je Verbindung; rotiertes Token atomar speichern.
pub async fn try_refresh(server_id: i64, user_id: i64) -> Result<(), CredError> {
    let now = db::now();
    let Some(before) = connection_label(server_id, user_id) else { return Err(CredError::NeedsLogin { url: String::new() }) };
    if before.str("status") != "connected" {
        return Err(CredError::NeedsLogin { url: String::new() });
    }
    let version_before = conn_version(&before);
    let got_lock = db::ex_count(
        "UPDATE mcpx_connections SET refresh_locked_at=? WHERE server_id=? AND user_id=? AND status='connected' AND (refresh_locked_at IS NULL OR refresh_locked_at<?)",
        &[&now, &server_id, &user_id, &(now - LOCK_S)],
    );
    let Some(conn) = connection_label(server_id, user_id) else { return Err(CredError::NeedsLogin { url: String::new() }) };
    if got_lock == 0 || conn.str("status") != "connected" {
        // Ein anderer erneuert gerade: Erfolg nur, wenn das Token wirklich neu ist (andere Version),
        // nicht bloß, weil das alte noch nicht abgelaufen ist.
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let Some(conn2) = connection_label(server_id, user_id) else { return Err(CredError::NeedsLogin { url: String::new() }) };
            if conn2.str("status") != "connected" {
                return Err(CredError::NeedsLogin { url: String::new() });
            }
            if conn_version(&conn2) != version_before {
                return Ok(());
            }
        }
        return Err(CredError::Unavailable("Erneuerung läuft bereits – bitte später erneut versuchen".into()));
    }
    let refresh_plain = security::decrypt(conn.opt_str("refresh_token_enc"));
    let issuer = conn.str("issuer").to_string();
    let resource = conn.str("resource").to_string();
    let scopes = conn.str("scopes").to_string();
    let client = ClientParts::from_conn(&conn);
    // Eingetragenes Client-Secret nie an einen anderen Authorization Server schicken als beim
    // Einrichten: Der gespeicherte Issuer muss mit der Server-Konfiguration übereinstimmen.
    if client.kind == "preset"
        && let Some(row) = auth_row(server_id)
    {
        let bound = row.str("issuer").trim().trim_end_matches('/').to_string();
        if !bound.is_empty() && bound != issuer.trim_end_matches('/') {
            db::ex("UPDATE mcpx_connections SET refresh_locked_at=NULL WHERE server_id=? AND user_id=? AND refresh_locked_at=?", &[&server_id, &user_id, &now]);
            return Err(CredError::NeedsLogin { url: String::new() });
        }
    }
    // Endgültig fehlgeschlagen: Verbindung „neu anmelden“ (kein Zähler, kein Endlosversuch).
    let finish_terminal = |server_id: i64, user_id: i64, conn: &Row| -> CredError {
        crate::db::ex(
            "UPDATE mcpx_connections SET status='needs_login', refresh_locked_at=NULL, refresh_wait_until=NULL WHERE server_id=? AND user_id=? AND refresh_token_enc=?",
            &[&server_id, &user_id, &conn.str("refresh_token_enc").to_string()],
        );
        CredError::NeedsLogin { url: String::new() }
    };
    // Vorübergehend fehlgeschlagen: Wartezeit setzen, Token und Status bleiben (altes Token nutzbar).
    let finish_transient = |server_id: i64, user_id: i64, conn: &Row, msg: String| -> CredError {
        crate::db::ex(
            "UPDATE mcpx_connections SET refresh_wait_until=?, refresh_locked_at=NULL WHERE server_id=? AND user_id=? AND refresh_token_enc=?",
            &[&(db::now() + TRANSIENT_WAIT_S), &server_id, &user_id, &conn.str("refresh_token_enc").to_string()],
        );
        CredError::Unavailable(msg)
    };
    if refresh_plain.is_empty() {
        return Err(finish_terminal(server_id, user_id, &conn));
    }
    if issuer.is_empty() {
        return Err(finish_transient(server_id, user_id, &conn, "Issuer fehlt – bitte später erneut versuchen".into()));
    }
    let Some(as_doc) = oauth::as_doc_for(&issuer).await else {
        return Err(finish_transient(server_id, user_id, &conn, "Metadaten nicht ladbar – bitte später erneut versuchen".into()));
    };
    let cid = oauth::ClientId { client_id: client.id.clone(), client_secret: client.secret.clone(), kind: client.kind, meta_url: client.meta.clone(), auth_method: client.auth_method.clone(), secret_expires_at: client.secret_expires_at };
    match oauth::refresh(&refresh_plain, &resource, &as_doc, &cid).await {
        Ok(reply) => {
            // Atomar: nur speichern, wenn das Refresh-Token noch das ist, das wir verwendet haben –
            // sonst hat ein anderer Knoten schon erneuert (rotiertes Token nicht überschreiben).
            let new_scope = if reply.scopes.is_empty() { scopes } else { reply.scopes };
            let n = db::ex_count(
                "UPDATE mcpx_connections SET access_token_enc=?, refresh_token_enc=?, access_expires_at=?, scopes=?, refresh_wait_until=NULL, refresh_locked_at=NULL, updated_at=? WHERE server_id=? AND user_id=? AND refresh_token_enc=?",
                &[
                    &security::encrypt(&reply.access),
                    &security::encrypt(&reply.refresh),
                    &reply.expires_at,
                    &new_scope,
                    &db::now(),
                    &server_id,
                    &user_id,
                    &conn.opt_str("refresh_token_enc").unwrap_or("").to_string(),
                ],
            );
            if n == 0 {
                // Schon erneuert: Erfolg nur mit wirklich neuem Token (Version gewechselt).
                let Some(conn2) = connection_label(server_id, user_id) else { return Err(CredError::NeedsLogin { url: String::new() }) };
                if conn_version(&conn2) != version_before {
                    return Ok(());
                }
                return Err(CredError::Denied("bereits erneuert".into()));
            }
            Ok(())
        }
        Err(oauth::TokenError::Terminal(_msg)) => Err(finish_terminal(server_id, user_id, &conn)),
        Err(oauth::TokenError::Transient(msg)) => Err(finish_transient(server_id, user_id, &conn, msg)),
    }
}

struct ClientParts {
    id: String,
    secret: String,
    kind: &'static str,
    meta: String,
    auth_method: String,
    secret_expires_at: Option<f64>,
}

impl ClientParts {
    fn from_conn(conn: &Row) -> Self {
        let kind = match conn.str("client_kind") {
            "preset" => "preset",
            "dcr" => "dcr",
            _ => "cimd",
        };
        ClientParts {
            id: conn.str("client_id").to_string(),
            secret: security::decrypt(conn.opt_str("client_secret_enc")),
            kind,
            meta: conn.str("client_id").to_string(),
            auth_method: conn.str("client_auth_method").to_string(),
            secret_expires_at: conn.opt_f64("client_secret_expires_at"),
        }
    }
}

/// Verbindung trennen: lokal löschen und beim Anbieter widerrufen, wenn er das anbietet.
pub async fn disconnect(server_id: i64, user_id: i64) -> bool {
    let Some(conn) = connection_label(server_id, user_id) else { return false };
    let issuer = conn.str("issuer").to_string();
    let access = security::decrypt(conn.opt_str("access_token_enc"));
    let refresh_tok = security::decrypt(conn.opt_str("refresh_token_enc"));
    let client = ClientParts::from_conn(&conn);
    let cid = oauth::ClientId { client_id: client.id.clone(), client_secret: client.secret.clone(), kind: client.kind, meta_url: client.meta.clone(), auth_method: client.auth_method.clone(), secret_expires_at: client.secret_expires_at };
    if !issuer.is_empty()
        && let Some(doc) = oauth::as_doc_for(&issuer).await
    {
        oauth::revoke(&doc, &cid, &access, &refresh_tok).await;
    }
    db::ex("DELETE FROM mcpx_connections WHERE server_id=? AND user_id=?", &[&server_id, &user_id]);
    true
}

/// Alle Verbindungen eines Nutzers widerrufen und entfernen (beim Löschen des Nutzers).
pub async fn disconnect_user(user_id: i64) {
    if user_id <= 0 {
        return;
    }
    let rows = db::q("SELECT server_id FROM mcpx_connections WHERE user_id=?", &[&user_id]);
    for r in &rows {
        disconnect(r.i64("server_id"), user_id).await;
    }
}

/// Alle Verbindungen eines Servers widerrufen und entfernen (vor dem Server-Löschen oder Moduswechsel).
pub async fn disconnect_server(server_id: i64) {
    let rows = db::q("SELECT user_id FROM mcpx_connections WHERE server_id=?", &[&server_id]);
    for r in &rows {
        disconnect(server_id, r.i64("user_id")).await;
    }
    db::ex("DELETE FROM mcpx_connections WHERE server_id=?", &[&server_id]);
}

/// Zustand einer Verbindung für die Anmeldeseite (ohne Token-Werte).
pub fn connection_view(server_id: i64, user_id: i64) -> Value {
    match connection_label(server_id, user_id) {
        Some(c) => json!({
            "status": c.str("status"),
            "issuer": c.str("issuer"),
            "resource": c.str("resource"),
            "scopes": c.str("scopes"),
            "access_expires_at": c.opt_f64("access_expires_at"),
            "updated_at": c.opt_f64("updated_at").unwrap_or(0.0),
        }),
        None => json!({"status": "none"}),
    }
}

/// Gespeicherte Metadaten eines Servers für Anzeige und Wiederverwendung.
pub fn meta_of(server_id: i64) -> Option<Value> {
    db::q1("SELECT meta_json FROM mcpx_server_meta WHERE server_id=?", &[&server_id])
        .and_then(|r| serde_json::from_str::<Value>(r.str("meta_json")).ok())
}

pub fn save_meta(server_id: i64, issuer: &str, resource: &str, doc: &Value) {
    let payload = json!({"issuer": issuer, "resource": resource, "updated_at": db::now(), "resource_doc": doc.get("resource_doc").cloned().unwrap_or(Value::Null), "as_doc": doc.get("as_doc").cloned().unwrap_or(Value::Null)});
    db::ex(
        "INSERT INTO mcpx_server_meta(server_id, issuer, resource, meta_json) VALUES(?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET issuer=excluded.issuer, resource=excluded.resource, meta_json=excluded.meta_json",
        &[&server_id, &issuer, &resource, &payload.to_string()],
    );
}
