//! MCP-Gateway: Admin-Seite (/admin/mcp, Save/Delete/Test) und Nutzerseite (/settings/mcp).
use std::sync::LazyLock;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};
use regex::Regex;
use serde_json::{Value, json};

use super::{HDR_NAME_RE, PROTOCOL_VERSION, allowed_ids, auth_header, may_use};
use crate::db::{self, Row, RowExt};
use crate::security::encrypt;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

const TPL_ADMIN: &str = "ext/gateway_extra/admin_mcp.html";
const TPL_USER: &str = "ext/gateway_extra/settings_mcp.html";
const BAD_UP_HEADERS: [&str; 5] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "cookie",
];

static NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,47}$").expect("static regex"));
static NM_STRIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\w .:/@()-]").expect("static regex"));

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter()
        .rev()
        .find(|(kk, _)| kk == k)
        .map(|(_, v)| v.as_str())
}

/// Test per `initialize` → (ok, Text). Die Zugangsdaten kommen über `credentials::headers_for`
/// (fester Header, BYOT oder OAuth) – kein anderer Weg als im Live-Aufruf.
pub async fn test_server(st: &AppState, srv: &Row) -> (bool, String) {
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": crate::brand::PRODUCT, "version": crate::config::VERSION}}});
    let url = srv.str("url").to_string();
    let Ok(parsed_url) = url::Url::parse(&url) else {
        return (false, "URL ist ungültig".into());
    };
    if let Err(why) = crate::net::public::check_url(&parsed_url) {
        return (false, format!("Zieladresse blockiert ({why})"));
    }
    // Derselbe SSRF-/DNS-Guard wie in mcp_proxy (kein Widerspruch zwischen Test-Button und Live-Calls!).
    let mcp_client = crate::net::public::client();
    let mut rb = mcp_client
        .post(parsed_url.as_str())
        .timeout(Duration::from_secs(20));
    // Test läuft als Admin-Verbindung des Servers (oauth_org) bzw. mit festem Header/BYOT-ohne-Request.
    let dummy_user = crate::db::Row::new();
    let mut h = match super::resolve_headers(st, srv, &dummy_user, None).await {
        Ok(v) => v,
        Err((_st2, why)) => return (false, why),
    };
    h.retain(|(k, _)| !k.eq_ignore_ascii_case("accept") && !k.eq_ignore_ascii_case("content-type"));
    h.push((
        "accept".into(),
        "application/json, text/event-stream".into(),
    ));
    h.push(("content-type".into(), "application/json".into()));
    for (k, v) in &h {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let r = match rb.body(init.to_string()).send().await {
        Ok(r) => r,
        Err(e) => {
            let n = if e.is_timeout() {
                "TimeoutException"
            } else if e.is_connect() {
                "ConnectError"
            } else {
                "RequestError"
            };
            return (false, format!("nicht erreichbar ({n})"));
        }
    };
    let status = r.status().as_u16();
    if status >= 400 {
        return (false, format!("HTTP {status}"));
    }
    let ct = r
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let sid = r
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = match crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return (false, format!("Antwort zu groß oder fehlerhaft ({e})")),
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mut data: Option<Value> = None;
    if ct.contains("text/event-stream") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("data:")
                && let Ok(d) = serde_json::from_str::<Value>(rest.trim())
                && d.is_object()
                && d.get("id").and_then(Value::as_i64) == Some(1)
            {
                data = Some(d);
                break;
            }
        }
    } else {
        data = serde_json::from_str(&text).ok();
    }
    if let Some(sid) = sid {
        // Test-Session gleich wieder über denselben GuardResolver-Client schließen (kein st.client!).
        let mut d = mcp_client
            .delete(parsed_url.as_str())
            .timeout(Duration::from_secs(10));
        for (k, v) in &h {
            d = d.header(k.as_str(), v.as_str());
        }
        let _ = d.header("mcp-session-id", sid).send().await;
    }
    let Some(res) = data
        .as_ref()
        .filter(|d| d.get("result").is_some())
        .map(|d| d["result"].clone())
    else {
        let err = data
            .as_ref()
            .and_then(|d| d.get("error"))
            .filter(|e| e.is_object());
        let extra = err
            .map(|e| {
                format!(
                    ": {}",
                    crate::proxy::util::pystr(e.get("message").unwrap_or(&Value::Null))
                        .chars()
                        .take(120)
                        .collect::<String>()
                )
            })
            .unwrap_or_default();
        return (false, format!("keine gültige initialize-Antwort{extra}"));
    };
    let si = res.get("serverInfo").cloned().unwrap_or(Value::Null);
    let sget = |k: &str| {
        si.get(k)
            .filter(|v| crate::proxy::util::truthy(Some(v)))
            .map(crate::proxy::util::pystr)
    };
    let nm_raw = format!(
        "{} {}",
        sget("name").unwrap_or("?".into()),
        sget("version").unwrap_or_default()
    );
    let nm: String = NM_STRIP
        .replace_all(nm_raw.trim(), "")
        .chars()
        .take(80)
        .collect();
    let tools = if res
        .get("capabilities")
        .and_then(|c| c.get("tools"))
        .is_some_and(|t| !t.is_null())
    {
        "Tools"
    } else {
        "keine Tools"
    };
    let pv = res
        .get("protocolVersion")
        .filter(|v| crate::proxy::util::truthy(Some(v)))
        .map(crate::proxy::util::pystr)
        .unwrap_or("?".into());
    (
        true,
        format!(
            "OK – {nm}, Protokoll {}, {tools}",
            pv.chars().take(20).collect::<String>()
        ),
    )
}

/// GET /admin/mcp
async fn admin_mcp(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let since = db::now() - 7.0 * 86400.0;
    let mut rows: Vec<Value> = vec![];
    for r in db::q("SELECT * FROM mcp_servers ORDER BY name", &[]) {
        let mut d = r.clone();
        let hint = match auth_header(&r) {
            Some((n, v)) if v.chars().count() >= 8 => format!(
                "{n}: …{}",
                v.chars()
                    .rev()
                    .take(4)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<String>()
            ),
            Some((n, _)) => format!("{n}: …"),
            None => String::new(),
        };
        d.insert("auth_hint".into(), json!(hint));
        d.remove("auth_header_enc");
        let mut ids = allowed_ids(&r);
        ids.sort_unstable();
        ids.dedup();
        d.insert("allowed".into(), json!(ids));
        let n = db::q1(
            "SELECT COUNT(*) n FROM mcp_log WHERE server=? AND ts>?",
            &[&r.str("name"), &since],
        )
        .map(|x| x.i64("n"))
        .unwrap_or(0);
        d.insert("calls".into(), json!(n));
        d.insert(
            "prices".into(),
            crate::ext::mcpx::billing::prices_json(r.i64("id")),
        );
        d.insert(
            "rules".into(),
            crate::ext::mcpx::rules::rules_json(r.i64("id")),
        );
        // Anmeldemodus/-Vorlage aus mcpx_server_auth (Makro in admin_form.html).
        let auth = crate::ext::mcpx::credentials::auth_row(r.i64("id"));
        let m = auth.as_ref().map(|a| a.str("mode")).unwrap_or("header");
        d.insert("mcpx_mode".into(), json!(m));
        d.insert(
            "mcpx_preset".into(),
            json!(auth.as_ref().map(|a| a.str("preset")).unwrap_or("")),
        );
        d.insert(
            "mcpx_scopes".into(),
            json!(auth.as_ref().map(|a| a.str("oauth_scopes")).unwrap_or("")),
        );
        d.insert(
            "mcpx_byot_headers".into(),
            json!(auth.as_ref().map(|a| a.str("byot_headers")).unwrap_or("")),
        );
        d.insert(
            "mcpx_client_id".into(),
            json!(
                auth.as_ref()
                    .map(|a| a.str("oauth_client_id"))
                    .unwrap_or("")
            ),
        );
        let has_secret = auth.as_ref().is_some_and(|a| {
            a.opt_str("oauth_client_secret_enc")
                .is_some_and(|s| !s.is_empty())
        });
        d.insert(
            "mcpx_secret_hint".into(),
            json!(if has_secret { "gesetzt" } else { "" }),
        );
        rows.push(Value::Object(d));
    }
    let users: Vec<Value> = db::q("SELECT id, email, role FROM users ORDER BY email", &[])
        .into_iter()
        .map(Value::Object)
        .collect();
    let log: Vec<Value> = db::q(
        "SELECT l.*, u.email FROM mcp_log l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 100",
        &[],
    )
    .into_iter()
    .map(Value::Object)
    .collect();
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ctx.insert("users".into(), json!(users));
    ctx.insert("log".into(), json!(log));
    ctx.insert("base".into(), json!(ui::public_base(&req)));
    // Eingebaute MCP-Server: Schalter (Admin -> MCP, nicht bei Colab-Preisen).
    ctx.insert("builtin_mcp_admin_on".into(), json!(crate::ext::mcpx_builtin::admin_global_on()));
    ctx.insert("builtin_mcp_admin_auto".into(), json!(db::get_setting("mcp_admin_auto_approve").trim() == "1"));
    ctx.insert("builtin_confirm_usd".into(), json!(db::get_setting("mcp_router_confirm_usd")));
    ctx.insert(
        "presets".into(),
        json!(
            crate::ext::mcpx::presets::PRESETS
                .iter()
                .map(|p| json!({"slug": p.slug, "label": p.label}))
                .collect::<Vec<_>>()
        ),
    );
    ui::render(&req, TPL_ADMIN, Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/mcp/builtin — Schalter der eingebauten Server (Admin).
async fn admin_mcp_builtin(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let on = |k: &str| if fget(&f, k).is_some_and(|v| !v.is_empty()) { "1" } else { "0" };
    db::set_setting("mcp_admin_on", on("mcp_admin_on"));
    db::set_setting("mcp_admin_auto_approve", on("mcp_admin_auto_approve"));
    let confirm = fget(&f, "mcp_router_confirm_usd").unwrap_or("").trim().to_string();
    if !confirm.is_empty() {
        match confirm.replace(',', ".").parse::<f64>() {
            Ok(v) if v > 0.0 && v.is_finite() => db::set_setting("mcp_router_confirm_usd", &v.to_string()),
            _ => return ui::go("/admin/mcp", None, Some("Freigabe-Schwelle muss leer oder eine Zahl > 0 sein")),
        }
    } else {
        db::set_setting("mcp_router_confirm_usd", "");
    }
    db::audit("mcp_builtin_settings", json!({"mcp_admin_on": db::get_setting("mcp_admin_on")}), Some(u.i64("id")));
    db::bump(true);
    ui::go("/admin/mcp", Some("Eingebaute MCP-Server gespeichert"), None)
}

/// POST /admin/mcp/save
async fn admin_mcp_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/mcp", None, Some(m));
    let g = |k: &str| fget(&f, k).unwrap_or("").trim().to_string();
    let sid = g("id");
    let name = g("name").to_lowercase();
    let url = g("url");
    if !NAME_RE.is_match(&name) {
        return err("Name: nur a–z, 0–9, - und _ (max. 48 Zeichen)");
    }
    let Ok(parsed_url) = url::Url::parse(&url) else {
        return err("URL ist ungültig");
    };
    if !matches!(parsed_url.scheme(), "http" | "https") || url.chars().any(|c| (c as u32) < 33) {
        return err("URL muss mit http:// oder https:// beginnen");
    }
    if let Err(why) = crate::net::public::check_url(&parsed_url) {
        return err(&format!("URL-Ziel ist nicht erlaubt ({why})"));
    }
    let auth = g("auth_header");
    if !auth.is_empty() {
        let (n, v) = auth.split_once(':').unwrap_or((auth.as_str(), ""));
        let n = n.trim();
        if v.trim().is_empty()
            || !HDR_NAME_RE.is_match(n)
            || BAD_UP_HEADERS.contains(&n.to_lowercase().as_str())
            || auth.contains('\n')
            || auth.contains('\r')
        {
            return err("Auth-Header im Format „Name: Wert“, z. B. „Authorization: Bearer …“");
        }
    }
    let mut ids: Vec<i64> = f
        .iter()
        .filter(|(k, v)| {
            k == "allowed_user_ids" && !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())
        })
        .filter_map(|(_, v)| v.parse().ok())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let label: String = g("label").chars().take(80).collect();
    let label: Option<String> = if label.is_empty() { None } else { Some(label) };
    let on = |k: &str| i64::from(fget(&f, k).is_some_and(|v| !v.is_empty()));
    let (enabled, allow_all) = (on("enabled"), on("allow_all"));
    let ids_json = crate::pyjson::dumps(&json!(ids));
    // Zusatz (mcpx): Geo/ZDR, Werkzeug-Listen, Freigaben und Preise je Server.
    let mcp_geo_raw = g("mcp_geo").to_lowercase();
    let mcp_geo = if mcp_geo_raw.is_empty() {
        String::new()
    } else if crate::core::geo::norm(&mcp_geo_raw).is_some() {
        crate::core::geo::norm(&mcp_geo_raw)
            .unwrap_or("global")
            .to_string()
    } else {
        return err(&format!("Datenresidenz „{mcp_geo_raw}“ ist unbekannt"));
    };
    let mcp_zdr: Option<i64> = match fget(&f, "mcp_zdr") {
        Some("1") => Some(1),
        Some("0") => Some(0),
        _ => None,
    };
    let tool_allow: String = g("tool_allow").chars().take(4000).collect();
    let tool_deny: String = g("tool_deny").chars().take(4000).collect();
    let approval_suggest = match g("approval_suggest").as_str() {
        "off" | "admin" | "suggested" => g("approval_suggest"),
        _ => "admin".to_string(),
    };
    // Anmeldemodus der Anmeldung (Formular-Makro in admin_form.html).
    let mcpx_mode = g("mcpx_mode");
    let mcpx_preset = g("mcpx_preset");
    let mcpx_scopes = g("mcpx_scopes");
    let mcpx_byot = g("mcpx_byot_headers");
    let mcpx_client_id = g("mcpx_client_id");
    let mcpx_secret = {
        let v = g("mcpx_client_secret");
        if v.is_empty() { None } else { Some(v) }
    };
    let mcpx_clear_client = fget(&f, "mcpx_clear_client").is_some_and(|v| !v.is_empty());
    // Eingebaute Server `router`/`admin` sind reserviert: Neue Server dürfen
    // diese Namen nicht bekommen (bestehende Zeilen behalten Vorrang).
    if sid.is_empty() && crate::ext::mcpx_builtin::reserved_name(&name) {
        return err(&format!("Name \u{201e}{name}\u{201c} ist für einen eingebauten Server reserviert"));
    }
    if let Some(dup) = db::q1("SELECT id FROM mcp_servers WHERE name=?", &[&name])
        && dup.i64("id").to_string() != sid
    {
        return err(&format!("Name „{name}“ ist schon vergeben"));
    }
    if !sid.is_empty() && sid.chars().all(|c| c.is_ascii_digit()) {
        let sid_n: i64 = sid.parse().unwrap_or(0);
        if let Some(cur) = db::q1("SELECT name FROM mcp_servers WHERE id=?", &[&sid_n])
            && let Some(m) = crate::ext::v3::declarative::locked("mcp_server", cur.str("name"))
        {
            return ui::go("/admin/mcp", None, Some(&m));
        }
        db::ex(
            "UPDATE mcp_servers SET name=?, label=?, url=?, enabled=?, allow_all=?, allowed_user_ids=?, mcp_geo=?, mcp_zdr=?, tool_allow=?, tool_deny=?, approval_suggest=? WHERE id=?",
            &[
                &name,
                &label,
                &url,
                &enabled,
                &allow_all,
                &ids_json,
                &mcp_geo,
                &mcp_zdr,
                &tool_allow,
                &tool_deny,
                &approval_suggest,
                &sid_n,
            ],
        );
        if !auth.is_empty() {
            db::ex(
                "UPDATE mcp_servers SET auth_header_enc=? WHERE id=?",
                &[&encrypt(&auth), &sid_n],
            );
        } else if fget(&f, "clear_auth").is_some_and(|v| !v.is_empty()) {
            db::ex(
                "UPDATE mcp_servers SET auth_header_enc=NULL WHERE id=?",
                &[&sid_n],
            );
        }
        // Anmeldemodus speichern (Formular-Makro der Anmeldung; Secret leer = behalten).
        let saved = crate::ext::mcpx::save_server_auth_ex(
            sid_n,
            &mcpx_mode,
            Some(&mcpx_preset),
            &mcpx_scopes,
            &mcpx_client_id,
            mcpx_secret.as_deref(),
            &mcpx_byot,
            mcpx_clear_client,
        );
        if let Err(why) = saved {
            return err(&format!("Server gespeichert, Anmeldung nicht: {why}"));
        }
    } else {
        let enc: Option<String> = if auth.is_empty() {
            None
        } else {
            Some(encrypt(&auth))
        };
        let new_id = db::ex(
            "INSERT INTO mcp_servers(name, label, url, enabled, allow_all, allowed_user_ids, auth_header_enc, mcp_geo, mcp_zdr, tool_allow, tool_deny, approval_suggest, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            &[
                &name,
                &label,
                &url,
                &enabled,
                &allow_all,
                &ids_json,
                &enc,
                &mcp_geo,
                &mcp_zdr,
                &tool_allow,
                &tool_deny,
                &approval_suggest,
                &db::now(),
            ],
        );
        if new_id > 0 {
            let saved = crate::ext::mcpx::save_server_auth_ex(
                new_id,
                &mcpx_mode,
                Some(&mcpx_preset),
                &mcpx_scopes,
                &mcpx_client_id,
                mcpx_secret.as_deref(),
                &mcpx_byot,
                mcpx_clear_client,
            );
            if let Err(why) = saved {
                return err(&format!("Server gespeichert, Anmeldung nicht: {why}"));
            }
        }
    }
    db::audit("mcp_server_save", json!({"name": name}), Some(u.i64("id")));
    ui::go(
        "/admin/mcp",
        Some(&format!("MCP-Server „{name}“ gespeichert")),
        None,
    )
}

/// POST /admin/mcp/{sid}/delete
#[axum::debug_handler]
async fn admin_mcp_delete(Path(sid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let server_name: Option<String> = db::q1("SELECT name FROM mcp_servers WHERE id=?", &[&sid]).map(|r| r.str("name").to_string());
    if let Some(server_name) = server_name {
        if let Some(m) = crate::ext::v3::declarative::locked("mcp_server", &server_name) {
            return ui::go("/admin/mcp", None, Some(&m));
        }
        // Verbindungen vorher beim Anbieter widerrufen (nicht nur per CASCADE löschen).
        crate::ext::mcpx::credentials::disconnect_server(sid).await;
        db::ex("DELETE FROM mcp_servers WHERE id=?", &[&sid]);
        super::sessions::clear_server(sid);
        db::audit("mcp_server_delete", json!({"name": server_name}), Some(u.i64("id")));
    }
    ui::go("/admin/mcp", Some("MCP-Server gelöscht"), None)
}

/// POST /admin/mcp/{sid}/test
async fn admin_mcp_test(
    State(st): State<AppState>,
    Path(sid): Path<i64>,
    req: ReqInfo,
    body: Bytes,
) -> Response {
    let f = parse_urlencoded(&body);
    if let Err(e) = ui::need_user(&req, true, fget(&f, "csrf")) {
        return e;
    }
    let Some(r) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&sid]) else {
        return ui::go("/admin/mcp", None, Some("Nicht gefunden"));
    };
    let (ok, why) = test_server(&st, &r).await;
    let m = format!("{}: {why}", r.str("name"));
    if ok {
        ui::go("/admin/mcp", Some(&m), None)
    } else {
        ui::go("/admin/mcp", None, Some(&m))
    }
}

/// POST /admin/mcp/{sid}/price – Preis je Werkzeug setzen (Admin).
async fn admin_mcp_price(Path(sid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/mcp", None, Some(m));
    let g = |k: &str| fget(&f, k).unwrap_or("").trim().to_string();
    let pattern = g("pattern");
    if pattern.is_empty() || pattern.len() > 200 {
        return err("Muster fehlt (z. B. * oder search_*)");
    }
    let kind = g("kind");
    if !matches!(kind.as_str(), "free" | "fixed" | "reported") {
        return err("Preisart ungültig");
    }
    let usd_in = g("usd").replace(',', ".");
    let usd: f64 = if usd_in.is_empty() { 0.0 } else { usd_in.parse().unwrap_or(-1.0) };
    if !usd.is_finite() || usd < 0.0 {
        return err("Betrag ungültig");
    }
    if kind == "reported" && (usd <= 0.0 || g("cost_path").is_empty()) {
        return err("Bei „gemeldet“ Obergrenze und Pfad nötig (z. B. /structuredContent/cost_usd)");
    }
    if kind == "fixed" && usd <= 0.0 {
        return err("Fixpreis muss größer als 0 sein");
    }
    crate::ext::mcpx::billing::set_price(sid, &pattern, &kind, usd, &g("cost_path"));
    db::audit(
        "mcp_price_set",
        json!({"sid": sid, "pattern": pattern, "kind": kind}),
        Some(u.i64("id")),
    );
    ui::go("/admin/mcp", Some("Preis gespeichert"), None)
}

/// POST /admin/mcp/{sid}/rule – Freigabe-Regel je Werkzeug setzen (Admin).
async fn admin_mcp_rule(Path(sid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/mcp", None, Some(m));
    let g = |k: &str| fget(&f, k).unwrap_or("").trim().to_string();
    let pattern = g("pattern");
    if pattern.is_empty() || pattern.len() > 200 {
        return err("Muster fehlt (z. B. rm_*)");
    }
    let level: i64 = g("level").parse().unwrap_or(-1);
    if !(0..=2).contains(&level) {
        return err("Stufe ungültig (0, 1 oder 2)");
    }
    crate::ext::mcpx::rules::set_rule(sid, &pattern, level);
    db::audit(
        "mcp_rule_set",
        json!({"sid": sid, "pattern": pattern, "level": level}),
        Some(u.i64("id")),
    );
    ui::go("/admin/mcp", Some("Regel gespeichert"), None)
}

/// Eine Preis- oder Freigabe-Regel entfernen (`table` ist fest, nie aus dem Request).
fn drop_rule(table: &str, sid: i64, id: i64, req: &ReqInfo, body: &Bytes) -> Response {
    let f = parse_urlencoded(body);
    let (u, _s) = match ui::need_user(req, true, Some(fget(&f, "csrf").unwrap_or(""))) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if db::ex_count(&format!("DELETE FROM {table} WHERE id=? AND srv_id=?"), &[&id, &sid]) == 0 {
        return ui::go("/admin/mcp", None, Some("Regel nicht gefunden"));
    }
    db::audit("mcp_rule_delete", json!({"sid": sid, "table": table, "id": id}), Some(u.i64("id")));
    ui::go("/admin/mcp", Some("Regel entfernt"), None)
}

/// POST /admin/mcp/{sid}/price/{id}/delete
async fn admin_mcp_price_delete(Path((sid, id)): Path<(i64, i64)>, req: ReqInfo, body: Bytes) -> Response {
    drop_rule("mcp_prices", sid, id, &req, &body)
}

/// POST /admin/mcp/{sid}/rule/{id}/delete
async fn admin_mcp_rule_delete(Path((sid, id)): Path<(i64, i64)>, req: ReqInfo, body: Bytes) -> Response {
    drop_rule("mcp_tool_rules", sid, id, &req, &body)
}

/// GET /settings/mcp
async fn settings_mcp(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows: Vec<Value> = db::q(
        "SELECT * FROM mcp_servers WHERE enabled=1 ORDER BY name",
        &[],
    )
    .into_iter()
    .filter(|r| may_use(r, &u))
    .map(|r| json!({"name": r.str("name"), "label": r.opt_str("label")}))
    .collect();
    let log: Vec<Value> = db::q(
        "SELECT * FROM mcp_log WHERE user_id=? ORDER BY id DESC LIMIT 30",
        &[&u.i64("id")],
    )
    .into_iter()
    .map(Value::Object)
    .collect();
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ctx.insert("log".into(), json!(log));
    ctx.insert("base".into(), json!(ui::public_base(&req)));
    ui::render(&req, TPL_USER, Some(&u), Some(&s), 200, ctx)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/mcp", get(admin_mcp))
        .route("/admin/mcp/save", post(admin_mcp_save))
        .route("/admin/mcp/builtin", post(admin_mcp_builtin))
        .route("/admin/mcp/{sid}/delete", post(admin_mcp_delete))
        .route("/admin/mcp/{sid}/test", post(admin_mcp_test))
        .route("/admin/mcp/{sid}/price", post(admin_mcp_price))
        .route("/admin/mcp/{sid}/rule", post(admin_mcp_rule))
        .route("/admin/mcp/{sid}/price/{id}/delete", post(admin_mcp_price_delete))
        .route("/admin/mcp/{sid}/rule/{id}/delete", post(admin_mcp_rule_delete))
        .route("/settings/mcp", get(settings_mcp))
}
