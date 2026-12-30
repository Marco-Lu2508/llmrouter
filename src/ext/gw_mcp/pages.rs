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

use super::{HDR_NAME_RE, PROTOCOL_VERSION, allowed_ids, auth_header, may_use, upstream_headers};
use crate::db::{self, Row, RowExt};
use crate::security::encrypt;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

const TPL_ADMIN: &str = "ext/gateway_extra/admin_mcp.html";
const TPL_USER: &str = "ext/gateway_extra/settings_mcp.html";
const BAD_UP_HEADERS: [&str; 5] = ["host", "content-length", "transfer-encoding", "connection", "cookie"];

static NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,47}$").expect("static regex"));
static NM_STRIP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w .:/@()-]").expect("static regex"));

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// Test per `initialize` → (ok, Text).
pub async fn test_server(_st: &AppState, srv: &Row) -> (bool, String) {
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
    let mut rb = mcp_client.post(parsed_url.as_str()).timeout(Duration::from_secs(20));
    let mut h = upstream_headers(srv, None, None);
    h.retain(|(k, _)| !k.eq_ignore_ascii_case("accept") && !k.eq_ignore_ascii_case("content-type"));
    h.push(("accept".into(), "application/json, text/event-stream".into()));
    h.push(("content-type".into(), "application/json".into()));
    for (k, v) in &h {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let r = match rb.body(init.to_string()).send().await {
        Ok(r) => r,
        Err(e) => {
            let n = if e.is_timeout() { "TimeoutException" } else if e.is_connect() { "ConnectError" } else { "RequestError" };
            return (false, format!("nicht erreichbar ({n})"));
        }
    };
    let status = r.status().as_u16();
    if status >= 400 {
        return (false, format!("HTTP {status}"));
    }
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let sid = r.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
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
        let mut d = mcp_client.delete(parsed_url.as_str()).timeout(Duration::from_secs(10));
        for (k, v) in upstream_headers(srv, None, None) {
            d = d.header(k.as_str(), v.as_str());
        }
        let _ = d.header("mcp-session-id", sid).send().await;
    }
    let Some(res) = data.as_ref().filter(|d| d.get("result").is_some()).map(|d| d["result"].clone()) else {
        let err = data.as_ref().and_then(|d| d.get("error")).filter(|e| e.is_object());
        let extra = err
            .map(|e| format!(": {}", crate::proxy::util::pystr(e.get("message").unwrap_or(&Value::Null)).chars().take(120).collect::<String>()))
            .unwrap_or_default();
        return (false, format!("keine gültige initialize-Antwort{extra}"));
    };
    let si = res.get("serverInfo").cloned().unwrap_or(Value::Null);
    let sget = |k: &str| si.get(k).filter(|v| crate::proxy::util::truthy(Some(v))).map(crate::proxy::util::pystr);
    let nm_raw = format!("{} {}", sget("name").unwrap_or("?".into()), sget("version").unwrap_or_default());
    let nm: String = NM_STRIP.replace_all(nm_raw.trim(), "").chars().take(80).collect();
    let tools = if res.get("capabilities").and_then(|c| c.get("tools")).is_some_and(|t| !t.is_null()) { "Tools" } else { "keine Tools" };
    let pv = res.get("protocolVersion").filter(|v| crate::proxy::util::truthy(Some(v))).map(crate::proxy::util::pystr).unwrap_or("?".into());
    (true, format!("OK – {nm}, Protokoll {}, {tools}", pv.chars().take(20).collect::<String>()))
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
            Some((n, v)) if v.chars().count() >= 8 => format!("{n}: …{}", v.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<String>()),
            Some((n, _)) => format!("{n}: …"),
            None => String::new(),
        };
        d.insert("auth_hint".into(), json!(hint));
        d.remove("auth_header_enc");
        let mut ids = allowed_ids(&r);
        ids.sort_unstable();
        ids.dedup();
        d.insert("allowed".into(), json!(ids));
        let n = db::q1("SELECT COUNT(*) n FROM mcp_log WHERE server=? AND ts>?", &[&r.str("name"), &since]).map(|x| x.i64("n")).unwrap_or(0);
        d.insert("calls".into(), json!(n));
        rows.push(Value::Object(d));
    }
    let users: Vec<Value> = db::q("SELECT id, email, role FROM users ORDER BY email", &[]).into_iter().map(Value::Object).collect();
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
    ui::render(&req, TPL_ADMIN, Some(&u), Some(&s), 200, ctx)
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
        if v.trim().is_empty() || !HDR_NAME_RE.is_match(n) || BAD_UP_HEADERS.contains(&n.to_lowercase().as_str()) || auth.contains('\n') || auth.contains('\r') {
            return err("Auth-Header im Format „Name: Wert“, z. B. „Authorization: Bearer …“");
        }
    }
    let mut ids: Vec<i64> = f.iter().filter(|(k, v)| k == "allowed_user_ids" && !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())).filter_map(|(_, v)| v.parse().ok()).collect();
    ids.sort_unstable();
    ids.dedup();
    let label: String = g("label").chars().take(80).collect();
    let label: Option<String> = if label.is_empty() { None } else { Some(label) };
    let on = |k: &str| i64::from(fget(&f, k).is_some_and(|v| !v.is_empty()));
    let (enabled, allow_all) = (on("enabled"), on("allow_all"));
    let ids_json = crate::pyjson::dumps(&json!(ids));
    if let Some(dup) = db::q1("SELECT id FROM mcp_servers WHERE name=?", &[&name])
        && dup.i64("id").to_string() != sid
    {
        return err(&format!("Name „{name}“ ist schon vergeben"));
    }
    if !sid.is_empty() && sid.chars().all(|c| c.is_ascii_digit()) {
        let sid_n: i64 = sid.parse().unwrap_or(0);
        db::ex(
            "UPDATE mcp_servers SET name=?, label=?, url=?, enabled=?, allow_all=?, allowed_user_ids=? WHERE id=?",
            &[&name, &label, &url, &enabled, &allow_all, &ids_json, &sid_n],
        );
        if !auth.is_empty() {
            db::ex("UPDATE mcp_servers SET auth_header_enc=? WHERE id=?", &[&encrypt(&auth), &sid_n]);
        } else if fget(&f, "clear_auth").is_some_and(|v| !v.is_empty()) {
            db::ex("UPDATE mcp_servers SET auth_header_enc=NULL WHERE id=?", &[&sid_n]);
        }
    } else {
        let enc: Option<String> = if auth.is_empty() { None } else { Some(encrypt(&auth)) };
        db::ex(
            "INSERT INTO mcp_servers(name, label, url, enabled, allow_all, allowed_user_ids, auth_header_enc, created_at) VALUES(?,?,?,?,?,?,?,?)",
            &[&name, &label, &url, &enabled, &allow_all, &ids_json, &enc, &db::now()],
        );
    }
    db::audit("mcp_server_save", json!({"name": name}), Some(u.i64("id")));
    ui::go("/admin/mcp", Some(&format!("MCP-Server „{name}“ gespeichert")), None)
}

/// POST /admin/mcp/{sid}/delete
async fn admin_mcp_delete(Path(sid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(r) = db::q1("SELECT name FROM mcp_servers WHERE id=?", &[&sid]) {
        db::ex("DELETE FROM mcp_servers WHERE id=?", &[&sid]);
        super::sessions::clear_server(sid);
        db::audit("mcp_server_delete", json!({"name": r.str("name")}), Some(u.i64("id")));
    }
    ui::go("/admin/mcp", Some("MCP-Server gelöscht"), None)
}

/// POST /admin/mcp/{sid}/test
async fn admin_mcp_test(State(st): State<AppState>, Path(sid): Path<i64>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    if let Err(e) = ui::need_user(&req, true, fget(&f, "csrf")) {
        return e;
    }
    let Some(r) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&sid]) else {
        return ui::go("/admin/mcp", None, Some("Nicht gefunden"));
    };
    let (ok, why) = test_server(&st, &r).await;
    let m = format!("{}: {why}", r.str("name"));
    if ok { ui::go("/admin/mcp", Some(&m), None) } else { ui::go("/admin/mcp", None, Some(&m)) }
}

/// GET /settings/mcp
async fn settings_mcp(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows: Vec<Value> = db::q("SELECT * FROM mcp_servers WHERE enabled=1 ORDER BY name", &[])
        .into_iter()
        .filter(|r| may_use(r, &u))
        .map(|r| json!({"name": r.str("name"), "label": r.opt_str("label")}))
        .collect();
    let log: Vec<Value> = db::q("SELECT * FROM mcp_log WHERE user_id=? ORDER BY id DESC LIMIT 30", &[&u.i64("id")])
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
        .route("/admin/mcp/{sid}/delete", post(admin_mcp_delete))
        .route("/admin/mcp/{sid}/test", post(admin_mcp_test))
        .route("/settings/mcp", get(settings_mcp))
}
