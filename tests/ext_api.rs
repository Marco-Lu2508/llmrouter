//! Tests für ext::api_extra, gw_pass, gw_mcp (Port von tests/test_ext_api_extra.py und der gw_pass/gw_mcp-Teile aus
//! tests/test_ext_gateway_extra.py). Fake-Upstreams laufen auf 127.0.0.1, keine echten Netz-Calls.
//! Seiten aus pages (/login, /settings/keys, /docs) laufen über die echten Routen.
mod common;
#[path = "ext_api/csv_oauth.rs"]
mod csv_oauth;
#[path = "ext_api/endpoints.rs"]
mod endpoints;
#[path = "ext_api/keys.rs"]
mod keys;
#[path = "ext_api/f02.rs"]
mod f02;
#[path = "ext_api/mcp.rs"]
mod mcp;
#[path = "ext_api/passthrough.rs"]
mod passthrough;

use common::{PW, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::Value;

/// Tests teilen Datenbank und Prozess-Zustand → seriell ausführen.
pub static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Nutzer anlegen (exempt) oder vorhandene ID liefern.
pub fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return r.i64("id");
    }
    let name = email.split('@').next().unwrap_or("").to_string();
    db::ex(
        "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
        &[&email, &security::hash_password(PW), &name, &role, &db::now()],
    )
}

/// Zeile mit beliebigen Spalten einfügen → lastrowid.
pub fn ins(table: &str, cols: &[(&str, Value)]) -> i64 {
    let names: Vec<&str> = cols.iter().map(|(k, _)| *k).collect();
    let sql = format!("INSERT INTO {table}({}) VALUES({})", names.join(","), vec!["?"; cols.len()].join(","));
    // Value::String würde als JSON-Text (mit Anführungszeichen) gebunden → auf native SQL-Typen abbilden
    let vals: Vec<rusqlite::types::Value> = cols
        .iter()
        .map(|(_, v)| match v {
            Value::Null => rusqlite::types::Value::Null,
            Value::String(s) => rusqlite::types::Value::Text(s.clone()),
            Value::Number(n) if n.is_i64() => rusqlite::types::Value::Integer(n.as_i64().unwrap_or(0)),
            Value::Number(n) => rusqlite::types::Value::Real(n.as_f64().unwrap_or(0.0)),
            other => rusqlite::types::Value::Text(other.to_string()),
        })
        .collect();
    let args: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    db::ex(&sql, &args)
}

/// Roh-Key direkt in der DB anlegen (statt über /settings/keys, das noch Stub ist).
pub fn mkkey(uid: i64, name: &str, mgmt: bool) -> (i64, String) {
    let raw = security::new_api_key();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len() - 4..]);
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &name, &prefix, &security::hash_key(&raw), &db::now(), &i64::from(mgmt)],
    );
    (kid, raw)
}

/// Session direkt signieren und als Cookie an den Client der App hängen.
pub fn login(app: &mut TestApp, email: &str) {
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&email]).expect("Nutzer existiert");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("Cookie-Header"));
    app.client = reqwest::Client::builder()
        .default_headers(h)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
}

/// Client ohne Cookies (abgemeldet), ohne Redirect-Folgen.
pub fn logout(app: &mut TestApp) {
    app.client = app.new_client(false);
}

pub fn h(k: &str) -> String {
    format!("Bearer {k}")
}

/// GET mit Bearer-Key.
pub async fn get_k(app: &TestApp, path: &str, key: Option<&str>) -> reqwest::Response {
    let mut r = app.client.get(app.url(path));
    if let Some(k) = key {
        r = r.header("authorization", h(k));
    }
    r.send().await.expect("GET")
}

/// JSON-Antwort lesen.
pub async fn js(r: reqwest::Response) -> Value {
    r.json().await.unwrap_or(Value::Null)
}

/// Modul ohne Inline-Handler (`onclick=` …).
pub fn no_inline(html: &str) {
    let re = regex::Regex::new(r" on[a-z]+=").expect("regex");
    assert!(!re.is_match(html), "Inline-Handler gefunden");
}

pub struct World {
    pub ua: i64,
    pub ub: i64,
    pub uadm: i64,
    pub ka: String,
    pub kb: String,
    /// Management-Key von B
    pub mb: String,
}

pub const A: &str = "apx-a@example.org";
pub const B: &str = "apx-b@example.org";
pub const ADM: &str = "apx-admin@example.org";

fn mkprov(name: &str, owner: Option<i64>, label: Option<&str>) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM providers WHERE name=?", &[&name]) {
        return r.i64("id");
    }
    let label = label.map(str::to_string).unwrap_or_else(|| name.to_uppercase());
    ins(
        "providers",
        &[
            ("name", name.into()),
            ("label", label.into()),
            ("type", "openai".into()),
            ("base_url", "http://127.0.0.1:9/oa/v1".into()),
            ("api_key_enc", security::encrypt("sk-fake").into()),
            ("enabled", 1.into()),
            ("created_at", db::now().into()),
            ("owner_user_id", owner.into()),
        ],
    )
}

fn mkmodel(slug: &str, out: &str, ins_m: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        return r.i64("id");
    }
    let (author, name) = slug.split_once('/').unwrap_or(("", slug));
    ins(
        "models",
        &[
            ("slug", slug.into()),
            ("name", name.to_uppercase().into()),
            ("author", author.into()),
            ("description", "Testmodell.".into()),
            ("input_modalities", ins_m.into()),
            ("output_modalities", out.into()),
            ("enabled", 1.into()),
            ("created_at", 1_700_000_000.into()),
        ],
    )
}

fn mkroute(mid: i64, pid: i64, up: &str, pin: f64, pout: f64, extra: Vec<(&str, Value)>) {
    let mut cols: Vec<(&str, Value)> = vec![
        ("model_id", mid.into()),
        ("provider_id", pid.into()),
        ("upstream_model", up.into()),
        ("price_in", pin.into()),
        ("price_out", pout.into()),
        ("context_length", 100000.into()),
        ("max_output", 8000.into()),
    ];
    cols.extend(extra);
    ins("routes", &cols);
}

/// Welt wie die Fixture `world` in Python (einmal pro Prozess; direkt über die DB statt /settings/keys).
pub fn world() -> &'static World {
    use std::sync::OnceLock;
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        common::init_env();
        let (ua, ub, uadm) = (mkuser(A, "user"), mkuser(B, "user"), mkuser(ADM, "admin"));
        let (pub1, pub2) = (mkprov("apx-pub", None, Some("Apx Pub")), mkprov("apx-pub2", None, None));
        let (privp, bat) = (mkprov("apx-priv", Some(ua), None), mkprov("apx-batch", None, None));
        let chat = mkmodel("apxtest/chat-1", "text", "text,image");
        mkroute(chat, pub1, "chat-1", 1.0, 2.0, vec![
            ("price_cache_read", 0.1.into()),
            ("quant", "fp8".into()),
            ("max_prompt", 90000.into()),
            ("params", "[\"tools\", \"temperature\"]".into()),
        ]);
        mkroute(chat, pub2, "chat-1", 1.5, 3.0, vec![("or_status", (-1).into()), ("or_uptime", 50.0.into()), ("implicit_cache", 0.into())]);
        mkroute(chat, privp, "chat-1-priv", 0.0, 0.0, vec![("priority", (-10).into())]);
        mkroute(chat, bat, "chat-1", 0.5, 1.0, vec![("tier_rates", "{\"_only\": \"batch\"}".into())]);
        let secret = mkmodel("apxtest/secret-1", "text", "text,image");
        mkroute(secret, privp, "secret", 0.0, 0.0, vec![]);
        let img = mkmodel("apxtest/img-1", "image", "text,image");
        mkroute(img, pub1, "img-1", 0.0, 0.0, vec![]);
        let ka = mkkey(ua, "t", false).1;
        let kb = mkkey(ub, "t", false).1;
        let mb = mkkey(ub, "Verwaltung", true).1;
        World { ua, ub, uadm, ka, kb, mb }
    })
}
