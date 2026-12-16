//! Hilfen für die Vergleichsvektoren: Laden, Maskieren flüchtiger Werte, Diff, Fake-Upstream mit Routen-Tabelle.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use regex::Regex;
use serde_json::Value;

pub fn load() -> Value {
    serde_json::from_str(include_str!("../fixtures/dialect_vectors.json")).expect("dialect_vectors.json")
}

pub fn hex_to_bytes(h: &str) -> Vec<u8> {
    hex::decode(h).unwrap_or_default()
}

static HEX32: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").expect("re"));
static UUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").expect("re"));
static T_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"chatcmpl-[0-9a-f]{24}").expect("re"));
static T_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"call_[0-9a-f]{12}").expect("re"));
static T_CREATED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""created": \d+"#).expect("re"));

/// Zufällige Werte (UUID-Hex, chatcmpl-/call_-IDs, created) auf Platzhalter setzen – in Python fest, in Rust zufällig.
pub fn mask(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(mask_text(s)),
        Value::Array(a) => Value::Array(a.iter().map(mask).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| if k == "created" && x.is_number() { (k.clone(), Value::from(0)) } else { (k.clone(), mask(x)) })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn mask_text(s: &str) -> String {
    if HEX32.is_match(s) {
        return "<hex32>".into();
    }
    if UUID.is_match(s) {
        return "<uuid>".into();
    }
    let s = T_ID.replace_all(s, "chatcmpl-X");
    let s = T_CALL.replace_all(&s, "call_X");
    T_CREATED.replace_all(&s, "\"created\": 0").into_owned()
}

/// Erster Unterschied als Pfad + beide Werte (gekürzt).
pub fn first_diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    let cut = |v: &Value| {
        let s = v.to_string();
        if s.chars().count() > 300 { format!("{}…", s.chars().take(300).collect::<String>()) } else { s }
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (k, v) in x {
                match y.get(k) {
                    None => return Some(format!("{path}.{k}: nur in Rust = {}", cut(v))),
                    Some(w) => {
                        if let Some(d) = first_diff(v, w, &format!("{path}.{k}")) {
                            return Some(d);
                        }
                    }
                }
            }
            y.keys().find(|k| !x.contains_key(*k)).map(|k| format!("{path}.{k}: nur in Python = {}", cut(&y[k])))
        }
        (Value::Array(x), Value::Array(y)) => {
            for (i, (v, w)) in x.iter().zip(y).enumerate() {
                if let Some(d) = first_diff(v, w, &format!("{path}[{i}]")) {
                    return Some(d);
                }
            }
            (x.len() != y.len()).then(|| format!("{path}: Länge Rust {} / Python {}", x.len(), y.len()))
        }
        _ => (a != b).then(|| format!("{path}: Rust {} / Python {}", cut(a), cut(b))),
    }
}

/// Sammelt Abweichungen; am Ende `done()`.
#[derive(Default)]
pub struct Diffs {
    pub list: Vec<String>,
    pub checks: usize,
}

impl Diffs {
    pub fn eq(&mut self, name: &str, got: &Value, want: &Value) {
        self.checks += 1;
        if let Some(d) = first_diff(got, want, "") {
            self.list.push(format!("{name}: {d}"));
        }
    }
    pub fn eq_text(&mut self, name: &str, got: &str, want: &str) {
        self.checks += 1;
        if got != want {
            self.list.push(format!("{name}: Rust {got:?} / Python {want:?}"));
        }
    }
    pub fn done(self) {
        assert!(self.list.is_empty(), "{} von {} Vergleichen weichen ab:\n{}", self.list.len(), self.checks, self.list.join("\n"));
        println!("{} Vergleiche identisch", self.checks);
    }
}

// --- Fake-Upstream mit Routen-Tabelle (Schlüssel wie im Python-Generator: "METHOD host pfad nextToken") --------------

#[derive(Clone, Default)]
pub struct Table {
    pub routes: Arc<HashMap<String, (u16, String)>>,
    pub log: Arc<Mutex<Vec<Value>>>,
}

async fn handle(State(t): State<Table>, req: Request) -> Response {
    let method = req.method().as_str().to_string();
    let path_q = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let rest = path_q.strip_prefix("/__h/").unwrap_or("");
    let (host, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
    let tok = url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "nextToken").map(|(_, v)| v.into_owned()).unwrap_or_default();
    if let Ok(mut l) = t.log.lock() {
        l.push(serde_json::json!([method, host, path]));
    }
    for h in [host, "*"] {
        for k in [tok.as_str(), "*"] {
            if let Some((st, text)) = t.routes.get(&format!("{method} {h} {path} {k}")) {
                return (StatusCode::from_u16(*st).unwrap_or(StatusCode::OK), text.clone()).into_response();
            }
        }
    }
    (StatusCode::NOT_FOUND, "not found").into_response()
}

pub fn router(t: Table) -> Router {
    Router::new().fallback(handle).with_state(t)
}

/// `{"METHOD host path tok": [status, text]}` → Tabelle.
pub fn table_of(routes: &Value) -> Table {
    let m: HashMap<String, (u16, String)> = routes
        .as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), (v[0].as_u64().unwrap_or(200) as u16, v[1].as_str().unwrap_or_default().to_string())))
                .collect()
        })
        .unwrap_or_default();
    Table { routes: Arc::new(m), log: Arc::default() }
}

/// URL-Umschreiber: `https://host/pfad?q` → `<fake>/__h/host/pfad?q`.
pub fn mapper(fake: String) -> impl Fn(&str) -> String + Send + Sync {
    move |u: &str| match url::Url::parse(u) {
        Ok(p) => {
            let q = p.query().map(|q| format!("?{q}")).unwrap_or_default();
            format!("{fake}/__h/{}{}{q}", p.host_str().unwrap_or(""), p.path())
        }
        Err(_) => u.to_string(),
    }
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().expect("client")
}
