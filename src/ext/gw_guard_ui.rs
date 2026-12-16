//! Port von app/ext/gw_guard_ui.py – HTTP-Teil: /v1/moderations, /admin/guardrails, /settings/guardrails.
mod moderation;
mod pages;

use std::collections::BTreeMap;

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::gw_guard::config::Eff;
use crate::ext::gw_guard::pii::{KINDS, kind_label};
use crate::ext::gw_guard::store;
use crate::state::AppState;
use crate::ui::{self, ReqInfo};

const TPL: &str = "ext/gateway_extra/";

/// Router: /v1/moderations, /api/v1/moderations sowie die Admin-/Settings-Seiten.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/moderations", post(moderation::moderations))
        .route("/api/v1/moderations", post(moderation::moderations))
        .route("/admin/guardrails", get(pages::admin_guardrails))
        .route("/admin/guardrails/save", post(pages::admin_save))
        .route("/admin/guardrails/delete", post(pages::admin_delete))
        .route("/admin/guardrails/moderation", post(pages::admin_mod))
        .route("/settings/guardrails", get(pages::settings_guardrails))
        .route("/settings/guardrails/save", post(pages::settings_save))
        .route("/settings/guardrails/delete", post(pages::settings_delete))
}

pub(super) fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

pub(super) fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

pub(super) fn names(pairs: &[(&str, &str)]) -> Value {
    Value::Object(pairs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
}

pub(super) const KIND_NAMES: &[(&str, &str)] = &[("pii", "Sensible Daten"), ("moderation", "Moderation"), ("terms", "Gesperrte Begriffe"), ("length", "Länge")];
const ACTION_NAMES: &[(&str, &str)] = &[("mask", "maskiert"), ("block", "blockiert"), ("error", "Prüfung fehlgeschlagen")];

/// Gemeinsame Template-Werte (kinds, Labels, Namen, summary-Funktion als Wert).
pub(super) fn common(ctx: &mut BTreeMap<String, Value>) {
    ctx.insert("kinds".into(), json!(KINDS));
    ctx.insert("kind_label".into(), Value::Object(KINDS.iter().map(|k| (k.to_string(), json!(kind_label(k)))).collect()));
    ctx.insert("kind_names".into(), names(KIND_NAMES));
    ctx.insert("action_names".into(), names(ACTION_NAMES));
}

/// Wirksame Konfiguration als Template-Wert (alle Felder vorhanden).
pub(super) fn eff_value(e: &Eff) -> Value {
    let pii: Map<String, Value> = e.pii.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    json!({
        "pii": Value::Object(pii),
        "moderation": e.moderation,
        "blocked_terms": e.blocked_terms,
        "max_input_chars": e.max_input_chars,
    })
}

/// Roh-Konfiguration einer Ebene als Zeile (`_raw`): cfg, by_admin, updated_at, scope.
pub(super) fn raw_row(scope: &str) -> Option<Map<String, Value>> {
    let (cfg, by_admin, updated_at) = store::raw(scope)?;
    let mut m = Map::new();
    m.insert("scope".into(), json!(scope));
    m.insert("cfg".into(), cfg.to_json());
    m.insert("by_admin".into(), json!(by_admin));
    m.insert("updated_at".into(), json!(updated_at));
    Some(m)
}

/// Anzahl je Art/Aktion in den letzten 30 Tagen, optional für einen Nutzer.
pub(super) fn stats(user_id: Option<i64>) -> Map<String, Value> {
    let since = db::now() - 30.0 * 86400.0;
    let rows = match user_id {
        Some(uid) => db::q(
            "SELECT kind, action, COUNT(*) n FROM guardrail_events WHERE ts>? AND user_id=? GROUP BY kind, action ORDER BY n DESC",
            &[&since, &uid],
        ),
        None => db::q(
            "SELECT kind, action, COUNT(*) n FROM guardrail_events WHERE ts>? GROUP BY kind, action ORDER BY n DESC",
            &[&since],
        ),
    };
    let mut out = Map::new();
    for k in ["mask", "block", "error"] {
        out.insert(k.into(), json!(0));
    }
    let mut list = Vec::new();
    for r in &rows {
        let a = r.str("action").to_string();
        let n = r.i64("n");
        let cur = out.get(&a).and_then(Value::as_i64).unwrap_or(0);
        out.insert(a, json!(cur + n));
        list.push(json!({"kind": r.str("kind"), "action": r.str("action"), "n": n}));
    }
    out.insert("rows".into(), Value::Array(list));
    out
}

pub(super) fn render_page(req: &ReqInfo, tpl: &str, user: &Row, sess: &crate::security::Session, ctx: BTreeMap<String, Value>) -> Response {
    let mut c = ctx;
    common(&mut c);
    let mut mini: BTreeMap<String, minijinja::Value> = c.into_iter().map(|(k, v)| (k, ui::json_value(v))).collect();
    // `summary(cfg)` als aufrufbarer Wert wie in Python (G.summary)
    mini.insert(
        "summary".into(),
        minijinja::Value::from_function(|v: minijinja::Value| {
            crate::ext::gw_guard::config::summary(&crate::ext::gw_guard::config::normalize(&crate::ui::globals::to_json(&v)))
        }),
    );
    ui::render_v(req, &format!("{TPL}{tpl}"), Some(user), Some(sess), 200, mini)
}

fn pick(f: &[(String, String)], k: &str) -> Option<String> {
    fget(f, k).map(str::to_string)
}

/// Formularfelder → Roh-Konfiguration einer Ebene ('inherit' = Feld nicht setzen).
pub(super) fn form_cfg(f: &[(String, String)]) -> Value {
    let mut cfg = Map::new();
    let mut pii = Map::new();
    for k in KINDS {
        let v = pick(f, &format!("pii_{k}")).filter(|s| !s.is_empty()).unwrap_or_else(|| "inherit".into());
        if matches!(v.as_str(), "off" | "mask" | "block") {
            pii.insert(k.to_string(), json!(v));
        }
    }
    if !pii.is_empty() {
        cfg.insert("pii".into(), Value::Object(pii));
    }
    let m = pick(f, "moderation").filter(|s| !s.is_empty()).unwrap_or_else(|| "inherit".into());
    if matches!(m.as_str(), "off" | "block") {
        cfg.insert("moderation".into(), json!(m));
    }
    let terms = fstr(f, "blocked_terms");
    if !terms.trim().is_empty() {
        let list: Vec<Value> = terms.replace(',', "\n").lines().filter(|t| !t.trim().is_empty()).map(|t| json!(t)).collect();
        cfg.insert("blocked_terms".into(), Value::Array(list));
    }
    let mc = fstr(f, "max_input_chars").trim().replace('.', "");
    if !mc.is_empty() && mc.chars().all(|c| c.is_ascii_digit())
        && let Ok(n) = mc.parse::<i64>()
            && n > 0 {
                cfg.insert("max_input_chars".into(), json!(n.min(50_000_000)));
            }
    Value::Object(cfg)
}

/// Label und Nutzer-ID einer Ebene für die Admin-Tabelle (`_scope_label`).
pub(super) fn scope_label(scope: &str) -> (String, Option<i64>) {
    let (typ, sid) = scope.split_once(':').unwrap_or((scope, ""));
    match typ {
        "user" => match db::q1("SELECT email FROM users WHERE id=?", &[&sid]) {
            Some(u) => (format!("Nutzer {}", u.str("email")), sid.parse().ok()),
            None => (format!("Nutzer #{sid} (gelöscht)"), sid.parse().ok()),
        },
        "key" => match db::q1(
            "SELECT k.name, k.prefix, k.user_id, u.email FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.id=?",
            &[&sid],
        ) {
            Some(k) => {
                let name = if k.str("name").is_empty() { k.str("prefix") } else { k.str("name") };
                (format!("Key „{name}“ von {}", k.str("email")), Some(k.i64("user_id")))
            }
            None => (format!("Key #{sid} (gelöscht)"), None),
        },
        _ => ("Global".into(), None),
    }
}
