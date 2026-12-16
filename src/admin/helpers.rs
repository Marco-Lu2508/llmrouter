//! Gemeinsame Helfer des Admin-Bereichs: Admin-Guard, Formularwerte wie Python (`form.get`, `getlist`, `float(...)`).

use std::collections::BTreeMap;

use axum::response::Response;
use minijinja::Value as MjValue;
use serde_json::{Map, Value};

use crate::db::Row;
use crate::security::Session;
use crate::ui::req::ReqInfo;
use crate::ui::session::{go, need_user};
use crate::ui;

/// Formular-Paare (wie `parse_qsl`); `get` liefert den letzten Wert (wie `MultiDict.get`).
pub type Form = [(String, String)];

/// `admin(request)` in Python: Login + Admin-Rolle + CSRF bei POST. `form_csrf` = Feld `csrf` des Formulars.
pub fn admin(req: &ReqInfo, form: Option<&Form>) -> Result<(Row, Session), Response> {
    let csrf = form.and_then(|f| fget(f, "csrf"));
    need_user(req, true, csrf)
}

/// `form.get(k)` – letzter Wert oder None.
pub fn fget<'a>(f: &'a Form, k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// `str(form.get(k) or "")` – fehlend → "".
pub fn fstr(f: &Form, k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// `form.get(k)` als Python-Wahrheitswert: vorhanden und nicht leer (Checkbox "on").
pub fn fbool(f: &Form, k: &str) -> bool {
    fget(f, k).is_some_and(|v| !v.is_empty())
}

/// `form.getlist(k)` – alle Werte in Reihenfolge.
pub fn fall<'a>(f: &'a Form, k: &str) -> Vec<&'a str> {
    f.iter().filter(|(kk, _)| kk == k).map(|(_, v)| v.as_str()).collect()
}

/// `float(s.replace(",", "."))` mit Python-Fehlerfall → None. Leer ist ebenfalls ungültig.
pub fn parse_float(s: &str) -> Option<f64> {
    s.replace(',', ".").trim().parse::<f64>().ok().filter(|v| !v.is_nan())
}

/// `int(s)` (Python) → None bei Fehler; Leerzeichen erlaubt, Vorzeichen erlaubt.
pub fn parse_int(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok()
}

/// `x if s.strip() else None` für Float-Felder mit Komma-Dezimal; ungültig → None.
pub fn opt_float(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() { None } else { parse_float(t) }
}

/// Python `dict` → `Row` (für `ui::render`).
pub fn ctx(pairs: Vec<(&str, Value)>) -> Row {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    m
}

/// Rendert eine Admin-Seite mit dem eingeloggten Admin (Status 200).
pub fn page(req: &ReqInfo, u: &Row, s: &Session, tpl: &str, c: Row) -> Response {
    ui::render(req, tpl, Some(u), Some(s), 200, c)
}

/// Rendert mit fertigen minijinja-Werten (Tupel-Schlüssel o. ä.).
pub fn page_v(req: &ReqInfo, u: &Row, s: &Session, tpl: &str, c: BTreeMap<String, MjValue>) -> Response {
    ui::render_v(req, tpl, Some(u), Some(s), 200, c)
}

/// Zeilenliste (`Vec<Row>`) → JSON-Array für den Kontext.
pub fn arr(rows: Vec<Row>) -> Value {
    Value::Array(rows.into_iter().map(Value::Object).collect())
}

/// 303 mit Meldung (`go(url, msg=…)`).
pub fn ok_go(url: &str, msg: &str) -> Response {
    go(url, Some(msg), None)
}

/// 303 mit Fehler (`go(url, err=…)`).
pub fn err_go(url: &str, err: &str) -> Response {
    go(url, None, Some(err))
}
