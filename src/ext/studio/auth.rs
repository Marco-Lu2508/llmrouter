//! Anmeldung über die Web-Sitzung statt API-Key (wie `pg_auth` im Chat):
//! Session-Cookie + CSRF-Header, danach der Playground-Key des Nutzers.
//! Fehler immer als JSON (401 ohne Sitzung, 403 bei CSRF/IP/Sperre).
use axum::http::header;
use axum::response::Response;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::security::{compare_digest, hash_key, new_api_key};
use crate::ui::{ReqInfo, current};

/// JSON-Fehler im OpenAI-Format (wie die übrigen Studio-Antworten).
pub fn err(status: u16, msg: &str) -> Response {
    crate::proxy::err("openai", status, msg, None).into_response()
}

/// JSON-Antwort mit Status.
pub fn json_resp(status: u16, v: &Value) -> Response {
    crate::proxy::util::json_response(status, v, &[])
}

/// Playground-Key holen oder anlegen (inaktiv, nur für die Session gültig).
/// Bewusst unabhängig von der Key-Regel: Der Rohwert wird nie gespeichert oder
/// gezeigt – nutzbar ist er nur über die eingeloggte Web-Sitzung.
pub fn pg_key(u: &Row) -> Option<Row> {
    let uid = u.i64("id");
    if let Some(k) = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]) {
        return Some(k);
    }
    let kid = db::tx(|c| {
        db::ex_on(
            c,
            "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,?,0,?)",
            &[&db::ids::next(c, db::ids::Kind::Key)?, &uid, &"Playground", &"(Web-Studio)", &hash_key(&new_api_key()), &db::now()],
        )
    })
    .ok()?;
    db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid])
}

/// Kopie der Key-Zeile als aktiv kennzeichnen (nur im Speicher).
/// Die DB-Zeile bleibt inaktiv; die Sitzung wurde bereits mit Use::Playground
/// geprüft. Teilstrecken wie genmedia/mcpx verlangen Use::Infer und würden
/// sonst jeden Studio-Aufruf mit "deaktiviert" ablehnen.
pub fn activate_playground(k: &Row) -> Row {
    let mut k = k.clone();
    if k.str("name") == "Playground" {
        k.insert("active".into(), json!(1));
    }
    k
}

/// Sitzung + CSRF (POST) prüfen, Playground-Key laden, IP-Allowlist und zentrale
/// Key-Prüfung wie beim Chat (`gate` mit `Use::Playground`).
pub fn pg_auth(req: &ReqInfo) -> Result<(Row, Row), Response> {
    let Some((u, s)) = current(req) else {
        return Err(err(401, "Nicht angemeldet – bitte neu anmelden"));
    };
    if req.method != axum::http::Method::GET
        && req.method != axum::http::Method::HEAD
        && !compare_digest(req.header("x-csrf-token").unwrap_or("").as_bytes(), s.csrf.as_bytes())
    {
        return Err(err(403, "CSRF-Token ungültig – Seite neu laden"));
    }
    let Some(k) = pg_key(&u) else {
        return Err(err(500, "Playground-Key fehlt"));
    };
    if let Some(deny) = crate::ext::security_ext::ip_deny(&k, &crate::ui::client_ip(req)) {
        return Err(deny);
    }
    if let Err(d) = crate::core::gate::gate(&k, &u, crate::core::gate::Use::Playground, None, false) {
        return Err(err(d.status, &d.why));
    }
    Ok((activate_playground(&k), u))
}

/// Nur Sitzung (für GET-Ereignisse und Artefakt-Auslieferung ohne Schreibzugriff).
pub fn session_only(req: &ReqInfo) -> Result<Row, Response> {
    current(req).map(|(u, _)| u).ok_or_else(|| err(401, "Nicht angemeldet – bitte neu anmelden"))
}

/// Offene Ereignis-Ströme je Nutzer, über alle Tabs.
pub static STREAMS: crate::core::slots::Slots = crate::core::slots::Slots::new(32);
/// So lange bleibt ein Strom höchstens offen; der Browser verbindet sich danach neu.
pub const MAX_STREAM: std::time::Duration = std::time::Duration::from_secs(1800);

/// Ein offener Ereignis-Strom: belegt einen Platz und prüft regelmäßig, ob die Anmeldung noch gilt.
pub struct Watch {
    token: String,
    opened: std::time::Instant,
    checked: std::time::Instant,
    _slot: crate::core::slots::Slot,
}

impl Watch {
    /// `Err` = 429, zu viele offene Ströme.
    pub fn open(req: &ReqInfo, uid: i64) -> Result<Watch, Response> {
        let Some(slot) = STREAMS.take(uid) else {
            return Err(err(429, "Zu viele offene Verbindungen – bitte einen Tab schließen"));
        };
        let now = std::time::Instant::now();
        Ok(Watch { token: crate::ui::session::read_session_cookie(req).unwrap_or_default(), opened: now, checked: now, _slot: slot })
    }

    /// Darf der Strom weiterlaufen? Nicht nach Abmelden, Sperre oder Passwortwechsel und nicht länger als `MAX_STREAM`.
    pub fn ok(&mut self) -> bool {
        let every = std::time::Duration::from_millis(crate::ext::gw_mcp::RECHECK_MS.load(std::sync::atomic::Ordering::Relaxed));
        if self.checked.elapsed() >= every {
            if !crate::ui::session::valid_session_token(&self.token) {
                return false;
            }
            self.checked = std::time::Instant::now();
        }
        self.opened.elapsed() < MAX_STREAM
    }
}

/// Anzeige-Form einer Studio-Zeile für Listen (ohne interne Spalten).
pub fn public_row(r: &Row, skip: &[&str]) -> Value {
    let mut o = serde_json::Map::new();
    for (k, v) in r.iter() {
        if skip.contains(&k.as_str()) {
            continue;
        }
        o.insert(k.clone(), v.clone());
    }
    Value::Object(o)
}

/// Kurze zufällige Kennung (eigene Werte, nie aus Nutzereingaben).
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

/// Text auf `n` Zeichen kürzen (für Anzeige und Längengrenzen).
pub fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Antwort-Helfer: JSON mit `Cache-Control: no-store` (Studio-Daten sind privat).
pub fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("no-store")));
    r
}

/// JSON-Konstante für leere Mengen (Listenform wie übrigen APIs).
pub fn list_json(items: Vec<Value>) -> Value {
    json!({"data": items})
}
