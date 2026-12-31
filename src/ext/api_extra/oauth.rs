//! OAuth mit PKCE (Port von api_extra.py, Abschnitt OAuth): App bekommt einen eigenen Key des Nutzers.
//! GET/POST /auth (Zustimmung), POST /api/v1/auth/keys (Tausch Code → Key). Codes sind 10 min gültig und einmalig.
use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::body::Bytes;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::keys::parse_limit;
use super::CODE_TTL;
use crate::db::{self, Row, RowExt};
use crate::security::{decrypt, encrypt, hash_key, new_api_key};
use crate::state::AppState;
use crate::ui::{self, ReqInfo, req::parse_urlencoded};

/// OAuth-Fehler (Meldung wird dem Nutzer gezeigt).
#[derive(Debug)]
pub struct OAuthError(pub String);

/// Host gegen die erlaubten Callback-Hosts prüfen (Setting `oauth_allowed_hosts`, kommagetrennt,
/// Glob wie `*.example.org` oder exakt `app.example.org`). Leer = keine Einschränkung (wie bisher).
/// Nur EXAKTE Hosts oder `*.domain` (ein Label darunter) – kein Präfix-Vergleich auf der ganzen URL.
fn callback_host_allowed(host: &str) -> bool {
    let raw = db::get_setting("oauth_allowed_hosts");
    let host_l = host.trim().trim_end_matches('.').to_lowercase();
    for part in raw.split([',', '\n', ';']) {
        let pat = part.trim().trim_start_matches('.').to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if host_l.ends_with(&format!(".{suffix}")) {
                let stem = &host_l[..host_l.len() - suffix.len() - 1];
                if !stem.is_empty() && !stem.contains('.') {
                    return true;
                }
            }
        } else if pat == host_l {
            return true;
        }
    }
    raw.trim().is_empty()
}

/// Callback-Prüfung → (url, host, origin). Nur http(s); http nur für localhost/127.0.0.1; keine Zugangsdaten/Fragmente.
pub fn check_callback(raw: &str) -> Result<(String, String, String), OAuthError> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(OAuthError("callback_url fehlt".into()));
    }
    if url.len() > 2000 || url.chars().any(|c| (c as u32) < 33) || url.contains('\\') {
        return Err(OAuthError("callback_url ist ungültig".into()));
    }
    let u = Url::parse(url).map_err(|_| OAuthError("callback_url ist ungültig".into()))?;
    let host = u.host_str().unwrap_or("").to_lowercase();
    if !matches!(u.scheme(), "http" | "https") || host.is_empty() {
        return Err(OAuthError("callback_url muss mit https:// beginnen (http:// nur für localhost)".into()));
    }
    if u.scheme() == "http" && !LOCAL.contains(&host.as_str()) {
        return Err(OAuthError("http:// ist nur für localhost, 127.0.0.1 bzw. [::1] erlaubt – sonst https:// verwenden".into()));
    }
    if host.is_empty() || (!callback_host_allowed(&host) && !LOCAL.contains(&host.as_str())) {
        return Err(OAuthError("callback_url-Host ist nicht erlaubt (oauth_allowed_hosts)".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(OAuthError("callback_url darf keine Zugangsdaten enthalten".into()));
    }
    if u.fragment().is_some() {
        return Err(OAuthError("callback_url darf kein #Fragment enthalten".into()));
    }
    let origin = match u.port() {
        Some(p) => format!("{}://{}:{p}", u.scheme(), host),
        None => format!("{}://{}", u.scheme(), host),
    };
    Ok((url.to_string(), host, origin))
}

/// Challenge-Prüfung → (challenge, method). PKCE ist Pflicht, nur S256 wird akzeptiert (R1-5).
pub fn check_challenge(ch: &str, method: &str) -> Result<(Option<String>, Option<String>), OAuthError> {
    let ch = ch.trim();
    let method = method.trim();
    if ch.is_empty() {
        return Err(OAuthError("code_challenge fehlt – PKCE (S256) ist Pflicht".into()));
    }
    let m = if method.is_empty() { "S256" } else { method };
    match m {
        "S256" => {
            let ok = ch.len() == 43 && ch.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !ok {
                return Err(OAuthError("code_challenge (S256) muss 43 Zeichen base64url ohne Padding sein".into()));
            }
        }
        "plain" => return Err(OAuthError("code_challenge_method \"plain\" wird nicht akzeptiert – bitte S256 verwenden".into())),
        _ => return Err(OAuthError("code_challenge_method muss S256 sein".into())),
    }
    Ok((Some(ch.to_string()), Some(m.to_string())))
}

/// S256: base64url(sha256(verifier)) ohne Padding.
pub fn s256(verifier: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Code-ID = HMAC des Codes (der Klartext-Code wird nirgends gespeichert).
pub fn code_id(code: &str) -> String {
    hash_key(&format!("oauth:{code}"))
}

/// Zufälliger Einmal-Code (32 Byte, base64url).
fn new_code() -> String {
    use base64::Engine;
    let mut b = [0u8; 32];
    rand::rng().fill(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Aufräumen: nie eingelöste Codes nach Ablauf → Key wieder löschen (die App hat ihn nie bekommen),
/// Roh-Key verwerfen, alte Zeilen (> 7 Tage) entfernen.
pub fn cleanup() {
    let now = db::now();
    for r in db::q("SELECT key_id FROM oauth_codes WHERE used_at IS NULL AND created_at<?", &[&(now - CODE_TTL)]) {
        if let Some(kid) = r.opt_i64("key_id").filter(|k| *k != 0) {
            db::ex("DELETE FROM api_keys WHERE id=? AND last_used_at IS NULL", &[&kid]);
        }
    }
    db::ex("UPDATE oauth_codes SET key_enc=NULL WHERE used_at IS NULL AND created_at<?", &[&(now - CODE_TTL)]);
    db::ex("DELETE FROM oauth_codes WHERE created_at<?", &[&(now - 7.0 * 86400.0)]);
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth", get(oauth_start).post(oauth_approve))
        .route("/api/v1/auth/keys", post(oauth_exchange))
        .route("/v1/auth/keys", post(oauth_exchange))
}

/// Einfache Fehlerantwort im OpenAI-Format (400, wie Python `_err`).
fn bad(msg: &str) -> Response {
    crate::proxy::err("openai", 400, msg, None).into_response()
}

const LOCAL: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Zustimmungsseite rendern (Template `ext/api_extra/oauth.html`).
fn consent(req: &ReqInfo, u: Option<&Row>, s: Option<&crate::security::Session>, status: u16, ctx: Value) -> Response {
    let c = match ctx {
        Value::Object(m) => m,
        _ => Default::default(),
    };
    ui::render(req, "ext/api_extra/oauth.html", u, s, status, c)
}

/// Strenge CSP erlaubt Formular-Ziele nur auf 'self' – der Redirect nach dem POST geht aber zur App.
fn with_form_action(mut resp: Response, origin: &str) -> Response {
    let csp = crate::web::CSP.replace("form-action 'self'", &format!("form-action 'self' {origin}"));
    if let Ok(v) = axum::http::HeaderValue::from_str(&csp) {
        resp.headers_mut().insert(axum::http::header::CONTENT_SECURITY_POLICY, v);
    }
    resp
}

/// Zustimmungsseite (GET /auth): Redirect zum Login ohne Session, sonst Validierung des Callbacks.
async fn oauth_start(req: ReqInfo) -> Response {
    let cur = ui::current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let q = |k: &str| req.query_param(k).unwrap_or("").to_string();
    let checked = check_callback(&q("callback_url"))
        .and_then(|c| check_challenge(&q("code_challenge"), &q("code_challenge_method")).map(|ch| (c, ch)));
    let ((url, host, origin), (ch, method)) = match checked {
        Ok(x) => x,
        Err(e) => return consent(&req, u, s, 400, json!({"error": e.0})),
    };
    if u.is_none() {
        let mut nxt = req.path.clone();
        let qs = req.query.iter().map(|(k, v)| format!("{}={}", ui::quote_plus(k), ui::quote_plus(v))).collect::<Vec<_>>().join("&");
        if !qs.is_empty() {
            nxt = format!("{nxt}?{qs}");
        }
        let nxt = ui::quote_plus(&nxt).replace('+', "%20");
        return ui::redirect(&format!("/login?next={nxt}"), StatusCode::SEE_OTHER);
    }
    let resp = consent(
        &req,
        u,
        s,
        200,
        json!({"host": host, "callback": url, "challenge": ch.clone().unwrap_or_default(), "method": method.clone().unwrap_or_default(),
               "local": LOCAL.contains(&host.as_str()), "pkce": ch.is_some(), "foreign": !LOCAL.contains(&host.as_str())}),
    );
    with_form_action(resp, &origin)
}

/// Zustimmung (POST /auth): legt den App-Key an und leitet mit `code` zum Callback weiter.
async fn oauth_approve(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let g = |k: &str| f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str());
    let (u, s) = match ui::need_user(&req, false, g("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let checked = check_callback(g("callback_url").unwrap_or("")).and_then(|c| {
        let ch = check_challenge(g("code_challenge").unwrap_or(""), g("code_challenge_method").unwrap_or(""))?;
        let lim_s = g("limit").unwrap_or("").trim().replace(',', ".");
        // Ohne Angabe gilt ein Standard-Limit von 10 $ (R1-5) statt „unbegrenzt“
        let lim = if lim_s.is_empty() {
            Some(10.0)
        } else {
            parse_limit(Some(&Value::String(lim_s))).map_err(|m| OAuthError(format!("Limit: {}", m.replace("limit ", ""))))?
        };
        Ok((c, ch, lim))
    });
    let ((url, host, _origin), (ch, method), lim) = match checked {
        Ok(x) => x,
        Err(e) => return consent(&req, Some(&u), Some(&s), 400, json!({"error": e.0})),
    };
    cleanup();
    let uid = u.i64("id");
    // Key-Erstellungs-Regel (ent-pol): OAuth-Keys nur, wenn Selbstbedienung erlaubt.
    if let Err(e) = crate::core::geo::check_key_create(&u) {
        return consent(&req, Some(&u), Some(&s), 400, json!({"error": e}));
    }
    let raw = new_api_key();
    let now = db::now();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len().saturating_sub(4)..]);
    let name: String = format!("App: {host}").chars().take(60).collect();
    let (_, _, dyn_max) = crate::core::geo::key_create_allowed(&u);
    let kid = match (|| -> Result<i64, (u16, String)> {
        let mut conn = db::conn().map_err(|_| (500u16, "Key konnte nicht angelegt werden.".to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| (500u16, "Key konnte nicht angelegt werden.".to_string()))?;
        crate::core::geo::check_key_quota(&tx, uid, dyn_max).map_err(|e| (400u16, e))?;
        let new_id = db::ids::next(&tx, db::ids::Kind::Key).map_err(|_| (500u16, "Key konnte nicht angelegt werden.".to_string()))?;
        let id = db::ex_on(
            &tx,
            "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset, is_mgmt) \
             VALUES(?,?,?,?,?,1,?,?,?,'never',0)",
            &[&new_id, &uid, &name, &prefix, &hash_key(&raw), &now, &now, &lim],
        )
        .map_err(|e| {
            tracing::error!("OAuth api_keys INSERT fehlgeschlagen: {e}");
            (500u16, "Key konnte nicht angelegt werden.".to_string())
        })?;
        tx.commit().map_err(|_| (500u16, "Key konnte nicht angelegt werden.".to_string()))?;
        Ok(id)
    })() {
        Ok(id) if id > 0 => id,
        Ok(_) => return consent(&req, Some(&u), Some(&s), 500, json!({"error": "Key konnte nicht angelegt werden."})),
        Err((code, m)) => return consent(&req, Some(&u), Some(&s), code, json!({"error": m})),
    };
    let code = new_code();
    let enc = encrypt(&raw);
    if let Err(e) = db::try_ex(
        "INSERT INTO oauth_codes(code, user_id, key_id, key_enc, challenge, method, callback, created_at) VALUES(?,?,?,?,?,?,?,?)",
        &[&code_id(&code), &uid, &kid, &enc, &ch, &method, &url, &now],
    ) {
        tracing::error!("OAuth oauth_codes INSERT fehlgeschlagen: {e}");
        let _ = db::try_ex("DELETE FROM api_keys WHERE id=? AND user_id=?", &[&kid, &uid]);
        return consent(&req, Some(&u), Some(&s), 500, json!({"error": "Autorisierungscode konnte nicht gespeichert werden."}));
    }
    db::audit("oauth_key", json!({"host": host, "pkce": method}), Some(uid));
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, q),
        None => (url.as_str(), ""),
    };
    let q = if query.is_empty() { String::new() } else { format!("{query}&") };
    ui::redirect(&format!("{base}?{q}code={code}"), StatusCode::SEE_OTHER)
}

/// Tausch Code → Key (POST /api/v1/auth/keys): PKCE prüfen, Code einmalig verbrauchen, Key ausliefern.
async fn oauth_exchange(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = crate::ui::ReqInfo::from_parts(&parts);
    let net = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&rq));
    let bucket = format!("oauth:{net}");
    if crate::ui::throttled(&bucket, 30, 900.0) {
        return crate::pages::json_resp(429, &json!({"error": {"message": "Zu viele Anfragen – bitte später erneut versuchen"}}));
    }
    let b = match json_body_of(body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let verifier = b.get("code_verifier").and_then(|v| v.as_str()).map(str::to_string);
    let meth_in = b.get("code_challenge_method").and_then(|v| v.as_str()).map(str::to_string);
    if code.is_empty() || code.len() > 200 {
        crate::ui::hit(&bucket);
        return bad("code fehlt");
    }
    cleanup();
    let cid = code_id(&code);
    let cbucket = format!("oauth:code:{cid}");
    if crate::ui::throttled(&cbucket, 10, 900.0) {
        return crate::pages::json_resp(429, &json!({"error": {"message": "Zu viele Fehlversuche für diesen Code"}}));
    }
    let Some(row) = db::q1("SELECT * FROM oauth_codes WHERE code=?", &[&cid]) else {
        crate::ui::hit(&bucket);
        return bad("Code unbekannt");
    };
    if row.opt_f64("used_at").is_some() {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("Code wurde schon eingelöst");
    }
    if db::now() - row.f64("created_at") > CODE_TTL {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("Code abgelaufen (10 Minuten gültig) – Anmeldung in der App neu starten");
    }
    let Some(kid) = row.opt_i64("key_id").filter(|k| *k != 0) else {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("Der Key zu diesem Code wurde inzwischen gelöscht");
    };
    // PKCE ist Pflicht (R1-5): ohne gespeicherte S256-Challenge kein Tausch
    let method = row.opt_str("method").map(str::to_string);
    let Some(chal) = row.opt_str("challenge").map(str::to_string).filter(|c| !c.is_empty()) else {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("code_challenge fehlt – PKCE (S256) ist Pflicht");
    };
    if method.as_deref() != Some("S256") {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("code_challenge_method muss S256 sein");
    }
    if let Some(mi) = meth_in.as_deref().filter(|m| !m.is_empty())
        && Some(mi) != method.as_deref()
    {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad(&format!("code_challenge_method passt nicht (erwartet {})", method.clone().unwrap_or_default()));
    }
    let Some(v) = verifier.as_deref().filter(|v| !v.is_empty()) else {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("code_verifier fehlt");
    };
    if !constant_eq(s256(v).as_bytes(), chal.as_bytes()) {
        crate::ui::hit(&bucket);
        crate::ui::hit(&cbucket);
        return bad("code_verifier passt nicht zur code_challenge");
    }
    let raw = decrypt(row.opt_str("key_enc"));
    if raw.is_empty() {
        return bad("Code unbekannt");
    }
    // Einmalig: nur wer den Code als Erster markiert, bekommt den Key.
    let n = db::try_ex_count(
        "UPDATE oauth_codes SET used_at=?, key_enc=NULL WHERE code=? AND used_at IS NULL",
        &[&db::now(), &row.str("code")],
    )
    .unwrap_or(0);
    if n != 1 {
        return bad("Code wurde schon eingelöst");
    }
    let k = db::q1(
        "SELECT k.active, u.active uactive FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.id=?",
        &[&kid],
    );
    if !k.is_some_and(|k| k.bool("active") && k.bool("uactive")) {
        return bad("Der Key oder Nutzer zu diesem Code wurde inzwischen gelöscht oder deaktiviert");
    }
    let body = serde_json::json!({"key": raw, "user_id": row.i64("user_id").to_string()});
    let mut resp = axum::Json(body).into_response();
    resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    resp
}

/// JSON-Body (Objekt) aus dem rohen Body lesen; 400 bei kaputtem JSON oder Nicht-Objekt.
async fn json_body_of(body: axum::body::Body) -> Result<serde_json::Map<String, Value>, Response> {
    let bytes = axum::body::to_bytes(body, 1_000_000).await.map_err(|_| super::keys::err_typed(413, "Request zu groß", None))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(bad("Body muss ein JSON-Objekt sein")),
        Err(_) => Err(bad("Body ist kein gültiges JSON")),
    }
}

/// Konstantzeit-Vergleich (wie secrets.compare_digest).
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    crate::security::compare_digest(a, b)
}

