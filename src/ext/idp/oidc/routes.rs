//! Routen: GET /auth/oidc/{slug}/start|callback, POST /auth/oidc/{slug}/link (+ Aliase /auth/sso/* → IdP „sso“).
use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::super::Idp;
use super::claims;
use super::disc::{self, OidcError};
use super::verify;
use crate::db::{self, RowExt};
use crate::ext::org::Purpose;
use crate::ext::org::provision::{apply_login, resolve_login};
use crate::security;
use crate::state::AppState;
use crate::ui::{self, ReqInfo, go};

pub const COOKIE: &str = "lr_oidc";
pub const TTL: f64 = 600.0;

fn b64e(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn pairs_query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().copied()).finish()
}

pub fn redirect_uri_for(req: &ReqInfo, slug: &str) -> String {
    format!("{}/auth/oidc/{slug}/callback", ui::public_base(req))
}

fn set_state_cookie(r: &mut Response, packed: &Map<String, Value>, legacy: bool) {
    let tok = security::encrypt(&Value::Object(packed.clone()).to_string());
    let secure = ui::secure_cookies();
    let cname = crate::config::cookie_name(COOKIE);
    // __Host- erfordert Path=/; ohne __Host- bleibt es beim engeren /auth(/oidc)-Pfad.
    let path = if secure { "/" } else if legacy { "/auth" } else { "/auth/oidc" };
    let sec = if secure { "; Secure" } else { "" };
    let c = format!("{cname}={tok}; Path={path}; Max-Age={}; HttpOnly; SameSite=Lax{sec}", TTL as i64);
    if let Ok(h) = c.parse() { r.headers_mut().append(SET_COOKIE, h); }
}

fn clear_cookie(r: &mut Response) {
    let secure = ui::secure_cookies();
    let cname = crate::config::cookie_name(COOKIE);
    let sec = if secure { "; Secure" } else { "" };
    for p in ["/", "/auth/oidc", "/auth"] {
        let v = format!("{cname}=; Path={p}; Max-Age=0; HttpOnly; SameSite=Lax{sec}");
        if let Ok(h) = v.parse() { r.headers_mut().append(SET_COOKIE, h); }
        if cname != COOKIE {
            let v_leg = format!("{COOKIE}=; Path={p}; Max-Age=0; HttpOnly; SameSite=Lax{sec}");
            if let Ok(h) = v_leg.parse() { r.headers_mut().append(SET_COOKIE, h); }
        }
    }
}

fn state_unpack(tok: Option<&str>) -> Option<Map<String, Value>> {
    let tok = tok?;
    if tok.is_empty() || tok.len() > 6000 { return None; }
    let raw = security::decrypt(Some(tok));
    let Value::Object(d) = serde_json::from_str::<Value>(&raw).ok()? else { return None };
    let exp = d.get("exp").and_then(Value::as_f64).unwrap_or(0.0);
    if exp < db::now() { return None; }
    // Einmal-Verbrauch des State-Cookies gegen Replay innerhalb des 10-Minuten-Fensters.
    if !crate::ext::v3::once::consume("oidc", tok, exp + 1.0) {
        return None;
    }
    Some(d)
}

fn login_page(err: &str, nxt: &str) -> Response {
    go(&format!("/login?next={}", ui::quote(&ui::safe_next(Some(nxt)))), None, Some(err))
}

fn fail(err: &str, nxt: &str, link: bool) -> Response {
    if link {
        let mut r = go(&format!("/settings/account?err={}", ui::quote(err)), None, None);
        clear_cookie(&mut r);
        r
    } else {
        let mut r = login_page(err, nxt);
        clear_cookie(&mut r);
        r
    }
}

#[derive(Deserialize, Default)]
struct StartQ {
    #[serde(default)]
    next: String,
    #[serde(default)]
    link: String,
}

async fn start(req: ReqInfo, Path(slug): Path<String>, Query(q): Query<StartQ>) -> Response {
    if q.link == "1" || q.link == "true" {
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::METHOD_NOT_ALLOWED,
            "Account-Verknüpfung erfordert POST mit CSRF-Token",
        ));
    }
    start_inner(&req, &slug, &q.next, None).await
}

async fn link_start(req: ReqInfo, Path(slug): Path<String>, body: Bytes) -> Response {
    let pairs: std::collections::HashMap<String, String> = url::form_urlencoded::parse(&body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let (u, _s) = match ui::need_user(&req, false, pairs.get("csrf").map(String::as_str)) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let next = pairs.get("next").map(String::as_str).unwrap_or("/settings/account");
    start_inner(&req, &slug, next, Some(u.i64("id"))).await
}

fn link_uid_now(req: &ReqInfo) -> Option<i64> {
    ui::current(req).map(|(u, _)| u.i64("id"))
}

async fn start_inner(req: &ReqInfo, slug: &str, next_raw: &str, link_uid: Option<i64>) -> Response {
    let nxt: String = {
        let t: String = next_raw.chars().take(500).collect();
        ui::safe_next(if t.is_empty() { None } else { Some(&t) })
    };
    let want_link = link_uid.is_some();
    let Some(idp) = super::super::by_slug(slug) else {
        return login_page("Identitätsanbieter nicht gefunden", &nxt);
    };
    if idp.kind != "oidc" || !idp.enabled {
        return login_page("Identitätsanbieter ist nicht aktiv", &nxt);
    }
    let issuer = idp.cfg_str("issuer");
    let client_id = idp.cfg_str("client_id");
    if issuer.is_empty() || client_id.is_empty() {
        return login_page("Identitätsanbieter ist nicht eingerichtet", &nxt);
    }
    let ip = crate::ui::session::rate_key_ip(&ui::client_ip(req));
    // Drossel je Anbieter und IP (ein kaputter Anbieter soll die anderen nicht sperren; alte Einzel-SSO-Drossel war `sso:{ip}`).
    if ui::throttled(&format!("sso:{ip}:{}", idp.slug), 30, 900.0) {
        return go("/login", None, Some("Zu viele SSO-Versuche – 15 Minuten warten"));
    }
    let doc = match disc::discover(&issuer, false).await {
        Ok(d) => d,
        Err(OidcError(m)) => return fail(&format!("{}: {m}", idp.label), &nxt, want_link),
    };
    let state = security::token_urlsafe(24);
    let nonce = security::token_urlsafe(24);
    let verifier = security::token_urlsafe(48);
    let challenge = b64e(&<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    let ep = doc.get("authorization_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    let scopes = {
        let s = idp.cfg_str("scopes");
        if s.is_empty() { "openid email profile".to_string() } else { s }
    };
    let ruri = redirect_uri_for(req, &idp.slug);
    let query = pairs_query(&[
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", ruri.as_str()),
        ("scope", scopes.as_str()),
        ("state", state.as_str()),
        ("nonce", nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    let sep = if ep.contains('?') { "&" } else { "?" };
    let mut packed = Map::new();
    packed.insert("slug".into(), json!(idp.slug));
    packed.insert("s".into(), json!(state));
    packed.insert("n".into(), json!(nonce));
    packed.insert("v".into(), json!(verifier));
    packed.insert("next".into(), json!(nxt));
    packed.insert("exp".into(), json!(db::now() + TTL));
    packed.insert("iss".into(), json!(issuer));
    packed.insert("r".into(), json!(ruri));
    if let Some(uid) = link_uid {
        packed.insert("link_uid".into(), json!(uid));
    }
    let mut r = ui::redirect(&format!("{ep}{sep}{query}"), axum::http::StatusCode::SEE_OTHER);
    set_state_cookie(&mut r, &packed, req.path.starts_with("/auth/sso"));
    r.headers_mut().insert(CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    r
}

#[derive(Deserialize, Default)]
struct CallbackQ {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

fn urlencode_c(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20")
}

async fn exchange(doc: &Map<String, Value>, idp: &Idp, code: &str, verifier: &str, ruri: &str) -> Result<Value, OidcError> {
    let secret = idp.secret();
    let client_id = idp.cfg_str("client_id");
    let methods: Vec<String> = doc
        .get("token_endpoint_auth_methods_supported")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["client_secret_basic".into()]);
    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".into()),
        ("code", code.into()),
        ("redirect_uri", ruri.into()),
        ("code_verifier", verifier.into()),
    ];
    let mut basic: Option<(String, String)> = None;
    if !secret.is_empty() && methods.iter().any(|m| m == "client_secret_basic") {
        basic = Some((urlencode_c(&client_id), urlencode_c(&secret)));
    } else if !secret.is_empty() && methods.iter().any(|m| m == "client_secret_post") {
        form.push(("client_id", client_id.clone()));
        form.push(("client_secret", secret.clone()));
    } else if !secret.is_empty() {
        // Unbekannte Methode: als Basic versuchen (alt wie bisher)
        basic = Some((urlencode_c(&client_id), urlencode_c(&secret)));
    } else {
        form.push(("client_id", client_id.clone()));
    }
    let token_ep = doc.get("token_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    if !disc::url_ok(&token_ep) {
        return Err("Token-Endpunkt ungültig".into());
    }
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.iter().map(|(k, v)| (*k, v.as_str())))
        .finish();
    let mut rq = disc::http_client()
        .post(&token_ep)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
    if let Some((u, p)) = basic {
        rq = rq.basic_auth(u, Some(p));
    }
    let resp = rq.send().await.map_err(|_| OidcError("Token-Tausch fehlgeschlagen (Anbieter nicht erreichbar oder ungültige Antwort)".into()))?;
    let status = resp.status().as_u16();
    let raw = crate::proxy::util::read_limited(resp, 4 * 1024 * 1024)
        .await
        .map_err(|_| OidcError("Token-Tausch fehlgeschlagen (Anbieter nicht erreichbar oder ungültige Antwort)".into()))?;
    let body: Value = serde_json::from_slice(&raw)
        .map_err(|_| OidcError("Token-Tausch fehlgeschlagen (Anbieter nicht erreichbar oder ungültige Antwort)".into()))?;
    let id_token = body.get("id_token").and_then(Value::as_str).unwrap_or("");
    if status != 200 || !body.is_object() || id_token.is_empty() {
        let raw = body.get("error").and_then(Value::as_str).unwrap_or("");
        let err: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-' || *c == ' ').take(60).collect();
        let suffix = if err.is_empty() { String::new() } else { format!(": {err}") };
        return Err(format!("Token-Tausch fehlgeschlagen (HTTP {status}{suffix})").into());
    }
    Ok(body)
}

async fn callback(req: ReqInfo, Path(slug): Path<String>, Query(q): Query<CallbackQ>) -> Response {
    callback_inner(&req, &slug, &q).await
}

async fn callback_inner(req: &ReqInfo, slug_expected: &str, q: &CallbackQ) -> Response {
    let ip = crate::ui::session::rate_key_ip(&ui::client_ip(req));
    let st = {
        let cname = crate::config::cookie_name(COOKIE);
        state_unpack(req.cookie(&cname).as_deref())
    };
    let nxt = st.as_ref().and_then(|s| s.get("next")).and_then(Value::as_str).unwrap_or("/").to_string();
    let link_uid_stored: Option<i64> = st.as_ref().and_then(|s| s.get("link_uid")).and_then(Value::as_i64);
    let is_link = link_uid_stored.is_some();
    let do_fail = |msg: &str| -> Response {
        ui::hit(&format!("sso:{ip}:{slug_expected}"));
        fail(msg, &nxt, is_link)
    };

    let Some(idp) = super::super::by_slug(slug_expected) else {
        return do_fail("Identitätsanbieter nicht gefunden");
    };
    if idp.kind != "oidc" || !idp.enabled {
        return do_fail("Identitätsanbieter ist nicht aktiv");
    }
    if !q.error.is_empty() {
        let raw = if q.error_description.is_empty() { &q.error } else { &q.error_description };
        let why: String = raw.chars().filter(|c| c.is_alphanumeric() || " .,:;()-".contains(*c)).take(120).collect();
        let why = if why.is_empty() {
            q.error.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(60).collect()
        } else {
            why
        };
        return do_fail(&format!("Anmeldung beim Identitätsanbieter abgebrochen: {why}"));
    }
    let Some(st) = st.clone() else {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut anmelden");
    };
    let slug_in_cookie = st.get("slug").and_then(Value::as_str).unwrap_or("");
    if slug_in_cookie != slug_expected {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut anmelden");
    }
    let st_s = st.get("s").and_then(Value::as_str).unwrap_or("");
    if q.state.is_empty() || !security::compare_digest(st_s.as_bytes(), q.state.as_bytes()) {
        return do_fail("Anmeldung ungültig oder abgelaufen – bitte erneut anmelden");
    }
    let issuer_now = idp.cfg_str("issuer");
    if st.get("iss").and_then(Value::as_str) != Some(issuer_now.as_str()) {
        return do_fail("Einstellungen wurden geändert – bitte erneut anmelden");
    }
    if q.code.is_empty() || q.code.len() > 4096 {
        return do_fail("Kein Autorisierungscode erhalten");
    }
    // Link: dieselbe Session wie am Start
    if let Some(want_uid) = link_uid_stored {
        match link_uid_now(req) {
            Some(uid) if uid == want_uid => {}
            _ => return do_fail("Zum Verknüpfen ist dieselbe Anmeldung nötig (bitte erneut verknüpfen)"),
        }
    }
    let verifier = st.get("v").and_then(Value::as_str).unwrap_or("").to_string();
    let nonce = st.get("n").and_then(Value::as_str).unwrap_or("").to_string();
    let doc = match disc::discover(&issuer_now, false).await {
        Ok(d) => d,
        Err(OidcError(m)) => return do_fail(&format!("{}: {m}", idp.label)),
    };
    // dieselbe redirect_uri wie beim Start (aus dem verschlüsselten Cookie), nicht erneut aus dem Host-Header
    let ruri = st.get("r").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| redirect_uri_for(req, &idp.slug));
    let tok = match exchange(&doc, &idp, &q.code, &verifier, &ruri).await {
        Ok(t) => t,
        Err(OidcError(m)) => return do_fail(&format!("{}: {m}", idp.label)),
    };
    let jwks_uri = doc.get("jwks_uri").and_then(Value::as_str).unwrap_or("").to_string();
    let id_token = tok.get("id_token").and_then(Value::as_str).unwrap_or("").to_string();
    let client_id = idp.cfg_str("client_id");
    let claims = match verify::verify_id_token(&id_token, &doc, &client_id, &nonce, &jwks_uri).await {
        Ok(c) => c,
        Err(OidcError(m)) => return do_fail(&format!("{}: {m}", idp.label)),
    };
    let access = tok.get("access_token").and_then(Value::as_str).map(str::to_string);
    // Userinfo nur ergänzend, nur bei gleichem sub (über subject_claim des IdP – hier sub als Anker)
    let sub_anchor = claims.get("sub").and_then(Value::as_str).unwrap_or("").to_string();
    let ui_map = if claims_need_userinfo(&idp, &claims) {
        claims::userinfo(&doc, access.as_deref(), &sub_anchor).await
    } else {
        Map::new()
    };
    let ext = match claims::ext_identity(&idp, &claims, &ui_map, access.as_deref()).await {
        Ok(e) => e,
        Err(OidcError(m)) => return do_fail(&m),
    };
    // email_verified=false: E-Mail gilt als unbestätigt (kein Verknüpfen/Anlegen über die Adresse, siehe provision) –
    // bereits verknüpfte Identitäten (Subject) melden sich trotzdem an.
    // Klartext-Fehlermeldungen von provision ans Login (wie bisher üblich)
    let purpose = match link_uid_stored {
        Some(uid) => Purpose::Link(uid),
        None => Purpose::Login,
    };
    // H1: erst nur lesend entscheiden. Hat der Nutzer 2FA, wird die Identität serverseitig zurückgehalten
    // und erst nach bestandener Challenge angewendet – vorher ändert sich am Account nichts.
    match resolve_login(&idp, &ext, purpose) {
        Ok(resolved) => {
            if is_link {
                match apply_login(&idp, &ext, &resolved) {
                    Ok(_) => {
                        let mut r = ui::redirect("/settings/account?msg=Verkn%C3%BCpft", axum::http::StatusCode::SEE_OTHER);
                        clear_cookie(&mut r);
                        r
                    }
                    Err(e) => do_fail(&e),
                }
            } else if resolved.is_new {
                // Neuer Account: kein 2FA möglich → wie bisher sofort anlegen und Session ausstellen.
                match apply_login(&idp, &ext, &resolved) {
                    Ok(user) => {
                        let mut r = crate::pages::set_session(
                            ui::redirect(&ui::safe_next(Some(&nxt)), axum::http::StatusCode::SEE_OTHER),
                            &user,
                        );
                        clear_cookie(&mut r);
                        r
                    }
                    Err(e) => do_fail(&e),
                }
            } else {
                let user_row = match db::q1("SELECT * FROM users WHERE id=?", &[&resolved.uid]) {
                    Some(u) => u,
                    None => return do_fail("Account nicht gefunden"),
                };
                let mut r = if let Some(ch) = crate::ext::security_ext::totp_handlers::maybe_challenge_sync(
                    req,
                    &user_row,
                    &ui::safe_next(Some(&nxt)),
                    Some((idp.id, ext.clone())),
                ) {
                    ch
                } else {
                    match apply_login(&idp, &ext, &resolved) {
                        Ok(user) => crate::pages::set_session(
                            ui::redirect(&ui::safe_next(Some(&nxt)), axum::http::StatusCode::SEE_OTHER),
                            &user,
                        ),
                        Err(e) => return do_fail(&e),
                    }
                };
                clear_cookie(&mut r);
                r
            }
        }
        Err(e) => do_fail(&e),
    }
}

fn claims_need_userinfo(idp: &Idp, claims: &Map<String, Value>) -> bool {
    let email_key = idp.cfg_str("email_claim");
    let has_email = (!email_key.is_empty() && claims.get(&email_key).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty()))
        || claims.get("email").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
    let groups_key = idp.cfg_str("groups_claim");
    let has_groups = groups_key.is_empty()
        || matches!(claims.get(&groups_key), Some(Value::Array(a)) if !a.is_empty())
        || claims.get(&groups_key).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
    !has_email || !has_groups
}

// Aliase auf IdP „sso“
async fn legacy_start(req: ReqInfo, Query(q): Query<StartQ>) -> Response {
    if q.link == "1" || q.link == "true" {
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::METHOD_NOT_ALLOWED,
            "Account-Verknüpfung erfordert POST mit CSRF-Token",
        ));
    }
    start_inner(&req, "sso", &q.next, None).await
}
async fn legacy_link_start(req: ReqInfo, body: Bytes) -> Response {
    link_start(req, Path("sso".to_string()), body).await
}
async fn legacy_callback(req: ReqInfo, Query(q): Query<CallbackQ>) -> Response {
    callback_inner(&req, "sso", &q).await
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/{slug}/start", get(start))
        .route("/auth/oidc/{slug}/link", post(link_start))
        .route("/auth/oidc/{slug}/callback", get(callback))
        .route("/auth/sso/start", get(legacy_start))
        .route("/auth/sso/link", post(legacy_link_start))
        .route("/auth/sso/callback", get(legacy_callback))
}

pub fn redirect_uri(idp: &Idp, base: &str) -> String {
    format!("{}/auth/oidc/{}/callback", base.trim_end_matches('/'), idp.slug)
}
