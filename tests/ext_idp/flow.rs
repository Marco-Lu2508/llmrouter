//! Helfer für die IdP-Tests: Anbieter über die Admin-Seiten anlegen/aktivieren, kompletter OIDC-Ablauf.
use std::collections::HashMap;

use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Map, Value};

use crate::client::{C, R};
use crate::oidc::{self, Code, Key, OIDC};
use crate::{Env, login, post};

/// IdP über /admin/idp anlegen und über die Bearbeiten-Seite mit Discovery-Config speichern + aktivieren.
pub async fn setup_idp(env: &Env, slug: &str, prefix: &str, over: &[(&str, &str)]) -> i64 {
    let c = &env.c;
    login(c, "idpadmin@t.org").await;
    let (client_id, secret) = if prefix == "oidc-b" { (oidc::CLIENT_B, oidc::SECRET_B) } else { (oidc::CLIENT_A, oidc::SECRET_A) };
    let issuer = format!("{}/{prefix}", env.up);
    // Anlegen (falls nötig)
    let id = match db::q1("SELECT id FROM idps WHERE slug=?", &[&slug]) {
        Some(r) => r.i64("id"),
        None => {
            let label = format!("Test {slug}");
            let r = post(c, "/admin/idp", &[("kind", "oidc"), ("preset", "generic"), ("label", &label), ("slug", slug)], Some("/admin/idp")).await;
            let loc = r.loc();
            let id: i64 = loc.trim_start_matches("/admin/idp/").split(['?', '&']).next().and_then(|s| s.parse().ok()).unwrap_or(0);
            assert!(id > 0, "Anlegen fehlgeschlagen: {} {}", loc, r.err());
            id
        }
    };
    let page = format!("/admin/idp/{id}");
    let mut data: Vec<(String, String)> = vec![
        ("label".into(), format!("Test {slug}")),
        ("enabled".into(), "1".into()),
        ("position".into(), "0".into()),
        ("key_max_age_days".into(), "0".into()),
        ("domains".into(), "".into()),
        ("required_groups".into(), "".into()),
        ("autocreate".into(), "1".into()),
        ("sync_groups".into(), "1".into()),
        ("oidc_issuer".into(), issuer.clone()),
        ("oidc_client_id".into(), client_id.into()),
        ("oidc_client_secret".into(), secret.into()),
        ("oidc_scopes".into(), "openid email profile".into()),
        ("oidc_subject_claim".into(), "sub".into()),
        ("oidc_email_claim".into(), "email".into()),
        ("oidc_name_claim".into(), "name".into()),
        ("oidc_groups_claim".into(), "groups".into()),
        ("oidc_dept_claim".into(), "department".into()),
    ];
    for (k, v) in over {
        data.retain(|(n, _)| n != k);
        data.push((k.to_string(), v.to_string()));
    }
    let refs: Vec<(&str, &str)> = data.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = post(c, &page, &refs, Some(&page)).await;
    assert!(r.msg().contains("Gespeichert"), "IdP {slug} speichern fehlgeschlagen: err={} loc={}", r.err(), r.loc());
    id
}

pub struct Flow {
    pub claims: Map<String, Value>,
    pub drop: Vec<String>,
    pub alg: String,
    pub key: Key,
    pub kid: Option<String>,
    pub state: Option<String>,
    pub nxt: String,
    pub nonce: Option<String>,
    pub link: bool,
    pub claims_subject: Option<String>,
}

impl Default for Flow {
    fn default() -> Self {
        Flow { claims: Map::new(), drop: vec![], alg: "RS256".into(), key: Key::Default, kid: None, state: None, nxt: "/settings/credits".into(), nonce: None, link: false, claims_subject: None }
    }
}

/// /auth/oidc/{slug}/start (oder /link per POST+CSRF bei o.link) → Code hinterlegen → Callback.
pub async fn oidc_flow(env: &Env, c: &C, slug: &str, prefix: &str, start_path: &str, email: &str, o: Flow) -> R {
    let r = if o.link {
        let link_path = start_path.strip_suffix("/start").map(|p| format!("{p}/link")).unwrap_or_else(|| format!("/auth/oidc/{slug}/link"));
        post(c, &link_path, &[("next", o.nxt.as_str())], Some("/settings/account")).await
    } else {
        let q: Vec<(&str, &str)> = vec![("next", o.nxt.as_str())];
        c.get_q(start_path, &q).await
    };
    assert_eq!(r.status, 303, "Start {start_path}: {} {}", r.loc(), r.err());
    let loc = r.loc();
    assert!(loc.starts_with(&format!("{}/{prefix}/authorize?", env.up)), "{loc}");
    let url = url::Url::parse(&loc).expect("Location");
    let qs: HashMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    assert!(qs["code_challenge_method"] == "S256" && qs["scope"].contains("openid"), "{qs:?}");
    assert!(!qs["client_id"].is_empty());
    let code = security::token_urlsafe(12);
    let mut code_rec = Code {
        prefix: prefix.into(),
        email: email.into(),
        nonce: o.nonce.clone().unwrap_or_else(|| qs["nonce"].clone()),
        challenge: qs["code_challenge"].clone(),
        redirect_uri: qs["redirect_uri"].clone(),
        claims: o.claims.clone(),
        drop: o.drop.clone(),
        alg: o.alg.clone(),
        key: o.key,
        kid: o.kid.clone(),
    };
    if let Some(sub) = &o.claims_subject {
        code_rec.claims.insert("sub".into(), Value::String(sub.clone()));
    }
    OIDC.lock().unwrap_or_else(|e| e.into_inner()).codes.insert(code.clone(), code_rec);
    let cb_path = if start_path.starts_with("/auth/sso") { "/auth/sso/callback" } else { &format!("/auth/oidc/{slug}/callback") };
    c.get_q(cb_path, &[("code", &code), ("state", o.state.as_deref().unwrap_or(&qs["state"]))]).await
}

/// E-Mail der Session im Cookie oder None.
pub fn logged_in_as(c: &C) -> Option<String> {
    let tok = c.cookie(llmrouter::ui::COOKIE)?;
    let s = security::read_session(Some(&tok))?;
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&s.uid])?;
    (u.bool("active") && security::pw_version(u.str("pw_hash"), u.i64("session_epoch")) == s.pwv).then(|| u.str("email").to_string())
}
