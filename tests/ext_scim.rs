//! SCIM-2.0-Tests (B4): reine HTTP-Tests gegen `TestApp`. Abgedeckt: Bearer-Auth (fehlt/falsch/fremder Slug
//! → 401), Entra-typischer Ablauf (Filter-GET leer → POST → GET → PATCH active "False"/"True" → DELETE),
//! Gruppen → Abteilung via group_maps, Konflikt mit lokalem Account (409), Filter/Paging, ungültige Filter
//! (400), Body > 1 MB (413) und die Admin-Token-Routen (Token einmal sichtbar, nur Hash in der DB).
//! Alle Tests teilen eine DB → über `SERIAL` nacheinander; jeder Test nutzt eigene Slugs/E-Mails.
mod common;

use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::idp::{self, scim};
use llmrouter::ext::org::model;
use llmrouter::security;
use serde_json::{Value, json};

use common::TestApp;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn mk_idp(slug: &str, sets: &str) -> (i64, String) {
    common::init_env();
    let id = idp::create("oidc", "generic", &format!("IdP {slug}"), slug).expect("idp anlegen");
    if !sets.is_empty() {
        db::ex(&format!("UPDATE idps SET {sets} WHERE id=?"), &[&id]);
    }
    let tok = scim::rotate_token(id, None);
    assert!(tok.starts_with("scim_"), "token format: {tok}");
    (id, tok)
}

struct R {
    status: u16,
    json: Value,
    text: String,
    headers: reqwest::header::HeaderMap,
}

fn url(app: &TestApp, path: &str, query: &[(&str, &str)]) -> String {
    let mut u = reqwest::Url::parse(&app.url(path)).expect("url");
    if !query.is_empty() {
        let mut qp = u.query_pairs_mut();
        for (k, v) in query {
            qp.append_pair(k, v);
        }
    }
    u.to_string()
}

async fn req(app: &TestApp, token: Option<&str>, method: &str, path: &str, query: &[(&str, &str)], body: Option<&Value>) -> R {
    let c = app.new_client(false);
    let u = url(app, path, query);
    let mut rb = match method {
        "POST" => c.post(u),
        "PUT" => c.put(u),
        "PATCH" => c.patch(u),
        "DELETE" => c.delete(u),
        _ => c.get(u),
    };
    if let Some(t) = token {
        rb = rb.header("Authorization", format!("Bearer {t}"));
    }
    if let Some(b) = body {
        rb = rb.header("content-type", "application/scim+json").json(b);
    }
    let resp = rb.send().await.expect("request senden");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let text = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
    R { status, json: parsed, text, headers }
}

async fn scim(app: &TestApp, slug: &str, tok: Option<&str>, method: &str, sub: &str, query: &[(&str, &str)], body: Option<&Value>) -> R {
    req(app, tok, method, &format!("/scim/v2/{slug}{sub}"), query, body).await
}

fn err_status(j: &Value) -> &str {
    j["status"].as_str().unwrap_or("")
}

fn user_row(email: &str) -> Row {
    db::q1("SELECT * FROM users WHERE email=?", &[&email]).expect("nutzer")
}

fn mk_api_key(uid: i64) -> String {
    let raw = security::new_api_key();
    let prefix = &raw[raw.len() - 4..];
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &prefix, &security::hash_key(&raw), &db::now()],
    );
    raw
}

async fn api_call(app: &TestApp, key: &str) -> u16 {
    let c = app.new_client(false);
    c.post(app.url("/v1/chat/completions"))
        .header("Authorization", format!("Bearer {key}"))
        .json(&json!({"model": "x/y", "messages": []}))
        .send()
        .await
        .expect("api call")
        .status()
        .as_u16()
}

async fn post_user(app: &TestApp, slug: &str, tok: &str, username: &str, external: &str) -> (u16, Value, String) {
    let body = json!({
        "userName": username, "externalId": external, "displayName": username,
        "emails": [{"value": username, "type": "work", "primary": true}], "active": true,
    });
    let r = scim(app, slug, Some(tok), "POST", "/Users", &[], Some(&body)).await;
    let id = r.json["id"].as_str().unwrap_or("").to_string();
    (r.status, r.json, id)
}

#[tokio::test]
async fn auth_and_discovery() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (_id1, tok1) = mk_idp("sauth", "");
    let (_id2, tok2) = mk_idp("sauth2", "");
    let app = TestApp::spawn().await;

    let r = scim(&app, "sauth", None, "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error");
    assert_eq!(err_status(&r.json), "401");
    assert!(r.headers["content-type"].to_str().unwrap_or("").contains("application/scim+json"));

    let r = scim(&app, "sauth", Some("scim_falsch"), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401);

    let r = scim(&app, "sauth", Some(&tok2), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401, "Token eines anderen Slugs darf nicht gelten");

    let r = scim(&app, "snope", Some(&tok1), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401);

    let r = scim(&app, "sauth", Some(&tok1), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 0);
    assert_eq!(r.json["Resources"].as_array().map(Vec::len), Some(0));

    let r = scim(&app, "sauth", Some(&tok1), "GET", "/ServiceProviderConfig", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["patch"]["supported"], true);
    assert_eq!(r.json["filter"]["supported"], true);
    assert_eq!(r.json["filter"]["maxResults"], 200);
    assert_eq!(r.json["bulk"]["supported"], false);
    assert_eq!(r.json["sort"]["supported"], false);
    assert_eq!(r.json["etag"]["supported"], false);
    assert_eq!(r.json["authenticationSchemes"][0]["type"], "oauthbearertoken");

    let r = scim(&app, "sauth", Some(&tok1), "GET", "/ResourceTypes", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 2);

    let r = scim(&app, "sauth", Some(&tok1), "GET", "/Schemas", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 3);
    let ids: Vec<&str> = r.json["Resources"].as_array().expect("resources").iter().map(|s| s["id"].as_str().unwrap_or("")).collect();
    assert!(ids.iter().any(|i| i.ends_with(":User")), "{ids:?}");
    assert!(ids.iter().any(|i| i.ends_with(":Group")), "{ids:?}");
}

#[tokio::test]
async fn entra_user_lifecycle() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (_idp, tok) = mk_idp("sentra", "dept_attr=1, dept_autocreate=1");
    let app = TestApp::spawn().await;

    // Entra prüft zuerst per Filter, ob der Nutzer schon existiert.
    let r = scim(&app, "sentra", Some(&tok), "GET", "/Users", &[("filter", "userName eq \"anna@firma.de\"")], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 0);

    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "entra-anna-1",
        "userName": "anna@firma.de",
        "displayName": "Anna Beispiel",
        "name": {"familyName": "Beispiel", "givenName": "Anna", "formatted": "Anna Beispiel"},
        "emails": [{"value": "anna@firma.de", "type": "work", "primary": true}],
        "active": true,
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "SCIM-Abteilung-A"},
    });
    let r = scim(&app, "sentra", Some(&tok), "POST", "/Users", &[], Some(&body)).await;
    assert_eq!(r.status, 201, "{}", r.text);
    assert_eq!(r.json["userName"], "anna@firma.de");
    assert_eq!(r.json["active"], true);
    assert_eq!(r.json["externalId"], "entra-anna-1");
    assert_eq!(r.json["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["department"], "SCIM-Abteilung-A");
    let uid_str = r.json["id"].as_str().expect("id").to_string();
    let uid: i64 = uid_str.parse().expect("id zahl");
    assert!(r.json["meta"]["location"].as_str().unwrap_or("").ends_with(&format!("/scim/v2/sentra/Users/{uid}")));
    assert!(r.json["meta"]["created"].as_str().unwrap_or("").contains('T'));
    assert_eq!(r.json["groups"].as_array().map(Vec::len), Some(0));
    let loc_hdr = r.headers["location"].to_str().unwrap_or("").to_string();
    assert!(loc_hdr.ends_with(&format!("/Users/{uid}")), "{loc_hdr}");

    let u = user_row("anna@firma.de");
    assert!(u.bool("active"));
    assert_eq!(u.i64("id"), uid);
    assert!(u.opt_i64("department_id").is_some(), "Abteilung aus Enterprise-Attribut (autocreate)");

    // Erneut mit userName-Filter finden (Entra liest die ID dort heraus).
    let r = scim(&app, "sentra", Some(&tok), "GET", "/Users", &[("filter", "userName eq \"anna@firma.de\"")], None).await;
    assert_eq!(r.json["totalResults"], 1);
    assert_eq!(r.json["Resources"][0]["id"], uid_str.as_str());

    let r = scim(&app, "sentra", Some(&tok), "GET", &format!("/Users/{uid}"), &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["name"]["givenName"], "Anna");

    let r = scim(&app, "sentra", Some(&tok), "GET", "/Users/999999", &[], None).await;
    assert_eq!(r.status, 404);
    assert_eq!(err_status(&r.json), "404");

    let key = mk_api_key(uid);
    let st = api_call(&app, &key).await;
    assert_ne!(st, 401, "aktiver Nutzer: Key wird nicht mit 401 abgewiesen (Status {st})");
    assert_ne!(st, 402, "aktiver Nutzer: keine Zahlungssperre (Status {st})");

    // E-Mail per gefiltertem Pfad ändern, Anzeige-Name per Objektform (noch aktiv).
    let patch = json!({"Operations": [
        {"op": "replace", "path": "emails[type eq \"work\"].value", "value": "anna2@firma.de"},
        {"op": "Replace", "value": {"displayName": "Anna Anders"}},
    ]});
    let r = scim(&app, "sentra", Some(&tok), "PATCH", &format!("/Users/{uid}"), &[], Some(&patch)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json["displayName"], "Anna Anders");
    assert_eq!(r.json["emails"][0]["value"], "anna2@firma.de");
    assert_eq!(user_row("anna2@firma.de").i64("id"), uid);

    // Entra deaktiviert per PATCH mit String-Boolean.
    let patch = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "Replace", "path": "active", "value": "False"}]});
    let r = scim(&app, "sentra", Some(&tok), "PATCH", &format!("/Users/{uid}"), &[], Some(&patch)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json["active"], false);
    assert!(!user_row("anna2@firma.de").bool("active"), "Nutzer in DB gesperrt");
    assert_eq!(api_call(&app, &key).await, 401, "gesperrter Nutzer: API-Key blockiert (401)");

    // Wieder aktivieren.
    let patch = json!({"Operations": [{"op": "Replace", "path": "active", "value": "True"}]});
    let r = scim(&app, "sentra", Some(&tok), "PATCH", &format!("/Users/{uid}"), &[], Some(&patch)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json["active"], true);
    assert!(user_row("anna2@firma.de").bool("active"));
    assert_ne!(api_call(&app, &key).await, 401);

    // DELETE sperrt (Daten bleiben).
    let r = scim(&app, "sentra", Some(&tok), "DELETE", &format!("/Users/{uid}"), &[], None).await;
    assert_eq!(r.status, 204);
    assert!(!user_row("anna2@firma.de").bool("active"));
    assert_eq!(api_call(&app, &key).await, 401);
    let r = scim(&app, "sentra", Some(&tok), "GET", &format!("/Users/{uid}"), &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["active"], false);
}
#[tokio::test]
async fn groups_flow_to_department() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (idp_id, tok) = mk_idp("sgroups", "");
    let dept = model::create("SCIM-Gruppen-Abteilung (Test)", None, None).expect("abteilung");
    db::ex(
        "INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)",
        &[&idp_id, &"SCIM-Team", &dept, &10i64, &db::now()],
    );
    let app = TestApp::spawn().await;

    let (st, _j, uid1) = post_user(&app, "sgroups", &tok, "g1@firma.de", "g-ext-1").await;
    assert_eq!(st, 201);
    let (st, _j, uid2) = post_user(&app, "sgroups", &tok, "g2@firma.de", "g-ext-2").await;
    assert_eq!(st, 201);

    let body = json!({"displayName": "SCIM-Team", "externalId": "grp-ext-1", "members": [{"value": uid1}]});
    let r = scim(&app, "sgroups", Some(&tok), "POST", "/Groups", &[], Some(&body)).await;
    assert_eq!(r.status, 201, "{}", r.text);
    let gid = r.json["id"].as_str().expect("gruppen-id").to_string();
    assert_eq!(user_row("g1@firma.de").opt_i64("department_id"), Some(dept), "Gruppenmitglied erhält Abteilung via group_maps");
    assert_eq!(user_row("g2@firma.de").opt_i64("department_id"), None);

    // Nutzer trägt seine SCIM-Gruppen.
    let r = scim(&app, "sgroups", Some(&tok), "GET", &format!("/Users/{uid1}"), &[], None).await;
    assert_eq!(r.json["groups"][0]["display"], "SCIM-Team");
    assert_eq!(r.json["groups"][0]["value"], gid.as_str());

    // Zweites Mitglied per PATCH mit gefiltertem Pfad.
    let patch = json!({"Operations": [{"op": "add", "path": format!("members[value eq \"{uid2}\"]"), "value": [{"value": uid2}]}]});
    let r = scim(&app, "sgroups", Some(&tok), "PATCH", &format!("/Groups/{gid}"), &[], Some(&patch)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(user_row("g2@firma.de").opt_i64("department_id"), Some(dept));

    // Erstes Mitglied entfernen → Abteilung (vom IdP gesetzt) fällt weg.
    let patch = json!({"Operations": [{"op": "remove", "path": format!("members[value eq \"{uid1}\"]")}]});
    let r = scim(&app, "sgroups", Some(&tok), "PATCH", &format!("/Groups/{gid}"), &[], Some(&patch)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(r.json["members"][0]["value"], uid2.as_str());
    assert_eq!(user_row("g1@firma.de").opt_i64("department_id"), None);
    assert_eq!(user_row("g2@firma.de").opt_i64("department_id"), Some(dept));

    // Filter + excludedAttributes.
    let r = scim(&app, "sgroups", Some(&tok), "GET", "/Groups", &[("filter", "displayName eq \"SCIM-Team\""), ("excludedAttributes", "members")], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 1);
    assert!(r.json["Resources"][0].get("members").is_none(), "members ausgeblendet: {}", r.text);

    // Doppelte Gruppe → 409.
    let dup = json!({"displayName": "scim-team"});
    let r = scim(&app, "sgroups", Some(&tok), "POST", "/Groups", &[], Some(&dup)).await;
    assert_eq!(r.status, 409);
    assert_eq!(r.json["scimType"], "uniqueness");

    // Gruppe löschen → auch das verbliebene Mitglied verliert die Abteilung.
    let r = scim(&app, "sgroups", Some(&tok), "DELETE", &format!("/Groups/{gid}"), &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(user_row("g2@firma.de").opt_i64("department_id"), None);
    let r = scim(&app, "sgroups", Some(&tok), "GET", &format!("/Groups/{gid}"), &[], None).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn conflict_with_local_account() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (idp_id, tok) = mk_idp("sconf", ""); // link_by_email aus (Standard)
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&"clash-scim@firma.de", &"x$y$z", &"Lokal", &"user", &db::now()],
    );
    let app = TestApp::spawn().await;
    let body = json!({"userName": "clash-scim@firma.de", "externalId": "clash-1", "active": true});
    let r = scim(&app, "sconf", Some(&tok), "POST", "/Users", &[], Some(&body)).await;
    assert_eq!(r.status, 409, "{}", r.text);
    assert_eq!(r.json["scimType"], "uniqueness");
    assert_eq!(err_status(&r.json), "409");
    let n = db::q1("SELECT COUNT(*) n FROM user_identities WHERE idp_id=?", &[&idp_id]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 0, "keine Identität angelegt");
    assert!(user_row("clash-scim@firma.de").bool("active"), "lokaler Account unverändert aktiv");
}
#[tokio::test]
async fn filter_paging_and_injection() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (_idp, tok) = mk_idp("spage", "");
    let app = TestApp::spawn().await;
    let mut ids = Vec::new();
    for i in 1..=3 {
        let (st, _j, id) = post_user(&app, "spage", &tok, &format!("page{i}@firma.de"), &format!("pg-{i}")).await;
        assert_eq!(st, 201);
        ids.push(id);
    }

    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("startIndex", "2"), ("count", "2")], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 3);
    assert_eq!(r.json["startIndex"], 2);
    assert_eq!(r.json["itemsPerPage"], 2);
    assert_eq!(r.json["Resources"][0]["id"], ids[1].as_str());
    assert_eq!(r.json["Resources"][1]["id"], ids[2].as_str());

    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("count", "2")], None).await;
    assert_eq!(r.json["startIndex"], 1);
    assert_eq!(r.json["Resources"].as_array().map(Vec::len), Some(2));

    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("filter", "externalId eq \"pg-2\"")], None).await;
    assert_eq!(r.json["totalResults"], 1);
    assert_eq!(r.json["Resources"][0]["id"], ids[1].as_str());

    let f = format!("id eq \"{}\"", ids[2]);
    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("filter", &f)], None).await;
    assert_eq!(r.json["totalResults"], 1);
    assert_eq!(r.json["Resources"][0]["userName"], "page3@firma.de");

    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("filter", "emails.value eq \"page3@firma.de\"")], None).await;
    assert_eq!(r.json["totalResults"], 1);

    // Attribut-/Operator-/Wert-Großschreibung egal.
    let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("filter", "USERNAME EQ \"PAGE1@FIRMA.DE\"")], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["totalResults"], 1);

    // Injektionsversuche: `or` und offenes Anführungszeichen → 400 invalidFilter (kein stilles Weiten).
    for bad in ["userName eq \"a@b.de\" or active eq \"true\"", "userName eq \"a@b.de", "foo eq \"x\""] {
        let r = scim(&app, "spage", Some(&tok), "GET", "/Users", &[("filter", bad)], None).await;
        assert_eq!(r.status, 400, "filter {bad:?} → {}", r.text);
        assert_eq!(r.json["scimType"], "invalidFilter");
        assert_eq!(err_status(&r.json), "400");
    }

    // Unbekannter PATCH-Pfad → 400 invalidPath.
    let patch = json!({"Operations": [{"op": "replace", "path": "quatsch", "value": "x"}]});
    let r = scim(&app, "spage", Some(&tok), "PATCH", &format!("/Users/{}", ids[0]), &[], Some(&patch)).await;
    assert_eq!(r.status, 400, "{}", r.text);
    assert_eq!(r.json["scimType"], "invalidPath");
}

#[tokio::test]
async fn body_over_1mb_rejected() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let (_idp, tok) = mk_idp("sbig", "");
    let app = TestApp::spawn().await;
    let c = app.new_client(false);
    let r = c
        .post(app.url("/scim/v2/sbig/Users"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("content-type", "application/scim+json")
        .body(vec![b'a'; 1_000_001])
        .send()
        .await
        .expect("großer post");
    assert_eq!(r.status().as_u16(), 413);
}

fn login_user(email: &str, role: &str) -> i64 {
    if let Some(u) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return u.i64("id");
    }
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&email, &security::hash_password(common::PW), &"Login", &role, &db::now()],
    )
}

async fn login_client(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", common::PW)]).send().await.expect("login");
    assert!(r.status().is_redirection() || r.status().is_success(), "login {email}: {}", r.status());
    c
}

async fn csrf_of(c: &reqwest::Client, app: &TestApp) -> String {
    let html = c.get(app.url("/settings/keys")).send().await.expect("keys-seite").text().await.unwrap_or_default();
    TestApp::csrf_of(&html).expect("csrf im HTML")
}

fn token_in_html(html: &str) -> String {
    let i = html.find("id=\"scimtoken\"").expect("token-element");
    let rest = &html[i..];
    let start = rest.find('>').expect(">") + 1;
    rest[start..].split('<').next().unwrap_or("").trim().to_string()
}

#[tokio::test]
async fn admin_token_routes() {
    let _g = SERIAL.lock().await;
    common::init_env();
    let idp_id = idp::create("oidc", "generic", "IdP stoken", "stoken").expect("idp");
    login_user("scim-admin@firma.de", "admin");
    login_user("scim-user@firma.de", "user");
    let app = TestApp::spawn().await;

    let admin = login_client(&app, "scim-admin@firma.de").await;
    let csrf = csrf_of(&admin, &app).await;

    // Erzeugen: Token genau einmal im HTML, in der DB nur der Hash.
    let r = admin.post(app.url(&format!("/admin/idp/{idp_id}/scim-token"))).form(&[("csrf", &csrf)]).send().await.expect("token post");
    assert_eq!(r.status().as_u16(), 200);
    let html = r.text().await.unwrap_or_default();
    let token = token_in_html(&html);
    assert!(token.starts_with("scim_"), "token im HTML: {token}");
    assert_eq!(html.matches(&token).count(), 1, "Token genau einmal sichtbar");
    assert!(html.contains("/scim/v2/stoken"), "Tenant-URL im HTML");
    let row = db::q1("SELECT scim_token_hash FROM idps WHERE id=?", &[&idp_id]).expect("idp zeile");
    assert_eq!(row.str("scim_token_hash"), security::hash_key(&token));
    assert_ne!(row.str("scim_token_hash"), token);

    let r = scim(&app, "stoken", Some(&token), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 200);

    // Ohne CSRF → 403; als Nicht-Admin → 403.
    let r = admin
        .post(app.url(&format!("/admin/idp/{idp_id}/scim-token")))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("")
        .send()
        .await
        .expect("post ohne csrf");
    assert_eq!(r.status().as_u16(), 403);
    let user_c = login_client(&app, "scim-user@firma.de").await;
    let ucsrf = csrf_of(&user_c, &app).await;
    let r = user_c.post(app.url(&format!("/admin/idp/{idp_id}/scim-token"))).form(&[("csrf", &ucsrf)]).send().await.expect("post als user");
    assert_eq!(r.status().as_u16(), 403);

    // Unbekannter IdP → 404 (mit gültiger Admin-Session).
    let r = admin.post(app.url("/admin/idp/999999/scim-token")).form(&[("csrf", &csrf)]).send().await.expect("post fremd");
    assert_eq!(r.status().as_u16(), 404);
    let row2 = db::q1("SELECT scim_token_hash FROM idps WHERE id=?", &[&idp_id]).expect("idp zeile");
    assert_eq!(row2.str("scim_token_hash"), security::hash_key(&token), "404-Versuch ändert nichts");

    // Löschen → danach 401; neues Token ersetzt das alte.
    let r = admin.post(app.url(&format!("/admin/idp/{idp_id}/scim-token/delete"))).form(&[("csrf", &csrf)]).send().await.expect("delete post");
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(db::q1("SELECT scim_token_hash FROM idps WHERE id=?", &[&idp_id]).expect("row").str("scim_token_hash"), "");
    let r = scim(&app, "stoken", Some(&token), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401);

    let r = admin.post(app.url(&format!("/admin/idp/{idp_id}/scim-token"))).form(&[("csrf", &csrf)]).send().await.expect("rotate post");
    let token2 = token_in_html(&r.text().await.unwrap_or_default());
    assert!(token2.starts_with("scim_") && token2 != token);
    let r = scim(&app, "stoken", Some(&token), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 401, "altes Token ungültig");
    let r = scim(&app, "stoken", Some(&token2), "GET", "/Users", &[], None).await;
    assert_eq!(r.status, 200);
}


