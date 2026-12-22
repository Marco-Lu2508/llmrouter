//! Teams-Tests Teil 2: Admin-Seiten, CSP/Links/Docs + gateway_extra-Teile (Python: test_admin_teams_page_and_delete,
//! test_pages_csp_links_and_docs, test_docs_section; gateway_extra: test_check_input_no_config_is_noop, test_links_and_docs).
//! Seiten anderer Module (/admin, /settings/keys, /docs = W6/W7-Stubs) werden nur geprüft, sobald die Route existiert.
use std::collections::BTreeMap;

use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::{self, teams};
use llmrouter::{core, security, ui};
use regex::Regex;
use serde_json::json;

use crate::stages_a::row_of;
use crate::{Env, login, post, raw_key, t_get, team_id_of};

/// Keine Inline-Skripte/-Handler (CSP): jedes <script> hat src oder type="application/json", kein on…=-Attribut.
pub fn no_inline(html: &str, what: &str) {
    for tag in Regex::new(r"<script\b[^>]*>").expect("regex").find_iter(html) {
        let t = tag.as_str();
        assert!(t.contains(" src=") || t.contains("type=\"application/json\""), "{what}: {t}");
    }
    assert!(!Regex::new(r"\son[a-z]+=").expect("regex").is_match(html), "{what}: Inline-Handler");
}

pub async fn test_admin_teams_page_and_delete(env: &Env) {
    let c = &env.c;
    login(c, "mem@t.org").await;
    assert_eq!(c.get("/admin/teams").await.status, 403);
    login(c, "teamsite@t.org").await;
    // Wegwerf-Team zum Löschen
    let r = post(c, "/settings/teams", &[("name", "Wegwerf")], Some("/admin/teams")).await;
    let wid = team_id_of(&r.loc());
    let wp = format!("/settings/teams/{wid}");
    let r = post(c, &format!("{wp}/keys"), &[("name", "w")], Some(&wp)).await;
    let raw = raw_key(&r.text);
    let h = c.get("/admin/teams").await.text;
    assert!(h.contains("Projekt Alpha") && h.contains("Wegwerf") && h.contains("owner@t.org") && h.contains("$2.35"));
    // Site-Admin darf fremde Team-Seiten sehen
    assert!(c.get(&format!("/settings/teams/{}", t_get("tid"))).await.text.contains("Admin-Ansicht"));
    let r = post(c, &format!("/admin/teams/{wid}/delete"), &[], Some("/admin/teams")).await;
    assert!(r.msg().contains("gelöscht") && db::q1("SELECT 1 FROM teams WHERE id=?", &[&wid]).is_none());
    let k = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&security::hash_key(&raw)]).unwrap_or_default();
    assert!(k.i64("active") == 0 && core::key::lookup_key(&raw).is_none());
    db::ex("UPDATE api_keys SET team_disabled=0 WHERE id=?", &[&k.i64("id")]);
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", k.i64("id"));
    assert_eq!(teams::check(&kk, &Row::new()), (false, 403, "Team existiert nicht mehr".to_string()));
}

pub async fn test_pages_csp_links_and_docs(env: &Env) {
    let c = &env.c;
    login(c, "teamsite@t.org").await;
    // Module Teams + Anmeldung & SSO einschalten (ohne Einträge wären ihre Seiten aus)
    llmrouter::db::set_setting("mod_teams", "1");
    llmrouter::db::set_setting("mod_sso", "1");
    let tid = t_get("tid");
    for p in ["/settings/teams".to_string(), format!("/settings/teams/{tid}"), format!("/settings/teams/{tid}?m=prev"),
              "/admin/teams".into(), "/admin/idp".into()] {
        let r = c.get(&p).await;
        assert_eq!(r.status, 200, "{p}");
        no_inline(&r.text, &p);
    }
    // Navigation: Links stehen in den Listen der Erweiterung; die Seitenleisten (pages/admin = W6) nur, wenn vorhanden
    assert!(ext::settings_links().contains(&("Teams", "/settings/teams", "users")));
    let al = ext::admin_links();
    assert!(al.contains(&("Teams", "/admin/teams", "users")) && al.contains(&("Anmeldung & SSO", "/admin/idp", "lock")));
    let keys = c.get("/settings/keys").await;
    if keys.status == 200 {
        assert!(keys.text.contains("href=\"/settings/teams\""));
    }
    let adm = c.get("/admin").await;
    if adm.status == 200 {
        assert!(adm.text.contains("href=\"/admin/teams\"") && adm.text.contains("href=\"/admin/idp\""));
    }
    llmrouter::db::set_setting("mod_sso", "0");
    let adm = c.get("/admin").await;
    if adm.status == 200 {
        assert!(!adm.text.contains("href=\"/admin/idp\""), "SSO-Modul aus: kein Menüpunkt");
    }
    llmrouter::db::set_setting("mod_teams", "1");
}

pub async fn test_docs_section(env: &Env) {
    assert!(ext::docs().contains(&("ext/teams/docs.html", "teams", "Teams", "users")));
    let html = ui::render_str("ext/teams/docs.html", BTreeMap::new()).expect("Template");
    assert!(html.contains("id=\"teams\"") && html.contains("<h2>Teams</h2>") && html.contains("429"));
    no_inline(&html, "docs.html");
    let d = env.c.get("/docs").await; // /docs gehört zu pages (W6)
    if d.status == 200 {
        assert!(d.text.contains("id=\"teams\"") && d.text.contains("href=\"#teams\""));
        no_inline(&d.text, "/docs");
    }
}

// --- gateway_extra (Python: tests/test_ext_gateway_extra.py) --------------------------------------------------
pub async fn gx_check_input_no_config_is_noop() {
    let app = crate::common::TestApp::spawn().await;
    db::ex("DELETE FROM guardrails", &[]);
    ext::gw_guard::store::invalidate();
    let user = Row::new();
    let key = Row::new();
    let body = json!({"model": "x", "messages": [{"role": "user", "content": "a@b.de sk-pro...wxyz"}]});
    let (out, e) = ext::gateway_extra::check_input(&app.state, Some(&user), Some(&key), body.clone(), "openai", "chat").await;
    assert!(out == body && e.is_none());
}

pub async fn gx_links_and_docs() {
    let _ = crate::common::TestApp::spawn().await;
    let al = ext::admin_links();
    for u in ["/admin/guardrails", "/admin/mcp", "/admin/realtime"] {
        assert!(al.iter().any(|l| l.1 == u), "{u}");
    }
    let sl = ext::settings_links();
    assert!(sl.iter().any(|l| l.1 == "/settings/guardrails") && sl.iter().any(|l| l.1 == "/settings/mcp"));
    assert!(ext::docs().contains(&("ext/gateway_extra/docs.html", "gateway", "Guardrails, MCP & Realtime", "shield")));
    let mut ctx = BTreeMap::new();
    ctx.insert("base_url".to_string(), ui::json_value(json!("http://x")));
    let html = ui::render_str("ext/gateway_extra/docs.html", ctx).expect("Template");
    assert!(html.contains("id=\"gateway\"") && html.contains("/v1/moderations") && html.contains("/passthrough/"));
    assert!(html.contains("openai-insecure-api-key"));
    no_inline(&html, "gateway docs");
    // Schema: Tabellen der Erweiterung existieren
    for t in ["guardrails", "guardrail_events", "mcp_servers", "mcp_log", "realtime_models"] {
        assert!(db::q1("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", &[&t]).is_some(), "{t}");
    }
    let _ = (security::new_api_key, team_id_of);
}
