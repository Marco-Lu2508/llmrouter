//! Render-Test aller Admin-Seiten gegen eine GEFÜLLTE DB (Nutzer, Zahlungen über mehrere Monate, Provider mit
//! Guthaben-Problemen, Fehler/Fallbacks in usage): 200, keine Template-Fehler, Kernwerte im HTML.
use llmrouter::core;
use llmrouter::db::{self, RowExt};

use crate::common::TestApp;
use crate::fix;
use crate::h::*;

/// Eine usage-Zeile (Python-Spalten); `ts` = Unix-Zeit.
#[allow(clippy::too_many_arguments)]
fn use_row(ts: f64, uid: i64, model: &str, rid: i64, prov: &str, status: i64, gid: &str, cost: f64, err: Option<&str>) {
    let month = core::month_of(Some(ts));
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, route_id, provider, prompt_tokens, completion_tokens, cost, status, latency_ms, ttft_ms, tps, stream, gen_id, error) \
         VALUES(?,?,?,?,?,?,?,?,?,?,900,300,55.0,1,?,?)",
        &[&ts, &month, &uid, &model, &rid, &prov, &1000i64, &(if status < 400 { 500i64 } else { 0 }), &cost, &status, &gid, &err],
    );
}

fn prov(name: &str, ty: &str, base: &str, extra: &str) -> i64 {
    let id = fix::provider(name, ty, base, "sk-fill-1234");
    if !extra.is_empty() {
        db::ex(&format!("UPDATE providers SET {extra} WHERE id=?"), &[&id]);
    }
    id
}

/// Füllt DB: gibt (kumpel-id, bonus-id, Route-IDs) zurück.
fn fill(base: &str) -> (i64, i64, i64) {
    let kumpel = uid(USER);
    let now = fix::now();
    db::ex("UPDATE users SET monthly_fee=5, created_at=? WHERE id=?", &[&(now - 200.0 * 86400.0), &kumpel]);
    db::ex(
        "INSERT OR IGNORE INTO users(email,name,pw_hash,role,active,exempt,monthly_fee,created_at) VALUES('bonus@example.org','Bonus Beate',?,'user',1,0,0,?)",
        &[&llmrouter::security::hash_password("geheim1234"), &(now - 100.0 * 86400.0)],
    );
    let bonus = uid("bonus@example.org");
    db::ex("INSERT OR IGNORE INTO users(email,pw_hash,role,active,exempt,created_at) VALUES('frei@example.org',?,'user',1,1,?)", &[&llmrouter::security::hash_password("geheim1234"), &now]);
    db::ex("INSERT OR IGNORE INTO users(email,pw_hash,role,active,exempt,created_at) VALUES('weg@example.org',?,'user',0,0,?)", &[&llmrouter::security::hash_password("geheim1234"), &now]);

    let ok = prov("openai", "openai", &format!("{base}/oa/v1"), "label='OpenAI'");
    let kaputt = prov("kaputt", "openai", &format!("{base}/down/v1"), "");
    let broke = prov("brokeprov", "openai", &format!("{base}/oa/v1"), "label='Leerer Anbieter', funds_ok=0, funds_info='Kontostand $0,00', funds_checked=1");
    let paywall = prov("paywall", "openai", &format!("{base}/oa/v1"), "");
    prov("aus", "openai", &format!("{base}/oa/v1"), "enabled=0");
    let orp = prov("or-main", "openrouter", &format!("{base}/or/api/v1"), "label='OpenRouter'");
    prov("or-sub", "openrouter", &format!("{base}/or/api/v1"), &format!("via_id={orp}, label='OR Sub'"));

    let gx = fix::model("openai/gpt-x", "GPT-X", "openai");
    let cs = fix::model("anthropic/claude-sonnet-4.5", "Claude Sonnet 4.5", "anthropic");
    let r_ok = fix::route(gx, ok, "gpt-x", 1.0, 2.0);
    let r_bad = fix::route(gx, kaputt, "gpt-x", 0.1, 0.1);
    fix::route(gx, broke, "gpt-x", 0.5, 1.0);
    let r_pay = fix::route(cs, paywall, "claude", 3.0, 15.0);

    // letzte 24 h: Fallback (502 → 200), reiner Fehler (429), 402 (Guthaben), zwei Erfolge
    let t = now - 1800.0;
    use_row(t, kumpel, "openai/gpt-x", r_bad, "kaputt", 502, "g-a", 0.0, Some("overloaded"));
    use_row(t + 1.0, kumpel, "openai/gpt-x", r_ok, "openai", 200, "g-a", 0.02, None);
    use_row(t + 60.0, kumpel, "openai/gpt-x", r_ok, "openai", 429, "g-b", 0.0, Some("rate limited"));
    use_row(t + 120.0, bonus, "anthropic/claude-sonnet-4.5", r_pay, "paywall", 402, "g-c", 0.0, Some("insufficient credit balance"));
    use_row(t + 180.0, bonus, "openai/gpt-x", r_ok, "openai", 200, "g-d", 0.03, None);
    use_row(t + 240.0, bonus, "openai/gpt-x", r_ok, "openai", 200, "g-e", 0.04, None);
    // frühere Monate (mehrere), damit die Zahlungstabelle Rechnungen/Tupel-Lookups hat
    let mut m = core::month_of(None);
    for k in 1..=3 {
        m = core::prev_month(&m);
        let ts = now - (k as f64) * 31.0 * 86400.0;
        use_row(ts, kumpel, "openai/gpt-x", r_ok, "openai", 200, &format!("old-k-{k}"), 1.5 * k as f64, None);
        use_row(ts, bonus, "openai/gpt-x", r_ok, "openai", 200, &format!("old-b-{k}"), 0.5, None);
    }
    // Zahlungen: kumpel hat zwei Monate bezahlt (einer mit Notiz), bonus keinen
    let m1 = core::prev_month(&core::month_of(None));
    let m2 = core::prev_month(&m1);
    db::ex("INSERT OR REPLACE INTO payments(user_id,month,amount,note,created_at) VALUES(?,?,7.5,'PayPal',?)", &[&kumpel, &m1, &now]);
    db::ex("INSERT OR REPLACE INTO payments(user_id,month,amount,note,created_at) VALUES(?,?,12.34,NULL,?)", &[&kumpel, &m2, &(now - 100.0)]);
    db::ex("INSERT OR REPLACE INTO provider_days(provider_id,day,real,ours,diff,booked,note,done_at) VALUES(?,?,2.5,2.0,0.5,0.5,'nachgebucht',?)", &[&orp, &"2026-11-30", &now]);
    (kumpel, bonus, gx)
}

#[tokio::test]
async fn test_admin_pages_render() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    db::ex("DELETE FROM payments", &[]);
    let up = upstream().await;
    ensure_users(&app).await;
    let (kumpel, bonus, gx) = fill(&up.base);
    let c = login(&app, ADMIN).await;
    let pid = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).expect("openai").i64("id");
    let orp = db::q1("SELECT id FROM providers WHERE name='or-main'", &[]).expect("or").i64("id");
    let paths = [
        "/admin".to_string(), "/admin/users".to_string(), format!("/admin/users/{kumpel}"), format!("/admin/users/{bonus}"),
        "/admin/payments".to_string(), "/admin/providers".to_string(), format!("/admin/providers/{pid}/import"),
        format!("/admin/providers/{orp}/openrouter"), "/admin/models".to_string(), format!("/admin/models/{gx}"),
        "/admin/logs".to_string(), "/admin/logs?errors=1".to_string(), format!("/admin/logs?user={kumpel}&provider=openai&model=openai/gpt-x"),
        "/admin/logs?page=2".to_string(), "/admin/settings".to_string(),
    ];
    for mode in ["prepaid", "postpaid"] {
        db::set_setting("billing_mode", mode);
        for p in &paths {
            let r = c.get(app.url(p)).send().await.expect("GET");
            assert_eq!(st(&r), 200, "{mode} {p}");
            let body = r.text().await.unwrap_or_default();
            for bad in ["TemplateError", "UndefinedError", "Traceback", "built-in method", "&lt;built-in"] {
                assert!(!body.contains(bad), "{mode} {p}: {bad}");
            }
        }
    }
    db::set_setting("billing_mode", "prepaid");

    // Übersicht: Kennzahlen pro Client-Request (gen_id), Fallback ≠ Fehler, Guthaben-Banner, Konto-Problem
    let h = text(&c, &app, "/admin").await;
    assert!(h.contains("data-req24>5</b>"), "req24");
    assert!(h.contains("2 Fehler (40,0 %)"), "err24");
    assert!(h.contains("· 1 Fallbacks"), "retry24");
    assert!(h.contains("Guthaben leer:") && h.contains("Leerer Anbieter") && h.contains("Kontostand $0,00"), "Guthaben-Banner");
    assert!(h.contains("Provider-Konto prüfen") && h.contains("Guthaben leer / Billing") && h.contains("1× HTTP 402"), "Konto-Problem");
    assert!(h.contains("Bonus Beate") || h.contains("bonus@example.org"), "Top-Nutzer");
    assert!(h.contains("openai/gpt-x"), "Top-Modell");
    // Banner auch auf anderen Admin-Seiten
    assert!(text(&c, &app, "/admin/providers").await.contains("Guthaben leer:"));
}

/// Keine toten Links im Admin: jede interne Ziel-URL der Admin-Seiten antwortet (kein 404/500). Deaktivierte
/// Modelle haben keine öffentliche Seite, und `/org` gibt es erst mit dem Modul Abteilungen.
#[tokio::test]
async fn test_admin_links_never_point_to_404() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let up = upstream().await;
    ensure_users(&app).await;
    let (kumpel, _bonus, gx) = fill(&up.base);
    db::ex("UPDATE models SET enabled=0 WHERE slug='anthropic/claude-sonnet-4.5'", &[]);
    db::set_setting("mod_departments", "0");
    let c = login(&app, ADMIN).await;

    let models = text(&c, &app, "/admin/models").await;
    assert!(models.contains("href=\"/openai/gpt-x\""), "aktives Modell verlinkt seine öffentliche Seite");
    assert!(!models.contains("href=\"/anthropic/claude-sonnet-4.5\""), "deaktiviertes Modell: kein Link auf eine 404-Seite");
    let org = text(&c, &app, "/admin/org").await;
    assert!(!org.contains("href=\"/org\""), "ohne Abteilungs-Modul kein Link auf /org");

    let pages = [
        "/admin".to_string(), "/admin/users".to_string(), format!("/admin/users/{kumpel}"), "/admin/payments".to_string(),
        "/admin/providers".to_string(), "/admin/models".to_string(), format!("/admin/models/{gx}"), "/admin/logs".to_string(),
        "/admin/settings".to_string(), "/admin/org".to_string(),
    ];
    let href = regex::Regex::new(r##"href="(/[^"#?]*)"##).unwrap();
    let skip = ["/logout", "/lang/", "/static/", ".csv", "/v1/", "/api/"];
    let mut links = std::collections::BTreeSet::new();
    for p in &pages {
        let html = text(&c, &app, p).await;
        for cap in href.captures_iter(&html) {
            let l = cap[1].to_string();
            if !skip.iter().any(|s| l.contains(s)) {
                links.insert((l, p.clone()));
            }
        }
    }
    assert!(links.len() > 20, "Linkliste zu klein: {}", links.len());
    let mut dead = Vec::new();
    for (l, from) in &links {
        let r = c.get(app.url(l)).send().await.expect("GET");
        if matches!(st(&r), 404 | 500) {
            dead.push(format!("{} {l} (von {from})", st(&r)));
        }
    }
    assert!(dead.is_empty(), "tote Links: {dead:?}");

    // mit dem Abteilungs-Modul erscheint der Link – und die Seite existiert
    db::set_setting("mod_departments", "1");
    assert!(text(&c, &app, "/admin/org").await.contains("href=\"/org\""), "Abteilungs-Modul: Link auf /org");
    assert_eq!(st(&c.get(app.url("/org")).send().await.unwrap()), 200);
    db::set_setting("mod_departments", "0");
}

#[tokio::test]
async fn test_admin_payments_and_users_filled() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    db::ex("DELETE FROM payments", &[]);
    let up = upstream().await;
    ensure_users(&app).await;
    let (kumpel, bonus, _gx) = fill(&up.base);
    let c = login(&app, ADMIN).await;
    db::set_setting("billing_mode", "prepaid");
    let h = text(&c, &app, "/admin/payments").await;
    // Tupel-Lookup paid.get((id, monat)): bezahlte Zellen mit Betrag + Notiz
    assert!(h.contains("✓ 7,50") && h.contains("✓ 12,34"), "bezahlte Zellen");
    assert!(h.contains("PayPal") && h.contains("Letzte Zahlungen"), "Notiz/Log");
    assert!(h.contains(&format!("/admin/users/{bonus}")) && h.contains("Bonus Beate") && h.contains("frei@example.org") && h.contains("weg@example.org"));
    assert!(h.contains("Summe bezahlt") && h.contains("<th style=\"text-align:center\">7,50") && h.contains("<th style=\"text-align:center\">12,34"), "Summe bezahlt je Monat");
    assert!(h.contains("Anbieter-Abgleich") && h.contains("nachgebucht"), "Abgleich-Tabelle");
    assert!(h.contains("2026-11-30"), "provider_days");
    // Postpaid: laufender Monat „läuft“, Summe offen
    db::set_setting("billing_mode", "postpaid");
    let h = text(&c, &app, "/admin/payments").await;
    assert!(h.contains("läuft") && h.contains("Summe offen") && h.contains("✓ 7,50"));
    db::set_setting("billing_mode", "prepaid");
    // Nutzerliste + Detail
    let l = text(&c, &app, "/admin/users").await;
    assert!(l.contains(USER) && l.contains("bonus@example.org") && l.contains("weg@example.org"));
    let d = text(&c, &app, &format!("/admin/users/{kumpel}")).await;
    assert!(d.contains(USER) && d.contains("openai/gpt-x"), "Nutzer-Detail mit Verbrauch");
}


/// Sichtbarer Text einer Seite: ohne script/style/code/pre/textarea, ohne Tags, Entities aufgelöst.
fn visible_text(html: &str) -> String {
    let re_block = regex::Regex::new(r"(?is)<(script|style|code|pre|textarea|kbd)\b.*?</(script|style|code|pre|textarea|kbd)>").unwrap();
    let re_tag = regex::Regex::new(r"(?s)<[^>]*>").unwrap();
    let t = re_block.replace_all(html, " ");
    let t = re_tag.replace_all(&t, " ");
    t.replace("&nbsp;", " ").replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">")
}

/// Englische Oberfläche: keine deutschen UI-Texte mehr (Seiten, Admin, Doku; Daten aus der Test-DB ausgenommen).
#[tokio::test]
async fn test_english_ui_has_no_german_leftovers() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let up = upstream().await;
    ensure_users(&app).await;
    let (kumpel, _bonus, gx) = fill(&up.base);
    let c = login(&app, ADMIN).await;
    let r = c.get(app.url("/lang/en")).send().await.expect("GET /lang/en");
    assert!(st(&r) < 400, "Sprachwahl");
    // Alle Module an und ein Endpoint mit Regeln, damit auch deren Seiten und Texte geprüft werden
    for k in ["mod_teams", "mod_departments", "mod_sso"] {
        db::set_setting(k, "1");
    }
    db::ex("DELETE FROM endpoints", &[]);
    let ep = db::ex(
        "INSERT INTO endpoints(slug,name,description,geo,models_allow,providers_ignore,sort,zdr,enabled,public,position,created_at,updated_at) \
         VALUES('eu','EU','Only EU providers','eu','[\"openai/*\"]','[1]','throughput',1,1,1,0,0,0)",
        &[],
    );
    llmrouter::core::endpoints::invalidate();
    let pages = [
        "/".to_string(), "/models".to_string(), "/openai/gpt-x".to_string(), "/rankings".to_string(), "/docs".to_string(),
        "/docs/clients".to_string(), "/docs/admin".to_string(), "/chat".to_string(), "/playground".to_string(),
        "/settings/keys".to_string(), "/settings/activity".to_string(), "/settings/account".to_string(), "/settings/credits".to_string(),
        "/admin".to_string(), "/admin/users".to_string(), format!("/admin/users/{kumpel}"), "/admin/payments".to_string(),
        "/admin/providers".to_string(), "/admin/models".to_string(), format!("/admin/models/{gx}"), "/admin/logs".to_string(),
        "/admin/settings".to_string(), "/admin/org".to_string(), "/admin/guardrails".to_string(), "/admin/idp".to_string(),
        "/admin/teams".to_string(), "/settings/teams".to_string(), "/admin/endpoints".to_string(), "/admin/endpoints/new".to_string(),
        format!("/admin/endpoints/{ep}"), "/admin/endpoints/new?preset=eu".to_string(), "/org".to_string(),
    ];
    // deutsche Funktionswörter und typische UI-Begriffe; Umlaute zählen ebenfalls
    let de = regex::Regex::new(r"[äöüÄÖÜß]|\b(und|nicht|oder|für|mit|über|ist|sind|wird|werden|der|das|dem|den|des|ein|eine|einen|keine|kein|auch|noch|nur|alle|wenn|dann|bitte|dein|deine|hier|jetzt|zurück|weiter|Anbieter|Modell|Modelle|Kosten|Nutzer|Speichern|Abbrechen|Einstellungen|Abrechnung|Guthaben|Verbrauch|Zeitraum|gespeichert|ungültig|aktiv|Ansehen|Preise|Fehler|Gesamt|Anfragen|Abteilung|Rolle|Passwort)\b").unwrap();
    // Daten aus fill()/ensure_users() (Namen, Notizen) sind keine UI-Texte
    let data = ["Bonus Beate", "Kumpel", "Leerer Anbieter", "Kontostand"];
    let mut found: Vec<String> = Vec::new();
    for p in &pages {
        let r = c.get(app.url(p)).send().await.expect("GET");
        assert_eq!(st(&r), 200, "{p} → {:?}", r.headers().get("location"));
        let html = r.text().await.unwrap_or_default();
        assert!(html.contains("<html lang=\"en\""), "{p}: html lang=en");
        for line in visible_text(&html).split('\n') {
            let t = line.split_whitespace().collect::<Vec<_>>().join(" ");
            if t.is_empty() || data.iter().any(|d| t.contains(d)) {
                continue;
            }
            if let Some(m) = de.find(&t) {
                found.push(format!("{p}: „{}“ in „{}“", m.as_str(), t.chars().take(120).collect::<String>()));
            }
        }
    }
    db::set_setting("mod_departments", "0");
    db::set_setting("mod_sso", "0");
    db::ex("DELETE FROM endpoints", &[]);
    llmrouter::core::endpoints::invalidate();
    assert!(found.is_empty(), "deutsche Reste im EN-Modus ({}):\n{}", found.len(), found.join("\n"));
}

/// API-Fehler folgen der Request-Sprache: Accept-Language/Cookie, sonst die Admin-Einstellung default_lang.
#[tokio::test]
async fn test_api_errors_follow_request_language() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let http = reqwest::Client::new();
    let body = serde_json::json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]});
    let call = |lang: Option<&'static str>| {
        let mut rq = http.post(app.url("/v1/chat/completions")).bearer_auth("test-invalid-key").json(&body);
        if let Some(l) = lang {
            rq = rq.header("accept-language", l);
        }
        rq.send()
    };
    let msg = |v: serde_json::Value| v["error"]["message"].as_str().unwrap_or_default().to_string();
    let de = call(None).await.expect("POST");
    assert_eq!(st(&de), 401);
    assert_eq!(msg(de.json().await.expect("json")), "Ungültiger API-Key", "ohne Sprache: Standard Deutsch");
    let en = call(Some("en-US,en;q=0.9")).await.expect("POST");
    assert_eq!(st(&en), 401);
    assert_eq!(msg(en.json().await.expect("json")), "Invalid API key", "Accept-Language en");
    // gzip darf die Übersetzung nicht verhindern (Kompression liegt außerhalb der Sprach-Schicht)
    let gz = http.post(app.url("/v1/chat/completions")).bearer_auth("test-invalid-key").header("accept-language", "en").header("accept-encoding", "gzip").json(&body).send().await.expect("POST");
    assert_eq!(msg(gz.json().await.expect("json")), "Invalid API key", "mit Accept-Encoding gzip");
    db::set_setting("default_lang", "en");
    let dflt = call(None).await.expect("POST");
    assert_eq!(msg(dflt.json().await.expect("json")), "Invalid API key", "default_lang=en ohne Header");
    let de2 = call(Some("de-DE")).await.expect("POST");
    assert_eq!(msg(de2.json().await.expect("json")), "Ungültiger API-Key", "Header schlägt default_lang");
    db::set_setting("default_lang", "de");
}

/// Meldungs-Katalog: exakte Einträge, Rust-Formatmuster und zusammengesetzte Meldungen.
#[test]
fn test_message_catalog_translates_runtime_messages() {
    use llmrouter::ui::msgs::to_en;
    let (exact, pats) = llmrouter::ui::msgs::catalog_size();
    assert!(exact > 500 && pats > 200, "Katalog geladen: {exact} exakt, {pats} Muster");
    assert_eq!(to_en("Ungültiger API-Key").as_deref(), Some("Invalid API key"));
    assert_eq!(to_en("Request zu groß (max. 32 MB)").as_deref(), Some("Request too large (max. 32 MB)"));
    assert_eq!(to_en("  Ungültiger API-Key ").as_deref(), Some("  Invalid API key "), "Leerraum bleibt");
    assert_eq!(to_en("openai/gpt-x"), None, "Unbekanntes bleibt unverändert");
    assert_eq!(to_en("Ungültiger API-Key · Request zu groß (max. 2 MB)").as_deref(), Some("Invalid API key · Request too large (max. 2 MB)"));
}


/// Routing-Notizen (in usage gespeichert, deutsch) sind zusammengesetzt – auch verschachtelt komplett englisch.
#[test]
fn test_message_catalog_translates_route_notes() {
    use llmrouter::ui::msgs::to_en;
    let de_word = regex::Regex::new(r"[äöüÄÖÜß]|\b(und|nicht|für|mit|aus|dort|nur|ursprünglich|antwortete|Günstigster|Gespräch|Bleibt|bei|wäre|lohnt|erst|nach)\b").unwrap();
    let notes = [
        "Günstigster Provider für diesen Request",
        "Günstigster Provider für dieses Gespräch (Gespräch dort warm, ~71 % aus Cache)",
        "Fallback: Provider A antwortete 402 · ursprünglich: Günstigster Provider für dieses Gespräch (Gespräch dort warm, ~74 % aus Cache)",
        "Günstigster Provider für dieses Gespräch (Präfix dort warm (andere Gespräche), ~65 % aus Cache) · ohne provider-b",
        "Bleibt bei Provider A: Gespräch dort warm (~0 % aus Cache, letzter Request vor 3 s). Provider B wäre pro Folge-Request ≈0.00065 $ günstiger, der Wechsel kostet jetzt aber ≈0.00012 $ mehr – lohnt erst nach ~2 Requests, erwartet sind noch ~59",
    ];
    for n in notes {
        let en = to_en(n).unwrap_or_else(|| panic!("keine Übersetzung für „{n}“"));
        assert!(!de_word.is_match(&en), "deutsche Reste: „{n}“ → „{en}“");
    }
    assert_eq!(
        to_en(notes[2]).as_deref(),
        Some("Fallback: Provider A responded 402 · originally: Cheapest provider for this conversation (Conversation warm there, ~74 % from cache)")
    );
}
