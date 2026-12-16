//! Teams-Tests Teil 1: CRUD/Rechte, Team-Keys/Budget/Usage-Hook, Auswertung (Python: test_team_crud_and_rights,
//! test_team_keys_budget_and_usage_hook, test_team_stats_current_and_previous_month).
use chrono::{Datelike, Timelike};
use llmrouter::core;
use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::teams;
use llmrouter::security;
use serde_json::{Value, json};

use crate::{Env, login, mkuser, post, raw_key, t_get, t_set, team_id_of, uid};

pub fn usage(v: Value) -> i64 {
    core::record_usage(v.as_object().cloned().unwrap_or_default())
}

pub fn row_of(sql: &str, id: i64) -> Row {
    db::q1(sql, &[&id]).unwrap_or_default()
}

/// Python-Seite `/settings/keys` (pages, W6) – nur prüfbar, wenn die Route schon existiert.
pub async fn pages_ready(env: &Env) -> bool {
    env.c.get("/settings/keys").await.status != 404
}

pub async fn test_team_crud_and_rights(env: &Env) {
    let c = &env.c;
    t_set("site_admin", mkuser("teamsite@t.org", "admin"));
    for e in ["owner@t.org", "mem@t.org", "out@t.org", "third@t.org"] {
        mkuser(e, "user");
    }
    let (owner, mem, out, third) = (uid("owner@t.org"), uid("mem@t.org"), uid("out@t.org"), uid("third@t.org"));
    login(c, "owner@t.org").await;
    let r = post(c, "/settings/teams", &[("name", "Projekt Älpha")], None).await;
    assert!(r.status == 303 && r.loc().contains("/settings/teams/"), "{:?}", r.headers);
    let tid = team_id_of(&r.loc());
    t_set("tid", tid);
    let t = row_of("SELECT * FROM teams WHERE id=?", tid);
    assert!(t.str("slug") == "projekt-aelpha" && t.i64("created_by") == owner);
    assert_eq!(teams::check::member_role(tid, owner).as_deref(), Some("owner"));
    // zweites Team gleichen Namens → eindeutiger Slug
    let r2 = post(c, "/settings/teams", &[("name", "Projekt Älpha")], None).await;
    let tid2 = team_id_of(&r2.loc());
    assert_eq!(row_of("SELECT slug FROM teams WHERE id=?", tid2).str("slug"), "projekt-aelpha-2");
    assert!(c.get("/settings/teams").await.text.contains("Projekt Älpha"));
    // ohne CSRF → 403
    assert_eq!(c.post(&format!("/settings/teams/{tid}/members"), &[("email", "mem@t.org")]).await.status, 403);
    let page = format!("/settings/teams/{tid}");
    let p = Some(page.as_str());
    let m = format!("/settings/teams/{tid}/members");
    assert!(post(c, &m, &[("email", "gibtsnicht@t.org")], p).await.err().contains("Kein Account"));
    assert!(post(c, &m, &[("email", "MEM@t.org"), ("role", "member")], p).await.msg().contains("hinzugefügt"));
    assert!(post(c, &m, &[("email", "mem@t.org")], p).await.err().contains("schon Mitglied"));
    assert_eq!(teams::check::member_role(tid, mem).as_deref(), Some("member"));
    // letzter Owner: weder entfernen noch zurückstufen
    assert!(post(c, &format!("{m}/{owner}/remove"), &[], p).await.err().contains("letzte Owner"));
    assert!(post(c, &format!("{m}/{owner}/role"), &[("role", "admin")], p).await.err().contains("letzte Owner"));
    assert_eq!(teams::check::member_role(tid, owner).as_deref(), Some("owner"));

    // Mitglied: sieht, verwaltet nicht
    login(c, "mem@t.org").await;
    let h = c.get(&page).await;
    assert!(h.status == 200 && h.text.contains("Projekt Älpha") && !h.text.contains("Mitglied hinzufügen"));
    assert!(post(c, &m, &[("email", "out@t.org")], p).await.err().contains("Nur Owner"));
    assert!(post(c, &format!("{page}/settings"), &[("monthly_cost_limit", "5")], p).await.err().contains("Nur Owner"));
    assert!(post(c, &format!("{m}/{owner}/role"), &[("role", "member")], p).await.err().contains("Nur Owner"));
    assert!(post(c, &format!("{page}/delete"), &[], p).await.err().contains("Nur Owner"));
    assert!(db::q1("SELECT 1 FROM teams WHERE id=?", &[&tid]).is_some());
    // Außenstehender sieht nichts
    login(c, "out@t.org").await;
    let r = c.get(&page).await;
    assert!(r.status == 303 && r.err().contains("nicht gefunden"));
    assert!(post(c, &m, &[("email", "out@t.org")], None).await.err().contains("nicht gefunden"));

    // Owner macht mem zum Admin; Admin darf Mitglieder verwalten, aber keine Owner ernennen/entfernen
    login(c, "owner@t.org").await;
    assert!(post(c, &format!("{m}/{mem}/role"), &[("role", "admin")], p).await.msg().contains("geändert"));
    login(c, "mem@t.org").await;
    assert!(post(c, &m, &[("email", "out@t.org"), ("role", "owner")], p).await.err().contains("Nur Owner"));
    assert!(post(c, &m, &[("email", "out@t.org"), ("role", "member")], p).await.msg().contains("hinzugefügt"));
    assert!(post(c, &format!("{m}/{owner}/remove"), &[], p).await.err().contains("Nur Owner"));
    assert!(post(c, &format!("{m}/{out}/role"), &[("role", "owner")], p).await.err().contains("Nur Owner"));
    assert!(post(c, &format!("{m}/{out}/remove"), &[], p).await.msg().contains("entfernt"));
    assert_eq!(teams::check::member_role(tid, out), None);
    assert!(c.get(&page).await.text.contains("Mitglied hinzufügen"));

    // zweiter Owner → erster darf sich zurückstufen; danach wieder herstellen
    login(c, "owner@t.org").await;
    post(c, &m, &[("email", "third@t.org"), ("role", "owner")], p).await;
    assert_eq!(teams::check::member_role(tid, third).as_deref(), Some("owner"));
    assert!(post(c, &format!("{m}/{owner}/role"), &[("role", "member")], p).await.msg().contains("geändert"));
    login(c, "third@t.org").await;
    post(c, &format!("{m}/{owner}/role"), &[("role", "owner")], p).await;
    // Selbst verlassen (nicht letzter Owner)
    let r = post(c, &format!("{m}/{third}/remove"), &[], p).await;
    assert!(r.loc().starts_with("/settings/teams?") && teams::check::member_role(tid, third).is_none());
    assert_eq!(teams::check::member_role(tid, owner).as_deref(), Some("owner"));
    // Owner löscht das Zweit-Team
    login(c, "owner@t.org").await;
    let p2 = format!("/settings/teams/{tid2}");
    assert!(post(c, &format!("{p2}/delete"), &[], Some(&p2)).await.msg().contains("gelöscht"));
    assert!(db::q1("SELECT 1 FROM teams WHERE id=?", &[&tid2]).is_none());
    // Budget/Name speichern + Validierung
    let s = format!("{page}/settings");
    assert!(post(c, &s, &[("monthly_cost_limit", "-3")], p).await.err().contains("Zahlen"));
    let r = post(c, &s, &[("name", "Projekt Alpha"), ("monthly_cost_limit", ""), ("monthly_token_limit", "")], p).await;
    assert!(r.msg().contains("gespeichert"));
    assert_eq!(row_of("SELECT name FROM teams WHERE id=?", tid).str("name"), "Projekt Alpha");
}

pub async fn test_team_keys_budget_and_usage_hook(env: &Env) {
    let c = &env.c;
    let tid = t_get("tid");
    let page = format!("/settings/teams/{tid}");
    let p = Some(page.as_str());
    let mem = uid("mem@t.org");
    login(c, "mem@t.org").await;
    let r = post(c, &format!("{page}/keys"), &[("name", "CI")], p).await;
    assert!(r.status == 200 && r.header("cache-control") == "no-store", "{} {:?}", r.status, r.headers);
    let raw = raw_key(&r.text);
    assert!(!raw.is_empty() && !c.get(&page).await.text.contains(&raw)); // Roh-Key nur einmal
    let k = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&security::hash_key(&raw)]).unwrap_or_default();
    assert!(k.i64("user_id") == mem && k.i64("team_id") == tid && k.str("name") == "CI");
    let kid = k.i64("id");
    t_set("kid", kid);
    if pages_ready(env).await {
        assert!(c.get("/settings/keys").await.text.contains("CI")); // steht auch unter den eigenen Keys
    }
    let (key, user) = core::key::lookup_key(&raw).expect("Key gültig");
    assert_eq!(teams::check(&key, &user), (true, 200, String::new()));
    // persönlicher Key: kein Team, check() immer ok, usage.team_id bleibt leer
    let pk = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&mem, &"privat", &"sk-lr-…", &security::hash_key(&security::new_api_key()), &db::now()],
    );
    t_set("pk", pk);
    assert_eq!(teams::check(&row_of("SELECT * FROM api_keys WHERE id=?", pk), &user), (true, 200, String::new()));
    usage(json!({"user_id": mem, "key_id": pk, "model": "test/personal", "status": 200, "cost": 9.0, "prompt_tokens": 10, "completion_tokens": 10}));
    assert!(db::q1("SELECT team_id FROM usage WHERE model='test/personal'", &[]).unwrap_or_default().opt_i64("team_id").is_none());
    // Team-Key-Usage → team_id gesetzt
    usage(json!({"user_id": mem, "key_id": kid, "model": "test/team-a", "status": 200, "cost": 1.5, "prompt_tokens": 100, "completion_tokens": 50}));
    let row = db::q1("SELECT * FROM usage WHERE model='test/team-a' ORDER BY id DESC", &[]).unwrap_or_default();
    assert_eq!(row.i64("team_id"), tid);
    // Fehlgeschlagene Requests zählen nicht
    usage(json!({"user_id": mem, "key_id": kid, "model": "test/team-a", "status": 502, "cost": 0, "prompt_tokens": 0, "completion_tokens": 0}));
    assert_eq!(teams::check::team_usage(tid, None).requests, 1);

    // Budget $: 2.00 → 1.50 ok, +0.60 → 429
    login(c, "owner@t.org").await;
    let s = format!("{page}/settings");
    post(c, &s, &[("monthly_cost_limit", "2"), ("monthly_token_limit", "")], p).await;
    assert_eq!(teams::check(&key, &user), (true, 200, String::new()));
    usage(json!({"user_id": mem, "key_id": kid, "model": "test/team-b", "status": 200, "cost": 0.6, "prompt_tokens": 20, "completion_tokens": 30}));
    let (ok, st, msg) = teams::check(&key, &user); // Cache wird vom Hook mitgezählt
    assert!(!ok && st == 429 && msg == "Team-Budget erreicht (2.10 / 2.00 $)", "{msg}");
    teams::check::invalidate(None);
    let r = teams::check(&key, &user);
    assert!(!r.0 && r.1 == 429);
    let h = c.get(&page).await.text;
    assert!(h.contains("Team-Budget") && h.contains("erreicht"));
    // Budget Tokens
    post(c, &s, &[("monthly_cost_limit", ""), ("monthly_token_limit", "200")], p).await;
    let (ok, st, msg) = teams::check(&key, &user);
    assert!(!ok && st == 429 && msg.contains("Tokens") && msg.contains("200"), "{msg}");
    post(c, &s, &[("monthly_cost_limit", "100"), ("monthly_token_limit", "100000")], p).await;
    assert_eq!(teams::check(&key, &user), (true, 200, String::new()));
    // Andere Nutzer-Limits bleiben unberührt: persönliche Kosten stehen weiter beim Nutzer
    assert!(core::month_usage(mem, None).f64("cost") >= 9.0 + 2.1 - 1e-9);

    // Owner sperrt Team-Key → Besitzer (einfaches Mitglied) kann reaktivieren, check() bleibt 403
    let m = format!("{page}/members/{mem}");
    post(c, &format!("{m}/role"), &[("role", "member")], p).await;
    let kt = format!("{page}/keys/{kid}/toggle");
    assert!(post(c, &kt, &[], p).await.msg().contains("deaktiviert"));
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", kid);
    assert!(kk.i64("active") == 0 && kk.i64("team_disabled") == 1);
    login(c, "mem@t.org").await;
    // pages.key_toggle (POST /settings/keys/{kid}/toggle): active = 1-active für den Besitzer
    db::ex("UPDATE api_keys SET active=1-active WHERE id=? AND user_id=? AND name!='Playground'", &[&kid, &mem]);
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", kid);
    assert!(kk.i64("active") == 1 && teams::check(&kk, &user) == (false, 403, "Key wurde vom Team deaktiviert".to_string()));
    assert!(post(c, &kt, &[], p).await.err().contains("gesperrt"));
    login(c, "owner@t.org").await;
    post(c, &kt, &[], p).await; // aktiviert
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", kid);
    assert!(kk.i64("active") == 1 && kk.i64("team_disabled") == 0 && teams::check(&kk, &user) == (true, 200, String::new()));
    // fremder Nutzer darf fremden Team-Key nicht schalten
    post(c, &format!("{page}/members"), &[("email", "out@t.org")], p).await;
    login(c, "out@t.org").await;
    assert!(post(c, &kt, &[], p).await.err().contains("Nur eigene"));
    // Mitglied entfernt → Key gesperrt, check() 403
    login(c, "owner@t.org").await;
    let out = uid("out@t.org");
    post(c, &format!("{page}/members/{out}/remove"), &[], p).await;
    post(c, &format!("{m}/remove"), &[], p).await;
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", kid);
    assert!(kk.i64("active") == 0 && kk.i64("team_disabled") == 1);
    db::ex("UPDATE api_keys SET active=1, team_disabled=0 WHERE id=?", &[&kid]); // simulierter Bypass
    let kk = row_of("SELECT * FROM api_keys WHERE id=?", kid);
    assert_eq!(teams::check(&kk, &user), (false, 403, "Kein Mitglied dieses Teams mehr".to_string()));
    // wieder aufnehmen (für die folgenden Tests)
    post(c, &format!("{page}/members"), &[("email", "mem@t.org"), ("role", "admin")], p).await;
    assert_eq!(teams::check(&kk, &user), (true, 200, String::new()));
}

pub async fn test_team_stats_current_and_previous_month(env: &Env) {
    let c = &env.c;
    let (tid, mem, owner) = (t_get("tid"), uid("mem@t.org"), uid("owner@t.org"));
    let page = format!("/settings/teams/{tid}");
    login(c, "owner@t.org").await;
    let r = post(c, &format!("{page}/keys"), &[("name", "Owner-Key")], Some(&page)).await;
    let raw = raw_key(&r.text);
    let okid = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&security::hash_key(&raw)]).unwrap_or_default().i64("id");
    usage(json!({"user_id": owner, "key_id": okid, "model": "test/team-owner", "status": 200, "cost": 0.25, "prompt_tokens": 1000, "completion_tokens": 500}));
    let first = core::now_local()
        .with_day(1)
        .and_then(|d| d.with_hour(12))
        .and_then(|d| d.with_minute(0))
        .and_then(|d| d.with_second(0))
        .and_then(|d| d.with_nanosecond(0))
        .expect("Monatsersten");
    let prev_ts = first.timestamp() as f64 - 3.0 * 86400.0;
    usage(json!({"ts": prev_ts, "user_id": mem, "key_id": t_get("kid"), "model": "test/team-prev", "status": 200, "cost": 4.0,
                 "prompt_tokens": 7000, "completion_tokens": 0}));
    let r = db::q1("SELECT month, team_id FROM usage WHERE model='test/team-prev'", &[]).unwrap_or_default();
    assert_eq!(r.i64("team_id"), tid);
    let h = c.get(&page).await.text;
    assert!(h.contains("test/team-a") && h.contains("test/team-owner") && !h.contains("test/team-prev") && !h.contains("test/personal"));
    assert!(h.contains("mem@t.org") && h.contains("owner@t.org") && h.contains("Laufender Monat") && h.contains("Vormonat"));
    let cur = teams::check::team_usage(tid, None);
    assert!((cur.cost - 2.35).abs() < 1e-9 && cur.requests == 3 && cur.tokens == 200 + 1500);
    let hp = c.get(&format!("{page}?m=prev")).await.text;
    assert!(hp.contains("test/team-prev") && !hp.contains("test/team-a") && hp.contains("$4"));
    let prev = core::prev_month(&core::month_of(None));
    assert_eq!(teams::check::team_usage(tid, Some(&prev)).cost, 4.0);
    // Mitglied sieht die Auswertung auch
    login(c, "mem@t.org").await;
    assert!(c.get(&page).await.text.contains("test/team-owner"));
    // Liste zeigt Verbrauch + Budget
    let lst = c.get("/settings/teams").await.text;
    assert!(lst.contains("Projekt Alpha") && lst.contains("$2.35"));
    // gelöschter Key: Verbrauch bleibt über usage.team_id im Team
    db::ex("DELETE FROM api_keys WHERE id=?", &[&okid]);
    assert!((teams::check::team_usage(tid, None).cost - 2.35).abs() < 1e-9);
}
