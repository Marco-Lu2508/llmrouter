//! `llmrouter selfcheck` / `health` gegen Test-DBs (je Test eine eigene Datei; nur das Secret ist prozessweit).
mod common;

use llmrouter::{db, security, selfcheck};
use rusqlite::Connection;

/// Frische DB mit Schema + Standard-User 1 (gültiger scrypt-Hash).
fn make_db(name: &str) -> (tempfile::TempDir, String) {
    common::init_env();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name).to_string_lossy().to_string();
    let c = Connection::open(&path).expect("open");
    db::init_db_conn(&c).expect("init_db_conn");
    c.execute(
        "INSERT INTO users(id, email, pw_hash, role, created_at) VALUES(1, 'a@b.c', ?, 'admin', 0)",
        [security::hash_password("geheim1234")],
    )
    .expect("user");
    (dir, path)
}

fn sql(path: &str, q: &str) {
    Connection::open(path).expect("open").execute_batch(q).expect("sql");
}

#[test]
fn selfcheck_ok_zaehlt_alles() {
    let (_d, path) = make_db("ok.db");
    let c = Connection::open(&path).expect("open");
    let enc = security::encrypt("sk-geheim-provider");
    c.execute(
        "INSERT INTO providers(name, base_url, api_key_enc, billing_key_enc) VALUES('p1', 'http://x', ?, ?)",
        [&enc, &security::encrypt("zq9-abrechnung-klartext")],
    )
    .expect("p1");
    c.execute("INSERT INTO providers(name, base_url, api_key_enc) VALUES('p2', 'http://y', NULL)", []).expect("p2");
    c.execute("INSERT OR REPLACE INTO settings(k, v) VALUES('aa_key_enc', ?)", [security::encrypt("aa")]).expect("aa");
    c.execute(
        "INSERT INTO mcp_servers(name, url, auth_header_enc) VALUES('m', 'http://m', ?)",
        [security::encrypt("Authorization: Bearer x")],
    )
    .expect("mcp");
    c.execute(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active) VALUES(1, 'k', 'sk-lr-', ?, 1)",
        [security::hash_key(&security::new_api_key())],
    )
    .expect("key");
    drop(c);
    let (ok, rep) = selfcheck::run(&path);
    assert!(ok, "{rep}");
    assert!(rep.contains("decrypt providers.api_key_enc: ok=1 fehlgeschlagen=0 leer=1"), "{rep}");
    assert!(rep.contains("decrypt providers.billing_key_enc: ok=1 fehlgeschlagen=0"), "{rep}");
    assert!(rep.contains("decrypt settings[aa_key_enc]: ok=1 fehlgeschlagen=0"), "{rep}");
    assert!(rep.contains("decrypt mcp_servers.auth_header_enc: ok=1 fehlgeschlagen=0"), "{rep}");
    assert!(rep.contains("pw_hash scrypt-Format: ok=1 ungueltig=0"), "{rep}");
    assert!(rep.contains("session user1: ok"), "{rep}");
    assert!(rep.contains("api_keys: gesamt=1 aktiv=1 hash_format_ungueltig=0"), "{rep}");
    assert!(rep.contains("ergebnis: OK"), "{rep}");
    // nie Klartext im Bericht
    for s in ["sk-geheim-provider", "Bearer", "zq9-abrechnung-klartext", &enc] {
        assert!(!rep.contains(s), "Klartext/Token im Bericht: {s}");
    }
}

#[test]
fn selfcheck_falsches_secret_schlaegt_fehl() {
    let (_d, path) = make_db("badsecret.db");
    // Token mit anderem Fernet-Schlüssel erzeugt → mit dem Test-Secret nicht entschlüsselbar
    let other = fernet::Fernet::new(&fernet::Fernet::generate_key()).expect("fernet").encrypt(b"x");
    sql(&path, &format!("INSERT INTO providers(name, base_url, api_key_enc) VALUES('p', 'http://x', '{other}')"));
    let (ok, rep) = selfcheck::run(&path);
    assert!(!ok, "{rep}");
    assert!(rep.contains("decrypt providers.api_key_enc: ok=0 fehlgeschlagen=1"), "{rep}");
    assert!(rep.contains("ergebnis: FEHLER"), "{rep}");
    assert!(!rep.contains(&other));
}

#[test]
fn selfcheck_kaputter_pw_hash() {
    let (_d, path) = make_db("badpw.db");
    sql(&path, "INSERT INTO users(id, email, pw_hash) VALUES(2, 'x@y.z', 'bcrypt$abc'), (3, 'q@y.z', 'scrypt$zz$00')");
    let (ok, rep) = selfcheck::run(&path);
    assert!(!ok, "{rep}");
    assert!(rep.contains("pw_hash scrypt-Format: ok=1 ungueltig=2"), "{rep}");
}

#[test]
fn selfcheck_ohne_user1_und_fehlende_db() {
    let (d, path) = make_db("nouser.db");
    sql(&path, "DELETE FROM users");
    let (ok, rep) = selfcheck::run(&path);
    assert!(!ok && rep.contains("session user1: FEHLER"), "{rep}");

    // fehlende Datei: Fehler und die Datei wird NICHT angelegt (read-only)
    let missing = d.path().join("gibt-es-nicht.db").to_string_lossy().to_string();
    let (ok, rep) = selfcheck::run(&missing);
    assert!(!ok && rep.contains("db_open: FEHLER"), "{rep}");
    assert!(!std::path::Path::new(&missing).exists());
}

#[test]
fn selfcheck_aendert_die_db_nicht() {
    let (_d, path) = make_db("ro.db");
    let before = std::fs::read(&path).expect("read");
    let (ok, rep) = selfcheck::run(&path);
    assert!(ok, "{rep}");
    assert_eq!(before, std::fs::read(&path).expect("read"), "DB-Datei wurde verändert");
}

#[tokio::test]
async fn health_cli_exit_codes() {
    use axum::{Router, http::StatusCode, routing::get};
    let ok = common::FakeUpstream::spawn(Router::new().route("/health", get(|| async { "ok" }))).await;
    let bad = common::FakeUpstream::spawn(
        Router::new().route("/health", get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "no") })),
    )
    .await;
    let port_ok = ok.addr.port().to_string();
    let port_bad = bad.addr.port().to_string();
    let r = tokio::task::spawn_blocking(move || {
        // SAFETY: einziger Test dieser Datei, der LR_PORT anfasst; kein paralleler Leser.
        unsafe { std::env::set_var("LR_PORT", &port_ok) };
        let a = selfcheck::health_cli();
        unsafe { std::env::set_var("LR_PORT", &port_bad) };
        let b = selfcheck::health_cli();
        unsafe { std::env::set_var("LR_PORT", "1") };
        let c = selfcheck::health_cli();
        (a, b, c)
    })
    .await
    .expect("join");
    assert_eq!(r, (0, 1, 1));
}
