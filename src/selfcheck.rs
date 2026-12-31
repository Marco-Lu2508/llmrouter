//! CLI-Unterbefehle `health` (Docker-HEALTHCHECK ohne curl) und `selfcheck` (lesende Vorab-Prüfung mit echtem Secret).
//!
//! `selfcheck` öffnet die DB nur lesend, entschlüsselt alle `*_enc`-Felder und gibt AUSSCHLIESSLICH Zähler aus
//! (nie Klartext, nie Token-Teile). Es baut keine Netzverbindung auf. Exit 0 nur, wenn alles ok ist.
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use regex::Regex;
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags};

use crate::db::schema::{EXTRA_MIGRATIONS, EXTRA_SCHEMA, MIGRATIONS, SCHEMA};
use crate::{config, security};

/// `llmrouter health`: GET http://127.0.0.1:<LR_PORT|8000>/health → Exit 0 bei HTTP 200, sonst 1.
pub fn health_cli() -> i32 {
    let port = std::env::var("LR_PORT").ok().and_then(|v| v.trim().parse::<u16>().ok()).unwrap_or(8000);
    match http_health(port) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("health: {e}");
            1
        }
    }
}

fn http_health(port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let t = Duration::from_secs(4);
    let mut s = TcpStream::connect_timeout(&addr, t).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(t)).ok();
    s.set_write_timeout(Some(t)).ok();
    s.write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = [0u8; 256];
    let mut n = 0;
    while n < 12 {
        match s.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    // "HTTP/1.1 200 …"
    match head.split_whitespace().nth(1) {
        Some("200") => Ok(()),
        other => Err(format!("Status {}", other.unwrap_or("?"))),
    }
}

/// `llmrouter selfcheck`: Konfiguration aus der Umgebung, Bericht auf stdout, Exit 0 nur bei „alles ok“.
pub fn selfcheck_cli() -> i32 {
    let cfg = config::get();
    let (ok, report) = run(&cfg.db_path);
    print!("{report}");
    if ok { 0 } else { 1 }
}

/// Prüft die DB unter `db_path` mit dem aktuellen Secret (`config::get`). Liefert (alles ok, Bericht aus Zählern).
pub fn run(db_path: &str) -> (bool, String) {
    let mut out = String::new();
    let mut ok = true;
    let _ = writeln!(out, "selfcheck llmrouter {} (nur lesend, nur Zähler)", config::VERSION);
    let conn = match open_ro(db_path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "db_open: FEHLER ({e})");
            return (false, out);
        }
    };
    let _ = writeln!(out, "db_open: ok (read-only)");
    ok &= check_schema(&conn, &mut out);
    ok &= check_saml_cert(&conn, &mut out);
    ok &= check_key_roundtrip(&mut out);
    ok &= check_decrypt(&conn, &mut out);
    ok &= check_pw_hashes(&conn, &mut out);
    ok &= check_session(&conn, &mut out);
    ok &= check_api_keys(&conn, &mut out);
    ok &= check_money_config(&conn, &mut out);
    let _ = writeln!(out, "ergebnis: {}", if ok { "OK" } else { "FEHLER" });
    (ok, out)
}

/// SQLite `mode=ro`: kein Schreiben, keine Migration, kein Anlegen einer fehlenden Datei.
fn open_ro(path: &str) -> rusqlite::Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    c.busy_timeout(Duration::from_millis(5_000))?;
    c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?; // erzwingt Header-Lesen
    Ok(c)
}

fn table_names(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?;
    st.query_map([], |r| r.get::<_, String>(0))?.collect()
}

fn columns(c: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare(&format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\"")))?;
    st.query_map([], |r| r.get::<_, String>("name"))?.collect()
}

fn declared_tables(sql: &str) -> Vec<String> {
    let Ok(rx) = Regex::new(r"(?i)CREATE TABLE IF NOT EXISTS\s+(\w+)") else { return vec![] };
    rx.captures_iter(sql).map(|m| m[1].to_string()).collect()
}

/// Tabellen vorhanden? (SCHEMA-Tabellen sind Pflicht; fehlende Spalten/Zusatztabellen ergänzt der Start additiv → nur Info.)
fn check_schema(c: &Connection, out: &mut String) -> bool {
    let Ok(have) = table_names(c) else {
        let _ = writeln!(out, "schema: FEHLER (sqlite_master nicht lesbar)");
        return false;
    };
    let uv = c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap_or(-1);
    let core = declared_tables(SCHEMA);
    let missing_core = core.iter().filter(|t| !have.contains(t)).count();
    let extra_missing = declared_tables(EXTRA_SCHEMA).iter().filter(|t| !have.contains(t)).count();
    let mut pending_cols = 0;
    for (t, col, _) in MIGRATIONS.iter().chain(EXTRA_MIGRATIONS.iter()) {
        if have.iter().any(|h| h == t) && columns(c, t).map(|cs| !cs.iter().any(|x| x == col)).unwrap_or(false) {
            pending_cols += 1;
        }
    }
    let good = missing_core == 0;
    let _ = writeln!(
        out,
        "schema: {} (user_version={uv}, tabellen={}, pflicht_fehlen={missing_core}, zusatz_fehlen={extra_missing}, spalten_ausstehend={pending_cols})",
        if good { "ok" } else { "FEHLER" },
        have.len()
    );
    good
}

/// SAML-IdP-Zertifikat: abgelaufen oder ohne Issuer-Pin melden (nur Zähler/Warnung, kein hartes Versagen –
/// der Login bleibt mit abgelaufenem Zertifikat bewusst erlaubt, M2; nur Sichtbarkeit für den Admin).
fn check_saml_cert(c: &Connection, out: &mut String) -> bool {
    let get = |k: &str| -> String {
        c.prepare("SELECT v FROM settings WHERE k=?")
            .and_then(|mut s| s.query_row([k], |r| r.get::<_, String>(0)))
            .unwrap_or_default()
    };
    let cert_b64 = get("saml_idp_pubkey_der_b64");
    let clean: String = cert_b64.chars().filter(|ch| !ch.is_whitespace()).collect();
    if clean.is_empty() {
        return true;
    }
    let now = crate::db::now() as i64;
    let expired = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean.as_bytes())
        .map(|der| crate::ext::v3::saml::cert_expired(&der, now))
        .unwrap_or(false);
    let issuer_missing = get("saml_idp_entity_id").trim().is_empty();
    let _ = writeln!(out, "saml_cert: abgelaufen={} issuer_fehlend={}", expired as u8, issuer_missing as u8);
    // Nur Warnung: ein abgelaufenes Zertifikat oder fehlender Issuer sperrt niemanden aus (M2).
    true
}

/// Das Secret selbst: encrypt → decrypt muss stimmen (sonst ist die Umgebung kaputt, nicht die DB).
fn check_key_roundtrip(out: &mut String) -> bool {
    let probe = security::token_hex(8);
    let good = security::decrypt(Some(&security::encrypt(&probe))) == probe;
    let _ = writeln!(out, "secret_roundtrip: {}", if good { "ok" } else { "FEHLER" });
    good
}

#[derive(Default)]
struct Count {
    ok: u64,
    fail: u64,
    empty: u64,
}

fn tally(v: Value, n: &mut Count) {
    match v {
        Value::Null => n.empty += 1,
        Value::Text(s) if s.is_empty() => n.empty += 1,
        Value::Text(s) => {
            if security::try_decrypt(Some(&s)).is_err() {
                // try_decrypt unterscheidet „gesetzt, aber unreadbar“ sauber von „leer“ (decrypt() schluckt beides).
                n.fail += 1;
            } else {
                n.ok += 1;
            }
        }
        _ => n.fail += 1,
    }
}

/// Alle verschlüsselten Felder: jede Spalte `*_enc` in jeder Tabelle + Einstellungen `settings.k LIKE '%_enc'`.
fn check_decrypt(c: &Connection, out: &mut String) -> bool {
    let mut good = true;
    let mut total = Count::default();
    let tables = table_names(c).unwrap_or_default();
    for t in &tables {
        for col in columns(c, t).unwrap_or_default().into_iter().filter(|x| x.ends_with("_enc")) {
            let mut n = Count::default();
            let sql = format!("SELECT \"{col}\" FROM \"{}\"", t.replace('"', "\"\""));
            match c.prepare(&sql).and_then(|mut st| {
                let rows = st.query_map([], |r| r.get::<_, Value>(0))?;
                for v in rows {
                    tally(v?, &mut n);
                }
                Ok(())
            }) {
                Ok(()) => {}
                Err(_) => n.fail += 1,
            }
            good &= report_count(out, &format!("{t}.{col}"), &n);
            add(&mut total, &n);
        }
    }
    if tables.iter().any(|t| t == "settings") {
        let rows: rusqlite::Result<Vec<(String, Value)>> = c
            .prepare("SELECT k, v FROM settings WHERE k LIKE '%\\_enc' ESCAPE '\\' ORDER BY k")
            .and_then(|mut st| st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Value>(1)?)))?.collect());
        match rows {
            Ok(rows) => {
                for (k, v) in rows {
                    let mut n = Count::default();
                    tally(v, &mut n);
                    good &= report_count(out, &format!("settings[{k}]"), &n);
                    add(&mut total, &n);
                }
            }
            Err(_) => {
                let _ = writeln!(out, "decrypt settings: FEHLER (nicht lesbar)");
                good = false;
            }
        }
    }
    let _ = writeln!(out, "decrypt_gesamt: ok={} fehlgeschlagen={} leer={}", total.ok, total.fail, total.empty);
    good
}

fn add(t: &mut Count, n: &Count) {
    t.ok += n.ok;
    t.fail += n.fail;
    t.empty += n.empty;
}

fn report_count(out: &mut String, name: &str, n: &Count) -> bool {
    let _ = writeln!(out, "decrypt {name}: ok={} fehlgeschlagen={} leer={}", n.ok, n.fail, n.empty);
    n.fail == 0
}

/// `argon2id$<m,t,p>$<salt-hex>$<hash-hex>` (dklen 32 → 64 Hex) oder Legacy `scrypt$<salt-hex>$<hash-hex>` (dklen 64 → 128 Hex).
fn pw_hash_parsable(h: &str) -> bool {
    let p: Vec<&str> = h.split('$').collect();
    if p.len() == 4 && p[0] == "argon2id" {
        return !p[1].is_empty()
            && !p[2].is_empty()
            && hex::decode(p[2]).is_ok()
            && p[3].len() == 64
            && hex::decode(p[3]).is_ok();
    }
    p.len() == 3
        && p[0] == "scrypt"
        && !p[1].is_empty()
        && hex::decode(p[1]).is_ok()
        && p[2].len() == 128
        && hex::decode(p[2]).is_ok()
}

fn check_pw_hashes(c: &Connection, out: &mut String) -> bool {
    let rows: rusqlite::Result<Vec<Option<String>>> = c
        .prepare("SELECT pw_hash FROM users")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect());
    let Ok(rows) = rows else {
        let _ = writeln!(out, "pw_hash: FEHLER (users nicht lesbar)");
        return false;
    };
    let ok = rows.iter().filter(|h| h.as_deref().is_some_and(pw_hash_parsable)).count();
    let bad = rows.len() - ok;
    let _ = writeln!(out, "pw_hash Format: ok={ok} ungueltig={bad}");
    bad == 0
}

/// Session für User 1 erzeugen und mit `read_session` zurücklesen (uid + Passwort-Version müssen stimmen).
fn check_session(c: &Connection, out: &mut String) -> bool {
    let u = c
        .query_row("SELECT pw_hash, session_epoch FROM users WHERE id=1", [], |r| {
            Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, Option<i64>>(1)?.unwrap_or(0)))
        })
        .or_else(|_| {
            // Spalte session_epoch fehlt in alter DB (ergänzt erst der Start) → Epoche 0
            c.query_row("SELECT pw_hash FROM users WHERE id=1", [], |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), 0)))
        })
        .ok();
    let Some((pw, epoch)) = u else {
        let _ = writeln!(out, "session user1: FEHLER (User 1 fehlt oder nicht lesbar)");
        return false;
    };
    let tok = security::make_session(1, &pw, epoch);
    let good = security::read_session(Some(&tok))
        .is_some_and(|s| s.uid == 1 && s.pwv == security::pw_version(&pw, epoch));
    let _ = writeln!(out, "session user1: {}", if good { "ok" } else { "FEHLER" });
    good
}

fn check_api_keys(c: &Connection, out: &mut String) -> bool {
    let rows: rusqlite::Result<Vec<(Option<String>, i64)>> = c
        .prepare("SELECT key_hash, active FROM api_keys")
        .and_then(|mut st| st.query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))))?.collect());
    let Ok(rows) = rows else {
        let _ = writeln!(out, "api_keys: FEHLER (nicht lesbar)");
        return false;
    };
    let active = rows.iter().filter(|r| r.1 != 0).count();
    // key_hash = HMAC-SHA256 hex (64 Zeichen)
    let bad = rows.iter().filter(|r| !r.0.as_deref().is_some_and(|h| h.len() == 64 && hex::decode(h).is_ok())).count();
    let _ = writeln!(out, "api_keys: gesamt={} aktiv={active} hash_format_ungueltig={bad}", rows.len());
    bad == 0
}

/// Geld-/Konfigurations-Plausibilität (nur Zähler, keine Inhalte): aktive Routen ohne Preis
/// würden kostenlos abrechnen; OR-Eltern ohne Gebühr kippen den Tagesabgleich; überfällige
/// Preisänderungen und veraltete Rabatte machen still falsche Preise; aktive Provider ohne
/// Schlüssel und Routen ohne Upstream-Modell sind tote Konfiguration. Dazu die Bind-Adresse
/// (`LR_BIND`), falls gesetzt, als reine Info (kein Fehler – der Start prüft sie ohnehin).
fn check_money_config(c: &Connection, out: &mut String) -> bool {
    let mut good = true;
    let now = crate::db::now();
    let count = |sql: &str| -> Option<i64> {
        c.query_row(sql, [], |r| r.get::<_, i64>(0)).ok()
    };
    // Aktivierte, nicht-freie Routen mit Preis 0/0 (würden kostenlos laufen).
    // OR-Free-Endpoints (…:free@…) sind ausgenommen – dort ist 0 sachlich richtig.
    let zero_price = count(
        "SELECT COUNT(*) FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.enabled=1 \
         AND COALESCE(r.price_in,0)=0 AND COALESCE(r.price_out,0)=0 \
         AND NOT (p.type='openrouter' AND r.upstream_model LIKE '%:free@%')",
    );
    match zero_price {
        Some(n) => {
            let _ = writeln!(out, "routen preis_null_aktiv: {n}");
            good &= n == 0;
        }
        None => {
            let _ = writeln!(out, "routen preis_null_aktiv: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // OR-Eltern (type=openrouter, via_id NULL) ohne fee_pct: der Abgleich rechnet dann mit dem
    // Standard 5,5 % – sichtbar machen statt stillschweigend zu raten. Nur Meldung, kein Fehler:
    // Altbestände ohne gesetzte Gebühr sind zulässig (Standard greift), sollen aber auffallen.
    match count("SELECT COUNT(*) FROM providers WHERE type='openrouter' AND via_id IS NULL AND fee_pct IS NULL") {
        Some(n) => {
            let _ = writeln!(out, "or_eltern fee_pct_null: {n} (Standard 5,5 % wird angenommen)");
        }
        None => {
            let _ = writeln!(out, "or_eltern fee_pct_null: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // Überfällige Preisänderungen (price_change_at in der Vergangenheit): die Anwendung passiert
    // beim Lesen, dennoch als Fehler zählen, damit vergessene Änderungen auffallen.
    let overdue = c
        .query_row(
            "SELECT COUNT(*) FROM routes WHERE price_change_at IS NOT NULL AND price_change_at < ?1",
            [now],
            |r| r.get::<_, i64>(0),
        )
        .ok();
    match overdue {
        Some(n) => {
            let _ = writeln!(out, "preis_aenderungen_ueberfaellig: {n}");
            good &= n == 0;
        }
        None => {
            let _ = writeln!(out, "preis_aenderungen_ueberfaellig: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // Veraltete Aktionsrabatte (discount gesetzt, aber seit > 3 h nicht geprüft → wird ignoriert).
    match c
        .query_row(
            "SELECT COUNT(*) FROM routes WHERE discount IS NOT NULL AND discount > 0 AND COALESCE(discount_checked,0) < ?1",
            [now - 3.0 * 3600.0],
            |r| r.get::<_, i64>(0),
        )
        .ok()
    {
        Some(n) => {
            let _ = writeln!(out, "rabatte_veraltet: {n}");
            good &= n == 0;
        }
        None => {
            let _ = writeln!(out, "rabatte_veraltet: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // Aktivierte Provider ohne jeden Schlüssel (weder primär noch Pool): nur Meldung, kein Fehler –
    // ein frisch angelegter, noch nicht konfigurierter Provider ist kein Abrechnungsfehler
    // (Routen darauf rechnen ohne Key gar nicht erst). Die Zahl bleibt im Bericht sichtbar.
    match count(
        "SELECT COUNT(*) FROM providers p WHERE p.enabled=1 AND (p.api_key_enc IS NULL OR p.api_key_enc='') \
         AND NOT EXISTS (SELECT 1 FROM provider_keys k WHERE k.provider_id=p.id AND k.enabled=1)",
    ) {
        Some(n) => {
            let _ = writeln!(out, "provider_aktiv_ohne_key: {n}");
        }
        None => {
            let _ = writeln!(out, "provider_aktiv_ohne_key: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // Routen mit leerem Upstream-Modell (tote Konfiguration).
    match count("SELECT COUNT(*) FROM routes WHERE upstream_model IS NULL OR TRIM(upstream_model)=''") {
        Some(n) => {
            let _ = writeln!(out, "routen upstream_leer: {n}");
            good &= n == 0;
        }
        None => {
            let _ = writeln!(out, "routen upstream_leer: FEHLER (nicht lesbar)");
            good = false;
        }
    }
    // Bind-Adresse zur Info (der Start in main.rs validiert LR_BIND bereits hart).
    match std::env::var("LR_BIND") {
        Ok(v) if !v.trim().is_empty() => {
            let bare = v.trim().trim_start_matches('[').trim_end_matches(']');
            let ok_ip = bare.parse::<std::net::IpAddr>().is_ok();
            let _ = writeln!(out, "lr_bind: {} ({})", v.trim(), if ok_ip { "parsbar" } else { "FEHLER: keine IP-Adresse" });
            good &= ok_ip;
        }
        _ => {
            let _ = writeln!(out, "lr_bind: (nicht gesetzt, Standard 0.0.0.0)");
        }
    }
    good
}
