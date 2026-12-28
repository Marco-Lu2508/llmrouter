//! Cryptographic Hash-Chained Audit Log (tamper-evident).
//!
//! Verkettet jede Zeile aus `audit(id, ts, user_id, action, detail)` in einer separaten
//! Tabelle `audit_chain` über `SHA-256(prev_hash || id || ts_ms || user_id || action || detail)`.
//! So bleibt das bestehende `audit`-Schema zu 100 % unverändert und `llmrouter audit-verify`
//! erkennt nachträgliche Änderungen, Lücken oder Löschungen sofort.

use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::db;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Kanonischer Zeilen-Hash für einen `audit`-Eintrag.
pub fn compute_hash(prev_hash: &str, id: i64, ts_ms: i64, user_id: Option<i64>, action: &str, detail: &str) -> String {
    let uid_s = user_id.map(|u| u.to_string()).unwrap_or_default();
    let id_s = id.to_string();
    let ts_s = ts_ms.to_string();
    let mut h = Sha256::new();
    for (i, part) in [prev_hash, &id_s, &ts_s, &uid_s, action, detail].iter().enumerate() {
        if i > 0 {
            h.update(b"\x1f");
        }
        h.update(part.len().to_string().as_bytes());
        h.update(b":");
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Fügt `audit` und `audit_chain` in **einer einzigen `BEGIN IMMEDIATE`-Transaktion** ein,
/// damit parallele Writer niemals `audit_id`-Reihenfolgen vertauschen und die Kette brechen.
pub fn insert_chained_audit(ts: f64, user_id: Option<i64>, action: &str, detail: &str) {
    let Ok(mut conn) = db::conn() else { return };
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else { return };
    if tx
        .execute("INSERT INTO audit(ts, user_id, action, detail) VALUES(?, ?, ?, ?)", rusqlite::params![ts, user_id, action, detail])
        .is_err()
    {
        return;
    }
    let id = tx.last_insert_rowid();
    let prev = tx
        .query_row("SELECT row_hash FROM audit_chain ORDER BY audit_id DESC LIMIT 1", [], |r| r.get::<_, String>(0))
        .unwrap_or_else(|_| GENESIS_HASH.to_string());
    let ts_ms = (ts * 1000.0).round() as i64;
    let row_hash = compute_hash(&prev, id, ts_ms, user_id, action, detail);
    let _ = tx.execute(
        "INSERT OR IGNORE INTO audit_chain(audit_id, prev_hash, row_hash, ts_ms) VALUES(?, ?, ?, ?)",
        rusqlite::params![id, prev, row_hash, ts_ms],
    );
    let _ = tx.commit();
    db::bump(false);
}

/// Fügt einen bereits eingefügten `audit`-Eintrag atomar (`BEGIN IMMEDIATE`) in `audit_chain` ein.
pub fn append(id: i64, ts: f64, user_id: Option<i64>, action: &str, detail: &str) {
    if id <= 0 {
        return;
    }
    let Ok(mut conn) = db::conn() else { return };
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else { return };
    let prev = tx
        .query_row("SELECT row_hash FROM audit_chain ORDER BY audit_id DESC LIMIT 1", [], |r| r.get::<_, String>(0))
        .unwrap_or_else(|_| GENESIS_HASH.to_string());
    let ts_ms = (ts * 1000.0).round() as i64;
    let row_hash = compute_hash(&prev, id, ts_ms, user_id, action, detail);
    let _ = tx.execute(
        "INSERT OR IGNORE INTO audit_chain(audit_id, prev_hash, row_hash, ts_ms) VALUES(?, ?, ?, ?)",
        rusqlite::params![id, prev, row_hash, ts_ms],
    );
    let _ = tx.commit();
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub head_hash: String,
    pub first_error: Option<String>,
}

/// Prüft die komplette Audit-Hash-Kette auf einer SQLite-Verbindung.
pub fn verify_conn(conn: &Connection) -> VerifyReport {
    let mut stmt = match conn.prepare(
        "SELECT c.audit_id, c.prev_hash, c.row_hash, c.ts_ms, \
                a.id, a.user_id, COALESCE(a.action,''), COALESCE(a.detail,'') \
         FROM audit_chain c LEFT JOIN audit a ON a.id = c.audit_id \
         ORDER BY c.audit_id ASC",
    ) {
        Ok(s) => s,
        Err(e) => {
            return VerifyReport {
                ok: false,
                checked: 0,
                head_hash: GENESIS_HASH.to_string(),
                first_error: Some(format!("audit_chain Abfrage fehlgeschlagen: {e}")),
            };
        }
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    }) {
        Ok(it) => it,
        Err(e) => {
            return VerifyReport {
                ok: false,
                checked: 0,
                head_hash: GENESIS_HASH.to_string(),
                first_error: Some(format!("audit_chain Lesen fehlgeschlagen: {e}")),
            };
        }
    };

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut checked = 0usize;
    for row in rows {
        let Ok((cid, prev_hash, row_hash, ts_ms, aid, user_id, action, detail)) = row else {
            return VerifyReport {
                ok: false,
                checked,
                head_hash: expected_prev,
                first_error: Some("Zeile in audit_chain unlesbar".into()),
            };
        };
        if aid.is_none() {
            return VerifyReport {
                ok: false,
                checked,
                head_hash: expected_prev,
                first_error: Some(format!("audit-Zeile {cid} wurde gelöscht")),
            };
        }
        if prev_hash != expected_prev {
            return VerifyReport {
                ok: false,
                checked,
                head_hash: expected_prev,
                first_error: Some(format!("Kettenbruch bei audit_id={cid}: prev_hash stimmt nicht überein")),
            };
        }
        let calc = compute_hash(&prev_hash, cid, ts_ms, user_id, &action, &detail);
        if calc != row_hash {
            return VerifyReport {
                ok: false,
                checked,
                head_hash: expected_prev,
                first_error: Some(format!("Manipulation bei audit_id={cid}: row_hash stimmt nicht überein")),
            };
        }
        expected_prev = row_hash;
        checked += 1;
    }

    let unchained: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit a WHERE EXISTS (SELECT 1 FROM audit_chain) \
             AND a.id >= (SELECT MIN(audit_id) FROM audit_chain) \
             AND NOT EXISTS (SELECT 1 FROM audit_chain c WHERE c.audit_id = a.id)",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if unchained > 0 {
        return VerifyReport {
            ok: false,
            checked,
            head_hash: expected_prev,
            first_error: Some(format!("{unchained} audit-Zeile(n) ohne audit_chain-Eintrag erkannt")),
        };
    }

    VerifyReport { ok: true, checked, head_hash: expected_prev, first_error: None }
}

/// CLI-Unterbefehl `llmrouter audit-verify`.
pub fn cli() -> i32 {
    let cfg = crate::config::get().clone();
    let conn = match rusqlite::Connection::open_with_flags(&cfg.db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("audit-verify: DB konnte nicht geöffnet werden: {e}");
            return 1;
        }
    };
    let rep = verify_conn(&conn);
    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    if rep.ok { 0 } else { 1 }
}
