//! Buchungshilfen (K3): usage-Zeile auf einer Transaktions-Verbindung schreiben, damit
//! Claim + Buchung + Ergebnis je Item in EINER Transaktion stehen (nie halb gebucht).
use serde_json::Value;

use crate::db::{self, Row};

/// Wie `core::cost::record_usage`, aber auf gegebener Verbindung (innerhalb `db::tx`) – dieselbe Vorbereitung
/// und dasselbe INSERT (`prepare_usage_row`/`usage_insert`), nur die Hooks laufen erst nach dem Commit.
pub fn record_usage_on(c: &rusqlite::Connection, kw: &mut Row) -> rusqlite::Result<i64> {
    crate::core::cost::prepare_usage_row(kw);
    let (sql, vals) = crate::core::cost::usage_insert(kw);
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let id = db::ex_on(c, &sql, &refs)?;
    kw.insert("id".into(), Value::from(id));
    Ok(id)
}

/// Hooks nach einer Transaktions-Buchung (wie `record_usage` am Ende): nur NACH dem Commit.
pub fn after_usage_on_tx(kw: &Row) {
    crate::core::stats::clear_cache();
    crate::ext::on_usage(&Value::Object(kw.clone()));
}
