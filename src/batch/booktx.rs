//! Buchungshilfen (K3): usage-Zeile auf einer Transaktions-Verbindung schreiben, damit
//! Claim + Buchung + Ergebnis je Item in EINER Transaktion stehen (nie halb gebucht).
use serde_json::Value;

use crate::db::{self, Row, RowExt};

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
    in_batch_ctx(kw.str("batch_id"), || crate::ext::on_usage(&Value::Object(kw.clone())));
}

/// Buchung mit Tags und Projekt des Requests ausführen, der den Batch angelegt hat.
pub fn in_batch_ctx<R>(bid: &str, f: impl FnOnce() -> R) -> R {
    let ctx = db::q1("SELECT lr_tags, lr_project FROM batches WHERE id=?", &[&bid])
        .map(|b| crate::ext::v3::ctx_of(serde_json::from_str(b.str("lr_tags")).unwrap_or_default(), b.i64("lr_project")));
    crate::ext::v3::run_with_ctx(ctx, f)
}
