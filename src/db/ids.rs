//! IDs für Nutzer, API-Keys, Teams und Endpoints, die nie ein zweites Mal vergeben werden.
//!
//! `INTEGER PRIMARY KEY` nimmt nach dem Löschen der höchsten Zeile dieselbe Zahl noch einmal. Verbrauch, Access Groups,
//! Budgets und Guardrails hängen aber ohne Fremdschlüssel an der ID – ein neuer Nutzer oder Key würde sie erben.
//! Ebenso zeigen Keys auf ihre erlaubten Endpoints: Ein neuer Endpoint darf nie den Platz eines gelöschten einnehmen.
use rusqlite::Connection;

/// Ab hier liegen die künstlichen Key-IDs der IdP-JWT-Anmeldung (`proxy::handle`).
pub const SYNTHETIC: i64 = 1_000_000_000;

#[derive(Clone, Copy)]
pub enum Kind {
    User,
    Key,
    Team,
    Endpoint,
}

impl Kind {
    fn table(self) -> &'static str {
        match self {
            Kind::User => "users",
            Kind::Key => "api_keys",
            Kind::Team => "teams",
            Kind::Endpoint => "endpoints",
        }
    }

    /// Alle Stellen, an denen noch Spuren gelöschter Zeilen stehen können (nur für den ersten Stand des Zählers).
    fn traces(self) -> &'static [&'static str] {
        match self {
            Kind::User => &[
                "SELECT user_id i FROM usage",
                "SELECT user_id i FROM usage_archive_monthly",
                "SELECT user_id i FROM audit",
                "SELECT user_id i FROM prompts",
                "SELECT owner_user_id i FROM projects",
                "SELECT user_id i FROM user_subscriptions",
                "SELECT user_id i FROM live_sessions",
                "SELECT CAST(SUBSTR(k, 19) AS INTEGER) i FROM settings WHERE k GLOB 'access_group_user_*'",
                "SELECT CAST(SUBSTR(scope, 6) AS INTEGER) i FROM temp_budget_boosts WHERE scope GLOB 'user:*'",
                "SELECT CAST(SUBSTR(scope, 6) AS INTEGER) i FROM guardrails WHERE scope GLOB 'user:*'",
            ],
            Kind::Key => &[
                "SELECT key_id i FROM usage",
                "SELECT key_id i FROM usage_archive_monthly",
                "SELECT new_key_id i FROM key_rotations",
                "SELECT key_id i FROM model_budgets",
                "SELECT key_id i FROM live_sessions",
                "SELECT CAST(SUBSTR(k, 18) AS INTEGER) i FROM settings WHERE k GLOB 'access_group_key_*'",
                "SELECT CAST(SUBSTR(scope, 5) AS INTEGER) i FROM temp_budget_boosts WHERE scope GLOB 'key:*'",
                "SELECT CAST(SUBSTR(scope, 5) AS INTEGER) i FROM guardrails WHERE scope GLOB 'key:*'",
            ],
            Kind::Team => &["SELECT team_id i FROM usage", "SELECT team_id i FROM api_keys", "SELECT team_id i FROM group_maps"],
            Kind::Endpoint => &["SELECT j.value i FROM api_keys k, json_each(COALESCE(k.endpoints, '[]')) j"],
        }
    }
}

/// Nächste freie ID. Der Zähler liegt in `settings` und läuft nur vorwärts; in einer Transaktion gilt er mit ihr.
pub fn next(c: &Connection, kind: Kind) -> rusqlite::Result<i64> {
    let max = |from: &str| -> rusqlite::Result<i64> {
        c.query_row(&format!("SELECT COALESCE(MAX(i), 0) FROM ({from}) WHERE i < {SYNTHETIC}"), [], |r| r.get(0))
    };
    let counter = format!("last_id_{}", kind.table());
    let mut floor = max(&format!("SELECT id i FROM {}", kind.table()))?;
    let known: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM settings WHERE k=?)", [&counter], |r| r.get(0))?;
    if !known {
        for from in kind.traces() {
            floor = floor.max(max(from)?);
        }
    }
    c.query_row(
        "INSERT INTO settings(k, v) VALUES(?1, CAST(?2 + 1 AS TEXT)) \
         ON CONFLICT(k) DO UPDATE SET v=CAST(MAX(CAST(v AS INTEGER), ?2) + 1 AS TEXT) RETURNING CAST(v AS INTEGER)",
        rusqlite::params![counter, floor],
        |r| r.get(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_only_go_up_and_skip_traces_of_deleted_rows() {
        let c = Connection::open_in_memory().unwrap();
        crate::db::init_db_conn(&c).unwrap();
        c.execute_batch(
            "INSERT INTO users(id, email, pw_hash) VALUES(3, 'a', 'x'); \
             INSERT INTO usage(ts, month, user_id, key_id) VALUES(1, '2026-01', 9, 20), (1, '2026-01', 3, 1000000003); \
             INSERT INTO settings(k, v) VALUES('access_group_key_31', 'g');",
        )
        .unwrap();
        assert_eq!(next(&c, Kind::User).unwrap(), 10);
        assert_eq!(next(&c, Kind::User).unwrap(), 11);
        assert_eq!(next(&c, Kind::Key).unwrap(), 32, "auch Zuweisungen ohne Verbrauch zählen, JWT-IDs nicht");
        c.execute_batch("INSERT INTO teams(id, name, slug) VALUES(4, 't', 't'); INSERT INTO usage(ts, month, team_id) VALUES(1, '2026-01', 7); DELETE FROM teams;").unwrap();
        assert_eq!(next(&c, Kind::Team).unwrap(), 8, "ein neues Team erbt nie den Verbrauch eines gelöschten");
        c.execute("INSERT INTO users(id, email, pw_hash) VALUES(50, 'b', 'x')", []).unwrap();
        assert_eq!(next(&c, Kind::User).unwrap(), 51);
    }
}
