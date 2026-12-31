//! Serverseitiger Speicher für eine vor 2FA ausstehende IdP-Synchronisation (H1).
//!
//! Ablauf: OIDC/LDAP/SAML melden sich an, `resolve_login` entscheidet nur lesend. Hat der Nutzer 2FA aktiv,
//! wird die zurückgehaltene `ExtIdentity` hier unter einer zufälligen ID (5 min gültig, einmalig) gespeichert;
//! ins signierte Pending-Cookie wandert nur diese ID. Erst nach bestandener TOTP-Prüfung wird sie gelesen,
//! gelöscht und per `apply_login` angewendet. Vorher ändert sich am bestehenden Account nichts (Gruppen,
//! Abteilung, Rolle, Budgets, Name, E-Mail, Login-Zeitstempel, neue Verknüpfung).
use crate::db::{self, RowExt};
use crate::ext::org::provision::ExtIdentity;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS pending_idp_sync(
  id TEXT PRIMARY KEY,                            -- Zufalls-ID aus dem Pending-Cookie
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  idp_id INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
  identity_json TEXT NOT NULL,                    -- ExtIdentity als JSON (nur serverseitig, nie im Cookie)
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS lr_pending_sync_exp ON pending_idp_sync(expires_at);
"#;

/// Speichert die zurückgehaltene Identität und liefert die Zufalls-ID fürs Pending-Cookie.
pub fn store(user_id: i64, idp_id: i64, ext: &ExtIdentity) -> Option<String> {
    let id = crate::security::token_urlsafe(32);
    let exp = db::now() + 300.0;
    let json = serde_json::to_string(ext).ok()?;
    db::try_ex(
        "INSERT INTO pending_idp_sync(id, user_id, idp_id, identity_json, expires_at) VALUES(?,?,?,?,?)",
        &[&id, &user_id, &idp_id, &json, &exp],
    )
    .ok()?;
    db::ex("DELETE FROM pending_idp_sync WHERE expires_at <= ?", &[&db::now()]);
    Some(id)
}

/// Atomar lesen + löschen (einmalig). `None`: unbekannt, abgelaufen oder zu einem anderen Nutzer gehörend.
pub fn take(id: &str, user_id: i64) -> Option<(i64, ExtIdentity)> {
    let row = db::q1(
        "DELETE FROM pending_idp_sync WHERE id=? AND user_id=? RETURNING idp_id, identity_json, expires_at",
        &[&id, &user_id],
    )?;
    if row.f64("expires_at") <= db::now() {
        return None;
    }
    let idp_id = row.i64("idp_id");
    let ext: ExtIdentity = serde_json::from_str(row.str("identity_json")).ok()?;
    Some((idp_id, ext))
}
