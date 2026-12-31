//! Serverseitiger Speicher für eine vor 2FA ausstehende IdP-Synchronisation (H1).
//!
//! Ablauf: OIDC/LDAP/SAML melden sich an, `resolve_login` entscheidet nur lesend. Hat der Nutzer 2FA aktiv,
//! wird die zurückgehaltene `ExtIdentity` hier unter einer zufälligen ID (5 min gültig, einmalig) gespeichert;
//! ins signierte Pending-Cookie wandert nur diese ID. Erst nach bestandener TOTP-Prüfung wird sie gelesen,
//! gelöscht und per `apply_login` angewendet. Vorher ändert sich am bestehenden Account nichts (Gruppen,
//! Abteilung, Rolle, Budgets, Name, E-Mail, Login-Zeitstempel, neue Verknüpfung).
//!
//! Im Cluster kann der Code auf einem anderen Knoten eingegeben werden: Der Eintrag geht deshalb verschlüsselt über den
//! Cluster-Bus mit. Doppelt verwenden lässt er sich trotzdem nicht, das Pending-Cookie gilt clusterweit einmal.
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
    let entry = Entry { id: id.clone(), user_id, idp_id, ext: ext.clone(), exp };
    save(&entry)?;
    db::ex("DELETE FROM pending_idp_sync WHERE expires_at <= ?", &[&db::now()]);
    let sealed = crate::security::encrypt(&serde_json::to_string(&entry).ok()?);
    crate::ext::v3::pg_cluster::broadcast_event("idp_pending", &sealed);
    Some(id)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Entry {
    id: String,
    user_id: i64,
    idp_id: i64,
    ext: ExtIdentity,
    exp: f64,
}

fn save(e: &Entry) -> Option<()> {
    let json = serde_json::to_string(&e.ext).ok()?;
    db::try_ex(
        "INSERT OR IGNORE INTO pending_idp_sync(id, user_id, idp_id, identity_json, expires_at) VALUES(?,?,?,?,?)",
        &[&e.id, &e.user_id, &e.idp_id, &json, &e.exp],
    )
    .ok()?;
    Some(())
}

/// Auf einem anderen Knoten zurückgehalten.
pub fn apply_remote(sealed: &str) {
    let entry = crate::security::try_decrypt(Some(sealed)).ok().and_then(|s| serde_json::from_str::<Entry>(&s).ok());
    match entry {
        Some(e) if e.exp > db::now() => {
            save(&e);
        }
        Some(_) => {}
        None => tracing::warn!("Zurückgehaltene Anmeldung eines anderen Knotens nicht lesbar – haben alle Knoten dasselbe LR_SECRET_KEY?"),
    }
}

/// Wie `exists`, wartet im Cluster aber kurz: Hat ein anderer Knoten die Anmeldung begonnen, kommt der Eintrag erst mit dessen
/// nächstem Abgleich (alle 2 s) – schneller, als ein Mensch tippt, aber langsamer als ein Passwortmanager.
pub async fn arrives(id: &str, user_id: i64) -> bool {
    for _ in 0..20 {
        if exists(id, user_id) {
            return true;
        }
        if !crate::ext::v3::pg_cluster::is_active() {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    exists(id, user_id)
}

/// Liegt der Eintrag vor? Wird vor der Code-Prüfung gefragt, damit kein Code umsonst verbraucht wird.
pub fn exists(id: &str, user_id: i64) -> bool {
    db::q1("SELECT 1 FROM pending_idp_sync WHERE id=? AND user_id=? AND expires_at>?", &[&id, &user_id, &db::now()]).is_some()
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
