//! Team-Managed Models / BYOK (`team_provider_keys`).
//!
//! Teams dürfen eigene Provider-Keys Fernet-verschlüsselt ablegen; Zugriff ist strikt
//! auf Mitglieder desselben Teams (oder Admin) begrenzt.

use crate::db::{self, RowExt};
use crate::security;

/// Speichert einen Team-eigenen Provider-Key verschlüsselt.
pub fn put_team_key(team_id: i64, provider: &str, raw_key: &str, actor_uid: i64, is_admin: bool) -> Result<(), &'static str> {
    if !is_admin && db::q1("SELECT 1 FROM team_members WHERE team_id=? AND user_id=?", &[&team_id, &actor_uid]).is_none() {
        return Err("Kein Zugriff auf dieses Team");
    }
    if provider.trim().is_empty() || raw_key.trim().is_empty() {
        return Err("Provider und Key dürfen nicht leer sein");
    }
    let enc = security::encrypt(raw_key.trim());
    if db::q1("SELECT 1 FROM teams WHERE id=?", &[&team_id]).is_none() {
        return Err("Team nicht gefunden");
    }
    db::try_ex(
        "INSERT INTO team_provider_keys(team_id, provider, key_enc, updated_at) VALUES(?,?,?,?) \
         ON CONFLICT(team_id, provider) DO UPDATE SET key_enc=excluded.key_enc, updated_at=excluded.updated_at",
        &[&team_id, &provider.trim(), &enc, &db::now()],
    )
    .map_err(|_| "Team-Key konnte nicht gespeichert werden")?;
    Ok(())
}

/// Liest einen Team-Key ausschließlich für Mitglieder dieses Teams.
pub fn get_team_key(team_id: i64, provider: &str, user_id: i64) -> Option<String> {
    db::q1("SELECT 1 FROM team_members WHERE team_id=? AND user_id=?", &[&team_id, &user_id])?;
    let row = db::q1("SELECT key_enc FROM team_provider_keys WHERE team_id=? AND provider=?", &[&team_id, &provider.trim()])?;
    let dec = security::decrypt(Some(row.str("key_enc")));
    if dec.is_empty() { None } else { Some(dec) }
}
