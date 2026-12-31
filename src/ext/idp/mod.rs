//! Identitätsanbieter (mehrere): OpenID Connect (Authentik, Entra ID, Keycloak, Google, Okta …), LDAP/LDAPS
//! (Active Directory, OpenLDAP, Authentik-LDAP) und SCIM-2.0-Provisioning.
//!
//! Identität = (idp_id, subject) in `user_identities`, nie die E-Mail. Angelegt/zugeordnet wird ausschließlich über
//! `ext::org::provision` – dort stehen die Regeln fürs Verknüpfen, Gruppen → Abteilung/Rolle und Sperren.
pub mod admin;
pub mod ldap;
pub mod login;
pub mod oidc;
pub mod presets;
pub mod scim;

use axum::Router;
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::security;
use crate::state::AppState;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS session_revoked(
  sid TEXT PRIMARY KEY,                          -- SHA-256 der Session-Kennung (Logout)
  exp REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS idps(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,                     -- URL-Teil: /auth/oidc/<slug>/…, /auth/ldap/<slug>
  kind TEXT NOT NULL,                            -- oidc | ldap
  preset TEXT NOT NULL DEFAULT 'generic',
  label TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  config TEXT NOT NULL DEFAULT '{}',             -- JSON ohne Geheimnisse
  secret_enc TEXT,                               -- OIDC Client-Secret bzw. LDAP-Bind-Passwort (verschlüsselt)
  scim_token_hash TEXT,                          -- SCIM-Bearer-Token, nur als HMAC
  autocreate INTEGER NOT NULL DEFAULT 1,         -- unbekannte Nutzer beim ersten Login anlegen
  link_by_email INTEGER NOT NULL DEFAULT 0,      -- bestehende (Nicht-Admin-)Accounts per bestätigter E-Mail verknüpfen
  trust_unverified INTEGER NOT NULL DEFAULT 0,   -- fehlendes email_verified als bestätigt werten
  domains TEXT NOT NULL DEFAULT '',              -- erlaubte E-Mail-Domains (leer = alle)
  required_groups TEXT NOT NULL DEFAULT '',      -- eine Gruppe pro Zeile; leer = alle dürfen
  sync_groups INTEGER NOT NULL DEFAULT 1,        -- Gruppen → Abteilung/Rolle bei jedem Login/Sync anwenden
  dept_attr INTEGER NOT NULL DEFAULT 0,          -- Abteilung aus Attribut (department) übernehmen
  dept_autocreate INTEGER NOT NULL DEFAULT 0,    -- unbekannte Abteilung aus Attribut anlegen
  key_max_age_days INTEGER NOT NULL DEFAULT 0,   -- API-Keys pausieren, wenn letzter Login über diesen IdP älter ist
  position INTEGER NOT NULL DEFAULT 0,
  created_at REAL,
  updated_at REAL
);
CREATE TABLE IF NOT EXISTS user_identities(
  idp_id INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,                         -- OIDC sub/oid, LDAP objectGUID/entryUUID/DN, SCIM-ID
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT,
  name TEXT,
  groups TEXT NOT NULL DEFAULT '[]',
  attrs TEXT NOT NULL DEFAULT '{}',
  created_at REAL,
  last_login_at REAL,
  last_sync_at REAL,
  PRIMARY KEY(idp_id, subject)
);
CREATE INDEX IF NOT EXISTS lr_identity_user ON user_identities(user_id);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Anmeldung & SSO", "/admin/idp", "lock")];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];
pub const DOCS: &[(&str, &str, &str, &str)] = &[];

/// Ein Identitätsanbieter (Zeile aus `idps`, `config` als JSON-Objekt).
#[derive(Clone, Debug)]
pub struct Idp {
    pub id: i64,
    pub slug: String,
    pub kind: String,
    pub preset: String,
    pub label: String,
    pub enabled: bool,
    pub config: Map<String, Value>,
    pub secret_enc: String,
    pub scim_token_hash: String,
    pub autocreate: bool,
    pub link_by_email: bool,
    pub trust_unverified: bool,
    pub domains: String,
    pub required_groups: Vec<String>,
    pub sync_groups: bool,
    pub dept_attr: bool,
    pub dept_autocreate: bool,
    pub key_max_age_days: i64,
    pub position: i64,
}

impl Idp {
    pub fn from_row(r: &Row) -> Idp {
        let config = match serde_json::from_str::<Value>(r.str("config")) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        Idp {
            id: r.i64("id"),
            slug: r.str("slug").to_string(),
            kind: r.str("kind").to_string(),
            preset: r.str("preset").to_string(),
            label: r.str("label").to_string(),
            enabled: r.bool("enabled"),
            config,
            secret_enc: r.str("secret_enc").to_string(),
            scim_token_hash: r.str("scim_token_hash").to_string(),
            autocreate: r.bool("autocreate"),
            link_by_email: r.bool("link_by_email"),
            trust_unverified: r.bool("trust_unverified"),
            domains: r.str("domains").to_string(),
            required_groups: lines(r.str("required_groups")),
            sync_groups: r.bool("sync_groups"),
            dept_attr: r.bool("dept_attr"),
            dept_autocreate: r.bool("dept_autocreate"),
            key_max_age_days: r.i64("key_max_age_days").max(0),
            position: r.i64("position"),
        }
    }

    /// Entschlüsseltes Geheimnis (Client-Secret / Bind-Passwort), leer wenn keins gesetzt.
    /// Fehler statt leerem String, wenn eines gesetzt ist, aber nicht entschlüsselbar (M16: ein leer wirkendes
    /// Secret würde sonst als „öffentlicher Client" bzw. leerer Bind stillschweigend fehlertreiben).
    pub fn secret(&self) -> String {
        self.try_secret().unwrap_or_else(|e| {
            tracing::error!("IdP '{}' ({}): {}", self.slug, self.id, e);
            String::new()
        })
    }

    /// Wie `secret()`, aber mit Fehler für Aufrufer, die zwischen „nicht gesetzt" und „ausfallend" unterscheiden.
    pub fn try_secret(&self) -> Result<String, &'static str> {
        if self.secret_enc.is_empty() {
            Ok(String::new())
        } else {
            security::try_decrypt(Some(&self.secret_enc))
        }
    }

    pub fn cfg_str(&self, k: &str) -> String {
        match self.config.get(k) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    }

    pub fn cfg_bool(&self, k: &str) -> bool {
        match self.config.get(k) {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "on" | "yes"),
            _ => false,
        }
    }

    pub fn cfg_i64(&self, k: &str, default: i64) -> i64 {
        match self.config.get(k) {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(default),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(default),
            _ => default,
        }
    }

    /// Herkunfts-Kennung für `*_src`-Spalten und Quell-Spalten: `idp:<id>`.
    pub fn source(&self) -> String {
        format!("idp:{}", self.id)
    }

    /// E-Mail-Domain erlaubt? (leere Liste = alle)
    pub fn domain_ok(&self, email: &str) -> bool {
        let ds: Vec<String> = self
            .domains
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(|d| d.trim().trim_start_matches('@').to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let dom = email.rsplit_once('@').map(|(_, d)| d.to_lowercase()).unwrap_or_default();
        ds.is_empty() || ds.contains(&dom)
    }

    /// Anzeige für Templates (ohne Geheimnisse).
    pub fn public_json(&self) -> Value {
        json!({
            "id": self.id, "slug": self.slug, "kind": self.kind, "preset": self.preset, "label": self.label,
            "enabled": self.enabled, "config": Value::Object(self.config.clone()), "secret_set": !self.secret_enc.is_empty(),
            "scim_set": !self.scim_token_hash.is_empty(), "autocreate": self.autocreate, "link_by_email": self.link_by_email,
            "trust_unverified": self.trust_unverified, "domains": self.domains, "required_groups": self.required_groups.join("\n"),
            "sync_groups": self.sync_groups, "dept_attr": self.dept_attr, "dept_autocreate": self.dept_autocreate,
            "key_max_age_days": self.key_max_age_days, "position": self.position,
        })
    }
}

/// Zeilen einer Textarea (getrimmt, leer raus, höchstens 200).
pub fn lines(s: &str) -> Vec<String> {
    s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).take(200).collect()
}

/// Slug für URLs: `^[a-z0-9][a-z0-9-]{0,39}$`.
pub fn valid_slug(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn by_id(id: i64) -> Option<Idp> {
    db::q1("SELECT * FROM idps WHERE id=?", &[&id]).map(|r| Idp::from_row(&r))
}

pub fn by_slug(slug: &str) -> Option<Idp> {
    if !valid_slug(slug) {
        return None;
    }
    db::q1("SELECT * FROM idps WHERE slug=?", &[&slug]).map(|r| Idp::from_row(&r))
}

/// Alle IdPs (sortiert nach Position, Name); `enabled_only` für Login-Seite/Sync.
pub fn list(enabled_only: bool) -> Vec<Idp> {
    let sql = if enabled_only {
        "SELECT * FROM idps WHERE enabled=1 ORDER BY position, label COLLATE NOCASE, id"
    } else {
        "SELECT * FROM idps ORDER BY position, label COLLATE NOCASE, id"
    };
    db::q(sql, &[]).iter().map(Idp::from_row).collect()
}

/// Anlegen (deaktiviert, mit Vorlagen-Standardwerten). → neue ID.
pub fn create(kind: &str, preset: &str, label: &str, slug: &str) -> Result<i64, String> {
    if !matches!(kind, "oidc" | "ldap") {
        return Err("Unbekannter Typ".into());
    }
    if !valid_slug(slug) {
        return Err("Kurzname nur a–z, 0–9 und -, höchstens 40 Zeichen".into());
    }
    let label: String = label.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if label.is_empty() {
        return Err("Name fehlt".into());
    }
    let cfg = presets::defaults(kind, preset);
    let preset = if presets::exists(kind, preset) { preset } else { "generic" };
    // Entra liefert kein email_verified; die Adressen (UPN/Mail) verwaltet der Mandant selbst → als bestätigt werten.
    let trust = i64::from(preset == "entra");
    let now = db::now();
    db::try_ex(
        "INSERT INTO idps(slug, kind, preset, label, enabled, config, trust_unverified, created_at, updated_at) VALUES(?,?,?,?,0,?,?,?,?)",
        &[&slug, &kind, &preset, &label, &Value::Object(cfg).to_string(), &trust, &now, &now],
    )
    .map_err(|_| "Kurzname ist schon vergeben".to_string())
}

/// Buttons/Formulare für die Login-Seite: aktive IdPs → [{slug, label, kind, preset}].
pub fn login_buttons() -> Vec<Value> {
    list(true).iter().map(|i| json!({"slug": i.slug, "label": i.label, "kind": i.kind, "preset": i.preset})).collect()
}

/// Darf sich ein Nicht-Admin mit Passwort anmelden? (Einstellung `password_login`, Standard ja.)
/// Abschalten wirkt nur, solange mindestens ein IdP aktiv ist – sonst könnte sich niemand mehr anmelden.
pub fn password_login_allowed() -> bool {
    db::get_setting("password_login") != "0" || list(true).is_empty()
}

/// Alte Einzel-SSO-Einstellungen (`sso_*`, vor den Identitätsanbietern) einmalig in einen IdP „sso“ übernehmen.
/// Läuft bei jedem Start im Schema-Schritt; ohne `sso_issuer` oder wenn schon übernommen: nichts.
pub fn migrate_legacy(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    let get = |k: &str| -> String {
        c.query_row("SELECT v FROM settings WHERE k=?", [k], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_default()
    };
    let issuer = get("sso_issuer");
    if issuer.trim().is_empty() || get("sso_migrated") == "1" {
        return Ok(());
    }
    let label = {
        let l = get("sso_label");
        if l.trim().is_empty() { "SSO".to_string() } else { l.trim().chars().take(60).collect() }
    };
    let cfg = json!({
        "issuer": issuer.trim().trim_end_matches('/'), "client_id": get("sso_client_id").trim(),
        "scopes": "openid email profile", "subject_claim": "sub", "email_claim": "email", "name_claim": "name",
        "groups_claim": "groups", "dept_claim": "department"
    });
    let secret = get("sso_client_secret_enc");
    let now = db::now();
    c.execute(
        "INSERT OR IGNORE INTO idps(slug, kind, preset, label, enabled, config, secret_enc, autocreate, link_by_email, \
         trust_unverified, domains, created_at, updated_at) VALUES('sso','oidc','generic',?,?,?,?,?,1,?,?,?,?)",
        rusqlite::params![
            label,
            (get("sso_enabled") == "1") as i64,
            cfg.to_string(),
            if secret.is_empty() { None } else { Some(secret) },
            (get("sso_autocreate") == "1") as i64,
            (get("sso_trust_unverified") == "1") as i64,
            get("sso_domains").trim(),
            now,
            now
        ],
    )?;
    if get("sso_password_login") == "0" {
        c.execute("INSERT OR REPLACE INTO settings(k, v) VALUES('password_login', '0')", [])?;
    }
    c.execute("INSERT OR REPLACE INTO settings(k, v) VALUES('sso_migrated', '1')", [])?;
    Ok(())
}

/// Routen aller IdP-Teile.
pub fn router() -> Router<AppState> {
    Router::new().merge(oidc::router()).merge(ldap::router()).merge(scim::router()).merge(admin::router()).merge(login::router())
}

/// Hintergrund (nicht mit LR_NO_BACKGROUND): LDAP-Abgleich.
pub async fn startup(_state: AppState) {
    // M17: einmal beim Start warnen, wenn ein LDAP-IdP das Zertifikat nicht prüft – sonst sieht es niemand mehr.
    for idp in list(false) {
        if idp.kind == "ldap" && idp.cfg_bool("tls_insecure") {
            tracing::warn!(
                "LDAP-IdP '{}' ({}): Zertifikat wird NICHT geprüft (tls_insecure) – Passwörter sind im Netz abgreifbar. Besser die eigene CA eintragen.",
                idp.slug,
                idp.id
            );
        }
    }
    tokio::spawn(async {
        loop {
            ldap::sync_all().await;
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        assert!(valid_slug("authentik"));
        assert!(valid_slug("ad-1"));
        assert!(!valid_slug(""));
        assert!(!valid_slug("-x"));
        assert!(!valid_slug("A"));
        assert!(!valid_slug("a/b"));
        assert!(!valid_slug(&"a".repeat(41)));
    }

    #[test]
    fn lines_trim() {
        assert_eq!(lines(" a \n\n b\r\n"), vec!["a".to_string(), "b".to_string()]);
    }
}
