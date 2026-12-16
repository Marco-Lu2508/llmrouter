//! LDAP/LDAPS-Anmeldung (Active Directory, OpenLDAP, Authentik-LDAP) + regelmäßiger Abgleich (Offboarding).
//! Routen: POST /auth/ldap/{slug} (Login), POST /auth/ldap/{slug}/link (Verknüpfen),
//! POST /admin/idp/{id}/ldap-sync (Admin: sofort abgleichen). Provisioning ausschließlich über
//! `ext::org::provision` – hier wird nur gegen das Verzeichnis geprüft und eine ExtIdentity gebaut.
pub mod client;
pub mod entry;
pub mod form;
pub mod routes;
pub mod sync;

pub use form::{parse_form, pem_certs, validate_ca_pem};

use axum::Router;
use serde_json::{Value, json};

use super::{Idp, presets};
use crate::state::AppState;

pub type Form = [(String, String)];

pub fn router() -> Router<AppState> {
    routes::router()
}

/// Einstellungen eines LDAP-IdPs (aus `config` JSON, ohne Geheimnis – das Bind-Passwort kommt aus `secret_enc`).
#[derive(Clone, Debug)]
pub struct Cfg {
    pub url: String,
    pub starttls: bool,
    pub tls_insecure: bool,
    pub tls_ca_pem: String,
    pub allow_plain: bool,
    pub bind_dn: String,
    pub bind_template: String,
    pub base_dn: String,
    pub user_filter: String,
    pub group_base_dn: String,
    pub nested_groups: bool,
    pub group_name: String,
    pub attr_subject: String,
    pub attr_email: String,
    pub attr_email_fallback: String,
    pub attr_name: String,
    pub attr_dept: String,
    pub attr_groups: String,
    pub ad_disabled_check: bool,
    pub timeout_s: i64,
    pub sync_minutes: i64,
}

impl Cfg {
    pub fn from_idp(idp: &Idp) -> Cfg {
        let g = |k: &str| idp.cfg_str(k);
        Cfg {
            url: g("url"),
            starttls: idp.cfg_bool("starttls"),
            tls_insecure: idp.cfg_bool("tls_insecure"),
            tls_ca_pem: g("tls_ca_pem"),
            allow_plain: idp.cfg_bool("allow_plain"),
            bind_dn: g("bind_dn"),
            bind_template: g("bind_template"),
            base_dn: g("base_dn"),
            user_filter: g("user_filter"),
            group_base_dn: g("group_base_dn"),
            nested_groups: idp.cfg_bool("nested_groups"),
            group_name: {
                let v = g("group_name").to_lowercase();
                if v == "dn" { "dn".into() } else { "cn".into() }
            },
            attr_subject: g("attr_subject"),
            attr_email: g("attr_email"),
            attr_email_fallback: g("attr_email_fallback"),
            attr_name: g("attr_name"),
            attr_dept: g("attr_dept"),
            attr_groups: g("attr_groups"),
            ad_disabled_check: idp.cfg_bool("ad_disabled_check"),
            timeout_s: idp.cfg_i64("timeout_s", 10).clamp(2, 60),
            sync_minutes: idp.cfg_i64("sync_minutes", 0).max(0),
        }
    }

    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_s.clamp(2, 60) as u64)
    }

    /// Basis für die Gruppensuche (leer = base_dn).
    pub fn groups_base(&self) -> &str {
        if self.group_base_dn.trim().is_empty() { &self.base_dn } else { &self.group_base_dn }
    }

    /// Attribute, die für Login/Abgleich gebraucht werden (ohne Duplikate, nur echte Namen).
    pub fn wanted_attrs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for a in [
            self.attr_subject.as_str(),
            self.attr_email.as_str(),
            self.attr_email_fallback.as_str(),
            self.attr_name.as_str(),
            self.attr_dept.as_str(),
            self.attr_groups.as_str(),
            "userAccountControl",
            "pwdAccountLockedTime",
            "cn",
            "member",
        ] {
            let a = a.trim();
            if !a.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(a)) {
                out.push(a.to_string());
            }
        }
        out
    }

    pub fn is_tls(&self) -> bool {
        self.url.to_lowercase().starts_with("ldaps://") || self.starttls
    }
}

/// Hintergrund-Abgleich aller aktiven LDAP-IdPs, die fällig sind (`sync_minutes`).
pub async fn sync_all() {
    sync::sync_all().await;
}

/// „Verbindung testen“: verbinden + Service-Bind + Probe-Suche.
pub async fn test(idp: &Idp) -> Result<String, String> {
    let cfg = Cfg::from_idp(idp);
    client::test_connection(&cfg, &idp.secret()).await
}

/// Abgleich-Status für die Bearbeiten-Seite: {ts, ts_text, ok, n, deact, err} oder null.
pub fn status_json(idp: &Idp) -> Value {
    match sync::read_status(idp.id) {
        Some(mut v) => {
            if let Some(ts) = v.get("ts").and_then(|t| t.as_f64()) && let Some(obj) = v.as_object_mut() {
                obj.insert("ts_text".into(), json!(sync::fmt_ts(ts)));
            }
            v
        }
        None => Value::Null,
    }
}
