//! LDAP-Client: Verbindung (TLS/StartTLS/eigene CA), Service- bzw. Direkt-Bind, Nutzer- und
//! Gruppensuche, Eintrag → `ExtIdentity`. Fehler nach außen immer generisch – der interne Grund
//! geht nur ins Audit/in den Sync-Status.
use std::collections::HashSet;
use std::sync::Arc;

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, SearchOptions, Scope, SearchEntry, dn_escape, ldap_escape};
use serde_json::{Map, Value, json};

use super::Cfg;
pub use super::entry::{Entry, is_disabled, subject_of};
use super::entry::{first_rdn_value, guid_bytes, guid_filter_value};
use super::pem_certs;
use crate::ext::org::ExtIdentity;

const AD_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";
const MAX_GROUPS: usize = 500;

/// Interner Fehlergrund: `Denied` = falsche Zugangsdaten/unbekannt/mehrdeutig, `Server` = Konfiguration/Erreichbarkeit.
pub enum AuthErr {
    Denied(&'static str),
    Server(String),
}

impl AuthErr {
    pub fn reason(&self) -> &str {
        match self {
            AuthErr::Denied(r) => r,
            AuthErr::Server(_) => "server",
        }
    }
    pub fn server_msg(&self) -> Option<&str> {
        match self {
            AuthErr::Server(s) => Some(s),
            AuthErr::Denied(_) => None,
        }
    }
}

fn short(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(140).collect();
    s.trim().to_string()
}

pub fn ldap_err_text(e: &LdapError) -> String {
    match e {
        LdapError::LdapResult { result } => {
            let t = short(&result.text);
            if t.is_empty() { format!("Code {}", result.rc) } else { format!("Code {}: {t}", result.rc) }
        }
        other => short(&other.to_string()),
    }
}

fn tls_settings(cfg: &Cfg) -> Result<LdapConnSettings, String> {
    let mut s = LdapConnSettings::new().set_conn_timeout(cfg.timeout());
    let scheme = cfg.url.split("://").next().unwrap_or("").to_lowercase();
    if cfg.starttls && scheme == "ldap" {
        s = s.set_starttls(true);
    }
    if cfg.tls_insecure && (scheme == "ldaps" || cfg.starttls) {
        // Gesperrt per LR_LDAP_REQUIRE_VERIFY=1, sonst höchstens einmal je Stunde und Server ins Log
        if std::env::var("LR_LDAP_REQUIRE_VERIFY").as_deref() == Ok("1") {
            return Err("Zertifikat nicht prüfen ist auf diesem Server gesperrt (LR_LDAP_REQUIRE_VERIFY)".into());
        }
        static WARNED: std::sync::LazyLock<crate::bounded::Bounded<String, ()>> = std::sync::LazyLock::new(|| crate::bounded::Bounded::new(64));
        if WARNED.once_per(cfg.url.clone(), 3600.0, crate::db::now()) {
            tracing::warn!("LDAP {}: Zertifikat wird nicht geprüft, Passwörter sind im Netz abgreifbar. Besser die eigene CA eintragen.", cfg.url);
        }
        s = s.set_no_tls_verify(true);
    } else if (scheme == "ldaps" || (cfg.starttls && scheme == "ldap")) && !cfg.tls_ca_pem.trim().is_empty() {
        // System-Wurzeln + eigene CA.
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        for der in pem_certs(&cfg.tls_ca_pem) {
            roots
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|e| format!("Eigene CA konnte nicht geladen werden: {e}"))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS-Konfiguration fehlgeschlagen: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        s = s.set_config(Arc::new(config));
    }
    Ok(s)
}

/// Verbindung öffnen (Treiber läuft im Hintergrund). Der Aufrufer schließt mit `unbind`.
pub async fn connect(cfg: &Cfg) -> Result<Ldap, String> {
    let settings = tls_settings(cfg)?;
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .map_err(|e| format!("Verbindung fehlgeschlagen: {}", ldap_err_text(&e)))?;
    tokio::spawn(async move {
        let _ = conn.drive().await;
    });
    Ok(ldap)
}

pub async fn bind(ldap: &mut Ldap, cfg: &Cfg, dn: &str, pw: &str) -> Result<(), String> {
    let res = ldap.with_timeout(cfg.timeout()).simple_bind(dn, pw).await;
    match res {
        Ok(r) => r.success().map(|_| ()).map_err(|e| ldap_err_text(&e)),
        Err(e) => Err(ldap_err_text(&e)),
    }
}

/// Suche ausführen. Liefert (Einträge, LDAP-Ergebniscode) – Code 4 = Größenlimit erreicht.
pub async fn search(
    ldap: &mut Ldap,
    cfg: &Cfg,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[String],
    limit: i32,
) -> Result<(Vec<Entry>, u32), String> {
    ldap.with_search_options(SearchOptions::new().sizelimit(limit).timelimit(cfg.timeout_s.clamp(2, 60) as i32));
    let res = ldap.with_timeout(cfg.timeout()).search(base, scope, filter, attrs.to_vec()).await;
    match res {
        Ok(sr) => {
            let rc = sr.1.rc;
            let entries = sr.0.iter().filter(|e| !e.is_ref() && !e.is_intermediate()).map(|e| Entry::from_search(&SearchEntry::construct(e.clone()))).collect();
            Ok((entries, rc))
        }
        Err(e) => Err(ldap_err_text(&e)),
    }
}

fn push_group(groups: &mut Vec<String>, seen: &mut HashSet<String>, dn: &str) {
    let dn = dn.trim();
    if dn.is_empty() || groups.len() >= MAX_GROUPS {
        return;
    }
    if seen.insert(format!("d:{}", dn.to_lowercase())) {
        groups.push(dn.to_string());
    }
    let cn = first_rdn_value(dn);
    if !cn.is_empty() && seen.insert(format!("c:{}", cn.to_lowercase())) {
        groups.push(cn);
    }
}

/// Gruppen eines Eintrags: Direktgruppen aus `attr_groups` (DN + erster RDN-Wert) und – wenn
/// `nested_groups` an ist – verschachtelte Gruppen. AD (Subject=objectGUID): In-Chain-Suche;
/// sonst iterativ `(member=<DN>)`, Tiefe ≤5, höchstens 500 Gruppen. Fehler der Gruppensuche
/// sind nicht fatal (Direktgruppen bleiben).
pub async fn fetch_groups(ldap: &mut Ldap, cfg: &Cfg, entry: &Entry) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let direct: Vec<String> = if cfg.attr_groups.trim().is_empty() {
        Vec::new()
    } else {
        entry.values(&cfg.attr_groups)
    };
    for dn in &direct {
        push_group(&mut groups, &mut seen, dn);
    }
    if !cfg.nested_groups {
        return groups;
    }
    let base = cfg.groups_base().to_string();
    let is_ad = cfg.attr_subject.trim().eq_ignore_ascii_case("objectGUID");
    if is_ad {
        let filter = format!("(member:{AD_IN_CHAIN}:={})", ldap_escape(entry.dn.trim()));
        if let Ok((entries, _rc)) = search(ldap, cfg, &base, Scope::Subtree, &filter, &["cn".to_string()], 500).await {
            for e in &entries {
                push_group(&mut groups, &mut seen, &e.dn);
            }
        }
        return groups;
    }
    // Iterativ: von den Direktgruppen nach oben.
    let mut frontier: Vec<String> = direct.iter().map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).collect();
    let mut visited: HashSet<String> = frontier.iter().map(|d| d.to_lowercase()).collect();
    for _depth in 0..5 {
        if frontier.is_empty() || groups.len() >= MAX_GROUPS {
            break;
        }
        let mut next: Vec<String> = Vec::new();
        for dn in &frontier {
            let filter = format!("(member={})", ldap_escape(dn));
            let Ok((entries, _)) = search(ldap, cfg, &base, Scope::Subtree, &filter, &["cn".to_string()], 500).await else { continue };
            for e in &entries {
                if visited.insert(e.dn.trim().to_lowercase()) {
                    next.push(e.dn.trim().to_string());
                    push_group(&mut groups, &mut seen, &e.dn);
                }
            }
            if groups.len() >= MAX_GROUPS {
                break;
            }
        }
        frontier = next;
    }
    groups
}

pub fn build_identity(cfg: &Cfg, entry: &Entry, groups: Vec<String>) -> ExtIdentity {
    let email = entry
        .first(&cfg.attr_email)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| entry.first(&cfg.attr_email_fallback));
    let name = entry.first(&cfg.attr_name);
    let department = if cfg.attr_dept.trim().is_empty() {
        None
    } else {
        entry.first(&cfg.attr_dept).filter(|s| !s.trim().is_empty())
    };
    let mut attrs: Map<String, Value> = Map::new();
    attrs.insert("dn".into(), json!(entry.dn));
    ExtIdentity {
        via_saml: false,
        subject: subject_of(cfg, entry),
        email: email.map(|s| s.trim().to_string()),
        email_verified: Some(true),
        name,
        groups,
        department,
        dn: (!entry.dn.trim().is_empty()).then(|| entry.dn.clone()),
        disabled: is_disabled(cfg, entry),
        attrs,
    }
}

async fn search_user(ldap: &mut Ldap, cfg: &Cfg, username: &str) -> Result<Vec<Entry>, String> {
    let filter = cfg.user_filter.replace("{u}", &ldap_escape(username));
    let attrs = cfg.wanted_attrs();
    let (entries, _rc) = search(ldap, cfg, &cfg.base_dn, Scope::Subtree, &filter, &attrs, 2).await?;
    Ok(entries)
}

/// Anmeldung prüfen: Service-Bind + Suche + Bind als Nutzer – oder Direkt-Bind über `bind_template` + Suche.
/// Leeres Passwort wird nie gebunden (anonymer Bind wäre ein falscher Erfolg).
pub async fn authenticate(cfg: &Cfg, service_pw: &str, username: &str, password: &str) -> Result<ExtIdentity, AuthErr> {
    if password.is_empty() {
        return Err(AuthErr::Denied("empty_password"));
    }
    if !cfg.bind_dn.trim().is_empty() {
        // Service-Bind
        let mut ldap = connect(cfg).await.map_err(AuthErr::Server)?;
        if let Err(e) = bind(&mut ldap, cfg, cfg.bind_dn.trim(), service_pw).await {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Server(format!("Service-Bind fehlgeschlagen: {e}")));
        }
        let entries = match search_user(&mut ldap, cfg, username).await {
            Ok(v) => v,
            Err(e) => {
                let _ = ldap.unbind().await;
                return Err(AuthErr::Server(format!("Nutzersuche fehlgeschlagen: {e}")));
            }
        };
        if entries.is_empty() {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("unknown_user"));
        }
        if entries.len() > 1 {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("ambiguous"));
        }
        let entry = entries.into_iter().next().unwrap_or_default();
        // Bind als gefundene Nutzer-DN (eigene Verbindung)
        let mut ldap2 = connect(cfg).await.map_err(AuthErr::Server)?;
        let ok = bind(&mut ldap2, cfg, &entry.dn, password).await.is_ok();
        let _ = ldap2.unbind().await;
        if !ok {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("bad_password"));
        }
        let groups = fetch_groups(&mut ldap, cfg, &entry).await;
        let ext = build_identity(cfg, &entry, groups);
        let _ = ldap.unbind().await;
        Ok(ext)
    } else {
        // Direkt-Bind über die Vorlage, danach Suche als dieser Nutzer.
        if !cfg.bind_template.contains("{u}") {
            return Err(AuthErr::Server("Keine Bind-Vorlage konfiguriert".into()));
        }
        let tpl = cfg.bind_template.trim();
        let is_upn = tpl.contains('@') && !tpl.contains('=');
        let safe_user = if is_upn {
            if username.chars().any(|c| c.is_control() || matches!(c, '@' | ' ' | '\\' | '/')) {
                return Err(AuthErr::Denied("bad_password"));
            }
            std::borrow::Cow::Borrowed(username)
        } else {
            dn_escape(username)
        };
        let user_dn = tpl.replace("{u}", &safe_user);
        let mut ldap = connect(cfg).await.map_err(AuthErr::Server)?;
        if bind(&mut ldap, cfg, &user_dn, password).await.is_err() {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("bad_password"));
        }
        let entries = match search_user(&mut ldap, cfg, username).await {
            Ok(v) => v,
            Err(e) => {
                let _ = ldap.unbind().await;
                return Err(AuthErr::Server(format!("Nutzersuche fehlgeschlagen: {e}")));
            }
        };
        if entries.is_empty() {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("unknown_user"));
        }
        if entries.len() > 1 {
            let _ = ldap.unbind().await;
            return Err(AuthErr::Denied("ambiguous"));
        }
        let entry = entries.into_iter().next().unwrap_or_default();
        let groups = fetch_groups(&mut ldap, cfg, &entry).await;
        let ext = build_identity(cfg, &entry, groups);
        let _ = ldap.unbind().await;
        Ok(ext)
    }
}

/// Person per Subject neu suchen (Abgleich): objectGUID als escapte Bytes, sonst Attribut-Gleichheit,
/// sonst Basis-Suche auf die DN (Fallback-Subject).
pub async fn find_by_subject(ldap: &mut Ldap, cfg: &Cfg, subject: &str) -> Result<Option<Entry>, String> {
    let attrs = cfg.wanted_attrs();
    let subj = subject.trim();
    let attr = cfg.attr_subject.trim();
    let looks_dn = attr.is_empty() && subj.contains('=') && subj.contains(',');
    if attr.eq_ignore_ascii_case("objectGUID") {
        if let Some(bytes) = guid_bytes(subj) {
            let filter = format!("(objectGUID={})", guid_filter_value(&bytes));
            let (entries, _) = search(ldap, cfg, &cfg.base_dn, Scope::Subtree, &filter, &attrs, 2).await?;
            return Ok(entries.into_iter().next());
        }
        // kein GUID-Text → DN-Fallback unten
    } else if !attr.is_empty() && !looks_dn {
        let filter = format!("({}={})", attr, ldap_escape(subj));
        let (entries, _) = search(ldap, cfg, &cfg.base_dn, Scope::Subtree, &filter, &attrs, 2).await?;
        return Ok(entries.into_iter().next());
    }
    // Basis-Suche auf die DN
    if looks_dn {
        let (entries, _) = search(ldap, cfg, subj, Scope::Base, "(objectClass=*)", &attrs, 2).await?;
        return Ok(entries.into_iter().next());
    }
    if !attr.is_empty() {
        let filter = format!("({}={})", attr, ldap_escape(subj));
        let (entries, _) = search(ldap, cfg, &cfg.base_dn, Scope::Subtree, &filter, &attrs, 2).await?;
        return Ok(entries.into_iter().next());
    }
    Ok(None)
}

/// Verbindungstest: Service-Bind + Probe-Suche (Größenlimit 3).
pub async fn test_connection(cfg: &Cfg, service_pw: &str) -> Result<String, String> {
    if cfg.bind_dn.trim().is_empty() {
        return Err("Kein Bind-Benutzer (bind_dn) gesetzt – Verbindungstest nicht möglich".into());
    }
    let mut ldap = connect(cfg).await?;
    if let Err(e) = bind(&mut ldap, cfg, cfg.bind_dn.trim(), service_pw).await {
        let _ = ldap.unbind().await;
        return Err(format!("Bind fehlgeschlagen: {e}"));
    }
    let filter = cfg.user_filter.replace("{u}", "*");
    let attrs = cfg.wanted_attrs();
    let res = search(&mut ldap, cfg, &cfg.base_dn, Scope::Subtree, &filter, &attrs, 3).await;
    let _ = ldap.unbind().await;
    let (entries, _rc) = res.map_err(|e| format!("Probe-Suche fehlgeschlagen: {e}"))?;
    let n = entries.len();
    let example = entries.first().map(|e| short(&e.dn)).filter(|s| !s.is_empty()).unwrap_or_else(|| "kein Eintrag".into());
    let count = if n >= 3 { "3 von ≥3".to_string() } else { format!("{n} gefunden") };
    Ok(format!("Verbunden ({}) · Bind ok · Beispiel: {example} ({count})", if cfg.is_tls() { "LDAPS" } else { "LDAP" }))
}

#[cfg(test)]
mod tests {
    use super::super::entry::{first_rdn_value, guid_bytes, guid_filter_value, guid_text};

    #[test]
    fn guid_roundtrip_and_known() {
        // AD-Beispiel: Bytes aus GUID-Text {23232323-...} little-endian
        let b = guid_bytes("23232323-2323-2323-2323-232323232323").expect("bytes");
        assert_eq!(b.len(), 16);
        assert_eq!(guid_text(&b).as_deref(), Some("23232323-2323-2323-2323-232323232323"));
        // erste 4 Bytes little-endian: 0x23232323 → Bytefolge 23 23 23 23 (symmetrisch); mit Unterscheidung:
        let b2 = guid_bytes("01234567-89ab-cdef-0123-456789abcdef").expect("bytes");
        assert_eq!(&b2[0..4], &[0x67, 0x45, 0x23, 0x01]);
        assert_eq!(&b2[4..6], &[0xab, 0x89]);
        assert_eq!(guid_text(&b2).as_deref(), Some("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(guid_bytes("keine-guid").is_none());
        assert!(guid_text(&[1, 2, 3]).is_none());
        assert_eq!(guid_filter_value(&[0x0a, 0xff]), "\\0a\\ff");
    }

    #[test]
    fn rdn_values() {
        assert_eq!(first_rdn_value("CN=LLM Users,OU=Gruppen,DC=firma,DC=local"), "LLM Users");
        assert_eq!(first_rdn_value("cn=Domain Users,dc=x"), "Domain Users");
        assert_eq!(first_rdn_value("CN=Mit\\,Komma,DC=x"), "Mit,Komma");
        assert_eq!(first_rdn_value("DC=x"), "x");
        assert_eq!(first_rdn_value(""), "");
    }
}
