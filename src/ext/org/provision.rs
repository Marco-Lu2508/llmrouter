//! Provisioning: externe Identität (OIDC, LDAP, SCIM) → lokaler Account. Einzige Stelle, die Nutzer über einen
//! Identitätsanbieter anlegt, verknüpft, aktualisiert, sperrt oder Gruppen anwendet.
//!
//! Sicherheitsregeln:
//! - Identität = (idp, subject). Die E-Mail verknüpft nur beim ERSTEN Mal und nur, wenn (a) der Account von genau
//!   diesem IdP angelegt wurde (z. B. vorher per SCIM) oder (b) `link_by_email` an ist, die E-Mail bestätigt ist und
//!   der Account kein Admin ist. Sonst muss sich der Nutzer mit Passwort anmelden und selbst verknüpfen (Purpose::Link).
//! - Vom IdP gesperrte Accounts (`deact_src=idp:<id>`) werden bei gültiger Rückkehr wieder aktiv; vom Admin gesperrte
//!   nie automatisch. Der letzte aktive Admin wird nie gesperrt oder herabgestuft.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub use super::groups::{apply_groups, stale_login};
use crate::db::{self, Row, RowExt};
use crate::ext::idp::Idp;
use crate::security;

/// Was ein Identitätsanbieter über einen Nutzer liefert (bereits aus Claims/Attributen gelesen).
/// `Serialize`/`Deserialize`: eine vor 2FA zwischengespeicherte Identität wird als JSON in der Pending-Tabelle
/// gehalten (5 min, einmalig) und nach der Code-Prüfung wieder gelesen – sie muss dunkel überleben.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtIdentity {
    /// stabile Kennung beim IdP (OIDC `sub`/`oid`, LDAP objectGUID/entryUUID/DN, SCIM-ID)
    pub subject: String,
    pub email: Option<String>,
    /// None = Anbieter sagt nichts dazu
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    /// Gruppen wie geliefert (Namen, DNs, Objekt-IDs) – LDAP liefert DN UND CN
    pub groups: Vec<String>,
    /// Abteilungs-Attribut (z. B. AD/Entra `department`)
    pub department: Option<String>,
    /// DN des Nutzerobjekts (LDAP: Entry-DN, OIDC: Claim/Graph) – für OU-Abteilung und OU-Zuordnungen
    pub dn: Option<String>,
    /// vom IdP als gesperrt gemeldet (AD userAccountControl, SCIM active=false)
    pub disabled: bool,
    /// kam über SAML: der Account steht über die signierte NameID schon fest
    #[serde(default)]
    pub via_saml: bool,
    /// weitere Angaben zum Speichern (UPN, Titel …), nur Anzeige
    pub attrs: Map<String, Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// interaktive Anmeldung (setzt Login-Zeitstempel)
    Login,
    /// eingeloggter Nutzer verknüpft seinen Account (uid)
    Link(i64),
    /// Abgleich ohne Session (SCIM, LDAP-Sync): darf anlegen/sperren, setzt keinen Login-Zeitstempel
    Sync,
}

const MAX_GROUPS: usize = 500;

/// Gruppen-Muster passt? Groß/Klein egal, `*` am Ende = Präfix.
/// DNs (enthalten `=`) werden zusätzlich normalisiert verglichen (Leerzeichen um `=`/`,` egal).
pub fn group_matches(pattern: &str, group: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    let g = group.trim().to_lowercase();
    if p.is_empty() || g.is_empty() {
        return false;
    }
    match p.strip_suffix('*') {
        Some(prefix) => !prefix.is_empty() && (g.starts_with(prefix) || dn_prefix_match(pattern, group)),
        None => p == g || (pattern.contains('=') && group.contains('=') && super::ou::normalize_dn(pattern) == super::ou::normalize_dn(group)),
    }
}

fn dn_prefix_match(pattern: &str, group: &str) -> bool {
    if !pattern.contains('=') || !group.contains('=') {
        return false;
    }
    let p = pattern.trim().trim_end_matches('*').trim_end();
    let pn = super::ou::normalize_dn(p);
    let gn = super::ou::normalize_dn(group);
    gn.starts_with(&pn)
}

fn clean_name(n: Option<&str>) -> Option<String> {
    let s: String = n?.chars().filter(|c| !c.is_control() && *c != '<' && *c != '>').collect::<String>().trim().chars().take(80).collect();
    (!s.is_empty()).then_some(s)
}

fn norm_email(e: Option<&str>) -> Option<String> {
    let e = e?.trim().to_lowercase();
    crate::ui::email_ok(&e).then_some(e)
}

/// E-Mail vertrauenswürdig? Verzeichnisse (LDAP) gelten als maßgeblich; sonst `email_verified` bzw. die IdP-Einstellung.
pub fn email_trusted(idp: &Idp, ext: &ExtIdentity) -> bool {
    idp.kind == "ldap" || ext.email_verified == Some(true) || (ext.email_verified.is_none() && idp.trust_unverified)
}

fn user_by_id(uid: i64) -> Option<Row> {
    db::q1("SELECT * FROM users WHERE id=?", &[&uid])
}

/// Nutzer zu (idp, subject).
pub fn identity_user(idp_id: i64, subject: &str) -> Option<Row> {
    let r = db::q1("SELECT user_id FROM user_identities WHERE idp_id=? AND subject=?", &[&idp_id, &subject])?;
    user_by_id(r.i64("user_id"))
}

/// Subject, mit dem ein Nutzer bei diesem IdP verknüpft ist. SCIM-Datensätze (`scim:…`, Provisioning) und
/// Anmelde-Identitäten (OIDC/LDAP) zählen getrennt: ein IdP darf einen Nutzer provisionieren UND anmelden.
pub fn identity_of(idp_id: i64, uid: i64) -> Option<String> {
    identity_of_kind(idp_id, uid, false)
}

pub fn identity_of_kind(idp_id: i64, uid: i64, scim: bool) -> Option<String> {
    let cond = if scim { "subject LIKE 'scim:%'" } else { "subject NOT LIKE 'scim:%'" };
    db::q1(&format!("SELECT subject FROM user_identities WHERE idp_id=? AND user_id=? AND {cond} LIMIT 1"), &[&idp_id, &uid])
        .map(|r| r.str("subject").to_string())
}

/// Darf eine E-Mail ein BESTEHENDES Konto übernehmen (link_by_email)? Strenger als `email_trusted`:
/// nur ausdrücklich bestätigt (`email_verified=true`), aus einem Verzeichnis (LDAP) oder per SCIM (Admin-Token).
/// `trust_unverified` reicht hier NIE – er gilt nur fürs Anlegen neuer Konten.
pub fn email_proves_owner(idp: &Idp, ext: &ExtIdentity) -> bool {
    idp.kind == "ldap" || ext.subject.starts_with("scim:") || ext.email_verified == Some(true)
}

fn other_active_admins(uid: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1 AND id!=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0)
}

fn link(idp: &Idp, subject: &str, uid: i64, ext: &ExtIdentity) -> Result<(), String> {
    let now = db::now();
    let n = db::ex_count(
        "INSERT OR IGNORE INTO user_identities(idp_id, subject, user_id, email, name, created_at) VALUES(?,?,?,?,?,?)",
        &[&idp.id, &subject, &uid, &ext.email, &clean_name(ext.name.as_deref()), &now],
    );
    if n == 0 && identity_user(idp.id, subject).is_none_or(|u| u.i64("id") != uid) {
        return Err("Diese Anmeldung ist schon mit einem anderen Account verknüpft".into());
    }
    db::audit("idp_link", json!({"idp": idp.id, "subject": short(subject)}), Some(uid));
    Ok(())
}

fn short(s: &str) -> String {
    s.chars().take(80).collect()
}

/// Neuen Account anlegen (Rolle user, kein nutzbares Passwort, `auth_source=idp:<id>`).
fn create_user(idp: &Idp, email: &str, ext: &ExtIdentity) -> Result<Row, String> {
    let name = clean_name(ext.name.as_deref()).unwrap_or_else(|| email.split('@').next().unwrap_or("").to_string());
    let now = db::now();
    // „sso$…“ ist kein gültiger scrypt-Hash → Passwort-Login unmöglich, bis der Nutzer eins setzt
    let pw_hash = format!("sso${}", security::token_hex(24));
    let src = idp.source();
    let uid = match db::tx(|c| {
        db::ex_on(
            c,
            "INSERT INTO users(id, email, pw_hash, name, role, created_at, auth_source, role_src) VALUES(?,?,?,?,'user',?,?,?)",
            &[&db::ids::next(c, db::ids::Kind::User)?, &email, &pw_hash, &name, &now, &src, &src],
        )
    }) {
        Ok(id) => id,
        Err(_) => return Err(format!("Für {email} gibt es schon einen Account")),
    };
    db::audit("signup", json!({"email": email, "role": "user", "via": src}), Some(uid));
    user_by_id(uid).ok_or_else(|| "Account konnte nicht angelegt werden".to_string())
}

/// Externe Identität → Account (anlegen/verknüpfen/aktualisieren) + Gruppen anwenden. → frische users-Zeile.
/// Interne Aufteilung: `resolve_login` entscheidet nur lesend (welcher Nutzer, darf er sich anmelden),
/// `apply_login` schreibt danach (Profil, Identitäts-Spiegel, Gruppen, Login-Zeitstempel). Vor einer 2FA-
/// Challenge darf NICHTS am bestehenden Account geändert werden (H1) – Aufrufer mit 2FA rufen erst
/// `resolve_login`, merken sich die Identität serverseitig und erst nach bestandener TOTP-Prüfung `apply_login`.
pub fn provision(idp: &Idp, ext: &ExtIdentity, purpose: Purpose) -> Result<Row, String> {
    match resolve_login(idp, ext, purpose) {
        Ok(resolved) => apply_login(idp, ext, &resolved),
        Err(msg) => {
            // Sync-Pfad (SCIM/LDAP-Abgleich, KEINE interaktive Anmeldung): Die Sperr-Seitenwirkung bleibt wie
            // bisher – ein deaktivierter/ausgeschlossener Nutzer wird hier gesperrt, nicht erst beim Login.
            // Interaktive Logins (Login/Link) sperren dagegen erst in `apply_login` nach bestandener 2FA.
            if purpose == Purpose::Sync && (ext.disabled || !(idp.required_groups.is_empty() || ext.groups.iter().any(|g| idp.required_groups.iter().any(|p| group_matches(p, g))))) {
                let why = if ext.disabled { "beim Identitätsanbieter gesperrt" } else { "in keiner freigegebenen Gruppe" };
                if let Some(u) = identity_user(idp.id, ext.subject.trim()) {
                    deactivate(&u, idp, why);
                }
            }
            Err(msg)
        }
    }
}

/// Ergebnis von `resolve_login`: welcher Nutzer, und ob ein neuer Account angelegt/verknüpft werden darf.
/// `pending_link` trägt die Daten fürs spätere `apply_login` (neue Identität verknüpfen), ohne schon geschrieben zu haben.
pub struct ResolvedLogin {
    pub uid: i64,
    pub is_new: bool,
    pub pending_link: Option<(String, i64)>,
    pub purpose: Purpose,
}

/// Nur lesend entscheiden: welcher Account gehört zu dieser externen Identität, darf er sich anmelden?
/// Schreibt NICHTS (kein Anlegen, Verknüpfen, Sperren, Aktivieren, Gruppen, Zeitstempel) – aber die
/// Sperr-Entscheidung des IdP (Gruppe/disabled) wird hier bereits getroffen und ablehnt, damit sie auch
/// vor einer 2FA-Challenge wirkt. `Purpose::Link` verlangt zusätzlich, dass der Aufrufer schon angemeldet ist.
pub fn resolve_login(idp: &Idp, ext: &ExtIdentity, purpose: Purpose) -> Result<ResolvedLogin, String> {
    let subject = ext.subject.trim();
    if subject.is_empty() || subject.len() > 512 {
        return Err(format!("{}: keine eindeutige Nutzerkennung erhalten", idp.label));
    }
    let email = norm_email(ext.email.as_deref());
    let allowed = idp.required_groups.is_empty() || ext.groups.iter().any(|g| idp.required_groups.iter().any(|p| group_matches(p, g)));
    let existing = identity_user(idp.id, subject);
    if ext.disabled || !allowed {
        let why = if ext.disabled { "beim Identitätsanbieter gesperrt" } else { "in keiner freigegebenen Gruppe" };
        // Kein Schreiben hier: Sperren/Abbrechen entscheidet `apply_login` bzw. der Aufrufer nach der Challenge.
        // Die Ablehnung selbst muss aber sofort gelten, sonst wäre ein Gruppe-Entzug erst nach bestandener 2FA wirksam.
        let _ = &existing;
        return Err(format!("Kein Zugang – Account {why}"));
    }
    match (existing, purpose) {
        (Some(u), Purpose::Link(uid)) if u.i64("id") != uid => {
            Err("Diese Anmeldung ist schon mit einem anderen Account verknüpft".into())
        }
        (Some(u), _) => {
            let uid = u.i64("id");
            if !u.bool("active") && u.str("deact_src") != idp.source() {
                return Err("Account gesperrt – melde dich beim Admin".into());
            }
            Ok(ResolvedLogin { uid, is_new: false, pending_link: None, purpose })
        }
        (None, Purpose::Link(uid)) => {
            let u = user_by_id(uid).ok_or("Account nicht gefunden")?;
            if identity_of_kind(idp.id, uid, subject.starts_with("scim:")).is_some() {
                return Err(format!("Dein Account ist schon mit einem anderen {}-Konto verknüpft", idp.label));
            }
            if !u.bool("active") {
                return Err("Account gesperrt – melde dich beim Admin".into());
            }
            Ok(ResolvedLogin { uid, is_new: false, pending_link: Some((subject.to_string(), uid)), purpose })
        }
        (None, _) => {
            let Some(email) = email.clone() else {
                return Err(format!("{} hat keine gültige E-Mail-Adresse übermittelt", idp.label));
            };
            if !idp.domain_ok(&email) {
                let dom = email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
                return Err(format!("E-Mail-Domain {dom} ist für {} nicht zugelassen", idp.label));
            }
            match db::q1("SELECT * FROM users WHERE email=?", &[&email]) {
                Some(u) => {
                    if identity_of_kind(idp.id, u.i64("id"), subject.starts_with("scim:")).is_some() {
                        return Err(format!("Für {email} ist schon ein anderes {}-Konto verknüpft", idp.label));
                    }
                    let same_idp = u.str("auth_source") == idp.source()
                        && (purpose == Purpose::Sync || (email_proves_owner(idp, ext) && u.str("role") != "admin"));
                    let by_mail = idp.link_by_email && email_proves_owner(idp, ext) && u.str("role") != "admin";
                    if !(same_idp || by_mail) {
                        return Err(format!(
                            "Für {email} gibt es schon einen Account. Melde dich mit deinem Passwort an und verknüpfe {} unter Einstellungen → Account.",
                            idp.label
                        ));
                    }
                    if !u.bool("active") && u.str("deact_src") != idp.source() {
                        return Err("Account gesperrt – melde dich beim Admin".into());
                    }
                    Ok(ResolvedLogin { uid: u.i64("id"), is_new: false, pending_link: Some((subject.to_string(), u.i64("id"))), purpose })
                }
                None => {
                    if !idp.autocreate && purpose != Purpose::Sync {
                        return Err(format!("Kein Account für {email} – frag den Admin"));
                    }
                    // Neue Accounts nur mit bestätigter E-Mail (sonst könnte jemand mit fremder Adresse ein Konto
                    // „reservieren“ und z. B. Team-Einladungen abfangen). SCIM/Sync kommt vom Verzeichnis selbst.
                    if purpose != Purpose::Sync && !email_trusted(idp, ext) {
                        return Err(format!("{} hat die E-Mail-Adresse {email} als nicht bestätigt gemeldet – frag den Admin", idp.label));
                    }
                    // uid = 0 bedeutet „beim Anwenden anlegen" (erster Login, noch kein 2FA möglich).
                    Ok(ResolvedLogin { uid: 0, is_new: true, pending_link: None, purpose })
                }
            }
        }
    }
}

/// Schreibt nach der Entscheidung von `resolve_login`: verknüpfen/anlegen, Profil nachziehen, Gruppen anwenden,
/// Login-Zeitstempel setzen. Erneutes Prüfen der Sperr-Gründe (disabled/Gruppe) schützt vor Änderungen zwischen
/// Resolve und Apply. → frische users-Zeile oder Ablehnung (dann darf keine Session ausgestellt werden).
pub fn apply_login(idp: &Idp, ext: &ExtIdentity, resolved: &ResolvedLogin) -> Result<Row, String> {
    let subject = ext.subject.trim();
    if subject.is_empty() || subject.len() > 512 {
        return Err(format!("{}: keine eindeutige Nutzerkennung erhalten", idp.label));
    }
    let email = norm_email(ext.email.as_deref());
    let purpose = resolved.purpose;
    let allowed = idp.required_groups.is_empty() || ext.groups.iter().any(|g| idp.required_groups.iter().any(|p| group_matches(p, g)));
    let existing = identity_user(idp.id, subject);
    if ext.disabled || !allowed {
        let why = if ext.disabled { "beim Identitätsanbieter gesperrt" } else { "in keiner freigegebenen Gruppe" };
        if let Some(u) = &existing {
            deactivate(u, idp, why);
        }
        return Err(format!("Kein Zugang – Account {why}"));
    }
    // Verknüpfung nachholen (resolve hat nichts geschrieben).
    let mut user = if let Some((subj, uid)) = &resolved.pending_link {
        link(idp, subj, *uid, ext)?;
        user_by_id(*uid).ok_or("Account nicht gefunden")?
    } else if resolved.is_new {
        let Some(mail) = email.clone() else {
            return Err(format!("{} hat keine gültige E-Mail-Adresse übermittelt", idp.label));
        };
        let u = create_user(idp, &mail, ext)?;
        link(idp, subject, u.i64("id"), ext)?;
        u
    } else {
        user_by_id(resolved.uid).ok_or("Account nicht gefunden")?
    };
    let uid = user.i64("id");
    if !user.bool("active") {
        if user.str("deact_src") == idp.source() {
            db::ex("UPDATE users SET active=1, deact_src=NULL WHERE id=?", &[&uid]);
            db::audit("idp_reactivate", json!({"idp": idp.id}), Some(uid));
            user = user_by_id(uid).ok_or("Account nicht gefunden")?;
        } else {
            return Err("Account gesperrt – melde dich beim Admin".into());
        }
    }
    update_profile(idp, &user, ext, email.as_deref(), purpose);
    let mut groups: Vec<String> = ext.groups.iter().take(MAX_GROUPS).cloned().collect();
    // OU-Vorfahren ergänzen (normalisiert, blattnah zuerst) – für OU-Zuordnungen und die
    // Liste „zuletzt gelieferte Gruppen“; die OU-Automatik liest die Kette aus dem DN.
    let ou_dns: Vec<String> = ext.dn.as_deref().map(super::ou::ancestor_dns).unwrap_or_default();
    for d in &ou_dns {
        if !groups.iter().any(|g| g == d) {
            groups.push(d.clone());
        }
    }
    if groups.len() > MAX_GROUPS {
        groups.truncate(MAX_GROUPS);
    }
    let now = db::now();
    let ts_col = if purpose == Purpose::Sync { "last_sync_at" } else { "last_login_at" };
    db::ex(
        &format!("UPDATE user_identities SET email=?, name=?, groups=?, attrs=?, {ts_col}=? WHERE idp_id=? AND subject=?"),
        &[&email, &clean_name(ext.name.as_deref()), &Value::from(groups.clone()).to_string(), &Value::Object(ext.attrs.clone()).to_string(), &now, &idp.id, &subject],
    );
    if idp.sync_groups {
        apply_groups(uid, idp, &groups, ext.department.as_deref(), ext.dn.as_deref());
    }
    if purpose != Purpose::Sync {
        db::audit("sso_login", json!({"idp": idp.id, "email": email, "subject": short(subject)}), Some(uid));
    }
    user_by_id(uid).ok_or_else(|| "Account nicht gefunden".to_string())
}

/// Sperren durch den IdP (nie den letzten aktiven Admin). → true, wenn gesperrt wurde.
fn deactivate(u: &Row, idp: &Idp, why: &str) -> bool {
    if !u.bool("active") {
        return false;
    }
    let uid = u.i64("id");
    if u.str("role") == "admin" && other_active_admins(uid) == 0 {
        db::audit("idp_keep_last_admin", json!({"idp": idp.id, "why": why}), Some(uid));
        return false;
    }
    db::ex("UPDATE users SET active=0, deact_src=? WHERE id=? AND active=1", &[&idp.source(), &uid]);
    db::audit("idp_deactivate", json!({"idp": idp.id, "why": why}), Some(uid));
    true
}

/// Account zu einer Identität sperren (SCIM DELETE / active=false, LDAP-Sync: nicht mehr gefunden). → gesperrt?
pub fn deprovision(idp: &Idp, subject: &str, why: &str) -> bool {
    match identity_user(idp.id, subject) {
        Some(u) => deactivate(&u, idp, why),
        None => false,
    }
}

/// Externe Identität → Account (anlegen/verknüpfen/aktualisieren) + Gruppen anwenden. → frische users-Zeile.
/// Name/E-Mail nachziehen, Login-Zeitstempel setzen.
fn update_profile(idp: &Idp, user: &Row, ext: &ExtIdentity, email: Option<&str>, purpose: Purpose) {
    let uid = user.i64("id");
    if let Some(n) = clean_name(ext.name.as_deref())
        && user.auth_source_is(idp)
        && n != user.str("name")
    {
        db::ex("UPDATE users SET name=? WHERE id=?", &[&n, &uid]);
    }
    // E-Mail nur bei vom IdP angelegten Accounts, nur bestätigt und nur ohne Kollision
    if let Some(e) = email
        && user.auth_source_is(idp)
        && e != user.str("email")
        && email_trusted(idp, ext)
        && db::q1("SELECT 1 x FROM users WHERE email=? AND id!=?", &[&e, &uid]).is_none()
    {
        db::ex("UPDATE users SET email=? WHERE id=?", &[&e, &uid]);
        db::audit("idp_email", json!({"idp": idp.id, "from": user.str("email"), "to": e}), Some(uid));
    }
    if purpose != Purpose::Sync {
        let now = db::now();
        db::ex("UPDATE users SET last_login_at=?, sso_login_at=? WHERE id=?", &[&now, &now, &uid]);
    }
}

trait AuthSource {
    fn auth_source_is(&self, idp: &Idp) -> bool;
}

impl AuthSource for Row {
    fn auth_source_is(&self, idp: &Idp) -> bool {
        self.str("auth_source") == idp.source()
    }
}
