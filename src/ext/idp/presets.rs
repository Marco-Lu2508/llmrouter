//! Vorlagen für Identitätsanbieter: sinnvolle Standardwerte je Produkt. Nur Startwerte – alles bleibt im Admin
//! einstellbar. Schlüssel siehe `oidc::parse_form` bzw. `ldap::parse_form`.
use serde_json::{Map, Value, json};

/// (kind, preset, Anzeige, Hinweis)
pub const LIST: &[(&str, &str, &str, &str)] = &[
    ("oidc", "authentik", "Authentik", "Issuer: https://authentik.example.org/application/o/<app-slug>/ – Gruppen kommen als Namen im Claim „groups“ (Scope „profile“)."),
    ("oidc", "entra", "Microsoft Entra ID", "Issuer: https://login.microsoftonline.com/<Tenant-ID>/v2.0 (nie „common“). Gruppen als Objekt-IDs im Claim „groups“ (App-Manifest: groupMembershipClaims = SecurityGroup). Für hybrid synchronisierte Nutzer zusätzlich „DN über Graph laden“ aktivieren (OU aus onPremisesDistinguishedName)."),
    ("oidc", "keycloak", "Keycloak", "Issuer: https://keycloak.example.org/realms/<realm> – Gruppen per Mapper „Group Membership“ in den Claim „groups“."),
    ("oidc", "google", "Google Workspace", "Issuer: https://accounts.google.com – liefert keine Gruppen; Zugang über erlaubte Domains steuern."),
    ("oidc", "okta", "Okta", "Issuer: https://<org>.okta.com/oauth2/default – Gruppen per Claim „groups“ (Filter im Autorisierungsserver)."),
    ("oidc", "generic", "OpenID Connect (allgemein)", "Jeder Anbieter mit Discovery unter <Issuer>/.well-known/openid-configuration."),
    ("ldap", "ad", "Active Directory", "ldaps://dc.example.local:636 – Anmeldung mit sAMAccountName oder UPN, verschachtelte Gruppen werden aufgelöst."),
    ("ldap", "openldap", "OpenLDAP / 389 DS", "ldaps://ldap.example.org:636 – Anmeldung mit uid oder mail, Gruppen über memberOf-Overlay."),
    ("ldap", "authentik", "Authentik LDAP-Outpost", "ldaps://authentik-ldap.example.org:636 – Base-DN dc=ldap,dc=goauthentik,dc=io, Bind-Nutzer aus dem Outpost."),
    ("ldap", "generic", "LDAP (allgemein)", "Beliebiger LDAPv3-Server."),
];

pub fn exists(kind: &str, preset: &str) -> bool {
    LIST.iter().any(|(k, p, _, _)| *k == kind && *p == preset)
}

/// Standard-Konfiguration einer Vorlage (unbekannt → `generic`).
pub fn defaults(kind: &str, preset: &str) -> Map<String, Value> {
    let v = match (kind, preset) {
        ("oidc", "entra") => json!({
            "issuer": "", "client_id": "", "scopes": "openid email profile",
            "subject_claim": "oid", "email_claim": "email", "email_fallback_claim": "preferred_username",
            "name_claim": "name", "groups_claim": "groups", "dept_claim": "department", "graph_overage": true,
            "dn_claim": "", "graph_dn": false, "dept_from_ou": false, "ou_root": ""
        }),
        ("oidc", "google") => json!({
            "issuer": "https://accounts.google.com", "client_id": "", "scopes": "openid email profile",
            "subject_claim": "sub", "email_claim": "email", "name_claim": "name", "groups_claim": "", "dept_claim": ""
        }),
        ("oidc", _) => json!({
            "issuer": "", "client_id": "", "scopes": "openid email profile",
            "subject_claim": "sub", "email_claim": "email", "name_claim": "name", "groups_claim": "groups",
            "dept_claim": "department", "dn_claim": "", "graph_dn": false, "dept_from_ou": false, "ou_root": ""
        }),
        ("ldap", "ad") => json!({
            "url": "ldaps://dc.example.local:636", "starttls": false, "tls_insecure": false, "tls_ca_pem": "",
            "bind_dn": "CN=svc-llm,OU=Service,DC=example,DC=local", "base_dn": "DC=example,DC=local",
            "user_filter": "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={u})(userPrincipalName={u})(mail={u})))",
            "group_base_dn": "", "nested_groups": true, "group_name": "cn",
            "attr_subject": "objectGUID", "attr_email": "mail", "attr_email_fallback": "userPrincipalName",
            "attr_name": "displayName", "attr_dept": "department", "attr_groups": "memberOf",
            "dept_from_ou": false, "ou_root": "",
            "ad_disabled_check": true, "timeout_s": 10, "sync_minutes": 60
        }),
        ("ldap", "authentik") => json!({
            "url": "ldaps://authentik-ldap.example.org:636", "starttls": false, "tls_insecure": false, "tls_ca_pem": "",
            "bind_dn": "cn=ldapservice,ou=users,dc=ldap,dc=goauthentik,dc=io", "base_dn": "dc=ldap,dc=goauthentik,dc=io",
            "user_filter": "(&(objectClass=user)(|(cn={u})(mail={u})))",
            "group_base_dn": "", "nested_groups": false, "group_name": "cn",
            "attr_subject": "uid", "attr_email": "mail", "attr_email_fallback": "",
            "attr_name": "displayName", "attr_dept": "", "attr_groups": "memberOf",
            "ad_disabled_check": false, "timeout_s": 10, "sync_minutes": 60
        }),
        ("ldap", _) => json!({
            "url": "ldaps://ldap.example.org:636", "starttls": false, "tls_insecure": false, "tls_ca_pem": "",
            "bind_dn": "cn=readonly,dc=example,dc=org", "base_dn": "dc=example,dc=org",
            "user_filter": "(&(objectClass=inetOrgPerson)(|(uid={u})(mail={u})))",
            "group_base_dn": "", "nested_groups": false, "group_name": "cn",
            "attr_subject": "entryUUID", "attr_email": "mail", "attr_email_fallback": "",
            "attr_name": "cn", "attr_dept": "departmentNumber", "attr_groups": "memberOf",
            "ad_disabled_check": false, "timeout_s": 10, "sync_minutes": 60
        }),
        _ => json!({}),
    };
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// Für Templates: [{kind, preset, label, hint}].
pub fn as_json() -> Value {
    Value::Array(LIST.iter().map(|(k, p, l, h)| json!({"kind": k, "preset": p, "label": l, "hint": h})).collect())
}
