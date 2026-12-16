//! SCIM-Users: Liste (Filter/Paging), Anlegen, Lesen, Ersetzen (PUT), Teilaktualisierung (PATCH),
//! Löschen (Deprovisioning). Anlage/Sperren ausschließlich über `ext::org::provision` (Purpose::Sync);
//! die SCIM-ID ist die lokale Nutzer-ID, wenn eine SCIM-Identität dieses IdP existiert (sonst 404).
use serde_json::{Map, Value, json};

use super::filter::Cond;
use super::state::UserState;
use super::{ScimErr, ScimResult, excluded, get_ci, groups_of_user, iso, tenant_base};
use crate::db::{self, Row, RowExt};
use crate::ext::idp::Idp;
use crate::ext::org::ExtIdentity;
use crate::ext::org::provision as prov;
use crate::ui::ReqInfo;

const JOIN_COLS: &str = "ui.idp_id idp_id, ui.subject subject, ui.user_id user_id, ui.email email, ui.name name, \
    ui.groups groups, ui.attrs attrs, ui.created_at created_at, ui.last_login_at last_login_at, ui.last_sync_at last_sync_at, \
    u.id uid, u.email u_email, u.name u_name, u.active u_active, u.created_at u_created \
    FROM user_identities ui JOIN users u ON u.id=ui.user_id";

/// Geladener SCIM-Nutzer: Nutzerzeile + Identitätszeile + SCIM-Zustand aus `attrs`.
pub struct Loaded {
    pub user: Row,
    pub identity: Row,
    pub subject: String,
    pub state: UserState,
}

fn loaded_from(jr: &Row) -> Loaded {
    let mut identity = Row::new();
    for k in ["idp_id", "subject", "user_id", "email", "name", "groups", "attrs", "created_at", "last_login_at", "last_sync_at"] {
        if let Some(v) = jr.get(k) {
            identity.insert(k.into(), v.clone());
        }
    }
    let mut user = Row::new();
    user.insert("id".into(), jr.get("uid").cloned().unwrap_or(Value::Null));
    user.insert("email".into(), jr.get("u_email").cloned().unwrap_or(Value::Null));
    user.insert("name".into(), jr.get("u_name").cloned().unwrap_or(Value::Null));
    user.insert("active".into(), jr.get("u_active").cloned().unwrap_or(Value::Null));
    user.insert("created_at".into(), jr.get("u_created").cloned().unwrap_or(Value::Null));
    let attrs: Value = serde_json::from_str(identity.str("attrs")).unwrap_or(Value::Null);
    let state = UserState::from_attrs(
        &attrs,
        Some(user.str("email")),
        Some(if identity.str("name").is_empty() { user.str("name") } else { identity.str("name") }),
        user.bool("active"),
    );
    let subject = identity.str("subject").to_string();
    Loaded { user, identity, subject, state }
}

pub(super) fn load_by_uid(idp: &Idp, uid_raw: &str) -> Option<Loaded> {
    let uid: i64 = uid_raw.trim().parse().ok()?;
    let jr = db::q1(
        &format!("SELECT {JOIN_COLS} WHERE ui.idp_id=? AND ui.user_id=? AND ui.subject LIKE 'scim:%' ORDER BY ui.subject LIMIT 1"),
        &[&idp.id, &uid],
    )?;
    Some(loaded_from(&jr))
}

pub(super) fn load_by_subject(idp: &Idp, subject: &str) -> Option<Loaded> {
    let jr = db::q1(
        &format!("SELECT {JOIN_COLS} WHERE ui.idp_id=? AND ui.subject=? LIMIT 1"),
        &[&idp.id, &subject],
    )?;
    Some(loaded_from(&jr))
}

pub(super) fn all_users(idp: &Idp) -> Vec<Loaded> {
    db::q(
        &format!("SELECT {JOIN_COLS} WHERE ui.idp_id=? AND ui.subject LIKE 'scim:%' ORDER BY ui.user_id"),
        &[&idp.id],
    )
    .iter()
    .map(loaded_from)
    .collect()
}

/// SCIM-Identität mit diesem userName bei diesem IdP (anderes Subject) – für Duplikat-Prüfung.
pub(super) fn username_subject(idp_id: i64, username: &str) -> Option<String> {
    if username.trim().is_empty() {
        return None;
    }
    for r in db::q("SELECT subject, attrs FROM user_identities WHERE idp_id=? AND subject LIKE 'scim:%'", &[&idp_id]) {
        let attrs: Value = serde_json::from_str(r.str("attrs")).unwrap_or(Value::Null);
        let un = attrs.as_object().and_then(|o| get_ci(o, "userName")).and_then(Value::as_str).unwrap_or("");
        if un.eq_ignore_ascii_case(username.trim()) {
            return Some(r.str("subject").to_string());
        }
    }
    None
}

fn clean_name(n: Option<&str>) -> Option<String> {
    let s: String = n?.chars().filter(|c| !c.is_control() && *c != '<' && *c != '>').collect::<String>().trim().chars().take(80).collect();
    (!s.is_empty()).then_some(s)
}

/// Identitäts-Zeile direkt nachpflegen (nur SCIM-Spiegelung: attrs/E-Mail/Name/Gruppen – kein Nutzer-Write).
/// Nötig, wenn `provision` wegen `disabled` mit Fehler abbricht, die Darstellung aber aktuell bleiben muss.
fn persist_identity(idp: &Idp, ext: &ExtIdentity) {
    let groups = Value::from(ext.groups.clone()).to_string();
    let attrs = Value::Object(ext.attrs.clone()).to_string();
    let name = clean_name(ext.name.as_deref());
    db::ex(
        "UPDATE user_identities SET email=?, name=?, groups=?, attrs=?, last_sync_at=? WHERE idp_id=? AND subject=?",
        &[&ext.email, &name, &groups, &attrs, &db::now(), &idp.id, &ext.subject],
    );
}

/// `provision`-Fehlertext → SCIM-Fehler (Konflikt = 409/uniqueness; der Rest 400/invalidValue).
fn map_provision_err(msg: String) -> ScimErr {
    if msg.contains("gibt es schon") || msg.contains("schon ein") || msg.contains("schon mit einem anderen") {
        ScimErr::uniqueness("Ein Account mit dieser E-Mail oder Kennung existiert schon")
    } else if msg.contains("keine gültige E-Mail") || msg.contains("keine eindeutige") {
        ScimErr::invalid_value("E-Mail oder Nutzerkennung fehlt oder ist ungültig")
    } else if msg.contains("nicht zugelassen") {
        ScimErr::invalid_value("E-Mail-Domain ist für diesen Anbieter nicht zugelassen")
    } else if msg.contains("Kein Zugang") {
        ScimErr::invalid_value("Nutzer ist nicht in einer freigegebenen Gruppe")
    } else if msg.contains("Account gesperrt") {
        ScimErr::new(403, Some("mutability"), "Account ist gesperrt (nicht vom Identitätsanbieter)")
    } else {
        ScimErr::invalid_value(&msg.chars().take(200).collect::<String>())
    }
}

/// Nutzer über `provision` anlegen/aktualisieren – inaktive Neuanlagen werden danach gesperrt
/// (`provision` legt mit `disabled=true` nichts an). Bei vorhandenem Nutzer wird die Darstellung
/// auch im Fehlerfall nachgezogen (Sperren durch `provision` selbst schon erledigt).
pub(super) fn apply_user(idp: &Idp, ext: &ExtIdentity) -> ScimResult<Row> {
    match crate::ext::org::provision(idp, ext, crate::ext::org::Purpose::Sync) {
        Ok(u) => Ok(u),
        Err(msg) => {
            if ext.disabled {
                if let Some(u) = prov::identity_user(idp.id, &ext.subject) {
                    persist_identity(idp, ext);
                    return Ok(u);
                }
                let mut e2 = ext.clone();
                e2.disabled = false;
                match crate::ext::org::provision(idp, &e2, crate::ext::org::Purpose::Sync) {
                    Ok(_) => {
                        prov::deprovision(idp, &ext.subject, "SCIM inaktiv");
                        persist_identity(idp, ext);
                        prov::identity_user(idp.id, &ext.subject).ok_or_else(ScimErr::internal)
                    }
                    Err(m2) => Err(map_provision_err(m2)),
                }
            } else {
                Err(map_provision_err(msg))
            }
        }
    }
}

/// Subject umbenennen (externalId/userName geändert) – nur, wenn es noch frei ist (409 sonst).
pub(super) fn rename_subject(idp: &Idp, old: &str, new: &str, uid: i64) -> ScimResult<()> {
    if old == new {
        return Ok(());
    }
    if let Some(u) = prov::identity_user(idp.id, new)
        && u.i64("id") != uid
    {
        return Err(ScimErr::uniqueness("externalId oder userName ist schon vergeben"));
    }
    db::ex("UPDATE user_identities SET subject=? WHERE idp_id=? AND subject=?", &[&new, &idp.id, &old]);
    Ok(())
}

pub(super) fn subject_taken_by_other(idp: &Idp, subject: &str, uid: i64) -> bool {
    prov::identity_user(idp.id, subject).is_some_and(|u| u.i64("id") != uid)
}

/// User-Ressource als SCIM-JSON (mit `meta` und `groups`).
pub fn user_json(req: &ReqInfo, idp: &Idp, l: &Loaded, exclude_groups: bool) -> Value {
    let base = tenant_base(req, &idp.slug);
    let uid = l.user.i64("id");
    let loc = format!("{base}/Users/{uid}");
    let mut m = Map::new();
    let mut schemas = vec![json!("urn:ietf:params:scim:schemas:core:2.0:User")];
    if l.state.department.is_some() {
        schemas.push(json!("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"));
    }
    m.insert("schemas".into(), Value::Array(schemas));
    m.insert("id".into(), json!(uid.to_string()));
    if let Some(x) = &l.state.external_id {
        m.insert("externalId".into(), json!(x));
    }
    m.insert("userName".into(), json!(l.state.user_name));
    if let Some(d) = &l.state.display_name {
        m.insert("displayName".into(), json!(d));
    }
    let mut name = Map::new();
    if let Some(f) = &l.state.formatted_name {
        name.insert("formatted".into(), json!(f));
    }
    if let Some(g) = &l.state.given_name {
        name.insert("givenName".into(), json!(g));
    }
    if let Some(f) = &l.state.family_name {
        name.insert("familyName".into(), json!(f));
    }
    if !name.is_empty() {
        m.insert("name".into(), Value::Object(name));
    }
    if !l.state.emails.is_empty() {
        let emails: Vec<Value> = l
            .state
            .emails
            .iter()
            .map(|e| {
                let mut o = Map::new();
                o.insert("value".into(), json!(e.value));
                if let Some(t) = &e.typ {
                    o.insert("type".into(), json!(t));
                }
                if e.primary {
                    o.insert("primary".into(), json!(true));
                }
                Value::Object(o)
            })
            .collect();
        m.insert("emails".into(), Value::Array(emails));
    }
    m.insert("active".into(), json!(l.state.active));
    if let Some(d) = &l.state.department {
        m.insert(
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User".into(),
            json!({"department": d}),
        );
    }
    if !exclude_groups {
        let groups: Vec<Value> = groups_of_user(idp.id, uid)
            .iter()
            .map(|g| {
                let gid = g.i64("id");
                json!({"value": gid.to_string(), "display": g.str("display_name"), "$ref": format!("{base}/Groups/{gid}")})
            })
            .collect();
        m.insert("groups".into(), Value::Array(groups));
    }
    let created = l.user.f64("created_at");
    let modified = [l.identity.f64("last_sync_at"), l.identity.f64("last_login_at"), created].into_iter().fold(0.0f64, f64::max);
    m.insert(
        "meta".into(),
        json!({"resourceType": "User", "location": loc, "created": iso(created), "lastModified": iso(modified)}),
    );
    Value::Object(m)
}

pub(super) fn exclude_groups(req: &ReqInfo) -> bool {
    excluded(req).iter().any(|e| e == "groups" || e == "members")
}

/// Filter-Bedingung auf einen geladenen Nutzer anwenden (nur `eq`; unbekannt → invalidFilter).
pub(super) fn user_matches(l: &Loaded, c: &Cond) -> ScimResult<bool> {
    if c.op != "eq" {
        return Err(ScimErr::invalid_filter());
    }
    let eq_ci = |a: Option<&str>| a.is_some_and(|x| x.eq_ignore_ascii_case(c.value.trim()));
    match (c.attr.as_str(), &c.sub, c.leaf.as_deref()) {
        ("username", None, None) => Ok(l.state.user_name.eq_ignore_ascii_case(c.value.trim())),
        ("externalid", None, None) => Ok(eq_ci(l.state.external_id.as_deref())),
        ("displayname", None, None) => Ok(eq_ci(l.state.display().as_deref())),
        ("department", None, None) => Ok(eq_ci(l.state.department.as_deref())),
        ("id", None, None) => {
            let uid = l.user.i64("id").to_string();
            Ok(uid == c.value.trim()
                || (uid.parse::<i64>().ok().is_some()
                    && c.value.trim().parse::<i64>().ok().is_some_and(|v| v == l.user.i64("id"))))
        }
        ("active", None, None) => {
            let v = match c.value.trim().to_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            };
            v.map(|b| b == l.state.active).ok_or_else(ScimErr::invalid_filter)
        }
        ("emails", None, Some("value")) => Ok(l.state.emails.iter().any(|e| e.value.eq_ignore_ascii_case(c.value.trim()))),
        ("emails", Some(sub), Some("value")) if sub.attr == "type" && sub.op == "eq" => Ok(l
            .state
            .emails
            .iter()
            .any(|e| e.value.eq_ignore_ascii_case(c.value.trim()) && e.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&sub.value)))),
        ("emails", Some(sub), None) if sub.attr == "value" && sub.op == "eq" => {
            Ok(l.state.emails.iter().any(|e| e.value.eq_ignore_ascii_case(sub.value.trim())))
        }
        _ => Err(ScimErr::invalid_filter()),
    }
}
