//! SCIM-User-Darstellung: Felder aus Anfrage-Bodies (POST/PUT/PATCH), Spiegelung in
//! `user_identities.attrs` und PATCH-Operationen (add/replace/remove, mit/ohne `path`).
//! Gruppen-Mitgliedschaft pflegen die Gruppen-Endpunkte; PATCH-`groups` wird hier nur als
//! Aktion an den Aufrufer zurückgegeben.
use serde_json::{Map, Value, json};

use super::{ScimErr, ScimResult, get_ci, parse_bool};
use crate::ext::org::ExtIdentity;

#[derive(Clone, Debug, Default)]
pub struct ScimEmail {
    pub value: String,
    pub typ: Option<String>,
    pub primary: bool,
}

/// Vollständiger SCIM-Zustand eines Nutzers (wie er in `attrs` gespeichert ist).
#[derive(Clone, Debug)]
pub struct UserState {
    pub user_name: String,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub formatted_name: Option<String>,
    pub emails: Vec<ScimEmail>,
    pub department: Option<String>,
    pub active: bool,
}

impl Default for UserState {
    fn default() -> UserState {
        UserState {
            user_name: String::new(),
            external_id: None,
            display_name: None,
            given_name: None,
            family_name: None,
            formatted_name: None,
            emails: Vec::new(),
            department: None,
            active: true,
        }
    }
}

/// Mitgliedschafts-Änderung aus einer User-PATCH-Operation.
#[derive(Clone, Debug)]
pub enum GroupAction {
    Add(Vec<String>),
    Remove(Vec<String>),
    RemoveAll,
}

/// String aus einem SCIM-Wert: trimmen, Steuerzeichen raus, leer → None.
pub(super) fn s_trim(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let s: String = s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(500).collect();
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub(super) fn field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    get_ci(obj, key).and_then(s_trim)
}

/// Abteilung aus einem Body: oberstes `department` oder im Enterprise-Erweiterungs-Objekt.
fn department_of(obj: &Map<String, Value>) -> Option<String> {
    if let Some(d) = field(obj, "department") {
        return Some(d);
    }
    for (k, v) in obj {
        if k.to_lowercase().contains("enterprise")
            && let Value::Object(inner) = v
            && let Some(d) = field(inner, "department")
        {
            return Some(d);
        }
    }
    None
}

pub(super) fn parse_emails(v: &Value) -> ScimResult<Vec<ScimEmail>> {
    let arr = v.as_array().ok_or_else(|| ScimErr::invalid_value("emails muss eine Liste sein"))?;
    let mut out: Vec<ScimEmail> = Vec::new();
    for item in arr {
        match item {
            Value::String(s) => {
                let t = s.trim().to_string();
                if !t.is_empty() {
                    out.push(ScimEmail { value: t, typ: None, primary: false });
                }
            }
            Value::Object(o) => {
                let value = get_ci(o, "value").and_then(s_trim).ok_or_else(|| ScimErr::invalid_value("emails[].value fehlt"))?;
                let typ = field(o, "type");
                let mut primary = get_ci(o, "primary").and_then(parse_bool).unwrap_or(false);
                if primary && out.iter().any(|e| e.primary) {
                    primary = false;
                }
                out.push(ScimEmail { value, typ, primary });
            }
            _ => return Err(ScimErr::invalid_value("emails-Eintrag ungültig")),
        }
    }
    Ok(out)
}

/// Eingehende E-Mails zuordnen: gleicher Typ ersetzt, sonst anhängen; `primary` übernimmt.
pub(super) fn merge_emails(existing: &mut Vec<ScimEmail>, incoming: Vec<ScimEmail>) {
    for inc in incoming {
        if inc.primary {
            for e in existing.iter_mut() {
                e.primary = false;
            }
        }
        let hit = existing.iter_mut().find(|e| {
            (inc.typ.is_some() && e.typ.eq(&inc.typ)) || (inc.typ.is_none() && e.value.eq_ignore_ascii_case(&inc.value))
        });
        match hit {
            Some(e) => {
                e.value = inc.value.clone();
                if inc.typ.is_some() {
                    e.typ = inc.typ.clone();
                }
                if inc.primary {
                    e.primary = true;
                }
            }
            None => existing.push(inc),
        }
    }
}

impl UserState {
    /// Zustand aus gespeicherten `attrs` lesen (mit Rückfall auf Identität/Nutzer).
    pub fn from_attrs(attrs: &Value, def_email: Option<&str>, def_name: Option<&str>, def_active: bool) -> UserState {
        let get = |k: &str| attrs.as_object().and_then(|o| get_ci(o, k));
        let name_obj = get("name").and_then(Value::as_object);
        let nfield = |k: &str| name_obj.and_then(|o| field(o, k));
        let mut emails: Vec<ScimEmail> = get("emails").and_then(|v| parse_emails(v).ok()).unwrap_or_default();
        if emails.is_empty()
            && let Some(e) = def_email.filter(|e| !e.trim().is_empty())
        {
            emails.push(ScimEmail { value: e.trim().to_string(), typ: Some("work".into()), primary: true });
        }
        UserState {
            user_name: get("userName").and_then(s_trim).or_else(|| def_email.map(str::to_string)).unwrap_or_default(),
            external_id: get("externalId").and_then(s_trim),
            display_name: get("displayName").and_then(s_trim).or_else(|| def_name.map(str::to_string)),
            given_name: nfield("givenName"),
            family_name: nfield("familyName"),
            formatted_name: nfield("formatted"),
            emails,
            department: get("department").and_then(s_trim),
            active: get("active").and_then(parse_bool).unwrap_or(def_active),
        }
    }

    /// Als `attrs`-JSON für `user_identities` (unsere Spiegelung der SCIM-Darstellung).
    pub fn to_attrs(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("userName".into(), json!(self.user_name));
        if let Some(x) = &self.external_id {
            m.insert("externalId".into(), json!(x));
        }
        if let Some(d) = &self.display_name {
            m.insert("displayName".into(), json!(d));
        }
        let mut name = Map::new();
        if let Some(f) = &self.formatted_name {
            name.insert("formatted".into(), json!(f));
        }
        if let Some(g) = &self.given_name {
            name.insert("givenName".into(), json!(g));
        }
        if let Some(f) = &self.family_name {
            name.insert("familyName".into(), json!(f));
        }
        if !name.is_empty() {
            m.insert("name".into(), Value::Object(name));
        }
        let emails: Vec<Value> = self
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
        if let Some(d) = &self.department {
            m.insert("department".into(), json!(d));
        }
        m.insert("active".into(), json!(self.active));
        m
    }

    /// Für Provisioning maßgebliche E-Mail: `primary`, sonst Typ `work`, sonst erste, sonst userName mit @.
    pub fn primary_email(&self) -> Option<String> {
        if let Some(e) = self.emails.iter().find(|e| e.primary) {
            return Some(e.value.clone());
        }
        if let Some(e) = self.emails.iter().find(|e| e.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("work"))) {
            return Some(e.value.clone());
        }
        if let Some(e) = self.emails.first() {
            return Some(e.value.clone());
        }
        self.user_name.contains('@').then(|| self.user_name.clone())
    }

    /// Anzeige-Name: displayName → name.formatted → Vor-/Nachname.
    pub fn display(&self) -> Option<String> {
        if let Some(d) = &self.display_name {
            return Some(d.clone());
        }
        if let Some(f) = &self.formatted_name {
            return Some(f.clone());
        }
        let mut parts: Vec<&str> = Vec::new();
        if let Some(g) = &self.given_name {
            parts.push(g);
        }
        if let Some(f) = &self.family_name {
            parts.push(f);
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// Subject für `user_identities`: `scim:<externalId|userName>`.
    pub fn subject(&self) -> ScimResult<String> {
        let key = self.external_id.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| self.user_name.trim().to_string());
        let key = key.trim();
        if key.is_empty() || key.len() > 500 || key.chars().any(|c| c.is_control()) {
            return Err(ScimErr::invalid_value("userName oder externalId fehlt oder ist ungültig"));
        }
        Ok(format!("scim:{key}"))
    }

    /// In eine `ExtIdentity` für `org::provision(Purpose::Sync)` übersetzen. `groups` = aktuelle SCIM-Gruppen.
    pub fn to_ext(&self, subject: &str, groups: Vec<String>) -> ExtIdentity {
        ExtIdentity {
            via_saml: false,
            subject: subject.to_string(),
            email: self.primary_email(),
            email_verified: Some(true),
            name: self.display(),
            groups,
            department: self.department.clone(),
            dn: None,
            disabled: !self.active,
            attrs: self.to_attrs(),
        }
    }
}

/// POST/PUT-Body → frischer Zustand (fehlendes `active` = true).
pub fn parse_body_state(obj: &Map<String, Value>) -> ScimResult<UserState> {
    let name_obj = get_ci(obj, "name").and_then(Value::as_object);
    let nfield = |k: &str| name_obj.and_then(|o| field(o, k));
    let emails = match get_ci(obj, "emails") {
        Some(v) => parse_emails(v)?,
        None => Vec::new(),
    };
    let active = match get_ci(obj, "active") {
        Some(v) => parse_bool(v).ok_or_else(|| ScimErr::invalid_value("active muss true oder false sein"))?,
        None => true,
    };
    Ok(UserState {
        user_name: field(obj, "userName").unwrap_or_default(),
        external_id: field(obj, "externalId"),
        display_name: field(obj, "displayName"),
        given_name: nfield("givenName"),
        family_name: nfield("familyName"),
        formatted_name: nfield("formatted"),
        emails,
        department: department_of(obj),
        active,
    })
}
