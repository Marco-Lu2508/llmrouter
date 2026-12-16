//! PATCH-Operationen auf dem SCIM-User-Zustand (RFC 7644 §3.5.2): add/replace/remove,
//! mit `path` (inkl. `emails[type eq "…"].value`, `groups`) oder als Wert-Objekt ohne Pfad.
//! String-Booleans (`"False"`) werden wie echte Booleans gelesen (Entra-Form).
use serde_json::{Map, Value};

use super::filter::{self, PathExpr};
use super::state::{GroupAction, ScimEmail, UserState, field, merge_emails, parse_emails, s_trim};
use super::{ScimErr, ScimResult, get_ci, parse_bool, value_ids};

// --- PATCH (RFC 7644 §3.5.2) ----------------------------------------------------------------------------------------

fn req_value(v: Option<&Value>) -> ScimResult<&Value> {
    v.ok_or_else(|| ScimErr::invalid_value("Wert fehlt"))
}

fn set_opt(target: &mut Option<String>, value: &Value, op: &str, required: bool, label: &str) -> ScimResult<()> {
    if op == "remove" {
        if required {
            return Err(ScimErr::invalid_value(&format!("{label} kann nicht entfernt werden")));
        }
        *target = None;
        return Ok(());
    }
    match s_trim(value) {
        Some(s) => {
            *target = Some(s);
            Ok(())
        }
        None => {
            if required {
                Err(ScimErr::invalid_value(&format!("{label} fehlt oder ist ungültig")))
            } else {
                *target = None;
                Ok(())
            }
        }
    }
}

fn apply_simple(state: &mut UserState, attr: &str, op: &str, value: Option<&Value>) -> ScimResult<()> {
    match attr {
        "username" => {
            let mut cur = Some(state.user_name.clone());
            set_opt(&mut cur, req_value(value)?, op, true, "userName")?;
            state.user_name = cur.unwrap_or_default();
            Ok(())
        }
        "externalid" => set_opt(&mut state.external_id, req_value(value).unwrap_or(&Value::Null), op, false, "externalId"),
        "displayname" => set_opt(&mut state.display_name, req_value(value).unwrap_or(&Value::Null), op, false, "displayName"),
        "department" => set_opt(&mut state.department, req_value(value).unwrap_or(&Value::Null), op, false, "department"),
        "active" => {
            if op == "remove" {
                return Err(ScimErr::invalid_value("active kann nicht entfernt werden"));
            }
            match parse_bool(req_value(value)?) {
                Some(b) => {
                    state.active = b;
                    Ok(())
                }
                None => Err(ScimErr::invalid_value("active muss true oder false sein")),
            }
        }
        _ => Err(ScimErr::invalid_path()),
    }
}

fn apply_name_value(state: &mut UserState, value: &Value, op: &str) -> ScimResult<()> {
    if op == "remove" {
        state.given_name = None;
        state.family_name = None;
        state.formatted_name = None;
        return Ok(());
    }
    let o = value.as_object().ok_or_else(|| ScimErr::invalid_value("name muss ein Objekt sein"))?;
    if let Some(v) = get_ci(o, "givenName") {
        set_opt(&mut state.given_name, v, "replace", false, "givenName")?;
    }
    if let Some(v) = get_ci(o, "familyName") {
        set_opt(&mut state.family_name, v, "replace", false, "familyName")?;
    }
    if let Some(v) = get_ci(o, "formatted") {
        set_opt(&mut state.formatted_name, v, "replace", false, "formatted")?;
    }
    Ok(())
}

fn apply_emails_value(state: &mut UserState, value: &Value, op: &str) -> ScimResult<()> {
    match op {
        "remove" => {
            if let Ok(inc) = parse_emails(value) {
                state.emails.retain(|e| {
                    !inc.iter().any(|i| {
                        e.value.eq_ignore_ascii_case(&i.value) && (i.typ.is_none() || e.typ.eq(&i.typ))
                    })
                });
            } else {
                state.emails.clear();
            }
            Ok(())
        }
        "add" => {
            merge_emails(&mut state.emails, parse_emails(value)?);
            Ok(())
        }
        _ => {
            state.emails = parse_emails(value)?;
            Ok(())
        }
    }
}

/// Ein Schlüssel/Wert-Paar (Form ohne `path`): bekannte Felder setzen, unbekannte ignorieren.
fn apply_key_value(state: &mut UserState, key: &str, value: &Value, op: &str, actions: &mut Vec<GroupAction>) -> ScimResult<()> {
    if key.to_lowercase().contains("enterprise") {
        if op == "remove" {
            state.department = None;
        } else if let Value::Object(o) = value
            && let Some(d) = field(o, "department")
        {
            state.department = Some(d);
        }
        return Ok(());
    }
    match filter::norm_attr(key).as_str() {
        "schemas" => Ok(()),
        "username" | "externalid" | "displayname" | "department" | "active" => {
            apply_simple(state, &filter::norm_attr(key), op, Some(value))
        }
        "name" => apply_name_value(state, value, op),
        "emails" => apply_emails_value(state, value, op),
        "groups" => {
            actions.push(match op {
                "remove" => GroupAction::Remove(value_ids(value)),
                _ => GroupAction::Add(value_ids(value)),
            });
            Ok(())
        }
        _ => Ok(()),
    }
}

fn apply_emails_path(state: &mut UserState, p: &PathExpr, op: &str, value: Option<&Value>) -> ScimResult<()> {
    if let Some(sub) = &p.sub {
        if sub.op != "eq" {
            return Err(ScimErr::invalid_path());
        }
        let leaf = p.leaf.as_deref().unwrap_or("");
        if sub.attr == "type" {
            let want = sub.value.clone();
            if op == "remove" && leaf == "value" {
                state.emails.retain(|e| !e.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&want)));
                return Ok(());
            }
            if leaf == "value" {
                let v = req_value(value)?;
                let nv = s_trim(v).ok_or_else(|| ScimErr::invalid_value("Wert fehlt oder ist ungültig"))?;
                match state.emails.iter_mut().find(|e| e.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&want))) {
                    Some(e) => e.value = nv,
                    None => state.emails.push(ScimEmail { value: nv, typ: Some(want), primary: false }),
                }
                return Ok(());
            }
            return Err(ScimErr::invalid_path());
        }
        if sub.attr == "value" && leaf.is_empty() {
            let idx = state.emails.iter().position(|e| e.value.eq_ignore_ascii_case(&sub.value));
            if op == "remove" {
                if let Some(i) = idx {
                    state.emails.remove(i);
                }
                return Ok(());
            }
            let nv = s_trim(req_value(value)?).ok_or_else(|| ScimErr::invalid_value("Wert fehlt oder ist ungültig"))?;
            match idx {
                Some(i) => state.emails[i].value = nv,
                None => state.emails.push(ScimEmail { value: nv, typ: None, primary: false }),
            }
            return Ok(());
        }
        return Err(ScimErr::invalid_path());
    }
    match p.leaf.as_deref() {
        None => apply_emails_value(state, req_value(value)?, op),
        Some("value") => {
            if op == "remove" {
                state.emails.clear();
                return Ok(());
            }
            let nv = s_trim(req_value(value)?).ok_or_else(|| ScimErr::invalid_value("Wert fehlt oder ist ungültig"))?;
            let idx = state.emails.iter().position(|e| e.primary).or((!state.emails.is_empty()).then_some(0));
            match idx {
                Some(i) => state.emails[i].value = nv,
                None => state.emails.push(ScimEmail { value: nv, typ: Some("work".into()), primary: true }),
            }
            Ok(())
        }
        _ => Err(ScimErr::invalid_path()),
    }
}

fn apply_path(state: &mut UserState, p: &PathExpr, op: &str, value: Option<&Value>, actions: &mut Vec<GroupAction>) -> ScimResult<()> {
    if p.attr == "schemas" {
        return Ok(());
    }
    if p.attr == "groups" {
        if p.leaf.is_some() {
            return Err(ScimErr::invalid_path());
        }
        if let Some(sub) = &p.sub {
            if sub.attr != "value" || sub.op != "eq" {
                return Err(ScimErr::invalid_path());
            }
            actions.push(if op == "remove" {
                GroupAction::Remove(vec![sub.value.clone()])
            } else {
                GroupAction::Add(vec![sub.value.clone()])
            });
            return Ok(());
        }
        actions.push(match op {
            "remove" => match value {
                Some(v) => GroupAction::Remove(value_ids(v)),
                None => GroupAction::RemoveAll,
            },
            _ => GroupAction::Add(value_ids(req_value(value)?)),
        });
        return Ok(());
    }
    if p.attr == "emails" {
        return apply_emails_path(state, p, op, value);
    }
    if p.attr == "name" {
        return match p.leaf.as_deref() {
            Some("givenname") => set_opt(&mut state.given_name, req_value(value).unwrap_or(&Value::Null), op, false, "givenName"),
            Some("familyname") => set_opt(&mut state.family_name, req_value(value).unwrap_or(&Value::Null), op, false, "familyName"),
            Some("formatted") => set_opt(&mut state.formatted_name, req_value(value).unwrap_or(&Value::Null), op, false, "formatted"),
            None => apply_name_value(state, req_value(value).unwrap_or(&Value::Null), op),
            _ => Err(ScimErr::invalid_path()),
        };
    }
    if p.leaf.is_none() && p.sub.is_none() {
        return apply_simple(state, &p.attr, op, value);
    }
    Err(ScimErr::invalid_path())
}

fn apply_op(state: &mut UserState, op_obj: &Map<String, Value>, actions: &mut Vec<GroupAction>) -> ScimResult<()> {
    let opname = get_ci(op_obj, "op").and_then(Value::as_str).map(|s| s.trim().to_lowercase()).unwrap_or_default();
    if !matches!(opname.as_str(), "add" | "replace" | "remove") {
        return Err(ScimErr::bad_syntax("op muss add, replace oder remove sein"));
    }
    let path = get_ci(op_obj, "path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let value = get_ci(op_obj, "value");
    match path {
        None => {
            if opname == "remove" {
                return Err(ScimErr::bad_syntax("remove ohne path ist ungültig"));
            }
            let v = req_value(value)?;
            let o = v.as_object().ok_or_else(|| ScimErr::bad_syntax("Wert ohne path muss ein Objekt sein"))?;
            for (k, val) in o {
                apply_key_value(state, k, val, &opname, actions)?;
            }
            Ok(())
        }
        Some(pstr) => {
            let p = filter::parse_path(pstr).map_err(|_| ScimErr::invalid_path())?;
            apply_path(state, &p, &opname, value, actions)
        }
    }
}

/// PATCH-Body auf `state` anwenden (Operations-Liste oder einzelnes op-Objekt).
/// Liefert die gewünschten Gruppen-Aktionen (Pfad `groups`).
pub fn apply_patch(state: &mut UserState, body: &Map<String, Value>) -> ScimResult<Vec<GroupAction>> {
    let ops: Vec<Value> = match get_ci(body, "operations").or_else(|| get_ci(body, "operation")) {
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
        None => {
            if get_ci(body, "op").is_some() {
                vec![Value::Object(body.clone())]
            } else {
                return Err(ScimErr::bad_syntax("Operations fehlen"));
            }
        }
    };
    let mut actions = Vec::new();
    for opv in &ops {
        let o = opv.as_object().ok_or_else(|| ScimErr::bad_syntax("Operation muss ein Objekt sein"))?;
        apply_op(state, o, &mut actions)?;
    }
    Ok(actions)
}

