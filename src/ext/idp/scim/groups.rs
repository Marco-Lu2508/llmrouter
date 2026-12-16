//! SCIM-Groups: Liste (Filter, `excludedAttributes=members`), Anlegen, Lesen, Ersetzen (PUT),
//! Teilaktualisierung (PATCH: Mitglieder/Darstellungsname/ExternalId), Löschen.
//! Mitgliedschaft nur zu Nutzern mit SCIM-Identität dieses IdP; nach jeder Änderung werden die
//! Gruppen des betroffenen Nutzers neu bestimmt, in `user_identities.groups` gespeichert und über
//! `ext::org::groups::apply_groups` angewendet (Abteilung/Rollen/Teams).
use std::collections::BTreeSet;

use axum::response::Response;
use serde_json::{Map, Value, json};

use super::filter::Cond;
use super::{ScimErr, ScimResult, authenticate, err_resp, excluded, get_ci, group_names_from_rows, groups_of_user, iso, scim_subject_for_user, tenant_base};
use crate::db::{self, Row, RowExt};
use crate::ext::idp::Idp;
use crate::ui::ReqInfo;

pub(super) fn load_group(idp_id: i64, gid_raw: &str) -> Option<Row> {
    let gid: i64 = gid_raw.trim().parse().ok()?;
    db::q1("SELECT * FROM scim_groups WHERE idp_id=? AND id=?", &[&idp_id, &gid])
}

pub(super) fn members_of(gid: i64) -> Vec<i64> {
    db::q("SELECT user_id FROM scim_members WHERE group_id=? ORDER BY user_id", &[&gid])
        .iter()
        .map(|r| r.i64("user_id"))
        .collect()
}

pub(super) fn display_taken(idp_id: i64, name: &str, exclude_gid: i64) -> bool {
    db::q1(
        "SELECT id FROM scim_groups WHERE idp_id=? AND lower(display_name)=lower(?) AND id!=? LIMIT 1",
        &[&idp_id, &name, &exclude_gid],
    )
    .is_some()
}

/// Nur Nutzer, die bei diesem IdP eine SCIM-Identität haben, können Mitglied werden
/// (Entra legt erst Nutzer, dann Gruppen an und synchronisiert danach erneut).
pub(super) fn valid_member_uids(idp: &Idp, id_strs: &[String]) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for s in id_strs {
        if let Ok(uid) = s.trim().parse::<i64>()
            && !out.contains(&uid)
            && scim_subject_for_user(idp.id, uid).is_some()
        {
            out.push(uid);
        }
    }
    out
}

pub(super) fn set_members(gid: i64, uids: &[i64]) {
    db::ex("DELETE FROM scim_members WHERE group_id=?", &[&gid]);
    for uid in uids {
        db::ex("INSERT OR IGNORE INTO scim_members(group_id, user_id) VALUES(?,?)", &[&gid, uid]);
    }
}

/// Gruppen eines Nutzers neu anwenden: `user_identities.groups` (Anzeige-Name + externalId) speichern
/// und `apply_groups` mit der gespeicherten Abteilung aufrufen.
pub fn resync_user_groups(idp: &Idp, uid: i64) {
    let Some(subject) = scim_subject_for_user(idp.id, uid) else {
        return;
    };
    let names = group_names_from_rows(&groups_of_user(idp.id, uid));
    let dept = db::q1("SELECT attrs FROM user_identities WHERE idp_id=? AND subject=?", &[&idp.id, &subject]).and_then(|r| {
        let attrs: Value = serde_json::from_str(r.str("attrs")).ok()?;
        attrs.as_object().and_then(|o| get_ci(o, "department")).and_then(Value::as_str).map(str::to_string)
    });
    let groups_json = Value::from(names.clone()).to_string();
    db::ex("UPDATE user_identities SET groups=? WHERE idp_id=? AND subject=?", &[&groups_json, &idp.id, &subject]);
    crate::ext::org::groups::apply_groups(uid, idp, &names, dept.as_deref(), None);
}

/// Nutzer zu Gruppen (IDs als Strings) hinzufügen, danach dessen Gruppen neu anwenden.
pub fn add_user_to_groups(idp: &Idp, uid: i64, group_id_strs: &[String]) {
    if scim_subject_for_user(idp.id, uid).is_none() {
        return;
    }
    for s in group_id_strs {
        if let Ok(gid) = s.trim().parse::<i64>()
            && db::q1("SELECT id FROM scim_groups WHERE idp_id=? AND id=?", &[&idp.id, &gid]).is_some()
        {
            db::ex("INSERT OR IGNORE INTO scim_members(group_id, user_id) VALUES(?,?)", &[&gid, &uid]);
        }
    }
    resync_user_groups(idp, uid);
}

/// Nutzer aus Gruppen entfernen, danach dessen Gruppen neu anwenden.
pub fn remove_user_from_groups(idp: &Idp, uid: i64, group_id_strs: &[String]) {
    for s in group_id_strs {
        if let Ok(gid) = s.trim().parse::<i64>() {
            db::ex(
                "DELETE FROM scim_members WHERE user_id=? AND group_id IN (SELECT id FROM scim_groups WHERE idp_id=? AND id=?)",
                &[&uid, &idp.id, &gid],
            );
        }
    }
    resync_user_groups(idp, uid);
}

/// Nutzer aus allen SCIM-Gruppen dieses IdP entfernen.
pub fn remove_user_from_all_groups(idp: &Idp, uid: i64) {
    db::ex(
        "DELETE FROM scim_members WHERE user_id=? AND group_id IN (SELECT id FROM scim_groups WHERE idp_id=?)",
        &[&uid, &idp.id],
    );
    resync_user_groups(idp, uid);
}

/// Gruppen-Ressource als SCIM-JSON (mit `meta`, Mitgliedschaft außer bei `excludedAttributes=members`).
pub fn group_json(req: &ReqInfo, idp: &Idp, g: &Row, exclude_members: bool) -> Value {
    let base = tenant_base(req, &idp.slug);
    let gid = g.i64("id");
    let mut m = Map::new();
    m.insert("schemas".into(), json!(["urn:ietf:params:scim:schemas:core:2.0:Group"]));
    m.insert("id".into(), json!(gid.to_string()));
    if !g.str("external_id").trim().is_empty() {
        m.insert("externalId".into(), json!(g.str("external_id")));
    }
    m.insert("displayName".into(), json!(g.str("display_name")));
    if !exclude_members {
        let members: Vec<Value> = members_of(gid)
            .iter()
            .map(|uid| {
                let u = db::q1("SELECT name, email FROM users WHERE id=?", &[uid]);
                let disp = u.as_ref().map(|r| {
                    if r.str("name").is_empty() {
                        r.str("email").split('@').next().unwrap_or("").to_string()
                    } else {
                        r.str("name").to_string()
                    }
                });
                let mut o = Map::new();
                o.insert("value".into(), json!(uid.to_string()));
                if let Some(d) = disp.filter(|d| !d.is_empty()) {
                    o.insert("display".into(), json!(d));
                }
                o.insert("$ref".into(), json!(format!("{base}/Users/{uid}")));
                Value::Object(o)
            })
            .collect();
        m.insert("members".into(), Value::Array(members));
    }
    let created = g.f64("created_at");
    let modified = g.f64("updated_at").max(created);
    m.insert(
        "meta".into(),
        json!({
            "resourceType": "Group",
            "location": format!("{base}/Groups/{gid}"),
            "created": iso(created),
            "lastModified": iso(modified),
        }),
    );
    Value::Object(m)
}

pub(super) fn clean_display(v: Option<&Value>) -> Option<String> {
    let s = v.and_then(Value::as_str)?;
    let s: String = s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(200).collect();
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub(super) fn clean_external(v: Option<&Value>) -> Option<String> {
    let s = match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return None,
    };
    let s: String = s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(200).collect();
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub(super) fn group_matches(idp: &Idp, g: &Row, c: &Cond) -> ScimResult<bool> {
    if c.op != "eq" {
        return Err(ScimErr::invalid_filter());
    }
    match (c.attr.as_str(), &c.sub, c.leaf.as_deref()) {
        ("displayname", None, None) => Ok(g.str("display_name").eq_ignore_ascii_case(c.value.trim())),
        ("externalid", None, None) => Ok(g.str("external_id").eq_ignore_ascii_case(c.value.trim())),
        ("id", None, None) => Ok(g.i64("id").to_string() == c.value.trim()),
        ("members", None, Some("value")) => Ok(members_of(g.i64("id")).iter().any(|u| u.to_string() == c.value.trim())),
        _ => {
            let _ = idp;
            Err(ScimErr::invalid_filter())
        }
    }
}

pub(super) fn auth(req: &ReqInfo, slug: &str) -> Result<Idp, Response> {
    authenticate(req, slug).map_err(|e| err_resp(&e))
}

pub(super) fn exclude_members(req: &ReqInfo) -> bool {
    excluded(req).iter().any(|e| e == "members")
}

/// Betroffene Nutzer (vor ∪ nach) neu abgleichen.
pub(super) fn resync_many(idp: &Idp, uids: &BTreeSet<i64>) {
    for uid in uids {
        resync_user_groups(idp, *uid);
    }
}
