//! SCIM-Groups-Handler (Liste/Anlegen/Lesen/Ersetzen/PATCH/Löschen). Laden, Darstellung,
//! Mitgliedschaft und der Abgleich über `apply_groups` stehen in `groups.rs`.
use std::collections::BTreeSet;

use axum::body::Body;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Map, Value};

use super::filter;
use super::groups::{
    auth, clean_display, clean_external, display_taken, exclude_members, group_json, group_matches, load_group, members_of,
    resync_many, set_members, valid_member_uids,
};
use super::{ScimErr, ScimResult, err_resp, get_ci, json_resp, list_resp, no_content, paging, read_body, tenant_base, value_ids};
use crate::db::{self, Row, RowExt};
use crate::ext::idp::Idp;
use crate::ui::ReqInfo;

// --- Handler ---------------------------------------------------------------------------------------------------------

/// GET /Groups – Filter (`displayName`, `externalId`, `id`, `members.value`), `excludedAttributes=members`.
pub async fn list_groups(req: ReqInfo, Path(slug): Path<String>) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let conds = match req.query_param("filter") {
        Some(f) if !f.trim().is_empty() => match filter::parse_filter(f) {
            Ok(c) => c,
            Err(_) => return err_resp(&ScimErr::invalid_filter()),
        },
        _ => Vec::new(),
    };
    let mut matched: Vec<Row> = Vec::new();
    for g in db::q("SELECT * FROM scim_groups WHERE idp_id=? ORDER BY id", &[&idp.id]) {
        let mut ok = true;
        for c in &conds {
            match group_matches(&idp, &g, c) {
                Ok(true) => {}
                Ok(false) => {
                    ok = false;
                    break;
                }
                Err(e) => return err_resp(&e),
            }
        }
        if ok {
            matched.push(g);
        }
    }
    let total = matched.len();
    let (start, count) = paging(&req);
    let excl = exclude_members(&req);
    let page: Vec<Value> = matched.into_iter().skip(start.saturating_sub(1)).take(count).map(|g| group_json(&req, &idp, &g, excl)).collect();
    json_resp(200, &list_resp(total, start, page), None)
}

/// POST /Groups – neue Gruppe (Anzeigename je IdP eindeutig, sonst 409).
pub async fn create_group(req: ReqInfo, Path(slug): Path<String>, body: Body) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let v = match read_body(body).await {
        Ok(v) => v,
        Err(e) => return err_resp(&e),
    };
    let Some(obj) = v.as_object() else {
        return err_resp(&ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    };
    let Some(display) = clean_display(get_ci(obj, "displayName")) else {
        return err_resp(&ScimErr::invalid_value("displayName fehlt oder ist ungültig"));
    };
    if display_taken(idp.id, &display, 0) {
        return err_resp(&ScimErr::uniqueness("Eine Gruppe mit diesem Namen existiert schon"));
    }
    let external = clean_external(get_ci(obj, "externalId"));
    let now = db::now();
    let gid = match db::try_ex(
        "INSERT INTO scim_groups(idp_id, display_name, external_id, created_at, updated_at) VALUES(?,?,?,?,?)",
        &[&idp.id, &display, &external, &now, &now],
    ) {
        Ok(id) => id,
        Err(_) => return err_resp(&ScimErr::uniqueness("Eine Gruppe mit diesem Namen existiert schon")),
    };
    let member_ids: Vec<String> = get_ci(obj, "members").map(value_ids).unwrap_or_default();
    let uids = valid_member_uids(&idp, &member_ids);
    set_members(gid, &uids);
    resync_many(&idp, &uids.iter().copied().collect());
    match load_group(idp.id, &gid.to_string()) {
        Some(g) => {
            let loc = format!("{}/Groups/{gid}", tenant_base(&req, &idp.slug));
            json_resp(201, &group_json(&req, &idp, &g, exclude_members(&req)), Some(loc))
        }
        None => err_resp(&ScimErr::internal()),
    }
}

/// GET /Groups/{id}.
pub async fn get_group(req: ReqInfo, Path((slug, id)): Path<(String, String)>) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match load_group(idp.id, &id) {
        Some(g) => json_resp(200, &group_json(&req, &idp, &g, exclude_members(&req)), None),
        None => err_resp(&ScimErr::not_found()),
    }
}

/// PUT /Groups/{id} – vollständig ersetzen (Name, externalId und Mitgliedschaft wie gesendet).
pub async fn put_group(req: ReqInfo, Path((slug, id)): Path<(String, String)>, body: Body) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(g) = load_group(idp.id, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    let v = match read_body(body).await {
        Ok(v) => v,
        Err(e) => return err_resp(&e),
    };
    let Some(obj) = v.as_object() else {
        return err_resp(&ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    };
    let Some(display) = clean_display(get_ci(obj, "displayName")) else {
        return err_resp(&ScimErr::invalid_value("displayName fehlt oder ist ungültig"));
    };
    let gid = g.i64("id");
    if display_taken(idp.id, &display, gid) {
        return err_resp(&ScimErr::uniqueness("Eine Gruppe mit diesem Namen existiert schon"));
    }
    let external = clean_external(get_ci(obj, "externalId"));
    let before: BTreeSet<i64> = members_of(gid).into_iter().collect();
    db::ex(
        "UPDATE scim_groups SET display_name=?, external_id=?, updated_at=? WHERE id=?",
        &[&display, &external, &db::now(), &gid],
    );
    let member_ids: Vec<String> = get_ci(obj, "members").map(value_ids).unwrap_or_default();
    let uids = valid_member_uids(&idp, &member_ids);
    set_members(gid, &uids);
    let mut affected = before;
    affected.extend(uids.iter().copied());
    resync_many(&idp, &affected);
    match load_group(idp.id, &gid.to_string()) {
        Some(g2) => {
            let loc = format!("{}/Groups/{gid}", tenant_base(&req, &idp.slug));
            json_resp(200, &group_json(&req, &idp, &g2, exclude_members(&req)), Some(loc))
        }
        None => err_resp(&ScimErr::internal()),
    }
}

fn apply_group_op(
    idp: &Idp,
    display: &mut String,
    external: &mut Option<String>,
    members: &mut BTreeSet<i64>,
    op_obj: &Map<String, Value>,
) -> ScimResult<()> {
    let opname = get_ci(op_obj, "op").and_then(Value::as_str).map(|s| s.trim().to_lowercase()).unwrap_or_default();
    if !matches!(opname.as_str(), "add" | "replace" | "remove") {
        return Err(ScimErr::bad_syntax("op muss add, replace oder remove sein"));
    }
    let path = get_ci(op_obj, "path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let value = get_ci(op_obj, "value");
    let member_set = |v: &Value| -> BTreeSet<i64> { valid_member_uids(idp, &value_ids(v)).into_iter().collect() };
    match path {
        None => {
            if opname == "remove" {
                return Err(ScimErr::bad_syntax("remove ohne path ist ungültig"));
            }
            let o = value.and_then(Value::as_object).ok_or_else(|| ScimErr::bad_syntax("Wert ohne path muss ein Objekt sein"))?;
            if let Some(dv) = get_ci(o, "displayName") {
                *display = clean_display(Some(dv)).ok_or_else(|| ScimErr::invalid_value("displayName fehlt oder ist ungültig"))?;
            }
            if get_ci(o, "externalId").is_some() {
                *external = clean_external(get_ci(o, "externalId"));
            }
            if let Some(mv) = get_ci(o, "members") {
                if opname == "add" {
                    members.extend(member_set(mv));
                } else {
                    *members = member_set(mv);
                }
            }
            Ok(())
        }
        Some(pstr) => {
            let p = filter::parse_path(pstr).map_err(|_| ScimErr::invalid_path())?;
            match (p.attr.as_str(), p.leaf.as_deref()) {
                ("displayname", None) if p.sub.is_none() => {
                    if opname == "remove" {
                        return Err(ScimErr::invalid_value("displayName kann nicht entfernt werden"));
                    }
                    *display = clean_display(value).ok_or_else(|| ScimErr::invalid_value("displayName fehlt oder ist ungültig"))?;
                    Ok(())
                }
                ("externalid", None) if p.sub.is_none() => {
                    *external = if opname == "remove" { None } else { clean_external(value) };
                    Ok(())
                }
                ("members", None) => {
                    if let Some(sub) = &p.sub {
                        if sub.attr != "value" || sub.op != "eq" {
                            return Err(ScimErr::invalid_path());
                        }
                        let one = valid_member_uids(idp, std::slice::from_ref(&sub.value));
                        if opname == "remove" {
                            if let Ok(uid) = sub.value.trim().parse::<i64>() {
                                members.remove(&uid);
                            }
                        } else {
                            members.extend(one);
                        }
                        return Ok(());
                    }
                    match opname.as_str() {
                        "add" => {
                            let v = value.ok_or_else(|| ScimErr::invalid_value("Wert fehlt"))?;
                            members.extend(member_set(v));
                        }
                        "replace" => {
                            let v = value.ok_or_else(|| ScimErr::invalid_value("Wert fehlt"))?;
                            *members = member_set(v);
                        }
                        _ => match value {
                            Some(v) => {
                                for uid in member_set(v) {
                                    members.remove(&uid);
                                }
                                // Auch IDs entfernen, die (noch) keine SCIM-Identität haben – egal, sicherheitshalber roh:
                                for s in value_ids(v) {
                                    if let Ok(uid) = s.trim().parse::<i64>() {
                                        members.remove(&uid);
                                    }
                                }
                            }
                            None => members.clear(),
                        },
                    }
                    Ok(())
                }
                _ => Err(ScimErr::invalid_path()),
            }
        }
    }
}

/// PATCH /Groups/{id} – Mitgliedschaft (`members`, `members[value eq "…"]`), `displayName`, `externalId`.
pub async fn patch_group(req: ReqInfo, Path((slug, id)): Path<(String, String)>, body: Body) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(g) = load_group(idp.id, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    let v = match read_body(body).await {
        Ok(v) => v,
        Err(e) => return err_resp(&e),
    };
    let Some(obj) = v.as_object() else {
        return err_resp(&ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    };
    let ops: Vec<Value> = match get_ci(obj, "operations").or_else(|| get_ci(obj, "operation")) {
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
        None => {
            if get_ci(obj, "op").is_some() {
                vec![Value::Object(obj.clone())]
            } else {
                return err_resp(&ScimErr::bad_syntax("Operations fehlen"));
            }
        }
    };
    let gid = g.i64("id");
    let before: BTreeSet<i64> = members_of(gid).into_iter().collect();
    let mut display = g.str("display_name").to_string();
    let mut external = clean_external(Some(&Value::String(g.str("external_id").to_string())));
    let mut members = before.clone();
    for opv in &ops {
        let Some(o) = opv.as_object() else {
            return err_resp(&ScimErr::bad_syntax("Operation muss ein Objekt sein"));
        };
        if let Err(e) = apply_group_op(&idp, &mut display, &mut external, &mut members, o) {
            return err_resp(&e);
        }
    }
    if display_taken(idp.id, &display, gid) {
        return err_resp(&ScimErr::uniqueness("Eine Gruppe mit diesem Namen existiert schon"));
    }
    db::ex(
        "UPDATE scim_groups SET display_name=?, external_id=?, updated_at=? WHERE id=?",
        &[&display, &external, &db::now(), &gid],
    );
    let after: Vec<i64> = members.iter().copied().collect();
    set_members(gid, &after);
    let mut affected = before;
    affected.extend(after.iter().copied());
    resync_many(&idp, &affected);
    match load_group(idp.id, &gid.to_string()) {
        Some(g2) => {
            let loc = format!("{}/Groups/{gid}", tenant_base(&req, &idp.slug));
            json_resp(200, &group_json(&req, &idp, &g2, exclude_members(&req)), Some(loc))
        }
        None => err_resp(&ScimErr::internal()),
    }
}

/// DELETE /Groups/{id} – Gruppe und Mitgliedschaften weg; betroffene Nutzer neu abgleichen. → 204.
pub async fn delete_group(req: ReqInfo, Path((slug, id)): Path<(String, String)>) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(g) = load_group(idp.id, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    let gid = g.i64("id");
    let affected: BTreeSet<i64> = members_of(gid).into_iter().collect();
    db::ex("DELETE FROM scim_groups WHERE id=?", &[&gid]);
    resync_many(&idp, &affected);
    no_content()
}

