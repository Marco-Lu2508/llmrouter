//! SCIM-Users-Handler (Liste/Anlegen/Lesen/Ersetzen/PATCH/Löschen). Laden, Darstellung und
//! die Anbindung an `provision` stehen in `users.rs`.
use axum::body::Body;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::filter;
use super::patch::apply_patch;
use super::state::{GroupAction, parse_body_state};
use super::users::{
    Loaded, all_users, apply_user, exclude_groups, load_by_subject, load_by_uid, rename_subject, subject_taken_by_other,
    user_json, user_matches, username_subject,
};
use super::{
    ScimErr, authenticate, err_resp, get_ci, groups_of_user, json_resp, list_resp, no_content, paging,
    read_body, tenant_base, value_ids,
};
use crate::db::{self, RowExt};
use crate::ext::idp::Idp;
use crate::ext::org::provision as prov;
use crate::ui::ReqInfo;

// --- Handler ---------------------------------------------------------------------------------------------------------

fn auth(req: &ReqInfo, slug: &str) -> Result<Idp, Response> {
    authenticate(req, slug).map_err(|e| err_resp(&e))
}

/// GET /Users – Filter (`userName`, `externalId`, `id`, `emails.value` … je `eq`, per `and`), `startIndex`/`count`.
pub async fn list_users(req: ReqInfo, Path(slug): Path<String>) -> Response {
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
    let mut matched: Vec<Loaded> = Vec::new();
    for l in all_users(&idp) {
        let mut ok = true;
        for c in &conds {
            match user_matches(&l, c) {
                Ok(true) => {}
                Ok(false) => {
                    ok = false;
                    break;
                }
                Err(e) => return err_resp(&e),
            }
        }
        if ok {
            matched.push(l);
        }
    }
    let total = matched.len();
    let (start, count) = paging(&req);
    let excl = exclude_groups(&req);
    let page: Vec<Value> = matched.into_iter().skip(start.saturating_sub(1)).take(count).map(|l| user_json(&req, &idp, &l, excl)).collect();
    json_resp(200, &list_resp(total, start, page), None)
}

fn user_location(req: &ReqInfo, idp: &Idp, uid: i64) -> String {
    format!("{}/Users/{uid}", tenant_base(req, &idp.slug))
}

/// POST /Users – neuer Nutzer (`provision`, Purpose::Sync). Konflikt (E-Mail/Identität) → 409.
pub async fn create_user(req: ReqInfo, Path(slug): Path<String>, body: Body) -> Response {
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
    let state = match parse_body_state(obj) {
        Ok(s) => s,
        Err(e) => return err_resp(&e),
    };
    let subject = match state.subject() {
        Ok(s) => s,
        Err(e) => return err_resp(&e),
    };
    if prov::identity_user(idp.id, &subject).is_some() {
        return err_resp(&ScimErr::uniqueness("externalId oder userName ist schon vergeben"));
    }
    if let Some(other) = username_subject(idp.id, &state.user_name)
        && other != subject
    {
        return err_resp(&ScimErr::uniqueness("userName ist schon vergeben"));
    }
    let ext = state.to_ext(&subject, Vec::new());
    let user = match apply_user(&idp, &ext) {
        Ok(u) => u,
        Err(e) => return err_resp(&e),
    };
    let uid = user.i64("id");
    if let Some(gv) = get_ci(obj, "groups") {
        let ids = value_ids(gv);
        if !ids.is_empty() {
            super::groups::add_user_to_groups(&idp, uid, &ids);
        }
    }
    match load_by_subject(&idp, &subject) {
        Some(l) => json_resp(201, &user_json(&req, &idp, &l, exclude_groups(&req)), Some(user_location(&req, &idp, uid))),
        None => err_resp(&ScimErr::internal()),
    }
}

/// GET /Users/{id} – `id` = lokale Nutzer-ID mit SCIM-Identität dieses IdP, sonst 404.
pub async fn get_user(req: ReqInfo, Path((slug, id)): Path<(String, String)>) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match load_by_uid(&idp, &id) {
        Some(l) => json_resp(200, &user_json(&req, &idp, &l, exclude_groups(&req)), None),
        None => err_resp(&ScimErr::not_found()),
    }
}

/// PUT /Users/{id} – vollständiges Ersetzen (Gruppen-Mitgliedschaft bleibt, sie pflegen die Gruppen-Endpunkte).
pub async fn put_user(req: ReqInfo, Path((slug, id)): Path<(String, String)>, body: Body) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(loaded) = load_by_uid(&idp, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    let v = match read_body(body).await {
        Ok(v) => v,
        Err(e) => return err_resp(&e),
    };
    let Some(obj) = v.as_object() else {
        return err_resp(&ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    };
    let state = match parse_body_state(obj) {
        Ok(s) => s,
        Err(e) => return err_resp(&e),
    };
    let desired = match state.subject() {
        Ok(s) => s,
        Err(e) => return err_resp(&e),
    };
    let uid = loaded.user.i64("id");
    if desired != loaded.subject && subject_taken_by_other(&idp, &desired, uid) {
        return err_resp(&ScimErr::uniqueness("externalId oder userName ist schon vergeben"));
    }
    let groups = super::group_names_from_rows(&groups_of_user(idp.id, uid));
    // Erst unter dem alten Subject anwenden (provision findet die Identität), dann umbenennen.
    let ext = state.to_ext(&loaded.subject, groups);
    if let Err(e) = apply_user(&idp, &ext) {
        return err_resp(&e);
    }
    if let Err(e) = rename_subject(&idp, &loaded.subject, &desired, uid) {
        return err_resp(&e);
    }
    match load_by_subject(&idp, &desired) {
        Some(l) => json_resp(200, &user_json(&req, &idp, &l, exclude_groups(&req)), Some(user_location(&req, &idp, uid))),
        None => err_resp(&ScimErr::internal()),
    }
}

/// PATCH /Users/{id} – add/replace/remove (mit `path` oder Wert-Objekt; String-Booleans inklusive).
pub async fn patch_user(req: ReqInfo, Path((slug, id)): Path<(String, String)>, body: Body) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(loaded) = load_by_uid(&idp, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    let v = match read_body(body).await {
        Ok(v) => v,
        Err(e) => return err_resp(&e),
    };
    let Some(obj) = v.as_object() else {
        return err_resp(&ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    };
    let mut state = loaded.state.clone();
    let actions = match apply_patch(&mut state, obj) {
        Ok(a) => a,
        Err(e) => return err_resp(&e),
    };
    let desired = match state.subject() {
        Ok(s) => s,
        Err(e) => return err_resp(&e),
    };
    if let Some(other) = username_subject(idp.id, &state.user_name)
        && other != loaded.subject
        && other != desired
    {
        return err_resp(&ScimErr::uniqueness("userName ist schon vergeben"));
    }
    let uid = loaded.user.i64("id");
    if desired != loaded.subject && subject_taken_by_other(&idp, &desired, uid) {
        return err_resp(&ScimErr::uniqueness("externalId oder userName ist schon vergeben"));
    }
    let groups = super::group_names_from_rows(&groups_of_user(idp.id, uid));
    let ext = state.to_ext(&loaded.subject, groups);
    if let Err(e) = apply_user(&idp, &ext) {
        return err_resp(&e);
    }
    if let Err(e) = rename_subject(&idp, &loaded.subject, &desired, uid) {
        return err_resp(&e);
    }
    for a in &actions {
        match a {
            GroupAction::Add(ids) => super::groups::add_user_to_groups(&idp, uid, ids),
            GroupAction::Remove(ids) => super::groups::remove_user_from_groups(&idp, uid, ids),
            GroupAction::RemoveAll => super::groups::remove_user_from_all_groups(&idp, uid),
        }
    }
    match load_by_uid(&idp, &uid.to_string()) {
        Some(l) => json_resp(200, &user_json(&req, &idp, &l, exclude_groups(&req)), Some(user_location(&req, &idp, uid))),
        None => err_resp(&ScimErr::internal()),
    }
}

/// DELETE /Users/{id} – Deprovisioning: Nutzer wird gesperrt (Daten bleiben). → 204.
pub async fn delete_user(req: ReqInfo, Path((slug, id)): Path<(String, String)>) -> Response {
    let idp = match auth(&req, &slug) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(loaded) = load_by_uid(&idp, &id) else {
        return err_resp(&ScimErr::not_found());
    };
    prov::deprovision(&idp, &loaded.subject, "SCIM DELETE");
    let mut attrs = loaded.state.to_attrs();
    attrs.insert("active".into(), json!(false));
    db::ex(
        "UPDATE user_identities SET attrs=?, last_sync_at=? WHERE idp_id=? AND subject=?",
        &[&Value::Object(attrs).to_string(), &db::now(), &idp.id, &loaded.subject],
    );
    no_content()
}

