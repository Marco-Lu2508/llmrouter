//! SCIM 2.0 (RFC 7643/7644) für Provisioning aus Entra ID, Authentik, Okta u. a.: `/scim/v2/{slug}/…`
//!
//! - Auth: Bearer-Token je IdP (nur HMAC in `idps.scim_token_hash`), konstante Zeit, Drossel pro IP/Slug.
//! - Nutzer-/Gruppenanlage läuft ausschließlich über `ext::org::provision` (Purpose::Sync) bzw.
//!   `provision::deprovision`; Gruppenänderungen wirken über `ext::org::groups::apply_groups`.
//! - Identität beim IdP: Subject `scim:<externalId|userName>` in `user_identities`, die SCIM-Darstellung
//!   (userName, E-Mails, Name, Abteilung, active) gespiegelt in deren `attrs`-JSON.
pub mod admin;
pub mod discovery;
pub mod filter;
pub mod group_handlers;
pub mod groups;
pub mod patch;
pub mod state;
pub mod user_handlers;
pub mod users;

use std::collections::HashSet;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::idp::{self, Idp};
use crate::security;
use crate::state::AppState;
use crate::ui::{self, ReqInfo};

/// Eigene Tabellen (Namen mit `scim_`-Präfix), läuft nach den IdP-/Org-Schemata (ext::apply_schema).
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scim_groups(
  id INTEGER PRIMARY KEY,
  idp_id INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  external_id TEXT,
  created_at REAL,
  updated_at REAL,
  UNIQUE(idp_id, display_name)
);
CREATE TABLE IF NOT EXISTS scim_members(
  group_id INTEGER NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, user_id)
);
CREATE INDEX IF NOT EXISTS lr_scim_groups_idp ON scim_groups(idp_id);
CREATE INDEX IF NOT EXISTS lr_scim_members_user ON scim_members(user_id);
"#;

pub const BODY_MAX: usize = 1_000_000;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/scim/v2/{slug}/ServiceProviderConfig", get(discovery::spc))
        .route("/scim/v2/{slug}/ResourceTypes", get(discovery::resource_types))
        .route("/scim/v2/{slug}/Schemas", get(discovery::schemas_ep))
        .route("/scim/v2/{slug}/Users", get(user_handlers::list_users).post(user_handlers::create_user))
        .route(
            "/scim/v2/{slug}/Users/{id}",
            get(user_handlers::get_user)
                .put(user_handlers::put_user)
                .patch(user_handlers::patch_user)
                .delete(user_handlers::delete_user),
        )
        .route("/scim/v2/{slug}/Groups", get(group_handlers::list_groups).post(group_handlers::create_group))
        .route(
            "/scim/v2/{slug}/Groups/{id}",
            get(group_handlers::get_group)
                .put(group_handlers::put_group)
                .patch(group_handlers::patch_group)
                .delete(group_handlers::delete_group),
        )
        .route("/admin/idp/{id}/scim-token", post(admin::token_new))
        .route("/admin/idp/{id}/scim-token/delete", post(admin::token_delete))
}

/// Neues SCIM-Token für einen IdP erzeugen (nur der HMAC wird gespeichert). → Klartext genau einmal.
pub fn rotate_token(idp_id: i64, admin: Option<i64>) -> String {
    if idp::by_id(idp_id).is_none() {
        return String::new();
    }
    let raw = format!("scim_{}", security::token_urlsafe(32));
    let now = db::now();
    db::ex("UPDATE idps SET scim_token_hash=?, updated_at=? WHERE id=?", &[&security::hash_key(&raw), &now, &idp_id]);
    db::audit("scim_token_rotate", json!({"idp": idp_id}), admin);
    raw
}

/// SCIM-Status für die Bearbeiten-Seite (B1 gibt ihn als `scim_status` ins Template): {users, groups, token_set}.
pub fn status_json(idp: &Idp) -> Value {
    let users = db::q1("SELECT COUNT(*) n FROM user_identities WHERE idp_id=? AND subject LIKE 'scim:%'", &[&idp.id])
        .map(|r| r.i64("n"))
        .unwrap_or(0);
    let groups = db::q1("SELECT COUNT(*) n FROM scim_groups WHERE idp_id=?", &[&idp.id]).map(|r| r.i64("n")).unwrap_or(0);
    json!({"users": users, "groups": groups, "token_set": !idp.scim_token_hash.is_empty()})
}

// --- Fehler / Antworten ---------------------------------------------------------------------------------------------

pub struct ScimErr {
    pub status: u16,
    pub scim_type: Option<&'static str>,
    pub detail: String,
}

pub type ScimResult<T> = Result<T, ScimErr>;

impl ScimErr {
    pub fn new(status: u16, scim_type: Option<&'static str>, detail: &str) -> ScimErr {
        ScimErr { status, scim_type, detail: detail.to_string() }
    }
    pub fn bad_syntax(detail: &str) -> ScimErr {
        ScimErr::new(400, Some("invalidSyntax"), detail)
    }
    pub fn invalid_filter() -> ScimErr {
        ScimErr::new(400, Some("invalidFilter"), "Filter ungültig oder wird nicht unterstützt")
    }
    pub fn invalid_value(detail: &str) -> ScimErr {
        ScimErr::new(400, Some("invalidValue"), detail)
    }
    pub fn invalid_path() -> ScimErr {
        ScimErr::new(400, Some("invalidPath"), "Pfad ungültig oder wird nicht unterstützt")
    }
    pub fn uniqueness(detail: &str) -> ScimErr {
        ScimErr::new(409, Some("uniqueness"), detail)
    }
    pub fn not_found() -> ScimErr {
        ScimErr::new(404, None, "Ressource nicht gefunden")
    }
    pub fn internal() -> ScimErr {
        ScimErr::new(500, None, "Interner Fehler")
    }
}

/// SCIM-Fehlerformat (RFC 7644 §3.12): `status` als String, `scimType` wenn vorhanden.
pub fn err_resp(e: &ScimErr) -> Response {
    let mut v = Map::new();
    v.insert("schemas".into(), json!(["urn:ietf:params:scim:api:messages:2.0:Error"]));
    v.insert("status".into(), json!(e.status.to_string()));
    if let Some(t) = e.scim_type {
        v.insert("scimType".into(), json!(t));
    }
    v.insert("detail".into(), json!(e.detail));
    let mut r = json_resp(e.status, &Value::Object(v), None);
    if e.status == 401 {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    r
}

/// Antwort als `application/scim+json`.
pub fn json_resp(status: u16, v: &Value, location: Option<String>) -> Response {
    let body = serde_json::to_string(v).unwrap_or_else(|_| "{}".into());
    let mut r = (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), body).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    if let Some(loc) = location
        && let Ok(h) = HeaderValue::from_str(&loc)
    {
        r.headers_mut().insert(header::LOCATION, h);
    }
    r
}

/// 204 ohne Body (DELETE)).
pub fn no_content() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    r
}

/// Body lesen (max. 1 MB) und als JSON-Objekt parsen.
pub async fn read_body(body: Body) -> ScimResult<Value> {
    let raw = axum::body::to_bytes(body, BODY_MAX)
        .await
        .map_err(|_| ScimErr::new(413, None, "Request zu groß (max. 1 MB)"))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| ScimErr::bad_syntax("Body ist kein gültiges JSON"))?;
    if !v.is_object() {
        return Err(ScimErr::bad_syntax("Body muss ein JSON-Objekt sein"));
    }
    Ok(v)
}

// --- Auth / gemeinsame Helfer ---------------------------------------------------------------------------------------

fn unauth(bucket: &str) -> ScimErr {
    ui::hit(bucket);
    ScimErr::new(401, None, "Ungültiges oder fehlendes Bearer-Token")
}

/// Bearer-Auth gegen `idps.scim_token_hash` des Slugs. Funktioniert unabhängig von `enabled`
/// (Vorab-Provisioning). Fehlversuche werden pro IP/Slug gedrosselt.
pub fn authenticate(req: &ReqInfo, slug: &str) -> ScimResult<Idp> {
    let bucket = format!("scim:{}:{}", crate::ui::session::rate_key_ip(&ui::client_ip(req)), slug);
    let gbucket = format!("scim-global:{slug}");
    if ui::throttled(&bucket, 20, 900.0) || ui::throttled(&gbucket, 100, 900.0) {
        return Err(ScimErr::new(429, Some("tooMany"), "Zu viele Fehlversuche – später nochmal"));
    }
    let Some(idp) = idp::by_slug(slug) else {
        ui::hit(&gbucket);
        return Err(unauth(&bucket));
    };
    let tok = req
        .header("authorization")
        .and_then(|h| h.split_once(char::is_whitespace))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, rest)| rest.trim())
        .unwrap_or("");
    if tok.is_empty() || idp.scim_token_hash.is_empty() {
        ui::hit(&gbucket);
        return Err(unauth(&bucket));
    }
    let given = security::hash_key(tok);
    if !security::compare_digest(given.as_bytes(), idp.scim_token_hash.as_bytes()) {
        ui::hit(&gbucket);
        return Err(unauth(&bucket));
    }
    Ok(idp)
}

/// Tenant-Basis-URL des IdPs: `{public_base}/scim/v2/{slug}` (für `meta.location`).
pub fn tenant_base(req: &ReqInfo, slug: &str) -> String {
    format!("{}/scim/v2/{}", ui::public_base(req).trim_end_matches('/'), slug)
}

/// Unix-Zeit → ISO-8601 (UTC, Sekunden).
pub fn iso(ts: f64) -> String {
    chrono::DateTime::from_timestamp(ts.floor() as i64, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// `startIndex`/`count` aus der Query (Standard 1/100, count höchstens 200).
pub fn paging(req: &ReqInfo) -> (usize, usize) {
    let start = req.query_param("startindex").or_else(|| req.query_param("startIndex")).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(1);
    let count = req.query_param("count").and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(100);
    (start.max(1) as usize, count.clamp(1, 200) as usize)
}

/// `excludedAttributes` (kommagetrennt, klein).
pub fn excluded(req: &ReqInfo) -> Vec<String> {
    req.query_param("excludedattributes")
        .or_else(|| req.query_param("excludedAttributes"))
        .map(|v| v.split(',').map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default()
}

/// Feld groß-/kleinschreibungsunabhängig in einem JSON-Objekt finden (SCIM-Clients sind liberal).
pub fn get_ci<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    obj.get(key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v))
}

/// `true`/`"True"`/`"false"`/1/0 → Bool (Entra sendet String-Booleans).
pub fn parse_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|i| i != 0),
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Aus einer SCIM-Werteliste (`members`/`groups`) die `value`-IDs lesen (String oder Zahl).
pub fn value_ids(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            let id = match item {
                Value::Object(o) => get_ci(o, "value").and_then(|x| match x {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                }),
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            if let Some(id) = id && !id.is_empty() {
                out.push(id);
            }
        }
    }
    out
}

/// Subject der SCIM-Identität eines Nutzers bei diesem IdP (`scim:…`), falls vorhanden.
pub fn scim_subject_for_user(idp_id: i64, uid: i64) -> Option<String> {
    db::q1(
        "SELECT subject FROM user_identities WHERE idp_id=? AND user_id=? AND subject LIKE 'scim:%' ORDER BY subject LIMIT 1",
        &[&idp_id, &uid],
    )
    .map(|r| r.str("subject").to_string())
}

/// SCIM-Gruppen eines Nutzers (Zeilen aus `scim_groups`, nach Anzeige-Name sortiert).
pub fn groups_of_user(idp_id: i64, uid: i64) -> Vec<Row> {
    db::q(
        "SELECT g.* FROM scim_members m JOIN scim_groups g ON g.id=m.group_id \
         WHERE g.idp_id=? AND m.user_id=? ORDER BY g.display_name COLLATE NOCASE, g.id",
        &[&idp_id, &uid],
    )
}

/// Gruppen-Strings für `user_identities.groups`: je Gruppe Anzeige-Name UND externalId.
pub fn group_names_from_rows(rows: &[Row]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        for cand in [r.str("display_name"), r.str("external_id")] {
            let t = cand.trim();
            if !t.is_empty() && seen.insert(t.to_lowercase()) {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Listen-Antwort (`ListResponse`) bauen.
pub fn list_resp(total: usize, start: usize, resources: Vec<Value>) -> Value {
    let n = resources.len();
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": n,
        "Resources": resources,
    })
}
