//! Discovery-Endpunkte (statisch): `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::{authenticate, err_resp, json_resp, list_resp, tenant_base};
use crate::ui::ReqInfo;

// --- Discovery: ServiceProviderConfig / ResourceTypes / Schemas -----------------------------------------------------

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ENTERPRISE_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

pub async fn spc(req: ReqInfo, Path(slug): Path<String>) -> Response {
    let idp = match authenticate(&req, &slug) {
        Ok(i) => i,
        Err(e) => return err_resp(&e),
    };
    let loc = format!("{}/ServiceProviderConfig", tenant_base(&req, &idp.slug));
    json_resp(
        200,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": 200},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{
                "type": "oauthbearertoken", "name": "OAuth Bearer Token",
                "description": "Bearer-Token aus der Admin-Oberfläche unter Anbieter → SCIM"
            }],
            "meta": {"resourceType": "ServiceProviderConfig", "location": loc},
        }),
        None,
    )
}

pub async fn resource_types(req: ReqInfo, Path(slug): Path<String>) -> Response {
    if let Err(e) = authenticate(&req, &slug) {
        return err_resp(&e);
    }
    let rt = |name: &str, schema: &str, endpoint: &str, desc: &str, ext_schema: Option<&str>| {
        let mut m = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name, "name": name, "endpoint": endpoint, "description": desc, "schema": schema,
        });
        if let Some(es) = ext_schema {
            m["schemaExtensions"] = json!([{"schema": es, "required": false}]);
        }
        m
    };
    json_resp(
        200,
        &list_resp(
            2,
            1,
            vec![
                rt("User", USER_SCHEMA, "/Users", "Nutzer", Some(ENTERPRISE_SCHEMA)),
                rt("Group", GROUP_SCHEMA, "/Groups", "Gruppen", None),
            ],
        ),
        None,
    )
}

fn attr(name: &str, typ: &str, extra: Value) -> Value {
    let mut m = json!({
        "name": name, "type": typ, "multiValued": false, "description": "",
        "required": false, "caseExact": false, "mutability": "readWrite",
        "returned": "default", "uniqueness": "none",
    });
    if let Value::Object(o) = extra
        && let Value::Object(mo) = &mut m
    {
        mo.extend(o);
    }
    m
}

pub async fn schemas_ep(req: ReqInfo, Path(slug): Path<String>) -> Response {
    if let Err(e) = authenticate(&req, &slug) {
        return err_resp(&e);
    }
    let sub = |name: &str, typ: &str| attr(name, typ, json!({"mutability": "readWrite"}));
    let user_attrs = vec![
        attr("id", "string", json!({"mutability": "readOnly", "returned": "always", "uniqueness": "server"})),
        attr("externalId", "string", json!({})),
        attr("userName", "string", json!({"required": true, "uniqueness": "server"})),
        attr("displayName", "string", json!({})),
        attr(
            "name",
            "complex",
            json!({"subAttributes": [
                sub("formatted", "string"), sub("familyName", "string"), sub("givenName", "string"),
            ]}),
        ),
        attr(
            "emails",
            "complex",
            json!({"multiValued": true, "subAttributes": [
                sub("value", "string"), sub("type", "string"), sub("primary", "boolean"),
            ]}),
        ),
        attr("active", "boolean", json!({})),
        attr("groups", "complex", json!({"multiValued": true, "mutability": "readOnly", "subAttributes": [
            sub("value", "string"), sub("display", "string"),
        ]})),
        attr(
            "meta",
            "complex",
            json!({"mutability": "readOnly", "returned": "default", "subAttributes": [
                sub("resourceType", "string"), sub("created", "dateTime"),
                sub("lastModified", "dateTime"), sub("location", "string"), sub("version", "string"),
            ]}),
        ),
    ];
    let user_schema = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": USER_SCHEMA, "name": "User", "description": "Nutzer",
        "attributes": user_attrs,
    });
    let group_schema = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": GROUP_SCHEMA, "name": "Group", "description": "Gruppen",
        "attributes": [
            attr("id", "string", json!({"mutability": "readOnly", "returned": "always", "uniqueness": "server"})),
            attr("externalId", "string", json!({})),
            attr("displayName", "string", json!({"required": true})),
            attr("members", "complex", json!({"multiValued": true, "subAttributes": [
                sub("value", "string"), sub("display", "string"),
            ]})),
            attr("meta", "complex", json!({"mutability": "readOnly", "subAttributes": [
                sub("resourceType", "string"), sub("created", "dateTime"),
                sub("lastModified", "dateTime"), sub("location", "string"),
            ]})),
        ],
    });
    let ent_schema = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": ENTERPRISE_SCHEMA, "name": "Enterprise2.0", "description": "Unternehmens-Erweiterung (Abteilung)",
        "attributes": [attr("department", "string", json!({}))],
    });
    json_resp(200, &list_resp(3, 1, vec![user_schema, group_schema, ent_schema]), None)
}

