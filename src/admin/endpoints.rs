//! Admin → Endpoints: eigene API-Adressen mit festen Regeln anlegen, bearbeiten, sortieren, löschen
//! (Logik und Prüfung in `core::endpoints`).

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::helpers::{admin, arr, ctx, err_go, fget, fstr, ok_go};
use crate::core::endpoints::{self, Input};
use crate::db::{self, RowExt};
use crate::ui::{ReqInfo, public_base};

/// Anbieter für die Auswahl (mit Geo, damit man EU-/lokale Anbieter erkennt).
fn providers() -> Value {
    arr(db::q(
        "SELECT id, name, COALESCE(NULLIF(label, ''), name) label, type, enabled, COALESCE(geo, '') geo, COALESCE(zdr, 0) zdr \
         FROM providers ORDER BY enabled DESC, label COLLATE NOCASE",
        &[],
    ))
}

/// MCP-Server für die Auswahl am Endpoint.
fn mcp_servers() -> Value {
    arr(db::q("SELECT id, name, COALESCE(NULLIF(label, ''), name) label, enabled FROM mcp_servers ORDER BY name COLLATE NOCASE", &[]))
}

/// Modell-Slugs als Eingabehilfe (Datalist).
fn model_slugs() -> Value {
    json!(db::q("SELECT slug FROM models WHERE enabled=1 ORDER BY slug", &[]).iter().map(|r| r.str("slug").to_string()).collect::<Vec<_>>())
}

fn input_of(f: &[(String, String)]) -> Input {
    let on = |k: &str| fget(f, k).is_some_and(|v| !v.is_empty() && v != "0");
    Input {
        slug: fstr(f, "slug"),
        name: fstr(f, "name"),
        description: fstr(f, "description"),
        host: fstr(f, "host"),
        geo: fstr(f, "geo"),
        models_allow: fstr(f, "models_allow"),
        models_block: fstr(f, "models_block"),
        providers_mode: fstr(f, "providers_mode"),
        providers: f.iter().filter(|(k, _)| k == "providers").filter_map(|(_, v)| v.trim().parse::<i64>().ok()).collect(),
        mcp_mode: fstr(f, "mcp_mode"),
        mcp_servers: f.iter().filter(|(k, _)| k == "mcp_servers").filter_map(|(_, v)| v.trim().parse::<i64>().ok()).collect(),
        sort: fstr(f, "sort"),
        zdr: on("zdr"),
        enabled: on("enabled"),
        public: on("public"),
    }
}

/// Formularwerte für das Template (bestehender Endpoint oder Eingaben nach einem Fehler).
fn form_value(inp: &Input) -> Value {
    json!({
        "slug": inp.slug, "name": inp.name, "description": inp.description, "host": inp.host, "geo": inp.geo,
        "models_allow": inp.models_allow, "models_block": inp.models_block,        "providers_mode": inp.providers_mode,
        "providers": inp.providers, "mcp_mode": inp.mcp_mode, "mcp_servers": inp.mcp_servers, "sort": inp.sort, "zdr": inp.zdr, "enabled": inp.enabled, "public": inp.public,
    })
}

fn form_of(e: &endpoints::Endpoint) -> Value {
    let (mode, provs) = if !e.providers_only.is_empty() {
        ("only", e.providers_only.clone())
    } else if !e.providers_ignore.is_empty() {
        ("ignore", e.providers_ignore.clone())
    } else {
        ("all", Vec::new())
    };
    let (mmode, mprovs) = if !e.mcp_only.is_empty() {
        ("only", e.mcp_only.clone())
    } else if !e.mcp_ignore.is_empty() {
        ("ignore", e.mcp_ignore.clone())
    } else {
        ("all", Vec::new())
    };
    form_value(&Input {
        slug: e.slug.clone(),
        name: e.name.clone(),
        description: e.description.clone(),
        host: e.host.clone(),
        geo: e.geo.clone(),
        models_allow: e.models_allow.join("\n"),
        models_block: e.models_block.join("\n"),
        providers_mode: mode.into(),
        providers: provs,
        mcp_mode: mmode.into(),
        mcp_servers: mprovs,
        sort: e.sort.clone(),
        zdr: e.zdr,
        enabled: e.enabled,
        public: e.public,
    })
}

fn edit_page(req: &ReqInfo, u: &db::Row, s: &crate::security::Session, id: Option<i64>, form: Value, error: Option<String>) -> Response {
    let ep = id.and_then(endpoints::by_id).map(|e| {
        let mut v = e.to_json(&public_base(req));
        if let Some(o) = v.as_object_mut() {
            o.insert("managed".into(), json!(crate::ext::v3::declarative::is_managed("endpoint", &e.slug)));
        }
        v
    });
    let c = ctx(vec![
        ("ep", ep.unwrap_or(Value::Null)),
        ("ep_id", json!(id)),
        ("f", form),
        ("form_err", json!(error)),
        ("providers", providers()),
        ("mcp_servers", mcp_servers()),
        ("model_slugs", model_slugs()),
        ("geos", json!(crate::core::geo::GEOS.iter().filter(|g| **g != "global").collect::<Vec<_>>())),
        ("pb", json!(public_base(req))),
        ("default_sort", json!(db::get_setting("default_sort"))),
    ]);
    let status = if error.is_some() { 400 } else { 200 };
    crate::ui::render(req, "admin/endpoint_edit.html", Some(u), Some(s), status, c)
}

/// GET /admin/endpoints
pub async fn list(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let usage = endpoints::usage_by_endpoint(30);
    let pb = public_base(&req);
    let eps: Vec<Value> = endpoints::all()
        .iter()
        .map(|e| {
            let mut v = e.to_json(&pb);
            let (n, c) = usage.get(&e.slug).copied().unwrap_or((0, 0.0));
            // erreichbare Modelle mit den Regeln dieses Endpoints (0 = Regeln passen zu keinem Anbieter)
            let models_n = endpoints::sync_scope(Some(e.clone()), crate::proxy::models::reachable_count);
            if let Some(o) = v.as_object_mut() {
                o.insert("managed".into(), json!(crate::ext::v3::declarative::is_managed("endpoint", &e.slug)));
                o.insert("req_30d".into(), json!(n));
                o.insert("cost_30d".into(), json!(c));
                o.insert("models_n".into(), json!(models_n));
            }
            v
        })
        .collect();
    let default_n = endpoints::sync_scope(None, crate::proxy::models::reachable_count);
    let c = ctx(vec![("endpoints", Value::Array(eps)), ("pb", json!(pb)), ("default_models_n", json!(default_n))]);
    super::helpers::page(&req, &u, &s, "admin/endpoints.html", c)
}

/// GET /admin/endpoints/new
pub async fn new_form(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut inp = Input { providers_mode: "all".into(), mcp_mode: "all".into(), enabled: true, public: true, ..Default::default() };
    // Vorlagen aus der leeren Liste (Namen/Beschreibung in der Sprache der Seite)
    let en = crate::ui::i18n::is_en();
    match req.query_param("preset").unwrap_or("") {
        "eu" => {
            inp.name = "EU".into();
            inp.slug = "eu".into();
            inp.geo = "eu".into();
            inp.description = if en { "Only providers that process data in the EU." } else { "Nur Anbieter mit Datenverarbeitung in der EU." }.into();
        }
        "local" => {
            inp.name = if en { "Local" } else { "Lokal" }.into();
            inp.slug = "local".into();
            inp.geo = "local".into();
            inp.description = if en { "Only our own servers – nothing leaves the building." } else { "Nur eigene Server – nichts verlässt das Haus." }.into();
        }
        "fast" => {
            inp.name = if en { "Fast" } else { "Schnell" }.into();
            inp.slug = "fast".into();
            inp.sort = "throughput".into();
            inp.description = if en { "Fastest provider first (tokens per second)." } else { "Schnellster Anbieter zuerst (Tokens pro Sekunde)." }.into();
        }
        "private" => {
            inp.name = if en { "Privacy first" } else { "Datensparsam" }.into();
            inp.slug = "private".into();
            inp.zdr = true;
            inp.description = if en { "Only providers with zero data retention." } else { "Nur Anbieter mit Zero Data Retention." }.into();
        }
        _ => {}
    }
    edit_page(&req, &u, &s, None, form_value(&inp), None)
}

/// GET /admin/endpoints/{id}
pub async fn edit_form(req: ReqInfo, Path(id): Path<i64>) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(e) = endpoints::by_id(id) else {
        return err_go("/admin/endpoints", "Endpoint nicht gefunden");
    };
    edit_page(&req, &u, &s, Some(id), form_of(&e), None)
}

async fn save_inner(req: ReqInfo, id: Option<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(i) = id
        && endpoints::by_id(i).is_none()
    {
        return err_go("/admin/endpoints", "Endpoint nicht gefunden");
    }
    if let Some(i) = id
        && let Some(e) = endpoints::by_id(i)
        && let Some(m) = crate::ext::v3::declarative::locked("endpoint", &e.slug)
    {
        return err_go("/admin/endpoints", &m);
    }
    let inp = input_of(&f);
    match endpoints::validate(&inp, id) {
        Ok(clean) => {
            let eid = endpoints::save(&clean, id);
            db::audit(
                if id.is_some() { "endpoint_update" } else { "endpoint_create" },
                json!({"id": eid, "slug": clean.slug, "host": clean.host, "geo": clean.geo, "enabled": clean.enabled}),
                Some(u.i64("id")),
            );
            let msg = if id.is_some() { format!("Endpoint {} gespeichert", clean.name) } else { format!("Endpoint {} angelegt", clean.name) };
            ok_go("/admin/endpoints", &msg)
        }
        Err(e) => edit_page(&req, &u, &s, id, form_value(&inp), Some(e)),
    }
}

/// POST /admin/endpoints
pub async fn create(req: ReqInfo, body: Bytes) -> Response {
    save_inner(req, None, body).await
}

/// POST /admin/endpoints/{id}
pub async fn update(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    save_inner(req, Some(id), body).await
}

/// POST /admin/endpoints/{id}/delete
pub async fn delete(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(e) = endpoints::by_id(id) else {
        return err_go("/admin/endpoints", "Endpoint nicht gefunden");
    };
    if let Some(m) = crate::ext::v3::declarative::locked("endpoint", &e.slug) {
        return err_go("/admin/endpoints", &m);
    }
    endpoints::delete(id);
    db::audit("endpoint_delete", json!({"id": id, "slug": e.slug}), Some(u.i64("id")));
    ok_go("/admin/endpoints", &format!("Endpoint {} gelöscht", e.name))
}

/// POST /admin/endpoints/{id}/move (`dir=up|down`)
pub async fn move_(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    if let Err(e) = admin(&req, Some(&f)) {
        return e;
    }
    if let Some(e) = endpoints::by_id(id)
        && let Some(m) = crate::ext::v3::declarative::locked("endpoint", &e.slug)
    {
        return err_go("/admin/endpoints", &m);
    }
    endpoints::move_by(id, if fget(&f, "dir") == Some("up") { -1 } else { 1 });
    crate::ui::session::redirect("/admin/endpoints", axum::http::StatusCode::SEE_OTHER)
}
