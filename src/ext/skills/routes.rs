//! HTTP-Schicht: `/v1/skills` (Registry CRUD + Fassungen + Rollback + Import/
//! Export), `/v1/media/compile` (kostenlos), `/v1/media/pipelines` (Entwurf-
//! Prüfung-Endfassung) und die Seite `/skills`.

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::core::gate::Use;
use crate::db::{self, Row, RowExt};
use crate::ext::skills::compile::{self, Family};
use crate::ext::skills::pack;
use crate::ext::skills::pipeline::{self, PipeCtx};
use crate::ext::skills::registry::{self, ResolveCtx, SkillError, VersionInput};
use crate::proxy::handle::{authenticate_check, authenticate_use};
use crate::proxy::util::Rq;
use crate::state::AppState;

const FMT: &str = "openai";

fn err_resp(st: u16, msg: &str) -> Response {
    crate::proxy::err(FMT, st, msg, None).into_response()
}
fn err_skill(e: &SkillError) -> Response {
    err_resp(e.0, &e.1)
}
fn json_resp(st: u16, v: &Value) -> Response {
    (StatusCode::from_u16(st).unwrap_or(StatusCode::OK), Json(v.clone())).into_response()
}

fn is_ephemeral(k: &Row) -> bool {
    crate::ext::v3::ephemeral::is_ephemeral_key_row(k)
}

struct SkillFields {
    slug: String,
    name: Option<String>,
    description: Option<String>,
    visibility: Option<String>,
    team_id: Option<i64>,
    input: VersionInput,
    promote: bool,
}

fn skill_from_body(v: &Value) -> Result<SkillFields, SkillError> {
    let slug = v.get("slug").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let name = v.get("name").and_then(Value::as_str).map(|s| s.chars().take(200).collect());
    let description = v.get("description").and_then(Value::as_str).map(|s| s.chars().take(2000).collect());
    let vis = v.get("visibility").and_then(Value::as_str).map(str::to_string);
    let team_id = v.get("team_id").and_then(Value::as_i64).filter(|x| *x > 0);
    let promote = v.get("promote").and_then(Value::as_bool).unwrap_or(true);
    Ok(SkillFields { slug, name, description, visibility: vis, team_id, input: VersionInput::from_value(v), promote })
}

/// GET /v1/skills — Liste (eigene + Team + alle).
pub async fn list_handler(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let data = registry::list_for(&user);
    json_resp(200, &json!({"data": data}))
}

/// GET /v1/skills/{slug} — lesen (inkl. aktiver Fassung und Referenzen).
pub async fn get_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    match registry::get_version(&user, &slug, None) {
        Ok((sk, v)) => {
            let mut out = registry::skill_public(&user, &db::q1("SELECT * FROM skills WHERE id=?", &[&sk.id]).unwrap_or_default());
            if let Some(o) = out.as_object_mut() {
                o.insert("instructions".into(), json!(v.instructions));
                o.insert("references".into(), json!(v.references.iter().map(|(n, t)| json!({"name": n, "text": t})).collect::<Vec<_>>()));
                o.insert("variables".into(), json!(v.variables));
            }
            json_resp(200, &out)
        }
        Err(e) => err_skill(&e),
    }
}

/// POST /v1/skills — anlegen oder neue Fassung speichern.
async fn create_inner(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if is_ephemeral(&k) {
        return err_resp(403, "Ephemeral Keys dürfen keine Skills ändern");
    }
    let bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "Body zu groß"),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return err_resp(400, "Ungültiges JSON (Objekt erwartet)"),
    };
    match skill_from_body(&v) {
        Ok(f) => match registry::upsert(&user, &f.slug, f.name, f.description, f.visibility.as_deref(), f.team_id, &f.input, f.promote) {
            Ok((card, ver)) => {
                db::audit("skill_save", json!({"slug": f.slug, "version": ver}), Some(user.i64("id")));
                json_resp(201, &json!({"skill": card, "version": ver}))
            }
            Err(e) => err_skill(&e),
        },
        Err(e) => err_skill(&e),
    }
}

/// GET /v1/skills/{slug}/versions — Fassungen.
pub async fn versions_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    match registry::list_versions(&user, &slug) {
        Ok(vs) => json_resp(200, &json!({"data": vs})),
        Err(e) => err_skill(&e),
    }
}

/// POST /v1/skills/{slug}/rollback — {version}.
pub async fn rollback_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if is_ephemeral(&k) {
        return err_resp(403, "Ephemeral Keys dürfen keine Skills zurückrollen");
    }
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "Body zu groß"),
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    let Some(target) = v.get("version").and_then(Value::as_i64).filter(|x| *x > 0) else {
        return err_resp(400, "version fehlt");
    };
    match registry::rollback(&user, &slug, target) {
        Ok(ver) => {
            db::audit("skill_rollback", json!({"slug": slug, "version": ver}), Some(user.i64("id")));
            json_resp(200, &json!({"slug": slug, "version": ver}))
        }
        Err(e) => err_skill(&e),
    }
}

/// DELETE /v1/skills/{slug}.
pub async fn delete_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if is_ephemeral(&k) {
        return err_resp(403, "Ephemeral Keys dürfen keine Skills löschen");
    }
    match registry::delete_skill(&user, &slug) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err_skill(&e),
    }
}

/// GET /v1/skills/{slug}/export — ZIP (`SKILL.md` + `references/`).
pub async fn export_handler(Path(slug): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    pack_response(&user, &slug)
}

/// Skill als ZIP-Download (gemeinsam für API und Seite).
fn pack_response(user: &Row, slug: &str) -> Response {
    let (sk, v) = match registry::get_version(user, slug, None) {
        Ok(x) => x,
        Err(e) => return err_skill(&e),
    };
    let mut meta = Map::new();
    meta.insert("name".into(), json!(sk.name));
    meta.insert("description".into(), json!(sk.description));
    meta.insert("slug".into(), json!(sk.slug));
    meta.insert("model_roles".into(), Value::Object(v.model_roles.clone()));
    meta.insert("tools".into(), json!(v.tools));
    meta.insert("variables".into(), json!(v.variables));
    match pack::build_pack(&meta, &v.instructions, &v.references) {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
            let cd = format!("attachment; filename=\"{}-v{}.zip\"", sk.slug, sk.version);
            if let Ok(hv) = HeaderValue::from_str(&cd) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
            }
            resp
        }
        Err(m) => err_resp(400, &m),
    }
}

/// POST /v1/skills/import — ZIP hochladen (Body = ZIP). Query: `visibility`, `team_id`.
pub async fn import_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if is_ephemeral(&k) {
        return err_resp(403, "Ephemeral Keys dürfen keine Skills importieren");
    }
    let bytes = match axum::body::to_bytes(body, pack::MAX_ARCHIVE_BYTES).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "ZIP zu groß"),
    };
    let parsed = match pack::parse_pack(&bytes) {
        Ok(p) => p,
        Err(m) => return err_resp(400, &m),
    };
    let meta = &parsed.meta;
    let slug = meta.get("slug").and_then(Value::as_str).or_else(|| meta.get("name").and_then(Value::as_str)).unwrap_or("").trim().to_string();
    if slug.is_empty() {
        return err_resp(400, "Frontmatter braucht 'slug' oder 'name'");
    }
    let name = meta.get("name").and_then(Value::as_str).map(|s| s.chars().take(200).collect());
    let desc = meta.get("description").and_then(Value::as_str).map(|s| s.chars().take(2000).collect());
    let vis_q = rq.query.iter().find(|(k, _)| k == "visibility").map(|(_, v)| v.clone());
    let team_q = rq.query.iter().find(|(k, _)| k == "team_id").and_then(|(_, v)| v.parse::<i64>().ok());
    let input = VersionInput { instructions: parsed.instructions.clone(), model_roles: meta.get("model_roles").and_then(Value::as_object).cloned().unwrap_or_default(), tools: meta.get("tools").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(), variables: meta.get("variables").and_then(Value::as_array).cloned().unwrap_or_default(), references: parsed.references.clone() };
    // Import legt immer als privat an, außer Sichtbarkeit wurde explizit
    // angefragt (und ist erlaubt) — nie still „für alle“ freigeben.
    let vis = vis_q.as_deref().unwrap_or("private");
    match registry::upsert(&user, &slug, name, desc, Some(vis), team_q, &input, true) {
        Ok((card, ver)) => {
            db::audit("skill_import", json!({"slug": slug, "version": ver}), Some(user.i64("id")));
            json_resp(201, &json!({"skill": card, "version": ver}))
        }
        Err(e) => err_skill(&e),
    }
}

/// POST /v1/media/compile — kostenlos, reine Funktion über HTTP.
/// Body: {shot: {...}, model?: slug, family?: name} — oder direkt der Shot.
pub async fn compile_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, _user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "Body zu groß"),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return err_resp(400, "Ungültiges JSON (Objekt erwartet)"),
    };
    let shot_v = v.get("shot").cloned().unwrap_or_else(|| v.clone());
    let shot = compile::shot_from_value(&shot_v);
    if shot.subject.trim().is_empty() {
        return err_resp(400, "shot.subject fehlt");
    }
    let model_slug = v.get("model").and_then(Value::as_str).unwrap_or("").to_string();
    let fam_in = v.get("family").and_then(Value::as_str).map(Family::parse);
    let (caps_opt, fam) = if !model_slug.is_empty() {
        match crate::core::models::resolve_model(&model_slug) {
            Some((mrow, _)) => {
                let routes = crate::core::routing::routes_for(mrow.i64("id"), None, None);
                let mut found = None;
                for r in routes {
                    let rr = crate::proxy::util::route_row(&r);
                    if let Some(c) = crate::ext::genmedia::caps::Caps::of_route(&rr) {
                        found = Some(c);
                        break;
                    }
                }
                let c = found.clone().unwrap_or_default();
                (found, fam_in.unwrap_or_else(|| Family::detect(&c, &model_slug)))
            }
            None => (None, fam_in.unwrap_or_default()),
        }
    } else {
        (None, fam_in.unwrap_or_default())
    };
    let caps = caps_opt.unwrap_or_default();
    let out = compile::compile(&shot, &caps, fam);
    json_resp(
        200,
        &json!({
            "prompt": out.prompt,
            "negative_prompt": out.negative,
            "params": Value::Object(out.params),
            "notes": out.notes,
            "family": fam.key(),
        }),
    )
}

fn pipe_ctx(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap) -> PipeCtx {
    PipeCtx::new(state.clone(), key.clone(), user.clone(), headers.clone())
}

/// POST /v1/media/pipelines — Entwurf → Prüfung → Endfassung anlegen.
pub async fn pipeline_create(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 512 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "Body zu groß"),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return err_resp(400, "Ungültiges JSON (Objekt erwartet)"),
    };
    let ctx = pipe_ctx(&st, &k, &user, &parts.headers);
    match pipeline::create(&ctx, &v).await {
        Ok(r) => {
            db::audit("skill_pipeline_create", json!({"id": r.str("id")}), Some(user.i64("id")));
            json_resp(201, &pipeline::pipeline_public(&r))
        }
        Err(e) => err_resp(e.0, &e.1),
    }
}

/// GET /v1/media/pipelines/{id} / Liste.
pub async fn pipeline_get(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let ctx = pipe_ctx(&st, &k, &user, &parts.headers);
    match pipeline::own_pipeline(&ctx, &id) {
        Ok(r) => json_resp(200, &pipeline::pipeline_public(&r)),
        Err(e) => err_resp(e.0, &e.1),
    }
}

pub async fn pipeline_list(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let mut rows = db::q("SELECT * FROM skill_pipelines WHERE user_id=? ORDER BY created_at DESC LIMIT 100", &[&user.i64("id")]);
    if is_ephemeral(&k) {
        rows.clear();
    }
    let data: Vec<Value> = rows.iter().map(pipeline::pipeline_public).collect();
    json_resp(200, &json!({"data": data}))
}

/// Seite `/skills` (Nutzerseite, Session oder Key).
async fn skills_page(req: crate::ui::ReqInfo) -> Response {
    let (u, s) = match crate::ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows = registry::list_for(&u);
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ctx.insert("is_admin".into(), json!(u.str("role") == "admin"));
    ctx.insert("roles".into(), json!(registry::ROLES));
    crate::ui::render(&req, "ext/skills/list.html", Some(&u), Some(&s), 200, ctx)
}

fn form_get<'a>(f: &'a [(String, String)], k: &str) -> &'a str {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// POST /skills/save — Formular auf der Seite (CSRF wie in `gw_mcp::pages`).
async fn skills_save(req: crate::ui::ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match crate::ui::need_user(&req, false, if form_get(&f, "csrf").is_empty() { None } else { Some(form_get(&f, "csrf")) }) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| crate::ui::go("/skills", None, Some(m));
    let slug = form_get(&f, "slug").trim().to_string();
    let name = form_get(&f, "name").trim();
    let desc = form_get(&f, "description").trim();
    let vis = form_get(&f, "visibility");
    let vis = if vis.is_empty() { "private" } else { vis };
    let team_id: Option<i64> = form_get(&f, "team_id").trim().parse().ok().filter(|x: &i64| *x > 0);
    let tools: Vec<String> = form_get(&f, "tools").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let input = VersionInput { instructions: form_get(&f, "instructions").to_string(), model_roles: Map::new(), tools, variables: vec![], references: vec![] };
    let promote = !form_get(&f, "promote").is_empty();
    let name_opt = (!name.is_empty()).then(|| name.chars().take(200).collect());
    let desc_opt = (!desc.is_empty()).then(|| desc.chars().take(2000).collect());
    match registry::upsert(&u, &slug, name_opt, desc_opt, Some(vis), team_id, &input, promote) {
        Ok((_card, ver)) => {
            db::audit("skill_save_page", json!({"slug": slug, "version": ver}), Some(u.i64("id")));
            crate::ui::go("/skills", Some("Skill gespeichert"), None)
        }
        Err(e) => err(&e.1),
    }
}

/// GET /skills/{slug}/export — Download von der Seite (Sitzung statt Key).
async fn skills_export(req: crate::ui::ReqInfo, Path(slug): Path<String>) -> Response {
    match crate::ui::need_user(&req, false, None) {
        Ok((u, _)) => pack_response(&u, &slug),
        Err(e) => e,
    }
}

/// POST /skills/{slug}/delete — Löschen von der Seite.
async fn skills_delete(req: crate::ui::ReqInfo, Path(slug): Path<String>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match crate::ui::need_user(&req, false, Some(form_get(&f, "csrf"))) {
        Ok(x) => x,
        Err(e) => return e,
    };
    match registry::delete_skill(&u, &slug) {
        Ok(()) => {
            db::audit("skill_delete_page", json!({"slug": slug}), Some(u.i64("id")));
            crate::ui::go("/skills", Some("Skill gelöscht"), None)
        }
        Err(e) => crate::ui::go("/skills", None, Some(&e.1)),
    }
}

/// POST /v1/media/pipelines/{id}/confirm — Bestätigung vor der Endfassung.
pub async fn pipeline_confirm(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let ctx = pipe_ctx(&st, &k, &user, &parts.headers);
    match pipeline::confirm(&ctx, &id).await {
        Ok(r) => json_resp(200, &pipeline::pipeline_public(&r)),
        Err(e) => err_resp(e.0, &e.1),
    }
}

/// POST /v1/media/pipelines/{id}/cancel — abbrechen.
pub async fn pipeline_cancel(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, FMT, Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let ctx = pipe_ctx(&st, &k, &user, &parts.headers);
    match pipeline::cancel(&ctx, &id).await {
        Ok(r) => json_resp(200, &pipeline::pipeline_public(&r)),
        Err(e) => err_resp(e.0, &e.1),
    }
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/v1/skills", get(list_handler).post(create_inner))
        .route("/v1/skills/import", post(import_handler))
        .route("/v1/skills/{slug}", get(get_handler).delete(delete_handler))
        .route("/v1/skills/{slug}/versions", get(versions_handler))
        .route("/v1/skills/{slug}/rollback", post(rollback_handler))
        .route("/v1/skills/{slug}/export", get(export_handler))
        .route("/v1/media/compile", post(compile_handler))
        .route("/v1/media/pipelines", get(pipeline_list).post(pipeline_create))
        .route("/v1/media/pipelines/{id}", get(pipeline_get))
        .route("/v1/media/pipelines/{id}/confirm", post(pipeline_confirm))
        .route("/v1/media/pipelines/{id}/cancel", post(pipeline_cancel))
        .route("/skills", get(skills_page))
        .route("/skills/save", post(skills_save))
        .route("/skills/{slug}/export", get(skills_export))
        .route("/skills/{slug}/delete", post(skills_delete))
}


// ResolveCtx wird von Chat/MCP über `registry::resolve` gebaut (Endpoint-fn optional).
pub fn resolve_ctx(key: Row, user: Row, wanted_tools: Vec<String>, endpoint_allows: Option<registry::EndpointAllows>) -> ResolveCtx {
    let mut c = ResolveCtx::new(key, user);
    c.wanted_tools = wanted_tools;
    c.endpoint_allows = endpoint_allows;
    c
}
