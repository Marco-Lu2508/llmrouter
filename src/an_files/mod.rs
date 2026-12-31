//! Anthropic-Files-API durchreichen (platform.claude.com Files-API, nur Anthropic direkt):
//! POST/GET `/v1/files`, GET/DELETE `/v1/files/{id}` mit Ownership (`an_files`).
//! Pfad-Kollision mit OpenAI-`/v1/files` (`batch::files`): Hier entscheidet der Header –
//! `anthropic-version`/`anthropic-beta` gesetzt ODER Auth über `x-api-key` → Anthropic-Zweig;
//! sonst bleibt der OpenAI-Zweig unverändert (Bearer + purpose=batch/user_data).
//! Die lokale ID ist die Upstream-ID (kein Mapping nötig); fremde/unbekannte IDs → 404,
//! nie upstream. Speicher/Upload ist laut Doku kostenlos – es wird nichts gebucht
//! (Datei-Inhalt in Messages kostet als Input-Tokens, gebucht im Messages-Pfad).
//! Vertex/Bedrock/Azure: keine Files-API in der belegten Doku → klare 400.

pub mod owner;

use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Path, Request, State};
use axum::response::Response;
use serde_json::{Value, json};

use crate::batch::common::{MAX_FILE, err_resp, now, ok_json};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::Rq;
use crate::state::AppState;

/// Erkennung Anthropic-Zweig: `anthropic-version`/`anthropic-beta` gesetzt oder
/// `x-api-key`-Auth (Router-Keys kommen per Bearer ODER x-api-key – Anthropic-Clients
/// senden x-api-key). OpenAI-Clients senden Bearer mit `purpose` im Formular.
pub fn is_anthropic_files(hdrs: &axum::http::HeaderMap) -> bool {
    let has = |n: &str| hdrs.get(n).and_then(|v| v.to_str().ok()).is_some_and(|s| !s.trim().is_empty());
    has("anthropic-version") || has("anthropic-beta") || has("x-api-key")
}

static AN_INFLIGHT: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i64, (i64, i64)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

struct AnUploadGuard {
    uid: i64,
    bytes: i64,
}

impl AnUploadGuard {
    fn try_reserve(uid: i64, bytes: i64) -> Option<Self> {
        let mut map = AN_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        let (cur_cnt, cur_bytes) = owner::usage_of(uid);
        let (in_cnt, in_bytes) = map.get(&uid).copied().unwrap_or((0, 0));
        if cur_cnt.saturating_add(in_cnt) >= MAX_AN_FILES_PER_USER
            || cur_bytes.saturating_add(in_bytes).saturating_add(bytes) > MAX_AN_BYTES_PER_USER
        {
            return None;
        }
        map.insert(uid, (in_cnt.saturating_add(1), in_bytes.saturating_add(bytes)));
        Some(Self { uid, bytes })
    }
}

impl Drop for AnUploadGuard {
    fn drop(&mut self) {
        let mut map = AN_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cnt, b)) = map.get_mut(&self.uid) {
            *cnt = cnt.saturating_sub(1);
            *b = b.saturating_sub(self.bytes);
            if *cnt == 0 && *b == 0 {
                map.remove(&self.uid);
            }
        }
    }
}

const MAX_AN_FILES_PER_USER: i64 = 100;
const MAX_AN_BYTES_PER_USER: i64 = 1_000_000_000;

fn auth_an(rq: &Rq) -> Result<(Row, Row), Response> {
    crate::proxy::handle::authenticate_use(rq, "anthropic", crate::core::gate::Use::Files, true).map_err(|e| e.into_response())
}

/// Wie `direct_provider`, gefiltert nach Eigentümer + Datenresidenz (P1-1):
/// Private Provider nur für ihren Besitzer; Pflicht (Key/Nutzer/Host) + `X-LR-Geo` muss die
/// Provider-Geo erfüllen – sonst kein Konto (nie still über die Grenze laden).
fn direct_provider_for(user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>) -> Option<Row> {
    let uid = user.map(|u| u.i64("id")).unwrap_or(-1);
    let rows = db::q(
        "SELECT * FROM providers WHERE type='anthropic' AND enabled=1 \
         AND base_url NOT LIKE '%amazonaws.com%' AND base_url NOT LIKE '%bedrock-runtime%' \
         AND base_url NOT LIKE '%aiplatform.googleapis.com%' AND base_url NOT LIKE '%azure.com%' \
         AND (owner_user_id IS NULL OR owner_user_id=?) \
         ORDER BY (CASE WHEN base_url LIKE '%api.anthropic.com%' OR name='anthropic' THEN 0 ELSE 1 END), id",
        &[&uid],
    );
    let duties = crate::proxy::prepare::effective_with_host_duties(user, key, wish, host);
    let ep = crate::core::endpoints::current();
    rows.into_iter().find(|p| {
        if let Some(e) = &ep
            && !e.provider_ok(p.i64("id"), p.opt_i64("zdr").unwrap_or(0))
        {
            return false;
        }
        if duties.conflict || duties.unknown {
            return false;
        }
        if !duties.is_restricted() {
            return true;
        }
        let prim = p.opt_str("geo").filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| p.opt_str("region").filter(|s| !s.trim().is_empty()).map(|r| crate::core::geo::geo_of_region(r).to_string()));
        crate::core::geo::admit_provider(&duties, p.i64("id"), p.i64("zdr"), None, prim.as_deref(), p.opt_str("geo_also"))
    })
}

fn base_of(p: &Row) -> String {
    p.str("base_url").trim_end_matches('/').to_string()
}

/// Multipart-Felder lesen (gesamt MAX_FILE), `file` + optionales `expires_in_seconds`.
async fn read_multipart(parts: axum::http::request::Parts, body: Body) -> Result<(String, String, Vec<u8>, Option<String>), Response> {
    let mut mp = match Multipart::from_request(Request::from_parts(parts, body), &()).await {
        Ok(m) => m,
        Err(_) => return Err(err_resp("anthropic", 400, "Feld 'file' fehlt (multipart/form-data)")),
    };
    let mut total: usize = 0;
    let mut file: Option<(String, String, Vec<u8>)> = None;
    let mut expires: Option<String> = None;
    loop {
        let mut field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return Err(err_resp("anthropic", 400, "Feld 'file' fehlt (multipart/form-data)")),
        };
        let name = field.name().unwrap_or("").to_string();
        let fname = field.file_name().map(str::to_string);
        let ctype = field.content_type().map(str::to_string);
        let store_file = name == "file" && fname.is_some() && file.is_none();
        let store_exp = name == "expires_in_seconds";
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match field.chunk().await {
                Ok(Some(c)) => {
                    total += c.len();
                    if total > MAX_FILE {
                        return Err(err_resp("anthropic", 413, "Datei zu groß (max. 100 MB)"));
                    }
                    if store_file || (store_exp && buf.len() <= 4096) {
                        buf.extend_from_slice(&c);
                    }
                }
                Ok(None) => break,
                Err(_) => return Err(err_resp("anthropic", 400, "Feld 'file' fehlt (multipart/form-data)")),
            }
        }
        if store_file {
            file = Some((fname.unwrap_or_default(), ctype.unwrap_or_else(|| "application/octet-stream".into()), buf));
        } else if store_exp {
            let v = String::from_utf8_lossy(&buf).trim().to_string();
            if !v.is_empty() {
                expires = Some(v);
            }
        }
    }
    let Some((fname, ctype, content)) = file else {
        return Err(err_resp("anthropic", 400, "Feld 'file' fehlt (multipart/form-data)"));
    };
    Ok((fname, ctype, content, expires))
}

async fn upstream_json(
    st: &AppState,
    method: reqwest::Method,
    url: &str,
    headers: &[(String, String)],
    body_bytes: Option<Vec<u8>>,
    multipart: Option<(String, Vec<u8>, String)>, // (filename, content, mime)
    expires_in: Option<&str>,
) -> Result<(u16, Value), Response> {
    let mut rb = st.client.request(method, url).timeout(std::time::Duration::from_secs(300));
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") && multipart.is_some() {
            continue; // multipart setzt reqwest selbst
        }
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some((fname, content, mime)) = multipart {
        let part = reqwest::multipart::Part::bytes(content).file_name(fname).mime_str(&mime).map_err(|_| err_resp("anthropic", 500, "Antwort fehlgeschlagen"))?;
        let mut form = reqwest::multipart::Form::new().part("file", part);
        if let Some(e) = expires_in {
            form = form.text("expires_in_seconds", e.to_string());
        }
        rb = rb.multipart(form);
    } else if let Some(b) = body_bytes {
        rb = rb.body(b);
    }
    let r = match rb.send().await {
        Ok(r) => r,
        Err(_) => return Err(err_resp("anthropic", 502, "Upstream nicht erreichbar")),
    };
    let status = r.status().as_u16();
    let raw = match crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return Err(err_resp("anthropic", 502, "Upstream lieferte keine gültige Antwort")),
    };
    Ok((status, serde_json::from_slice(&raw).unwrap_or(Value::Null)))
}

fn json_resp(status: u16, v: &Value) -> Response {
    crate::proxy::util::json_response(status, v, &[])
}

/// Upstream-Antwort auf die lokale ID zeigen (ID ist identisch, Metadaten bleiben).
fn with_local_id(mut v: Value, local_id: &str) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.insert("id".into(), json!(local_id));
    }
    v
}

/// POST /v1/files (Anthropic-Zweig): Upload upstream, Ownership eintragen, Upstream-Antwort zurück.
pub async fn an_upload(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match auth_an(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if parts.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0) > MAX_FILE {
        return err_resp("anthropic", 413, "Datei zu groß (max. 100 MB)");
    }
    let (fname, ctype, content, expires) = match read_multipart(parts, body).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let _an_guard = match AnUploadGuard::try_reserve(uid, content.len() as i64) {
        Some(g) => g,
        None => return err_resp("anthropic", 429, "Datei-Kontingent erreicht (max. 100 Dateien / 1 GB pro Account)"),
    };
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let Some(p) = direct_provider_for(Some(&user), Some(&key), &host, wish.as_deref()) else {
        return err_resp("anthropic", 400, "Files-API geht nur bei Anthropic direkt – kein passendes Konto eingerichtet");
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/files", base_of(&p));
    let mp = (fname.clone(), content.clone(), ctype.clone());
    let (status, v) = match upstream_json(&st, reqwest::Method::POST, &url, &hdr, None, Some(mp), expires.as_deref()).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    if status >= 400 {
        return json_resp(status, &v);
    }
    let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if !crate::oai_store::common::valid_upstream_id(&up_id) {
        return err_resp("anthropic", 502, "Upstream lieferte keine gültige Datei-ID");
    }
    owner::register_meta(&up_id, uid, key.i64("id"), p.i64("id"), &fname, &ctype, content.len() as i64, now());
    // Der Anbieter nennt den Ablauf; sonst gilt der gewünschte.
    let told = v.get("expires_at").and_then(Value::as_str).and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.timestamp() as f64);
    if let Some(at) = told.or_else(|| expires.as_deref().and_then(|s| s.trim().parse::<u32>().ok()).map(|s| now() + f64::from(s))) {
        owner::set_expiry(&up_id, at);
    }
    json_resp(status, &v)
}

/// GET /v1/files (Anthropic-Zweig): eigene Dateien aus der DB; frische Angaben zu einer Datei liefert `an_get`.
pub async fn an_list(State(_st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_an(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let data: Vec<Value> = owner::list_for_user(user.i64("id")).iter().map(owner::meta_of).collect();
    ok_json(json!({"data": data, "has_more": false, "next_page": null}))
}

/// GET /v1/files/{id} (Anthropic-Zweig)
pub async fn an_get(State(st): State<AppState>, Path(fid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_an(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match owner::owned_by(&fid, user.i64("id")) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return err_resp("anthropic", 404, "Datei nicht gefunden");
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/files/{fid}", base_of(&p));
    match upstream_json(&st, reqwest::Method::GET, &url, &hdr, None, None, None).await {
        Ok((status, v)) => {
            if status == 404 {
                owner::remove(&fid); // beim Anbieter weg, z. B. abgelaufen
            }
            json_resp(status, &with_local_id(v, &fid))
        }
        Err(e) => e,
    }
}

/// DELETE /v1/files/{id} (Anthropic-Zweig)
pub async fn an_delete(State(st): State<AppState>, Path(fid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_an(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match owner::owned_by(&fid, user.i64("id")) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return err_resp("anthropic", 404, "Datei nicht gefunden");
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/files/{fid}", base_of(&p));
    match upstream_json(&st, reqwest::Method::DELETE, &url, &hdr, None, None, None).await {
        Ok((status, v)) => {
            if status < 400 {
                owner::remove(&fid);
            }
            json_resp(status, &with_local_id(v, &fid))
        }
        Err(e) => e,
    }
}
