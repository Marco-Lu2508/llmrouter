//! Tests für Studio-Bibliothek: Anhänge, Abgleich, Besetzung, Storyboard,
//! Looks, Raster, Artefakte. Fakes wie in `tests/studio_chat.rs` (Chat-Modell,
//! MCP-Proxy über `/v1/chat/completions` ist hier nicht nötig – nur Medien-Fake).
mod common;

use std::collections::HashMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxPath, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::genmedia::caps::Caps;
use llmrouter::security;
use serde_json::{Value, json};

use common::{FakeUpstream, PW, TestApp, init_env};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static MEDIA_CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static MEDIA_BODIES: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn now() -> f64 {
    llmrouter::core::now_ts()
}

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    init_env();
    let g = SERIAL.lock().await;
    llmrouter::core::reset_caches();
    MEDIA_CALLS.lock().expect("lock").clear();
    MEDIA_BODIES.lock().expect("lock").clear();
    for tbl in ["studio_run_events", "studio_runs", "studio_assets", "studio_cast", "studio_shots", "studio_storyboards", "studio_looks", "studio_artifacts", "studio_attachments", "studio_messages", "studio_conversations", "genmedia_outputs", "genmedia_jobs", "mcp_approvals", "usage"] {
        db::ex(&format!("DELETE FROM {tbl}"), &[]);
    }
    db::ex("UPDATE users SET monthly_cost_limit=NULL", &[]);
    db::set_setting("studio_sync_global", "0");
    g
}

fn mkuser(email: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password(PW), &"user", &now()],
        ),
    }
}

async fn client_for(app: &TestApp, email: &str) -> (reqwest::Client, String) {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(r.status().as_u16(), 303, "Login {email}");
    let html = c.get(app.url("/settings/keys")).send().await.expect("GET").text().await.unwrap_or_default();
    (c, TestApp::csrf_of(&html).expect("csrf"))
}

async fn json_of(r: reqwest::Response) -> (u16, Value) {
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v)
}

/// Zustandsbehafteter fal-Fake (wie tests/genmedia.rs): Submit/Status slow,
/// Ergebnis als kleine PNG-Datei. `__fail__` im Prompt → Fehlerjob.
#[derive(Default)]
struct FalFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

impl FalFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("11111111-1111-4111-8111-{:012}", *g)
    }
}

fn fal_router(fake: std::sync::Arc<FalFake>) -> Router {
    let f1 = fake.clone();
    let submit = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw: Bytes = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.pointer("/input/prompt").or_else(|| v.get("prompt")).and_then(Value::as_str).unwrap_or("");
            MEDIA_CALLS.lock().expect("lock").push(prompt.to_string());
            MEDIA_BODIES.lock().expect("lock").push(v.clone());
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"detail": "abgelehnt"}))).into_response();
            }
            let id = f.new_id();
            let mut job = json!({"status": "IN_QUEUE", "fail": prompt.contains("__fail__"), "video": prompt.contains("VIDEO")});
            if let Some(o) = job.as_object_mut() {
                o.insert("_ep".into(), json!("fal-ai/flux-tiny"));
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"request_id": id, "gateway_request_id": id})).into_response()
        }
    });
    let f2 = fake.clone();
    let status = get(move |AxPath(id): AxPath<String>| {
        let f = f2.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return axum::Json(json!({"status": "NOT_FOUND"})).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("IN_QUEUE").to_string();
            if cur == "IN_QUEUE" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("IN_PROGRESS")));
                return axum::Json(json!({"status": "IN_PROGRESS", "request_id": id})).into_response();
            }
            axum::Json(json!({"status": "COMPLETED", "request_id": id})).into_response()
        }
    });
    let f3 = fake.clone();
    let result = get(move |AxPath(id): AxPath<String>, req: Request| {
        let f = f3.clone();
        async move {
            let fail = {
                let g = f.jobs.lock().expect("lock");
                g.get(&id).and_then(|j| j.get("fail").and_then(Value::as_bool)).unwrap_or(false)
            };
            if !f.jobs.lock().expect("lock").contains_key(&id) {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "not found"}))).into_response();
            }
            if fail {
                return (StatusCode::UNPROCESSABLE_ENTITY, axum::Json(json!({"detail": "Modellfehler"}))).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            let is_video = {
                let g = f.jobs.lock().expect("lock");
                g.get(&id).and_then(|j| j.get("video").and_then(Value::as_bool)).unwrap_or(false)
            };
            if is_video {
                return axum::Json(json!({"video": {"url": format!("{base}/file/video.mp4"), "content_type": "video/mp4", "file_name": "video.mp4"}, "seed": 7})).into_response();
            }
            axum::Json(json!({"images": [{"url": format!("{base}/file/bild.png"), "content_type": "image/png", "file_name": "bild.png"}], "seed": 7})).into_response()
        }
    });
    let file = get(|AxPath(name): AxPath<String>| async move {
        if name.ends_with(".mp4") {
            let mut mp4: Vec<u8> = Vec::new();
            mp4.extend_from_slice(&[0, 0, 0, 24]);
            mp4.extend_from_slice(b"ftypmp42");
            mp4.extend_from_slice(&[0u8; 64]);
            return (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(mp4)).into_response();
        }
        // Gültiges 1x1-PNG (klein, deterministisch).
        let png: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
            0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
            0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        (StatusCode::OK, [("content-type", "image/png")], Bytes::from(png)).into_response()
    });
    let price = post(|_req: Request| async move {
        axum::Json(json!({"currency": "USD", "status": "complete", "confidence": "exact",
            "cost_subtotal": "0.050000000", "cost_total": "0.050000000", "items": [{"endpoint_id": "fal-ai/flux-tiny", "cost_total": "0.050000000"}]}))
    });
    Router::new()
        // Wie beim echten Anbieter: starten unter dem vollen Pfad, Status und Ergebnis ohne Unterpfad.
        .route("/fal-ai/flux-tiny/dev", submit)
        .route("/storage/upload/initiate", post(|req: Request| async move {
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            axum::Json(json!({"upload_url": format!("{base}/hochladen/1"), "file_url": format!("{base}/file/eingabe.png")}))
        }))
        .route("/hochladen/1", axum::routing::put(|| async { StatusCode::OK }))
        .route("/fal-ai/flux-tiny/requests/{id}/status", status)
        .route("/fal-ai/flux-tiny/requests/{id}", result)
        .route("/v1/models/pricing/estimate", price)
        .route("/file/{name}", file)
        .fallback(axum::routing::any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "unknown"}))) }))
}

async fn setup() -> (TestApp, FakeUpstream, i64, i64) {
    unsafe {
        std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1");
        std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1");
    }
    init_env();
    // Eigener Speicher neben der DB (wie genmedia): Temp-Verzeichnis pro Prozess.
    let dir = common::db_dir().join("studio-test-media");
    let _ = std::fs::create_dir_all(&dir);
    unsafe {
        std::env::set_var("LR_GENMEDIA_DIR", &dir);
    }
    let app = TestApp::spawn().await;
    let fake = std::sync::Arc::new(FalFake::default());
    let up = FakeUpstream::spawn(fal_router(fake)).await;
    let a = mkuser("lib-a@example.org");
    let b = mkuser("lib-b@example.org");
    db::ex("DELETE FROM providers WHERE name='studio-fal'", &[]);
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES('studio-fal','Studio Fal','fal',?,?, '{}',1,?,0,'local',1,'local',0)",
        &[&up.base, &security::encrypt("test-fal-key"), &now()],
    );
    let caps = Caps::from_json(&json!({
        "kind": "image", "modes": ["text-to-image", "image-to-image"],
        "inputs": [{"role": "reference", "min": 0, "max": 4, "formats": ["image/png", "image/jpeg"], "field": "image_url"}, {"role": "start_frame", "min": 0, "max": 1, "field": "first_image_url"}],
        "params": [{"name": "num_images", "type": "integer", "min": 1.0, "max": 4.0, "default": 1}, {"name": "seed", "type": "integer"}],
        "endpoint": "fal-ai/flux-tiny/dev", "max_outputs": 4
    }))
    .expect("caps");
    db::ex("DELETE FROM models WHERE slug='studio/bild'", &[]);
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES('studio/bild','Studio Bild','studio',1,?,'image','text,image')",
        &[&now()],
    );
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!("image"));
    mp.insert("api".into(), json!("fal"));
    mp.insert("gen_caps".into(), serde_json::to_value(&caps).unwrap_or(Value::Null));
    mp.insert("gen_price".into(), json!({"amount": 0.05, "per": "image"}));
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &"fal-ai/flux-tiny/dev", &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    );
    llmrouter::core::reset_caches();
    (app, up, a, b)
}

fn multipart(file_name: &str, data: &[u8]) -> (String, Vec<u8>) {
    let boundary = "----studio-test-boundary-42";
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

#[tokio::test]
async fn attachments_sniff_and_limits() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Textdatei (Inhalt entscheidet, nicht der Name).
    let (ct, body) = multipart("notes.exe", b"Hallo Welt, dies ist eine Textdatei mit Inhalt.");
    let r = c.post(app.url("/api/studio/attachments")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("upload");
    let (st, v) = json_of(r).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["kind"], "text");
    assert_eq!(v["has_text"], true);
    let att_id = v["id"].as_str().expect("id").to_string();
    // Inhalt liegt verschlüsselt in der DB (kein Klartext-Rohwert).
    let row = db::q1("SELECT content_enc FROM studio_attachments WHERE id=?", &[&att_id]).expect("att");
    assert!(!row.str("content_enc").contains("Hallo Welt"));
    // Fremder Nutzer → 404.
    let (cb, _csrfb) = client_for(&app, "lib-b@example.org").await;
    let r2 = cb.get(app.url(&format!("/api/studio/attachments/{att_id}"))).send().await.expect("foreign");
    assert_eq!(r2.status().as_u16(), 404);
    let _ = a;
}

#[tokio::test]
async fn sync_conflict_and_encryption() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Standard aus: Conversations → 403.
    let r = c.get(app.url("/api/studio/conversations")).send().await.expect("list off");
    assert_eq!(r.status().as_u16(), 403);
    // Global aus → eigener Schalter an wird abgelehnt.
    let r = c.post(app.url("/api/studio/sync")).header("x-csrf-token", &csrf).json(&json!({"on": true})).send().await.expect("sync on");
    assert_eq!(r.status().as_u16(), 403);
    db::set_setting("studio_sync_global", "1");
    let r = c.post(app.url("/api/studio/sync")).header("x-csrf-token", &csrf).json(&json!({"on": true})).send().await.expect("sync on2");
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap_or_default());
    // Anlegen.
    let (st, v) = json_of(
        c.post(app.url("/api/studio/conversations"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"title": "Erster Chat", "messages": [{"role": "user", "content": "geheim-abc"}]}))
            .send()
            .await
            .expect("create conv"),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let cid = v["id"].as_str().expect("cid").to_string();
    let rev = v["rev"].as_i64().expect("rev");
    // Inhalt verschluesselt in DB.
    let enc = db::q1("SELECT content_enc FROM studio_messages WHERE conversation_id=?", &[&cid]).expect("msg").str("content_enc").to_string();
    assert!(!enc.contains("geheim-abc"), "Inhalt muss verschluesselt liegen");
    // Fortschreiben mit aktueller rev → ok, rev steigt.
    let (st2, v2) = json_of(
        c.post(app.url("/api/studio/conversations"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"id": cid, "rev": rev, "title": "Erster Chat", "messages": [{"role": "user", "content": "geheim-abc"}, {"role": "assistant", "content": "antwort"}]}))
            .send()
            .await
            .expect("update conv"),
    )
    .await;
    assert_eq!(st2, 200, "{v2}");
    assert_eq!(v2["rev"].as_i64().unwrap_or(0), rev + 1);
    // Alter Stand (alte rev) → 409 mit neuerem Stand, nichts überschrieben.
    let (st3, v3) = json_of(
        c.post(app.url("/api/studio/conversations"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"id": cid, "rev": rev, "title": "Alter Stand", "messages": []}))
            .send()
            .await
            .expect("conflict conv"),
    )
    .await;
    assert_eq!(st3, 409, "{v3}");
    assert_eq!(v3["conflict"], true);
    assert_eq!(v3["title"], "Erster Chat");
    assert_eq!(v3["messages"].as_array().map(|a| a.len()).unwrap_or(0), 2);
    // Suche über Titel + Löschen.
    let r = c.get(app.url("/api/studio/conversations?q=Erster")).send().await.expect("search");
    let (_s, v4) = json_of(r).await;
    assert_eq!(v4["data"].as_array().map(|a| a.len()).unwrap_or(0), 1);
    // Purge: alles weg + Abgleich aus.
    let r = c.post(app.url("/api/studio/conversations/purge")).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("purge");
    assert_eq!(r.status().as_u16(), 200);
    let r = c.get(app.url("/api/studio/conversations")).send().await.expect("after purge");
    assert_eq!(r.status().as_u16(), 403);
    db::set_setting("studio_sync_global", "0");
}

#[tokio::test]
async fn cast_expand_and_looks_team() {
    let _g = serial().await;
    let (app, _up, a, b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (st, ch) = json_of(
        c.post(app.url("/api/studio/cast"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"kind": "character", "name": "Anna", "description": "rote Haare, Sommersprossen", "refs": ["https://example.org/anna.png"]}))
            .send()
            .await
            .expect("cast"),
    )
    .await;
    assert_eq!(st, 200, "{ch}");
    let cast_id = ch["id"].as_str().expect("cast id").to_string();
    // Team für Looks.
    let tid = db::ex("INSERT INTO teams(name, slug, created_at) VALUES('Studio-Team', 'studio-team', ?)", &[&now()]);
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?, 'member', ?)", &[&tid, &a, &now()]);
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?, 'member', ?)", &[&tid, &b, &now()]);
    // Team-Look von A, sichtbar für B.
    let (st2, lk) = json_of(
        c.post(app.url("/api/studio/looks"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"name": "Golden Hour", "visibility": "team", "team_id": tid, "camera": "Dolly-in", "light": "warm"}))
            .send()
            .await
            .expect("look"),
    )
    .await;
    assert_eq!(st2, 200, "{lk}");
    let look_id = lk["id"].as_str().expect("look id").to_string();
    let (cb, _csrfb) = client_for(&app, "lib-b@example.org").await;
    let r = cb.get(app.url(&format!("/api/studio/looks/{look_id}"))).send().await.expect("team look");
    assert_eq!(r.status().as_u16(), 200);
    // Privater Look von A ist für B unsichtbar (404).
    let (_s3, priv_lk) = json_of(
        c.post(app.url("/api/studio/looks"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"name": "Privat", "visibility": "private", "camera": "Fix"}))
            .send()
            .await
            .expect("priv look"),
    )
    .await;
    let priv_id = priv_lk["id"].as_str().expect("priv id").to_string();
    let r = cb.get(app.url(&format!("/api/studio/looks/{priv_id}"))).send().await.expect("priv look foreign");
    assert_eq!(r.status().as_u16(), 404);
    // Fremde Besetzung 404.
    let r = cb.get(app.url("/api/studio/cast")).send().await.expect("cast fremd list");
    assert_eq!(r.status().as_u16(), 200);
    let (_s, list) = json_of(r).await;
    assert!(list["data"].as_array().is_some_and(|arr| arr.is_empty()), "fremde Besetzung darf nicht auftauchen: {list}");
    let _ = cast_id;
}

#[tokio::test]
async fn storyboard_render_retry_and_restart_no_double() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Storyboard mit zwei Aufnahmen (zweite schlägt zuerst fehl).
    let (st, board) = json_of(
        c.post(app.url("/api/studio/storyboards"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"title": "Testfilm", "parallel": true, "shots": [
                {"prompt": "Erste Aufnahme", "model": "studio/bild"},
                {"prompt": "Zweite __fail__ Aufnahme", "model": "studio/bild"},
            ]}))
            .send()
            .await
            .expect("board"),
    )
    .await;
    assert_eq!(st, 200, "{board}");
    let bid = board["id"].as_str().expect("bid").to_string();
    let shot2 = board["shots"].as_array().expect("shots")[1]["id"].as_str().expect("shot2").to_string();
    // Schätzung.
    let (sst, est) = json_of(
        c.post(app.url(&format!("/api/studio/storyboards/{bid}/estimate"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("estimate"),
    )
    .await;
    assert_eq!(sst, 200, "{est}");
    assert!(est["estimated_total"].as_f64().unwrap_or(0.0) > 0.0);
    // Render starten.
    let (rst, _rv) = json_of(
        c.post(app.url(&format!("/api/studio/storyboards/{bid}/render"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render"),
    )
    .await;
    assert_eq!(rst, 200);
    // Fortschritt pollen, bis die erste Aufnahme fertig und die zweite fehlgeschlagen ist.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        llmrouter::ext::studio::storyboard::tick(&app.state).await;
        let r = c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("progress");
        let (_s, pb) = json_of(r).await;
        let shots = pb["shots"].as_array().cloned().unwrap_or_default();
        let statuses: Vec<String> = shots.iter().map(|s| s["status"].as_str().unwrap_or("").to_string()).collect();
        if statuses.len() == 2 && statuses[0] == "done" && statuses[1] == "failed" {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("Storyboard nicht im Zielstand: {pb}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    // Fehlerhafte Aufnahme einzeln wiederholen – diesmal ohne __fail__ geht das nicht
    // über Prompt-Änderung; der Retry startet denselben Prompt erneut (Fake schlägt wieder fehl)
    // – wir prüfen nur, dass der Retry-Weg antwortet und die Aufnahme danach nicht „running“ hängt.
    let (tst, tv) = json_of(
        c.post(app.url(&format!("/api/studio/shots/{shot2}/retry"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("retry"),
    )
    .await;
    assert_eq!(tst, 200, "{tv}");
    assert!(matches!(tv["status"].as_str(), Some("running") | Some("pending") | Some("failed")), "{tv}");
    // Neustart-Simulation: advance erneut aufrufen startet keine Aufnahme doppelt
    // (Sperre per bedingtem UPDATE). Jobs im Fake zählen.
    let calls_before = MEDIA_CALLS.lock().expect("lock").len();
    let key = db::q1("SELECT * FROM api_keys WHERE user_id=(SELECT user_id FROM studio_storyboards WHERE id=?) AND name='Playground'", &[&bid]).expect("key");
    let user = db::q1("SELECT * FROM users WHERE id=(SELECT user_id FROM studio_storyboards WHERE id=?)", &[&bid]).expect("user");
    let _ = llmrouter::ext::studio::storyboard::advance(&app.state, &key, &user, &HeaderMap::new(), &bid).await;
    let calls_after = MEDIA_CALLS.lock().expect("lock").len();
    assert_eq!(calls_after, calls_before, "Neustart/advance darf keine Aufnahme doppelt starten");
}

#[tokio::test]
async fn batch_tiles_partial_errors() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (st, v) = json_of(
        c.post(app.url("/api/studio/batch"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"prompt": "Ein Fuchs", "variants": [
                {"model": "studio/bild", "seed": 11},
                {"model": "studio/bild", "seed": 22},
                {"model": "gibt/es-nicht", "seed": 33},
            ]}))
            .send()
            .await
            .expect("batch"),
    )
    .await;
    assert_eq!(st, 201, "{v}");
    let tiles = v["tiles"].as_array().expect("tiles");
    assert_eq!(tiles.len(), 3, "{v}");
    assert!(tiles[0]["job_id"].as_str().is_some_and(|s| s.starts_with("gen_")), "{v}");
    assert!(tiles[1]["job_id"].as_str().is_some_and(|s| s.starts_with("gen_")), "{v}");
    assert!(tiles[2]["error"]["message"].as_str().is_some_and(|m| !m.is_empty()), "{v}");
    assert!(v["estimated_total"].as_f64().unwrap_or(0.0) > 0.0, "{v}");
}

#[tokio::test]
async fn artifacts_headers_exact() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (st, art) = json_of(
        c.post(app.url("/api/studio/artifacts"))
            .header("x-csrf-token", &csrf)
            .json(&json!({"kind": "html", "title": "Seite", "content": "<html><body>Hallo</body></html>"}))
            .send()
            .await
            .expect("artifact"),
    )
    .await;
    assert_eq!(st, 200, "{art}");
    let aid = art["id"].as_str().expect("aid").to_string();
    let r = c.get(app.url(&format!("/api/studio/artifact/{aid}"))).send().await.expect("serve");
    assert_eq!(r.status().as_u16(), 200);
    let csp = r.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(csp.contains("default-src 'none'"), "CSP {csp}");
    assert!(csp.contains("connect-src 'none'"), "CSP {csp}");
    assert!(csp.contains("sandbox allow-scripts"), "CSP {csp}");
    assert!(!csp.contains("allow-same-origin"), "CSP darf kein allow-same-origin enthalten: {csp}");
    assert_eq!(r.headers().get("x-frame-options").and_then(|v| v.to_str().ok()), Some("SAMEORIGIN"));
    assert_eq!(r.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()), Some("nosniff"));
    let body = r.text().await.unwrap_or_default();
    assert!(body.contains("Hallo"));
    // Fremder Nutzer → 404.
    let (cb, _csrfb) = client_for(&app, "lib-b@example.org").await;
    let r2 = cb.get(app.url(&format!("/api/studio/artifact/{aid}"))).send().await.expect("foreign artifact");
    assert_eq!(r2.status().as_u16(), 404);
    // Ohne Sitzung → 401.
    let anon = app.new_client(false);
    let r3 = anon.get(app.url(&format!("/api/studio/artifact/{aid}"))).send().await.expect("anon artifact");
    assert_eq!(r3.status().as_u16(), 401);
}

#[tokio::test]
async fn assets_upload_and_foreign_404() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let (ct, body) = multipart("bild.png", &png);
    let r = c.post(app.url("/api/studio/assets")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("asset upload");
    let (st, v) = json_of(r).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["kind"], "image");
    let aid = v["id"].as_str().expect("aid").to_string();
    // Liste enthält das Asset; fremder Nutzer sieht es nicht.
    let r = c.get(app.url("/api/studio/assets")).send().await.expect("assets list");
    let (_s, list) = json_of(r).await;
    assert!(list["data"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == aid)), "{list}");
    let (cb, _csrfb) = client_for(&app, "lib-b@example.org").await;
    let r2 = cb.get(app.url(&format!("/api/studio/assets/{aid}"))).send().await.expect("foreign asset");
    assert_eq!(r2.status().as_u16(), 404);
    // Inhalt ausliefern (nur eigener).
    let r3 = c.get(app.url(&format!("/api/studio/assets/{aid}/content"))).send().await.expect("asset content");
    assert_eq!(r3.status().as_u16(), 200);
    assert_eq!(r3.headers().get("content-type").and_then(|v| v.to_str().ok()), Some("image/png"));
    let bytes = r3.bytes().await.expect("bytes");
    assert_eq!(bytes.len(), png.len());
}


fn flate_pdf(text: &str) -> Vec<u8> {
    use std::io::Write;
    // Minimaler, echt Flate-komprimierter PDF-Strom ( lopdf muss ihn dekomprimieren ).
    let content = format!("BT /F1 24 Tf 72 720 Td ({text}) Tj ET");
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(content.as_bytes()).expect("flate");
    let data = enc.finish().expect("flate finish");
    let mut pdf: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    let push = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, s: &str| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(s.as_bytes());
    };
    pdf.extend_from_slice(b"%PDF-1.4\n");
    push(&mut pdf, &mut offsets, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    push(&mut pdf, &mut offsets, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    push(&mut pdf, &mut offsets, "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n");
    offsets.push(pdf.len());
    pdf.extend_from_slice(format!("4 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n", data.len()).as_bytes());
    pdf.extend_from_slice(&data);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    push(&mut pdf, &mut offsets, "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
    let xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for o in &offsets {
        pdf.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
    pdf
}

#[tokio::test]
async fn fix6_flate_pdf_text_extracted() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let pdf = flate_pdf("Hallo Flate Welt");
    let (ct, body) = multipart("doc.pdf", &pdf);
    let r = c.post(app.url("/api/studio/attachments")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("pdf upload");
    let (st, v) = json_of(r).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["kind"], "pdf", "{v}");
    assert_eq!(v["has_text"], true, "echtes Flate-PDF muss Text liefern: {v}");
    let att_id = v["id"].as_str().expect("att").to_string();
    let row = db::q1("SELECT text_out FROM studio_attachments WHERE id=?", &[&att_id]).expect("att row");
    assert!(row.str("text_out").contains("Hallo Flate Welt"), "text_out: {}", row.str("text_out"));
}

#[tokio::test]
async fn fix7_unknown_binary_rejected_and_audio_accepted() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Zufalls-Binärdaten (kein bekannter Typ) → 400 statt "Inhalt als Anlage dabei".
    let junk: Vec<u8> = (0u32..512).map(|i| ((i * 37 + 11) % 251) as u8).collect();
    let (ct, body) = multipart("junk.bin", &junk);
    let r = c.post(app.url("/api/studio/attachments")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("junk");
    assert_eq!(r.status().as_u16(), 400, "unbekannte Binärdatei muss abgelehnt werden");
    // Audio (MP3-Magic) wird als Anhang angenommen, has_text=false.
    let mut mp3: Vec<u8> = b"ID3".to_vec();
    mp3.extend_from_slice(&[0u8; 64]);
    let (ct2, body2) = multipart("ton.mp3", &mp3);
    let r2 = c.post(app.url("/api/studio/attachments")).header("x-csrf-token", &csrf).header("content-type", ct2).body(body2).send().await.expect("audio");
    let (st2, v2) = json_of(r2).await;
    assert_eq!(st2, 201, "{v2}");
    assert_eq!(v2["kind"], "audio", "{v2}");
    assert_eq!(v2["has_text"], false, "{v2}");
    assert_eq!(v2["mime"], "audio/mpeg", "{v2}");
}

#[tokio::test]
async fn fix9_foreign_shot_id_not_overwritten() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (ca, csrfa) = client_for(&app, "lib-a@example.org").await;
    let (cb, csrfb) = client_for(&app, "lib-b@example.org").await;
    let (_s, board_a) = json_of(ca.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrfa)
        .json(&json!({"title": "A-Film", "shots": [{"prompt": "A Szene", "model": "studio/bild"}]}))
        .send().await.expect("board a")).await;
    let shot_a = board_a["shots"].as_array().expect("shots a")[0]["id"].as_str().expect("shot a").to_string();
    let (_s2, board_b) = json_of(cb.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrfb)
        .json(&json!({"title": "B-Film", "shots": [{"prompt": "B Szene", "model": "studio/bild"}]}))
        .send().await.expect("board b")).await;
    let bid_b = board_b["id"].as_str().expect("bid b").to_string();
    // B versucht, die fremde Aufnahme-ID zu übernehmen (INSERT OR REPLACE-Bug).
    let (st3, v3) = json_of(cb.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrfb)
        .json(&json!({"id": bid_b, "title": "B-Film", "shots": [{"id": shot_a, "prompt": "ÜBERSCHRIEBEN", "model": "studio/bild"}]}))
        .send().await.expect("foreign overwrite")).await;
    assert_eq!(st3, 200, "{v3}");
    // A-Aufnahme unverändert.
    let (_s4, after) = json_of(ca.get(app.url(&format!("/api/studio/storyboards/{}", board_a["id"].as_str().expect("bid a")))).send().await.expect("get a")).await;
    let shots_a = after["shots"].as_array().expect("shots");
    assert_eq!(shots_a.len(), 1, "{after}");
    assert_eq!(shots_a[0]["prompt"], "A Szene", "fremde Aufnahme darf nicht überschrieben werden: {after}");
    // B hat eine NEUE Aufnahme (nicht die fremde ID).
    let shots_b = v3["shots"].as_array().expect("shots b");
    assert!(shots_b.iter().all(|s| s["id"] != shot_a), "B darf die fremde ID nicht bekommen: {v3}");
}

#[tokio::test]
async fn fix10_done_shot_not_repaid_on_edit() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (_s, board) = json_of(c.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrf)
        .json(&json!({"title": "Film", "parallel": true, "shots": [{"prompt": "Fertige Szene", "model": "studio/bild"}]}))
        .send().await.expect("board")).await;
    let bid = board["id"].as_str().expect("bid").to_string();
    let shot_id = board["shots"].as_array().expect("shots")[0]["id"].as_str().expect("shot").to_string();
    let _ = json_of(c.post(app.url(&format!("/api/studio/storyboards/{bid}/render"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render")).await;
    // Warten bis done.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        llmrouter::ext::studio::storyboard::tick(&app.state).await;
        let (_ps, pb) = json_of(c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("progress")).await;
        if pb["shots"].as_array().is_some_and(|a| a.first().is_some_and(|s| s["status"] == "done")) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "Render nicht fertig: {pb}");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let calls_before = MEDIA_CALLS.lock().expect("lock").len();
    // Bearbeiten ohne Änderung (gleicher Prompt/Modell) → Aufnahme bleibt done, kein neuer Start.
    let (st2, v2) = json_of(c.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrf)
        .json(&json!({"id": bid, "title": "Film umbenannt", "shots": [{"id": shot_id, "prompt": "Fertige Szene", "model": "studio/bild"}]}))
        .send().await.expect("edit")).await;
    assert_eq!(st2, 200, "{v2}");
    assert_eq!(v2["shots"].as_array().expect("shots")[0]["status"], "done", "fertige Aufnahme muss fertig bleiben: {v2}");
    let _ = json_of(c.post(app.url(&format!("/api/studio/storyboards/{bid}/render"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render2")).await;
    let calls_after = MEDIA_CALLS.lock().expect("lock").len();
    assert_eq!(calls_after, calls_before, "fertige Aufnahme darf beim Re-Render nicht erneut bezahlt werden");
    // Board-Status nie "rendering" ohne laufende/wartende Aufnahme (Punkt 14).
    llmrouter::ext::studio::storyboard::tick(&app.state).await;
    let (_s3, pb) = json_of(c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("progress2")).await;
    assert_ne!(pb["status"], "rendering", "done-Board darf nicht auf rendering stehen: {pb}");
}

#[tokio::test]
async fn fix13_chain_video_needs_frame() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Kette: erste Aufnahme erzeugt ein VIDEO (Fake via VIDEO-Marker) → zweite braucht ein Bild.
    let (_s, board) = json_of(c.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrf)
        .json(&json!({"title": "Kette", "chain": true, "shots": [
            {"prompt": "VIDEO Flug", "model": "studio/bild"},
            {"prompt": "Weiterflug", "model": "studio/bild"},
        ]}))
        .send().await.expect("board")).await;
    let bid = board["id"].as_str().expect("bid").to_string();
    let shot2 = board["shots"].as_array().expect("shots")[1]["id"].as_str().expect("shot2").to_string();
    let _ = json_of(c.post(app.url(&format!("/api/studio/storyboards/{bid}/render"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render")).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        llmrouter::ext::studio::storyboard::tick(&app.state).await;
        let (_ps, pb) = json_of(c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("progress")).await;
        let shots = pb["shots"].as_array().cloned().unwrap_or_default();
        if shots.len() == 2 && shots[1]["status"] == "needs_frame" {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "needs_frame nicht erreicht: {pb}");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_ne!(pb_board_status(&c, &app, &bid).await, "rendering", "Kette mit needs_frame darf nicht rendering bleiben");
    // Bild-Upload als Asset, dann Frame setzen → Aufnahme läuft weiter.
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let (ct, body) = multipart("frame.png", &png);
    let (ast, av) = json_of(c.post(app.url("/api/studio/assets")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("asset upload")).await;
    assert_eq!(ast, 201, "{av}");
    let asset_ref = av["ref"].as_str().expect("asset ref").to_string();
    let (fst, fv) = json_of(c.post(app.url(&format!("/api/studio/shots/{shot2}/frame"))).header("x-csrf-token", &csrf)
        .json(&json!({"ref": asset_ref})).send().await.expect("set frame")).await;
    assert_eq!(fst, 200, "{fv}");
    assert_ne!(fv["status"], "needs_frame", "{fv}");
}

async fn pb_board_status(c: &reqwest::Client, app: &TestApp, bid: &str) -> String {
    llmrouter::ext::studio::storyboard::tick(&app.state).await;
    let (_s, v) = json_of(c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("progress status")).await;
    v["status"].as_str().unwrap_or("").to_string()
}

#[tokio::test]
async fn fix15_shot_compiler_no_german_hints_no_unknown_params() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Look anlegen.
    let (_ls, look) = json_of(c.post(app.url("/api/studio/looks")).header("x-csrf-token", &csrf)
        .json(&json!({"name": "Testlook", "visibility": "private", "camera": "push_in", "light": "golden hour", "movement": "slow dolly"}))
        .send().await.expect("look")).await;
    let look_id = look["id"].as_str().expect("look id").to_string();
    let (_s, board) = json_of(c.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrf)
        .json(&json!({"title": "Compiler", "shots": [{"prompt": "Ein Berg", "model": "studio/bild", "shot": {"subject": "Ein Berg", "camera_move": "push_in", "light": "golden hour"}, "look_id": look_id}]}))
        .send().await.expect("board")).await;
    // shot/look_id kommen zurück (beide Richtungen).
    let sh0 = &board["shots"].as_array().expect("shots")[0];
    assert!(sh0.get("shot").is_some() && !sh0["shot"].is_null(), "shot muss zurückkommen: {sh0}");
    assert_eq!(sh0["look_id"], look_id, "{sh0}");
    let bid = board["id"].as_str().expect("bid").to_string();
    let _ = json_of(c.post(app.url(&format!("/api/studio/storyboards/{bid}/render"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render")).await;
    // Warten bis der Fake den Auftrag bekam.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if MEDIA_BODIES.lock().expect("lock").iter().any(|b| b.to_string().contains("Ein Berg")) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "Fake sah keinen Auftrag");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let body0 = MEDIA_BODIES.lock().expect("lock").iter().find(|b| b.to_string().contains("Ein Berg")).cloned().expect("body");
    let sent = body0.to_string();
    assert!(!sent.contains("Kamera:"), "kein deutscher Kamera-Hinweis-Text: {sent}");
    assert!(!sent.contains("\"camera\":"), "camera darf kein unbekannter Parameter sein: {sent}");
    assert!(!sent.contains("\"look_id\":"), "look_id darf nicht an den Anbieter gehen: {sent}");
}

#[tokio::test]
async fn fix16_batch_seed_only_if_known_and_over_four_rejected() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // 5 Varianten → 400 (nicht abschneiden).
    let variants: Vec<Value> = (0..5).map(|i| json!({"model": "studio/bild", "seed": i})).collect();
    let (st, v) = json_of(c.post(app.url("/api/studio/batch")).header("x-csrf-token", &csrf)
        .json(&json!({"prompt": "Fuchs", "variants": variants})).send().await.expect("batch5")).await;
    assert_eq!(st, 400, "{v}");
    // media_kind je Kachel vorhanden.
    let (st2, v2) = json_of(c.post(app.url("/api/studio/batch")).header("x-csrf-token", &csrf)
        .json(&json!({"prompt": "Fuchs", "variants": [{"model": "studio/bild", "seed": 11}]}))
        .send().await.expect("batch1")).await;
    assert_eq!(st2, 201, "{v2}");
    assert_eq!(v2["tiles"].as_array().expect("tiles")[0]["media_kind"], "image", "{v2}");
}

#[tokio::test]
async fn fix20_21_run_encrypted_and_node_scoped_interrupt() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    let run_id = llmrouter::ext::studio::runs::create_run(a, 0, "studio/chat", &json!([{"role": "user", "content": "Hallo"}]), &[], 8, None, None);
    let _ = &app;
    // messages_enc ist verschlüsselt (kein Klartext), events payload_enc ebenso.
    let row = db::q1("SELECT messages_enc, node_id FROM studio_runs WHERE id=?", &[&run_id]).expect("run row");
    assert!(!row.str("messages_enc").contains("Hallo"), "Verlauf muss verschlüsselt liegen");
    assert!(!row.str("node_id").is_empty());
    // Fremder Knoten: node_id umschreiben → mark_interrupted darf ihn NICHT anfassen.
    db::ex("UPDATE studio_runs SET node_id='other-node', status='running' WHERE id=?", &[&run_id]);
    llmrouter::ext::studio::runs::mark_interrupted_on_start();
    let after = db::q1("SELECT status FROM studio_runs WHERE id=?", &[&run_id]).expect("run after");
    assert_eq!(after.str("status"), "running", "fremder Knoten-Lauf muss unberührt bleiben");
}

#[tokio::test]
async fn fix22_thumb_generated_and_cleaned() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    // Größeres PNG über den fal-Fake erzeugen? Einfach: Upload eines echten PNGs via /assets.
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let (ct, body) = multipart("thumb.png", &png);
    let (st, v) = json_of(c.post(app.url("/api/studio/assets")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("asset")).await;
    assert_eq!(st, 201, "{v}");
    let aid = v["id"].as_str().expect("aid").to_string();
    assert!(v["thumb_url"].as_str().is_some_and(|u| u.contains("/thumb")), "{v}");
    let r = c.get(app.url(&format!("/api/studio/assets/{aid}/thumb"))).send().await.expect("thumb");
    assert_eq!(r.status().as_u16(), 200);
    let ctype = r.headers().get("content-type").and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    assert!(ctype == "image/webp" || ctype == "image/jpeg", "echtes Vorschaubild nötig, war {ctype}");
    assert_ne!(r.headers().get("x-studio-thumb").and_then(|h| h.to_str().ok()), Some("original"), "kein Original mehr");
    // Löschen räumt die Vorschaudatei mit auf.
    let tp = llmrouter::ext::studio::library::thumb_path(&aid);
    let jpg = tp.with_extension("jpg");
    assert!(tp.exists() || jpg.exists(), "Vorschaudatei muss zwischengespeichert sein");
    let _ = c.delete(app.url(&format!("/api/studio/assets/{aid}"))).header("x-csrf-token", &csrf).send().await.expect("delete asset");
    assert!(!tp.exists() && !jpg.exists(), "Vorschaubild muss mit gelöscht werden");
}

#[tokio::test]
async fn fix23_mermaid_embedded_strict() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (st, art) = json_of(c.post(app.url("/api/studio/artifacts")).header("x-csrf-token", &csrf)
        .json(&json!({"kind": "mermaid", "title": "Diagramm", "content": "graph TD; A-->B;"}))
        .send().await.expect("artifact")).await;
    assert_eq!(st, 200, "{art}");
    assert!(art["id"].as_str().is_some_and(|s| !s.is_empty()), "{art}");
    let aid = art["id"].as_str().expect("aid").to_string();
    let r = c.get(app.url(&format!("/api/studio/artifact/{aid}"))).send().await.expect("serve");
    assert_eq!(r.status().as_u16(), 200);
    // Rahmbar von der eigenen Seite (Zusatz 9).
    assert_eq!(r.headers().get("x-frame-options").and_then(|v| v.to_str().ok()), Some("SAMEORIGIN"));
    let csp = r.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(csp.contains("frame-ancestors 'self'"), "CSP {csp}");
    assert!(!csp.contains("allow-same-origin"), "CSP {csp}");
    let body = r.text().await.unwrap_or_default();
    assert!(body.contains("mermaid.initialize"), "Bibliothek muss eingebettet sein");
    assert!(body.contains("securityLevel"), "strict einstellen");
    assert!(body.contains("graph TD"), "Quelltext muss im Dokument stehen");
}

#[tokio::test]
async fn fix24_admin_studio_settings_page() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    // Admin-Nutzer (role admin) für die Seite.
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&a]);
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let r = c.get(app.url("/admin/studio")).send().await.expect("admin page");
    let st = r.status().as_u16();
    let html = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "Admin-Seite muss laden");
    assert!(html.contains("sync_global") && html.contains("confirm_usd"), "Felder fehlen: {}", &html[..html.len().min(800)]);
    // Speichern über das Formular (CSRF im Formular-Feld).
    let form = [("csrf", csrf.as_str()), ("sync_global", "1"), ("confirm_usd", "0.75"), ("sync_retention_days", "14"), ("run_retention_days", "45"), ("max_run_cost_usd", "")];
    let r2 = c.post(app.url("/admin/studio/settings")).form(&form).send().await.expect("settings save");
    assert_eq!(r2.status().as_u16(), 303, "Speichern muss redirecten");
    assert_eq!(db::get_setting("studio_sync_global"), "1");
    assert_eq!(llmrouter::ext::studio::runs::confirm_threshold(), 0.75);
    db::set_setting("studio_sync_global", "0");
    db::set_setting("studio_confirm_usd", "");
    db::ex("UPDATE users SET role='user' WHERE id=?", &[&a]);
}

#[tokio::test]
async fn fix_contract_addenda_data_runs_settings_wh() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    db::set_setting("studio_sync_global", "1");
    let _ = c.post(app.url("/api/studio/sync")).header("x-csrf-token", &csrf).json(&json!({"on": true})).send().await.expect("sync on");
    // (1) data + client-id + leere messages erlaubt.
    let (st, v) = json_of(c.post(app.url("/api/studio/conversations")).header("x-csrf-token", &csrf)
        .json(&json!({"id": "mein-chat-123", "title": "Mit Daten", "messages": [], "data": {"foo": "bar", "n": 3}}))
        .send().await.expect("create data conv")).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["id"], "mein-chat-123", "{v}");
    assert_eq!(v["data"]["foo"], "bar", "{v}");
    let rev = v["rev"].as_i64().expect("rev");
    // Ungültige client-id → 400.
    let (st_bad, _vb) = json_of(c.post(app.url("/api/studio/conversations")).header("x-csrf-token", &csrf)
        .json(&json!({"id": "x", "title": "Schlecht", "messages": [], "data": {}}))
        .send().await.expect("bad id")).await;
    assert_eq!(st_bad, 400);
    // Fortschreiben + alter Stand → 409 enthält data.
    let (_s2, v2) = json_of(c.post(app.url("/api/studio/conversations")).header("x-csrf-token", &csrf)
        .json(&json!({"id": "mein-chat-123", "rev": rev, "title": "Mit Daten 2", "messages": [{"role": "user", "content": "hi"}], "data": {"foo": "neu"}}))
        .send().await.expect("update data")).await;
    assert_eq!(v2["data"]["foo"], "neu", "{v2}");
    let (st3, v3) = json_of(c.post(app.url("/api/studio/conversations")).header("x-csrf-token", &csrf)
        .json(&json!({"id": "mein-chat-123", "rev": rev, "title": "Alt", "messages": [], "data": {"foo": "alt"}}))
        .send().await.expect("conflict data")).await;
    assert_eq!(st3, 409, "{v3}");
    assert_eq!(v3["data"]["foo"], "neu", "409 muss den neueren data-Stand enthalten: {v3}");
    // (2) runs?active=1 Form.
    let r = c.get(app.url("/api/studio/runs?active=1")).send().await.expect("active runs");
    let (st4, v4) = json_of(r).await;
    assert_eq!(st4, 200, "{v4}");
    assert!(v4["data"].is_array(), "{v4}");
    // (4) settings Form.
    let r = c.get(app.url("/api/studio/settings")).send().await.expect("settings");
    let (st5, v5) = json_of(r).await;
    assert_eq!(st5, 200, "{v5}");
    assert!(v5["sync"].is_object() && v5.get("confirm_usd").is_some() && v5.get("max_run_cost_usd").is_some(), "{v5}");
    assert!(v5.get("speech_model").is_some() && v5.get("transcription_model").is_some(), "{v5}");
    db::set_setting("studio_sync_global", "0");
}


const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
    0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

/// Einen Auftrag über die Studio-Adresse starten und bis zum Ende abwarten.
async fn render(c: &reqwest::Client, app: &TestApp, csrf: &str, body: Value) -> Value {
    let (st, mut j) = json_of(c.post(app.url("/api/studio/media")).header("x-csrf-token", csrf).json(&body).send().await.expect("start")).await;
    assert_eq!(st, 201, "{j}");
    let id = j["id"].as_str().expect("id").to_string();
    for _ in 0..80 {
        if ["completed", "failed"].contains(&j["status"].as_str().unwrap_or("")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        j = json_of(c.get(app.url(&format!("/api/studio/media/{id}"))).send().await.expect("get")).await.1;
    }
    j
}

/// Hochgeladenes und Erzeugtes taugt als Eingabe; Gelöschtes bleibt weg; Dateien kommen auch in Teilen.
#[tokio::test]
async fn library_items_work_as_inputs_and_stay_deleted() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let (ct, body) = multipart("start.png", PNG);
    let (_s, up) = json_of(c.post(app.url("/api/studio/assets")).header("x-csrf-token", &csrf).header("content-type", ct).body(body).send().await.expect("up")).await;
    MEDIA_BODIES.lock().expect("lock").clear();
    let j = render(&c, &app, &csrf, json!({"model": "studio/bild", "prompt": "Fuchs", "inputs": [{"role": "reference", "url": up["ref"]}]})).await;
    assert_eq!(j["status"], "completed", "{j}");
    let sent = MEDIA_BODIES.lock().expect("lock").last().cloned().unwrap_or(Value::Null);
    assert!(sent.to_string().contains("image_url"), "Eingabebild fehlt beim Anbieter: {sent}");
    // Inhalt in Teilen (Springen im Video)
    let url = j["content_urls"][0].as_str().expect("content_url").to_string();
    let r = c.get(app.url(&url)).header("range", "bytes=1-3").send().await.expect("range");
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().await.expect("bytes").as_ref(), b"PNG");
    // Erscheint in der Mediathek, gelöscht kommt es nicht wieder.
    let list = |c: reqwest::Client, u: String| async move { json_of(c.get(u).send().await.expect("list")).await.1 };
    let l = list(c.clone(), app.url("/api/studio/assets?q=Fuchs")).await;
    let aid = l["data"].as_array().unwrap().iter().find(|x| x["job_id"] == j["id"]).expect("in der Mediathek")["id"].as_str().unwrap().to_string();
    let r = c.delete(app.url(&format!("/api/studio/assets/{aid}"))).header("x-csrf-token", &csrf).send().await.expect("del");
    assert_eq!(r.status().as_u16(), 200);
    let l = list(c.clone(), app.url("/api/studio/assets?q=Fuchs")).await;
    assert!(!l["data"].as_array().unwrap().iter().any(|x| x["job_id"] == j["id"]), "{l}");
    // Fremde Eingabe: ablehnen, nicht weglassen.
    let (cb, csrfb) = client_for(&app, "lib-b@example.org").await;
    let n = MEDIA_BODIES.lock().expect("lock").len();
    let (st, v) = json_of(cb.post(app.url("/api/studio/media")).header("x-csrf-token", &csrfb).json(&json!({"model": "studio/bild", "prompt": "x", "inputs": [{"role": "reference", "url": up["ref"]}]})).send().await.expect("fremd")).await;
    assert_eq!((st, MEDIA_BODIES.lock().expect("lock").len()), (404, n), "{v}");
}

/// Aufbewahrung: Benutztes und Favoriten bleiben, der Rest geht.
#[tokio::test]
async fn retention_keeps_what_is_used() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let used = render(&c, &app, &csrf, json!({"model": "studio/bild", "prompt": "bleibt"})).await["id"].as_str().unwrap().to_string();
    let gone = render(&c, &app, &csrf, json!({"model": "studio/bild", "prompt": "geht"})).await["id"].as_str().unwrap().to_string();
    let (st, v) = json_of(c.post(app.url("/api/studio/cast")).header("x-csrf-token", &csrf).json(&json!({"kind": "prop", "name": "Rad", "refs": [format!("{used}/content/0")]})).send().await.expect("cast")).await;
    assert_eq!(st, 200, "{v}");
    db::ex("UPDATE genmedia_outputs SET created_at=1 WHERE job_id IN (?,?)", &[&used, &gone]);
    llmrouter::ext::genmedia::store::cleanup_expired();
    let left = |id: &str| llmrouter::ext::genmedia::store::copied_outputs(id).len();
    assert_eq!((left(&used), left(&gone)), (1, 0));
    // Doppelter Name und fremdes Bild werden abgelehnt.
    for (name, rf) in [("rad", "https://example.org/a.png"), ("Neu", "gen_fremd/content/0")] {
        let (st, _) = json_of(c.post(app.url("/api/studio/cast")).header("x-csrf-token", &csrf).json(&json!({"kind": "prop", "name": name, "refs": [rf]})).send().await.expect("cast")).await;
        assert_eq!(st, 400, "{name}");
    }
}

/// Lange deutsche Texte: Die Probe darf mitten in einem Umlaut enden.
#[tokio::test]
async fn long_text_with_umlaut_at_probe_end() {
    let _g = serial().await;
    let _s = setup().await;
    let t = format!("{}ü und weiter", "a".repeat(4095));
    assert_eq!(llmrouter::ext::studio::attachments::sniff(t.as_bytes()), "text/plain");
    assert_eq!(llmrouter::ext::studio::attachments::sniff(b"abc\xff\xfe\xfd"), "application/octet-stream");
}

/// Kann ein Modell kein Startbild, wird die Kette vor der ersten Zahlung abgelehnt.
#[tokio::test]
async fn chain_with_unfit_model_is_refused_before_paying() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    db::ex("UPDATE routes SET media_pricing=REPLACE(media_pricing,'start_frame','mask') WHERE model_id=(SELECT id FROM models WHERE slug='studio/bild')", &[]);
    llmrouter::core::reset_caches();
    let shots = json!([{"prompt": "Eins", "model": "studio/bild"}, {"prompt": "Zwei", "model": "studio/bild"}]);
    let (_s, b) = json_of(c.post(app.url("/api/studio/storyboards")).header("x-csrf-token", &csrf).json(&json!({"title": "K", "chain": true, "shots": shots})).send().await.expect("board")).await;
    let n = MEDIA_CALLS.lock().expect("lock").len();
    let url = app.url(&format!("/api/studio/storyboards/{}/render", b["id"].as_str().expect("id")));
    let (st, v) = json_of(c.post(url).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("render")).await;
    assert_eq!((st, MEDIA_CALLS.lock().expect("lock").len()), (400, n), "{v}");
}

/// Eigene Dateien zählen zum Speicher-Kontingent, Artefakte sind je Nutzer begrenzt, Sammlungsnamen gekürzt.
#[tokio::test]
async fn uploads_and_artifacts_are_limited() {
    use llmrouter::ext::{genmedia::store, studio::{artifacts, assets}};
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let uid = db::q1("SELECT id FROM users WHERE email='lib-a@example.org'", &[]).expect("user").i64("id");
    let png = |n: usize| [b"\x89PNG\r\n\x1a\n".to_vec(), vec![0u8; n]].concat();
    db::set_setting("genmedia_storage_mb", "1");
    let free = store::storage_limit_bytes() - store::user_storage_bytes(uid);
    let first = assets::store_asset(uid, "a.png", &png(600_000), "upload").expect("passt");
    assert!(store::user_storage_bytes(uid) >= 600_000 && free > 600_000);
    assert_eq!(assets::store_asset(uid, "b.png", &png(600_000), "upload").err().map(|e| e.0), Some(429));
    db::set_setting("genmedia_storage_mb", "");
    let r = c.patch(app.url(&format!("/api/studio/assets/{}", first.str("id")))).header("x-csrf-token", &csrf).json(&json!({"collection": "x".repeat(5000)})).send().await.expect("patch");
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(db::q1("SELECT length(collection) n FROM studio_assets WHERE id=?", &[&first.str("id")]).expect("a").i64("n"), 200);
    let mut last = String::new();
    for i in 0..artifacts::MAX_PER_USER + 5 {
        last = artifacts::upsert(uid, &json!({"kind": "html", "content": format!("<p>{i}</p>")})).expect("art").str("id").to_string();
    }
    let n = db::q1("SELECT COUNT(*) n FROM studio_artifacts WHERE user_id=?", &[&uid]).expect("n").i64("n");
    assert_eq!(n, artifacts::MAX_PER_USER);
    assert!(artifacts::own_artifact(uid, &last).is_some(), "das neueste bleibt");
}

/// Besetzung, Looks, Storyboards und Chats wachsen nicht unbegrenzt; Vorhandenes lässt sich weiter ändern.
#[tokio::test]
async fn studio_rows_and_chats_are_limited() {
    use llmrouter::ext::studio::{cast, looks, storyboard, syncdata};
    let _g = serial().await;
    let (_app, _up, uid, _b) = setup().await;
    for t in ["studio_cast", "studio_looks", "studio_storyboards", "studio_conversations"] {
        db::ex(&format!("DELETE FROM {t} WHERE user_id=?"), &[&uid]);
    }
    for i in 0..cast::MAX_PER_USER {
        db::ex("INSERT INTO studio_cast(id,user_id,name) VALUES(?,?,?)", &[&format!("cast_l{i}"), &uid, &format!("n{i}")]);
        db::ex("INSERT INTO studio_looks(id,user_id,name) VALUES(?,?,'n')", &[&format!("look_l{i}"), &uid]);
        db::ex("INSERT INTO studio_storyboards(id,user_id) VALUES(?,?)", &[&format!("sb_l{i}"), &uid]);
    }
    assert!(cast::upsert(uid, &json!({"name": "neu"})).is_err() && cast::upsert(uid, &json!({"id": "cast_l1", "name": "anders"})).is_ok());
    assert!(looks::upsert(uid, &json!({"name": "neu"})).is_err() && looks::upsert(uid, &json!({"id": "look_l1", "name": "anders"})).is_ok());
    assert!(storyboard::upsert_board(uid, &json!({"title": "neu"})).is_err() && storyboard::upsert_board(uid, &json!({"id": "sb_l1", "title": "anders"})).is_ok());
    // Zu große Aufnahme: nichts wird gespeichert, auch der Titel nicht.
    for shot in [json!({"params": {"x": "y".repeat(30_000)}}), json!({"start_ref": format!("https://example.org/{}", "a".repeat(5000))})] {
        assert!(storyboard::upsert_board(uid, &json!({"id": "sb_l1", "title": "kaputt", "shots": [shot]})).is_err());
    }
    assert_eq!(storyboard::own_board(uid, "sb_l1").expect("board").str("title"), "anders");
    // Chats: je Unterhaltung und insgesamt
    let msg = |n: usize| json!([{"role": "user", "content": "x".repeat(n)}]);
    assert!(syncdata::upsert_conv(uid, &json!({"messages": msg(4_100_000)})).is_err());
    let (row, _) = syncdata::upsert_conv(uid, &json!({"messages": msg(1000), "data": {"a": "b".repeat(500)}})).expect("passt");
    let size = row.i64("bytes");
    assert!((1500..1700).contains(&size), "{size}");
    // Ohne `data` bleibt das gespeicherte erhalten und zählt weiter.
    let (row, _) = syncdata::upsert_conv(uid, &json!({"id": row.str("id"), "rev": 1, "messages": msg(1000)})).expect("ändern");
    assert_eq!(row.i64("bytes"), size);
    db::ex("INSERT INTO studio_conversations(id,user_id,bytes) VALUES('conv_big',?,?)", &[&uid, &(syncdata::MAX_USER_BYTES - 2000)]);
    assert!(syncdata::upsert_conv(uid, &json!({"messages": msg(1000)})).is_err());
    assert!(syncdata::upsert_conv(uid, &json!({"id": row.str("id"), "rev": 2, "messages": msg(1100)})).is_ok());
    for t in ["studio_cast", "studio_looks", "studio_storyboards", "studio_conversations"] {
        db::ex(&format!("DELETE FROM {t} WHERE user_id=?"), &[&uid]);
    }
}

/// `progress` liest nur. Weiter geht es im Kontext des Starts; ist dessen Endpoint weg, startet nichts mehr.
#[tokio::test]
async fn storyboard_keeps_its_endpoint_and_get_starts_nothing() {
    use llmrouter::ext::studio::storyboard;
    let _g = serial().await;
    let (app, _up, uid, _b) = setup().await;
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    db::ex("UPDATE studio_storyboards SET status='partial' WHERE status='rendering'", &[]);
    db::ex("DELETE FROM endpoints WHERE slug='sbep'", &[]);
    db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('sbep','SB','127.0.0.1','',1,1,0,0,0)", &[]);
    llmrouter::core::endpoints::invalidate();
    let post = async |path: String, body: Value| json_of(c.post(app.url(&path)).header("x-csrf-token", &csrf).json(&body).send().await.expect("post")).await;
    let (st, board) = post("/api/studio/storyboards".into(), json!({"title": "EP", "shots": [{"prompt": "Eins", "model": "studio/bild"}, {"prompt": "Zwei", "model": "studio/bild"}]})).await;
    assert_eq!(st, 200, "{board}");
    let bid = board["id"].as_str().expect("id").to_string();
    let (st, v) = post(format!("/api/studio/storyboards/{bid}/render"), json!({})).await;
    assert_eq!(st, 200, "{v}");
    let row = || storyboard::own_board(uid, &bid).expect("board");
    assert_eq!(row().str("lr_endpoint"), "sbep");
    // Erste Aufnahme fertig: Der Aufruf per GET darf die zweite nicht starten.
    db::ex("UPDATE studio_shots SET status='done' WHERE storyboard_id=? AND status='running'", &[&bid]);
    let jobs = || db::q1("SELECT COUNT(*) n FROM genmedia_jobs WHERE user_id=?", &[&uid]).expect("n").i64("n");
    let before = jobs();
    let (st, v) = json_of(c.get(app.url(&format!("/api/studio/storyboards/{bid}/progress"))).send().await.expect("get")).await;
    assert!(st == 200 && v["status"] == "rendering" && v["shots"][1]["status"] == "pending" && jobs() == before, "{v}");
    db::ex("UPDATE endpoints SET enabled=0 WHERE slug='sbep'", &[]);
    llmrouter::core::endpoints::invalidate();
    storyboard::tick(&app.state).await;
    assert!(row().str("status") == "partial" && row().str("error").contains("Endpoint") && jobs() == before, "{:?}", row());
    db::ex("UPDATE endpoints SET enabled=1, host='' WHERE slug='sbep'", &[]);
    llmrouter::core::endpoints::invalidate();
    // Endpoint wieder da, auch unter anderer Adresse: geht weiter, und der Auftrag läuft über ihn.
    db::ex("UPDATE studio_storyboards SET status='rendering' WHERE id=?", &[&bid]);
    storyboard::tick(&app.state).await;
    assert_eq!(jobs(), before + 1);
    let job = db::q1("SELECT lr_endpoint FROM genmedia_jobs WHERE user_id=? ORDER BY created_at DESC LIMIT 1", &[&uid]).expect("job");
    assert_eq!(job.opt_str("lr_endpoint"), Some("sbep"));
    db::ex("DELETE FROM endpoints WHERE slug='sbep'", &[]);
    llmrouter::core::endpoints::invalidate();
    db::ex("DELETE FROM studio_storyboards WHERE id=?", &[&bid]);
}

/// Ein fremdes Projekt im Header wird abgelehnt, das eigene geht auch mit Namen.
#[tokio::test]
async fn studio_checks_the_project_header() {
    use llmrouter::ext::studio::runs::capture_ctx;
    let _g = serial().await;
    let (app, _up, uid, other) = setup().await;
    let mine = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'studio-mein', 50.0, ?)", &[&uid, &now()]);
    let foreign = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'studio-fremd', 50.0, ?)", &[&other, &now()]);
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let ctx = |p: &str| {
        let mut h = HeaderMap::new();
        h.insert("x-lr-project", p.parse().expect("h"));
        capture_ctx(&h, &user, &["studio/bild".to_string()]).map(|c| c.project_id).map_err(|e| e.0)
    };
    assert_eq!((ctx("studio-mein"), ctx(&mine.to_string()), ctx(&foreign.to_string()), ctx("studio-fremd")), (Ok(mine), Ok(mine), Err(404), Err(404)));
    let (c, csrf) = client_for(&app, "lib-a@example.org").await;
    let runs = || db::q1("SELECT COUNT(*) n FROM studio_runs WHERE user_id=?", &[&uid]).expect("n").i64("n");
    let before = runs();
    let r = c.post(app.url("/api/studio/chat")).header("x-csrf-token", &csrf).header("x-lr-project", foreign.to_string())
        .json(&json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo"}]})).send().await.expect("chat");
    assert!(r.status().is_client_error() && runs() == before, "{}", r.status());
    db::ex("DELETE FROM projects WHERE id IN (?,?)", &[&mine, &foreign]);
}
