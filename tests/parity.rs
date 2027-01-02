//! Regressionstests aus dem Paritätslauf gegen die frühere Python-Version: jede dabei gefundene und
//! behobene Abweichung hat hier einen Test. Alle Tests teilen eine Temp-DB → serialisiert über `fix::serial()`.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::core::stats::RouteStats;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::{PW, TestApp};
use crate::fix::{scenario, user_key};

fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// Nutzer anlegen (aktiv, freigegeben) – Passwort `geheim1234`.
fn mkuser(email: &str, role: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &llmrouter::security::hash_password(PW), &role, &fix::now()],
        ),
    }
}

async fn client_for(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(r.status().as_u16(), 303, "Login {email}");
    c
}

async fn page(c: &reqwest::Client, app: &TestApp, path: &str) -> (u16, String) {
    let r = c.get(app.url(path)).send().await.expect("GET");
    (r.status().as_u16(), r.text().await.unwrap_or_default())
}

fn usage_row(uid: i64, model: &str, ts: f64, latency: i64, tps: f64) {
    let month = llmrouter::core::month_of(Some(ts));
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, provider, prompt_tokens, completion_tokens, cost, status, latency_ms, ttft_ms, tps, stream, gen_id) \
         VALUES(?,?,?,?,'anthropic',100,50,0.01,200,?,?,?,1,?)",
        &[&ts, &month, &uid, &model, &latency, &latency, &tps, &format!("gen-par-{ts}-{latency}")],
    );
}

#[tokio::test]
async fn test_parity_mcp_401_text_matches_python() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let r = app.get("/mcp/nope").await;
    assert_eq!(r.status().as_u16(), 401);
    let j: Value = r.json().await.unwrap();
    // Python: „… (Authorization: Bearer sk-lr-…)“
    assert_eq!(j["error"]["message"], "Ungültiger API-Key (Authorization: Bearer sk-lr-…)");
}

#[test]
fn test_parity_grafana_legend_auto() {
    // Python: `legend or "__auto"` – nie leere legendFormat
    let d = llmrouter::ext::observe::grafana::dashboard();
    let mut n = 0;
    for p in d["panels"].as_array().unwrap() {
        for t in p["targets"].as_array().cloned().unwrap_or_default() {
            assert!(!t["legendFormat"].as_str().unwrap_or("").is_empty(), "{t}");
            n += 1;
        }
    }
    assert!(n > 0);
}

#[tokio::test]
async fn test_parity_generation_validates_before_auth() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    for p in ["/v1/generation", "/api/v1/generation"] {
        let r = app.get(p).await; // kein Key, keine id: FastAPI prüft die Query-Parameter zuerst → 422
        assert_eq!(r.status().as_u16(), 422, "{p}");
        let j: Value = r.json().await.unwrap();
        assert_eq!(j["detail"][0]["loc"], json!(["query", "id"]));
    }
    assert_eq!(app.get("/v1/generation?id=x").await.status().as_u16(), 401);
}

#[tokio::test]
async fn test_parity_redirect_slashes_and_empty_path_routes() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    // Starlette `redirect_slashes`: "/foo" → 307 auf "/foo/" (greift auf /{author}/{name:path}); mehrsegmentig nicht
    let r = app.get("/healthz").await;
    assert_eq!(r.status().as_u16(), 307);
    assert!(loc(&r).ends_with("/healthz/"), "{}", loc(&r));
    let r = app.get("/nonexistent?x=1").await;
    assert!(r.status().as_u16() == 307 && loc(&r).ends_with("/nonexistent/?x=1"), "{}", loc(&r));
    assert_eq!(app.get("/a/b/c").await.status().as_u16(), 404);
    // `{slug:path}` matcht auch leer
    let r = app.get("/models/").await;
    assert!(r.status().as_u16() == 302 && loc(&r) == "/models", "{}", loc(&r));
    assert_eq!(app.get("/api/live/model/").await.status().as_u16(), 404);
    let t = app.get_text("/foo/").await;
    assert!(t.contains("foo/") && t.contains("Seite nicht gefunden"));
}

#[tokio::test]
async fn test_parity_key_usage_zero_is_int() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let (_uid, _kid, key) = user_key("par-key@example.org");
    let r = app.client.get(app.url("/v1/key")).header("Authorization", format!("Bearer {key}")).send().await.unwrap();
    let j: Value = r.json().await.unwrap();
    // Python: COALESCE(SUM(cost),0) ohne Zeilen → int 0 (nicht 0.0)
    assert!(j["data"]["key_usage"].is_i64(), "{}", j["data"]["key_usage"]);
}

#[test]
fn test_parity_route_stats_latency_int_float() {
    let st = |v: f64, odd: bool| RouteStats { latency_ms: Some(v), lat_odd: odd, ..Default::default() };
    assert!(st(852.0, true).latency_json().is_i64()); // ungerade → median = Element (int)
    assert!(st(852.0, false).latency_json().is_f64()); // gerade → (a+b)/2 = float
    assert!(st(850.5, true).latency_json().is_f64());
    assert!(RouteStats::default().latency_json().is_null());
}

#[tokio::test]
async fn test_parity_perf_series_avg_int_and_or_status_int() {
    let _g = fix::serial().await;
    let _app = TestApp::spawn().await;
    let now = fix::now();
    db::ex("DELETE FROM usage WHERE model='par/avg'", &[]);
    let uid = mkuser("par-avg@example.org", "user");
    for (i, l) in [500i64, 600].iter().enumerate() {
        usage_row(uid, "par/avg", now - 3600.0 - i as f64, *l, 50.0);
    }
    let p = llmrouter::stats::perf_series_at(now, "par/avg", 7, "p50", 28);
    // statistics.mean([500, 600]) = 550 (int); mit 602 → 567.33 (float)
    assert!(p["e2e"][0]["avg"].is_i64(), "{}", p["e2e"][0]["avg"]);
    usage_row(uid, "par/avg", now - 3000.0, 602, 50.0);
    let p = llmrouter::stats::perf_series_at(now, "par/avg", 7, "p50", 28);
    assert!(p["e2e"][0]["avg"].is_f64(), "{}", p["e2e"][0]["avg"]);
    // or_status ist INTEGER-Spalte → JSON-Ganzzahl
    let r = llmrouter::core::route::Route { or_status: Some(0.0), ..Default::default() };
    let v = serde_json::to_value(&r).unwrap();
    assert!(v["or_status"].is_i64(), "{}", v["or_status"]);
}

#[test]
fn test_parity_time_pricing_has_tzname() {
    let raw = json!({"tz": "Asia/Shanghai", "factor": 2.0, "label": "Peak",
        "windows": [{"days": [0,1,2,3,4,5,6], "from": "08:00", "to": "22:00"}], "holiday_mode": "off", "holidays": []});
    let tp = llmrouter::core::parse_time_pricing(&Value::from(raw.to_string())).expect("gültig");
    assert_eq!(tp.str("tzname"), "Asia/Shanghai");
    assert_eq!(tp.str("tz"), "Asia/Shanghai");
}

#[tokio::test]
async fn test_parity_csv_tps_trailing_zeros_and_activity_cost_ints() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let uid = mkuser("par-csv@example.org", "user");
    db::ex("DELETE FROM usage WHERE user_id=?", &[&uid]);
    let now = fix::now();
    usage_row(uid, "par/csv", now - 600.0, 900, 171.0);
    usage_row(uid, "par/csv", now - 700.0, 900, 195.5);
    let c = client_for(&app, "par-csv@example.org").await;
    let (st, csv) = page(&c, &app, "/settings/activity.csv").await;
    assert_eq!(st, 200);
    // Python `_num(float, 2)`: Nullen rechts weg → „171“, „195.5“ (nicht „171.00“/„195.50“)
    assert!(csv.contains(",171,") && csv.contains(",195.5,"), "{csv}");
    assert!(!csv.contains("171.00") && !csv.contains("195.50"));
    // Aktivität: Tagesreihen „cost“ – Eimer ohne Kosten sind int 0, Eimer mit Kosten float
    let (st, html) = page(&c, &app, "/settings/activity").await;
    assert_eq!(st, 200);
    let a = html.split("id=\"activity-data\">").nth(1).and_then(|s| s.split("</script>").next()).expect("activity-data");
    let j: Value = serde_json::from_str(a).unwrap();
    let vals = j["charts"]["cost"][0]["values"].as_array().unwrap();
    assert!(vals.iter().any(|v| v.is_i64()) && vals.iter().any(|v| v.is_f64()), "{vals:?}");
}

#[tokio::test]
async fn model_cards_show_site_and_pin() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let uid = mkuser("par-macro@example.org", "user");
    usage_row(uid, "anthropic/claude-sonnet-4.5", fix::now() - 600.0, 900, 60.0);
    llmrouter::pages::invalidate();
    let c = client_for(&app, "par-macro@example.org").await;
    let (st, html) = page(&c, &app, "/models?view=list").await;
    assert_eq!(st, 200);
    // Der Titel nennt die Seite, angemeldete Nutzer bekommen den Stern zum Anpinnen, Gäste nicht.
    assert!(html.contains("Tokens der letzten 7 Tage über ") && !html.contains("Tokens der letzten 7 Tage über \""), "Titel ohne Seitenname");
    assert!(html.contains("data-fav="), "Stern fehlt");
    let (st, html) = page(&app.client, &app, "/models?view=list").await;
    assert!(st == 200 && !html.contains("data-fav="), "Stern für Gäste");
}

#[tokio::test]
async fn test_parity_admin_pages_render_with_id_maps() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    mkuser("par-admin@example.org", "admin");
    db::ex("UPDATE providers SET time_pricing=? WHERE id=?", &[&r#"{"tz":"UTC","factor":2.0,"label":"Peak","windows":[{"days":[0,1,2,3,4,5,6],"from":"08:00","to":"22:00"}]}"#, &sc.an]);
    let c = client_for(&app, "par-admin@example.org").await;
    let (st, html) = page(&c, &app, "/admin/providers").await;
    assert_eq!(st, 200, "Provider-Liste (tpinfo/now_f/orinfo als Dict mit int-Schlüsseln)");
    assert!(html.contains("Zeittarif") || html.contains("jetzt Peak"));
    let mid = db::q1("SELECT id FROM models WHERE slug='anthropic/claude-sonnet-4.5'", &[]).unwrap().i64("id");
    assert_eq!(page(&c, &app, &format!("/admin/models/{mid}")).await.0, 200);
}

#[tokio::test]
async fn test_parity_observability_hint_empty_without_secret() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    mkuser("par-obs@example.org", "admin");
    for k in ["obs_webhook_secret_enc", "obs_langfuse_secret_enc"] {
        db::set_setting(k, "");
    }
    let c = client_for(&app, "par-obs@example.org").await;
    let (st, html) = page(&c, &app, "/admin/observability").await;
    assert_eq!(st, 200);
    // Python `_hint("")` = "" → kein „hinterlegt“-Pill, kein „Secret entfernen“
    assert!(!html.contains("hinterlegt") && !html.contains("Secret entfernen"));
}

// --- W9 (Geschwindigkeit): Caches dürfen nie veraltete Daten liefern, Kompression muss verlustfrei sein --------------

async fn get_raw(app: &TestApp, path: &str, ae: &str, cookie: Option<&str>) -> (u16, Option<String>, Vec<u8>) {
    let c = reqwest::Client::builder().no_proxy().no_gzip().no_brotli().redirect(reqwest::redirect::Policy::none()).build().expect("client");
    let mut rq = c.get(app.url(path)).header("Accept-Encoding", ae);
    if let Some(ck) = cookie {
        rq = rq.header("Cookie", ck);
    }
    let r = rq.send().await.expect("GET");
    let enc = r.headers().get("content-encoding").and_then(|v| v.to_str().ok()).map(String::from);
    (r.status().as_u16(), enc, r.bytes().await.expect("body").to_vec())
}

#[tokio::test]
async fn test_w9_models_api_cache_sees_price_change_immediately() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let sc = fix::scenario().await;
    let (_u, _k, key) = user_key("w9-models@example.org");
    let get = || async {
        let r = app.client.get(app.url("/v1/models")).header("Authorization", format!("Bearer {key}")).send().await.expect("GET");
        r.json::<Value>().await.expect("json")
    };
    let price = |j: &Value| j["data"].as_array().and_then(|a| a.iter().find(|m| m["id"] == "openai/gpt-x").map(|m| m["pricing"]["prompt"].clone())).unwrap_or(Value::Null);
    let before = price(&get().await);
    assert_eq!(before, price(&get().await)); // zweiter Abruf aus dem Cache: identisch
    db::ex("UPDATE routes SET price_in=7.0 WHERE model_id=(SELECT id FROM models WHERE slug='openai/gpt-x') AND provider_id=?", &[&sc.oa]);
    db::ex("UPDATE routes SET price_in=7.0 WHERE model_id=(SELECT id FROM models WHERE slug='openai/gpt-x') AND provider_id=?", &[&sc.kaputt]);
    let after = price(&get().await);
    assert_ne!(before, after, "Preisänderung muss sofort sichtbar sein (Katalog-Zähler)");
    assert_eq!(after, json!("0.000007"));
    // neues Modell → sofort in der Liste
    let m = fix::model("w9/neu", "Neu", "w9");
    fix::route(m, sc.oa, "neu", 1.0, 2.0);
    let ids: Vec<String> = get().await["data"].as_array().cloned().unwrap_or_default().iter().filter_map(|x| x["id"].as_str().map(String::from)).collect();
    assert!(ids.iter().any(|i| i == "w9/neu"));
}

#[tokio::test]
async fn test_w9_page_cache_user_pages_follow_usage_writes_and_never_mix_users() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let a = mkuser("w9-a@example.org", "user");
    mkuser("w9-b@example.org", "user");
    let ca = client_for(&app, "w9-a@example.org").await;
    let cb = client_for(&app, "w9-b@example.org").await;
    let (_, p1) = page(&ca, &app, "/settings/activity").await;
    let (_, p2) = page(&ca, &app, "/settings/activity").await;
    assert_eq!(p1, p2, "ohne Schreibzugriff identisch (Cache)");
    assert!(p1.contains("w9-a@example.org"), "Menü zeigt den eigenen Nutzer");
    let (_, pb) = page(&cb, &app, "/settings/activity").await;
    assert!(pb.contains("w9-b@example.org") && !pb.contains("w9-a@example.org"), "Nutzer-Seiten werden nie vermischt");
    let now = fix::now();
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, prompt_tokens, completion_tokens, cost, status) VALUES(?,?,?,?,?,?,?,200)",
        &[&now, &llmrouter::core::month_of(None), &a, &"w9/modell-x", &1234, &56, &0.5],
    );
    let (_, p3) = page(&ca, &app, "/settings/activity").await;
    assert!(p3.contains("w9/modell-x"), "neue usage-Zeile muss sofort in der Aktivität stehen");
}

#[tokio::test]
async fn test_w9_page_cache_compressed_variants_decode_to_identity() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let (st, enc, plain) = get_raw(&app, "/models?kind=all", "identity", None).await;
    assert_eq!((st, enc), (200, None));
    for _ in 0..2 {
        // 1. Abruf füllt die Variante, 2. kommt aus dem Cache – beide müssen gleich dekodieren
        let (_, enc, gz) = get_raw(&app, "/models?kind=all", "gzip", None).await;
        assert_eq!(enc.as_deref(), Some("gzip"));
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&gz[..]), &mut out).expect("gunzip");
        assert_eq!(out, plain);
        let (_, enc, br) = get_raw(&app, "/models?kind=all", "br", None).await;
        assert_eq!(enc.as_deref(), Some("br"));
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut brotli::Decompressor::new(&br[..], 4096), &mut out).expect("unbrotli");
        assert_eq!(out, plain);
        assert!(gz.len() < plain.len() / 3 && br.len() < plain.len() / 3);
    }
    // `q=0` schließt eine Kodierung aus; ohne Accept-Encoding unkomprimiert
    let (_, enc, _) = get_raw(&app, "/models?kind=all", "gzip;q=0, br;q=0", None).await;
    assert_eq!(enc, None);
}

#[tokio::test]
async fn test_w9_db_write_counter_ignores_noise_but_not_catalog() {
    let _g = fix::serial().await;
    init_noop();
    let (all0, cat0) = (db::gen_all(), db::gen_catalog());
    db::ex("UPDATE api_keys SET last_used_at=? WHERE id=-1", &[&1.0]);
    db::ex("INSERT INTO sticky(ck, route_id, ts) VALUES('w9-noise', 1, 1.0) ON CONFLICT(ck) DO UPDATE SET ts=1.0", &[]);
    assert_eq!((db::gen_all(), db::gen_catalog()), (all0, cat0), "Key-Zeitstempel/Sticky sind Rauschen");
    db::ex("INSERT INTO usage(ts, month, status) VALUES(1.0, '2000-01', 200)", &[]);
    assert!(db::gen_all() > all0 && db::gen_catalog() == cat0, "usage zählt nur den allgemeinen Zähler");
    let all1 = db::gen_all();
    db::ex("UPDATE models SET enabled=enabled WHERE id=-1", &[]);
    assert!(db::gen_all() > all1 && db::gen_catalog() > cat0, "models zählt den Katalog-Zähler");
}

fn init_noop() {
    crate::common::init_env();
}
