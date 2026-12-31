//! Regressionstests Workstream assets (A/H2/H3/M5 + E/D-Einzelpunkte): Logo-Reihenfolge, helle Kachel,
//! orx-Auslieferung (index.json unerreichbar), Favicon, API-Fehlerform, CSV-No-Store/Streaming-Anker,
//! Sprach-Cookie HttpOnly, asset_url-Cache und Template-Größenstufen.
mod common;

use std::sync::LazyLock;

use common::TestApp;
use llmrouter::db::{self, RowExt};
use llmrouter::{logos, or_icons, ui};

static LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Hex-Name wie beim Speichern (20 Zeichen).
fn hexname(stem: &str, ext: &str) -> String {
    format!("{}.{}", stem, ext)
}

#[tokio::test]
async fn a8_light_tile_and_bundled_wins() {
    let _g = LOCK.lock().await;
    common::init_env();
    // Die vier currentColor-Farblogos: helle Kachel (png-Klasse), kein Mono/Invert.
    // zeroone wird über den Alias 01-ai erreicht (OpenRouter-Autor) – die Datei selbst heißt zeroone-color.svg.
    for (author, file) in [
        ("aws", "aws-color.svg"),
        ("cerebras", "cerebras-color.svg"),
        ("kimi", "kimi-color.svg"),
        ("01-ai", "zeroone-color.svg"),
    ] {
        assert_eq!(logos::logo_file(Some(author), true).as_deref(), Some(file), "{author}");
        assert!(logos::needs_light_tile(Some(file)), "{file}");
        assert!(!logos::is_mono(Some(file)), "{file} darf nicht invertiert werden");
        let h = ui::alogo_html(Some(author), 20, false);
        assert!(h.contains(" png"), "helle Kachel fehlt bei {author}: {h}");
        assert!(!h.contains(" mono"), "Invert fehlt bei {author} gerade nicht: {h}");
    }
    // Gelöschte, ungenutzte Logos sind weg – ihre Aliase zeigen weiter auf aktive Dateien.
    for gone in ["google.svg", "google-color.svg", "moonshot.svg", "spark.svg", "spark-color.svg", "tencent.svg", "tencent-color.svg"] {
        assert!(llmrouter::assets::Static::get(&format!("logos/{gone}")).is_none(), "{gone} muss weg sein");
    }
    assert_eq!(logos::logo_file(Some("google"), true).as_deref(), Some("gemini-color.svg"));
    assert_eq!(logos::logo_file(Some("zxneinzigartig"), true), None);
    // Gebündeltes Logo schlägt ein nachgeladenes orx-Icon für denselben Autor.
    let saved = {
        let mut m = serde_json::Map::new();
        m.insert(
            "openai".into(),
            serde_json::json!({"f": "00112233445566778899.svg", "inv": false}),
        );
        m
    };
    logos::set_extra(&saved);
    assert_eq!(
        logos::logo_file(Some("openai"), true).as_deref(),
        Some("openai.svg"),
        "gebündeltes Logo muss über orx/ gewinnen"
    );
    logos::set_extra(&serde_json::Map::new());
    assert!(logos::logo_file(Some("openai"), true).is_some());
}

#[tokio::test]
async fn a8_orx_only_hex_names_and_index_hidden() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let dir = or_icons::dir();
    std::fs::create_dir_all(&dir).expect("dir");
    let good = hexname("0011223344556677889a", "svg");
    std::fs::write(dir.join(&good), b"<svg xmlns='http://www.w3.org/2000/svg'/>").expect("write");
    std::fs::write(dir.join("index.json"), br#"{"geheim":{"f":"x.svg","src":"https://example.invalid/"}}"#).expect("write");
    let r = app.get(&format!("/static/logos/orx/{good}")).await;
    assert_eq!(r.status(), 200, "gültiger Hex-Name muss ausgeliefert werden");
    let csp = r.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(csp.contains("sandbox"), "{csp}");
    // Bestand aus früheren Versionen: 10 Zeichen
    let old = hexname("b51bc92e80", "svg");
    std::fs::write(dir.join(&old), b"<svg xmlns='http://www.w3.org/2000/svg'/>").expect("write");
    assert_eq!(app.get(&format!("/static/logos/orx/{old}")).await.status(), 200, "alter Name muss weiter gehen");
    let _ = std::fs::remove_file(dir.join(&old));
    // H2: Index und alles Nicht-Hex bleibt unerreichbar.
    for p in [
        "/static/logos/orx/index.json",
        "/static/logos/orx/probe.svg",
        "/static/logos/orx/0011223344556677889a.txt",
        "/static/logos/orx/../index.json",
    ] {
        let r = app.get(p).await;
        assert_eq!(r.status(), 404, "{p} muss 404 sein (war {})", r.status());
    }
    let _ = std::fs::remove_file(dir.join(&good));
    let _ = std::fs::remove_file(dir.join("index.json"));
}

#[tokio::test]
async fn a8_favicon_and_api_error_shape() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let r = app.get("/favicon.ico").await;
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("image/svg+xml"));
    assert!(r.headers()["cache-control"].to_str().unwrap().contains("max-age="));
    let body = r.text().await.unwrap();
    assert!(body.contains("viewBox='0 0 28 28'"), "gleiches Zeichen wie base.html: {body}");
    // is_api_path statt Präfix: /v1/ → JSON über apipaths; /v1beta/, /mcp/, /a2a/, /passthrough/ und
    // /v1-docs fallen auf die Modellseite bzw. den Fallback (HTML) – dort entscheidet http_error_response.
    // Geprüft wird die Entscheidungsfunktion selbst (die offenen Präfixe oben sind API-Pfade).
    for p in ["/v1beta/nix", "/mcp/nix", "/a2a/nix", "/passthrough/nix", "/v1/nix", "/api/v1/nix"] {
        assert!(llmrouter::web::is_api_path(p), "{p} muss API-Pfad sein");
    }
    assert!(!llmrouter::web::is_api_path("/v1-docs"));
    assert!(!llmrouter::web::is_api_path("/v1beta"));
    // /v1/<unbekannt> kommt als JSON aus apipaths::unknown_api (vor pages).
    let r = app.get("/v1/nix").await;
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(ct.starts_with("application/json"), "/v1/nix: {ct}");
    let r = app.get("/v1-docs").await;
    let st = r.status().as_u16();
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    // Kein JSON-Fehler: /v1-docs ist kein API-Pfad (Redirect auf die Modellseite oder HTML-Fehler).
    assert!(!ct.starts_with("application/json"), "/v1-docs darf nicht JSON sein ({st}): {ct}");
}

#[tokio::test]
async fn a8_lang_cookie_httponly_and_asset_cache() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let r = app.get("/lang/en?next=/models").await;
    assert_eq!(r.status(), 303);
    let cookies: Vec<String> = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    assert!(
        cookies.iter().any(|c| c.starts_with("lr_lang=en") && c.contains("HttpOnly")),
        "lr_lang muss HttpOnly tragen: {cookies:?}"
    );
    // asset_url cached nur existierende Assets (fehlender Pfad bleibt ohne ?v=, kein Dauer-Eintrag).
    assert!(llmrouter::assets::asset_url("app.css").contains("?v="));
    assert_eq!(llmrouter::assets::asset_url("gibt-es-nicht-a8.css"), "/static/gibt-es-nicht-a8.css");
    assert!(llmrouter::web::is_api_path("/v1beta/x"));
    assert!(!llmrouter::web::is_api_path("/v1-docs"));
}

#[tokio::test]
async fn a8_csv_no_store_and_keyset_anchor() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    // Admin-Login wie in tests/ext_api/csv_oauth.rs vorbereiten (BESTANDS-Nutzer aus common).
    // Eigene Aktivität braucht eine Session: hier direkt über den Login-Helfer von common.
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, role, active, created_at) VALUES('a8-csv@example.org', ?, 'user', 1, ?)",
        &[&llmrouter::security::hash_password(common::PW), &db::now()],
    );
    let now = db::now();
    for i in 0..3 {
        db::ex(
            "INSERT INTO usage(ts, month, user_id, model, provider, status, prompt_tokens, completion_tokens, cost, gen_id) \
             VALUES(?, ?, ?, 'a8test/m1', 'a8-pub', 200, 1, 1, 0.001, ?)",
            &[&(now - i as f64), &llmrouter::core::month_of(Some(now)), &uid, &format!("a8-gen-{i}")],
        );
    }
    let c = app.new_client(false);
    let r = c
        .post(app.url("/login"))
        .form(&[("email", "a8-csv@example.org"), ("password", common::PW)])
        .send()
        .await
        .unwrap();
    assert!(r.status().as_u16() < 400, "Login: {}", r.status());
    let r = c.get(app.url("/settings/activity.csv")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/csv"));
    let body = r.text().await.unwrap();
    assert!(body.starts_with('\u{feff}'), "BOM fehlt");
    assert!(body.contains("a8-gen-0") && body.contains("a8-gen-2"), "{body}");
    // Reihenfolge absteigend nach id (neueste zuerst, Keyset-Anker).
    let p2 = body.find("a8-gen-2").unwrap();
    let p0 = body.find("a8-gen-0").unwrap();
    assert!(p2 < p0, "DESC-Reihenfolge: {body}");
}

#[test]
fn a8_template_logo_sizes_have_css() {
    common::init_env();
    // Nur die festen Stufen aus alogo_html (16/18/20/22/24/28) dürfen in Templates stehen.
    let allowed = [16, 18, 20, 22, 24, 28];
    let mut checked = 0usize;
    for name in llmrouter::assets::Templates::iter() {
        let src = String::from_utf8_lossy(&llmrouter::assets::Templates::get(&name).unwrap().data).into_owned();
        let mut rest = src.as_str();
        while let Some(i) = rest.find("alogo(") {
            let after = &rest[i + 6..];
            let Some(end) = after.find(')') else { break };
            let args: Vec<&str> = after[..end].split(',').collect();
            if let Some(sz) = args.get(1).map(|s| s.trim()).and_then(|s| s.parse::<i64>().ok()) {
                assert!(allowed.contains(&sz), "{name}: alogo-Größe {sz} ohne CSS-Klasse");
                checked += 1;
            }
            rest = &after[end + 1..];
        }
    }
    assert!(checked > 10, "zu wenige alogo-Aufrufe gefunden: {checked}");
    // Und jede Stufe hat wirklich eine CSS-Regel.
    let css = String::from_utf8_lossy(&llmrouter::assets::Static::get("util.css").unwrap().data).into_owned();
    for sz in allowed {
        assert!(css.contains(&format!(".al-{sz}{{")), "CSS-Klasse .al-{sz} fehlt");
    }
    // Oversized-PNGs sind geschrumpft (max 128), orx-Namensprüfung strikt.
    assert!(or_icons::orx_name_ok("0011223344556677889a.svg"));
    assert!(!or_icons::orx_name_ok("index.json"));
    assert!(!or_icons::orx_name_ok("probe.svg"));
    assert!(!or_icons::orx_name_ok("../0011223344556677889a.svg"));
    let _ = db::q1("SELECT 1", &[]);
    let _ = RowExt::i64(&db::Row::new(), "x");
}
