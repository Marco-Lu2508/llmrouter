//! Rendert JEDE Nutzer-Seite mit gefüllter Fixture-DB (200, keine Template-Fehler) + Timing-Log.
use std::time::Instant;

use llmrouter::db::{self, RowExt};

use crate::common::{PW, TestApp};
use crate::fix;

/// Füllt die DB: Szenario (Anbieter, Modelle, Routen) + Nutzer + Usage + Favoriten + Batch-Zeile.
pub async fn fill() -> (fix::Scenario, i64) {
    let sc = fix::scenario().await;
    let now = fix::now();
    if db::q1("SELECT 1 FROM users WHERE role='admin'", &[]).is_none() {
        db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&"admin@example.org", &llmrouter::security::hash_password(PW), &"admin", &now],
        );
    }
    let (uid, _kid, _raw) = fix::user_key("render@example.org");
    for (i, (model, route_slug)) in [("anthropic/claude-sonnet-4.5", 0), ("openai/gpt-x", 1)].iter().enumerate() {
        let mid = db::q1("SELECT id FROM models WHERE slug=?", &[model]).map(|r| r.i64("id")).unwrap_or(0);
        let rid = db::q1("SELECT id FROM routes WHERE model_id=? ORDER BY id LIMIT 1", &[&mid]).map(|r| r.i64("id")).unwrap_or(0);
        for k in 0..30 {
            let ts = now - 3600.0 * (k as f64 + 1.0) * (i as f64 + 1.0);
            let month = llmrouter::core::month_of(Some(ts));
            db::ex(
                "INSERT INTO usage(ts, month, user_id, model, route_id, provider, prompt_tokens, completion_tokens, cached_tokens, cost, status, latency_ms, ttft_ms, tps, stream, app_name) \
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                &[&ts, &month, &uid, model, &rid, &if i == 0 { "anthropic" } else { "openai" }, &(1500 + k * 10), &(300 + k), &(if k % 2 == 0 { 1200i64 } else { 0 }),
                  &0.01, &(if k % 7 == 6 { 500i64 } else { 200 }), &800i64, &300i64, &55.0, &1i64, &"render-app"],
            );
        }
        let _ = route_slug;
    }
    let cs = db::q1("SELECT id FROM models WHERE slug='anthropic/claude-sonnet-4.5'", &[]).map(|r| r.i64("id")).unwrap_or(0);
    db::ex("INSERT OR IGNORE INTO favorites(user_id, model_id) VALUES(?,?)", &[&uid, &cs]);
    llmrouter::pages::invalidate();
    (sc, uid)
}

/// Eingeloggt als gewöhnlicher Nutzer (Cookie im Client).
pub async fn login_user(app: &TestApp, email: &str) {
    let r = app.post_form("/login", &[("email", email), ("password", PW)]).await;
    assert_eq!(r.status().as_u16(), 303, "Login {email}");
}

pub const PAGES: &[&str] = &[
    "/", "/models", "/models?kind=all", "/models?kind=embed", "/models?view=table&sort=intel", "/models?pareto=1&sort=value",
    "/models?q=gpt&input=image&provider=OpenAI&author=openai&ctx=4000&tier=flex&param=tools&free=1&age=30",
    "/anthropic/claude-sonnet-4.5", "/anthropic/claude-sonnet-4.5?pct=p90&route=throughput", "/openai/gpt-x/pricing", "/rankings",
    "/rankings?by=author&range=month", "/rankings?by=provider", "/rankings?by=app", "/compare",
    "/compare?m=openai/gpt-x&m=anthropic/claude-sonnet-4.5", "/docs", "/docs/clients", "/chat",
    "/chat?models=openai/gpt-x", "/playground", "/playground?kind=video", "/settings/credits", "/settings/keys", "/settings/activity",
    "/settings/activity?days=7&model=openai/gpt-x", "/settings/batches", "/settings/account", "/settings/presets",
    "/api/frontend/models", "/api/live", "/api/live/me", "/api/live/model/anthropic/claude-sonnet-4.5",
    "/api/v1/clients/opencode.json", "/api/v1/clients/opencode.json?version=1&download=1",
];

#[tokio::test]
async fn test_all_user_pages_render_with_data() {
    let _g = fix::serial().await;
    let (_sc, _uid) = fill().await;
    let app = TestApp::spawn().await;
    // erster Nutzer ist Admin → eigener Nutzer „render“ ist normal (exempt) – Cookie über Login
    login_user(&app, "render@example.org").await;
    let mut bad = Vec::new();
    for p in PAGES {
        let t0 = Instant::now();
        let r = app.get(p).await;
        let st = r.status().as_u16();
        let body = r.text().await.unwrap_or_default();
        eprintln!("[timing] {p}: {st} in {:.1} ms", t0.elapsed().as_secs_f64() * 1000.0);
        if st != 200 || body.contains("Internal Server Error") {
            bad.push(format!("{p} → {st}"));
        }
        if let Err(e) = json_blocks_ok(&body) {
            bad.push(format!("{p}: {e}"));
        }
    }
    assert!(bad.is_empty(), "Seiten mit Fehlern: {bad:?}");
}

/// Jeder `<script type="application/json">`-Block muss gültiges JSON sein (die Seiten-Skripte lesen ihn per
/// `JSON.parse(textContent)`); ein falsch escapendes `tojson` legt sonst Diagramme/Chat still lahm.
pub fn json_blocks_ok(html: &str) -> Result<(), String> {
    let mut rest = html;
    while let Some(i) = rest.find("<script type=\"application/json\"") {
        let after = &rest[i..];
        let open_end = after.find('>').ok_or("Script-Tag ohne >")? + 1;
        let close = after.find("</script>").ok_or("Script-Block ohne Ende")?;
        let raw = &after[open_end..close];
        if let Err(e) = serde_json::from_str::<serde_json::Value>(raw) {
            let head: String = raw.chars().take(80).collect();
            return Err(format!("ungültiges JSON ({e}): {head}"));
        }
        rest = &after[close + 9..];
    }
    Ok(())
}

#[tokio::test]
async fn test_pages_timing_log() {
    let _g = fix::serial().await;
    let (_sc, _uid) = fill().await;
    let app = TestApp::spawn().await;
    for p in ["/", "/models", "/anthropic/claude-sonnet-4.5", "/rankings"] {
        let _ = app.get(p).await.text().await;
        let t0 = Instant::now();
        for _ in 0..5 {
            let _ = app.get(p).await.text().await;
        }
        eprintln!("[timing] {p}: {:.2} ms/Seite (gecacht, Mittel aus 5)", t0.elapsed().as_secs_f64() * 200.0);
    }
}
