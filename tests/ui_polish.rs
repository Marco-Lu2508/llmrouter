//! UI-Politur: Admin-Analytics (Zeitraum, KPI-Streifen, Health-Banner, Modell-Serien),
//! Model-Square-Grid (Copy-Slug, Preis-Umschalter), Logs (Zeitraumfilter + Summary),
//! Single-Endpoint-Hinweis, Command Palette + Sprachumschalter in der Shell.

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::db::{self, RowExt};

use common::{PW, TestApp};
use fix::serial;

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

async fn client_for(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(st(&r), 303, "Login {email}");
    c
}

async fn text(c: &reqwest::Client, app: &TestApp, path: &str) -> String {
    c.get(app.url(path)).send().await.expect("GET").text().await.unwrap_or_default()
}

fn mkuser(email: &str, role: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &llmrouter::security::hash_password(PW), &role, &fix::now()],
        ),
    }
}

async fn world() -> (TestApp, i64) {
    let app = TestApp::spawn().await;
    let _sc = fix::scenario().await;
    let admin = mkuser("ui-admin@example.org", "admin");
    mkuser("ui-user@example.org", "user");
    llmrouter::pages::invalidate();
    (app, admin)
}

/// usage-Zeile mit vollem Satz (Kosten, Tokens, Cache, Zeiten).
#[allow(clippy::too_many_arguments)]
fn use_row(ts: f64, uid: i64, model: &str, prov: &str, cost: f64, gid: &str) {
    let month = llmrouter::core::month_of(Some(ts));
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, provider, prompt_tokens, completion_tokens, cached_tokens, cache_write_tokens, cost, status, latency_ms, ttft_ms, tps, stream, gen_id) \
         VALUES(?,?,?,?,?,?,?,?,?,?,200,900,300,60.0,1,?)",
        &[&ts, &month, &uid, &model, &prov, &1000i64, &500i64, &200i64, &50i64, &cost, &gid],
    );
}

#[tokio::test]
async fn admin_overview_range_kpi_health_and_series() {
    let _g = serial().await;
    let (app, admin) = world().await;
    let now = fix::now();
    use_row(now - 3600.0, admin, "openai/gpt-x", "openai", 1.25, "ui-a1");
    use_row(now - 7200.0, admin, "anthropic/claude-sonnet-4.5", "anthropic", 2.5, "ui-a2");
    use_row(now - 10.0 * 86400.0, admin, "openai/gpt-x", "openai", 3.0, "ui-a3");
    let c = client_for(&app, "ui-admin@example.org").await;

    for range in ["24h", "7d", "30d"] {
        let h = text(&c, &app, &format!("/admin?range={range}")).await;
        assert!(h.contains("kpi-strip"), "{range}: KPI-Streifen fehlt");
        assert!(h.contains("health-banner"), "{range}: Health-Banner fehlt");
        assert!(h.contains("model-series"), "{range}: Modell-Serie fehlt");
        assert!(h.contains("&range=24h") || h.contains("range=24h"), "{range}: Umschalter fehlt");
        assert!(h.contains("\"labels\""), "{range}: buckets-JSON fehlt");
    }
    // Erfolgsrate: Fehler aus demselben Zeitraum, Abbrüche des Clients zählen nicht
    for (ts, status, gen_id) in [(now - 9.0 * 86400.0, 502, "ui-e1"), (now - 60.0, 499, "ui-e2")] {
        use_row(ts, admin, "openai/gpt-x", "openai", 0.0, gen_id);
        db::ex("UPDATE usage SET status=? WHERE gen_id=?", &[&status, &gen_id]);
    }
    // Andere Tests dieser Datei können schon erfolgreiche Anfragen angelegt haben
    let ok = db::q1("SELECT COUNT(*) n FROM usage WHERE ts>=? AND status<400 AND model!='manual'", &[&(now - 30.0 * 86400.0)]).unwrap().i64("n") as f64;
    let month = format!("{}%", (ok / (ok + 1.0) * 10_000.0).round() / 100.0);
    for (range, rate) in [("24h", "100.0%"), ("30d", month.as_str())] {
        let h = text(&c, &app, &format!("/admin?range={range}")).await;
        let got = h.split("na-hm\"").nth(1).unwrap().split("</b>").next().unwrap();
        let got = got.rsplit('>').next().unwrap();
        assert_eq!(got.trim_end_matches('%').parse::<f64>().unwrap(), rate.trim_end_matches('%').parse::<f64>().unwrap(), "{range}");
    }
    // Default = 30d; die Serie trägt echte Modellnamen aus usage
    let h = text(&c, &app, "/admin").await;
    assert!(h.contains("openai/gpt-x"), "Modellname in der Serie fehlt");
    assert!(h.contains("anthropic/claude-sonnet-4.5"), "zweites Modell in der Serie fehlt");
    assert!(h.contains("logs-summary") || h.contains("cost-chart"), "Visualisierungskarte fehlt");
}

#[tokio::test]
async fn models_grid_is_default_with_copy_and_price_toggle() {
    let _g = serial().await;
    let (app, _admin) = world().await;
    let c = app.new_client(false);

    // Ohne view-Parameter: Grid ist Standard
    let h = text(&c, &app, "/models").await;
    assert!(h.contains("mgrid"), "Grid-Ansicht fehlt im Default");
    assert!(h.contains("data-copy-text"), "Copy-Slug-Button fehlt");
    assert!(h.contains("openai/gpt-x"), "Modell-Slug fehlt auf der Karte");
    assert!(h.contains("data-price-unit"), "Preis-Umschalter /1M|/1K fehlt");
    assert!(h.contains("/ 1M") || h.contains("/1M"), "Preis pro 1M fehlt");

    // Liste bleibt funktionsfähig
    let h = text(&c, &app, "/models?view=list").await;
    assert!(h.contains("mcard"), "Listenansicht (mcard) fehlt");
    assert!(!h.contains("mgrid"), "Grid darf in der Listenansicht nicht auftauchen");

    // Tabelle bleibt funktionsfähig
    let h = text(&c, &app, "/models?view=table").await;
    assert!(h.contains("mtable"), "Tabellenansicht fehlt");
}

#[tokio::test]
async fn admin_logs_date_filter_and_summary() {
    let _g = serial().await;
    let (app, admin) = world().await;
    let now = fix::now();
    let today = llmrouter::core::local_day(now);
    let old_ts = now - 10.0 * 86400.0;
    let old_day = llmrouter::core::local_day(old_ts);
    use_row(now - 120.0, admin, "openai/gpt-x", "openai", 0.5, "ui-l1");
    use_row(old_ts, admin, "openai/gpt-x", "openai", 9.0, "ui-l2");
    let c = client_for(&app, "ui-admin@example.org").await;

    let h = text(&c, &app, &format!("/admin/logs?from={today}&to={today}")).await;
    assert!(h.contains("logs-summary"), "KPI-Summary-Streifen fehlt");
    assert!(h.contains("ui-admin@example.org"), "Nutzer bzw. Avatar fehlt");
    assert!(h.contains("gpt-x"), "heutige Zeile fehlt");

    // Alter Zeitraum: nur die alte (teure) Zeile – Kosten-Summe 9,00 statt 9,50
    let h = text(&c, &app, &format!("/admin/logs?from={old_day}&to={old_day}")).await;
    assert!(h.contains("logs-summary"), "Summary fehlt auch im alten Zeitraum");
    assert!(h.contains("9"), "alte Kosten-Summe fehlt");
    assert!(!h.contains("\"ui-l1\""), "heutige Zeile darf im alten Zeitraum nicht stehen");
}

#[tokio::test]
async fn settings_single_endpoint_hint_and_shell_chrome() {
    let _g = serial().await;
    let (app, _admin) = world().await;
    let c = client_for(&app, "ui-admin@example.org").await;

    let h = text(&c, &app, "/admin/settings").await;
    // Ohne eigene Endpoints: Hinweis auf die eine Standard-Adresse, Link zur Verwaltung
    assert!(h.contains("id=\"endpoints\"") && h.contains("Standard-Adresse"), "Endpoint-Hinweis fehlt");
    assert!(h.contains("href=\"/admin/endpoints\""), "Link zu den Endpoints fehlt");

    // Shell: i18n.js, Sprachumschalter, Command Palette
    let h = text(&c, &app, "/").await;
    assert!(h.contains("i18n.js"), "i18n.js wird nicht eingebunden");
    assert!(h.contains("data-lang-toggle"), "Sprachumschalter fehlt");
    assert!(h.contains("cmdk"), "Command-Palette-Markup fehlt");
    assert!(h.contains("gsearch"), "bestehende globale Suche muss bleiben");
}

#[test]
fn no_foreign_branding_in_ui_files() {
    let root = env!("CARGO_MANIFEST_DIR");
    let bad = ["New", " API"].concat();
    let files = [
        "app/templates/base.html",
        "app/templates/models.html",
        "app/templates/_macros.html",
        "app/templates/chat.html",
        "app/templates/home.html",
        "app/templates/admin/overview.html",
        "app/templates/admin/logs.html",
        "app/templates/admin/settings.html",
        "app/templates/admin/_layout.html",
        "app/static/app.js",
        "app/static/pages.js",
        "app/static/chat.js",
        "app/static/i18n.js",
        "app/static/app.css",
        "src/admin/overview.rs",
        "src/admin/logs.rs",
        "src/pages/catalog.rs",
        "src/pages/models.rs",
        "design-system/stellwerk/MASTER.md",
    ];
    for f in files {
        let p = format!("{root}/{f}");
        let content = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert!(!content.contains(&bad), "fremdes Branding in {f}");
    }
}

#[test]
fn css_layout_and_template_hardening_v2928() {
    let root = env!("CARGO_MANIFEST_DIR");
    let read = |rel: &str| std::fs::read_to_string(format!("{root}/{rel}")).unwrap();

    // 1) .btn.icon.sm muss padding:0 haben (sonst gewinnt .btn.sm padding:0 10px)
    let css = read("app/static/app.css");
    assert!(css.contains("\n.btn.icon{width:34px;padding:0}\n.btn.icon.sm{width:28px;padding:0}\n"));
    assert!(css.contains("\n.ep-url-row .btn.icon.sm{width:26px;height:26px;padding:0;flex-shrink:0}\n"));

    // 2) var(--hdr-h) statt hardcodierter 54px/56px/60px in Sidebar/Layout, nur vier feste Breiten, jede Variable definiert
    assert!(!css.contains("calc(100vh - 56px)") && !css.contains("calc(100vh - 60px)") && !css.contains("inset:54px 0 0 0"));
    for w in css.split("(max-width:").skip(1).map(|r| r.split(')').next().unwrap()) {
        assert!(["640px", "760px", "980px", "1180px"].contains(&w), "Breakpoint {w}");
    }
    // Leere Bedingung: Ihr Inhalt ist beim Umbauen herausgerutscht und gilt jetzt immer (so waren alle Keys ausgegraut)
    let empty = regex::Regex::new(r"\{% (?:if|for) [^%]*%\}\s*(?:\{% (?:else|elif)[^%]*%\}\s*)*\{% end(?:if|for) %\}").unwrap();
    let mut dirs = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/app/templates"))];
    while let Some(d) = dirs.pop() {
        for p in std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()) {
            if p.is_dir() {
                dirs.push(p);
            } else if let Some(m) = empty.find(&std::fs::read_to_string(&p).unwrap()) {
                panic!("{}: leere Bedingung {}", p.display(), m.as_str());
            }
        }
    }
    // Text und Symbole müssen auf Karten und getönten Flächen lesbar sein (WCAG AA), hell wie dunkel
    let token = |root: &str, name: &str| {
        let r = css.lines().find(|l| l.starts_with(&format!("{root}{{"))).unwrap();
        r.split(&format!("--{name}:#")).nth(1).unwrap()[..6].to_string()
    };
    let lum = |hex: &str| {
        let c = |i: usize| f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
        let f = |v: f64| if v <= 0.039_28 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) };
        0.2126 * f(c(0)) + 0.7152 * f(c(2)) + 0.0722 * f(c(4))
    };
    for root in [":root", ":root.dark"] {
        for (fg, bgs) in [("fg", ["card", "muted"]), ("fg2", ["card", "muted"]), ("mut", ["card", "muted"]), ("acc", ["card", "muted"]), ("ok", ["card", "muted"]), ("bad", ["card", "muted"]), ("warn", ["card", "muted"]), ("acc-fg", ["acc-fill", "acc-h"])] {
            for bg in bgs {
                let (a, b) = (lum(&token(root, fg)), lum(&token(root, bg)));
                let k = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(k >= 4.5, "{root}: --{fg} auf --{bg} hat nur {k:.2}:1");
            }
        }
    }
    // Jeder Selektor steht je Breite nur einmal: Änderungen am oberen Block hätte sonst der untere überschrieben
    let (mut media, mut seen) = ("", std::collections::HashSet::new());
    for l in css.lines().map(str::trim) {
        match l.split_once('{') {
            Some((m, "")) if m.starts_with("@media") => media = m,
            Some((sel, _)) if !sel.starts_with(['@', '/']) => assert!(seen.insert((media, sel)), "{sel} steht doppelt {media}"),
            None if l == "}" => media = "",
            _ => {}
        }
    }
    let sheets = css.clone() + &read("app/static/util.css");
    for v in sheets.split("var(--").skip(1).map(|r| r.split([')', ',']).next().unwrap()) {
        assert!(sheets.contains(&format!("--{v}:")), "--{v} ist nirgends definiert");
    }

    // 3) .cmdk muss außerhalb von <header class="top"> liegen + pub-mob-menu vorhanden
    let base = read("app/templates/base.html");
    let hdr_end = base.find("</header>").expect("</header>");
    let cmdk_pos = base.find("id=\"cmdk\"").expect("cmdk");
    assert!(cmdk_pos > hdr_end, ".cmdk darf nicht im Header-Stacking-Context liegen");
    assert!(base.contains("class=\"pub-mob-menu\""));

    // 4) Kein |safe mehr in admin/providers.html und settings/keys.html
    assert!(!read("app/templates/admin/providers.html").contains("|safe"));
    assert!(!read("app/templates/settings/keys.html").contains("|safe"));

    // 5) auth.html: LDAP-Labels verknüpft, kein Trailing-Space im EN-OIDC-Text
    let auth = read("app/templates/auth.html");
    assert!(auth.contains("for=\"ldap-u-{{ b.slug }}\""));
    assert!(auth.contains("for=\"ldap-p-{{ b.slug }}\""));
    assert!(!auth.contains("{{ tr('anmelden', '') }}"));
}

/// Ausschnitt ab `from` bis zum nächsten `to`.
fn part<'a>(h: &'a str, from: &str, to: &str) -> &'a str {
    let a = h.find(from).unwrap_or_else(|| panic!("{from} fehlt"));
    let b = h[a..].find(to).unwrap_or_else(|| panic!("{to} fehlt nach {from}"));
    &h[a..a + b]
}

/// Formulare müssen den gespeicherten Stand vollständig zeigen – sonst löscht bloßes Speichern Regeln.
#[tokio::test]
async fn admin_forms_show_the_stored_rules() {
    let _g = serial().await;
    let (app, _) = world().await;
    let c = client_for(&app, "ui-admin@example.org").await;
    let slugs: Vec<String> = db::q("SELECT slug FROM models WHERE enabled=1 ORDER BY slug", &[]).iter().map(|r| r.str("slug").to_string()).collect();
    let (a, b) = (slugs[0].as_str(), slugs[1].as_str());

    // Nutzer: Auswahl trägt echte Slugs, nicht mehr aktive Freigaben bleiben erhalten, exakte Sperren stehen nur in der Liste.
    let uid = mkuser("ui-rules@example.org", "user");
    db::ex(
        "UPDATE users SET allowed_models=?, blocked_models=? WHERE id=?",
        &[&serde_json::json!([a, "weg/modell"]).to_string(), &serde_json::json!([b, "acme/*"]).to_string(), &uid],
    );
    let h = text(&c, &app, &format!("/admin/users/{uid}")).await;
    let am = part(&h, "<select id=\"am\"", "</select>");
    assert!(am.contains(&format!("value=\"{a}\" selected")), "{am}");
    assert!(am.contains("value=\"weg/modell\" selected"), "{am}");
    assert!(!am.contains("value=\"\""), "{am}");
    assert!(part(&h, "<select id=\"bm\"", "</select>").contains(&format!("value=\"{b}\" selected")));
    let bp = part(&h, "<textarea id=\"bp\"", "</textarea>");
    assert!(bp.contains("acme/*") && !bp.contains(b), "{bp}");

    // Abteilung: gleiche Trennung zwischen Liste und Mustern.
    let d = llmrouter::ext::org::model::create("UI-Regeln", None, None).expect("Abteilung");
    db::ex(
        "UPDATE departments SET allowed_models=?, blocked_models=? WHERE id=?",
        &[&serde_json::json!([a, "acme/*"]).to_string(), &serde_json::json!([b, "other/*"]).to_string(), &d],
    );
    let h = text(&c, &app, "/admin/org").await;
    let at = part(&h, &format!("<textarea id=\"da-allowt-{d}\""), "</textarea>");
    assert!(at.contains("acme/*") && !at.contains(&format!(">{a}")) && !at.contains(&format!("\n{a}")), "{at}");
    let bt = part(&h, &format!("<textarea id=\"da-blockt-{d}\""), "</textarea>");
    assert!(bt.contains("other/*") && !bt.contains(b), "{bt}");

    // Provider: Geo und No-Failover sind für jeden Typ bearbeitbar, nicht nur für Azure.
    let p = db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,geo,geo_also,no_fallback) VALUES('ui-lokal','UI lokal','openai','http://127.0.0.1:9/v1',1,?,'local','eu',1)",
        &[&fix::now()],
    );
    let h = text(&c, &app, "/admin/providers").await;
    let dlg = part(&h, &format!("<dialog id=\"pedit{p}\""), "</dialog>");
    assert!(dlg.contains("name=\"geo\" value=\"local\"") && dlg.contains("name=\"geo_also\" value=\"eu\""), "{dlg}");
    assert!(dlg.contains("name=\"no_fallback\" value=\"1\" checked"), "{dlg}");
}

/// Formulare und Seiten, die nicht taten, was sie versprachen.
#[tokio::test]
async fn admin_pages_do_what_they_say() {
    let _g = serial().await;
    let (app, _) = world().await;
    let c = client_for(&app, "ui-admin@example.org").await;
    let html = text(&c, &app, "/admin/models").await;
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    let post = async |path: &str, f: &[(&str, &str)]| {
        let mut form = vec![("csrf", csrf.as_str())];
        form.extend_from_slice(f);
        c.post(app.url(path)).form(&form).send().await.expect("POST")
    };

    // Modell anlegen: kostenlos nur mit Häkchen
    assert!(html.contains("name=\"free\""), "Häkchen fehlt");
    let pid = db::q1("SELECT id FROM providers WHERE via_id IS NULL AND type='openai' LIMIT 1", &[]).unwrap().i64("id").to_string();
    let made = || db::q1("SELECT COUNT(*) n FROM models WHERE slug='ui/frei'", &[]).unwrap().i64("n");
    let base = [("slug", "ui/frei"), ("provider_id", pid.as_str()), ("upstream_model", "frei"), ("price_in", ""), ("price_out", "")];
    post("/admin/models", &base).await;
    assert_eq!(made(), 0, "ohne Preis und Häkchen abgelehnt");
    let mut free = base.to_vec();
    free.push(("free", "1"));
    post("/admin/models", &free).await;
    assert_eq!(made(), 1);

    // Adaptive Verteilung: Ungültiges wird genannt, nicht als gespeichert gemeldet
    db::set_setting("adaptive_explore_pct", "5");
    let h = post("/admin/routing", &[("adaptive_explore_pct", "99"), ("model_slug", "gibt/es-nicht"), ("model_mode", "off")]).await.text().await.unwrap();
    assert!(h.contains("Erkundung") && h.contains("gibt/es-nicht") && !h.contains("Gespeichert."), "{h:.0}");
    assert_eq!(db::get_setting("adaptive_explore_pct"), "5");

    // Enterprise: ein nicht gezeigtes Feld bleibt stehen
    db::set_setting("wasm_max_fuel", "7000");
    post("/admin/enterprise", &[]).await;
    assert_eq!(db::get_setting("wasm_max_fuel"), "7000");

    // MCP-Regeln lassen sich entfernen
    let price = db::ex("INSERT INTO mcp_prices(srv_id, pattern, kind, usd, cost_path, created_at) VALUES(4711,'*','fixed',0.1,'',1)", &[]);
    post(&format!("/admin/mcp/4712/price/{price}/delete"), &[]).await;
    let left = || db::q1("SELECT COUNT(*) n FROM mcp_prices WHERE srv_id=4711", &[]).unwrap().i64("n");
    assert_eq!(left(), 1, "nur über den eigenen Server");
    post(&format!("/admin/mcp/4711/price/{price}/delete"), &[]).await;
    assert_eq!(left(), 0);

    // Kopf und Zeilen der Modelltabelle haben gleich viele Spalten, und der Stern zum Anpinnen ist da
    let h = text(&c, &app, "/models?view=table").await;
    let t = &h[h.find("class=\"mtable\"").expect("Tabelle")..];
    let (head, rest) = t.split_once("</thead>").unwrap();
    let row = rest.split_once("</tr>").unwrap().0;
    assert_eq!(head.matches("<th ").count(), row.matches("<td ").count());
    for view in ["grid", "list"] {
        assert!(text(&c, &app, &format!("/models?view={view}")).await.contains("data-fav="), "{view}");
    }
}

/// Die große Zahl auf der Fehlerseite ist der echte Status.
#[tokio::test]
async fn error_page_shows_the_status() {
    let _g = serial().await;
    let (app, _) = world().await;
    let c = client_for(&app, "ui-admin@example.org").await;
    let csrf = TestApp::csrf_of(&text(&c, &app, "/admin/models").await).expect("csrf");
    for (r, want) in [(c.post(app.url("/rankings")).header("x-csrf-token", &csrf).form(&[("csrf", &csrf)]).send().await, 405), (c.get(app.url("/gibt/es/nicht")).send().await, 404)] {
        let r = r.expect("Antwort");
        let st = r.status().as_u16();
        let h = r.text().await.unwrap();
        assert_eq!(st, want, "{h:.200}");
        assert!(h.contains(&format!("u-c-acc\">{want}<")), "große Zahl fehlt");
    }
}
