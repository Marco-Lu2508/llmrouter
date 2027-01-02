//! Modellimport eines Providers: Formular mit Katalog-Abgleich (GET) und Übernahme ausgewählter Modelle (POST).

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use serde_json::{Value, json};

use super::helpers::{admin, ctx, err_go, fall, fget, fstr, ok_go, page, parse_float, parse_int};
use crate::catalog;
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::req::{ReqInfo, parse_urlencoded};
use crate::{admin_upstream, provider_sync, reasoning};

/// Modell-IDs, die beim Import meist nicht gewünscht sind (Bild/Audio/Suche …).
const SKIP_HINTS: &[&str] = &[
    "embedding", "whisper", "tts", "dall-e", "image", "moderation", "realtime", "audio", "transcribe", "search", "sora",
    "davinci", "babbage", "computer-use",
];

/// Anzeigename aus der ID, wenn der Katalog sie nicht kennt (`kimi-k2-instruct` → `MoonshotAI: Kimi K2 Instruct`).
fn pretty_name(model_id: &str, author: &str) -> String {
    let base = model_id.rsplit('/').next().unwrap_or(model_id);
    let mut words: Vec<String> = Vec::new();
    for w in base.split(['-', '_']) {
        if w.is_empty() {
            continue;
        }
        let lw = w.to_lowercase();
        let is_size = lw.ends_with('b') && lw.len() > 1 && lw[..lw.len() - 1].chars().all(|c| c.is_ascii_digit() || c == '.');
        if is_size || matches!(lw.as_str(), "gpt" | "glm" | "oss" | "vl" | "it") {
            words.push(w.to_uppercase());
        } else {
            let mut cs = w.chars();
            let first = cs.next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
            words.push(format!("{first}{}", cs.as_str()));
        }
    }
    let author_name = match author {
        "openai" => "OpenAI",
        "meta-llama" => "Meta",
        "moonshotai" => "MoonshotAI",
        "mistralai" => "Mistral",
        "x-ai" => "xAI",
        "deepseek" => "DeepSeek",
        "qwen" => "Qwen",
        "google" => "Google",
        "anthropic" => "Anthropic",
        "z-ai" => "Z.AI",
        other => return format!("{}: {}", title_case(other), words.join(" ")),
    };
    format!("{author_name}: {}", words.join(" "))
}

/// Python `str.title()` für einfache Wörter (erster Buchstabe groß, Rest klein).
fn title_case(s: &str) -> String {
    let mut cs = s.chars();
    match cs.next() {
        Some(f) => format!("{}{}", f.to_uppercase(), cs.as_str().to_lowercase()),
        None => String::new(),
    }
}

/// GET /admin/providers/{pid}/import – Auswahl-Formular mit Katalog-Abgleich.
pub async fn import_form(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else {
        return err_go("/admin/providers", "Provider nicht gefunden");
    };
    if p.str("type") == "openrouter" {
        let via = p.opt_i64("via_id").unwrap_or(pid);
        return ok_go(&format!("/admin/providers/{via}/openrouter"), "");
    }
    let (items, error) = admin_upstream::fetch_upstream_models(&state, &p).await;
    let cat = catalog::load(&state).await;
    let have: HashMap<String, Row> = db::q(
        "SELECT r.*, m.slug FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=?",
        &[&pid],
    )
    .into_iter()
    .map(|r| (r.str("upstream_model").to_string(), r))
    .collect();
    let mut items = items;
    items.sort_by(|a, b| a.get("id").and_then(Value::as_str).cmp(&b.get("id").and_then(Value::as_str)));
    let mut rows: Vec<Value> = Vec::new();
    for it in items {
        let id = it.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        if id.is_empty() {
            continue;
        }
        // Azure: Der Deployment-Name ist frei wählbar und sagt nichts über das Modell.
        let azure = p.str("type") == "azure";
        let real = it.get("model_id").and_then(Value::as_str).filter(|_| azure).unwrap_or(&id).to_string();
        let mut c = catalog::match_in(&cat, &real);
        if c.is_none()
            && let Some(mid) = it.get("match_id").and_then(Value::as_str)
        {
            c = catalog::match_in(&cat, mid);
        }
        let author = match &c {
            Some(c) => c.str("slug").split('/').next().unwrap_or("").to_string(),
            None => catalog::guess_author(&id, p.str("type"), p.str("name")),
        };
        let mut slug = match &c {
            Some(c) => c.str("slug").to_string(),
            None if p.str("type") == "vertex" => it.get("match_id").and_then(Value::as_str).unwrap_or(&id).to_string(),
            None if azure => real.clone(),
            None => format!("{author}/{}", id.rsplit('/').next().unwrap_or(&id)),
        };
        let mut it = it.clone();
        let mut c_local = c.clone();
        if p.str("type") == "kiro" {
            if id == "auto" {
                c_local = None;
            }
            slug = format!("kiro/{id}");
            let base_name = c_local
                .as_ref()
                .and_then(|c| c.opt_str("name"))
                .map(|n| n.split(": ").last().unwrap_or(n).to_string())
                .filter(|n| !n.is_empty())
                .or_else(|| it.get("name").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| id.clone());
            it["name"] = json!(format!("Kiro: {base_name}"));
            let owner_free = p.opt_i64("owner_user_id").is_some();
            it["pin"] = if owner_free { json!(0.0) } else { c_local.as_ref().and_then(|c| c.get("price_in").cloned()).unwrap_or(Value::Null) };
            it["pout"] = if owner_free { json!(0.0) } else { c_local.as_ref().and_then(|c| c.get("price_out").cloned()).unwrap_or(Value::Null) };
        }
        let slug = core::models::clean_slug(Some(&slug))
            .or_else(|| core::models::clean_slug(Some(&format!("{}/{id}", p.str("name")))));
        let Some(slug) = slug else { continue };
        let existing = db::q1("SELECT slug FROM models WHERE slug=?", &[&slug]).is_some();
        let name = c_local
            .as_ref()
            .and_then(|c| c.opt_str("name").map(str::to_string))
            .or_else(|| it.get("name").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| pretty_name(&id, &author));
        // Katalogpreise gelten bei Azure nur für Claude; sonst wäre eine Data-Zone-Route 10–20 % zu billig.
        let cf = if azure { it.get("catalog_factor").and_then(Value::as_f64) } else { Some(1.0) };
        let from_cat = |k: &str| c_local.as_ref().and_then(|c| c.opt_f64(k)).zip(cf).map(|(v, f)| v * f);
        let pin = it.get("pin").and_then(Value::as_f64).or_else(|| from_cat("price_in")).unwrap_or(0.0);
        let pout = it.get("pout").and_then(Value::as_f64).or_else(|| from_cat("price_out")).unwrap_or(0.0);
        let ctx_len = it.get("ctx").and_then(Value::as_i64).or_else(|| c_local.as_ref().and_then(|c| c.opt_i64("context_length")));
        let max_out = it.get("max_out").and_then(Value::as_i64).or_else(|| c_local.as_ref().and_then(|c| c.opt_i64("max_output")));
        let kind = it.get("kind").and_then(Value::as_str).map(str::to_string);
        let suggest = match &kind {
            _ if it.get("suggest") == Some(&json!(false)) => false,
            Some(k) => k == "chat",
            None => !SKIP_HINTS.iter().any(|h| id.to_lowercase().contains(h)),
        };
        rows.push(json!({
            "id": id, "slug": slug, "name": name, "ctx": ctx_len, "max_out": max_out,
            "pin": pin, "pout": pout,
            "matched": c_local.is_some(), "have": have.contains_key(&id), "model_exists": existing,
            "suggest": suggest, "unusable": kind.as_deref() == Some("other"), "kind": kind,
            "discount": it.get("discount").cloned().unwrap_or(Value::Null),
            "sku": it.get("sku").cloned().unwrap_or(Value::Null),
            "geo": it.get("geo").cloned().unwrap_or(Value::Null),
            "price_source": it.get("price_source").cloned().unwrap_or(Value::Null),
            "price_reason": it.get("price_reason").cloned().unwrap_or(Value::Null),
        }));
    }
    let c = ctx(vec![
        ("p", Value::Object(p.clone())),
        ("rows", Value::Array(rows)),
        ("error", json!(error)),
        ("catalog_ok", json!(!cat.by_slug.is_empty())),
    ]);
    page(&req, &u, &s, "admin/import.html", c)
}

/// POST /admin/providers/{pid}/import – ausgewählte Modelle als Routen übernehmen.
pub async fn import(State(state): State<AppState>, req: ReqInfo, Path(pid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else {
        return err_go("/admin/providers", "Provider nicht gefunden");
    };
    let cat = catalog::load(&state).await;
    let (ups, _err) = admin_upstream::fetch_upstream_models(&state, &p).await;
    let upm: HashMap<String, Value> = ups
        .into_iter()
        .filter_map(|x| x.get("id").and_then(Value::as_str).map(|id| (id.to_string(), x.clone())))
        .collect();
    let margin = parse_float(fget(&f, "margin").filter(|v| !v.is_empty()).unwrap_or("0")).unwrap_or(0.0);
    let mf = 1.0 + margin / 100.0;
    let mut n = 0i64;
    let mut skipped_free: Vec<String> = Vec::new();
    let private_free = p.str("type") == "kiro" && p.opt_i64("owner_user_id").is_some();
    for up in fall(&f, "mid") {
        let g = |k: &str| fstr(&f, &format!("{k}::{up}")).trim().to_string();
        let slug_in = g("slug");
        let slug_src = if slug_in.is_empty() { up.to_string() } else { slug_in };
        let Some(slug) = core::models::clean_slug(Some(&slug_src)) else { continue };
        let mut c: Option<Row> = cat.by_slug.get(&slug).cloned();
        if p.str("type") == "kiro" {
            c = if up != "auto" { catalog::match_in(&cat, up) } else { None };
            if let Some(cc) = c.as_mut() {
                let n_part = cc.opt_str("name").unwrap_or(up).split(": ").last().unwrap_or(up).to_string();
                cc.insert("name".into(), json!(format!("Kiro: {n_part}")));
                let imgs = upm.get(up).and_then(|x| x.get("images")).is_some_and(|v| super::providers_ops::nonempty(Some(v)));
                cc.insert("modalities".into(), json!(if imgs { "text,image" } else { "text" }));
            }
        }
        let pin_in = g("pin");
        let pout_in = g("pout");
        let (Some(pin0), Some(pout0)) = (
            if pin_in.is_empty() { Some(0.0) } else { parse_float(&pin_in) },
            if pout_in.is_empty() { Some(0.0) } else { parse_float(&pout_in) },
        ) else {
            continue;
        };
        let ctx_in = g("ctx");
        let max_in = g("max");
        let ctx_v: Option<i64> = if ctx_in.is_empty() { None } else { parse_int(&ctx_in) };
        let mo_v: Option<i64> = if max_in.is_empty() { None } else { parse_int(&max_in) };
        // Preis: Eingabe × (1+Marge); Nullpreis wird übersprungen, Privat-Kiro ist immer kostenlos
        let (mut pin, mut pout) = (pin0 * mf, pout0 * mf);
        if private_free {
            pin = 0.0;
            pout = 0.0;
        } else if pin <= 0.0 && pout <= 0.0 {
            skipped_free.push(up.to_string());
            continue;
        }
        let existing_mid = db::q1("SELECT id FROM models WHERE slug=?", &[&slug]).map(|r| r.i64("id"));
        let mid = match existing_mid {
            Some(id) => id,
            None => {
                let name = {
                    let v = g("name");
                    if !v.is_empty() {
                        v
                    } else {
                        c.as_ref().and_then(|c| c.opt_str("name").map(str::to_string)).unwrap_or_else(|| slug.clone())
                    }
                };
                let author = if slug.contains('/') { slug.split('/').next().unwrap_or("").to_string() } else { p.str("name").to_string() };
                let desc = c.as_ref().and_then(|c| c.opt_str("description").map(str::to_string));
                let alias: Option<String> = if up != slug { Some(up.to_string()) } else { None };
                let mods = c.as_ref().and_then(|c| c.opt_str("modalities").map(str::to_string)).unwrap_or_else(|| "text".into());
                db::ex(
                    "INSERT INTO models(slug, name, author, description, aliases, input_modalities, enabled, created_at) VALUES(?,?,?,?,?,?,1,?)",
                    &[&slug, &name, &author, &desc, &alias, &mods, &db::now()],
                )
            }
        };
        if p.str("type") == "kiro" && c.is_none() && upm.get(up).and_then(|x| x.get("images")).is_some_and(|v| super::providers_ops::nonempty(Some(v))) {
            db::ex("UPDATE models SET input_modalities='text,image' WHERE id=?", &[&mid]);
        }
        if let Some(cc) = &c {
            let released = cc.opt_i64("created").filter(|ts| *ts != 0).map(|ts| crate::ui::fmt::date_f(ts as f64));
            db::ex(
                "UPDATE models SET released_at=COALESCE(released_at, ?), output_modalities=?, supported_params=COALESCE(supported_params, ?) WHERE id=?",
                &[&released, &cc.opt_str("out_modalities").unwrap_or("text"), &cc.opt_str("params"), &mid],
            );
        }
        let u2 = upm.get(up).cloned().unwrap_or(Value::Null);
        if u2.get("kind").and_then(Value::as_str) == Some("other") {
            continue; // Bild/Video/Audio: über /chat bzw. /embeddings nicht nutzbar
        }
        let mut pcr = c.as_ref().and_then(|c| c.opt_f64("price_cache_read"));
        let mut pcw = c.as_ref().and_then(|c| c.opt_f64("price_cache_write"));
        let mut ctx_eff = ctx_v;
        let has_tags = nonempty_val(u2.get("tags"));
        if has_tags {
            pcr = u2.get("pcr").and_then(Value::as_f64);
            pcw = None;
            ctx_eff = ctx_eff.or_else(|| u2.get("ctx").and_then(Value::as_i64));
        }
        if u2.get("kind").and_then(Value::as_str) == Some("embed") {
            pout = 0.0;
        }
        let has_route = db::q1(
            "SELECT 1 FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?",
            &[&mid, &pid, &up],
        )
        .is_some();
        if !has_route {
            let m2 = |v: Option<f64>| v.map(|x| x * mf);
            let mut lg_thr = c.as_ref().and_then(|c| c.opt_i64("long_threshold"));
            let mut lg_in = c.as_ref().and_then(|c| c.opt_f64("price_in_long"));
            let mut lg_out = c.as_ref().and_then(|c| c.opt_f64("price_out_long"));
            let mut lg_cr = c.as_ref().and_then(|c| c.opt_f64("price_cache_read_long"));
            let mut lg_cw = c.as_ref().and_then(|c| c.opt_f64("price_cache_write_long"));
            if has_tags {
                lg_thr = None;
                lg_in = None;
                lg_out = None;
                lg_cr = None;
                lg_cw = None;
            }
            if p.str("type") == "azure" {
                let f = u2.get("catalog_factor").and_then(Value::as_f64);
                for v in [&mut pcr, &mut pcw, &mut lg_in, &mut lg_out, &mut lg_cr, &mut lg_cw] {
                    *v = v.zip(f).map(|(v, f)| v * f);
                }
                lg_thr = lg_thr.filter(|_| f.is_some());
            }
            if let Some(o) = u2.get("own").filter(|v| v.is_object()) {
                // Bedrock/Azure: Anbieter-Preisliste ist maßgeblich (eigenes Format wie bedrock::route_prices)
                pcr = o.get("price_cache_read").and_then(Value::as_f64);
                pcw = o.get("price_cache_write").and_then(Value::as_f64);
                let has_long = o.get("price_in_long").is_some_and(|v| !v.is_null());
                lg_thr = if has_long { Some(o.get("long_threshold").and_then(Value::as_i64).or(lg_thr).unwrap_or(100_000)) } else { None };
                lg_in = if has_long { o.get("price_in_long").and_then(Value::as_f64) } else { None };
                lg_out = if has_long { o.get("price_out_long").and_then(Value::as_f64) } else { None };
                lg_cr = if has_long { o.get("price_cache_read_long").and_then(Value::as_f64) } else { None };
                lg_cw = if has_long { o.get("price_cache_write_long").and_then(Value::as_f64) } else { None };
            }
            if private_free {
                pcr = None;
                pcw = None;
                lg_thr = None;
                lg_in = None;
                lg_out = None;
                lg_cr = None;
                lg_cw = None;
            }
            let caps = if p.str("type") != "anthropic" { u2.get("caps").and_then(Value::as_str).map(str::to_string) } else { None };
            db::ex(
                "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, price_cache_read, price_cache_write, \
                 context_length, max_output, priority, enabled, long_threshold, price_in_long, price_out_long, price_cache_read_long, \
                 price_cache_write_long, reasoning_caps) VALUES(?,?,?,?,?,?,?,?,?,0,1,?,?,?,?,?,?)",
                &[
                    &mid, &pid, &up, &pin, &pout, &m2(pcr), &m2(pcw), &ctx_eff, &mo_v,
                    &lg_thr, &m2(lg_in), &m2(lg_out), &m2(lg_cr), &m2(lg_cw), &caps,
                ],
            );
            if let Some(pk) = u2.get("price_key").and_then(Value::as_str) {
                db::ex("UPDATE routes SET price_key=? WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&pk, &mid, &pid, &up]);
                if u2.get("modalities").and_then(Value::as_str).is_some_and(|m| m.contains("image")) {
                    db::ex(
                        "UPDATE models SET input_modalities=CASE WHEN input_modalities LIKE '%image%' THEN input_modalities \
                         ELSE COALESCE(input_modalities,'text') || ',image' END WHERE id=?",
                        &[&mid],
                    );
                }
            }
            // Geo je Route, wenn der Import sie liefert (Bedrock-Profile eu./global., Vertex-Einrichtung) –
            // NULL = erbt vom Anbieter. Azure setzt sie unten zusammen mit dem Dialekt-Marker.
            if p.str("type") != "azure"
                && let Some(g) = u2.get("geo").and_then(Value::as_str).and_then(crate::core::geo::norm)
            {
                db::ex(
                    "UPDATE routes SET geo=? WHERE model_id=? AND provider_id=? AND upstream_model=?",
                    &[&g, &mid, &pid, &up],
                );
            }
            // Azure: Dialekt-Marker + Geo je Deployment-Typ (routes.geo, NULL = erbt vom Provider)
            if p.str("type") == "azure" {
                let api = u2.get("upstream_api").and_then(Value::as_str).unwrap_or("azure-openai");
                let geo_v: Option<String> = u2.get("geo").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                // Geo nur setzen, wenn sie vom Provider abweicht (sonst NULL = erbt) – in der Praxis
                // je Deployment explizit setzen (Global/DataZone/Regional), damit die Anzeige stimmt.
                db::ex(
                    "UPDATE routes SET upstream_api=?, geo=? WHERE model_id=? AND provider_id=? AND upstream_model=?",
                    &[&api, &geo_v, &mid, &pid, &up],
                );
            }
            if u2.get("kind").and_then(Value::as_str) == Some("embed") {
                db::ex("UPDATE models SET output_modalities='embeddings' WHERE id=?", &[&mid]);
            }
            n += 1;
        }
    }
    db::audit("models_import", json!({"provider": p.str("name"), "count": n}), Some(u.i64("id")));
    if p.str("type") == "vertex" {
        let _ = crate::vertex::sync(); // Preisstufen und Protokoll der neuen Routen
    }
    if p.str("type") == "anthropic" {
        let _ = crate::admin::sync_reasoning_caps(&state, &p).await;
    }
    let _ = catalog::sync_models(&state).await;
    let _ = reasoning::sync_api_efforts(&state).await;
    provider_sync::sync_deepinfra(&state).await;
    if !skipped_free.is_empty() {
        let shown: Vec<&str> = skipped_free.iter().take(6).map(String::as_str).collect();
        let more = if skipped_free.len() > 6 { " …" } else { "" };
        return ok_go(
            "/admin/models",
            &format!(
                "{n} Modell-Route(n) von {} importiert – {} ohne Preis übersprungen ({}{more}): Preis eintragen und erneut importieren",
                p.str("name"),
                skipped_free.len(),
                shown.join(", ")
            ),
        );
    }
    ok_go("/admin/models", &format!("{n} Modell-Route(n) von {} importiert", p.str("name")))
}

/// Python-Truthy für optionale JSON-Werte.
fn nonempty_val(v: Option<&Value>) -> bool {
    super::providers_ops::nonempty(v)
}
