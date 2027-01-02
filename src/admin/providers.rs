//! Provider (Haupt-Keys): Liste, anlegen/ändern, ausblenden, löschen, OpenRouter-Zugang, Modellimport, Preis-Abgleich.

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use serde_json::{Map, Value, json};

use super::helpers::{admin, arr, ctx, err_go, fbool, fget, fstr, ok_go, parse_float, parse_int};
use super::tuples::IdMap;
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::req::{ReqInfo, parse_urlencoded};

/// POST /admin/providers/vertex – Google Vertex AI (GCP Service-Account) im UI einrichten (klar getrennt von Google AI Studio).
pub async fn vertex_setup(State(state): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let project = fstr(&f, "project");
    let region = fstr(&f, "region");
    let sa_json = fstr(&f, "service_account_json");
    let owner = if fbool(&f, "private") { Some(u.i64("id")) } else { None };
    let proj_opt = if project.trim().is_empty() { None } else { Some(project.as_str()) };
    match crate::vertex::setup_providers(proj_opt, &region, &sa_json, owner, Some(u.i64("id"))) {
        Ok(res) => {
            crate::vertex::prices::refresh_soon(&state.0.client);
            let new_n = res.get("sync").and_then(|s| s.get("new")).and_then(Value::as_i64).unwrap_or(0);
            let reg = res.get("region").and_then(Value::as_str).unwrap_or("global");
            ok_go("/admin/providers", &format!("Google Vertex AI ({reg}) eingerichtet – {new_n} neue Routen synchronisiert"))
        }
        Err(e) => err_go("/admin/providers", &e),
    }
}

/// Preis-Presets mit Zeittarif (Stand Nov. 2026; Python `TIME_PRICING_PRESETS`).
pub fn time_pricing_preset(name: &str) -> Option<Value> {
    match name {
        "qwencloud-deepseek" => Some(json!({"tz": "Asia/Shanghai", "factor": 2.0, "label": "Peak",
            "windows": [{"days": [0,1,2,3,4,5,6], "from": "08:00", "to": "22:00"}], "holiday_mode": "off", "holidays": []})),
        "deepseek" => Some(json!({"tz": "Asia/Shanghai", "factor": 2.0, "label": "Peak",
            "windows": [{"days": [0,1,2,3,4], "from": "09:00", "to": "12:00"}, {"days": [0,1,2,3,4], "from": "14:00", "to": "18:00"}],
            "holiday_mode": "off", "holidays": DEEPSEEK_HOLIDAYS})),
        _ => None,
    }
}

const DEEPSEEK_HOLIDAYS: &[&str] = &[
    "2026-01-01", "2026-01-02", "2026-01-03", "2026-02-15", "2026-02-16", "2026-02-17", "2026-02-18", "2026-02-19",
    "2026-02-20", "2026-02-21", "2026-02-22", "2026-02-23", "2026-04-04", "2026-04-05", "2026-04-06", "2026-05-01",
    "2026-05-02", "2026-05-03", "2026-05-04", "2026-05-05", "2026-06-19", "2026-06-20", "2026-06-21", "2026-09-25",
    "2026-09-26", "2026-09-27", "2026-10-01", "2026-10-02", "2026-10-03", "2026-10-04", "2026-10-05", "2026-10-06",
    "2026-10-07", "2027-01-01", "2027-01-02", "2027-01-03", "2027-02-05", "2027-02-06", "2027-02-07", "2027-02-08",
    "2027-02-09", "2027-02-10", "2027-02-11", "2027-02-12", "2027-02-13", "2027-04-03", "2027-04-04", "2027-04-05",
    "2027-05-01", "2027-05-02", "2027-05-03", "2027-05-04", "2027-05-05", "2027-06-09", "2027-09-15", "2027-10-01",
    "2027-10-02", "2027-10-03", "2027-10-04", "2027-10-05", "2027-10-06", "2027-10-07",
];

/// Batch-Presets: Provider → (Batch-Typ, Rabatt-Faktor).
fn batch_preset(name: &str) -> Option<(&'static str, f64)> {
    match name {
        "openai" => Some(("openai", 0.5)),
        "anthropic" => Some(("anthropic", 0.5)),
        "groq" | "mistral" | "together" | "xai" => Some(("openai", 0.5)),
        _ => None,
    }
}

/// Provider-Vorlagen (Name, Anzeige, Typ, Base-URL, Token-Feld).
pub const PRESETS: &[(&str, &str, &str, &str, &str)] = &[
    ("openai", "OpenAI", "openai", "https://api.openai.com/v1", "max_completion_tokens"),
    ("anthropic", "Anthropic", "anthropic", "https://api.anthropic.com/v1", "max_tokens"),
    ("bedrock", "AWS Bedrock (Frankfurt)", "bedrock", "https://bedrock-runtime.eu-central-1.amazonaws.com", "max_tokens"),
    ("kiro", "Kiro (API-Key)", "kiro", "https://q.us-east-1.amazonaws.com", "max_tokens"),
    ("openrouter", "OpenRouter (echte Anbieter dahinter)", "openrouter", "https://openrouter.ai/api/v1", "max_tokens"),
    ("google-ai-studio", "Google AI Studio (API-Key)", "openai", "https://generativelanguage.googleapis.com/v1beta/openai", "max_tokens"),
    ("deepseek", "DeepSeek", "openai", "https://api.deepseek.com/v1", "max_tokens"),
    ("meta", "Meta Model API", "openai", "https://api.meta.ai/v1", "max_tokens"),
    ("xiaomi", "Xiaomi MiMo", "openai", "https://api.xiaomimimo.com/v1", "max_completion_tokens"),
    ("xai", "xAI (Grok)", "openai", "https://api.x.ai/v1", "max_tokens"),
    ("mistral", "Mistral", "openai", "https://api.mistral.ai/v1", "max_tokens"),
    ("zai", "Z.ai (GLM)", "openai", "https://api.z.ai/api/paas/v4", "max_tokens"),
    ("moonshot", "Kimi (Moonshot)", "openai", "https://api.moonshot.ai/v1", "max_tokens"),
    ("qwen", "Qwen Cloud (Frankfurt)", "openai", "https://eu-central-1.maas.qwencloudapi.com/compatible-mode/v1", "max_completion_tokens"),
    ("qwen-tokenplan", "Qwen Token Plan (Abo)", "openai", "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1", "max_completion_tokens"),
    ("tencent", "Tencent TokenHub (Hunyuan)", "openai", "https://tokenhub-intl.tencentcloudmaas.com/v1", "max_tokens"),
    ("minimax", "MiniMax", "openai", "https://api.minimax.io/v1", "max_tokens"),
    ("cohere", "Cohere", "openai", "https://api.cohere.ai/compatibility/v1", "max_tokens"),
    ("inclusionai", "inclusionAI (Ant Ling)", "openai", "https://api.ant-ling.com/v1", "max_tokens"),
    ("ollama", "Ollama Cloud", "openai", "https://ollama.com/v1", "max_tokens"),
    ("groq", "Groq", "openai", "https://api.groq.com/openai/v1", "max_tokens"),
    ("deepinfra", "DeepInfra", "openai", "https://api.deepinfra.com/v1/openai", "max_tokens"),
    ("together", "Together", "openai", "https://api.together.xyz/v1", "max_tokens"),
    ("fireworks", "Fireworks", "openai", "https://api.fireworks.ai/inference/v1", "max_tokens"),
    ("cerebras", "Cerebras", "openai", "https://api.cerebras.ai/v1", "max_completion_tokens"),
    ("azure", "Azure / Microsoft Foundry", "azure", "https://<resource>.services.ai.azure.com", "max_tokens"),
    ("llama-cpp", "llama.cpp (lokal)", "openai", "http://127.0.0.1:8080/v1", "max_tokens"),
    ("ollama-local", "Ollama (lokal)", "openai", "http://127.0.0.1:11434/v1", "max_tokens"),
    ("vllm", "vLLM (lokal)", "openai", "http://127.0.0.1:8000/v1", "max_tokens"),
    ("sglang", "SGLang (lokal)", "openai", "http://127.0.0.1:30000/v1", "max_tokens"),
    ("lm-studio", "LM Studio (lokal)", "openai", "http://127.0.0.1:1234/v1", "max_tokens"),
    ("local-openai", "Lokaler OpenAI-kompatibler Server", "openai", "http://127.0.0.1:8080/v1", "max_tokens"),
];

/// GET /admin/providers – Liste der Haupt-Provider mit Zeittarif-Info und OpenRouter-Kennzahlen.
pub async fn list(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows = db::q(
        "SELECT p.*, (SELECT COUNT(*) FROM routes r WHERE r.provider_id=p.id) nroutes FROM providers p WHERE p.via_id IS NULL ORDER BY name",
        &[],
    );
    let mut orinfo = Map::new();
    let mut tpinfo = Map::new();
    let mut now_f = Map::new();
    let mut poolinfo = Map::new();
    let mut testinfo = Map::new();
    let mut entra = Map::new();
    for p in &rows {
        // Multi-Key-Pooling (feat-routing): Pool-Keys (nur Maske/Label/Status) + letztes Testergebnis.
        let keys: Vec<Value> = crate::provider_keys::list_keys(p.i64("id"))
            .into_iter()
            .map(|k| {
                json!({
                    "id": k.id, "label": k.label, "mask": k.mask,
                    "enabled": k.enabled, "cooldown": k.cooldown,
                    "weight": k.weight, "fail_count": k.fail_count, "last_error": k.last_error,
                })
            })
            .collect();
        poolinfo.insert(p.i64("id").to_string(), Value::Array(keys));
        if let Some(t) = crate::provider_keys::last_test(p.i64("id")) {
            testinfo.insert(p.i64("id").to_string(), json!({"ok": t.ok, "status": t.status, "latency_ms": t.latency_ms, "models": t.models, "message": t.message}));
        }
        if p.str("type") == "azure" {
            let c = crate::azure::creds::Creds::from_provider(p);
            if c.is_entra() {
                let arm = c.arm();
                entra.insert(
                    p.i64("id").to_string(),
                    json!({"tenant_id": c.tenant_id(), "client_id": c.client_id(), "subscription_id": arm.map(|a| &a.subscription_id),
                           "resource_group": arm.map(|a| &a.resource_group), "account_name": arm.map(|a| &a.account_name)}),
                );
            }
        }
        if p.str("type") == "openrouter" {
            let c = db::q1(
                "SELECT COUNT(DISTINCT p2.id) n, COUNT(r.id) nr, COUNT(DISTINCT r.model_id) nm FROM providers p2 \
                 LEFT JOIN routes r ON r.provider_id=p2.id AND r.enabled=1 WHERE p2.via_id=? AND p2.enabled=1",
                &[&p.i64("id")],
            )
            .unwrap_or_default();
            orinfo.insert(
                p.i64("id").to_string(),
                json!({"providers": c.i64("n"), "routes": c.i64("nr"), "models": c.i64("nm"),
                       "stats": crate::openrouter::stats(p), "running": crate::openrouter::sync::running(p.i64("id"))}),
            );
        }
        let tp = core::timepricing::parse_time_pricing(&Value::from(p.opt_str("time_pricing").unwrap_or("")));
        tpinfo.insert(p.i64("id").to_string(), tp.map(Value::Object).unwrap_or(Value::Null));
        let (f, lbl) = core::timepricing::price_factor(p, None);
        now_f.insert(p.i64("id").to_string(), json!([f, lbl])); // Python: Tupel (Faktor, Label)
    }
    let presets: Vec<Value> = PRESETS.iter().map(|(n, l, t, b, f)| json!([n, l, t, b, f])).collect();
    let tp_presets: Map<String, Value> = ["qwencloud-deepseek", "deepseek"]
        .iter()
        .filter_map(|n| time_pricing_preset(n).map(|v| (n.to_string(), v)))
        .collect();
    let c = ctx(vec![
        ("rows", arr(rows)),
        ("presets", Value::Array(presets)),
        ("tp_presets", Value::Object(tp_presets)),
        ("tie_presets", json!(["qwen-tokenplan"])),
    ]);
    let mut c = super::tuples::ctx_mj(c);
    c.insert("tpinfo".into(), IdMap::from_json(tpinfo));
    c.insert("now_f".into(), IdMap::from_json(now_f));
    c.insert("orinfo".into(), IdMap::from_json(orinfo));
    c.insert("poolinfo".into(), IdMap::from_json(poolinfo));
    c.insert("testinfo".into(), IdMap::from_json(testinfo));
    c.insert("entra".into(), IdMap::from_json(entra));
    super::helpers::page_v(&req, &u, &s, "admin/providers.html", c)
}

/// POST /admin/providers – anlegen oder ändern (Name, Typ, Base-URL, Key verschlüsselt, Flags).
pub async fn save(State(state): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut id = parse_int(&fstr(&f, "id")).unwrap_or(0);
    if id != 0
        && let Some(m) = db::q1("SELECT name FROM providers WHERE id=?", &[&id]).and_then(|r| crate::ext::v3::declarative::locked("provider", r.str("name")))
    {
        return err_go("/admin/providers", &m);
    }
    let name = fstr(&f, "name").trim().to_lowercase().replace(' ', "-");
    let base_url = fstr(&f, "base_url").trim().trim_end_matches('/').to_string();
    if name.is_empty() || !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
        return err_go("/admin/providers", "Name und Base-URL (http/https) nötig");
    }
    // SSRF-Speicherwache (P2 #8): URL sauber parsen, Host prüfen. Ziel-Hosts mit privaten/
    // Loopback-Adressen sind nur für lokale Anbieter erlaubt (geo=local) oder wenn
    // LR_PLAIN_UPSTREAMS den Host explizit freigibt (Test-/Shim-Betrieb, s. reasoning::info).
    {
        let geo_early = fstr(&f, "geo").trim().to_string();
        let reg_early = fstr(&f, "region").trim().to_string();
        let is_local_geo = crate::core::geo::norm(&geo_early) == Some("local")
            || (geo_early.is_empty()
                && reg_early.is_empty()
                && url::Url::parse(&base_url).ok().and_then(|u| u.host_str().map(crate::core::geo::is_local_host)).unwrap_or(false));
        if let Err(why) = ssrf_check(&base_url, is_local_geo) {
            return err_go("/admin/providers", &why);
        }
    }
    let mut ty = fget(&f, "type").unwrap_or("openai").to_string();
    if !matches!(ty.as_str(), "openai" | "anthropic" | "bedrock" | "kiro" | "openrouter" | "azure" | "vertex") {
        ty = "openai".into();
    }
    let mut base_url = base_url;
    let mut batch_api = fstr(&f, "batch_api");
    let mut batch_factor = fstr(&f, "batch_factor");
    let mut private = fbool(&f, "private");
    if ty == "openrouter" {
        if !crate::openrouter::is_openrouter(Some(&base_url)) {
            return err_go("/admin/providers", "OpenRouter-Base-URL: https://openrouter.ai/api/v1");
        }
        base_url = crate::openrouter::base();
        batch_api = "local".into();
        batch_factor = "1".into();
        private = false;
    }
    if ty == "kiro" {
        if !crate::kiro::is_kiro(&base_url) {
            return err_go(
                "/admin/providers",
                "Kiro-Base-URL: https://q.us-east-1.amazonaws.com oder https://q.eu-central-1.amazonaws.com",
            );
        }
        batch_api = "off".into();
        batch_factor = "1".into();
    }
    if ty == "bedrock" {
        base_url = strip_bedrock_suffix(&base_url);
        if !crate::bedrock::is_bedrock(&base_url) {
            return err_go("/admin/providers", "Bedrock-Base-URL: https://bedrock-runtime.<region>.amazonaws.com");
        }
    }
    if ty == "azure" {
        base_url = strip_azure_suffix(&base_url);
        // N3: Host exakt prüfen (kein Präfix-/Substring-Vergleich) – Loopback nur als exakter Host.
        if !crate::azure::azure_secret_ok(&base_url) {
            return err_go(
                "/admin/providers",
                "Azure-Base-URL: https://<resource>.services.ai.azure.com oder https://<resource>.openai.azure.com (ohne Pfad)",
            );
        }
    }
    if ty == "vertex" {
        let Some(b) = crate::vertex::normalize_base(&base_url) else {
            return err_go("/admin/providers", "Vertex-Base-URL: https://aiplatform.googleapis.com/v1/projects/<projekt>/locations/global");
        };
        base_url = b;
        let key = fstr(&f, "api_key");
        if !key.trim().is_empty() && !crate::vertex::is_sa(&key) {
            return err_go("/admin/providers", "Vertex braucht als Key das Service-Account-JSON");
        }
    }
    let disc_raw = fstr(&f, "price_discount").replace(',', ".");
    let discount = parse_float(&disc_raw);
    if ty == "vertex" && !disc_raw.trim().is_empty() && !discount.is_some_and(|d| (0.0..100.0).contains(&d)) {
        return err_go("/admin/providers", "Rabatt: Zahl von 0 bis unter 100");
    }
    // Extra-Header: JSON-Objekt, Werte als Strings (Python: json.dumps der str-Werte)
    let eh = fstr(&f, "extra_headers");
    let mut hdr_map: Map<String, Value> = if eh.trim().is_empty() {
        Map::new()
    } else {
        match serde_json::from_str::<Value>(&eh) {
            Ok(Value::Object(o)) => o
                .into_iter()
                .map(|(k, v)| (k, Value::String(match v { Value::String(s) => s, other => other.to_string() })))
                .collect(),
            _ => return err_go("/admin/providers", "Extra-Header müssen ein JSON-Objekt sein"),
        }
    };
    // Bedrock: „Globale Profile importieren (global.*)“ – setzt/entfernt x-lr-import-global
    // in extra_headers (Standard aus = nur EU-Profile; globale Profile verarbeiten Daten weltweit).
    if ty == "bedrock" {
        let want_global = fbool(&f, "import_global");
        hdr_map.retain(|k, _| !k.eq_ignore_ascii_case("x-lr-import-global"));
        if want_global {
            hdr_map.insert("x-lr-import-global".into(), json!("1"));
        }
    }
    // Ein Webhook-Secret ist kein Header: verschlüsselt ablegen statt lesbar in diesem Feld.
    let wh_enc = crate::ext::genmedia::driver::take_webhook_secret(&mut hdr_map);
    let hdr = serde_json::to_string(&Value::Object(hdr_map)).unwrap_or_else(|_| "{}".into());
    let tf_in = fget(&f, "token_field").unwrap_or("max_tokens");
    let tf = if tf_in == "max_completion_tokens" { "max_completion_tokens" } else { "max_tokens" };
    let tp_in = fstr(&f, "time_pricing").trim().to_string();
    let tp: Option<String> = if !tp_in.is_empty() {
        if core::timepricing::parse_time_pricing(&Value::from(tp_in.as_str())).is_none() {
            return err_go("/admin/providers", "Zeittarif ungültig – Format siehe Hilfe unter dem Feld");
        }
        Some(tp_in)
    } else if id == 0 {
        time_pricing_preset(&name).map(|v| v.to_string())
    } else {
        None
    };
    let mut ba: Option<String> = match batch_api.as_str() {
        "off" | "local" | "openai" | "anthropic" => Some(batch_api.clone()),
        _ => None,
    };
    let mut bf: Option<f64> = if batch_factor.trim().is_empty() {
        None
    } else {
        match parse_float(&batch_factor) {
            Some(v) if v > 0.0 && v <= 1.0 => Some(v),
            _ => return err_go("/admin/providers", "Batch-Faktor zwischen 0 und 1 (0.5 = 50 % Rabatt)"),
        }
    };
    if id == 0
        && ba.is_none()
        && let Some((typ, factor)) = batch_preset(&name)
    {
        ba = Some(if typ == ty { typ.to_string() } else { "local".into() });
        bf = Some(factor);
    }
    if matches!(ba.as_deref(), None | Some("local") | Some("off")) && bf.is_none() {
        bf = Some(1.0);
    }
    if ba.as_deref() == Some("local") {
        bf = Some(1.0);
    }
    let k = fstr(&f, "api_key").trim().to_string();
    // Azure-Entra-Formular: tenant/client/secret (+ optional ARM-Felder) → Entra-JSON im Key-Feld.
    let azure_entra = if ty == "azure" && fget(&f, "auth_mode") == Some("entra") {
        // Beim Bearbeiten heißt ein leeres Secret „behalten“.
        let old = fget(&f, "id").and_then(|i| i.trim().parse::<i64>().ok()).and_then(|i| db::q1("SELECT api_key_enc FROM providers WHERE id=?", &[&i]));
        let old = old.map(|p| crate::azure::creds::Creds::from_provider(&p));
        let tenant = fstr(&f, "tenant_id");
        let cid = fstr(&f, "client_id");
        let mut secret = fstr(&f, "client_secret");
        if secret.is_empty() {
            secret = old.as_ref().and_then(|c| c.client_secret()).unwrap_or("").to_string();
        }
        if tenant.trim().is_empty() || cid.trim().is_empty() || secret.is_empty() {
            return err_go("/admin/providers", "Entra: Tenant-ID, Client-ID und Client-Secret nötig (oder Key-Modus wählen)");
        }
        Some(crate::azure::creds::entra_json(
            &tenant,
            &cid,
            &secret,
            &fstr(&f, "subscription_id"),
            &fstr(&f, "resource_group"),
            &fstr(&f, "account_name"),
        ))
    } else {
        None
    };
    let k = azure_entra.unwrap_or(k);
    // Gesprächs-Kennung für den Prompt-Cache; ohne Feld (API-Posts) bleibt der Bestand.
    let cache_key = match fget(&f, "cache_key").map(|m| crate::proxy::cache_key::setting(m, &fstr(&f, "cache_key_header"))) {
        Some(Err(why)) => return err_go("/admin/providers", why),
        Some(Ok(v)) => Some(v),
        None => None,
    };
    // Region/Geo/geo_also vor jedem UPDATE/INSERT validieren (kein halb-gespeicherter Provider bei Geo-Fehler).
    let mut region_in = fstr(&f, "region").trim().to_string();
    if ty == "vertex" && region_in.is_empty() {
        region_in = crate::vertex::region_of_base(&base_url).unwrap_or_default();
    }
    let geo_in = fstr(&f, "geo").trim().to_string();
    let geo_also_in = fstr(&f, "geo_also").trim().to_string();
    let no_fb = fbool(&f, "no_fallback") as i64;
    let geo_explicit: Option<&'static str> = if geo_in.is_empty() {
        None
    } else {
        match crate::core::geo::norm(&geo_in) {
            Some(g) => Some(g),
            None => {
                return err_go("/admin/providers", &format!("Unbekannte Geo „{geo_in}“ (erlaubt: {})", crate::core::geo::GEOS.join(", ")));
            }
        }
    };
    let geo_also_v: Option<String> = if geo_also_in.is_empty() {
        None
    } else {
        let mut parts: Vec<&'static str> = Vec::new();
        for raw in geo_also_in.split(',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            match crate::core::geo::norm(t) {
                Some(g) => {
                    if !parts.contains(&g) {
                        parts.push(g);
                    }
                }
                None => {
                    return err_go("/admin/providers", &format!("Unbekannte Zusatz-Geo „{t}“ in geo_also (erlaubt: {})", crate::core::geo::GEOS.join(", ")));
                }
            }
        }
        if parts.is_empty() { None } else { Some(parts.join(",")) }
    };
    let host_local = crate::core::geo::is_local_host(
        url::Url::parse(&base_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default().as_str(),
    );
    let mut geo_v: Option<String> = geo_explicit.map(str::to_string);
    if geo_v.is_none() && !region_in.is_empty() {
        geo_v = Some(crate::core::geo::geo_of_region(&region_in).to_string());
    }
    if geo_v.is_none() && region_in.is_empty() && geo_in.is_empty() && host_local {
        geo_v = Some("local".to_string());
    }
    if geo_v.as_deref() != Some("local")
        && geo_also_v.as_deref().is_some_and(|a| a.split(',').any(|p| p == "local"))
    {
        return err_go("/admin/providers", "geo_also darf „local“ nur enthalten, wenn die Primär-Geo „local“ ist");
    }
    let region_v: Option<String> = if region_in.is_empty() { None } else { Some(region_in.clone()) };
    let label = fstr(&f, "label").trim().to_string();
    let label = if label.is_empty() { name.clone() } else { label };
    let enabled = fbool(&f, "enabled") as i64;
    let stream_usage = fbool(&f, "stream_usage") as i64;
    let now = db::now();
    let ba_v = ba.clone();
    if id != 0 {
        db::ex(
            "UPDATE providers SET name=?, label=?, type=?, base_url=?, extra_headers=?, token_field=?, stream_usage=?, enabled=?, time_pricing=? WHERE id=?",
            &[&name, &label, &ty, &base_url, &hdr, &tf, &stream_usage, &enabled, &tp, &id],
        );
        if !k.is_empty() {
            db::ex(
                "UPDATE providers SET api_key_enc=?, key_hint=?, funds_ok=NULL WHERE id=?",
                &[&crate::security::encrypt(&k), &crate::security::hint(&k), &id],
            );
        }
        if let Some(b) = &ba_v {
            db::ex("UPDATE providers SET batch_api=?, batch_factor=? WHERE id=?", &[b, &bf.unwrap_or(1.0), &id]);
        }
    } else {
        let enc = if k.is_empty() { None } else { Some(crate::security::encrypt(&k)) };
        let hint = if k.is_empty() { None } else { Some(crate::security::hint(&k)) };
        // P1 #9: enabled-Checkbox des Formulars gilt auch beim Anlegen (früher hart 1).
        // Fehlt das Feld ganz (API/Test-Posts ohne Formular), bleibt der Alt-Default 1.
        let enabled_new = if fget(&f, "enabled").is_some() { enabled } else { 1 };
        id = db::ex(
            "INSERT INTO providers(name, label, type, base_url, api_key_enc, key_hint, extra_headers, token_field, stream_usage, enabled, created_at, time_pricing) \
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            &[&name, &label, &ty, &base_url, &enc, &hint, &hdr, &tf, &stream_usage, &enabled_new, &now, &tp],
        );
        let ba_new = ba_v.clone().unwrap_or_else(|| "local".into());
        db::ex("UPDATE providers SET batch_api=?, batch_factor=? WHERE id=?", &[&ba_new, &bf.unwrap_or(1.0), &id]);
    }
    if wh_enc.is_some() {
        db::ex("UPDATE providers SET webhook_secret_enc=? WHERE id=?", &[&wh_enc, &id]);
    }
    if let Some(v) = &cache_key {
        db::ex("UPDATE providers SET cache_key=? WHERE id=?", &[v, &id]);
        crate::proxy::cache_key::forget_rejections();
    }
    let bk = fstr(&f, "billing_key").trim().to_string();
    if bk == "-" {
        db::ex("UPDATE providers SET billing_key_enc=NULL WHERE id=?", &[&id]);
    } else if !bk.is_empty() {
        db::ex("UPDATE providers SET billing_key_enc=? WHERE id=?", &[&crate::security::encrypt(&bk), &id]);
    }
    let owner: Option<i64> = if private { Some(u.i64("id")) } else { None };
    db::ex(
        "UPDATE providers SET owner_user_id=?, tie_prefer=?, pin_first=? WHERE id=?",
        &[&owner, &(fbool(&f, "tie_prefer") as i64), &(fbool(&f, "pin_first") as i64), &id],
    );
    let dc = fstr(&f, "data_collection");
    if dc == "allow" || dc == "deny" || dc.is_empty() {
        let dc_v: Option<String> = if dc.is_empty() { None } else { Some(dc) };
        db::ex("UPDATE providers SET data_collection=?, zdr=? WHERE id=?", &[&dc_v, &(fbool(&f, "zdr") as i64), &id]);
    }
    // Formular enthält geo-Feld? (Edit-Formular immer; API-Posts ohne Feld lassen Bestand unverändert.)
    let form_has_geo = fget(&f, "geo").is_some() || fget(&f, "region").is_some() || fget(&f, "geo_also").is_some();
    if form_has_geo || matches!(ty.as_str(), "azure" | "vertex") || id == 0 {
        // Auf CREATE immer schreiben (Auto-local greift); auf Edit nur bei Formular-Feldern
        // (Leeren löscht bewusst, s. region_v/geo_v=None oben).
        if id != 0 || form_has_geo || geo_v.is_some() || geo_also_v.is_some() {
            db::ex(
                "UPDATE providers SET region=?, geo=?, geo_also=?, no_fallback=? WHERE id=?",
                &[&region_v, &geo_v, &geo_also_v, &no_fb, &id],
            );
        }
    } else {
        // Kein Geo-Formular: nur no_fallback aus der Checkbox pflegen (falls vorhanden).
        if fget(&f, "no_fallback").is_some() {
            db::ex("UPDATE providers SET no_fallback=? WHERE id=?", &[&no_fb, &id]);
        }
    }
    // Lokale Anbieter: Batch immer lokal (kein Upstream-Batch an privaten Endpunkten).
    if geo_v.as_deref() == Some("local") {
        db::ex("UPDATE providers SET batch_api='local', batch_factor=1 WHERE id=?", &[&id]);
    }
    if ty == "openrouter" {
        let fee_in = fstr(&f, "fee_pct").replace(',', ".");
        let fee_src = if fee_in.trim().is_empty() {
            db::q1("SELECT fee_pct FROM providers WHERE id=?", &[&id]).and_then(|r| r.opt_f64("fee_pct"))
        } else {
            parse_float(&fee_in)
        };
        let fee = crate::openrouter::fee_pct(fee_src);
        db::ex("UPDATE providers SET fee_pct=?, or_scope=COALESCE(or_scope, 'all') WHERE id=?", &[&fee, &id]);
        if !k.is_empty() {
            let (_info, ferr) = crate::openrouter::account::check_key(&state.0.client, &k).await;
            if let Some(e) = ferr {
                return err_go(&format!("/admin/providers/{id}/openrouter"), &format!("Gespeichert, aber: {e}"));
            }
        }
        db::audit("provider_save", json!({"name": name, "key_changed": !k.is_empty(), "type": "openrouter"}), Some(u.i64("id")));
        return ok_go(&format!("/admin/providers/{id}/openrouter"), "Gespeichert – Abgleich mit OpenRouter läuft (≈ 1 Minute)");
    }
    if ty == "vertex" {
        if fget(&f, "price_discount").is_some() {
            db::ex("UPDATE providers SET price_discount=? WHERE id=?", &[&discount, &id]);
        }
        crate::vertex::sync();
        if !k.is_empty() {
            crate::vertex::prices::refresh_soon(&state.0.client); // anderes Konto, andere Preise
        }
    }
    db::audit("provider_save", json!({"name": name, "key_changed": !k.is_empty(), "private": private}), Some(u.i64("id")));
    ok_go(&format!("/admin/providers/{id}/import"), &format!("Provider '{name}' gespeichert – jetzt Modelle auswählen"))
}

/// SSRF-Speicherwache für Provider-Base-URLs (P2 #8).
/// Immer blockiert: leere/ungültige URL, Link-Local (169.254.0.0/16, fe80::/10),
/// unspezifiziert (0.0.0.0, ::), Multicast. Für Nicht-lokale Anbieter: nur `https://`,
/// keine Loopback-/privaten/CGNAT- oder Ein-Label-Hosts. `http://` + privat/loopback auf
/// jedem Port ist erlaubt bei `geo == "local"` oder wenn `LR_PLAIN_UPSTREAMS` den Host enthält
/// (Fake-Upstreams der Tests + lokale Shims – null bestehende Tests brechen).
fn ssrf_check(base_url: &str, is_local_geo: bool) -> Result<(), String> {
    let u = url::Url::parse(base_url).map_err(|_| "Base-URL ungültig (keine http/https-URL)".to_string())?;
    let host = u.host_str().filter(|h| !h.trim().is_empty()).ok_or_else(|| "Base-URL ohne Host".to_string())?;
    // LR_PLAIN_UPSTREAMS-Freigabe: exakter Host bzw. host:port statt Substring auf der gesamten URL.
    let plain_ok = crate::proxy::util::plain_upstream_match(&u);
    let local_host = crate::core::geo::is_local_host(host);
    // Immer-blockierte Adressen (IPv4, IPv6 inkl. Klammern, IPv4-mapped IPv6, AWS EC2 Metadata).
    if crate::proxy::util::is_always_blocked_ip(host) {
        return Err("Base-URL blockiert: Link-Local/Metadata/unspezifizierte/Multicast-Adresse ist nie ein gültiger Anbieter".into());
    }
    let local_allowed = is_local_geo || plain_ok;
    if local_host && !local_allowed {
        return Err("Base-URL blockiert: Loopback/private/Ein-Label-Hosts sind nur mit Geo „local“ (oder LR_PLAIN_UPSTREAMS) erlaubt".into());
    }
    if !is_local_geo && !plain_ok && u.scheme() != "https" {
        return Err("Base-URL blockiert: Für Nicht-lokale Anbieter ist nur https:// erlaubt (http nur bei Geo „local“)".into());
    }
    Ok(())
}

/// `base_url` für Bedrock: `/anthropic/v1` bzw. `/openai/v1` am Ende entfernen (Python-Regex).
fn strip_bedrock_suffix(url: &str) -> String {
    for suf in ["/anthropic/v1", "/openai/v1"] {
        if let Some(stripped) = url.strip_suffix(suf) {
            return stripped.to_string();
        }
    }
    url.to_string()
}

/// `base_url` für Azure: Host ohne Pfad – `/openai/v1`, `/anthropic/v1` (und Projekt-Pfade) entfernen.
fn strip_azure_suffix(url: &str) -> String {
    let mut u = url.trim_end_matches('/').to_string();
    for suf in ["/anthropic/v1", "/openai/v1", "/anthropic", "/openai"] {
        if let Some(stripped) = u.strip_suffix(suf) {
            u = stripped.trim_end_matches('/').to_string();
            break;
        }
    }
    // Projekt-Endpunkt `…/api/projects/<p>/openai/v1` → Resource-Host
    if let Some(i) = u.find("/api/projects/") {
        u.truncate(i);
        u = u.trim_end_matches('/').to_string();
    }
    u
}

#[allow(dead_code)]
fn _keep(_: Row, _: Option<Value>) {}
