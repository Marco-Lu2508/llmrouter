//! Upstream-Request: Header, URL + Payload je Anbieter-Dialekt (OpenAI, Anthropic, Kiro, Bedrock, OpenRouter).
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::{Map, Value, json};

use super::fields::{
    AN_BETAS, bedrock_invoke, cap_max, clean_an, clean_oa, client_betas, header_betas, int_or0, strip_betas,
    EMB_FIELDS,
};
use super::tools::fix_an_thinking;
use super::util::{pystr, truthy};
use crate::core::Route;
use crate::translate as tr;
use crate::{autocache, kiro, reasoning, thoughts, tiers};

pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Routen, die nur über OpenAIs Responses-API gehen (gelernt aus 404-Hinweis).
pub static RESP_ONLY: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
/// route_id → bis wann bei Bild-Requests ans Ende.
pub static IMG_TROUBLE: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// route_id → bis wann ans Ende (429), max. 5 min.
pub static RATE_COOL: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Provider-/Konto-ID → bis wann ans Ende (401/402/403).
pub static ACCOUNT_DOWN: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Route oder Anbieter bis `until` pausieren. Abgelaufene Einträge fliegen dabei raus, die Karte bleibt so klein wie die
/// Zahl der gerade gestörten Routen (sie wird je Request kopiert).
pub fn pause(map: &Mutex<HashMap<i64, f64>>, id: i64, until: f64) {
    let now = crate::core::now_ts();
    let mut m = map.lock();
    m.retain(|_, t| *t > now);
    m.insert(id, until);
}

pub type Hdrs = Vec<(String, String)>;

fn set_h(h: &mut Hdrs, k: &str, v: String) {
    h.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
    h.push((k.to_string(), v));
}

/// Header für den Upstream-Request (`_headers`). `client_beta` = anthropic-beta-Header des Clients.
pub fn headers(ptype: &str, api_key_enc: Option<&str>, extra_headers: Option<&str>, base_url: &str, client_beta: Option<&str>) -> Hdrs {
    let mut h: Hdrs = vec![("content-type".into(), "application/json".into())];
    let mut k = crate::security::decrypt(api_key_enc);
    // Google Vertex: Key = Service-Account-JSON → OAuth-Token (gecacht), immer als Bearer
    let vertex = crate::vertex::is_sa(&k);
    if vertex {
        k = crate::vertex::bearer(&k).unwrap_or_else(|e| {
            tracing::warn!("Vertex-Token: {e}");
            String::new()
        });
    }
    match ptype {
        "anthropic" if vertex => {
            if !k.is_empty() {
                h.push(("authorization".into(), format!("Bearer {k}")));
            }
            if let Some(cb) = client_beta.filter(|b| !b.is_empty()) {
                let betas: Vec<&str> = cb.split(',').map(str::trim).filter(|b| AN_BETAS.contains(b)).collect();
                if !betas.is_empty() {
                    h.push(("anthropic-beta".into(), betas.join(",")));
                }
            }
        }
        "anthropic" => {
            h.push(("anthropic-version".into(), ANTHROPIC_VERSION.into()));
            if !k.is_empty() {
                h.push(("x-api-key".into(), k));
            }
            if let Some(cb) = client_beta.filter(|b| !b.is_empty())
                && !base_url.contains("amazonaws.com")
                && !base_url.contains("bedrock-runtime")
            {
                let betas: Vec<&str> = cb.split(',').map(str::trim).filter(|b| AN_BETAS.contains(b)).collect();
                if !betas.is_empty() {
                    h.push(("anthropic-beta".into(), betas.join(",")));
                }
            }
        }
        "kiro" => {
            h = kiro::chat_headers(if k.is_empty() { None } else { Some(&k) }).into_iter().map(|(a, b)| (a.to_string(), b)).collect();
        }
        _ => {
            if !k.is_empty() {
                h.push(("authorization".into(), format!("Bearer {k}")));
            }
        }
    }
    if let Some(Value::Object(extra)) = extra_headers.filter(|s| !s.is_empty()).and_then(|s| serde_json::from_str::<Value>(s).ok()) {
        // `x-lr-*` sind interne Anbieter-Optionen (z. B. x-lr-import-global bei Bedrock) – nie zum Anbieter
        for (n, v) in extra.into_iter().filter(|(n, _)| !n.to_ascii_lowercase().starts_with("x-lr-")) {
            set_h(&mut h, &n, pystr(&v));
        }
    }
    h
}

pub fn route_headers(route: &Route, client_beta: Option<&str>) -> Hdrs {
    route_headers_key(route, client_beta, None)
}

/// Header für eine Route, optionally mit einem konkreten Schlüssel (Multi-Key-Pooling).
/// `override_key = Some(plain)` ersetzt den primären Provider-Key für diesen Versuch
/// (Azure-Routen nutzen weiterhin ihren eigenen Creds-Hook, Pool gilt dort nicht).
pub fn route_headers_key(route: &Route, client_beta: Option<&str>, override_key: Option<&str>) -> Hdrs {
    // Azure: EIN Hook – Dialekt/Auth komplett in crate::azure (api-key/x-api-key/Entra-Bearer).
    if crate::azure::is_azure_route(route) {
        let mut h = crate::azure::azure_headers(route);
        if let Some(Value::Object(extra)) = route.extra_headers.as_deref().filter(|s| !s.is_empty()).and_then(|s| serde_json::from_str::<Value>(s).ok()) {
            // N3: `x-lr-*` filtern wie im Normalzweig – interne Optionen nie an Microsoft.
            for (n, v) in extra.into_iter().filter(|(n, _)| !n.to_ascii_lowercase().starts_with("x-lr-")) {
                set_h(&mut h, &n, pystr(&v));
            }
        }
        return h;
    }
    match override_key {
        Some(p) if !p.is_empty() => {
            let enc = crate::security::encrypt(p);
            headers(&route.ptype, Some(&enc), route.extra_headers.as_deref(), &route.base_url, client_beta)
        }
        _ => headers(&route.ptype, route.api_key_enc.as_deref(), route.extra_headers.as_deref(), &route.base_url, client_beta),
    }
}

/// Erlaubte Betas aus dem Client-Header-Argument in einen Header-Wert (leer auf
/// Bedrock-Invoke – dort gilt das Body-Feld). Wird von `build_upstream` mit dem
/// `_lr_betas`-Wert aus dem Body gefüttert, wenn der Aufrufer keinen Header gab.
pub fn beta_header_for(route: &Route, client_beta: Option<&str>) -> Option<String> {
    if bedrock_invoke(route) {
        return None;
    }
    let cb = client_beta.filter(|b| !b.is_empty())?;
    let betas: Vec<&str> = cb.split(',').map(str::trim).filter(|b| AN_BETAS.contains(b)).collect();
    if betas.is_empty() { None } else { Some(betas.join(",")) }
}

/// Für /models-Abruf im Admin (Provider-Zeile statt Route-Zeile).
pub fn provider_headers(p: &crate::db::Row) -> Hdrs {
    use crate::db::RowExt;
    headers(p.str("type"), p.opt_str("api_key_enc"), p.opt_str("extra_headers"), "", None)
}

/// Map kurz als Value bearbeiten (die Helfer in thoughts/autocache arbeiten auf `Value`).
fn with_val<R>(p: &mut Map<String, Value>, f: impl FnOnce(&mut Value) -> R) -> R {
    let mut v = Value::Object(std::mem::take(p));
    let r = f(&mut v);
    if let Value::Object(m) = v {
        *p = m;
    }
    r
}

fn uid_of(body: &Value) -> Option<i64> {
    body.get("_lr_uid").and_then(Value::as_i64)
}

fn as_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn has_thinking_block(p: &Map<String, Value>) -> bool {
    p.get("messages").and_then(Value::as_array).is_some_and(|ms| {
        ms.iter().any(|m| {
            m.get("content").and_then(Value::as_array).is_some_and(|c| {
                c.iter().any(|b| b.is_object() && matches!(b.get("type").and_then(Value::as_str), Some("thinking" | "redacted_thinking")))
            })
        })
    })
}

/// 400-Gründe für Anthropic-native/Invoke-Routen, die der Client erwartet, statt still zu strippen:
/// gebührenträchtige Server-Tools auf Routen OHNE belegte Gebührensätze (Bedrock/Vertex-Code/Advisor
/// fehlen – s. `core::fees::family`), `inference_geo:"us"` ohne Geo-Faktor-Beleg, `container`
/// (Skills, keine Abrechnung), `compaction` ohne Beta oder mit `context_management`.
/// Web-Fetch + MCP-Connector + Client-Tools sind erlaubt (keine Zusatzgebühr / Client führt aus).
fn ant_reject_reasons(body: &Value, route: &crate::core::Route, betas: &HashSet<String>) -> Option<String> {
    if let Some(msg) = super::fields::reject_geo_us(body, route) {
        return Some(msg);
    }
    // `container` (Skills/Code-Execution-Container-Konfiguration): keine Abrechnung im Router → 400.
    if body.get("container").is_some_and(|v| !v.is_null()) {
        return Some("`container` (Skills/Container) wird nicht unterstützt – der Router rechnet Container-Zeit nicht ab. Code-Execution ohne Skills geht über das `code_execution`-Tool.".into());
    }
    let fees = super::fields::fee_tool_types(body);
    if !fees.is_empty() {
        let fam = crate::core::fees::family(route);
        // Belegte Familien: Anthropic direkt (alle), Vertex nur Web-Suche (Partner-Preis belegt;
        // Code-Execution/Advisor auf Vertex-Google-managed nicht belegt → 400).
        let ok = match fam {
            crate::core::fees::Family::AnthropicDirect => true,
            crate::core::fees::Family::Vertex => fees.iter().all(|t| t.starts_with("web_search")),
            _ => false,
        };
        if !ok {
            return Some(format!(
                "Server-Tool(s) {} werden für diesen Anbieter nicht abgerechnet (keine belegten Gebührensätze) – bitte Anthropic-direkt-Route nutzen. Eigene Funktionen, Client-Tools (bash/text_editor/memory/computer) und Web-Fetch gehen.",
                fees.join(", ")
            ));
        }
        // Advisor: Zielmodell muss beim selben Anbieter eine Route haben (sonst ist die
        // Iterations-Rate nicht belegt – fail-closed 400 statt schätzen).
        if let Some(am) = crate::core::fees::advisor_model_of(Some(body))
            && !advisor_route_known(route, &am)
        {
            return Some(format!("Advisor-Modell '{am}' hat keine Route beim Anbieter – Iterations-Kosten wären nicht belegt."));
        }
    }
    if body.get("compaction").is_some() {
        if !betas.contains("compact-2026-09-04") {
            return Some("compaction braucht die Beta compact-2026-09-04 (anthropic-beta-Header) – ohne Beta würde die Verdichtung still entfallen.".into());
        }
        if body.get("context_management").is_some() {
            return Some("compaction und context_management lassen sich nicht in einem Request kombinieren – bitte eines davon weglassen.".into());
        }
    }
    // `context_management`-Edits (clear_*, compact_* bei Token-Schwelle) sind Optimierungs-Hinweise: native Routen
    // bekommen die Betas (build_inner ergänzt sie), Routen ohne Beta-Transport lassen sie weg (strip_betas) –
    // die Antwort bleibt inhaltlich gleich. Ausdrücklich angeforderte Features (compaction-Feld, container,
    // mcp_servers, Gebühren-Server-Tools) sind dagegen nie still weg (s. oben bzw. an_only_feature).
    None
}

/// Anthropic-Features, die sich bei Übersetzung ins OpenAI-Format nicht abbilden lassen und deren Wegfall das
/// Ergebnis ändert (Betreiber-Regel: klare 400 statt still entfernen). Hinweise wie `context_management`,
/// `cache_control` oder `metadata` gehören nicht dazu.
fn an_only_feature(body: &Value) -> Option<String> {
    if body.get("container").is_some_and(|v| !v.is_null()) {
        return Some("container".into());
    }
    if body.get("compaction").is_some_and(|v| !v.is_null()) {
        return Some("compaction".into());
    }
    if body.get("mcp_servers").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        return Some("mcp_servers".into());
    }
    super::fields::fee_tool_types(body).into_iter().next().map(|t| format!("tools[].{t}"))
}

/// Hat das Zielmodell eine aktive Route beim selben Anbieter (für Advisor-Raten)?
fn advisor_route_known(route: &crate::core::Route, model: &str) -> bool {
    if model == route.upstream_model { return true; }
    crate::db::q1(
        "SELECT 1 FROM routes r JOIN providers p ON p.id=r.provider_id \
         WHERE r.upstream_model=? AND r.enabled=1 AND p.enabled=1 AND p.name=? LIMIT 1",
        &[&model, &route.pname],
    ).is_some()
}


/// Erstes gebührenpflichtiges Tool ohne Übersetzung (OpenAI-Format → Anthropic-Route).
fn first_untranslatable_fee_tool(body: &Value) -> Option<String> {
    body.get("tools").and_then(Value::as_array).and_then(|ts| {
        ts.iter().find_map(|t| {
            let ty = t.get("type").and_then(Value::as_str)?;
            if !ty.is_empty() && ty != "function" { Some(ty.to_string()) } else { None }
        })
    })
}

fn build_inner(in_fmt: &str, body: &Value, route: &Route, endpoint: &str) -> Result<(String, Map<String, Value>), String> {
    let base = route.base_url.trim_end_matches('/').to_string();
    let up = route.upstream_model.clone();
    let default_max = route.max_output.filter(|m| *m != 0).unwrap_or(8192);
    if endpoint == "embeddings" {
        let mut p = clean_oa(body, EMB_FIELDS);
        p.insert("model".into(), Value::String(up));
        return Ok((format!("{base}/embeddings"), p));
    }
    if route.ptype == "anthropic" {
        let mut caps = tr::an_caps(&up, route.reasoning_caps.as_deref());
        caps["max_output"] = route.max_output.map(Value::from).unwrap_or(Value::Null);
        let mut betas = client_betas(body, route);
        // Compaction ausdrücklich angefordert (Edit `compact_*` bzw. Feld `compaction`), aber ohne die zugehörige
        // Beta (Claude Code schickt sie nicht immer mit): Beta ergänzen statt 400 – nur bei nativen Routen, die
        // Betas überhaupt bekommen. Abgerechnet wird die Verdichtung über `usage.iterations` (core::fees).
        let mut auto_betas: Vec<&'static str> = Vec::new();
        if in_fmt == "anthropic" && (bedrock_invoke(route) || super::fields::an_native(route)) {
            let edit_compact = body
                .get("context_management")
                .and_then(|c| c.get("edits"))
                .and_then(Value::as_array)
                .is_some_and(|es| es.iter().any(|e| e.get("type").and_then(Value::as_str).is_some_and(|t| t.starts_with("compact"))));
            // Die Compaction-Edit steht in `context_management` – dafür auch dessen Beta (sonst entfernt strip_betas sie)
            for (want, beta) in [
                (edit_compact, "compact-2026-01-12"),
                (edit_compact, "context-management-2025-06-27"),
                (body.get("compaction").is_some(), "compact-2026-09-04"),
            ] {
                if want && !betas.contains(beta) {
                    betas.insert(beta.to_string());
                    auto_betas.push(beta);
                }
            }
        }
        // Klare 400 statt stillem Strippen, wo der Client das Feature erwartet.
        // Nur für native Anthropic-/Invoke-Routen (Bedrock inklusive) – bei Übersetzung
        // entscheidet an_to_oa_request (400 für computer/browser/mcp/web_fetch/tool_search).
        if in_fmt == "anthropic"
            && let Some(msg) = ant_reject_reasons(body, route, &betas)
        {
            return Err(msg);
        }
        let mut p;
        if in_fmt == "anthropic" {
            p = clean_an(body);
            p.insert("model".into(), Value::String(up));
            if !p.contains_key("max_tokens") {
                p.insert("max_tokens".into(), Value::from(default_max));
            }
            fix_an_thinking(&mut p, &caps);
            if let Some(Value::Object(th)) = p.get("thinking")
                && th.contains_key("block_binding")
                && (th.get("type").and_then(Value::as_str) != Some("adaptive") || base.contains("amazonaws.com"))
            {
                let nt: Map<String, Value> = th.iter().filter(|(k, _)| *k != "block_binding").map(|(k, v)| (k.clone(), v.clone())).collect();
                p.insert("thinking".into(), Value::Object(nt));
            }
            strip_betas(&mut p, &betas);
            // Bedrock-InvokeModel: Betas NICHT per Header, sondern im Body (Beta-Doc).
            // Erlaubte Betas dorthin transportieren statt beta-pflichtige Felder zu verlieren.
            if bedrock_invoke(route) && !betas.is_empty() {
                let mut v: Vec<String> = betas.iter().cloned().collect();
                v.sort();
                p.insert("anthropic_beta".into(), Value::Array(v.into_iter().map(Value::String).collect()));
            } else {
                for b in &auto_betas {
                    add_extra_beta(&mut p, b);
                }
            }
        } else {
            // OpenAI-Format in Anthropic-Route: Server-Tools haben kein 1:1-Gegenstück in der
            // Übersetzung (Provider führt aus, Router baut nichts nach) -> klare 400 statt still fallenlassen.
            if let Some(ty) = first_untranslatable_fee_tool(body) {
                return Err(format!("Tool-Typ '{ty}' (Anbieter führt aus, Gebühr) lässt sich nicht ins Anthropic-Format übersetzen – bitte Anthropic-Format mit Anthropic-Route nutzen."));
            }
            p = as_map(tr::oa_to_an_request(body, &up, default_max, Some(&caps))?);
        }
        cap_max(&mut p, route);
        with_val(&mut p, |v| thoughts::inject_an(v, uid_of(body)));
        if in_fmt != "anthropic"
            && !bedrock_invoke(route)
            && !crate::vertex::is_vertex_base(&base)
            && let Some(Value::Object(th)) = p.get("thinking")
            && th.get("type").and_then(Value::as_str) == Some("adaptive")
            && !th.contains_key("block_binding")
            && has_thinking_block(&p)
        {
            // Denkspur aus anderem Gespräch/Anbieter → Anthropic verwirft sie statt 400 (kostenneutral)
            let mut nt = th.clone();
            nt.insert("block_binding".into(), json!({"prefix_mismatch_behavior": "drop_block"}));
            p.insert("thinking".into(), Value::Object(nt));
            add_extra_beta(&mut p, "thinking-binding-controls-2026-08-01");
        }
        if crate::vertex::is_vertex_base(&base) {
            // Claude auf Vertex: Modell steckt in der URL, Version im Body
            let model = p.shift_remove("model").map(|v| pystr(&v)).unwrap_or_else(|| route.upstream_model.clone());
            p.insert("anthropic_version".into(), Value::String(crate::vertex::CLAUDE_VERSION.into()));
            let verb = if truthy(p.get("stream")) { "streamRawPredict" } else { "rawPredict" };
            return Ok((format!("{base}/models/{model}:{verb}"), p));
        }
        return Ok((format!("{base}/messages"), p));
    }
    // OpenAI-kompatibler Provider
    // Datei-Referenzen (ent-conv): Anthropic-`source.type=file`-Blöcke gibt es hier nicht
    // nativ – ohne den Check würden sie still übersetzt/verworfen. Klarer 400 statt Verlust.
    if in_fmt == "anthropic"
        && let Some(msg) = super::fields::reject_file_refs(body, route)
    {
        return Err(msg);
    }
    // Chat-Format: `{"type":"file","file":{"file_id":…}}` würde eine rohe Anbieter-Datei-ID ins Betreiber-Konto
    // durchreichen (dort lägen auch Dateien anderer Nutzer aus der Datei-Brücke). Ohne Brücke im Chat-Pfad → 400;
    // Inline-Inhalte (`file_data`) bleiben erlaubt.
    if in_fmt != "anthropic"
        && let Some(msg) = super::fields::reject_chat_file_ids(body)
    {
        return Err(msg);
    }
    let tf = route.token_field.as_deref().unwrap_or("max_tokens");
    let mut p;
    if in_fmt == "anthropic" {
        if let Some(f) = an_only_feature(body) {
            return Err(format!(
                "`{f}` führt nur Anthropic selbst aus – über diese Route (Übersetzung ins OpenAI-Format) ginge es verloren. Bitte ein Modell mit Anthropic-Route nutzen."
            ));
        }
        p = as_map(tr::an_to_oa_request(body, &up, tf)?);
    } else {
        p = clean_oa(body, super::fields::OA_FIELDS);
        p.insert("model".into(), Value::String(up));
        if tf == "max_completion_tokens"
            && let Some(v) = p.shift_remove("max_tokens")
        {
            p.insert("max_completion_tokens".into(), v);
        }
    }
    if super::fields::media_only_in_user(route) {
        super::fields::hoist_media(&mut p);
    }
    let rj = json!({"ptype": route.ptype, "base_url": route.base_url, "upstream_model": route.upstream_model});
    with_val(&mut p, |v| thoughts::inject_oa(v, uid_of(body), &rj));
    reasoning::apply_oa(&mut p, body, in_fmt, route);
    cap_max(&mut p, route);
    reasoning::fit_budget(&mut p, route);
    if truthy(p.get("stream")) && route.stream_usage.is_some_and(|s| s != 0) {
        let mut so = p.get("stream_options").and_then(Value::as_object).cloned().unwrap_or_default();
        so.insert("include_usage".into(), Value::Bool(true));
        p.insert("stream_options".into(), Value::Object(so));
    }
    Ok((format!("{base}/chat/completions"), p))
}

/// → (url, payload). `tier` = schon geprüftes Service-Tier (nur Live-Requests, nie Batch). Err = nicht übersetzbar (→ 400).
pub fn build_upstream(in_fmt: &str, body: &Value, route: &Route, endpoint: &str, tier: Option<&str>) -> Result<(String, Value), String> {
    let (url, mut p) = build_inner(in_fmt, body, route, endpoint)?;
    if endpoint != "embeddings" && crate::core::stats::explicit_cache(route) {
        // Claude cacht nur mit Markern – setzt der Client keine, setzen wir sie
        if route.ptype == "anthropic" {
            with_val(&mut p, autocache::an);
        } else if route.ptype == "openrouter" {
            with_val(&mut p, autocache::oa);
        }
    }
    if route.ptype == "kiro" && endpoint != "embeddings" {
        let sp = reasoning::spec(body, in_fmt);
        let rspec = json!({"off": sp.off, "effort": sp.effort, "exclude": sp.exclude});
        let oa = Value::Object(p);
        let req = kiro::build_request(&oa, &route.upstream_model, route.max_output, Some(&rspec), route.kiro_profile_arn.as_deref(), None);
        return Ok((format!("{}/generateAssistantResponse", route.base_url.trim_end_matches('/')), req));
    }
    if route.ptype == "openrouter" && endpoint != "embeddings" {
        let (mid, tag) = crate::openrouter::split_up(&route.upstream_model);
        p.insert("model".into(), Value::String(mid));
        if let Some(tag) = tag {
            // genau dieser Endpoint, kein stilles Ausweichen – Fallback macht der Router selbst
            p.insert("provider".into(), json!({"order": [tag], "allow_fallbacks": false}));
        }
        let cp = body.get("provider").filter(|v| v.is_object()).cloned().unwrap_or(Value::Null);
        let deny = cp.get("data_collection").map(pystr).is_some_and(|s| s.to_lowercase() == "deny");
        let zdr = cp.get("zdr") == Some(&Value::Bool(true));
        if deny || zdr {
            let mut pv = p.get("provider").and_then(Value::as_object).cloned().unwrap_or_default();
            if deny {
                pv.insert("data_collection".into(), json!("deny"));
            }
            if zdr {
                pv.insert("zdr".into(), json!(true));
            }
            p.insert("provider".into(), Value::Object(pv));
        }
        if let Some(web) = body.get("_lr_web").filter(|w| truthy(Some(w))) {
            p.insert("plugins".into(), web.clone());
            if let Some(ws) = body.get("web_search_options").filter(|w| w.as_object().is_some_and(|o| !o.is_empty())) {
                p.insert("web_search_options".into(), ws.clone());
            }
        }
    }
    if let Some(t) = tier.filter(|t| !t.is_empty())
        && endpoint != "embeddings"
    {
        tiers::apply(&mut p, route, Some(t));
    }
    Ok((url, Value::Object(p)))
}

/// Fertiger Upstream-Aufruf: (URL, Payload, läuft über die Responses-API). Modelle, die ein Anbieter nur dort anbietet,
/// werden übersetzt.
pub fn build_call(in_fmt: &str, body: &Value, route: &Route, endpoint: &str, tier: Option<&str>) -> Result<(String, Value, bool), String> {
    let via_resp = endpoint == "chat" && (via_responses(route, tier, Some(body)) || route.upstream_api.as_deref() == Some("azure-responses"));
    if !via_resp {
        let (url, mut payload) = build_upstream(in_fmt, body, route, endpoint, tier)?;
        if endpoint != "embeddings" {
            set_cache_key(&mut payload, body, route);
        }
        return Ok((url, payload, false));
    }
    let mut rr = route.clone();
    rr.upstream_api = Some("responses".into()); // Reasoning mit den Responses-Stufen (inkl. max)
    let (_, p2) = build_upstream(in_fmt, body, &rr, endpoint, tier)?;
    let mut payload = crate::responses::chat_to_responses(&p2);
    set_cache_key(&mut payload, body, route);
    Ok((format!("{}/responses", route.base_url.trim_end_matches('/')), payload, true))
}

/// `prompt_cache_key` hält Requests mit gleichem Anfang auf demselben Server des Anbieters. Meta verteilt sonst zufällig,
/// und der Prompt-Cache des Gesprächs liegt dann oft auf einem anderen – ohne Key des Clients gilt dort unser
/// Gesprächs-Fingerabdruck (ein Hash, keine Inhalte).
fn set_cache_key(payload: &mut Value, body: &Value, route: &Route) {
    let host = url::Url::parse(&route.base_url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default();
    let meta = host == "api.meta.ai" || route.base_url.contains("/publishers/meta/");
    if !meta && host != "api.openai.com" {
        return;
    }
    let text = |k: &str| body.get(k).and_then(Value::as_str).filter(|s| (1..=64).contains(&s.len()));
    if let Some(k) = text("prompt_cache_key").or_else(|| text("_lr_ck").filter(|_| meta))
        && let Some(p) = payload.as_object_mut()
    {
        p.insert("prompt_cache_key".into(), json!(k));
    }
}

/// OpenAI Responses-only-Modelle: Chat-Request muss über die Responses-API (Modell nur dort, Ultrafast, Tools bei
/// Modellen ohne Chat-Tools).
pub fn via_responses(route: &Route, tier: Option<&str>, body: Option<&Value>) -> bool {
    if route.ptype == "openai" && route.upstream_api.as_deref() == Some("responses") {
        return true; // Anbieter kann nur Responses (z. B. Muse auf Vertex)
    }
    // Exakter Host (kein Substring in Pfad/Query): nur api.openai.com selbst zählt als OpenAI direkt.
    let host_is_openai = url::Url::parse(&route.base_url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).is_some_and(|h| h == "api.openai.com");
    if route.ptype != "openai" || !(host_is_openai || route.pname == "openai") {
        return false;
    }
    if tier == Some("ultrafast") || RESP_ONLY.lock().contains(&route.route_id) || route.upstream_api.as_deref() == Some("responses") {
        return true;
    }
    let up = route.upstream_model.to_lowercase();
    let Some(body) = body.filter(|b| b.as_object().is_some_and(|o| !o.is_empty())) else { return false };
    let fmt = body.get("_lr_fmt").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_else(|| "openai".into());
    if reasoning::needs_responses(route, body, &fmt) {
        return true;
    }
    if truthy(body.get("tools")) && (CHAT_NO_TOOLS.contains(&up.as_str()) || CHAT_TOOLS_ONLY_OFF.contains(&up.as_str())) {
        if CHAT_TOOLS_ONLY_OFF.contains(&up.as_str()) {
            return !reasoning::spec(body, "openai").off;
        }
        return true;
    }
    false
}

/// OpenAI-Doku: Function Calling über Chat Completions.
pub const CHAT_NO_TOOLS: &[&str] = &["gpt-6-astra", "gpt-6.1-sol"];
pub const CHAT_TOOLS_ONLY_OFF: &[&str] = &["gpt-6-sol", "gpt-6-luna"];

/// Betas für den Header (aus `_lr_betas` im Body): Bedrock-Invoke liefert leer
/// (Body-Feld stattdessen), Vertex/Anthropic-nativ nur erlaubte Werte.
/// Vom Parallel-Builder im Header-Pfad nutzbar: `route_headers(route, body._lr_betas)`.
#[allow(dead_code)]
pub fn beta_header_value(route: &Route, body: &Value) -> Option<String> {
    if bedrock_invoke(route) {
        return None;
    }
    let set = header_betas(route, body);
    if set.is_empty() {
        return None;
    }
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    Some(v.join(","))
}

/// Zusätzliche Beta für den Header vormerken (`__betas`, wird von `take_extra_betas` übernommen) – anhängen,
/// nie überschreiben (mehrere Features können Betas brauchen).
fn add_extra_beta(p: &mut Map<String, Value>, beta: &str) {
    let e = p.entry("__betas".to_string()).or_insert_with(|| json!([]));
    if let Value::Array(a) = e
        && !a.iter().any(|v| v.as_str() == Some(beta))
    {
        a.push(Value::String(beta.to_string()));
    }
}

/// `__betas` aus dem Payload nehmen und in den Header übernehmen (Bedrock: im Body lassen,
/// kein Header – dorthin schreibt `build_inner` bereits `anthropic_beta`).
pub fn take_extra_betas(payload: &mut Value, hdrs: &mut Hdrs) {
    let extra = payload.as_object_mut().and_then(|o| o.shift_remove("__betas"));
    if let Some(Value::Array(extra)) = extra.filter(|e| e.as_array().is_some_and(|a| !a.is_empty())) {
        if payload.get("anthropic_beta").is_some() {
            return; // Bedrock-Invoke: Betas stehen im Body, nicht im Header
        }
        let have: Vec<String> =
            hdrs.iter().find(|(k, _)| k == "anthropic-beta").map(|(_, v)| v.split(',').filter(|b| !b.is_empty()).map(String::from).collect()).unwrap_or_default();
        let mut all: Vec<String> = Vec::new();
        for b in have.into_iter().chain(extra.iter().map(pystr)) {
            if !all.contains(&b) {
                all.push(b);
            }
        }
        set_h(hdrs, "anthropic-beta", all.join(","));
    }
}

#[allow(dead_code)]
pub fn max_out(route: &Route) -> i64 {
    int_or0(route.max_output.map(Value::from).as_ref())
}

#[cfg(test)]
mod cache_key_tests {
    use super::*;

    #[test]
    fn meta_gets_a_key_per_conversation() {
        let key = |base: &str, body: Value| {
            let r = Route { ptype: "openai".into(), base_url: base.into(), upstream_model: "m".into(), upstream_api: Some("responses".into()), ..Default::default() };
            build_call("openai", &body, &r, "chat", None).unwrap().1.get("prompt_cache_key").cloned()
        };
        let msg = json!([{"role": "user", "content": "hi"}]);
        let vertex = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/meta/v1";
        assert_eq!(key(vertex, json!({"messages": msg, "_lr_ck": "abc"})), Some(json!("abc")));
        assert_eq!(key(vertex, json!({"messages": msg, "_lr_ck": "abc", "prompt_cache_key": "eigen"})), Some(json!("eigen")));
        assert_eq!(key("https://api.openai.com/v1", json!({"messages": msg, "_lr_ck": "abc"})), None);
        assert_eq!(key("https://other.example.org/v1", json!({"messages": msg, "prompt_cache_key": "eigen"})), None);
    }
}
