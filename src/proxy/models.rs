//! `/v1/models` & Co.: `_models_payload` samt In-Memory-Cache (Fingerprint der Katalog-Tabellen + kurzer TTL).
//! Einzelabruf GET /v1/models/{id} (beide Formate, Handler `get_model` unten).
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use axum::extract::{Path, Request};
use axum::response::Response;
use dashmap::DashMap;
use serde_json::{Map, Value, json};

use crate::media::headline as media_headline_row;
use super::util::{Rq, err, json_response, raw_key, truthy};
use crate::core::routing::route_price;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::{reasoning, tiers};

pub const MEDIA_KINDS: &[&str] = &["image", "video", "speech", "transcription", "rerank"];
const BASE_PARAMS: &[&str] = &["max_tokens", "temperature", "top_p", "stop", "tools", "tool_choice", "response_format", "structured_outputs"];
/// Zeit-abhängige Preise (Zeittarif, geplante Änderungen, Abkündigungen) → Cache nie länger als das gültig.
const TTL_S: f64 = 20.0;

struct Entry {
    fp: String,
    at: f64,
    body: Arc<Vec<u8>>,
}

static CACHE: LazyLock<DashMap<String, Entry>> = LazyLock::new(DashMap::new);

/// Cache leeren (Tests, Schreibfunktionen die sofortige Sichtbarkeit brauchen).
pub fn invalidate() {
    CACHE.clear();
}

/// Fingerprint = Schreib-Zähler der Katalog-Tabellen (siehe `db::gen_catalog`).
fn fingerprint() -> String {
    db::gen_catalog().to_string()
}

/// `f"{v:.10f}".rstrip("0").rstrip(".") if v else "0"`
fn s10(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    format!("{v:.10}").trim_end_matches('0').trim_end_matches('.').to_string()
}

/// $/Token wie OpenRouter: `f"{(v or 0)/1e6:.12f}".rstrip("0").rstrip(".") or "0"`
fn tok(v: f64) -> String {
    let s = format!("{:.12}", v / 1e6);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() { "0".into() } else { s.to_string() }
}

fn f(v: Option<&Value>) -> f64 {
    v.and_then(Value::as_f64).unwrap_or(0.0)
}

fn gmt(ts: f64, fmt: &str) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0).map(|d| d.format(fmt).to_string()).unwrap_or_default()
}

fn split_mod(m: &Row) -> Vec<Value> {
    let s = m.opt_str("input_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    s.split(',').map(|x| json!(x)).collect()
}

/// Bild/Video/Audio/Rerank wie bei OpenRouter: output_modalities, eigener API-Pfad, Preise ($/Einheit als String).
fn media_entry(m: &Row, rs: &[Route], kind: &str) -> Value {
    let mps: Vec<Value> = rs.iter().map(|r| { let mut row = Row::new(); row.insert("media_pricing".into(), json!(r.media_pricing)); crate::media::pricing(&row).map(Value::Object).unwrap_or_else(|| json!({})) }).collect();
    let mut best = 0usize;
    let key = |mp: &Value| media_headline_row(mp.as_object().unwrap_or(&Map::new())).0.unwrap_or(1e9);
    for (i, mp) in mps.iter().enumerate() {
        if key(mp) < key(&mps[best]) {
            best = i;
        }
    }
    let mp = &mps[best];
    let mut pr = json!({"prompt": "0", "completion": "0"});
    match kind {
        "image" => {
            for i in mp.get("items").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                if truthy(i.get("variant")) {
                    continue;
                }
                let unit = i.get("unit").and_then(Value::as_str).unwrap_or("");
                let k = match (i.get("billable").and_then(Value::as_str).unwrap_or(""), unit) {
                    ("output_image", "mtok") => Some("image_output"),
                    ("output_image", "image") => Some("image"),
                    ("output_image", "megapixel") => Some("image_megapixel"),
                    ("input_image", "mtok") => Some("image_token"),
                    ("input_image", "image") => Some("image_input"),
                    ("input_text", "mtok") => Some("prompt"),
                    _ => None,
                };
                if let Some(k) = k {
                    let p = f(i.get("price"));
                    pr[k] = json!(s10(if unit == "mtok" { p / 1e6 } else { p }));
                }
            }
        }
        "speech" => {
            pr["prompt"] = json!(s10(f(mp.get("per_char"))));
            pr["completion"] = json!(s10(f(mp.get("per_second"))));
        }
        "transcription" => pr["prompt"] = json!(s10(f(mp.get("per_second")))),
        _ => {}
    }
    let name = m.opt_str("name").filter(|s| !s.is_empty()).unwrap_or_else(|| m.str("slug"));
    let ctx = rs.iter().map(|r| r.context_length.unwrap_or(0)).max().unwrap_or(0);
    let mut o = json!({
        "id": m.str("slug"), "canonical_slug": m.str("slug"), "name": name, "created": m.i64("created_at"),
        "description": crate::ui::clean_desc(m.str("description")),
        "context_length": if ctx != 0 { json!(ctx) } else { Value::Null },
        "architecture": {"input_modalities": split_mod(m), "output_modalities": [kind]},
        "pricing": pr, "endpoints": [crate::media::sync::api_path(kind).replacen("/api", "", 1)],
        "providers": rs.iter().map(|r| json!(r.pname)).collect::<Vec<_>>(),
        "object": "model", "owned_by": m.opt_str("author").filter(|s| !s.is_empty()).unwrap_or(crate::brand::PRODUCT),
    });
    if kind == "video" {
        let skus: Map<String, Value> = mp
            .get("skus")
            .and_then(Value::as_object)
            .map(|s| s.iter().map(|(k, v)| (k.clone(), json!(s10(f(v.get("price")))))).collect())
            .unwrap_or_default();
        o["pricing_skus"] = Value::Object(skus);
        o["supported_durations"] = mp.get("durations").cloned().unwrap_or(Value::Null);
        o["supported_resolutions"] = mp.get("resolutions").cloned().unwrap_or(Value::Null);
    }
    o
}

/// `supported_parameters` wie OpenRouter – immer geliefert: Katalog-Liste des Modells, sonst aus den Routen abgeleitet.
pub fn supported_params(m: &Row, rs: &[Route]) -> Vec<String> {
    let mut out: Vec<String> = m.str("supported_params").split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    if out.is_empty() {
        let mut seen: HashSet<String> = HashSet::new();
        for r in rs {
            let mut prm: Vec<String> = match r.params.as_deref().filter(|s| !s.is_empty()).map(serde_json::from_str::<Value>) {
                Some(Ok(Value::Array(a))) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                _ => vec![],
            };
            if prm.is_empty() {
                prm = BASE_PARAMS.iter().map(|s| s.to_string()).collect();
                match r.ptype.as_str() {
                    "anthropic" => prm.push("top_k".into()),
                    "openai" | "openrouter" => prm.extend(
                        ["seed", "frequency_penalty", "presence_penalty", "logit_bias", "logprobs", "top_logprobs", "parallel_tool_calls"].map(String::from),
                    ),
                    "kiro" => prm = ["max_tokens", "tools", "tool_choice"].map(String::from).to_vec(), // Kiro: kein response_format
                    _ => {}
                }
            }
            for x in prm {
                if seen.insert(x.clone()) {
                    out.push(x);
                }
            }
        }
    }
    if rs.iter().any(|r| reasoning::levels(Some(r)).is_some_and(|v| truthy(Some(&v)))) {
        for x in ["reasoning", "include_reasoning"] {
            if !out.iter().any(|o| o == x) {
                out.push(x.into());
            }
        }
    }
    out
}

fn text_entry(m: &Row, rs: &[Route], kind: &str) -> Vec<Value> {
    let best = rs.iter().fold(None::<&Route>, |a, r| match a {
        Some(b) if route_price(r) < route_price(b) => Some(r),
        None => Some(r),
        a => a,
    });
    let Some(best) = best else { return vec![] };
    let ctx = rs.iter().map(|r| r.context_length.unwrap_or(0)).max().unwrap_or(0);
    let ep = core::prices::effective_prices_r(best, 0, None, false, None);
    let name = m.opt_str("name").filter(|s| !s.is_empty()).unwrap_or_else(|| m.str("slug")).to_string();
    let mut sts: Vec<&str> = tiers::TIERS.iter().copied().filter(|t| rs.iter().any(|r| tiers::factors(r, t, None).is_some())).collect();
    sts.dedup();
    let mut o = Map::new();
    o.insert("id".into(), json!(m.str("slug")));
    o.insert("canonical_slug".into(), json!(m.str("slug")));
    o.insert("name".into(), json!(name));
    o.insert("created".into(), json!(m.i64("created_at")));
    o.insert("description".into(), json!(crate::ui::clean_desc(m.str("description"))));
    o.insert("context_length".into(), if ctx != 0 { json!(ctx) } else { Value::Null });
    o.insert(
        "architecture".into(),
        json!({"input_modalities": split_mod(m), "output_modalities": [if kind == "embeddings" { "embeddings" } else { "text" }]}),
    );
    o.insert(
        "pricing".into(),
        json!({"prompt": tok(ep.in_), "completion": tok(ep.out), "input_cache_read": tok(ep.cache_read), "input_cache_write": tok(ep.cache_write)}),
    );
    o.insert(
        "top_provider".into(),
        json!({"context_length": best.context_length, "max_completion_tokens": best.max_output}),
    );
    o.insert("providers".into(), json!(rs.iter().map(|r| r.pname.clone()).collect::<Vec<_>>()));
    o.insert("object".into(), json!("model"));
    o.insert("owned_by".into(), json!(m.opt_str("author").filter(|s| !s.is_empty()).unwrap_or(crate::brand::PRODUCT)));
    if let Some(ri) = reasoning::public(Some(best)) {
        o.insert("reasoning".into(), ri);
    }
    o.insert("supported_parameters".into(), json!(supported_params(m, rs)));
    if sts.len() > 1 {
        o.insert("service_tiers".into(), json!(sts));
    }
    let exp = if rs.iter().all(|r| r.deprecated_at.is_some_and(|d| d != 0.0)) {
        let mn = rs.iter().filter_map(|r| r.deprecated_at).fold(f64::INFINITY, f64::min);
        json!(gmt(mn, "%Y-%m-%d"))
    } else {
        Value::Null
    };
    o.insert("expiration_date".into(), exp);
    let base = Value::Object(o);
    let mut out = vec![base.clone()];
    // OpenRouter-Aliase „~…-latest“ (immer das neueste Modell der Familie) wie dort als eigene Einträge
    for al in m.str("aliases").split(',').map(str::trim).filter(|a| a.starts_with('~')) {
        let mut v = base.clone();
        v["id"] = json!(al);
        v["canonical_slug"] = json!(al);
        v["name"] = json!(format!("{name} (immer neuestes)"));
        out.push(v);
    }
    out
}

/// Regionen/Geos der (gefilterten) Routen eines Modells, dedupliziert und sortiert.
/// Feld heißt `regions` und enthält konkrete Regionen (`pregion`), sonst die Geo; unbekannt → `global`.
fn regions_of(rs: &[Route]) -> Vec<Value> {
    let mut seen: Vec<String> = Vec::new();
    for r in rs {
        let v = core::geo::route_geo(r).unwrap_or_else(|| "global".to_string());
        if !seen.contains(&v) {
            seen.push(v);
        }
    }
    seen.sort();
    seen.into_iter().map(Value::from).collect()
}

/// capabilities im Anthropic-Format aus Router-Daten (Models-API-Doku:
/// thinking.types.*, effort.*, structured_outputs, batch, citations,
/// context_management.*, server_tools.*). Nichts erfinden: unbekannt = Feld weglassen,
/// server_tools nur, was der Router wirklich durchlässt und abrechnet (core::fees).
fn anthropic_capabilities(m: &Row, rs: &[Route]) -> Value {
    let mut caps = Map::new();
    // Denken/Effort aus der besten Route (wie text_entry), sonst aus allen zusammengenommen.
    let best = rs.iter().fold(None::<&Route>, |a, r| match a {
        Some(b) if route_price(r) < route_price(b) => Some(r),
        None => Some(r),
        a => a,
    });
    if let Some(b) = best {
        if b.ptype == "anthropic" || b.ptype == "bedrock" || b.ptype == "azure" {
            let c = crate::translate::an_caps(&crate::azure::real_model(b), b.reasoning_caps.as_deref());
            let truthy = |k: &str| crate::proxy::util::truthy(c.get(k));
            let types = json!({
                "adaptive": {"supported": truthy("adaptive")},
                "enabled": {"supported": truthy("enabled")},
                "disabled": {"supported": truthy("disabled")},
                "between_tools": {"supported": truthy("between_tools")},
            });
            caps.insert("thinking".into(), json!({"supported": truthy("adaptive") || truthy("enabled"), "types": types}));
            let efforts: Vec<String> = crate::translate::caps_list(&c);
            let mut eff = Map::new();
            eff.insert("supported".into(), json!(!efforts.is_empty()));
            for e in &efforts {
                eff.insert(e.clone(), json!({"supported": true}));
            }
            caps.insert("effort".into(), Value::Object(eff));
        } else if let Some(lv) = reasoning::levels(Some(b)) {
            // Chat-/Responses-Routen: Stufen aus reasoning::levels (was der Router sendet).
            let lvls: Vec<String> = lv
                .get("levels")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            let can_off = crate::proxy::util::truthy(lv.get("can_off"));
            let types = json!({
                "adaptive": {"supported": !lvls.is_empty()},
                "enabled": {"supported": !lvls.is_empty()},
                "disabled": {"supported": can_off},
                "between_tools": {"supported": false},
            });
            caps.insert("thinking".into(), json!({"supported": !lvls.is_empty() || lv.get("mode").and_then(Value::as_str) == Some("toggle"), "types": types}));
            let mut eff = Map::new();
            eff.insert("supported".into(), json!(!lvls.is_empty()));
            for e in &lvls {
                eff.insert(e.clone(), json!({"supported": true}));
            }
            caps.insert("effort".into(), Value::Object(eff));
        }
    }
    // Structured Outputs nur, wo der Router es anbietet (supported_params des Modells).
    let params: Vec<String> = m
        .opt_str("supported_params")
        .map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    if params.iter().any(|p| p == "structured_outputs" || p == "response_format") {
        caps.insert("structured_outputs".into(), json!({"supported": true}));
    }
    // Batch nur, wenn mindestens eine Route eine native Batch-API mit Rabatt hat.
    let batch_ok = rs.iter().any(|r| {
        matches!(r.batch_api.as_str(), "openai" | "anthropic")
            && r.batch_api == r.ptype
            && (if r.batch_factor == 0.0 { 1.0 } else { r.batch_factor }) < 1.0
    });
    caps.insert("batch".into(), json!({"supported": batch_ok}));
    // Citations: Anthropic-native Routen lassen sie durch (Nachrichten werden nicht ausgefiltert).
    let cites = rs.iter().any(|r| r.ptype == "anthropic");
    caps.insert("citations".into(), json!({"supported": cites}));
    // Context-Management: clear_* auf Anthropic-Routen; compact_* (Schwellen-Compaction) seit ent-fees abgerechnet
    // (usage.iterations) – nur wo Betas ankommen (Anthropic-API direkt bzw. Bedrock-InvokeModel).
    let cm = rs.iter().any(|r| r.ptype == "anthropic");
    if cm {
        let compact = rs.iter().any(|r| crate::proxy::fields::an_native(r) || crate::proxy::fields::bedrock_invoke(r));
        caps.insert(
            "context_management".into(),
            json!({
                "supported": true,
                "clear_tool_uses_20250919": {"supported": true},
                "clear_thinking_20251015": {"supported": true},
                "compact_20260112": {"supported": compact},
            }),
        );
    }
    // Server-Tools: nur, wo der Router die Gebühr aus der Antwort zählt (core::fees::family) – Anthropic direkt
    // alle (web_search, code_execution), Vertex nur Web-Suche; Bedrock/Übersetzung keine.
    use crate::core::fees::{Family, family};
    let direct = rs.iter().any(|r| r.ptype == "anthropic" && matches!(family(r), Family::AnthropicDirect));
    let vertex = rs.iter().any(|r| r.ptype == "anthropic" && matches!(family(r), Family::Vertex));
    let ws = direct || vertex;
    caps.insert(
        "server_tools".into(),
        json!({"supported": ws, "web_search": {"supported": ws}, "web_fetch": {"supported": cm}, "code_execution": {"supported": direct}}),
    );
    Value::Object(caps)
}

/// Baut die Liste (ohne Cache). `host` = Geo-Host des Requests (Stufe 2, leer = kein Host-Zwang).
pub fn models_payload(rq: &Rq, user: Option<&Row>, default: &[&str]) -> Value {
    models_payload_for(rq, user, default, "")
}

/// Wie die Liste, zusätzlich mit Key (P2-9): die Key-Pflicht filtert providers/regions wie der Einzelabruf.
pub fn models_payload_key(rq: &Rq, user: Option<&Row>, key: Option<&Row>, default: &[&str]) -> Value {
    models_payload_for_key(rq, user, key, default, "")
}

/// Wie `models_payload`, mit explizitem Host (für Discovery/Settings ohne Rq).
pub fn models_payload_for(rq: &Rq, user: Option<&Row>, default: &[&str], host: &str) -> Value {
    models_payload_for_key(rq, user, None, default, host)
}

/// Wie `models_payload_for`, mit Key-Pflicht (P2-9). Öffentliche Aufrufer ohne Key bleiben unverändert.
pub fn models_payload_for_key(rq: &Rq, user: Option<&Row>, key: Option<&Row>, default: &[&str], host: &str) -> Value {
    let host = if host.is_empty() { super::prepare::request_host_of(&rq.headers) } else { crate::core::geo::host_only(host) };
    let wish = super::prepare::geo_wish_of(&rq.headers);
    let duties = super::prepare::effective_with_host_duties(user, key, wish.as_deref(), &host);
    let permitted = core::models::permitted_filter(user);
    // wie OpenRouter: ohne Filter nur Text-/Chatmodelle; Embeddings unter /embeddings/models bzw. ?output_modalities=embeddings
    let mut want: HashSet<String> =
        rq.qp("output_modalities").unwrap_or("").split(',').map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty()).collect();
    if want.contains("all") {
        want = ["text", "embeddings"].iter().chain(MEDIA_KINDS.iter()).map(|s| s.to_string()).collect();
    }
    if want.is_empty() {
        want = default.iter().map(|s| s.to_string()).collect();
    }
    let mut out: Vec<Value> = Vec::new();
    // Anthropic-Eintraege parallel zum OpenAI-Eintrag bauen (dieselben gefilterten Routen).
    let mut an_out: Vec<Value> = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1 ORDER BY slug", &[]) {
        if !permitted(m.str("slug")) {
            continue;
        }
        let kind = m.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
        let k = if MEDIA_KINDS.contains(&kind) || kind == "embeddings" { kind } else { "text" };
        if !want.contains(k) {
            continue;
        }
        let rs = core::routing::routes_for(m.i64("id"), None, user);
        if rs.is_empty() {
            continue;
        }
        // Datenresidenz (ent-pol): ohne passende Route für diesen Nutzer/Host kein Eintrag.
        let (rs, _why) = super::prepare::geo_filter_duties(rs, &duties, None);
        if rs.is_empty() {
            continue;
        }
        if MEDIA_KINDS.contains(&kind) {
            let rs: Vec<Route> = rs.into_iter().filter(|r| r.media_pricing.as_deref().is_some_and(|s| !s.is_empty())).collect();
            if !rs.is_empty() {
                let mut e = media_entry(&m, &rs, kind);
                if let Some(o) = e.as_object_mut() {
                    o.insert("regions".into(), Value::Array(regions_of(&rs)));
                }
                an_out.push(anthropic_entry(&m, &rs, &e));
                out.push(e);
            }
            continue;
        }
        for mut e in text_entry(&m, &rs, kind) {
            if let Some(o) = e.as_object_mut() {
                o.insert("regions".into(), Value::Array(regions_of(&rs)));
            }
            an_out.push(anthropic_entry(&m, &rs, &e));
            out.push(e);
        }
    }
    if !rq.header("anthropic-version").is_empty() {
        let first = an_out.first().map(|d| d["id"].clone()).unwrap_or(Value::Null);
        let last = an_out.last().map(|d| d["id"].clone()).unwrap_or(Value::Null);
        return json!({"data": an_out, "has_more": false, "first_id": first, "last_id": last});
    }
    json!({"object": "list", "data": out})
}

/// Anzahl der Text-/Chatmodelle, die öffentlich (ohne Nutzer-Regeln) erreichbar sind – im
/// Endpoint-Scope des Aufrufers (`endpoints::sync_scope`). Für die Endpoint-Übersicht im Admin.
pub fn reachable_count() -> usize {
    let permitted = core::models::permitted_filter(None);
    // Datenresidenz des Endpoints hängt am (synthetischen) Host wie bei echten Requests über ihn
    let host = crate::core::endpoints::current().map(|e| e.synthetic_host()).unwrap_or_default();
    let duties = super::prepare::effective_with_host_duties(None, None, None, &host);
    db::q("SELECT id, slug, COALESCE(output_modalities, '') om FROM models WHERE enabled=1", &[])
        .iter()
        .filter(|m| matches!(m.str("om"), "" | "text"))
        .filter(|m| permitted(m.str("slug")))
        .filter(|m| {
            let rs = core::routing::routes_for(m.i64("id"), None, None);
            !rs.is_empty() && !super::prepare::geo_filter_duties(rs, &duties, None).0.is_empty()
        })
        .count()
}

/// Ein Anthropic-Model-Objekt (Models-API): type/id/display_name/created_at + capabilities
/// + max_input_tokens/max_tokens aus den (gefilterten) Routen. Unbekannt = Feld weglassen.
fn anthropic_entry(m: &Row, rs: &[Route], oa: &Value) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), json!("model"));
    o.insert("id".into(), oa.get("id").cloned().unwrap_or_else(|| json!(m.str("slug"))));
    let name = m.opt_str("name").filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| m.str("slug").to_string());
    o.insert("display_name".into(), json!(name));
    o.insert("created_at".into(), json!(gmt(m.i64("created_at") as f64, "%Y-%m-%dT%H:%M:%SZ")));
    o.insert("capabilities".into(), anthropic_capabilities(m, rs));
    let ctx = rs.iter().map(|r| r.context_length.unwrap_or(0)).max().unwrap_or(0);
    if ctx != 0 {
        o.insert("max_input_tokens".into(), json!(ctx));
    }
    let mx = rs.iter().map(|r| r.max_output.unwrap_or(0)).max().unwrap_or(0);
    if mx != 0 {
        o.insert("max_tokens".into(), json!(mx));
    }
    if let Some(author) = m.opt_str("author").filter(|s| !s.is_empty()) {
        // `line` aus dem Slug-Autor ableiten (opus/sonnet/... steckt im Modellteil).
        let tail = m.str("slug").rsplit('/').next().unwrap_or("").to_lowercase();
        for cand in ["opus", "sonnet", "haiku", "fable", "mythos", "gpt", "gemini", "llama"] {
            if tail.contains(cand) {
                o.insert("line".into(), json!(cand));
                break;
            }
        }
        let _ = author;
    }
    Value::Object(o)
}

/// Ein einzelnes Modell holen (beide Formate): dieselben Filter wie die Liste
/// (Regeln + Datenresidenz + Host). `id` = Slug, Alias oder Kurzname (resolve_model).
/// None = nicht gefunden/freigegeben → 404 beim Aufrufer.
/// `key` wird zusätzlich in die wirksame Geo einbezogen (F-04: Key-Pflicht
/// filtert providers/regions wie die Liste).
pub fn model_single(rq: &Rq, user: Option<&Row>, key: Option<&Row>, id: &str) -> Option<Value> {
    let host = super::prepare::request_host_of(&rq.headers);
    let wish = super::prepare::geo_wish_of(&rq.headers);
    let duties = super::prepare::effective_with_host_duties(user, key, wish.as_deref(), &host);
    let permitted = core::models::permitted_filter(user);
    let (m, _v) = core::models::resolve_model(id)?;
    if !permitted(m.str("slug")) {
        return None;
    }
    let rs = core::routing::routes_for(m.i64("id"), None, user);
    if rs.is_empty() {
        return None;
    }
    let (rs, _why) = super::prepare::geo_filter_duties(rs, &duties, None);
    if rs.is_empty() {
        return None;
    }
    let kind = m.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    let rs: Vec<Route> = if MEDIA_KINDS.contains(&kind) {
        rs.into_iter().filter(|r| r.media_pricing.as_deref().is_some_and(|s| !s.is_empty())).collect()
    } else {
        rs
    };
    if rs.is_empty() {
        return None;
    }
    let k = if MEDIA_KINDS.contains(&kind) || kind == "embeddings" { kind } else { "text" };
    if !rq.header("anthropic-version").is_empty() {
        let oa = if MEDIA_KINDS.contains(&kind) { media_entry(&m, &rs, kind) } else { text_entry(&m, &rs, k).into_iter().next()? };
        return Some(anthropic_entry(&m, &rs, &oa));
    }
    if MEDIA_KINDS.contains(&kind) {
        let mut e = media_entry(&m, &rs, kind);
        if let Some(o) = e.as_object_mut() {
            o.insert("regions".into(), Value::Array(regions_of(&rs)));
        }
        Some(e)
    } else {
        text_entry(&m, &rs, k).into_iter().next().map(|mut e| {
            if let Some(o) = e.as_object_mut() {
                o.insert("regions".into(), Value::Array(regions_of(&rs)));
            }
            e
        })
    }
}

/// Key + Nutzer aus dem Key (optional): leerer Key → anonym; ungültiger Key → 401 (wie die Liste).
fn optional_key_user(rq: &Rq) -> Result<Option<(Row, Row)>, Response> {
    let raw = raw_key(rq);
    if raw.is_empty() {
        return Ok(None);
    }
    match core::key::lookup_key(&raw) {
        Some((k, u)) => match core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
            Ok(()) => Ok(Some((k, u))),
            Err(d) => Err(err("openai", d.status, &d.why, Some(d.kind)).into_response()),
        },
        None => Err(err("openai", 401, "Ungültiger API-Key", None).into_response()),
    }
}

/// Key-Freigabe (`api_keys.allowed_models`, leer = alle) wie in der Listen-Antwort.
fn key_models(key: &Row) -> Option<HashSet<String>> {
    let am = key.opt_str("allowed_models").filter(|s| !s.is_empty())?;
    let set: HashSet<String> =
        serde_json::from_str::<Vec<Value>>(am).unwrap_or_default().iter().filter_map(|v| v.as_str().map(String::from)).collect();
    (!set.is_empty()).then_some(set)
}

/// Einzelabruf-Handler: GET /v1/models/{id} und /v1/models/{author}/{slug} (beide Formate).
/// Filter wie die Liste (Regeln, Datenresidenz, Host, Key-Freigabe); unbekannt → 404.
pub async fn get_model(Path(params): Path<Vec<String>>, req: Request) -> Response {
    let rq = Rq {
        headers: req.headers().clone(),
        path: req.uri().path().to_string(),
        query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()),
    };
    let (key, mut user) = match optional_key_user(&rq) {
        Ok(Some((k, u))) => (Some(k), Some(u)),
        Ok(None) => (None, None),
        Err(e) => return e,
    };
    if user.is_none() && db::get_setting("login_required") == "1" {
        let info = crate::ui::ReqInfo {
            headers: rq.headers.clone(),
            method: axum::http::Method::GET,
            path: rq.path.clone(),
            raw_query: String::new(),
            query: rq.query.clone(),
            netloc: String::new(),
            scheme: String::new(),
            peer: None,
        };
        if let Some((u, _)) = crate::ui::current(&info) {
            user = Some(u);
        } else {
            let fmt = if rq.header("anthropic-version").is_empty() { "openai" } else { "anthropic" };
            return err(fmt, 401, "Anmeldung oder API-Key erforderlich", Some("invalid_api_key")).into_response();
        }
    }
    let fmt = if rq.header("anthropic-version").is_empty() { "openai" } else { "anthropic" };
    let id = params.join("/");
    match model_single(&rq, user.as_ref(), key.as_ref(), &id) {
        Some(v) => {
            if let Some(allow) = key.as_ref().and_then(key_models)
                && let Some(s) = v.get("id").and_then(Value::as_str)
                && !allow.contains(s)
            {
                return err(fmt, 404, "Modell nicht gefunden", None).into_response();
            }
            json_response(200, &v, &[])
        }
        None => err(fmt, 404, "Modell nicht gefunden", None).into_response(),
    }
}

/// Mit Cache: gleicher Nutzer + gleiche Query + gleicher Fingerprint → vorserialisierte Bytes.
pub async fn models_bytes(rq: &Rq, user: Option<&Row>, default: &'static [&'static str]) -> Arc<Vec<u8>> {
    models_bytes_key(rq, user, None, default).await
}

/// Wie `models_bytes`, mit Key (P2-9): Key-Pflicht gehört in Cache-Schlüssel + Payload.
pub async fn models_bytes_key(rq: &Rq, user: Option<&Row>, key: Option<&Row>, default: &'static [&'static str]) -> Arc<Vec<u8>> {
    let uid = user.map(|u| u.i64("id")).unwrap_or(0);
    let kid = key.map(|k| k.i64("id")).unwrap_or(0);
    let host = super::prepare::request_host_of(&rq.headers);
    let ck = format!(
        "{uid}|{kid}|{}|{}|{}|{}",
        default.join(","),
        rq.qp("output_modalities").unwrap_or(""),
        !rq.header("anthropic-version").is_empty(),
        host
    );
    let rq2 = rq.clone();
    let user2 = user.cloned();
    let key2 = key.cloned();
    db::blocking(move || {
        let fp = fingerprint();
        let now = core::now_ts();
        if let Some(e) = CACHE.get(&ck)
            && e.fp == fp
            && now - e.at < TTL_S
        {
            return e.body.clone();
        }
        let v = models_payload_key(&rq2, user2.as_ref(), key2.as_ref(), default);
        let body = Arc::new(serde_json::to_vec(&v).unwrap_or_default());
        if CACHE.len() > 2000 {
            CACHE.clear();
        }
        CACHE.insert(ck, Entry { fp, at: now, body: body.clone() });
        body
    })
    .await
}
