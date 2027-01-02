//! Port von app/responses.py (Endpunkte): POST /v1/responses (+ /api/v1), GET/DELETE /responses/{rid}, GET …/input_items,
//! POST …/input_tokens. 10 Routen.
use std::collections::BTreeSet;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::HeaderValue;
use axum::response::Response;
use axum::routing::{get, post};
use futures::StreamExt;
use serde_json::{Value, json};

use super::native_call::{Native, NativeCall, call as native_call};
use super::background;
use super::native::{check_file_ownership, native_only_field, native_only_field_hit, prepare_native_gate, validate};
use super::{NATIVE_ONLY_TOOLS, PREV_ID_HINT, flatten_tools, is_native, responses_to_chat_request};

use super::{chat_stream_to_responses, chat_to_responses_response, is_azure};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::proxy::attempt::{Call, handle_routes};
use crate::proxy::billing::estimate;
use crate::proxy::util::{Reply, Rq, Rsp, clean_title, clean_url, err, forward_query, json_response, pystr, truthy, ua_app};
use crate::proxy::{MAX_BODY, authenticate, authenticate_any, drop_hosted_tools, hooks, log_reject, prepare};
use crate::state::AppState;
use crate::{autorouter, presets};

fn arr(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

/// input_audio-Items für `prepare` maskieren (prepare.rs lehnt Audio außerhalb Chat ab – VERBOTENE Datei).
/// Native Audio läuft über OpenAI/Azure direkt; das Original wird nach prepare() wiederhergestellt.
/// Platzhalter-Länge ≈ Data-URL-Länge/4, damit die Token-Schätzung/Reservierung nicht kollabiert.
fn scrub_audio(v: &Value) -> Value {
    match v {
        Value::Object(m) if m.get("type").and_then(Value::as_str) == Some("input_audio") => {
            let n = m.get("audio_url").and_then(Value::as_str).map(|u| u.len() / 4).unwrap_or(64);
            json!({"type": "input_text", "text": "a".repeat(n.max(16))})
        }
        Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), scrub_audio(x))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(scrub_audio).collect()),
        other => other.clone(),
    }
}

fn bad(status: u16, msg: &str) -> Rsp {
    err("openai", status, msg, Some("invalid_request_error"))
}

/// `_read_json`: Body mit Größenlimit → JSON-Objekt mit `model`.
async fn read_json(body: Body) -> Result<Value, Rsp> {
    let raw = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| err("openai", 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None))?;
    let b: Value = serde_json::from_slice(&raw).map_err(|_| err("openai", 400, "Body ist kein gültiges JSON", None))?;
    if !b.is_object() || !truthy(b.get("model")) {
        return Err(err("openai", 400, "Feld 'model' fehlt", None));
    }
    Ok(b)
}

/// Eigene Fassung von `proxy.pre_route` (in proxy/handle.rs privat): Presets (@preset/…), Auto-Router.
fn pre_route(user: &Row, body: Value) -> Result<Value, Rsp> {
    let (mut body, why) = presets::apply(body, Some(user), "openai", "responses");
    if let Some(why) = why {
        return Err(err("openai", if why.contains("gibt es nicht") { 404 } else { 400 }, &why, Some("preset_not_found")));
    }
    if autorouter::wants(&body) {
        let prof = core::stats::request_profile(None, Some(&body), "responses", None);
        let (slug, reason, alts) = autorouter::choose(&body, Some(user), "responses", prof.prompt);
        let Some(slug) = slug else { return Err(err("openai", 404, &format!("Auto-Router: {reason}"), Some("no_endpoints"))) };
        body["model"] = json!(slug);
        body["_lr_auto"] = json!(reason);
        if !truthy(body.get("models")) {
            body["models"] = json!(alts);
        }
    }
    Ok(body)
}

/// Eigene Fassung von `proxy.guard` (privat in proxy/handle.rs): Guardrails.
async fn guard(st: &AppState, key: &Row, user: &Row, body: Value) -> Result<Value, Rsp> {
    let (body, ge) = hooks::check_input(st, user, key, body, "openai", "responses").await;
    if let Some(ge) = ge {
        let status = if ge.status != 0 { ge.status } else { 400 };
        log_reject(user, Some(key), &body.get("model").map(pystr).unwrap_or_default(), status, &format!("Guardrail: {}", ge.message), &body);
        return Err(err("openai", status as u16, &ge.message, Some(ge.kind.as_deref().unwrap_or("guardrail"))));
    }
    Ok(body)
}

/// Darf dieser Key die Antwort `rid` weiterverwenden? Normale Keys: alles vom eigenen Konto. Sub-Keys: nur, was sie selbst
/// erzeugt haben – sonst läse eine weitergegebene Sitzung die Verläufe des ganzen Kontos.
pub(super) fn owns(key: &Row, user: &Row, rid: &str) -> bool {
    use crate::ext::v3::ephemeral;
    if rid.is_empty() {
        return false;
    }
    let uid = user.i64("id");
    if ephemeral::is_ephemeral_key_row(key) {
        return ephemeral::id_of(key.str("key_hash"))
            .is_some_and(|sub| db::q1("SELECT 1 FROM usage WHERE gen_id=? AND user_id=? AND sub_key_id=? LIMIT 1", &[&rid, &uid, &sub]).is_some());
    }
    db::q1("SELECT 1 FROM usage WHERE gen_id=? AND user_id=? LIMIT 1", &[&rid, &uid]).is_some()
}

/// Sub-Keys erreichen gespeicherte Antworten und Background-Jobs des Kontos nicht.
fn hidden_from(key: &Row, user: &Row, rid: &str) -> bool {
    crate::ext::v3::ephemeral::is_ephemeral_key_row(key) && !owns(key, user, rid)
}

const MAX_SSE_BYTES: usize = 16 * 1024 * 1024;

/// Löst den Provider einer gespeicherten Response über `usage.route_id` (+ Eigentümer-Prüfung) auf.
/// Fallback auf einen eigenen/öffentlichen nativen OpenAI-Provider nur, wenn `route_id` in Altzeilen fehlt.
fn provider_of_response(user: &Row, rid: &str) -> Option<Row> {
    let uid = user.i64("id");
    if let Some(u_row) = db::q1(
        "SELECT route_id FROM usage WHERE gen_id=? AND user_id=? AND api_format='responses>responses' ORDER BY id DESC LIMIT 1",
        &[&rid, &uid],
    ) {
        let route_id = u_row.i64("route_id");
        if route_id > 0
            && let Some(p) = db::q1(
                "SELECT p.* FROM routes r JOIN providers p ON p.id=r.provider_id \
                 WHERE r.id=? AND p.enabled=1 AND (p.owner_user_id IS NULL OR p.owner_user_id=?)",
                &[&route_id, &uid],
            )
        {
            return Some(p);
        }
    }
    db::q1(
        "SELECT * FROM providers WHERE name='openai' AND enabled=1 AND (owner_user_id IS NULL OR owner_user_id=?)",
        &[&uid],
    )
}

async fn read_sse_capped(mut r: reqwest::Response) -> Result<axum::body::Bytes, ()> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| ())? {
        if buf.len().saturating_add(chunk.len()) > MAX_SSE_BYTES {
            return Err(());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.into())
}

fn native_id(user: &Row, rid: &str) -> bool {
    // Background-jobs sind native IDs (Polled-Buchung), auch ohne usage-Zeile vor dem Abschluss.
    if db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? AND user_id=? LIMIT 1", &[&rid, &user.i64("id")]).is_some() {
        return true;
    }
    db::q1("SELECT 1 FROM usage WHERE gen_id=? AND user_id=? AND api_format='responses>responses' LIMIT 1", &[&rid, &user.i64("id")]).is_some()
}

async fn create_response(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_any(&rq, "openai").await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let mut b = match read_json(body).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    // Der Hintergrund-Worker prüft den Key später noch einmal – eine JWT-Anmeldung hat keinen.
    if super::background::wants_background(&b) && key.i64("id") >= db::ids::SYNTHETIC {
        return err("openai", 403, "background-Jobs brauchen einen API-Key (keine IdP-Anmeldung)", Some("forbidden")).into_response();
    }
    // Ephemeral-Keys dürfen NIEMALS background-Jobs starten — ganz oben VOR jedem Upstream-Call prüfen!
    if super::background::wants_background(&b) && crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return err("openai", 403, "Ephemeral Keys dürfen keine background-Jobs starten", Some("forbidden")).into_response();
    }
    let model_s = b.get("model").map(pystr).unwrap_or_default();
    if model_s.contains("@preset/") || truthy(b.get("preset")) || crate::autorouter::is_auto_model(&model_s) {
        b = match pre_route(&user, b) {
            Ok(b) => b,
            Err(e) => return e.into_response(),
        };
        if let Some(o) = b.as_object_mut() {
            o.shift_remove("models");
        }
    }
    // Kanonischen Modell-Slug erst NACH pre_route() & Modell-Auflösung gegen enforce_request_policies() prüfen!
    let raw_m = b.get("model").map(pystr).unwrap_or_default();
    // Kosten wie im Chat schätzen – mit 0 würden `est_cost`-Regeln nie und Budgets erst nach der Überschreitung greifen.
    let (canon_m, est) = match crate::core::models::resolve_model(&raw_m) {
        Some((m, _)) => {
            let rs = core::routing::routes_for(m.i64("id"), None, Some(&user));
            (m.str("slug").to_string(), core::limits::est_request_candidates(&b, Some(&rs)).0)
        }
        None => (raw_m, 0.0),
    };
    if let Err((sc, msg)) = crate::ext::v3::enforce_request_policies(&user, &key, &rq.headers, &b, &canon_m, est) {
        return err("openai", sc, &msg, Some("policy_blocked")).into_response();
    }
    // Saubere Klassifikation (ent-fees): clock/video_read (gebührenfrei, nur nativ) und die
    // gezählten Hosted-Tools (web_search/Container/Bilder/mcp) bleiben über drop_hosted_tools
    // erhalten; nicht gezählte (file_search/computer/tool_search) fallen mit 400 in validate().
    // Nicht-native Routen bekommen sie nie: das Native-Gate in create() gibt dann 400 (Operator-Regel).
    let (b_drop, dropped, why) = drop_hosted_tools(&b, "responses");
    let b = b_drop;
    // Nicht gezählte Hosted-Tools (ent-fees): nie still fallenlassen – klare 400 (validate prüft
    // nur, was drop_hosted_tools noch stehen ließ; file_search/computer werden hier gedroppt).
    {
        let mut bad_tool: Option<String> = None;
        if let Some(tools) = b.get("tools").and_then(Value::as_array) {
            for t in tools {
                let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
                let nested = t.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
                let mut all = vec![ty.to_string()];
                for nt in &nested { all.push(nt.get("type").and_then(Value::as_str).unwrap_or("").to_string()); }
                for x in all {
                    // file_search (ent-vs): gezählt + Ownership-Gate in native.rs – kein 400 mehr.
                    if x == "file_search" { break; }
                    if x == "computer_use_preview" || x == "computer" { bad_tool = Some("Computer-Use wird nicht unterstützt – eine eigene Gebühr ist in der Preis-Doku nicht belegt, der Router würde sie nicht sicher abrechnen.".into()); break; }
                    if x == "tool_search" { bad_tool = Some("`tool_search` wird nicht unterstützt – Gebühr in der Preis-Doku nicht belegt.".into()); break; }
                }
                if bad_tool.is_some() { break; }
            }
        }
        // Auch gedroppte Typen prüfen (drop_hosted_tools streift sie sonst still):
        if bad_tool.is_none() {
            for d in &dropped {
                if d == "file_search" { break; } // ent-vs: file_search wird gezählt, siehe native.rs
                if d == "computer_use_preview" || d == "computer" { bad_tool = Some("Computer-Use wird nicht unterstützt – eine eigene Gebühr ist in der Preis-Doku nicht belegt, der Router würde sie nicht sicher abrechnen.".into()); break; }
                if d == "tool_search" { bad_tool = Some("`tool_search` wird nicht unterstützt – Gebühr in der Preis-Doku nicht belegt.".into()); break; }
            }
        }
        if let Some(w) = bad_tool {
            return bad(400, &w).into_response();
        }
    }
    // `conversation` (ent-conv): nur der Fall mit eigener Conversation-ID wird geöffnet –
    // Besitz (404 fremd/unbekannt, nie upstream) und Konto-Gleichheit (400 sonst) prüft
    // `create()` nach der Routenwahl. Für `validate()` das Feld hier neutralisieren:
    // validate lehnt `conversation` generell ab ( gespeicherte Objekte sonst nicht unterstützt).
    let conv_id = b.get("conversation").filter(|v| truthy(Some(v))).map(pystr);
    let mut b_val = b.clone();
    if conv_id.is_some()
        && let Some(o) = b_val.as_object_mut()
    {
        o.shift_remove("conversation");
    }
    let why = why.or_else(|| validate(&b_val)).or_else(|| check_file_ownership(user.i64("id"), &b_val));
    if let Some(w) = why {
        return bad(400, &w).into_response();
    }
    let mut out = create_or_substitute(&st, &rq, &key, &user, b).await;
    if !dropped.is_empty() {
        out.set_header("x-llmrouter-dropped-tools", &dropped.join(","));
    }
    out.into_response()
}

/// `create`, bei Ausfall des Modells mit den Ersatzmodellen des Admins (wie im Chat). Nicht bei Antworten, die am Konto
/// eines Anbieters hängen (`previous_response_id`, `conversation`, `background`).
async fn create_or_substitute(st: &AppState, rq: &Rq, key: &Row, user: &Row, b: Value) -> Rsp {
    let b = match guard(st, key, user, b).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let bound = ["previous_response_id", "conversation", "background"].iter().any(|k| truthy(b.get(*k)));
    let name = b.get("model").map(pystr).unwrap_or_default();
    let subs = if bound || crate::proxy::prepare::no_fallback_any(Some(&rq.headers), &b, Some(key), Some(user)) {
        Vec::new()
    } else {
        core::models::substitutes(&name, user, key)
    };
    if subs.is_empty() {
        return create(st, rq, key, user, b, None).await;
    }
    let first = Box::pin(create(st, rq, key, user, b.clone(), None)).await;
    if matches!(first, Rsp::Stream(_)) || first.status() < 400 || !crate::proxy::model_fallback_ok(&first) {
        return first;
    }
    for sub in subs {
        let Some((m, _)) = core::models::resolve_model(&sub) else { continue };
        let mut b2 = b.clone();
        b2["model"] = json!(sub);
        crate::ext::v3::release_budgets(); // Reservierung des ausgefallenen Versuchs
        let rs = core::routing::routes_for(m.i64("id"), None, Some(user));
        let est = core::limits::est_request_candidates(&b2, Some(&rs)).0;
        if crate::ext::v3::enforce_request_policies(user, key, &rq.headers, &b2, m.str("slug"), est).is_err() {
            continue;
        }
        let note = format!("Modell-Fallback: {name} → {sub} ({})", first.status());
        let mut out = Box::pin(create(st, rq, key, user, b2, Some(note))).await;
        if out.status() < 400 {
            out.set_header("x-llmrouter-substitute-for", &name);
            return out;
        }
    }
    first
}

async fn create(st: &AppState, rq: &Rq, key: &Row, user: &Row, b: Value, note: Option<String>) -> Rsp {
    let prev = b.get("previous_response_id").filter(|v| truthy(Some(v))).map(pystr);
    if let Some(p) = &prev {
        if !owns(key, user, p) {
            return bad(404, "previous_response_id unbekannt (oder gehört nicht zu deinem Account)");
        }
        if !native_id(user, p) {
            return bad(400, &format!("Diese Antwort lief nicht über OpenAI und ist nirgends gespeichert. {PREV_ID_HINT}"));
        }
    }
    core::wait_slot(Some(user), None).await;
    // Audio nur für prepare maskieren (s. scrub_audio), Original danach wiederherstellen.
    let orig_input = b.get("input").cloned();
    let had_audio = !super::native::audio_seconds(&b).is_empty()
        || crate::proxy::tools::has_audio_input(&b);
    let mut b_for_prepare = if had_audio { scrub_audio(&b) } else { b.clone() };
    // Geo-Host (eu./global.) wie in proxy::handle als interne Info nur für prepare – `b` (Upstream) bleibt ohne.
    // Client-`_lr_*` nie übernehmen; Wunsch/No-Fallback serverseitig aus Header/Body/Key/Nutzer stempeln.
    crate::proxy::prepare::strip_client_lr(&mut b_for_prepare);
    if let Some(w) = crate::proxy::prepare::geo_wish_of(&rq.headers) {
        let d = core::geo::duties_of(&w);
        if d.unknown || d.conflict {
            return bad(400, &format!("Unbekannte Geo im Header X-LR-Geo: '{w}' (erlaubt: {})", core::geo::GEOS.join(", ")));
        }
        if let Some(o) = b_for_prepare.as_object_mut() {
            o.insert("_lr_geo_wish".into(), json!(w));
        }
    }
    let nf_resp = crate::proxy::prepare::no_fallback_any(Some(&rq.headers), &b_for_prepare, Some(key), Some(user));
    if let Some(o) = b_for_prepare.as_object_mut() {
        let h = crate::proxy::prepare::request_host_of(&rq.headers);
        if !h.is_empty() {
            o.insert("_lr_host".into(), json!(h));
        }
        o.insert("_lr_no_fallback".into(), json!(nf_resp));
    }
    let pr = match prepare("openai", "responses", key, user, b_for_prepare) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (model, mut b, ticket, mut dec) = (pr.model, pr.body, pr.ticket, pr.decision);
    if let Some(n) = note {
        dec.note = format!("{n} · {}", dec.note);
        dec.why = "fallback".into();
    }
    if had_audio && let Some(inp) = orig_input {
        b["input"] = inp;
    }
    // gibt frei, auch wenn der Client während des Wartens abbricht (Future wird gedroppt)
    let mut slot = core::limits::SlotGuard::new(ticket.clone());
    let mut routes = pr.routes;
    let slug = model.str("slug").to_string();
    // Nur OpenAI kann: previous_response_id, custom-/shell-/apply_patch-Tools. store: true bevorzugt OpenAI-Routen
    // (nur dort wird gespeichert), sonst ignoriert.
    let mut tt: BTreeSet<String> = BTreeSet::new();
    for t in arr(b.get("tools")) {
        let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
        if NATIVE_ONLY_TOOLS.contains(&ty) || crate::proxy::tools::is_fee_hosted_tool(t) {
            tt.insert(ty.to_string());
        }
        if ty == "namespace" {
            for f in arr(t.get("tools")).iter().filter(|f| f.is_object()) {
                if let Some(x) = f.get("type").and_then(Value::as_str).filter(|x| NATIVE_ONLY_TOOLS.contains(x) || crate::proxy::tools::FEE_HOSTED_TOOLS.contains(x)) {
                    tt.insert(x.to_string());
                }
            }
        }
    }
    let mut hard: Vec<String> = Vec::new();
    if truthy(b.get("previous_response_id")) {
        hard.push("previous_response_id".into());
    }
    // `conversation` (ent-conv): eigener Besitz (404 sonst, nie upstream) und gleiches
    // Anbieter-Konto wie die gewählte Route (400 sonst) – nur dann nativ durchreichen.
    let conv_id = b.get("conversation").filter(|v| truthy(Some(v))).map(pystr);
    if conv_id.is_some() && crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        return bad(403, "Ephemeral Keys dürfen keine Conversations nutzen");
    }
    if let Some(cid) = &conv_id {
        match crate::oai_conv::conversation_check(user.i64("id"), cid, &routes) {
            Ok(pid) => {
                routes.retain(|r| r.provider_id == pid);
            }
            Err((st, msg)) => return bad(st, &msg),
        }
    }
    // `conversation` geht nur nativ bei OpenAI (kein Azure-Beleg, native_hit unten) – die
    // native_payload-Filterliste (RESP_FIELDS in mod.rs) bleibt unverändert; das Feld wird
    // hier nur im geprüften Eigen-Fall vor dem nativen Call in den Upstream-Payload gesetzt
    // (siehe unten vor `run()`): Ownership/Konto sind oben bereits geprüft.
    // Operator-Regel: Features, die der Anbieter selbst nicht kann, nie still verwerfen/übersetzen.
    // Native-only-Felder erzwingen eine native Route (OpenAI/Azure) – Azure-Gate in prepare_native_gate.
    // Wichtig: Azure-belegtes `background` darf nicht als OpenAI-only gelten (sonst wird Azure weggefiltert).
    let azure_capable_bg = truthy(b.get("background")) && b.get("background_options").is_none();
    let openai_hit = native_only_field_hit(&b, false);
    let azure_hit = native_only_field_hit(&b, true);
    let native_hit = if azure_capable_bg && openai_hit.as_deref() == Some("background") {
        None
    } else {
        openai_hit.or_else(|| azure_hit.clone())
    };
    if native_hit.is_some() {
        hard.push("__native_only__".into());
    }
    hard.extend(tt.iter().map(|x| format!("{x}-Tools")));
    if !hard.is_empty() || b.get("store") == Some(&Value::Bool(true)) {
        let nat: Vec<_> = routes.iter().filter(|r| is_native(r)).cloned().collect();
        if !nat.is_empty() || !hard.is_empty() {
            routes = nat;
        }
        if routes.is_empty() {
            let hint = if truthy(b.get("previous_response_id")) { format!(". {PREV_ID_HINT}") } else { String::new() };
            let field = native_hit.clone().unwrap_or_else(|| hard.join(", "));
            let msg = if field == "__native_only__" || hard.iter().any(|h| h == "__native_only__") {
                let f = match &native_hit { Some(x) if x.starts_with('`') => x.clone(), Some(x) => native_only_field(x, false), None => "native-only".into() };
                format!("{f} – für '{slug}' nicht verfügbar{hint}")
            } else {
                format!("'{slug}' hat keine OpenAI-Route – {} geht nur bei OpenAI-Modellen{hint}", hard.join(", "))
            };
            return bad(400, &msg);
        }
    }
    // Azure/OpenAI-Gate an der gewählten (ersten nativen) Route: Modell-/Feature-Bindung → klarer 400.
    // Azure-belegtes background (ohne Fenster) braucht kein native_hit – Gate prüft store=true.
    if let Some(r0) = routes.first().filter(|r| is_native(r)) {
        if let Some(e) = prepare_native_gate(r0, &b) {
            return bad(400, &e);
        }
    } else if native_hit.is_some() && !azure_capable_bg {
        let f = match &native_hit { Some(x) if x.starts_with('`') => x.clone(), Some(x) => native_only_field(x, false), None => "native-only".into() };
        return bad(400, &f);
    }
    // `conversation` (ent-conv): RESP_FIELDS (mod.rs) lässt das Feld im nativen Payload
    // nicht durch und native.rs/native_call.rs bleiben unverändert – im geprüften
    // Eigen-Fall (Ownership + gleiches Konto oben, native Route erzwungen) wird der
    // native Call hier direkt gebaut: Payload aus native_payload + `conversation`
    // einsetzen, Abrechnung wie finish_json (Tokens + Hosted-Gebühren aus der Antwort).
    // Skill (`skill: {slug|id, variables?, version?}` oder reiner Slug): Anweisungen
    // in `instructions` voranstellen (vor der Guardrail-Prüfung weiter unten im
    // Pfad). Rechte werden in `resolve` geschnitten; ohne `skill` unverändert.
    if let Some(spec) = b.get("skill").cloned() {
        let (slug_s, vars, version) = match &spec {
            serde_json::Value::String(s) => (s.clone(), serde_json::Map::new(), None),
            serde_json::Value::Object(o) => {
                let slug_s = o.get("slug").and_then(Value::as_str).or_else(|| o.get("id").and_then(Value::as_str)).unwrap_or("").to_string();
                let vars = o.get("variables").and_then(Value::as_object).cloned().unwrap_or_default();
                let version = o.get("version").and_then(Value::as_i64).filter(|x| *x > 0);
                (slug_s, vars, version)
            }
            _ => (String::new(), serde_json::Map::new(), None),
        };
        if slug_s.trim().is_empty() {
            return bad(400, "skill braucht einen Slug ({slug, variables?})");
        }
        let wanted_tools: Vec<String> = b
            .get("tools")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str).or_else(|| t.get("function").and_then(|f| f.get("name")).and_then(Value::as_str)).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut rctx = crate::ext::skills::registry::ResolveCtx::new(key.clone(), user.clone());
        rctx.wanted_tools = wanted_tools;
        rctx.version = version;
        rctx.endpoint_allows = crate::core::endpoints::current().map(|ep| std::sync::Arc::new(move |m: &str| ep.allows_model(m)) as std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>);
        match crate::ext::skills::registry::resolve(&rctx, &slug_s, &vars) {
            Ok(resolved) => {
                if let Some(o) = b.as_object_mut() {
                    o.remove("skill");
                    let cur = o.get("instructions").and_then(Value::as_str).unwrap_or("").to_string();
                    let merged = if cur.is_empty() { resolved.instructions.clone() } else { format!("{}\n\n{}", resolved.instructions, cur) };
                    o.insert("instructions".into(), serde_json::json!(merged));
                }
            }
            Err(msg) => return bad(400, &msg),
        }
    }
    // v3: Canary-Token in `instructions` injizieren (nur wenn canary_firewall_on=1).
    let canary_tok = if db::get_setting("canary_firewall_on") == "1" {
        let t = crate::ext::v3::canary::new_token();
        crate::ext::v3::canary::inject_responses(&mut b, &t);
        Some(t)
    } else {
        None
    };
    // v3: Ephemeral-In-Flight-Guard auch auf /v1/responses (HTTP) — echte Schätzung via est_request_candidates!
    let mut eph_guard = if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        let est_c = core::limits::est_request_candidates(&b, Some(&routes)).0;
        match crate::ext::v3::ephemeral::try_reserve_inflight(key.str("key_hash"), est_c) {
            Ok(g) => Some(g),
            Err((sc, msg)) => {
                drop(slot);
                return err("openai", sc, &msg, Some("budget_exceeded"));
            }
        }
    } else {
        None
    };
    let mut resp = if let Some(cid) = &conv_id {
        // Nur OpenAI-direkt-Routen (kein Azure-Beleg für `conversation`): Provider des
        // Eigentums muss zum nativen Konto passen und die Route dazu nativ sein.
        let Some(route) = routes.iter().find(|r| is_native(r) && !is_azure(r)).cloned() else {
            return bad(400, &format!("`conversation` geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI direkt) – für '{slug}' nicht verfügbar"));
        };
        conv_native_call(st, rq, key, user, &model, &b, &route, cid, ticket.clone(), &dec).await
    } else {
        run(st, rq, key, user, &model, &b, routes, ticket.clone(), &dec).await
    };
    // v3: Output-Guardrails + Canary-Firewall für alle HTTP-Responses-Pfade (nativ, conversation & Chat-Fallback).
    let guard_on = crate::ext::v3::output_guard::enabled() || canary_tok.is_some();
    let ext = crate::ext::v3::ext_output::OutCheck::new(user, key, &b);
    let ext_on = ext.is_some();
    let terms = crate::ext::v3::output_guard::terms(user, key);
    match resp {
        Rsp::Json(ref mut rep) if rep.status < 400 && (guard_on || ext_on) => {
            if let Some(chk) = &ext
                && let Err(reason) = chk.json(&mut rep.body).await
            {
                    crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses output blocked (external): {reason}"));
                    return err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
            }
            if let Err(reason) = crate::ext::v3::output_guard::check_responses_body(
                &mut rep.body,
                canary_tok.as_deref(),
                &terms,
                crate::ext::v3::output_guard::enabled(),
                crate::ext::v3::output_guard::block_pii(),
            ) {
                if !bg_owned(&resp) {
                    drop(slot);
                } else {
                    slot.disarm();
                }
                crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses output blocked: {reason}"));
                return err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
            }
        }
        Rsp::Stream(sresp) if sresp.status().is_success() && (guard_on || ext_on || eph_guard.is_some()) => {
            let (sparts, sbody) = sresp.into_parts();
            let eph_stream_guard = eph_guard.take();
            let mut win = crate::ext::v3::output_guard::ResponsesGuard::new(canary_tok.clone(), terms.clone());
            let wrapped = async_stream::stream! {
                let _eph_stream_guard = eph_stream_guard;
                let mut ds = sbody.into_data_stream();
                if !guard_on {
                    while let Some(item) = ds.next().await {
                        yield item;
                    }
                    return;
                }
                let mut parser = crate::translate::SseParser::new();
                let mut blocked = false;
                // wartet, bis ein möglicher gesperrter Begriff am Textende entschieden ist
                let mut held: Vec<u8> = Vec::new();
                while let Some(item) = ds.next().await {
                    match item {
                        Ok(bytes) => {
                            let events = match parser.push(&bytes) {
                                Ok(evs) => evs,
                                Err(_) => {
                                    // Über großes Event: wie eine Sperre behandeln, nichts davon geht zum Client.
                                    blocked = true;
                                    Vec::new()
                                }
                            };
                            let mut out_bytes: Vec<u8> = Vec::new();
                            for (ev, data) in events {
                                if let Ok(mut d) = serde_json::from_str::<Value>(&data) {
                                    let last = matches!(d["type"].as_str(), Some("response.completed" | "response.incomplete"));
                                    let verdict = if last { win.end(d.get_mut("response")) } else { win.event(&d) };
                                    if let Err(reason) = verdict {
                                        crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses stream blocked: {reason}"));
                                        blocked = true;
                                        break;
                                    }
                                }
                                if let Some(ev_name) = ev.filter(|e| !e.is_empty()) {
                                    out_bytes.extend_from_slice(format!("event: {ev_name}\n").as_bytes());
                                }
                                out_bytes.extend_from_slice(b"data: ");
                                out_bytes.extend_from_slice(data.as_bytes());
                                out_bytes.extend_from_slice(b"\n\n");
                            }
                            if blocked {
                                yield Ok::<_, axum::Error>(axum::body::Bytes::from_static(
                                    b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"content_filter\",\"message\":\"stream blocked by output guardrail\"}}\n\n",
                                ));
                                break;
                            }
                            held.append(&mut out_bytes);
                            if !held.is_empty() && !win.pending() {
                                yield Ok::<_, axum::Error>(axum::body::Bytes::from(std::mem::take(&mut held)));
                            }
                        }
                        Err(e) => {
                            yield Err(e);
                            return;
                        }
                    }
                }
                if blocked {
                    return;
                }
                let mut verdict = win.end(None);
                if let Some((ev, data)) = parser.finish() {
                    if let Ok(mut d) = serde_json::from_str::<Value>(&data) {
                        verdict = verdict.and_then(|()| win.event(&d)).and_then(|()| win.end(d.get_mut("response")));
                    }
                    if let Some(ev_name) = ev.filter(|e| !e.is_empty()) {
                        held.extend_from_slice(format!("event: {ev_name}\n").as_bytes());
                    }
                    held.extend_from_slice(format!("data: {data}\n\n").as_bytes());
                }
                if let Err(reason) = verdict {
                    crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("responses stream blocked: {reason}"));
                    yield Ok::<_, axum::Error>(axum::body::Bytes::from_static(
                        b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"content_filter\",\"message\":\"stream blocked by output guardrail\"}}\n\n",
                    ));
                } else if !held.is_empty() {
                    yield Ok::<_, axum::Error>(axum::body::Bytes::from(held));
                }
            };
            // Externe Regeln über der lokalen Prüfung.
            let sbody = match ext {
                Some(chk) => Body::from_stream(crate::ext::v3::ext_output::guard(wrapped, chk, "responses")),
                None => Body::from_stream(wrapped),
            };
            resp = Rsp::Stream(axum::response::Response::from_parts(sparts, sbody));
        }
        _ => {}
    }
    if matches!(resp, Rsp::Stream(_)) || bg_owned(&resp) {
        slot.disarm();
    }
    drop(slot);
    resp
}

/// Ticket-Eigentuemer im Background-Job (M9): Marker-Header aus run()/native_call.
fn bg_owned(r: &Rsp) -> bool {
    match r {
        Rsp::Json(rep) => rep.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-llmrouter-bg") && v == "1"),
        Rsp::Stream(resp) => resp.headers().get("x-llmrouter-bg").is_some_and(|v| v == "1"),
    }
}

/// Nativer Responses-Call nur für den `conversation`-Eigen-Fall (ent-conv): Payload aus
/// `native_payload` (RESP_FIELDS lässt `conversation` nicht durch, native.rs bleibt
/// unverändert) plus eingesetztem Feld; Abrechnung wie `native_call::finish_json`
/// (Token-Kosten + Hosted-Gebühren aus der Antwort). Streaming über den eigenen
/// SSE-Durchlauf mit Zählung aus dem completed-Event (Abbruch: gesehene Items zählen).
#[allow(clippy::too_many_arguments)]
async fn conv_native_call(
    st: &AppState,
    rq: &Rq,
    key: &Row,
    user: &Row,
    model: &Row,
    b: &Value,
    route: &core::Route,
    cid: &str,
    ticket: Option<core::limits::Ticket>,
    _dec: &crate::proxy::decision::Decision,
) -> Rsp {
    use futures::StreamExt as _;
    let slug = model.str("slug").to_string();
    let tier = b.get("_lr_tier").and_then(Value::as_str).map(String::from);
    let mut payload = super::native::native_payload(b, route, tier.as_deref());
    // fix-files Datei-Brücke: Router-file_ids → Upstream-IDs für dieses Konto.
    if let Err(e) = super::native::bridge_payload(st, &mut payload, route).await {
        return err("openai", 502, &format!("Datei-Brücke: {e}"), None);
    }
    if let Some(o) = payload.as_object_mut() {
        o.insert("conversation".into(), json!(cid));
    }
    let stream = truthy(b.get("stream"));
    let local_id = super::new_id("resp");
    let referer = if rq.header("http-referer").is_empty() { rq.header("referer") } else { rq.header("http-referer") };
    let app_url = clean_url(referer);
    let xt = rq.header("x-title");
    let app_name = clean_title(Some(xt).filter(|s| !s.is_empty())).or_else(|| ua_app(rq.header("user-agent")));
    let mut log: Row = [
        ("user_id", json!(user.i64("id"))),
        ("key_id", json!(key.i64("id"))),
        ("model", json!(slug.clone())),
        ("route_id", json!(route.route_id)),
        ("provider", json!(route.pname.clone())),
        ("upstream_model", json!(route.upstream_model.clone())),
        ("api_format", json!("responses>responses")),
        ("stream", json!(i64::from(stream))),
        ("app_name", app_name.map(Value::from).unwrap_or(Value::Null)),
        ("app_url", app_url.map(Value::from).unwrap_or(Value::Null)),
        ("endpoint", crate::core::endpoints::current().or_else(|| route.ep.clone()).map(|e| json!(e.slug)).unwrap_or(Value::Null)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let hdrs = crate::proxy::credentials::fixed_headers(route, None).await;
    let t0 = crate::proxy::util::now();
    let url = format!("{}/responses", route.base_url.trim_end_matches('/'));
    let sent = match crate::proxy::cache_key::post(&st.client, &url, hdrs, &mut payload, b, route).await {
        Ok(r) => r,
        Err(ex) => {
            let m = format!("{}: {ex}", route.pname);
            log.insert("gen_id".into(), json!(local_id));
            log.insert("status".into(), json!(599));
            log.insert("latency_ms".into(), json!(((crate::proxy::util::now() - t0) * 1000.0) as i64));
            log.insert("error".into(), json!(m));
            core::record_usage(log);
            return err("openai", 502, "Provider nicht erreichbar – bitte erneut versuchen", None);
        }
    };
    let resp = match sent {
        crate::proxy::cache_key::Sent::Ok(r) => r,
        crate::proxy::cache_key::Sent::Failed(status, raw) => {
            let msg = crate::translate::resp::upstream_error_message(&raw);
            log.insert("gen_id".into(), json!(local_id));
            log.insert("status".into(), json!(status));
            log.insert("latency_ms".into(), json!(((crate::proxy::util::now() - t0) * 1000.0) as i64));
            log.insert("error".into(), json!(crate::proxy::util::redact_cut(&String::from_utf8_lossy(&raw), 500).to_string()));
            core::record_usage(log);
            if crate::proxy::RETRY_STATUS.contains(&status) {
                return err("openai", status, &format!("Provider {} ({status}): {}", route.pname, crate::proxy::util::redact_cut(&msg, 500)), None);
            }
            if [401u16, 402, 403].contains(&status) {
                return err("openai", 502, "Provider ist gerade nicht verfügbar – bitte Admin informieren", None);
            }
            return err("openai", if status < 500 { status } else { 502 }, &format!("Upstream {} ({status}): {}", route.pname, crate::proxy::util::redact_cut(&msg, 1000)), Some("invalid_request_error"));
        }
    };
    core::live::live_start(
        &local_id,
        [("model", json!(slug.clone())), ("provider", json!(route.pname.clone())), ("user", json!(user.str("email"))), ("uid", json!(user.i64("id"))), ("stream", json!(stream))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    );
    if !stream {
        let raw = match crate::proxy::util::read_limited(resp, 64 * 1024 * 1024).await {
            Ok(x) => x,
            Err(_) => {
                core::live::live_end(&local_id, [("status", json!(502))].into_iter().map(|(k, v)| (k.to_string(), v)).collect());
                return err("openai", 502, &format!("Upstream {} lieferte kein JSON", route.pname), None);
            }
        };
        let Some(mut data) = serde_json::from_slice::<Value>(&raw).ok().filter(Value::is_object) else {
            core::live::live_end(&local_id, [("status", json!(502))].into_iter().map(|(k, v)| (k.to_string(), v)).collect());
            return err("openai", 502, &format!("Upstream {} lieferte kein JSON", route.pname), None);
        };
        let fees = crate::core::fees::fees_from_oai_response(&data, Some(b), core::now_ts());
        let asecs = super::native::audio_seconds(b);
        let f = if super::background::wants_background(b) { super::background::window_factor(b) } else { 1.0 };
        let (pt, ct, st_tier, mut cb) = super::native::bill_f(route, data.get("usage"), t0, tier.as_deref(), data.get("service_tier").and_then(Value::as_str), f, &asecs);
        cb = core::cost::apply_fees(cb, &fees);
        if data.get("usage").is_some_and(Value::is_object) {
            data["usage"]["cost"] = json!((cb.total * 1e8).round() / 1e8);
            data["usage"]["cost_details"] = crate::proxy::billing::cost_details(&cb);
            data["usage"]["fee_details"] = fees.details();
        }
        data["model"] = json!(slug);
        let gid = data.get("id").filter(|v| truthy(Some(v))).map(|v| v.as_str().map(String::from).unwrap_or_else(|| pystr(v))).unwrap_or_else(|| local_id.clone());
        if super::background::wants_background(b) {
            let gst = data.get("status").and_then(Value::as_str).unwrap_or("");
            let jt = ticket;
            super::background::create_job_f(&gid, user, key, route, &slug, jt, asecs.iter().sum::<f64>(), super::background::window_factor(b));
            if super::background::is_terminal(gst)
                && let Some(j) = super::background::job_of(&gid)
            {
                let _ = super::background::book_terminal(&j, &data);
            }
            core::live::live_end(&local_id, [("tokens", json!(ct)), ("status", json!(200))].into_iter().map(|(k, v)| (k.to_string(), v)).collect());
            return Rsp::Json(Reply {
                status: 200,
                body: data,
                headers: vec![
                    ("x-llmrouter-provider".into(), route.pname.clone()),
                    ("x-generation-id".into(), gid),
                    ("x-llmrouter-bg".into(), "1".into()),
                ],
            });
        }
        let ntools = data.get("output").and_then(Value::as_array).map(|o| o.iter().filter(|i| i.get("type").and_then(Value::as_str) == Some("function_call")).count()).unwrap_or(0);
        log.insert("gen_id".into(), json!(gid.clone()));
        log.insert("prompt_tokens".into(), json!(pt));
        log.insert("completion_tokens".into(), json!(ct));
        log.insert("status".into(), json!(200));
        log.insert("latency_ms".into(), json!(((crate::proxy::util::now() - t0) * 1000.0) as i64));
        log.insert("finish_reason".into(), data.get("status").cloned().unwrap_or(Value::Null));
        log.insert("tool_calls".into(), json!(ntools));
        log.insert("service_tier".into(), json!(st_tier));
        log.extend(crate::proxy::billing::cost_cols(&cb));
        log.extend(fees.cols());
        core::record_usage(log);
        core::live::live_end(&local_id, [("tokens", json!(ct)), ("status", json!(200))].into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        return Rsp::Json(Reply { status: 200, body: data, headers: vec![("x-llmrouter-provider".into(), route.pname.clone()), ("x-generation-id".into(), gid)] });
    }
    // Stream: SSE durchreichen, Ticket + Usage-Buchung per Drop-Guard absichern (auch bei Client-Abbruch).
    struct ConvBillState {
        route: core::Route,
        b: Value,
        log: Row,
        local_id: String,
        tier: Option<String>,
        t0: f64,
        ticket: Option<core::limits::Ticket>,
        fees_acc: std::sync::Arc<parking_lot::Mutex<crate::core::fees::StreamFees>>,
        usage_acc: std::sync::Arc<parking_lot::Mutex<Option<Value>>>,
        out_acc: std::sync::Arc<parking_lot::Mutex<Option<Value>>>,
        rid_acc: std::sync::Arc<parking_lot::Mutex<String>>,
        clean: bool,
        finished: bool,
    }
    fn conv_finalize(s: &mut ConvBillState) {
        if s.finished {
            return;
        }
        s.finished = true;
        let usage = s.usage_acc.lock().clone();
        let mut sf = s.fees_acc.lock().clone();
        let final_resp = s.out_acc.lock().clone().map(|o| {
            let mut r = json!({});
            if let Some(u) = &usage {
                r["usage"] = u.clone();
            }
            r["output"] = o;
            r
        });
        let fees = match &final_resp {
            Some(fr) => sf.finish(fr, Some(&s.b), core::now_ts()),
            None => sf.fees.clone(),
        };
        let asecs = super::native::audio_seconds(&s.b);
        let (pt, ct, st_tier, mut cb) = match &usage {
            Some(u) => super::native::bill_f(&s.route, Some(u), s.t0, s.tier.as_deref(), None, 1.0, &asecs),
            None => {
                let (pt, _ct, _src) = crate::proxy::billing::bill_tokens(&s.route, false, 0, 0, 0, 499, None, s.b.get("input"));
                (pt, 0i64, "standard".to_string(), core::cost::cost_breakdown_r(&s.route, pt, 0, 0, 0, 0, Some(s.t0), false, Some("standard")))
            }
        };
        cb = core::cost::apply_fees(cb, &fees);
        let gid = s.rid_acc.lock().clone();
        let st_code = if s.clean { 200 } else { 499 };
        let mut kw = s.log.clone();
        kw.insert("gen_id".into(), json!(gid));
        kw.insert("prompt_tokens".into(), json!(pt));
        kw.insert("completion_tokens".into(), json!(ct));
        kw.insert("status".into(), json!(st_code));
        kw.insert("effort_note".into(), Value::Null);
        kw.insert("latency_ms".into(), json!(((crate::proxy::util::now() - s.t0) * 1000.0) as i64));
        kw.insert("service_tier".into(), json!(st_tier));
        kw.extend(crate::proxy::billing::cost_cols(&cb));
        kw.extend(fees.cols());
        core::record_usage(kw);
        core::live::live_end(&s.local_id, [("tokens", json!(ct)), ("status", json!(st_code))].into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        core::release(s.ticket.take());
    }
    struct ConvDropGuard(Option<ConvBillState>);
    impl Drop for ConvDropGuard {
        fn drop(&mut self) {
            if let Some(mut s) = self.0.take() {
                s.clean = false;
                let mut job = move || conv_finalize(&mut s);
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        h.spawn_blocking(crate::core::endpoints::bind(job));
                    }
                    Err(_) => job(),
                }
            }
        }
    }
    let fees_acc = std::sync::Arc::new(parking_lot::Mutex::new(crate::core::fees::StreamFees::default()));
    let usage_acc: std::sync::Arc<parking_lot::Mutex<Option<Value>>> = std::sync::Arc::new(parking_lot::Mutex::new(None));
    let out_acc: std::sync::Arc<parking_lot::Mutex<Option<Value>>> = std::sync::Arc::new(parking_lot::Mutex::new(None));
    let rid_acc: std::sync::Arc<parking_lot::Mutex<String>> = std::sync::Arc::new(parking_lot::Mutex::new(local_id.clone()));
    let slug2 = slug.clone();
    let fa = fees_acc.clone();
    let ua = usage_acc.clone();
    let oa2 = out_acc.clone();
    let ra = rid_acc.clone();
    let (ws_price, ci_gb, sh_gb) = crate::core::fees::oai_fee_params(b);
    let mut guard = ConvDropGuard(Some(ConvBillState {
        route: route.clone(),
        b: b.clone(),
        log: log.clone(),
        local_id: local_id.clone(),
        tier: tier.clone(),
        t0,
        ticket,
        fees_acc,
        usage_acc,
        out_acc,
        rid_acc,
        clean: true,
        finished: false,
    }));
    let mut src = resp.bytes_stream();
    let stream_body = async_stream::stream! {
        let mut p = crate::translate::SseParser::new();
        let mut clean = true;
        while let Some(chunk) = src.next().await {
            match chunk {
                Ok(bytes) => {
                    let raw = bytes.to_vec();
                    let evs = match p.push(&bytes) {
                        Ok(evs) => evs,
                        Err(_) => {
                            // Über großes Event: nicht weiterleiten und nicht als sauber abrechnen.
                            clean = false;
                            break;
                        }
                    };
                    for (ev, data) in evs {
                        let name = ev.clone().unwrap_or_default();
                        if let Ok(mut d) = serde_json::from_str::<Value>(&data) {
                            let ty = d.get("type").and_then(Value::as_str).unwrap_or("").to_string();
                            let item_added = d.get("item").cloned();
                            if let Some(r) = d.get_mut("response").filter(|r| r.as_object().is_some_and(|o| !o.is_empty())) {
                                if let Some(id) = r.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                    *ra.lock() = id.to_string();
                                }
                                r["model"] = json!(slug2);
                                if ty == "response.output_item.added"
                                    && let Some(item) = item_added.as_ref().or_else(|| r.get("output").and_then(Value::as_array).and_then(|a| a.last()))
                                {
                                    fa.lock().on_item(item, ws_price, ci_gb, sh_gb, core::now_ts());
                                }
                                if ["response.completed", "response.incomplete", "response.failed"].contains(&ty.as_str()) {
                                    *ua.lock() = r.get("usage").filter(|v| !v.is_null()).cloned();
                                    *oa2.lock() = r.get("output").cloned();
                                }
                            }
                        }
                        let _ = name;
                    }
                    yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(raw));
                }
                Err(_) => {
                    clean = false;
                    break;
                }
            }
        }
        if clean
            && let Some((_, data)) = p.finish()
            && let Ok(mut d) = serde_json::from_str::<Value>(&data)
            && let Some(r) = d.get_mut("response").filter(|r| r.as_object().is_some_and(|o| !o.is_empty()))
        {
            r["model"] = json!(slug2);
        }
        if let Some(mut s) = guard.0.take() {
            s.clean = clean;
            conv_finalize(&mut s);
        }
    };
    let mut resp_b = axum::response::Response::builder()
        .status(200)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no");
    if let Ok(v) = axum::http::HeaderValue::from_bytes(route.pname.as_bytes()) {
        resp_b = resp_b.header("x-llmrouter-provider", v);
    }
    Rsp::Stream(resp_b.body(Body::from_stream(stream_body)).unwrap_or_default())
}

/// Native Routen zuerst, der Rest über die Chat-Pipeline (Responses → Chat → Responses).
#[allow(clippy::too_many_arguments)]
async fn run(st: &AppState, rq: &Rq, key: &Row, user: &Row, model: &Row, b: &Value, mut routes: Vec<core::Route>, ticket: Option<core::limits::Ticket>, dec: &crate::proxy::decision::Decision) -> Rsp {
    let slug = model.str("slug").to_string();
    let referer = if rq.header("http-referer").is_empty() { rq.header("referer") } else { rq.header("http-referer") };
    let app_url = clean_url(referer);
    let xt = rq.header("x-title");
    let app_name = clean_title(Some(xt).filter(|s| !s.is_empty())).or_else(|| ua_app(rq.header("user-agent")));
    let tier = b.get("_lr_tier").and_then(Value::as_str);
    let mut last: (u16, String) = (502, "kein Provider erreichbar".into());
    // Strikter No-Fallback: nach dem ersten nativen Versuch kein Wechsel auf die nächste Route
    // (weder nativ noch Chat-Übersetzung) – der Fehler des ersten Anbieters zählt direkt.
    let no_fb = matches!(b.get("_lr_no_fallback"), Some(Value::Bool(true)))
        || key.opt_i64("no_fallback").unwrap_or(0) != 0
        || user.opt_i64("no_fallback").unwrap_or(0) != 0;
    let mut i = 0;
    while i < routes.len() && is_native(&routes[i]) {
        let nc = NativeCall { state: st, body: b, slug: &slug, route: &routes[i], key, user, ticket: ticket.clone(), tier, app_name: app_name.as_deref(), app_url: app_url.as_deref() };
        match native_call(nc).await {
            Native::Done(r) => return r,
            Native::DoneBg(r) => {
                // M9: Ticket im bg_job (Poller gibt frei) -> Header-Marker fuer create().
                let mut r = r;
                r.set_header("x-llmrouter-bg", "1");
                return r;
            }
            Native::Next(s, m) => {
                last = (s, m);
                if no_fb {
                    i += 1;
                    break;
                }
            }
        }
        i += 1;
    }
    if no_fb && i >= 1 {
        // Erster nativer Anbieter hat abgelehnt: strikt abbrechen statt Chat-Route zu probieren.
        if [401u16, 402, 403].contains(&last.0) {
            return err("openai", 502, "Provider ist gerade nicht verfügbar – bitte Admin informieren", None);
        }
        return err("openai", if last.0 < 600 { last.0 } else { 502 }, &format!("Alle Provider für '{slug}' fehlgeschlagen – {}", crate::proxy::util::redact_cut(&last.1, 1000)), None);
    }
    let rest = routes.split_off(i);
    if rest.is_empty() {
        // Konto-Status nie mit Upstream-Wortlaut an den Nutzer (R6-1)
        if [401u16, 402, 403].contains(&last.0) {
            return err("openai", 502, "Provider ist gerade nicht verfügbar – bitte Admin informieren", None);
        }
        return err("openai", if last.0 < 600 { last.0 } else { 502 }, &format!("Alle Provider für '{slug}' fehlgeschlagen – {}", crate::proxy::util::redact_cut(&last.1, 1000)), None);
    }
    let cb = match responses_to_chat_request(b) {
        Ok(cb) => cb,
        Err(e) => return bad(400, &e.0),
    };
    let nsmap = match flatten_tools(arr(b.get("tools"))) {
        Ok((_, n)) => n,
        Err(e) => return bad(400, &e.0),
    };
    let call = Call { state: st, rq, in_fmt: "openai", endpoint: "chat", key, user, api_label: Some("responses") };
    let out = handle_routes(&call, &cb, model, rest, ticket, dec, None).await;
    match out {
        Rsp::Stream(resp) => {
            let (parts, body) = resp.into_parts();
            let s = chat_stream_to_responses(body.into_data_stream().boxed(), slug, Some(nsmap));
            let mut r = Response::builder().status(parts.status).header("content-type", "text/event-stream; charset=utf-8");
            for k in ["x-llmrouter-provider", "x-generation-id", "cache-control", "x-accel-buffering"] {
                if let Some(v) = parts.headers.get(k) {
                    r = r.header(k, v.clone());
                }
            }
            Rsp::Stream(r.body(Body::from_stream(s)).unwrap_or_default())
        }
        Rsp::Json(rep) if rep.status == 200 => {
            let headers: Vec<(String, String)> = rep.headers.iter().filter(|(k, _)| ["x-llmrouter-provider", "x-generation-id"].contains(&k.to_lowercase().as_str())).cloned().collect();
            Rsp::Json(Reply { status: 200, body: chat_to_responses_response(&rep.body, &slug, Some(&nsmap)), headers })
        }
        other => other,
    }
}

/// Output-Guardrails auf eine später abgerufene Antwort (Hintergrund oder gespeichert). `Some` = gesperrt.
fn check_later(user: &Row, key: &Row, check: impl FnOnce(crate::ext::gw_guard::Terms) -> Result<(), String>) -> Option<Response> {
    if !crate::ext::v3::output_guard::enabled() {
        return None;
    }
    let reason = check(crate::ext::v3::output_guard::terms(user, key)).err()?;
    crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("stored response blocked: {reason}"));
    Some(err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter")).into_response())
}

/// `json_response` mit Output-Guardrails.
async fn later_json(user: &Row, key: &Row, status: u16, mut v: Value) -> Response {
    use crate::ext::v3::output_guard;
    // Gespeichert wurde nach den Regeln von damals – hier gelten die von heute.
    if let Err(ge) = crate::ext::v3::ext_guardrails::check_output(user, key, &mut v).await
    {
        crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("stored response blocked (external): {}", ge.message));
        return err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({})", ge.message), Some("content_filter")).into_response();
    }
    let blocked = check_later(user, key, |t| output_guard::check_responses_body(&mut v, None, &t, true, output_guard::block_pii()));
    blocked.unwrap_or_else(|| json_response(status, &v, &[]))
}

/// Gesammelten Stream einer gespeicherten Antwort prüfen; Ok = was der Client bekommt (maskiert), Err = Sperre.
async fn check_later_sse(user: &Row, key: &Row, sse: Vec<u8>) -> Result<Vec<u8>, Response> {
    let sse = match crate::ext::v3::ext_output::OutCheck::new(user, key, &Value::Null) {
        Some(chk) => chk.sse(&sse).await.map_err(|why| {
            crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("stored stream blocked (external): {why}"));
            err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({why})"), Some("content_filter")).into_response()
        })?,
        None => sse,
    };
    let blocked = check_later(user, key, |t| {
        let mut guard = crate::ext::v3::output_guard::ResponsesGuard::new(None, t);
        let mut parser = crate::translate::SseParser::new();
        let mut events = match parser.push(&sse) {
            Ok(evs) => evs,
            Err(_) => return Err("stream event too large".to_string()),
        };
        events.extend(parser.finish());
        for (_, data) in events {
            let Ok(mut d) = serde_json::from_str::<Value>(&data) else { continue };
            guard.event(&d)?;
            if let Some(r) = d.get_mut("response") {
                guard.end(Some(r))?;
            }
        }
        guard.end(None)
    });
    blocked.map_or(Ok(sse), Err)
}

/// `_stored`: gespeicherte OpenAI-Antwort abrufen/löschen (nur eigene, nur native IDs).
/// GET mit `stream=true` (Resume) wird als SSE durchgereicht statt JSON zu parsen.
/// Background-GET bucht terminal genau einmal (Job) – Doppelt über atomaren Claim ausgeschlossen.
async fn stored(st: &AppState, rq: &Rq, rid: &str, method: reqwest::Method, suffix: &str) -> Response {
    let (key, user) = match authenticate(rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if hidden_from(&key, &user, rid) {
        return bad(404, "Response nicht gefunden").into_response();
    }
    // N2: DELETE einer Background-Response ueber die Job-Route + Terminalbuchung.
    if method == reqwest::Method::DELETE && suffix.is_empty()
        && db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? LIMIT 1", &[&rid]).is_some()
    {
        if !background::owns_job(&user, rid) {
            return bad(404, "Response nicht gefunden").into_response();
        }
        let job = background::job_of(rid);
        if let Some(j) = &job
            && let Some(route) = background::route_of_job(j)
            && let Some(deleted) = background::delete_upstream(st, &route, rid).await
        {
            let status = deleted.get("status").and_then(Value::as_str).unwrap_or("cancelled").to_string();
            let term = background::is_terminal(&status);
            if term {
                let _ = background::book_terminal(j, &deleted);
            } else {
                // Ziel meldet nicht-terminal: als cancelled buchen (Claim), nie offen vergessen.
                let mut fin = deleted.clone();
                fin["status"] = json!("cancelled");
                let _ = background::book_terminal(j, &fin);
            }
            let mut out = deleted.clone();
            if let Some(m) = out.get_mut("model") {
                *m = json!(j.str("slug").to_string());
            }
            return later_json(&user, &key, 200, out).await;
        }
        // Route weg / Upstream nicht erreichbar: 404 (Job bleibt fuer Poller offen, nie still 0).
        return bad(404, "Response nicht gefunden").into_response();
    }
    // Background-Jobs: nur Ersteller (404 für fremd), GET holt frischen Stand + bucht terminal einmal.
    if method == reqwest::Method::GET && suffix.is_empty()
        && db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? LIMIT 1", &[&rid]).is_some()
    {
        if !background::owns_job(&user, rid) {
            return bad(404, "Response nicht gefunden").into_response();
        }
        let job = background::job_of(rid);
        let want_stream = rq.query.iter().any(|(k, v)| k == "stream" && v == "true");
        if want_stream {
            return resume_sse(st, &user, &key, rid, rq).await;
        }
        // Upstream frisch holen (Job-Route), terminal buchen, dann JSON zurückgeben.
        if let Some(j) = &job
            && let Some(route) = background::route_of_job(j)
            && let Some(fresh) = background::fetch_upstream(st, &route, rid).await
        {
            let _ = background::book_terminal(j, &fresh);
            let mut out = fresh.clone();
            if let Some(m) = out.get_mut("model") {
                *m = json!(j.str("slug").to_string());
            }
            return later_json(&user, &key, 200, out).await;
        }
        return bad(404, "Response nicht gefunden").into_response();
    }
    if !owns(&key, &user, rid) && !background::owns_job(&user, rid) {
        return bad(404, "Response nicht gefunden").into_response();
    }
    if !native_id(&user, rid) {
        return bad(404, "Response nicht gespeichert – nur Antworten von OpenAI-Modellen mit store: true sind abrufbar").into_response();
    }
    let Some(p) = provider_of_response(&user, rid) else {
        return bad(404, "Response nicht gefunden").into_response();
    };
    let known = ["include", "include_obfuscation", "starting_after", "stream", "limit", "after", "before", "order"];
    let url = format!("{}/responses/{rid}{suffix}{}", p.str("base_url").trim_end_matches('/'), forward_query(rq, &known));
    let want_stream = rq.query.iter().any(|(k, v)| k == "stream" && v == "true");
    let mut rb = st.client.request(method.clone(), &url).timeout(Duration::from_secs(60));
    for (k, v) in crate::proxy::credentials::fixed_provider_headers(&p).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let Ok(r) = rb.send().await else { return err("openai", 502, "Upstream lieferte kein JSON", None).into_response() };
    let status = r.status().as_u16();
    if want_stream && status < 400 {
        // SSE begrenzt durchreichen (Resume), kein unbegrenzter RAM-Puffer.
        let bytes = match read_sse_capped(r).await {
            Ok(b) => b,
            Err(_) => return err("openai", 502, "Upstream-SSE zu groß oder abgebrochen", None).into_response(),
        };
        let bytes = match check_later_sse(&user, &key, bytes.to_vec()).await {
            Ok(b) => b,
            Err(blocked) => return blocked,
        };
        let mut b = axum::response::Response::builder()
            .status(status)
            .header("content-type", "text/event-stream; charset=utf-8")
            .header("cache-control", "no-cache");
        let _ = &mut b;
        return b.body(Body::from(bytes)).unwrap_or_default();
    }
    match crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(j) => later_json(&user, &key, status, j).await,
            Err(_) => err("openai", 502, "Upstream lieferte kein JSON", None).into_response(),
        },
        Err(_) => err("openai", 502, "Upstream-Antwort zu groß oder fehlerhaft", None).into_response(),
    }
}

/// Stream-Resume für Background-Jobs: GET …?stream=true&starting_after=N als SSE durchreichen.
async fn resume_sse(st: &AppState, user: &Row, key: &Row, rid: &str, rq: &Rq) -> Response {
    let Some(job) = background::job_of(rid) else {
        return bad(404, "Response nicht gefunden").into_response();
    };
    if job.i64("user_id") != user.i64("id") {
        return bad(404, "Response nicht gefunden").into_response();
    }
    let Some(route) = background::route_of_job(&job) else {
        return bad(404, "Response nicht gefunden").into_response();
    };
    let known = ["include", "include_obfuscation", "starting_after", "stream"];
    let url = format!("{}/responses/{rid}{}", route.base_url.trim_end_matches('/'), forward_query(rq, &known));
    let mut rb = st.client.get(&url).timeout(Duration::from_secs(300));
    for (k, v) in crate::proxy::credentials::fixed_headers(&route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let Ok(r) = rb.send().await else { return err("openai", 502, "Upstream lieferte kein SSE", None).into_response() };
    let status = r.status().as_u16();
    match read_sse_capped(r).await {
        Ok(bytes) => {
            // N2: Resume bucht bei completed-Event einmalig (Claim in book_terminal).
            let text = String::from_utf8_lossy(&bytes).to_string();
            if text.contains("response.completed") || text.contains("\"completed\"") {
                let mut fin: Option<Value> = None;
                for line in text.lines() {
                    let Some(data) = line.strip_prefix("data:") else { continue };
                    let Ok(v) = serde_json::from_str::<Value>(data.trim()) else { continue };
                    if let Some(resp) = v.get("response") {
                        fin = Some(resp.clone());
                    }
                }
                if let Some(f) = fin
                    && background::is_terminal(f.get("status").and_then(Value::as_str).unwrap_or(""))
                {
                    let _ = background::book_terminal(&job, &f);
                }
            }
            let bytes = match check_later_sse(user, key, bytes.to_vec()).await {
                Ok(b) => b,
                Err(blocked) => return blocked,
            };
            axum::response::Response::builder()
                .status(status)
                .header("content-type", "text/event-stream; charset=utf-8")
                .header("cache-control", "no-cache")
                .body(Body::from(bytes))
                .unwrap_or_default()
        }
        Err(_) => err("openai", 502, "Upstream lieferte kein SSE", None).into_response(),
    }
}

/// POST /v1/responses/{rid}/cancel – nur eigene IDs (wie GET/DELETE), dann Upstream-Cancel.
async fn cancel_response(State(st): State<AppState>, Path(rid): Path<String>, req: Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if hidden_from(&key, &user, &rid) {
        return bad(404, "Response nicht gefunden").into_response();
    }
    // Background-Job zuerst (nur Ersteller), sonst gespeicherte native ID.
    if let Some(job) = background::job_of(&rid) {
        if job.i64("user_id") != user.i64("id") {
            return bad(404, "Response nicht gefunden").into_response();
        }
        let Some(route) = background::route_of_job(&job) else {
            return bad(404, "Response nicht gefunden").into_response();
        };
        let url = format!("{}/responses/{}/cancel", route.base_url.trim_end_matches('/'), rid);
        let mut rb = st.client.post(&url).timeout(Duration::from_secs(60));
        for (k, v) in crate::proxy::credentials::fixed_headers(&route, None).await {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let Ok(r) = rb.send().await else { return err("openai", 502, "Upstream lieferte kein JSON", None).into_response() };
        let status = r.status().as_u16();
        return match crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await {
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(j) => {
                    // Terminal (cancelled) buchen – einmalig über Job-Claim.
                    let _ = background::book_terminal(&job, &j);
                    later_json(&user, &key, status, j).await
                }
                Err(_) => err("openai", 502, "Upstream lieferte kein JSON", None).into_response(),
            },
            Err(_) => err("openai", 502, "Upstream-Antwort zu groß oder fehlerhaft", None).into_response(),
        };
    }
    if !owns(&key, &user, &rid) {
        return bad(404, "Response nicht gefunden").into_response();
    }
    if !native_id(&user, &rid) {
        return bad(404, "Response nicht gespeichert – nur Antworten von OpenAI-Modellen mit store: true sind abrufbar").into_response();
    }
    let Some(p) = provider_of_response(&user, &rid) else {
        return bad(404, "Response nicht gefunden").into_response();
    };
    let url = format!("{}/responses/{}/cancel", p.str("base_url").trim_end_matches('/'), rid);
    let mut rb = st.client.post(&url).timeout(Duration::from_secs(60));
    for (k, v) in crate::proxy::credentials::fixed_provider_headers(&p).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let Ok(r) = rb.send().await else { return err("openai", 502, "Upstream lieferte kein JSON", None).into_response() };
    let status = r.status().as_u16();
    match crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(j) => later_json(&user, &key, status, j).await,
            Err(_) => err("openai", 502, "Upstream lieferte kein JSON", None).into_response(),
        },
        Err(_) => err("openai", 502, "Upstream-Antwort zu groß oder fehlerhaft", None).into_response(),
    }
}

async fn get_response(State(st): State<AppState>, Path(rid): Path<String>, req: Request) -> Response {
    stored(&st, &Rq::from_parts(&req.into_parts().0), &rid, reqwest::Method::GET, "").await
}

async fn delete_response(State(st): State<AppState>, Path(rid): Path<String>, req: Request) -> Response {
    stored(&st, &Rq::from_parts(&req.into_parts().0), &rid, reqwest::Method::DELETE, "").await
}

async fn response_items(State(st): State<AppState>, Path(rid): Path<String>, req: Request) -> Response {
    stored(&st, &Rq::from_parts(&req.into_parts().0), &rid, reqwest::Method::GET, "/input_items").await
}

/// FastAPI: GET/DELETE /v1/responses/input_tokens passt auf `/{rid}` (rid = "input_tokens").
async fn get_literal(State(st): State<AppState>, req: Request) -> Response {
    stored(&st, &Rq::from_parts(&req.into_parts().0), "input_tokens", reqwest::Method::GET, "").await
}

async fn delete_literal(State(st): State<AppState>, req: Request) -> Response {
    stored(&st, &Rq::from_parts(&req.into_parts().0), "input_tokens", reqwest::Method::DELETE, "").await
}

/// Kostenlos: bei OpenAI-Modellen durchreichen, sonst schätzen.
/// R4-7: `previous_response_id` nur eigene (wie in `create`), `allowed_models` (Nutzer + Key) prüfen.
async fn input_tokens(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let b = match read_json(body).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    let mut b = b;
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    if let Some(o) = b.as_object_mut() {
        o.insert("_lr_host".into(), serde_json::json!(&host));
        if let Some(w) = &wish {
            o.insert("_lr_geo_wish".into(), serde_json::json!(w));
        }
    }
    let (mut b, ge) = crate::proxy::hooks::check_input(&st, &user, &key, b, "openai", "input_tokens").await;
    if let Some(o) = b.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
    }
    if let Some(ge) = ge {
        let st_code = u16::try_from(ge.status).unwrap_or(400);
        return err("openai", st_code, &ge.message, ge.kind.as_deref()).into_response();
    }
    let model_name = b.get("model").map(pystr).unwrap_or_default();
    let prev = b.get("previous_response_id").filter(|v| truthy(Some(v))).map(pystr);
    if let Some(p) = &prev {
        if !owns(&key, &user, p) {
            return bad(404, "previous_response_id unbekannt (oder gehört nicht zu deinem Account)").into_response();
        }
        if !native_id(&user, p) {
            return bad(400, &format!("Diese Antwort lief nicht über OpenAI und ist nirgends gespeichert. {PREV_ID_HINT}")).into_response();
        }
    }
    let resolved = core::models::resolve_model(&model_name);
    if let Some((model, _)) = &resolved {
        let slug = model.str("slug").to_string();
        if let Err(d) = core::models::model_rule(Some(&user), &slug) {
            return bad(403, &d.message).into_response();
        }
        let (ok, http_st, why) = core::key_state(&key, Some(&slug), false);
        if !ok {
            return err("openai", http_st, &crate::brand::msg(&why), Some(if why.contains("Minute") { "rate_limited" } else { "limit_exceeded" })).into_response();
        }
        // ACCESS M1: Datenresidenz vor dem Weiterreichen (effective_with_host_duties + geo_filter_duties + geo_wish).
        // Ohne passende Route wird nur geschaetzt, nie gesendet.
        let host = crate::proxy::prepare::request_host_of(&rq.headers);
        let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
        let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
        let all_routes = core::routing::routes_for(model.i64("id"), None, Some(&user));
        let (geo_routes, _why) = crate::proxy::prepare::geo_filter_duties(all_routes, &duties, None);
        for r in geo_routes {
            if !is_native(&r) {
                continue;
            }
            let mut p = serde_json::Map::new();
            for k in ["input", "instructions", "tools", "tool_choice", "reasoning", "text", "previous_response_id"] {
                if let Some(v) = b.get(k) {
                    p.insert(k.into(), v.clone());
                }
            }
            p.insert("model".into(), json!(r.upstream_model));
            let url = format!("{}/responses/input_tokens", r.base_url.trim_end_matches('/'));
            let mut rb = st.client.post(url).timeout(Duration::from_secs(30)).body(serde_json::to_vec(&Value::Object(p)).unwrap_or_default());
            for (k, v) in crate::proxy::credentials::fixed_headers(&r, None).await {
                rb = rb.header(k.as_str(), v.as_str());
            }
            if let Ok(x) = rb.send().await
                && x.status().as_u16() < 400
                && let Ok(bytes) = crate::proxy::util::read_limited(x, 4 * 1024 * 1024).await
                && let Ok(j) = serde_json::from_slice::<Value>(&bytes)
            {
                return json_response(200, &j, &[]);
            }
            break;
        }
    }
    let n = estimate(Some(&json!([b.get("instructions").cloned().unwrap_or(Value::Null), b.get("input").cloned().unwrap_or(Value::Null)])));
    json_response(200, &json!({"object": "response.input_tokens", "input_tokens": n}), &[])
}

pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for root in ["/v1", "/api/v1"] {
        r = r
            .route(&format!("{root}/responses"), post(create_response).get(super::ws::upgrade))
            .route(&format!("{root}/responses/{{rid}}"), get(get_response).delete(delete_response))
            .route(&format!("{root}/responses/{{rid}}/cancel"), post(cancel_response))
            .route(&format!("{root}/responses/{{rid}}/input_items"), get(response_items))
            .route(&format!("{root}/responses/input_tokens"), post(input_tokens).get(get_literal).delete(delete_literal));
    }
    let _ = HeaderValue::from_static("");
    r
}
