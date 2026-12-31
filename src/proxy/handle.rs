//! Auth + Pipeline (`authenticate`, `handle`, Modell-Fallback, Antwort-Cache, Embedding für semantische Suche).
use serde_json::{Value, json};

use super::attempt::{Call, handle_routes};
use super::hooks;
use super::prepare::{log_reject, prepare};
use super::stages;
use super::stream::replay_stream;
use super::tools::drop_hosted_tools;
use super::util::{Reply, Rq, Rsp, err, now, pystr, raw_key, truthy};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::ext::v3;
use crate::state::AppState;
use crate::{autorouter, presets, rcache};

pub const MAX_BODY: usize = 32_000_000; // Bilder als base64 brauchen Platz
pub const MAX_MODELS: usize = 5; // `models`-Fallback: höchstens so viele Modelle nacheinander
/// API-Key prüfen: zentrale Prüfung (`core::gate`) je nach Eingangsklasse.
pub fn authenticate(rq: &Rq, fmt: &str) -> Result<(Row, Row), Rsp> {
    authenticate_use(rq, fmt, core::gate::Use::Infer, false)
}

/// Wie `authenticate`, aber mit expliziter Eingangsklasse statt Pfad-Erkennung.
pub fn authenticate_use(rq: &Rq, fmt: &str, u: core::gate::Use, track_rpm: bool) -> Result<(Row, Row), Rsp> {
    authenticate_with(rq, fmt, |k, usr| core::gate::gate(k, usr, u, None, track_rpm))
}

/// Wie `authenticate_use` für kostenpflichtige Eingänge, zählt aber noch nichts: weder Requests/Minute noch das Kontingent
/// eines Sub-Keys. Der Aufrufer prüft erst den Request und ruft dann `admit` auf – Abgelehntes kostet so nichts.
pub fn authenticate_check(rq: &Rq, fmt: &str) -> Result<(Row, Row), Rsp> {
    authenticate_with(rq, fmt, |k, usr| core::gate::check(k, usr, core::gate::Use::Infer, None, false))
}

/// Zählt den geprüften Request (siehe `authenticate_check`).
pub fn admit(key: &Row, user: &Row, fmt: &str) -> Result<(), Rsp> {
    core::gate::gate(key, user, core::gate::Use::Infer, None, true).map_err(|d| err(fmt, d.status, &d.why, Some(d.kind)))
}

/// Anmeldung mit eigener Prüfung `gate` anstelle der üblichen.
pub fn authenticate_with(rq: &Rq, fmt: &str, gate: impl FnOnce(&Row, &Row) -> Result<(), core::gate::Deny>) -> Result<(Row, Row), Rsp> {
    let ip = crate::ext::security_ext::current_ip().unwrap_or_default();
    let Some((key, user)) = core::key::lookup_key(&raw_key(rq)) else {
        // Weiches Fehlversuchs-Limit pro IP (60 / 60 s): gültige Keys werden nie gebremst,
        // Scanner mit falschen Keys bekommen 429 statt unbegrenzter 401-DB-Last.
        if !ip.is_empty() {
            let bucket = format!("api_auth:{}", crate::ui::session::rate_key_ip(&ip));
            if crate::ui::throttled(&bucket, 60, 60.0) {
                return Err(err(fmt, 429, "Zu viele ungültige API-Key-Versuche – kurz warten", Some("rate_limit_exceeded")));
            }
            crate::ui::hit(&bucket);
        }
        return Err(err(fmt, 401, "Ungültiger API-Key", Some("invalid_api_key")));
    };
    gate(&key, &user).map_err(|d| err(fmt, d.status, &d.why, Some(d.kind)))?;
    core::key::touch_key(key.i64("id"));
    Ok((key, user))
}

/// Wie `authenticate`, nimmt aber auch das JWT eines eingerichteten IdP an (*Admin → Enterprise*, Vorgabe aus).
/// Für alle Text-Eingänge; Datei-, Batch- und Verwaltungs-Endpunkte hängen an einem echten Key.
pub async fn authenticate_any(rq: &Rq, fmt: &str) -> Result<(Row, Row), Rsp> {
    let raw = raw_key(rq);
    if v3::idp_jwt::enabled()
        && !raw.starts_with("sk-lr-")
        && raw.split('.').count() == 3
        && let Some(user) = v3::idp_jwt::authenticate_jwt(&raw).await
    {
        return jwt_key(user, fmt);
    }
    authenticate(rq, fmt)
}

/// Künstliche Key-Zeile für eine JWT-Anmeldung. Gesperrte Keys lassen sich damit nicht umgehen.
fn jwt_key(user: Row, fmt: &str) -> Result<(Row, Row), Rsp> {
    let uid = user.i64("id");
    let locked = "(COALESCE(admin_disabled,0)=1 OR COALESCE(org_disabled,0)=1 OR COALESCE(team_disabled,0)=1)";
    if db::q1(&format!("SELECT 1 FROM api_keys WHERE user_id=? AND {locked} LIMIT 1"), &[&uid]).is_some()
        && db::q1(
            &format!(
                "SELECT 1 FROM api_keys WHERE user_id=? AND active=1 AND COALESCE(is_mgmt,0)=0 AND NOT {locked} \
                 AND (expires_at IS NULL OR expires_at > ?) LIMIT 1"
            ),
            &[&uid, &now()],
        )
        .is_none()
    {
        return Err(err(fmt, 403, "API-Zugang gesperrt (kein aktiver entsperrter Key vorhanden)", Some("forbidden")));
    }
    let mut key = Row::new();
    // Eigener positiver Bereich: Der Loop-Breaker braucht eine stabile ID, die nie die eines echten Keys ist.
    key.insert("id".into(), json!(db::ids::SYNTHETIC + uid));
    key.insert("user_id".into(), json!(uid));
    key.insert("name".into(), json!("IdP JWT"));
    key.insert("prefix".into(), json!("jwt"));
    key.insert("key_hash".into(), json!(""));
    key.insert("active".into(), json!(1));
    key.insert("is_mgmt".into(), json!(0));
    core::gate::gate(&key, &user, core::gate::Use::Infer, None, false).map_err(|d| err(fmt, d.status, &d.why, Some(d.kind)))?;
    Ok((key, user))
}

/// JSON-Body lesen (Größenlimit wird vom Aufrufer über `to_bytes` begrenzt).
pub fn parse_body(raw: &[u8], fmt: &str) -> Result<Value, Rsp> {
    if raw.len() > MAX_BODY {
        return Err(err(fmt, 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None));
    }
    serde_json::from_slice(raw).map_err(|_| err(fmt, 400, "Body ist kein gültiges JSON", None))
}

/// Guardrails (PII maskieren/blocken, Wortlisten) → (Body, Fehler).
async fn guard(st: &AppState, in_fmt: &str, endpoint: &str, key: &Row, user: &Row, body: Value) -> Result<Value, Rsp> {
    // M13: Kaputte eigene PII-Begriffe heißen, dass mask_if_on den Text nicht schützen kann – fail-closed statt durchlassen.
    if db::get_setting("pii_vault_on") == "1" && v3::pii_vault::terms_broken() {
        v3::alerts::emit("guardrail_block".into(), "high".into(), "pii vault terms broken: request blocked".into());
        return Err(err(in_fmt, 400, v3::pii_vault::TERMS_ERROR, Some("guardrail")));
    }
    let (body, ge) = hooks::check_input(st, user, key, body, in_fmt, endpoint).await;
    if let Some(ge) = ge {
        let status = if ge.status != 0 { ge.status } else { 400 };
        log_reject(user, Some(key), &body.get("model").map(pystr).unwrap_or_default(), status, &format!("Guardrail: {}", ge.message), &body);
        return Err(err(in_fmt, status as u16, &ge.message, Some(ge.kind.as_deref().unwrap_or("guardrail"))));
    }
    Ok(body)
}

/// Vor der Modellwahl: Presets (@preset/…), Auto-Router (router/auto).
async fn pre_route(in_fmt: &str, endpoint: &str, user: &Row, key: &Row, body: Value) -> Result<Value, Rsp> {
    if endpoint == "embeddings" {
        return Ok(body);
    }
    let (mut body, why) = presets::apply(body, Some(user), in_fmt, endpoint);
    if let Some(why) = why {
        return Err(err(in_fmt, if why.contains("gibt es nicht") { 404 } else { 400 }, &why, Some("preset_not_found")));
    }
    if autorouter::wants(&body) {
        let prof = core::stats::request_profile(None, Some(&body), endpoint, None);
        let (slug, reason, alts) = autorouter::choose_key(&body, Some(user), Some(key), endpoint, prof.prompt);
        let Some(slug) = slug else { return Err(err(in_fmt, 404, &format!("Auto-Router: {reason}"), Some("no_endpoints"))) };
        body["model"] = json!(slug);
        body["_lr_auto"] = json!(reason);
        if !truthy(body.get("models")) {
            body["models"] = json!(alts);
        }
    }
    Ok(body)
}

/// `model` + `models` (OpenRouter-Modell-Fallback), ohne Doppelte. Gesperrte Modelle (Nutzer-/Abteilungs-Regeln)
/// werden entfernt; `user=None` → unverändert. Aufrufer meldet 403, wenn nichts übrig bleibt.
pub fn model_candidates(body: &Value) -> Vec<String> {
    let mut out = vec![body.get("model").map(pystr).unwrap_or_default()];
    if let Some(Value::Array(ms)) = body.get("models") {
        for m in ms {
            if let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty())
                && !out.iter().any(|o| o == s)
            {
                out.push(s.to_string());
            }
        }
    }
    out.truncate(MAX_MODELS);
    out
}

/// Wie OpenRouter: bei Ausfall, Überlast, zu langem Kontext, Moderation oder fehlendem Anbieter → nächstes Modell.
pub fn model_fallback_ok(resp: &Rsp) -> bool {
    let st = resp.status();
    let txt = match resp {
        Rsp::Json(r) => r.body.to_string(),
        Rsp::Stream(_) => String::new(),
    };
    if [408, 429, 500, 502, 503, 504, 529].contains(&st) {
        return !txt.contains(&format!("{}:", crate::brand::site_name())); // eigene Limits → kein Modellwechsel
    }
    if [400, 403, 404, 413].contains(&st) {
        return ["context_length_exceeded", "Prompt zu lang", "model_not_found", "no_endpoints", "moderation", "flagged", "nicht verfügbar", "unsupported_input", "kein Anbieter"]
            .iter()
            .any(|x| txt.contains(x));
    }
    false
}

/// Chat/Messages/Embeddings durch die ganze Pipeline. `body` = schon geparster Body, `api_label` = Format für usage.api_format.
#[allow(clippy::too_many_arguments)]
pub async fn handle(state: &AppState, rq: &Rq, in_fmt: &str, endpoint: &str, auth: Option<(Row, Row)>, body: Option<Value>, raw: Option<&[u8]>, api_label: Option<&str>) -> Rsp {
    let (key, user) = match auth {
        Some(a) => a,
        None => match authenticate_any(rq, in_fmt).await {
            Ok(a) => a,
            Err(e) => return e,
        },
    };
    let mut body = match body {
        Some(b) => b,
        None => match parse_body(raw.unwrap_or(b""), in_fmt) {
            Ok(b) => b,
            Err(e) => return e,
        },
    };
    // Presets laufen vor der Modellwahl; ein Preset auf ein gesperrtes Modell → 403 (direkte Anfragen prüft prepare).
    // Geo-Host (ent-pol): Host als interne Info in den Body legen (prepare filtert damit; wird vor dem Upstream entfernt).
    // Immer überschreiben: ein vom Client mitgeschicktes `_lr_*` zählt nie (alle internen Felder streichen).
    super::prepare::strip_client_lr(&mut body);
    // X-LR-Geo-Header validieren: unbekannt → 400 (nie still fallen lassen).
    let hdr_geo = super::prepare::geo_wish_of(&rq.headers);
    if let Some(w) = &hdr_geo {
        let d = core::geo::duties_of(w);
        if d.unknown || d.conflict {
            return err(in_fmt, 400, &format!("Unbekannte Geo im Header X-LR-Geo: '{w}' (erlaubt: {})", core::geo::GEOS.join(", ")), Some("invalid_request_error"));
        }
    }
    let nf_pre = super::prepare::no_fallback_any(Some(&rq.headers), &body, Some(&key), Some(&user));
    if let Some(o) = body.as_object_mut() {
        let h = super::prepare::request_host_of(&rq.headers);
        if !h.is_empty() {
            o.insert("_lr_host".to_string(), serde_json::json!(h));
        }
        if let Some(w) = &hdr_geo {
            o.insert("_lr_geo_wish".to_string(), serde_json::json!(w));
        }
        o.insert("_lr_no_fallback".to_string(), serde_json::json!(nf_pre));
    }
    let is_preset = body.get("model").and_then(Value::as_str).is_some_and(|s| s.contains("@preset/"))
        || body.get("preset").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
    if is_preset
        && let Some(mn) = body.get("model").and_then(Value::as_str).filter(|s| !s.is_empty())
        && let Some((mrow, _)) = core::models::resolve_model(mn)
        && let Err(d) = core::models::model_rule(Some(&user), mrow.str("slug")) {
            return err(in_fmt, 403, &d.message, None);
        }
    if body.is_object() && !truthy(body.get("model")) && body.get("models").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        body["model"] = body["models"][0].clone(); // OpenRouter: nur `models` angegeben
    }
    if !body.is_object() || !(truthy(body.get("model")) || truthy(body.get("preset"))) {
        return err(in_fmt, 400, "Feld 'model' fehlt", None);
    }
    // ent-fees: Gebührenträchtige Anthropic-Server-Tools werden jetzt aus der Antwort gezählt.
    // Die Routen-Prüfung (belegte Sätze je Familie) macht build_upstream (ant_reject_reasons) —
    // hier kein pauschaler 400 mehr, sonst käme kein Request mit diesen Tools je durch.
    // v3-Eingangsprüfungen: Fail-Closed SLA-Header, Required Params, Ephemeral Sub-Key-Limit & Loop-Breaker.
    if let Err(msg) = crate::ext::v3::sla::parse(&rq.headers) {
        return err(in_fmt, 400, &msg, Some("invalid_request_error"));
    }
    if let Err(msg) = crate::ext::v3::finops::check_required_params(&rq.headers, &body) {
        return err(in_fmt, 400, &msg, Some("invalid_request_error"));
    }
    let lb_pol = crate::ext::v3::loop_breaker::Policy::from_settings();
    if lb_pol.enabled {
        let fp = crate::ext::v3::loop_breaker::request_fingerprint(&body);
        if let Err(code) = crate::ext::v3::loop_breaker::check_before(key.i64("id"), &fp, 0.0, &lb_pol, now()) {
            return err(in_fmt, 429, code, Some(code));
        }
    }
    // Versioniertes serverseitiges Prompt-Template (`prompt: {id, version?, variables?}`) auflösen.
    if let Some(pspec) = body.get("prompt").filter(|v| v.is_object()).cloned()
        && endpoint == "chat"
    {
        match crate::ext::v3::prompts::resolve_for_user(user.i64("id"), &pspec) {
            Ok(rendered) => {
                if let Some(o) = body.as_object_mut() {
                    o.remove("prompt");
                    let msgs = o.entry("messages").or_insert_with(|| json!([]));
                    if let Some(arr) = msgs.as_array_mut() {
                        arr.insert(0, json!({"role": "system", "content": rendered}));
                    }
                }
            }
            Err(msg) => return err(in_fmt, 400, &msg, Some("invalid_request_error")),
        }
    }
    // Skill (`skill: {slug|id, variables?, version?}` oder reiner Slug): Anweisungen
    // als System-Nachricht voranstellen. Der Text läuft danach durch die
    // Eingabeprüfung (Guardrails) in `handle_body` — fremde Skill-Inhalte werden
    // also wie Nutzerinhalte geprüft. Rechte (Modellrollen/Werkzeuge) werden in
    // `resolve` auf Key/Sub-Key/Endpoint geschnitten; der Skill selbst gibt
    // keine weiteren Rechte. Ohne `skill` bleibt alles unverändert.
    if let Some(spec) = body.get("skill").cloned()
        && endpoint == "chat"
    {
        let (slug_s, vars, version) = match &spec {
            Value::String(s) => (s.clone(), serde_json::Map::new(), None),
            Value::Object(o) => {
                let slug_s = o.get("slug").and_then(Value::as_str).or_else(|| o.get("id").and_then(Value::as_str)).unwrap_or("").to_string();
                let vars = o.get("variables").and_then(Value::as_object).cloned().unwrap_or_default();
                let version = o.get("version").and_then(Value::as_i64).filter(|x| *x > 0);
                (slug_s, vars, version)
            }
            _ => (String::new(), serde_json::Map::new(), None),
        };
        if slug_s.trim().is_empty() {
            return err(in_fmt, 400, "skill braucht einen Slug (skill: \"slug\" oder {slug, variables?})", Some("invalid_request_error"));
        }
        // Gewünschte Werkzeuge aus der Anfrage (tools[]) als Schnittmenge.
        let wanted_tools: Vec<String> = body
            .get("tools")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|t| t.get("function").and_then(|f| f.get("name")).and_then(Value::as_str).or_else(|| t.get("name").and_then(Value::as_str)).map(str::to_string)).collect())
            .unwrap_or_default();
        let mut rctx = crate::ext::skills::registry::ResolveCtx::new(key.clone(), user.clone());
        rctx.wanted_tools = wanted_tools;
        rctx.version = version;
        // Endpoint-Erlaubnis: aktueller Endpoint (über `endpoints::current`) darf das Modell.
        rctx.endpoint_allows = crate::core::endpoints::current().map(|ep| std::sync::Arc::new(move |m: &str| ep.allows_model(m)) as std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>);
        match crate::ext::skills::registry::resolve(&rctx, &slug_s, &vars) {
            Ok(resolved) => {
                if let Some(o) = body.as_object_mut() {
                    o.remove("skill");
                    let msgs = o.entry("messages").or_insert_with(|| json!([]));
                    if let Some(arr) = msgs.as_array_mut() {
                        arr.insert(0, json!({"role": "system", "content": resolved.instructions}));
                    }
                    // Werkzeugliste auf die Schnittmenge schneiden (nie erweitern).
                    if o.contains_key("tools") && !resolved.tools.is_empty() {
                        let keep: Vec<Value> = o["tools"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter(|t| {
                                        let n = t.get("function").and_then(|f| f.get("name")).and_then(Value::as_str).or_else(|| t.get("name").and_then(Value::as_str)).unwrap_or("");
                                        resolved.tools.iter().any(|x| x == n)
                                    })
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        o.insert("tools".into(), serde_json::json!(keep));
                    }
                }
            }
            Err(msg) => return err(in_fmt, 400, &msg, Some("invalid_request_error")),
        }
    }
    let mut dropped: Vec<String> = Vec::new();
    if endpoint == "chat" {
        let (b, d, why) = drop_hosted_tools(&body, in_fmt);
        if let Some(w) = why {
            return err(in_fmt, 400, &w, Some("invalid_request_error"));
        }
        body = b;
        dropped = d;
    }
    let mut resp = handle_body(state, rq, in_fmt, endpoint, &key, &user, body, api_label).await;
    if !dropped.is_empty() {
        resp.set_header("x-llmrouter-dropped-tools", &dropped.join(","));
    }
    resp
}

#[allow(clippy::too_many_arguments)]
async fn handle_body(state: &AppState, rq: &Rq, in_fmt: &str, endpoint: &str, key: &Row, user: &Row, body: Value, api_label: Option<&str>) -> Rsp {
    let body = match pre_route(in_fmt, endpoint, user, key, body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    // Eine Kaskaden-Stufe bekommt den schon geprüften (und maskierten) Body der ersten – nicht noch einmal prüfen.
    let mut body = if api_label == Some("cascade") {
        body
    } else {
        match guard(state, in_fmt, endpoint, key, user, body).await {
            Ok(b) => b,
            Err(e) => return e,
        }
    };
    // Kaskade: `router/cascade` beginnt mit der ersten erlaubten Stufe; fällt sie aus, übernimmt die nächste.
    let mut cascade = endpoint == "chat" && !matches!(api_label, Some("cascade" | "shadow")) && rq.header("x-lr-cascade") == "1";
    if endpoint == "chat" && body.get("model").and_then(Value::as_str) == Some(v3::cascade::MODEL) && core::models::resolve_model(v3::cascade::MODEL).is_none() {
        let steps = v3::cascade::steps(user, key);
        let Some(first) = steps.first() else {
            return err(in_fmt, 404, "router/cascade: kein Modell eingerichtet oder für diesen Key freigegeben (Admin → Enterprise)", Some("no_endpoints"));
        };
        body["model"] = json!(first);
        body["models"] = json!(steps);
        cascade = true;
    }
    // Strikter No-Fallback (Header/Key/Nutzer/provider.allow_fallbacks): kein Modellwechsel über `models[]` oder die
    // Kaskade – nur das erste Modell zählt, Fehler werden direkt zurückgegeben (P1-4).
    let no_fb = super::prepare::no_fallback_any(Some(&rq.headers), &body, Some(key), Some(user));
    cascade &= !no_fb;
    if in_fmt == "anthropic" && !rq.header("anthropic-beta").is_empty() {
        body["_lr_betas"] = json!(rq.header("anthropic-beta")); // welche Betas ankommen, entscheidet build_upstream
    }
    let mut rc = rcache::wanted(&rq.headers, &body, endpoint);
    // Niemals de-tokenisierte Klartext-Antworten eines PII-Vault-Requests aus dem Cache lesen oder speichern!
    if crate::db::get_setting("pii_vault_on") == "1" && !rq.header("x-lr-conv-id").is_empty() {
        rc = None;
    }
    let want_stream = truthy(body.get("stream"));
    let mut stream_opts = None;
    if cascade {
        // Bewerten lässt sich nur eine vollständige Antwort: am Stück holen und am Ende als Stream ausspielen. Der
        // Antwort-Cache bleibt außen vor – er könnte eine schon einmal verworfene Antwort liefern.
        rc = None;
        if let Some(o) = body.as_object_mut().filter(|_| want_stream) {
            stream_opts = o.shift_remove("stream_options");
            o.insert("stream".into(), json!(false));
        }
    }
    let mut rkeys: Option<(String, String, String)> = None;
    let mut emb: Option<Vec<f64>> = None;
    if let Some(rc) = &rc {
        let ep_slug = core::endpoints::current().map(|e| e.slug.clone()).unwrap_or_default();
        let gr_eff = crate::ext::gw_guard::effective(Some(user), Some(key));
        let gr_pii: std::collections::BTreeMap<_, _> = gr_eff.pii.iter().collect();
        let gr_hash = crate::security::hash_key(&serde_json::json!({
            "pii": gr_pii,
            "mod": gr_eff.moderation,
            "terms": gr_eff.blocked_terms,
            "max": gr_eff.max_input_chars,
        }).to_string());
        // Namespace je Anfrage mischt sich in den Schlüssel: fremder Bereich = fremder Eintrag.
        let policy = format!(
            "k={}|geo={}|eps={}|ep={}|gr={}|ns={}",
            key.i64("id"),
            key.opt_str("required_geo").unwrap_or(""),
            key.opt_str("endpoints").unwrap_or(""),
            ep_slug,
            gr_hash,
            rc.namespace
        );
        let ks = rcache::keys_with_policy(user.i64("id"), in_fmt, &body, &policy);
        let (mut hit, mut how, t0) = (None, "exakt".to_string(), now());
        if rc.read {
            hit = rcache::get_exact(&ks.0);
            if hit.is_none() && rc.semantic && !ks.2.trim().is_empty() {
                emb = embed(state, rq, key, user, &ks.2).await;
                if let Some(e) = &emb {
                    let (h, score) = rcache::find_similar(&ks.1, e, rc.threshold);
                    hit = h;
                    how = format!("ähnlich {score:.3}");
                }
            }
        }
        if let Some(hit) = hit {
            // Kandidat 3: Treffer nur, wenn die Geo der gecachten Route zur Pflicht/Host des
            // aktuellen Requests passt – sonst kein Treffer (normaler Weg mit Geo-Filter in prepare).
            // Alt-Einträge ohne `_lr_geo`: bei eigener Pflicht kein Treffer (fail-closed).
            let hit_geo: Option<String> = serde_json::from_str::<Value>(hit.str("response")).ok()
                .and_then(|v| v.get("_lr_geo").and_then(Value::as_str).map(str::to_string));
            let req_host = body.get("_lr_host").and_then(Value::as_str).unwrap_or("");
            // Wünsche des aktuellen Requests (Header/Body/Suffix) zählen: Treffer nur, wenn die
            // gespeicherte (tatsächlich dienende) Geo die Duties-Pflicht erfüllt – sonst normaler Weg.
            let hdr_wish = body.get("_lr_geo_wish").and_then(Value::as_str).map(str::to_string);
            let body_wish = body.get("provider").and_then(|p| p.get("data_residency")).map(super::util::pystr).filter(|s| !s.trim().is_empty());
            let wish_joined = [hdr_wish, body_wish].into_iter().flatten().collect::<Vec<_>>();
            let wish_ref: Option<String> = if wish_joined.is_empty() {
                None
            } else {
                Some(wish_joined.join(","))
            };
            // Alt-Eintrag ohne `_lr_geo` (String) kann `eu,local` nicht beweisen → fail-closed wie bisher;
            // neue Einträge tragen `geo` + `geo_also` (siehe rcache::put / attempt.rs).
            let hit_also: Option<String> = serde_json::from_str::<Value>(hit.str("response")).ok()
                .and_then(|v| v.get("_lr_geo_also").and_then(Value::as_str).map(str::to_string));
            let eff_duties = super::prepare::effective_with_host_duties(Some(user), Some(key), wish_ref.as_deref(), req_host);
            let geo_ok = if eff_duties.conflict || eff_duties.unknown {
                false
            } else if !eff_duties.is_restricted() {
                true
            } else {
                core::geo::satisfies_all(&eff_duties, hit_geo.as_deref(), hit_also.as_deref())
            };
            // Eigener Endpoint mit Anbieter-Regeln (nur/ohne/ZDR): ein gecachter Treffer kann nicht belegen,
            // welcher Anbieter ihn erzeugt hat → kein Treffer (fail-closed), normaler Weg mit Filter.
            // Namespace-Treue: Eintrag aus anderem Bereich gilt nicht (Alt-Eintrag ohne `_lr_ns`
            // nur im Standardbereich). Der Schlüssel enthält den Bereich schon, das ist die
            // zweite, explizite Schranke gegen alte/vermischte Einträge.
            let hit_ns: Option<String> = serde_json::from_str::<Value>(hit.str("response")).ok()
                .and_then(|v| v.get("_lr_ns").and_then(Value::as_str).map(str::to_string));
            let ns_ok = hit_ns.as_deref().unwrap_or("") == rc.namespace.as_str();
            let geo_ok = geo_ok
                && ns_ok
                && core::endpoints::current().is_none_or(|e| !e.restricts_providers())
                && eff_duties.via.as_ref().is_none_or(|v| v.iter().all(|e| !e.restricts_providers() && e.models_allow.is_empty() && e.models_block.is_empty()));
            if geo_ok {
            // R4-3: Cache-Treffer darf keine Freigabe umgehen – Modell + Tier vor dem Ausspielen prüfen.
            // (Key-ID im Hash würde den Cache pro Key zerschneiden; die Prüfung hier ist der kleinere Umbau
            // und gilt auch gegen nachträglich entzogene Freigaben/Tiers.)
            let hit_model = hit.str("model").to_string();
            if !hit_model.is_empty() {
                if let Err(d) = core::models::model_rule(Some(user), &hit_model) {
                    return err(in_fmt, 403, &d.message, None);
                }
                let (ok, st, why) = core::key_state(key, Some(&hit_model), false);
                if !ok {
                    return err(in_fmt, st, &crate::brand::msg(&why), Some(if why.contains("Minute") { "rate_limited" } else { "limit_exceeded" }));
                }
                let tier_req = body.get("service_tier").and_then(Value::as_str);
                if let Some(t) = tier_req.filter(|t| *t != "standard" && *t != "invalid")
                    && !core::models::allowed_tiers_for(Some(user)).contains(t) {
                        return err(in_fmt, 403, &format!("Service-Tier '{t}' ist für deinen Account nicht freigeschaltet"), None);
                    }
            }
            // Gespeichert wurde nach den Regeln von damals – hier gelten die von heute, auch neue Sperrbegriffe.
            let mut stored: Value = serde_json::from_str(hit.str("response")).unwrap_or(Value::Null);
            if let Err(reason) = stages::Shield::cached(user, key).check_cached(&mut stored) {
                v3::alerts::emit("guardrail_block".into(), "high".into(), format!("output blocked (cache): {reason}"));
                return err(in_fmt, 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
            }
            if let Some(chk) = v3::ext_output::OutCheck::new(user, key, &body)
                && let Err(reason) = chk.json(&mut stored).await
            {
                v3::alerts::emit("guardrail_block".into(), "high".into(), format!("output blocked (cache, external): {reason}"));
                return err(in_fmt, 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
            }
            return cache_reply(&hit, &how, in_fmt, key, user, want_stream, t0, stored);
            }
        }
        if let Some(o) = body.as_object_mut() {
            o.shift_remove("stream_options");
        }
        body["stream"] = json!(false); // am Stück holen, speichern, ggf. als Stream ausspielen
        rkeys = Some(ks);
    }
    core::wait_slot(Some(user), None).await;
    let mut cands = model_candidates(&body);
    // Fallback-Liste: gesperrte Modelle herausfiltern; bleibt keines übrig → 403.
    {
        let keep: Vec<String> = cands
            .iter()
            .filter(|s| {
                let slug = core::models::resolve_model(s).map(|(m, _)| m.str("slug").to_string()).unwrap_or_else(|| s.to_string());
                core::models::model_rule(Some(user), &slug).is_ok()
            })
            .cloned()
            .collect();
        if keep.is_empty() && !cands.is_empty() {
            let first = cands[0].clone();
            let slug = core::models::resolve_model(&first).map(|(m, _)| m.str("slug").to_string()).unwrap_or(first);
            let msg = core::models::model_rule(Some(user), &slug)
                .err()
                .map(|d| d.message)
                .unwrap_or_else(|| format!("Modell '{slug}' ist für deinen Account nicht freigegeben"));
            return err(in_fmt, 403, &msg, None);
        }
        // Hauptmodell gesperrt, aber ein Fallback erlaubt → Hauptmodell auf den ersten erlaubten Eintrag setzen
        if !keep.is_empty() && keep[0] != cands[0] {
            body["model"] = json!(keep[0].clone());
        }
        cands = keep;
    }
    if no_fb {
        cands.truncate(1);
    }
    // Ersatzmodelle des Admins – nur ohne eigene Liste des Clients und nur für Chat (Embeddings verschiedener Modelle
    // passen nicht zusammen). `own` = Modelle, die der Client selbst verlangt hat.
    let own = cands.len();
    if endpoint == "chat" && !no_fb && own == 1 && !truthy(body.get("models")) && !matches!(api_label, Some("cascade" | "shadow")) {
        cands.extend(core::models::substitutes(&cands[0], user, key));
    }
    // Ein Residenz-Wunsch am ersten Modellnamen (`a:eu`) gilt auch für jedes weitere Modell ohne eigenen.
    let first_geo = core::models::peel_suffixes(&cands[0]).2;
    let mut last: Option<Rsp> = None;
    let mut body_opt = Some(body);
    let last_idx = cands.len().saturating_sub(1);
    for (i, slug) in cands.iter().enumerate() {
        // Nur klonen, solange noch Folgekandidaten kommen; beim letzten ohne Clone übernehmen.
        let mut b = if i == last_idx {
            body_opt.take().expect("body")
        } else {
            body_opt.clone().expect("body")
        };
        if i > 0 {
            b["model"] = json!(slug);
            if let Some(g) = first_geo.filter(|_| core::models::peel_suffixes(slug).2.is_none()) {
                let hdr = b.get("_lr_geo_wish").and_then(Value::as_str).map(|h| format!("{h},")).unwrap_or_default();
                b["_lr_geo_wish"] = json!(format!("{hdr}{g}"));
            }
        }
        // Kaskade und Shadow schicken den Request noch einmal los – mit dem Body von vor `prepare`: ohne Canary-Marker und
        // Tresor-Platzhalter, aber mit allen Vorgaben des Clients (`provider`, Geo-Suffix, Host).
        let may_mirror = api_label != Some("shadow") && in_fmt == "openai" && endpoint == "chat" && v3::shadow::any_rule();
        let original = (cascade || may_mirror).then(|| b.clone());
        let mut pr = match prepare(in_fmt, endpoint, key, user, b) {
            Ok(p) => p,
            Err(e) => {
                if i >= own {
                    continue; // Ersatz passt nicht zu diesem Request: Es bleibt beim Fehler des verlangten Modells
                }
                if i < cands.len() - 1 && model_fallback_ok(&e) {
                    last = Some(e);
                    continue;
                }
                return e;
            }
        };
        let ticket = pr.ticket.clone();
        let mut slot = core::limits::SlotGuard::new(ticket.clone()); // gibt auch bei jedem frühen `return` und beim Abbruch frei
        if i != 0 {
            let st = last.as_ref().map(|l| l.status().to_string()).unwrap_or_else(|| "?".into());
            pr.decision.note = format!("Modell-Fallback: {} → {slug} ({st}) · {}", cands[0], pr.decision.note);
            pr.decision.why = "fallback".into();
        }
        if let Err(e) = stages::check_policies(rq, in_fmt, key, user, &pr) {
            if i >= own {
                continue;
            }
            return e;
        }
        stages::rank_routes(rq, user, &mut pr);
        if let Err(e) = stages::apply_sla(rq, in_fmt, &mut pr) {
            if i >= own {
                continue;
            }
            return e;
        }
        let shield = match stages::Shield::apply(rq, in_fmt, endpoint, user, key, &mut pr) {
            Ok(s) => s,
            Err(why) => {
                v3::alerts::emit("guardrail_block".into(), "high".into(), format!("pii vault terms broken: {why}"));
                return err(in_fmt, 400, &why, Some("guardrail"));
            }
        };
        let mut eph_guard = None;
        if v3::ephemeral::is_ephemeral_key_row(key) {
            let est = core::limits::est_request_candidates(&pr.body, Some(&pr.routes)).0;
            match v3::ephemeral::try_reserve_inflight(key.str("key_hash"), est) {
                Ok(g) => eph_guard = Some(g),
                Err(_) if i >= own => continue,
                Err((sc, msg)) => return err(in_fmt, sc, &msg, Some("budget_exceeded")),
            }
        }
        // Die dienende Route steht erst nach der Antwort fest (Fallback) – Region je Route für die Quittung merken.
        let regions: std::collections::HashMap<i64, String> = pr.routes.iter().map(|r| (r.route_id, r.pregion.clone().unwrap_or_default())).collect();
        let zdr_routes: std::collections::HashSet<i64> = pr.routes.iter().filter(|r| r.ep.as_ref().is_some_and(|e| e.zdr)).map(|r| r.route_id).collect();
        let call = Call { state, rq, in_fmt, endpoint, key, user, api_label };
        let started = now();
        let mut resp = handle_routes(&call, &pr.body, &pr.model, pr.routes, ticket, &pr.decision, pr.cctx.as_ref()).await;
        let done = now();
        v3::loop_breaker::record_outcome(key.i64("id"), resp.status(), done);
        match resp {
            Rsp::Json(ref mut r) if r.status < 400 => {
                if let Err(reason) = shield.check_json(&mut r.body) {
                    v3::alerts::emit("guardrail_block".into(), "high".into(), format!("output blocked: {reason}"));
                    return err(in_fmt, 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
                }
                if let Err(reason) = shield.check_ext_output(&mut r.body).await {
                    v3::alerts::emit("guardrail_block".into(), "high".into(), format!("output blocked (external): {reason}"));
                    return err(in_fmt, 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter"));
                }
                let model_slug = pr.model.str("slug").to_string();
                if cascade && let Some(reason) = cascade_verdict(&pr.body, &r.body) {
                    // Der erste Versuch ist gebucht: Slot und Reservierungen freigeben, sonst zählt er doppelt.
                    slot = core::limits::SlotGuard::new(None);
                    drop(eph_guard.take());
                    v3::release_budgets();
                    let next = v3::cascade::next_steps(rq.header("x-lr-cascade-model"), &model_slug, user, key);
                    let last_stream = want_stream.then(|| stream_opts.clone());
                    if let Some(orig) = &original
                        && let Some(mut out) = escalate(&call, orig, &next, last_stream).await
                    {
                        out.set_header("x-lr-cascade-escalated", reason);
                        return out;
                    }
                    // Keine weitere Stufe oder alle ausgefallen: Die vorhandene Antwort ist besser als keine.
                    r.headers.push(("x-lr-cascade-verdict".into(), reason.into()));
                }
                let hdr = |r: &Reply, n: &str| r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
                let gen_id = hdr(r, "x-generation-id").unwrap_or_else(|| format!("gen_{}", uuid::Uuid::new_v4().simple()));
                let served_geo = hdr(r, "x-llmrouter-geo").unwrap_or_default();
                let receipt = rq.header("x-lr-receipt") == "1";
                let mirror = original.filter(|_| may_mirror);
                if receipt || mirror.is_some() {
                    let booked = db::q1("SELECT cost, route_id FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1", &[&gen_id]);
                    let (cost, route_id) = booked.map(|g| (g.f64("cost"), g.i64("route_id"))).unwrap_or_default();
                    if let Some(mut body) = mirror {
                        if shield.hide_pii(&mut body).is_err() {
                            // M13: Shadow-Kopie mit kaputten Begriffen nie im Klartext spiegeln.
                            body = json!({});
                        }
                        let ms = ((done - started) * 1000.0).max(0.0) as i64;
                        v3::shadow::mirror(state, v3::shadow::Primary { key, user, body, model: &model_slug, served_geo: &served_geo, gen_id: &gen_id, ms, cost });
                    }
                    if receipt {
                        let tok = |k: &str| r.body.get("usage").and_then(|u| u.get(k)).and_then(Value::as_i64).unwrap_or(0);
                        let zdr = core::endpoints::current().is_some_and(|e| e.zdr) || zdr_routes.contains(&route_id);
                        let region = regions.get(&route_id).unwrap_or(&served_geo);
                        if let Some(jws) = v3::receipts::issue_and_store(&gen_id, user.i64("id"), &model_slug, region, &served_geo, zdr, tok("prompt_tokens"), tok("completion_tokens"), cost) {
                            r.headers.push(("x-lr-receipt".into(), jws));
                        }
                    }
                }
            }
            Rsp::Stream(s) if s.status().is_success() => resp = Rsp::Stream(shield.wrap_stream(s, in_fmt, eph_guard.take())),
            _ => {}
        }
        // Streams geben ihre Reservierung im Stream-Wächter frei (läuft nach diesem return weiter)
        if matches!(resp, Rsp::Stream(_)) {
            slot.disarm();
        }
        drop(slot);
        let mslug = pr.model.str("slug").to_string();
        // Die Antwort eines Ersatzmodells nie als Antwort des verlangten Modells zwischenspeichern.
        if i >= own && resp.status() < 400 {
            resp.set_header("x-llmrouter-substitute-for", &cands[0]);
            return if want_stream && rc.is_some() { as_stream(resp, in_fmt) } else { resp };
        }
        if let (Some(rc), Rsp::Json(r)) = (&rc, &resp)
            && r.status < 400
        {
            let Some(ks) = rkeys.as_ref() else { return resp };
            // Tatsächlich dienende Geo aus der Antwort (attempt/reply setzen x-llmrouter-geo) –
            // nie die vorhergesagte erste Route (P1-2).
            let serving_geo: Option<String> = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-llmrouter-geo")).map(|(_, v)| v.clone());
            let serving_geo_also: Option<String> = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-llmrouter-geo-also")).map(|(_, v)| v.clone());
            let mut r_owned = r.clone();
            r_owned.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("x-llmrouter-geo") && !k.eq_ignore_ascii_case("x-llmrouter-geo-also"));
            return cache_store(state, rq, r_owned, rc, ks, emb, in_fmt, key, user, want_stream, &mslug, serving_geo.as_deref(), serving_geo_also.as_deref()).await;
        }
        if cascade && want_stream && resp.status() < 400 {
            return as_stream(resp, in_fmt);
        }
        if i >= own {
            continue;
        }
        if matches!(resp, Rsp::Stream(_)) || resp.status() < 400 || i == cands.len() - 1 || !model_fallback_ok(&resp) {
            return resp;
        }
        last = Some(resp);
    }
    last.unwrap_or_else(|| err(in_fmt, 502, "kein Provider erreichbar", None))
}

/// Kaskade: die nächsten Stufen der Reihe nach, bis eine Antwort taugt. Die letzte Stufe wird nicht mehr bewertet und darf
/// direkt streamen (`stream` = der Client will einen Stream, samt seinen `stream_options`). None = alle ausgefallen.
async fn escalate(c: &Call<'_>, orig: &Value, next: &[String], stream: Option<Option<Value>>) -> Option<Rsp> {
    let mut best = None;
    for (i, model) in next.iter().enumerate() {
        let last = i + 1 == next.len();
        let mut b = orig.clone();
        stages::switch_model(&mut b, model);
        if let Some(o) = b.as_object_mut() {
            o.shift_remove("models"); // genau diese Stufe, keine Fallback-Liste
            if let Some(opts) = stream.as_ref().filter(|_| last) {
                o.insert("stream".into(), json!(true));
                if let Some(so) = opts {
                    o.insert("stream_options".into(), so.clone());
                }
            }
        }
        // Jede Stufe ist ein eigener Upstream-Request und zählt gegen `max_requests` des Sub-Keys. Ist es erschöpft,
        // bleibt es bei der besten Antwort bis hierhin.
        if v3::ephemeral::is_ephemeral_key_row(c.key) && v3::ephemeral::consume_request(c.key.str("key_hash")).is_err() {
            break;
        }
        let auth = Some((c.key.clone(), c.user.clone()));
        let out = Box::pin(handle(c.state, c.rq, c.in_fmt, c.endpoint, auth, Some(b.clone()), None, Some("cascade"))).await;
        if out.status() >= 400 {
            continue;
        }
        let good = last || matches!(&out, Rsp::Json(r) if cascade_verdict(&b, &r.body).is_none());
        best = Some(out);
        if good {
            break;
        }
    }
    best.map(|r| if stream.is_some() { as_stream(r, c.in_fmt) } else { r })
}

/// Fertige JSON-Antwort als SSE ausspielen (Streams und Fehler bleiben, wie sie sind).
fn as_stream(resp: Rsp, in_fmt: &str) -> Rsp {
    match resp {
        Rsp::Json(r) if r.status < 400 => {
            let hdr: Vec<(String, String)> = r.headers.into_iter().filter(|(k, _)| k.to_ascii_lowercase().starts_with("x-")).collect();
            Rsp::Stream(replay_stream(sse_chunks(&r.body, in_fmt), &hdr))
        }
        other => other,
    }
}

/// Kaskade: Ist die Antwort leer, kaputt oder eine Verweigerung? Liefert den Grund.
fn cascade_verdict(req: &Value, resp: &Value) -> Option<&'static str> {
    let (text, has_tools) = if let Some(msg) = resp.pointer("/choices/0/message") {
        let tools = msg.get("tool_calls").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
        (msg.get("content").and_then(Value::as_str).unwrap_or("").to_string(), tools)
    } else {
        // Anthropic-Format: Text und Tool-Aufrufe sind Blöcke. Fehlen sie (z. B. Embeddings), gibt es nichts zu bewerten.
        let blocks = resp.get("content").and_then(Value::as_array)?;
        let text: String = blocks.iter().filter_map(|b| b.get("text").and_then(Value::as_str)).collect();
        (text, blocks.iter().any(|b| b.get("type").and_then(Value::as_str) == Some("tool_use")))
    };
    match v3::cascade::evaluate(&text, v3::cascade::wants_json(req), has_tools) {
        v3::cascade::Verdict::Escalate(reason) => Some(reason),
        _ => None,
    }
}

/// Embedding für den semantischen Cache – läuft (und kostet) wie ein normaler Embedding-Request des Nutzers.
pub async fn embed(state: &AppState, rq: &Rq, key: &Row, user: &Row, text: &str) -> Option<Vec<f64>> {
    let m = db::get_setting("rcache_embed_model");
    let m = if m.is_empty() { rcache::EMBED_MODEL.to_string() } else { m };
    let input: String = text.chars().take(8000).collect();
    let mut emb_body = json!({"model": m, "input": input});
    // P2-7: Embedding läuft über denselben Geo-Host/Wunsch wie der Original-Request (Host + X-LR-Geo),
    // sonst könnte der Cache die Residenz über das Embedding-Modell umgehen.
    if let Some(o) = emb_body.as_object_mut() {
        let h = super::prepare::request_host_of(&rq.headers);
        if !h.is_empty() {
            o.insert("_lr_host".into(), json!(h));
        }
        if let Some(w) = super::prepare::geo_wish_of(&rq.headers) {
            o.insert("_lr_geo_wish".into(), json!(w));
        }
        o.insert("_lr_no_fallback".into(), json!(super::prepare::no_fallback_of(&rq.headers)));
    }
    let pr = prepare("openai", "embeddings", key, user, emb_body).ok()?;
    // H9: Wie ein normaler Embeddings-Request – Budgets/CEL/Projekt über check_policies, Ephemeral-Kosten reservieren.
    // Verweigert eine Policy, entfällt nur die semantische Suche (None), nie der Nutzer-Request.
    if stages::check_policies(rq, "openai", key, user, &pr).is_err() {
        v3::release_budgets();
        if let Some(t) = pr.ticket.clone() {
            core::release(Some(t));
        }
        return None;
    }
    let _eph = if v3::ephemeral::is_ephemeral_key_row(key) {
        let est = core::limits::est_request_candidates(&pr.body, Some(&pr.routes)).0;
        let kh = key.str("key_hash");
        // Ein eigener Aufruf beim Anbieter zählt auch als eigener Request des Sub-Keys.
        match v3::ephemeral::try_reserve_inflight(kh, est).and_then(|g| v3::ephemeral::consume_request(kh).map(|()| g)) {
            Ok(g) => Some(g),
            Err(_) => {
                v3::release_budgets();
                if let Some(t) = pr.ticket.clone() {
                    core::release(Some(t));
                }
                return None;
            }
        }
    } else {
        None
    };
    let call = Call { state, rq, in_fmt: "openai", endpoint: "embeddings", key, user, api_label: None };
    let ticket = pr.ticket.clone();
    let mut slot = core::limits::SlotGuard::new(ticket.clone());
    let r = handle_routes(&call, &pr.body, &pr.model, pr.routes, ticket, &pr.decision, pr.cctx.as_ref()).await;
    if matches!(r, Rsp::Stream(_)) {
        slot.disarm();
    }
    drop(slot);
    drop(_eph);
    v3::release_budgets();
    match r {
        Rsp::Json(r) if r.status < 400 => r.body["data"][0]["embedding"].as_array().map(|a| a.iter().filter_map(Value::as_f64).collect()),
        _ => None,
    }
}

fn sse_chunks(data: &Value, in_fmt: &str) -> Vec<Vec<u8>> {
    if in_fmt == "anthropic" { rcache::sse_anthropic(data) } else { rcache::sse_openai(data) }
}

#[allow(clippy::too_many_arguments)]
fn cache_reply(hit: &Row, how: &str, in_fmt: &str, key: &Row, user: &Row, stream: bool, t0: f64, stored: Value) -> Rsp {
    let data = rcache::fresh_ids(&stored, in_fmt);
    let gid = data.get("id").map(pystr).unwrap_or_default();
    let created = hit.f64("created_at");
    let when = chrono::TimeZone::timestamp_opt(&crate::config::tz(), created as i64, 0).single().map(|d| d.format("%d.%m. %H:%M").to_string()).unwrap_or_default();
    let mut kw = Row::new();
    for (k, v) in [
        ("gen_id", json!(gid)),
        ("user_id", json!(user.i64("id"))),
        ("key_id", json!(key.i64("id"))),
        ("model", json!(hit.str("model"))),
        ("provider", json!("Cache")),
        ("status", json!(200)),
        ("cost", json!(0)),
        ("prompt_tokens", json!(hit.i64("prompt_tokens"))),
        ("completion_tokens", json!(hit.i64("completion_tokens"))),
        ("stream", json!(i64::from(stream))),
        ("api_format", json!(in_fmt)),
        ("latency_ms", json!(((now() - t0) * 1000.0) as i64)),
        ("route_why", json!("rcache")),
        ("route_note", json!(format!("Antwort-Cache ({how}) – kostenlos, gespeichert {when}"))),
    ] {
        kw.insert(k.into(), v);
    }
    core::record_usage(kw);
    // Antwort-Header: Treffer, Alter (s) und Ähnlichkeit (nur bei semantischem Treffer).
    let age_s = (now() - created).max(0.0) as i64;
    let mut hdr = vec![
        ("x-llmrouter-cache".to_string(), "HIT".to_string()),
        ("x-llmrouter-cache-age".to_string(), age_s.to_string()),
        ("x-generation-id".to_string(), gid),
    ];
    if let Some(score) = how.strip_prefix("ähnlich ").and_then(|v| v.trim().parse::<f64>().ok()) {
        hdr.push(("x-llmrouter-cache-similarity".to_string(), format!("{score:.3}")));
    }
    if stream {
        return Rsp::Stream(replay_stream(sse_chunks(&data, in_fmt), &hdr));
    }
    Rsp::Json(Reply { status: 200, body: data, headers: hdr })
}

#[allow(clippy::too_many_arguments)]
async fn cache_store(
    state: &AppState,
    rq: &Rq,
    resp: Reply,
    rc: &rcache::Opts,
    ks: &(String, String, String),
    mut emb: Option<Vec<f64>>,
    in_fmt: &str,
    key: &Row,
    user: &Row,
    stream: bool,
    slug: &str,
    route_geo: Option<&str>,
    route_geo_also: Option<&str>,
) -> Rsp {
    let data = resp.body.clone();
    if rc.write {
        if rc.semantic && emb.is_none() && !ks.2.trim().is_empty() {
            emb = embed(state, rq, key, user, &ks.2).await;
        }
        let model = data.get("model").filter(|v| truthy(Some(v))).map(pystr).unwrap_or_else(|| slug.to_string());
        let mut to_store = data.clone();
        if let Some(o) = to_store.as_object_mut() {
            if let Some(ga) = route_geo_also.filter(|s| !s.trim().is_empty()) {
                o.insert("_lr_geo_also".into(), Value::String(ga.to_string()));
            } else {
                o.remove("_lr_geo_also");
            }
        }
        rcache::put(
            rcache::Entry { k: &ks.0, scope: &ks.1, user_id: user.i64("id"), slug: &model, in_fmt, ttl: rc.ttl, emb: emb.as_deref(), route_geo, namespace: &rc.namespace },
            &to_store,
        );
    }
    let mut hdr: Vec<(String, String)> = resp.headers.iter().filter(|(k, _)| k.to_lowercase().starts_with("x-")).cloned().collect();
    hdr.retain(|(k, _)| k != "x-llmrouter-cache" && k != "x-llmrouter-cache-age");
    hdr.push(("x-llmrouter-cache".into(), "MISS".into()));
    hdr.push(("x-llmrouter-cache-age".into(), "0".into()));
    if stream {
        return Rsp::Stream(replay_stream(sse_chunks(&data, in_fmt), &hdr));
    }
    Rsp::Json(Reply { status: resp.status, body: data, headers: hdr })
}
