//! Die Versuchsschleife (`_handle_routes`): Route für Route probieren, Fallback bei 402/429/5xx/Timeout/Stream-Fehler,
//! Lernen (max_tokens, 413, Bilder), Abkühlzeiten, Abrechnung.
use std::time::Duration;

use serde_json::{Value, json};

use super::billing::{QUOTA_RE, learn_limits, has_image_word, maxtok_limit};
use super::decision::{Decision, conv_log, route_log};
use super::prepare::MAX_REJECT_HOPS;
use super::reply::{JsonIn, finish_json};
use crate::responses::{chat_to_responses, responses_only};
use super::stream::{Bill, StreamIn, err_name, peek, prompt_obj, stream_response};
use super::tools::{excl, has_image_input};
use super::upstream::{ACCOUNT_DOWN, IMG_TROUBLE, RATE_COOL, RESP_ONLY, build_upstream, route_headers_key, take_extra_betas, via_responses};
use super::util::{Rq, Rsp, clean_title, clean_url, err, now, plabel, redact, redact_cut, route_row, ua_app};
use crate::core::conv::Ctx;
use crate::core::limits::Ticket;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::translate as tr;

pub const RETRY_STATUS: &[u16] = &[408, 409, 425, 429, 500, 502, 503, 504, 520, 522, 524, 529];
/// OpenRouter: 402 = Guthaben leer, 401/403 = Key, 404 = Endpoint kann die Parameter nicht → andere Route versuchen
pub const OR_RETRY: &[u16] = &[401, 402, 403, 404];
/// Key/Guthaben/Billing beim Provider → nächste Route, Nutzer sieht keine Details
pub const PROVIDER_ACCOUNT: &[u16] = &[401, 402, 403];
pub const PROVIDER_REJECT: &[u16] = &[400, 413, 422];
pub const IMG_TROUBLE_S: f64 = 6.0 * 3600.0;
pub const ACCOUNT_DOWN_S: f64 = 600.0;
pub const QUOTA_DOWN_S: f64 = 1800.0;
pub const RETRY_PASS_MAX_S: f64 = 25.0;
pub const RETRY_WAIT_MAX: f64 = 4.0;

/// Anfrage-Umgebung der Pipeline.
pub struct Call<'a> {
    pub state: &'a AppState,
    pub rq: &'a Rq,
    pub in_fmt: &'a str,
    pub endpoint: &'a str,
    pub key: &'a Row,
    pub user: &'a Row,
    pub api_label: Option<&'a str>,
}

/// Abkühlzeit nach 429: retry-after, mindestens 60 s, höchstens 300 s.
/// Pause einer Gratis-Route nach einem Fehler: Tageslimit → bis zum Reset (Header in ms, sonst nächste 00:00 UTC),
/// Minutenlimit → 60 s, Datenrichtlinie/sonstiges → 1 h.
/// Wie [`free_pause_until`], aber kurzfristige Drosselung („temporarily rate-limited upstream“, ohne Reset-Header)
/// wächst je Route: 1 → 2 → 4 → 8 → 15 min; 30 min ohne neue Drosselung setzt zurück. Spart Fehlversuche, wenn der
/// Gratis-Pool eines Unteranbieters länger voll ist.
pub fn free_pause(route_id: i64, status: u16, text: &str, reset: Option<&str>) -> f64 {
    let t = now();
    let base = free_pause_until(status, text, reset);
    let lower = text.to_lowercase();
    let short = status == 429 && reset.is_none() && !lower.contains("per-day") && !lower.contains("per day");
    if !short {
        return base;
    }
    let mut m = FREE_STRIKES.lock();
    let e = m.entry(route_id).or_insert((0, 0.0));
    if t - e.1 > 1800.0 {
        e.0 = 0;
    }
    e.0 = (e.0 + 1).min(5);
    e.1 = t;
    t + (60.0 * f64::powi(2.0, e.0 as i32 - 1)).min(900.0)
}

/// route_id → (Drosselungen in Folge, Zeitpunkt der letzten)
static FREE_STRIKES: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<i64, (u32, f64)>>> =
    std::sync::LazyLock::new(Default::default);

pub fn free_pause_until(status: u16, text: &str, reset: Option<&str>) -> f64 {
    let t = now();
    let lower = text.to_lowercase();
    if status == 429 {
        let hdr = reset.and_then(|s| s.trim().parse::<f64>().ok()).map(|v| if v > 1e11 { v / 1000.0 } else { v }).filter(|v| *v > t);
        if lower.contains("per-day") || lower.contains("per day") {
            return hdr.unwrap_or_else(|| ((t / 86400.0).floor() + 1.0) * 86400.0).min(t + 86400.0);
        }
        return hdr.unwrap_or(t + 60.0).clamp(t + 10.0, t + 3600.0);
    }
    t + 3600.0
}

/// Kühlzeit nach 429: retry-after-ms (Azure) hat Vorrang, sonst retry-after, sonst Reset-Header
/// (`x-ratelimit-reset*` in Sekunden). Mindest 60 s? NEIN für Azure: retry-after-ms < 1 s zählt
/// echt (Capacity). Deckel 300 s bleibt.
pub fn cool_until(retry_after: Option<&str>) -> f64 {
    let ra = retry_after.and_then(|s| s.trim().parse::<f64>().ok()).unwrap_or(0.0);
    now() + ra.clamp(60.0, 300.0)
}

/// Azure-429-Kühlzeit aus Headern: `retry-after-ms` (÷1000) zuerst, dann
/// `x-ratelimit-reset-tokens`/`-requests`/`x-ratelimit-reset` (Sekunden), sonst 60 s Minimum.
/// Obergrenze 300 s (wie `cool_until`).
fn azure_cool_until(h: &reqwest::header::HeaderMap) -> f64 {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let ms = get("retry-after-ms").and_then(|s| s.trim().parse::<f64>().ok());
    if let Some(v) = ms.filter(|v| *v > 0.0) {
        return now() + (v / 1000.0).clamp(0.05, 300.0);
    }
    for k in ["x-ratelimit-reset-tokens", "x-ratelimit-reset-requests", "retry-after"] {
        if let Some(v) = get(k).and_then(|s| s.trim().parse::<f64>().ok()).filter(|v| *v > 0.0) {
            return now() + v.clamp(0.05, 300.0);
        }
    }
    if let Some(v) = get("x-ratelimit-reset").and_then(|s| s.trim().parse::<f64>().ok()).filter(|v| *v > 0.0) {
        return now() + v.clamp(0.05, 300.0);
    }
    now() + 60.0
}

/// Ist das eine Azure-Prompt-Content-Filter-Ablehnung? (400 `content_filter` /
/// `ResponsibleAIPolicyViolation`) → kein Hop, Client bekommt 400 mit Code.
fn azure_prompt_filter(raw: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else { return false };
    let e = v.get("error").cloned().unwrap_or(Value::Null);
    let code = e.get("code").and_then(Value::as_str).unwrap_or("");
    let inner = e.get("innererror").and_then(|i| i.get("code")).and_then(Value::as_str).unwrap_or("");
    code == "content_filter" || inner == "ResponsibleAIPolicyViolation" || e.to_string().contains("content_filter")
}

fn lossy(raw: &[u8], n: usize) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(n)]).into_owned()
}

fn new_gen_id(in_fmt: &str) -> String {
    format!("{}{}", if in_fmt == "anthropic" { "msg_" } else { "gen-" }, &uuid::Uuid::new_v4().simple().to_string()[..24])
}

fn rec(kv: Vec<(&str, Value)>) -> Row {
    kv.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// Ob ein Fehlstatus einen sofortigen Key-Failover innerhalb derselben Route auslöst (Pool aktiv vorausgesetzt).
fn pool_retry_status(status: u16) -> bool {
    status == 429 || status == 401 || status == 403 || status >= 500
}

pub async fn handle_routes(c: &Call<'_>, body: &Value, model: &Row, routes: Vec<Route>, ticket: Option<Ticket>, dec: &Decision, cctx: Option<&Ctx>) -> Rsp {
    let (in_fmt, endpoint, user, key) = (c.in_fmt, c.endpoint, c.user, c.key);
    let stream = truthy_b(body.get("stream")) && endpoint != "embeddings";
    let so = body.get("stream_options");
    let us = body.get("usage");
    let want_usage = in_fmt == "openai"
        && (so.and_then(|s| s.as_object()).is_some_and(|s| truthy_b(s.get("include_usage"))) || us.and_then(|s| s.as_object()).is_some_and(|s| truthy_b(s.get("include"))));
    let gen_id = new_gen_id(in_fmt);
    let slug = model.str("slug").to_string();
    let mut last_err: (u16, String) = (502, "kein Provider erreichbar".into());
    // App-Attribution wie OpenRouter (HTTP-Referer / X-Title), Fallback: User-Agent-Familie
    let referer = if c.rq.header("http-referer").is_empty() { c.rq.header("referer") } else { c.rq.header("http-referer") };
    let app_url = clean_url(referer);
    let xt = c.rq.header("x-title");
    let app_name = clean_title(if xt.is_empty() { None } else { Some(xt) }).or_else(|| ua_app(c.rq.header("user-agent")));
    let client_beta = Some(c.rq.header("anthropic-beta")).filter(|b| !b.is_empty());
    let ck = body.get("_lr_ck").and_then(Value::as_str);
    let tier: Option<String> = body.get("_lr_tier").and_then(Value::as_str).map(String::from);

    let mut routes: Vec<(Route, bool)> = routes.into_iter().map(|r| (r, false)).collect();
    let mut rejects = 0usize;
    let mut first_reject: Option<(u16, String)> = None;
    let mut first_build_err: Option<String> = None; // Route kann ein angefordertes Feature nicht (→ nächste Route)
    let mut busy: Vec<(Route, bool)> = Vec::new(); // Routen, die mit 429/503 abgelehnt haben (→ ggf. zweiter Durchgang)
    let mut retried = false;
    let mut retried_402 = false; // vereinzelter 402 (Metas Billing-Prüfung) → gleiche Route einmal neu
    // Multi-Key-Pooling (feat-routing): je Route gezählte Key-Retries (max. 2) + zuletzt genutzter Key.
    let mut key_retries: std::collections::HashMap<i64, u32> = std::collections::HashMap::new();
    let mut used_key: std::collections::HashMap<i64, crate::provider_keys::PickedKey> = std::collections::HashMap::new();
    let t_start = now();
    let mut i: isize = -1;
    while ((i + 1) as usize) < routes.len() {
        i += 1;
        let iu = i as usize;
        // Route nur indizieren (kein Clone je Versuch); nur die wenigen Schreib-Stellen klonen gezielt.
        let maxtok_retry = routes[iu].1;
        let route = &routes[iu].0;
        let is_last = iu == routes.len() - 1;
        let tier_s = tier.as_deref();
        let built = (|| -> Result<(String, Value, bool), String> {
            let (mut url, mut payload) = build_upstream(in_fmt, body, route, endpoint, tier_s)?;
            // Modelle, die OpenAI nur über die Responses-API anbietet bzw. Ultrafast → dorthin übersetzen
            let via_resp = endpoint == "chat"
                && (via_responses(route, tier_s, Some(body))
                    || route.upstream_api.as_deref() == Some("azure-responses"));
            if via_resp {
                let mut rr = route.clone();
                rr.upstream_api = Some("responses".into()); // Reasoning mit den Responses-Stufen (inkl. max)
                let (_, p2) = build_upstream(in_fmt, body, &rr, endpoint, tier_s)?;
                url = format!("{}/responses", route.base_url.trim_end_matches('/'));
                payload = chat_to_responses(&p2);
            }
            Ok((url, payload, via_resp))
        })();
        let (url, mut payload, via_resp) = match built {
            Ok(x) => x,
            Err(e) => {
                // Diese Route kann ein angefordertes Feature nicht (Server-Tool ohne belegte Gebühr, Beta-Pflicht,
                // nicht übersetzbar): nächste Route versuchen; ist keine mehr übrig → klare 400 mit dem ersten Grund.
                let first = first_build_err.get_or_insert(e).clone();
                if !is_last {
                    continue;
                }
                return err(in_fmt, 400, &first, Some("invalid_request_error"));
            }
        };
        let mut log = rec(vec![
            ("gen_id", json!(gen_id)),
            ("user_id", json!(user.i64("id"))),
            ("key_id", json!(key.i64("id"))),
            ("model", json!(slug)),
            ("route_id", json!(route.route_id)),
            ("provider", json!(route.pname)),
            ("upstream_model", json!(route.upstream_model)),
            ("api_format", json!(format!("{}>{}", c.api_label.unwrap_or(in_fmt), if via_resp { "responses" } else { route.ptype.as_str() }))),
            ("stream", json!(i64::from(stream))),
            ("app_name", app_name.clone().map(Value::from).unwrap_or(Value::Null)),
            ("app_url", app_url.clone().map(Value::from).unwrap_or(Value::Null)),
            ("prompt_est", body.get("_lr_pt").cloned().unwrap_or(Value::Null)),
        ]);
        // Endpoint jetzt festhalten: Stream-Buchungen laufen später außerhalb des Request-Kontexts
        if let Some(e) = crate::core::endpoints::current() {
            log.insert("endpoint".into(), json!(e.slug));
        }
        log.extend(route_log(Some(dec), route, iu, if iu > 0 { Some(&routes[iu - 1].0) } else { None }, last_err.0));
        // Tatsächlich dienende Geo läuft über den Header `x-llmrouter-geo` (nicht als usage-Spalte).
        log.extend(conv_log(ck, cctx, route));
        crate::vertex::warm(route.api_key_enc.as_deref()).await; // Vertex: OAuth-Token async holen statt im Header-Bau
        crate::azure::warm(route.api_key_enc.as_deref()).await; // Azure-Entra: Daten-Token async holen (Key-Routen: nein)
        let t0 = now();
        // Team-BYOK: hat der API-Key eine team_id und existiert ein Team-Provider-Key, gewinnt er vor dem globalen Key.
        let team_byok = c.key.opt_i64("team_id").filter(|&t| t > 0).and_then(|tid| {
            crate::ext::v3::byok_teams::get_team_key(tid, &route.ptype, c.user.i64("id"))
                .or_else(|| crate::ext::v3::byok_teams::get_team_key(tid, &route.pname, c.user.i64("id")))
        });
        // Multi-Key-Pooling: Pool-Key (oder primärer Key) für diesen Versuch wählen.
        // Beim Key-Failover (Retry derselben Route) steht der nächste gesunde Key schon in used_key.
        let pool_primary = crate::security::decrypt(route.api_key_enc.as_deref());
        // Generische OAuth2 client_credentials Unterstützung (`oauth_mint`):
        // Enthält der Provider-Key ein JSON mit `token_url` + `client_id` + `client_secret`, wird automatisch ein Token geholt/gecached.
        let oauth_tok = if team_byok.is_none() && pool_primary.trim_start().starts_with('{')
            && let Ok(cfg) = serde_json::from_str::<Value>(&pool_primary)
            && let (Some(turl), Some(cid), Some(csec)) = (
                cfg.get("token_url").and_then(Value::as_str),
                cfg.get("client_id").and_then(Value::as_str),
                cfg.get("client_secret").and_then(Value::as_str),
            )
        {
            let scope = cfg.get("scope").and_then(Value::as_str).unwrap_or("");
            crate::ext::v3::oauth_mint::mint_client_credentials(turl, cid, csec, scope).await.ok()
        } else {
            None
        };
        let picked = if team_byok.is_some() || oauth_tok.is_some() {
            None
        } else {
            match used_key.get(&route.route_id) {
                Some(pk) if key_retries.get(&route.route_id).copied().unwrap_or(0) > 0 => Some(pk.clone()),
                _ => crate::provider_keys::pick_key(route.provider_id, Some(&pool_primary)),
            }
        };
        if let Some(pk) = &picked {
            used_key.insert(route.route_id, pk.clone());
        }
        let key_override = team_byok.as_deref().or(oauth_tok.as_deref()).or_else(|| picked.as_ref().map(|p| p.plain.as_str()));
        let mut hdrs = route_headers_key(route, client_beta, key_override);
        take_extra_betas(&mut payload, &mut hdrs);
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut rb = c.state.client.post(&url).body(bytes);
        for (k, v) in &hdrs {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let resp = match rb.send().await {
            Ok(r) => r,
            Err(ex) => {
                last_err = (502, format!("{}: {}", route.pname, err_name(&ex)));
                let mut kw = log;
                kw.insert("status".into(), json!(599));
                kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
                kw.insert("error".into(), json!(last_err.1));
                core::record_usage(kw);
                continue;
            }
        };
        let status = resp.status().as_u16();
        let is_azure = crate::azure::is_azure_route(route) || route.ptype == "azure";
        // Entra-401: einmal frisches Token holen und dieselbe Route erneut versuchen,
        // bevor 401 als Konto-Fehler zählt (abgelaufenes Token darf die Resource nicht sperren).
        if status == 401 && is_azure && !maxtok_retry {
            let creds = crate::azure::Creds::from_route(route);
            if creds.is_entra() {
                crate::azure::invalidate(&creds, crate::azure::token::SCOPE_DATA);
                if crate::azure::token::token(&creds, crate::azure::token::SCOPE_DATA).await.is_ok() {
                    // Gleiche Route sofort neu (neues Token in den Headern) – genau einmal.
                    core::record_usage({
                        let mut kw = log;
                        kw.insert("status".into(), json!(401));
                        kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
                        kw.insert("error".into(), json!("401 (Entra-Token erneuert, Retry)"));
                        kw
                    });
                    let mut r2 = route.clone();
                    r2.upstream_api = route.upstream_api.clone();
                    routes.insert(iu + 1, (r2, true));
                    continue;
                }
            }
        }
        if status >= 400 {
            let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(String::from);
            let reset_hdr = resp.headers().get("x-ratelimit-reset").and_then(|v| v.to_str().ok()).map(String::from);
            // Azure-Rate-Header vor dem Body-Lesen sichern (retry-after-ms, x-ratelimit-reset-*)
            let azure_hdrs = resp.headers().clone();
            let raw = super::util::err_body_bytes(resp).await;
            // Azure-Prompt-Content-Filter: deterministisch, KEIN Hop auf andere Anbieter.
            // Client bekommt 400 mit content_filter-Code; die usage-Zeile (oben) bleibt der Kosten-Log.
            if is_azure && status == 400 && azure_prompt_filter(&raw) {
                let mut kw = log;
                kw.insert("status".into(), json!(400));
                kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
                kw.insert("error".into(), json!(redact_cut(&lossy(&raw, 2000), 500)));
                core::record_usage(kw);
                return err(in_fmt, 400, "Inhalt wurde vom Content-Filter des Anbieters abgelehnt (content_filter)", Some("content_filter"));
            }
            let msg = tr::upstream_error_message(&raw);
            let msg = redact_cut(&msg, 1000);
            // Multi-Key-Pooling: Fehler an den verwendeten Pool-Key melden (Cooldown/Auto-Disable).
            let failed_key = used_key.get(&route.route_id).cloned();
            if let Some(fk) = &failed_key
                && fk.id > 0
            {
                crate::provider_keys::report_key_error(fk.id, status, &format!("HTTP {status}: {msg}"));
            }
            if !via_resp && status == 404 && endpoint == "chat" && route.ptype == "openai" && responses_only(&msg) {
                RESP_ONLY.lock().insert(route.route_id);
                db::ex("UPDATE routes SET upstream_api='responses' WHERE id=?", &[&route.route_id]);
                routes.insert(iu + 1, (route.clone(), maxtok_retry)); // gleiche Route sofort über /responses
                continue;
            }
            let mut kw = log;
            kw.insert("status".into(), json!(status));
            kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
            kw.insert("error".into(), json!(redact_cut(&lossy(&raw, 2000), 500)));
            core::record_usage(kw);
            last_err = (status, format!("{}: {msg}", route.pname));
            let text2 = format!("{msg} {}", lossy(&raw, 2000));
            if route.ptype == "openrouter" && status == 404 && msg.contains("Image Support") {
                db::ex("UPDATE routes SET no_images=? WHERE id=?", &[&now(), &route.route_id]); // künftig bei Bildern überspringen
            }
            learn_limits(route, i64::from(status), &text2, &payload);
            // Multi-Key-Pooling: Pool-Key scheitert bei 429/401/403/5xx → sofort nächsten gesunden
            // Key desselben Providers probieren (max. 2 Key-Retries je Route), bevor der Router
            // auf den nächsten Provider ausweicht.
            if pool_retry_status(status) && crate::provider_keys::has_pool(route.provider_id) {
                let used = *key_retries.entry(route.route_id).or_insert(0);
                if used < 2 {
                    let exclude = failed_key.as_ref().map(|f| f.id).unwrap_or(0);
                    if let Some(nx) = crate::provider_keys::pick_next_key(route.provider_id, Some(&pool_primary), exclude) {
                        if let Some(c) = key_retries.get_mut(&route.route_id) {
                            *c += 1;
                        }
                        used_key.insert(route.route_id, nx);
                        routes.insert(iu + 1, (route.clone(), maxtok_retry));
                        continue;
                    }
                }
            }
            if status == 400 && !maxtok_retry {
                let n = maxtok_limit(&text2);
                if n > 0 && route.max_output.is_none_or(|m| m == 0 || n < m) {
                    db::ex("UPDATE routes SET max_output=? WHERE id=?", &[&n, &route.route_id]);
                    let mut r2 = route.clone();
                    r2.max_output = Some(n);
                    routes.insert(iu + 1, (r2, true));
                    continue;
                }
            }
            if status == 429 {
                // Azure: retry-after-ms / x-ratelimit-reset-* lesen; nur die ROUTE kühlen
                // (Quota/Capacity je Deployment) – nie das Konto sperren (Vertex-Ausnahme).
                if is_azure {
                    RATE_COOL.lock().insert(route.route_id, azure_cool_until(&azure_hdrs));
                } else {
                    RATE_COOL.lock().insert(route.route_id, cool_until(retry_after.as_deref()));
                }
                // Vertex-Kontingente gelten je Modell → nur die Route pausieren, nicht das ganze Konto
                if !is_azure && QUOTA_RE.is_match(&text2) && !route.is_free() && !crate::vertex::is_vertex_base(&route.base_url) {
                    ACCOUNT_DOWN.lock().insert(route.provider_id, now() + QUOTA_DOWN_S); // Abo-Kontingent leer → andere übernehmen
                }
            }
            if route.is_free() {
                // Gratis-Limit/-Richtlinie von OpenRouter: nur diese Route pausieren (nie den ganzen Anbieter sperren –
                // derselbe OR-Unteranbieter bedient bezahlte Routen), Request läuft beim nächsten (bezahlten) weiter
                let until = free_pause(route.route_id, status, &text2, reset_hdr.as_deref());
                RATE_COOL.lock().insert(route.route_id, until);
                if !is_last {
                    continue;
                }
            }
            if status == 402 && !route.is_free() && !retried_402 && crate::funds::transient_402(&route_row(route)) {
                // erster 402 seit einer Minute bei einem Konto ohne Guthaben-API: kurz warten, einmal neu versuchen
                retried_402 = true;
                tokio::time::sleep(Duration::from_millis(1500)).await;
                routes.insert(iu + 1, (route.clone(), maxtok_retry));
                continue;
            }
            let mut down_s = ACCOUNT_DOWN_S;
            if status == 402 && !route.is_free() {
                // Guthaben prüfen → leeres Konto fliegt raus; ohne Guthaben-API gestaffelte Pause (gleich lang wie hier)
                let s = crate::funds::on_402(&c.state.client, &route_row(route));
                if s > 0.0 {
                    down_s = s;
                }
            }
            if PROVIDER_ACCOUNT.contains(&status) && !(route.ptype == "openrouter" && status == 403) && !route.is_free() {
                ACCOUNT_DOWN.lock().insert(route.provider_id, now() + down_s); // nicht jeden Request erneut dagegen laufen
            }
            if [429, 503, 529].contains(&status) && !busy.iter().any(|(b, _)| b.route_id == route.route_id) {
                busy.push((route.clone(), maxtok_retry));
            }
            if PROVIDER_REJECT.contains(&status) && endpoint != "embeddings" {
                if endpoint == "chat" && has_image_word(&text2) && has_image_input(body) {
                    IMG_TROUBLE.lock().insert(route.route_id, now() + IMG_TROUBLE_S);
                }
                if first_reject.is_none() {
                    first_reject = Some((status, format!("{}: {msg}", route.pname)));
                }
                if !is_last && rejects < MAX_REJECT_HOPS {
                    rejects += 1;
                    continue; // anderer Anbieter nimmt ihn meist (kostet nichts)
                }
            }
            // Konto-Probleme beim Provider sind nie Schuld des Clients → nächster Provider. Ebenso Überlast/5xx.
            if (RETRY_STATUS.contains(&status) || PROVIDER_ACCOUNT.contains(&status) || (route.ptype == "openrouter" && OR_RETRY.contains(&status))) && !is_last {
                continue;
            }
            // Alle durch, aber nur wegen Überlast (429/503)? Kurz warten und die überlasteten noch einmal
            if is_last && !busy.is_empty() && !retried && [429, 503, 529].contains(&status) && now() - t_start < RETRY_PASS_MAX_S {
                retried = true;
                let cool = RATE_COOL.lock().clone();
                let m = busy.iter().map(|(r, _)| cool.get(&r.route_id).copied().unwrap_or(0.0)).fold(f64::INFINITY, f64::min);
                let wait = (m - now()).clamp(1.0, RETRY_WAIT_MAX);
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
                routes.extend(busy.iter().cloned());
                continue;
            }
            if PROVIDER_ACCOUNT.contains(&status) {
                // betrifft den Haupt-Key/das Konto des Admins → nie Details (Guthaben, Billing-Links) an Nutzer geben
                return err(in_fmt, 502, &format!("Provider {} ist gerade nicht verfügbar – bitte Admin informieren", route.pname), None);
            }
            if let Some(fr) = first_reject.as_ref().filter(|_| !PROVIDER_REJECT.contains(&status)) {
                // erst abgelehnt, dann z. B. 429 beim Letzten → die inhaltliche Ablehnung ist die hilfreichere Meldung
                let t: String = redact(&fr.1).chars().take(1000).collect();
                return err(in_fmt, fr.0, &format!("Upstream {t}"), None);
            }
            // Upstream-Text möglichst wörtlich (Clients wie Claude Code zeigen ihn an und reagieren darauf)
            let t: String = redact_cut(&msg, 1000);
            if status >= 500 {
                // 5xx vom Provider nie mit Wortlaut an den Nutzer (R6-1)
                return err(in_fmt, 502, &format!("Upstream {} ({status}) ist gerade nicht verfügbar – bitte später erneut versuchen", route.pname), None);
            }
            return err(in_fmt, status, &format!("Upstream {} ({status}): {t}", route.pname), None);
        }

        let gemini_tier = resp.headers().get("x-gemini-service-tier").and_then(|v| v.to_str().ok()).map(String::from);
        let mut source: Option<super::stream::ByteStream> = None;
        let mut up_id: Option<String> = None;
        let mut upstream_seen = false;
        let mut resp_opt = Some(resp);
        if stream && (route.ptype == "openrouter" || route.ptype == "openai" || crate::azure::is_azure_route(route)) && !via_resp {
            let Some(r) = resp_opt.take() else { continue };
            let pk = peek(r).await;
            if !pk.ok {
                // 200, aber sofort Fehler-Event → nächster Anbieter
                let why = pk.why.unwrap_or_default();
                let mut kw = log;
                kw.insert("status".into(), json!(502));
                kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
                kw.insert("error".into(), json!(redact_cut(&why, 500)));
                core::record_usage(kw);
                last_err = (502, format!("{}: {}", route.pname, redact_cut(&why, 300)));
                continue;
            }
            source = Some(pk.src);
            up_id = pk.up_id;
            upstream_seen = pk.seen_event;
        }
        // Multi-Key-Pooling: Erfolg → Fehlerzähler des verwendeten Pool-Keys zurücksetzen.
        if let Some(pk) = used_key.get(&route.route_id)
            && pk.id > 0
        {
            crate::provider_keys::report_key_ok(pk.id);
        }
        core::sticky::sticky_set(ck, route.route_id); // dieser Provider hat jetzt den warmen Cache
        core::sticky::note_use(Some(user.i64("id")), Some(&slug), route.route_id);
        core::live::live_start(
            &gen_id,
            rec(vec![("model", json!(slug)), ("provider", json!(route.pname)), ("user", json!(user.str("email"))), ("uid", json!(user.i64("id"))), ("stream", json!(stream))]),
        );
        if stream {
            use futures::StreamExt;
            let src = match (source, resp_opt) {
                (Some(s), _) => s,
                (None, Some(r)) => r.bytes_stream().boxed(),
                (None, None) => continue,
            };
            let bill = Bill {
                route: route.clone(),
                log,
                t0,
                messages: prompt_obj(body),
                up_id,
                tier: tier.clone(),
                gen_id: gen_id.clone(),
                ticket,
                upstream_seen,
                fee_body: if route.ptype == "anthropic" { Some(body.clone()) } else { None },
            };
            let si = StreamIn {
                resp_headers_tier: gemini_tier,
                in_fmt: in_fmt.to_string(),
                slug: slug.clone(),
                want_usage,
                exclude: excl(body),
                via_resp,
                uid: Some(user.i64("id")),
                bill,
            };
            return Rsp::Stream(stream_response(src, si));
        }
        let Some(r) = resp_opt else { continue };
        let raw = match crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await {
            Ok(b) => b,
            Err(ex) => {
                last_err = (502, format!("{}: {}", route.pname, ex));
                core::live::live_end(&gen_id, rec(vec![("status", json!(502))]));
                let mut kw = log;
                kw.insert("status".into(), json!(599));
                kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
                kw.insert("error".into(), json!(last_err.1));
                core::record_usage(kw);
                continue;
            }
        };
        let lat = now() - t0;
        let serving_geo = crate::core::geo::route_geo(route);
        let mut out = finish_json(
            JsonIn { in_fmt, endpoint, route, body, slug: &slug, gen_id: &gen_id, user_id: user.i64("id"), raw: &raw, gemini_tier, tier: tier_s, via_resp, t0, lat },
            log,
        );
        // Dienende Geo (+ Zusatz-Geo) als Header (Cache-Speicher nutzt sie statt einer Vorhersage).
        if let Some(g) = &serving_geo {
            out.set_header("x-llmrouter-geo", g);
        }
        if let Some(ga) = route.pgeo_also.as_deref().filter(|s| !s.trim().is_empty()) {
            out.set_header("x-llmrouter-geo-also", ga);
        }
        return out;
    }
    let st = if last_err.0 < 600 { last_err.0 } else { 502 };
    let _ = plabel;
    // Konto-Status (401/402/403) nie mit Upstream-Wortlaut an den Nutzer (R6-1)
    if PROVIDER_ACCOUNT.contains(&last_err.0) {
        return err(in_fmt, 502, "Provider ist gerade nicht verfügbar – bitte Admin informieren", None);
    }
    err(in_fmt, st, &format!("Alle Provider für '{slug}' fehlgeschlagen – {}", redact_cut(&last_err.1, 1000)), None)
}

fn truthy_b(v: Option<&Value>) -> bool {
    super::util::truthy(v)
}
