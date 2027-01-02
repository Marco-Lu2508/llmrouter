//! Batch anlegen (Python `_create`): Items validieren, Routen wählen, Budget gegen Limits prüfen, speichern.
use std::collections::HashMap;

use serde_json::Value;

use super::common::{MAX_ITEMS, batch_factor, check_item_host_wish, pick_route_host_wish, validate_item_pricing};
use crate::core::key::key_usage;
use crate::core::limits::{est_request, load_dept_lims};
use crate::core::{Route, limit_state, month_usage};
use crate::db::{self, Row, RowExt};
use crate::proxy;

/// Eingereichtes Item nach Validierung: (custom_id, Modell-Slug, Route, Body ohne `stream`).
pub struct Item {
    pub cid: String,
    pub slug: String,
    pub route: Route,
    pub body: Value,
}

/// Python `str(x or "")` für custom_id.
fn cid_of(v: &Value) -> String {
    match v {
        Value::Null | Value::Bool(false) => String::new(),
        Value::String(s) => s.clone(),
        other => crate::translate::util::pystr(other),
    }
}

/// Items prüfen: custom_id eindeutig, `model` vorhanden, Freigabe, Route, Audio-Verbot, Upstream baubar.
pub fn validate(user: &Row, key: &Row, api: &str, items: &[(Value, Value)], endpoint: &str) -> Result<Vec<Item>, String> {
    validate_host(user, key, api, items, endpoint, "")
}

/// Wie `validate`, mit Geo-Host des Requests (Stufe 2).
pub fn validate_host(user: &Row, key: &Row, api: &str, items: &[(Value, Value)], endpoint: &str, host: &str) -> Result<Vec<Item>, String> {
    validate_host_wish(user, key, api, items, endpoint, host, None)
}

/// Wie `validate_host`, inkl. `X-LR-Geo` und `*_duties`.
pub fn validate_host_wish(user: &Row, key: &Row, api: &str, items: &[(Value, Value)], endpoint: &str, host: &str, wish: Option<&str>) -> Result<Vec<Item>, String> {
    if items.is_empty() {
        return Err("Batch ist leer".into());
    }
    if items.len() > MAX_ITEMS {
        return Err(format!("Max. {MAX_ITEMS} Requests pro Batch"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut rows = Vec::with_capacity(items.len());
    for (cid_v, body_v) in items {
        let cid: String = cid_of(cid_v).chars().take(64).collect();
        if cid.is_empty() || !seen.insert(cid.clone()) {
            return Err(format!("custom_id fehlt oder doppelt: '{cid}'"));
        }
        let model_v = body_v.as_object().and_then(|o| o.get("model")).filter(|m| crate::proxy::util::truthy(Some(m)));
        let Some(model_v) = model_v else {
            return Err(format!("{cid}: Feld 'model' fehlt"));
        };
        let mut body = body_v.clone();
        if let Some(o) = body.as_object_mut() {
            o.remove("stream");
        }
        let slug_in = crate::translate::util::pystr(model_v);
        let model = check_item_host_wish(user, key, &slug_in, host, wish).map_err(|why| format!("{cid}: {why}"))?;
        let slug = model.str("slug").to_string();
        let Some(route) = pick_route_host_wish(&model, endpoint, Some(&body), Some(user), Some(key), host, wish) else {
            return Err(format!("{cid}: kein Provider für '{slug}'"));
        };
        if proxy::has_audio_input(&body) {
            return Err(format!("{cid}: Audio-Eingaben werden nicht unterstützt"));
        }
        if endpoint == "responses" {
            // Responses-Zeilen (ent-conv): eigene Form-/Tool-Prüfung, dann Payload wie Live bauen.
            if let Err(w) = super::responses::check_responses_body(&body) {
                return Err(format!("{cid}: {w}"));
            }
            if let Err(w) = super::responses::check_responses_ownership(user.i64("id"), &body) {
                return Err(format!("{cid}: {w}"));
            }
            if let Err(w) = super::responses::route_ok(&route, &body) {
                return Err(format!("{cid}: {w}"));
            }
            if super::responses::responses_upstream_body(&body, &route).is_err() {
                return Err(format!("{cid}: ungültiger Request (ValueError)"));
            }
            if let Err(w) = validate_item_pricing(api, endpoint, &body, &route) {
                return Err(format!("{cid}: {w}"));
            }
            rows.push(Item { cid, slug, route, body });
            continue;
        }
        // Gebuehren/Tier/Geo zuerst pruefen (klare 400-Meldung statt generischem ValueError)
        if let Err(w) = validate_item_pricing(api, endpoint, &body, &route) {
            return Err(format!("{cid}: {w}"));
        }
        // Request jetzt schon so bauen, wie er upstream geht – kaputte Items fallen hier mit 400 raus
        let built = proxy::build_upstream(api, &body, &route, endpoint, None);
        let messages_ok = endpoint == "embeddings" || body.get("messages").is_some_and(Value::is_array);
        if built.is_err() || !messages_ok {
            return Err(format!("{cid}: ungültiger Request (ValueError)"));
        }
        rows.push(Item { cid, slug, route, body });
    }
    budget(user, key, &rows)?;
    Ok(rows)
}

/// Guardrails (PII/Blocklist/Moderation/Max-Chars) auf alle Items eines Batches anwenden.
pub async fn check_guardrails(
    st: &crate::state::AppState,
    user: &Row,
    key: &Row,
    api: &str,
    endpoint: &str,
    rows: &mut [Item],
) -> Result<(), String> {
    check_guardrails_geo(st, user, key, api, endpoint, rows, "", None).await
}

/// Wie `check_guardrails`, inkl. Host und `X-LR-Geo`-Wunsch für Moderations-Datenresidenz.
#[allow(clippy::too_many_arguments)]
pub async fn check_guardrails_geo(
    st: &crate::state::AppState,
    user: &Row,
    key: &Row,
    api: &str,
    endpoint: &str,
    rows: &mut [Item],
    host: &str,
    wish: Option<&str>,
) -> Result<(), String> {
    for it in rows.iter_mut() {
        let mut probe = it.body.clone();
        if let Some(o) = probe.as_object_mut() {
            if !host.is_empty() {
                o.insert("_lr_host".into(), serde_json::json!(host));
            }
            if let Some(w) = wish {
                o.insert("_lr_geo_wish".into(), serde_json::json!(w));
            }
        }
        let (mut checked, ge) = crate::proxy::hooks::check_input(st, user, key, probe, api, endpoint).await;
        if let Some(ge) = ge {
            return Err(format!("{}: {}", it.cid, ge.message));
        }
        if let Some(o) = checked.as_object_mut() {
            o.remove("_lr_host");
            o.remove("_lr_geo_wish");
        }
        it.body = checked;
    }
    Ok(())
}

/// Was ein offener Batch noch kosten kann. Bleibt stehen, bis er fertig ist (`release_finished`).
struct Reservation {
    uid: i64,
    kid: i64,
    tid: i64,
    /// Abteilung des Nutzers samt übergeordneten
    depts: Vec<i64>,
    cost: f64,
    tok: f64,
    /// Tag-, Modell-, Projekt- und Abo-Budgets (`v3::ledger`)
    _budgets: crate::ext::v3::BudgetHolds,
}

static BATCH_RESERVATIONS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Reservation>>> = std::sync::LazyLock::new(Default::default);

const OPEN_BATCHES: &str = "status IN ('validating','in_progress','finalizing','submitting','cancelling')";

/// Reservierungen offener Batches nach einem Neustart aus der Datenbank wiederherstellen – für alles, was noch nicht gebucht
/// ist. Schon bekannte Batches bleiben unverändert.
pub fn restore_reservations() {
    for b in db::q(&format!("SELECT * FROM batches WHERE {OPEN_BATCHES}"), &[]) {
        let bid = b.str("id").to_string();
        if BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&bid) {
            continue;
        }
        let (uid, kid) = (b.i64("user_id"), b.i64("key_id"));
        let (mut cost, mut tok, mut after) = (0.0f64, 0.0f64, 0i64);
        let mut by_model: HashMap<String, f64> = HashMap::new();
        let mut routes: HashMap<i64, Option<Route>> = HashMap::new();
        loop {
            // Häppchen: Die Requests eines Batches können zusammen groß sein
            let items = db::q(
                "SELECT id, model, route_id, request FROM batch_items WHERE batch_id=? AND id>? AND usage_id IS NULL \
                 AND status IN ('pending','running','submitted') ORDER BY id LIMIT 200",
                &[&bid, &after],
            );
            let Some(last) = items.last() else { break };
            after = last.i64("id");
            for it in &items {
                let rid = it.i64("route_id");
                let Some(route) = routes.entry(rid).or_insert_with(|| super::common::route_of(rid)) else { continue };
                let body: Value = serde_json::from_str(it.str("request")).unwrap_or(Value::Null);
                let (c, t) = est_request(&body, Some(route));
                let c = c * batch_factor(route);
                cost += c;
                tok += t as f64;
                *by_model.entry(it.str("model").to_string()).or_insert(0.0) += c;
            }
        }
        let tags: Vec<String> = serde_json::from_str(b.str("lr_tags")).unwrap_or_default();
        let id_of = |sql: &str, id: i64| db::q1(sql, &[&id]).and_then(|r| r.opt_i64("v"));
        let res = Reservation {
            uid,
            kid,
            tid: id_of("SELECT team_id v FROM api_keys WHERE id=?", kid).unwrap_or(0),
            depts: load_dept_lims(id_of("SELECT department_id v FROM users WHERE id=?", uid)).0,
            cost,
            tok,
            _budgets: crate::ext::v3::BudgetHolds::of(crate::ext::v3::finops::hold_unchecked(uid, kid, &by_model, &tags, b.i64("lr_project"))),
        };
        BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner()).entry(bid).or_insert(res);
    }
}

/// Alle Reservierungen vergessen wie bei einem Neustart (Tests).
#[doc(hidden)]
pub fn forget_reservations() {
    BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Reservierungen abgeschlossener Batches freigeben (Worker-Takt und vor jeder Budget-Prüfung).
pub fn release_finished() {
    static RESTORED: std::sync::Once = std::sync::Once::new();
    RESTORED.call_once_force(|_| restore_reservations());
    let mut map = BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner());
    if map.is_empty() {
        return;
    }
    let active: std::collections::HashSet<String> =
        db::q(&format!("SELECT id FROM batches WHERE {OPEN_BATCHES}"), &[])
            .into_iter()
            .map(|r| r.str("id").to_string())
            .collect();
    map.retain(|bid, _| active.contains(bid));
}

/// Reservierte (Kosten, Tokens) offener Batches.
#[derive(Default)]
pub struct Open {
    pub user: (f64, f64),
    pub key: (f64, f64),
    pub team: (f64, f64),
    pub depts: HashMap<i64, (f64, f64)>,
}

/// Team-Grenzen samt Verbrauch: (Kosten-Limit, Token-Limit, Kosten, Tokens).
type TeamLim = (Option<f64>, Option<i64>, f64, i64);

impl Open {
    /// Offene Batches wie schon verbrauchtes Budget des Teams behandeln.
    pub fn add_team(&self, lim: Option<TeamLim>) -> Option<TeamLim> {
        lim.map(|(lc, lt, c, t)| (lc, lt, c + self.team.0, t + self.team.1 as i64))
    }

    /// Dasselbe für die Abteilung und alle übergeordneten.
    pub fn add_depts(&self, lims: &mut [crate::core::limits::DeptLimTuple]) {
        for (id, _, _, _, c, t) in lims {
            if let Some((bc, bt)) = self.depts.get(id) {
                *c += bc;
                *t += *bt as i64;
            }
        }
    }
}

/// Summe aller offenen Batch-Reservierungen dieses Nutzers, Keys, Teams und je Abteilung.
pub fn open_batch_totals(uid: i64, kid: i64, tid: i64) -> Open {
    release_finished();
    let map = BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner());
    let mut o = Open::default();
    let add = |t: &mut (f64, f64), r: &Reservation| {
        t.0 += r.cost;
        t.1 += r.tok;
    };
    for r in map.values() {
        if r.uid == uid {
            add(&mut o.user, r);
        }
        if r.kid == kid {
            add(&mut o.key, r);
        }
        if tid > 0 && r.tid == tid {
            add(&mut o.team, r);
        }
        for d in &r.depts {
            add(o.depts.entry(*d).or_default(), r);
        }
    }
    o
}

fn estimate_rows(rows: &[Item]) -> (f64, f64) {
    let (mut est_cost, mut est_tok) = (0.0f64, 0.0f64);
    for it in rows {
        let (c1, t1) = est_request(&it.body, Some(&it.route));
        est_cost += c1 * batch_factor(&it.route);
        est_tok += t1 as f64;
    }
    (est_cost, est_tok)
}

/// Geschätzte Batch-Kosten (inkl. `batch_factor`) und Prompt-Zeichen je kanonischem Modell-Slug.
pub fn estimate_by_model(rows: &[Item]) -> (HashMap<String, f64>, HashMap<String, usize>) {
    let mut costs: HashMap<String, f64> = HashMap::new();
    let mut chars: HashMap<String, usize> = HashMap::new();
    for it in rows {
        let (c1, _) = est_request(&it.body, Some(&it.route));
        *costs.entry(it.slug.clone()).or_insert(0.0) += c1 * batch_factor(&it.route);
        *chars.entry(it.slug.clone()).or_insert(0) += it.body.to_string().len();
    }
    (costs, chars)
}

/// Budget: Obergrenze aller Items (+ laufende In-Flight-/offene Batch-Reservierungen) gegen Account-, Key- und Team-Limit.
fn budget(user: &Row, key: &Row, rows: &[Item]) -> Result<(), String> {
    let (est_cost, est_tok) = estimate_rows(rows);
    let (ok, why) = limit_state(user);
    if !ok {
        return Err(why);
    }
    let uid = user.i64("id");
    let kid = key.i64("id");
    let tid = key.i64("team_id");
    let open = open_batch_totals(uid, kid, tid);
    let ((bu_c, bu_t), (bk_c, bk_t), (bt_c, bt_t)) = (open.user, open.key, open.team);
    let media_in = crate::core::limits::media_inflight_cost(uid);
    let user_in = crate::core::limits::INFLIGHT.lock().get(&uid).cloned().unwrap_or_default();
    if user.str("role") != "admin" {
        let mu = month_usage(uid, None);
        let cl = user.f64("monthly_cost_limit");
        if cl != 0.0 && mu.f64("cost") + user_in.cost + media_in + bu_c + est_cost > cl {
            return Err(format!(
                "Batch würde dein Kosten-Limit überschreiten (geschätzt bis {est_cost:.2} $, max_tokens senken hilft)"
            ));
        }
        let tl = user.f64("monthly_token_limit");
        if tl != 0.0 && mu.f64("tokens") + (user_in.tok as f64) + bu_t + est_tok > tl {
            return Err("Batch würde dein Token-Limit überschreiten".into());
        }
        // Abteilung und alle übergeordneten
        for (did, name, lc, lt, used_c, used_t) in load_dept_lims(user.opt_i64("department_id")).1 {
            let (in_c, in_t) = crate::core::limits::dept_inflight(did);
            let (bd_c, bd_t) = open.depts.get(&did).copied().unwrap_or_default();
            if lc.is_some_and(|l| used_c + in_c + bd_c + est_cost > l) {
                return Err(format!("Batch würde das Budget der Abteilung „{name}“ überschreiten (geschätzt bis {est_cost:.2} $)"));
            }
            if lt.is_some_and(|l| (used_t + in_t) as f64 + bd_t + est_tok > l as f64) {
                return Err(format!("Batch würde das Token-Budget der Abteilung „{name}“ überschreiten"));
            }
        }
    }
    if key.f64("limit_cost") != 0.0 || key.f64("limit_tokens") != 0.0 {
        let ku = key_usage(key);
        let kc = key.f64("limit_cost");
        if kc != 0.0 && ku.f64("cost") + user_in.cost + media_in + bk_c + est_cost > kc {
            return Err(format!(
                "Batch würde das Limit dieses Keys überschreiten (geschätzt bis {est_cost:.2} $)"
            ));
        }
        let kt = key.f64("limit_tokens");
        if kt != 0.0 && ku.f64("tokens") + (user_in.tok as f64) + bk_t + est_tok > kt {
            return Err("Batch würde das Token-Limit dieses Keys überschreiten".into());
        }
    }
    // Team-Budget ebenfalls vorab prüfen (inkl. laufender Team- & offener Batch-Reservierungen).
    if tid > 0
        && let Some(team) = db::q1("SELECT monthly_cost_limit, monthly_token_limit FROM teams WHERE id=?", &[&tid])
    {
        let tu = crate::ext::teams::check::team_usage(tid, None);
        let (tin_c, tin_t) = crate::core::limits::team_inflight(tid);
        let tlc = team.f64("monthly_cost_limit");
        if tlc != 0.0 && tu.cost + tin_c + bt_c + est_cost > tlc {
            return Err(format!("Batch würde das Team-Budget überschreiten (geschätzt bis {est_cost:.2} $)"));
        }
        let tlt = team.i64("monthly_token_limit");
        if tlt != 0 && tu.tokens + tin_t + (bt_t as i64) + (est_tok as i64) > tlt {
            return Err("Batch würde das Team-Token-Budget überschreiten".into());
        }
    }
    // Laufende offene Batches des Nutzers mitzählen (gegen paralleles Anlegen mehrerer Batches).
    let open_batches = db::q1(
        "SELECT COUNT(*) n FROM batches WHERE user_id=? AND status IN ('validating','in_progress','finalizing','submitting')",
        &[&uid],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0);
    if open_batches >= 20 {
        return Err("Zu viele offene Batches gleichzeitig (max. 20)".into());
    }
    Ok(())
}

/// Batch-Zeile anlegen (Python `_create` ab Insert). Gibt die neue Batch-ID zurück.
pub fn insert(user: &Row, key: &Row, api: &str, rows: &[Item], endpoint: &str, input_file_id: Option<&str>, metadata: &Value) -> String {
    insert_host(user, key, api, rows, endpoint, input_file_id, metadata, "")
}

/// Wie `insert`, mit Host des Requests (Stufe 2): Host + wirksame Geo-Pflicht werden
/// je Batch festgehalten – der Worker prueft spaeter gegen genau diese Werte (M3).
#[allow(clippy::too_many_arguments)]
pub fn insert_host(user: &Row, key: &Row, api: &str, rows: &[Item], endpoint: &str, input_file_id: Option<&str>, metadata: &Value, host: &str) -> String {
    insert_host_wish(user, key, api, rows, endpoint, input_file_id, metadata, host, None)
}

static BATCH_INSERT_LOCK: std::sync::LazyLock<std::sync::Mutex<()>> = std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

/// Prüft das Budget (inkl. offener Batches) und legt den Batch atomar unter einem Lock an.
#[allow(clippy::too_many_arguments)]
pub fn try_insert_host_wish(
    user: &Row,
    key: &Row,
    api: &str,
    rows: &[Item],
    endpoint: &str,
    input_file_id: Option<&str>,
    metadata: &Value,
    host: &str,
    wish: Option<&str>,
) -> Result<String, String> {
    let _g = BATCH_INSERT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    budget(user, key, rows)?;
    Ok(insert_host_wish(user, key, api, rows, endpoint, input_file_id, metadata, host, wish))
}

#[allow(clippy::too_many_arguments)]
pub fn insert_host_wish(
    user: &Row,
    key: &Row,
    api: &str,
    rows: &[Item],
    endpoint: &str,
    input_file_id: Option<&str>,
    metadata: &Value,
    host: &str,
    wish: Option<&str>,
) -> String {
    let prefix = if api == "anthropic" { "msgbatch_" } else { "batch_" };
    let hex = uuid::Uuid::new_v4().simple().to_string();
    let bid = format!("{prefix}{}", &hex[..24]);
    let (est_cost, est_tok) = estimate_rows(rows);
    // Tags und Projekt am Batch festhalten: Der Worker bucht später ohne den Kontext dieses Requests.
    let ctx = crate::ext::v3::current_ctx_arc().map(|c| c.lock().clone()).unwrap_or_default();
    let (tags, project) = (ctx.tags, ctx.project_id);
    let tags = if tags.is_empty() { String::new() } else { serde_json::json!(tags).to_string() };
    let now = super::common::now();
    let status = if api == "openai" { "validating" } else { "in_progress" };
    let empty = Value::Object(Default::default());
    let meta = crate::pyjson::dumps(if metadata.is_null() { &empty } else { metadata });
    let meta: String = meta.chars().take(4000).collect();
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
    let geo_saved = duties.policy();
    // Strikter No-Fallback je Batch festhalten (Key/Nutzer; Header setzt ihn der Aufrufer über die
    // serverseitig gestempelten Felder – hier nur DB-Wahrheit).
    let strict_fb = key.opt_i64("no_fallback").unwrap_or(0) != 0 || user.opt_i64("no_fallback").unwrap_or(0) != 0;
    db::ex(
        "INSERT INTO batches(id, user_id, key_id, api, endpoint, status, input_file_id, metadata, total, created_at, expires_at, lr_host, lr_geo, lr_no_fallback, lr_tags, lr_project) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &bid,
            &user.i64("id"),
            &key.i64("id"),
            &api,
            &endpoint,
            &status,
            &input_file_id,
            &meta,
            &(rows.len() as i64),
            &now,
            &(now + super::common::WINDOW),
            &host,
            &geo_saved,
            &(strict_fb as i64),
            &tags,
            &project,
        ],
    );
    // Erst nach dem Anlegen eintragen, sonst hält `release_finished` den Batch für erledigt.
    let res = Reservation {
        uid: user.i64("id"),
        kid: key.i64("id"),
        tid: key.i64("team_id"),
        depts: load_dept_lims(user.opt_i64("department_id")).0,
        cost: est_cost,
        tok: est_tok,
        _budgets: crate::ext::v3::take_budgets(),
    };
    BATCH_RESERVATIONS.lock().unwrap_or_else(|e| e.into_inner()).insert(bid.clone(), res);
    for it in rows {
        let req = crate::pyjson::dumps(&it.body);
        db::ex(
            "INSERT INTO batch_items(batch_id, custom_id, model, route_id, request, status, updated_at) VALUES(?,?,?,?,?,?,?)",
            &[&bid, &it.cid, &it.slug, &it.route.route_id, &req, &"pending", &now],
        );
    }
    db::audit("batch_create", serde_json::json!({"id": bid, "n": rows.len()}).to_string(), Some(user.i64("id")));
    bid
}
