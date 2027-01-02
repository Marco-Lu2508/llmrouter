//! Background-Modus als DB-Job: Start-Antwort durchreichen, Abschluss genau einmal buchen.
//! Operator-Regel: Der Router baut Background nicht nach – er reicht `background:true` an
//! OpenAI/Azure durch und bucht erst beim terminalen Stand aus dem finalen `usage`.
//! Job überlebt Neustart (Tabelle `bg_jobs`), Poller in `lifespan.rs` registriert.
//! fix-rt K5/N2: Preis-/Routen-Snapshot bei der Anlage; Claim erst nach Preisauflösung;
//! Route weg → Job bleibt offen, nach N Versuchen Snapshot-/Schätzungsbuchung, nie still 0 $.
use std::time::Duration;

use serde_json::{Value, json};

use super::native::bill_f;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::proxy::billing::cost_cols;
use crate::proxy::util::{now, truthy};
use crate::responses::is_native;
use crate::state::AppState;

/// Fenster-Faktor laut Preis-Seite (belegt): 2h = 30 % unter Standard, 8h = 40 % darunter.
pub fn window_factor(body: &Value) -> f64 {
    match body.get("background_options").and_then(|o| o.get("completion_window")).and_then(Value::as_str) {
        Some("2h") => 0.7,
        Some("8h") => 0.6,
        _ => 1.0,
    }
}

/// Wie `window_factor`, oeffentlich fuer Tests/Streaming-Anlage.
pub fn window_factor_pub(body: &Value) -> f64 {
    window_factor(body)
}

/// Terminaler Stand? (Genau dann wird gebucht.)
pub fn is_terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled" | "incomplete")
}

/// Ist dieser Request ein Background-Request? (start + Job-Anlage)
pub fn wants_background(b: &Value) -> bool {
    truthy(b.get("background"))
}

/// Preis-Snapshot einer Route (K5): wird bei der Job-Anlage eingefroren.
pub fn snap_of(route: &Route) -> (f64, f64, Option<f64>, Option<f64>) {
    (route.price_in, route.price_out, route.price_cache_read, route.price_cache_write)
}

/// Route aus Snapshot bauen (Route weg → Preise bleiben erhalten, K5).
fn route_from_snapshot(job: &Row, base: Option<Route>) -> Option<Route> {
    let pin = job.opt_f64("snap_price_in")?;
    let pout = job.opt_f64s_or("snap_price_out", 0.0);
    let mut r = base.unwrap_or_default();
    r.route_id = job.i64("route_id");
    r.model_id = job.i64("model_id").max(0);
    if r.upstream_model.is_empty() {
        r.upstream_model = job.str("upstream_model").to_string();
    }
    if r.pname.is_empty() {
        r.pname = job.str("provider").to_string();
    }
    r.price_in = pin;
    r.price_out = pout;
    r.price_cache_read = job.opt_f64("snap_price_cache_read");
    r.price_cache_write = job.opt_f64("snap_price_cache_write");
    // Long-Kontext/Batch/Tier des Snapshots nicht gueltig: Standardpreise (konservativ hoechste).
    r.price_in_long = None;
    r.price_out_long = None;
    r.price_cache_read_long = None;
    r.price_cache_write_long = None;
    r.long_threshold = None;
    r.or_batch = None;
    r.discount = None;
    r.or_discount = None;
    Some(r)
}

trait OptF64Or {
    fn opt_f64s_or(&self, k: &str, d: f64) -> f64;
}
impl OptF64Or for Row {
    fn opt_f64s_or(&self, k: &str, d: f64) -> f64 {
        match self.get(k) {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(d),
            Some(Value::String(s)) => s.parse().unwrap_or(d),
            _ => d,
        }
    }
}

/// Job anlegen (atomar: nur wenn Response-ID neu). Reservierungs-Ticket wird persistiert
/// (uid, cost, toks, Team, Abteilungs-Kette), damit der Poller es nach Neustart exakt freigeben kann (M11).
/// N1: Fensterfaktor MUSS der Aufrufer aus dem Request-Body geben (`window_factor(body)`);
/// pauschal 1,0 waere eine Fussangel (Rabatt verloren). Signatur zwingt zur korrekten Angabe.
#[allow(clippy::too_many_arguments)]
pub fn create_job(
    response_id: &str, user: &Row, key: &Row, route: &Route, slug: &str,
    ticket: Option<core::limits::Ticket>, audio_secs: f64, factor: f64,
) {
    create_job_f(response_id, user, key, route, slug, ticket, audio_secs, factor);
}

/// Job mit explizitem Fensterfaktor + Snapshot anlegen (einzige Anlage-Stelle).
#[allow(clippy::too_many_arguments)]
pub fn create_job_f(
    response_id: &str, user: &Row, key: &Row, route: &Route, slug: &str,
    ticket: Option<core::limits::Ticket>, audio_secs: f64, factor: f64,
) {
    let (ruid, rcost, rtoks, rteam, rdept) = match &ticket {
        Some(t) => (
            t.uid,
            t.cost,
            t.toks,
            t.team_id,
            (!t.dept_anc.is_empty()).then(|| t.dept_anc.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(",")),
        ),
        None => (0, 0.0, 0, None, None),
    };
    let (pin, pout, pcr, pcw) = snap_of(route);
    db::ex(
        "INSERT OR IGNORE INTO bg_jobs(response_id, user_id, key_id, route_id, model_id, slug, upstream_model, provider, window_factor, audio_secs, res_uid, res_cost, res_toks, status, created_at, snap_price_in, snap_price_out, snap_price_cache_read, snap_price_cache_write, snap_fee_pct, snap_or_fee, res_team, res_dept) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&response_id, &user.i64("id"), &key.i64("id"), &route.route_id, &route.model_id, &slug,
          &route.upstream_model, &route.pname, &factor, &audio_secs,
          &ruid, &rcost, &rtoks, &"queued", &now(), &pin, &pout, &pcr, &pcw,
          &route.or_fee.unwrap_or(0.0), &route.or_fee, &rteam, &rdept],
    );
}

/// Job-Zeile zum Response holen (nur Ersteller, s. Aufrufer prüf das).
pub fn job_of(response_id: &str) -> Option<Row> {
    db::q1("SELECT * FROM bg_jobs WHERE response_id=?", &[&response_id])
}

/// Gehört die Response-ID zu einem Background-Job dieses Nutzers?
pub fn owns_job(user: &Row, rid: &str) -> bool {
    db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? AND user_id=? LIMIT 1", &[&rid, &user.i64("id")]).is_some()
}

/// Route für einen Job rekonstruieren – NUR exakte route_id, kein Fallback ueber
/// `upstream_model` auf fremde Routen (N2/ACCESS). None = Job nicht abrufbar.
/// Eine inzwischen abgeschaltete Route zählt weiter: Der Anbieter berechnet den laufenden Job trotzdem.
pub fn route_of_job(job: &Row) -> Option<Route> {
    let rid = job.i64("route_id");
    if rid == 0 {
        return None;
    }
    let model_id = job.i64("model_id").max(0);
    let mid = if model_id > 0 {
        model_id
    } else {
        db::q1("SELECT model_id FROM routes WHERE id=?", &[&rid]).map(|r| r.i64("model_id"))?
    };
    let user_row = db::q1("SELECT * FROM users WHERE id=?", &[&job.i64("user_id")]);
    let routes = core::routing::routes_for(mid, None, user_row.as_ref());
    routes.into_iter().find(|r| r.route_id == rid).or_else(|| crate::oai_store::common::route_by_id(rid))
}

/// Upstream-GET auf eine Response (Job-Poller + Router-GET bei Background).
pub async fn fetch_upstream(state: &AppState, route: &Route, rid: &str) -> Option<Value> {
    let url = format!("{}/responses/{}", route.base_url.trim_end_matches('/'), rid);
    let mut rb = state.client.get(&url).timeout(Duration::from_secs(60));
    for (k, v) in crate::proxy::credentials::fixed_headers(route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let resp = rb.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let raw = crate::proxy::util::read_limited(resp, 64 * 1024 * 1024).await.ok()?;
    serde_json::from_slice::<Value>(&raw).ok().filter(Value::is_object)
}

/// Upstream-DELETE auf eine Response (N2: über die Job-Route, nicht hartkodiert openai).
pub async fn delete_upstream(state: &AppState, route: &Route, rid: &str) -> Option<Value> {
    let url = format!("{}/responses/{}", route.base_url.trim_end_matches('/'), rid);
    let mut rb = state.client.delete(&url).timeout(Duration::from_secs(60));
    for (k, v) in crate::proxy::credentials::fixed_headers(route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let resp = rb.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let raw = crate::proxy::util::read_limited(resp, 64 * 1024 * 1024).await.ok()?;
    serde_json::from_slice::<Value>(&raw).ok().filter(Value::is_object)
}

/// Status in der Job-Tabelle fortschreiben (ohne Buchung).
pub fn touch_job(rid: &str, status: &str) {
    db::ex(
        "UPDATE bg_jobs SET status=?, checked_at=? WHERE response_id=? AND booked=0",
        &[&status, &now(), &rid],
    );
}

/// Preis-Auflösung für die Terminalbuchung (K5): erst Claim, wenn Preise feststehen.
/// Liefert (Route für bill_f, Preise verwendet). Reihenfolge:
/// 1. exakte Route noch da → aktuelle Route (mit Snapshot als Untergrenze via max im Preis).
/// 2. Route weg, Snapshot vorhanden → Snapshot-Route.
/// 3. Weder Route noch Snapshot → None (Job bleibt offen; Poller zaehlt Versuche).
fn resolve_priced_route(job: &Row) -> Option<Route> {
    if let Some(r) = route_of_job(job) {
        // Snapshot als Obergrenze der Preise: nie billiger buchen als beim Start versprochen
        // der Betreiber-Regel (im Zweifel hoeher). Aktuelle Route mit Snapshot-Preisen kombinieren:
        // je Feld das Maximum aus aktuell und Snapshot (nie unter den Startpreis fallen).
        let mut r = r;
        if let Some(pin) = job.opt_f64("snap_price_in") {
            r.price_in = r.price_in.max(pin);
        }
        if let Some(pout) = job.opt_f64("snap_price_out") {
            r.price_out = r.price_out.max(pout);
        }
        if let Some(pcr) = job.opt_f64("snap_price_cache_read") {
            r.price_cache_read = Some(r.price_cache_read.unwrap_or(pcr).max(pcr));
        }
        if let Some(pcw) = job.opt_f64("snap_price_cache_write") {
            r.price_cache_write = Some(r.price_cache_write.unwrap_or(pcw).max(pcw));
        }
        return Some(r);
    }
    route_from_snapshot(job, None)
}

/// Terminal genau EINMAL buchen: erst Preis auflösen, dann atomarer Claim, dann buchen.
/// Fenster-Faktor steckt im Job (2h/8h). Audio-Floor aus gespeicherten audio_secs.
/// K5: Route weg → Claim wird NICHT verbraucht; Job bleibt offen (Poller-Versuche).
/// Nach MAX_BOOK_TRIES Versuchen: Snapshot-/Schaetzungsbuchung, nie still 0 $.
pub const MAX_BOOK_TRIES: i64 = 5;

pub fn book_terminal(job: &Row, final_json: &Value) -> bool {
    let rid = job.str("response_id").to_string();
    let status = final_json.get("status").and_then(Value::as_str).unwrap_or("").to_string();
    if !is_terminal(&status) {
        touch_job(&rid, &status);
        return false;
    }
    // K5: Claim erst NACH Preisauflösung. Kein Preis → Job offen lassen + Versuche zaehlen.
    let priced = resolve_priced_route(job);
    let tries = job.opt_i64("book_tries").unwrap_or(0);
    let route = match priced {
        Some(r) => r,
        None => {
            if tries + 1 < MAX_BOOK_TRIES {
                db::ex("UPDATE bg_jobs SET book_tries=book_tries+1, checked_at=? WHERE response_id=? AND booked=0",
                    &[&now(), &rid]);
                return false;
            }
            // Nach N Versuchen ohne Route und ohne Snapshot: Schaetzungs-Route aus
            // gespeicherten Feldern (nie still 0). Preise 0 → Schaetzung aus Reservierung.
            match route_from_snapshot(job, None) {
                Some(r) => r,
                None => {
                    // Letzte Rettung: Reservierungs-Schaetzung als Buchung (nie 0).
                    return book_estimate(job, &status);
                }
            }
        }
    };
    // Atomarer Claim – paralleler GET + Poller buchen nie doppelt.
    let f = job.opt_f64("window_factor").unwrap_or(1.0);
    let claimed = db::ex_count(
        "UPDATE bg_jobs SET booked=1, status=?, ended_at=?, checked_at=? WHERE response_id=? AND booked=0",
        &[&status, &now(), &now(), &rid],
    );
    if claimed == 0 {
        return false;
    }
    write_usage(job, &route, final_json, &status, f);
    release_ticket(job);
    true
}

/// Reservierungs-Schaetzung buchen (letzter Ausweg ohne Preise): nie 0 $ (K5).
fn book_estimate(job: &Row, status: &str) -> bool {
    let rid = job.str("response_id").to_string();
    let claimed = db::ex_count(
        "UPDATE bg_jobs SET booked=1, status=?, ended_at=?, checked_at=? WHERE response_id=? AND booked=0",
        &[&status, &now(), &now(), &rid],
    );
    if claimed == 0 {
        return false;
    }
    let res_cost = job.opt_f64("res_cost").unwrap_or(0.0);
    let res_toks = job.opt_i64("res_toks").unwrap_or(0);
    let cost = if res_cost > 0.0 {
        res_cost
    } else {
        // Konservative Mindestbuchung statt 0: 1 Einheit Schaetzung.
        0.01
    };
    let mut kw = Row::new();
    kw.insert("user_id".into(), json!(job.i64("user_id")));
    kw.insert("key_id".into(), json!(job.i64("key_id")));
    kw.insert("model".into(), json!(job.str("slug").to_string()));
    kw.insert("route_id".into(), json!(job.i64("route_id")));
    kw.insert("provider".into(), json!(job.str("provider").to_string()));
    kw.insert("upstream_model".into(), json!(job.str("upstream_model").to_string()));
    kw.insert("api_format".into(), json!("responses>responses"));
    kw.insert("gen_id".into(), json!(rid));
    kw.insert("prompt_tokens".into(), json!(res_toks));
    kw.insert("completion_tokens".into(), json!(0));
    kw.insert("cached_tokens".into(), json!(0));
    kw.insert("cache_write_tokens".into(), json!(0));
    kw.insert("status".into(), json!(if status == "completed" { 200 } else { 502 }));
    kw.insert("finish_reason".into(), json!(status));
    kw.insert("cost".into(), json!(cost));
    kw.insert("cost_input".into(), json!(cost));
    kw.insert("cost_cache_read".into(), json!(0.0));
    kw.insert("cost_output".into(), json!(0.0));
    kw.insert("error".into(), json!("Background ohne Preis-Snapshot geschaetzt gebucht"));
    core::record_usage(kw);
    release_ticket(job);
    true
}

fn write_usage(job: &Row, route: &Route, final_json: &Value, status: &str, f: f64) {
    let rid = job.str("response_id").to_string();
    let usage = final_json.get("usage").filter(|u| truthy(Some(u)));
    let audio_secs = job.opt_f64s("audio_secs");
    let a_secs: Vec<f64> = if audio_secs > 0.0 { vec![audio_secs] } else { vec![] };
    let t0 = job.f64("created_at");
    let (pt, ct, st, mut cb) = bill_f(route, usage, t0, None, final_json.get("service_tier").and_then(Value::as_str), f, &a_secs);
    let fees = crate::core::fees::fees_from_oai_response(final_json, None, now());
    cb = crate::core::cost::apply_fees(cb, &fees);
    let mut kw = Row::new();
    kw.insert("user_id".into(), json!(job.i64("user_id")));
    kw.insert("key_id".into(), json!(job.i64("key_id")));
    kw.insert("model".into(), json!(job.str("slug").to_string()));
    kw.insert("route_id".into(), json!(route.route_id));
    kw.insert("provider".into(), json!(route.pname));
    kw.insert("upstream_model".into(), json!(route.upstream_model));
    kw.insert("api_format".into(), json!("responses>responses"));
    kw.insert("gen_id".into(), json!(rid));
    kw.insert("prompt_tokens".into(), json!(pt));
    kw.insert("completion_tokens".into(), json!(ct));
    kw.insert("cached_tokens".into(), json!(cb.tokens_cache_read));
    kw.insert("cache_write_tokens".into(), json!(cb.tokens_cache_write));
    kw.insert("status".into(), json!(if status == "completed" { 200 } else { 502 }));
    kw.insert("finish_reason".into(), json!(status));
    kw.insert("service_tier".into(), json!(st));
    kw.insert("latency_ms".into(), json!(((now() - t0) * 1000.0) as i64));
    kw.extend(cost_cols(&cb));
    kw.extend(fees.cols());
    core::record_usage(kw);
}

/// Ticket genau einmal freigeben (M9): atomarer Claim ueber ticket_released_at.
/// Doppel-Release (SlotGuard + book_terminal) senkt den Zaehler nicht erneut.
fn release_ticket(job: &Row) {
    let rid = job.str("response_id").to_string();
    let claimed = db::ex_count(
        "UPDATE bg_jobs SET ticket_released_at=? WHERE response_id=? AND ticket_released_at IS NULL",
        &[&now(), &rid],
    );
    if claimed == 0 {
        return;
    }
    let uid = job.i64("res_uid");
    if uid == 0 {
        return;
    }
    let cost = job.opt_f64("res_cost").unwrap_or(0.0);
    let toks = job.opt_i64("res_toks").unwrap_or(0);
    // M11: Team/Abteilung aus den persistierten Spalten (Alt-Jobs ohne Spalten = None/leer).
    let team_id = job.opt_i64("res_team").filter(|t| *t > 0);
    let dept_anc: Vec<i64> = job
        .opt_str("res_dept")
        .map(|s| s.split(',').filter_map(|x| x.trim().parse::<i64>().ok()).collect())
        .unwrap_or_default();
    core::release(Some(core::limits::Ticket::from_parts(uid, cost, toks, team_id, dept_anc)));
}

/// So lange darf ein Job ohne Route offen bleiben (das längste Zeitfenster ist 8 h).
const LOST_AFTER: f64 = 9.0 * 3600.0;

/// Ein Poller-Durchlauf: alle offenen Jobs pollen, Terminal buchen. Rückgabe: Anzahl Buchungen.
pub async fn poll_once(state: &AppState) -> usize {
    let jobs = db::q("SELECT * FROM bg_jobs WHERE booked=0 ORDER BY created_at ASC LIMIT 100", &[]);
    let mut n = 0usize;
    for job in jobs {
        let Some(route) = route_of_job(&job) else {
            // Route gelöscht: Das Ergebnis ist nicht mehr abrufbar, bezahlt ist es trotzdem.
            if now() - job.f64("created_at") > LOST_AFTER && book_estimate(&job, "failed") {
                release_ticket(&job);
                n += 1;
            }
            continue;
        };
        if !is_native(&route) {
            continue;
        }
        let rid = job.str("response_id").to_string();
        let Some(final_json) = fetch_upstream(state, &route, &rid).await else { continue };
        let st = final_json.get("status").and_then(Value::as_str).unwrap_or("").to_string();
        if is_terminal(&st) {
            if book_terminal(&job, &final_json) {
                n += 1;
            }
        } else {
            touch_job(&rid, &st);
        }
    }
    n
}

/// Poller-Loop (Registrierung in lifespan.rs): alle 15 s, überlebt Neustart über die Tabelle.
pub async fn run_loop(state: AppState) {
    loop {
        let _ = poll_once(&state).await;
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// Hintergrund-Poller starten (Span wie batch/media_video).
pub fn start(state: AppState) {
    static TASK: std::sync::LazyLock<parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        std::sync::LazyLock::new(|| parking_lot::Mutex::new(None));
    let mut g = TASK.lock();
    if g.as_ref().is_none_or(|h| h.is_finished()) {
        *g = Some(tokio::spawn(run_loop(state)));
    }
}

/// Fenster-Faktor aus dem Client-Body (für Job-Anlage beim Start).
pub fn factor_of(body: &Value) -> f64 {
    window_factor(body)
}

/// Audio-Sekunden-Summe des Requests (für Floor beim Buchen).
pub fn audio_total_secs(body: &Value) -> f64 {
    super::native::audio_seconds(body).into_iter().sum()
}

/// Hilfsleser, ohne RowExt-Abhängigkeit zu brechen
pub trait OptF64s {
    fn opt_f64s(&self, k: &str) -> f64;
}
impl OptF64s for Row {
    fn opt_f64s(&self, k: &str) -> f64 {
        match self.get(k) {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::String(s)) => s.parse().unwrap_or(0.0),
            _ => 0.0,
        }
    }
}

// Tests/Gates nutzen `is_astra63` über `native` direkt.
