//! Parallel-Reservierung (gegen Überziehen der Limits), Warteschlange statt sofort 429.

use super::*;

pub const MAX_PARALLEL_DEFAULT: i64 = 32;
pub const SLOT_WAIT_S: f64 = 30.0;

#[derive(Default, Clone)]
pub struct Inflight {
    pub n: i64,
    pub cost: f64,
    pub tok: i64,
}

/// Ticket für release(): trägt alles selbst (M11) – keine globalen Korrelations-Maps mehr,
/// die bei gleichen Werten zweier paralleler Requests durcheinandergeraten konnten.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub uid: i64,
    pub cost: f64,
    pub toks: i64,
    /// Team, dessen In-Flight-Buchung mitläuft (nur wenn team_lim.is_some(), wie bisher).
    pub team_id: Option<i64>,
    /// Abteilungs-Vorfahren-Kette, die reserviert wurde (leer = keine).
    pub dept_anc: Vec<i64>,
}

impl Ticket {
    pub fn new(uid: i64, cost: f64, toks: i64) -> Self {
        Self { uid, cost, toks, team_id: None, dept_anc: Vec::new() }
    }
    /// Für persistierte Background-Tickets (DB-Spalten res_*): Team/Abteilung aus den Spalten.
    pub fn from_parts(uid: i64, cost: f64, toks: i64, team_id: Option<i64>, dept_anc: Vec<i64>) -> Self {
        Self { uid, cost, toks, team_id, dept_anc }
    }
}

pub static INFLIGHT: LazyLock<Mutex<HashMap<i64, Inflight>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static RPM: LazyLock<Mutex<HashMap<i64, Vec<f64>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Requests/Minute: true = erlaubt (und gezählt).
/// Bei Speichergrenze nur abgelaufene Buckets verwerfen – nie alles leeren (das würde alle
/// laufenden Rate-Limits eines Angreifers auf einmal zurücksetzen).
pub fn rpm_check(key_id: i64, rpm: i64) -> bool {
    let now = now_ts();
    let mut g = RPM.lock();
    let lst: Vec<f64> = g.get(&key_id).map(|v| v.iter().copied().filter(|t| now - t < 60.0).collect()).unwrap_or_default();
    if (lst.len() as i64) >= rpm {
        g.insert(key_id, lst);
        return false;
    }
    let mut lst = lst;
    lst.push(now);
    g.insert(key_id, lst);
    crate::ext::v3::pg_cluster::note_hit(|| format!("rpm:{key_id}"));
    if g.len() > 20000 {
        g.retain(|_, v| v.last().is_some_and(|t| now - *t < 60.0));
        if g.len() > 20000 {
            // Älteste Buckets nach letztem Zeitstempel verwerfen, bis wieder Luft ist.
            let mut times: Vec<(f64, i64)> = g.iter().filter_map(|(k, v)| v.last().map(|t| (*t, *k))).collect();
            times.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, k) in times.into_iter().take(g.len() - 10000) {
                g.remove(&k);
            }
        }
    }
    true
}

/// Requests, die ein anderer Cluster-Knoten für diesen Key gezählt hat.
pub fn rpm_remote(key_id: i64, ts: f64, n: u32) {
    let now = now_ts();
    if now - ts >= 60.0 {
        return;
    }
    let mut g = RPM.lock();
    let lst = g.entry(key_id).or_default();
    lst.retain(|t| now - t < 60.0);
    lst.extend(std::iter::repeat_n(ts.min(now), n.min(10_000) as usize));
    lst.sort_by(f64::total_cmp);
}

/// Admin-Einstellung `max_parallel` (Standard 32).
pub fn max_parallel() -> i64 {
    let v = db::get_setting("max_parallel").parse::<i64>().unwrap_or(0);
    if v > 0 {
        v
    } else {
        MAX_PARALLEL_DEFAULT
    }
}

/// Voll? Kurz warten, bis ein paralleler Request fertig ist.
pub async fn wait_slot(user: Option<&Row>, timeout: Option<f64>) {
    let Some(user) = user else { return };
    if user.str("role") == "admin" {
        return;
    }
    let timeout = timeout.unwrap_or(SLOT_WAIT_S);
    let cap = max_parallel();
    let t0 = now_ts();
    loop {
        let n = INFLIGHT.lock().get(&user.i64("id")).map(|c| c.n).unwrap_or(0);
        if n < cap || now_ts() - t0 >= timeout {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// `n`/`best_of` eines Requests: Zahl, Zahlstring oder Float lesbar, auf 1..=16 geklemmt (Default 1).
/// Größere Werte werden trotzdem voll geschätzt (Obergrenze), aber `reserve` lehnt >16 ab.
pub fn n_count(body: &Value) -> i64 {
    let raw = |k: &str| -> Option<i64> {
        match body.get(k) {
            Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
            Some(Value::String(s)) => s.trim().parse::<f64>().ok().map(|f| f.trunc() as i64),
            Some(Value::Bool(b)) => Some(i64::from(*b)),
            _ => None,
        }
    };
    let n = raw("n").unwrap_or(1).max(1);
    let best = raw("best_of").unwrap_or(1).max(1);
    n.max(best)
}

/// max_tokens o. ä. als Zahl, Zahlstring oder Float (sonst None). `0`/negativ → None (Folge: route.max_output/4096).
fn max_of(body: &Value) -> Option<i64> {
    for k in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
        let v = match body.get(k) {
            Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
            Some(Value::String(s)) => s.trim().parse::<f64>().ok().map(|f| f.trunc() as i64),
            _ => None,
        };
        if let Some(v) = v.filter(|x| *x > 0) {
            return Some(v);
        }
    }
    None
}

/// Begrenzt der Request seine Ausgabe selbst (`max_tokens` & Co.)?
pub fn caps_output(body: &Value) -> bool {
    max_of(body).is_some()
}

/// Obergrenze (Kosten, Tokens) für einen Request: Prompt grob aus Zeichen, Output aus max_tokens × n.
/// Prompt-Quellen in dieser Reihenfolge (Responses-korrekt): messages, input (+ instructions/tools), system, prompt.
/// H1: Output-Obergrenze ohne explizites max_tokens aus `max_output`/Kontext der teuersten
/// Kandidaten-Route statt pauschal 4096 (Anbieter-Defaults sind 128k–200k).
pub fn est_request(body: &Value, route: Option<&Route>) -> (f64, i64) {
    est_request_candidates(body, route.map(std::slice::from_ref))
}

/// Wie `est_request`, aber gegen die teuerste Kandidaten-Route (H1): die Reservierung
/// darf nicht mit der billigsten Erstroute laufen, wenn eine teurere Fallback-Route
/// den Request am Ende bedient. `routes` leer → wie ohne Route (nur Tokens).
/// Zeichenlänge eines JSON-Baums ohne Serialisierung (für die Prompt-Obergrenze).
/// Base64-Bilder werden wie in `tok_estimate` pauschal statt mit ihrer Länge gezählt.
fn tree_len(v: &Value) -> i64 {
    match v {
        Value::Null => 4,
        Value::Bool(b) => if *b { 4 } else { 5 },
        Value::Number(n) => n.to_string().len() as i64,
        Value::String(s) => {
            if s.starts_with("data:") && s.len() > 400 {
                2 + 750 * 4
            } else {
                2 + s.chars().count() as i64
            }
        }
        Value::Array(a) => 2 + a.iter().map(tree_len).sum::<i64>() + a.len().saturating_sub(1) as i64,
        Value::Object(o) => {
            let mut sum = 2i64;
            let mut first = true;
            for (k, val) in o {
                if !first {
                    sum += 1;
                }
                first = false;
                sum += 2 + k.chars().count() as i64 + 2;
                if matches!(k.as_str(), "data" | "file_data" | "b64_json") && matches!(val, Value::String(s) if s.len() > 400) {
                    sum += 750 * 4;
                } else {
                    sum += tree_len(val);
                }
            }
            sum
        }
    }
}

pub fn est_request_candidates(body: &Value, routes: Option<&[Route]>) -> (f64, i64) {
    // Prompt-Quelle ohne tiefe Klonierung der messages: nur auf den vorhandenen Wert zeigen.
    let src: &Value = match body.get("messages") {
        Some(m) if !m.is_null() => m,
        _ => match body.get("input") {
            Some(m) => m,
            None => &Value::Null,
        },
    };
    // Responses: instructions + tools gehören zum Prompt (sonst Unterschätzung) – als Längen
    // additiv dazu zählen, statt ein neues Array zu klonen.
    let mut pt = tree_len(src) / 3;
    let has_input = body.get("input").is_some();
    if has_input {
        for k in ["instructions", "tools"] {
            if let Some(v) = body.get(k) {
                pt += (tree_len(v) + 1) / 3;
            }
        }
    }
    // M10: tools immer mitzählen (Chat/Anthropic) und ein separates Top-Level-`system` auch neben
    // `messages`. Enthält `messages` schon eine System-Nachricht mit demselben Text (Übersetzung hat
    // `system` dorthin verschoben, s. an_to_oa_request), wird es nicht doppelt gezählt: Produktregel
    // „nie weniger als der Anbieter", im Zweifel höher – aber kein offensichtlicher Doppelposten.
    if !has_input {
        if let Some(v) = body.get("tools") {
            pt += (tree_len(v) + 1) / 3;
        }
        if let Some(sys) = body.get("system").filter(|v| !v.is_null()) {
            let sys_text: String = match sys {
                Value::String(s) => s.clone(),
                Value::Array(a) => a
                    .iter()
                    .filter_map(|b| b.get("text").and_then(Value::as_str).or_else(|| b.as_str()))
                    .collect::<Vec<_>>()
                    .join(""),
                _ => String::new(),
            };
            let duplicated = !sys_text.is_empty()
                && body
                    .get("messages")
                    .and_then(Value::as_array)
                    .is_some_and(|ms| {
                        ms.iter().any(|m| {
                            matches!(m.get("role").and_then(Value::as_str), Some("system" | "developer"))
                                && match m.get("content") {
                                    Some(Value::String(s)) => *s == sys_text,
                                    Some(Value::Array(parts)) => {
                                        parts
                                            .iter()
                                            .filter_map(|b| b.get("text").and_then(Value::as_str).or_else(|| b.as_str()))
                                            .collect::<Vec<_>>()
                                            .join("")
                                            == sys_text
                                    }
                                    _ => false,
                                }
                        })
                    });
            if !duplicated {
                pt += (tree_len(sys) + 1) / 3;
            }
        }
    }
    if src.is_null() {
        let fb = body.get("system").unwrap_or_else(|| body.get("prompt").unwrap_or(&Value::Null));
        pt = tree_len(fb) / 3;
        // Kein messages/input: tools trotzdem immer mitzählen (M10).
        if let Some(v) = body.get("tools") {
            pt += (tree_len(v) + 1) / 3;
        }
    }
    // H1: Output-Obergrenze aus max_output/Kontext statt pauschal 4096.
    let ctx_cap = routes.and_then(|rs| {
        rs.iter()
            .filter_map(|r| r.max_output.filter(|x| *x > 0).or(r.context_length.filter(|x| *x > 0)))
            .max()
    });
    let raw_mt = max_of(body).or(ctx_cap).unwrap_or(128_000);
    let mt = raw_mt.clamp(1, 10_000_000);
    let n = n_count(body);
    let out_tok = mt.saturating_mul(n);
    let rs = routes.unwrap_or(&[]);
    // H1: teuerste Kandidaten-Route (Input+Output-Summe) als Preisgrundlage.
    let Some(r) = rs.iter().max_by(|a, b| (a.price_in + a.price_out).total_cmp(&(b.price_in + b.price_out))) else {
        return (0.0, pt + out_tok);
    };
    let mut cost = (pt as f64 * r.price_in + out_tok as f64 * r.price_out) / 1_000_000.0;
    // Gebühren-Schätzung (ent-fees): mögliche Hosted-/Server-Tool-Gebühren vorab einpreisen,
    // damit Limits nicht überrannt werden (max_tool_calls bzw. konservativer Standard, s. fees::estimate_fee).
    cost += crate::core::fees::estimate_fee(body, Some(r));
    // inference_geo "us" kostet 1,1× auf Token-Preise (Anthropic, belegt) – Schätzung entsprechend erhöhen.
    if crate::core::fees::geo_us_factor_of(body) == Some(crate::core::fees::GEO_US_FACTOR) {
        cost *= crate::core::fees::GEO_US_FACTOR;
    }
    // „anthropic“ liest `service_tier` und zusätzlich `speed: "fast"`.
    let t = crate::tiers::parse(body, "anthropic");
    if let Some(t) = t.as_deref().filter(|t| *t != "standard" && *t != "invalid")
        && let Some(f) = crate::tiers::factors(r, t, None) {
            let m = f.in_.max(f.out).max(f.cache_read).max(f.cache_write);
            cost *= m;
        }
    (cost, pt + out_tok)
}

/// → (ok, Grund, Ticket). Das Ticket geht an release().
///
/// Atomar (R5-1): DB-Verbrauch wird EINMAL vor dem Lock gelesen, dann unter EINEM Lock gegen
/// Monats-/Key-Limit geprüft UND reserviert. Jeder Request reserviert seine Schätzung; geprüft wird die
/// Schätzung, sobald schon Requests laufen. Grenzen der Garantie: der erste Request startet, solange das
/// Limit nicht erreicht ist, und die Schätzung (Prompt ≈ Zeichen/3, Ausgabe = max_tokens bzw. Modell-Maximum)
/// kann unter den Ist-Kosten liegen – ein Limit kann also um etwa einen Request bzw. den Schätzfehler
/// überschritten werden, nicht aber durch beliebig viele parallele Requests.
/// `n`/`best_of` > 16 → Ablehnung (400-artig über den Limit-Grund, nie still unterschätzt).
pub fn reserve(user: &Row, body: &Value, route: Option<&Route>, key: Option<&Row>) -> (bool, String, Option<Ticket>) {
    reserve_candidates(user, body, route.map(std::slice::from_ref), key)
}

/// Wie `reserve`, aber mit allen Kandidaten-Routen: geschätzt wird gegen die teuerste
/// Route (H1), damit ein Fallback auf eine teure Route die Reservierung nicht sprengt.
/// Die Betreiber-Regel bleibt: der erste Request startet, solange das Limit noch nicht
/// erreicht ist (die Schätzprüfung greift nur bei parallelen Requests).
fn fin_pos(x: f64) -> f64 {
    if x.is_finite() { x.max(0.0) } else { 0.0 }
}

pub fn reserve_candidates(user: &Row, body: &Value, routes: Option<&[Route]>, key: Option<&Row>) -> (bool, String, Option<Ticket>) {
    if n_count(body) > 16 {
        return (false, "n/best_of darf höchstens 16 sein".into(), None);
    }
    let uid = user.i64("id");
    let is_admin = user.str("role") == "admin";
    let (raw_cost, raw_toks) = est_request_candidates(body, routes);
    // SOFORT vor allen Limit-Checks & TEAM/DEPT-Reservierungen bereinigen (schließt NaN-Bypass & +Inf-Permanent-DoS!).
    let cost = fin_pos(raw_cost);
    let toks = raw_toks.max(0);
    // DB-Verbrauch vor dem Lock lesen (einmal), dann unter einem Lock prüfen + reservieren.
    let has_key_lim = key.is_some_and(|k| k.opt_f64("limit_cost").is_some_and(|x| x != 0.0) || k.opt_i64("limit_tokens").is_some_and(|x| x != 0));
    let ku = if has_key_lim { key.map(key_usage) } else { None };
    let mcl = user.opt_f64("monthly_cost_limit").filter(|x| *x != 0.0);
    let mtl = user.opt_i64("monthly_token_limit").filter(|x| *x != 0);
    let mu = if mcl.is_some() || mtl.is_some() { Some(month_usage(uid, None)) } else { None };
    // Offene Batches sind zugesagtes Geld: Ohne sie ließe sich dasselbe Limit per Chat ein zweites Mal ausgeben.
    let batches = crate::batch::create::open_batch_totals(uid, key.map_or(0, |k| k.i64("id")), key.map_or(0, |k| k.i64("team_id")));
    let cap = max_parallel();
    let tid = key.map(|k| k.i64("team_id")).filter(|t| *t > 0);
    let dept = if !is_admin { user.opt_i64("department_id").filter(|d| *d > 0) } else { None };
    let team_lim = batches.add_team(tid.and_then(crate::ext::teams::check::team_limits));
    // Abteilungs-Limits und bisherige Monatsnutzung VOR dem Lock laden (kein SQL unter Mutex).
    let dept_anc: Vec<i64> = dept.map(crate::ext::org::model::ancestors).unwrap_or_default();
    type DeptLim = (i64, String, Option<f64>, Option<i64>, f64, i64);
    let mut dept_lims: Vec<DeptLim> = if !dept_anc.is_empty() {
        let month = crate::core::month_of(None);
        dept_anc
            .iter()
            .filter_map(|&anc| {
                let dr = crate::ext::org::model::get(anc)?;
                let lc = dr.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0);
                let lt = dr.opt_i64("monthly_token_limit").filter(|x| *x > 0);
                if lc.is_none() && lt.is_none() {
                    return None;
                }
                let du = crate::ext::org::budget::subtree_usage(anc, &month);
                Some((anc, dr.str("name").to_string(), lc, lt, du.cost, du.tokens))
            })
            .collect()
    } else {
        Vec::new()
    };
    batches.add_depts(&mut dept_lims);
    // Auch der erste Request startet nicht mehr, wenn die Batches das Limit schon ausschöpfen.
    let full = |lim: Option<f64>, used: f64, held: f64| held > 0.0 && lim.is_some_and(|l| l != 0.0 && used + held >= l);
    if let (Some(k), Some(ku)) = (key, ku.as_ref())
        && (full(k.opt_f64("limit_cost"), ku.f64("cost"), batches.key.0)
            || full(k.opt_i64("limit_tokens").map(|t| t as f64), ku.i64("tokens") as f64, batches.key.1))
    {
        return (false, "Key-Limit ist durch offene Batches ausgeschöpft".into(), None);
    }
    if !is_admin
        && let Some(u) = mu.as_ref()
        && (full(mcl, u.f64("cost"), batches.user.0) || full(mtl.map(|t| t as f64), u.i64("tokens") as f64, batches.user.1))
    {
        return (false, "Dein Limit ist durch offene Batches ausgeschöpft".into(), None);
    }
    let mut g = INFLIGHT.lock();
    let cur = g.get(&uid).cloned().unwrap_or_default();
    if !is_admin && cur.n >= cap {
        return (false, format!("Zu viele gleichzeitige Requests (max. {cap}, {SLOT_WAIT_S:.0} s gewartet)"), None);
    }
    let media_in = media_inflight_cost(uid);
    // Schätzungs-Prüfung nur, wenn schon Requests laufen: der erste Request darf (wie bisher) starten, solange das
    // Limit noch nicht erreicht ist (`limit_state`) – die Schätzung nimmt sonst die volle Max-Ausgabe des Modells an
    // und sperrte kleine Limits komplett. Parallele Requests prüfen atomar unter demselben Lock (R5-1).
    let concurrent = cur.n > 0 || media_in > 0.0;
    if concurrent && let (Some(key), Some(ku)) = (key, ku.as_ref()) {
        if let Some(lc) = key.opt_f64("limit_cost").filter(|x| *x != 0.0)
            && ku.f64("cost") + batches.key.0 + cur.cost + media_in + cost > lc {
                return (false, "Key-Limit wäre mit laufenden Requests überschritten".into(), None);
            }
        if let Some(lt) = key.opt_i64("limit_tokens").filter(|x| *x != 0)
            && ku.i64("tokens") + batches.key.1 as i64 + cur.tok + toks > lt {
                return (false, "Key-Token-Limit wäre mit laufenden Requests überschritten".into(), None);
            }
    }
    if !is_admin
        && concurrent
        && let Some(u) = mu.as_ref() {
            if let Some(c) = mcl
                && u.f64("cost") + batches.user.0 + cur.cost + media_in + cost > c {
                    return (false, "Kosten-Limit wäre mit laufenden Requests überschritten".into(), None);
                }
            if let Some(t) = mtl
                && u.i64("tokens") + batches.user.1 as i64 + cur.tok + toks > t {
                    return (false, "Token-Limit wäre mit laufenden Requests überschritten".into(), None);
                }
        }
    // Atomare Team-Budget-Prüfung unter Lock (Lock-Reihenfolge: INFLIGHT -> TEAM_INFLIGHT -> DEPT_INFLIGHT).
    if let (Some(tid), Some((tlc, tlt, t_used_c, t_used_t))) = (tid, team_lim) {
        let mut tg = TEAM_INFLIGHT.lock();
        let (tin_c, tin_t) = tg.get(&tid).copied().unwrap_or((0.0, 0));
        if (tin_c > 0.0 || tin_t > 0) && !is_admin {
            if let Some(lc) = tlc
                && t_used_c + tin_c + cost > lc
            {
                return (false, format!("Team-Budget wäre mit laufenden Requests überschritten ({:.2} / {:.2} $)", t_used_c + tin_c, lc), None);
            }
            if let Some(lt) = tlt
                && t_used_t + tin_t + toks > lt
            {
                return (false, "Team-Token-Budget wäre mit laufenden Requests überschritten".into(), None);
            }
        }
        let te = tg.entry(tid).or_insert((0.0, 0));
        te.0 += cost.max(0.0);
        te.1 += toks.max(0);
    }
    // Atomare Abteilungsbudget-Prüfung & Reservierung (Vorfahren-Kette, ohne SQL unter Lock).
    if !dept_anc.is_empty() {
        let mut dg = DEPT_INFLIGHT.lock();
        for (anc, dname, lc, lt, d_used_c, d_used_t) in &dept_lims {
            let (din_c, din_t) = dg.get(anc).copied().unwrap_or((0.0, 0));
            if din_c > 0.0 || din_t > 0 {
                if let Some(lc) = lc
                    && d_used_c + din_c + cost > *lc
                {
                    drop(dg);
                    if let Some(tid) = tid.filter(|_| team_lim.is_some()) {
                        team_release(tid, cost, toks);
                    }
                    return (false, format!("Budget der Abteilung „{dname}“ wäre mit laufenden Requests überschritten ({:.2} / {:.2} $)", d_used_c + din_c, lc), None);
                }
                if let Some(lt) = lt
                    && d_used_t + din_t + toks > *lt
                {
                    drop(dg);
                    if let Some(tid) = tid.filter(|_| team_lim.is_some()) {
                        team_release(tid, cost, toks);
                    }
                    return (false, format!("Token-Budget der Abteilung „{dname}“ wäre mit laufenden Requests überschritten"), None);
                }
            }
        }
        for anc in &dept_anc {
            let de = dg.entry(*anc).or_insert((0.0, 0));
            de.0 += cost.max(0.0);
            de.1 += toks.max(0);
        }
    }
    let e = g.entry(uid).or_default();
    e.n += 1;
    e.cost = fin_pos(e.cost) + cost;
    e.tok = e.tok.max(0) + toks;
    drop(g);
    // M11: Team/Abteilung direkt im Ticket – parallele Requests mit gleichen Werten verwechseln nichts mehr.
    let ticket = Ticket {
        uid,
        cost,
        toks,
        team_id: tid.filter(|_| team_lim.is_some()),
        dept_anc: dept_anc.clone(),
    };
    (true, String::new(), Some(ticket))
}

/// Reservierung, die beim Drop freigegeben wird – auch wenn der Client die Verbindung trennt und axum den
/// Handler-Future mitten im `.await` fallen lässt (ein `release()` nach dem `.await` liefe dann nie → der Platz wäre
/// bis zum Neustart belegt). Liefert der Handler einen Stream, übernimmt dessen Wächter: `disarm()`.
pub struct SlotGuard(Option<Ticket>);

impl SlotGuard {
    pub fn new(ticket: Option<Ticket>) -> Self {
        Self(ticket)
    }
    /// Freigabe macht jetzt jemand anders (Stream-Wächter).
    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        release(self.0.take());
    }
}

/// Medien-INFLIGHT (R5-5): geschätzte Kosten laufender Medien-Requests pro Nutzer (wie Chat-`INFLIGHT`).
/// Eigene Map, weil Medien-Tickets keine Chat-Tickets sind – `reserve`/`release_media` sind paarig.
static MEDIA_INFLIGHT: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Laufende Medien-Kosten eines Nutzers (geschätzt).
pub fn media_inflight_cost(uid: i64) -> f64 {
    MEDIA_INFLIGHT.lock().get(&uid).copied().unwrap_or(0.0)
}

/// Laufende Chat-Kosten eines Nutzers (geschätzt, ohne Lock auf `MEDIA_INFLIGHT`).
pub fn inflight_cost_of(uid: i64) -> f64 {
    INFLIGHT.lock().get(&uid).map(|c| c.cost).unwrap_or(0.0)
}

/// Atomares Check-and-Reserve für Medien & Container unter einem einzigen `MEDIA_INFLIGHT`-Lock.
/// `check` erhält `(media_inflight, chat_inflight)` und liefert `true`, wenn reserviert werden darf.
pub fn try_media_reserve<F>(uid: i64, est_cost: f64, check: F) -> Option<MediaGuard>
where
    F: FnOnce(f64, f64) -> bool,
{
    let chat_in = inflight_cost_of(uid);
    let mut g = MEDIA_INFLIGHT.lock();
    let media_in = g.get(&uid).copied().unwrap_or(0.0);
    if !check(media_in, chat_in) {
        return None;
    }
    let add = est_cost.max(0.0);
    *g.entry(uid).or_insert(0.0) += add;
    Some(MediaGuard(uid, add, None, Vec::new()))
}

pub type DeptLimTuple = (i64, String, Option<f64>, Option<i64>, f64, i64);

/// Lädt Abteilungs-Limits und bisherige Monatsnutzung VOR einem Lock (kein SQL unter Mutex).
pub fn load_dept_lims(dept: Option<i64>) -> (Vec<i64>, Vec<DeptLimTuple>) {
    let Some(d) = dept.filter(|x| *x > 0) else {
        return (Vec::new(), Vec::new());
    };
    let ancs = crate::ext::org::model::ancestors(d);
    if ancs.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let month = crate::core::month_of(None);
    let lims = ancs
        .iter()
        .filter_map(|&anc| {
            let dr = crate::ext::org::model::get(anc)?;
            let lc = dr.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0);
            let lt = dr.opt_i64("monthly_token_limit").filter(|x| *x > 0);
            if lc.is_none() && lt.is_none() {
                return None;
            }
            let du = crate::ext::org::budget::subtree_usage(anc, &month);
            Some((anc, dr.str("name").to_string(), lc, lt, du.cost, du.tokens))
        })
        .collect();
    (ancs, lims)
}

/// Wie `try_media_reserve`, prüft und reserviert zusätzlich Team- und Abteilungs-In-Flight-Budgets atomar.
/// Gibt bei Ablehnung `Err(Meldung)` zurück (DB-Werte müssen vorab über `team_limits`/`load_dept_lims` geladen sein).
#[allow(clippy::too_many_arguments)]
pub fn try_media_reserve_full<F>(
    uid: i64,
    is_admin: bool,
    est_cost: f64,
    tid: Option<i64>,
    team_lim: Option<(Option<f64>, Option<i64>, f64, i64)>,
    dept_anc: &[i64],
    dept_lims: &[DeptLimTuple],
    check: F,
) -> Result<MediaGuard, String>
where
    F: FnOnce(f64, f64) -> Result<(), String>,
{
    let add = est_cost.max(0.0);
    let chat_in = inflight_cost_of(uid);
    // Lock-Reihenfolge wie in reserve_candidates: TEAM_INFLIGHT -> DEPT_INFLIGHT -> MEDIA_INFLIGHT
    let mut tg = TEAM_INFLIGHT.lock();
    let mut dg = DEPT_INFLIGHT.lock();
    let mut mg = MEDIA_INFLIGHT.lock();
    let media_in = mg.get(&uid).copied().unwrap_or(0.0);
    check(media_in, chat_in)?;
    if !is_admin
        && let (Some(tid), Some((tlc, _tlt, t_used_c, _t_used_t))) = (tid, team_lim)
        && let Some(lc) = tlc
    {
        let (tin_c, _) = tg.get(&tid).copied().unwrap_or((0.0, 0));
        if t_used_c + tin_c + add > lc {
            return Err(format!("Team-Budget würde überschritten ({:.2} / {:.2} $)", t_used_c + tin_c, lc));
        }
    }
    if !is_admin {
        for (anc, dname, lc, _lt, d_used_c, _d_used_t) in dept_lims {
            if let Some(lc) = lc {
                let (din_c, _) = dg.get(anc).copied().unwrap_or((0.0, 0));
                if d_used_c + din_c + add > *lc {
                    return Err(format!("Budget der Abteilung „{dname}“ würde überschritten ({:.2} / {:.2} $)", d_used_c + din_c, lc));
                }
            }
        }
    }
    *mg.entry(uid).or_insert(0.0) += add;
    let reserved_tid = if let Some(tid) = tid.filter(|_| team_lim.is_some()) {
        let te = tg.entry(tid).or_insert((0.0, 0));
        te.0 += add;
        Some(tid)
    } else {
        None
    };
    let reserved_depts = if !dept_anc.is_empty() {
        for anc in dept_anc {
            let de = dg.entry(*anc).or_insert((0.0, 0));
            de.0 += add;
        }
        dept_anc.to_vec()
    } else {
        Vec::new()
    };
    Ok(MediaGuard(uid, add, reserved_tid, reserved_depts))
}

/// Medien-Reservierung eintragen (nach erfolgreicher Limit-Prüfung in `media_api::bill::reserve`).
pub fn media_reserve(uid: i64, est_cost: f64) -> MediaGuard {
    let add = fin_pos(est_cost);
    {
        let mut g = MEDIA_INFLIGHT.lock();
        let e = g.entry(uid).or_insert(0.0);
        *e = fin_pos(*e) + add;
    }
    MediaGuard(uid, add, None, Vec::new())
}

/// Freigabe einer Medien-Reservierung (Idempotenz über `take` – doppeltes release zählt nicht).
pub fn media_release(uid: i64, est_cost: f64) {
    let sub = fin_pos(est_cost);
    let mut g = MEDIA_INFLIGHT.lock();
    if let Some(v) = g.get_mut(&uid) {
        *v = (fin_pos(*v) - sub).max(0.0);
        if *v <= 0.0 {
            g.remove(&uid);
        }
    }
}

/// RAII-Freigabe: fällt die Reservierung beim Drop frei – auch wenn der Handler abgebrochen wird.
pub struct MediaGuard(i64, f64, Option<i64>, Vec<i64>);

impl Drop for MediaGuard {
    fn drop(&mut self) {
        media_release(self.0, self.1);
        if let Some(tid) = self.2.take() {
            team_release(tid, self.1, 0);
        }
        if !self.3.is_empty() {
            let ancs = std::mem::take(&mut self.3);
            dept_release(&ancs, self.1, 0);
        }
    }
}

/// Laufende Team-Reservierungen (geschätzte Kosten + Tokens) je Team-ID.
static TEAM_INFLIGHT: LazyLock<Mutex<HashMap<i64, (f64, i64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Laufende Abteilungs-Reservierungen (geschätzte Kosten + Tokens) je Abteilungs-ID.
static DEPT_INFLIGHT: LazyLock<Mutex<HashMap<i64, (f64, i64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn dept_inflight(did: i64) -> (f64, i64) {
    DEPT_INFLIGHT.lock().get(&did).copied().unwrap_or((0.0, 0))
}

fn dept_release(ancs: &[i64], est_cost: f64, est_tok: i64) {
    let sub_c = fin_pos(est_cost);
    let sub_t = est_tok.max(0);
    let mut g = DEPT_INFLIGHT.lock();
    for did in ancs {
        if let Some(e) = g.get_mut(did) {
            e.0 = (fin_pos(e.0) - sub_c).max(0.0);
            e.1 = (e.1 - sub_t).max(0);
            if e.0 <= 0.0 && e.1 <= 0 {
                g.remove(did);
            }
        }
    }
}

pub fn team_inflight(tid: i64) -> (f64, i64) {
    TEAM_INFLIGHT.lock().get(&tid).copied().unwrap_or((0.0, 0))
}

pub fn team_reserve(tid: i64, est_cost: f64, est_tok: i64) {
    let add_c = fin_pos(est_cost);
    let add_t = est_tok.max(0);
    let mut g = TEAM_INFLIGHT.lock();
    let e = g.entry(tid).or_insert((0.0, 0));
    e.0 = fin_pos(e.0) + add_c;
    e.1 = e.1.max(0) + add_t;
}

pub fn team_release(tid: i64, est_cost: f64, est_tok: i64) {
    let sub_c = fin_pos(est_cost);
    let sub_t = est_tok.max(0);
    let mut g = TEAM_INFLIGHT.lock();
    if let Some(e) = g.get_mut(&tid) {
        e.0 = (fin_pos(e.0) - sub_c).max(0.0);
        e.1 = (e.1 - sub_t).max(0);
        if e.0 <= 0.0 && e.1 <= 0 {
            g.remove(&tid);
        }
    }
}

/// Laufende Requests eines Nutzers (für Tests/Anzeige).
pub fn inflight_of(uid: i64) -> i64 {
    INFLIGHT.lock().get(&uid).map(|c| c.n).unwrap_or(0)
}

/// Ticket freigeben (Anzahl, Kosten und Tokens zurück). Team/Abteilung stehen im Ticket selbst (M11).
pub fn release(ticket: Option<Ticket>) {
    let Some(t) = ticket else { return };
    let (uid, cost, toks) = (t.uid, t.cost, t.toks);
    if let Some(tid) = t.team_id {
        team_release(tid, cost, toks);
    }
    if !t.dept_anc.is_empty() {
        dept_release(&t.dept_anc, cost, toks);
    }
    let mut g = INFLIGHT.lock();
    let Some(cur) = g.get_mut(&uid) else { return };
    cur.n -= 1;
    let safe_cost = if cost.is_finite() { cost.max(0.0) } else { 0.0 };
    let base_cost = if cur.cost.is_finite() { cur.cost } else { 0.0 };
    cur.cost = (base_cost - safe_cost).max(0.0);
    cur.tok = (cur.tok - toks.max(0)).max(0);
    if cur.n <= 0 {
        g.remove(&uid);
    }
}
