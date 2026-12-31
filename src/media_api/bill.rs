//! Abrechnung der Medien-API: ceil8, charge (Betrag für den Nutzer), book (usage-Zeile + cost_checks), reserve (Limit vorab).
use serde_json::{Value, json};

use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::media_direct as md;
use crate::media_direct::py::{bget, py_float, truthy};
use crate::ui::pyfmt::round_py;

/// Auf 8 Stellen AUFrunden – Fließkomma-Rauschen (≤ 1e-12, z. B. 10 × 0.000015) zählt nicht als Rest.
/// Python: `Decimal(repr(round(v, 12))).quantize(Decimal("0.00000001"), ROUND_CEILING)`; hier mit Ganzzahlen (1e-12-Einheiten).
pub fn ceil8(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        return 0.0;
    }
    let s = format!("{v:.12}");
    let (ip, fp) = s.split_once('.').unwrap_or((&s, ""));
    let digits = format!("{ip}{fp}");
    let Ok(units) = digits.parse::<u128>() else { return v };
    let n = units.div_ceil(10_000); // Einheiten zu 1e-8
    format!("{n}e-8").parse().unwrap_or(v)
}

/// → (Betrag für den Nutzer, echte Upstream-Kosten inkl. Gebühr | None, exakt?).
pub fn charge(route: &Row, usage: Option<&Value>, est: f64) -> (f64, Option<f64>, bool) {
    if md::api_of(route) != "openrouter" {
        // direkter Provider: gemeldete Kosten (exakt), sonst Schätzung
        let c = usage.map(|u| bget(u, "cost")).filter(|v| truthy(v)).and_then(py_float).unwrap_or(0.0);
        return if c > 0.0 { (ceil8(c), Some(c), true) } else { (ceil8(est), None, false) };
    }
    let up = usage.filter(|u| u.is_object()).and_then(|u| core::upstream_cost(&Route::from_row(route), u));
    match up {
        Some(u) if u > 0.0 => (ceil8(u), Some(u), true),
        _ => (ceil8(est), None, false),
    }
}

/// Alle Angaben für eine usage-Zeile (Python `book(**kw)`).
pub struct Book<'a> {
    pub user: &'a Row,
    pub key: Option<&'a Row>,
    pub model: &'a str,
    pub route: &'a Row,
    pub kind: &'a str,
    pub units: f64,
    pub detail: Value,
    pub amount: f64,
    pub upstream: Option<f64>,
    pub latency: f64,
    pub gen_id: String,
    pub status: i64,
    pub error: Option<String>,
    pub upstream_gen: Option<String>,
    pub exact: bool,
    pub app_name: Option<String>,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
}

impl<'a> Book<'a> {
    pub fn new(user: &'a Row, key: Option<&'a Row>, model: &'a str, route: &'a Row, kind: &'a str, gen_id: String) -> Self {
        Book {
            user, key, model, route, kind, units: 0.0, detail: json!({}), amount: 0.0, upstream: None, latency: 0.0, gen_id,
            status: 200, error: None, upstream_gen: None, exact: true, app_name: None, prompt_tokens: 0, completion_tokens: 0,
        }
    }
}

/// usage-Zeile schreiben; bei geschätzter Abrechnung zusätzlich cost_checks (Nachprüfung über /generation).
pub fn book(b: Book<'_>) {
    let ok = b.status == 200;
    let amount = if ok { b.amount } else { 0.0 };
    let detail: String = crate::pyjson::dumps(&b.detail).chars().take(1000).collect();
    let mut kw = Row::new();
    let mut put = |k: &str, v: Value| {
        kw.insert(k.to_string(), v);
    };
    put("gen_id", json!(b.gen_id));
    put("user_id", json!(b.user.i64("id")));
    put("key_id", b.key.map(|k| json!(k.i64("id"))).unwrap_or(Value::Null));
    put("model", json!(b.model));
    put("route_id", json!(b.route.i64("route_id")));
    put("provider", json!(b.route.str("pname")));
    put("upstream_model", json!(b.route.str("upstream_model")));
    put("api_format", json!(format!("openai>{}:{}", md::api_of(b.route), b.kind)));
    put("stream", json!(0));
    put("prompt_tokens", json!(b.prompt_tokens));
    put("completion_tokens", json!(b.completion_tokens));
    put("status", json!(b.status));
    put("latency_ms", json!((b.latency * 1000.0) as i64));
    put("cost", json!(amount));
    put("cost_output", json!(amount));
    put("upstream_cost", b.upstream.map(|u| json!(u)).unwrap_or(Value::Null));
    put("media_kind", json!(b.kind));
    put("media_units", json!(b.units));
    put("media_detail", json!(detail));
    put("error", b.error.as_ref().map(|e| json!(e)).unwrap_or(Value::Null));
    put("app_name", b.app_name.as_ref().map(|e| json!(e)).unwrap_or(Value::Null));
    core::record_usage(kw);
    if ok && !b.exact && let Some(ug) = b.upstream_gen.as_deref().filter(|s| !s.is_empty()) {
        db::ex(
            "INSERT OR IGNORE INTO cost_checks(gen_id, upstream_gen, route_id, charged, created_at) VALUES(?,?,?,?,?)",
            &[&b.gen_id, &ug, &b.route.i64("route_id"), &amount, &db::now()],
        );
    }
}

/// Limit-Prüfung mit der Schätzung (auch beim ersten Request – Medien können teuer sein). → (ok, Grund, Guard).
/// R5-5: laufende Medien-Requests (INFLIGHT) zählen mit – parallel startet nichts vorbei am Limit.
/// Der Guard muss vom Aufrufer bis zur Buchung gehalten werden; danach gibt er die Reservierung frei.
/// Hält den In-Flight-Guard für Medien-Anfragen (inkl. Admin-Ephemeral-Key-Schutz!).
pub enum ReserveGuard {
    Media(core::limits::MediaGuard),
    Eph(crate::ext::v3::ephemeral::EphGuard),
    Both(core::limits::MediaGuard, crate::ext::v3::ephemeral::EphGuard),
}

fn join_guards(media: core::limits::MediaGuard, eph: Option<crate::ext::v3::ephemeral::EphGuard>) -> ReserveGuard {
    match eph {
        Some(e) => ReserveGuard::Both(media, e),
        None => ReserveGuard::Media(media),
    }
}

/// Geschätzte Kosten der noch nicht abgerechneten Video-Jobs.
fn open_videos_cost(uid: i64) -> f64 {
    db::q1(
        "SELECT COALESCE(SUM(est_cost),0) c FROM videos WHERE user_id=? AND booked=0 AND status NOT IN ('failed','cancelled','expired')",
        &[&uid],
    )
    .map_or(0.0, |r| r.f64("c"))
}

pub fn reserve(user: &Row, key: &Row, est_cost: f64) -> (bool, String, Option<ReserveGuard>) {
    // Ephemeral-Sub-Key-Kostenlimit IMMER atomar mit In-Flight-Guard prüfen — auch für Admin-Parent-Keys!
    let eph_guard = if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        match crate::ext::v3::ephemeral::try_reserve_inflight(key.str("key_hash"), est_cost) {
            Ok(g) => Some(g),
            Err((_st, msg)) => return (false, msg, None),
        }
    } else {
        None
    };
    if user.str("role") == "admin" {
        // Monatslimit und Budgets gelten für Admins nicht, das Limit ihres Keys schon – wie im Chat-Proxy.
        let Some(lc) = key.opt_f64("limit_cost").filter(|x| *x != 0.0 && x.is_finite()) else {
            return (true, String::new(), eph_guard.map(ReserveGuard::Eph));
        };
        let uid = user.i64("id");
        let used = core::key_usage(key).f64("cost") + open_videos_cost(uid);
        return match core::limits::try_media_reserve_full(uid, true, est_cost, None, None, &[], &[], |media_in, chat_in| {
            if used + media_in + chat_in + est_cost.max(0.0) > lc {
                return Err(format!("Würde das Limit dieses Keys überschreiten (geschätzt bis {est_cost:.4} $)"));
            }
            Ok(())
        }) {
            Ok(g) => (true, String::new(), Some(join_guards(g, eph_guard))),
            Err(why) => (false, why, None),
        };
    }
    let uid = user.i64("id");
    let pend = open_videos_cost(uid);
    let mcl = user.f64("monthly_cost_limit");
    let mu_cost = if mcl != 0.0 { core::month_usage(uid, None).f64("cost") } else { 0.0 };
    let lc = key.f64("limit_cost");
    let ku_cost = if lc != 0.0 { core::key_usage(key).f64("cost") } else { 0.0 };
    let tid = Some(key.i64("team_id")).filter(|t| *t > 0);
    let team_lim = tid.and_then(crate::ext::teams::check::team_limits);
    let (dept_anc, dept_lims) = core::limits::load_dept_lims(user.opt_i64("department_id"));
    match core::limits::try_media_reserve_full(uid, false, est_cost, tid, team_lim, &dept_anc, &dept_lims, |media_in, chat_in| {
        let inflight = media_in + chat_in + pend;
        if mcl != 0.0 && mu_cost + inflight + est_cost > mcl {
            return Err(format!("Würde dein Kosten-Limit überschreiten (geschätzt bis {est_cost:.4} $)"));
        }
        if lc != 0.0 && ku_cost + inflight + est_cost > lc {
            return Err(format!("Würde das Limit dieses Keys überschreiten (geschätzt bis {est_cost:.4} $)"));
        }
        Ok(())
    }) {
        Ok(g) => (true, String::new(), Some(join_guards(g, eph_guard))),
        Err(why) => (false, why, None),
    }
}

/// `prefix + uuid4().hex[:24]`.
pub fn gen_id(prefix: &str) -> String {
    format!("{prefix}{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

/// Python `round(x, 2)`.
pub fn round2(x: f64) -> f64 {
    round_py(x, 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceil8_like_python() {
        assert_eq!(ceil8(0.0), 0.0);
        assert_eq!(ceil8(-1.0), 0.0);
        assert_eq!(ceil8(10.0 * 0.000015), 0.00015); // Rauschen ≤ 1e-12 zählt nicht
        assert_eq!(ceil8(0.000041111111111), 0.00004112);
        assert_eq!(ceil8(0.0211), 0.0211);
        assert_eq!(ceil8(1.0e-9), 1e-8);
        assert_eq!(ceil8(0.02 * 1.055), 0.0211);
        assert_eq!(ceil8(0.844), 0.844);
    }
}
