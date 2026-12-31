//! Video-Status beim Anbieter holen, Abschluss genau einmal abrechnen.
use serde_json::{Value, json};

use super::{FINAL, create, est_video, plen, route_by_id};
use crate::media_direct as md;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::media_api::bill::{Book, book, ceil8, charge};
use crate::media_direct::py::{bget, py_float, py_str, truthy};
use crate::proxy;
use crate::state::AppState;

fn is_final(s: &str) -> bool {
    FINAL.contains(&s)
}

/// Ungültige Upstream-ID (M14): Job mit Fehler beenden und Reservierung freigeben (book_done mit 0).
/// Ohne Route bleibt nur die Status-Zeile – die Reservierung trägt dann die est_cost-Spalte nicht mehr als offen.
fn fail_invalid_id(v: Row, route: Option<&Row>) -> (Row, Option<Value>) {
    let id = v.str("id").to_string();
    let msg = "Ungültige Upstream-ID – Job beendet";
    if let Some(route) = route {
        let body: Value = serde_json::from_str(if v.str("request").is_empty() { "{}" } else { v.str("request") }).unwrap_or_else(|_| json!({}));
        let n = db::ex_count(
            "UPDATE videos SET status='failed', error=?, ended_at=?, booked=1 WHERE id=? AND booked=0",
            &[&msg, &db::now(), &id],
        );
        if n > 0 {
            book_done(&v, route, &body, false, 0.0, None, 0.0, Some(msg.to_string()), 0);
        }
    } else {
        db::ex("UPDATE videos SET status='failed', error=?, ended_at=?, booked=1 WHERE id=? AND booked=0", &[&msg, &db::now(), &id]);
    }
    (db::q1("SELECT * FROM videos WHERE id=?", &[&id]).unwrap_or(v), None)
}

/// `float(body.get("duration") or 0) or None`.
pub fn secs_of(body: &Value) -> Option<f64> {
    let s = if truthy(bget(body, "duration")) { py_float(&body["duration"]).unwrap_or(0.0) } else { 0.0 };
    (s != 0.0).then_some(s)
}

/// Abschluss buchen (Nutzer/Key laden, usage-Zeile, bei Fehlschlag Betrag nachziehen).
#[allow(clippy::too_many_arguments)]
pub fn book_done(v: &Row, route: &Row, body: &Value, ok: bool, amount: f64, up: Option<f64>, latency: f64, err: Option<String>, outputs: i64) {
    let Some(user) = db::q1("SELECT * FROM users WHERE id=?", &[&v.i64("user_id")]) else { return };
    let key = v.opt_i64("key_id").filter(|k| *k != 0).and_then(|k| db::q1("SELECT * FROM api_keys WHERE id=?", &[&k]));
    let secs = secs_of(body);
    let model = v.str("model").to_string();
    let mut b = Book::new(&user, key.as_ref(), &model, route, "video", v.str("id").to_string());
    b.units = secs.unwrap_or(0.0);
    b.amount = amount;
    b.upstream = up;
    b.latency = latency;
    b.status = if ok { 200 } else { 502 };
    b.error = if ok { None } else { err };
    b.detail = json!({"seconds": secs, "resolution": bget(body, "resolution").clone(), "audio": bget(body, "generate_audio").clone(), "outputs": outputs});
    book(b);
    if !ok && amount != 0.0 {
        db::ex("UPDATE usage SET cost=?, cost_output=? WHERE gen_id=?", &[&amount, &amount, &v.str("id")]);
    }
}

/// Qwen Token Plan: `GET /api/v1/tasks/{id}`; fertig → Ergebnis-URL + exakte Kosten (Sekunden × Preis der Auflösung).
async fn poll_ds(st: &AppState, v: Row, task: &str) -> (Row, Option<Value>) {
    let id = v.str("id").to_string();
    if !crate::oai_store::common::valid_upstream_id(task) {
        let route = route_by_id(v.i64("route_id"));
        return fail_invalid_id(v, route.as_ref());
    }
    let Some(route) = route_by_id(v.i64("route_id")) else { return (v, None) };
    db::ex("UPDATE videos SET checked_at=? WHERE id=?", &[&db::now(), &id]);
    let key = match crate::proxy::credentials::fixed_key(route.i64("provider_id"), route.opt_str("api_key_enc")).await {
        Ok(k) => k,
        Err(why) => {
            create::book_direct(&id, Some(&route), "failed", None, None, Some(&why), 0.0);
            let row = db::q1("SELECT * FROM videos WHERE id=?", &[&id]).unwrap_or(v);
            return (row, None);
        }
    };
    let r = st.client.get(md::dashscope::task_url(&route, task)).bearer_auth(key).timeout(std::time::Duration::from_secs(60)).send().await;
    let Ok(r) = r else { return (v, None) };
    let code = r.status().as_u16();
    let Ok(raw) = crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await else { return (v, None) };
    let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return (v, None) };
    if code >= 400 {
        if code == 404 {
            // Task-ID gilt 24 h – danach ist der Job beim Anbieter weg
            create::book_direct(&id, Some(&route), "failed", None, None, Some("Task beim Anbieter nicht mehr vorhanden"), 0.0);
        }
        let row = db::q1("SELECT * FROM videos WHERE id=?", &[&id]).unwrap_or(v);
        return (row, Some(d));
    }
    let status = md::dashscope::task_status(&d);
    let lat = db::now() - v.opt_f64("created_at").unwrap_or_else(db::now);
    let body: Value = serde_json::from_str(if v.str("request").is_empty() { "{}" } else { v.str("request") }).unwrap_or_else(|_| json!({}));
    match status {
        "completed" => {
            let url = bget(bget(&d, "output"), "video_url").as_str().map(str::to_string);
            match url {
                Some(u) => {
                    let cost = md::dashscope::video_cost(&route, &d, &body);
                    create::book_direct(&id, Some(&route), "completed", Some(&u), Some(cost), None, lat);
                }
                None => create::book_direct(&id, Some(&route), "failed", None, None, Some("Anbieter lieferte kein Video"), lat),
            }
        }
        "failed" | "cancelled" => {
            let e = md::dashscope::task_error(&d);
            create::book_direct(&id, Some(&route), status, None, None, Some(&e), lat);
        }
        s => {
            db::ex("UPDATE videos SET status=? WHERE id=? AND booked=0", &[&s, &id]);
        }
    }
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&id]).unwrap_or(v);
    (row, Some(d))
}

/// Status beim Anbieter holen, Abschluss genau einmal abrechnen. → (Zeile, Upstream-JSON).
pub async fn poll(st: &AppState, v: Row) -> (Row, Option<Value>) {
    let id = v.str("id").to_string();
    if is_final(v.str("status")) || v.str("upstream_id").is_empty() || v.str("upstream_id").starts_with("di-") {
        return (v, None); // DeepInfra-Jobs aktualisiert der Hintergrund-Task selbst
    }
    if let Some(task) = v.str("upstream_id").strip_prefix("ds-") {
        let task = task.to_string();
        return poll_ds(st, v, &task).await;
    }
    let Some(route) = route_by_id(v.i64("route_id")) else { return (v, None) };
    if !crate::oai_store::common::valid_upstream_id(v.str("upstream_id")) {
        return fail_invalid_id(v, Some(&route));
    }
    db::ex("UPDATE videos SET checked_at=? WHERE id=?", &[&db::now(), &id]);
    let rt = Route::from_row(&route);
    let url = format!("{}/videos/{}", route.str("base_url").trim_end_matches('/'), v.str("upstream_id"));
    let mut rb = st.client.get(url).timeout(std::time::Duration::from_secs(60));
    for (k, val) in crate::proxy::credentials::fixed_headers(&rt, None).await {
        rb = rb.header(k, val);
    }
    let Ok(r) = rb.send().await else { return (v, None) };
    if r.status().as_u16() >= 400 {
        return (v, None);
    }
    let Ok(raw) = crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await else { return (v, None) };
    let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return (v, None) };
    let Some(dm) = d.as_object() else { return (v, None) };
    let mut stt = if truthy(bget(&d, "status")) { py_str(&d["status"]) } else { v.str("status").to_string() };
    if !is_final(&stt) && stt != "pending" && stt != "in_progress" {
        stt = "in_progress".into();
    }
    let prog = dm.get("progress").filter(|p| p.is_number() || p.is_boolean()).and_then(py_float);
    let err: Option<String> = match dm.get("error") {
        Some(Value::Object(e)) => e.get("message").filter(|m| !m.is_null()).map(py_str),
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
    .filter(|s| !s.is_empty());
    let urls = if truthy(bget(&d, "unsigned_urls")) { plen(&d["unsigned_urls"]) } else { plen(bget(&d, "urls")) };
    let outs = if urls > 0 { urls as i64 } else { i64::from(stt == "completed") };
    let red: Option<String> = err.as_ref().map(|e| proxy::redact(e).chars().take(500).collect());
    let ended = is_final(&stt);
    db::ex(
        "UPDATE videos SET status=?, progress=?, outputs=?, error=?, ended_at=CASE WHEN ? THEN ? ELSE ended_at END WHERE id=?",
        &[&stt, &prog, &outs, &red, &ended, &db::now(), &id],
    );
    if ended && !v.bool("booked") {
        let usage = d.get("usage").filter(|u| u.is_object()).cloned().unwrap_or_else(|| json!({}));
        let body: Value = serde_json::from_str(if v.str("request").is_empty() { "{}" } else { v.str("request") }).unwrap_or_else(|_| json!({}));
        let (amount, up) = if stt == "completed" {
            let est = Some(v.f64("est_cost")).filter(|e| *e != 0.0).unwrap_or_else(|| est_video(&route, &body));
            let (a, u, _) = charge(&route, Some(&usage), est);
            (a, u)
        } else {
            // fehlgeschlagen: nur berechnen, was der Anbieter wirklich bucht
            let up = if truthy(bget(&usage, "cost")) { core::upstream_cost(&rt, &usage) } else { None };
            (up.unwrap_or(0.0), up)
        };
        // genau einmal
        if db::ex_count("UPDATE videos SET booked=1, cost=? WHERE id=? AND booked=0", &[&amount, &id]) > 0 {
            let lat = db::now() - Some(v.f64("created_at")).filter(|c| *c != 0.0).unwrap_or_else(db::now);
            let errtxt = err.clone().unwrap_or_else(|| stt.clone());
            book_done(&v, &route, &body, stt == "completed", amount, up, lat, Some(errtxt), outs);
        }
    }
    let _ = ceil8; // charge rundet bereits
    (db::q1("SELECT * FROM videos WHERE id=?", &[&id]).unwrap_or(v), Some(d))
}
