//! Hintergrund-Worker: Anbieter pollen (Abstand je Alter + `Retry-After`), Ergebnisse
//! in den eigenen Speicher kopieren, genau einmal buchen bzw. erstatten, Speicher aufräumen.
//!
//! Webhooks sind nur Beschleuniger – dieser Worker ist der verlässliche Pfad
//! (überlebt Neustarts, Zustand steht in der DB; Sperre per bedingtem UPDATE).
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use tokio::task::JoinHandle;

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::caps;
use crate::ext::genmedia::driver::{GenDriver, JobStatus, StatusUpdate, driver_for};
use crate::media_api::bill;
use crate::ext::genmedia::store;
use crate::state::AppState;

static TASK: LazyLock<Mutex<Option<JoinHandle<()>>>> = LazyLock::new(|| Mutex::new(None));

/// Maximale Dateigröße einer kopierten Ausgabe.
pub const COPY_LIMIT: usize = 200_000_000;

/// Höchstens so viele Ausgaben je Auftrag: Die Liste kommt vom Anbieter und füllt sonst beliebig viel Platz.
/// 3D-Aufträge liefern neben dem Modell Texturen und Vorschaubilder, daher deutlich mehr als `n`.
const MAX_OUTPUTS: usize = 64;

/// Poll-Abstand nach Alter (Sekunden): frisch 5 s, dann 15 s, später 60 s.
pub fn poll_interval(age_secs: f64) -> f64 {
    if age_secs < 120.0 {
        5.0
    } else if age_secs < 1800.0 {
        15.0
    } else {
        60.0
    }
}

pub fn route_row(route_id: i64) -> Option<Row> {
    use crate::core::routing::{BASE_SQL, PTYPE_SQL};
    let sql = format!(
        "SELECT r.*, r.id route_id, p.name pname, p.label plabel, {PTYPE_SQL} ptype, {BASE_SQL} base_url, COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.webhook_secret_enc, COALESCE(pv.fee_pct, p.fee_pct) or_fee, p.type pkind, p.type type, r.upstream_model upstream_model, p.id provider_id FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id WHERE r.id=?",
        PTYPE_SQL = PTYPE_SQL,
        BASE_SQL = BASE_SQL
    );
    db::q1(&sql, &[&route_id])
}

/// Route eines Auftrags, auch wenn sie inzwischen gelöscht ist: Dann zählt der Anbieter, mit dem er gestartet wurde. Ist auch
/// der weg, bleiben nur die Angaben im Auftrag. Abschließen und buchen muss immer gehen, sonst bliebe der Betrag reserviert.
pub fn route_of(job: &Row) -> Row {
    if let Some(r) = route_row(job.i64("route_id")) {
        return r;
    }
    let sql = "SELECT p.name pname, p.label plabel, p.type ptype, p.base_url, COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.webhook_secret_enc, COALESCE(pv.fee_pct, p.fee_pct) or_fee, p.type pkind, p.type type, p.id provider_id FROM providers p LEFT JOIN providers pv ON pv.id=p.via_id WHERE p.id=? AND p.type=?";
    let mut r = db::q1(sql, &[&job.i64("provider_id"), &job.str("driver")]).unwrap_or_else(|| {
        let mut bare = Row::new();
        bare.insert("pname".into(), json!(job.str("driver")));
        bare
    });
    r.insert("route_id".into(), json!(job.i64("route_id")));
    r.insert("upstream_model".into(), json!(job.str("upstream_model")));
    r
}

fn driver_of(v: &Row) -> Option<std::sync::Arc<dyn GenDriver>> {
    driver_for(v.str("driver"))
}

fn status_str(v: &Row) -> JobStatus {
    match v.str("status") {
        "in_progress" => JobStatus::InProgress,
        "completed" => JobStatus::Completed,
        "failed" => JobStatus::Failed,
        "blocked" => JobStatus::Blocked,
        "canceled" => JobStatus::Canceled,
        "expired" => JobStatus::Expired,
        _ => JobStatus::Queued,
    }
}

/// Kostenbasis für die Buchung beim Abschluss.
/// - Anbieter meldet exakte Kosten (`upstream_cost`) → die gelten (＋ Gebühr).
/// - `predict_second` (Replicate): gemeldete Laufzeit × Preisregel; fehlt sie, gilt
///   die am Start gespeicherte Schätzung (mit der angeforderten Länge).
/// - sonst: Preisregel mit `n`/`secs` AUS DEM JOB (zur Anlage gespeichert) —
///   nie mit 1 Sekunde/1 Ergebnis raten. Fehlt die Länge, bleibt die Start-Schätzung.
fn charge_basis(job: &Row, route: &Row, upd: &StatusUpdate) -> (f64, Option<f64>) {
    let est_total = job.opt_f64("est_cost").filter(|x| *x > 0.0).unwrap_or(0.0);
    if upd.status == JobStatus::Completed {
        if let Some(c) = upd.upstream_cost.filter(|x| *x > 0.0 && x.is_finite()) {
            return (caps::with_fee(route, c), Some(c));
        }
        // predict_second rechnet mit der gemeldeten Laufzeit (echte Abrechnung nach Doku).
        if let Ok(Some((_, per))) = caps::gen_price_checked(route)
            && per == "predict_second"
            && let Some(rule) = caps::estimate_from_rule(route, job.opt_i64("n").unwrap_or(1), job.opt_f64("secs").unwrap_or(0.0), upd.units.filter(|x| *x > 0.0 && x.is_finite()))
        {
            return (caps::with_fee(route, rule), None);
        }
        // Sonst gilt der beim Start geschätzte und reservierte Betrag (inkl. Gebühr) —
        // nie eine niedrigere Preisregel am Ende (Fix2 Punkt 4: Betreiber unterbezahlt sonst).
        if est_total > 0.0 {
            return (est_total, None);
        }
        // Kein Startbetrag gespeichert (Altstand): Regel mit n/secs aus dem Job.
        match caps::estimate_from_rule(route, job.opt_i64("n").unwrap_or(1), job.opt_f64("secs").unwrap_or(0.0), None) {
            Some(rule) => (caps::with_fee(route, rule), None),
            None => (0.0, None),
        }
    } else {
        if let Some(c) = upd.upstream_cost.filter(|x| *x > 0.0 && x.is_finite()) {
            return (caps::with_fee(route, c), Some(c));
        }
        if let Ok(Some((_, per))) = caps::gen_price_checked(route)
            && per == "predict_second"
            && let Some(rule) = caps::estimate_from_rule(route, job.opt_i64("n").unwrap_or(1), job.opt_f64("secs").unwrap_or(0.0), upd.units.filter(|x| *x > 0.0 && x.is_finite()))
        {
            return (caps::with_fee(route, rule), None);
        }
        (0.0, None)
    }
}

/// usage-Zeile für einen Abschluss als Row bauen (wird von `finalize_tx` in derselben
/// Transaktion wie der Booking-Claim geschrieben — kein Auseinanderfallen mehr).
fn usage_row_for(job: &Row, route: &Row, amount: f64, upstream: Option<f64>, ok: bool, err: Option<&str>, outputs: i64) -> Option<Row> {
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&job.i64("user_id")])?;
    let key = job.opt_i64("key_id").filter(|k| *k != 0).and_then(|k| db::q1("SELECT * FROM api_keys WHERE id=?", &[&k]));
    let mut b = crate::media_api::bill::Book::new(&user, key.as_ref(), job.str("model"), route, kind_of(job), job.str("id").to_string());
    b.units = job.opt_f64("units").unwrap_or(0.0);
    b.amount = amount;
    b.upstream = upstream;
    b.latency = db::now() - job.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or_else(db::now);
    b.status = if ok { 200 } else { 502 };
    b.error = if ok { None } else { err.map(str::to_string) };
    b.detail = json!({"mode": job.str("mode"), "outputs": outputs, "driver": job.str("driver")});
    b.exact = upstream.is_some();
    // Gemeinsame Spaltenquelle mit `media_api::bill::book` (kein Duplikat mehr).
    let mut kw = bill::book_row(&b);
    if let Some(ep) = job.opt_str("lr_endpoint") {
        kw.insert("endpoint".into(), json!(ep));
    }
    crate::core::cost::prepare_usage_row(&mut kw);
    Some(kw)
}

fn kind_of(job: &Row) -> &'static str {
    // Art aus der Preisliste der Route (media_pricing.kind) – die Job-Zeile
    // trägt kein eigenes kind-Feld.
    if let Some(route) = route_row(job.i64("route_id"))
        && let Some(mp) = crate::media::pricing(&route)
        && let Some(k) = mp.get("kind").and_then(serde_json::Value::as_str)
    {
        return match k {
            "video" => "video",
            "audio" | "speech" => "audio",
            "3d" => "3d",
            _ => "image",
        };
    }
    "image"
}

/// Ergebnis-Dateien in den eigenen Speicher kopieren (nur über `net::public`).
/// Erfolgreich kopierte Ausgaben werden eingetragen; schlägt eine fehl, bleibt der
/// Job beim Anbieter abrufbar (erneutes Pollen kopiert nach).
/// Ergebnis-Dateien streamend in den eigenen Speicher kopieren (nie ganz im RAM):
/// über `net::public::get_checked` (DNS-Guard/Redirect-Prüfung), in eine Temp-Datei
/// schreiben und per `rename` atomar einhängen; Größen- und Kontingentgrenze zählen
/// streamend mit. Nachweis der Dateigröße aus dem Schreiben (kein fetch_limited mehr).
async fn copy_outputs(job: &Row, route: &Row, upd: &StatusUpdate) -> Result<Vec<Row>, String> {
    use tokio::io::AsyncWriteExt;
    store::ensure_storage();
    let uid = job.i64("user_id");
    let job_id = job.str("id").to_string();
    let mut copied: Vec<Row> = Vec::new();
    if upd.outputs.len() > MAX_OUTPUTS {
        tracing::warn!("genmedia {job_id}: Anbieter meldet {} Ausgaben, übernommen werden {MAX_OUTPUTS}", upd.outputs.len());
    }
    for (i, o) in upd.outputs.iter().take(MAX_OUTPUTS).enumerate() {
        let idx = i as i64;
        let dest = store::output_path(&job_id, idx, o.file_name.as_deref().unwrap_or(""));
        if dest.exists() {
            // Datei liegt schon da (Absturz nach rename, vor dem DB-Eintrag): Zeile nachtragen.
            if db::q1("SELECT 1 FROM genmedia_outputs WHERE job_id=? AND idx=?", &[&job_id, &idx]).is_none() {
                let bytes = tokio::fs::metadata(&dest).await.map(|m| m.len() as i64).unwrap_or(0);
                let ct = o.content_type.clone().unwrap_or_else(|| "application/octet-stream".to_string());
                let fname = dest.file_name().and_then(|n| n.to_str()).unwrap_or("ausgabe").to_string();
                store::record_copied(&job_id, idx, &dest.to_string_lossy(), &ct, Some(&fname), bytes);
            }
            copied.push(db::q1("SELECT * FROM genmedia_outputs WHERE job_id=? AND idx=?", &[&job_id, &idx]).unwrap_or_default());
            continue;
        }
        let Ok(u) = url::Url::parse(&o.url) else { return Err("Ungültige Ergebnis-URL vom Anbieter".into()) };
        if crate::net::public::check_url(&u).is_err() {
            return Err("Ergebnis-URL vom Anbieter ist nicht erlaubt".into());
        }
        let src = crate::net::public::Source::of_provider(route.str("base_url"), route.opt_str("pgeo"));
        let Some(mut resp) = crate::net::public::get_checked(src, &u, &[]).await else {
            return Err("Ergebnis-Datei beim Anbieter nicht abrufbar".into());
        };
        if resp.status().as_u16() >= 400 {
            return Err("Ergebnis-Datei beim Anbieter nicht abrufbar".into());
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        // Eigener Name je Versuch: Oberfläche und Hintergrund fragen denselben Auftrag oft gleichzeitig ab.
        let tmp = dest.with_extension(format!("{:08x}.part", rand::random::<u32>()));
        let mut out = tokio::fs::File::create(&tmp).await.map_err(|_| "Speichern der Ergebnis-Datei fehlgeschlagen".to_string())?;
        let mut total: i64 = 0;
        // Fertige Dateien dieses Auftrags stehen schon in der Belegung des Nutzers.
        let room = store::storage_room(uid);
        let mut failed: Option<String> = None;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    total += chunk.len() as i64;
                    if total > COPY_LIMIT as i64 {
                        failed = Some("Ergebnis-Datei zu groß".into());
                        break;
                    }
                    if total > room {
                        failed = Some("Speicher-Kontingent des Nutzers erreicht".into());
                        break;
                    }
                    if out.write_all(&chunk).await.is_err() {
                        failed = Some("Speichern der Ergebnis-Datei fehlgeschlagen".into());
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    failed = Some("Ergebnis-Datei beim Anbieter nicht vollständig abrufbar".into());
                    break;
                }
            }
        }
        if let Some(e) = failed {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        if out.flush().await.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err("Speichern der Ergebnis-Datei fehlgeschlagen".into());
        }
        drop(out);
        tokio::fs::rename(&tmp, &dest).await.map_err(|_| "Speichern der Ergebnis-Datei fehlgeschlagen".to_string())?;
        let fname = dest.file_name().and_then(|n| n.to_str()).unwrap_or("ausgabe").to_string();
        store::record_copied(&job_id, idx, &dest.to_string_lossy(), &ct, Some(&fname), total);
        copied.push(db::q1("SELECT * FROM genmedia_outputs WHERE job_id=? AND idx=?", &[&job_id, &idx]).unwrap_or_default());
    }
    Ok(copied)
}

/// Abschluss anwenden (Polling oder Webhook): kopieren (bei Completed), dann
/// Endzustand+Booking+usage in EINER Transaktion (store::finalize_tx).
/// Nicht-Endzustände laufen über touch_status (nie Endstatus ohne Booking!).
/// `from_webhook` kennzeichnet Webhook-Updates: deren Kostenangaben sind NICHT
/// final (webhook kann vor der Abrechnung kommen) — bei fehlenden Anbieter-Kosten
/// gilt beim Webhook die Start-Schätzung, beim Poll die Regel/Laufzeit.
pub async fn apply_update(job: &Row, upd: StatusUpdate) -> bool {
    apply_update_mode(job, upd, false).await
}

pub async fn apply_update_mode(job: &Row, upd: StatusUpdate, from_webhook: bool) -> bool {
    let job_id = job.str("id").to_string();
    let status = upd.status;
    if !status.is_final() {
        store::touch_status(&job_id, status, upd.progress, upd.error.as_deref(), None);
        return true;
    }
    let route = route_of(job);
    if status == JobStatus::Completed {
        // Vor der Buchung in den eigenen Speicher kopieren (Anbieter löscht schnell!).
        // Schlägt das Kopieren endgültig fehl, buchen wir trotzdem und zeigen den
        // Fehler am Job (der Nutzer hat die Generierung bezahlt bekommen — der
        // Anbieter hat sie erzeugt; 410 beim Inhalt mit klarer Meldung).
        let mut copy_error: Option<String> = None;
        match copy_outputs(job, &route, &upd).await {
            Ok(_) => {
                store::set_copy_state(&job_id, "done", None, None);
            }
            Err(e) => {
                // Buchen, aber das Kopieren NICHT aufgeben: eigener Zustand + Abstandsystem,
                // bis der Anbieter die Dateien löscht (expires_hint) — erst dann "nicht verfügbar".
                let retry_at = upd.expires_at.map(|x| x - 3600.0).filter(|x| *x > db::now()).unwrap_or_else(|| db::now() + 300.0);
                store::set_copy_state(&job_id, "pending", Some(retry_at.min(db::now() + 3600.0)), Some(&e));
                copy_error = Some(e);
                // Anbieter-Ausgaben merken, damit der Retry sie ohne erneutes Pollen findet.
                store::set_outputs(&job_id, &upd.outputs);
            }
        }
        let (amount, up) = if from_webhook && upd.upstream_cost.is_none() {
            // Webhook ohne Kosten: nicht als endgültige Kosten nehmen → Start-Schätzung.
            (job.opt_f64("est_cost").filter(|x| *x > 0.0).unwrap_or(0.0), None)
        } else {
            charge_basis(job, &route, &upd)
        };
        let err_txt = copy_error.as_deref();
        let usage = usage_row_for(job, &route, amount, up, true, err_txt, upd.outputs.len() as i64);
        let tname = if amount > 0.0 { "booked" } else { "refunded" };
        if store::finalize_tx(&job_id, JobStatus::Completed, tname, Some(amount), up, upd.units, err_txt, Some(&upd.outputs), usage.as_ref()) {
            // Statistik-Hooks laufen in finalize_tx nach dem Commit (on_usage wie bei record_usage).
            return true;
        }
        return false;
    }
    // failed / blocked / canceled / expired.
    // Nach in_progress/404 nie still erstatten, wenn der Anbieter schon Kosten meldet:
    // charge_basis liefert nur gemeldete Kosten (predict_second-Regel inklusive).
    let (amount, up) = if from_webhook && upd.upstream_cost.is_none() && upd.units.is_none() {
        (0.0, None)
    } else {
        charge_basis(job, &route, &upd)
    };
    let target = if amount > 0.0 { "booked" } else { "refunded" };
    let usage = usage_row_for(job, &route, amount, up, false, upd.error.as_deref(), 0);
    store::finalize_tx(&job_id, status, target, Some(amount), up, upd.units, upd.error.as_deref(), None, usage.as_ref())
}

/// Einen offenen Job einmal pollen (Status holen, Abschluss anwenden).
pub async fn poll_job(job: Row) -> bool {
    let job_id = job.str("id").to_string();
    let Some(up_id) = job.opt_str("upstream_id").filter(|s| !s.is_empty()).map(str::to_string) else {
        // Noch nicht eingereicht: Submit-Task des Workers übernimmt (resubmit_submit_jobs).
        let age = db::now() - job.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or_else(db::now);
        store::touch_status(&job_id, status_str(&job), None, None, Some(db::now() + poll_interval(age)));
        return true;
    };
    let Some(driver) = driver_of(&job) else { return false };
    let route = route_of(&job);
    match driver.status(&route, &up_id).await {
        Ok(upd) => {
            let age = db::now() - job.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or_else(db::now);
            let wait = upd.retry_after.unwrap_or_else(|| poll_interval(age));
            if upd.status.is_final() {
                let r = apply_update_mode(&job, upd, false).await;
                store::touch_status(&job_id, status_str(&job), None, None, Some(db::now() + wait));
                r
            } else {
                store::touch_status(&job_id, upd.status, upd.progress, upd.error.as_deref(), Some(db::now() + wait));
                if !upd.outputs.is_empty() {
                    store::set_outputs(&job_id, &upd.outputs);
                }
                true
            }
        }
        Err(e) => {
            let age = db::now() - job.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or_else(db::now);
            let wait = e.retry_after.unwrap_or_else(|| poll_interval(age) * 2.0);
            // 404 beim Anbieter nach Start: NICHT still erstatten — der Anbieter hat
            // möglicherweise erzeugt/abgerechnet. Wir buchen die Start-Schätzung
            // (Obergrenze war vom Nutzer reserviert) und markieren den Fehler.
            if e.status == 404 {
                let started = job.opt_f64("submitted_at").filter(|c| *c != 0.0).is_some();
                if started {
                    let upd = StatusUpdate {
                        status: JobStatus::Expired,
                        error: Some("Auftrag beim Anbieter nicht mehr auffindbar — Schätzung wird abgerechnet".into()),
                        ..Default::default()
                    };
                    let est = job.opt_f64("est_cost").filter(|x| *x > 0.0).unwrap_or(0.0);
                    let usage = usage_row_for(&job, &route, est, None, false, upd.error.as_deref(), 0);
                    return store::finalize_tx(&job_id, JobStatus::Expired, if est > 0.0 { "booked" } else { "refunded" }, Some(est), None, None, upd.error.as_deref(), None, usage.as_ref());
                }
                let upd = StatusUpdate { status: JobStatus::Expired, error: Some(e.message.clone()), ..Default::default() };
                return apply_update(&job, upd).await;
            }
            store::touch_status(&job_id, status_str(&job), None, Some(&e.message), Some(db::now() + wait));
            db::ex("UPDATE genmedia_jobs SET checked_at=? WHERE id=?", &[&db::now(), &job_id]);
            false
        }
    }
}

/// Reparatur: Jobs mit Endstatus, aber offenem booking_state (Altstand vor diesem
/// Fix oder Absturz zwischen Status- und Buchungs-Schreiben) erneut abschließen:
/// Status wird aus der Zeile gelesen, Kosten aus Schätzung/Regel — nie verloren.
pub async fn repair_stranded() -> usize {
    let mut n = 0;
    for v in store::stranded_final_jobs(50) {
        let st = status_str(&v);
        if !st.is_final() {
            continue;
        }
        let upd = StatusUpdate {
            status: st,
            error: v.opt_str("error").map(str::to_string),
            units: v.opt_f64("units"),
            upstream_cost: v.opt_f64("upstream_cost"),
            outputs: store::outputs_of(&v),
            ..Default::default()
        };
        if apply_update_mode(&v, upd, false).await {
            n += 1;
        }
    }
    n
}

/// Jobs ohne upstream_id erneut einzureichen versuchen (siehe FIX Punkt 2):
/// - Treiber mit Idempotenz (Higgsfield): mit job_id erneut senden, bis ID/Absage da ist.
/// - andere Treiber: nicht erneut senden; nach Frist auf die Start-Schätzung buchen
///   (der Anbieter kann erzeugt haben — Erstattung wäre Geldverlust für den Betreiber).
pub async fn resubmit_pending() {
    let now = db::now();
    let pending: Vec<Row> = db::q(
        "SELECT * FROM genmedia_jobs WHERE booking_state='open' AND (upstream_id IS NULL OR upstream_id='') AND (next_submit_at IS NULL OR next_submit_at<?) ORDER BY created_at LIMIT 20",
        &[&now],
    );
    for v in pending {
        let jid = v.str("id").to_string();
        let driver_id = v.str("driver").to_string();
        let idempotent = driver_id == "higgsfield";
        let age = now - v.opt_f64("created_at").filter(|c| *c != 0.0).unwrap_or(now);
        if !idempotent && age > 600.0 {
            let route = route_of(&v);
            let est = v.opt_f64("est_cost").filter(|x| *x > 0.0).unwrap_or(0.0);
            let msg = "Einreichung beim Anbieter unklar — Schätzung wird abgerechnet";
            let usage = usage_row_for(&v, &route, est, None, false, Some(msg), 0);
            store::finalize_tx(&jid, JobStatus::Failed, if est > 0.0 { "booked" } else { "refunded" }, Some(est), None, None, Some(msg), None, usage.as_ref());
            continue;
        }
        if !idempotent {
            // Nur Abstand fortschreiben (Webhook/Liste kann die Zuordnung bringen).
            store::bump_submit_attempt(&jid, now + 60.0);
            continue;
        }
        // Higgsfield: erneut mit job_id als Idempotency-Key senden.
        let route = route_of(&v);
        let Some(driver) = driver_of(&v) else { continue };
        let req = crate::ext::genmedia::api::rebuild_request(&v, &route);
        let Some(req) = req else { continue };
        // Bedingte Übernahme: nur wer den Claim gewinnt, sendet (kein Doppelsenden parallel).
        if !store::claim_submit(&jid, now + 90.0) {
            continue;
        }
        match driver.submit(&route, &req, &jid, v.opt_str("webhook_url")).await {
            Ok(out) => {
                store::set_submitted(&jid, &out.upstream_id, out.status, db::now() + out.retry_after.unwrap_or(5.0), out.expires_at);
            }
            Err(e) if e.accepted => {
                // weiter unklar: nächster Versuch in 30 s (oben schon terminiert)
            }
            Err(e) => {
                let upd = StatusUpdate { status: JobStatus::Failed, error: Some(e.message.clone()), ..Default::default() };
                apply_update(&v, upd).await;
            }
        }
    }
}

/// Ausstehende Ergebnis-Kopien nachholen (copy_state='pending', fällig):
/// Läuft auch nach der Buchung weiter, bis der Anbieter die Dateien löscht.
pub async fn retry_copies() {
    for v in store::copy_pending(20) {
        let jid = v.str("id").to_string();
        let route = route_of(&v);
        let outs = store::outputs_of(&v);
        if outs.is_empty() {
            store::set_copy_state(&jid, "failed", None, Some("Keine Anbieter-URL mehr gespeichert"));
            continue;
        }
        let upd = StatusUpdate {
            status: JobStatus::Completed,
            outputs: outs,
            expires_at: v.opt_f64("expires_hint"),
            ..Default::default()
        };
        match copy_outputs(&v, &route, &upd).await {
            Ok(_) => {
                store::set_copy_state(&jid, "done", None, None);
            }
            Err(e) => {
                let exp = v.opt_f64("expires_hint").filter(|x| *x > 0.0);
                if exp.is_some_and(|x| db::now() > x) {
                    store::set_copy_state(&jid, "failed", None, Some(&e));
                } else {
                    store::set_copy_state(&jid, "pending", Some(db::now() + 300.0), Some(&e));
                }
            }
        }
    }
}

/// Vorgemerkte Abbrüche abarbeiten (Fix2 Punkt 2): Sobald eine upstream_id da ist,
/// den Abbruch beim Anbieter senden; Ergebnis wie in api::cancel werten.
pub async fn process_cancel_requests() {
    let rows: Vec<Row> = db::q(
        "SELECT * FROM genmedia_jobs WHERE booking_state='open' AND cancel_requested=1 AND upstream_id IS NOT NULL AND upstream_id!='' ORDER BY created_at LIMIT 20",
        &[],
    );
    for v in rows {
        let jid = v.str("id").to_string();
        let route = route_of(&v);
        let Some(driver) = driver_of(&v) else { continue };
        let up = v.str("upstream_id").to_string();
        match driver.cancel(&route, &up).await {
            Ok(()) => {
                let upd = match driver.status(&route, &up).await {
                    Ok(u) => u,
                    Err(_) => StatusUpdate { status: JobStatus::Canceled, error: Some("Vom Nutzer abgebrochen".into()), ..Default::default() },
                };
                if upd.status.is_final() {
                    // Bestätigt abgebrochen oder trotzdem fertig: charge_basis wertet die Kosten.
                    apply_update(&v, upd).await;
                } else {
                    // Läuft trotz Bestätigung weiter: Vorgemerkt lassen, nächster Durchlauf versucht erneut.
                    store::mark_cancel_requested(&jid, "Abbruch bestätigt, läuft weiter");
                }
            }
            Err(e) => {
                // Anbieter lehnt ab (schon gestartet): Vorgemerkt lassen; Poll schließt normal ab.
                store::mark_cancel_requested(&jid, &e.message);
            }
        }
    }
}

/// Ein Durchlauf: Reparatur, Resubmit, Pollen (parallel, je Anbieter begrenzt), Speicher aufräumen.
pub async fn run_once() {
    let now = db::now();
    repair_stranded().await;
    resubmit_pending().await;
    process_cancel_requests().await;
    retry_copies().await;
    // Offene Jobs unabhängig vom angezeigten Status verfolgen (booking_state ist die Wahrheit).
    let open: Vec<Row> = db::q(
        "SELECT * FROM genmedia_jobs WHERE booking_state='open' AND upstream_id IS NOT NULL AND upstream_id!='' AND (next_poll_at IS NULL OR next_poll_at<=?) ORDER BY created_at LIMIT 100",
        &[&now],
    );
    poll_many(open).await;
    // Überlange Jobs (4 Tage): NICHT still erstatten — Schätzung buchen (Anbieter kann
    // erzeugt/abgerechnet haben), Fehler am Job sichtbar machen.
    let old: Vec<Row> = db::q(
        "SELECT * FROM genmedia_jobs WHERE booking_state='open' AND created_at<?",
        &[&(now - 4.0 * 86400.0)],
    );
    for v in old {
        let route = route_of(&v);
        let est = v.opt_f64("est_cost").filter(|x| *x > 0.0).unwrap_or(0.0);
        let msg = "Zeitüberschreitung — Schätzung wird abgerechnet";
        let jid = v.str("id").to_string();
        let usage = usage_row_for(&v, &route, est, None, false, Some(msg), 0);
        store::finalize_tx(&jid, JobStatus::Expired, if est > 0.0 { "booked" } else { "refunded" }, Some(est), None, None, Some(msg), None, usage.as_ref());
    }
    store::cleanup_expired();
    store::cleanup_webhook_events(now - 7.0 * 86400.0);
}

/// Poll-Schleife parallel: höchstens 8 gleichzeitig, je Anbieter höchstens 3.
async fn poll_many(jobs: Vec<Row>) {
    // Gleichzeitigkeit (nicht Auswahl): je Anbieter ein SemaphoreShared mit 3 Plätzen,
    // global puffern 8 Futures. Alle fälligen Jobs werden abgearbeitet (Fix2 Punkt 6).
    use std::collections::HashMap;
    use std::sync::Arc;
    let mut sems: HashMap<String, Arc<tokio::sync::Semaphore>> = HashMap::new();
    let mut futs: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>> = Vec::new();
    for v in jobs {
        let d = v.str("driver").to_string();
        let sem = sems.entry(d).or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(3))).clone();
        futs.push(Box::pin(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore");
            poll_job(v).await
        }));
    }
    use futures::StreamExt;
    let _ = futures::stream::iter(futs).buffer_unordered(8).collect::<Vec<bool>>().await;
}

async fn run_loop(st: AppState) {
    let _ = st;
    loop {
        run_once().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Lifespan: Worker starten (idempotent).
pub fn start(st: AppState) {
    let mut g = TASK.lock();
    if g.as_ref().is_none_or(JoinHandle::is_finished) {
        *g = Some(tokio::spawn(run_loop(st)));
    }
}

pub async fn stop() {
    if let Some(h) = TASK.lock().take() {
        h.abort();
    }
}
