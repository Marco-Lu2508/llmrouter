//! Reaper: Hintergrund-Job für Laufzeit-Abrechnung, Health-Checks, automatische Stopps und den Abgleich.
//!
//! Alle 30 Sekunden: Stopps ZUERST (bestätigen), dann parallel je Sitzung (eigene Sperre per bedingtem
//! UPDATE, damit mehrere Knoten nicht doppelt arbeiten): Buchung, Health-Check, Stop-Gründe (Sperre,
//! Budget zentral über `core::gate::check`, Höchstdauer, Leerlauf, Health). Alle 5 Minuten je Anbieter
//! UND Region/Konto ein Abgleich (`list`). Unbestätigte Stopps lösen einen echten Alarm (`v3::alerts`) aus.
//! Ohne bekannte Instanz wird nichts gebucht (kein endloses Zahlen für einen nie angekommenen Start).

use std::time::Duration;

use crate::db::{self, Row, RowExt};
use crate::state::AppState;

use super::billing;
use super::driver::{Driver, InstState};
use super::sessions;
use super::store;

/// Takt des Reapers.
pub const TICK_SECONDS: u64 = 30;
/// Abgleich-Takt je Anbieter/Region.
pub const RECONCILE_SECONDS: f64 = 300.0;
/// Health-Fehlschläge in Folge, bis gestoppt wird.
pub const HEALTH_FAIL_LIMIT: i64 = 3;
/// Sperr-Dauer je Sitzung (Knoten-ID + Zeit), danach darf ein anderer Knoten übernehmen.
pub const TICK_LOCK_SECONDS: f64 = 120.0;

static STARTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static NODE_ID: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| format!("n{}", &uuid::Uuid::new_v4().simple().to_string()[..10]));

/// Reaper einmal starten (idempotent; im Test-Modus ohne Hintergrund kein Loop).
pub fn start(state: AppState) {
    if state.config.no_background {
        return;
    }
    if STARTED.set(true).is_err() {
        return;
    }
    tokio::spawn(async move {
        let mut tick: u64 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(TICK_SECONDS)).await;
            tick += 1;
            run_once(&state).await;
            if tick % 10 == 0 {
                reconcile_all(&state).await;
            }
        }
    });
}

/// Sperre je Sitzung nehmen (bedingtes UPDATE): true = dieser Knoten bearbeitet sie in diesem Takt.
/// Vergleich gegen `now - TICK_LOCK_SECONDS`: Eine frische Sperre (vor <120 s gesetzt) blockiert,
/// erst danach darf ein anderer Knoten uebernehmen. (Vorher: Vergleich gegen `now` – nach 1 s frei.)
pub fn take_lock(sid: &str, now: f64) -> bool {
    let until = now + TICK_LOCK_SECONDS;
    let token = format!("{}:{}", *NODE_ID, until as i64);
    db::ex_count(
        "UPDATE compute_sessions SET tick_lock=?, tick_lock_at=? WHERE id=? AND (tick_lock='' OR tick_lock_at IS NULL OR tick_lock_at<?)",
        &[&token, &now, &sid, &(now - TICK_LOCK_SECONDS)],
    ) > 0
}

fn release_lock(sid: &str) {
    db::ex("UPDATE compute_sessions SET tick_lock='', tick_lock_at=NULL WHERE id=? AND tick_lock LIKE ?", &[&sid, &format!("{}:%", *NODE_ID)]);
}

/// Ein Reaper-Durchlauf. Exportiert für Tests (direkter Aufruf ohne Loop).
/// Ablauf: erst alle Stopps bestätigen (Parallel), dann die übrige Arbeit parallel je Sitzung.
pub async fn run_once(state: &AppState) {
    let now = crate::core::now_ts();
    let all = store::active_sessions();
    // Phase 1: Stopps zuerst bestaetigen (mehrere `stopping` parallel).
    let mut handles = Vec::new();
    for s in &all {
        if s.str("status") == "stopping" && take_lock(s.str("id"), now) {
            let st = state.clone();
            let row = s.clone();
            handles.push(tokio::spawn(async move {
                let _ = tick_session(&st, &row, now, true).await;
            }));
        }
    }
    for h in handles {
        let _ = h.await;
    }
    // Phase 2: Rest parallel (Buchung, Health, neue Stop-Gruende).
    let mut handles = Vec::new();
    for s in &all {
        if s.str("status") == "stopping" {
            continue; // gerade bearbeitet
        }
        if !take_lock(s.str("id"), now) {
            continue; // anderer Knoten ist dran
        }
        let st = state.clone();
        let row = s.clone();
        handles.push(tokio::spawn(async move {
            let _ = tick_session(&st, &row, now, false).await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    // Phase 3: Loeschungen nachholen, die beim Ende der Sitzung gescheitert sind.
    let mut handles = Vec::new();
    for s in store::undeleted_sessions() {
        if take_lock(s.str("id"), now) {
            let st = state.clone();
            handles.push(tokio::spawn(async move {
                let _ = tick_session(&st, &s, now, false).await;
            }));
        }
    }
    for h in handles {
        let _ = h.await;
    }
    // Abgleich externer Sitzungen (fremde Intervalle) mitlaufen lassen.
    super::external::reconcile_external(now);
}

async fn tick_session(state: &AppState, s: &Row, now: f64, stopping_only: bool) -> Result<(), String> {
    let sid = s.str("id").to_string();
    let result = tick_inner(state, s, now, stopping_only).await;
    release_lock(&sid);
    result
}

async fn tick_inner(state: &AppState, s: &Row, now: f64, stopping_only: bool) -> Result<(), String> {
    let fresh = store::session_by_id(s.str("id")).unwrap_or_else(|| s.clone());
    let status = fresh.str("status").to_string();
    if (status == "stopped" || status == "failed")
        && fresh.i64("delete_done") == 0
        && let Some(up) = fresh.opt_str("upstream_id").filter(|u| !u.is_empty())
        && let Some(d) = &sessions::driver_for_session(state, &fresh)
    {
        // Loeschung nachholen, falls sie nie bestaetigt wurde (Platte laeuft sonst weiter).
        let sid = fresh.str("id");
        match d.stop(up).await {
            Ok(()) => {
                db::ex("UPDATE compute_sessions SET delete_done=1 WHERE id=?", &[&sid]);
            }
            Err(e) => {
                let alarm = fresh.i64("stop_attempts") + 1 >= 3 && fresh.i64("alarm_sent") == 0;
                db::ex(
                    "UPDATE compute_sessions SET stop_attempts=stop_attempts+1, alarm_sent=MAX(alarm_sent, ?), error=? WHERE id=?",
                    &[&i64::from(alarm), &format!("Loeschen fehlgeschlagen, wird wiederholt: {e}"), &sid],
                );
                if alarm {
                    crate::ext::v3::alerts::emit(
                        "compute.delete_failed".to_string(),
                        "critical".to_string(),
                        format!("Compute-Instanz {up} ({}) laesst sich nicht loeschen und kann weiter Kosten verursachen", fresh.str("provider")),
                    );
                }
            }
        }
    }
    if status == "stopped" || status == "failed" {
        return Ok(());
    }
    let has_instance = fresh.opt_str("upstream_id").filter(|u| !u.is_empty()).is_some();
    let drv = sessions::driver_for_session(state, &fresh);

    // Stopp-Bestaetigung hat Vorrang (Phase 1 und neue Gruende in Phase 2).
    if status == "stopping" || stopping_only {
        if let Some(d) = &drv {
            confirm_stop(state, &fresh, d.as_ref()).await;
        }
        return Ok(());
    }

    let user = db::q1("SELECT * FROM users WHERE id=?", &[&fresh.i64("user_id")]);
    let key = fresh.opt_i64("key_id").and_then(|kid| db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]));
    let key_locked = key.as_ref().is_some_and(|k| k.i64("active") == 0 || k.i64("admin_disabled") != 0 || k.i64("org_disabled") != 0 || k.i64("team_disabled") != 0);
    let mut reason: Option<&'static str> = if user.is_none() || user.as_ref().is_some_and(|u| u.i64("active") == 0) || key_locked {
        Some("locked")
    } else if let (Some(u), k) = (&user, &key) {
        // Zentral: bereits Gebuchtes steckt in den Limits; nur der offene (noch ungebuchte) Teil fehlt.
        let live = store::live_cost(&fresh, now);
        let offen = (live - fresh.f64("cost_booked")).max(0.0);
        if billing::budget_exhausted_sess(u, k.as_ref(), offen, Some(&fresh)) { Some("budget") } else { None }
    } else {
        None
    };
    if reason.is_none()
        && let Some(exp) = fresh.opt_f64("expires_at")
        && exp > 0.0
        && now >= exp
    {
        reason = Some("max_duration");
    }
    if reason.is_none()
        && fresh.opt_i64("snap_idle_seconds").unwrap_or(0) > 0
        && let Some(ready) = fresh.opt_f64("ready_at")
    {
        // Ab der ersten Bereitschaft zaehlen: max(letzte Aktivitaet, ready_at) – sonst wird eine
        // Sitzung, die lange laedt, im Moment der Bereitschaft sofort als leerlaufend beendet.
        let la = fresh.opt_f64("last_activity").unwrap_or(ready).max(ready);
        if now - la >= fresh.opt_i64("snap_idle_seconds").unwrap_or(0) as f64 {
            reason = Some("idle");
        }
    }

    // Health vor neuen Stop-Gruenden (kann health_fail erhoehen).
    if let Some(d) = &drv {
        check_health(state, &fresh, d.as_ref(), now).await;
    }
    let after = store::session_by_id(fresh.str("id")).unwrap_or_else(|| fresh.clone());
    // Startfrist je Vorlage (startup_seconds, Standard 900): bis dahin zaehlen Health-Fehler nicht –
    // grosse Modelle (vLLM) laden oft laenger als 120 s.
    let startup = after.opt_i64("snap_startup_seconds").unwrap_or(900).max(0) as f64;
    if reason.is_none()
        && after.i64("health_fail") >= HEALTH_FAIL_LIMIT
        && (after.opt_f64("started_at").unwrap_or(now) + startup) < now
    {
        reason = Some("health");
    }

    if let Some(r) = reason {
        sessions::request_stop(&after, r);
        if let Some(d) = &drv {
            confirm_stop(state, &after, d.as_ref()).await;
        }
        return Ok(());
    }

    // Buchung: NUR mit bekannter Instanz. Ohne Instanz (Start unklar) zaehlt der Abgleich
    // erfolgreiche Laeufe ohne Fund und schliesst die Sitzung schliesslich als fehlgeschlagen.
    if has_instance {
        billing::bill_due(&fresh, now);
    }
    Ok(())
}

/// Stopp ausloesen und Endzustand abfragen; bleibt er aus, weiter buchen und Alarm ausloesen.
/// Bei JEDEM unbestätigten Versuch zaehlen (auch im Fehler-Zweig) – erst ab dem dritten Versuch alarmieren.
async fn confirm_stop(state: &AppState, s: &Row, drv: &dyn Driver) {
    let outcome = sessions::attempt_stop(state, s, drv).await;
    match outcome {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            let now = crate::core::now_ts();
            let sid = s.str("id").to_string();
            // Versuch zaehlen (stop_attempts steigt nur hier und in request_stop – also hier erhoehen).
            db::ex("UPDATE compute_sessions SET stop_attempts=stop_attempts+1 WHERE id=?", &[&sid]);
            // Weiter buchen – der Betreiber bleibt nicht auf Kosten sitzen.
            billing::bill_due(s, now);
            let fresh = store::session_by_id(&sid).unwrap_or_else(|| s.clone());
            if let Err(e) = &outcome {
                db::ex("UPDATE compute_sessions SET error=? WHERE id=?", &[&e.message, &sid]);
            }
            if fresh.i64("stop_attempts") >= 3 && fresh.i64("alarm_sent") == 0 {
                db::ex("UPDATE compute_sessions SET alarm_sent=1, error=? WHERE id=?", &[&"Stopp vom Anbieter noch nicht bestätigt – Abrechnung läuft weiter", &sid]);
                crate::ext::v3::alerts::emit(
                    "compute.stop_unconfirmed".to_string(),
                    "critical".to_string(),
                    format!("Compute-Sitzung {} ({}/{}) laeuft trotz Stopp weiter und wird weiter abgerechnet", fresh.str("id"), fresh.str("provider"), fresh.str("gpu")),
                );
            }
        }
    }
}

/// Health-Check: Endpunkt ermitteln (erst nach Bestand), Dienst anpingen, Ergebnis in der Sitzung vermerken.
/// Erst ein gesunder Endpunkt bekommt eine Katalog-Route; der Proxy leitet erst danach um.
async fn check_health(_state: &AppState, s: &Row, drv: &dyn Driver, now: f64) {
    let upstream = s.opt_str("upstream_id").unwrap_or("");
    if upstream.is_empty() {
        return;
    }
    let info = match drv.status(upstream).await {
        Ok(i) => i,
        Err(e) => {
            bump_health_fail_reason(s, &format!("Status-Abfrage fehlgeschlagen: {e}"));
            return;
        }
    };
    if info.state.terminal() {
        if s.str("status") == "stopping" {
            sessions::finalize_stop(s, &info.state);
        } else {
            // Anbieter-Ende (Absturz/stopAt): Instanz loeschen; delete_done nur bei Erfolg setzen,
            // sonst greift der naechste Takt erneut (delete_done=0 wird in tick_inner wiederholt).
            match drv.stop(upstream).await {
                Ok(()) => {
                    db::ex("UPDATE compute_sessions SET delete_done=1 WHERE id=?", &[&s.str("id")]);
                }
                Err(e) => {
                    db::ex("UPDATE compute_sessions SET error=? WHERE id=?", &[&format!("Loeschen fehlgeschlagen, wird wiederholt: {e}"), &s.str("id")]);
                }
            }
            // Anbieter meldet Ende von selbst: letzte Sekunden buchen, dann failed.
            billing::final_bill(s, now);
            db::ex(
                "UPDATE compute_sessions SET status='failed', ended_at=COALESCE(ended_at, ?), error=? WHERE id=? AND status IN ('starting','running')",
                &[&now, &format!("Anbieter meldet {}", info.state.as_str()), &s.str("id")],
            );
            sessions::remove_catalog_route(s);
        }
        return;
    }
    if let Some(p) = info.price_per_hour.filter(|p| *p > 0.0) {
        db::ex(
            "UPDATE compute_sessions SET price_per_hour=? WHERE id=? AND (price_per_hour IS NULL OR price_per_hour<?)",
            &[&p, &s.str("id"), &p],
        );
    }
    let health_path = s.opt_str("snap_health_path").filter(|v| !v.is_empty()).unwrap_or("/health").to_string();
    let spec = sessions::spec_of_session(s);
    let existing = s.opt_str("endpoint_url").filter(|u| !u.is_empty()).map(str::to_string);
    let endpoint = match existing {
        Some(u) => Some(u),
        None => drv.endpoint(&info, &spec).await,
    };
    let endpoint = match endpoint {
        Some(u) => u,
        None => {
            if s.str("status") == "starting" && info.state == InstState::Running {
                db::ex("UPDATE compute_sessions SET status='running', last_check=? WHERE id=?", &[&now, &s.str("id")]);
            }
            return;
        }
    };
    let health_url = format!("{}/{}", endpoint.trim_end_matches('/'), health_path.trim_start_matches('/'));
    let ping = crate::net::public::client().get(&health_url).timeout(Duration::from_secs(10)).send().await;
    let ok = match ping {
        Ok(r) => r.status().is_success(),
        Err(e) => {
            tracing::warn!("compute health-ping {health_url} fehlgeschlagen: {e}");
            false
        }
    };
    if ok {
        db::ex(
            "UPDATE compute_sessions SET status=CASE WHEN status='starting' THEN 'running' ELSE status END, \
             endpoint_url=?, health_fail=0, last_check=?, error=NULL, ready_at=COALESCE(ready_at, ?) WHERE id=?",
            &[&endpoint, &now, &now, &s.str("id")],
        );
        if s.opt_str("model_slug").is_some_and(|m| !m.is_empty()) {
            sessions::ensure_catalog_route(s, &endpoint);
        }
    } else {
        bump_health_fail_reason(s, &format!("Health-Check {health_url} fehlgeschlagen"));
    }
}

fn bump_health_fail_reason(s: &Row, why: &str) {
    db::ex(
        "UPDATE compute_sessions SET health_fail=health_fail+1, last_check=?, error=? WHERE id=?",
        &[&crate::core::now_ts(), &why, &s.str("id")],
    );
}

/// Sperre je Anbieter fuer den Abgleich (Setting `compute_lock_<anbieter>` = Ablauf-Zeitstempel).
/// Bedingtes UPDATE auf der Settings-Zeile: nur einer gewinnt je Zeitfenster.
fn take_provider_lock(provider: &str, now: f64) -> bool {
    let key = format!("compute_lock_{provider}");
    if crate::db::get_setting(&key).is_empty() {
        crate::db::set_setting(&key, "0");
    }
    let until = (now + RECONCILE_SECONDS) as i64;
    crate::db::ex_count(
        "UPDATE settings SET v=? WHERE k=? AND CAST(v AS REAL) < ?",
        &[&until.to_string(), &key, &(now - RECONCILE_SECONDS)],
    ) > 0
}

fn release_provider_lock(provider: &str) {
    crate::db::set_setting(&format!("compute_lock_{provider}"), "0");
}

/// Aktivitaet einer Sitzung vermerken (Proxy-Aufruf) – setzt den Leerlauf-Zaehler zurueck.
pub fn touch_activity(session_id: &str) {
    db::ex("UPDATE compute_sessions SET last_activity=? WHERE id=?", &[&crate::core::now_ts(), &session_id]);
}

/// Abgleich aller genutzten Anbieter-Konten und Regionen: je Vorlage (Provider+Region+Extra) ein Lauf.
pub async fn reconcile_all(state: &AppState) {
    // Alle in Vorlagen/Sitzungen genutzten (Provider, Region)-Paare sammeln.
    let mut pairs: Vec<(String, String, Row)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = Default::default();
    for t in db::q("SELECT * FROM compute_templates ORDER BY provider, region, id", &[]) {
        let key = format!("{}|{}", t.str("provider"), t.str("region"));
        if seen.insert(key) {
            pairs.push((t.str("provider").to_string(), t.str("region").to_string(), t));
        }
    }
    for s in db::q("SELECT DISTINCT snap_provider p, snap_region r FROM compute_sessions WHERE snap_provider<>''", &[]) {
        let p = s.opt_str("p").unwrap_or("").to_string();
        let r = s.opt_str("r").unwrap_or("").to_string();
        let key = format!("{p}|{r}");
        if seen.insert(key) {
            // Keiner Vorlage zugeordnet: synthetische Vorlage aus der Sitzung reicht fuer den Treiber.
            if let Some(tpl) = db::q1("SELECT * FROM compute_sessions WHERE snap_provider=? AND snap_region=? ORDER BY created_at DESC LIMIT 1", &[&p, &r]) {
                let mut syn = Row::new();
                syn.insert("provider".into(), serde_json::json!(p));
                syn.insert("region".into(), serde_json::json!(r));
                syn.insert("extra".into(), serde_json::json!(tpl.opt_str("snap_extra").unwrap_or("{}")));
                pairs.push((p, r, syn));
            }
        }
    }
    // Gruppiert je Anbieter: erst alle Regionen-Listen einsammeln, dann EINMAL auswerten
    // (sonst zaehlt ein Durchlauf je Region mehrfach). Eigene Sperre je Anbieter (Setting).
    let mut by_provider: std::collections::BTreeMap<String, Vec<Row>> = Default::default();
    for (provider, _region, tpl) in &pairs {
        by_provider.entry(provider.clone()).or_default().push(tpl.clone());
    }
    for (provider, tpls) in &by_provider {
        if super::providers::api_key_of(provider).is_empty() && provider != "modal" {
            continue;
        }
        if !take_provider_lock(provider, crate::core::now_ts()) {
            continue; // anderer Knoten gleicht diesen Anbieter gerade ab
        }
        // Alle Regionen einsammeln. Zaehlen (orphan_seen/seen_count) und Waisen beenden NUR bei
        // vollstaendigen Listen; Uebernahmen sind auch mit Teillisten erlaubt (reconcile_listed
        // mit complete=false: Fund uebernehmen, nicht zaehlen, nicht beenden).
        let mut all: Vec<super::driver::InstanceInfo> = Vec::new();
        let mut failed_regions = 0usize;
        for tpl in tpls {
            let drv = sessions::driver_for(tpl, state);
            match drv.list().await {
                Ok(mut l) => all.append(&mut l),
                Err(_) => failed_regions += 1,
            }
        }
        let complete = failed_regions == 0;
        // Waise mit dem Treiber der Region beenden, aus der sie stammt: nach Region gruppieren ist im
        // Treiber nicht abbildbar (eine Liste je Region) – wir uebergeben je Instanz ihren Treiber-Index
        // ueber raw_status nicht; stattdessen: Bei Teilliste gar nicht beenden (sicher), bei vollstaendiger
        // Liste mit dem ersten Treiber (gleiche Zugangsdaten, Region im upstream_id kodiert wo noetig).
        let drv0 = sessions::driver_for(&tpls[0], state);
        sessions::reconcile_listed(provider, drv0.as_ref(), all, complete).await;
        release_provider_lock(provider);
    }
}
