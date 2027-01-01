//! Sitzungs-Lebenszyklus: Start (mit Reservierung), Status/Ephemeral, Stopp mit Bestätigung, Abgleich, Katalog-Route.
//!
//! Reihenfolge beim Start (Brief): `authenticate_check` → Body → Rechte (`key_state` mit Name `compute/<anbieter>/<gpu>`,
//! Geo/ZDR über `core::geo`) → Angebot (echter Preis) → `media_api::policies` → `media_api::reserve` mit echtem Preis →
//! `admit` → Guardrails → Anbieter. Erst ein bestätigter Start bucht; ein gescheiterter Start kostet nichts.
//! Geht die Start-Antwort verloren (`unknown`), wird ohne Instanz NICHTS gebucht; der Abgleich sucht nach der
//! Installations-Marke und bucht die gefundene Instanz ab ihrer Anbieter-Startzeit nach.
//! Beim Stopp wird so lange gebucht, bis der Anbieter den Endzustand bestätigt (`status` terminal) – erst dann
//! endet die Abrechnung; bis dahin gilt der letzte bekannte Preis weiter.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};

use super::billing;
use super::driver::{Driver, DriverError, InstanceInfo, InstState, StartSpec};
use super::providers;
use super::store;

/// Ergebnis eines Starts für die API.
pub struct StartOutcome {
    pub session_id: String,
    pub status: String,
    pub unknown: bool,
}

/// Sitzungs-ID + Marke erzeugen (Marke steht beim Anbieter im Namen/Label/Tag).
pub fn new_mark() -> (String, String) {
    let id = format!("cmp_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    let mark = format!("lr_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    (id, mark)
}

/// Start-Spezifikation aus einer Vorlage bauen (nur Admin-Werte, nie aus dem Request).
/// Die Umgebung kommt entschlüsselt aus `template_env` (Geheimnisse bleiben verschlüsselt in der DB).
pub fn spec_of_template(t: &Row, mark: &str, region: &str) -> StartSpec {
    let env: HashMap<String, String> = store::template_env(t);
    let ports = store::template_ports(t);
    let rgn = if region.trim().is_empty() { t.str("region").to_string() } else { region.trim().to_string() };
    let extra: HashMap<String, String> = serde_json::from_str::<Value>(t.str("extra"))
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
        .collect();
    // Anbieter-spezifischer Listenpreis aus der Vorlage (Modal/Cloud Run haben keinen Angebots-Endpunkt mit Preis).
    // Der Höchstpreis ist KEIN Preis – er wird nur als Obergrenze verwendet und nie als Angebotspreis gebucht.
    StartSpec {
        mark: mark.to_string(),
        gpu: t.str("gpu").to_string(),
        image: t.str("image").to_string(),
        command: t.str("command").to_string(),
        ports,
        disk_gb: t.opt_f64("disk_gb").unwrap_or(20.0),
        env,
        max_seconds: t.i64("max_seconds"),
        region: rgn,
        max_price_per_hour: t.opt_f64("max_price_per_hour").unwrap_or(0.0),
        extra,
    }
}

/// Geo/ZDR der Vorlage gegen die Pflichten des Aufrufers prüfen (fail-closed).
pub fn template_geo_ok(t: &Row, duties: &core::geo::Duties) -> Result<(), String> {
    let geo = t.opt_str("geo").filter(|s| !s.is_empty()).unwrap_or("global");
    if !core::geo::service_satisfies(duties, geo) {
        return Err(format!("Vorlage verletzt die Datenresidenz-Pflicht ({})", duties.label()));
    }
    if (duties.zdr() || core::endpoints::current().is_some_and(|ep| ep.zdr)) && t.i64("zdr") == 0 {
        return Err("Vorlage verspricht kein Zero Data Retention".to_string());
    }
    Ok(())
}

/// Treiber zu einer Vorlage beschaffen (mit dem Admin-Schlüssel, nie dem Nutzer-Key).
pub fn driver_for(t: &Row, _st: &crate::state::AppState) -> std::sync::Arc<dyn Driver> {
    providers::for_template(t, crate::net::public::client())
}

/// Snapshot der Verbindungsdaten in die Sitzung schreiben (Vorlage darf danach weg).
pub fn snapshot_into_session(sid: &str, t: &Row, spec: &StartSpec) {
    let env_enc = store::encrypt_env(&spec.env);
    let ports = crate::pyjson::dumps(&json!(spec.ports));
    let startup = t.opt_i64("startup_seconds").unwrap_or(900);
    let svc_env_name = t.opt_str("svc_key_env").filter(|v| !v.is_empty()).unwrap_or("LR_SESSION_KEY");
    db::ex(
        "UPDATE compute_sessions SET snap_provider=?, snap_gpu=?, snap_image=?, snap_command=?, snap_env_enc=?, \
         snap_ports=?, snap_disk_gb=?, snap_health_path=?, snap_max_seconds=?, snap_idle_seconds=?, snap_startup_seconds=?, snap_svc_key_env=?, snap_model=?, snap_extra=?, snap_region=?, snap_geo=?, snap_zdr=? \
         WHERE id=?",
        &[
            &t.str("provider"), &spec.gpu, &spec.image, &spec.command, &env_enc, &ports, &spec.disk_gb,
            &t.opt_str("health_path").unwrap_or("/health"), &spec.max_seconds, &t.i64("idle_seconds"), &startup, &svc_env_name,
            &t.opt_str("model").unwrap_or(""), &t.str("extra"), &spec.region, &t.opt_str("geo").unwrap_or(""), &t.i64("zdr"), &sid,
        ],
    );
}

/// Woher der Start kam: Endpoint, Projekt und Tags gelten für die ganze Sitzung.
#[derive(Default)]
pub struct StartCtx {
    pub endpoint: String,
    pub project: i64,
    pub tags: Vec<String>,
}

/// Laufende Sitzung starten. Der Aufrufer (`start::start`) hat authentifiziert, Rechte/Geo geprüft, das Angebot
/// mit echtem Preis geholt und reserviert. Hier: Sitzungszeile mit Snapshot + Sitzungs-Schlüssel, dann Anbieter.
#[allow(clippy::too_many_arguments)]
pub async fn start_session(
    st: &crate::state::AppState,
    user: &Row,
    key: &Row,
    template: &Row,
    region: &str,
    (offer_price, storage_rate, traffic_rate): (f64, f64, f64),
    from: &StartCtx,
) -> Result<StartOutcome, (u16, String)> {
    let (sid, mark) = new_mark();
    let mut spec = spec_of_template(template, &mark, region);
    // Zufälliger Dienst-Schlüssel je Sitzung: wird dem Dienst als Umgebungsvariable gegeben und vom Proxy
    // mitgesendet – der offene Port ist damit nicht anonym nutzbar.
    let svc_key = format!("cmpk_{}", uuid::Uuid::new_v4().simple());
    // Env-Name je Vorlage einstellbar (fuer vLLM z. B. VLLM_API_KEY – dort dokumentiert).
    let env_name = template.opt_str("svc_key_env").filter(|v| !v.is_empty()).unwrap_or("LR_SESSION_KEY").to_string();
    spec.env.insert(env_name.clone(), svc_key.clone());
    if env_name != "LR_SESSION_KEY" {
        spec.env.insert("LR_SESSION_KEY".to_string(), svc_key.clone());
    }
    let drv = driver_for(template, st);
    let now = core::now_ts();
    let expires = if template.i64("max_seconds") > 0 { Some(now + template.i64("max_seconds") as f64) } else { None };
    insert_session(&NewSession {
        sid: &sid,
        mark: &mark,
        user,
        key,
        template,
        price: offer_price,
        storage_rate,
        traffic_rate,
        now,
        expires,
    });
    snapshot_into_session(&sid, template, &spec);
    // Vor dem Anbieter-Aufruf: Legt der Client währenddessen auf, liefe die Sitzung sonst ohne Projekt und Tags.
    db::ex(
        "UPDATE compute_sessions SET svc_key_enc=?, endpoint_slug=?, project_id=?, tags=? WHERE id=?",
        &[&crate::security::encrypt(&svc_key), &from.endpoint, &from.project, &crate::pyjson::dumps(&json!(from.tags)), &sid],
    );
    // Start in eigener Task: Legt der Client auf, geht die Antwort nicht verloren – der Task setzt
    // upstream_id (oder failed) in die DB, auch ohne laufende Verbindung.
    let drv2 = drv.clone();
    let spec2 = spec.clone();
    let sid2 = sid.clone();
    let now2 = now;
    let handle = tokio::spawn(async move {
        match drv2.start(&spec2).await {
            Ok(started) => {
                if !started.ruleset_id.is_empty() {
                    db::ex("UPDATE compute_sessions SET ruleset_id=? WHERE id=?", &[&started.ruleset_id, &sid2]);
                }
                // Leere IDs NIE speichern (unklarer Start): upstream_id bleibt NULL, der Abgleich findet
                // die Instanz ueber die Marke und uebernimmt sie dann.
                if started.upstream_id.is_empty() {
                    // Status stopping/failed: normaler Stopp des Reapers uebernimmt (kein Einmal-stop hier).
                    return;
                }
                // Status pruefen: Wurde die Sitzung inzwischen failed/stopping, ID speichern und den
                // normalen Stopp (Reaper: Bestaetigung, Alarm, Buchung) laufen lassen.
                let cur = db::q1("SELECT status FROM compute_sessions WHERE id=?", &[&sid2]);
                let cur_status = cur.as_ref().map(|r| r.str("status").to_string()).unwrap_or_default();
                if matches!(cur_status.as_str(), "failed" | "stopping" | "stopped") {
                    db::ex("UPDATE compute_sessions SET upstream_id=? WHERE id=?", &[&started.upstream_id, &sid2]);
                    return;
                }
                let upd_price = started.price_per_hour.filter(|p| *p > 0.0).map(|p| cargo_price(p, offer_price));
                db::ex(
                    "UPDATE compute_sessions SET upstream_id=?, price_per_hour=COALESCE(?, price_per_hour), \
                     storage_per_hour=CASE WHEN ?>0 THEN ? ELSE storage_per_hour END, \
                     traffic_per_gb=CASE WHEN ?>0 THEN ? ELSE traffic_per_gb END, started_at=COALESCE(started_at, ?) \
                     WHERE id=? AND COALESCE(upstream_id,'')=''",
                    &[
                        &started.upstream_id, &upd_price, &started.storage_per_hour.unwrap_or(0.0), &started.storage_per_hour.unwrap_or(0.0),
                        &started.traffic_per_gb.unwrap_or(0.0), &started.traffic_per_gb.unwrap_or(0.0), &now2, &sid2,
                    ],
                );
            }
            Err(e) if e.ambiguous => {
                db::ex("UPDATE compute_sessions SET error=? WHERE id=? AND status='starting'", &[&e.message, &sid2]);
            }
            Err(e) => {
                // Fehlschlag als failed schließen, wenn keine ID bekannt ist; HTTP-Status des
                // Anbieters (falls vorhanden) in der Fehlermeldung erhalten statt pauschal 502.
                let (st_code, _) = map_driver_err(&e);
                db::ex(
                    "UPDATE compute_sessions SET status='failed', error=?, ended_at=? WHERE id=? AND COALESCE(upstream_id,'')=''",
                    &[&format!("HTTP {st_code}: {}", e.message), &now2, &sid2],
                );
            }
        }
    });
    let _ = handle.await;
    // Ergebnis aus der DB lesen (Task hat geschrieben, auch wenn der Client weg war).
    match store::session_by_id(&sid) {
        Some(s) => {
            let status = s.str("status").to_string();
            if status == "failed" {
                // HTTP-Status aus der gespeicherten Meldung („HTTP 401: …“) wiederherstellen.
                let msg = s.opt_str("error").unwrap_or("Start fehlgeschlagen").to_string();
                let code = msg.strip_prefix("HTTP ").and_then(|r| r.split(':').next()).and_then(|c| c.trim().parse::<u16>().ok()).unwrap_or(502);
                return Err((code, msg));
            }
            let unknown = s.opt_str("upstream_id").filter(|u| !u.is_empty()).is_none();
            Ok(StartOutcome { session_id: sid, status, unknown })
        }
        None => Err((500, "Sitzung konnte nicht angelegt werden".to_string())),
    }
}

/// Angebot mit echtem Preis holen (wird VOR der Reservierung gebraucht, damit die Schätzung stimmt).
pub async fn fetch_offer(
    _template: &Row,
    spec: &StartSpec,
    drv: &dyn Driver,
) -> Result<Option<(f64, f64, f64)>, DriverError> {
    let offers = drv.offers(&spec.gpu, &spec.region, spec.max_price_per_hour).await?;
    if let Some(o) = offers.iter().min_by(|a, b| a.price_per_hour.partial_cmp(&b.price_per_hour).unwrap_or(std::cmp::Ordering::Equal).then(a.rank.cmp(&b.rank)))
        && o.price_per_hour > 0.0
    {
        return Ok(Some((o.price_per_hour, o.storage_per_hour, o.traffic_per_gb)));
    }
    // Anbieter ohne Preis-API (Modal, Cloud Run): Preis aus der Vorlage.
    if let Some(p) = spec.extra.get("price_per_hour").and_then(|s| s.parse::<f64>().ok()).filter(|p| *p > 0.0)
        && (spec.max_price_per_hour <= 0.0 || p <= spec.max_price_per_hour)
    {
        return Ok(Some((p, 0.0, 0.0)));
    }
    Ok(None)
}

/// Anbieter-Preis (Start-Antwort) dem Angebots-Preis vorziehen, wenn er plausibel ist (nie unter dem Angebot senken,
/// ohne dass der Anbieter ihn so nennt – der Betreiber darf nie verlieren: wir nehmen das Maximum).
fn cargo_price(start_price: f64, offer_price: f64) -> f64 {
    start_price.max(offer_price.min(start_price * 1.5 + 1e-9)).max(start_price)
}

struct NewSession<'a> {
    sid: &'a str,
    mark: &'a str,
    user: &'a Row,
    key: &'a Row,
    template: &'a Row,
    price: f64,
    storage_rate: f64,
    traffic_rate: f64,
    now: f64,
    expires: Option<f64>,
}

#[allow(clippy::too_many_arguments)]
fn insert_session(n: &NewSession<'_>) {
    let (sid, mark, user, key, t, price, storage_rate, traffic_rate, now, expires) =
        (n.sid, n.mark, n.user, n.key, n.template, n.price, n.storage_rate, n.traffic_rate, n.now, n.expires);
    let model_slug = {
        let m = t.opt_str("model").unwrap_or("");
        if m.is_empty() { None } else { Some(m.to_string()) }
    };
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, price_per_hour, \
         storage_per_hour, traffic_per_gb, billed_seconds, last_activity, last_check, created_at, started_at, expires_at, model_slug) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid, &mark, &user.i64("id"), &key.i64("id"), &t.i64("id"), &t.str("provider"), &t.str("gpu"),
            &"starting", &price, &storage_rate, &traffic_rate, &0.0f64, &now, &now, &now, &now, &expires, &model_slug,
        ],
    );
}

/// Fehler eines Treibers auf eine API-Antwort abbilden.
pub fn map_driver_err(e: &DriverError) -> (u16, String) {
    match e.class.as_str() {
        "auth" => (502, format!("Anbieter lehnt den hinterlegten Schlüssel ab ({})", e.message)),
        "unknown_price" => (422, e.message.clone()),
        "unsupported" => (422, e.message.clone()),
        "unreachable" => (502, "Anbieter nicht erreichbar".to_string()),
        "timeout" => (504, "Anbieter-Aufruf zeitlich abgelaufen".to_string()),
        _ => (502, e.message.clone()),
    }
}

/// Stopps aller Sitzungen eines Nutzers ausloesen (z. B. vor der Nutzer-Loeschung).
pub fn request_stop_user(uid: i64, reason: &str) -> usize {
    db::ex_count(
        "UPDATE compute_sessions SET status='stopping', stop_reason=?, stop_attempts=stop_attempts+1, \
         stop_requested_at=COALESCE(stop_requested_at, ?) WHERE user_id=? AND status IN ('starting','running') AND deleted_at IS NULL",
        &[&reason, &core::now_ts(), &uid],
    )
}

/// Stopp auslösen (Nutzer, Admin-Not-Aus oder Reaper). Setzt Status auf `stopping` mit Grund und Versuchs-Zähler;
/// die eigentliche Bestätigung kommt vom Reaper/Status. Gibt false zurück, wenn die Sitzung schon beendet ist.
pub fn request_stop(s: &Row, reason: &str) -> bool {
    let n = db::ex_count(
        "UPDATE compute_sessions SET status='stopping', stop_reason=?, stop_attempts=stop_attempts+1, \
         stop_requested_at=COALESCE(stop_requested_at, ?) WHERE id=? AND status IN ('starting','running','stopping') AND deleted_at IS NULL",
        &[&reason, &core::now_ts(), &s.str("id")],
    );
    n > 0
}

/// Einen Stopp-Versuch ausführen und den Anbieter-Endzustand abfragen. Ok(true) = bestätigt beendet.
pub async fn attempt_stop(_st: &crate::state::AppState, s: &Row, drv: &dyn Driver) -> Result<bool, DriverError> {
    let upstream = s.opt_str("upstream_id").unwrap_or("");
    if upstream.is_empty() {
        return Ok(false);
    }
    match drv.stop(upstream).await {
        Ok(()) => {}
        Err(e) => return Err(e),
    }
    match drv.status(upstream).await {
        Ok(info) => {
            if info.state.terminal() {
                db::ex("UPDATE compute_sessions SET delete_done=1 WHERE id=?", &[&s.str("id")]);
                finalize_stop(s, &info.state);
                return Ok(true);
            }
            // Reset der 404-Zaehlung bei lebendem Status.
            if s.i64("stop_missing_count") > 0 {
                db::ex("UPDATE compute_sessions SET stop_missing_count=0 WHERE id=?", &[&s.str("id")]);
            }
            Ok(false)
        }
        Err(e) if e.status == Some(404) => {
            // 404 = beendet, aber erst nach ZWEITER Abfrage bestaetigen (ein einziger 404 kann ein
            // Routing-/Tippfehler-Artefakt sein; nach bestaetigtem Stopp ist die Instanz weg).
            let n = s.i64("stop_missing_count") + 1;
            db::ex("UPDATE compute_sessions SET stop_missing_count=? WHERE id=?", &[&n, &s.str("id")]);
            if n >= 2 {
                db::ex("UPDATE compute_sessions SET delete_done=1 WHERE id=?", &[&s.str("id")]);
                finalize_stop(s, &InstState::Exited);
                Ok(true)
            } else {
                Ok(false)
            }
        }
        Err(e) => Err(e),
    }
}

/// Sitzung nach bestätigtem Stopp abschließen: letzte Buchung, Katalog-Route entfernen, Endzeit setzen.
pub fn finalize_stop(s: &Row, _state: &InstState) {
    let now = core::now_ts();
    if let Some(fresh) = store::session_by_id(s.str("id")) {
        billing::final_bill(&fresh, now);
    }
    remove_catalog_route(s);
    db::ex(
        "UPDATE compute_sessions SET status='stopped', ended_at=COALESCE(ended_at, ?), error=NULL WHERE id=? AND status!='stopped'",
        &[&now, &s.str("id")],
    );
}

/// Abgleich: Alle Instanzen des Anbieters listen, unsere Marken zuordnen, unbekannte mit Marke stoppen (und melden).
/// Gibt die Zahl der gefundenen Waisen zurück. Fremde Instanzen (ohne unsere Marke) werden nie angefasst.
/// Abgleich EINMAL je Anbieter (alle Regionen gesammelt): Zaehlung je Durchlauf, nicht je Region.
/// Mindestzeiten: Waisen erst nach >=10 min (first_seen_at) beenden; frische Starts (<10 min) nicht zaehlen.
/// Gefundene Instanzen werden per bedingtem UPDATE (upstream_id leer) uebernommen – ein gefundener
/// Start kann nie mehr als failed markiert werden, waehrend er laeuft.
pub async fn reconcile_provider(_st: &crate::state::AppState, provider: &str, drv: &dyn Driver) -> usize {
    reconcile_listed(provider, drv, match drv.list().await { Ok(l) => l, Err(_) => return 0 }, true).await
}

/// Auswertung einer gesammelten Anbieter-Liste (ein Durchlauf = eine Zaehhlung).
/// `complete=false` (Teilliste): nur Uebernahmen, kein Zaehlen, kein Beenden.
pub async fn reconcile_listed(provider: &str, drv: &dyn Driver, listed: Vec<InstanceInfo>, complete: bool) -> usize {
    let prefix = store::mark_prefix();
    let now = core::now_ts();
    let sessions: Vec<Row> = store::active_sessions().into_iter().filter(|x| x.str("provider") == provider).collect();
    let mut seen_ids: std::collections::HashSet<String> = Default::default();
    let mut orphans = 0usize;
    for inst in &listed {
        if inst.upstream_id.is_empty() {
            continue;
        }
        if inst.state.terminal() {
            // Beendete Instanz unserer Marke trotzdem loeschen (Platte) – nur wenn sie uns gehoert.
            if inst.mark.starts_with(&prefix) {
                let _ = drv.stop(&inst.upstream_id).await;
            }
            continue;
        }
        seen_ids.insert(inst.upstream_id.clone());
        if !inst.mark.starts_with(&prefix) {
            continue;
        }
        let sess = sessions.iter().find(|s| {
            s.opt_str("upstream_id").filter(|u| !u.is_empty()) == Some(inst.upstream_id.as_str())
                || {
                    let raw = inst.mark.strip_prefix(&prefix).unwrap_or("");
                    !raw.is_empty() && (s.str("mark") == raw || s.str("mark") == inst.mark.as_str())
                }
        });
        match sess {
            Some(s) => {
                if s.opt_str("upstream_id").filter(|u| !u.is_empty()).is_none() {
                    // Per bedingtem UPDATE uebernehmen: Nur wenn upstream_id noch leer ist.
                    // Schlaegt das fehl, hat sie bereits eine ID (oder ist beendet) – nichts tun.
                    let start_ts = inst.started_at.filter(|t| *t > 0.0).unwrap_or(now);
                    let n = db::ex_count(
                        "UPDATE compute_sessions SET upstream_id=?, price_per_hour=COALESCE(price_per_hour, ?), \
                         started_at=?, orphan_seen=0 WHERE id=? AND COALESCE(upstream_id,'')=''",
                        &[&inst.upstream_id, &inst.price_per_hour, &start_ts, &s.str("id")],
                    );
                    if n > 0 {
                        if let Some(fresh) = store::session_by_id(s.str("id")) {
                            billing::bill_due(&fresh, now);
                        }
                        tracing::info!("compute: Sitzung {} per Abgleich uebernommen ({})", s.str("id"), provider);
                    }
                }
            }
            None => {
                let mark = inst.mark.clone();
                let seen = db::q1("SELECT seen_count, first_seen_at FROM compute_orphans WHERE provider=? AND upstream_id=?", &[&provider, &inst.upstream_id]);
                match seen {
                    None => {
                        db::ex(
                            "INSERT INTO compute_orphans(provider, upstream_id, mark, action, seen_count, first_seen_at, created_at) VALUES(?,?,?,?,1,?,?)",
                            &[&provider, &inst.upstream_id, &mark, &"reported", &now, &now],
                        );
                        db::audit("compute_orphan_reported", json!({"provider": provider, "upstream_id": inst.upstream_id, "mark": mark}), None);
                        orphans += 1;
                    }
                    Some(_r) if !complete => {
                        // Teilliste: nur melden (kein Zaehlen, kein Beenden).
                        orphans += 1;
                    }
                    Some(r) => {
                        let count = r.i64("seen_count") + 1;
                        let first_seen = r.opt_f64("first_seen_at").unwrap_or(now);
                        db::ex(
                            "UPDATE compute_orphans SET seen_count=?, action=? WHERE provider=? AND upstream_id=?",
                            &[&count, &"stop", &provider, &inst.upstream_id],
                        );
                        // Erst nach zwei Abgleichen UND >=10 min beenden.
                        if count >= 2 && now - first_seen >= 600.0 {
                            let _ = drv.stop(&inst.upstream_id).await;
                            db::audit("compute_orphan_stop", json!({"provider": provider, "upstream_id": inst.upstream_id, "mark": mark}), None);
                            orphans += 1;
                        }
                    }
                }
            }
        }
    }
    if !complete {
        return orphans;
    }
    // Sitzungen ohne Fund zaehlen – ABER frische Starts (<10 min) nicht, und nur per bedingtem
    // UPDATE mit upstream_id leer (gefunden-zwischenzeitlich kann so nie failed werden).
    for s in &sessions {
        let has_up = s.opt_str("upstream_id").filter(|u| !u.is_empty()).is_some();
        if has_up || seen_ids.contains(s.str("mark")) {
            continue;
        }
        let created = s.opt_f64("created_at").unwrap_or(now);
        if now - created < 600.0 {
            continue; // frischer Start: Abgleich darf ihn noch nicht zaehlen
        }
        let n = s.i64("orphan_seen") + 1;
        db::ex("UPDATE compute_sessions SET orphan_seen=? WHERE id=? AND COALESCE(upstream_id,'')=''", &[&n, &s.str("id")]);
        if n >= 3 {
            let upd = db::ex_count(
                "UPDATE compute_sessions SET status='failed', ended_at=COALESCE(ended_at, ?), \
                 error='Instanz beim Anbieter nie angekommen (Start unklar, Abgleich ohne Fund)' \
                 WHERE id=? AND COALESCE(upstream_id,'')=''",
                &[&now, &s.str("id")],
            );
            if upd > 0 {
                remove_catalog_route(s);
            }
        }
    }
    orphans
}

pub fn ensure_catalog_route(s: &Row, endpoint_url: &str) -> Option<i64> {
    let slug = s.opt_str("model_slug").filter(|m| !m.is_empty())?;
    let model = core::models::resolve_model(slug).map(|(m, _)| m)?;
    // Privat an den Sitzungsinhaber binden: `owner_user_id` macht die Route fuer andere unsichtbar
    // (core::routing filtert, PUBLIC_USAGE schliesst sie aus Statistiken aus) – niemand nutzt die
    // Sitzung auf Kosten des Inhabers.
    let pname = format!("compute-{}", s.str("id"));
    let pid = match db::q1("SELECT id FROM providers WHERE name=?", &[&pname]) {
        Some(r) => r.i64("id"),
        None => {
            let svc_key = session_svc_key(s);
            // Dienst-Schluessel VERSCHLUESSELT als api_key_enc (nie Klartext in extra_headers).
            let mut kw = db::Row::new();
            kw.insert("name".into(), json!(pname));
            kw.insert("label".into(), json!(format!("Compute ({})", s.str("id"))));
            kw.insert("type".into(), json!("openai"));
            kw.insert("base_url".into(), json!(endpoint_url));
            kw.insert("owner_user_id".into(), json!(s.i64("user_id")));
            kw.insert("enabled".into(), json!(1));
            // Zusage der Vorlage: Ohne sie gälte der Dienst als `global` und wäre an EU- und ZDR-Endpoints gesperrt.
            if let Some(geo) = s.opt_str("snap_geo").filter(|g| !g.is_empty() && *g != "global") {
                kw.insert("geo".into(), json!(geo));
            }
            kw.insert("zdr".into(), json!(s.i64("snap_zdr")));
            kw.insert("created_at".into(), json!(core::now_ts()));
            if !svc_key.is_empty() {
                kw.insert("api_key_enc".into(), json!(crate::security::encrypt(&svc_key)));
            }
            let (sql, vals) = provider_insert_sql(&kw);
            let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
            db::ex(&sql, &refs)
        }
    };
    if pid <= 0 {
        return None;
    }
    // Modellname fuer den Dienst: aus der Vorlage (`snap_model`/Modell-Slug) oder per /v1/models des Dienstes.
    let upstream_model = s.opt_str("snap_model").filter(|m| !m.is_empty()).unwrap_or(slug);
    if let Some(r) = db::q1("SELECT id FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&model.i64("id"), &pid, &upstream_model]) {
        db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&r.i64("id")]);
        return Some(r.i64("id"));
    }
    let rid = db::ex(
        "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, context_length, enabled) VALUES(?,?,?,?,?,?,?)",
        &[&model.i64("id"), &pid, &upstream_model, &0.0f64, &0.0f64, &model.opt_i64("context_length"), &1i64],
    );
    if rid > 0 {
        db::ex("UPDATE compute_sessions SET route_id=? WHERE id=?", &[&rid, &s.str("id")]);
        Some(rid)
    } else {
        None
    }
}

/// INSERT-Statement fuer eine providers-Zeile (nur vorhandene Schluessel, wie usage_insert).
fn provider_insert_sql(kw: &db::Row) -> (String, Vec<rusqlite::types::Value>) {
    let mut cols: Vec<&str> = kw.keys().map(String::as_str).collect();
    cols.sort_unstable();
    let vals: Vec<rusqlite::types::Value> = cols
        .iter()
        .map(|c| match kw.get(*c).unwrap_or(&serde_json::Value::Null) {
            serde_json::Value::Null => rusqlite::types::Value::Null,
            serde_json::Value::Bool(b) => rusqlite::types::Value::Integer(*b as i64),
            serde_json::Value::Number(n) => n.as_i64().map(rusqlite::types::Value::Integer).unwrap_or_else(|| rusqlite::types::Value::Real(n.as_f64().unwrap_or(0.0))),
            serde_json::Value::String(v) => rusqlite::types::Value::Text(v.clone()),
            other => rusqlite::types::Value::Text(other.to_string()),
        })
        .collect();
    (format!("INSERT INTO providers({}) VALUES({})", cols.join(","), vec!["?"; cols.len()].join(",")), vals)
}

/// Entschluesselter Sitzungs-Schluessel (fuer Proxy-Header; nie an Clients).
pub fn session_svc_key(s: &Row) -> String {
    let enc = s.opt_str("svc_key_enc").unwrap_or("");
    if enc.is_empty() {
        return String::new();
    }
    crate::security::decrypt(Some(enc))
}

/// Katalog-Route einer Sitzung beim Stopp entfernen: Route loeschen und die eigens angelegte
/// Anbieter-Zeile (`compute-<sitzungs-id>`) gleich mit entfernen, damit nichts zurueckbleibt.
pub fn remove_catalog_route(s: &Row) {
    if let Some(rid) = s.opt_i64("route_id").filter(|r| *r > 0) {
        db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
    }
    let pname = format!("compute-{}", s.str("id"));
    if let Some(p) = db::q1("SELECT id FROM providers WHERE name=?", &[&pname]) {
        db::ex("DELETE FROM routes WHERE provider_id=?", &[&p.i64("id")]);
        db::ex("DELETE FROM providers WHERE id=?", &[&p.i64("id")]);
    }
}

/// Treiber aus dem Snapshot der Sitzung (Vorlage darf geloescht sein – der Stopp muss trotzdem gehen).
pub fn driver_for_session(_st: &crate::state::AppState, s: &Row) -> Option<std::sync::Arc<dyn Driver>> {
    if s.i64("external") != 0 {
        return None; // beendet das Modul, das sie gemeldet hat (`colab::tick`, `external::reconcile_external`)
    }
    let mut extra: std::collections::HashMap<String, String> = serde_json::from_str::<Value>(s.opt_str("snap_extra").unwrap_or("{}"))
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
        .collect();
    if let Some(r) = s.opt_str("ruleset_id").filter(|r| !r.is_empty()) {
        extra.insert("ruleset_id".to_string(), r.to_string());
    }
    let provider = {
        let p = s.opt_str("snap_provider").filter(|v| !v.is_empty()).unwrap_or_else(|| s.str("provider"));
        p.to_string()
    };
    let mut creds = providers::Creds { api_key: providers::api_key_of(&provider), base: super::http::base(&provider), extra };
    for key in ["project", "region", "workspace_id", "ssh_key_name", "workspace", "app", "function", "label", "endpoint_id"] {
        if !creds.extra.contains_key(key) {
            let v = db::get_setting(&format!("compute_{provider}_{key}"));
            if !v.trim().is_empty() {
                creds.extra.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    Some(providers::build(&provider, creds, crate::net::public::client()))
}

/// Start-Spezifikation aus dem Snapshot einer Sitzung (fuer Health/Endpoint ohne Vorlage).
pub fn spec_of_session(s: &Row) -> StartSpec {
    let env_plain = crate::security::decrypt(Some(s.opt_str("snap_env_enc").unwrap_or("")));
    let env: std::collections::HashMap<String, String> = serde_json::from_str::<Value>(&env_plain)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| v.as_str().map(|x| (k, x.to_string())))
        .collect();
    let extra: std::collections::HashMap<String, String> = serde_json::from_str::<Value>(s.opt_str("snap_extra").unwrap_or("{}"))
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
        .collect();
    StartSpec {
        mark: s.str("mark").to_string(),
        gpu: s.opt_str("snap_gpu").filter(|v| !v.is_empty()).unwrap_or_else(|| s.str("gpu")).to_string(),
        image: s.opt_str("snap_image").unwrap_or("").to_string(),
        command: s.opt_str("snap_command").unwrap_or("").to_string(),
        ports: store::str_list(s.opt_str("snap_ports")).iter().filter_map(|x| x.parse::<u16>().ok()).collect(),
        disk_gb: s.opt_f64("snap_disk_gb").unwrap_or(0.0),
        env,
        max_seconds: s.opt_i64("snap_max_seconds").unwrap_or(0),
        region: s.opt_str("snap_region").unwrap_or("").to_string(),
        max_price_per_hour: 0.0,
        extra,
    }
}
