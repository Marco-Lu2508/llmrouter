//! Colab-Runtimes über den MCP-Weg verfolgen (Aggregator und Direktweg).
//!
//! Werkzeug-Formen nach der Colab-MCP-Doku (`create_runtime` mit
//! `runtime.runtimeSpec.{variant,accelerator,shape}`, `delete_runtime/`
//! `get_runtime` mit `name`, `allowMissing` beim Löschen).
//! (`colaboratory.googleapis.com`, Werkzeuge `create_runtime`,
//! `delete_runtime`, `list_runtimes`, `execute_code`, `create_session`, …).
//! Ein normaler MCP-Server mit OAuth (Vorlage in `mcpx/presets.rs`).
//!
//! Beobachtung: Aufrufe über den Aggregator (`aggregate::call` nach Erfolg)
//! UND über den Direktweg (`gw_mcp::mcp_proxy` nach Erfolg) werden hierher
//! gemeldet, wenn die Serveradresse auf `colaboratory.googleapis.com` zeigt
//! (`mcp_colab_host`-Einstellung überschreibt den Host für Tests).
//! - `create_runtime` erfolgreich → `compute::external::register_external`
//!   (Nutzer, Key, Runtime-Name `runtimes/{id}`, Beschleuniger/Form aus der
//!   Antwort), `delete_runtime` → `external_stop`, alle anderen Aufrufe mit
//!   dieser Runtime → `external_activity`. `list_runtimes` gleicht ab:
//!   fehlende enden, unbekannte werden NICHT übernommen.
//! - Compute Units: Die Doku nennt keinen Preis je Stunde. Admin-Tabelle
//!   `mcpx_colab_rates` („CU je Stunde“) + Kurs `mcp_colab_usd_per_unit` (USD je
//!   CU). Eigenes Konto (`oauth_user`/`byot`): nur verfolgen, 0 $ buchen, Units
//!   anzeigen (`track`). Gemeinsames Konto (`oauth_org`): ohne hinterlegten
//!   Kurs `create_runtime` VOR dem Aufruf ablehnen (`precheck`), sonst Budget
//!   wie bei anderen Sitzungen reservieren und laufend buchen (`bill`).
//! - Hard-Stop: Leerlauf, Höchstdauer, Budget-Ende, Sperre → `delete_runtime`
//!   über den MCP-Server mit den gespeicherten Zugangsdaten der Verbindung
//!   (nicht nur DB-Endzustand). Bei Fehlschlag wiederholen, weiter buchen,
//!   nach drei Versuchen Alarm. BYOT-Token liegen nicht gespeichert vor: dort
//!   kann nicht hart gestoppt werden; das wird angezeigt und nach der
//!   Höchstdauer gemeldet. Nur Runtimes, die über den Router gestartet
//!   wurden, werden je gestoppt.

use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::ext::compute::billing as cbilling;
use crate::ext::compute::external;
use crate::ext::compute::store as cstore;
use crate::ext::mcpx::upstream;
use crate::state::AppState;

/// Standard-Host des Colab-MCP-Servers (aus der Doku).
pub const COLAB_HOST: &str = "colaboratory.googleapis.com";
/// Höchstdauer einer verfolgten Runtime, wenn nichts anderes gesetzt ist (Sekunden).
pub const DEFAULT_MAX_SECONDS: i64 = 4 * 3600;
/// Leerlauf, nach dem hart gestoppt wird (Sekunden), Einstellung `mcp_colab_idle_seconds`.
pub const DEFAULT_IDLE_SECONDS: i64 = 1800;

/// Colab-Host (für Tests einstellbar über `mcp_colab_host`).
pub fn colab_host() -> String {
    let h = crate::db::get_setting("mcp_colab_host").trim().to_string();
    if h.is_empty() { COLAB_HOST.to_string() } else { h }
}

/// Zeigt die Serveradresse auf den Colab-Host?
pub fn is_colab_server(srv: &Row) -> bool {
    let url = srv.str("url");
    let Ok(u) = url::Url::parse(url) else { return false };
    u.host_str() == Some(colab_host().as_str())
}

fn idle_seconds() -> i64 {
    crate::db::get_setting("mcp_colab_idle_seconds").trim().parse::<i64>().ok().filter(|v| *v > 0).unwrap_or(DEFAULT_IDLE_SECONDS)
}

/// Abstand der get_runtime-Probe bei gebuchten Sitzungen (Sekunden).
pub const PROBE_SECONDS: f64 = 300.0;

/// Gemeinsames Konto? (oauth_org — alle anderen Modi sind eigenes Konto.)
pub fn shared_mode(srv: &Row) -> bool {
    crate::ext::mcpx::credentials::mode_of(srv) == "oauth_org"
}

/// Gemeinsamer Leser: JSON aus structuredContent oder aus content[].text.
pub fn payload_of(result: &Value) -> Option<Value> {
    if let Some(sc) = result.get("structuredContent")
        && sc.is_object() { return Some(sc.clone()); }
    if let Some(arr) = result.get("content").and_then(Value::as_array) {
        for it in arr {
            if let Some(t) = it.get("text").and_then(Value::as_str)
                && let Ok(v) = serde_json::from_str::<Value>(t)
                    && v.is_object() { return Some(v); }
        }
    }
    if result.is_object() && (result.get("name").is_some() || result.get("runtimes").is_some()) {
        return Some(result.clone());
    }
    None
}

/// Beschleuniger/Form (Rate-Schlüssel) aus einem create_runtime-Argument/Ergebnis
/// lesen (Doku: `runtime.runtimeSpec.{accelerator,shape|variant}`).
fn rate_key(v: &Value) -> (String, String) {
    let nested = v.get("runtime").and_then(|r| r.get("runtimeSpec")).filter(|x| x.is_object()).cloned();
    let spec = v.get("runtimeSpec").filter(|x| x.is_object()).cloned().or(nested).unwrap_or(Value::Null);
    let grab = |o: &Value, keys: &[&str]| -> String {
        for k in keys {
            if let Some(s) = o.get(*k).and_then(Value::as_str).filter(|x| !x.trim().is_empty()) {
                return s.trim().to_string();
            }
        }
        String::new()
    };
    let acc = {
        let a = grab(v, &["accelerator", "acc", "gpu", "acceleratorType"]);
        if a.is_empty() { grab(&spec, &["accelerator", "acc", "gpu", "acceleratorType", "variant"]) } else { a }
    };
    let form = {
        let f = grab(v, &["form", "shape", "machineType"]);
        if f.is_empty() { grab(&spec, &["form", "shape", "machineType"]) } else { f }
    };
    (acc, form)
}

/// Runtime-Name aus einem Ergebnis/Aufruf lesen (`runtimes/{id}`).
fn runtime_name(v: &Value) -> String {
    if let Some(s) = v.get("name").and_then(Value::as_str).filter(|x| x.starts_with("runtimes/")) {
        return s.trim().to_string();
    }
    if let Some(s) = v.get("runtime").and_then(Value::as_str).filter(|x| x.starts_with("runtimes/")) {
        return s.trim().to_string();
    }
    // `structuredContent` oder Text-JSON trägt oft das rohe Ergebnis.
    if let Some(inner) = v.get("structuredContent") {
        let n = runtime_name(inner);
        if !n.is_empty() { return n; }
    }
    if let Some(pl) = payload_of(v)
        && let Some(s2) = pl.get("name").and_then(Value::as_str).filter(|x| x.starts_with("runtimes/")) {
            return s2.trim().to_string();
        }
    String::new()
}

/// Alle Runtimes, die ein Aufruf nennt – in jedem Feld und jeder Tiefe, auch als voller Name oder `runtimes/{id}/sessions/{sid}`.
/// Nur der Programmtext von `execute_code` zählt nicht.
fn runtimes_in(args: &Value) -> Vec<String> {
    fn walk(v: &Value, top: bool, out: &mut Vec<String>) {
        match v {
            // `runtimes/eigene/../fremde` und kodierte Trenner: ein Name, der niemandem gehört.
            Value::String(s) if s.contains("runtimes/") && (s.contains("..") || s.contains('%')) => out.push("runtimes/".into()),
            Value::String(s) => {
                for part in s.split("runtimes/").skip(1) {
                    let id: String = part.trim_start().chars().take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '?' | '#' | ':')).collect();
                    if !id.is_empty() {
                        out.push(format!("runtimes/{id}"));
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, false, out)),
            Value::Object(m) => m.iter().filter(|(k, _)| !(top && *k == "code")).for_each(|(_, x)| walk(x, false, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(args, true, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Runtime eines Aufrufs für die Verfolgung (leer, wenn keine genannt ist).
fn runtime_of_params(params: &Value) -> String {
    runtimes_in(params).into_iter().next().unwrap_or_default()
}

/// Besitzt dieser Nutzer diese Runtime auf diesem Server (gemeinsames Konto)?
fn owns_runtime(server_id: i64, user_id: i64, runtime: &str) -> bool {
    db::q1(
        "SELECT 1 FROM mcpx_colab_sessions cs JOIN compute_sessions s ON s.id=cs.session_id WHERE cs.server_id=? AND cs.runtime=? AND cs.user_id=? AND s.status IN ('starting','running','stopping')",
        &[&server_id, &runtime.to_string(), &user_id],
    ).is_some()
}

/// Aufruf vor dem Senden prüfen: Beim gemeinsamen Konto (oauth_org) nur eigene
/// Runtimes (sonst 404), ohne Kurs create_runtime ablehnen. Eigene Konten laufen.
pub fn precheck(srv: &Row, user: &Row, tool: &str, args: &Value) -> Result<(), (u16, String)> {
    if !is_colab_server(srv) {
        return Ok(());
    }
    if shared_mode(srv) {
        if tool != "create_runtime" && tool != "list_runtimes" && tool != "list_runtime_specs" && tool != "get_subscription" {
            // Ohne erkennbare Runtime wird abgelehnt: Sonst käme ein Aufruf an eine fremde durch, sobald ihr Name woanders steht.
            let named = runtimes_in(args);
            if named.is_empty() || named.iter().any(|rt| !owns_runtime(srv.i64("id"), user.i64("id"), rt)) {
                return Err((404, "Runtime nicht gefunden".into()));
            }
        }
        if tool == "create_runtime" {
            let (acc, form) = rate_key(args);
            if super::units_for(&acc, &form).is_none() || super::usd_per_unit().is_none() {
                return Err((402, "Colab-Runtime ohne hinterlegten Preis (CU je Stunde / USD-Kurs) kann nicht gestartet werden – der Admin muss die Colab-Preise hinterlegen".into()));
            }
        }
    }
    Ok(())
}

/// EIN Tor vor jedem Colab-Aufruf (beide Wege): Besitz + Kurs + Reservierung.
/// Der Wächter lebt, bis der Aufrufer ihn nach dem Eintragen fallen lässt.
pub fn admit(
    srv: &Row,
    user: &Row,
    key: &Row,
    tool: &str,
    args: &Value,
) -> Result<Option<crate::media_api::bill::ReserveGuard>, (u16, String)> {
    if !is_colab_server(srv) {
        return Ok(None);
    }
    if tool == "create_runtime" && crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        // Die Runtime liefe weiter, wenn der Sub-Key abgelaufen oder widerrufen ist.
        return Err((403, "Ephemeral Keys dürfen keine Colab-Runtime starten".into()));
    }
    if !shared_mode(srv) {
        return Ok(None);
    }
    precheck(srv, user, tool, args)?;
    if tool == "create_runtime" {
        let (acc, form) = rate_key(args);
        let (Some(u), Some(r)) = (super::units_for(&acc, &form), super::usd_per_unit()) else {
            return Err((402, "Colab-Runtime ohne hinterlegten Preis (CU je Stunde / USD-Kurs) kann nicht gestartet werden – der Admin muss die Colab-Preise hinterlegen".into()));
        };
        let est = u * r * DEFAULT_MAX_SECONDS as f64 / 3600.0;
        let (ok, why, guard) = crate::media_api::reserve(user, key, est);
        if !ok {
            return Err((429, crate::brand::msg(&why)));
        }
        return Ok(guard);
    }
    Ok(None)
}

/// Verbindung zur registrierten Sitzung (über Server + Runtime-Name).
fn by_runtime(server_id: i64, runtime: &str) -> Option<Row> {
    db::q1(
        "SELECT cs.* FROM mcpx_colab_sessions cs JOIN compute_sessions s ON s.id=cs.session_id WHERE cs.server_id=? AND cs.runtime=? AND s.status IN ('starting','running','stopping') ORDER BY cs.created_at DESC LIMIT 1",
        &[&server_id, &runtime.to_string()],
    )
}

fn session_row(session_id: &str) -> Option<Row> {
    cstore::session_by_id(session_id)
}

/// Gemeinsames Konto: Der Router vergibt den Namen der neuen Runtime selbst. So ist sie auch dann erfassbar, wenn die
/// Antwort ausbleibt (`DEADLINE_EXCEEDED`: Google baut sie weiter auf, sie kostet).
pub fn prepare_args(srv: &Row, user: &Row, tool: &str, args: &mut Value) {
    if tool != "create_runtime" || !is_colab_server(srv) || !shared_mode(srv) {
        return;
    }
    let Some(o) = args.as_object_mut() else { return };
    let given = |o: &serde_json::Map<String, Value>, k: &str| o.get(k).and_then(Value::as_str).filter(|v| !v.trim().is_empty()).map(str::to_string);
    let request = given(o, "requestId").unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if given(o, "runtimeId").is_none() {
        // Aus der Request-ID abgeleitet: Eine Wiederholung bleibt derselbe Aufruf.
        let h = crate::security::hash_key(&format!("colab-runtime|{}|{request}", user.i64("id")));
        let hex: String = h.chars().filter(char::is_ascii_hexdigit).take(20).collect::<String>().to_lowercase();
        o.insert("runtimeId".into(), Value::from(format!("lr-{hex}a")));
    }
    o.insert("requestId".into(), Value::from(request));
}

/// Fehlgeschlagener Aufruf: Ist beim gemeinsamen Konto offen, ob die Runtime entsteht, wird sie eingetragen. Gibt es sie
/// nicht, beendet die Prüfung alle fünf Minuten die Sitzung wieder.
pub fn on_failure(srv: &Row, user: &Row, key: &Row, tool: &str, args: &Value, why: &str) {
    let refused = ["FAILED_PRECONDITION", "INVALID_ARGUMENT", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "UNAUTHENTICATED", "ALREADY_EXISTS"];
    if tool != "create_runtime" || !is_colab_server(srv) || !shared_mode(srv) || refused.iter().any(|r| why.contains(r)) {
        return;
    }
    if let Some(id) = args.get("runtimeId").and_then(Value::as_str) {
        on_success(srv, user, key, tool, args, &serde_json::json!({"name": format!("runtimes/{id}")}));
    }
}

/// Gemeinsames Konto: `list_runtimes` zeigt nur eigene Runtimes. Die Antwort enthält Zugangs-Tokens.
pub fn filter_result(srv: &Row, user: &Row, tool: &str, result: &mut Value) {
    if tool != "list_runtimes" || !is_colab_server(srv) || !shared_mode(srv) {
        return;
    }
    let own: Vec<Value> = payload_of(result)
        .and_then(|p| p.get("runtimes").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| owns_runtime(srv.i64("id"), user.i64("id"), r.get("name").and_then(Value::as_str).unwrap_or("")))
        .collect();
    let v = serde_json::json!({"runtimes": own});
    *result = serde_json::json!({"content": [{"type": "text", "text": v.to_string()}], "structuredContent": v});
}

/// Erfolgreicher Aufruf nachverfolgen (Aggregator und Direktweg).
/// `result` = Werkzeug-Ergebnis (CallToolResult), `args` = Aufruf-Argumente.
pub fn on_success(srv: &Row, user: &Row, key: &Row, tool: &str, args: &Value, result: &Value) {
    if !is_colab_server(srv) {
        return;
    }
    let srv_id = srv.i64("id");
    match tool {
        "create_runtime" => {
            let runtime = {
                let n = runtime_name(result);
                if !n.is_empty() { n } else if let Some(idv) = result.get("id").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()) {
                    format!("runtimes/{idv}")
                } else { String::new() }
            };
            if runtime.is_empty() {
                // Name nicht erkennbar: beim nächsten list_runtimes-Abgleich wird
                // die neue Laufzeit bestimmt (dort nur eigene). Hier nichts erfinden.
                tracing::warn!("colab create_runtime ohne erkennbaren Runtime-Namen (server={srv_id})");
                if shared_mode(srv) {
                    crate::ext::v3::alerts::emit(
                        "colab.create_unnamed".into(),
                        "critical".into(),
                        format!("Colab-Server {srv_id}: create_runtime ohne erkennbaren Runtime-Namen – Laufzeit nicht erfassbar (nächster list_runtimes-Abgleich entscheidet)"),
                    );
                }
                return;
            }
            if by_runtime(srv_id, &runtime).is_some() { return; }
            // Rate-Schlüssel: Antwort gewinnt, sonst die Argumente.
            let (mut acc, mut form) = rate_key(result);
            if acc.is_empty() { let k = rate_key(args); acc = k.0; form = k.1; }
            let mode = crate::ext::mcpx::credentials::mode_of(srv);
            let own = !shared_mode(srv);
            let (units, rate, hard) = if own {
                // Eigenes Konto: Units anzeigen (falls hinterlegt), 0 $ buchen.
                (super::units_for(&acc, &form).unwrap_or(0.0), 0.0, mode != "byot")
            } else {
                let u = super::units_for(&acc, &form).unwrap_or(0.0);
                let r = super::usd_per_unit().unwrap_or(0.0);
                if u <= 0.0 || r <= 0.0 {
                    tracing::error!("colab create_runtime ohne Preis trotz admit (server={srv_id} runtime={runtime} acc={acc} form={form})");
                    crate::ext::v3::alerts::emit(
                        "colab.create_unpriced".into(),
                        "critical".into(),
                        format!("Colab-Runtime {runtime} wurde ohne hinterlegten Preis gestartet – Abrechnung fehlt"),
                    );
                    return;
                }
                (u, r, true)
            };
            let spec = external::ExternalSpec {
                user_id: user.i64("id"),
                key_id: Some(key.i64("id")),
                provider_label: "colab".to_string(),
                gpu_label: if acc.is_empty() { "colab".to_string() } else { acc.clone() },
                external_ref: runtime.clone(),
                units_per_hour: units,
                unit_rate: rate,
                max_seconds: DEFAULT_MAX_SECONDS,
            };
            let sid = match external::register_external(&spec) {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!("colab register_external fehlgeschlagen (server={srv_id} runtime={runtime}): {e}");
                    crate::ext::v3::alerts::emit(
                        "colab.register_failed".into(),
                        "critical".into(),
                        format!("Colab-Runtime {runtime} konnte nicht eingetragen werden ({e}) – Abrechnung fehlt"),
                    );
                    return;
                }
            };
            let now = db::now();
            // Snapshot für den Hard-Stop (Idle/Höchstdauer/Budget/Sperre).
            db::ex(
                "UPDATE compute_sessions SET snap_provider=? WHERE id=?",
                &[&format!("mcp:{srv_id}"), &sid],
            );
            // Höchstdauer über expires_at ist im Spec gesetzt; Idle-Snapshot:
            let idle_v = idle_seconds();
            db::ex(
                "UPDATE compute_sessions SET snap_idle_seconds=? WHERE id=?",
                &[&idle_v, &sid],
            );
            let mode_s = if own { "track".to_string() } else { "bill".to_string() };
            let hard_v = i64::from(hard);
            let u_id = user.i64("id");
            let k_id = key.i64("id");
            db::ex(
                "INSERT OR REPLACE INTO mcpx_colab_sessions(session_id,user_id,key_id,server_id,runtime,mode,hard_stop,stop_attempts,alarm_sent,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                &[&sid, &u_id, &k_id, &srv_id, &runtime, &mode_s, &hard_v, &0i64, &0i64, &now, &now],
            );
        }
        "delete_runtime" => {
            let runtime = runtime_of_params(args);
            let runtime = if runtime.is_empty() { runtime_name(result) } else { runtime };
            if let Some(cs) = by_runtime(srv_id, &runtime)
                && cs.i64("user_id") == user.i64("id") {
                    external::external_stop(cs.str("session_id"), "user");
                    db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&cs.str("session_id")]);
                }
        }
        "list_runtimes" => {
            reconcile_list(srv, user, result);
        }
        _ => {
            let runtime = runtime_of_params(args);
            if let Some(cs) = by_runtime(srv_id, &runtime) {
                external::external_activity(cs.str("session_id"));
                db::ex("UPDATE mcpx_colab_sessions SET updated_at=? WHERE session_id=?", &[&db::now(), &cs.str("session_id")]);
            }
        }
    }
}

/// `list_runtimes`-Abgleich: nur eigene Sitzungen des Aufrufers enden, wenn
/// sie fehlen. Unbekannte werden NICHT übernommen. Unlesbare Antwort
/// (kein runtimes-Array) beendet NICHTS.
fn reconcile_list(srv: &Row, user: &Row, result: &Value) {
    let srv_id = srv.i64("id");
    let Some(payload) = payload_of(result) else {
        tracing::warn!("colab list_runtimes ohne lesbare Antwort (server={srv_id}) – keine Sitzung wird beendet");
        return;
    };
    let Some(arr) = payload.get("runtimes").and_then(Value::as_array) else {
        tracing::warn!("colab list_runtimes ohne runtimes-Feld (server={srv_id}) – keine Sitzung wird beendet");
        return;
    };
    let seen: Vec<String> = arr.iter()
        .filter_map(|it| it.get("name").and_then(Value::as_str).filter(|x| x.starts_with("runtimes/")).map(|x| x.trim().to_string()))
        .collect();
    let uid = user.i64("id");
    let tracked = db::q(
        "SELECT cs.session_id, cs.runtime FROM mcpx_colab_sessions cs JOIN compute_sessions s ON s.id=cs.session_id WHERE cs.server_id=? AND cs.user_id=? AND s.status IN ('starting','running','stopping')",
        &[&srv_id, &uid],
    );
    for t in tracked {
        if !seen.iter().any(|x| x == t.str("runtime")) {
            external::external_stop(t.str("session_id"), "gone");
            db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&t.str("session_id")]);
        }
    }
}

/// Ist ein BYOT-Server aktiv (Token muss je Aufruf vom Client kommen)?
fn is_byot(server_id: i64) -> bool {
    let Some(srv) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&server_id]) else { return false };
    crate::ext::mcpx::credentials::mode_of(&srv) == "byot"
}

/// Sitzung jetzt hart stoppen. Für Colab-Sitzungen: `delete_runtime` über den
/// MCP-Server mit den gespeicherten Zugangsdaten der Verbindung. Für andere
/// Sitzungen: vorhandener Driver-Stopp über `stop_session_now` (compute).
/// Gibt `true` zurück, wenn die Sitzung danach beendet ist.
pub async fn stop_session_now(st: &AppState, sess: &Row, reason: &str) -> bool {
    let sid = sess.str("id").to_string();
    if sess.i64("external") != 0 {
        let cs_opt = db::q1("SELECT * FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
        if let Some(cs) = cs_opt {
            return hard_stop_colab(st, &cs, reason).await;
        }
        // Externe Sitzung ohne Colab-Bezug: nur DB-Ende (wie external_stop).
        return external::external_stop(&sid, reason);
    }
    // Eigene Compute-Sitzung: vorhandenen Driver-Stopp auslösen und bestätigen lassen.
    // (request_stop gibt an, ob die Sitzung gefunden wurde; hier genügt der Auslöser.)
    crate::ext::compute::sessions::request_stop(sess, reason);
    true
}

/// `delete_runtime` wirklich über den MCP-Server senden (gespeicherte
/// Zugangsdaten der Verbindung). Bei Fehlschlag: Zähler erhöhen, weiter
/// buchen (der Reaper bucht weiter), nach dem dritten Versuch Alarm.
/// BYOT: Token liegt nicht gespeichert vor — kann nicht hart gestoppt werden.
async fn hard_stop_colab(st: &AppState, cs: &Row, reason: &str) -> bool {
    let sid = cs.str("session_id").to_string();
    let srv_id = cs.i64("server_id");
    let runtime = cs.str("runtime").to_string();
    let Some(sess) = session_row(&sid) else { return false };
    if is_byot(srv_id) {
        // BYOT: kein gespeicherter Token → kein Hard-Stop möglich. Weiter
        // buchen, bis die Höchstdauer erreicht ist; dann nur DB-Ende + Meldung.
        let now = db::now();
        let anchor = sess.opt_f64("started_at").or_else(|| sess.opt_f64("created_at")).unwrap_or(now);
        let over = (now - anchor) >= DEFAULT_MAX_SECONDS as f64;
        if over {
            if cs.i64("alarm_sent") == 0 {
                db::ex("UPDATE mcpx_colab_sessions SET alarm_sent=1 WHERE session_id=?", &[&sid]);
                crate::ext::v3::alerts::emit(
                    "colab.byot_unstoppable".into(),
                    "critical".into(),
                    format!("BYOT-Colab-Runtime {runtime} kann nicht hart gestoppt werden (Token nicht gespeichert) und läuft ggf. weiter"),
                );
            }
            external::external_stop(&sid, "max_duration_byot_soft");
            db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
            return true;
        }
        return false;
    }
    let Some(srv) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&srv_id]) else {
        external::external_stop(&sid, "server_gone");
        db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
        return true;
    };
    let Some(user) = db::q1("SELECT * FROM users WHERE id=?", &[&sess.i64("user_id")]) else {
        external::external_stop(&sid, "user_gone");
        db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
        return true;
    };
    let kh = sess.opt_i64("key_id").and_then(|kid| db::q1("SELECT key_hash FROM api_keys WHERE id=?", &[&kid]))
        .map(|r| r.str("key_hash").to_string()).unwrap_or_default();
    match call_tool(st, &srv, &user, &kh, "delete_runtime", serde_json::json!({"name": runtime, "allowMissing": true})).await {
        Ok(reply) if reply.error.is_none() && !reply.tool_error => {
            // Erfolg: DB-Ende (letzte Buchung) und Verfolgungszeile entfernen.
            external::external_stop(&sid, reason);
            db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
            true
        }
        _ => {
            // Fehlschlag: Versuch zählen, weiter buchen, ab 3 Versuchen Alarm.
            db::ex(
                "UPDATE mcpx_colab_sessions SET stop_attempts=stop_attempts+1, stop_next_at=? WHERE session_id=?",
                &[&(db::now() + 60.0), &sid],
            );
            let fresh = db::q1("SELECT * FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
            let n = fresh.as_ref().map(|r| r.i64("stop_attempts")).unwrap_or(0);
            if n >= 3 {
                let already = fresh.as_ref().is_some_and(|r| r.i64("alarm_sent") != 0);
                if !already {
                    db::ex("UPDATE mcpx_colab_sessions SET alarm_sent=1 WHERE session_id=?", &[&sid]);
                    db::ex("UPDATE compute_sessions SET error=? WHERE id=?", &[&"Colab-Hard-Stop fehlgeschlagen – Abrechnung läuft weiter", &sid.as_str()]);
                    crate::ext::v3::alerts::emit(
                        "colab.stop_failed".to_string(),
                        "critical".to_string(),
                        format!("Colab-Runtime {} konnte nicht gestoppt werden und wird weiter abgerechnet", runtime),
                    );
                }
            }
            // Weiter buchen (der Reaper bucht; hier sofort fällige Schritte).
            // Fällige Schritte sofort buchen (Weiterbuchen trotz Fehlschlag).
            cbilling::bill_due(&sess, db::now());
            false
        }
    }
}

/// Werkzeug im Hintergrund aufrufen. Viele Server nehmen einen Aufruf nur in einer angemeldeten MCP-Sitzung an.
async fn call_tool(st: &AppState, srv: &Row, user: &Row, kh: &str, tool: &str, args: Value) -> Result<upstream::Reply, upstream::UpErr> {
    let sid = upstream::init_session(st, srv, user, kh, None).await.ok().flatten();
    upstream::call_upstream(st, srv, user, kh, None, "tools/call", serde_json::json!({"name": tool, "arguments": args}), 99, sid.as_deref()).await
}

/// `get_runtime` über den MCP-Server (Doku-Form {name}).
/// Some(true)=existiert, Some(false)=NOT_FOUND, None=anderer Fehler.
async fn probe_runtime(state: &AppState, srv: &Row, user: &Row, kh: &str, runtime: &str) -> Option<bool> {
    match call_tool(state, srv, user, kh, "get_runtime", serde_json::json!({"name": runtime})).await {
        Ok(reply) if reply.error.is_none() && !reply.tool_error => Some(true),
        Ok(reply) => {
            let t = reply.result.as_ref().map(|r| r.to_string()).unwrap_or_default() + reply.error.as_deref().unwrap_or("");
            if t.contains("NOT_FOUND") || t.contains("not found") || t.contains("NotFound") { Some(false) } else { None }
        }
        Err(_) => None,
    }
}

/// Probe ausführen; true = Sitzung beendet (NOT_FOUND).
async fn probe_and_end(state: &AppState, cs: &Row, sess: &Row) -> bool {
    let sid = cs.str("session_id").to_string();
    let srv_id = cs.i64("server_id");
    let runtime = cs.str("runtime").to_string();
    let (Some(srv), Some(user)) = (
        db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&srv_id]),
        db::q1("SELECT * FROM users WHERE id=?", &[&sess.i64("user_id")]),
    ) else { return false };
    let kh = sess.opt_i64("key_id").and_then(|kid| db::q1("SELECT key_hash FROM api_keys WHERE id=?", &[&kid]))
        .map(|r| r.str("key_hash").to_string()).unwrap_or_default();
    match probe_runtime(state, &srv, &user, &kh, &runtime).await {
        Some(true) => {
            db::ex("UPDATE compute_sessions SET last_check=? WHERE id=?", &[&db::now(), &sid]);
            false
        }
        Some(false) => {
            db::ex("UPDATE compute_sessions SET last_check=? WHERE id=?", &[&db::now(), &sid]);
            external::external_stop(&sid, "provider_ended");
            db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
            true
        }
        None => {
            db::ex("UPDATE compute_sessions SET last_check=? WHERE id=?", &[&db::now(), &sid]);
            false
        }
    }
}

/// Periodischer Abgleich: fällige Schritte buchen (Reaper tut das auch),
/// Hard-Stop bei Leerlauf/Höchstdauer/Budget-Ende/Sperre auslösen.
pub async fn tick(state: &crate::state::AppState) {
    let now = db::now();
    // Nur Runtimes, die über den Router gestartet wurden (mcpx_colab_sessions).
    let rows = db::q(
        "SELECT cs.* FROM mcpx_colab_sessions cs JOIN compute_sessions s ON s.id=cs.session_id WHERE s.status IN ('starting','running','stopping')",
        &[],
    );
    for cs in rows {
        let sid = cs.str("session_id").to_string();
        let Some(sess) = session_row(&sid) else { continue };
        // Buchung wie bei anderen Sitzungen (Fenster über bill_due).
        // Fällige Schritte buchen (Reaper bucht zusätzlich im Takt).
        cbilling::bill_due(&sess, now);
        // Alle 5 Minuten: Google beendet Runtimes selbst (Leerlauf) - NOT_FOUND
        // beendet zum letzten bestätigten Zeitpunkt (kein Nachbuchen).
        if cs.str("mode") == "bill" && !is_byot(cs.i64("server_id")) {
            let last_probe = sess.opt_f64("last_check").unwrap_or(0.0);
            let anchor = if last_probe > 0.0 { last_probe } else { sess.opt_f64("created_at").unwrap_or(now) };
            if now - anchor >= PROBE_SECONDS {
                let probe_dead = probe_and_end(state, &cs, &sess).await;
                if probe_dead { continue; }
            }
        }
        // Stop_next_at respektieren (Wiederholung im Takt).
        if let Some(nxt) = cs.opt_f64("stop_next_at").filter(|t| *t > 0.0)
            && now < nxt { continue; }
        let hard_stoppable = cs.i64("hard_stop") != 0 && !is_byot(cs.i64("server_id"));
        let mut reason: Option<&str> = None;
        // Sperre: Nutzer deaktiviert oder Key gesperrt.
        let user_dead = db::q1("SELECT active FROM users WHERE id=?", &[&sess.i64("user_id")]).is_none_or(|u| u.i64("active") == 0);
        let key_dead = sess.opt_i64("key_id").and_then(|kid| db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid])).is_some_and(|k| crate::core::key::locked(&k));
        if user_dead || key_dead {
            reason = Some("locked");
        }
        // Budget-Ende (nur bill-Sitzungen; Track-Sitzungen buchen 0 und werden
        // hier nicht aus Budgetgründen gestoppt — Höchstdauer/Leerlauf greifen).
        if reason.is_none() && cs.str("mode") == "bill"
            && let (Some(u), Some(k)) = (
                db::q1("SELECT * FROM users WHERE id=?", &[&sess.i64("user_id")]),
                sess.opt_i64("key_id").and_then(|kid| db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid])),
            ) {
                let live = cstore::live_cost(&sess, now);
                let open = (live - sess.f64("cost_booked")).max(0.0);
                if cbilling::budget_exhausted_sess(&u, Some(&k), open, Some(&sess)) {
                    reason = Some("budget");
                }
            }
        // Höchstdauer (expires_at oder Anker + Höchstdauer).
        if reason.is_none()
            && let Some(exp) = sess.opt_f64("expires_at").filter(|t| *t > 0.0)
                && now >= exp { reason = Some("max_duration"); }
        if reason.is_none() {
            let anchor = sess.opt_f64("started_at").or_else(|| sess.opt_f64("created_at")).unwrap_or(now);
            if now - anchor >= DEFAULT_MAX_SECONDS as f64 { reason = Some("max_duration"); }
        }
        // Leerlauf ab max(letzte Aktivität, Start).
        if reason.is_none() {
            let la = sess.opt_f64("last_activity").unwrap_or_else(|| sess.opt_f64("started_at").unwrap_or(now));
            if now - la >= idle_seconds() as f64 {
                reason = Some("idle");
            }
        }
        // Stopp-Knopf, Not-Aus oder Budget-Ende aus dem Compute-Reaper. Zuletzt, damit eine BYOT-Sitzung trotzdem ihre
        // Höchstdauer erreicht.
        let asked = (sess.str("status") == "stopping").then(|| sess.opt_str("stop_reason").filter(|r| !r.is_empty()).unwrap_or("user"));
        let Some(r) = reason.or(asked) else { continue };
        if hard_stoppable {
            // Ergebnis ist im Sitzungszustand sichtbar (Fehlschlag wird wiederholt).
            hard_stop_colab(state, &cs, r).await;
        } else if is_byot(cs.i64("server_id")) {
            // BYOT: nicht hart stoppbar. Nach Höchstdauer nur DB-Ende (above
            // in hard_stop_colab); vorher weiter verfolgen und buchen.
            if r == "max_duration" || r == "locked" {
                hard_stop_colab(state, &cs, r).await;
            } else {
                // Leerlauf/Budget bei BYOT: deutlich anzeigen (Fehlertext), aber
                // nicht hart stoppen (Token nicht gespeichert).
                db::ex(
                    "UPDATE compute_sessions SET error=? WHERE id=?",
                    &[&"BYOT-Runtime kann nicht hart gestoppt werden (Token nicht gespeichert) – bitte im Notebook beenden; wird nach Höchstdauer nur in der Abrechnung beendet", &sid],
                );
            }
        } else {
            // Track-Sitzung ohne Hard-Stop (eigenes oauth_user-Konto ohne
            // gespeicherte Verbindung): nur DB-Ende, Runtime läuft beim Anbieter weiter.
            external::external_stop(&sid, r);
            db::ex("DELETE FROM mcpx_colab_sessions WHERE session_id=?", &[&sid]);
        }
    }
}

/// Hintergrund-Takt starten (idempotent, nur ohne Test-Hintergrund-Sperre).
pub fn startup(state: AppState) {
    if state.config.no_background {
        return;
    }
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if ONCE.set(true).is_err() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            tick(&state).await;
        }
    });
}
