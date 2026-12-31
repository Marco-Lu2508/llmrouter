//! Datei-Brücke (fix-files): Router-Dateien (`files`, IDs `file_<hex>`) liegen nur
//! lokal. OpenAI kennt sie nicht – deshalb wird der Inhalt bei Bedarf einmal je
//! (gewähltes Konto, Zweck) per Multipart an `{base}/files` hochgeladen, die
//! Zuordnung in `oai_file_map` gemerkt und jede Client-`file_id`/`file_ids`
//! vor dem Senden auf die Upstream-ID umgeschrieben. Antworten mit Upstream-IDs
//! werden umgekehrt auf die Router-ID zurückgebildet, wo der Client sie sieht.
//! Fremde/rohe OpenAI-IDs vom Client → 400, sie gehen nie an den Anbieter.
//! Zwecke laut Doku: Modell-Inputs (input_file/audio/video) `user_data`,
//! Bilder `vision`, Vector Stores `assistants`, Code-Interpreter-Auto `user_data`.
use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;

use crate::core::Route;
use crate::db::{self, RowExt};
use crate::state::AppState;

use super::common::{provider_id_of, route_by_id};

pub const PURP_USER_DATA: &str = "user_data";
pub const PURP_VISION: &str = "vision";
pub const PURP_ASSISTANTS: &str = "assistants";

/// Zweck je Input-Typ (input_file → user_data, input_image → vision,
/// input_audio/input_video_reference → user_data).
pub fn purpose_for_input_type(ty: &str) -> Option<&'static str> {
    match ty {
        "input_file" | "input_audio" | "input_video_reference" => Some(PURP_USER_DATA),
        "input_image" => Some(PURP_VISION),
        _ => None,
    }
}

/// Umgekehrte Abbildung: Upstream-ID (+Konto) → Router-ID (für Antworten).
pub fn router_id_for_upstream(provider_id: i64, upstream_id: &str) -> Option<String> {
    db::q1(
        "SELECT router_id FROM oai_file_map WHERE upstream_id=? AND provider_id=? LIMIT 1",
        &[&upstream_id, &provider_id],
    )
    .map(|r| r.str("router_id").to_string())
}

/// Alle Upstream→Router-Paarungen eines Kontos (für Antwort-Umschreibung).
pub fn reverse_map(provider_id: i64) -> HashMap<String, String> {
    db::q("SELECT upstream_id, router_id FROM oai_file_map WHERE provider_id=?", &[&provider_id])
        .into_iter()
        .map(|r| (r.str("upstream_id").to_string(), r.str("router_id").to_string()))
        .collect()
}

/// Vorhandene Zuordnung lesen (kein Upload). None = noch nicht hochgeladen.
pub fn mapped_upstream(router_id: &str, provider_id: i64, purpose: &str) -> Option<String> {
    db::q1(
        "SELECT upstream_id FROM oai_file_map WHERE router_id=? AND provider_id=? AND purpose=?",
        &[&router_id, &provider_id, &purpose],
    )
    .map(|r| r.str("upstream_id").to_string())
}

/// Uploads halten die ganze Datei im Speicher (bis 100 MB) – nur wenige gleichzeitig.
static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);

/// Inhalt einer Router-Datei, direkt aus dem BLOB gelesen (ohne Umweg über Base64). None = gibt es nicht (mehr).
pub fn file_bytes(router_id: &str) -> Option<Vec<u8>> {
    let c = db::conn().ok()?;
    c.query_row("SELECT content FROM files WHERE id=?", [router_id], |r| Ok(r.get_ref(0)?.as_bytes().ok().map(<[u8]>::to_vec))).ok().flatten()
}

fn file_name(router_id: &str) -> String {
    db::q1("SELECT filename FROM files WHERE id=?", &[&router_id])
        .and_then(|r| r.opt_str("filename").map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "datei".into())
}

/// Multipart-Upload an `{base}/files` des gewählten Kontos (purpose laut Doku je Verwendung).
/// Fehlertext (geschwärzt) oder Upstream-ID.
async fn upload_upstream(state: &AppState, route: &Route, router_id: &str, purpose: &str) -> Result<String, String> {
    let bytes = file_bytes(router_id).ok_or_else(|| "Datei nicht gefunden".to_string())?;
    let name = file_name(router_id);
    let part = reqwest::multipart::Part::bytes(bytes).file_name(name).mime_str("application/octet-stream").map_err(|e| format!("{e}"))?;
    let form = reqwest::multipart::Form::new().part("file", part).text("purpose", purpose.to_string());
    let url = format!("{}/files", route.base_url.trim_end_matches('/'));
    let mut rb = state.client.post(&url).timeout(Duration::from_secs(120)).multipart(form);
    for (k, v) in crate::proxy::credentials::fixed_headers(route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let resp = rb.send().await.map_err(|e| format!("Upload nicht erreichbar: {e}"))?;
    let status = resp.status().as_u16();
    let raw = crate::proxy::util::read_limited(resp, 4 * 1024 * 1024).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    if status >= 400 {
        let msg = crate::translate::resp::upstream_error_message(&serde_json::to_vec(&v).unwrap_or_default());
        return Err(crate::proxy::util::redact_cut(&msg, 400));
    }
    let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if !super::common::valid_upstream_id(&up_id) {
        return Err("Antwort des Anbieters ohne gültige Datei-ID".into());
    }
    Ok(up_id)
}

/// Zuordnung sicherstellen: vorhandene Zeile wiederverwenden, sonst Inhalt zum
/// gewählten Konto hochladen und merken. `Err(text)` = fertige 400/502-Meldung.
pub async fn ensure_upstream(
    state: &AppState,
    route: &Route,
    router_id: &str,
    purpose: &str,
) -> Result<String, String> {
    let provider_id = provider_id_of(route.route_id);
    if let Some(up) = mapped_upstream(router_id, provider_id, purpose) {
        return Ok(up);
    }
    let _slot = UPLOADS.acquire().await.map_err(|e| e.to_string())?;
    // Beim Warten kann ein paralleler Request dieselbe Datei schon hochgeladen haben.
    if let Some(up) = mapped_upstream(router_id, provider_id, purpose) {
        return Ok(up);
    }
    let up_id = upload_upstream(state, route, router_id, purpose).await?;
    db::ex(
        "INSERT INTO oai_file_map(router_id,provider_id,purpose,upstream_id,route_id,created_at,pending_delete) \
         VALUES(?,?,?,?,?,?,0) ON CONFLICT(router_id,provider_id,purpose) DO UPDATE SET upstream_id=excluded.upstream_id, route_id=excluded.route_id",
        &[&router_id, &provider_id, &purpose, &up_id, &route.route_id, &crate::core::now_ts()],
    );
    Ok(up_id)
}

/// Konto (provider_id) einer Route – für Responses (Route bekannt).
pub fn provider_of(route: &Route) -> i64 {
    provider_id_of(route.route_id)
}

/// Gewählte Route ist Azure → Brücke läuft nicht (kein Beleg für /files dort in
/// diesem Pfad; Gate/400 bleibt Aufgabe des Aufrufers).
pub fn is_azure_route(route: &Route) -> bool {
    crate::azure::is_azure_route(route)
}

// ---------------------------------------------------------------------------
// Umschreiben von Request-Bodies (Responses, Vector Stores, Container)
// ---------------------------------------------------------------------------

/// Alle file_id-Vorkommen in einem nativen Responses-Body sammeln:
/// (router_id, zweck). Berücksichtigt input_file/input_image/input_audio/
/// input_video_reference (auch verschachtelt) sowie code_interpreter-Container
/// (auto.file_ids, shell container_auto.file_ids).
pub fn collect_response_file_refs(b: &Value) -> Vec<(String, &'static str)> {
    let mut out: Vec<(String, &'static str)> = Vec::new();
    fn walk(v: &Value, out: &mut Vec<(String, &'static str)>) {
        match v {
            Value::Object(m) => {
                let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
                if let Some(p) = purpose_for_input_type(ty)
                    && let Some(fid) = m.get("file_id").and_then(Value::as_str)
                    && !fid.is_empty()
                {
                    out.push((fid.to_string(), p));
                }
                // code_interpreter: container {type:"auto", file_ids:[…]}
                if ty == "code_interpreter"
                    && let Some(ids) = m.get("container").and_then(|c| c.get("file_ids")).and_then(Value::as_array)
                {
                    for id in ids.iter().filter_map(Value::as_str) {
                        out.push((id.to_string(), PURP_USER_DATA));
                    }
                }
                // shell: environment {type:"container_auto", file_ids:[…]}
                if ty == "shell"
                    && m.get("environment").and_then(|e| e.get("file_ids")).and_then(Value::as_array).is_some()
                    && let Some(ids) = m.get("environment").and_then(|e| e.get("file_ids")).and_then(Value::as_array)
                {
                    for id in ids.iter().filter_map(Value::as_str) {
                        out.push((id.to_string(), PURP_USER_DATA));
                    }
                }
                for x in m.values() {
                    walk(x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(b, &mut out);
    out
}

/// Umschreiben: alle file_id/file_ids (s. collect) auf Upstream-IDs des Kontos.
/// `map` = Router-ID → Upstream-ID je Zweck (aus ensure_upstream gebaut; enthält
/// nur eigene Dateien – fremde sind vorher als 400 abgelehnt).
pub fn rewrite_response_file_ids(b: &mut Value, map: &HashMap<(String, &'static str), String>) {
    fn walk(v: &mut Value, map: &HashMap<(String, &'static str), String>) {
        match v {
            Value::Object(m) => {
                let ty = m.get("type").and_then(Value::as_str).unwrap_or("").to_string();
                if let Some(p) = purpose_for_input_type(&ty)
                    && let Some(fid) = m.get("file_id").and_then(Value::as_str).map(str::to_string)
                    && let Some(up) = map.get(&(fid.clone(), p))
                {
                    m.insert("file_id".into(), Value::String(up.clone()));
                }
                if ty == "code_interpreter"
                    && let Some(cont) = m.get_mut("container")
                    && let Some(ids) = cont.get_mut("file_ids").and_then(Value::as_array_mut)
                {
                    for it in ids.iter_mut() {
                        if let Some(s) = it.as_str().map(str::to_string)
                            && let Some(up) = map.get(&(s, PURP_USER_DATA))
                        {
                            *it = Value::String(up.clone());
                        }
                    }
                }
                if ty == "shell"
                    && let Some(env) = m.get_mut("environment")
                    && let Some(ids) = env.get_mut("file_ids").and_then(Value::as_array_mut)
                {
                    for it in ids.iter_mut() {
                        if let Some(s) = it.as_str().map(str::to_string)
                            && let Some(up) = map.get(&(s, PURP_USER_DATA))
                        {
                            *it = Value::String(up.clone());
                        }
                    }
                }
                for x in m.values_mut() {
                    walk(x, map);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, map)),
            _ => {}
        }
    }
    walk(b, map);
}

/// file_ids eines JSON-Objekts (Array von Strings) – für Vector Stores/Container.
pub fn file_ids_field(b: &Value, field: &str) -> Vec<String> {
    b.get(field)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Umschreiben eines Feld-Arrays `file_ids` + `files[].file_id` + `file_id`
/// (Vector-Store-Formen) für ein Konto. `map`: Router-ID → Upstream-ID.
pub fn rewrite_store_file_ids(b: &mut Value, map: &HashMap<String, String>) {
    fn rw_str(v: &mut Value, map: &HashMap<String, String>) {
        if let Some(s) = v.as_str().map(str::to_string)
            && let Some(up) = map.get(&s)
        {
            *v = Value::String(up.clone());
        }
    }
    if let Some(m) = b.as_object_mut() {
        if let Some(fid) = m.get_mut("file_id") {
            rw_str(fid, map);
        }
        if let Some(ids) = m.get_mut("file_ids").and_then(Value::as_array_mut) {
            for it in ids.iter_mut() {
                rw_str(it, map);
            }
        }
        if let Some(files) = m.get_mut("files").and_then(Value::as_array_mut) {
            for f in files.iter_mut() {
                if let Some(fid) = f.get_mut("file_id") {
                    rw_str(fid, map);
                }
            }
        }
    }
}

/// Upstream-ID in einer Antwort auf die Router-ID zurückbilden (nur bekannte
/// Zuordnungen des Kontos; unbekannte bleiben unverändert).
pub fn rewrite_ids_back(v: &mut Value, provider_id: i64) {
    let rev = reverse_map(provider_id);
    if rev.is_empty() {
        return;
    }
    fn walk(x: &mut Value, rev: &HashMap<String, String>) {
        match x {
            Value::String(s) => {
                if let Some(r) = rev.get(s.as_str()) {
                    *s = r.clone();
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|y| walk(y, rev)),
            Value::Object(m) => {
                for (k, val) in m.iter_mut() {
                    if k == "file_id" || k == "file_ids" || k == "id" {
                        walk(val, rev);
                    } else {
                        // Zitate/Annotationen können file_id verschachtelt führen
                        walk(val, rev);
                    }
                }
            }
            _ => {}
        }
    }
    walk(v, &rev);
}

// ---------------------------------------------------------------------------
// Aufräumen (Pending-Delete) – DELETE /v1/files + Nutzer-Lösch-Sperre
// ---------------------------------------------------------------------------

/// Zuordnungen einer Router-Datei zum Löschen vormerken (pending_delete=1).
/// Danach löscht der stündliche Job die Upstream-Kopien und schließt erst nach
/// bestätigtem Löschen (2xx oder 404) – wie bei Vector Stores.
pub fn mark_file_pending_delete(router_id: &str) {
    db::ex("UPDATE oai_file_map SET pending_delete=1 WHERE router_id=?", &[&router_id]);
}

/// Alle Zuordnungen eines Nutzers vormerken (offene Upstream-Dateien).
pub fn mark_user_files_cleanup(user_id: i64) {
    db::ex(
        "UPDATE oai_file_map SET pending_delete=1 WHERE router_id IN (SELECT id FROM files WHERE user_id=?)",
        &[&user_id],
    );
}

/// Offene Upstream-Dateien eines Nutzers (für die Lösch-Sperre im Admin).
pub fn open_upstream_files(user_id: i64) -> i64 {
    db::q1(
        "SELECT COUNT(*) n FROM oai_file_map m JOIN files f ON f.id=m.router_id WHERE f.user_id=?",
        &[&user_id],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0)
}

/// Router-Datei eines Nutzers löschen + Upstream-Kopien vormerken.
/// Die Zuordnung bleibt (keine FK-Kaskade) bis der Job die Kopie bestätigt
/// gelöscht hat – sonst ginge die Vormerkung mit der lokalen Zeile verloren.
/// Rückgabe: (lokale Zeile gelöscht?) – F-03: über ex_count (rowcount), nicht lastrowid.
pub fn delete_router_file(router_id: &str, user_id: i64) -> bool {
    mark_file_pending_delete(router_id);
    let n = db::ex_count("DELETE FROM files WHERE id=? AND user_id=?", &[&router_id, &user_id]);
    if n == 0 {
        // Datei gehörte nicht dem Nutzer – Vormerkung zurücknehmen (fremde IDs nie aufräumen)
        db::ex("UPDATE oai_file_map SET pending_delete=0 WHERE router_id=?", &[&router_id]);
        return false;
    }
    true
}

/// Eine Upstream-Kopie löschen. true = bestätigt weg (2xx) oder schon weg (404).
pub async fn delete_upstream_copy(state: &AppState, provider_id: i64, upstream_id: &str) -> bool {
    let rows = db::q("SELECT route_id FROM oai_file_map WHERE provider_id=? AND upstream_id=? LIMIT 1", &[&provider_id, &upstream_id]);
    let Some(route_id) = rows.first().map(|r| r.i64("route_id")) else { return false; };
    let Some(route) = route_by_id(route_id) else { return false; };
    let url = format!("{}/files/{upstream_id}", route.base_url.trim_end_matches('/'));
    let mut rb = state.client.delete(&url).timeout(Duration::from_secs(60));
    for (k, v) in crate::proxy::credentials::fixed_headers(&route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    match rb.send().await {
        Ok(resp) => {
            let s = resp.status().as_u16();
            (200..300).contains(&s) || s == 404
        }
        Err(_) => false,
    }
}
