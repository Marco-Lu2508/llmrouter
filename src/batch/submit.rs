//! Native Einreichung an Upstream-Batch-APIs (Python `_submit_native`, `_submit_openrouter`).
//! Fehler → Items laufen lokal weiter (Normalpreis), kein Verlust.
use serde_json::{Value, json};

use super::common::{batch_host, batch_no_fallback, now, route_geo_ok, route_of, upstream_body_hdrs, upstream_err_text};
use super::worker::kick;
use crate::core::Route;
use crate::db::{self, Row, RowExt};
use crate::proxy;
use crate::state::AppState;

/// Offene Items eines Batches in native Gruppen (je Provider) und lokale Items aufteilen; danach einreichen.
pub async fn submit_pending(app: &AppState, b: &Row) {
    let bid = b.str("id").to_string();
    if b.str("status") == "cancelling" {
        return;
    }
    // K3: Items, die zu einem noch offenen `submitting`-Job gehoeren, NIE blind erneut
    // einreichen – der Wiederanlauf (recover) entscheidet (bekannte ID -> pollen,
    // unbekannt -> finder/failed). Sie sind hier ausgeschlossen.
    let pend = db::q(
        "SELECT bi.*, p.id pid, p.batch_api, p.type ptype, r.or_batch FROM batch_items bi JOIN routes r ON r.id=bi.route_id \
         JOIN providers p ON p.id=r.provider_id WHERE bi.batch_id=? AND bi.status='pending' \
         AND NOT EXISTS (SELECT 1 FROM batch_jobs bj WHERE bj.id=bi.job_id AND bj.status='submitting') \
         AND NOT EXISTS (SELECT 1 FROM batch_jobs bj WHERE bj.batch_id=bi.batch_id AND bj.status='submitting' AND (bi.job_id IS NULL OR bi.job_id=0))",
        &[&bid],
    );
    // Items ohne erreichbare Route → Fehler statt ewig pending
    let orphan = db::q(
        "SELECT bi.id FROM batch_items bi LEFT JOIN routes r ON r.id=bi.route_id WHERE bi.batch_id=? AND bi.status='pending' AND r.id IS NULL",
        &[&bid],
    );
    for it in orphan {
        let res = json!({"type": "api_error", "message": "Provider nicht mehr verfügbar"}).to_string();
        db::ex("UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=?", &[&res, &now(), &it.i64("id")]);
    }
    // Gruppen: Provider-ID bzw. ("or", route_id)
    let mut native_groups: Vec<(GroupKey, Vec<Row>)> = Vec::new();
    for it in pend {
        if it.i64("job_id") == -1 {
            continue; // lokal (Fallback oder Wiederholung)
        }
        let Some(route) = route_of(it.i64("route_id")) else { continue };
        // Datenresidenz (M3): gespeicherte Route gegen die ANNAHME-Pflicht pruefen
        // (Host + Geo, im Batch festgehalten) UND gegen die aktuelle Pflicht mit
        // demselben Host – nie mit leerem Host (EU-Host-Batch nie ueber US-Route).
        {
            let bu = db::q1("SELECT * FROM users WHERE id=?", &[&b.i64("user_id")]);
            let bk = db::q1("SELECT * FROM api_keys WHERE id=?", &[&b.i64("key_id")]);
            let duties = crate::proxy::prepare::effective_with_host_duties(bu.as_ref(), bk.as_ref(), None, &batch_host(b));
            let strict_mismatch = batch_no_fallback(b) && it.i64("route_id") != 0 && route.route_id != it.i64("route_id");
            if duties.conflict
                || duties.unknown
                || strict_mismatch
                || !route_geo_ok(b, &route)
                || (duties.is_restricted()
                    && !crate::core::geo::satisfies_all(&duties, crate::core::geo::route_geo(&route).as_deref(), route.pgeo_also.as_deref()))
            {
                let res = json!({"type": "api_error", "message": "kein Provider erfüllt die Datenresidenz"}).to_string();
                db::ex("UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=?", &[&res, &now(), &it.i64("id")]);
                continue;
            }
        }
        let key = if (it.str("batch_api") == "openai" || it.str("batch_api") == "anthropic") && it.str("batch_api") == it.str("ptype") {
            GroupKey::Provider(it.i64("pid"))
        } else if it.str("ptype") == "openrouter" && crate::core::prices::or_batch_prices(&route).is_some() {
            GroupKey::Or(it.i64("route_id"))
        } else {
            continue;
        };
        match native_groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(it),
            None => native_groups.push((key, vec![it])),
        }
    }
    for (key, items) in native_groups {
        match key {
            GroupKey::Or(rid) => submit_openrouter(app, b, rid, &items).await,
            GroupKey::Provider(pid) => submit_native(app, b, pid, &items).await,
        }
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum GroupKey {
    Provider(i64),
    Or(i64),
}

/// Einreichen für einen Provider (OpenAI-Files+Batch bzw. Anthropic-Message-Batch).
/// K3: Job-Zeile mit Einreich-Token VOR dem Upstream-Call; die Upstream-ID wird
/// SOFORT nach der Annahme persistiert (vor dem Items-UPDATE). Stirbt der Prozess
/// dazwischen, findet der Wiederanlauf den Job als `submitted` und pollt weiter –
/// nie dieselben Items ein zweites Mal einreichen (Doppelzahlung).
pub async fn submit_native(app: &AppState, b: &Row, pid: i64, items: &[Row]) {
    let bid = b.str("id").to_string();
    let api = b.str("api").to_string();
    let endpoint = b.str("endpoint").to_string();
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else { return };
    let batch_api = p.str("batch_api").to_string();
    let hdr = proxy::upstream::provider_headers(&p);
    let base = p.str("base_url").trim_end_matches('/').to_string();
    let token = super::common::oid("subtok");
    let jid = db::ex(
        "INSERT INTO batch_jobs(batch_id, provider_id, kind, status, created_at, route_id, submit_token) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &pid, &batch_api, &"submitting", &now(), &items.first().map(|i| i.i64("route_id")).unwrap_or(0), &token],
    );
    // Token auch am Batch merken (Wiederfindung ueber OpenAI-metadata/list).
    db::ex("UPDATE batches SET submit_token=? WHERE id=? AND (submit_token IS NULL OR submit_token='')", &[&token, &bid]);
    let res = submit_upstream(app, &api, &endpoint, &batch_api, &base, &hdr, items, Some(&token)).await;
    match res {
        Ok(up) => {
            // Upstream-ID ZUERST persistieren (K3) – Items-UPDATE danach.
            let n = db::ex_count(
                "UPDATE batch_jobs SET upstream_id=?, status='submitted', checked_at=? WHERE id=? AND status='submitting'",
                &[&up, &now(), &jid],
            );
            if n == 0 {
                return; // Job inzwischen anders behandelt (z. B. Wiederanlauf) – nicht doppelt buchen
            }
            for it in items {
                db::ex(
                    "UPDATE batch_items SET status='submitted', job_id=?, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL",
                    &[&jid, &now(), &it.i64("id")],
                );
            }
        }
        Err(ex) => {
            // Native Einreichung fehlgeschlagen → diese Items lokal (ohne Rabatt) statt den Batch scheitern zu lassen.
            // ACHTUNG (K3): Das gilt nur, wenn der Upstream die Einreichung sicher NICHT angenommen hat
            // (submit_upstream meldet das ueber den Praefix "sicher:" bzw. liefert Ok). Sonst: Job bleibt
            // `submitting` stehen – der Wiederanlauf entscheidet (finder/failed), nie blind lokal.
            if let Some(code) = ex.strip_prefix("sicher:") {
                db::ex(
                    "UPDATE batch_jobs SET status='failed', error=? WHERE id=?",
                    &[&code.chars().take(500).collect::<String>(), &jid],
                );
                if batch_no_fallback(b) {
                    // Strikt: kein lokaler Ausweg auf eine andere Route – Fehler statt Wechsel.
                    let res = json!({"type": "api_error", "message": "kein Fallback erlaubt (No-Fallback) und native Einreichung fehlgeschlagen"}).to_string();
                    for it in items {
                        db::ex("UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL", &[&res, &now(), &it.i64("id")]);
                    }
                } else {
                    for it in items {
                        db::ex("UPDATE batch_items SET job_id=-1, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL", &[&now(), &it.i64("id")]);
                    }
                }
                db::audit(
                    "batch_native_fallback",
                    json!({"batch": bid, "provider": p.str("name"), "error": code.chars().take(200).collect::<String>()}).to_string(),
                    None,
                );
                kick();
            } else {
                // Unklar, ob angenommen wurde → `submitting` stehen lassen; recover/Wiederanlauf loest auf.
                db::ex(
                    "UPDATE batch_jobs SET checked_at=? WHERE id=? AND status='submitting'",
                    &[&now(), &jid],
                );
                db::audit(
                    "batch_submit_unklar",
                    json!({"batch": bid, "provider": p.str("name"), "error": ex.chars().take(200).collect::<String>()}).to_string(),
                    None,
                );
            }
        }
    }
}

/// Upstream-Einreichung (ohne DB): liefert die Upstream-Batch-ID oder einen Fehlertext.
#[allow(clippy::too_many_arguments)]
async fn submit_upstream(
    app: &AppState,
    api: &str,
    endpoint: &str,
    batch_api: &str,
    base: &str,
    hdr: &[(String, String)],
    items: &[Row],
    token: Option<&str>,
) -> Result<String, String> {
    let client = &app.client;
    if batch_api == "anthropic" {
        let mut reqs = Vec::with_capacity(items.len());
        let mut merged_hdrs: Vec<(String, String)> = Vec::new();
        for it in items {
            let route = route_of(it.i64("route_id")).ok_or("Route fehlt")?;
            let (_, payload, ph) = upstream_body_hdrs(api, endpoint, it, &route).ok_or("Request nicht baubar")?;
            // M6: __betas ist im Payload schon entfernt; Header je Item hier zusammenfuehren
            // (Batch-Ebene: ein Header-Satz fuer alle Zeilen desselben Providers).
            for (k, v) in ph {
                if !merged_hdrs.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                    merged_hdrs.push((k, v));
                }
            }
            reqs.push(json!({"custom_id": it.str("custom_id"), "params": payload}));
        }
        let mut all_hdrs: Vec<(String, String)> = hdr.to_vec();
        for (k, v) in merged_hdrs {
            // Betas der Items gewinnen (take_extra_betas-Semantik); keine Doppel-Header.
            all_hdrs.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            all_hdrs.push((k, v));
        }
        // Anthropic-Message-Batches: Create kennt KEIN metadata-Feld (Doku) – Wiederfindung
        // ueber die Liste ist damit nicht moeglich (K3-Fallentscheidung im Wiederanlauf).
        let rb = super::common::with_headers(client.post(format!("{base}/messages/batches")).timeout(std::time::Duration::from_secs(120)), &all_hdrs);
        let r = rb.json(&json!({"requests": reqs})).send().await.map_err(|e| format!("senden: {e}"))?;
        let st = r.status().as_u16();
        let raw = crate::proxy::util::err_body_bytes(r).await;
        if st >= 400 {
            return Err(format!("sicher:{st}: {}", upstream_err_text(&raw)));
        }
        let v: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        return v.get("id").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "Antwort ohne id".into());
    }
    // OpenAI: JSONL-Datei hochladen, dann Batch anlegen
    let url_path = match endpoint {
        "embeddings" => "/v1/embeddings",
        "responses" => "/v1/responses",
        _ => "/v1/chat/completions",
    };
    let mut lines = Vec::with_capacity(items.len());
    for it in items {
        let route = route_of(it.i64("route_id")).ok_or("Route fehlt")?;
        let (_, payload, _) = upstream_body_hdrs(api, endpoint, it, &route).ok_or("Request nicht baubar")?;
        lines.push(crate::pyjson::dumps(&json!({"custom_id": it.str("custom_id"), "method": "POST", "url": url_path, "body": payload})));
    }
    let content = lines.join("\n") + "\n";
    let part = reqwest::multipart::Part::bytes(content.into_bytes())
        .file_name("batch.jsonl")
        .mime_str("application/jsonl")
        .map_err(|e| e.to_string())?;
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let h2: Vec<(String, String)> = hdr.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("content-type")).cloned().collect();
    let fr = super::common::with_headers(client.post(format!("{base}/files")).timeout(std::time::Duration::from_secs(300)), &h2)
        .multipart(form)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let fst = fr.status().as_u16();
    let fraw = crate::proxy::util::err_body_bytes(fr).await;
    if fst >= 400 {
        return Err(format!("sicher:Upload {fst}: {}", upstream_err_text(&fraw)));
    }
    let fid = serde_json::from_slice::<Value>(&fraw)
        .ok()
        .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
        .ok_or("Upload ohne id")?;
    let mut body = serde_json::Map::new();
    body.insert("input_file_id".into(), json!(fid));
    body.insert("completion_window".into(), json!("24h"));
    body.insert("endpoint".into(), json!(url_path));
    if let Some(t) = token {
        // K3-Wiederfindung: OpenAI-Batch-metadata (Doku) traegt unseren Einreich-Token.
        body.insert("metadata".into(), json!({"lr_submit_token": t}));
    }
    let body = Value::Object(body);
    let br = super::common::with_headers(client.post(format!("{base}/batches")).timeout(std::time::Duration::from_secs(120)), hdr)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let bst = br.status().as_u16();
    let braw = crate::proxy::util::err_body_bytes(br).await;
    if bst >= 400 {
        return Err(format!("sicher:{bst}: {}", upstream_err_text(&braw)));
    }
    serde_json::from_slice::<Value>(&braw)
        .ok()
        .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
        .ok_or_else(|| "Antwort ohne id".into())
}

/// OpenRouter-Batch pro Route: Basismodell + gepinnter Anbieter, Preise = `:batch`-Endpoint.
/// (Implementierung in `submit_or`.)
pub async fn submit_openrouter(app: &AppState, b: &Row, rid: i64, items: &[Row]) {
    super::submit_or::submit_openrouter(app, b, rid, items).await;
}

/// Route-Typ für Aufrufer, die nur die Route brauchen.
pub fn route_for(rid: i64) -> Option<Route> {
    route_of(rid)
}
