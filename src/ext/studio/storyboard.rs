//! Storyboards: Aufnahmen mit Reihenfolge, Prompt, Modell und Kamera-Angaben.
//! Sequenz-Render über `genmedia::api`; Fortschritt über Neustarts hinweg
//! (Zustand in der DB, bedingtes UPDATE als Sperre gegen Doppel-Render).
//! Bezahlt gestartete Aufnahmen werden nie still erneut bezahlt (Idempotenz
//! `sb:<shot>:<versuch>`), fremde Aufnahme-IDs werden nie übernommen.
use std::time::Duration;

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::api as gapi;
use crate::ext::genmedia::store as gstore;
use crate::state::AppState;

use super::auth::{cut, new_id};
use super::cast;
use super::compilebody;
use super::contract::resolve_ref_for_input;
use super::library;
use super::runs;

/// Storyboards je Nutzer und Aufnahmen je Storyboard.
pub const MAX_PER_USER: i64 = 200;
const MAX_SHOTS: usize = 100;
/// Einstellungen einer Aufnahme (JSON-Text).
const MAX_PARAMS: usize = 20_000;

/// Größen vor dem ersten Schreiben prüfen, sonst bliebe ein halb gespeichertes Storyboard zurück.
fn check_sizes(shots: &[Value]) -> Result<(), String> {
    if shots.len() > MAX_SHOTS {
        return Err(format!("Höchstens {MAX_SHOTS} Aufnahmen je Storyboard"));
    }
    for sh in shots {
        let len = |k: &str| sh.get(k).filter(|v| !v.is_null()).map_or(0, |v| v.to_string().len());
        if len("params") + len("shot") + len("look_id") + len("cast_ids") > MAX_PARAMS {
            return Err("Einstellungen einer Aufnahme sind zu groß".into());
        }
        if len("start_ref").max(len("end_ref")) > cast::MAX_REF_LEN {
            return Err(format!("Verweis zu lang (max. {} Zeichen)", cast::MAX_REF_LEN));
        }
    }
    Ok(())
}

/// Storyboard-Zeile (nur eigene).
pub fn own_board(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_storyboards WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Aufnahme-Zeile (nur über ihr Storyboard; ohne Nutzerprüfung für interne Aufrufer).
pub fn shot_row(shot_id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_shots WHERE id=?", &[&shot_id])
}

fn board_of_shot(uid: i64, shot_id: &str) -> Option<(Row, Row)> {
    let s = shot_row(shot_id)?;
    let b = own_board(uid, s.str("storyboard_id"))?;
    Some((b, s))
}

/// Anzeige-Form eines Storyboards (mit Aufnahmen).
pub fn board_json(b: &Row) -> Value {
    let shots = db::q("SELECT * FROM studio_shots WHERE storyboard_id=? ORDER BY ord", &[&b.str("id").to_string()]);
    json!({
        "id": b.str("id"), "title": b.str("title"), "status": b.str("status"),
        "chain": b.f64("chain") != 0.0, "parallel": b.f64("parallel") != 0.0,
        "est_total": b.opt_f64("est_total"), "error": b.opt_str("error"),
        "created_at": b.f64("created_at"), "updated_at": b.f64("updated_at"),
        "shots": shots.iter().map(shot_json).collect::<Vec<_>>(),
    })
}

pub fn shot_json(s: &Row) -> Value {
    let params_all: Value = serde_json::from_str(s.str("params")).unwrap_or_else(|_| json!({}));
    let cast_ids: Value = serde_json::from_str(s.str("cast_ids")).unwrap_or_else(|_| json!([]));
    let shot = params_all.get("shot").cloned().unwrap_or(Value::Null);
    let look_id = params_all.get("look_id").cloned().unwrap_or(Value::Null);
    let mut params = params_all.clone();
    if let Some(o) = params.as_object_mut() {
        o.remove("shot");
        o.remove("look_id");
    }
    let status = if s.str("status") == "failed"
        && s.opt_str("error").is_some_and(|e| e.starts_with("needs_frame"))
    {
        "needs_frame".to_string()
    } else {
        s.str("status").to_string()
    };
    json!({
        "id": s.str("id"), "ord": s.f64("ord"), "prompt": s.str("prompt"),
        "model": s.str("model"), "mode": s.str("mode"), "params": params,
        "shot": shot, "look_id": look_id,
        "start_ref": s.opt_str("start_ref"), "end_ref": s.opt_str("end_ref"),
        "cast_ids": cast_ids, "job_id": s.opt_str("job_id"), "asset_id": s.opt_str("asset_id"),
        "status": status, "error": s.opt_str("error"),
    })
}

/// Signatur einer Aufnahme (für „fertig bleibt fertig, solange gleich“).
fn shot_signature(prompt: &str, model: &str, mode: &str, params: &Value, start_ref: Option<&str>, end_ref: Option<&str>, cast_ids: &Value) -> String {
    format!("{prompt}|{model}|{mode}|{params}|{}|{}|{cast_ids}", start_ref.unwrap_or(""), end_ref.unwrap_or(""))
}

fn shot_signature_of(s: &Row) -> String {
    let params: Value = serde_json::from_str(s.str("params")).unwrap_or_else(|_| json!({}));
    let cast_ids: Value = serde_json::from_str(s.str("cast_ids")).unwrap_or_else(|_| json!([]));
    shot_signature(s.str("prompt"), s.str("model"), s.str("mode"), &params, s.opt_str("start_ref"), s.opt_str("end_ref"), &cast_ids)
}

/// Storyboard anlegen/aktualisieren.
/// Sicherheitsregel (Punkt 9): Aufnahme-IDs aus der Anfrage werden nur übernommen,
/// wenn sie zu DIESEM Board gehören; sonst wird eine neue ID vergeben.
/// Regel (Punkt 10): Fertige Aufnahmen bleiben fertig, solange Prompt, Modell,
/// Parameter und Eingaben gleich sind (kein erneutes Bezahlen beim Bearbeiten).
pub fn upsert_board(uid: i64, body: &Value) -> Result<Row, String> {
    let id_in = body.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let title = cut(body.get("title").and_then(Value::as_str).unwrap_or("").trim(), 200);
    let chain = body.get("chain").and_then(Value::as_bool).unwrap_or(false);
    let parallel = body.get("parallel").and_then(Value::as_bool).unwrap_or(false);
    let now = db::now();
    check_sizes(body.get("shots").and_then(Value::as_array).map_or(&[], Vec::as_slice))?;
    let board_id = if id_in.is_empty() {
        let id = new_id("sb_");
        let n = db::ex_count(
            "INSERT INTO studio_storyboards(id, user_id, title, status, chain, parallel, created_at, updated_at) SELECT ?1,?2,?3,'draft',?4,?5,?6,?6 \
             WHERE (SELECT COUNT(*) FROM studio_storyboards WHERE user_id=?2) < ?7",
            &[&id, &uid, &title, &i64::from(chain), &i64::from(parallel), &now, &MAX_PER_USER],
        );
        if n == 0 {
            return Err(format!("Höchstens {MAX_PER_USER} Storyboards"));
        }
        id
    } else {
        own_board(uid, &id_in).ok_or_else(|| "Storyboard nicht gefunden".to_string())?;
        db::ex(
            "UPDATE studio_storyboards SET title=?, chain=?, parallel=?, updated_at=? WHERE id=? AND user_id=?",
            &[&title, &i64::from(chain), &i64::from(parallel), &now, &id_in, &uid],
        );
        id_in
    };
    if let Some(shots) = body.get("shots").and_then(Value::as_array) {
        let existing: Vec<Row> = db::q("SELECT * FROM studio_shots WHERE storyboard_id=?", &[&board_id]);
        let by_id: std::collections::HashMap<String, Row> = existing.iter().map(|r| (r.str("id").to_string(), r.clone())).collect();
        let mut seen_ids: Vec<String> = Vec::new();
        for (i, sh) in shots.iter().enumerate() {
            let prompt = cut(sh.get("prompt").and_then(Value::as_str).unwrap_or(""), 4000);
            let model = cut(sh.get("model").and_then(Value::as_str).unwrap_or("").trim(), 200);
            let mode = cut(sh.get("mode").and_then(Value::as_str).unwrap_or("").trim(), 60);
            let mut params = sh.get("params").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
            if let Some(sv) = sh.get("shot").filter(|v| v.as_object().is_some_and(|o| !o.is_empty()))
                && let Some(o) = params.as_object_mut()
            {
                o.insert("shot".into(), sv.clone());
            }
            if let Some(lv) = sh.get("look_id").filter(|v| !v.is_null())
                && let Some(o) = params.as_object_mut()
            {
                o.insert("look_id".into(), lv.clone());
            }
            let cast_ids = sh.get("cast_ids").and_then(Value::as_array).cloned().unwrap_or_default();
            let cast_v = Value::Array(cast_ids);
            let start_ref = sh.get("start_ref").and_then(Value::as_str).map(str::to_string);
            let end_ref = sh.get("end_ref").and_then(Value::as_str).map(str::to_string);
            // ID nur übernehmen, wenn sie zu diesem Board gehört (Punkt 9).
            let sid_in = sh.get("id").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
            let (sid, keep_done) = match &sid_in {
                Some(sid) if by_id.contains_key(sid) && !seen_ids.contains(sid) => {
                    let old = &by_id[sid];
                    let new_sig = shot_signature(&prompt, &model, &mode, &params, start_ref.as_deref(), end_ref.as_deref(), &cast_v);
                    // Laufendes ist bezahlt und bleibt, auch wenn der Text inzwischen anders ist; Fertiges nur, wenn es passt.
                    let keep = old.str("status") == "running" || (old.str("status") == "done" && shot_signature_of(old) == new_sig);
                    (sid.clone(), keep)
                }
                _ => (new_id("shot_"), false),
            };
            seen_ids.push(sid.clone());
            if keep_done {
                // Zeile samt Ergebnis unangetastet lassen, nur die Reihenfolge anpassen.
                db::ex("UPDATE studio_shots SET ord=?, updated_at=? WHERE id=? AND storyboard_id=?", &[&(i as i64), &now, &sid, &board_id]);
            } else if by_id.contains_key(&sid) {
                // Eigene Aufnahme ändern: zurück auf pending, alte Job-Zuordnung verwerfen
                // (der Versuchszähler steigt beim nächsten Start – Idempotenz schützt vor Doppelzahlung).
                db::ex(
                    "UPDATE studio_shots SET ord=?, prompt=?, model=?, mode=?, params=?, start_ref=?, end_ref=?, cast_ids=?, status='pending', job_id=NULL, asset_id=NULL, error=NULL, updated_at=? WHERE id=? AND storyboard_id=?",
                    &[&(i as i64), &prompt, &model, &mode, &params.to_string(), &start_ref, &end_ref, &cast_v.to_string(), &now, &sid, &board_id],
                );
            } else {
                db::ex(
                    "INSERT INTO studio_shots(id, storyboard_id, ord, prompt, model, mode, params, start_ref, end_ref, cast_ids, status, created_at, updated_at) \
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    &[&sid, &board_id, &(i as i64), &prompt, &model, &mode, &params.to_string(), &start_ref, &end_ref, &cast_v.to_string(), &"pending", &now, &now],
                );
            }
        }
        // Weggelassene Aufnahmen entfernen. Fertige Ergebnisse bleiben in der Mediathek, Laufendes bleibt bis zum Ende.
        for old in &existing {
            let oid = old.str("id").to_string();
            if !seen_ids.contains(&oid) && old.str("status") != "running" {
                db::ex("DELETE FROM studio_shots WHERE id=? AND storyboard_id=?", &[&oid, &board_id]);
            }
        }
    }
    own_board(uid, &board_id).ok_or_else(|| "Storyboard nicht gefunden".to_string())
}

/// Storyboard löschen (nur eigenes; Aufnahmen fallen per Fremdschlüssel mit).
pub fn remove_board(uid: i64, id: &str) -> bool {
    db::ex_count("DELETE FROM studio_storyboards WHERE id=? AND user_id=?", &[&id, &uid]) > 0
}

/// Gesamtschätzung einer Sequenz (Summe der Anbieter-Schätzungen).
pub async fn estimate_board(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap, board_id: &str) -> Result<Value, (u16, String)> {
    let uid = user.i64("id");
    let board = own_board(uid, board_id).ok_or((404, "Storyboard nicht gefunden".into()))?;
    let shots = db::q("SELECT * FROM studio_shots WHERE storyboard_id=? ORDER BY ord", &[&board_id.to_string()]);
    let ctx = gapi::Ctx::new(state.clone(), key.clone(), user.clone(), headers.clone());
    let mut total = 0.0f64;
    let mut per_shot: Vec<Value> = Vec::new();
    let chain = board.f64("chain") != 0.0;
    for (i, s) in shots.iter().enumerate() {
        // Fertiges und Laufendes ist schon bezahlt.
        if matches!(s.str("status"), "done" | "running") {
            per_shot.push(json!({"shot_id": s.str("id"), "estimated_cost": 0.0, "model": s.str("model"), "done": true}));
            continue;
        }
        let mut body = shot_body(uid, s)?;
        // In der Kette kommt das Startbild erst später dazu. Kann das Modell keins, jetzt melden statt nach der ersten Zahlung.
        if chain && i > 0 && s.opt_str("start_ref").is_none_or(str::is_empty) {
            if compilebody::max_inputs(s.str("model"), "start_frame") == 0 {
                return Err((400, format!("Aufnahme {}: Das Modell nimmt kein Startbild an und kann nicht an die vorige anschließen", i + 1)));
            }
            let mut inputs = body.get("inputs").and_then(Value::as_array).cloned().unwrap_or_default();
            inputs.push(json!({"role": "start_frame", "url": "https://example.com/input.png"}));
            body["inputs"] = json!(inputs);
        }
        match gapi::estimate(&ctx, &body).await {
            Ok(v) => {
                let est = v.get("estimated_cost").and_then(Value::as_f64).unwrap_or(0.0);
                total += est;
                per_shot.push(json!({"shot_id": s.str("id"), "estimated_cost": est, "model": v.get("model")}));
            }
            Err((st, m, _)) => return Err((st, m)),
        }
    }
    Ok(json!({"storyboard_id": board.str("id"), "estimated_total": total, "currency": "USD", "shots": per_shot}))
}

/// Anfrage-Body einer Aufnahme für `genmedia::api` bauen:
/// Besetzungs-Prompt erweitern, `shot`/`look_id` über den Compiler, Start-/End-Frame
/// und Besetzungs-Referenzen als Eingaben (`ref` mit Besitzprüfung).
pub fn shot_body(uid: i64, s: &Row) -> Result<Value, (u16, String)> {
    let expanded = cast::expand_prompt(uid, s.str("prompt"));
    let prompt = expanded.text;
    let params: Value = serde_json::from_str(s.str("params")).unwrap_or_else(|_| json!({}));
    let mut body = json!({"model": s.str("model"), "prompt": prompt, "params": params});
    if !s.str("mode").trim().is_empty() {
        body["mode"] = json!(s.str("mode"));
    }
    // look_id/shot aus params herauslösen und über den Compiler anwenden (Punkt 15).
    let look_id = body.pointer("/params/look_id").and_then(Value::as_str).map(str::to_string);
    let shot_v = body.get("params").and_then(|p| p.get("shot")).cloned();
    if let Some(o) = body.get_mut("params").and_then(Value::as_object_mut) {
        o.remove("look_id");
        o.remove("shot");
    }
    if let Some(l) = &look_id {
        body["look_id"] = json!(l);
    }
    if let Some(sv) = shot_v {
        body["shot"] = sv;
    }
    compilebody::apply_shot(uid, &mut body);
    let mut inputs: Vec<Value> = Vec::new();
    // Fehlt eine Eingabe, wird abgelehnt: Ein Video ohne das gewählte Startbild wäre bezahlt und falsch.
    let push_ref = |inputs: &mut Vec<Value>, role: &str, rf: &str| match resolve_ref_for_input(uid, rf) {
        Some(u) => {
            inputs.push(json!({"role": role, "url": u}));
            Ok(())
        }
        None => Err((404u16, format!("Aufnahme {}: Eine Eingabedatei ist nicht mehr verfügbar", s.i64("ord") + 1))),
    };
    if let Some(sr) = s.opt_str("start_ref") {
        push_ref(&mut inputs, "start_frame", sr)?;
    }
    if let Some(er) = s.opt_str("end_ref") {
        push_ref(&mut inputs, "end_frame", er)?;
    }
    // Bilder der Besetzung, soweit das Modell Referenzen annimmt; sonst trägt die Beschreibung im Prompt.
    let mut refs = expanded.refs.clone();
    if let Ok(ids) = serde_json::from_str::<Vec<Value>>(s.str("cast_ids")) {
        for it in &ids {
            let Some(cid) = it.as_str() else { continue };
            let Some(c) = cast::own_cast(uid, cid) else { continue };
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(c.str("refs")) {
                refs.extend(arr.iter().filter_map(Value::as_str).map(str::to_string));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    refs.retain(|r| seen.insert(r.clone()));
    refs.truncate(compilebody::max_inputs(s.str("model"), "reference"));
    for r in &refs {
        push_ref(&mut inputs, "reference", r)?;
    }
    if !inputs.is_empty() {
        body["inputs"] = Value::Array(inputs);
    }
    Ok(body)
}

/// Sequenz-Render starten. Gesamt-Budget wird per einzelner Reservierung je
/// Aufnahme geprüft (Punkt 14): Überschreitung mitten in der Sequenz → `partial`.
pub async fn start_render(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap, board_id: &str) -> Result<Value, (u16, String)> {
    let uid = user.i64("id");
    let board = own_board(uid, board_id).ok_or((404, "Storyboard nicht gefunden".into()))?;
    let est = estimate_board(state, key, user, headers, board_id).await?;
    let total = est.get("estimated_total").and_then(Value::as_f64).unwrap_or(0.0);
    if total <= 0.0 {
        let any_pending = db::q1("SELECT COUNT(*) n FROM studio_shots WHERE storyboard_id=? AND status='pending'", &[&board_id.to_string()]).map(|r| r.i64("n")).unwrap_or(0) > 0;
        if any_pending {
            return Err((402, "Preis für mindestens eine Aufnahme ist nicht hinterlegt".into()));
        }
    }
    save_ctx(user, headers, board_id)?;
    db::ex("UPDATE studio_storyboards SET status='rendering', est_total=?, error=NULL, updated_at=? WHERE id=? AND user_id=?", &[&total, &db::now(), &board_id, &uid]);
    advance(state, key, user, headers, board_id).await?;
    let b = own_board(uid, board_id).unwrap_or(board);
    Ok(board_json(&b))
}

/// Kontext der Anfrage am Storyboard aufheben; alle weiteren Aufnahmen laufen darin.
fn save_ctx(user: &Row, headers: &axum::http::HeaderMap, board_id: &str) -> Result<(), (u16, String)> {
    let models: Vec<String> = db::q("SELECT DISTINCT model FROM studio_shots WHERE storyboard_id=? AND status<>'done'", &[&board_id]).iter().map(|r| r.str("model").to_string()).collect();
    let c = runs::capture_ctx(headers, user, &models)?;
    db::ex(
        "UPDATE studio_storyboards SET lr_host=?, lr_geo=?, lr_tags=?, lr_project=?, lr_endpoint=? WHERE id=?",
        &[&c.host, &c.wish.unwrap_or_default(), &json!(c.tags).to_string(), &c.project_id, &c.endpoint, &board_id],
    );
    Ok(())
}

/// Weiter im Kontext des Starts, egal von welcher Adresse der Anstoß kommt. Gibt es den Endpoint nicht mehr, hält die Sequenz.
async fn advance_stored(state: &AppState, key: &Row, user: &Row, board: &Row) -> Result<Value, (u16, String)> {
    let stored = runs::stored_ctx_of(board);
    match runs::with_stored_ctx(&stored, advance(state, key, user, &stored.headers, board.str("id"))).await {
        Ok(r) => r,
        Err(why) => {
            db::ex("UPDATE studio_storyboards SET status='partial', error=?, updated_at=? WHERE id=?", &[&why, &db::now(), &board.str("id")]);
            Err((403, why))
        }
    }
}

/// Einzelne Aufnahme wiederholen (Versuchszähler steigt – neuer Idempotenz-Schlüssel).
pub async fn retry_shot(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap, shot_id: &str) -> Result<Value, (u16, String)> {
    let uid = user.i64("id");
    let (board, shot) = board_of_shot(uid, shot_id).ok_or((404, "Aufnahme nicht gefunden".into()))?;
    if shot.str("status") == "running" {
        return Err((409, "Aufnahme läuft bereits".into()));
    }
    db::ex(
        "UPDATE studio_shots SET status='pending', job_id=NULL, error=NULL, updated_at=? WHERE id=?",
        &[&db::now(), &shot_id],
    );
    if board.str("lr_host").is_empty() {
        save_ctx(user, headers, board.str("id"))?; // noch nie gestartet
    }
    db::ex(
        "UPDATE studio_storyboards SET status='rendering', error=NULL, updated_at=? WHERE id=?",
        &[&db::now(), &board.str("id")],
    );
    let board = own_board(uid, board.str("id")).unwrap_or(board);
    advance_stored(state, key, user, &board).await?;
    let s = shot_row(shot_id).ok_or((404, "Aufnahme nicht gefunden".into()))?;
    Ok(shot_json(&s))
}

/// Start-Frame einer Aufnahme setzen (Punkt 13: Kette mit Video braucht ein Bild).
pub fn set_shot_frame(uid: i64, shot_id: &str, rf: &str) -> Result<Row, (u16, String)> {
    let (board, shot) = board_of_shot(uid, shot_id).ok_or((404, "Aufnahme nicht gefunden".into()))?;
    if shot.str("status") == "running" {
        return Err((409, "Aufnahme läuft bereits".into()));
    }
    if resolve_ref_for_input(uid, rf).is_none() {
        return Err((404, "Bild-Verweis nicht gefunden oder fremd".into()));
    }
    db::ex(
        "UPDATE studio_shots SET start_ref=?, status=CASE WHEN status='failed' THEN 'pending' ELSE status END, error=NULL, updated_at=? WHERE id=?",
        &[&rf.to_string(), &db::now(), &shot_id],
    );
    // Hat genau diese Aufnahme die Sequenz angehalten, geht sie jetzt weiter (die Kosten waren schon bestätigt).
    if shot.opt_str("error").is_some_and(|e| e.starts_with("needs_frame")) {
        db::ex("UPDATE studio_storyboards SET status='rendering', error=NULL, updated_at=? WHERE id=? AND status='partial'", &[&db::now(), &board.str("id")]);
    }
    shot_row(shot_id).ok_or((404, "Aufnahme nicht gefunden".into()))
}

/// Bild-Asset der vorigen Aufnahme (Kette, Punkt 13): nur Bilder, nie Videos.
fn prev_image_ref(prev: &Row) -> Option<String> {
    let aid = prev.opt_str("asset_id")?.to_string();
    let a = db::q1("SELECT * FROM studio_assets WHERE id=?", &[&aid])?;
    if a.str("kind") != "image" && !a.str("content_type").starts_with("image/") {
        return None;
    }
    Some(aid)
}

/// Einen Schritt der Sequenz ausführen: fertige Jobs abholen, nächste Aufnahme(n) starten.
/// Rückgabe: aktualisiertes Storyboard. Sperre per bedingtem UPDATE gegen Doppelstarts;
/// Start mit Idempotenz-Schlüssel `sb:<shot>:<versuch>` (Punkt 12).
pub async fn advance(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap, board_id: &str) -> Result<Value, (u16, String)> {
    let uid = user.i64("id");
    let board = own_board(uid, board_id).ok_or((404, "Storyboard nicht gefunden".into()))?;
    let ctx = gapi::Ctx::new(state.clone(), key.clone(), user.clone(), headers.clone());
    let shots = db::q("SELECT * FROM studio_shots WHERE storyboard_id=? ORDER BY ord", &[&board_id.to_string()]);

    // 1) Laufende Jobs prüfen (Status holen, ggf. Asset anlegen).
    for s in &shots {
        if s.str("status") != "running" {
            continue;
        }
        let Some(jid) = s.opt_str("job_id").filter(|x| !x.trim().is_empty()).map(str::to_string) else {
            // Crash zwischen Claim und Job-Speicherung: per Idempotenz wieder aufnehmen (Punkt 12).
            // Der Versuch ist beim Sperren schon hochgezählt. Gibt es den Auftrag nicht, wurde er nie gestartet: nach einer
            // Schonfrist (der Start kann gerade laufen) noch einmal mit demselben Schlüssel.
            let idem = format!("sb:{}:{}", s.str("id"), s.i64("attempts"));
            if let Some(job) = gstore::job_by_idem(uid, &idem) {
                db::ex("UPDATE studio_shots SET job_id=?, updated_at=? WHERE id=? AND job_id IS NULL", &[&job.str("id"), &db::now(), &s.str("id")]);
            } else if s.f64("updated_at") < db::now() - 180.0 {
                db::ex("UPDATE studio_shots SET status='pending', attempts=attempts-1, updated_at=? WHERE id=? AND status='running' AND job_id IS NULL", &[&db::now(), &s.str("id")]);
            }
            continue;
        };
        match gapi::status(&ctx, &jid).await {
            Ok(job) => {
                let st = job.str("status").to_string();
                match st.as_str() {
                    "completed" => {
                        let asset = library::ensure_asset_for_job(&job);
                        db::ex(
                            "UPDATE studio_shots SET status='done', asset_id=?, error=NULL, updated_at=? WHERE id=? AND status='running'",
                            &[&asset, &db::now(), &s.str("id").to_string()],
                        );
                    }
                    "failed" | "blocked" | "canceled" | "expired" => {
                        db::ex(
                            "UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'",
                            &[&job.opt_str("error").map(str::to_string), &db::now(), &s.str("id").to_string()],
                        );
                    }
                    _ => {}
                }
            }
            Err((st, m, _)) => {
                if st == 404 {
                    db::ex(
                        "UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'",
                        &[&format!("Auftrag nicht gefunden: {m}"), &db::now(), &s.str("id").to_string()],
                    );
                }
            }
        }
    }

    let shots = db::q("SELECT * FROM studio_shots WHERE storyboard_id=? ORDER BY ord", &[&board_id.to_string()]);
    let chain = board.f64("chain") != 0.0;
    let parallel = board.f64("parallel") != 0.0;
    let any_running = shots.iter().any(|s| s.str("status") == "running");
    let all_done = !shots.is_empty() && shots.iter().all(|s| s.str("status") == "done");

    if all_done {
        db::ex("UPDATE studio_storyboards SET status='done', updated_at=? WHERE id=?", &[&db::now(), &board_id]);
        return Ok(board_json(&own_board(uid, board_id).unwrap_or(board)));
    }
    if any_running && !parallel {
        return Ok(board_json(&own_board(uid, board_id).unwrap_or(board)));
    }

    // 2) Nächste Aufnahmen starten (seriell oder parallel je nach Schalter).
    let mut prev: Option<Row> = None;
    let mut partial_reason: Option<String> = None;
    for s in &shots {
        if s.str("status") == "done" {
            prev = Some(s.clone());
            continue;
        }
        if s.str("status") == "failed" {
            if chain {
                break;
            }
            continue;
        }
        if s.str("status") != "pending" {
            continue;
        }
        // Kette: nur Bilder als Start-Frame (Punkt 13). Kein Bild → anhalten mit needs_frame.
        if chain
            && s.opt_str("start_ref").is_none()
            && let Some(p) = &prev
            && prev_image_ref(p).is_none()
        {
            db::ex(
                "UPDATE studio_shots SET status='failed', error='needs_frame: Kein Bild der vorigen Aufnahme – bitte ein Start-Bild wählen (POST /api/studio/shots/{id}/frame)', updated_at=? WHERE id=? AND status='pending'",
                &[&db::now(), &s.str("id").to_string()],
            );
            partial_reason = Some("needs_frame".into());
            break;
        }
        let attempt = s.i64("attempts") + 1;
        let claimed = db::ex_count(
            "UPDATE studio_shots SET status='running', attempts=?, updated_at=? WHERE id=? AND status='pending'",
            &[&attempt, &db::now(), &s.str("id").to_string()],
        ) > 0;
        if !claimed {
            continue;
        }
        let mut body = match shot_body(uid, s) {
            Ok(b) => b,
            Err((_, m)) => {
                db::ex("UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'", &[&m, &db::now(), &s.str("id")]);
                if !parallel {
                    break;
                }
                continue;
            }
        };
        if chain
            && s.opt_str("start_ref").is_none()
            && let Some(p) = &prev
            && let Some(aid) = prev_image_ref(p)
            && let Some(u) = resolve_ref_for_input(uid, &aid)
        {
            let inputs = body.get_mut("inputs").and_then(Value::as_array_mut);
            match inputs {
                Some(a) => a.push(json!({"role": "start_frame", "url": u})),
                None => body["inputs"] = json!([{"role": "start_frame", "url": u}]),
            }
        }
        // Budget je Aufnahme prüfen (Punkt 14): Reserve vor dem Start; bei Überschreitung partial.
        let est = match gapi::estimate(&ctx, &body).await {
            Ok(v) => v.get("estimated_cost").and_then(Value::as_f64).unwrap_or(0.0),
            Err((st, m, _)) => {
                tracing::info!("Storyboard {board_id}: Schätzung abgelehnt ({st})");
                db::ex("UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'", &[&m, &db::now(), &s.str("id").to_string()]);
                if !parallel {
                    break;
                }
                continue;
            }
        };
        if est > 0.0 {
            let (ok, why, guard) = crate::media_api::reserve(user, key, est);
            if !ok {
                partial_reason = Some(why.clone());
                db::ex(
                    "UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'",
                    &[&why, &db::now(), &s.str("id").to_string()],
                );
                if !parallel {
                    break;
                }
                continue;
            }
            drop(guard);
        }
        let idem = format!("sb:{}:{}", s.str("id"), attempt);
        match gapi::start(&ctx, &body, Some(&idem)).await {
            Ok(out) => {
                let jid = out.job.str("id").to_string();
                db::ex(
                    "UPDATE studio_shots SET job_id=?, updated_at=? WHERE id=? AND status='running'",
                    &[&jid, &db::now(), &s.str("id").to_string()],
                );
                if out.job.str("status") == "completed" {
                    let asset = library::ensure_asset_for_job(&out.job);
                    db::ex(
                        "UPDATE studio_shots SET status='done', asset_id=?, updated_at=? WHERE id=?",
                        &[&asset, &db::now(), &s.str("id").to_string()],
                    );
                }
            }
            Err((_st, m, _)) => {
                db::ex(
                    "UPDATE studio_shots SET status='failed', error=?, updated_at=? WHERE id=? AND status='running'",
                    &[&m.to_string(), &db::now(), &s.str("id").to_string()],
                );
            }
        }
        if !parallel {
            break;
        }
    }

    let b2 = own_board(uid, board_id).unwrap_or(board);
    let shots2 = db::q("SELECT * FROM studio_shots WHERE storyboard_id=? ORDER BY ord", &[&board_id.to_string()]);
    // In der Kette kommt nach einem Fehler nichts mehr dran.
    let blocked = chain && shots2.iter().any(|s| s.str("status") == "failed");
    let any_pending = !blocked && shots2.iter().any(|s| s.str("status") == "pending");
    let any_run = shots2.iter().any(|s| s.str("status") == "running");
    let all2_done = !shots2.is_empty() && shots2.iter().all(|s| s.str("status") == "done");
    // Punkt 14: `rendering` ohne laufende oder wartende Aufnahme darf es nicht geben.
    let st = if all2_done {
        "done"
    } else if any_run || any_pending {
        "rendering"
    } else {
        "partial"
    };
    let err = partial_reason.filter(|_| st == "partial");
    match &err {
        Some(e) => {
            db::ex("UPDATE studio_storyboards SET status=?, error=?, updated_at=? WHERE id=?", &[&st, &e, &db::now(), &board_id]);
        }
        None => {
            db::ex("UPDATE studio_storyboards SET status=?, updated_at=? WHERE id=?", &[&st, &db::now(), &board_id]);
        }
    }
    let b2 = own_board(uid, board_id).unwrap_or(b2);
    Ok(board_json(&b2))
}

/// Hintergrund-Lauf: rendernde Storyboards weiterführen (Aufnahme-Jobs pollen).
/// Kontext wie bei den Skill-Pipelines speichern/wiederherstellen (Punkt 11):
/// aktiver Playground-Key + gespeicherte Kopfzeilen statt leerer Map.
pub fn start(state: AppState) {
    tokio::spawn(async move {
        loop {
            tick(&state).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

/// Ein Takt (öffentlich für Tests).
pub async fn tick(state: &AppState) {
    for b in db::q("SELECT * FROM studio_storyboards WHERE status='rendering' ORDER BY updated_at LIMIT 20", &[]) {
        // Ein Knoten je Board und Takt: Zwei würden dieselben Aufträge doppelt nachfragen.
        let uid = b.i64("user_id");
        let Some(user) = db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&uid]) else {
            db::ex("UPDATE studio_storyboards SET status='partial', error='Konto gesperrt', updated_at=? WHERE id=?", &[&db::now(), &b.str("id")]);
            continue;
        };
        let Some(key_raw) = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]) else { continue };
        let key = super::auth::activate_playground(&key_raw);
        if let Err((st, m)) = advance_stored(state, &key, &user, &b).await {
            tracing::warn!("Storyboard {}: {st} {m}", b.str("id"));
        }
    }
    for s in db::q("SELECT job_id FROM studio_shots WHERE status='running' AND job_id IS NOT NULL LIMIT 50", &[]) {
        if let Some(jid) = s.opt_str("job_id")
            && let Some(job) = gstore::own_job(0, jid).or_else(|| gstore::job_by_id(jid))
        {
            crate::ext::genmedia::worker::poll_job(job).await;
        }
    }
}
