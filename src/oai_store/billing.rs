//! Speicher-Abrechnung: periodischer Job überlebt Neustarts über
//! DB-Zeitstempel (`oai_vector_stores.last_billed_at`). Je Store wird
//! `usage_bytes` bei OpenAI abgefragt und GB-Tage laut Preisseite
//! ($0,10/GB-Tag, kein Freikontingent pro Nutzer) dem Besitzer als
//! Usage-Zeile gebucht – aufgerundet, lückenlos ab Erstellung, letzter
//! Abschnitt beim Löschen. Gesperrte Nutzer: Stores werden nicht weiter
//! genutzt (Gate oben weist Anfragen ab; Abrechnung läuft weiter, bis der
//! Store gelöscht ist) – Admin-Hinweis im Audit.
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::media_api::ceil8;
use crate::state::AppState;

use super::common::{GIB, Up, advance_store_billing, call_json, route_by_id};

/// Storage-Satz je GB-Tag (Preis-Seite, belegt): $0,10/GB-Tag, 1 GB frei pro
/// Organisation – Freikontingent wird NIE eingerechnet (Betreiber-Entscheidung).
/// GB = GiB (2^30 Byte, Preis-Seite „GB refers to binary gigabytes“).
pub const OAI_VECTOR_STORAGE_PER_GB_DAY: f64 = 0.10;

/// GB-Tage eines Abschnitts: usage_bytes (GiB) × Dauer (Tage).
pub fn gb_days(bytes: i64, secs: f64) -> f64 {
    (bytes.max(0) as f64 / GIB) * (secs.max(0.0) / 86400.0)
}

/// Gebühr eines Abschnitts, auf 1e-8 $ AUFGerundet (nie weniger als OpenAI).
pub fn section_fee(bytes: i64, secs: f64) -> f64 {
    let raw = gb_days(bytes, secs) * OAI_VECTOR_STORAGE_PER_GB_DAY;
    if raw <= 0.0 {
        0.0
    } else {
        ceil8(raw)
    }
}

async fn fetch_usage_bytes(state: &AppState, vsid: &str, route_id: i64) -> Option<i64> {
    let route = route_by_id(route_id)?;
    let up = call_json(state, &route, reqwest::Method::GET, &format!("/vector_stores/{vsid}"), None, "").await.ok()?;
    if up.status >= 400 {
        return None;
    }
    up.json.get("usage_bytes").and_then(Value::as_i64)
}

/// Einen Store bis `now_s` abrechnen. Rückgabe: gebuchter Betrag (0 wenn nichts fällig).
/// Der Abschnitt ist lückenlos: [last_billed_at, now_s]; last_billed_at wird
/// atomar (bedingtes UPDATE) auf now_s gesetzt, damit parallele Läufe nicht doppelt buchen.
pub async fn bill_store(state: &AppState, store: &Row, now_s: f64) -> f64 {
    let vsid = store.str("id").to_string();
    let since = store.f64("last_billed_at");
    let secs = now_s - since;
    if secs <= 0.0 {
        return 0.0;
    }
    let Some(bytes) = fetch_usage_bytes(state, &vsid, store.i64("route_id")).await else {
        return 0.0; // Upstream-Fehler: Abschnitt bleibt offen, nächster Lauf holt ihn nach
    };
    let fee = section_fee(bytes, secs);
    // Atomar beanspruchen: nur wenn last_billed_at noch == since ist
    let n = db::ex_count(
        "UPDATE oai_vector_stores SET last_billed_at=?, billed_bytes=? WHERE id=? AND last_billed_at=?",
        &[&now_s, &bytes, &vsid, &since],
    );
    if n == 0 {
        return 0.0; // paralleler Lauf war schneller
    }
    if fee <= 0.0 {
        return 0.0;
    }
    book_storage_fee(store, fee, bytes, secs, now_s);
    fee
}

fn book_storage_fee(store: &Row, fee: f64, bytes: i64, secs: f64, now_s: f64) {
    let mut kw = Row::new();
    let mut put = |k: &str, v: Value| {
        kw.insert(k.to_string(), v);
    };
    put("gen_id", json!(store.str("id").to_string()));
    put("user_id", json!(store.i64("user_id")));
    put("key_id", json!(store.i64("key_id")));
    put("ts", json!(now_s));
    put("model", json!("vector_storage"));
    put("route_id", json!(store.i64("route_id")));
    put("provider", json!("openai"));
    put("api_format", json!("vector_stores"));
    put("media_kind", json!("vector_storage"));
    put("media_units", json!(gb_days(bytes, secs)));
    put("media_detail", json!({"vector_store_id": store.str("id"), "usage_bytes": bytes, "seconds": secs}));
    put("cost", json!(fee));
    put("cost_fees", json!(fee));
    put("fee_cost", json!(fee));
    put("status", json!(200));
    put("cost_src", json!("provider"));
    core::record_usage(kw);
}

/// Budget-/Limit-Hinweis vor einer gebührenpflichtigen Anlage (Container):
/// Some(Text) = nicht genug Spielraum (402 beim Aufrufer). Monatliches
/// Kosten-Limit des Nutzers wird mit der anstehenden Gebühr geprüft.
pub fn budget_note(user: &Row, key: &Row, fee: f64) -> Option<String> {
    if user.str("role") == "admin" {
        return None;
    }
    let cl = user.opt_f64("monthly_cost_limit").unwrap_or(0.0);
    if cl > 0.0 {
        let used = core::month_usage(user.i64("id"), None).f64("cost");
        if used + fee > cl {
            return Some("Monatliches Kosten-Limit würde mit dieser Gebühr überschritten – bitte Limit erhöhen oder Gebühr später erneut versuchen".into());
        }
    }
    let klc = key.opt_f64("limit_cost").unwrap_or(0.0);
    if klc > 0.0 {
        let kused = core::key_usage(key).f64("cost");
        if kused + fee > klc {
            return Some("Key-Kosten-Limit würde mit dieser Gebühr überschritten".into());
        }
    }
    None
}

/// Alle offenen Stores abrechnen (ein periodischer Durchlauf).
/// Rückgabe: Zahl der gebuchten Abschnitte.
/// Cleanup-vermerkte Stores (Nutzer gelöscht/gesperrt) werden nach der
/// Restbuchung upstream gelöscht und lokal geschlossen.
pub async fn bill_once(state: &AppState) -> usize {
    let now_s = core::now_ts();
    let mut booked = 0usize;
    let stores = db::q(
        "SELECT * FROM oai_vector_stores WHERE deleted_at IS NULL ORDER BY created_at",
        &[],
    );
    for store in &stores {
        let fee = bill_store(state, store, now_s).await;
        if fee > 0.0 {
            booked += 1;
        }
        if store.i64("cleanup_pending") != 0 {
            cleanup_store(state, store).await;
        }
    }
    // fix-files: vorgemerkte Upstream-Dateien (Datei-Brücke) miträumen
    let _ = cleanup_files_once(state).await;
    booked
}

async fn cleanup_store(state: &AppState, store: &Row) {
    let vsid = store.str("id").to_string();
    // Lokal erst schließen, wenn OpenAI den Store wirklich gelöscht hat (2xx) bzw. ihn nicht mehr kennt (404) –
    // sonst liefe der Speicher bei OpenAI unbemerkt und unberechnet weiter. Fehler: nächster Durchlauf versucht es neu.
    let gone = match route_by_id(store.i64("route_id")) {
        Some(route) => matches!(
            call_json(state, &route, reqwest::Method::DELETE, &format!("/vector_stores/{vsid}"), None, "").await,
            Ok(Up { status, .. }) if (200..300).contains(&status) || status == 404
        ),
        None => false,
    };
    if !gone {
        db::audit(
            "vector_store_cleanup_failed",
            json!({"vector_store_id": vsid, "user_id": store.i64("user_id")}),
            Some(store.i64("user_id")),
        );
        return;
    }
    db::ex(
        "UPDATE oai_vector_stores SET deleted_at=?, cleanup_pending=0 WHERE id=? AND deleted_at IS NULL",
        &[&core::now_ts(), &vsid],
    );
    db::audit(
        "vector_store_cleanup",
        json!({"vector_store_id": vsid, "user_id": store.i64("user_id")}),
        Some(store.i64("user_id")),
    );
}

/// Gesperrte Nutzer: Hinweis für den Admin (Markierung bleibt, Abrechnung
/// läuft bis zur Löschung weiter; Gate weist Anfragen des Nutzers ab).
pub fn note_locked_owner(store: &Row) {
    db::audit(
        "vector_store_locked_owner",
        json!({"vector_store_id": store.str("id"), "user_id": store.i64("user_id"),
            "note": "Besitzer gesperrt – Store wird nicht mehr genutzt, Abrechnung bis zur Löschung"}),
        Some(store.i64("user_id")),
    );
}

/// fix-files: vorgemerkte Upstream-Dateien (Datei-Brücke) löschen. Eine Zeile
/// wird erst entfernt, wenn OpenAI die Kopie bestätigt gelöscht hat (2xx/404);
/// sonst bleibt sie vorgemerkt für den nächsten Durchlauf.
/// Rückgabe: Zahl der geschlossenen Zeilen.
pub async fn cleanup_files_once(state: &AppState) -> usize {
    let mut closed = 0usize;
    let rows = db::q(
        "SELECT router_id, provider_id, purpose, upstream_id FROM oai_file_map WHERE pending_delete=1 ORDER BY created_at",
        &[],
    );
    for r in &rows {
        let pid = r.i64("provider_id");
        let up = r.str("upstream_id").to_string();
        let rid = r.str("router_id").to_string();
        let purp = r.str("purpose").to_string();
        if crate::oai_store::filebridge::delete_upstream_copy(state, pid, &up).await {
            db::ex(
                "DELETE FROM oai_file_map WHERE router_id=? AND provider_id=? AND purpose=?",
                &[&rid, &pid, &purp],
            );
            closed += 1;
        } else {
            db::audit(
                "file_bridge_cleanup_failed",
                json!({"router_id": rid, "upstream_id": up, "provider_id": pid}),
                None,
            );
        }
    }
    closed
}

/// Hintergrund-Schleife (Registrierung in lifespan.rs, nur Job-Registrierung).
pub async fn run_loop(state: AppState) {
    loop {
        let _ = bill_once(&state).await;
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// Für Tests: Abschnitt direkt ohne Upstream-Call buchen (usage_bytes gegeben).
/// (bill_store ist der echte Weg; diese Hilfsfunktion spiegelt nur die Formel.)
pub fn _fee_only(bytes: i64, secs: f64) -> f64 {
    section_fee(bytes, secs)
}

#[allow(dead_code)]
fn _unused(_s: &AppState) {
    let _ = advance_store_billing;
}
