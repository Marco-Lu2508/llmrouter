//! Kosten-Vorschau VOR dem Senden: Text (Tokens × Preis, von–bis) und
//! Medien (Schätzung des Anbieters über `genmedia::api::estimate`).
//! Unbekannter Preis bedeutet Ablehnung, nie „kostenlos“ (Betreiber schützt sich).
use serde_json::{Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::api as gapi;
use crate::state::AppState;

/// Modell-Zeile zu einem Slug (für Preis und Eingabefähigkeit).
pub fn resolve(slug: &str) -> Option<Row> {
    crate::core::models::resolve_model(slug.trim()).map(|(m, _)| m)
}

/// Darf der Nutzer dieses Modell sehen (Modell-Regeln + Key-Stand)?
pub fn model_allowed(key: &Row, user: &Row, slug: &str) -> Result<String, (u16, String)> {
    let Some(m) = resolve(slug) else {
        return Err((404, format!("Unbekanntes Modell '{slug}'")));
    };
    let mslug = m.str("slug").to_string();
    if let Err(d) = crate::core::models::model_rule(Some(user), &mslug) {
        return Err((403, d.message));
    }
    let (ok, st, why) = crate::core::key_state(key, Some(&mslug), false);
    if !ok {
        return Err((st, crate::brand::msg(&why).to_string()));
    }
    Ok(mslug)
}

/// Kann das Modell Bilder als Eingabe (für Besetzungs-Referenzen und Anhänge)?
/// Grundlage ist `input_modalities` des Modells (wie im Chat-Picker).
pub fn model_accepts_images(slug: &str) -> bool {
    let Some(m) = resolve(slug) else { return false };
    let mods = m.opt_str("input_modalities").unwrap_or("text");
    mods.split(',').any(|x| x.trim() == "image")
}

/// Kann das Modell Dateien als Eingabe (für PDF-`file`-Teile)? Grundlage wie bei Bildern.
pub fn model_accepts_files(slug: &str) -> bool {
    let Some(m) = resolve(slug) else { return false };
    let mods = m.opt_str("input_modalities").unwrap_or("text");
    mods.split(',').any(|x| x.trim() == "file")
}

/// Grobe Token-Schätzung aus dem Verlauf (4 Zeichen ≈ 1 Token, Bilder pauschal).
/// Nur für die Vorschau – abgerechnet wird immer der echte Verbrauch des Anbieters.
pub fn estimate_tokens(messages: &[Value]) -> i64 {
    let mut chars: i64 = 0;
    let mut images: i64 = 0;
    for m in messages {
        match m.get("content") {
            Some(Value::String(s)) => chars += s.len() as i64,
            Some(Value::Array(parts)) => {
                for p in parts {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        chars += t.len() as i64;
                    }
                    if p.get("type").and_then(Value::as_str) == Some("image_url")
                        || p.get("image_url").is_some()
                        || p.get("type").and_then(Value::as_str) == Some("image")
                    {
                        images += 1;
                    }
                }
            }
            Some(_) => chars += 200,
            None => {}
        }
    }
    (chars / 4).max(1) + images * 1000
}

/// Text-Vorschau: billigste und teuerste erreichbare Route, Ergebnis von–bis.
/// `min_out`/`max_out` aus der Anfrage (Standard 1000).
pub fn preview_text(key: &Row, user: &Row, slug: &str, est_in: i64, min_out: i64, max_out: i64) -> Result<Value, (u16, String)> {
    let mslug = model_allowed(key, user, slug)?;
    let Some(m) = resolve(&mslug) else {
        return Err((404, format!("Unbekanntes Modell '{slug}'")));
    };
    let routes = crate::core::routing::routes_for(m.i64("id"), None, Some(user));
    if routes.is_empty() {
        return Err((503, format!("Für '{mslug}' ist gerade kein Provider verfügbar")));
    }
    let lo = min_out.max(1);
    let hi = max_out.max(lo);
    let mut best: Option<(f64, f64)> = None; // (von, bis) je Route
    for r in &routes {
        let p = crate::core::prices::effective_prices_r(r, est_in, None, false, None);
        if p.in_ <= 0.0 && p.out <= 0.0 {
            continue; // Preis unbekannt → Route zählt nicht
        }
        let von = (est_in as f64 * p.in_ + lo as f64 * p.out) / 1_000_000.0;
        let bis = (est_in as f64 * p.in_ + hi as f64 * p.out) / 1_000_000.0;
        let cand = (von, bis);
        best = Some(match best {
            None => cand,
            Some((bv, bb)) => (bv.min(cand.0), bb.max(cand.1)),
        });
    }
    match best {
        Some((v, b)) => Ok(json!({
            "model": mslug, "kind": "text", "currency": "USD",
            "estimated_tokens_in": est_in,
            "estimated_cost_from": v, "estimated_cost_to": b,
        })),
        None => Err((402, "Preis für dieses Modell ist nicht hinterlegt".into())),
    }
}

/// Der `genmedia`-Kontext des Playground-Keys (gleiche Prüfungen wie der HTTP-Weg).
pub fn gen_ctx(state: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap) -> gapi::Ctx {
    gapi::Ctx::new(state.clone(), key.clone(), user.clone(), headers.clone())
}

/// Medien-Vorschau über die Anbieter-Schätzung (kostet nichts).
pub async fn preview_media(
    state: &AppState,
    key: &Row,
    user: &Row,
    headers: &axum::http::HeaderMap,
    body: &Value,
) -> Result<Value, (u16, String)> {
    let ctx = gen_ctx(state, key, user, headers);
    gapi::estimate(&ctx, body).await.map_err(|(s, m, _)| (s, m))
}
