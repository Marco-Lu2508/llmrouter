//! Batch mit `endpoint: "/v1/responses"` (OpenAI nativ, developers.openai.com Batch-Guide):
//! Einreichung/Abrechnung wie die vorhandenen Batch-Endpunkte, aber je Zeile Responses-Semantik.
//! Preis: Batch 50 % gegenüber synchron (Hersteller-Preisseite) – Faktor kommt aus der
//! Anbieter-Zeile (`batch_factor`, Standard 0.5 bei `batch_api=openai`) wie bei Chat-Batches.
//! Gebühren-Tools einer Zeile zählen nur, wenn die Gebühr aus dem Batch-Output gezählt wird
//! (Web-Suche u. a. über `oai_fee_params`/`fees_from_oai_response`) – sonst wird die Zeile
//! mit klarer 400-Meldung abgelehnt (Operator-Regel, nie still durchlassen).

use serde_json::{Map, Value, json};

use crate::core::Route;
use crate::db;
use crate::proxy;
use crate::proxy::util::{pystr, truthy};

/// Tools, deren Gebühr der Router aus dem Batch-Output sicher zählt (ent-fees):
/// Web-Suche (Call-Zahl im Output), Code-Interpreter/Shell (Container aus dem Output),
/// Bild-Generation (Image-Calls + Image-Tokens in `usage`). Alles andere (file_search,
/// computer, tool_search) bleibt 400 – Gebühr nicht belegt bzw. Vector Stores fehlen.
pub const COUNTED_FEE_TOOLS: &[&str] = &["web_search", "web_search_preview", "code_interpreter", "image_generation", "mcp"];

fn tool_types(body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ts) = body.get("tools").and_then(Value::as_array) {
        for t in ts {
            if let Some(ty) = t.get("type").and_then(Value::as_str) {
                out.push(ty.to_string());
            }
            if let Some(inner) = t.get("tools").and_then(Value::as_array) {
                for nt in inner {
                    if let Some(ty) = nt.get("type").and_then(Value::as_str) {
                        out.push(ty.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Ownership je Batch-Zeile (wie im Live-Pfad): Verweise auf gespeicherte Objekte beim Anbieter dürfen nur auf
/// eigene zeigen – alle Batch-Zeilen laufen über dasselbe Anbieter-Konto des Betreibers, eine fremde ID würde dort
/// funktionieren. Datei-IDs gibt es im Batch nicht (die Datei-Brücke lädt nur im Live-Pfad hoch) → klare 400.
pub fn check_responses_ownership(user_id: i64, body: &Value) -> Result<(), String> {
    if let Some(p) = body.get("previous_response_id").filter(|v| truthy(Some(v))).map(pystr) {
        let own = db::q1("SELECT 1 FROM usage WHERE gen_id=? AND user_id=? LIMIT 1", &[&p, &user_id]).is_some()
            || db::q1("SELECT 1 FROM bg_jobs WHERE response_id=? AND user_id=? LIMIT 1", &[&p, &user_id]).is_some();
        if !own {
            return Err("previous_response_id unbekannt (oder gehört nicht zu deinem Account)".into());
        }
    }
    let conv = match body.get("conversation") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str).map(String::from),
        _ => None,
    };
    if let Some(c) = conv.filter(|c| !c.is_empty())
        && db::q1("SELECT 1 FROM conv_owners WHERE conversation_id=? AND user_id=?", &[&c, &user_id]).is_none()
    {
        return Err("`conversation` unbekannt (oder gehört nicht zu deinem Account)".into());
    }
    if let Some(w) = crate::oai_store::gates::check_container_reference(user_id, body) {
        return Err(w);
    }
    fn has_file_ref(v: &Value) -> bool {
        match v {
            Value::Object(m) => {
                m.get("file_id").is_some_and(|x| truthy(Some(x)))
                    || m.get("file_ids").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
                    || m.get("vector_store_ids").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
                    || m.values().any(has_file_ref)
            }
            Value::Array(a) => a.iter().any(has_file_ref),
            _ => false,
        }
    }
    if has_file_ref(body) {
        return Err("Datei-Verweise (`file_id`/`file_ids`) werden im Batch nicht unterstützt – Inhalte bitte inline senden (z. B. `file_data`) oder den Request synchron stellen".into());
    }
    Ok(())
}

/// Zeilen-Prüfung für Responses-Bodies (ohne Routenwissen): `input` vorhanden, keine
/// nicht gezählten Gebühren-Tools, keine Audio-Eingaben (wie Chat-Batches), kein Streaming.
pub fn check_responses_body(body: &Value) -> Result<(), String> {
    if !body.is_object() {
        return Err("ungültiger Request (kein JSON-Objekt)".into());
    }
    if truthy(body.get("stream")) {
        return Err("Streaming wird im Batch nicht unterstützt (`stream` muss weg)".into());
    }
    if !truthy(body.get("input")) && !truthy(body.get("previous_response_id")) {
        return Err("Feld 'input' fehlt".into());
    }
    for ty in tool_types(body) {
        match ty.as_str() {
            "file_search" => {
                return Err("Tool-Typ 'file_search' wird nicht unterstützt – Vector Stores (Speicher-Abrechnung) fehlen im Router; bitte ohne file_search anfragen".into());
            }
            "computer_use_preview" | "computer" => {
                return Err("Computer-Use wird nicht unterstützt – eine eigene Gebühr ist in der Preis-Doku nicht belegt, der Router würde sie nicht sicher abrechnen".into());
            }
            "tool_search" => {
                return Err("Tool-Typ 'tool_search' wird nicht unterstützt – Gebühr in der Preis-Doku nicht belegt".into());
            }
            "custom" | "local_shell" | "shell" | "apply_patch" | "clock" | "video_read" => {
                return Err(format!("Tool-Typ '{ty}' wird im Batch nicht unterstützt (nur synchron nativ)"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Darf diese Route die Zeile ausführen? Native Responses-Route (OpenAI/Azure) oder
/// Übersetzungsweg über Chat (normale Pipeline). Gebühren-Hosted-Tools nur auf
/// OpenAI-direkt (belegte Sätze, wie Live-Responses) – sonst klare Ablehnung.
pub fn route_ok(route: &Route, body: &Value) -> Result<(), String> {
    let types = tool_types(body);
    let fee = types.iter().any(|t| COUNTED_FEE_TOOLS.contains(&t.as_str()) || t == "web_search" || t == "web_search_preview");
    if fee {
        let fam = crate::core::fees::family(route);
        if fam != crate::core::fees::Family::OpenAi {
            return Err("Gebührenpflichtige Hosted-Tools werden im Batch nur auf OpenAI-direkt-Routen abgerechnet (belegte Sätze) – bitte OpenAI-Modell nutzen oder Tool weglassen".into());
        }
    }
    // Bild-Tool: Bild-Modell muss belegt sein (wie Live).
    if types.iter().any(|t| t == "image_generation")
        && let Some(ts) = body.get("tools").and_then(Value::as_array)
    {
        for t in ts {
            if t.get("type").and_then(Value::as_str) == Some("image_generation") {
                let m = t.get("model").and_then(Value::as_str).unwrap_or("");
                if !crate::core::fees::oai_image_out_per_mtok_known(m) {
                    return Err(format!("Bild-Modell '{m}' ist nicht in der Preisliste (gpt-image-2/2.5) – Bild-Kosten wären nicht belegt"));
                }
            }
        }
    }
    Ok(())
}

/// Upstream-Payload einer Responses-Zeile für die gewählte Route bauen.
/// Native Route (OpenAI/Azure) → `native_payload` wie Live; sonst Chat-Übersetzung
/// wie der normale Responses-Endpunkt (kein stilles Verwerfen nativer-only Felder).
pub fn responses_upstream_body(body: &Value, route: &Route) -> Result<(String, Value), String> {
    if crate::responses::is_native(route) {
        let mut p = crate::responses::native::native_payload(body, route, None);
        if let Some(o) = p.as_object_mut() {
            // Batch ist nie Streaming (Doku); native_payload lässt `stream` aus RESP_FIELDS durch.
            o.shift_remove("stream");
            o.shift_remove("stream_options");
        }
        return Ok((format!("{}/responses", route.base_url.trim_end_matches('/')), p));
    }
    // Nicht-native Route: Responses → Chat (wirft 400 bei nativ-only Feldern wie Live).
    let cb = crate::responses::responses_to_chat_request(body).map_err(|e| e.0)?;
    // Chat-Pipeline baut den Upstream-Body (wie local.rs für Chat-Batches).
    proxy::build_upstream("openai", &cb, route, "chat", None)
}

/// Hosted-Gebühren einer fertigen Responses-Antwort zählen (Batch-Output enthält alles,
/// was der Live-Pfad auch sieht) – für Zeilen mit Gebühren-Tools.
pub fn row_fees(data: &Value, body: &Value) -> crate::core::fees::Fees {
    crate::core::fees::fees_from_oai_response(data, Some(body), crate::core::now_ts())
}

/// Gebühren-Parameter (Web-Suche-Preis, Container-GB) aus einem Responses-Body.
pub fn fee_params(body: &Value) -> (f64, f64, f64) {
    crate::core::fees::oai_fee_params(body)
}

/// JSON-Objekt als Map (für Payload-Eingriffe).
pub fn as_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// Modellname aus einem Responses-Body als String.
pub fn model_of(body: &Value) -> String {
    pystr(body.get("model").unwrap_or(&json!(null)))
}
