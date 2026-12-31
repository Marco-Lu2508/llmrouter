//! Prompt-Compiler-Anwendung (Punkt 15): `shot`/`look_id` überall gleich in
//! einen Medien-Body übersetzen – über `skills::compile`, nie als deutscher
//! Freitext („Kamera: …“) und nie als unbekannte Parameter ans Modell.
use serde_json::{Value, json};

use crate::db::{Row, RowExt};

use super::looks as looks_mod;

/// Look-Felder und `shot`-Struktur in eine `ShotSpec` überführen.
pub fn shot_spec_for(body: &Value, look: Option<&Row>) -> crate::ext::skills::compile::ShotSpec {
    let mut spec = crate::ext::skills::compile::shot_from_value(body.get("shot").unwrap_or(body));
    if let Some(l) = look {
        if spec.camera_move.trim().is_empty() {
            spec.camera_move = l.str("movement").to_string();
        }
        if spec.camera_angle.trim().is_empty() {
            spec.camera_angle = l.str("camera").to_string();
        }
        if spec.light.trim().is_empty() {
            spec.light = l.str("light").to_string();
        }
        if spec.style.trim().is_empty() {
            spec.style = [l.str("lens"), l.str("color")].iter().map(|t| t.trim()).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(", ");
        }
        if spec.negative.trim().is_empty() {
            spec.negative = l.str("negative").to_string();
        }
    }
    // Selbst geschriebenes „ohne …“ gilt zusätzlich zum Look.
    let own = body.get("negative_prompt").and_then(Value::as_str).unwrap_or("").trim();
    if !own.is_empty() {
        spec.negative = if spec.negative.trim().is_empty() { own.to_string() } else { format!("{own}, {}", spec.negative) };
    }
    // Direkte Body-Felder als Shot-Angaben (falls vorhanden).
    let g = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    if spec.camera_move.trim().is_empty() {
        spec.camera_move = g("camera_move");
    }
    if spec.light.trim().is_empty() {
        spec.light = g("light");
    }
    spec
}

/// `shot`/`look_id` eines Medien-Bodys auswerten: Prompt aus dem Compiler,
/// Parameter nur als bekannte Felder (die Generik-Validierung kennt sie).
/// Der Body wird angepasst (prompt/params/negative_prompt), `shot`/`look_id` entfernt.
pub fn apply_shot(uid: i64, body: &mut Value) {
    let look_id = body.get("look_id").and_then(Value::as_str).map(str::to_string);
    let look = look_id.as_deref().and_then(|id| looks_mod::visible_look(uid, id));
    let model = body.get("model").and_then(Value::as_str).unwrap_or("").to_string();
    let spec = shot_spec_for(body, look.as_ref());
    let prompt_in = body.get("prompt").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if spec.subject.trim().is_empty() && prompt_in.is_empty() && look.is_none() && body.get("shot").is_none() {
        return;
    }
    let mut shot = spec.clone();
    if shot.subject.trim().is_empty() {
        shot.subject = prompt_in.clone();
    }
    // Modellfamilie und Caps bestimmen (wie /v1/media/compile).
    let (caps, fam) = caps_for_model(&model);
    let out = crate::ext::skills::compile::compile(&shot, &caps, fam);
    let subjective = if prompt_in.is_empty() || out.prompt == prompt_in { out.prompt.clone() } else if out.prompt.is_empty() { prompt_in.clone() } else { out.prompt.clone() };
    let params_obj = body.get("params").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut params = params_obj;
    for (k, v) in &out.params {
        // Ausdrücklich Gewähltes geht vor.
        params.entry(k.clone()).or_insert_with(|| v.clone());
    }
    if let Some(o) = body.as_object_mut() {
        o.insert("prompt".into(), json!(subjective));
        if !params.is_empty() {
            o.insert("params".into(), Value::Object(params));
        }
        o.remove("negative_prompt");
        if !out.negative.trim().is_empty() {
            o.insert("negative_prompt".into(), json!(out.negative));
        }
        o.remove("shot");
        o.remove("look_id");
        // Look-Felder nie als unbekannte Parameter durchreichen.
        for k in ["camera", "lens", "movement", "light", "color", "colour"] {
            if let Some(p) = o.get_mut("params").and_then(Value::as_object_mut) {
                p.remove(k);
            }
        }
    }
}

fn caps_for_model(model: &str) -> (crate::ext::genmedia::caps::Caps, crate::ext::skills::compile::Family) {
    use crate::ext::skills::compile::Family;
    if model.is_empty() {
        return (Default::default(), Family::Generic);
    }
    let Some((mrow, _)) = crate::core::models::resolve_model(model) else {
        return (Default::default(), Family::Generic);
    };
    let routes = crate::core::routing::routes_for(mrow.i64("id"), None, None);
    for r in &routes {
        let rr = crate::proxy::util::route_row(r);
        if let Some(c) = crate::ext::genmedia::caps::Caps::of_route(&rr) {
            let fam = Family::detect(&c, model);
            return (c, fam);
        }
    }
    (Default::default(), Family::detect(&Default::default(), model))
}

/// Wie viele Eingaben einer Rolle nimmt das Modell an?
pub fn max_inputs(model: &str, role: &str) -> usize {
    let (caps, _) = caps_for_model(model);
    caps.inputs.iter().filter(|i| json!(i.role) == json!(role)).map(|i| i.max.max(0) as usize).sum()
}

/// Studio-Anfrage in die Form von `genmedia` bringen, überall gleich (Schätzung, Start, Raster, Werkzeuge): Besetzung
/// einsetzen, Kamera/Licht/Look übersetzen, Verweise auflösen. Rückgabe: unbekannte `@Namen`.
pub fn prepare(uid: i64, body: &mut Value) -> Result<Vec<String>, (u16, String)> {
    if !body.is_object() {
        return Err((400, "Body muss ein JSON-Objekt sein".into()));
    }
    let model = body.get("model").and_then(Value::as_str).unwrap_or("").to_string();
    let ex = super::cast::expand_prompt(uid, body.get("prompt").and_then(Value::as_str).unwrap_or(""));
    if !ex.used.is_empty() {
        body["prompt"] = json!(ex.text);
        // Bilder der Besetzung nur in freie Referenz-Plätze: Selbst Gewähltes geht vor.
        let mut inputs = body.get("inputs").and_then(Value::as_array).cloned().unwrap_or_default();
        let taken = inputs.iter().filter(|i| i.get("role").and_then(Value::as_str) == Some("reference")).count();
        inputs.extend(ex.refs.iter().take(max_inputs(&model, "reference").saturating_sub(taken)).map(|r| json!({"role": "reference", "url": r})));
        if !inputs.is_empty() {
            body["inputs"] = json!(inputs);
        }
    }
    if let Some(o) = body.as_object_mut()
        && o.get("look_id").is_some_and(|l| l.as_str().is_none_or(str::is_empty))
    {
        o.remove("look_id");
    }
    if let Some(l) = body.get("look_id").and_then(Value::as_str)
        && looks_mod::visible_look(uid, l).is_none()
    {
        return Err((404, "Look nicht gefunden".into()));
    }
    if body.get("shot").is_some() || body.get("look_id").is_some() {
        apply_shot(uid, body);
    }
    super::contract::resolve_inputs(uid, body)?;
    Ok(ex.unknown)
}
