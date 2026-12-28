//! Port von app/responses.py (Teil „Nativ zu OpenAI“): Validierung, Payload-Bau, Abrechnungs-Helfer.
//! Operator-Entscheidung: Neue OpenAI-Funktionen werden NICHT nachgebaut – wo der Anbieter sie selbst
//! nicht kann (nicht-native Route oder Azure ohne Beleg), kommt ein klarer 400 mit Feldname.
use base64::Engine;
use serde_json::{Map, Value, json};

use super::{CLIENT_TOOLS, INCLUDE_OK, RESP_FIELDS, RESP_MIN_OUTPUT, is_azure, pyint0};
use crate::core::cost::{Breakdown, cost_breakdown_r};
use crate::core::Route;
use crate::db::self;
use crate::proxy::util::{pystr, truthy};
use crate::{reasoning, tiers, translate as tr};

/// Upstream-Modell ist GPT-6.3 Astra (Persistent/Audio/Video laut offizieller Doku nur dort).
pub fn is_astra63(upstream_model: &str) -> bool {
    upstream_model == "gpt-6.3-astra"
}

/// Fehlertext für ein Feld, das der gewählte Anbieter nicht nativ kann (nie still verwerfen).
pub fn native_only_field(field: &str, azure: bool) -> String {
    if azure {
        format!("`{field}` wird von Azure in der Responses-API nicht unterstützt (laut Azure-Doku nicht belegt) – nur bei OpenAI direkt verfügbar")
    } else {
        format!("`{field}` geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI/Azure) – für dieses Modell nicht verfügbar")
    }
}

fn tool_types(b: &Value) -> Vec<String> {
    b.get("tools").and_then(Value::as_array).map(|a| {
        a.iter().filter_map(|t| t.get("type").and_then(Value::as_str).map(str::to_string)).collect()
    }).unwrap_or_default()
}

fn has_input_type(b: &Value, want: &str) -> bool {
    fn walk(v: &Value, want: &str) -> bool {
        match v {
            Value::Object(m) => {
                m.get("type").and_then(Value::as_str) == Some(want)
                    || m.values().any(|x| walk(x, want))
            }
            Value::Array(a) => a.iter().any(|x| walk(x, want)),
            _ => false,
        }
    }
    b.get("input").is_some_and(|i| walk(i, want))
}

fn persistent_of(b: &Value) -> Option<Value> {
    b.get("reasoning").and_then(|r| r.get("experimental")).and_then(|e| e.get("persistent")).cloned().filter(|v| !v.is_null())
}

fn reasoning_context_of(b: &Value) -> Option<Value> {
    b.get("reasoning").and_then(|r| r.get("context")).cloned().filter(|v| !v.is_null())
}

fn cache_mode(b: &Value) -> Option<String> {
    let pco = b.get("prompt_cache_options").filter(|v| !v.is_null())?;
    pco.get("mode").and_then(Value::as_str).map(str::to_string)
}

fn cache_ttl(b: &Value) -> bool {
    b.get("prompt_cache_options").and_then(|p| p.get("ttl")).is_some_and(|v| !v.is_null())
}

fn has_include(b: &Value, want: &str) -> bool {
    b.get("include").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some(want)))
}

/// Jedststes Feld des Requests, das NICHT still in die Chat-Übersetzung fallen darf.
/// `azure=true`: nur Azure-belegte Features erlaubt (background/cancel/resume, s. Doku).
/// `azure=false`: nur native OpenAI-Felder; bei Nicht-nativ wird jeder dieser Fields 400.
pub fn native_only_field_hit(b: &Value, azure: bool) -> Option<String> {
    let field_err = |f: &str| native_only_field(f, azure);
    let types = tool_types(b);
    // Gebühren-Hosted-Tools (ent-fees): nur OpenAI direkt nativ abrechenbar; Azure/nicht-nativ -> 400.
    // file_search (ent-vs): nur OpenAI direkt, Store-Ownership prüft validate()-Gate (s. u.).
    for fe in ["web_search", "web_search_preview", "code_interpreter", "image_generation", "mcp", "file_search"] {
        if types.iter().any(|x| x == fe) {
            if azure { return Some(field_err(&format!("tools[].{fe}"))); }
            return Some(fe.to_string());
        }
    }
    {
        let tools_arr = b.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
        if tools_arr.iter().any(crate::proxy::tools::is_hosted_shell) {
            if azure { return Some(field_err("tools[].shell")); }
            return Some("shell".into());
        }
    }
    // Hosted-/Native-Tools zuerst (klarster Feldname)
    if types.iter().any(|t| t == "clock") {
        if azure { return Some(field_err("tools[].clock")); }
        // OpenAI: clock nur mit Persistent auf 6.3 – Modellprüfung unten; hier nur als nativ markieren,
        // damit Nicht-nativ-Routen 400 bekommen (s. prepare_native_gate). Auf nativ prüft validate().
        return Some("clock".into());
    }
    if types.iter().any(|t| t == "video_read") {
        if azure { return Some(field_err("tools[].video_read")); }
        return Some("video_read".into());
    }
    if persistent_of(b).is_some() {
        if azure { return Some(field_err("reasoning.experimental.persistent")); }
        return Some("reasoning.experimental.persistent".into());
    }
    if truthy(b.get("background")) {
        if azure {
            // Azure belegt background (ohne Fenster, store=true erzwungen in native_payload).
            if b.get("background_options").is_some_and(|v| !v.is_null()) {
                return Some(field_err("background_options"));
            }
        } else {
            return Some("background".into());
        }
    }
    if b.get("background_options").is_some_and(|v| !v.is_null()) && !truthy(b.get("background")) {
        return Some(if azure { field_err("background_options") } else { "background_options".into() });
    }
    if truthy(b.get("conversation")) {
        return Some(if azure { field_err("conversation") } else { "conversation".into() });
    }
    if has_input_type(b, "input_audio") {
        if azure { return Some(field_err("input_audio")); }
        return Some("input_audio".into());
    }
    if has_input_type(b, "input_video_reference") {
        if azure { return Some(field_err("input_video_reference")); }
        return Some("input_video_reference".into());
    }
    if reasoning_context_of(b).is_some() {
        if azure { return Some(field_err("reasoning.context")); }
        return Some("reasoning.context".into());
    }
    if let Some(m) = cache_mode(b) {
        if azure { return Some(field_err("prompt_cache_options.mode")); }
        if m != "explicit" { return Some("prompt_cache_options.mode".into()); }
        // explicit ist auf OpenAI belegt; Nicht-nativ darf es trotzdem nicht still verlieren:
        return Some("prompt_cache_options.mode".into());
    }
    if cache_ttl(b) {
        if azure { return Some(field_err("prompt_cache_options.ttl")); }
        return Some("prompt_cache_options.ttl".into());
    }
    if truthy(b.get("stream_options").and_then(|s| s.get("include_obfuscation"))) {
        if azure { return Some(field_err("stream_options.include_obfuscation")); }
        return Some("stream_options.include_obfuscation".into());
    }
    // hosted includes auf nicht-OpenAI: nur die freigegebenen sind übersetzbar/verlustfrei
    for w in ["web_search_call.results", "file_search_call.results", "computer_call_output.output.image_url", "code_interpreter_call.outputs"] {
        if has_include(b, w) {
            return Some(w.into());
        }
    }
    None
}

/// `_validate`: → Fehlertext oder None. Modell-/Provider-Gates, die der Route bedürfen, stehen in
/// `prepare_native_gate` (routes.rs) – hier nur request-lokale Regeln ohne Routenwissen.
pub fn validate(b: &Value) -> Option<String> {
    if !truthy(b.get("input")) && !truthy(b.get("previous_response_id")) {
        return Some("`input` fehlt".into());
    }
    // background_options nur mit background (OpenAI-Doku) – sonst 400 statt still verwerfen
    if b.get("background_options").is_some_and(|v| !v.is_null()) {
        if !truthy(b.get("background")) {
            return Some("`background_options` geht nur mit `background: true`".into());
        }
        let win = b.get("background_options").and_then(|o| o.get("completion_window")).and_then(Value::as_str);
        if let Some(w) = win && !["soonest", "2h", "8h"].contains(&w) {
            return Some("`background_options.completion_window` erlaubt sind soonest, 2h oder 8h".into());
        }
        if let Some(cid) = b.get("background_options").and_then(|o| o.get("continuation_id")) && !cid.is_null() && !cid.is_string() {
            return Some("`background_options.continuation_id` muss eine Zeichenkette sein".into());
        }
    }
    if let Some(p) = persistent_of(b) {
        let dl = p.get("deadline").and_then(Value::as_str).unwrap_or("");
        if dl != "24h" {
            return Some("`reasoning.experimental.persistent.deadline` erlaubt ist nur \"24h\"".into());
        }
        if truthy(b.get("reasoning").and_then(|r| r.get("effort"))) {
            return Some("`reasoning.experimental.persistent` geht nicht zusammen mit `reasoning.effort`".into());
        }
        if !truthy(b.get("background")) {
            return Some("`reasoning.experimental.persistent` geht nur mit `background: true`".into());
        }
    }
    if reasoning_context_of(b).is_some_and(|ctx| ctx.as_str() != Some("all_turns")) {
        return Some("`reasoning.context` erlaubt ist nur \"all_turns\"".into());
    }
    if let Some(pco) = b.get("prompt_cache_options").filter(|v| !v.is_null()) {
        let ok_in = |k: &str, allowed: &[&str]| match pco.get(k) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => allowed.contains(&s.as_str()),
            _ => false,
        };
        if !pco.is_object() || !ok_in("ttl", &["30m", "12h"]) || !ok_in("mode", &["auto", "implicit", "explicit"]) {
            return Some("prompt_cache_options: erlaubt sind mode implicit/explicit (auto gilt als implicit) und ttl \"30m\" oder \"12h\"".into());
        }
    }
    for k in ["conversation", "prompt"] {
        if truthy(b.get(k)) {
            return Some(format!("`{k}` (bei OpenAI gespeicherte Objekte) wird nicht unterstützt – Verlauf bitte in `input` senden"));
        }
    }
    // Audio/Video lokal prüfen (Größen/Forms) – Modell-Gate in prepare_native_gate
    if let Some(e) = check_audio_video(b) {
        return Some(e);
    }
    for t in b.get("tools").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        // Hosted Shell mit Container (ent-fees): jetzt abrechenbar (Container-Session aus der
        // Antwort gezählt) – lokale Shell bleibt Client-Tool. Verschachtelte Tools (namespace) prüfen.
        let ty = if t.is_object() { t.get("type").and_then(Value::as_str) } else { None };
        let nested = t.get("tools").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let mut check = vec![t.clone()];
        check.extend(nested.iter().cloned());
        for ct in &check {
            let cty = ct.get("type").and_then(Value::as_str);
            if cty == Some("file_search") {
                // ent-vs: nativ erlaubt, ABER nur wenn vector_store_ids gesetzt sind
                // (Ownership je Nutzer prüft das Gate in create_response vor dem
                // Upstream – fremde IDs werden nie gesendet). Hier nur die Form.
                let ids = ct.get("vector_store_ids").and_then(Value::as_array);
                if ids.is_none_or(|a| a.is_empty()) {
                    return Some("`file_search` braucht `vector_store_ids` (mindestens einen eigenen Vector Store – siehe POST /v1/vector_stores)".into());
                }
            }
            if cty == Some("shell") {
                // container_reference nur mit eigener container_id (Ownership-Gate);
                // container_auto bleibt abrechenbar (Session aus der Antwort gezählt).
                if let Some(env) = ct.get("environment")
                    && env.get("type").and_then(Value::as_str) == Some("container_reference")
                    && !truthy(env.get("container_id"))
                {
                    return Some("`container_reference` braucht `container_id` (eigener Container aus POST /v1/containers)".into());
                }
            }
            if cty == Some("computer_use_preview") || cty == Some("computer") {
                return Some("Computer-Use wird nicht unterstützt – eine eigene Gebühr ist in der Preis-Doku nicht belegt, der Router würde sie nicht sicher abrechnen.".into());
            }
            if cty == Some("tool_search") {
                return Some("`tool_search` wird nicht unterstützt – Gebühr in der Preis-Doku nicht belegt.".into());
            }
            if !cty.is_some_and(|x| CLIENT_TOOLS.contains(&x) || crate::proxy::tools::FEE_HOSTED_TOOLS.contains(&x)) {
                let shown = if ct.is_object() { ct.get("type").map(pystr).unwrap_or_else(|| "None".into()) } else { pystr(ct) };
                return Some(format!("Tool-Typ '{shown}' wird nicht unterstützt"));
            }
        }
        let _ = ty;
    }
    // Bild-Modell muss belegt sein (Preisliste), sonst 400 statt schätzen.
    if let Some(tools) = b.get("tools").and_then(Value::as_array) {
        for t in tools {
            if t.get("type").and_then(Value::as_str) == Some("image_generation") {
                let m = t.get("model").and_then(Value::as_str).unwrap_or("");
                if !crate::core::fees::oai_image_out_per_mtok_known(m) {
                    return Some(format!("Bild-Modell '{m}' ist nicht in der Preisliste (gpt-image-2/2.5) – Bild-Kosten wären nicht belegt."));
                }
            }
        }
    }
    None
}

/// Audio-/Video-Form- und Größenprüfung (OpenAI-Doku: Audio ≤20 min, Feld ≤64 MiB dekodiert,
/// Inline-Data-URL ≤50 MiB inkl. Prefix/Base64; Video nur server+file_id bzw. client+video_id).
pub fn check_audio_video(b: &Value) -> Option<String> {
    fn walk(v: &Value, items: &mut Vec<Value>) {
        match v {
            Value::Object(m) => {
                if matches!(m.get("type").and_then(Value::as_str), Some("input_audio" | "input_video_reference")) {
                    items.push(v.clone());
                }
                for x in m.values() { walk(x, items); }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, items)),
            _ => {}
        }
    }
    let mut items = Vec::new();
    if let Some(i) = b.get("input") { walk(i, &mut items); }
    for it in &items {
        let ty = it.get("type").and_then(Value::as_str).unwrap_or("");
        if ty == "input_audio" {
            let has_fid = truthy(it.get("file_id"));
            let url = it.get("audio_url").and_then(Value::as_str).unwrap_or("");
            let has_url = !url.is_empty();
            if has_fid == has_url {
                return Some("`input_audio` braucht genau eines von `file_id` oder `audio_url`".into());
            }
            if has_url {
                if !url.starts_with("data:audio/") {
                    return Some("`input_audio.audio_url` muss eine Base64-Data-URL sein (`data:audio/…;base64,…`) – keine Remote-URL".into());
                }
                if url.len() > 50 * 1024 * 1024 {
                    return Some("`input_audio` als Data-URL zu groß (max. 50 MiB inkl. Prefix/Base64)".into());
                }
                // Dekodierte Größe grob schätzen (Base64 ohne Prefix * 3/4), Summe unten kumulativ
            }
            if let Some(f) = it.get("format") {
                let ft = f.get("type").and_then(Value::as_str).unwrap_or("");
                if ft == "audio/pcm" {
                    let sr = f.get("sample_rate").and_then(Value::as_i64).unwrap_or(0);
                    if !(8000..=48000).contains(&sr) {
                        return Some("`input_audio` format.sample_rate für audio/pcm muss 8000–48000 sein".into());
                    }
                }
            }
        } else if ty == "input_video_reference" {
            let exec = it.get("execution").and_then(Value::as_str).unwrap_or("");
            let has_fid = truthy(it.get("file_id"));
            let has_vid = truthy(it.get("video_id"));
            match exec {
                "server" if !has_fid => return Some("`input_video_reference` mit execution=server braucht `file_id`".into()),
                "client" if !has_vid => return Some("`input_video_reference` mit execution=client braucht `video_id`".into()),
                "server" | "client" => {}
                _ => return Some("`input_video_reference.execution` erlaubt sind server oder client".into()),
            }
        }
    }
    // Dekodierte Audio-Summe: grobe Obergrenze über Data-URL-Längen (Base64 ≈ 4/3) + fremde file_ids
    // (Größe unbekannt → Ownership/Gate entscheidet; hier nur Inline-Summe gegen 64 MiB).
    let mut inline_decoded: usize = 0;
    fn collect_url(v: &Value, acc: &mut usize) {
        match v {
            Value::Object(m) => {
                if m.get("type").and_then(Value::as_str) == Some("input_audio")
                    && let Some(u) = m.get("audio_url").and_then(Value::as_str)
                {
                    // Prefix bis zum Komma abziehen, Base64 auf dekodiert schätzen
                    let b64 = u.split(',').nth(1).unwrap_or("");
                    *acc += b64.len() * 3 / 4;
                }
                for x in m.values() { collect_url(x, acc); }
            }
            Value::Array(a) => a.iter().for_each(|x| collect_url(x, acc)),
            _ => {}
        }
    }
    if let Some(i) = b.get("input") { collect_url(i, &mut inline_decoded); }
    if inline_decoded > 64 * 1024 * 1024 {
        return Some("`input_audio`: mehr als 64 MiB dekodiertes Audio pro Request (laut Doku) – auf mehrere Requests verteilen".into());
    }
    None
}

/// Alle `file_id`-Werte aus Audio/Video-Inputs (für Ownership-Prüfung, nie fremde IDs an OpenAI).
pub fn audio_video_file_ids(b: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if matches!(m.get("type").and_then(Value::as_str), Some("input_audio" | "input_video_reference"))
                    && let Some(fid) = m.get("file_id").filter(|x| truthy(Some(x)))
                {
                    out.push(pystr(fid));
                }
                for x in m.values() { walk(x, out); }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(i) = b.get("input") { walk(i, &mut out); }
    out
}

/// Ownership: jede file_id muss dem Nutzer gehören (Router-DB `files`). Fremde/unbekannte → Fehlertext.
pub fn check_file_ownership(user_id: i64, b: &Value) -> Option<String> {
    for fid in audio_video_file_ids(b) {
        if fid.starts_with("file-") || fid.starts_with("file_") {
            // Router-eigene IDs haben die Form file_<hex>; OpenAI-eigene file-… sind hier unbekannt → ablehnen.
            let own = db::q1("SELECT 1 FROM files WHERE id=? AND user_id=? LIMIT 1", &[&fid, &user_id]).is_some();
            if !own {
                return Some("`file_id` unbekannt oder gehört nicht zu deinem Account – Datei bitte mit POST /v1/files (purpose user_data) hochladen".into());
            }
        } else if db::q1("SELECT 1 FROM files WHERE id=? AND user_id=? LIMIT 1", &[&fid, &user_id]).is_none() {
            return Some("`file_id` unbekannt oder gehört nicht zu deinem Account – Datei bitte mit POST /v1/files (purpose user_data) hochladen".into());
        }
    }
    // fix-files Datei-Brücke: ALLE file_id/file_ids-Vorkommen (input_file,
    // input_image, input_audio, input_video_reference, code_interpreter auto,
    // shell container_auto – auch verschachtelt) müssen eigene Router-Dateien
    // sein. Rohe OpenAI-IDs / fremde Dateien → 400 vor dem Upstream; die
    // Umschreibung auf Upstream-IDs macht native_payload (route-abhängig).
    for (fid, _purp) in crate::oai_store::filebridge::collect_response_file_refs(b) {
        let own = fid.starts_with("file_")
            && db::q1("SELECT 1 FROM files WHERE id=? AND user_id=? LIMIT 1", &[&fid, &user_id]).is_some();
        if !own {
            return Some("`file_id` unbekannt oder gehört nicht zu deinem Account – Datei bitte mit POST /v1/files hochladen (rohe Anbieter-IDs werden nicht akzeptiert)".into());
        }
    }
    // file_search (ent-vs): alle vector_store_ids müssen dem Nutzer gehören –
    // fremde IDs werden nie an OpenAI gesendet (400 vor dem Upstream).
    if let Some(w) = crate::oai_store::gates::check_file_search_owned(user_id, b) {
        return Some(w);
    }
    // container_reference (ent-vs): nur eigene Container.
    if let Some(w) = crate::oai_store::gates::check_container_reference(user_id, b) {
        return Some(w);
    }
    None
}

/// Modell-/Provider-Gate für native Features (vor dem eigentlichen Call, nach Routenwahl).
/// `route` ist die gewählte (erste native) Route; Fehlertext → 400 mit Feldname.
pub fn prepare_native_gate(route: &Route, b: &Value) -> Option<String> {
    let azure = is_azure(route);
    // Azure: nur Belegtes (background ohne Fenster, store=true). Alles andere → 400 mit Feldname.
    if azure {
        if let Some(f) = native_only_field_hit(b, true) {
            // native_only_field_hit liefert für Azure bereits den Volltext für verbotene Felder;
            // für erlaubte (background ohne Fenster) liefert sie None.
            if f.starts_with('`') { return Some(f); }
            return Some(native_only_field(&f, true));
        }
        if truthy(b.get("background")) {
            if b.get("store") != Some(&Value::Bool(true)) {
                return Some("`background` auf Azure braucht `store: true` (laut Azure-Doku) – bitte `store: true` setzen".into());
            }
            if truthy(b.get("stream")) {
                // Azure-Doku: Resume nur wenn Original stream=true war; Start mit stream+background ist belegt.
            }
        }
        // prompt_cache_options auf Azure: nicht belegt → 400 (native_only_field_hit oben für mode/ttl,
        // aber explizites mode=implicit wäre dort schon gefangen; hier Rest abfangen)
        if b.get("prompt_cache_options").is_some_and(|v| !v.is_null()) {
            return Some(native_only_field("prompt_cache_options", true));
        }
        return None;
    }
    // OpenAI nativ: Features an Modell binden (laut Doku nur 6.3-Astra).
    let a63 = is_astra63(&route.upstream_model);
    // Gebühren-Hosted-Tools nur auf OpenAI direkt (Azure: keine belegten Sätze -> native_only_field_hit).
    // (Hier keine weitere Prüfung; die Feldprüfung oben fängt Azure ab.)
    let types = tool_types(b);
    if types.iter().any(|t| t == "clock") {
        if !a63 {
            return Some("`tools[].clock` (Persistent Reasoning) geht nur mit gpt-6.3-astra – für dieses Modell nicht verfügbar".into());
        }
        if persistent_of(b).is_none() {
            return Some("`tools[].clock` braucht `reasoning.experimental.persistent`".into());
        }
    }
    if persistent_of(b).is_some() && !a63 {
        return Some("`reasoning.experimental.persistent` geht nur mit gpt-6.3-astra – für dieses Modell nicht verfügbar".into());
    }
    if has_input_type(b, "input_audio") && !a63 {
        return Some("`input_audio` geht nur mit gpt-6.3-astra – für dieses Modell nicht verfügbar".into());
    }
    if (types.iter().any(|t| t == "video_read") || has_input_type(b, "input_video_reference")) && !a63 {
        return Some("`video_read`/`input_video_reference` geht nur mit gpt-6.3-astra – für dieses Modell nicht verfügbar".into());
    }
    None
}

/// Audio-Dauer (Sekunden) aller Inline-Audios + hochgeladenen Dateien (für 1200-Tok/min-Floor).
/// PCM: aus sample_rate + Base64-Länge; sonst: symphonia-Dekodierung (WAV/MP3/M4A/FLAC/OGG).
/// Unbekannt (kaputt/fremd) → None für dieses Item (Floor greift dann nicht – Gate hat vorher geprüft).
pub fn audio_seconds(b: &Value) -> Vec<f64> {
    fn walk(v: &Value, out: &mut Vec<f64>, user_id: i64) {
        match v {
            Value::Object(m) => {
                if m.get("type").and_then(Value::as_str) == Some("input_audio") {
                    if let Some(u) = m.get("audio_url").and_then(Value::as_str) {
                        if let Some(secs) = duration_of_data_url(u, m.get("format")) {
                            out.push(secs);
                        }
                    } else if let Some(fid) = m.get("file_id").filter(|x| truthy(Some(x))).map(pystr)
                        && let Some(bytes) = file_bytes(&fid, user_id)
                        && let Some(secs) = duration_of_bytes(&bytes, m.get("format"))
                    {
                        out.push(secs);
                    }
                }
                for x in m.values() { walk(x, out, user_id); }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out, user_id)),
            _ => {}
        }
    }
    let uid_hint = 0i64; // file_bytes unten löst user_id über den Eigentümer auf (s.u.)
    let mut out = Vec::new();
    if let Some(i) = b.get("input") { walk(i, &mut out, uid_hint); }
    out
}

fn file_bytes(fid: &str, _user_id: i64) -> Option<Vec<u8>> {
    let r = db::q1("SELECT content FROM files WHERE id=?", &[&fid])?;
    match r.get("content") {
        Some(Value::String(s)) => base64::engine::general_purpose::STANDARD.decode(s).ok(),
        _ => None,
    }
}

fn duration_of_data_url(u: &str, fmt: Option<&Value>) -> Option<f64> {
    let b64 = u.split(',').nth(1)?;
    if fmt.and_then(|f| f.get("type")).and_then(Value::as_str) == Some("audio/pcm") {
        let sr = fmt.and_then(|f| f.get("sample_rate")).and_then(Value::as_i64).unwrap_or(0);
        if sr <= 0 { return None; }
        let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        return Some(raw.len() as f64 / sr as f64 / 2.0);
    }
    // Media-Type aus Prefix für Hint ableiten
    let mt = u.strip_prefix("data:").and_then(|s| s.split(';').next()).unwrap_or("");
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    duration_of_bytes_hint(&bytes, mt)
}

fn duration_of_bytes(bytes: &[u8], fmt: Option<&Value>) -> Option<f64> {
    if fmt.and_then(|f| f.get("type")).and_then(Value::as_str) == Some("audio/pcm") {
        let sr = fmt.and_then(|f| f.get("sample_rate")).and_then(Value::as_i64).unwrap_or(0);
        if sr <= 0 { return None; }
        return Some(bytes.len() as f64 / sr as f64 / 2.0);
    }
    duration_of_bytes_hint(bytes, "")
}

fn duration_of_bytes_hint(bytes: &[u8], mime: &str) -> Option<f64> {
    use symphonia::core::codecs::audio::AudioDecoderOptions;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::formats::probe::Hint;
    use symphonia::core::io::MediaSourceStream;
    use symphonia::core::meta::MetadataOptions;
    // WAV-Header ohne Dekodierung (häufigster Fall, billig + exakt)
    if bytes.len() >= 44 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        let rate = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as f64;
        // data-Chunk finden
        let mut i = 12usize;
        while i + 8 <= bytes.len() {
            let id = &bytes[i..i + 4];
            let sz = u32::from_le_bytes(bytes[i + 4..i + 8].try_into().ok()?) as usize;
            if id == b"data" {
                if rate > 0.0 {
                    // 16-bit mono angenommen ist falsch bei Stereo – Byte-Rate aus Header (bytes 28..32)
                    let br = u32::from_le_bytes(bytes[28..32].try_into().ok()?) as f64;
                    if br > 0.0 { return Some(sz as f64 / br); }
                    return Some(sz as f64 / rate / 2.0);
                }
                return None;
            }
            i += 8 + sz + (sz % 2);
        }
        return None;
    }
    let ext = match mime {
        "audio/mpeg" => "mp3", "audio/mp4" => "m4a", "audio/wav" | "audio/x-wav" => "wav",
        "audio/webm" => "webm", "audio/ogg" => "ogg", _ => "",
    };
    let mss = MediaSourceStream::new(Box::new(std::io::Cursor::new(bytes.to_vec())), Default::default());
    let mut hint = Hint::new();
    if !ext.is_empty() { hint.with_extension(ext); }
    let mut format = symphonia::default::get_probe().probe(&hint, mss, FormatOptions::default(), MetadataOptions::default()).ok()?;
    let track = format.tracks().iter().find(|t| t.codec_params.as_ref().and_then(|c| c.audio()).is_some())?;
    let audio_params = track.codec_params.as_ref().and_then(|c| c.audio())?.clone();
    // Dauer aus num_frames/sample_rate, falls bekannt – sonst dekodieren (komprimiert, ≤20 min laut Gate)
    let rate = audio_params.sample_rate.unwrap_or(0) as f64;
    if rate > 0.0 && let Some(nf) = track.num_frames {
        return Some(nf as f64 / rate);
    }
    let tid = track.id;
    let mut dec = symphonia::default::get_codecs().make_audio_decoder(&audio_params, &AudioDecoderOptions::default()).ok()?;
    let mut frames: u64 = 0;
    while let Ok(Some(pkt)) = format.next_packet() {
        if pkt.track_id != tid { continue; }
        if let Ok(buf) = dec.decode(&pkt) {
            frames += buf.frames() as u64;
        }
        if rate > 0.0 && frames as f64 / rate > 1200.0 { break; }
    }
    if rate > 0.0 && frames > 0 { Some(frames as f64 / rate) } else { None }
}

/// `native_payload`: Client-Body → Payload für OpenAI /responses.
pub fn native_payload(b: &Value, route: &Route, tier: Option<&str>) -> Value {
    let azure = is_azure(route);
    let mut p = Map::new();
    for (k, v) in b.as_object().into_iter().flatten() {
        if RESP_FIELDS.contains(&k.as_str()) {
            p.insert(k.clone(), v.clone());
        }
    }
    p.insert("model".into(), json!(route.upstream_model));
    // `shell` ohne environment: ausdrücklich lokal (nie einen Container bei OpenAI starten lassen)
    if let Some(Value::Array(ts)) = p.get_mut("tools") {
        for t in ts.iter_mut().filter(|t| t.get("type").and_then(Value::as_str) == Some("shell")) {
            if let Some(o) = t.as_object_mut()
                && o.get("environment").is_none_or(Value::is_null)
            {
                o.insert("environment".into(), json!({"type": "local"}));
            }
        }
    }
    let store = b.get("store") == Some(&Value::Bool(true));
    // Azure: background braucht store=true (Doku) – Gate hat es geprüft, hier defensiv setzen.
    let store_eff = store || (azure && truthy(b.get("background")));
    p.insert("store".into(), json!(store_eff));
    if !store_eff && let Some(Value::Array(inp)) = p.get_mut("input") {
        // Denkspur-Items ohne encrypted_content kann OpenAI ohne store nicht auflösen → 400
        inp.retain(|i| !(i.is_object() && i.get("type").and_then(Value::as_str) == Some("reasoning") && !truthy(i.get("encrypted_content"))));
    }
    if let Some(Value::Array(inc)) = p.get_mut("include") {
        inc.retain(|x| x.as_str().is_some_and(|s| INCLUDE_OK.contains(&s)));
        if inc.is_empty() {
            p.shift_remove("include");
        }
    }
    // prompt_cache_options: auto ist unser Alias für implicit (OpenAI kennt nur implicit/explicit)
    if p.get_mut("prompt_cache_options").is_some_and(|pco| pco.as_object_mut().is_some_and(|o| {
        if o.get("mode").and_then(Value::as_str) == Some("auto") {
            o.insert("mode".into(), json!("implicit"));
            true
        } else { false }
    })) {
        // (Alias-Umschreibung oben; bool dient nur der Kollabierung)
    }
    // Auf Azure nicht belegte Felder gar nicht erst senden (Gate → 400, falls Client sie schickte;
    // hier nur Defense-in-depth, damit ein Durchrutschen nie unbemerkt an Azure geht).
    if azure {
        p.shift_remove("background_options");
        p.shift_remove("prompt_cache_options");
        p.shift_remove("stream_options");
    } else {
        // stream_options: nur include_obfuscation nativ (Rest strippen statt still 400 vom Anbieter)
        if let Some(Value::Object(so)) = p.get_mut("stream_options") {
            so.retain(|k, _| k == "include_obfuscation");
            if so.is_empty() { p.shift_remove("stream_options"); }
        }
    }
    let mo = route.max_output.filter(|m| *m != 0).unwrap_or(128_000); // ohne bekanntes Limit: 128K – nie unbegrenzt (Budget-Reservierung!)
    let want = pyint0(p.get("max_output_tokens"));
    if want <= 0 || want > mo {
        p.insert("max_output_tokens".into(), json!(mo));
    } else if want < RESP_MIN_OUTPUT {
        p.insert("max_output_tokens".into(), json!(RESP_MIN_OUTPUT)); // sonst 400 vom Anbieter
    }
    if let Some(Value::Object(r0)) = p.get("reasoning").cloned() {
        let mut r: Map<String, Value> = r0.into_iter().filter(|(k, _)| k == "effort" || k == "summary" || k == "context" || k == "experimental").collect();
        if truthy(r.get("effort")) {
            let mut tmp = Map::new();
            let mut rr = route.clone();
            rr.upstream_api = Some("responses".into()); // Responses-API: Stufen laut Modellseite (inkl. max)
            reasoning::apply_oa(&mut tmp, &json!({"reasoning_effort": r["effort"]}), "openai", &rr); // nie teurer als das Modell kann
            match tmp.get("reasoning_effort").filter(|v| truthy(Some(v))) {
                Some(e) => {
                    r.insert("effort".into(), e.clone());
                }
                None => {
                    r.shift_remove("effort");
                }
            }
        }
        // experimental nur persistent.deadline=24h nativ lassen (Gate hat Modell/background geprüft)
        if let Some(exp) = r.get_mut("experimental").and_then(Value::as_object_mut) {
            exp.retain(|k, v| k == "persistent" && v.get("deadline").and_then(Value::as_str) == Some("24h"));
            if exp.is_empty() {
                r.shift_remove("experimental");
            }
        }
        if azure {
            r.shift_remove("experimental");
            r.shift_remove("context");
        }
        if r.is_empty() {
            p.shift_remove("reasoning");
        } else {
            p.insert("reasoning".into(), Value::Object(r));
        }
    }
    tiers::apply(&mut p, route, tier);
    Value::Object(p)
}

/// fix-files Datei-Brücke für Responses: alle Router-file_ids (nach
/// check_file_ownership geprüft) einmal je Zweck zum Konto dieser Route
/// hochladen (bzw. Zuordnung wiederverwenden) und im Payload umschreiben.
/// Auf Azure läuft die Brücke nicht (Gate lehnt Datei-Inputs dort ohnehin ab);
/// ohne Datei-Refs ist der Body unverändert. Fehler = fertige Meldung (502).
pub async fn bridge_payload(
    state: &crate::state::AppState,
    payload: &mut Value,
    route: &Route,
) -> Result<(), String> {
    if is_azure(route) {
        return Ok(());
    }
    let refs = crate::oai_store::filebridge::collect_response_file_refs(payload);
    if refs.is_empty() {
        return Ok(());
    }
    let mut map: std::collections::HashMap<(String, &'static str), String> = std::collections::HashMap::new();
    for (rid, purp) in refs {
        if map.contains_key(&(rid.clone(), purp)) {
            continue;
        }
        match crate::oai_store::filebridge::ensure_upstream(state, route, &rid, purp).await {
            Ok(up) => {
                map.insert((rid, purp), up);
            }
            Err(e) => return Err(e),
        }
    }
    crate::oai_store::filebridge::rewrite_response_file_ids(payload, &map);
    Ok(())
}

/// `_bill`: (prompt, completion, bedienter Tier, Kosten).
/// Fenster-Faktor (background 2h/8h) wird vom Aufrufer über `window_factor` als Multiplikator
/// auf die Token-Kosten angewendet (0.7/0.6 laut Preis-Seite, belegt).
pub fn bill(route: &Route, usage: Option<&Value>, t0: f64, tier: Option<&str>, reported: Option<&str>) -> (i64, i64, String, Breakdown) {
    bill_f(route, usage, t0, tier, reported, 1.0, &[])
}

/// Wie `bill`, mit Fenster-Faktor und Audio-Floor-Sekunden (Doku: 1.200 Tok./min inkl. 2×).
/// Floor: prompt_tokens wird auf max(usage, ceil(sekunden*1200/60)) angehoben – nie unter OpenAI-Kosten.
pub fn bill_f(route: &Route, usage: Option<&Value>, t0: f64, tier: Option<&str>, reported: Option<&str>, window_factor: f64, audio_secs: &[f64]) -> (i64, i64, String, Breakdown) {
    let empty = json!({});
    let (pt0, ct) = tr::oa_usage(usage.filter(|u| truthy(Some(u))).unwrap_or(&empty));
    let floor_tok: i64 = audio_secs.iter().map(|s| (s * 1200.0 / 60.0).ceil() as i64).sum();
    // Untergrenze: usage enthält (unbelegt) ggf. nur die ~600 Kontext-Tokens/min → Floor addieren,
    // damit nie unter den 1.200 Tok./min (inkl. 2×) gebucht wird. Enthält usage sie schon, ist das
    // eine kleine Überbuchung zulasten des Nutzers – die sichere Richtung für den Betreiber.
    let pt = pt0 + floor_tok;
    let (rd0, w5, w1) = tr::cache_counts(usage);
    let rd = rd0.min(pt);
    let st = match tier {
        Some(t) if !t.is_empty() && t != "standard" => tiers::served(reported, Some(t)),
        _ => "standard".to_string(),
    };
    let mut cb = cost_breakdown_r(route, pt, ct, rd, w5, w1, Some(t0), false, Some(&st));
    let f = if window_factor > 0.0 && window_factor < 1.0 { window_factor } else { 1.0 };
    if f != 1.0 {
        cb.input *= f;
        cb.cache_read *= f;
        cb.cache_write *= f;
        cb.output *= f;
        cb.total *= f;
    }
    (pt, ct, st, cb)
}
