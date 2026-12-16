//! Körper-Filter und -Umbauten vor dem Upstream (Allowlists, Betas, max_tokens, Hosted Tools, Thinking-Fix).
use std::collections::HashSet;

use serde_json::{Map, Value, json};

use super::util::{pystr, truthy};
use crate::core::Route;
use crate::db::RowExt;

/// Nur diese Felder gehen an OpenAI-kompatible Upstreams (nichts Teures/Datenhaltendes).
pub const OA_FIELDS: &[&str] = &[
    "model", "messages", "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop", "stream", "stream_options",
    "tools", "tool_choice", "parallel_tool_calls", "response_format", "seed", "presence_penalty", "frequency_penalty",
    "logit_bias", "logprobs", "top_logprobs", "user", "reasoning_effort", "modalities", "audio",
];
pub const EMB_FIELDS: &[&str] = &["model", "input", "encoding_format", "dimensions", "user"];
/// Anthropic Messages: `container` (Skills) bleibt 400 (keine Container-/Skills-Abrechnung im Router).
/// `inference_geo` wird aufgenommen und nur für Routen mit belegtem 1,1×-Faktor durchgelassen
/// (s. `fees::geo_us_allowed`): `"us"` → 1,1×, `"global"` → Default (Feld darf entfallen).
pub const AN_FIELDS: &[&str] = &[
    "model", "messages", "system", "max_tokens", "temperature", "top_p", "top_k", "stop_sequences", "stream", "tools",
    "tool_choice", "thinking", "metadata", "output_config", "context_management", "cache_control", "compaction",
    "mcp_servers", "inference_geo",
];
pub const AN_BETAS: &[&str] = &[
    "prompt-caching-2024-07-31",
    "extended-cache-ttl-2025-04-11",
    "token-efficient-tools-2025-02-19",
    "interleaved-thinking-2025-05-14",
    "fine-grained-tool-streaming-2025-05-14",
    "output-128k-2025-02-19",
    "thinking-binding-controls-2026-08-01",
    "advanced-tool-use-2025-11-20",
    "effort-2025-11-24",
    "context-management-2025-06-27",
    "compact-2026-01-12",
    "compact-2026-09-04",
    "mcp-client-2025-11-20",
    "advisor-tool-2026-03-01",
    "computer-use-2025-11-24",
    "computer-use-2025-01-24",
    "output-300k-2026-03-24",
];
/// Context-Editing-Typen ohne Extra-Inferenz PLUS `compact_20260112` (Schwellen-Verdichtung):
/// Die Verdichtung läuft serverseitig und ihre Tokens stehen in `usage.iterations[]`
/// (`type:"compaction"`, Doc) – der Router bucht sie vollständig mit (s. `core::fees::iteration_fees`
/// + `proxy::billing::an_fees`). Aktivieren ist damit abrechnungssicher (eiserne Regel erfüllt).
pub const CTX_EDITS_OK: &[&str] = &["clear_tool_uses", "clear_thinking", "compact_20260112"];
/// Server-Tool-Typen, deren Gebühr der Router aus der Anbieter-Antwort zählt (ent-fees):
/// Web-Suche $10/1.000 (`usage.server_tool_use.web_search_requests`), Code-Execution
/// (Containerzeit, Mindestdauer 5 min; frei mit Web Search/Fetch _20260209+), Advisor
/// (Extra-Inferenz über `usage.iterations[]` advisor_message). Nur für Routen mit belegten
/// Sätzen (Anthropic direkt, Vertex-Web-Suche) – sonst 400 (s. `ant_reject_reasons`).
/// Tool-Search ist hier NICHT enthalten: Die Doc belegt keine Zusatzgebühr (nur Tokens,
/// es senkt sogar Input-Tokens) – es bleibt daher nativ erlaubt, wird aber ohne
/// `advanced-tool-use`-Beta wie bisher gestrippt. Ausgeschlossen außerdem:
/// `web_fetch_*` (Doc: keine Zusatzgebühr) und `mcp_toolset` (keine Zusatzgebühr belegt).
pub const SERVER_TOOL_PREFIX: &[&str] = &["web_search", "code_execution", "advisor"];
/// Client-Tool-Typen (der Client führt aus – Anthropic definiert nur das Schema):
/// bash/text_editor/memory/computer/browser/wait + Toolsets computer/browser.
/// Dürfen für Anthropic-native Routen NICHT entfernt werden; bei Übersetzung ins
/// OpenAI-Format nur bash/text_editor/memory 1:1 als Function-Tools (sonst 400).
pub const CLIENT_TOOL_PREFIX: &[&str] = &["bash_", "text_editor_", "memory_", "computer", "browser", "wait_"];
/// Tool-Typen, die der Client selbst ausführt (responses.CLIENT_TOOLS).
pub const CLIENT_TOOLS: &[&str] = &["function", "custom", "namespace", "local_shell", "shell", "apply_patch"];

pub fn starts_any(s: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p))
}

/// Python `int(v)` auf JSON-Werten (Zahl, Bool, numerischer String) – sonst None.
pub fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// `int(v or 0)` mit Python-Verhalten für falsy/ungültig → 0 (ValueError wird hier zu 0).
pub fn int_or0(v: Option<&Value>) -> i64 {
    match v {
        Some(x) if truthy(Some(x)) => py_int(x).unwrap_or(0),
        _ => 0,
    }
}

fn tool_type(t: &Value) -> String {
    pystr(t.get("type").unwrap_or(&json!("")))
}

pub fn clean_oa(body: &Value, fields: &[&str]) -> Map<String, Value> {
    let mut p: Map<String, Value> = body
        .as_object()
        .map(|o| o.iter().filter(|(k, _)| fields.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    if let Some(so) = p.get("stream_options").and_then(Value::as_object) {
        let kept: Map<String, Value> = so.iter().filter(|(k, _)| *k == "include_usage").map(|(k, v)| (k.clone(), v.clone())).collect();
        p.insert("stream_options".into(), Value::Object(kept));
    }
    if let Some(Value::Array(tools)) = p.get("tools") {
        let kept: Vec<Value> = tools
            .iter()
            .filter(|t| t.is_object() && t.get("type").is_none_or(|ty| ty.as_str() == Some("function")))
            .cloned()
            .collect();
        p.insert("tools".into(), Value::Array(kept));
    }
    p
}

pub fn clean_an(body: &Value) -> Map<String, Value> {
    let mut p: Map<String, Value> = body
        .as_object()
        .map(|o| o.iter().filter(|(k, _)| AN_FIELDS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    if let Some(Value::Array(tools)) = p.get("tools") {
        // GEBÜHRENPFLICHTIGE Server-Tools bleiben im nativen Anthropic-Payload (ent-fees):
        // die Gebühr wird aus der Antwort gezählt (s. proxy::billing::an_fees). Routen ohne
        // belegte Sätze lehnt build_upstream vorher mit 400 ab (nie still durchlassen).
        let _ = tools;
    }
    // inference_geo "global" ist Default – Feld weglassen (alter Vertrag); "us" bleibt (1,1× gebucht).
    if p.get("inference_geo").and_then(Value::as_str) == Some("global") {
        p.shift_remove("inference_geo");
    }
    if let Some(Value::Object(md)) = p.get("metadata") {
        let m: Map<String, Value> = md
            .iter()
            .filter(|(k, _)| *k == "user_id")
            .map(|(k, v)| (k.clone(), Value::String(pystr(v).chars().take(256).collect())))
            .collect();
        p.insert("metadata".into(), Value::Object(m));
    }
    if let Some(oc) = p.get("output_config") {
        let oc: Map<String, Value> = oc
            .as_object()
            .map(|o| o.iter().filter(|(k, _)| *k == "effort" || *k == "format").map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        if oc.is_empty() {
            p.shift_remove("output_config");
        } else {
            p.insert("output_config".into(), Value::Object(oc));
        }
    }
    p
}

/// Ist die Route eine Bedrock-InvokeModel-Route (…/anthropic/v1/messages auf amazonaws,
/// im Vertrag über `bedrock-runtime` erkennbar; Tests nutzen den Fake-Pfad)? Betas gehen
/// dort NICHT per Header, sondern per Body-Feld `anthropic_beta` (Beta-Doc).
pub fn bedrock_invoke(route: &Route) -> bool {
    route.base_url.contains("bedrock-runtime")
}

/// Native Anthropic-API (Beta-Header kommen an) – Bedrock nimmt Betas nur im Body.
pub fn an_native(route: &Route) -> bool {
    route.ptype == "anthropic" && !bedrock_invoke(route) && !route.base_url.contains("amazonaws.com")
}

/// Client-Betas (aus `_lr_betas`), die beim Upstream ankommen.
/// Bedrock: Die erlaubten Betas kommen im Body (`anthropic_beta`) an – hier die
/// gefilterte Menge für `strip_betas`, damit beta-pflichtige Felder erhalten bleiben.
pub fn client_betas(body: &Value, route: &Route) -> HashSet<String> {
    let raw = body.get("_lr_betas").map(pystr).filter(|s| s != "None").unwrap_or_default();
    let all: HashSet<String> = raw.split(',').map(str::trim).filter(|b| AN_BETAS.contains(b)).map(String::from).collect();
    if bedrock_invoke(route) {
        return all;
    }
    if !an_native(route) {
        return HashSet::new();
    }
    all
}

/// `inference_geo`-Prüfung (ent-fees): `"us"` ist jetzt abrechenbar (1,1× auf alle Token-Raten,
/// s. `core::fees`) – aber nur für Routen, für die der Faktor belegt ist (Anthropic direkt).
/// Für alle anderen Routen bleibt `"us"` ein klarer 400 (nie still durchlassen oder droppen).
/// `"global"` (Default) darf entfallen. Unbekannte Werte → 400.
pub fn reject_geo_us(body: &Value, route: &crate::core::Route) -> Option<String> {
    // Datei-Referenzen (ent-conv) zuerst prüfen – gleicher 400-Haken im Anthropic-Pfad.
    if let Some(msg) = reject_file_refs(body, route) {
        return Some(msg);
    }
    let v = body.get("inference_geo").and_then(Value::as_str);
    match v {
        Some("us") if crate::core::fees::geo_us_allowed(route) => None,
        Some("us") => Some(
            "inference_geo \"us\" wird für diesen Anbieter nicht unterstützt: US-only-Inferenz kostet 1,1× auf alle Tokenpreise und ist nur bei Anthropic direkt abgerechnet – bitte ohne inference_geo (global) anfragen.".into(),
        ),
        Some("global") | None => None,
        _ => Some("inference_geo erlaubt sind \"us\" oder \"global\"".into()),
    }
}

/// Chat-Completions: Datei-Teile mit `file.file_id` (statt Inline-`file_data`) → Fehlertext. Der Router lädt im
/// Chat-Pfad keine Dateien zum Anbieter (Datei-Brücke nur bei nativen Responses) – eine ID ginge roh durch.
pub fn reject_chat_file_ids(body: &Value) -> Option<String> {
    let msgs = body.get("messages").and_then(Value::as_array)?;
    let hit = msgs.iter().filter_map(|m| m.get("content").and_then(Value::as_array)).flatten().any(|part| {
        part.get("type").and_then(Value::as_str) == Some("file")
            && part.get("file").and_then(|f| f.get("file_id")).and_then(Value::as_str).is_some_and(|s| !s.is_empty())
    });
    hit.then(|| {
        "`file.file_id` wird im Chat-Format nicht unterstützt – Datei bitte inline als `file_data` (base64) senden \
         oder die Responses-API mit `input_file` nutzen (dort lädt der Router eigene Dateien selbst zum Anbieter)."
            .to_string()
    })
}

/// Datei-Referenzen (ent-conv): `source.type=file` mit `file_id` in Messages-Blöcken
/// (`document`/`image`/`container_upload`) nur mit eigener aktiver Datei-ID und nur auf
/// Routen zum gleichen Anbieter-Konto (Anthropic direkt) – sonst klarer 400 mit Feldname.
/// Die Zuordnung Nutzer/Route läuft über `_lr_uid` (prepare setzt sie) und die
/// `an_files`-Ownership; fremde IDs landen nie upstream.
pub fn reject_file_refs(body: &Value, route: &crate::core::Route) -> Option<String> {
    // Nur die kanonische Form prüfen: content-Blöcke mit source.type=file.
    fn collect_src(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(src) = m.get("source").and_then(Value::as_object)
                    && src.get("type").and_then(Value::as_str) == Some("file")
                    && let Some(fid) = src.get("file_id").and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    out.push(fid.to_string());
                }
                for x in m.values() {
                    collect_src(x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| collect_src(x, out)),
            _ => {}
        }
    }
    let mut ids = Vec::new();
    if let Some(msgs) = body.get("messages") {
        collect_src(msgs, &mut ids);
    }
    if ids.is_empty() {
        return None;
    }
    // Routing-Guard wie ant_reject_reasons: nur Anthropic-direkt darf Files-Referenzen sehen.
    let fam = crate::core::fees::family(route);
    if fam != crate::core::fees::Family::AnthropicDirect {
        return Some("Datei-Referenzen (`source.type: \"file\"`) gehen nur bei Anthropic direkt – für diesen Anbieter nicht verfügbar".into());
    }
    let uid = body.get("_lr_uid").and_then(Value::as_i64).unwrap_or(0);
    for fid in &ids {
        match crate::an_files::owner::owner_of(fid) {
            Some(o) if o.i64("user_id") == uid && o.i64("provider_id") == route.provider_id => {}
            Some(_) => {
                return Some(format!("Datei-Referenz '{fid}' («file_id») gehört nicht zu diesem Konto/Anbieter – bitte eigene Datei von POST /v1/files (Anthropic) nutzen"));
            }
            None => {
                return Some(format!("Datei-Referenz '{fid}' («file_id») unbekannt oder gelöscht – bitte Datei erneut mit POST /v1/files (Anthropic) hochladen"));
            }
        }
    }
    None
}

/// Betas, die per Header ankommen (Anthropic-nativ / Vertex / Mantle) – Bedrock-Invoke leer.
pub fn header_betas(route: &Route, body: &Value) -> HashSet<String> {
    if bedrock_invoke(route) || !an_native(route) {
        return HashSet::new();
    }
    client_betas(body, route)
}

/// Server-Tool-Typen (gebührenpflichtig) aus `tools[]` – für die 400-Meldung.
pub fn fee_tool_types(body: &Value) -> Vec<String> {
    let mut out: Vec<String> = body
        .get("tools")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|t| t.is_object())
                .map(tool_type)
                .filter(|ty| starts_any(ty, SERVER_TOOL_PREFIX))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// tool_reference-Blöcke raus (→ Textblock mit den Namen, falls sonst nichts bleibt).
fn refs(blocks: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut names = Vec::new();
    for b in blocks {
        if b.get("type").and_then(Value::as_str) == Some("tool_reference") {
            let n = b.get("tool_name").filter(|v| truthy(Some(v))).or_else(|| b.get("name")).filter(|v| truthy(Some(v)));
            names.push(n.map(pystr).unwrap_or_default());
        } else {
            out.push(b.clone());
        }
    }
    if !names.is_empty() && out.is_empty() {
        let l: Vec<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
        out = vec![json!({"type": "text", "text": format!("Tools geladen: {}", l.join(", "))})];
    }
    out
}

/// Felder entfernen, deren Beta nicht ankommt (Bedrock, fehlender Header) – sonst 400 beim Upstream.
pub fn strip_betas(p: &mut Map<String, Value>, betas: &HashSet<String>) {
    // On-Demand-Verdichtung: ohne Beta oder im Konflikt mit context_management strippen.
    // (400 mit Meldung entsteht früher in build_upstream; hier nur als Schutz.)
    let has_compaction = p.contains_key("compaction");
    if has_compaction && (!betas.contains("compact-2026-09-04") || p.contains_key("context_management")) {
        p.shift_remove("compaction");
    }
    if !betas.contains("advanced-tool-use-2025-11-20") {
        if let Some(Value::Array(ts)) = p.get("tools") {
            let tools: Vec<Value> = ts
                .iter()
                .filter(|t| t.is_object() && !tool_type_s(t).starts_with("tool_search_tool"))
                .map(|t| {
                    let m: Map<String, Value> = t
                        .as_object()
                        .map(|o| {
                            o.iter()
                                .filter(|(k, _)| !["defer_loading", "input_examples", "allowed_callers"].contains(&k.as_str()))
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect()
                        })
                        .unwrap_or_default();
                    Value::Object(m)
                })
                .collect();
            if tools.is_empty() {
                p.shift_remove("tools");
                p.shift_remove("tool_choice");
            } else {
                p.insert("tools".into(), Value::Array(tools));
            }
        }
        if let Some(Value::Array(msgs)) = p.get("messages") {
            let out: Vec<Value> = msgs.iter().map(strip_msg).collect();
            p.insert("messages".into(), Value::Array(out));
        }
    }
    let cm = p.get("context_management").cloned();
    match cm {
        Some(Value::Object(cm)) if betas.contains("context-management-2025-06-27") => {
            let edits: Vec<Value> = cm
                .get("edits")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter(|e| e.is_object() && starts_any(&tool_type_s(e), CTX_EDITS_OK)).cloned().collect())
                .unwrap_or_default();
            if edits.is_empty() {
                p.shift_remove("context_management");
            } else {
                let mut n = cm.clone();
                n.insert("edits".into(), Value::Array(edits));
                p.insert("context_management".into(), Value::Object(n));
            }
        }
        _ => {
            p.shift_remove("context_management");
        }
    }
}

fn tool_type_s(t: &Value) -> String {
    match t.get("type") {
        None | Some(Value::Null) => String::new(),
        Some(v) => pystr(v),
    }
}

fn strip_msg(m: &Value) -> Value {
    let Some(Value::Array(content)) = m.get("content").filter(|_| m.is_object()) else { return m.clone() };
    let blocks: Vec<Value> = refs(content)
        .into_iter()
        .map(|b| match (b.get("type").and_then(Value::as_str), b.get("content")) {
            (Some("tool_result"), Some(Value::Array(inner))) if b.is_object() => {
                let mut nb = b.clone();
                nb["content"] = Value::Array(refs(inner));
                nb
            }
            _ => b,
        })
        .collect();
    let mut nm = m.clone();
    nm["content"] = Value::Array(blocks);
    nm
}

/// Client-max_tokens nie über route.max_output (sonst 400 bzw. zu große Reservierung).
pub fn cap_max(p: &mut Map<String, Value>, route: &Route) {
    let mo = route.max_output.unwrap_or(0);
    if mo == 0 {
        return;
    }
    for k in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
        if let Some(v) = p.get(k).filter(|v| !v.is_null())
            && let Some(n) = py_int(v)
            && n > mo
        {
            p.insert(k.into(), Value::from(mo));
        }
    }
}

/// Upstreams, die Medien (Bild/Audio/Video/Datei) nur in `user`-Nachrichten annehmen; Tool-, Assistant- und
/// System-Inhalte dürfen dort nur Text sein (Meta: „`messages[n].content` did not match any supported type“).
pub fn media_only_in_user(route: &Route) -> bool {
    route.base_url.contains("api.meta.ai")
}

fn is_text_part(p: &Value) -> bool {
    matches!(p.get("type").and_then(Value::as_str), Some("text") | Some("refusal")) || p.is_string()
}

fn part_text(p: &Value) -> String {
    match p {
        Value::String(s) => s.clone(),
        _ => p.get("text").or_else(|| p.get("refusal")).map(pystr).unwrap_or_default(),
    }
}

/// Medien aus Nicht-`user`-Nachrichten in eine direkt folgende `user`-Nachricht verschieben (Tool-Ergebnisse: nach dem
/// ganzen Tool-Block, damit die Zuordnung assistant→tool erhalten bleibt). Der Text bleibt an Ort und Stelle; das Modell
/// sieht die Bilder trotzdem nativ. Deterministisch → Prompt-Cache bleibt stabil.
pub fn hoist_media(p: &mut Map<String, Value>) -> usize {
    let Some(Value::Array(msgs)) = p.get_mut("messages") else { return 0 };
    let mut out: Vec<Value> = Vec::with_capacity(msgs.len() + 4);
    let mut pending: Vec<Value> = Vec::new(); // Medien aus dem laufenden Tool-Block
    let mut pending_ids: Vec<String> = Vec::new();
    let mut moved = 0usize;
    let flush = |out: &mut Vec<Value>, pending: &mut Vec<Value>, ids: &mut Vec<String>| {
        if !pending.is_empty() {
            let mut c = vec![json!({"type": "text", "text": format!("[Anhang aus Tool-Ergebnis {}]", ids.join(", "))})];
            c.append(pending);
            out.push(json!({"role": "user", "content": c}));
            ids.clear();
        }
    };
    for m in msgs.drain(..) {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("").to_string();
        if role != "tool" {
            flush(&mut out, &mut pending, &mut pending_ids);
        }
        let media: Vec<Value> = match (role.as_str(), m.get("content")) {
            ("user", _) | (_, None) => Vec::new(),
            (_, Some(Value::Array(parts))) => parts.iter().filter(|x| !is_text_part(x)).cloned().collect(),
            _ => Vec::new(),
        };
        if media.is_empty() {
            out.push(m);
            continue;
        }
        moved += media.len();
        let mut m = m;
        let text: Vec<String> = m.get("content").and_then(Value::as_array).into_iter().flatten().filter(|x| is_text_part(x)).map(part_text).filter(|t| !t.is_empty()).collect();
        let n = media.len();
        let note = if n == 1 { "[1 Anhang folgt in der nächsten Nachricht]".to_string() } else { format!("[{n} Anhänge folgen in der nächsten Nachricht]") };
        let body = if text.is_empty() { note } else { format!("{}\n{note}", text.join("\n")) };
        m["content"] = Value::String(body);
        if role == "tool" {
            pending_ids.push(m.get("tool_call_id").map(pystr).unwrap_or_default());
            pending.extend(media);
            out.push(m);
        } else {
            out.push(m);
            let mut c = vec![json!({"type": "text", "text": format!("[Anhang aus {role}-Nachricht]")})];
            c.extend(media);
            out.push(json!({"role": "user", "content": c}));
        }
    }
    flush(&mut out, &mut pending, &mut pending_ids);
    *msgs = out;
    moved
}
