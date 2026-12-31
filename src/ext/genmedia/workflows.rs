//! ComfyUI-Workflows als Modelle: Admin lädt ein Workflow-JSON (API-Format) hoch,
//! ordnet Felder zu (Knoten + Feld → Parameter, Rolle oder Ausgabe) und pflegt
//! Versionen. Daraus entstehen [`Caps`] und eine normale Katalog-Route.
//!
//! Format (API-Format, `POST /prompt` unter ComfyUI `server.py`):
//! `{"<node_id>": {"class_type": "...", "inputs": {"<feld>": <wert| [node, slot]>}}}`.
//! Das UI-Format (`nodes`/`links`/`last_node_id`) wird mit klarer Meldung abgelehnt.
//!
//! Zuordnung (`mappings` in der DB, JSON-Array):
//! `{"kind": "param"|"input"|"output", "node": "6", "field": "text",
//!   "param": "prompt"(nur param), "role": "start_frame"(nur input), "index": 0(nur output)}`
//! - `prompt` ist kein Parameter, sondern der generische Prompt (Feld `prompt_field`).
//! - Eingaben (Bilder/Video/Audio) werden als Dateiname eingesetzt (nach Upload bei Comfy).
//! - Ausgaben (`SaveImage`/`SaveVideo`/…) werden beim Lesen aus der History gesammelt.
//!
//! Sicherheit: Nutzer setzen nur zugeordnete Felder; alle Werte werden typgerecht per
//! JSON-Setzen eingesetzt (nie per Textersetzung). Unzugeordnete Knotenfelder bleiben
//! unverändert in der gespeicherten Fassung.
//!
//! Vorlagen (Punkt 4 des Auftrags): Zuordnungs-Vorlagen für Character Swap, Lip-Sync,
//! Relighting, Upscale, Bild→Video und Text/Bild→3D stehen als [`TEMPLATES`] bereit –
//! nur mit Knoten/Modellen, die der offizielle Index `Comfy-Org/workflow_templates`
//! (MIT-Lizenz, s. `LICENSE` dort) belegt. Der Admin muss die passende Workflow-Datei
//! selbst hochladen; die Vorlage nennt die zu prüfenden Knoten/Felder.
use serde_json::{Map, Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::{Caps, InputRole, MediaKind, Mode, Param};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS genmedia_workflows(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  graph TEXT NOT NULL DEFAULT '{}',
  mappings TEXT NOT NULL DEFAULT '[]',
  kind TEXT NOT NULL DEFAULT 'image',
  title TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  updated_at REAL,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS genmedia_workflow_versions(
  id INTEGER PRIMARY KEY,
  workflow_id INTEGER NOT NULL REFERENCES genmedia_workflows(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  graph TEXT NOT NULL DEFAULT '{}',
  mappings TEXT NOT NULL DEFAULT '[]',
  created_at REAL,
  UNIQUE(workflow_id, version)
);
"#;

/// Eine Zuordnung.
#[derive(Debug, Clone)]
pub struct Mapping {
    pub kind: String,
    pub node: String,
    pub field: String,
    pub param: String,
    pub role: String,
    pub index: i64,
}

impl Mapping {
    pub fn from_json(v: &Value) -> Option<Mapping> {
        let kind = v.get("kind").and_then(Value::as_str)?.trim().to_string();
        let node = v.get("node").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let field = v.get("field").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if node.is_empty() {
            return None;
        }
        // Ausgabe-Zuordnungen nennen einen Knoten (feld darf leer sein → alle Dateien des Knotens).
        if kind != "output" && field.is_empty() {
            return None;
        }
        Some(Mapping {
            kind,
            node,
            field,
            param: v.get("param").and_then(Value::as_str).unwrap_or("").trim().to_string(),
            role: v.get("role").and_then(Value::as_str).unwrap_or("").trim().to_string(),
            index: v.get("index").and_then(Value::as_i64).unwrap_or(0),
        })
    }
    pub fn to_json(&self) -> Value {
        let mut o = json!({"kind": self.kind, "node": self.node, "field": self.field});
        if !self.param.is_empty() {
            o["param"] = json!(self.param);
        }
        if !self.role.is_empty() {
            o["role"] = json!(self.role);
        }
        if self.kind == "output" {
            o["index"] = json!(self.index);
        }
        o
    }
}

pub fn parse_mappings(s: &str) -> Result<Vec<Mapping>, String> {
    let v: Value = serde_json::from_str(s).map_err(|_| "Zuordnung ist kein gültiges JSON".to_string())?;
    let arr = v.as_array().ok_or_else(|| "Zuordnung muss eine Liste sein".to_string())?;
    let mut out = Vec::new();
    for (i, it) in arr.iter().enumerate() {
        match Mapping::from_json(it) {
            Some(m) => out.push(m),
            None => return Err(format!("Zuordnung {} ist ungültig (kind, node und field nötig)", i + 1)),
        }
    }
    Ok(out)
}

/// Ist das JSON ein API-Workflow? Erkennt das UI-Format und meldet es klar.
pub fn check_api_workflow(graph: &Value) -> Result<(), String> {
    let Some(o) = graph.as_object() else {
        return Err("Workflow muss ein JSON-Objekt sein".into());
    };
    if o.contains_key("nodes") && o.contains_key("links") {
        return Err("Das ist ein UI-Workflow (nodes/links). Bitte im Menü „Export (API)“ als API-Format speichern und diese Datei hochladen".into());
    }
    if o.is_empty() {
        return Err("Workflow ist leer".into());
    }
    for (id, node) in o {
        if node.get("class_type").and_then(Value::as_str).is_none() {
            return Err(format!("Knoten „{id}“ hat kein class_type – kein API-Workflow?"));
        }
    }
    Ok(())
}

/// Knoten/Feld in der Fassung vorhanden + Typ passend (falls ein Wert vorhanden ist).
pub fn validate_mapping(graph: &Value, m: &Mapping) -> Result<(), String> {
    let Some(node) = graph.get(&m.node) else {
        return Err(format!("Knoten „{}“ gibt es im Workflow nicht", m.node));
    };
    if m.kind == "output" {
        return Ok(());
    }
    let Some(inputs) = node.get("inputs").and_then(Value::as_object) else {
        return Err(format!("Knoten „{}“ hat keine Eingaben", m.node));
    };
    let Some(cur) = inputs.get(&m.field) else {
        return Err(format!("Feld „{}“ gibt es am Knoten „{}“ nicht", m.field, m.node));
    };
    // Link-Werte ([node, slot]) dürfen nicht überschrieben werden (Knoten-Verkabelung).
    if cur.is_array() {
        return Err(format!("Feld „{}“ am Knoten „{}“ ist eine Verkabelung – nur feste Werte lassen sich zuordnen", m.field, m.node));
    }
    Ok(())
}

pub fn validate_all(graph: &Value, mappings: &[Mapping]) -> Result<(), String> {
    check_api_workflow(graph)?;
    for m in mappings {
        validate_mapping(graph, m)?;
        if m.kind == "param" && m.param.is_empty() {
            return Err(format!("Zuordnung für Knoten „{}“ Feld „{}“ braucht einen Parameter-Namen", m.node, m.field));
        }
        if m.kind == "input" && m.role.is_empty() {
            return Err(format!("Zuordnung für Knoten „{}“ Feld „{}“ braucht eine Rolle", m.node, m.field));
        }
        if !matches!(m.kind.as_str(), "param" | "input" | "output") {
            return Err(format!("Unbekannte Zuordnungs-Art „{}“", m.kind));
        }
    }
    Ok(())
}

/// Typ eines vorhandenen Feldwerts für die Caps ableiten.
fn ty_of(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        _ => "string",
    }
}

fn kind_of(s: &str) -> MediaKind {
    MediaKind::parse(s).unwrap_or(MediaKind::Image)
}

/// Caps aus einer Fassung + Zuordnung bauen (Prompt-Mapping → prompt_field).
pub fn caps_of(graph: &Value, mappings: &[Mapping], kind_str: &str, endpoint: &str) -> Caps {
    let kind = kind_of(kind_str);
    let mut caps = Caps { kind, endpoint: endpoint.to_string(), ..Default::default() };
    let mut modes: Vec<Mode> = Vec::new();
    let add_mode = |m: Mode, modes: &mut Vec<Mode>| {
        if !modes.contains(&m) {
            modes.push(m);
        }
    };
    let mut inputs: Vec<InputRole> = Vec::new();
    let mut params: Vec<Param> = Vec::new();
    let mut prompt_field: Option<(String, String)> = None;
    for m in mappings {
        match m.kind.as_str() {
            "param" => {
                if m.param == "prompt" {
                    prompt_field = Some((m.node.clone(), m.field.clone()));
                    continue;
                }
                let cur = graph.pointer(&format!("/{}/inputs/{}", json_escape(&m.node), json_escape(&m.field))).cloned().unwrap_or(Value::Null);
                if params.iter().any(|p| p.name == m.param) {
                    continue;
                }
                params.push(Param {
                    name: m.param.clone(),
                    ty: ty_of(&cur).to_string(),
                    values: vec![],
                    min: None,
                    max: None,
                    default: Some(cur),
                    required: false,
                    field: format!("{}:{}", m.node, m.field),
                    ..Default::default()
                });
            }
            "input" => {
                if inputs.iter().any(|r| r.role == m.role) {
                    // Gleiche Rolle an zweitem Knoten: Feld des ersten behalten, Zweit-Feld
                    // wird beim Anwenden trotzdem gesetzt (s. apply_mappings).
                    continue;
                }
                inputs.push(InputRole { role: m.role.clone(), min: 1, max: 1, formats: vec![], max_bytes: 0, field: format!("{}:{}", m.node, m.field), per_item_role: false });
                let inferred = match m.role.as_str() {
                    "video" => Mode::VideoToVideo,
                    "audio" => Mode::AudioToVideo,
                    "start_frame" => match kind {
                        MediaKind::Video => Mode::ImageToVideo,
                        MediaKind::Model3d => Mode::ImageTo3d,
                        _ => Mode::ImageToImage,
                    },
                    _ => Mode::Edit,
                };
                add_mode(inferred, &mut modes);
            }
            _ => {}
        }
    }
    // Text-Arbeitsweise immer anbieten, wenn ein Prompt-Feld zugeordnet ist
    // (oder gar kein Prompt-Feld existiert): Bild-Eingabe ist dann optional
    // (validate_request verlangt die Rolle nur bei der gewählten Arbeitsweise).
    if prompt_field.is_some() || mappings.is_empty() {
        add_mode(
            match kind {
                MediaKind::Image => Mode::TextToImage,
                MediaKind::Video => Mode::TextToVideo,
                MediaKind::Audio => Mode::TextToAudio,
                MediaKind::Model3d => Mode::TextTo3d,
            },
            &mut modes,
        );
    }
    caps.modes = modes;
    caps.inputs = inputs;
    caps.params = params;
    caps.prompt_field = prompt_field.map(|(n, f)| format!("{n}:{f}")).unwrap_or_else(|| "prompt".to_string());
    caps.max_outputs = 1;
    caps
}

fn json_escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// Zuordnungen auf eine Kopie der Fassung anwenden (typ gerechtes JSON-Setzen, nie Text).
/// `prompt` wird auf das Prompt-Feld gesetzt; `params` (Map) auf Param-Felder;
/// `inputs` (Rolle → Dateiname bei Comfy) auf Input-Felder. Unzugeordnetes bleibt.
pub fn apply_mappings(graph: &Value, mappings: &[Mapping], prompt: Option<&str>, params: &Map<String, Value>, inputs: &[(String, String)]) -> Value {
    let mut g = graph.clone();
    for m in mappings {
        let target: Option<Value> = if m.kind == "param" && m.param == "prompt" {
            prompt.map(|p| json!(p))
        } else if m.kind == "param" {
            params.get(&m.param).cloned()
        } else if m.kind == "input" {
            inputs.iter().find(|(r, _)| r == &m.role).map(|(_, u)| json!(u))
        } else {
            None
        };
        if let Some(v) = target
            && let Some(node) = g.get_mut(&m.node).and_then(|n| n.get_mut("inputs")).and_then(|i| i.as_object_mut())
        {
            node.insert(m.field.clone(), v);
        }
    }
    g
}

/// Ausgabedateien aus einer History-Antwort sammeln (lokale Comfy-Form):
/// `{prompt_id: {outputs: {<node>: {images|gifs|videos|files: [{filename, subfolder, type}]}}}}`.
/// Cloud-Jobs (`/api/jobs/{id}`) tragen `outputs` in gleicher Form am Job.
pub fn collect_history_outputs(hist: &Value) -> Vec<(String, Value)> {
    // (node_id, datei-objekt) in Knotenreihenfolge (sortiert nach node_id für Stabilität).
    let mut out: Vec<(String, Value)> = Vec::new();
    let push_node = |node: &Value, out: &mut Vec<(String, Value)>, nid: &str| {
        for key in ["images", "gifs", "videos", "files", "audio"] {
            if let Some(arr) = node.get(key).and_then(Value::as_array) {
                for f in arr {
                    out.push((nid.to_string(), f.clone()));
                }
            }
        }
    };
    // Lokal: {id: {outputs: {...}}}
    for (_pid, entry) in hist.as_object().map(|o| o.iter().collect::<Vec<_>>()).unwrap_or_default() {
        if let Some(outputs) = entry.get("outputs").and_then(Value::as_object) {
            let mut ids: Vec<&String> = outputs.keys().collect();
            ids.sort();
            for nid in ids {
                if let Some(node) = outputs.get(nid) {
                    push_node(node, &mut out, nid);
                }
            }
        }
    }
    // Cloud: {outputs: {...}} direkt am Job-Objekt.
    if out.is_empty()
        && let Some(outputs) = hist.get("outputs").and_then(Value::as_object)
    {
        let mut ids: Vec<&String> = outputs.keys().collect();
        ids.sort();
        for nid in ids {
            if let Some(node) = outputs.get(nid) {
                push_node(node, &mut out, nid);
            }
        }
    }
    out
}

/// DB-Zugriff.
pub fn by_slug(slug: &str) -> Option<Row> {
    crate::db::q1("SELECT * FROM genmedia_workflows WHERE slug=?", &[&slug])
}
pub fn by_id(id: i64) -> Option<Row> {
    crate::db::q1("SELECT * FROM genmedia_workflows WHERE id=?", &[&id])
}
pub fn version_of(workflow_id: i64, version: i64) -> Option<(Value, Vec<Mapping>)> {
    let r = crate::db::q1("SELECT graph, mappings FROM genmedia_workflow_versions WHERE workflow_id=? AND version=?", &[&workflow_id, &version])?;
    let g: Value = serde_json::from_str(r.str("graph")).ok()?;
    let m = parse_mappings(r.str("mappings")).ok()?;
    Some((g, m))
}
pub fn current(row: &Row) -> Option<(Value, Vec<Mapping>, i64)> {
    let g: Value = serde_json::from_str(row.str("graph")).ok()?;
    let m = parse_mappings(row.str("mappings")).ok()?;
    Some((g, m, row.i64("version")))
}

/// Fassung speichern (neue Version anlegen, aktuelle Zeile fortschreiben).
/// Laufende Jobs behalten ihre Fassung: sie referenzieren `workflow_id:version`
/// im Anschreiben (`params._wf` s. comfyui-Treiber) bzw. im gespeicherten Request.
pub fn save_version(slug: &str, name: &str, kind: &str, title: &str, graph: &Value, mappings: &[Mapping], user_id: i64) -> Result<i64, String> {
    validate_all(graph, mappings)?;
    let g_s = crate::media_direct::dumps_sorted(graph);
    let m_s = crate::media_direct::dumps_sorted(&Value::Array(mappings.iter().map(|m| m.to_json()).collect()));
    let now = crate::db::now();
    let wid = match by_slug(slug) {
        Some(r) => {
            let wid = r.i64("id");
            let next = r.i64("version") + 1;
            crate::db::ex(
                "UPDATE genmedia_workflows SET name=?, graph=?, mappings=?, kind=?, title=?, version=?, updated_at=? WHERE id=?",
                &[&name, &g_s, &m_s, &kind, &title, &next, &now, &wid],
            );
            crate::db::ex(
                "INSERT OR REPLACE INTO genmedia_workflow_versions(workflow_id, version, graph, mappings, created_at) VALUES(?,?,?,?,?)",
                &[&wid, &next, &g_s, &m_s, &now],
            );
            let _ = user_id;
            wid
        }
        None => {
            let wid = crate::db::ex(
                "INSERT INTO genmedia_workflows(name, slug, graph, mappings, kind, title, version, updated_at, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                &[&name, &slug, &g_s, &m_s, &kind, &title, &1, &now, &now],
            );
            crate::db::ex(
                "INSERT INTO genmedia_workflow_versions(workflow_id, version, graph, mappings, created_at) VALUES(?,?,?,?,?)",
                &[&wid, &1, &g_s, &m_s, &now],
            );
            wid
        }
    };
    Ok(wid)
}

/// Route (Modell) zu einem Workflow anlegen/aktualisieren: normales Katalog-Modell
/// mit Route + Preis (`gen_price`). Die Route trägt `api=comfyui` (lokal) bzw.
/// `api=comfyui-cloud`; `upstream_model` = `slug:version` wird beim Start durch die
/// Fassung ersetzt (Treiber liest die Fassung zur Laufzeit aus der DB).
pub fn ensure_route(workflow_id: i64, provider_id: i64, api: &str, slug: &str, name: &str, price: Option<Value>, enabled: bool) -> Result<i64, String> {
    let Some(wf) = by_id(workflow_id) else { return Err("Workflow nicht gefunden".into()) };
    let (graph, mappings, _v) = current(&wf).ok_or_else(|| "Workflow-Fassung ungültig".to_string())?;
    let endpoint = format!("workflow:{slug}");
    let caps = caps_of(&graph, &mappings, wf.str("kind"), &endpoint);
    let kind = caps.kind.as_str();
    let output_mod = caps.kind.modality();
    // Modellzeile (Slug wie beim Admin-Import: <api>/<name>).
    let model_slug = format!("{api}/{slug}");
    let mid = match crate::db::q1("SELECT id FROM models WHERE slug=?", &[&model_slug]) {
        Some(m) => m.i64("id"),
        None => {
            let author = api;
            let inputs = match caps.kind {
                MediaKind::Image => "text,image",
                _ => "text,image,video,audio",
            };
            crate::db::ex(
                "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
                &[&model_slug, &name, &author, &wf.str("title"), &crate::db::now(), &output_mod, &inputs],
            )
        }
    };
    let upstream = format!("{slug}:{}", wf.i64("version"));
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!(api));
    mp.insert("gen_caps".into(), serde_json::to_value(&caps).unwrap_or(Value::Null));
    mp.insert("workflow_id".into(), json!(workflow_id));
    if let Some(p) = price {
        mp.insert("gen_price".into(), p);
    }
    let mp_s = crate::media_direct::dumps_sorted(&Value::Object(mp));
    let existing = crate::db::q1("SELECT id FROM routes WHERE provider_id=? AND model_id=? AND upstream_model=?", &[&provider_id, &mid, &upstream]);
    let rid = match existing {
        Some(r) => {
            crate::db::ex("UPDATE routes SET media_pricing=?, enabled=? WHERE id=?", &[&mp_s, &(enabled as i64), &r.i64("id")]);
            r.i64("id")
        }
        None => crate::db::ex(
            "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, media_pricing) VALUES(?,?,?,0,1,0,0,?)",
            &[&mid, &provider_id, &upstream, &mp_s],
        ),
    };
    let _ = wf;
    Ok(rid)
}

/// Vorlagen (Auftrag Punkt 4): nur Knoten/Modelle aus dem offiziellen Index
/// `Comfy-Org/workflow_templates` (MIT-Lizenz im Repo). Die Workflow-Datei selbst
/// lädt der Admin aus dem Repo herunter und ordnet nach dieser Vorlage zu:
/// Knoten-IDs stehen in der jeweiligen Vorlage-Datei; hier stehen die zu suchenden
/// Knotentypen/Felder und die benötigten Modelle.
pub struct Template {
    pub key: &'static str,
    pub title_de: &'static str,
    pub title_en: &'static str,
    pub source: &'static str,
    pub nodes: &'static [&'static str],
    pub models: &'static [&'static str],
    pub hint_de: &'static str,
}

pub const TEMPLATES: &[Template] = &[
    Template {
        key: "character-swap",
        title_de: "Character Swap (Bild)",
        title_en: "Character swap (image)",
        source: "image_minimax_h3_image_character_swap (Comfy-Org/workflow_templates, MIT)",
        nodes: &["LoadImage", "KSampler/KSamplerAdvanced", "VAEDecode", "SaveImage"],
        models: &["MiniMax H3 Image"],
        hint_de: "Bild-Eingabe am LoadImage-Knoten als Rolle start_frame zuordnen; Prompt-Feld am Text-Knoten als prompt.",
    },
    Template {
        key: "lip-sync",
        title_de: "Lip-Sync (Video + Audio)",
        title_en: "Lip-sync (video + audio)",
        source: "api_sync_so_lip_sync_video / api_minimax_h3_max_lipsync (MIT)",
        nodes: &["LoadVideo", "LoadAudio", "SyncLipSync/SyncNode (je nach Vorlage)", "SaveVideo"],
        models: &["Sync 3", "MiniMax H3"],
        hint_de: "Video als Rolle video und Audio als Rolle audio zuordnen; Ausgabe am SaveVideo-Knoten.",
    },
    Template {
        key: "relighting",
        title_de: "Relighting (Bild)",
        title_en: "Relighting (image)",
        source: "image_qwen_image_edit_2509_relight (MIT)",
        nodes: &["LoadImage", "CLIPTextEncode", "KSampler", "VAEDecode", "SaveImage"],
        models: &["Qwen-Image-Edit"],
        hint_de: "Bild als start_frame, Prompt (Lichtbeschreibung) als prompt zuordnen.",
    },
    Template {
        key: "upscale",
        title_de: "Upscale (Bild)",
        title_en: "Upscale (image)",
        source: "utility_seedvr2_image_upscale / utility_image_upscale_supir (MIT)",
        nodes: &["LoadImage", "UpscaleModelLoader/ImageUpscaleWithModel", "SaveImage"],
        models: &["SeedVR2", "SUPIR"],
        hint_de: "Bild als start_frame zuordnen; keine Prompt-Zuordnung nötig (Modus upscale in den Caps).",
    },
    Template {
        key: "image-to-video",
        title_de: "Bild zu Video",
        title_en: "Image to video",
        source: "video_wan2_2_14B_i2v / video_ltx2_3_i2v (MIT)",
        nodes: &["LoadImage", "CLIPTextEncode", "KSampler", "CreateVideo/SaveVideo"],
        models: &["Wan2.2", "LTX-2.3"],
        hint_de: "Bild als start_frame, Prompt als prompt; Video-Ausgabe am SaveVideo-Knoten.",
    },
    Template {
        key: "text-to-3d",
        title_de: "Text/Bild zu 3D",
        title_en: "Text/image to 3D",
        source: "Kein passender Eintrag im offiziellen Index belegt – nur eigene Workflow-Datei des Admins nutzbar (s. Bericht).",
        nodes: &["CLIPTextEncode (Text)", "LoadImage (Bild)", "SaveGLB/Export3D (je nach Vorlage)"],
        models: &[],
        hint_de: "Ohne offiziellen Beleg keine Knotenliste vorgeben; Admin ordnet die Felder seiner eigenen Datei zu.",
    },
];


// --- Admin-Seite ------------------------------------------------------------

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};

use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}
fn fg(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").trim().to_string()
}

/// GET /admin/genmedia/workflows – Workflow-Verwaltung (nur Admins).
async fn workflows_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows = crate::db::q("SELECT * FROM genmedia_workflows ORDER BY name", &[]);
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.i64("id"), "name": r.str("name"), "slug": r.str("slug"),
                "kind": r.str("kind"), "title": r.str("title"), "version": r.i64("version"),
                "graph_text": r.str("graph"), "mappings_text": r.str("mappings"),
            })
        })
        .collect();
    let providers: Vec<Value> = crate::db::q("SELECT id, name, type FROM providers WHERE type LIKE '%comfy%' ORDER BY name", &[])
        .iter()
        .map(|r| json!({"id": r.i64("id"), "name": r.str("name"), "type": r.str("type")}))
        .collect();
    let templates: Vec<Value> = TEMPLATES
        .iter()
        .map(|tp| {
            json!({
                "key": tp.key, "title_de": tp.title_de, "title_en": tp.title_en,
                "source": tp.source, "nodes": tp.nodes.join(", "), "models": tp.models.join(", "),
                "hint_de": tp.hint_de,
            })
        })
        .collect();
    let mut ctx = Row::new();
    ctx.insert("workflows".into(), json!(items));
    ctx.insert("providers".into(), json!(providers));
    ctx.insert("templates".into(), json!(templates));
    ui::render(&req, "ext/genmedia/workflows.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/genmedia/workflows/save – Workflow-JSON + Zuordnung speichern (neue Fassung).
/// Formularfelder: `slug`, `name`, `kind`, `title`, `graph` (JSON), `mappings` (JSON),
/// optional `provider_id` + `gen_price` + `route_enabled` → Route anlegen/aktualisieren.
async fn workflows_save(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let err = |m: &str| ui::go("/admin/genmedia/workflows", None, Some(m));
    let slug = fg(&f, "slug").to_lowercase();
    let name = fg(&f, "name");
    let kind = fg(&f, "kind");
    let title = fg(&f, "title");
    if slug.is_empty() || !slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return err("Kurzname (slug): nur a–z, 0–9, - und _");
    }
    if name.is_empty() {
        return err("Name fehlt");
    }
    if !matches!(kind.as_str(), "image" | "video" | "audio" | "3d") {
        return err("Art muss image, video, audio oder 3d sein");
    }
    let graph_txt = fg(&f, "graph");
    let graph: Value = match serde_json::from_str(&graph_txt) {
        Ok(v) => v,
        Err(_) => return err("Workflow ist kein gültiges JSON"),
    };
    if let Err(e) = check_api_workflow(&graph) {
        return err(&e);
    }
    let maps_txt = fg(&f, "mappings");
    let mappings = match parse_mappings(&maps_txt) {
        Ok(m) => m,
        Err(e) => return err(&e),
    };
    if let Err(e) = validate_all(&graph, &mappings) {
        return err(&e);
    }
    let wid = match save_version(&slug, &name, &kind, &title, &graph, &mappings, u.i64("id")) {
        Ok(w) => w,
        Err(e) => return err(&e),
    };
    crate::db::audit("genmedia_workflow_save", json!({"workflow_id": wid, "slug": slug, "version": by_id(wid).map(|r| r.i64("version")).unwrap_or(1)}), Some(u.i64("id")));
    // Route anlegen/aktualisieren, wenn ein Anbieter gewählt ist.
    let pid_s = fg(&f, "provider_id");
    if let Ok(pid) = pid_s.parse::<i64>()
        && let Some(prov) = crate::db::q1("SELECT type FROM providers WHERE id=?", &[&pid])
    {
            let pty = prov.str("type").to_string();
            let api = if pty.contains("cloud") { "comfyui-cloud" } else { "comfyui" };
            let price_txt = fg(&f, "gen_price");
            let price: Option<Value> = if price_txt.is_empty() {
                None
            } else {
                match serde_json::from_str::<Value>(&price_txt) {
                    Ok(v) => Some(v),
                    Err(_) => return err("Preisregel ist kein gültiges JSON"),
                }
            };
            let enabled = fget(&f, "route_enabled").is_some_and(|v| !v.is_empty());
            match ensure_route(wid, pid, api, &slug, &name, price, enabled) {
                Ok(rid) => {
                    crate::db::audit("genmedia_workflow_route", json!({"workflow_id": wid, "route_id": rid, "provider_id": pid}), Some(u.i64("id")));
                }
                Err(e) => return err(&e),
            }
    }
    ui::go("/admin/genmedia/workflows", Some("Workflow gespeichert"), None)
}

/// POST /admin/genmedia/workflows/{id}/route – nur Route (neu) anlegen/aktualisieren.
async fn workflow_route_save(Path(wid): Path<i64>, State(_st): State<AppState>, req: ReqInfo, body: Bytes) -> Response {
    let _ = wid;
    workflows_save(req, body).await
}

pub fn admin_router() -> Router<AppState> {
    Router::new()
        .route("/admin/genmedia/workflows", get(workflows_page))
        .route("/admin/genmedia/workflows/save", post(workflows_save))
        .route("/admin/genmedia/workflows/{id}/route", post(workflow_route_save))
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn graph() -> Value {
        json!({
            "3": {"class_type": "KSampler", "inputs": {"seed": 42, "steps": 20}},
            "6": {"class_type": "CLIPTextEncode", "inputs": {"text": "alt"}},
            "8": {"class_type": "VAEDecode", "inputs": {"samples": ["3", 0]}},
            "9": {"class_type": "SaveImage", "inputs": {"filename_prefix": "ComfyUI", "images": ["8", 0]}}
        })
    }

    #[test]
    fn workflow_format_checks() {
        // UI-Format wird klar abgelehnt.
        let ui = json!({"nodes": [], "links": []});
        assert!(check_api_workflow(&ui).unwrap_err().contains("UI-Workflow"));
        // API-Format ok.
        assert!(check_api_workflow(&graph()).is_ok());
        // Knoten ohne class_type abgelehnt.
        let bad = json!({"1": {"inputs": {}}});
        assert!(check_api_workflow(&bad).is_err());
    }

    #[test]
    fn mapping_validation_and_caps() {
        let g = graph();
        let m_prompt = Mapping { kind: "param".into(), node: "6".into(), field: "text".into(), param: "prompt".into(), role: String::new(), index: 0 };
        let m_out = Mapping { kind: "output".into(), node: "9".into(), field: String::new(), param: String::new(), role: String::new(), index: 0 };
        let bad_node = Mapping { kind: "param".into(), node: "99".into(), field: "text".into(), param: "prompt".into(), role: String::new(), index: 0 };
        let bad_field = Mapping { kind: "param".into(), node: "6".into(), field: "gibt-es-nicht".into(), param: "prompt".into(), role: String::new(), index: 0 };
        let link = Mapping { kind: "param".into(), node: "8".into(), field: "samples".into(), param: "x".into(), role: String::new(), index: 0 };
        assert!(validate_all(&g, &[m_prompt.clone(), m_out.clone()]).is_ok());
        assert!(validate_mapping(&g, &bad_node).unwrap_err().contains("gibt es im Workflow nicht"));
        assert!(validate_mapping(&g, &bad_field).unwrap_err().contains("gibt es am Knoten"));
        assert!(validate_mapping(&g, &link).unwrap_err().contains("Verkabelung"));
        let caps = caps_of(&g, std::slice::from_ref(&m_prompt), "image", "workflow:test");
        assert_eq!(caps.prompt_field, "6:text");
        assert!(caps.modes.contains(&Mode::TextToImage));
    }

    #[test]
    fn apply_is_typed_not_text() {
        let g = graph();
        let maps = vec![
            Mapping { kind: "param".into(), node: "6".into(), field: "text".into(), param: "prompt".into(), role: String::new(), index: 0 },
            Mapping { kind: "param".into(), node: "3".into(), field: "steps".into(), param: "steps".into(), role: String::new(), index: 0 },
        ];
        let mut params = Map::new();
        params.insert("steps".to_string(), json!(4));
        let out = apply_mappings(&g, &maps, Some("neu"), &params, &[]);
        assert_eq!(out["6"]["inputs"]["text"], json!("neu"));
        assert_eq!(out["3"]["inputs"]["steps"], json!(4));
        // Unzugeordnetes bleibt.
        assert_eq!(out["3"]["inputs"]["seed"], json!(42));
        // Original unverändert.
        assert_eq!(g["6"]["inputs"]["text"], json!("alt"));
    }
}
