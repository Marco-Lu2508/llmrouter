//! Port von app/media_direct.py – Medien-Modelle der DIREKTEN Provider (ohne OpenRouter): Katalog-Abgleich,
//! Request-Übersetzung, Kosten. DeepInfra (native API), OpenAI, Google (Gemini), Meta (Muse Image), Xiaomi (MiMo ASR).
//!
//! Aufbau: `schema` (Schema-Helfer + Preise → media_pricing), `dsync` (DeepInfra-Abgleich), `build` (DeepInfra-Requests),
//! `reply` (Antworten, Schätzung, Video-Job), `openai`, `google`, `compat` (Meta/Xiaomi), `dashscope` (Qwen Token Plan),
//! `py` (Python-Semantik-Helfer).
//! Preise/Kosten sind 1:1 wie in Python (gleiche Operationsreihenfolge in f64).

pub mod audio;
pub mod build;
pub mod compat;
pub mod dashscope;
pub mod dsync;
pub mod google;
pub mod openai;
pub mod py;
pub mod reply;
pub mod schema;
pub mod synccommon;

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use serde_json::{Map, Value};

use crate::db::Row;
use crate::media;

pub use build::build;
pub use compat::{compat_build, compat_estimate, sync_meta, sync_xiaomi};
pub use dsync::sync_deepinfra;
pub use google::{gnative, 
    g_build, g_estimate, g_estimate_at, g_usage_cost_at, g_parts, g_usage_cost, gtok, pcm_to_wav, sync_google, G_ALIAS_OF, GOOGLE_CHECKED, GOOGLE_MEDIA, GOOGLE_TEXT,
    JAN_2027,
};
pub use openai::{oai_build, oai_cost, oai_estimate, oai_in, parse_sse_audio, sync_openai, OAI_IN, OPENAI_CHECKED, OPENAI_MEDIA, OPENAI_TEXT};
pub use reply::{cost_of, estimate, fetch_bytes, new_vid, parse_audio, parse_images, parse_rerank, route_key, run_video, Booker, FETCH_LIMIT};
pub use schema::{di_pricing, enum_of, range_of, slim_schema};

pub const DI_API_DEFAULT: &str = "https://api.deepinfra.com";
/// DeepInfra-Typ → Medien-Art.
pub const DI_TYPES: &[(&str, &str)] = &[
    ("text-to-image", "image"), ("text-to-video", "video"), ("text-to-speech", "speech"),
    ("automatic-speech-recognition", "transcription"), ("reranker", "rerank"),
];
/// Schemas täglich neu, neue Modelle sofort.
pub const DETAIL_EVERY: f64 = 86400.0;
pub const SKIP_PROPS: &[&str] = &[
    "webhook", "service_tier", "fail_fast", "stream", "visual_input_content_moderation", "visual_output_content_moderation",
    "prompt_content_moderation",
];
pub const IMG_REF_FIELDS: &[&str] = &[
    "image", "image_url", "image_urls", "images", "ref_images", "input_image_1", "input_image_2", "input_image_3", "input_image_4",
    "input_image",
];
/// Interne Felder von media_pricing – nie nach außen (Discovery).
pub const PRIVATE: &[&str] = &["kind", "api", "schema", "di_ts", "di_type", "unit_px", "unit_steps", "img_tokens", "per5", "frame_unit"];

/// Laufende DeepInfra-Video-Jobs (Task lebt nur im Prozess).
pub static RUNNING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
/// Test-Override für `DI_API` (Python: `monkeypatch.setattr(md, "DI_API", …)`).
static DI_OVERRIDE: Mutex<Option<String>> = Mutex::new(None);

/// DeepInfra-Basis-URL (Python `DI_API`); Tests: `set_di_api` oder Env `LR_DI_API`.
pub fn di_api() -> String {
    if let Ok(g) = DI_OVERRIDE.lock()
        && let Some(s) = g.as_ref() {
            return s.clone();
        }
    std::env::var("LR_DI_API").unwrap_or_else(|_| DI_API_DEFAULT.to_string())
}

pub fn set_di_api(v: Option<String>) {
    if let Ok(mut g) = DI_OVERRIDE.lock() {
        *g = v;
    }
}

pub fn is_running(vid: &str) -> bool {
    RUNNING.lock().map(|g| g.contains(vid)).unwrap_or(false)
}

/// Medien-Art zu einem DeepInfra-Typ.
pub fn di_kind(t: &str) -> Option<&'static str> {
    DI_TYPES.iter().find(|(k, _)| *k == t).map(|(_, v)| *v)
}

/// `media.pricing(route)` (leere Map statt None, wo Python `or {}` schreibt).
pub fn mp_of(route: &Row) -> Map<String, Value> {
    media::pricing(route).unwrap_or_default()
}

/// `media.pricing(route)` als Map (leer, wenn ungültig).
pub fn media_pricing_of(route: &Row) -> Map<String, Value> {
    mp_of(route)
}

/// `md.api_of(route)`: `media_pricing.api` oder „openrouter“.
pub fn api_of(route: &Row) -> String {
    match media::pricing(route).and_then(|m| m.get("api").cloned()) {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => "openrouter".to_string(),
    }
}

/// Eine Datei eines Multipart-Requests.
#[derive(Debug, Clone, PartialEq)]
pub struct FilePart {
    pub field: String,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// Fertiger Upstream-Request: JSON oder multipart (`data` = Formularfelder, Werte String oder Liste von Strings).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Req {
    pub url: String,
    pub json_body: Option<Value>,
    pub data: Option<Map<String, Value>>,
    pub files: Option<Vec<FilePart>>,
    /// Zusätzliche Header nur für diesen Request (z. B. `X-DashScope-Async: enable`).
    pub headers: Vec<(String, String)>,
}

impl Req {
    pub fn json(url: String, body: Value) -> Req {
        Req { url, json_body: Some(body), ..Default::default() }
    }

    /// Multipart-Formular (Felder + Dateien) für reqwest.
    pub fn form(&self) -> reqwest::multipart::Form {
        let mut f = reqwest::multipart::Form::new();
        for (k, v) in self.data.iter().flatten() {
            let vals: Vec<String> = match v {
                Value::Array(a) => a.iter().map(py::py_str).collect(),
                other => vec![py::py_str(other)],
            };
            for s in vals {
                f = f.text(k.clone(), s);
            }
        }
        for p in self.files.iter().flatten() {
            // leerer Dateiname = normales Formularfeld mit eigenem Content-Type (z. B. Metas JSON-Teil `request`)
            let named = |b: reqwest::multipart::Part| if p.filename.is_empty() { b } else { b.file_name(p.filename.clone()) };
            let part = named(reqwest::multipart::Part::bytes(p.bytes.clone()));
            let part = match part.mime_str(&p.content_type) {
                Ok(x) => x,
                Err(_) => named(reqwest::multipart::Part::bytes(p.bytes.clone())),
            };
            f = f.part(p.field.clone(), part);
        }
        f
    }

    /// Abschicken (`client.post(req.url, json=… | data=…, files=…, headers=…)`).
    pub async fn send(&self, client: &reqwest::Client, headers: &[(String, String)], timeout: f64) -> reqwest::Result<reqwest::Response> {
        let mut rb = client.post(&self.url).timeout(std::time::Duration::from_secs_f64(timeout));
        for (k, v) in headers {
            if self.files.is_some() && k.eq_ignore_ascii_case("content-type") {
                continue;
            }
            rb = rb.header(k.as_str(), v.as_str());
        }
        for (k, v) in &self.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        rb = if self.files.is_some() {
            rb.multipart(self.form())
        } else if let Some(j) = &self.json_body {
            rb.json(j)
        } else {
            rb
        };
        rb.send().await
    }

    /// Als JSON (für Vergleichsvektoren): Dateien mit Name/Typ/Größe + Base64.
    pub fn to_value(&self) -> Value {
        let files = self.files.as_ref().map(|fs| {
            Value::Array(fs.iter().map(|p| serde_json::json!({"field": p.field, "filename": p.filename, "content_type": p.content_type, "b64": py::b64_enc(&p.bytes)})).collect())
        });
        serde_json::json!({"url": self.url, "json": self.json_body, "data": self.data, "files": files})
    }
}

/// `json.dumps(v, sort_keys=True, ensure_ascii=False)` für routes.media_pricing.
pub fn dumps_sorted(v: &Value) -> String {
    crate::pyjson::dumps_opts(v, false, true)
}
