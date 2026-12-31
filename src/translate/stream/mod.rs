//! Stream-Konverter, zustandsbehaftet und chunkweise: jeder eingehende SSE-Event wird sofort in Ausgabe-Chunks
//! umgesetzt (kein Puffern des Gesamtstreams – Latenz/TTFT). Port von app/translate.py „Stream-Konverter“ + `iter_sse`.
//!
//! Gemeinsamer Vertrag aller Konverter (entspricht dem Python-Async-Generator):
//! - `push(ev, data, ctx) -> Out`: genau die `yield`s, die der Generator für dieses Event liefert (ein Eintrag je yield).
//! - `finish(ctx) -> Out`: die `yield`s nach dem Ende der Eingabe (bei vorzeitigem Ende per `done()` schon leer).
//! - `done()`: Python-`break`/`return` – der Aufrufer darf den Upstream beenden und muss nur noch `finish` rufen.
//!
//! `AnToOaStream` und `OaToAnStream` haben zusätzlich `start()` (erstes Frame vor dem ersten Upstream-Event).
mod an_to_an;
mod an_to_oa;
mod meter;
mod oa_to_an;
mod oa_to_oa;
mod sse_parser;

use serde_json::Value;

pub use self::an_to_an::AnToAnStream;
pub use self::an_to_oa::AnToOaStream;
pub use self::meter::Meter;
pub use self::meter::has_input_counters;
pub use self::oa_to_an::OaToAnStream;
pub use self::oa_to_oa::{OaOpts, OaToOaStream};
pub use self::sse_parser::{MAX_EVENT_BYTES, SseParser, parse_all, sse_frame_raw};
use super::util::sget;

/// Ausgabe eines Schritts: ein Eintrag je Python-`yield` (Chunk-Grenzen bleiben erhalten).
pub type Out = Vec<Vec<u8>>;

/// Veränderliche Umgebung eines Schritts: Messung, Live-Zähler, Denkspur-Recorder, aktuelle Zeit (Sekunden).
pub struct Ctx<'a> {
    pub meter: &'a mut Meter,
    pub live: &'a mut dyn FnMut(i64),
    pub rec: &'a mut crate::thoughts::Recorder,
    pub now: f64,
}

static NULL: Value = Value::Null;

/// `d.get(k) or {}` ohne Klon: Objekt oder `Null` (Zugriffe darauf liefern überall `None`).
pub(super) fn obj<'a>(v: &'a Value, k: &str) -> &'a Value {
    match sget(v, k) {
        Some(x) if x.is_object() => x,
        _ => &NULL,
    }
}

/// `d.get("type") or ev`.
pub(super) fn event_type(d: &Value, ev: Option<&str>) -> String {
    match sget(d, "type").and_then(Value::as_str) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => ev.unwrap_or_default().to_string(),
    }
}

/// Ein `usage`-Objekt **an Ort und Stelle** (Python mutiert `d["usage"]` und gibt `d` danach aus – Einkaufspreis-Felder
/// verschwinden so auch aus der Client-Ausgabe). Fehlt es oder ist es leer, liefert Python ein frisches `{}`.
pub(super) fn usage_of<'a>(holder: &'a mut Value, scratch: &'a mut Value) -> &'a mut Value {
    let ok = holder.get("usage").is_some_and(|u| u.as_object().is_some_and(|o| !o.is_empty()));
    if ok {
        &mut holder["usage"]
    } else {
        *scratch = serde_json::json!({});
        scratch
    }
}

/// SSE-Frame als eigener Chunk (ein Python-`yield`).
pub(super) fn frame(data: &Value, event: Option<&str>) -> Vec<u8> {
    super::sse(data, event.filter(|e| !e.is_empty()))
}

/// Gemeinsame Schnittstelle der vier Konverter, damit der Proxy eine einzige Schleife braucht:
/// `start` (vor dem ersten Upstream-Event), je Event `push`, am Ende des Upstreams `finish`.
pub trait StreamConv {
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Out {
        Vec::new()
    }
    fn push(&mut self, ev: Option<&str>, data: &str, ctx: &mut Ctx<'_>) -> Out;
    fn finish(&mut self, ctx: &mut Ctx<'_>) -> Out;
    /// Python-`break`/`return` ist erreicht: weitere Events werden ignoriert, der Upstream kann beendet werden.
    fn done(&self) -> bool;
}
