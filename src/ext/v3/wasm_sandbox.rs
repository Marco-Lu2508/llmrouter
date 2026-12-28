//! Echte WebAssembly-Sandbox (`wasmi 2.0`) für MCP Code Mode & Async-Media-Plugins.
//!
//! Strikte Isolation:
//! - **Fuel-Limit** (stoppt Endlosschleifen deterministisch, Default `500_000` Instruktionen)
//! - **Memory-Limit** (`StoreLimitsBuilder`, max. `16 MB` RAM)
//! - **Zero WASI, zero Netzwerk, zero Dateisystem** (leerer `Linker`)

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde_json::{Value, json};
use wasmi::{Config, Engine as WasmEngine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

use crate::core::gate::Use;
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

const MAX_WASM_BYTES: usize = 512 * 1024;
const DEFAULT_FUEL: u64 = 500_000;
const MAX_FUEL: u64 = 5_000_000;
const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Führt eine pure `(i32, i32) -> i32` WASM-Exportfunktion isoliert in `wasmi` aus.
pub fn run_i32_pair(wasm_bytes: &[u8], export_name: &str, a: i32, b: i32, fuel_limit: u64, max_mem_bytes: usize) -> Result<i32, String> {
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_BYTES {
        return Err("WASM-Modul muss zwischen 1 und 512 KB groß sein".into());
    }
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let engine = WasmEngine::new(&cfg);
    let module = Module::new(&engine, wasm_bytes).map_err(|e| format!("WASM-Kompilierung fehlgeschlagen: {e}"))?;
    let limits: StoreLimits = StoreLimitsBuilder::new()
        .memory_size(max_mem_bytes.clamp(65_536, MAX_MEMORY_BYTES))
        .instances(1)
        .memories(1)
        .tables(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|s| s);
    store.set_fuel(fuel_limit.clamp(1_000, MAX_FUEL)).map_err(|e| format!("Fuel-Setup fehlgeschlagen: {e}"))?;
    // Komplett leerer Linker: keinerlei Host-Funktionen, kein WASI, kein Netz, kein Dateisystem.
    let linker = Linker::<StoreLimits>::new(&engine);
    let instance = linker.instantiate_and_start(&mut store, &module).map_err(|e| format!("WASM-Instanziierung fehlgeschlagen: {e}"))?;
    let func = instance.get_typed_func::<(i32, i32), i32>(&store, export_name).map_err(|_| format!("Export '{export_name}(i32, i32)->i32' nicht gefunden"))?;
    func.call(&mut store, (a, b)).map_err(|e| format!("WASM-Ausführung abgebrochen (Fuel/Trap): {e}"))
}

static WASM_SEM: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(4));

/// POST /api/v1/sandbox/wasm — führt ein Base64-kodiertes WASM-Modul streng isoliert in `spawn_blocking` aus.
pub async fn run_wasm_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, _user) = match authenticate_use(&rq, "openai", Use::Infer, true) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response();
    };
    let Some(b64) = v.get("wasm_b64").and_then(Value::as_str) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "wasm_b64 fehlt"}}))).into_response();
    };
    let Ok(wasm) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "wasm_b64 ungültig"}}))).into_response();
    };
    let func = v.get("export").and_then(Value::as_str).unwrap_or("run").to_string();
    let a = v.get("a").and_then(Value::as_i64).unwrap_or(0) as i32;
    let b = v.get("b").and_then(Value::as_i64).unwrap_or(0) as i32;
    let fuel = v.get("fuel_limit").and_then(Value::as_u64).unwrap_or(DEFAULT_FUEL);
    // Semaphore erst NACH Body-Read & Parse belegen (verhindert Slowloris-Starvation!).
    let Ok(_permit) = WASM_SEM.try_acquire() else {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": {"message": "WASM-Sandbox ausgelastet (max. 4 parallel)"}}))).into_response();
    };
    let join = tokio::task::spawn_blocking(move || run_i32_pair(&wasm, &func, a, b, fuel, MAX_MEMORY_BYTES)).await;
    match join {
        Ok(Ok(res)) => (StatusCode::OK, Json(json!({"ok": true, "result": res, "sandbox": "wasmi"}))).into_response(),
        Ok(Err(msg)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": {"message": msg}}))).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "error": {"message": "WASM-Worker fehlgeschlagen"}}))).into_response(),
    }
}
