//! Echte WebAssembly-Sandbox (`wasmi 2.0`) für MCP Code Mode & Async-Media-Plugins.
//!
//! **Standardmäßig aus** (`wasm_sandbox_on` muss exakt `"1"` sein): Kompilieren verbraucht kein Fuel.
//! Einschalten kann sie nur ein Admin.
//!
//! Strikte Isolation:
//! - **Fuel-Limit** (stoppt Endlosschleifen deterministisch, Default `500_000` Instruktionen)
//! - **Memory-Limit** (`StoreLimitsBuilder`, max. `16 MB` RAM)
//! - **Modul-Limits** (`EnforcedLimits::strict()` und `MAX_WASM_BYTES`) begrenzen die Arbeit beim Kompilieren
//! - **Zero WASI, zero Netzwerk, zero Dateisystem** (leerer `Linker`)

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde_json::{Value, json};
use wasmi::{Config, EnforcedLimits, Engine as WasmEngine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

use crate::bounded::{PerUser, Slot};
use crate::db::Row;
use crate::proxy::handle::{admit, authenticate_check};
use crate::proxy::util::Rq;

const MAX_WASM_BYTES: usize = 256 * 1024;
const DEFAULT_FUEL: u64 = 500_000;
/// Obergrenze ohne Einstellung `wasm_max_fuel`; mehr als `FUEL_CEILING` lässt sich nicht einstellen.
pub const MAX_FUEL: u64 = 5_000_000;
pub const FUEL_CEILING: u64 = 100_000_000;
const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

static WASM_ENGINE: std::sync::LazyLock<WasmEngine> = std::sync::LazyLock::new(|| {
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    // Strikte Modul-Limits (Funktionen, Globals, Tabellen, Speicher, Parameter …) statt wasmi-Defaults.
    // strict(): Funktionen/Globals/Tabellen/Speicher/Parameter gedeckelt (Tabellen <= 100; Store-Limit unten: 1).
    cfg.enforced_limits(EnforcedLimits::strict());
    WasmEngine::new(&cfg)
});

const MAX_IO_JSON_BYTES: usize = 256 * 1024;

/// Führt ein WASM-Plugin mit linearer Speicher-ABI aus:
/// Das Modul exportiert `memory`, `alloc(len: i32) -> i32` und `<export>(ptr: i32, len: i32) -> i64`
/// (Rückgabe: `(out_ptr << 32) | out_len`, UTF-8 JSON mit max. 256 KB).
pub fn run_json_abi(
    wasm_bytes: &[u8],
    export_name: &str,
    input_json: &Value,
    fuel_limit: u64,
    max_mem_bytes: usize,
) -> Result<Value, String> {
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_BYTES {
        return Err("WASM-Modul muss zwischen 1 Byte und 256 KB groß sein".into());
    }
    let in_bytes = serde_json::to_vec(input_json).map_err(|_| "JSON-Input ungültig".to_string())?;
    if in_bytes.len() > MAX_IO_JSON_BYTES {
        return Err("JSON-Input überschreitet 256 KB".into());
    }
    let engine: &WasmEngine = &WASM_ENGINE;
    let module = Module::new(engine, wasm_bytes).map_err(|e| format!("WASM-Kompilierung fehlgeschlagen: {e}"))?;
    let limits: StoreLimits = StoreLimitsBuilder::new()
        .memory_size(max_mem_bytes.clamp(65_536, MAX_MEMORY_BYTES))
        .instances(1)
        .memories(1)
        .tables(1)
        .build();
    let mut store = Store::new(engine, limits);
    store.limiter(|s| s);
    store.set_fuel(fuel_limit.clamp(1_000, FUEL_CEILING)).map_err(|e| format!("Fuel-Setup fehlgeschlagen: {e}"))?;
    let linker = Linker::<StoreLimits>::new(engine);
    let instance = linker.instantiate_and_start(&mut store, &module).map_err(|e| format!("WASM-Instanziierung fehlgeschlagen: {e}"))?;
    let mem = instance.get_memory(&store, "memory").ok_or("Export 'memory' fehlt")?;
    let alloc = instance.get_typed_func::<i32, i32>(&store, "alloc").map_err(|_| "Export 'alloc(i32)->i32' fehlt")?;
    let func = instance.get_typed_func::<(i32, i32), i64>(&store, export_name).map_err(|_| format!("Export '{export_name}(i32, i32)->i64' nicht gefunden"))?;
    let in_len = i32::try_from(in_bytes.len()).map_err(|_| "Input zu groß")?;
    let in_ptr = alloc.call(&mut store, in_len).map_err(|e| format!("alloc fehlgeschlagen: {e}"))?;
    let in_start = usize::try_from(in_ptr).map_err(|_| "alloc lieferte negativen Pointer")?;
    mem.write(&mut store, in_start, &in_bytes).map_err(|_| "Speicherzugriff beim Schreiben fehlgeschlagen")?;
    let packed = func.call(&mut store, (in_ptr, in_len)).map_err(|e| format!("WASM-Ausführung abgebrochen (Fuel/Trap): {e}"))?;
    let out_ptr = ((packed as u64) >> 32) as usize;
    let out_len = ((packed as u64) & 0xffff_ffff) as usize;
    if out_len > MAX_IO_JSON_BYTES {
        return Err("WASM-JSON-Output überschreitet 256 KB".into());
    }
    let mut out_buf = vec![0u8; out_len];
    mem.read(&store, out_ptr, &mut out_buf).map_err(|_| "Speicherzugriff beim Lesen fehlgeschlagen")?;
    serde_json::from_slice(&out_buf).map_err(|_| "WASM-Ausgabe ist kein gültiges JSON".into())
}

/// Führt eine pure `(i32, i32) -> i32` WASM-Exportfunktion isoliert in `wasmi` aus.
pub fn run_i32_pair(wasm_bytes: &[u8], export_name: &str, a: i32, b: i32, fuel_limit: u64, max_mem_bytes: usize) -> Result<i32, String> {
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_BYTES {
        return Err("WASM-Modul muss zwischen 1 Byte und 256 KB groß sein".into());
    }
    let engine: &WasmEngine = &WASM_ENGINE;
    let module = Module::new(engine, wasm_bytes).map_err(|e| format!("WASM-Kompilierung fehlgeschlagen: {e}"))?;
    let limits: StoreLimits = StoreLimitsBuilder::new()
        .memory_size(max_mem_bytes.clamp(65_536, MAX_MEMORY_BYTES))
        .instances(1)
        .memories(1)
        .tables(1)
        .build();
    let mut store = Store::new(engine, limits);
    store.limiter(|s| s);
    store.set_fuel(fuel_limit.clamp(1_000, FUEL_CEILING)).map_err(|e| format!("Fuel-Setup fehlgeschlagen: {e}"))?;
    // Komplett leerer Linker: keinerlei Host-Funktionen, kein WASI, kein Netz, kein Dateisystem.
    let linker = Linker::<StoreLimits>::new(engine);
    let instance = linker.instantiate_and_start(&mut store, &module).map_err(|e| format!("WASM-Instanziierung fehlgeschlagen: {e}"))?;
    let func = instance.get_typed_func::<(i32, i32), i32>(&store, export_name).map_err(|_| format!("Export '{export_name}(i32, i32)->i32' nicht gefunden"))?;
    func.call(&mut store, (a, b)).map_err(|e| format!("WASM-Ausführung abgebrochen (Fuel/Trap): {e}"))
}

static WASM_SEM: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(4));

/// Höchstens zwei Läufe gleichzeitig je Nutzer.
pub fn user_slot(uid: i64) -> Option<Slot> {
    static RUNNING: std::sync::LazyLock<PerUser> = std::sync::LazyLock::new(|| PerUser::new(2));
    RUNNING.acquire(uid)
}

/// Eingestelltes Rechenlimit je Lauf.
pub fn max_fuel() -> u64 {
    crate::db::get_setting("wasm_max_fuel").trim().parse::<u64>().ok().filter(|f| (1_000..=FUEL_CEILING).contains(f)).unwrap_or(MAX_FUEL)
}

/// POST /api/v1/sandbox/wasm — führt ein Base64-kodiertes WASM-Modul streng isoliert in `spawn_blocking` aus.
pub async fn run_wasm_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_check(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let (status, out) = run_wasm_inner(&k, &user, &parts.headers, &bytes).await;
    let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (sc, Json(out)).into_response()
}

/// Innere WASM-Ausführung (HTTP und MCP identisch): Key/Nutzer direkt, Body als Bytes.
pub async fn run_wasm_inner(
    k: &Row,
    user: &Row,
    headers: &axum::http::HeaderMap,
    raw: &[u8],
) -> (u16, Value) {
    // Opt-in: nur exakt "1" schaltet die Sandbox ein (früher war sie mit allem außer "0" an).
    if crate::db::get_setting("wasm_sandbox_on") != "1" {
        return (StatusCode::FORBIDDEN.as_u16(), json!({"error": {"message": "Die WASM-Sandbox ist ausgeschaltet – Admin muss sie unter Admin → Enterprise einschalten"}}));
    }
    let (ok, status, why) = crate::core::key_state(k, Some("sandbox/wasm"), false);
    if !ok {
        return (status, json!({"error": {"message": why}}));
    }
    let uid = crate::db::RowExt::i64(user, "id");
    let bucket = format!("wasm:user:{uid}");
    if crate::ui::throttled(&bucket, 20, 60.0) {
        return (StatusCode::TOO_MANY_REQUESTS.as_u16(), json!({"error": {"message": "WASM-Rate-Limit erreicht (max. 20/min pro Nutzer)"}}));
    }
    crate::ui::hit(&bucket);
    if raw.len() > 1024 * 1024 {
        return (StatusCode::PAYLOAD_TOO_LARGE.as_u16(), json!({"error": {"message": "Body zu groß"}}));
    }
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return (StatusCode::BAD_REQUEST.as_u16(), json!({"error": {"message": "Ungültiges JSON"}}));
    };
    let Some(b64) = v.get("wasm_b64").and_then(Value::as_str) else {
        return (StatusCode::BAD_REQUEST.as_u16(), json!({"error": {"message": "wasm_b64 fehlt"}}));
    };
    let Ok(wasm) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) else {
        return (StatusCode::BAD_REQUEST.as_u16(), json!({"error": {"message": "wasm_b64 ungültig"}}));
    };
    let func = v.get("export").and_then(Value::as_str).unwrap_or("run").to_string();
    let json_input = v.get("input").cloned();
    let int = |k: &str| match v.get(k) {
        None | Some(Value::Null) => Ok(0),
        Some(x) => x.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or(()),
    };
    let (Ok(a), Ok(b)) = (int("a"), int("b")) else {
        return (StatusCode::BAD_REQUEST.as_u16(), json!({"error": {"message": "a und b müssen ganze 32-Bit-Zahlen sein"}}));
    };
    let fuel = v.get("fuel_limit").and_then(Value::as_u64).unwrap_or(DEFAULT_FUEL).min(max_fuel());
    // Projekt, Budgets und CEL-Regeln wie bei anderen Aufrufen; Modellname in Regeln: sandbox/wasm.
    if let Err((code, msg)) = super::enforce_media_policies(user, k, headers, &v, "sandbox/wasm", 0.0) {
        return (code, json!({"error": {"message": msg}}));
    }
    let Some(slot) = user_slot(uid) else {
        return (StatusCode::TOO_MANY_REQUESTS.as_u16(), json!({"error": {"message": "WASM-Sandbox: höchstens 2 Läufe gleichzeitig pro Nutzer"}}));
    };
    // Semaphore erst NACH Body-Read & Parse belegen (verhindert Slowloris-Starvation!).
    let Ok(permit) = WASM_SEM.try_acquire() else {
        return (StatusCode::TOO_MANY_REQUESTS.as_u16(), json!({"error": {"message": "WASM-Sandbox ausgelastet (max. 4 parallel)"}}));
    };
    if let Err(e) = admit(k, user, "openai") {
        return (e.status(), json!({"error": {"message": "Request-Limit erreicht"}}));
    }
    let join = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        // Beide Plätze gehören dem Lauf: Bricht der Client ab, rechnet das Modul trotzdem noch zu Ende.
        let _held = (slot, permit);
        if let Some(inp) = json_input {
            run_json_abi(&wasm, &func, &inp, fuel, MAX_MEMORY_BYTES)
        } else {
            run_i32_pair(&wasm, &func, a, b, fuel, MAX_MEMORY_BYTES).map(|r| json!(r))
        }
    })
    .await;
    match join {
        Ok(Ok(res)) => {
            let mut kw = crate::db::Row::new();
            kw.insert("gen_id".into(), json!(format!("wasm_{}", uuid::Uuid::new_v4().simple())));
            kw.insert("user_id".into(), json!(uid));
            kw.insert("key_id".into(), json!(crate::db::RowExt::i64(k, "id")));
            kw.insert("model".into(), json!("sandbox/wasm"));
            kw.insert("provider".into(), json!("local"));
            kw.insert("status".into(), json!(200));
            kw.insert("cost".into(), json!(0.0));
            kw.insert("api_format".into(), json!("wasm"));
            crate::core::record_usage(kw);
            (StatusCode::OK.as_u16(), json!({"ok": true, "result": res, "sandbox": "wasmi"}))
        }
        Ok(Err(msg)) => (StatusCode::BAD_REQUEST.as_u16(), json!({"ok": false, "error": {"message": msg}})),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR.as_u16(), json!({"ok": false, "error": {"message": "WASM-Worker fehlgeschlagen"}})),
    }
}
