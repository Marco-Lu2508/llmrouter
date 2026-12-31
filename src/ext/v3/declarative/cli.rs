//! Start-Anwendung (`LR_CONFIG_FILE`) und CLI `llmrouter config validate|diff|export`.
//! `validate` arbeitet OHNE Datenbank (legt keine an, migriert keine);
//! `diff` öffnet die DB nur lesend (SQLITE_OPEN_READ_ONLY über rusqlite direkt).
use serde_json::Value;

use crate::db;
use super::*;

/// Beim Start anwenden, wenn `LR_CONFIG_FILE` gesetzt ist. Fehler = `Err` (Aufrufer bricht den Start ab).
pub fn apply_from_env() -> Result<Option<Value>, String> {
    let path = std::env::var("LR_CONFIG_FILE").ok().map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let Some(path) = path else { return Ok(None) };
    let v = load(&path).map_err(|e| format!("Deklarative Konfiguration ({path}): {e} – Start abgebrochen"))?;
    // Unterschied anzeigen (nur Feldnamen/Werte ohne Geheimnisse).
    let changes = db::with_conn(|c| Ok(diff(c, &v))).unwrap_or_default();
    if !changes.is_empty() {
        tracing::info!("Deklarative Konfiguration {path}: {} Änderung(en) fällig", changes.len());
        for ch in &changes {
            tracing::info!("  {} {} {}", ch.get("kind").and_then(serde_json::Value::as_str).unwrap_or(""), ch.get("change").and_then(serde_json::Value::as_str).unwrap_or(""), ch.get("key").and_then(serde_json::Value::as_str).unwrap_or(""));
        }
    }
    let res = apply(&v).map_err(|e| format!("Deklarative Konfiguration ({path}): {e} – Start abgebrochen"))?;
    // Markierungen für nicht mehr enthaltene Einträge entfernen (ohne prune bleibt die
    // Datenzeile, nur die Sperre fällt – sonst bliebe sie für immer gesperrt).
    if v.get("prune").and_then(Value::as_bool) != Some(true) {
        let _ = unmark_stale(&v);
    }
    tracing::info!("Deklarative Konfiguration {path} angewendet: {res}");
    Ok(Some(res))
}

/// Liest die Konfigurationsdatei NUR zur Prüfung (keine DB, keine Migration).
/// Fehlertext nennt Datei und Feld.
pub fn validate_file(path: &str) -> Result<Value, String> {
    load(path)
}

/// Öffnet die DB nur lesend und rechnet den Diff (für `config diff`).
pub fn diff_readonly(db_path: &str, v: &Value) -> Result<Vec<Value>, String> {
    let conn = rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| format!("DB nur lesend öffnen: {e}"))?;
    Ok(diff(&conn, v))
}

/// CLI `llmrouter config validate|diff|export [datei]` → Prozess-Exitcode.
pub fn cli(args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let file = args.get(1).cloned().or_else(|| std::env::var("LR_CONFIG_FILE").ok().filter(|s| !s.trim().is_empty()));
    let open_db = || -> Result<(), String> {
        let cfg = crate::config::get();
        db::init(&cfg.db_path).and_then(|_| db::init_db().map_err(|e| e.to_string()))
    };
    match cmd {
        "validate" => {
            let Some(f) = file else {
                eprintln!("Nutzung: llmrouter config validate [datei] (oder LR_CONFIG_FILE setzen)");
                return 2;
            };
            // OHNE Datenbank: nur Struktur + Werte (kein Anlegen/Migrieren).
            match validate_file(&f) {
                Ok(_) => {
                    println!("OK: {f} ist gültig");
                    0
                }
                Err(e) => {
                    eprintln!("FEHLER: {e}");
                    1
                }
            }
        }
        "diff" => {
            let Some(f) = file else {
                eprintln!("Nutzung: llmrouter config diff [datei] (oder LR_CONFIG_FILE setzen)");
                return 2;
            };
            let v = match validate_file(&f) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("FEHLER: {e}");
                    return 1;
                }
            };
            let db_path = crate::config::get().db_path.clone();
            let changes = match diff_readonly(&db_path, &v) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("DB: {e}");
                    return 1;
                }
            };
            if changes.is_empty() {
                println!("Keine Unterschiede – {f} ist bereits angewendet.");
            } else {
                for ch in &changes {
                    println!("{} {} {}", ch.get("change").and_then(serde_json::Value::as_str).unwrap_or(""), ch.get("kind").and_then(serde_json::Value::as_str).unwrap_or(""), ch.get("key").and_then(serde_json::Value::as_str).unwrap_or(""));
                    if let Some(fields) = ch.get("fields").and_then(Value::as_array) {
                        println!("  Felder: {}", fields.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "));
                    }
                }
            }
            0
        }
        "export" => {
            if let Err(e) = open_db() {
                eprintln!("DB: {e}");
                return 1;
            }
            match serde_json::to_string_pretty(&export()) {
                Ok(s) => {
                    println!("{s}");
                    0
                }
                Err(e) => {
                    eprintln!("Export: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Nutzung: llmrouter config validate|diff|export [datei]");
            2
        }
    }
}
