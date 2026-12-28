//! Erweiterte Mehrsprachigkeit (FR, ES, ZH, JA neben DE/EN) via statischen JSON-Paketen.

use serde_json::{Value, json};

pub const SUPPORTED_LANGS: &[&str] = &["de", "en", "fr", "es", "zh", "ja"];

/// Prüft, ob ein Sprachcode unterstützt wird.
pub fn is_supported(code: &str) -> bool {
    let c = code.trim().to_ascii_lowercase();
    SUPPORTED_LANGS.contains(&c.as_str())
}

/// Gibt Basis-UI-Labels für zusätzliche Sprachen zurück (Fallback: EN).
pub fn labels(code: &str) -> Value {
    match code.trim().to_ascii_lowercase().as_str() {
        "fr" => json!({"models": "Modèles", "settings": "Paramètres", "docs": "Documentation", "login": "Connexion"}),
        "es" => json!({"models": "Modelos", "settings": "Ajustes", "docs": "Documentación", "login": "Iniciar sesión"}),
        "zh" => json!({"models": "模型", "settings": "设置", "docs": "文档", "login": "登录"}),
        "ja" => json!({"models": "モデル", "settings": "設定", "docs": "ドキュメント", "login": "ログイン"}),
        "de" => json!({"models": "Modelle", "settings": "Einstellungen", "docs": "Doku", "login": "Anmelden"}),
        _ => json!({"models": "Models", "settings": "Settings", "docs": "Docs", "login": "Sign in"}),
    }
}
