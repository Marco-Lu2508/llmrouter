//! Konfiguration aus Umgebungsvariablen (wie app/db.py, security.py, ui.py, proxy.py, core.py, main.py).
use std::collections::HashMap;
use std::sync::OnceLock;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const COOKIE: &str = "lr_s";

#[derive(Debug, Clone)]
pub struct Config {
    pub db_path: String,
    pub secret: String,
    /// Frühere Master-Secrets (LR_SECRET_KEY_PREVIOUS): nur zum Entschlüsseln alter Werte, nie zum Verschlüsseln.
    pub secret_previous: Vec<String>,
    pub secure_cookies: bool,
    pub proxy_secret: String,
    pub no_background: bool,
    pub max_parallel: i64,
    /// host (klein) → (ip, port); nur für Ziele auf Port 443
    pub egress_relays: HashMap<String, (String, u16)>,
    pub tz: String,
    pub port: u16,
    /// Deklarative Konfiguration (`LR_CONFIG_FILE`, YAML oder JSON) – Leer = aus.
    pub config_file: String,
}

/// Format `host=ip:port,host2=ip:port` wie proxy._relays().
pub fn parse_relays(s: &str) -> HashMap<String, (String, u16)> {
    let mut out = HashMap::new();
    for part in s.split(',') {
        if let Some((host, dst)) = part.trim().split_once('=') {
            let (ip, port) = dst.split_once(':').unwrap_or((dst, ""));
            if !host.is_empty() && !ip.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
                && let Ok(p) = port.parse::<u16>() {
                    out.insert(host.to_lowercase(), (ip.to_string(), p));
                }
        }
    }
    out
}

/// `LR_SECURE_COOKIES` strikt lesen (R6-7): 1/true/yes/on an, 0/false/no/off aus, sonst Startfehler.
pub fn parse_secure_cookies(v: Option<&str>) -> Result<bool, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(true),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(other) => Err(format!("LR_SECURE_COOKIES={other} ungültig (erlaubt: 1/true/yes/on oder 0/false/no/off)")),
    }
}

/// Shannon-Entropie in Bit pro Zeichen.
fn shannon_entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = c as f64 / n;
        acc - p * p.log2()
    })
}

/// Schwaches Master-Secret erkennen (R6-4).
/// Reine Hex-Keys mit >= 64 Zeichen (z. B. `openssl rand -hex 32`) nutzen nur das 16er-Alphabet
/// und bestehen ab >= 12 verschiedenen Zeichen und >= 3,5 Bit/Zeichen Shannon-Entropie.
/// Alle anderen Keys brauchen mindestens 16 verschiedene Zeichen.
pub fn secret_weak(s: &str) -> bool {
    let distinct: std::collections::HashSet<char> = s.chars().collect();
    if s.len() >= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return distinct.len() < 12 || shannon_entropy(s) < 3.5;
    }
    distinct.len() < 16
}

/// Cookie-Präfix bei `LR_SECURE_COOKIES=1`: schützt vor Subdomain-Cookie-Tossing.
pub fn cookie_name(base: &str) -> String {
    if get().secure_cookies {
        format!("__Host-{}", base.replace('-', "_"))
    } else {
        base.to_string()
    }
}

impl Config {
    /// Liest die Umgebung. Unterstützt `LR_SECRET_KEY_FILE` (bevorzugt, kein Secret in `/proc/*/environ`).
    /// Lehnt fehlende, zu kurze (< 32 Zeichen) oder schwache Master-Keys ab.
    pub fn from_env() -> Result<Config, String> {
        let secret = if let Ok(path) = std::env::var("LR_SECRET_KEY_FILE").map(|s| s.trim().to_string())
            && !path.is_empty()
        {
            std::fs::read_to_string(&path)
                .map_err(|e| format!("LR_SECRET_KEY_FILE '{path}' nicht lesbar: {e}"))?
                .trim()
                .to_string()
        } else {
            std::env::var("LR_SECRET_KEY").unwrap_or_default()
        };
        if secret.chars().count() < 32 {
            return Err("LR_SECRET_KEY fehlt oder ist kürzer als 32 Zeichen (Empfehlung: openssl rand -base64 48)".into());
        }
        if !cfg!(debug_assertions) && secret_weak(&secret) {
            return Err("LR_SECRET_KEY ist zu schwach (Empfehlung: openssl rand -base64 48; reines Hex braucht >= 64 Zeichen mit >= 12 verschiedenen Zeichen und >= 3,5 Bit/Zeichen Entropie, sonst >= 16 verschiedene Zeichen)".into());
        }
        // Frühere Secrets für die Key-Rotation: Komma-getrennt direkt (LR_SECRET_KEY_PREVIOUS) oder aus einer Datei
        // (LR_SECRET_KEY_PREVIOUS_FILE, eine Zeile je Secret oder Komma-getrennt). Schwache Altwerte werden bewusst
        // akzeptiert – sie haben die alten Werte verschlüsselt und müssen lesbar bleiben; nur Länge mind. 32.
        let prev_raw = if let Ok(path) = std::env::var("LR_SECRET_KEY_PREVIOUS_FILE").map(|s| s.trim().to_string())
            && !path.is_empty()
        {
            std::fs::read_to_string(&path)
                .map_err(|e| format!("LR_SECRET_KEY_PREVIOUS_FILE '{path}' nicht lesbar: {e}"))?
                .replace('\n', ",")
        } else {
            std::env::var("LR_SECRET_KEY_PREVIOUS").unwrap_or_default()
        };
        let secret_previous: Vec<String> = prev_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        for prev in &secret_previous {
            if prev.chars().count() < 32 {
                return Err("LR_SECRET_KEY_PREVIOUS enthält ein Secret kürzer als 32 Zeichen".into());
            }
            if *prev == secret {
                return Err("LR_SECRET_KEY_PREVIOUS enthält das aktuelle LR_SECRET_KEY – bitte nur frühere, abgelöste Secrets eintragen".into());
            }
        }
        let secure_cookies = parse_secure_cookies(std::env::var("LR_SECURE_COOKIES").ok().as_deref())?;
        let tz = std::env::var("TZ").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "Europe/Berlin".into());
        Ok(Config {
            db_path: std::env::var("LR_DB_PATH").unwrap_or_else(|_| "/data/llmrouter.db".into()),
            secret,
            secret_previous,
            secure_cookies,
            proxy_secret: std::env::var("LR_PROXY_SECRET").unwrap_or_default(),
            no_background: std::env::var("LR_NO_BACKGROUND").map(|v| !v.is_empty()).unwrap_or(false),
            max_parallel: std::env::var("LR_MAX_PARALLEL").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(32),
            egress_relays: parse_relays(&std::env::var("LR_EGRESS_RELAYS").unwrap_or_default()),
            tz,
            port: std::env::var("LR_PORT").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(8000),
            config_file: std::env::var("LR_CONFIG_FILE").ok().map(|v| v.trim().to_string()).unwrap_or_default(),
        })
    }
}

static CONFIG: OnceLock<Config> = OnceLock::new();

/// Globale Konfiguration ohne harten `process::exit`: liefert Fehler sauber an den Aufrufer (`main.rs`).
pub fn try_get() -> Result<&'static Config, String> {
    if let Some(c) = CONFIG.get() {
        return Ok(c);
    }
    let c = Config::from_env()?;
    Ok(CONFIG.get_or_init(|| c))
}

/// Globale Konfiguration (einmal beim Start aus der Umgebung gelesen).
pub fn get() -> &'static Config {
    try_get().expect("Konfiguration ungültig – starte mit main() / config::try_get()")
}

/// Zeitzone (core.TZ).
pub fn tz() -> chrono_tz::Tz {
    static TZ: OnceLock<chrono_tz::Tz> = OnceLock::new();
    *TZ.get_or_init(|| {
        let t = std::env::var("TZ").ok().filter(|s| !s.is_empty()).unwrap_or_default();
        t.parse().unwrap_or(chrono_tz::Europe::Berlin)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_parse() {
        let r = parse_relays("Token-Plan.MAAS.qwen.com=192.0.2.4:8443, bad, x=1.2.3.4:abc ,y=5.5.5.5:1");
        assert_eq!(r.get("token-plan.maas.qwen.com"), Some(&("192.0.2.4".to_string(), 8443)));
        assert_eq!(r.get("y"), Some(&("5.5.5.5".to_string(), 1)));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn secure_cookies_parsing() {
        assert_eq!(parse_secure_cookies(None), Ok(true));
        assert_eq!(parse_secure_cookies(Some("1")), Ok(true));
        assert_eq!(parse_secure_cookies(Some("true")), Ok(true));
        assert_eq!(parse_secure_cookies(Some(" TRUE ")), Ok(true));
        assert_eq!(parse_secure_cookies(Some("yes")), Ok(true));
        assert_eq!(parse_secure_cookies(Some("on")), Ok(true));
        assert_eq!(parse_secure_cookies(Some("0")), Ok(false));
        assert_eq!(parse_secure_cookies(Some("false")), Ok(false));
        assert_eq!(parse_secure_cookies(Some("no")), Ok(false));
        assert_eq!(parse_secure_cookies(Some("off")), Ok(false));
        assert!(parse_secure_cookies(Some("vielleicht")).is_err());
    }

    #[test]
    fn secret_weak_detected() {
        // Wiederholte / triviale Keys bleiben abgelehnt
        assert!(secret_weak(&"x".repeat(40)));
        assert!(secret_weak(&"a".repeat(64)));
        assert!(secret_weak(&"0123".repeat(16)));
        // Zu kurz für die Hex-Sonderregel (63 Zeichen, 15 verschiedene)
        assert!(secret_weak("0123456789abcde0123456789abcde0123456789abcde0123456789abcde012"));
        // 64 Hex-Zeichen, zwar >= 12 verschiedene, aber zu geringe Entropie (< 3,5 bit/Zeichen)
        assert!(secret_weak(&format!("{}{}", "0".repeat(51), "123456789abcd")));
        // Echte `openssl rand -hex 32`-artige Keys mit nur 14 oder 15 verschiedenen Hex-Zeichen
        let hex_14 = "0123456789abcd0123456789abcd0123456789abcd0123456789abcd01234567";
        assert_eq!(hex_14.len(), 64);
        assert_eq!(hex_14.chars().collect::<std::collections::HashSet<_>>().len(), 14);
        assert!(!secret_weak(hex_14));
        let hex_15 = "0123456789abcde0123456789abcde0123456789abcde0123456789abcde0123";
        assert_eq!(hex_15.len(), 64);
        assert_eq!(hex_15.chars().collect::<std::collections::HashSet<_>>().len(), 15);
        assert!(!secret_weak(hex_15));
        // Allgemeines starkes Secret (base64/mixed)
        assert!(!secret_weak("aB3$xY9!qW7#eR2&tZ5%uI8oP1*"));
    }
}
