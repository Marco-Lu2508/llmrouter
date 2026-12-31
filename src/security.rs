//! Port von app/security.py: Provider-Keys verschlüsselt (Fernet), API-Keys gehasht, Passwörter scrypt, Sessions signiert.
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

pub const KEY_PREFIX: &str = "sk-lr-";
pub const SESSION_TTL: i64 = 14 * 24 * 3600;

static FERNET: LazyLock<fernet::MultiFernet> = LazyLock::new(|| {
    // Key-Rotation: verschlüsselt wird immer mit dem aktuellen Secret (Transitives Erstes), entschlüsselt zusätzlich
    // mit den früheren Secrets (LR_SECRET_KEY_PREVIOUS) – das Token-Format bleibt unverändert, ein alter
    // verschlüsselter Bestand bleibt lesbar und wird beim Neu-Speichern auf den aktuellen Key gehoben.
    let cfg = crate::config::get();
    let to_fernet = |secret: &str| {
        let mut h = Sha256::new();
        h.update(b"lr-enc:");
        h.update(secret.as_bytes());
        let key = URL_SAFE.encode(h.finalize());
        fernet::Fernet::new(&key).expect("Fernet-Schlüssel (32 Byte) ist immer gültig")
    };
    let mut keys = vec![to_fernet(&cfg.secret)];
    keys.extend(cfg.secret_previous.iter().map(|s| to_fernet(s)));
    fernet::MultiFernet::new(keys)
});

static SIGN_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let secret = &crate::config::get().secret;
    let mut h = Sha256::new();
    h.update(b"lr-sign:");
    h.update(secret.as_bytes());
    h.finalize().into()
});

fn now_f() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Konstantzeit-Vergleich (hmac.compare_digest): kein Early-Return bei ungleicher Länge – beide Seiten werden
/// zuerst gehasht (gleiche Länge), danach XOR-gefaltet über alle Bytes. Auch die Längen selbst fließen in den
/// Hash ein, damit verschieden lange Eingaben nie gleich aussehen.
pub fn compare_digest(a: &[u8], b: &[u8]) -> bool {
    let mut ha = Sha256::new();
    ha.update(a.len().to_be_bytes());
    ha.update(a);
    let mut hb = Sha256::new();
    hb.update(b.len().to_be_bytes());
    hb.update(b);
    let mut acc = 0u8;
    for (x, y) in ha.finalize().iter().zip(hb.finalize().iter()) {
        // Der Compiler darf die Schleife nicht kürzen: Laufzeit unabhängig von der ersten Differenz.
        let x = std::hint::black_box(*x);
        let y = std::hint::black_box(*y);
        acc |= x ^ y;
        acc = std::hint::black_box(acc);
    }
    acc == 0
}

pub(crate) fn hmac_hex(data: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&*SIGN_KEY).expect("HMAC akzeptiert jede Schlüssellänge");
    m.update(data);
    hex::encode(m.finalize().into_bytes())
}

pub fn encrypt(plain: &str) -> String {
    FERNET.encrypt(plain.as_bytes())
}

/// Leerer String bei leerem/ungültigem Token (wie Python). Nur für Anzeige-Zwecke – wo ein leerer Wert die
/// Sicherheit schwächen oder still falsch verhalten würde, gehört `try_decrypt` hin (Fehler sichtbar machen).
pub fn decrypt(token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => FERNET.decrypt(t).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_default(),
        _ => String::new(),
    }
}

/// Wie `decrypt`, aber als Fehler statt leerer String: `Err` bei nicht-leerem Token, das nicht entschlüsselbar ist
/// (falsches/fehlendes Secret, korrupter Bestand). Leeres/fehlendes Token bleibt `Ok("")` – „nicht gesetzt" ist
/// kein Fehler und muss von „gesetzt, aber unreadbar" unterscheidbar sein.
pub fn try_decrypt(token: Option<&str>) -> Result<String, &'static str> {
    match token {
        Some(t) if !t.is_empty() => {
            let bytes = FERNET.decrypt(t).map_err(|_| "Entschlüsselung fehlgeschlagen (falsches oder fehlendes LR_SECRET_KEY?)")?;
            String::from_utf8(bytes).map_err(|_| "Entschlüsselter Wert ist kein gültiges UTF-8")
        }
        _ => Ok(String::new()),
    }
}

/// „…abcd“ (letzte 4 Zeichen) bzw. „…“ bei kurzen Keys.
pub fn hint(key: &str) -> String {
    let n = key.chars().count();
    if n >= 8 { format!("…{}", key.chars().skip(n - 4).collect::<String>()) } else { "…".into() }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::fill(&mut b[..]);
    b
}

pub fn token_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::fill(&mut b[..]);
    hex::encode(b)
}

pub fn token_urlsafe(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::fill(&mut b[..]);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn new_api_key() -> String {
    format!("{KEY_PREFIX}v1-{}", token_hex(32))
}

pub fn hash_key(key: &str) -> String {
    hmac_hex(key.as_bytes())
}

/// RFC 5869 HKDF-SHA256 Subkey-Ableitung mit explizitem Zweck-Label (`2fa_pending`, …).
/// TODO: Bestehende `enc`/Session-/API-Key-HMACs bleiben bewusst unangetastet, um volle
/// Abwärtskompatibilität mit vorhandenen verschlüsselten DB-Einträgen und aktiven Sessions zu wahren.
pub fn hkdf_derive(label: &[u8]) -> [u8; 32] {
    let secret = crate::config::get().secret.as_bytes();
    // Extract: PRK = HMAC-SHA256(salt="lr-hkdf-v1", IKM=secret)
    let mut ex = <Hmac<Sha256> as KeyInit>::new_from_slice(b"lr-hkdf-v1").expect("HMAC");
    ex.update(secret);
    let prk = ex.finalize().into_bytes();
    // Expand (1 block = 32 bytes): T(1) = HMAC-SHA256(PRK, info || 0x01)
    let mut exp = <Hmac<Sha256> as KeyInit>::new_from_slice(&prk).expect("HMAC");
    exp.update(label);
    exp.update(&[1u8]);
    exp.finalize().into_bytes().into()
}

pub fn has_password_hash(stored: &str) -> bool {
    stored.starts_with("argon2id$") || stored.starts_with("scrypt$")
}

pub fn needs_password_rehash(stored: &str) -> bool {
    stored.starts_with("scrypt$")
}

fn scrypt_hex(pw: &str, salt: &[u8]) -> Option<String> {
    // Legacy-Verifikation: hashlib.scrypt: dklen=64, n=2**14, r=8, p=1
    let params = scrypt::Params::new(14, 8, 1).ok()?;
    let mut out = zeroize::Zeroizing::new([0u8; 64]);
    scrypt::scrypt(pw.as_bytes(), salt, &params, &mut out[..]).ok()?;
    Some(hex::encode(*out))
}

fn argon2id_hex_params(pw: &str, salt: &[u8], m_cost: u32, t_cost: u32, p_cost: u32, out_len: usize) -> Option<String> {
    // Vernünftige Grenzen gegen manipulierte DB-Einträge (DoS): m höchstens 256 MiB, t höchstens 8, p höchstens 8.
    // Vorhandene Hashes (65_536/3/1 und die Python-Altlasten) liegen weit darunter, darum bleiben sie verifizierbar.
    if !(1024..=262_144).contains(&m_cost) || !(1..=8).contains(&t_cost) || !(1..=8).contains(&p_cost) || !(16..=64).contains(&out_len) {
        return None;
    }
    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(out_len)).ok()?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = zeroize::Zeroizing::new(vec![0u8; out_len]);
    a2.hash_password_into(pw.as_bytes(), salt, &mut out[..]).ok()?;
    Some(hex::encode(&*out))
}

/// Obergrenze für Passwort-Längen (Bytes, UTF-8) – EINZIGE Stelle im Code. Logins mit bestehenden längeren
/// Passwörtern scheitern an `verify_password` (das nutzt dieselbe Grenze) – wer ein längeres Passwort hat,
/// musste es mit diesem Limit angelegt haben; LDAP-/SSO-Passwörter laufen nicht hierüber.
pub const MAX_PW_BYTES: usize = 1024;
/// Begrenzt parallele Argon2id-Berechnungen (je 64 MiB), damit viele gleichzeitige Logins keinen OOM-DoS auslösen.
static ARGON2_SEM: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| tokio::sync::Semaphore::new(4));

fn argon2id_hex(pw: &str, salt: &[u8]) -> Option<String> {
    if pw.len() > MAX_PW_BYTES {
        return None;
    }
    argon2id_hex_params(pw, salt, 65_536, 3, 1, 32)
}

/// Hasht ein Passwort mit Argon2id. Fehler (zu lang, Speicher) kommen als `Err` zurück – nie als leerer Hash
/// und nie als Panic, denn im Release-Build (`panic = "abort"`) würde der den ganzen Server beenden.
/// Modul-intern (`pub(crate)`): Nutzereingaben im Request-Pfad gehören ausschließlich über
/// `hash_password_async` (Semaphore + `spawn_blocking`), damit parallele Logins kein Argon2-DoS sind.
pub(crate) fn try_hash_password(pw: &str) -> Result<String, &'static str> {
    if pw.len() > MAX_PW_BYTES {
        return Err("Passwort zu lang");
    }
    let salt: [u8; 16] = rand_bytes();
    let h = argon2id_hex(pw, &salt).ok_or("Passwort konnte nicht verarbeitet werden")?;
    Ok(format!("argon2id$65536,3,1${}${}", hex::encode(salt), h))
}

/// Nur für feste, eigene Werte (Dummy-Hash, Tests). Nutzereingaben gehen über `hash_password_async`.
/// Bleibt `pub`, weil Integrationstests (eigener Crate) damit Fixture-Hashes erzeugen; der Request-Pfad nutzt
/// ausschließlich `hash_password_async` (Semaphore + `spawn_blocking`).
pub fn hash_password(pw: &str) -> String {
    try_hash_password(pw).expect("Argon2id-Hashing fehlgeschlagen")
}

/// Rein synchroner Vergleich (Tests/Selfcheck). Request-Pfade nutzen ausschließlich `verify_password_async`.
/// Bleibt `pub` für Integrationstests; die Semaphore in der Async-Variante begrenzt die Parallelität.
pub fn verify_password(pw: &str, stored: Option<&str>) -> bool {
    if pw.len() > MAX_PW_BYTES {
        return false;
    }
    let s = stored.unwrap_or("");
    let parts: Vec<&str> = s.split('$').collect();
    if parts.len() == 4 && parts[0] == "argon2id" {
        let mut p_it = parts[1].split(',');
        let (Some(m), Some(t), Some(p)) = (
            p_it.next().and_then(|x| x.parse::<u32>().ok()),
            p_it.next().and_then(|x| x.parse::<u32>().ok()),
            p_it.next().and_then(|x| x.parse::<u32>().ok()),
        ) else {
            return false;
        };
        if p_it.next().is_some() {
            return false;
        }
        let Ok(salt) = hex::decode(parts[2]) else { return false };
        let Ok(want_raw) = hex::decode(parts[3]) else { return false };
        return match argon2id_hex_params(pw, &salt, m, t, p, want_raw.len()) {
            Some(calc) => compare_digest(calc.as_bytes(), parts[3].as_bytes()),
            None => false,
        };
    }
    if parts.len() == 3 && parts[0] == "scrypt" {
        let Ok(salt) = hex::decode(parts[1]) else { return false };
        return match scrypt_hex(pw, &salt) {
            Some(calc) => compare_digest(calc.as_bytes(), parts[2].as_bytes()),
            None => false,
        };
    }
    false
}

pub async fn hash_password_async(pw: String) -> Result<String, &'static str> {
    const BUSY: &str = "Passwort konnte nicht verarbeitet werden";
    let _permit = ARGON2_SEM.acquire().await.map_err(|_| BUSY)?;
    tokio::task::spawn_blocking(move || try_hash_password(&pw)).await.map_err(|_| BUSY)?
}

pub async fn verify_password_async(pw: String, stored: Option<String>) -> bool {
    if pw.len() > MAX_PW_BYTES {
        return false;
    }
    let Ok(_permit) = ARGON2_SEM.acquire().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || verify_password(&pw, stored.as_deref())).await.unwrap_or(false)
}

/// Dummy-Hash, damit Login bei unbekannter Mail genauso lange dauert.
pub static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| hash_password(&token_hex(8)));

fn sign(payload: &str) -> String {
    format!("{payload}.{}", hmac_hex(payload.as_bytes()))
}

fn unsign(token: Option<&str>) -> Option<&str> {
    let t = token?;
    let (payload, sig) = t.rsplit_once('.')?;
    compare_digest(sig.as_bytes(), hmac_hex(payload.as_bytes()).as_bytes()).then_some(payload)
}

/// Bindet die Session an PW-Hash + Session-Epoche → PW-Wechsel oder „überall abmelden“ entwertet alte Cookies.
pub fn pw_version(pw_hash: &str, epoch: i64) -> String {
    hmac_hex(format!("pwv|{pw_hash}|{epoch}").as_bytes())[..16].to_string()
}

pub fn make_session(user_id: i64, pw_hash: &str, epoch: i64) -> String {
    let exp = now_f() as i64 + SESSION_TTL;
    sign(&format!("{user_id}|{exp}|{}|{}", token_urlsafe(16), pw_version(pw_hash, epoch)))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub uid: i64,
    pub csrf: String,
    pub pwv: String,
}

pub fn read_session(token: Option<&str>) -> Option<Session> {
    let p = unsign(token)?;
    let parts: Vec<&str> = p.split('|').collect();
    if parts.len() != 4 {
        return None;
    }
    let uid: i64 = parts[0].trim().parse().ok()?;
    let exp: i64 = parts[1].trim().parse().ok()?;
    if (exp as f64) < now_f() {
        return None;
    }
    Some(Session { uid, csrf: parts[2].to_string(), pwv: parts[3].to_string() })
}
