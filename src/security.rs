//! Port von app/security.py: Provider-Keys verschlüsselt (Fernet), API-Keys gehasht, Passwörter scrypt, Sessions signiert.
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

pub const KEY_PREFIX: &str = "sk-lr-";
pub const SESSION_TTL: i64 = 14 * 24 * 3600;

static FERNET: LazyLock<fernet::Fernet> = LazyLock::new(|| {
    let secret = &crate::config::get().secret;
    let mut h = Sha256::new();
    h.update(b"lr-enc:");
    h.update(secret.as_bytes());
    let key = URL_SAFE.encode(h.finalize());
    fernet::Fernet::new(&key).expect("Fernet-Schlüssel (32 Byte) ist immer gültig")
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

/// Konstantzeit-Vergleich (hmac.compare_digest): nicht-kurzschließendes XOR-Falten über alle
/// Bytes, damit die Laufzeit nicht von der Position des ersten Unterschieds abhängt. Die
/// Längengleichheit wird zuerst geprüft (wie Python) – ohne zusätzliche Krate.
pub fn compare_digest(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        // SAFETY-freies, flüchtiges Lesen: der Compiler darf die Schleife nicht kürzen.
        let x = std::hint::black_box(a[i]);
        let y = std::hint::black_box(b[i]);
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

/// Leerer String bei leerem/ungültigem Token (wie Python).
pub fn decrypt(token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => FERNET.decrypt(t).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_default(),
        _ => String::new(),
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
    // Vernünftige Grenzen gegen manipulierte DB-Einträge (DoS)
    if !(1024..=1_048_576).contains(&m_cost) || !(1..=16).contains(&t_cost) || !(1..=16).contains(&p_cost) || !(16..=64).contains(&out_len) {
        return None;
    }
    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(out_len)).ok()?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = zeroize::Zeroizing::new(vec![0u8; out_len]);
    a2.hash_password_into(pw.as_bytes(), salt, &mut out[..]).ok()?;
    Some(hex::encode(&*out))
}

const MAX_PW_BYTES: usize = 1024;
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
pub fn try_hash_password(pw: &str) -> Result<String, &'static str> {
    if pw.len() > MAX_PW_BYTES {
        return Err("Passwort zu lang");
    }
    let salt: [u8; 16] = rand_bytes();
    let h = argon2id_hex(pw, &salt).ok_or("Passwort konnte nicht verarbeitet werden")?;
    Ok(format!("argon2id$65536,3,1${}${}", hex::encode(salt), h))
}

/// Nur für feste, eigene Werte (Dummy-Hash, Tests). Nutzereingaben gehen über `hash_password_async`.
pub fn hash_password(pw: &str) -> String {
    try_hash_password(pw).expect("Argon2id-Hashing fehlgeschlagen")
}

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
