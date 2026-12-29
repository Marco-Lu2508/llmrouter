//! JWT-Prüfung für OIDC (aus dem früheren Einzel-SSO übernommen, Python: teams.py `_b64d`, `_verify_sig`).
//! Signaturen über `aws-lc-rs` (RSA ≥ 2048 Bit, ECDSA P-256/P-384). Kein Netz hier – die Schlüssel liefert `disc.rs`.
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use aws_lc_rs::signature::{self, UnparsedPublicKey};
use serde_json::{Map, Value};

/// Erlaubte Algorithmen → (kty, Hash-/Kurven-Info) wie Python `_ALGS`.
pub fn alg_kind(alg: &str) -> Option<(&'static str, &'static str)> {
    match alg {
        "RS256" => Some(("RSA", "SHA256")),
        "RS384" => Some(("RSA", "SHA384")),
        "RS512" => Some(("RSA", "SHA512")),
        "ES256" => Some(("EC", "P-256")),
        "ES384" => Some(("EC", "P-384")),
        _ => None,
    }
}

/// Lenient base64url (mit oder ohne Padding), wie Python `_b64d`.
pub fn b64d(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Ergebnis des Zerlegens eines id_token.
pub struct Parsed {
    pub alg: String,
    pub kid: Option<String>,
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    pub sig: Vec<u8>,
    /// `header.payload` (Signatur-Eingabe)
    pub signing_input: Vec<u8>,
}

/// Python-Fehlertexte der Zerlegung; Wert ist die Meldung nach „SSO: “ bzw. direkt.
pub fn parse(token: &str) -> Result<Parsed, String> {
    const FORMAT: &str = "Ungültiges id_token (Format)";
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(FORMAT.into());
    }
    let (Some(hb), Some(cb), Some(sig)) = (b64d(parts[0]), b64d(parts[1]), b64d(parts[2])) else {
        return Err(FORMAT.into());
    };
    let (Ok(Value::Object(header)), Ok(Value::Object(claims))) =
        (serde_json::from_slice::<Value>(&hb), serde_json::from_slice::<Value>(&cb))
    else {
        return Err(FORMAT.into());
    };
    let alg_val = header.get("alg").cloned().unwrap_or(Value::Null);
    let alg_s = match &alg_val {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        v => v.to_string(),
    };
    let alg = match &alg_val {
        Value::String(s) if alg_kind(s).is_some() => s.clone(),
        _ => {
            let short: String = alg_s.chars().take(10).collect();
            return Err(format!("Ungültiges id_token (Algorithmus {short} nicht erlaubt)"));
        }
    };
    let kid = header.get("kid").and_then(Value::as_str).map(str::to_string);
    let signing_input = format!("{}.{}", parts[0], parts[1]).into_bytes();
    Ok(Parsed { alg, kid, header, claims, sig, signing_input })
}

/// DER-Länge + Inhalt (nur Längen < 2^16 nötig für RSA-Schlüssel).
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, (n & 0xff) as u8]);
    }
    out.extend_from_slice(body);
    out
}

/// Unsigned Big-Endian-Integer → DER-INTEGER (führende 0 bei gesetztem High-Bit, führende Nullen weg).
fn der_int(raw: &[u8]) -> Vec<u8> {
    let mut v: &[u8] = raw;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    let mut body = Vec::new();
    if v.is_empty() || v[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(v);
    der(0x02, &body)
}

/// Padded Big-Endian-Koordinate der Länge `size` (Python: int.from_bytes, hier auf feste Länge gebracht).
fn fixed_len(raw: &[u8], size: usize) -> Option<Vec<u8>> {
    if raw.len() > size {
        return None;
    }
    let mut out = vec![0u8; size - raw.len()];
    out.extend_from_slice(raw);
    Some(out)
}

/// Signatur prüfen (Python `_verify_sig`). Ungültige/unsichere Schlüssel → false, nie Panik.
pub fn verify_sig(alg: &str, jwk: &Map<String, Value>, data: &[u8], sig: &[u8]) -> bool {
    let Some((kind, hash_or_crv)) = alg_kind(alg) else {
        return false;
    };
    let field = |k: &str| jwk.get(k).and_then(Value::as_str).and_then(b64d);
    if kind == "RSA" {
        let (Some(n), Some(e)) = (field("n"), field("e")) else {
            return false;
        };
        let alg_ring = match hash_or_crv {
            "SHA256" => &signature::RSA_PKCS1_2048_8192_SHA256,
            "SHA384" => &signature::RSA_PKCS1_2048_8192_SHA384,
            _ => &signature::RSA_PKCS1_2048_8192_SHA512,
        };
        // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
        let mut body = der_int(&n);
        body.extend(der_int(&e));
        let pk = der(0x30, &body);
        return UnparsedPublicKey::new(alg_ring, &pk).verify(data, sig).is_ok();
    }
    // EC
    if jwk.get("crv").and_then(Value::as_str) != Some(hash_or_crv) {
        return false;
    }
    let (size, alg_ring) = if hash_or_crv == "P-256" {
        (32usize, &signature::ECDSA_P256_SHA256_FIXED)
    } else {
        (48usize, &signature::ECDSA_P384_SHA384_FIXED)
    };
    if sig.len() != 2 * size {
        return false;
    }
    let (Some(x), Some(y)) = (field("x"), field("y")) else {
        return false;
    };
    let (Some(x), Some(y)) = (fixed_len(&x, size), fixed_len(&y, size)) else {
        return false;
    };
    // Unkomprimierter Punkt 0x04 || x || y
    let mut point = vec![0x04u8];
    point.extend(x);
    point.extend(y);
    UnparsedPublicKey::new(alg_ring, &point).verify(data, sig).is_ok()
}
