//! Generischer AWS-SigV4-Signierer (vorhandener Code, jetzt zentral):
//! `cloud_export` (S3) und die Bedrock-Guardrails nutzen dieselbe Implementierung.
//! Wichtig: Kanonische URI wird EINMAL kodiert (Segmente werden nicht dekodiert,
//! sonst wird aus einer ARN mit `:`/`/` ein doppeltes oder falsches Encoding),
//! `content-type` wird nur im Kanonischen einmal geführt und der Client setzt ihn
//! nicht noch einmal als zweiten Header. `x-amz-security-token` wird – wenn
//! vorhanden – immer mitsigniert.
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// RFC-3986-Encoding eines Segments (AWS: nur `-_.~` und Alphanumerik bleiben).
pub fn sigv4_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn canonical_query_string(u: &url::Url) -> String {
    let mut pairs: Vec<(String, String)> = u.query_pairs().map(|(k, v)| (sigv4_encode(&k), sigv4_encode(&v))).collect();
    pairs.sort();
    pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// Signiert eine Anfrage und gibt die zu sendenden Header zurück (lowercase-Namen).
/// `session_token` wird – wenn vorhanden – immer mitsigniert; `content_type` wird
/// genau einmal aufgenommen. Der Aufrufer darf diese Header danach **nicht** noch
/// einmal setzen (reqwest hängt sonst einen zweiten Wert an).
#[allow(clippy::too_many_arguments)]
pub fn sigv4_headers(
    method: &str,
    endpoint_url: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    content_type: Option<&str>,
    payload: &[u8],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<(String, String)>, String> {
    let u = url::Url::parse(endpoint_url).map_err(|_| "Ungültige URL".to_string())?;
    let host = u.host_str().ok_or("Host fehlt")?;
    let host_hdr = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    // Kanonische URI: Segmente wie im Pfad stehend EINMAL kodieren.
    let canonical_uri = if u.path().is_empty() {
        "/".to_string()
    } else {
        u.path().split('/').map(sigv4_encode).collect::<Vec<_>>().join("/")
    };
    let canonical_query = canonical_query_string(&u);
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);
    let mut canon: Vec<(String, String)> = vec![("host".into(), host_hdr.clone()), ("x-amz-date".into(), amz_date.clone())];
    if let Some(ct) = content_type.filter(|s| !s.trim().is_empty()) {
        canon.push(("content-type".into(), ct.trim().to_string()));
    }
    if let Some(tok) = session_token.filter(|s| !s.trim().is_empty()) {
        canon.push(("x-amz-security-token".into(), tok.trim().to_string()));
    }
    canon.sort();
    let canonical_headers = canon.iter().map(|(k, v)| format!("{k}:{v}\n")).collect::<String>();
    let signed_headers = canon.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>().join(";");
    let canonical_request = format!("{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(canonical_request.as_bytes()));
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}");
    let mut out = vec![
        ("authorization".to_string(), auth),
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_hash),
    ];
    if let Some(ct) = content_type.filter(|s| !s.trim().is_empty()) {
        out.push(("content-type".to_string(), ct.trim().to_string()));
    }
    if let Some(tok) = session_token.filter(|s| !s.trim().is_empty()) {
        out.push(("x-amz-security-token".to_string(), tok.trim().to_string()));
    }
    Ok(out)
}
