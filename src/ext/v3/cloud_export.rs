//! Echter Cloud-Export für Audit-/Usage-JSONL nach **S3/R2/MinIO (AWS SigV4)**,
//! **Azure Blob Storage (BlockBlob)** und **Google Cloud Storage (Bearer Upload)**.
//!
//! Alle Ziele werden über `net::public::check_url` (SSRF-Schutz), ohne Redirects und
//! mit `read_limited` übertragen — null zusätzliche SDK-Crates nötig.

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::net;
use crate::proxy::util::read_limited;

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

fn sigv4_encode(s: &str) -> String {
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
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (sigv4_encode(&k), sigv4_encode(&v)))
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// Berechnet die vollständigen AWS-SigV4-Header (`Authorization`, `x-amz-date`, `x-amz-content-sha256`)
/// für einen `PUT`-Upload zu S3 / R2 / MinIO.
pub fn s3_sigv4_headers(
    endpoint_url: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    now: chrono::DateTime<Utc>,
) -> Result<Vec<(String, String)>, String> {
    let u = url::Url::parse(endpoint_url).map_err(|_| "Ungültige S3-URL".to_string())?;
    let host = u.host_str().ok_or("S3-Host fehlt")?;
    let host_hdr = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let canonical_uri = if u.path().is_empty() {
        "/".to_string()
    } else {
        u.path()
            .split('/')
            .map(|seg| {
                // Bestehendes %XX nicht doppelt kodieren: erst dekodieren, dann RFC 3986 kodieren.
                let dec = percent_encoding::percent_decode_str(seg).decode_utf8_lossy();
                sigv4_encode(&dec)
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let canonical_query = canonical_query_string(&u);
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);
    let canonical_headers = format!("host:{host_hdr}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!("PUT\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(canonical_request.as_bytes()));

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}");
    Ok(vec![
        ("authorization".into(), auth),
        ("x-amz-date".into(), amz_date),
        ("x-amz-content-sha256".into(), payload_hash),
    ])
}

fn build_client() -> Result<reqwest::Client, String> {
    Ok(crate::net::public::client())
}

/// Lädt JSONL via AWS SigV4 nach S3/R2/MinIO hoch.
pub async fn upload_s3(endpoint_url: &str, region: &str, access_key: &str, secret_key: &str, payload: &[u8]) -> Result<u16, String> {
    let u = url::Url::parse(endpoint_url).map_err(|_| "Ungültige S3-URL".to_string())?;
    net::public::check_url(&u).map_err(|e| format!("S3-Ziel blockiert: {e}"))?;
    let hdrs = s3_sigv4_headers(endpoint_url, region, access_key, secret_key, payload, Utc::now())?;
    let client = build_client()?;
    let mut rb = client.put(endpoint_url).timeout(std::time::Duration::from_secs(30)).header("content-type", "application/x-ndjson").body(payload.to_vec());
    for (k, v) in hdrs {
        rb = rb.header(&k, &v);
    }
    let resp = rb.send().await.map_err(|_| "S3-Upload fehlgeschlagen".to_string())?;
    let code = resp.status().as_u16();
    let _ = read_limited(resp, 64 * 1024).await;
    if code >= 400 {
        return Err(format!("S3 HTTP {code}"));
    }
    Ok(code)
}

/// Lädt JSONL in Azure Blob Storage hoch (`sas_url` inkl. SAS-Query-Token).
pub async fn upload_azure_blob(sas_url: &str, payload: &[u8]) -> Result<u16, String> {
    let u = url::Url::parse(sas_url).map_err(|_| "Ungültige Azure-Blob-URL".to_string())?;
    net::public::check_url(&u).map_err(|e| format!("Azure-Ziel blockiert: {e}"))?;
    let client = build_client()?;
    let resp = client
        .put(sas_url)
        .timeout(std::time::Duration::from_secs(30))
        .header("x-ms-blob-type", "BlockBlob")
        .header("content-type", "application/x-ndjson")
        .body(payload.to_vec())
        .send()
        .await
        .map_err(|_| "Azure-Blob-Upload fehlgeschlagen".to_string())?;
    let code = resp.status().as_u16();
    let _ = read_limited(resp, 64 * 1024).await;
    if code >= 400 {
        return Err(format!("Azure Blob HTTP {code}"));
    }
    Ok(code)
}

/// Lädt JSONL in Google Cloud Storage hoch (`bucket`, `object_name`, OAuth2 Bearer-Token).
pub async fn upload_gcs(bucket: &str, object_name: &str, bearer_token: &str, payload: &[u8]) -> Result<u16, String> {
    let b = bucket.trim();
    if b.is_empty()
        || b.len() > 63
        || b.contains("..")
        || !b.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
    {
        return Err("Ungültiger GCS-Bucket-Name".into());
    }
    let mut u = url::Url::parse(&format!("https://storage.googleapis.com/upload/storage/v1/b/{b}/o")).map_err(|_| "Ungültige GCS-URL".to_string())?;
    u.query_pairs_mut().append_pair("uploadType", "media").append_pair("name", object_name);
    net::public::check_url(&u).map_err(|e| format!("GCS-Ziel blockiert: {e}"))?;
    let client = build_client()?;
    let resp = client
        .post(u)
        .timeout(std::time::Duration::from_secs(30))
        .bearer_auth(bearer_token)
        .header("content-type", "application/x-ndjson")
        .body(payload.to_vec())
        .send()
        .await
        .map_err(|_| "GCS-Upload fehlgeschlagen".to_string())?;
    let code = resp.status().as_u16();
    let _ = read_limited(resp, 64 * 1024).await;
    if code >= 400 {
        return Err(format!("GCS HTTP {code}"));
    }
    Ok(code)
}
