//! Echter Cloud-Export für Audit-/Usage-JSONL nach **S3/R2/MinIO (AWS SigV4)**,
//! **Azure Blob Storage (BlockBlob)** und **Google Cloud Storage (Bearer Upload)**.
//!
//! Alle Ziele werden über `net::public::check_url` (SSRF-Schutz), ohne Redirects und
//! mit `read_limited` übertragen — null zusätzliche SDK-Crates nötig.

use chrono::Utc;

use crate::net;
use crate::proxy::util::read_limited;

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
    crate::bedrock::sigv4::sigv4_headers("PUT", endpoint_url, region, "s3", access_key, secret_key, None, None, payload, now)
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
