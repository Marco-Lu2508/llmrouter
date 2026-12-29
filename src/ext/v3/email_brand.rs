//! Gebrandetes E-Mail-Template-Rendering (XSS-escaped & CRLF-Header-Schutz).

use crate::brand;

/// Entfernt CR/LF aus E-Mail-Headern (Schutz vor Header-Injection).
pub fn sanitize_header(s: &str) -> String {
    s.chars().filter(|c| *c != '\r' && *c != '\n').take(200).collect()
}

/// Rendert eine HTML-Benachrichtigung mit escapetem Titel/Text und gebrandeter Akzentfarbe.
pub fn render_html(subject: &str, body_text: &str, accent_hex: &str) -> String {
    let safe_color = if accent_hex.len() == 7
        && accent_hex.starts_with('#')
        && accent_hex[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        accent_hex
    } else {
        "#2563eb"
    };
    let site_name = brand::site_name();
    let brand_name = html_escape::encode_text(&site_name);
    let subj = html_escape::encode_text(subject);
    let body = html_escape::encode_text(body_text).replace('\n', "<br>");
    format!(
        concat!(
            "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;background:#f8fafc;padding:24px\">",
            "<div style=\"max-width:560px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-top:4px solid {safe_color};border-radius:8px;padding:24px\">",
            "<h2 style=\"margin:0 0 12px;color:#0f172a\">{subj}</h2>",
            "<p style=\"margin:0 0 16px;color:#334155;line-height:1.5\">{body}</p>",
            "<hr style=\"border:none;border-top:1px solid #e2e8f0;margin:16px 0\">",
            "<small style=\"color:#64748b\">{brand_name}</small></div></body></html>"
        ),
        safe_color = safe_color,
        subj = subj,
        body = body,
        brand_name = brand_name
    )
}

/// Optionaler HTTP-Mail-Versand (z. B. Resend/Postmark/Mailgun-Relay über `LR_MAIL_API_URL` & `LR_MAIL_API_KEY_ENC`).
/// Ohne konfigurierte Mail-URL ist die Funktion ein sauberer No-Op (`Ok(false)`).
pub async fn send_email(to: &str, subject: &str, body_text: &str) -> Result<bool, String> {
    let url_s = crate::db::get_setting("mail_api_url");
    let url_s = if url_s.trim().is_empty() {
        std::env::var("LR_MAIL_API_URL").unwrap_or_default()
    } else {
        url_s
    };
    if url_s.trim().is_empty() {
        return Ok(false);
    }
    let u = url::Url::parse(url_s.trim()).map_err(|_| "Ungültige Mail-API-URL".to_string())?;
    crate::net::public::check_url(&u).map_err(|e| format!("Mail-API-URL blockiert: {e}"))?;
    let api_key = crate::security::decrypt(Some(&crate::db::get_setting("mail_api_key_enc")));
    let from = {
        let f = crate::db::get_setting("mail_from");
        if f.trim().is_empty() { "noreply@localhost".to_string() } else { sanitize_header(f.trim()) }
    };
    let clean_to = sanitize_header(to.trim());
    let clean_subj = sanitize_header(subject.trim());
    if clean_to.is_empty() || !clean_to.contains('@') {
        return Err("Ungültige Empfänger-Adresse".into());
    }
    let html = render_html(&clean_subj, body_text, "#2563eb");
    let payload = serde_json::json!({
        "from": from,
        "to": [clean_to],
        "subject": clean_subj,
        "text": body_text,
        "html": html,
    });
    let mut rb = crate::net::public::client()
        .post(url_s.trim())
        .timeout(std::time::Duration::from_secs(10))
        .header("content-type", "application/json")
        .json(&payload);
    if !api_key.is_empty() {
        rb = rb.bearer_auth(api_key);
    }
    let resp = rb.send().await.map_err(|_| "Mail-API nicht erreichbar".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Mail-API HTTP {}", resp.status().as_u16()));
    }
    Ok(true)
}
