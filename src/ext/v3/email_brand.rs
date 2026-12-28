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
