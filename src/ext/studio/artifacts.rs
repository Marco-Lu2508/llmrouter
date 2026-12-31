//! Sandbox-Vorschau für Artefakte (HTML/SVG/Mermaid/Code eines Nutzers).
//!
//! Antwort mit strenger CSP: `sandbox` ohne `allow-same-origin`,
//! `default-src 'none'`, `connect-src 'none'` – kein Netz, keine Cookies des
//! Routers wirksam. Nur im Rahmen der eigenen Seite einbettbar (SAMEORIGIN).
//! Mermaid: die Bibliothek (`mermaid.min.js`, MIT, Prüfsumme in `THIRD_PARTY.md`)
//! ist unter `app/static/vendor/` gebündelt und wird ins Artefakt-Dokument
//! eingebettet (`securityLevel: "strict"`); die CSP bleibt ohne Netz.
use axum::body::Body;
use axum::http::header;
use axum::response::Response;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

use super::auth::{cut, new_id};

/// Höchstgröße eines Artefakts (Bytes, als Text gezählt).
pub const MAX_BYTES: usize = 512 * 1024;
/// So viele Artefakte bleiben je Nutzer. Jede Vorschau legt eins an; die ältesten machen Platz.
pub const MAX_PER_USER: i64 = 100;
/// Erlaubte Artefakt-Arten.
pub const KINDS: &[&str] = &["html", "svg", "mermaid", "code"];

/// CSP der Sandbox (genau geprüft in den Tests).
pub const ARTIFACT_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts";

/// Artefakt-Zeile (nur eigene; fremd = None → 404 beim Aufrufer).
pub fn own_artifact(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_artifacts WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Anzeige-Form (ohne Inhalt).
pub fn artifact_json(r: &Row) -> Value {
    json!({
        "id": r.str("id"), "kind": r.str("kind"), "title": r.str("title"),
        "bytes": r.f64("bytes"), "created_at": r.f64("created_at"), "updated_at": r.f64("updated_at"),
        "url": format!("/api/studio/artifact/{}", r.str("id")),
    })
}

/// Artefakt anlegen/aktualisieren. Inhalt wird verschlüsselt gespeichert.
pub fn upsert(uid: i64, body: &Value) -> Result<Row, String> {
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("html").trim().to_string();
    if !KINDS.contains(&kind.as_str()) {
        return Err("kind muss html, svg, mermaid oder code sein".into());
    }
    let content = body.get("content").and_then(Value::as_str).unwrap_or("");
    if content.len() > MAX_BYTES {
        return Err(format!("Artefakt zu groß (max. {} KB)", MAX_BYTES / 1024));
    }
    let title = cut(body.get("title").and_then(Value::as_str).unwrap_or("").trim(), 200);
    let id_in = body.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let now = db::now();
    let enc = crate::security::encrypt(content);
    if !id_in.is_empty() {
        own_artifact(uid, &id_in).ok_or_else(|| "Artefakt nicht gefunden".to_string())?;
        db::ex(
            "UPDATE studio_artifacts SET kind=?, title=?, content_enc=?, bytes=?, updated_at=? WHERE id=? AND user_id=?",
            &[&kind, &title, &enc, &(content.len() as f64), &now, &id_in, &uid],
        );
        return own_artifact(uid, &id_in).ok_or_else(|| "Artefakt nicht gefunden".to_string());
    }
    let id = new_id("art_");
    db::ex(
        "INSERT INTO studio_artifacts(id, user_id, kind, title, content_enc, bytes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
        &[&id, &uid, &kind, &title, &enc, &(content.len() as f64), &now, &now],
    );
    db::ex(
        "DELETE FROM studio_artifacts WHERE user_id=?1 AND id<>?2 AND id NOT IN (SELECT id FROM studio_artifacts WHERE user_id=?1 ORDER BY updated_at DESC, rowid DESC LIMIT ?3)",
        &[&uid, &id, &MAX_PER_USER],
    );
    own_artifact(uid, &id).ok_or_else(|| "Artefakt konnte nicht angelegt werden".to_string())
}

/// Artefakt löschen (nur eigenes).
pub fn remove(uid: i64, id: &str) -> bool {
    db::ex_count("DELETE FROM studio_artifacts WHERE id=? AND user_id=?", &[&id, &uid]) > 0
}

/// Artefakt ausliefern (Sandbox-CSP, kein Netz, nur eigener Rahmen).
/// `html`/`svg`/`code` mit entsprechenden Typen; `mermaid` als gerendertes Dokument
/// mit eingebetteter Bibliothek (strict, kein Netz).
pub fn serve(r: &Row) -> Response {
    let content = crate::security::decrypt(r.opt_str("content_enc"));
    let kind = r.str("kind");
    let (ct, body) = match kind {
        "svg" => ("image/svg+xml; charset=utf-8", content),
        "mermaid" => ("text/html; charset=utf-8", mermaid_document(&content)),
        "code" => ("text/plain; charset=utf-8", content),
        _ => ("text/html; charset=utf-8", content),
    };
    let mut resp = Response::new(Body::from(body));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, ct.parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("text/html")));
    h.insert("content-security-policy", ARTIFACT_CSP.parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("default-src 'none'")));
    h.insert("x-content-type-options", "nosniff".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("nosniff")));
    h.insert("x-frame-options", "SAMEORIGIN".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("SAMEORIGIN")));
    h.insert(header::CACHE_CONTROL, "private, no-store".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("no-store")));
    resp
}

/// Mitgelieferte Mermaid-Bibliothek (steckt wie alle Static-Dateien im Programm).
pub fn mermaid_js() -> String {
    crate::assets::Static::get("vendor/mermaid.min.js").map(|f| String::from_utf8_lossy(&f.data).into_owned()).unwrap_or_default()
}

/// Mermaid-Quelltext in ein Sandbox-Dokument mit eingebetteter Bibliothek verpacken.
/// Der Quelltext steht in einem `<pre class="mermaid">` (HTML-escapt); `securityLevel:"strict"`.
fn mermaid_document(source: &str) -> String {
    let js = mermaid_js();
    let esc = crate::ui::fmt::escape(source);
    format!(
        "<!doctype html><html><head><meta charset=utf-8><style>body{{margin:8px;font-family:sans-serif}}</style></head><body><pre class=\"mermaid\">{esc}</pre><script>{js}</script><script>mermaid.initialize({{startOnLoad:true,securityLevel:\"strict\"}});</script></body></html>"
    )
}
