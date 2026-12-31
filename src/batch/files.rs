//! Files-API (OpenAI /v1/files): Upload (multipart, Chunks statt Komplettpuffer), Abruf, Inhalt, Löschen.
use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Path, Request};
use axum::http::header;
use axum::response::Response;

use super::common::{MAX_FILE, MAX_USER_BYTES, MAX_USER_FILES, err_resp, file_obj, now, oid, ok_json};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::Rq;

/// Auth über die zentrale Key-Prüfung der Datei-Klasse (Sperren wie bei Inferenz, R4-5).
fn auth_files(rq: &Rq) -> Result<(Row, Row), Response> {
    crate::proxy::handle::authenticate_use(rq, "openai", crate::core::gate::Use::Files, false).map_err(|e| e.into_response())
}

/// POST /v1/files – multipart mit Feldern `file` und `purpose` (nur `batch`).
pub async fn upload(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_files(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if parts.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0) > MAX_FILE {
        return err_resp("openai", 413, "Datei zu groß (max. 100 MB)");
    }
    let mut mp = match Multipart::from_request(Request::from_parts(parts, body), &()).await {
        Ok(m) => m,
        Err(_) => return err_resp("openai", 400, "Feld 'file' fehlt (multipart/form-data)"),
    };
    // Felder streamen: Gesamtgrenze über ALLE Felder zählen (auch ignorierte werden gelesen/verworfen, R5-6)
    let mut total: usize = 0;
    let mut file: Option<(String, Vec<u8>)> = None;
    let mut purpose = String::from("batch");
    loop {
        let mut field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return err_resp("openai", 400, "Feld 'file' fehlt (multipart/form-data)"),
        };
        let name = field.name().unwrap_or("").to_string();
        let fname = field.file_name().map(str::to_string);
        let store_file = name == "file" && fname.is_some() && file.is_none();
        let store_purpose = name == "purpose";
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match field.chunk().await {
                Ok(Some(c)) => {
                    total += c.len();
                    if total > MAX_FILE {
                        return err_resp("openai", 413, "Datei zu groß (max. 100 MB)");
                    }
                    if store_file || (store_purpose && buf.len() <= 4096) {
                        buf.extend_from_slice(&c);
                    }
                }
                Ok(None) => break,
                Err(_) => return err_resp("openai", 400, "Feld 'file' fehlt (multipart/form-data)"),
            }
        }
        if store_file {
            file = Some((fname.unwrap_or_default(), buf));
        } else if store_purpose {
            let v = String::from_utf8_lossy(&buf);
            purpose = if v.is_empty() { "batch".into() } else { v.into_owned() };
        }
    }
    let Some((fname, content)) = file else {
        return err_resp("openai", 400, "Feld 'file' fehlt (multipart/form-data)");
    };
    if content.len() > MAX_FILE {
        return err_resp("openai", 413, "Datei zu groß (max. 100 MB)");
    }
    if purpose != "batch" && purpose != "user_data" {
        return err_resp("openai", 400, "Nur purpose=batch oder purpose=user_data wird unterstützt");
    }
    if purpose == "user_data" {
        // Audio/Video/Datei-Inputs: Formate laut Doku (Audio/Video/Datei), Größen wie bisher (100 MB Datei).
        let lower = fname.to_lowercase();
        let ok_ext = [".wav", ".mp3", ".m4a", ".ogg", ".webm", ".pcm", ".mp4", ".mov", ".pdf", ".txt", ".json", ".jsonl", ".csv", ".md", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".glb"]
            .iter().any(|e| lower.ends_with(e));
        if !ok_ext {
            return err_resp("openai", 400, "purpose=user_data: Dateityp wird nicht unterstützt (erlaubt: Bild, Audio, Video, GLB, PDF/Text/JSON)");
        }
    }
    let uid = user.i64("id");
    let fid = oid("file");
    let fname: String = if fname.is_empty() { "batch.jsonl".into() } else { fname.chars().take(200).collect() };
    let size = content.len() as i64;
    // Kontingent atomar mit der Anlage prüfen (parallele Uploads können es nicht ueberziehen, R5-6)
    let n = db::ex_count(
        "INSERT INTO files(id, user_id, purpose, filename, bytes, content, created_at) \
         SELECT ?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM files WHERE user_id=?) < ? \
         AND (SELECT COALESCE(SUM(bytes),0) FROM files WHERE user_id=?) + ? <= ?",
        &[&fid, &uid, &purpose, &fname, &size, &content, &now(), &uid, &MAX_USER_FILES, &uid, &size, &MAX_USER_BYTES],
    );
    if n == 0 {
        return err_resp(
            "openai",
            429,
            "Datei-Kontingent voll (max. 50 Dateien / 500 MB) – alte Dateien mit DELETE /v1/files/{id} löschen",
        );
    }
    match db::q1("SELECT id, purpose, filename, bytes, created_at FROM files WHERE id=?", &[&fid]) {
        Some(r) => ok_json(file_obj(&r)),
        None => err_resp("openai", 500, "Datei konnte nicht gespeichert werden"),
    }
}

/// GET /v1/files/{fid} – Metadaten.
pub async fn get_meta(Path(fid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_files(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match db::q1(
        "SELECT id, purpose, filename, bytes, created_at FROM files WHERE id=? AND user_id=?",
        &[&fid, &user.i64("id")],
    ) {
        Some(r) => ok_json(file_obj(&r)),
        None => err_resp("openai", 404, "Datei nicht gefunden"),
    }
}

fn mime_for_filename(fname: &str) -> &'static str {
    let low = fname.to_ascii_lowercase();
    if low.ends_with(".jsonl") {
        "application/jsonl"
    } else if low.ends_with(".json") {
        "application/json"
    } else if low.ends_with(".pdf") {
        "application/pdf"
    } else if low.ends_with(".csv") {
        "text/csv; charset=utf-8"
    } else if low.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if low.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if low.ends_with(".wav") {
        "audio/wav"
    } else if low.ends_with(".mp3") {
        "audio/mpeg"
    } else if low.ends_with(".m4a") {
        "audio/mp4"
    } else if low.ends_with(".ogg") {
        "audio/ogg"
    } else if low.ends_with(".webm") {
        "video/webm"
    } else if low.ends_with(".mp4") {
        "video/mp4"
    } else if low.ends_with(".mov") {
        "video/quicktime"
    } else {
        "application/octet-stream"
    }
}

fn safe_download_name(fname: &str) -> String {
    let base = fname.rsplit(['/', '\\']).next().unwrap_or("file");
    let clean: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(120)
        .collect();
    let trimmed = clean.trim_start_matches('.');
    if trimmed.is_empty() { "file.bin".into() } else { trimmed.to_string() }
}

/// GET /v1/files/{fid}/content – Rohinhalt mit passendem MIME-Typ und sanitisiertem Dateinamen.
pub async fn get_content(Path(fid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_files(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match db::q1("SELECT filename, content FROM files WHERE id=? AND user_id=?", &[&fid, &user.i64("id")]) {
        Some(r) => {
            let bytes = match r.get("content") {
                Some(serde_json::Value::String(b64)) => {
                    use base64::Engine;
                    match base64::engine::general_purpose::STANDARD.decode(b64) {
                        Ok(b) => b,
                        Err(_) => return err_resp("openai", 500, "Gespeicherte Datei ist beschädigt"),
                    }
                }
                _ => return err_resp("openai", 500, "Gespeicherte Datei ist beschädigt"),
            };
            let dl_name = safe_download_name(r.str("filename"));
            let ct = mime_for_filename(&dl_name);
            Response::builder()
                .header(header::CONTENT_TYPE, ct)
                .header("x-content-type-options", "nosniff")
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{dl_name}\""))
                .body(Body::from(bytes))
                .unwrap_or_else(|_| err_resp("openai", 500, "Antwort fehlgeschlagen"))
        }
        None => err_resp("openai", 404, "Datei nicht gefunden"),
    }
}

/// DELETE /v1/files/{fid} – `deleted` ist true, wenn eine Zeile entfernt wurde
/// (F-03: ex_count/rowcount statt lastrowid). fix-files: Upstream-Kopien der
/// Datei-Brücke werden vorgemerkt; der stündliche Job löscht sie bei OpenAI
/// und schließt erst nach bestätigtem Löschen.
pub async fn delete(Path(fid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth_files(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let deleted = crate::oai_store::filebridge::delete_router_file(&fid, user.i64("id"));
    ok_json(serde_json::json!({"id": fid, "object": "file", "deleted": deleted}))
}
