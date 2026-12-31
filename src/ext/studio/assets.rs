//! Asset-Auslieferung: eigene Uploads speichern, Dateien und Vorschaubilder
//! ausliefern. Vorschaubild = verkleinertes (512 px), zwischengespeichertes
//! WebP/JPEG über die `image`-Crate (nur png/jpeg/webp/gif), mit Pixelgrenze.
use axum::response::Response;

use crate::db::{self, Row, RowExt};

use super::attachments;
use super::auth::new_id;
use super::library;

/// Eigener Upload als Asset speichern (multipart-Feld `file`).
pub async fn upload_asset(req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let (_k, user) = match super::auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let form = match crate::media_api::form::parse(&parts.headers, body).await {
        Ok(f) => f,
        Err(crate::media_api::form::FormErr::TooBig) => return super::auth::err(413, "Datei zu groß"),
        Err(crate::media_api::form::FormErr::Broken) => return super::auth::err(400, "multipart/form-data kaputt"),
    };
    let Some(file) = form.file("file") else {
        return super::auth::err(400, "Feld 'file' fehlt");
    };
    match store_asset(uid, &file.filename, &file.data, "upload") {
        Ok(a) => super::auth::no_store(super::auth::json_resp(201, &library::asset_json(&a))),
        Err((s, m)) => super::auth::err(s, &m),
    }
}

/// So viele eigene Dateien darf ein Nutzer in der Mediathek haben (Ergebnisse aus Aufträgen zählen nicht).
pub const MAX_UPLOADS_PER_USER: i64 = 1000;

/// Datei in der eigenen Mediathek ablegen (Upload oder Ergebnis eines Werkzeugs). Der Typ kommt aus dem Inhalt.
pub fn store_asset(uid: i64, file_name: &str, data: &[u8], source: &str) -> Result<Row, (u16, String)> {
    let ct = attachments::sniff(data);
    if ct == "application/octet-stream" {
        return Err((400, "Dateityp wird nicht unterstützt (Bild, Video, Audio, GLB, PDF oder Text)".into()));
    }
    if data.len() > attachments::MAX_BYTES {
        return Err((413, "Datei zu groß".into()));
    }
    let full = || (429, "Speicher-Kontingent erreicht – bitte alte Dateien in der Mediathek löschen".to_string());
    let size = i64::try_from(data.len()).unwrap_or(i64::MAX);
    if !crate::ext::genmedia::store::storage_fits(uid, size) {
        return Err(full());
    }
    library::ensure_storage();
    let id = new_id("asset_");
    let safe: String = file_name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).take(80).collect();
    let name = if safe.trim_matches('.').is_empty() { "upload".to_string() } else { safe };
    let path = library::storage_dir().join(format!("{id}_{name}"));
    if std::fs::write(&path, data).is_err() {
        return Err((500, "Datei konnte nicht gespeichert werden".into()));
    }
    // Kontingent im selben Befehl prüfen, sonst kämen gleichzeitige Uploads gemeinsam darüber.
    let limit = crate::ext::genmedia::store::storage_limit_bytes();
    let n = db::ex_count(
        "INSERT INTO studio_assets(id, user_id, source, kind, file_path, content_type, file_name, bytes, created_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 \
         WHERE (SELECT COUNT(*) FROM studio_assets WHERE user_id=?2 AND source<>'genmedia') < ?10 \
         AND (?11<=0 OR ?8 + (SELECT COALESCE(SUM(bytes),0) FROM studio_assets WHERE user_id=?2 AND source<>'genmedia') \
              + (SELECT COALESCE(SUM(o.bytes),0) FROM genmedia_outputs o JOIN genmedia_jobs j ON j.id=o.job_id WHERE j.user_id=?2) <= ?11)",
        &[&id, &uid, &source, &library::kind_of("", ct), &path.to_string_lossy().to_string(), &ct, &name, &size, &db::now(), &MAX_UPLOADS_PER_USER, &limit],
    );
    if n == 0 {
        let _ = std::fs::remove_file(&path);
        return Err(full());
    }
    library::own_asset(uid, &id).ok_or((500, "Asset konnte nicht angelegt werden".into()))
}

/// Vorschaubild (höchstens 512 px), zwischengespeichert als WebP. Rechnet: in `spawn_blocking` aufrufen.
pub fn thumb_bytes(a: &Row) -> Option<Vec<u8>> {
    let tp = library::thumb_path(a.str("id"));
    if let Ok(b) = std::fs::read(&tp) {
        return Some(b);
    }
    let bytes = std::fs::read(library::asset_path(a)?).ok()?;
    // Erst nur die Maße lesen: Ein winziges Bild kann ausgepackt Gigabytes belegen.
    let reader = || image::ImageReader::new(std::io::Cursor::new(&bytes)).with_guessed_format().ok();
    let (w, h) = reader()?.into_dimensions().ok()?;
    if u64::from(w) * u64::from(h) > MAX_THUMB_PIXELS {
        return None;
    }
    let thumb = image::DynamicImage::ImageRgba8(reader()?.decode().ok()?.thumbnail(512, 512).to_rgba8());
    let mut out = std::io::Cursor::new(Vec::new());
    thumb.write_to(&mut out, image::ImageFormat::WebP).ok()?;
    if let Some(dir) = tp.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&tp, out.get_ref());
    Some(out.into_inner())
}

/// Größte Pixelzahl, die für ein Vorschaubild ausgepackt wird.
pub const MAX_THUMB_PIXELS: u64 = 40_000_000;
