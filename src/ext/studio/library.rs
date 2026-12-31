//! Eigene Mediathek: fertige `genmedia_outputs` und eigene Uploads als Assets.
//! Eine in Besetzung oder Storyboard benutzte Datei darf von der Aufbewahrung
//! nicht gelöscht werden – [`referenced_job_ids`] sammelt alle Verweise.
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::store as gstore;

use super::auth::new_id;

/// Verzeichnis für eigene Uploads und Vorschaubilder (neben der DB wie genmedia).
pub fn storage_dir() -> PathBuf {
    if let Ok(d) = std::env::var("LR_STUDIO_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d.trim());
    }
    let dbp = db::db_path();
    let dir = std::path::Path::new(&dbp).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    dir.join("studio")
}

pub fn ensure_storage() {
    let _ = std::fs::create_dir_all(storage_dir());
}

/// Asset-Zeile (nur eigene; fremd = None → 404 beim Aufrufer).
pub fn own_asset(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_assets WHERE id=? AND user_id=? AND deleted=0", &[&id, &uid])
}

/// Anzeige-Form einer Asset-Zeile (Vertrag: `{id,ref,kind,mime,name,model,prompt,params,favorite,collection,created_at,url,thumb_url}`).
pub fn asset_json(r: &Row) -> Value {
    let params: Value = serde_json::from_str(r.str("params")).unwrap_or_else(|_| json!({}));
    let id = r.str("id").to_string();
    let has_file = asset_path(r).is_some_and(|p| std::path::Path::new(&p).exists());
    json!({
        "id": id, "ref": id, "source": r.str("source"), "job_id": r.opt_str("job_id"),
        "output_idx": r.opt_i64("output_idx"), "kind": r.str("kind"), "mime": r.str("content_type"),
        "name": r.opt_str("file_name"), "model": r.str("model"),
        "prompt": r.opt_str("prompt"), "params": params, "collection": r.str("collection"),
        "favorite": r.f64("favorite") != 0.0,
        "created_at": r.f64("created_at"),
        "url": if has_file { json!(format!("/api/studio/assets/{id}/content")) } else { Value::Null },
        "thumb_url": if has_file && r.str("content_type").starts_with("image/") { json!(format!("/api/studio/assets/{id}/thumb")) } else { Value::Null },
        "bytes": r.f64("bytes"),
    })
}

/// Pfad des zwischengespeicherten Vorschaubilds (512 px) zu einem Asset.
pub fn thumb_path(asset_id: &str) -> PathBuf {
    storage_dir().join("thumbs").join(format!("{asset_id}.webp"))
}

/// Dateipfad eines Assets (eigene Uploads im Studio-Verzeichnis, genmedia-Dateien wo sie liegen).
pub fn asset_path(r: &Row) -> Option<String> {
    if let Some(p) = r.opt_str("file_path").filter(|s| !s.trim().is_empty()) {
        return Some(p.to_string());
    }
    let job_id = r.opt_str("job_id")?;
    let idx = r.opt_i64("output_idx")?;
    let out = gstore::copied_outputs(job_id).into_iter().find(|o| o.i64("idx") == idx)?;
    Some(out.str("file_path").to_string())
}

/// Aufträge, deren Dateien die Aufbewahrung überleben: in Besetzung oder Storyboard benutzt, Favorit oder in einer Sammlung.
pub fn referenced_job_ids() -> std::collections::HashSet<String> {
    let mut refs: Vec<String> = Vec::new();
    for r in db::q("SELECT refs FROM studio_cast", &[]) {
        refs.extend(serde_json::from_str::<Vec<String>>(r.str("refs")).unwrap_or_default());
    }
    for r in db::q("SELECT start_ref, end_ref, job_id FROM studio_shots", &[]) {
        refs.extend(["start_ref", "end_ref", "job_id"].iter().filter_map(|k| r.opt_str(k)).map(str::to_string));
    }
    for r in db::q("SELECT job_id FROM studio_assets WHERE job_id IS NOT NULL AND deleted=0 AND (favorite=1 OR collection<>'')", &[]) {
        refs.push(r.str("job_id").to_string());
    }
    let mut out = std::collections::HashSet::new();
    for rf in refs {
        if rf.starts_with("asset_") {
            if let Some(j) = db::q1("SELECT job_id FROM studio_assets WHERE id=?", &[&rf]).and_then(|a| a.opt_str("job_id").map(str::to_string)) {
                out.insert(j);
            }
        } else if rf.starts_with("gen_") {
            out.insert(rf.split('/').next().unwrap_or(&rf).to_string());
        }
    }
    out
}

/// Asset für einen fertigen Job anlegen (idempotent je Job+Index).
/// Gibt die Asset-ID zurück oder None, wenn der Job keine kopierten Ausgaben hat.
pub fn ensure_asset_for_job(job: &Row) -> Option<String> {
    let job_id = job.str("id").to_string();
    let uid = job.i64("user_id");
    let outs = gstore::copied_outputs(&job_id);
    let mut created: Option<String> = None;
    for o in &outs {
        let idx = o.i64("idx");
        if let Some(ex) = db::q1("SELECT id FROM studio_assets WHERE job_id=? AND output_idx=?", &[&job_id, &idx]) {
            if created.is_none() {
                created = Some(ex.str("id").to_string());
            }
            continue;
        }
        let id = new_id("asset_");
        let kind = kind_of(job.str("media_kind"), o.str("content_type"));
        db::ex(
            "INSERT INTO studio_assets(id, user_id, source, job_id, output_idx, kind, model, prompt, params, file_path, content_type, file_name, bytes, created_at) \
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            &[
                &id,
                &uid,
                &"genmedia",
                &job_id,
                &idx,
                &kind,
                &job.str("model").to_string(),
                &job.opt_str("prompt").map(str::to_string),
                &job.str("params").to_string(),
                &o.str("file_path").to_string(),
                &o.str("content_type").to_string(),
                &o.opt_str("file_name").map(str::to_string),
                &o.f64("bytes"),
                // Zeitpunkt des Auftrags, nicht des ersten Blicks in die Mediathek; bei mehreren Ergebnissen eindeutig.
                &(job.f64("created_at") + idx as f64 / 1000.0),
            ],
        );
        if created.is_none() {
            created = Some(id);
        }
    }
    created
}

/// Art aus Medienart/Content-Type ableiten.
pub fn kind_of(media_kind: &str, content_type: &str) -> String {
    let ct = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if ct.starts_with("image/") {
        return "image".into();
    }
    if ct.starts_with("video/") {
        return "video".into();
    }
    if ct.starts_with("audio/") {
        return "audio".into();
    }
    if ct.starts_with("model/") {
        return "3d".into();
    }
    match media_kind {
        "image" | "video" | "audio" | "3d" => media_kind.to_string(),
        _ => "file".into(),
    }
}

/// Auflistung mit Filtern (Art, Modell, Suche, Favorit, Sammlung, Zeitraum, Cursor).
#[allow(clippy::too_many_arguments)]
pub fn list_assets_q(
    uid: i64,
    kind: Option<&str>,
    model: Option<&str>,
    fav: Option<bool>,
    collection: Option<&str>,
    q: Option<&str>,
    from: Option<f64>,
    to: Option<f64>,
    before: Option<f64>,
    limit: i64,
) -> Vec<Row> {
    let mut sql = String::from("SELECT * FROM studio_assets WHERE user_id=? AND deleted=0");
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(uid)];
    if let Some(k) = kind.filter(|s| !s.trim().is_empty()) {
        sql.push_str(" AND kind=?");
        args.push(Box::new(k.to_string()));
    }
    if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
        sql.push_str(" AND model LIKE ?");
        args.push(Box::new(format!("%{m}%")));
    }
    if let Some(f) = fav {
        sql.push_str(" AND favorite=?");
        args.push(Box::new(i64::from(f)));
    }
    if let Some(c) = collection.filter(|s| !s.trim().is_empty()) {
        sql.push_str(" AND collection=?");
        args.push(Box::new(c.to_string()));
    }
    if let Some(qs) = q.filter(|s| !s.trim().is_empty()) {
        sql.push_str(" AND (prompt LIKE ? OR file_name LIKE ? OR model LIKE ?)");
        args.push(Box::new(format!("%{qs}%")));
        args.push(Box::new(format!("%{qs}%")));
        args.push(Box::new(format!("%{qs}%")));
    }
    if let Some(f) = from {
        sql.push_str(" AND created_at>=?");
        args.push(Box::new(f));
    }
    if let Some(to) = to {
        sql.push_str(" AND created_at<=?");
        args.push(Box::new(to));
    }
    if let Some(b) = before {
        sql.push_str(" AND created_at<?");
        args.push(Box::new(b));
    }
    sql.push_str(" ORDER BY created_at DESC LIMIT ?");
    args.push(Box::new(limit.clamp(1, 200)));
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref() as &dyn rusqlite::ToSql).collect();
    db::try_q(&sql, &refs).unwrap_or_default()
}


/// Dateien eines Nutzers löschen (vor dem Löschen des Kontos, die Zeilen fallen per CASCADE weg).
pub fn delete_user_files(uid: i64) {
    for a in db::q("SELECT id, source, file_path FROM studio_assets WHERE user_id=?", &[&uid]) {
        remove_files(&a);
    }
}

/// Eigene Datei und Vorschaubild eines Assets löschen. Dateien von Aufträgen gehören dem Auftrag.
pub fn remove_files(a: &Row) {
    if a.str("source") != "genmedia"
        && let Some(p) = a.opt_str("file_path")
    {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_file(thumb_path(a.str("id")));
}
