//! multipart/form-data lesen (Bild-Edits, Transkription): Teile werden gestreamt eingelesen, das Gesamtlimit gilt beim Lesen.
use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Request};
use axum::http::HeaderMap;
use bytes::Bytes;

use super::MAX_BODY;

pub struct FormFile {
    pub name: String,
    pub filename: String,
    pub ctype: Option<String>,
    pub data: Bytes,
}

#[derive(Default)]
pub struct Form {
    pub fields: Vec<(String, String)>,
    pub files: Vec<FormFile>,
}

pub enum FormErr {
    TooBig,
    Broken,
}

impl Form {
    /// Starlette `form.get(k)`: bei mehrfachem Namen gewinnt der letzte Wert.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    pub fn getlist(&self, k: &str) -> Vec<&str> {
        self.fields.iter().filter(|(n, _)| n == k).map(|(_, v)| v.as_str()).collect()
    }

    pub fn file(&self, k: &str) -> Option<&FormFile> {
        self.files.iter().rev().find(|f| f.name == k)
    }

    pub fn files_named<'a>(&'a self, k: &'a str) -> impl Iterator<Item = &'a FormFile> {
        self.files.iter().filter(move |f| f.name == k)
    }
}

/// Request-Body als multipart lesen. Dateien als Bytes (werden für den Upstream-Body ohnehin Base64-kodiert).
pub async fn parse(headers: &HeaderMap, body: Body) -> Result<Form, FormErr> {
    let mut rb = Request::builder().method("POST").uri("/");
    if let Some(ct) = headers.get("content-type") {
        rb = rb.header("content-type", ct);
    }
    let req = rb.body(body).map_err(|_| FormErr::Broken)?;
    // Der Request wird hier neu gebaut → die Limit-Freigabe der Route (`DefaultBodyLimit::disable()`) ginge verloren und
    // axum würde still bei 2 MB abbrechen („multipart kaputt“). Freigabe deshalb hier selbst setzen; das echte Limit
    // (MAX_BODY) zählt die Schleife unten.
    let mk = tower::service_fn(|r: Request<Body>| async move { Multipart::from_request(r, &()).await });
    let mut mp = tower::ServiceExt::oneshot(tower::Layer::layer(&axum::extract::DefaultBodyLimit::disable(), mk), req).await.map_err(|_| FormErr::Broken)?;
    let mut form = Form::default();
    let mut total = 0usize;
    while let Some(mut field) = mp.next_field().await.map_err(|_| FormErr::Broken)? {
        let name = field.name().unwrap_or("").to_string();
        let filename = field.file_name().map(str::to_string);
        let ctype = field.content_type().map(str::to_string);
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(|_| FormErr::Broken)? {
            total += chunk.len();
            if total > MAX_BODY {
                return Err(FormErr::TooBig);
            }
            buf.extend_from_slice(&chunk);
        }
        match filename {
            Some(filename) => form.files.push(FormFile { name, filename, ctype, data: Bytes::from(buf) }),
            None => form.fields.push((name, String::from_utf8_lossy(&buf).into_owned())),
        }
    }
    Ok(form)
}
