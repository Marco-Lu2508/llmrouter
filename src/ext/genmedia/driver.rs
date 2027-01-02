//! Treiber-Schnittstelle für Medien-Anbieter (Higgsfield, fal.ai, Replicate und künftige).
//!
//! Ein neuer Anbieter = eine neue Datei in `drivers/` mit `impl GenDriver` + ein Arm in
//! `driver_for`. Der Rest (Jobs, Abrechnung, Speicher, Routen) kennt nur diese Typen hier.
//! Alle Provider-Aufrufe laufen über den mitgelieferten `AppState`-Client; Basis-URLs sind
//! admin-konfiguriert (`routes.base_url` der Provider-Zeile). Ergebnis-URLs werden erst
//! über `net::public` geholt (siehe `worker::copy_outputs`).
use std::future::Future;
use std::pin::Pin;

use axum::http::{HeaderMap, Method};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::Caps;

pub type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Einheitlicher Job-Status (API-Schreibweise wie im Auftrag: `canceled` mit einem l).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JobStatus {
    #[default]
    Queued,
    InProgress,
    Completed,
    Failed,
    Blocked,
    Canceled,
    Expired,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Queued => "queued",
            JobStatus::InProgress => "in_progress",
            JobStatus::Completed => "completed",
            JobStatus::Failed => "failed",
            JobStatus::Blocked => "blocked",
            JobStatus::Canceled => "canceled",
            JobStatus::Expired => "expired",
        }
    }

    pub fn is_final(&self) -> bool {
        matches!(self, JobStatus::Completed | JobStatus::Failed | JobStatus::Blocked | JobStatus::Canceled | JobStatus::Expired)
    }

    /// Gemeinsames Vokabular der drei Anbieter auf unseren Status mappen.
    pub fn from_upstream(s: &str) -> Option<JobStatus> {
        match s.trim().to_ascii_lowercase().as_str() {
            "queued" | "starting" | "pending" | "in_queue" => Some(JobStatus::Queued),
            "in_progress" | "processing" | "running" => Some(JobStatus::InProgress),
            "completed" | "succeeded" | "success" | "ok" => Some(JobStatus::Completed),
            "failed" | "error" => Some(JobStatus::Failed),
            "nsfw" | "blocked" | "moderated" | "rejected" => Some(JobStatus::Blocked),
            "canceled" | "cancelled" | "aborted" => Some(JobStatus::Canceled),
            "expired" | "not_found" => Some(JobStatus::Expired),
            _ => None,
        }
    }
}

/// Ein Ergebnis-Artefakt beim Anbieter (noch nicht kopiert).
#[derive(Debug, Clone, Default)]
pub struct OutputRef {
    pub url: String,
    pub content_type: Option<String>,
    pub file_name: Option<String>,
}

/// Einheitliche Statusmeldung eines Treibers (aus Polling oder Webhook).
#[derive(Debug, Clone, Default)]
pub struct StatusUpdate {
    pub status: JobStatus,
    pub progress: Option<f64>,
    pub outputs: Vec<OutputRef>,
    pub error: Option<String>,
    /// Vom Anbieter gemeldete echte Kosten in USD (falls bekannt).
    pub upstream_cost: Option<f64>,
    /// Abrechnungs-Einheit des Anbieters (z. B. Replicate `predict_time` in Sekunden).
    pub units: Option<f64>,
    pub retry_after: Option<f64>,
    /// Wann der Anbieter die Daten löscht (Unix-Zeit).
    pub expires_at: Option<f64>,
}

/// Ergebnis eines erfolgreichen `submit`.
#[derive(Debug, Clone)]
pub struct SubmitOutcome {
    pub upstream_id: String,
    pub status: JobStatus,
    pub retry_after: Option<f64>,
    pub expires_at: Option<f64>,
}

/// Fehler eines Treiber-Aufrufs. `accepted` heißt: unklar, ob der Anbieter den Auftrag
/// angenommen hat (Timeout nach dem Senden) – der Aufrufer darf dann nicht „nicht
/// passiert“ buchen, sondern muss weiter nachfragen bzw. idempotent erneut senden.
#[derive(Debug, Clone)]
pub struct DriverError {
    /// HTTP-ähnlicher Status für die API-Antwort (400/404/429/502 …).
    pub status: u16,
    pub message: String,
    pub retry_after: Option<f64>,
    /// Auftrag wurde beim Anbieter möglicherweise angenommen (Timeout nach dem
    /// Senden / Antwort unlesbar) – Ergebnis unklar, weiter nachfragen.
    pub accepted: bool,
    /// Die Verbindung stand nie (DNS/Connect/Builder): sicher nichts angekommen.
    pub never_sent: bool,
}

impl DriverError {
    pub fn bad_request(msg: impl Into<String>) -> DriverError {
        DriverError { status: 400, message: msg.into(), retry_after: None, accepted: false, never_sent: false }
    }
    pub fn upstream(status: u16, msg: impl Into<String>) -> DriverError {
        DriverError { status, message: msg.into(), retry_after: None, accepted: false, never_sent: false }
    }
    /// Verbindungsfehler VOR dem Senden: Draht war nie da, sicher nichts angekommen.
    pub fn not_sent(msg: impl Into<String>) -> DriverError {
        DriverError { status: 502, message: msg.into(), retry_after: None, accepted: false, never_sent: true }
    }
    pub fn unreachable(msg: impl Into<String>) -> DriverError {
        DriverError { status: 502, message: msg.into(), retry_after: None, accepted: true, never_sent: false }
    }
    /// Unklarer Ausgang nach dem Senden (Timeout/Antwort unlesbar, auch nach 2xx).
    pub fn unclear(msg: impl Into<String>) -> DriverError {
        DriverError { status: 502, message: msg.into(), retry_after: None, accepted: true, never_sent: false }
    }
}

/// Eingabe-Datei von einer Adresse des Nutzers holen → (Inhalt, Dateiname). Solche Adressen sind fremd: Freigaben für das
/// eigene Netz gelten hier nicht, jede Umleitung wird neu geprüft.
pub async fn fetch_user_input(url: &str, max: usize) -> Result<(Vec<u8>, String), DriverError> {
    use crate::net::public;
    let u = url::Url::parse(url).map_err(|_| DriverError::bad_request("Eingabe ist keine gültige URL"))?;
    public::check_foreign_url(&u).map_err(|_| DriverError::bad_request("Eingabe-URL nicht erlaubt (nur öffentliche https-Adressen)"))?;
    let resp = public::get_checked(public::Source::Foreign, &u, &[])
        .await
        .filter(|r| r.status().is_success())
        .ok_or_else(|| DriverError::upstream(502, "Eingabe-Datei konnte nicht geladen werden"))?;
    let name = resp.url().path_segments().and_then(|mut s| s.next_back()).filter(|s| !s.is_empty()).unwrap_or("eingabe").to_string();
    let bytes = crate::proxy::util::read_limited(resp, max).await.map_err(|_| DriverError::bad_request("Eingabe-Datei zu groß oder nicht lesbar"))?;
    Ok((bytes, name))
}

/// Geprüfter Webhook: Ereignis-Kennung (Dedupe) + einheitliches Update.
#[derive(Debug, Clone)]
pub struct ParsedWebhook {
    pub event_id: String,
    pub upstream_id: String,
    pub update: StatusUpdate,
}

/// Ein Modell aus dem Anbieter-Katalog (Admin-Import).
#[derive(Debug, Clone)]
pub struct RemoteModel {
    /// Anbieter-Modellkennung (`upstream_model` der Route).
    pub upstream_id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    /// Abgeleitete Fähigkeiten, wenn der Katalog ein Schema liefert.
    pub caps: Option<Caps>,
    /// Preisregel für `media_pricing.gen_price` (`{"amount": f64, "per": "request"|"second"|"image"|"predict_second"}`).
    pub gen_price: Option<Value>,
}

/// Ein Eingabe-Artefakt der Anfrage. `field` = Feldname beim Anbieter (aus der
/// Fähigkeiten-Beschreibung, sonst vom Treiber geraten).
#[derive(Debug, Clone)]
pub struct GenInput {
    pub role: String,
    pub url: String,
    pub field: Option<String>,
}

/// Normalisierte, validierte Anfrage an einen Treiber.
#[derive(Debug, Clone)]
pub struct GenRequest {
    pub model_slug: String,
    pub upstream_model: String,
    pub mode: String,
    pub prompt: Option<String>,
    /// Generische Parameter (Schlüssel = generische Namen aus `caps.params`).
    pub params: Value,
    pub inputs: Vec<GenInput>,
    pub caps: Caps,
}

/// Anbieter-Treiber. Jeder Aufruf bekommt die vollständige Routen-Zeile (Basis-URL,
/// verschlüsselter Key steht in `api_key_enc`, Gebühren in `or_fee`) – der Treiber holt
/// sich den Schlüssel selbst über [`crate::proxy::credentials::fixed_key`] (nie loggen!).
pub trait GenDriver: Send + Sync {
    /// Stabiler Treibername = `providers.type` und `media_pricing.api`
    /// (z. B. `higgsfield`, `fal`, `replicate`).
    fn id(&self) -> &'static str;

    /// Schätzung in USD (Obergrenze, inkl. Gebühr) für diese Anfrage, oder `None`,
    /// wenn der Anbieter nichts liefert – dann gilt die Preisregel der Route.
    /// `probe` = bereits auf das Anbieter-Format übersetzte Eingabe.
    fn estimate<'a>(&'a self, route: &'a Row, req: &'a GenRequest) -> Fut<'a, Option<f64>>;

    /// Auftrag beim Anbieter anlegen. `idem_key` ist unser stabiler Schlüssel
    /// (Anbieter-Idempotenz, wo vorhanden) bzw. der `Idempotency-Key` des Nutzers.
    /// `webhook_url`: unsere öffentliche Webhook-Adresse (falls gesetzt).
    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, idem_key: &'a str, webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>>;

    /// Aktuellen Stand beim Anbieter holen.
    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>>;

    /// Auftrag abbrechen. Anbieter, die das nicht können (Higgsfield nur in `queued`,
    /// Replicate läuft weiter), melden einen Fehler — der Aufrufer darf dann NICHT
    /// erstatten (Anbieter rechnet weiter), sondern merkt den Abbruchwunsch vor.
    fn cancel<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>>;

    /// Webhook prüfen (Signatur + Zeitfenster) und in ein Update übersetzen.
    /// `route` ist die Route des Jobs (für das Webhook-Secret).
    /// Fehler = Ablehnung (falsche/fehlende Signatur).
    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError>;

    /// Katalog des Anbieters für den Admin-Import (Modelle + Fähigkeiten + Preise).
    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>>;

    /// Eigene Datei als Eingabe beim Anbieter bereitstellen; liefert die vom
    /// Anbieter verwendbare Referenz (URL oder data-URI):
    /// - Higgsfield: presigned Upload (public_url aus der Antwort)
    /// - fal: REST-Storage-Upload (file_url)
    /// - sonst: data-URI bis 1 MB. Größere Bilder werden dafür als JPEG verkleinert, andere Dateien abgelehnt;
    ///   externe https-URLs gehen unverändert durch `submit`.
    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            small_data_uri(bytes, content_type).await
        })
    }
}

/// Warum sich ein Base64-Text nicht lesen lässt.
#[derive(Debug, PartialEq, Eq)]
pub enum B64Error {
    TooBig,
    Invalid,
}

/// Base64 mit Obergrenze lesen. Die Länge entscheidet vor dem Dekodieren, damit Übergroßes keinen Speicher belegt.
pub fn decode_b64(text: &str, limit: usize) -> Result<Vec<u8>, B64Error> {
    let t = text.trim();
    if t.len() > limit.div_ceil(3).saturating_mul(4) {
        return Err(B64Error::TooBig);
    }
    let bytes = B64.decode(t).map_err(|_| B64Error::Invalid)?;
    if bytes.len() > limit { Err(B64Error::TooBig) } else { Ok(bytes) }
}

/// Grenze für Eingaben, die direkt in der Anfrage stehen.
const MAX_INLINE: usize = 1024 * 1024 - 1;

/// data-URI unter 1 MB. Erzeugte PNGs sind oft größer: Sie werden zu JPEG, bei Bedarf in kleinerer Auflösung.
pub async fn small_data_uri(bytes: &[u8], content_type: &str) -> Result<String, DriverError> {
    if bytes.len() <= MAX_INLINE {
        return Ok(data_uri(bytes, content_type));
    }
    let too_big = || DriverError::bad_request("Datei zu groß für diesen Anbieter (höchstens 1 MB) – bitte als https-Adresse angeben");
    if !content_type.starts_with("image/") {
        return Err(too_big());
    }
    let raw = bytes.to_vec();
    let small = tokio::task::spawn_blocking(move || shrink_image(&raw, MAX_INLINE)).await.ok().flatten().ok_or_else(too_big)?;
    Ok(data_uri(&small, "image/jpeg"))
}

/// Bild als JPEG auf höchstens `limit` Bytes bringen. Durchsichtiges wird weiß.
pub fn shrink_image(bytes: &[u8], limit: usize) -> Option<Vec<u8>> {
    let reader = || image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok();
    // Erst die Maße prüfen: Ein kleines Bild kann ausgepackt Gigabytes belegen.
    let (w, h) = reader()?.into_dimensions().ok()?;
    if u64::from(w) * u64::from(h) > 60_000_000 {
        return None;
    }
    let mut rgba = reader()?.decode().ok()?.to_rgba8();
    for p in rgba.pixels_mut() {
        let a = u16::from(p[3]);
        for c in 0..3 {
            p[c] = ((u16::from(p[c]) * a + 255 * (255 - a)) / 255) as u8;
        }
    }
    let mut img = image::DynamicImage::ImageRgba8(rgba).to_rgb8();
    for _ in 0..8 {
        for q in [92u8, 85, 75] {
            let mut out = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, q).encode_image(&img).ok()?;
            if out.len() <= limit {
                return Some(out);
            }
        }
        let (w, h) = (img.width() * 3 / 4, img.height() * 3 / 4);
        img = image::imageops::resize(&img, w.max(1), h.max(1), image::imageops::FilterType::Triangle);
    }
    None
}

/// Eingaben unter ihren Anbieter-Feldern eintragen. Mehrere Bilder und Felder wie `image_urls` werden zur Liste.
pub fn put_inputs(b: &mut serde_json::Map<String, Value>, req: &GenRequest, fallback: fn(&str) -> &str) {
    let mut by_field: Vec<(String, i64, Vec<&str>)> = Vec::new();
    for inp in &req.inputs {
        let role = req.caps.input_role(&inp.role);
        let named = inp.field.as_deref().filter(|f| !f.is_empty()).or_else(|| role.map(|r| r.field.as_str()).filter(|f| !f.is_empty()));
        let field = named.unwrap_or_else(|| fallback(&inp.role)).to_string();
        match by_field.iter_mut().find(|(f, _, _)| *f == field) {
            Some((_, _, us)) => us.push(&inp.url),
            None => by_field.push((field, role.map_or(1, |r| r.max), vec![&inp.url])),
        }
    }
    for (field, max, urls) in by_field {
        let single = urls.len() == 1 && !field.ends_with("urls") && (max <= 1 || field.ends_with("_url"));
        b.insert(field, if single { json!(urls[0]) } else { json!(urls) });
    }
}

/// `data:<type>;base64,...` bauen (für data-URI-Wege, siehe Replicate-Doku).
pub fn data_uri(bytes: &[u8], content_type: &str) -> String {
    format!("data:{};base64,{}", content_type, B64.encode(bytes))
}

/// Treiber zu einer Route (nach `media_pricing.api`, sonst `providers.type`).
pub fn driver_for_route(route: &Row) -> Option<std::sync::Arc<dyn GenDriver>> {
    let api = crate::media::pricing(route)
        .and_then(|m| m.get("api").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();
    // Roh-Typ über die Join-Spalten: pkind (routes_for) bzw. type (worker::route_row).
    let ty = route.str("type");
    let ty = if ty.is_empty() { route.str("pkind") } else { ty };
    let ty = if ty.is_empty() { route.str("pname") } else { ty };
    driver_for(if api.is_empty() { ty } else { &api })
}

/// Treiber nach Namen (Provider-Typ). Neue Anbieter hier registrieren.
pub fn driver_for(id: &str) -> Option<std::sync::Arc<dyn GenDriver>> {
    match id.trim().to_ascii_lowercase().as_str() {
        "higgsfield" => Some(std::sync::Arc::new(super::drivers::higgsfield::HiggsfieldDriver)),
        "fal" | "falai" | "fal-ai" => Some(std::sync::Arc::new(super::drivers::fal::FalDriver)),
        "replicate" => Some(std::sync::Arc::new(super::drivers::replicate::ReplicateDriver)),
        "runware" => Some(std::sync::Arc::new(super::drivers::runware::RunwareDriver)),
        "runway" => Some(std::sync::Arc::new(super::drivers::runway::RunwayDriver)),
        "kling" => Some(std::sync::Arc::new(super::drivers::kling::KlingDriver)),
        "luma" => Some(std::sync::Arc::new(super::drivers::luma::LumaDriver)),
        "minimax" => Some(std::sync::Arc::new(super::drivers::minimax::MinimaxDriver)),
        "meshy" => Some(std::sync::Arc::new(super::drivers::meshy::MeshyDriver)),
        "tripo" => Some(std::sync::Arc::new(super::drivers::tripo::TripoDriver)),
        "rodin" => Some(std::sync::Arc::new(super::drivers::rodin::RodinDriver)),
        "comfyui" => Some(std::sync::Arc::new(super::drivers::comfyui::ComfyUiDriver)),
        "comfyui-cloud" => Some(std::sync::Arc::new(super::drivers::comfyui::ComfyCloudDriver)),
        _ => None,
    }
}

/// Alle bekannten Treiber-IDs (für Admin-Formular und Doku).
pub fn known_drivers() -> Vec<&'static str> {
    vec!["higgsfield", "fal", "replicate", "runware", "runway", "kling", "luma", "minimax", "meshy", "tripo", "rodin", "comfyui", "comfyui-cloud"]
}

// --- Gemeinsame HTTP-/Signatur-Helfer für Treiber -------------------------------------------------

/// Entschlüsselter Provider-Key der Route (leer, wenn keiner gesetzt ist).
pub async fn route_api_key(route: &Row) -> String {
    crate::proxy::credentials::fixed_key(route.i64("provider_id"), route.opt_str("api_key_enc")).await.unwrap_or_default()
}

/// Basis-URL ohne abschließenden Schrägstrich.
pub fn base_of(route: &Row) -> String {
    route.str("base_url").trim_end_matches('/').to_string()
}

/// JSON-Antwort eines Treiber-Aufrufs lesen (Größe begrenzt). Fehlertext geschwärzt.
pub async fn read_json_body(resp: reqwest::Response, limit: usize) -> Result<(u16, Value, Option<f64>), DriverError> {
    let status = resp.status().as_u16();
    let retry_after = parse_retry_after(resp.headers().get(reqwest::header::RETRY_AFTER));
    let bytes = crate::proxy::util::read_limited(resp, limit).await.map_err(|e| {
        if (200..300).contains(&status) {
            DriverError::unclear(format!("Anbieter-Antwort unlesbar: {e}"))
        } else {
            DriverError::upstream(502, format!("Anbieter-Antwort unlesbar: {e}"))
        }
    })?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, v, retry_after))
}

/// `Retry-After` (Sekunden oder HTTP-Datum) in Sekunden ab jetzt.
pub fn parse_retry_after(v: Option<&reqwest::header::HeaderValue>) -> Option<f64> {
    let s = v.and_then(|x| x.to_str().ok())?.trim();
    if let Ok(n) = s.parse::<f64>() {
        return Some(n.max(0.0));
    }
    // HTTP-Datum: Dieselbe einfache Auswertung wie sonst im Projekt (nur Sekunden-Granularität nötig).
    let t = httpdate_epoch(s)?;
    Some((t - crate::db::now()).max(0.0))
}

fn httpdate_epoch(s: &str) -> Option<f64> {
    // Format: "Wed, 21 Oct 2015 07:28:00 GMT" – Wochentag ignorieren, nur Zahlenwerte nutzen.
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = s.split_whitespace().collect();
    let day: i64 = parts.get(1)?.parse::<i64>().ok()?;
    let mon_name = parts.get(2)?;
    let mon = months.iter().position(|m| *m == *mon_name)? as i64 + 1;
    let year: i64 = parts.get(3)?.parse::<i64>().ok()?;
    let time: Vec<i64> = parts.get(4)?.split(':').filter_map(|x| x.parse::<i64>().ok()).collect();
    if time.len() != 3 {
        return None;
    }
    // Tage seit 1970-01-01 (bürgerliches Datum).
    let y = if mon <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (mon + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days as f64 * 86400.0 + time[0] as f64 * 3600.0 + time[1] as f64 * 60.0 + time[2] as f64)
}

/// HTTP-Aufruf an den Anbieter (JSON). Netzwerk-Timeout nach dem Senden = `accepted`
/// (unklarer Ausgang – Aufrufer fragt weiter nach statt zu verwerfen).
pub async fn call_json(
    client: &reqwest::Client,
    route: &Row,
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
) -> Result<(u16, Value, Option<f64>), DriverError> {
    let mut rb = client.request(method, url).timeout(std::time::Duration::from_secs(60));
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(b) = body {
        rb = rb.json(b);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) if e.is_connect() || e.is_builder() => {
            // Vor dem Senden gescheitert: sicher nichts angekommen (kein accepted).
            return Err(DriverError::not_sent("Anbieter nicht erreichbar"));
        }
        Err(e) if e.is_timeout() => {
            return Err(DriverError::unclear("Zeitüberschreitung beim Anbieter"));
        }
        Err(_) => return Err(DriverError::unclear("Anbieter-Aufruf fehlgeschlagen")),
    };
    let _ = route;
    read_json_body(resp, 4 * 1024 * 1024).await
}

/// Fehlertext aus einer Anbieter-Antwort ziehen (geschwärzt, gekürzt), sonst Fallback.
pub fn error_text(v: &Value, fallback: &str) -> String {
    let s = v
        .get("detail")
        .or_else(|| v.get("error"))
        .or_else(|| v.pointer("/error/message"))
        .map(|x| match x {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string());
    crate::proxy::util::redact_cut(&s, 400)
}

/// Webhook-Secret der Route: verschlüsselt in `webhook_secret_enc`, im Altbestand noch in `extra_headers`. Leer, wenn nicht
/// gesetzt. Nie nach außen geben.
pub fn webhook_secret(route: &Row) -> String {
    let plain = crate::security::decrypt(route.opt_str("webhook_secret_enc"));
    if !plain.is_empty() {
        return plain;
    }
    let v: Value = serde_json::from_str(route.str("extra_headers")).unwrap_or(Value::Null);
    v.get("webhook_secret").and_then(Value::as_str).unwrap_or("").to_string()
}

/// Nimmt `webhook_secret` aus den Extra-Headern und gibt es verschlüsselt zurück.
pub fn take_webhook_secret(extra: &mut serde_json::Map<String, Value>) -> Option<String> {
    let v = extra.remove("webhook_secret")?;
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(crate::security::encrypt)
}

/// Standard-Webhooks-Prüfung (Higgsfield + Replicate): HMAC-SHA256 über
/// `{id}.{timestamp}.{body}`, Schlüssel = Base64-Teil nach `whsec_`, Zeitfenster 5 min.
pub fn verify_standard_webhook(secret: &str, headers: &HeaderMap, body: &[u8]) -> Result<(String, String), DriverError> {
    let bad = || DriverError { status: 401, message: "Ungültige Webhook-Signatur".into(), retry_after: None, accepted: false, never_sent: false };
    if secret.trim().is_empty() {
        return Err(DriverError::upstream(503, "Kein Webhook-Secret hinterlegt"));
    }
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    let (id, ts, sigs) = (h("webhook-id"), h("webhook-timestamp"), h("webhook-signature"));
    if id.is_empty() || ts.is_empty() || sigs.is_empty() {
        return Err(bad());
    }
    let ts_n: i64 = ts.parse().map_err(|_| bad())?;
    if (crate::db::now() as i64 - ts_n).abs() > 300 {
        return Err(bad());
    }
    let key = webhook_key(secret)?;
    let expect = B64.encode(hmac_sha256(&key, &[format!("{id}.{ts}.").as_bytes(), body]));
    let ok = sigs.split_whitespace().any(|s| {
        let v = s.strip_prefix("v1,").unwrap_or(s);
        crate::security::compare_digest(expect.as_bytes(), v.as_bytes())
    });
    if !ok {
        return Err(bad());
    }
    Ok((id, ts))
}

/// Schlüssel aus einem `whsec_…`-Geheimnis (Base64-Teil, sonst der Text selbst). Bleibt nichts übrig, etwa bei einem
/// eingetragenen `whsec_` ohne Rest, wird abgelehnt: Mit leerem Schlüssel könnte jeder gültig unterschreiben.
pub fn webhook_key(secret: &str) -> Result<Vec<u8>, DriverError> {
    let s = secret.trim();
    let s = s.strip_prefix("whsec_").unwrap_or(s).trim();
    let key = B64.decode(s).unwrap_or_else(|_| s.as_bytes().to_vec());
    if key.is_empty() {
        return Err(DriverError::upstream(503, "Kein Webhook-Secret hinterlegt"));
    }
    Ok(key)
}

/// HMAC-SHA256 über die aneinandergehängten Teile.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("HMAC nimmt jede Schlüssellänge");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// Hex-String → Bytes (für fal-Signaturen).
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// SHA-256-Hex des Roh-Bodies (für die fal-Nachricht).
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Base64url ohne Padding → Bytes (fal-JWKS-Schlüssel `x`).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Ergebnis-URLs aus beliebigen Anbieter-Feldern sammeln (rekursiv, nur `url`-Felder
/// und reine URL-Strings in Arrays) – Treiber normalisieren damit ihre Formate.
pub fn collect_output_urls(v: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    fn take_u(o: &OutputRef, acc: &mut Vec<OutputRef>) {
        if !o.url.trim().is_empty() && !acc.iter().any(|x| x.url == o.url) {
            acc.push(o.clone());
        }
    }
    fn walk(v: &Value, acc: &mut Vec<OutputRef>, depth: usize) {
        if depth > 6 {
            return;
        }
        match v {
            Value::Object(m) => {
                if let Some(u) = m.get("url").and_then(Value::as_str).filter(|s| s.starts_with("http")) {
                    take_u(
                        &OutputRef {
                            url: u.to_string(),
                            content_type: m.get("content_type").or_else(|| m.get("contentType")).and_then(Value::as_str).map(str::to_string),
                            file_name: m.get("file_name").or_else(|| m.get("filename")).and_then(Value::as_str).map(str::to_string),
                        },
                        acc,
                    );
                    return;
                }
                for x in m.values() {
                    walk(x, acc, depth + 1);
                }
            }
            Value::Array(a) => {
                for x in a {
                    walk(x, acc, depth + 1);
                }
            }
            Value::String(s) if s.starts_with("http") && !s.contains(' ') => {
                take_u(&OutputRef { url: s.clone(), ..Default::default() }, acc);
            }
            _ => {}
        }
    }
    walk(v, &mut out, 0);
    out
}

/// Feld aus einem JSON-Objekt ohne Panik (fehlend → Null).
pub fn fld<'a>(o: &'a Value, k: &str) -> &'a Value {
    o.get(k).unwrap_or(&Value::Null)
}

/// Objekt als veränderbare Map holen (für den Aufbau von Anbieter-Bodies).
pub fn as_map(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}


#[cfg(test)]
mod input_tests {
    use super::*;

    #[test]
    fn base64_is_limited_before_decoding() {
        for n in 0..8 {
            let t = B64.encode(vec![7u8; n]);
            assert_eq!(decode_b64(&t, n).map(|b| b.len()), Ok(n));
            assert!(n == 0 || decode_b64(&t, n - 1) == Err(B64Error::TooBig), "{n}");
        }
        assert_eq!(decode_b64("!!!!", 100), Err(B64Error::Invalid));
        // Auch Unlesbares wird allein an der Länge erkannt.
        assert_eq!(decode_b64(&"!".repeat(500), 100), Err(B64Error::TooBig));
    }

    fn req(field: &str, max: i64, n: usize) -> GenRequest {
        let caps = crate::ext::genmedia::caps::Caps::from_json(&json!({"kind": "image", "inputs": [{"role": "reference", "min": 0, "max": max, "field": field}]})).expect("caps");
        let inputs = (0..n).map(|i| GenInput { role: "reference".into(), url: format!("https://x/{i}"), field: None }).collect();
        GenRequest { model_slug: String::new(), upstream_model: String::new(), mode: String::new(), prompt: None, params: json!({}), inputs, caps }
    }

    #[test]
    fn inputs_become_lists_where_needed() {
        for (field, max, n, want) in [
            ("image_urls", 4, 1, json!(["https://x/0"])),
            ("image_urls", 4, 2, json!(["https://x/0", "https://x/1"])),
            ("image_url", 1, 1, json!("https://x/0")),
            ("image_input", 4, 1, json!(["https://x/0"])),
            ("image", 1, 1, json!("https://x/0")),
        ] {
            let mut b = serde_json::Map::new();
            put_inputs(&mut b, &req(field, max, n), |r| r);
            assert_eq!(b[field], want, "{field} {n}");
        }
    }

    /// Rauschen lässt sich kaum packen: das Bild ist als PNG weit über 1 MB und muss trotzdem passen.
    #[test]
    fn big_images_are_shrunk() {
        let mut x = 7u32;
        let img = image::RgbImage::from_fn(1400, 1000, |_, _| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            image::Rgb([(x >> 8) as u8, (x >> 16) as u8, (x >> 24) as u8])
        });
        let mut png = std::io::Cursor::new(Vec::new());
        img.write_to(&mut png, image::ImageFormat::Png).expect("png");
        assert!(png.get_ref().len() > MAX_INLINE);
        let out = shrink_image(png.get_ref(), MAX_INLINE).expect("klein");
        assert!(out.len() <= MAX_INLINE && out.starts_with(&[0xFF, 0xD8]));
    }
}

#[cfg(test)]
mod webhook_tests {
    use super::*;

    fn signed(key: &[u8], body: &[u8]) -> HeaderMap {
        let ts = (crate::db::now() as i64).to_string();
        let sig = B64.encode(hmac_sha256(key, &[format!("e1.{ts}.").as_bytes(), body]));
        let mut h = HeaderMap::new();
        for (k, v) in [("webhook-id", "e1".to_string()), ("webhook-timestamp", ts), ("webhook-signature", format!("v1,{sig}"))] {
            h.insert(k, v.parse().expect("header"));
        }
        h
    }

    /// Ein Geheimnis ohne Inhalt darf nie mit leerem Schlüssel prüfen.
    #[test]
    fn empty_webhook_secret_never_verifies() {
        for secret in ["", "  ", "whsec_", " whsec_ "] {
            let e = verify_standard_webhook(secret, &signed(b"", b"{}"), b"{}").expect_err(secret);
            assert_eq!(e.status, 503, "{secret:?}");
        }
        let secret = format!("whsec_{}", B64.encode(b"webhook-test"));
        assert!(verify_standard_webhook(&secret, &signed(b"webhook-test", b"{}"), b"{}").is_ok());
        assert_eq!(verify_standard_webhook(&secret, &signed(b"webhook-test", b"{}"), b"{ }").expect_err("Body").status, 401);
    }
}
