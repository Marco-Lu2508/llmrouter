//! Google Vertex AI als ein Anbieter (`type="vertex"`).
//!
//! - **Auth:** Der „API-Key“ der Provider-Zeile ist die Service-Account-JSON (verschlüsselt wie jeder Key). Daraus wird
//!   per signiertem JWT (RS256) ein OAuth-Token geholt (1 h gültig, hier bis 5 min vor Ablauf gecacht).
//! - **Ein Zugang, mehrere Protokolle:** `base_url` endet nach `/locations/<region>`. Den Rest bestimmt die Modell-ID
//!   (`PTYPE_SQL`/`BASE_SQL` in `core::routing`):
//!   - `claude-…` – Anthropic Messages über `…/publishers/anthropic/models/<m>:streamRawPredict`
//!   - `muse-…` und `gpt-…` – Responses-API unter `…/publishers/{meta,openai}/v1` (Chat Completions gibt es dort nicht)
//!   - alles andere – OpenAI-kompatibel über `…/endpoints/openapi`: Gemini, Grok und offene Modelle (MaaS)
//! - **Preise:** laufend aus der Cloud-Billing-API, mit eigenen Vertragspreisen (`prices`). Die Tabelle unten (Stand
//!   02.01.2027) bestimmt die Modelle und springt ein, wo Google nichts liefert. Gratis-Aktionen werden NICHT
//!   weitergegeben (wir zahlen nie mehr als der Nutzer). Wo Audio-Input teurer ist als Text, gilt der höhere Preis für
//!   alles. Non-global-Endpunkte kosten für Gemini, Claude und GPT **+10 %**.
//! - **Mehrere Einrichtungen nebeneinander:** je Region ein Anbieter, `vertex` für global, sonst `vertex-<region>`.
//! - **Verfügbarkeit:** `sync` legt nur Routen an, wo das Modell laut Locations-Doc angeboten wird; der Rest steht im
//!   Ergebnis unter `unavailable`. Modelle, die Google erst auf Antrag freischaltet (GPT), legt nur der Admin an.
//! - **Altbestand:** Früher waren es drei Anbieter (`vertex`, `vertex-claude`, `vertex-meta`). `migrate` legt sie zusammen;
//!   wo das nicht geht, arbeiten sie weiter wie bisher.

pub mod prices;

use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};

use crate::bounded::Bounded;
use crate::db::{self, Row, RowExt};

pub const HOST: &str = "aiplatform.googleapis.com";
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
pub const CLAUDE_VERSION: &str = "vertex-2023-10-16";

/// Kennzeichen (`routes.price_key`) der Routen, die `sync` pflegt. Von Hand angelegte Routen schaltet es nie ab.
const SYNCED: &str = "vertex";

/// Die drei früheren Zugänge: Ende der Basis-URL → Modellfamilie.
const LEGACY: [(&str, &str); 3] = [("/endpoints/openapi", ""), ("/publishers/anthropic", "claude"), ("/publishers/meta/v1", "meta")];

/// Familie einer Modell-ID: bestimmt Protokoll und Pfad (wie in `core::routing`).
fn family(up: &str) -> &'static str {
    [("claude-", "claude"), ("muse-", "meta"), ("gpt-", "openai")].iter().find(|(p, _)| up.starts_with(p)).map_or("", |(_, f)| f)
}

/// Anbietername einer Einrichtung: `vertex` für global, sonst `vertex-<region>`.
pub fn provider_name(region: &str) -> String {
    if region == "global" { "vertex".into() } else { format!("vertex-{region}") }
}

/// Basis-URL für Projekt und Region. Hosts laut Locations-Doc: `global` → `aiplatform.googleapis.com`, Multi-Region
/// `us`/`eu` → `aiplatform.{us,eu}.rep.googleapis.com`, Einzelregionen → `{region}-aiplatform.googleapis.com`.
pub fn base(project: &str, region: &str) -> String {
    let host = match region {
        "global" => HOST.to_string(),
        "us" | "eu" => format!("aiplatform.{region}.rep.googleapis.com"),
        other => format!("{other}-{HOST}"),
    };
    format!("https://{host}/v1/projects/{project}/locations/{region}")
}

/// Früherer Zugang → (gemeinsame Basis-URL, Familie).
fn split_legacy(url: &str) -> Option<(String, &'static str)> {
    let u = url.trim().trim_end_matches('/');
    LEGACY.iter().find_map(|(end, fam)| u.strip_suffix(end).map(|b| (b.replacen("/v1beta1/projects/", "/v1/projects/", 1), *fam)))
}

/// Eingabe des Admins (auch eine alte URL mit Zusatz) auf die Basis-URL kürzen. None = keine Vertex-Adresse.
pub fn normalize_base(url: &str) -> Option<String> {
    let b = split_legacy(url).map_or_else(|| url.trim().trim_end_matches('/').replacen("/v1beta1/projects/", "/v1/projects/", 1), |(b, _)| b);
    let u = url::Url::parse(&b).ok()?;
    let host = u.host_str()?;
    let google = u.scheme() == "https" && (host == HOST || host.ends_with(&format!("-{HOST}")) || matches!(host, "aiplatform.us.rep.googleapis.com" | "aiplatform.eu.rep.googleapis.com"));
    let segs: Vec<&str> = u.path_segments()?.collect();
    let path_ok = matches!(segs.as_slice(), ["v1", "projects", p, "locations", r] if !p.is_empty() && !r.is_empty());
    (google && path_ok && u.query().is_none()).then_some(b)
}

/// OpenAI-kompatibler Pfad zur Basis-URL (wie `BASE_SQL`).
pub fn openapi_base(base_url: &str) -> String {
    format!("{}/endpoints/openapi", base_url.replacen("/v1/projects/", "/v1beta1/projects/", 1))
}

/// Unter dieser Adresse gibt es nur die Responses-API.
pub fn responses_only(route_base: &str) -> bool {
    is_vertex_base(route_base) && ["/publishers/meta/v1", "/publishers/openai/v1"].iter().any(|e| route_base.trim_end_matches('/').ends_with(e))
}

/// Früherer Anbietername dieser Route, damit `provider.only: ["vertex-claude"]` der Clients weiter greift.
pub fn old_name(pname: &str, up: &str) -> Option<String> {
    let suffix = pname.strip_prefix("vertex")?;
    matches!(family(up), "claude" | "meta").then(|| format!("vertex-{}{suffix}", family(up)))
}

/// Region/Geo einer Einrichtung aus ihrer Basis-URL ableiten (Backfill für Bestandszeilen).
/// `…/locations/<region>/…` ist maßgeblich; Fallback über den Host (Multi-Region-`.rep.`-Hosts,
/// `{region}-aiplatform…`). Unbekannt → None (= bleibt NULL, erfüllt nie eine EU-Pflicht).
pub fn region_of_base(base_url: &str) -> Option<String> {
    if let Some(i) = base_url.find("/locations/") {
        let rest = &base_url[i + "/locations/".len()..];
        let region: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        if !region.is_empty() {
            return Some(region);
        }
    }
    let host = url::Url::parse(base_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    if host == HOST {
        return Some("global".to_string());
    }
    for mr in ["us", "eu"] {
        if host == format!("aiplatform.{mr}.rep.googleapis.com") {
            return Some(mr.to_string());
        }
    }
    if let Some(r) = host.strip_suffix(&format!("-{HOST}")) {
        return Some(r.to_string());
    }
    None
}

/// `providers.region`/`geo` aus der `base_url` setzen. Gesetzte Werte bleiben; unbekannt → NULL.
fn stamp_geo(id: i64, base_url: &str, current: Option<&str>) {
    if current.is_some_and(|s| !s.trim().is_empty()) {
        return;
    }
    let Some(region) = region_of_base(base_url) else { return };
    db::ex("UPDATE providers SET region=?, geo=? WHERE id=?", &[&region, &crate::core::geo::geo_of_region(&region), &id]);
}

/// Ist der (entschlüsselte) Key eine Service-Account-JSON?
pub fn is_sa(key: &str) -> bool {
    let k = key.trim_start();
    k.starts_with('{') && serde_json::from_str::<Value>(k).is_ok_and(|v| v.get("type").and_then(Value::as_str) == Some("service_account") && v.get("private_key").is_some())
}

/// Vertex-Anthropic-Zugang (URL/Payload weichen von api.anthropic.com ab)?
pub fn is_vertex_base(base_url: &str) -> bool {
    base_url.contains(HOST)
}

/// Hash der Service-Account-Daten → (Token, gültig bis)
static TOKENS: LazyLock<Bounded<String, (String, f64)>> = LazyLock::new(|| Bounded::new(1024));

/// Mit privatem Schlüssel: E-Mail und Key-ID sind nicht geheim und dürfen allein kein Token aus dem Cache holen.
fn cache_key(sa: &Value) -> String {
    let f = |k: &str| sa.get(k).and_then(Value::as_str).unwrap_or("");
    crate::security::hash_key(&format!("{}\0{}\0{}\0{}", f("client_email"), f("private_key_id"), f("private_key"), f("token_uri")))
}

fn cached(ck: &str) -> Option<String> {
    let now = crate::core::now_ts();
    TOKENS.get(ck).map(|(_, v)| v).filter(|(_, until)| now < until - 300.0).map(|(t, _)| t)
}

/// Vor dem Request (async): Token für einen Vertex-Key sicher im Cache haben, ohne einen Worker zu blockieren.
/// Andere Keys → nichts.
pub async fn warm(api_key_enc: Option<&str>) {
    let k = crate::security::decrypt(api_key_enc);
    if !is_sa(&k) {
        return;
    }
    let Ok(sa) = serde_json::from_str::<Value>(k.trim()) else { return };
    let ck = cache_key(&sa);
    if cached(&ck).is_some() {
        return;
    }
    match mint(&sa).await {
        Ok((tok, exp)) => {
            let now = crate::core::now_ts();
            TOKENS.put(ck, (tok, now + exp), now);
        }
        Err(e) => tracing::warn!("Vertex-Token: {e}"),
    }
}

/// Bearer-Token für die Service-Account-JSON (gecacht; Rückfall ohne `warm`: holt synchron, blockiert dann kurz).
pub fn bearer(sa_json: &str) -> Result<String, String> {
    let sa: Value = serde_json::from_str(sa_json.trim()).map_err(|e| format!("Service-Account-JSON: {e}"))?;
    let ck = cache_key(&sa);
    if let Some(t) = cached(&ck) {
        return Ok(t);
    }
    let now = crate::core::now_ts();
    // eigener Thread + eigene Runtime: funktioniert aus jedem Kontext (auch current-thread-Tests), ohne Worker zu blockieren
    let sa2 = sa.clone();
    let (tok, exp) = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?.block_on(mint(&sa2))
    })
    .join()
    .map_err(|_| "Token-Thread abgestürzt".to_string())??;
    TOKENS.put(ck, (tok.clone(), now + exp), now);
    Ok(tok)
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Signiertes JWT (RS256) für den Token-Austausch.
pub fn jwt(sa: &Value, now: f64) -> Result<String, String> {
    let email = sa.get("client_email").and_then(Value::as_str).ok_or("client_email fehlt")?;
    let aud = sa.get("token_uri").and_then(Value::as_str).unwrap_or("https://oauth2.googleapis.com/token");
    let pem = sa.get("private_key").and_then(Value::as_str).ok_or("private_key fehlt")?;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
    let der = base64::engine::general_purpose::STANDARD.decode(body.trim()).map_err(|e| format!("private_key: {e}"))?;
    let key = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der).map_err(|e| format!("private_key: {e}"))?;
    let mut hdr = json!({"alg": "RS256", "typ": "JWT"});
    if let Some(kid) = sa.get("private_key_id").and_then(Value::as_str) {
        hdr["kid"] = json!(kid);
    }
    let iat = now as i64;
    let claims = json!({"iss": email, "scope": SCOPE, "aud": aud, "iat": iat, "exp": iat + 3600});
    let msg = format!("{}.{}", b64url(hdr.to_string().as_bytes()), b64url(claims.to_string().as_bytes()));
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), msg.as_bytes(), &mut sig).map_err(|_| "Signatur fehlgeschlagen".to_string())?;
    Ok(format!("{msg}.{}", b64url(&sig)))
}

fn token_client() -> Result<reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c.clone());
    }
    let c = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let _ = CLIENT.set(c.clone());
    Ok(c)
}

fn valid_google_token_uri(uri: &str) -> bool {
    let Ok(u) = url::Url::parse(uri) else { return false };
    if u.username() != "" || u.password().is_some() {
        return false;
    }
    let Some(host) = u.host_str().map(|h| h.to_ascii_lowercase()) else { return false };
    if u.scheme() == "https" && (host == "oauth2.googleapis.com" || host.ends_with(".googleapis.com")) {
        return true;
    }
    // In Debug-Builds/Tests darf ein lokaler Fake-Token-Server genutzt werden.
    cfg!(debug_assertions) && u.scheme() == "http" && matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// JWT gegen ein Access-Token tauschen → (Token, Gültigkeit in s).
async fn mint(sa: &Value) -> Result<(String, f64), String> {
    let uri = sa.get("token_uri").and_then(Value::as_str).unwrap_or("https://oauth2.googleapis.com/token").to_string();
    if !valid_google_token_uri(&uri) {
        return Err("Ungültige token_uri im Service-Account-JSON (erlaubt: https://*.googleapis.com)".into());
    }
    let assertion = jwt(sa, crate::core::now_ts())?;
    let form = format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}");
    let client = token_client()?;
    let r = client.post(&uri).header("content-type", "application/x-www-form-urlencoded").body(form).send().await.map_err(|e| format!("Token-Abruf: {e}"))?;
    let st = r.status().as_u16();
    let v: Value = crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let tok = v.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty());
    match (st, tok) {
        (200, Some(t)) => Ok((t.to_string(), v.get("expires_in").and_then(Value::as_f64).unwrap_or(3600.0))),
        _ => Err(format!("Token-Abruf HTTP {st}: {}", v.get("error_description").or(v.get("error")).map(|e| e.to_string()).unwrap_or_default())),
    }
}

/// Langkontext-Stufe: (ab Prompt-Tokens >, in, out, cache_read, cache_write)
pub type Long = (i64, f64, f64, Option<f64>, Option<f64>);

/// Regionen eines Modells laut Locations-Doc (Stand 02.01.2027). Was dort nicht steht (z. B. Muse), gilt nur global.
fn regions_of(slug: &str) -> &'static [&'static str] {
    const MULTI: &[&str] = &["global", "us", "eu"];
    match slug {
        "google/gemini-helium" | "x-ai/grok-4.7" | "x-ai/grok-4.6" => &["global", "us"],
        "google/gemini-4-argon" => &["global", "us", "eu", "europe-west2", "asia-southeast1", "australia-southeast1"],
        "google/gemini-3.5-flash" => &[
            "global", "us", "eu", "europe-west2", "europe-west3", "northamerica-northeast1", "asia-east1", "asia-northeast1", "asia-south1", "asia-southeast1",
            "australia-southeast1",
        ],
        "google/gemini-3.5-flash-lite" => &["global", "us", "eu", "asia-south1"],
        "google/gemini-4-neon" | "google/gemini-4-hydrogen" | "google/gemini-4-carbon" | "google/gemini-3.8-flash" | "google/gemini-3.7-flash" => MULTI,
        "anthropic/claude-opus-5.5" | "anthropic/claude-sonnet-5.5" | "anthropic/claude-haiku-5.5" => &["global", "us", "eu", "asia-northeast1"],
        "anthropic/claude-opus-4.6" | "anthropic/claude-sonnet-4.6" => &["global", "us-east5", "europe-west1", "asia-southeast1"],
        "anthropic/claude-haiku-4.5" => &["global", "us-east5", "europe-west1"],
        s if s.starts_with("anthropic/") => MULTI,
        s if s.starts_with("openai/gpt-6") => &["global", "us"],
        s if s.starts_with("meta-llama/") => &["us-east5"],
        _ => &["global"],
    }
}

/// Gibt es das Tabellenmodell auf diesem Endpunkt?
pub fn available(slug: &str, region: &str) -> bool {
    regions_of(slug).contains(&region.trim().to_ascii_lowercase().as_str())
}

/// Aufschlag der Non-global-Endpunkte laut Preisseite: Gemini, Claude und GPT +10 %, sonst keiner.
fn non_global_factor(slug: &str) -> f64 {
    if ["google/gemini-", "anthropic/", "openai/gpt-6"].iter().any(|p| slug.starts_with(p)) { 1.1 } else { 1.0 }
}

/// Tabellen-Eintrag mit den Preisen für einen Endpunkt.
pub fn scaled(en: &Entry, non_global: bool) -> Entry {
    let f = if non_global { non_global_factor(en.slug) } else { 1.0 };
    let m = |v: Option<f64>| v.map(|x| x * f);
    Entry {
        pin: en.pin * f,
        pout: en.pout * f,
        cache_read: m(en.cache_read),
        cache_write: m(en.cache_write),
        long: en.long.map(|(t, a, b, c, d)| (t, a * f, b * f, m(c), m(d))),
        ..*en
    }
}

/// Eine Route der Vertex-Tabelle. Preise $/1M (Global-Endpoint, regulär).
pub struct Entry {
    /// Modell bei uns
    pub slug: &'static str,
    /// Modell-ID bei Vertex
    pub up: &'static str,
    pub pin: f64,
    pub pout: f64,
    pub cache_read: Option<f64>,
    pub cache_write: Option<f64>,
    /// (ab Prompt-Tokens >, in, out, cache_read, cache_write)
    pub long: Option<Long>,
    /// Google schaltet das Modell erst auf Antrag frei: nie von selbst anlegen.
    pub on_request: bool,
}

const fn e(slug: &'static str, up: &'static str, pin: f64, pout: f64, cr: Option<f64>) -> Entry {
    Entry { slug, up, pin, pout, cache_read: cr, cache_write: None, long: None, on_request: false }
}

/// GPT: `[in, out, cache_read, cache_write]`, ab 272K Input gilt `long` für alles.
const fn gpt(slug: &'static str, up: &'static str, p: [f64; 4], long: [f64; 4]) -> Entry {
    Entry {
        cache_write: Some(p[3]),
        long: Some((272_000, long[0], long[1], Some(long[2]), Some(long[3]))),
        on_request: true,
        ..e(slug, up, p[0], p[1], Some(p[2]))
    }
}

/// Offizielle Vertex-Preise (Preisseiten „Generative AI“ und „Partner Models“, Global, 02.01.2027).
pub fn table() -> Vec<Entry> {
    vec![
        // Gemini
        e("google/gemini-4-neon", "google/gemini-4-neon", 3.0, 15.0, Some(0.15)),
        e("google/gemini-4-hydrogen", "google/gemini-4-hydrogen", 1.5, 7.5, Some(0.075)),
        e("google/gemini-helium", "google/gemini-helium", 1.5, 7.5, Some(0.075)),
        e("google/gemini-4-carbon", "google/gemini-4-carbon", 4.0, 20.0, Some(0.20)),
        e("google/gemini-4-argon", "google/gemini-4-argon", 4.0, 20.0, Some(0.20)),
        e("google/gemini-3.8-flash", "google/gemini-3.8-flash", 1.5, 7.5, Some(0.15)),
        e("google/gemini-3.7-flash", "google/gemini-3.7-flash", 1.5, 7.5, Some(0.15)),
        e("google/gemini-3.5-flash", "google/gemini-3.5-flash", 1.5, 9.0, Some(0.15)),
        e("google/gemini-3.5-flash-lite", "google/gemini-3.5-flash-lite", 0.30, 2.50, Some(0.03)),
        // 3.1 Flash-Lite und 3 Flash: Audio-Input kostet doppelt → immer den höheren Preis
        e("google/gemini-3.1-flash-lite", "google/gemini-3.1-flash-lite", 0.50, 1.50, Some(0.05)),
        e("google/gemini-3-flash-preview", "google/gemini-3-flash-preview", 1.0, 3.0, Some(0.10)),
        Entry { long: Some((200_000, 4.0, 18.0, Some(0.40), None)), ..e("google/gemini-3.1-pro-preview", "google/gemini-3.1-pro-preview", 2.0, 12.0, Some(0.20)) },
        e("google/gemini-omni-1.2-flash", "google/gemini-omni-1.2-flash", 1.5, 9.0, None),
        // xAI (> 200K: doppelt)
        Entry { long: Some((200_000, 4.0, 12.0, Some(1.0), None)), ..e("x-ai/grok-4.7", "xai/grok-4.7", 2.0, 6.0, Some(0.5)) },
        Entry { long: Some((200_000, 4.0, 12.0, Some(1.0), None)), ..e("x-ai/grok-4.6", "xai/grok-4.6", 2.0, 6.0, Some(0.5)) },
        Entry { long: Some((200_000, 2.5, 5.0, Some(0.4), None)), ..e("x-ai/grok-4.3", "xai/grok-4.3", 1.25, 2.5, Some(0.2)) },
        Entry { long: Some((200_000, 2.5, 5.0, Some(0.4), None)), ..e("x-ai/grok-4.20", "xai/grok-4.20-reasoning", 1.25, 2.5, Some(0.2)) },
        // Offene Modelle (MaaS)
        e("deepseek/deepseek-v4.1-flash-1017", "deepseek-ai/deepseek-v4.1-flash-1017-maas", 0.30, 1.20, Some(0.006)),
        e("deepseek/deepseek-v4.1-flash", "deepseek-ai/deepseek-v4.1-flash-maas", 0.30, 1.20, Some(0.03)),
        e("z-ai/glm-5.2", "zai-org/glm-5.2-maas", 1.40, 4.40, Some(0.14)),
        e("openai/gpt-oss-120b", "openai/gpt-oss-120b-maas", 0.09, 0.36, None),
        e("google/gemma-4-26b-a4b-it", "google/gemma-4-26b-a4b-it-maas", 0.15, 0.60, Some(0.015)),
        e("meta-llama/llama-4-maverick", "meta/llama-4-maverick-17b-128e-instruct-maas", 0.35, 1.15, None),
        e("meta-llama/llama-4-scout", "meta/llama-4-scout-17b-16e-instruct-maas", 0.25, 0.70, None),
        // Claude
        Entry { cache_write: Some(5.0), ..e("anthropic/claude-opus-5.6", "claude-opus-5-6", 4.0, 20.0, Some(0.20)) },
        Entry { cache_write: Some(5.0), ..e("anthropic/claude-opus-5.5", "claude-opus-5-5", 4.0, 20.0, Some(0.20)) },
        Entry { cache_write: Some(6.25), ..e("anthropic/claude-opus-5", "claude-opus-5", 5.0, 25.0, Some(0.50)) },
        Entry { cache_write: Some(6.25), ..e("anthropic/claude-opus-4.8", "claude-opus-4-8", 5.0, 25.0, Some(0.50)) },
        Entry { cache_write: Some(6.25), ..e("anthropic/claude-opus-4.7", "claude-opus-4-7", 5.0, 25.0, Some(0.50)) },
        Entry { cache_write: Some(6.25), ..e("anthropic/claude-opus-4.6", "claude-opus-4-6", 5.0, 25.0, Some(0.50)) },
        Entry { cache_write: Some(2.5), ..e("anthropic/claude-sonnet-5.6", "claude-sonnet-5-6", 2.0, 10.0, Some(0.10)) },
        Entry { cache_write: Some(2.5), ..e("anthropic/claude-sonnet-5.5", "claude-sonnet-5-5", 2.0, 10.0, Some(0.10)) },
        Entry { cache_write: Some(2.5), ..e("anthropic/claude-sonnet-5", "claude-sonnet-5", 2.0, 10.0, Some(0.20)) },
        Entry { cache_write: Some(3.75), ..e("anthropic/claude-sonnet-4.6", "claude-sonnet-4-6", 3.0, 15.0, Some(0.30)) },
        Entry { cache_write: Some(10.0), ..e("anthropic/claude-fable-5.2", "claude-fable-5-2", 8.0, 40.0, Some(0.20)) },
        Entry { cache_write: Some(12.5), ..e("anthropic/claude-fable-5.1", "claude-fable-5-1", 10.0, 50.0, Some(0.25)) },
        Entry { cache_write: Some(12.5), ..e("anthropic/claude-fable-5", "claude-fable-5", 10.0, 50.0, Some(1.0)) },
        Entry { cache_write: Some(1.25), ..e("anthropic/claude-haiku-4.5", "claude-haiku-4-5", 1.0, 5.0, Some(0.10)) },
        // Haiku 5.5: ab 100K Input (≥ 100 000) alles zum Langkontext-Preis
        Entry {
            cache_write: Some(0.125),
            long: Some((99_999, 0.50, 2.50, Some(0.05), Some(0.625))),
            ..e("anthropic/claude-haiku-5.5", "claude-haiku-5-5", 0.10, 0.50, Some(0.01))
        },
        // Meta Muse
        e("meta/muse-wonder-1.0", "muse-wonder-1.0", 4.0, 20.0, Some(0.20)),
        e("meta/muse-spark-1.3", "muse-spark-1.3", 1.25, 4.25, Some(0.15)),
        e("meta/muse-ember-1.1", "muse-ember-1.1", 0.07, 0.35, Some(0.002)),
        Entry { long: Some((200_000, 0.30, 1.50, Some(0.012), None)), ..e("meta/muse-ember-1.0", "muse-ember-1.0", 0.10, 0.50, Some(0.004)) },
        // OpenAI
        gpt("openai/gpt-6.3-astra", "gpt-6.3-astra", [8.0, 40.0, 0.40, 10.0], [16.0, 60.0, 0.80, 20.0]),
        gpt("openai/gpt-6.2-astra", "gpt-6.2-astra", [8.0, 40.0, 0.40, 10.0], [16.0, 60.0, 0.80, 20.0]),
        gpt("openai/gpt-6-astra", "gpt-6-astra", [10.0, 50.0, 1.0, 12.5], [20.0, 75.0, 2.0, 25.0]),
        gpt("openai/gpt-6.2-sol", "gpt-6.2-sol", [2.0, 10.0, 0.10, 2.5], [4.0, 15.0, 0.20, 5.0]),
        gpt("openai/gpt-6.1-sol", "gpt-6.1-sol", [2.0, 10.0, 0.10, 2.5], [4.0, 15.0, 0.20, 5.0]),
        gpt("openai/gpt-6.1-terra", "gpt-6.1-terra", [1.0, 5.0, 0.05, 1.25], [2.0, 7.5, 0.10, 2.5]),
        gpt("openai/gpt-6-luna", "gpt-6-luna", [0.10, 0.50, 0.01, 0.125], [0.20, 0.75, 0.02, 0.25]),
    ]
}

/// Modellliste für den Import (Format wie `bedrock`/`azure`): die Tabelle mit den Preisen dieser Region.
pub fn list_models(base_url: &str) -> Vec<Value> {
    let region = region_of_base(base_url).unwrap_or_else(|| "global".into());
    table()
        .iter()
        .filter(|en| available(en.slug, &region))
        .map(|en| {
            let en = scaled(en, region != "global");
            let long = en.long;
            json!({"id": en.up, "match_id": en.slug, "pin": en.pin, "pout": en.pout, "price_key": SYNCED, "suggest": !en.on_request,
                "own": {"price_cache_read": en.cache_read, "price_cache_write": en.cache_write, "price_in_long": long.map(|l| l.1),
                    "price_out_long": long.map(|l| l.2), "price_cache_read_long": long.and_then(|l| l.3), "price_cache_write_long": long.and_then(|l| l.4)}})
        })
        .collect()
}

/// Routen der Tabelle je Einrichtung anlegen und aktualisieren; selbst angelegte, die es am Endpunkt nicht mehr gibt,
/// abschalten. → {new, updated, off, skipped, unavailable}
pub fn sync() -> Value {
    let (mut new, mut updated, mut off) = (0i64, 0i64, 0i64);
    let mut changes: Vec<Value> = Vec::new();
    let (mut skipped, mut unavailable) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    let now = crate::core::now_ts();
    for p in db::q("SELECT * FROM providers WHERE via_id IS NULL AND (type='vertex' OR base_url LIKE '%aiplatform%')", &[]) {
        // Ein früherer Zugang kann nur seine eine Familie.
        let only = if p.str("type") == "vertex" {
            None
        } else {
            match split_legacy(p.str("base_url")) {
                Some((_, fam)) => Some(fam),
                None => continue,
            }
        };
        let pid = p.i64("id");
        stamp_geo(pid, p.str("base_url"), p.opt_str("region"));
        let region = region_of_base(p.str("base_url")).unwrap_or_else(|| "global".into());
        let (feed, discount) = (prices::feed_of(&p), p.opt_f64("price_discount"));
        let mut wanted: Vec<&str> = Vec::new();
        for en in table() {
            if only.is_some_and(|f| f != family(en.up)) {
                continue;
            }
            if !available(en.slug, &region) {
                unavailable.insert(format!("{}@{region}", en.slug));
                continue;
            }
            wanted.push(en.up);
            let en = prices::apply(scaled(&en, region != "global"), &feed, discount);
            let Some(mid) = db::q1("SELECT id FROM models WHERE slug=?", &[&en.slug]).map(|m| m.i64("id")) else {
                skipped.insert(en.slug);
                continue;
            };
            let old = db::q1("SELECT * FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&mid, &pid, &en.up]);
            let rid = old.as_ref().map(|r| r.i64("id"));
            if let Some(r) = old.filter(|r| r.i64("price_lock") == 0 && ((r.f64("price_in") - en.pin).abs() > 1e-9 || (r.f64("price_out") - en.pout).abs() > 1e-9)) {
                changes.push(json!({"model": en.slug, "provider": p.str("name"), "old": [r.f64("price_in"), r.f64("price_out")], "new": [en.pin, en.pout]}));
            }
            if rid.is_none() && en.on_request {
                continue;
            }
            // Kontext/Max-Output vom Modell bzw. einer bestehenden Route übernehmen
            let ctx = db::q1("SELECT MIN(context_length) c, MIN(max_output) o FROM routes WHERE model_id=? AND enabled=1 AND context_length>0", &[&mid]);
            let (cl, mo) = ctx.map(|r| (r.opt_i64("c"), r.opt_i64("o"))).unwrap_or((None, None));
            let (lt, pil, pol, crl, cwl) = match en.long {
                Some((t, a, b, c, d)) => (Some(t), Some(a), Some(b), c, d),
                None => (None, None, None, None, None),
            };
            let api: Option<&str> = matches!(family(en.up), "meta" | "openai").then_some("responses");
            let rid = match rid {
                Some(r) => {
                    updated += 1;
                    r
                }
                None => {
                    new += 1;
                    db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, enabled) VALUES(?,?,?,?,?,1)", &[&mid, &pid, &en.up, &en.pin, &en.pout])
                }
            };
            db::ex(
                "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=?, long_threshold=?, price_in_long=?, \
                 price_out_long=?, price_cache_read_long=?, price_cache_write_long=?, upstream_api=?, price_key=?, \
                 context_length=COALESCE(context_length, ?), max_output=COALESCE(max_output, ?), \
                 enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?",
                &[&en.pin, &en.pout, &en.cache_read, &en.cache_write, &lt, &pil, &pol, &crl, &cwl, &api, &SYNCED, &cl, &mo, &rid],
            );
        }
        for r in db::q("SELECT id, upstream_model FROM routes WHERE provider_id=? AND enabled=1 AND price_key=?", &[&pid, &SYNCED]) {
            if !wanted.contains(&r.str("upstream_model")) {
                db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now, &r.i64("id")]);
                off += 1;
            }
        }
    }
    let res = json!({"new": new, "updated": updated, "off": off, "price_changes": changes, "skipped": skipped, "unavailable": unavailable});
    if new + off > 0 || !changes.is_empty() {
        db::audit("vertex_sync", &res, None);
    }
    res
}

/// Beim Start: die drei früheren Anbieter einer Einrichtung zu einem zusammenlegen.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    const MAIN: &str = "SELECT * FROM providers WHERE via_id IS NULL AND type='openai' AND base_url LIKE '%aiplatform%/endpoints/openapi%'";
    if db::q_on(c, MAIN, &[])?.is_empty() {
        return Ok(());
    }
    let t = rusqlite::Transaction::new_unchecked(c, rusqlite::TransactionBehavior::Immediate)?;
    for main in db::q_on(&t, MAIN, &[])? {
        let Some((base, "")) = split_legacy(main.str("base_url")) else { continue };
        let parts = siblings(&t, &main, &base, true)?;
        // Nur wenn alle da sind: Wer Claude oder Muse gelöscht hat, bekommt sie nicht ungefragt zurück.
        let has = |f: &str| parts.iter().any(|p| split_legacy(p.str("base_url")).is_some_and(|(_, fam)| fam == f));
        if has("claude") && has("meta") {
            merge(&t, &main, &base, &parts)?;
            tracing::info!("Vertex: {} Anbieter zu „{}“ zusammengelegt", parts.len() + 1, main.str("name"));
        }
    }
    t.commit()
}

/// Claude- und Muse-Zugang derselben Einrichtung, sofern beim Zusammenlegen keine Einstellung verloren geht.
fn siblings(c: &rusqlite::Connection, main: &Row, base: &str, same_key: bool) -> rusqlite::Result<Vec<Row>> {
    let text = |r: &Row, k: &str| match r.get(k) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if matches!(s.trim(), "" | "{}") => String::new(),
        Some(v) if v.as_f64() == Some(0.0) => String::new(),
        Some(v) => v.to_string(),
    };
    let key = |r: &Row| serde_json::from_str::<Value>(crate::security::decrypt(r.opt_str("api_key_enc")).trim()).map(|v| cache_key(&v)).ok();
    let same = |r: &Row| {
        ["owner_user_id", "zdr", "geo", "geo_also", "no_fallback", "pin_first", "fee_pct", "extra_headers", "data_collection", "cache_key", "time_pricing"]
            .iter()
            .all(|k| text(r, k) == text(main, k))
            && (!same_key || (key(r).is_some() && key(r) == key(main)))
    };
    let mut out: Vec<Row> = db::q_on(c, "SELECT * FROM providers WHERE via_id IS NULL AND type IN ('openai','anthropic') AND base_url LIKE '%aiplatform%' ORDER BY id", &[])?
        .into_iter()
        .filter(|r| r.i64("id") != main.i64("id") && split_legacy(r.str("base_url")).is_some_and(|(b, fam)| b == base && !fam.is_empty()) && same(r))
        .collect();
    // Zusätzliche Keys oder eine Konfigurationsdatei hängen am einzelnen Anbieter.
    let mut ids = vec![main.i64("id")];
    for r in std::iter::once(main).chain(&out) {
        let bound = "SELECT 1 FROM provider_keys WHERE provider_id=? UNION ALL SELECT 1 FROM declarative_managed \
                     WHERE (kind='provider' AND natkey=?) OR (kind='route' AND natkey LIKE '%|' || ? || '|%')";
        if !db::q_on(c, bound, &[&r.i64("id"), &r.str("name"), &r.str("name")])?.is_empty() {
            return Ok(Vec::new());
        }
    }
    ids.extend(out.iter().map(|r| r.i64("id")));
    // Endpoint-Regeln nennen alle oder keinen, sonst würde die Regel weiter oder enger.
    for ep in db::q_on(c, "SELECT slug, providers_only, providers_ignore FROM endpoints", &[])? {
        for col in ["providers_only", "providers_ignore"] {
            let list: Vec<i64> = serde_json::from_str(ep.str(col)).unwrap_or_default();
            let n = ids.iter().filter(|i| list.contains(i)).count();
            let managed = n > 0 && !db::q_on(c, "SELECT 1 FROM declarative_managed WHERE kind='endpoint' AND natkey=?", &[&ep.str("slug")])?.is_empty();
            if managed || (n > 0 && n < ids.len()) {
                out.clear();
            }
        }
    }
    Ok(out)
}

/// `parts` in `main` aufgehen lassen: Routen, Statistik, Endpoint-Regeln und alles, was sonst auf sie zeigt.
fn merge(c: &rusqlite::Connection, main: &Row, base: &str, parts: &[Row]) -> rusqlite::Result<()> {
    use rusqlite::params;
    let (id, name) = (main.i64("id"), main.str("name"));
    let all = || std::iter::once(main).chain(parts);
    let on = all().any(|r| r.bool("enabled"));
    for r in all().filter(|r| on && !r.bool("enabled")) {
        c.execute("UPDATE routes SET enabled=0, sync_off=NULL WHERE provider_id=?", [r.i64("id")])?;
    }
    let mut refs: Vec<(String, &str)> = Vec::new();
    for tb in db::q_on(c, "SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE 'CREATE VIRTUAL%'", &[])? {
        for col in db::q_on(c, &format!("PRAGMA table_info(\"{}\")", tb.str("name")), &[])? {
            if let Some(k) = ["provider_id", "provider"].into_iter().find(|k| *k == col.str("name")) {
                refs.push((tb.str("name").to_string(), k));
            }
        }
    }
    for p in parts {
        let pid = p.i64("id");
        for (table, col) in &refs {
            if *col == "provider_id" {
                c.execute(&format!("UPDATE OR IGNORE \"{table}\" SET provider_id=? WHERE provider_id=?"), params![id, pid])?;
                c.execute(&format!("DELETE FROM \"{table}\" WHERE provider_id=?"), [pid])?;
            } else {
                c.execute(&format!("UPDATE OR IGNORE \"{table}\" SET provider=? WHERE provider=?"), params![name, p.str("name")])?;
            }
        }
        for ep in db::q_on(c, "SELECT id, providers_only, providers_ignore FROM endpoints", &[])? {
            for col in ["providers_only", "providers_ignore"] {
                let mut list: Vec<i64> = serde_json::from_str(ep.str(col)).unwrap_or_default();
                if list.contains(&pid) {
                    list.retain(|i| *i != pid);
                    c.execute(&format!("UPDATE endpoints SET {col}=? WHERE id=?"), params![json!(list).to_string(), ep.i64("id")])?;
                }
            }
        }
        c.execute("DELETE FROM providers WHERE id=?", [pid])?;
    }
    let tie = all().map(|r| r.i64("tie_prefer")).max().unwrap_or(0);
    c.execute("UPDATE providers SET type='vertex', base_url=?, enabled=?, tie_prefer=? WHERE id=?", params![base, on, tie, id])?;
    Ok(())
}

/// Gemeinsame Einrichtung für CLI (`vertex-setup`) und Admin-UI (`POST /admin/providers/vertex`):
/// Prüft das Service-Account-JSON, liest `project_id` (falls nicht explizit übergeben), legt den Anbieter
/// `vertex[-region]` an oder aktualisiert ihn (Key verschlüsselt), setzt Region/Geo und synchronisiert den Katalog.
pub fn setup_providers(
    project_override: Option<&str>,
    region: &str,
    sa_raw: &str,
    owner: Option<i64>,
    actor_uid: Option<i64>,
) -> Result<Value, String> {
    if !is_sa(sa_raw) {
        return Err("Ungültiges GCP Service-Account-JSON (erwartet type=service_account, client_email, private_key).".into());
    }
    let sa_val: Value = serde_json::from_str(sa_raw.trim()).map_err(|e| format!("JSON ungültig: {e}"))?;
    let project = project_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| sa_val.get("project_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
        .ok_or_else(|| "Projekt-ID fehlt (weder im Feld noch als project_id im Service-Account-JSON).".to_string())?;
    if !project.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') || project.len() > 64 {
        return Err("Projekt-ID enthält ungültige Zeichen.".into());
    }
    let region_owned = region.trim().to_ascii_lowercase();
    let region = if region_owned.is_empty() { "global" } else { region_owned.as_str() };
    if !region.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || region.len() > 32 {
        return Err("Region enthält ungültige Zeichen.".into());
    }
    let sa_min = sa_val.to_string();
    let enc = crate::security::encrypt(&sa_min);
    let now = crate::core::now_ts();
    let geo = crate::core::geo::geo_of_region(region);
    let (name, url) = (provider_name(region), base(project, region));
    if let Some(p) = db::q1("SELECT * FROM providers WHERE name=?", &[&name]) {
        db::ex(
            "UPDATE providers SET label='Google Vertex AI', type='vertex', base_url=?, api_key_enc=?, owner_user_id=?, region=?, geo=?, enabled=1 WHERE id=?",
            &[&url, &enc, &owner, &region, &geo, &p.i64("id")],
        );
        // Frühere Claude- und Muse-Zugänge derselben Einrichtung gehen darin auf.
        db::tx(|c| {
            let Some(main) = db::q_on(c, "SELECT * FROM providers WHERE id=?", &[&p.i64("id")])?.pop() else { return Ok(()) };
            let parts = siblings(c, &main, &url, false)?;
            merge(c, &main, &url, &parts)
        })
        .map_err(|e| format!("DB: {e}"))?;
    } else {
        db::ex(
            "INSERT INTO providers(name, label, type, base_url, api_key_enc, enabled, created_at, owner_user_id, region, geo) VALUES(?,'Google Vertex AI','vertex',?,?,1,?,?,?,?)",
            &[&name, &url, &enc, &now, &owner, &region, &geo],
        );
    }
    db::audit("vertex_setup", json!({"project": project, "region": region, "owner_user_id": owner}), actor_uid);
    let synced = sync();
    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    Ok(json!({"project": project, "region": region, "geo": geo, "provider": name, "sync": synced}))
}

/// CLI `vertex-setup <projekt> [region=global|eu|us|<region>] [owner_user_id|-]`: Service-Account-JSON von stdin, legt den
/// Anbieter der Einrichtung an bzw. aktualisiert ihn (Key verschlüsselt, nie ausgegeben; Name je Region s. `provider_name`). owner_user_id = privat (nur dieser Nutzer), `-` = für alle.
pub fn setup_cli(args: &[String]) -> i32 {
    let Some(project) = args.first() else {
        eprintln!("usage: vertex-setup <projekt> [region=global] [owner_user_id|-] < service-account.json");
        return 2;
    };
    let region = args.get(1).map(String::as_str).unwrap_or("global");
    let owner: Option<i64> = match args.get(2).map(String::as_str) {
        None | Some("-") => None,
        Some(s) => match s.parse() {
            Ok(v) => Some(v),
            Err(_) => {
                eprintln!("owner_user_id muss eine Zahl oder - sein");
                return 2;
            }
        },
    };
    let mut sa = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut sa).is_err() || !is_sa(&sa) {
        eprintln!("stdin ist keine Service-Account-JSON");
        return 2;
    }
    let cfg = crate::config::get();
    if let Err(e) = db::init(&cfg.db_path).and_then(|_| db::init_db().map_err(|e| e.to_string())) {
        eprintln!("DB: {e}");
        return 1;
    }
    match setup_providers(Some(project), region, &sa, owner, None) {
        Ok(res) => {
            println!("vertex eingerichtet: {res}");
            0
        }
        Err(e) => {
            eprintln!("Fehler: {e}");
            1
        }
    }
}
