//! Google Vertex AI als direkter Anbieter.
//!
//! - **Auth:** Der „API-Key“ der Provider-Zeile ist die Service-Account-JSON (verschlüsselt wie jeder Key). Daraus wird
//!   per signiertem JWT (RS256) ein OAuth-Token geholt (1 h gültig, hier bis 5 min vor Ablauf gecacht).
//! - **Drei Zugänge, drei Protokolle** (alle `https://aiplatform.googleapis.com`, Region `global`):
//!   - `vertex` – OpenAI-kompatibel (`…/endpoints/openapi/chat/completions`): Gemini + Partner-/Open-Modelle (MaaS).
//!   - `vertex-claude` – Anthropic Messages über `…/publishers/anthropic/models/<m>:streamRawPredict`.
//!   - `vertex-meta` – Muse über die Responses-API (`…/publishers/meta/v1/responses`; Chat Completions gibt es dort nicht).
//! - **Preise:** Vertex hat keine Preis-API → feste Tabelle nach der offiziellen Preisseite (Global-Endpoint,
//!   Stand 10.12.2026). Aktionspreise (Gemini 3.7/3.8 Flash „50 % Credits zurück“, Muse Ember 1.1 bis 15.12. gratis)
//!   werden NICHT weitergegeben – abgerechnet wird der reguläre Preis (wir zahlen nie mehr als der Nutzer).
//!   Wo Audio-Input teurer ist als Text, gilt der höhere Preis für alles. **Non-global-Endpunkte** (Multi-Region
//!   `eu`/`us` und Einzelregionen) kosten laut Preisseite für Google-Modelle (Gemini 3+) **+10 %** gegenüber
//!   Global (seit 01.07.2026) – die Tabelle wird dafür mit ×1,1 skaliert; Partner-Modelle haben keine
//!   Non-global-Zeile, dort bleibt der Global-Preis (sicherer Fall, nie weniger als der Anbieter kostet).
//! - **Mehrere Einrichtungen nebeneinander:** Die bestehende globale Einrichtung behält ihre Namen
//!   (`vertex`/`vertex-claude`/`vertex-meta`, keine stille Umbenennung). Weitere Einrichtungen (Region ≠
//!   `global`) bekommen den Suffix `-<region>` (z. B. `vertex-eu`, `vertex-claude-eu`), damit global und
//!   EU/Region parallel laufen können. `providers.region`/`geo` werden je Einrichtung gesetzt.
//! - **Verfügbarkeit:** Nicht jedes Modell gibt es auf jedem Endpunkt (Locations-Doc). `sync` legt nur Routen
//!   an, wo das Modell dort angeboten wird; unklar (z. B. Muse-Modelle stehen nicht in der Locations-Doc)
//!   → nicht anlegen und im Ergebnis als `unavailable` melden (fail-closed, kein Preis = keine Route).
//! - **Abgleich:** `sync` legt die Routen der Tabelle je Einrichtung an, aktualisiert Preise und schaltet
//!   Routen ab, die nicht (mehr) zum Endpunkt passen. Modelle, die es bei uns (noch) nicht gibt oder die
//!   abgeschaltet sind, werden übersprungen.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};

use crate::bounded::Bounded;
use crate::db::{self, RowExt};

pub const HOST: &str = "aiplatform.googleapis.com";
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
pub const CLAUDE_VERSION: &str = "vertex-2023-10-16";

/// Gastgeber der drei Zugänge für Projekt/Region: `(Name, Label, Typ, Basis-URL)` je Zugang.
///
/// Hosts laut Locations-Doc: `global` → `aiplatform.googleapis.com`, Multi-Region `us`/`eu` →
/// `aiplatform.{us,eu}.rep.googleapis.com`, Einzelregionen → `{region}-aiplatform.googleapis.com`.
/// Namen: Die globale Einrichtung behält `vertex`/`vertex-claude`/`vertex-meta`; jede andere Region
/// bekommt den Suffix `-<region>` (z. B. `vertex-eu`, `vertex-claude-europe-west3`), damit mehrere
/// Einrichtungen nebeneinander bestehen können (keine stille Umbenennung des Bestands).
pub fn bases(project: &str, region: &str) -> [(String, &'static str, &'static str, String); 3] {
    let region = region.trim().to_ascii_lowercase();
    let region = if region.is_empty() { "global" } else { region.as_str() };
    let host = match region {
        "global" => HOST.to_string(),
        "us" | "eu" => format!("aiplatform.{region}.rep.googleapis.com"),
        other => format!("{other}-{HOST}"),
    };
    let root = format!("https://{host}");
    let suffix = if region == "global" { String::new() } else { format!("-{region}") };
    let name = |base: &str| format!("{base}{suffix}");
    [
        (name("vertex"), "Google Vertex AI", "openai", format!("{root}/v1beta1/projects/{project}/locations/{region}/endpoints/openapi")),
        (name("vertex-claude"), "Google Vertex AI · Claude", "anthropic", format!("{root}/v1/projects/{project}/locations/{region}/publishers/anthropic")),
        (name("vertex-meta"), "Google Vertex AI · Meta", "openai", format!("{root}/v1/projects/{project}/locations/{region}/publishers/meta/v1")),
    ]
}

/// Endpunkt-Klasse eines Zugangs: `global`, Multi-Region (`us`/`eu`) oder Einzelregion.
/// Bestimmt Preisaufschlag und Verfügbarkeitsprüfung in `sync`.
pub enum Endpoint {
    Global,
    MultiRegion,
    Region(String),
}

/// Klasse aus dem Provider-Namen ableiten (`vertex`→global, `vertex-eu`→MultiRegion,
/// `vertex-claude-europe-west3`→Region). Unbekannt (eigene Namen) → None: dann gilt die
/// Tabelle ohne Verfügbarkeitsfilter (Bestand per Hand angelegter Zugänge bleibt nutzbar),
/// aber region/geo kommen aus der `base_url` (Backfill).
pub fn endpoint_of(name: &str) -> Option<Endpoint> {
    let rest = name.strip_prefix("vertex").map(|r| {
        for base in ["-claude", "-meta"] {
            if let Some(x) = r.strip_prefix(base) {
                return x;
            }
        }
        r
    })?;
    let suffix = rest.strip_prefix('-').unwrap_or(rest);
    match suffix {
        "" | "global" => Some(Endpoint::Global),
        "us" | "eu" => Some(Endpoint::MultiRegion),
        other => Some(Endpoint::Region(other.to_string())),
    }
}

/// Zugehörige Region zu einem Zugangsnamen (`vertex`→`global`, `vertex-eu`→`eu`,
/// `vertex-claude-europe-west3`→`europe-west3`); unbekannte Namen → None.
pub fn region_of_name(name: &str) -> Option<String> {
    match endpoint_of(name)? {
        Endpoint::Global => Some("global".to_string()),
        Endpoint::MultiRegion => {
            let suffix = name.rsplit('-').next().unwrap_or("");
            Some(suffix.to_string())
        }
        Endpoint::Region(r) => Some(r),
    }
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

/// `providers.region`/`geo` einer Vertex-Einrichtung setzen (aus dem Namen, sonst aus der
/// `base_url`). Bereits gesetzte Werte werden nicht überschrieben; unbekannt → NULL bleibt.
pub fn stamp_geo(id: i64, name: &str, base_url: &str, current: Option<&str>) {
    if current.is_some_and(|s| !s.trim().is_empty()) {
        return;
    }
    let Some(region) = region_of_name(name).or_else(|| region_of_base(base_url)) else { return };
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

/// Endpunkt-Angebot eines Modells laut Locations-Doc (Stand 16.12.2026).
/// `multi`: Multi-Region `us`+`eu` (je einzeln über die Region des Zugangs geprüft);
/// `regions`: Einzelregionen, in denen das Modell angeboten wird. Global ist der Bestand
/// (alle Tabellenmodelle sind dort gelistet) und wird nicht eigens geführt.
#[derive(Clone, Copy, Default)]
pub struct Offer {
    pub multi: bool,
    pub regions: &'static [&'static str],
}

const GLOBAL_ONLY: Offer = Offer { multi: false, regions: &[] };
const MULTI: Offer = Offer { multi: true, regions: &[] };

/// Verfügbarkeit eines Tabellenmodells auf einem Endpunkt (`global`, Multi-Region `eu`/`us`
/// oder Einzelregion), nach den Locations-Tabellen (Google-/Partner-/Open-Modelle getrennt).
/// Was dort nicht steht (z. B. Muse-Modelle, Grok 4.3 in den Partner-Tabellen), gilt als
/// nicht verfügbar → keine Route (fail-closed: kein Preisbeleg = keine Route).
pub fn available(slug: &str, region: &str) -> bool {
    let region = region.trim().to_ascii_lowercase();
    if region == "global" {
        return true;
    }
    let offer = offer_of(slug);
    if region == "us" || region == "eu" {
        match slug {
            // Partner-Tabelle: nur US-Multi-Region (EU nicht unterstützt)
            "x-ai/grok-4.7" | "x-ai/grok-4.6" => region == "us",
            _ => offer.multi,
        }
    } else {
        offer.regions.contains(&region.as_str())
    }
}

/// Angebot je Tabellen-Slug (Locations-Doc, 16.12.2026; nur geprüfte Endpunkte, s. `available`).
pub fn offer_of(slug: &str) -> Offer {
    match slug {
        // Google-Modelle: Multi-Region us+eu für den Kern; Einzelregionen wie im Doc geprüft.
        "google/gemini-4-neon" | "google/gemini-4-hydrogen" | "google/gemini-4-carbon" => MULTI,
        "google/gemini-4-argon" => Offer { multi: true, regions: &["europe-west2", "asia-southeast1", "australia-southeast1"] },
        "google/gemini-3.8-flash" | "google/gemini-3.7-flash" => MULTI,
        "google/gemini-3.5-flash" => Offer {
            multi: true,
            regions: &["europe-west2", "europe-west3", "northamerica-northeast1", "asia-east1", "asia-northeast1", "asia-south1", "asia-southeast1", "australia-southeast1"],
        },
        "google/gemini-3.5-flash-lite" => Offer { multi: true, regions: &["asia-south1"] },
        "google/gemini-3.1-flash-lite" | "google/gemini-3.1-pro-preview" | "google/gemini-omni-1.2-flash" => GLOBAL_ONLY,
        // Partner: Claude über Multi-Region us+eu; Grok nur US (s. `available`).
        "anthropic/claude-opus-5.5" | "anthropic/claude-sonnet-5.5" | "anthropic/claude-haiku-5.5" => MULTI,
        "x-ai/grok-4.7" | "x-ai/grok-4.6" => Offer { multi: true, regions: &[] },
        // Unklar/nicht gelistet (Open-MaaS ohne Multi-Region-Eintrag, Grok 4.3, Muse):
        // nur global anlegen, sonst keine Route.
        _ => GLOBAL_ONLY,
    }
}

/// Non-global-Preisaufschlag laut Preisseite: **nur Google-eigene Modelle** (Gemini 3+) haben
/// eine „Non-global“-Zeile (+10 % ggü. Global, seit 01.07.2026). Partner-/Open-/Meta-Modelle
/// haben keine solche Zeile → Faktor 1,0 (Global-Preis ist der sichere Fall: wir berechnen nie
/// weniger, als der Anbieter für den Endpunkt verlangt).
pub fn non_global_factor(slug: &str) -> f64 {
    if slug.starts_with("google/gemini-") { 1.1 } else { 1.0 }
}

/// Tabellen-Eintrag für einen Endpunkt skalieren (Non-global: Google-Modelle ×1,1).
pub fn scaled(en: &Entry, non_global: bool) -> Entry {
    if !non_global {
        return Entry { prov: en.prov, slug: en.slug, up: en.up, pin: en.pin, pout: en.pout, cache_read: en.cache_read, cache_write: en.cache_write, long: en.long };
    }
    let f = non_global_factor(en.slug);
    let m = |v: Option<f64>| v.map(|x| x * f);
    Entry {
        prov: en.prov,
        slug: en.slug,
        up: en.up,
        pin: en.pin * f,
        pout: en.pout * f,
        cache_read: m(en.cache_read),
        cache_write: m(en.cache_write),
        long: en.long.map(|(t, a, b, c, d)| (t, a * f, b * f, m(c), m(d))),
    }
}

/// Eine Route der Vertex-Tabelle. Preise $/1M (Global-Endpoint, regulär).
pub struct Entry {
    /// Zugang: "vertex" | "vertex-claude" | "vertex-meta"
    pub prov: &'static str,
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
}

const fn e(prov: &'static str, slug: &'static str, up: &'static str, pin: f64, pout: f64, cr: Option<f64>) -> Entry {
    Entry { prov, slug, up, pin, pout, cache_read: cr, cache_write: None, long: None }
}

/// Offizielle Vertex-Preise (cloud.google.com/model-garden/pricing + partner-models/pricing, Global, 10.12.2026).
/// Nur Modell-IDs, die in Vertex AI regulär buchbar sind (Stand 09.12.2026).
pub fn table() -> Vec<Entry> {
    let g = "vertex";
    let mut t = vec![
        // Gemini (keine Cache-Write-Gebühr; Speicher fällt bei implizitem Cache nicht an)
        e(g, "google/gemini-4-neon", "google/gemini-4-neon", 3.0, 15.0, Some(0.15)),
        e(g, "google/gemini-4-hydrogen", "google/gemini-4-hydrogen", 1.5, 7.5, Some(0.075)),
        e(g, "google/gemini-4-carbon", "google/gemini-4-carbon", 4.0, 20.0, Some(0.20)),
        e(g, "google/gemini-4-argon", "google/gemini-4-argon", 4.0, 20.0, Some(0.20)),
        // 3.8/3.7 Flash: 0,75/3,75 nur als 50 % Gutschrift im Folgemonat → regulär 1,50/7,50 abrechnen
        e(g, "google/gemini-3.8-flash", "google/gemini-3.8-flash", 1.5, 7.5, Some(0.15)),
        e(g, "google/gemini-3.7-flash", "google/gemini-3.7-flash", 1.5, 7.5, Some(0.15)),
        e(g, "google/gemini-3.5-flash", "google/gemini-3.5-flash", 1.5, 9.0, Some(0.15)),
        e(g, "google/gemini-3.5-flash-lite", "google/gemini-3.5-flash-lite", 0.30, 2.50, Some(0.03)),
        // 3.1 Flash-Lite: Audio-Input 0,50 statt 0,25 → immer den höheren Preis
        e(g, "google/gemini-3.1-flash-lite", "google/gemini-3.1-flash-lite", 0.50, 1.50, Some(0.05)),
        Entry { long: Some((200_000, 4.0, 18.0, Some(0.40), None)), ..e(g, "google/gemini-3.1-pro-preview", "google/gemini-3.1-pro-preview", 2.0, 12.0, Some(0.20)) },
        e(g, "google/gemini-omni-1.2-flash", "google/gemini-omni-1.2-flash", 1.5, 9.0, None),
        // xAI (> 200K: doppelt)
        Entry { long: Some((200_000, 4.0, 12.0, Some(1.0), None)), ..e(g, "x-ai/grok-4.7", "xai/grok-4.7", 2.0, 6.0, Some(0.5)) },
        Entry { long: Some((200_000, 4.0, 12.0, Some(1.0), None)), ..e(g, "x-ai/grok-4.6", "xai/grok-4.6", 2.0, 6.0, Some(0.5)) },
        Entry { long: Some((200_000, 2.5, 5.0, Some(0.4), None)), ..e(g, "x-ai/grok-4.3", "xai/grok-4.3", 1.25, 2.5, Some(0.2)) },
        // Open/Partner-MaaS
        e(g, "deepseek/deepseek-v4.1-flash", "deepseek-ai/deepseek-v4.1-flash-maas", 0.30, 1.20, Some(0.03)),
        e(g, "z-ai/glm-5.2", "zai-org/glm-5.2-maas", 1.40, 4.40, Some(0.14)),
        e(g, "openai/gpt-oss-120b", "openai/gpt-oss-120b-maas", 0.09, 0.36, None),
    ];
    let c = "vertex-claude";
    t.extend([
        Entry { cache_write: Some(5.0), ..e(c, "anthropic/claude-opus-5.5", "claude-opus-5-5", 4.0, 20.0, Some(0.20)) },
        Entry { cache_write: Some(2.5), ..e(c, "anthropic/claude-sonnet-5.5", "claude-sonnet-5-5", 2.0, 10.0, Some(0.10)) },
        // Haiku 5.5: ab 100K Input (≥ 100 000) alles zum Langkontext-Preis
        Entry {
            cache_write: Some(0.125),
            long: Some((99_999, 0.50, 2.50, Some(0.05), Some(0.625))),
            ..e(c, "anthropic/claude-haiku-5.5", "claude-haiku-5-5", 0.10, 0.50, Some(0.01))
        },
    ]);
    let m = "vertex-meta";
    t.extend([
        e(m, "meta/muse-spark-1.3", "muse-spark-1.3", 1.25, 4.25, Some(0.15)),
        // bis 15.12. bei Google gratis – regulär abrechnen
        e(m, "meta/muse-ember-1.1", "muse-ember-1.1", 0.07, 0.35, Some(0.002)),
        Entry { long: Some((200_000, 0.30, 1.50, Some(0.012), None)), ..e(m, "meta/muse-ember-1.0", "muse-ember-1.0", 0.10, 0.50, Some(0.004)) },
        e(m, "meta/muse-wonder-1.0", "muse-wonder-1.0", 4.0, 20.0, Some(0.20)),
    ]);
    t
}

/// Routen der Tabelle je Einrichtung anlegen/aktualisieren, Fremdes abschalten.
/// Jede Vertex-Einrichtung (global wie Multi-Region/Region nebeneinander) wird einzeln
/// versorgt: Name → Endpunkt-Klasse → Region für Preisaufschlag (+10 % Non-global,
/// Google-Modelle) und Verfügbarkeitsfilter. → {neu, aktualisiert, aus, übersprungen, unavailable}
pub fn sync() -> Value {
    let mut res = json!({"new": 0, "updated": 0, "off": 0, "skipped": [], "unavailable": []});
    let now = crate::core::now_ts();
    let mut wanted: HashMap<i64, Vec<String>> = HashMap::new();
    // Alle Vertex-Einrichtungen: Bestands-Namensschema (`vertex*`) wie neue (`vertex*-<region>`);
    // per Hand benannte Zeilen mit Vertex-Host werden über ihre base_url erkannt (Backfill), aber
    // ohne Namensschema gilt kein Verfügbarkeitsfilter (Admin hat sie bewusst so angelegt).
    let providers = db::q(
        "SELECT * FROM providers WHERE via_id IS NULL AND (name LIKE 'vertex%' OR base_url LIKE '%aiplatform%')",
        &[],
    );
    for p in &providers {
        let pname = p.str("name").to_string();
        let pid = p.i64("id");
        stamp_geo(pid, &pname, p.str("base_url"), p.opt_str("region"));
        let endpoint = endpoint_of(&pname);
        let region = region_of_name(&pname).or_else(|| region_of_base(p.str("base_url")));
        let base_prov = match pname.as_str() {
            n if n == "vertex" || n.starts_with("vertex-") && !n.starts_with("vertex-claude") && !n.starts_with("vertex-meta") => "vertex",
            n if n.starts_with("vertex-claude") => "vertex-claude",
            n if n.starts_with("vertex-meta") => "vertex-meta",
            _ => "",
        };
        let non_global = matches!(endpoint, Some(Endpoint::MultiRegion) | Some(Endpoint::Region(_)))
            || region.as_deref().is_some_and(|r| r != "global");
        for en in table() {
            if !base_prov.is_empty() && en.prov != base_prov {
                continue;
            }
            if let (Some(ep), Some(reg)) = (&endpoint, &region) {
                let _ = ep;
                if !available(en.slug, reg) {
                    if let Some(a) = res["unavailable"].as_array_mut() {
                        let s = format!("{}@{}", en.slug, reg);
                        if !a.iter().any(|x| x.as_str() == Some(s.as_str())) {
                            a.push(json!(s));
                        }
                    }
                    continue;
                }
            }
            wanted.entry(pid).or_default().push(en.up.to_string());
            let en = scaled(&en, non_global);
            let Some(m) = db::q1("SELECT id, enabled FROM models WHERE slug=?", &[&en.slug]) else {
                if let Some(a) = res["skipped"].as_array_mut() {
                    a.push(json!(en.slug));
                }
                continue;
            };
            let mid = m.i64("id");
            // Kontext/Max-Output vom Modell bzw. einer bestehenden Route übernehmen
            let ctx = db::q1(
                "SELECT MIN(context_length) c, MIN(max_output) o FROM routes WHERE model_id=? AND enabled=1 AND context_length>0",
                &[&mid],
            );
            let (cl, mo) = ctx.map(|r| (r.opt_i64("c"), r.opt_i64("o"))).unwrap_or((None, None));
            let (lt, pil, pol, crl, cwl) = match en.long {
                Some((t, a, b, c, d)) => (Some(t), Some(a), Some(b), c, d),
                None => (None, None, None, None, None),
            };
            let api: Option<&str> = (en.prov == "vertex-meta" || pname.starts_with("vertex-meta")).then_some("responses");
            let vals: [&dyn rusqlite::ToSql; 12] =
                [&en.pin, &en.pout, &en.cache_read, &en.cache_write, &lt, &pil, &pol, &crl, &cwl, &api, &cl, &mo];
            if let Some(r) = db::q1("SELECT id, enabled FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&mid, &pid, &en.up]) {
                let rid = r.i64("id");
                db::ex(
                    "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=?, long_threshold=?, price_in_long=?, \
                     price_out_long=?, price_cache_read_long=?, price_cache_write_long=?, upstream_api=?, \
                     context_length=COALESCE(context_length, ?), max_output=COALESCE(max_output, ?), \
                     enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?",
                    &[vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7], vals[8], vals[9], vals[10], vals[11], &rid],
                );
                res["updated"] = json!(res["updated"].as_i64().unwrap_or(0) + 1);
            } else {
                db::ex(
                    "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, price_cache_read, price_cache_write, \
                     long_threshold, price_in_long, price_out_long, price_cache_read_long, price_cache_write_long, upstream_api, \
                     context_length, max_output, enabled) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
                    &[&mid, &pid, &en.up, vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7], vals[8], vals[9], vals[10], vals[11]],
                );
                res["new"] = json!(res["new"].as_i64().unwrap_or(0) + 1);
            }
        }
    }
    // nicht (mehr) in der Tabelle bzw. am Endpunkt verfügbar → aus (Admin-Abschaltungen ohne sync_off bleiben unangetastet)
    for (pid, ups) in &wanted {
        for r in db::q("SELECT id, upstream_model FROM routes WHERE provider_id=? AND enabled=1", &[pid]) {
            if !ups.iter().any(|u| u == r.str("upstream_model")) {
                db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now, &r.i64("id")]);
                res["off"] = json!(res["off"].as_i64().unwrap_or(0) + 1);
            }
        }
    }
    if res["new"].as_i64().unwrap_or(0) + res["off"].as_i64().unwrap_or(0) > 0 {
        db::audit("vertex_sync", &res, None);
    }
    res
}

/// Gemeinsame Einrichtung für CLI (`vertex-setup`) und Admin-UI (`POST /admin/providers/vertex`):
/// Prüft das Service-Account-JSON, liest `project_id` (falls nicht explizit übergeben), legt die
/// drei Vertex-Zugänge (`vertex[-region]`, `vertex-claude[-region]`, `vertex-meta[-region]`) an
/// oder aktualisiert sie (Key verschlüsselt), setzt Region/Geo und synchronisiert den Katalog.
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
    let mut names = Vec::new();
    for (name, label, ptype, base) in bases(project, region) {
        if let Some(p) = db::q1("SELECT id FROM providers WHERE name=?", &[&name]) {
            db::ex(
                "UPDATE providers SET label=?, type=?, base_url=?, api_key_enc=?, owner_user_id=?, region=?, geo=?, enabled=1 WHERE id=?",
                &[&label, &ptype, &base, &enc, &owner, &region, &geo, &p.i64("id")],
            );
        } else {
            db::ex(
                "INSERT INTO providers(name, label, type, base_url, api_key_enc, enabled, created_at, owner_user_id, region, geo) VALUES(?,?,?,?,?,1,?,?,?,?)",
                &[&name, &label, &ptype, &base, &enc, &now, &owner, &region, &geo],
            );
        }
        names.push(name);
    }
    db::audit("vertex_setup", json!({"project": project, "region": region, "owner_user_id": owner}), actor_uid);
    let synced = sync();
    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    Ok(json!({"project": project, "region": region, "geo": geo, "providers": names, "sync": synced}))
}

/// CLI `vertex-setup <projekt> [region=global|eu|us|<region>] [owner_user_id|-]`: Service-Account-JSON von stdin, legt die
/// drei Zugänge der Einrichtung an bzw. aktualisiert sie (Key verschlüsselt, nie ausgegeben; Namen je Region
/// s. `bases`, `region`/`geo` werden gesetzt). owner_user_id = privat (nur dieser Nutzer), `-` = für alle.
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
