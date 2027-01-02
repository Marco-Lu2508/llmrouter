//! Zugangsdaten für einen Upstream-Versuch – eine Stelle für echte Requests und Shadow-Traffic.
//! Reihenfolge: Team-Key (BYOK) → OAuth2 client_credentials → Key-Pool bzw. primärer Provider-Key. Vertex- und
//! Entra-Tokens werden hier vorab async geholt; in den Header setzt sie `route_headers_key`.
use serde_json::Value;

use crate::core::Route;
use crate::core::stats::CACHE_MIN_TOKENS;
use crate::db::{Row, RowExt};
use crate::ext::v3::{byok_teams, oauth_mint};
use crate::provider_keys::{PickedKey, pick_key, pick_key_for};

pub struct Credentials {
    /// Gewählter Pool-Key (für Fehlerzähler und Key-Failover); None bei BYOK und OAuth
    pub picked: Option<PickedKey>,
    over: Option<String>,
}

impl Credentials {
    /// Schlüssel, der den in der Route hinterlegten ersetzt.
    pub fn key(&self) -> Option<&str> {
        self.over.as_deref().or_else(|| self.picked.as_ref().map(|p| p.plain.as_str()))
    }
}

/// Eigener Provider-Key des Teams, zu dem dieser API-Key gehört.
pub fn team_key(key: &Row, user: &Row, route: &Route) -> Option<String> {
    let tid = key.opt_i64("team_id").filter(|t| *t > 0)?;
    let uid = user.i64("id");
    byok_teams::get_team_key(tid, &route.ptype, uid).or_else(|| byok_teams::get_team_key(tid, &route.pname, uid))
}

/// `retry` = beim Key-Failover schon feststehender nächster Pool-Key. `conv` = Gespräch, das bei seinem Pool-Key bleiben
/// soll (`cached_conv`), ohne es rotiert der Pool.
pub async fn resolve(route: &Route, team: Option<String>, retry: Option<&PickedKey>, conv: Option<&str>) -> Credentials {
    if team.is_some() {
        return Credentials { picked: None, over: team };
    }
    let (primary, minted) = account(route).await;
    if minted.is_some() {
        return Credentials { picked: None, over: minted };
    }
    let picked = retry.cloned().or_else(|| match conv {
        Some(c) => pick_key_for(route.provider_id, Some(&primary), c),
        None => pick_key(route.provider_id, Some(&primary)),
    });
    Credentials { picked, over: None }
}

/// Gespräch eines vorbereiteten Requests, wenn sein Prompt lang genug für einen Prompt-Cache ist.
pub fn cached_conv(body: &Value) -> Option<&str> {
    let long = body.get("_lr_pt").and_then(Value::as_f64).is_some_and(|n| n >= CACHE_MIN_TOKENS as f64);
    body.get("_lr_ck").and_then(Value::as_str).filter(|_| long)
}

/// Wie `resolve`, aber immer dasselbe Konto: primärer Key, ohne ihn der erste Pool-Key. Für alles, was beim Anbieter liegen
/// bleibt (Dateien, Vector Stores, Container, Batches, Videos, Responses) – ein anderer Key fände es nicht wieder.
pub async fn resolve_fixed(route: &Route) -> Credentials {
    let (primary, minted) = account(route).await;
    if minted.is_some() || !primary.is_empty() {
        return Credentials { picked: None, over: minted };
    }
    Credentials { picked: crate::provider_keys::first_key(route.provider_id), over: None }
}

/// Header zu `resolve_fixed`.
pub async fn fixed_headers(route: &Route, client_beta: Option<&str>) -> super::upstream::Hdrs {
    let creds = resolve_fixed(route).await;
    super::upstream::route_headers_key(route, client_beta, creds.key())
}

/// Vertex-/Entra-Token vorwärmen; liefert den primären Provider-Key und bei OAuth2 das Token.
async fn account(route: &Route) -> (String, Option<String>) {
    crate::vertex::warm(route.api_key_enc.as_deref()).await;
    crate::azure::warm(route.api_key_enc.as_deref()).await;
    let primary = crate::security::decrypt(route.api_key_enc.as_deref());
    // Ohne Token nie auf den hinterlegten Wert zurückfallen: Das ist die JSON-Konfiguration samt Client-Secret. Mit dem
    // Platzhalter antwortet der Anbieter mit 401, und der Request geht zur nächsten Route.
    let minted = oauth_token(&primary).await.map(|res| {
        res.unwrap_or_else(|e| {
            tracing::warn!("OAuth-Token für {}: {e}", route.pname);
            "oauth-token-unavailable".into()
        })
    });
    (primary, minted)
}

/// Auth-Header für einen Anbieter ohne Route (Passthrough, Modellliste, Verbindungstest) – mit denselben Zugangsdaten wie
/// echte Requests. `dialect` überschreibt den API-Dialekt (Azure bietet OpenAI und Anthropic unter einem Zugang).
pub async fn provider_headers(p: &Row, dialect: Option<&str>) -> super::upstream::Hdrs {
    let route = provider_route(p, dialect);
    let creds = resolve(&route, None, None, None).await;
    super::upstream::route_headers_key(&route, None, creds.key())
}

/// Wie `provider_headers`, aber immer dasselbe Konto (`resolve_fixed`): Dateien, Conversations, native Batches.
pub async fn fixed_provider_headers(p: &Row) -> super::upstream::Hdrs {
    fixed_headers(&provider_route(p, None), None).await
}

/// Schlüssel zu `resolve_fixed` für Verbindungen, die ihre Header selbst bauen (Realtime, Video).
/// Nie Fallback auf das rohe entschlüsselte JSON (Client-Secret!) – Fehler nennt den Anbieter, ohne das Geheimnis.
pub async fn fixed_key(provider_id: i64, api_key_enc: Option<&str>) -> Result<String, String> {
    let route = Route { provider_id, api_key_enc: api_key_enc.map(str::to_string), ..Default::default() };
    match resolve_fixed(&route).await.key() {
        Some(k) if !k.is_empty() => Ok(k.to_string()),
        // Primärer Schlüssel ohne Mint (resolve_fixed lässt over=None, weil route_headers_key die
        // Route selbst liest) – hier explizit, aber NIE das rohe JSON mit Client-Secret zurückgeben.
        _ if !crate::security::decrypt(api_key_enc).trim_start().starts_with('{')
            && !crate::security::decrypt(api_key_enc).is_empty() =>
        {
            Ok(crate::security::decrypt(api_key_enc))
        }
        _ => {
            let pname = crate::db::q1("SELECT name FROM providers WHERE id=?", &[&provider_id])
                .map(|r| r.str("name").to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Provider {provider_id}"));
            Err(format!("Kein Schlüssel für {pname} verfügbar (Zugangsdaten prüfen)"))
        }
    }
}

fn provider_route(p: &Row, dialect: Option<&str>) -> Route {
    let kind = p.str("type").to_string();
    let text = |k: &str| p.opt_str(k).map(str::to_string);
    Route {
        provider_id: p.i64("id"),
        ptype: dialect.unwrap_or(if matches!(kind.as_str(), "azure" | "vertex") { "openai" } else { &kind }).to_string(),
        pkind: kind.clone(),
        pname: p.str("name").to_string(),
        base_url: p.str("base_url").to_string(),
        api_key_enc: text("api_key_enc"),
        extra_headers: text("extra_headers"),
        ..Default::default()
    }
}

/// Provider-Key als JSON mit `token_url`, `client_id`, `client_secret` → Token holen (gecacht). None = normaler Key.
async fn oauth_token(primary: &str) -> Option<Result<String, String>> {
    if !primary.trim_start().starts_with('{') {
        return None;
    }
    let cfg: Value = serde_json::from_str(primary).ok()?;
    let f = |k: &str| cfg.get(k).and_then(Value::as_str);
    Some(oauth_mint::mint_client_credentials(f("token_url")?, f("client_id")?, f("client_secret")?, f("scope").unwrap_or("")).await)
}
