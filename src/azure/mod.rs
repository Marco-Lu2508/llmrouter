//! Azure / Microsoft Foundry als Anbieter (`type="azure"`).
//!
//! Datenebene: Foundry-Resource (`…services.ai.azure.com`) oder Azure-OpenAI-Resource
//! (`…openai.azure.com`) – `base_url` ist der Host OHNE Pfad. Dialekt je Route:
//! OpenAI-Familien über `…/openai/v1`, Claude über `…/anthropic/v1/messages`.
//! `model` ist immer der Deployment-Name (frei gewählt, ≠ Modell-ID).
//!
//! Auth an der Form des (entschlüsselten) Keys erkannt:
//! - reiner Key → OpenAI-Dialekt `api-key:`, Anthropic-Dialekt `x-api-key:` (nie Bearer-mit-Key an Messages)
//! - Entra-JSON `{tenant_id, client_id, client_secret, subscription_id?, resource_group?, account_name?}`
//!   → Client-Credentials, Token-Cache (5 min Puffer), Scopes Datenebene `https://ai.azure.com/.default`
//!   und ARM `https://management.azure.com/.default`, nach 401 einmal frisches Token (in attempt.rs).
//!
//! Import: Deployments nur über ARM (Control-Plane), Preise über die öffentliche Retail-Prices-API.
//! Kein Preis → nicht importieren (nie 0 $). PTU/Developer nicht automatisch bepreist.
pub mod creds;
pub mod deployments;
pub mod prices;
pub mod token;

pub use creds::{ArmTarget, Creds};
pub use deployments::{list_deployments, list_deployments_via, sku_geo, warm_arm_scope};
pub use prices::{MeterScope, sync_prices, sync_prices_via};
pub use token::{UrlMap, bearer_sync, invalidate, token_via, warm};

/// Test-Umschreibungen aller festen Azure-Hosts (Login, ARM, Retail) auf einen Fake-Server.
/// Produktion: Identität. Die Datenebene läuft direkt über `base_url` auf 127.0.0.1.
pub fn redirect(u: &str, base: &str) -> String {
    let b = base.trim_end_matches('/');
    u.replace("https://login.microsoftonline.com", b)
        .replace("https://management.azure.com", b)
        .replace("https://prices.azure.com", b)
}

/// Test-Haken: löscht Token- und Preis-Caches (Tests teilen einen Prozess).
pub fn clear_caches() {
    token::clear();
    prices::clear();
}

/// Ist der Host eine Azure-Foundry-/Azure-OpenAI-Resource?
/// N3: Host exakt parsen (`net::base_host_is`) – `https://x.services.ai.azure.com.evil.example`
/// oder ein Pfad mit dem Suffix sind KEINE Azure-Hosts. Loopback-Fake-Hosts der Tests bleiben
/// separat erlaubt (Admin-Formular/Test-Umgebung), sind aber keine echten Azure-Hosts.
pub fn is_azure_host(base_url: &str) -> bool {
    crate::net::public::base_host_is(base_url, "services.ai.azure.com") || crate::net::public::base_host_is(base_url, "openai.azure.com")
}

/// Darf an diese Basis ein Azure-Secret (Key/Entra-Token)? Echte Azure-Hosts oder Loopback-Fake
/// (Tests/lokale Entwicklung). Alles andere ist fail-closed: keine Secrets an fremde Hosts.
pub fn azure_secret_ok(base_url: &str) -> bool {
    if is_azure_host(base_url) {
        return true;
    }
    cfg!(debug_assertions) && crate::net::public::host_of(base_url).is_some_and(|h| crate::net::public::is_loopback_host(&h))
}

/// Dialekt einer Route: `anthropic` (Messages) oder `openai` (Chat/Responses/Embeddings).
/// Die PTYPE_SQL/BASE_SQL-Zweige in `core::routing` lösen das per SQL auf (mod.ts in
/// `azure_dialect`); hier die Rust-Seite für Header/Payload-Pfade.
pub fn dialect_of(route: &crate::core::Route) -> &'static str {
    if route.ptype == "anthropic" { "anthropic" } else { "openai" }
}

/// Azure-Route? (Provider-Typ azure – der SQL-Zweig setzt ptype auf openai/anthropic;
/// Marker über `upstream_api`-Werte `azure-openai`/`azure-anthropic`/`azure-batch-openai`.)
pub fn is_azure_route(route: &crate::core::Route) -> bool {
    matches!(route.upstream_api.as_deref(), Some("azure-openai") | Some("azure-anthropic") | Some("azure-batch-openai") | Some("azure-responses"))
        || route.ptype == "azure"
        || route.pkind == "azure" // manuell angelegte Route ohne Marker
}

/// Pfad-Suffix der Datenebene (ohne Host), je Dialekt.
pub fn data_path(dialect: &str, endpoint: &str) -> &'static str {
    match (dialect, endpoint) {
        ("anthropic", _) => "/anthropic/v1/messages",
        (_, "embeddings") => "/openai/v1/embeddings",
        (_, "responses") => "/openai/v1/responses",
        _ => "/openai/v1/chat/completions",
    }
}

/// Das echte Modell einer Route. Bei Azure steht in `upstream_model` nur der frei gewählte Deployment-Name, dort zählt
/// der Slug („openai/gpt-6.2-sol“ → „gpt-6.2-sol“).
pub fn real_model(route: &crate::core::Route) -> String {
    let name = if is_azure_route(route) && !route.mslug.is_empty() { route.mslug.rsplit('/').next().unwrap_or("") } else { route.upstream_model.as_str() };
    name.to_lowercase()
}

/// GPT, o-Serie oder Codex auf Azure: gleiche Regeln wie bei OpenAI selbst.
pub fn is_openai_model(route: &crate::core::Route) -> bool {
    let m = real_model(route);
    is_azure_route(route) && route.ptype == "openai" && !m.starts_with("gpt-oss") && ["gpt-", "o1", "o3", "o4", "codex"].iter().any(|p| m.starts_with(p))
}

/// Azure-Header für eine Route (der EINZIGE Hook in `proxy/upstream.rs`).
/// - OpenAI-Dialekt + Key: `api-key:`; + Entra: `Authorization: Bearer <token>`
/// - Anthropic-Dialekt + Key: `x-api-key:` (+ `anthropic-version`); + Entra: Bearer + Version
///   Nie `Authorization: Bearer <api-key>` an Messages.
pub fn azure_headers(route: &crate::core::Route) -> Vec<(String, String)> {
    // N3: Keine Secrets an Nicht-Azure-Hosts (Altbestand/falsche Admin-Eingabe) – fail-closed.
    // Loopback-Fakes der Tests bleiben erlaubt (exakter Host).
    if !azure_secret_ok(&route.base_url) {
        tracing::warn!("Azure-Route {}: Host '{}' ist kein Azure-Host – keine Secrets gesendet", route.route_id, route.base_url);
        return vec![("content-type".into(), "application/json".into())];
    }
    let creds = Creds::from_route(route);
    let mut h: Vec<(String, String)> = vec![("content-type".into(), "application/json".into())];
    let anthropic = route.ptype == "anthropic" || route.upstream_api.as_deref() == Some("azure-anthropic");
    match &creds {
        Creds::Key(k) if !k.is_empty() => {
            if anthropic {
                h.push(("anthropic-version".into(), "2023-06-01".into()));
                h.push(("x-api-key".into(), k.clone()));
            } else {
                h.push(("api-key".into(), k.clone()));
            }
        }
        entra @ Creds::Entra { .. } => {
            let tok = crate::azure::token::bearer_sync(entra, crate::azure::token::SCOPE_DATA).unwrap_or_else(|e| {
                tracing::warn!("Azure-Entra-Token: {e}");
                String::new()
            });
            if anthropic {
                h.push(("anthropic-version".into(), "2023-06-01".into()));
            }
            if !tok.is_empty() {
                h.push(("authorization".into(), format!("Bearer {tok}")));
            }
        }
        _ => {}
    }
    h
}

/// Azure-Header für eine Provider-Zeile (Import/Diagnose): provider-Dialekt openai.
pub fn azure_provider_headers(p: &crate::db::Row) -> Vec<(String, String)> {
    use crate::db::RowExt;
    // N3: Auch hier keine Secrets an Nicht-Azure-Hosts.
    if !azure_secret_ok(p.str("base_url")) {
        return vec![("content-type".into(), "application/json".into())];
    }
    let creds = Creds::from_provider(p);
    let mut h: Vec<(String, String)> = vec![("content-type".into(), "application/json".into())];
    match &creds {
        Creds::Key(k) if !k.is_empty() => {
            h.push(("api-key".into(), k.clone()));
        }
        entra @ Creds::Entra { .. } => {
            if let Ok(tok) = crate::azure::token::bearer_sync(entra, crate::azure::token::SCOPE_DATA)
                && !tok.is_empty()
            {
                h.push(("authorization".into(), format!("Bearer {tok}")));
            }
        }
        _ => {}
    }
    let _ = p.str("type");
    h
}
