//! Deployment-Import über ARM (Control-Plane) + Retail-Preise je Deployment-Typ.
//! Nur `provisioningState == "Succeeded"`. `sku.name` → Geo der Route:
//! `Global*` → global, `DataZone*` → Zone der Resource-Region, `Standard`/regional →
//! `geo_of_region(location)`. PTU (Provisioned) und DeveloperTier werden NICHT
//! automatisch bepreist (übersprungen – manuell anlegen geht immer).
use std::time::Duration;

use serde_json::{Value, json};

use super::creds::Creds;
use super::prices::{MeterScope, price_table_via};
use super::token::{self, UrlMap};

pub const ARM_API_VERSION: &str = "2025-06-01";

fn arm_url(sub: &str, rg: &str, acc: &str) -> String {
    // N5: Segmente escapen – Werte aus dem Entra-JSON dürfen den ARM-Pfad nicht verschieben.
    format!(
        "https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.CognitiveServices/accounts/{}/deployments?api-version={ARM_API_VERSION}",
        seg(sub),
        seg(rg),
        seg(acc)
    )
}

/// Einzelnes URL-Segment percent-encodieren (wie `urlenc` in token.rs, `%2F`/`%2E` eingeschlossen).
fn seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    if out.is_empty() { "%20".to_string() } else { out }
}

/// Deployment-Typ (`sku.name`) + Resource-Region → Geo der Route.
pub fn sku_geo(sku: &str, resource_region: &str) -> String {
    let s = sku.to_ascii_lowercase();
    if s.starts_with("global") {
        "global".to_string()
    } else if s.starts_with("datazone") {
        crate::core::geo::geo_of_region(resource_region).to_string()
    } else {
        // Standard / ProvisionedManaged (regional) → Region selbst
        crate::core::geo::geo_of_region(resource_region).to_string()
    }
}

/// Preisscope aus `sku.name`: Global / DataZone / Regional.
fn sku_scope(sku: &str) -> MeterScope {
    let s = sku.to_ascii_lowercase();
    if s.starts_with("global") {
        MeterScope::Global
    } else if s.starts_with("datazone") {
        MeterScope::DataZone
    } else {
        MeterScope::Regional
    }
}

fn is_ptu_or_dev(sku: &str) -> bool {
    let s = sku.to_ascii_lowercase();
    s.contains("provisioned") || s.contains("developer")
}

fn is_batch_sku(sku: &str) -> bool {
    sku.to_ascii_lowercase().contains("batch")
}

/// ARM-Token (mit Scope management) vorwärmen – für den Import-Pfad.
pub async fn warm_arm_scope(c: &Creds) {
    let _ = token::token(c, token::SCOPE_ARM).await;
}

/// Slug-Vorschlag aus `model.format/name/version` (Format-Autor), NIE der Deployment-Name.
fn guess_slug(format: &str, model_name: &str, _version: &str) -> Option<String> {
    let fmt_lower = format.trim().to_ascii_lowercase();
    let author = fmt_lower.as_str();
    // „gpt 4o“ → openai/gpt-4o (Versionsdatum NICHT anhängen – resolve_model findet per norm();
    // ein Datum im Slug wäre nie der kanonische Slug).
    let tail = model_name.trim().to_lowercase().replace(' ', "-");
    crate::core::models::clean_slug(Some(&format!("{author}/{tail}")))
}

/// Deployment-Liste (ARM) → Import-Items im Bedrock-Shape (`id`=Deployment-Name, `name`=Modell,
/// `match_id`=Slug-Vorschlag, `pin/pout/pcr/own/price_key`, plus `sku`/`geo`/`price_source`/`price_reason`).
pub async fn list_deployments(client: &reqwest::Client, creds_plain: &str, region: &str) -> (Vec<Value>, Option<String>) {
    list_deployments_via(client, creds_plain, region, &|u: &str| u.to_string()).await
}

/// Aktive Region eines Azure-Providers für Preise/Geo (`providers.region`).
pub fn provider_region(p: &crate::db::Row) -> String {
    use crate::db::RowExt;
    p.opt_str("region").filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| "germanywestcentral".to_string())
}

/// Wie `list_deployments`, mit URL-Umschreiber + Region (Resource-Region für Geo/Preise).
pub async fn list_deployments_via(
    client: &reqwest::Client,
    creds_plain: &str,
    region: &str,
    map: UrlMap<'_>,
) -> (Vec<Value>, Option<String>) {
    let c = Creds::parse(creds_plain);
    let Some(arm) = c.arm().cloned() else {
        return (vec![], Some("Keine ARM-Daten (subscription_id/resource_group/account_name fehlen) – Deployments manuell als Route anlegen".into()));
    };
    let tok = match token::token_via(&c, token::SCOPE_ARM, map).await {
        Ok(t) => t,
        Err(e) => return (vec![], Some(format!("Entra-Token (ARM): {e}"))),
    };
    let url = map(&arm_url(&arm.subscription_id, &arm.resource_group, &arm.account_name));
    let r = client.get(&url).bearer_auth(&tok).timeout(Duration::from_secs(30)).send().await;
    let resp = match r {
        Ok(r) => r,
        Err(e) => return (vec![], Some(format!("RequestError: {e}"))),
    };
    let status = resp.status().as_u16();
    let text = String::from_utf8_lossy(&crate::proxy::util::read_limited(resp, 8 * 1024 * 1024).await.unwrap_or_default()).into_owned();
    if status >= 400 {
        return (vec![], Some(format!("HTTP {status}: {}", text.chars().take(300).collect::<String>())));
    }
    let doc: Value = serde_json::from_str(&text).unwrap_or(json!({}));
    let Some(list) = doc.get("value").and_then(Value::as_array) else {
        return (vec![], Some("ARM-Antwort ohne value-Liste".into()));
    };
    // Region für Preise/Geo: explizit übergeben, sonst aus dem Provider (region-Spalte) im Aufrufer.
    let table = price_table_via(client, region, map).await;
    let mut items = Vec::new();
    for d in list {
        let name = d.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        let props = d.get("properties").cloned().unwrap_or(json!({}));
        if props.get("provisioningState").and_then(Value::as_str) != Some("Succeeded") {
            continue;
        }
        let sku = d.get("sku").and_then(|s| s.get("name")).and_then(Value::as_str).unwrap_or("Standard").to_string();
        if is_ptu_or_dev(&sku) {
            continue; // PTU/Developer: nicht automatisch bepreisen
        }
        let model = props.get("model").cloned().unwrap_or(json!({}));
        let format = model.get("format").and_then(Value::as_str).unwrap_or("OpenAI").to_string();
        let mname = model.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let mver = model.get("version").and_then(Value::as_str).unwrap_or("").to_string();
        let geo = sku_geo(&sku, region);
        let scope = sku_scope(&sku);
        let batch = is_batch_sku(&sku);
        let (prices, reason) = match crate::azure::prices::prices_for_batch(&table, &mname, scope.clone(), batch) {
            Some(c) => (Some(c), None),
            None => {
                // Claude-Foundry: keine Retail-Meter → eigener Grund (Import zeigt „manuell setzen“).
                let r = if format.eq_ignore_ascii_case("anthropic") || mname.to_ascii_lowercase().contains("claude") {
                    Some("Claude ohne Retail-Meter".to_string())
                } else {
                    None
                };
                (None, r)
            }
        };
        let guess = guess_slug(&format, &mname, &mver);
        // Katalog-Treffer bevorzugen (resolve_model über Slug/Version), sonst Vorschlag anzeigen.
        let match_id = guess
            .as_ref()
            .filter(|g| crate::core::models::resolve_model(g).is_some())
            .map(|g| json!(g.clone()))
            .unwrap_or(Value::Null);
        let (pin, pout, pcr, own) = match &prices {
            Some(p) => (
                json!(p.entry().get("input")),
                json!(p.entry().get("output")),
                json!(p.entry().get("cache_read")),
                p.route_json(),
            ),
            None => (Value::Null, Value::Null, Value::Null, Value::Null),
        };
        let price_reason = if prices.is_none() {
            match reason.as_deref() {
                Some(r) if r.contains("Claude") || format.eq_ignore_ascii_case("anthropic") => {
                    "kein automatischer Preis – manuell setzen".to_string()
                }
                _ => "kein Preis gefunden".to_string(),
            }
        } else {
            String::new()
        };
        items.push(json!({
            "id": name,
            "name": if mname.is_empty() { name.clone() } else { mname.clone() },
            "ctx": Value::Null,
            "caps": Value::Null,
            "desc": Value::Null,
            "tags": Value::Null,
            "discount": Value::Null,
            "kind": "chat",
            "match_id": match_id,
            "max_out": Value::Null,
            "modalities": "text",
            "pin": pin,
            "pout": pout,
            "pcr": pcr,
            "own": if prices.is_some() { own } else { Value::Null },
            "price_key": prices.as_ref().and_then(|p| p.price_key.clone()).map(Value::String).unwrap_or(Value::Null),
            "sku": sku,
            "geo": geo,
            "price_source": if prices.is_some() { "Retail-API" } else { "manuell" },
            "price_reason": price_reason,
            "format": format,
            "upstream_api": if format.eq_ignore_ascii_case("anthropic") { "azure-anthropic" } else if batch { "azure-batch-openai" } else { "azure-openai" },
        }));
    }
    (items, None)
}
