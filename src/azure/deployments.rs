//! Deployment-Import über ARM (Control-Plane) + Retail-Preise je Deployment-Typ.
//! Nur `provisioningState == "Succeeded"`. `sku.name` → Geo der Route:
//! `Global*` → global, `DataZone*` → Zone der Resource-Region, `Standard`/regional →
//! `geo_of_region(location)`. PTU (Provisioned) und DeveloperTier werden NICHT
//! automatisch bepreist (übersprungen – manuell anlegen geht immer).
use std::time::Duration;

use serde_json::{Value, json};

use super::creds::Creds;
use super::prices::{MeterScope, price_table_via, prices_for};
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

/// Slug-Vorschlag aus `model.format/name` (Format = Hersteller), NIE der Deployment-Name.
fn guess_slug(format: &str, model_name: &str) -> Option<String> {
    let fmt_lower = format.trim().to_ascii_lowercase().replace(' ', "");
    let author = match fmt_lower.as_str() {
        "xai" => "x-ai",
        "meta" => "meta-llama",
        a => a,
    };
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

/// Region des Anbieters. Fehlt sie, kommt sie aus der Azure-Resource und wird gespeichert; None = unbekannt.
/// Nie raten: Eine falsche Region machte aus einem US-Deployment ein EU-Deployment.
pub async fn provider_region(client: &reqwest::Client, p: &crate::db::Row, creds_plain: &str) -> Option<String> {
    use crate::db::RowExt;
    if let Some(r) = p.opt_str("region").map(str::trim).filter(|s| !s.is_empty()) {
        return Some(r.to_string());
    }
    let r = resource_region(client, creds_plain, &|u: &str| u.to_string()).await?;
    crate::db::ex("UPDATE providers SET region=?, geo=COALESCE(NULLIF(geo,''), ?) WHERE id=?", &[&r, &crate::core::geo::geo_of_region(&r), &p.i64("id")]);
    Some(r)
}

/// `location` der Resource über ARM.
pub async fn resource_region(client: &reqwest::Client, creds_plain: &str, map: UrlMap<'_>) -> Option<String> {
    let c = Creds::parse(creds_plain);
    let arm = c.arm()?.clone();
    let tok = token::token_via(&c, token::SCOPE_ARM, map).await.ok()?;
    let url = arm_url(&arm.subscription_id, &arm.resource_group, &arm.account_name).replace("/deployments?", "?");
    let r = client.get(map(&url)).bearer_auth(&tok).timeout(Duration::from_secs(30)).send().await.ok()?;
    let b = crate::proxy::util::read_limited(r, 1024 * 1024).await.ok()?;
    let loc = serde_json::from_slice::<Value>(&b).ok()?.get("location")?.as_str()?.to_lowercase().replace(' ', "");
    (!loc.is_empty() && loc.len() < 40 && loc.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(loc)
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
        let claude = format.eq_ignore_ascii_case("anthropic") || mname.to_ascii_lowercase().contains("claude");
        let embed = mname.to_ascii_lowercase().contains("embed");
        let prices = if claude { None } else { prices_for(&table, &mname, &mver, scope, batch) };
        let guess = guess_slug(&format, &mname);
        // Katalog-Treffer bevorzugen (resolve_model über Slug/Version), sonst Vorschlag anzeigen.
        let match_id = guess
            .as_ref()
            .filter(|g| crate::core::models::resolve_model(g).is_some())
            .map(|g| json!(g.clone()))
            .unwrap_or(Value::Null);
        // Claude rechnet Azure zu Anthropics Listenpreis ab (claude-models-billing), in der Data Zone US 10 % darüber.
        let catalog_factor = claude.then_some(if scope == MeterScope::Global { 1.0 } else { 1.1 });
        let (price_source, price_reason) = match (&prices, claude) {
            (Some(_), _) => ("Retail-API", ""),
            (None, true) => ("Anthropic", "Claude steht nicht in Azures Preisliste, es gilt Anthropics Listenpreis"),
            (None, false) if table.is_empty() => ("manuell", "Azure-Preisliste gerade nicht abrufbar – später erneut versuchen"),
            (None, false) => ("manuell", "kein Preis gefunden – bitte eintragen"),
        };
        items.push(json!({
            "id": name,
            "name": if mname.is_empty() { name.clone() } else { mname.clone() },
            "ctx": Value::Null,
            "caps": Value::Null,
            "desc": Value::Null,
            "tags": Value::Null,
            "discount": Value::Null,
            "kind": if embed { "embed" } else { "chat" },
            "match_id": match_id,
            "model_id": guess,
            "catalog_factor": catalog_factor,
            "max_out": Value::Null,
            "modalities": "text",
            "pin": prices.as_ref().and_then(|p| p.get("input")),
            "pout": prices.as_ref().and_then(|p| p.get("output")),
            "pcr": prices.as_ref().and_then(|p| p.get("cache_read")),
            "own": prices.as_ref().map(|p| p.route_json()),
            "price_key": prices.as_ref().and_then(|p| p.price_key.clone()).map(Value::String).unwrap_or(Value::Null),
            "sku": sku,
            "geo": if geo.is_empty() { Value::Null } else { json!(geo) },
            "price_source": price_source,
            "price_reason": price_reason,
            "format": format,
            "upstream_api": if claude { "azure-anthropic" } else if batch { "azure-batch-openai" } else { "azure-openai" },
        }));
    }
    (items, None)
}
