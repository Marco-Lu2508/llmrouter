//! Typisierte Route (Hot Path von routes_for). Spalten = `SELECT r.*` + Join-Felder aus core.py.

use crate::db::{Row, RowExt};
use serde::Serialize;

/// Spalte `or_status` hat INTEGER-Affinität: ganzzahlige Werte als JSON-Ganzzahl ausgeben (Python: `0`, nicht `0.0`).
fn ser_int_if_whole<S: serde::Serializer>(v: &Option<f64>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(f) if f.fract() == 0.0 && f.abs() < 9e15 => s.serialize_i64(*f as i64),
        Some(f) => s.serialize_f64(*f),
        None => s.serialize_none(),
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Route {
    pub route_id: i64,
    pub model_id: i64,
    pub provider_id: i64,
    pub upstream_model: String,
    pub price_in: f64,
    pub price_out: f64,
    pub price_cache_read: Option<f64>,
    pub price_cache_write: Option<f64>,
    pub price_in_long: Option<f64>,
    pub price_out_long: Option<f64>,
    pub price_cache_read_long: Option<f64>,
    pub price_cache_write_long: Option<f64>,
    pub long_threshold: Option<i64>,
    pub price_change_at: Option<f64>,
    pub price_in_next: Option<f64>,
    pub price_out_next: Option<f64>,
    pub price_cache_read_next: Option<f64>,
    pub price_cache_write_next: Option<f64>,
    pub context_length: Option<i64>,
    pub max_output: Option<i64>,
    pub priority: i64,
    /// Gewichtete Verteilung unter gleichwertigen Routen (routes.weight, Default 1).
    pub weight: i64,
    pub enabled: i64,
    pub discount: Option<f64>,
    pub discount_checked: Option<f64>,
    pub or_discount: Option<f64>,
    pub or_batch: Option<String>,
    #[serde(serialize_with = "ser_int_if_whole")]
    pub or_status: Option<f64>,
    pub or_uptime: Option<f64>,
    pub or_fee: Option<f64>,
    pub tier_rates: Option<String>,
    pub implicit_cache: Option<i64>,
    pub quant: Option<String>,
    pub max_prompt: Option<i64>,
    pub max_body: Option<i64>,
    pub max_images: Option<i64>,
    pub no_images: Option<f64>,
    pub params: Option<String>,
    pub reasoning_info: Option<String>,
    pub supported_params: Option<String>,
    pub time_pricing: Option<String>,
    pub batch_api: String,
    pub batch_factor: f64,
    pub ptype: String,
    pub base_url: String,
    pub pname: String,
    /// Roh-Typ des Anbieters (`providers.type`); `ptype` ist bei Azure bereits der Dialekt (openai/anthropic)
    pub pkind: String,
    pub plabel: Option<String>,
    pub mslug: String,
    pub powner: Option<i64>,
    pub ptie: i64,
    pub ppin: i64,
    pub via_id: Option<i64>,
    pub pdc: Option<String>,
    pub pzdr: Option<i64>,
    /// Region des Anbieters (`providers.region`) und wirksame Geo (`routes.geo` vor `providers.geo`), core::geo
    pub pregion: Option<String>,
    pub pgeo: Option<String>,
    /// Zusätzliche Geo-Erfüllungen des Anbieters (`providers.geo_also`, z. B. lokal+EU); beim
    /// Override `routes.geo` wird sie in `routing.rs` geleert (Routen-Geo ersetzt Anbieter-Geo ganz).
    pub pgeo_also: Option<String>,
    /// Strikter No-Fallback des Anbieters (`providers.no_fallback`): nach der ersten Route
    /// dieses Anbieters kein Wechsel auf einen anderen Anbieter (order_routes kürzt).
    pub pno_fb: bool,
    // übrige Spalten aus `SELECT r.*` + Join-Feldern (für Proxy/Sync, die sie aus der Route lesen)
    pub api_key_enc: Option<String>,
    pub extra_headers: Option<String>,
    pub token_field: Option<String>,
    pub stream_usage: Option<i64>,
    /// Gesprächs-Kennung für den Prompt-Cache (`providers.cache_key`): None = automatisch, `off`, `body`, `header:<name>`
    pub cache_key: Option<String>,
    pub kiro_profile_arn: Option<String>,
    pub reasoning_caps: Option<String>,
    pub upstream_api: Option<String>,
    pub media_pricing: Option<String>,
    pub price_key: Option<String>,
    pub time_pricing_route: Option<String>,
    pub sync_off: Option<f64>,
    pub deprecated_at: Option<f64>,
    pub audio_ok: Option<i64>,
    pub replaced_by: Option<String>,
    /// Endpoint, über den ein festgelegter Key diese Route nutzt, und dessen Platz in der Reihenfolge des Keys (0 = zuerst;
    /// ohne Festlegung immer 0). Setzt `proxy::prepare::geo_filter_duties`.
    #[serde(skip)]
    pub ep: Option<std::sync::Arc<crate::core::endpoints::Endpoint>>,
    pub ep_tier: i64,
}

impl Route {
    /// OpenRouter-Gratis-Endpoint (`…:free@tag`): kostet uns nichts, abgerechnet wird der reguläre Preis der Route.
    pub fn is_free(&self) -> bool {
        self.ptype == "openrouter" && crate::openrouter::free::is_free_up(&self.upstream_model)
    }

    /// Aus einer Zeile (z. B. aus ui-Templates oder Tests). Fehlende Spalten → Standardwerte.
    pub fn from_row(r: &Row) -> Route {
        Route {
            route_id: r.i64("route_id").max(r.i64("id")),
            model_id: r.i64("model_id"),
            provider_id: r.i64("provider_id"),
            upstream_model: r.str("upstream_model").to_string(),
            price_in: r.f64("price_in"),
            price_out: r.f64("price_out"),
            price_cache_read: r.opt_f64("price_cache_read"),
            price_cache_write: r.opt_f64("price_cache_write"),
            price_in_long: r.opt_f64("price_in_long"),
            price_out_long: r.opt_f64("price_out_long"),
            price_cache_read_long: r.opt_f64("price_cache_read_long"),
            price_cache_write_long: r.opt_f64("price_cache_write_long"),
            long_threshold: r.opt_i64("long_threshold"),
            price_change_at: r.opt_f64("price_change_at"),
            price_in_next: r.opt_f64("price_in_next"),
            price_out_next: r.opt_f64("price_out_next"),
            price_cache_read_next: r.opt_f64("price_cache_read_next"),
            price_cache_write_next: r.opt_f64("price_cache_write_next"),
            context_length: r.opt_i64("context_length"),
            max_output: r.opt_i64("max_output"),
            priority: r.i64("priority"),
            weight: { let w = r.opt_i64("weight").unwrap_or(1); if w < 1 { 1 } else { w } },
            enabled: r.i64("enabled"),
            discount: r.opt_f64("discount"),
            discount_checked: r.opt_f64("discount_checked"),
            or_discount: r.opt_f64("or_discount"),
            or_batch: r.opt_str("or_batch").map(str::to_string),
            or_status: r.opt_f64("or_status"),
            or_uptime: r.opt_f64("or_uptime"),
            or_fee: r.opt_f64("or_fee"),
            tier_rates: r.opt_str("tier_rates").map(str::to_string),
            implicit_cache: r.opt_i64("implicit_cache"),
            quant: r.opt_str("quant").map(str::to_string),
            max_prompt: r.opt_i64("max_prompt"),
            max_body: r.opt_i64("max_body"),
            max_images: r.opt_i64("max_images"),
            no_images: r.opt_f64("no_images"),
            params: r.opt_str("params").map(str::to_string),
            reasoning_info: r.opt_str("reasoning_info").map(str::to_string),
            supported_params: r.opt_str("msp").or(r.opt_str("supported_params")).map(str::to_string),
            time_pricing: r.opt_str("time_pricing").map(str::to_string),
            batch_api: r.opt_str("batch_api").unwrap_or("local").to_string(),
            batch_factor: r.opt_f64("batch_factor").unwrap_or(1.0),
            ptype: r.opt_str("ptype").unwrap_or("openai").to_string(),
            base_url: r.str("base_url").to_string(),
            pname: r.str("pname").to_string(),
            pkind: r.str("pkind").to_string(),
            plabel: r.opt_str("plabel").map(str::to_string),
            mslug: r.str("mslug").to_string(),
            powner: r.opt_i64("powner"),
            ptie: r.i64("ptie"),
            ppin: r.i64("ppin"),
            via_id: r.opt_i64("via_id"),
            pdc: r.opt_str("pdc").map(str::to_string),
            pzdr: r.opt_i64("pzdr"),
            pregion: r.opt_str("pregion").filter(|s| !s.is_empty()).map(str::to_string),
            pgeo: r.opt_str("pgeo").filter(|s| !s.is_empty()).map(str::to_string),
            pgeo_also: r.opt_str("pgeo_also").filter(|s| !s.is_empty()).map(str::to_string),
            pno_fb: r.opt_i64("pno_fb").unwrap_or(0) != 0
                || r.opt_i64("no_fallback").unwrap_or(0) != 0,
            api_key_enc: r.opt_str("api_key_enc").map(str::to_string),
            extra_headers: r.opt_str("extra_headers").map(str::to_string),
            token_field: r.opt_str("token_field").map(str::to_string),
            stream_usage: r.opt_i64("stream_usage"),
            cache_key: r.opt_str("cache_key").filter(|s| !s.is_empty()).map(str::to_string),
            kiro_profile_arn: r.opt_str("kiro_profile_arn").map(str::to_string),
            reasoning_caps: r.opt_str("reasoning_caps").map(str::to_string),
            upstream_api: r.opt_str("upstream_api").or(crate::vertex::responses_only(r.str("base_url")).then_some("responses")).map(str::to_string),
            media_pricing: r.opt_str("media_pricing").map(str::to_string),
            price_key: r.opt_str("price_key").map(str::to_string),
            time_pricing_route: r.opt_str("time_pricing_route").map(str::to_string),
            sync_off: r.opt_f64("sync_off"),
            deprecated_at: r.opt_f64("deprecated_at"),
            audio_ok: r.opt_i64("audio_ok"),
            replaced_by: r.opt_str("replaced_by").map(str::to_string),
            ep: None,
            ep_tier: 0,
        }
    }

    /// Tier-Tabelle als JSON (SQL speichert Text). Ungültiges JSON → None (wie Python `_rv`).
    pub fn tier_rates_json(&self) -> Option<serde_json::Value> {
        self.tier_rates.as_deref().and_then(|s| serde_json::from_str(s).ok())
    }

    /// Hat die Route einen Tier-Eintrag `"_only"` (nur über Fast/Flex/Batch-Endpoint erreichbar)?
    pub fn only_tier(&self) -> Option<String> {
        self.tier_rates_json()?.get("_only")?.as_str().map(str::to_string)
    }

    /// Python: `'"_only"' in str(tier_rates or "")` – Textsuche, nicht JSON-Parse.
    pub fn has_only(&self) -> bool {
        self.tier_rates.as_deref().is_some_and(|t| t.contains("\"_only\""))
    }

    /// Python `batch_only`: `'"_only": "batch"' in str(tier_rates or "")` (Python-json-Schreibweise mit Leerzeichen).
    pub fn batch_only(&self) -> bool {
        self.tier_rates.as_deref().is_some_and(|t| t.contains("\"_only\": \"batch\""))
    }
}
