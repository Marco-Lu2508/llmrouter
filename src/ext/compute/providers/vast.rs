//! Vast.ai-Treiber: Angebote suchen, Instanz mieten, stoppen/zerstören, Liste mit Labels.
//!
//! Quelle: mitgelieferte Doku (`vast/`) plus die von der Doku verlinkte OpenAPI
//! `https://docs.vast.ai/api-reference/openapi.yaml` und der REST-Leitfaden „API Hello World“.
//! Basis `https://console.vast.ai`, Bearer-Key. Wege:
//! - Angebote: `POST /api/v0/bundles/` mit Filter-Objekt `{verified:{eq:true}, rentable:{eq:true},
//!   gpu_name:{eq:"RTX 4090"}, num_gpus:{eq:1}, dph_total:{lte:…}, gpu_ram:{gte:…}, geolocation:{in:[…]},
//!   order:[["dlperf_per_dphtotal","desc"]], type:"on-demand", limit}` → `{offers: [{id, gpu_name, dph_total,
//!   dph_base, storage_cost, inet_up_cost, inet_down_cost, gpu_ram, geolocation, rentable, ...}]}`.
//! - Start: `PUT /api/v0/asks/{offer_id}/` mit `{image, disk, label, onstart, args, env, target_state:"running"}`
//!   → `{success, new_contract}` (die Vertrags-ID ist die Instanz-ID).
//! - Lesen: `GET /api/v0/instances/{id}/` → `{instances: {actual_status, label, gpu_name, dph_total, ...}}`;
//!   Liste: `GET /api/v1/instances/` (paginiert, `limit`/`after_token`) → `{instances: […], next_token}`.
//! - Stopp: `DELETE /api/v0/instances/{id}/` (**Destroy**): Ein bloßer `state: stopped` behält die Platte und
//!   der Anbieter berechnet sie weiter – erst Destroy beendet alle Kosten (Doku „API Hello World“).
//! - Ports: `-p`-Angaben laufen über `env` im Docker-Format bzw. die Vorlage; die öffentliche Adresse steht in
//!   `public_ipaddr` + `ports` (externe Ports) bzw. `ssh_host`/`ssh_port`. Für HTTP-Dienste bauen wir daraus
//!   `http://<public_ipaddr>:<externer Port>` – nur, wenn der Port in `ports` bekannt ist; sonst kein Endpunkt
//!   (der Health-Check des Proxies entscheidet). `actual_status`: null|loading|running|stopped|frozen|exited|rebooting|unknown|offline.
//! - Marke: `label = lr-cmp-<code>`. Preise: `dph_total` (GPU+Platte), `storage_cost` ($/GB/Monat → /720 je Stunde),
//!   Verkehr: `inet_up_cost`/`inet_down_cost` ($/GB) – wir buchen den größeren der beiden (Anzeige: Fallback).

use serde_json::{Value, json};

use super::super::driver::{Driver, DriverError, Fut, FutOpt, InstanceInfo, InstState, Offer, StartSpec, Started};
use super::super::http;
use super::Creds;

pub struct VastDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
}

impl VastDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        VastDriver { creds, client }
    }
    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.creds.base.trim_end_matches('/'))
    }
    fn info(&self, v: &Value) -> InstanceInfo {
        let raw = http::sget(v, "actual_status");
        let state = vast_state(raw.as_str());
        let storage_h = http::fget(v, "storage_cost").map(|c| c / 720.0);
        let traffic = [http::fget(v, "inet_up_cost"), http::fget(v, "inet_down_cost")].into_iter().flatten().fold(0.0f64, f64::max);
        InstanceInfo {
            upstream_id: v.get("id").map(|x| match x { Value::Number(n) => n.to_string(), Value::String(s) => s.clone(), _ => String::new() }).unwrap_or_default(),
            state,
            mark: http::sget(v, "label"),
            price_per_hour: http::fget(v, "dph_total"),
            storage_per_hour: storage_h,
            traffic_per_gb: if traffic > 0.0 { Some(traffic) } else { None },
            gpu_name: http::sget(v, "gpu_name"),
            started_at: http::fget(v, "start_date"),
            raw_status: raw,
        }
    }
    fn unwrap_list(&self, v: &Value) -> Vec<Value> {
        if let Some(a) = v.get("instances").and_then(Value::as_array) {
            return a.clone();
        }
        if let Some(a) = v.get("offers").and_then(Value::as_array) {
            return a.clone();
        }
        Vec::new()
    }
}

/// Vast-`actual_status` → einheitlicher Zustand (Werte aus Doku/OpenAPI).
pub fn vast_state(s: &str) -> InstState {
    match s {
        "running" => InstState::Running,
        "loading" => InstState::Starting,
        "stopped" | "frozen" => InstState::Stopped,
        "exited" => InstState::Exited,
        "offline" | "unknown" => InstState::Error,
        _ => InstState::Provisioning, // null = wird bereitgestellt
    }
}

impl Driver for VastDriver {
    fn name(&self) -> &'static str {
        "vast"
    }

    fn offers<'a>(&'a self, gpu: &'a str, region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            let mut q = json!({
                "verified": {"eq": true},
                "rentable": {"eq": true},
                "num_gpus": {"eq": 1},
                "order": [["dlperf_per_dphtotal", "desc"]],
                "type": "on-demand",
                "limit": 25,
            });
            if !gpu.is_empty() {
                q["gpu_name"] = json!({"eq": gpu});
            }
            if max_price > 0.0 {
                q["dph_total"] = json!({"lte": max_price});
            }
            if !region.is_empty() {
                q["geolocation"] = json!({"in": [region]});
            }
            let url = self.url("api/v0/bundles/");
            let (_st, v) = http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&q), self.timeout()).await?;
            let arr = self.unwrap_list(&v);
            let mut out = Vec::new();
            for (i, o) in arr.iter().enumerate() {
                let p = http::fget(o, "dph_total").unwrap_or(0.0);
                if p <= 0.0 || (max_price > 0.0 && p > max_price) {
                    continue;
                }
                let traffic = [http::fget(o, "inet_up_cost"), http::fget(o, "inet_down_cost")].into_iter().flatten().fold(0.0f64, f64::max);
                out.push(Offer {
                    gpu: o.get("id").map(|x| match x { Value::Number(n) => n.to_string(), Value::String(s) => s.clone(), _ => String::new() }).unwrap_or_default(),
                    label: http::sget(o, "gpu_name"),
                    price_per_hour: p,
                    storage_per_hour: http::fget(o, "storage_cost").map(|c| c / 720.0).unwrap_or(0.0),
                    traffic_per_gb: traffic,
                    region: http::sget(o, "geolocation"),
                    vram_gb: http::fget(o, "gpu_ram").map(|m| m / 1024.0),
                    rank: i as i64,
                });
            }
            out.sort_by(|a, b| a.price_per_hour.partial_cmp(&b.price_per_hour).unwrap_or(std::cmp::Ordering::Equal).then(a.rank.cmp(&b.rank)));
            Ok(out)
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            // Die Vorlage nennt die GPU; das Angebot (Offer-ID) wird frisch gesucht – nie eine freie Offer-ID vom Nutzer.
            let offers = self.offers(&spec.gpu, &spec.region, spec.max_price_per_hour).await?;
            let offer = offers.first().ok_or_else(|| DriverError::new("client", "Kein verfügbares Vast-Angebot für diese Vorlage"))?;
            let offer_id = http::checked_id(&offer.gpu)?;
            let mut body = json!({
                "image": spec.image,
                "disk": spec.disk_gb.max(1.0),
                "label": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark),
                "target_state": "running",
                "cancel_unavail": true,
            });
            if !spec.command.is_empty() {
                body["args"] = json!([spec.command]);
            }
            let mut env_parts: Vec<String> = spec.env.iter().map(|(k, v)| format!("-e {k}={v}")).collect();
            for p in &spec.ports {
                env_parts.push(format!("-p {p}:{p}"));
            }
            if !env_parts.is_empty() {
                body["env"] = json!(env_parts.join(" "));
            }
            let onstart = spec.env.get("LR_ONSTART").cloned().unwrap_or_default();
            if !onstart.is_empty() {
                body["onstart"] = json!(onstart);
            }
            let url = self.url(&format!("api/v0/asks/{offer_id}/"));
            match http::call(&self.client, reqwest::Method::PUT, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok((_st, v)) => {
                    let id = v.get("new_contract").map(|x| match x { Value::Number(n) => n.to_string(), Value::String(s) => s.clone(), _ => String::new() }).unwrap_or_default();
                    if id.is_empty() || v.get("success").and_then(Value::as_bool) == Some(false) {
                        return Err(DriverError::new("bad_response", "Vast-Start ohne Vertrags-ID"));
                    }
                    Ok(Started { upstream_id: http::checked_id(&id)?, price_per_hour: Some(offer.price_per_hour), storage_per_hour: Some(offer.storage_per_hour), traffic_per_gb: Some(offer.traffic_per_gb), unknown: false, ruleset_id: String::new() })
                }
                Err(e) if e.ambiguous => Ok(Started { upstream_id: String::new(), price_per_hour: Some(offer.price_per_hour), storage_per_hour: Some(offer.storage_per_hour), traffic_per_gb: Some(offer.traffic_per_gb), unknown: true, ruleset_id: String::new() }),
                Err(e) => Err(e),
            }
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("api/v0/instances/{id}/"));
            match http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok((_st, v)) => {
                    let inner = v.get("instances").cloned().unwrap_or(v);
                    let mut info = self.info(&inner);
                    if info.upstream_id.is_empty() {
                        info.upstream_id = id;
                    }
                    Ok(info)
                }
                // Nach Destroy existiert die Instanz nicht mehr → terminal (kein Fehler, Abrechnung endet).
                Err(e) if e.status == Some(404) => Ok(InstanceInfo {
                    upstream_id: id,
                    state: InstState::Exited,
                    mark: String::new(),
                    price_per_hour: None,
                    storage_per_hour: None,
                    traffic_per_gb: None,
                    gpu_name: String::new(),
                    started_at: None,
                    raw_status: "destroyed".to_string(),
                }),
                Err(e) => Err(e),
            }
        })
    }

    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            // Destroy beendet GPU- UND Plattenkosten (Stop behielte die Platte, Doku).
            let url = self.url(&format!("api/v0/instances/{id}/"));
            match http::call(&self.client, reqwest::Method::DELETE, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok(_) => Ok(()),
                Err(e) if e.status == Some(404) => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let mut token: Option<String> = None;
            for _ in 0..10 {
                let mut url = self.url("api/v1/instances/?limit=25");
                if let Some(t) = &token {
                    url.push_str(&format!("&after_token={t}"));
                }
                let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
                let arr = self.unwrap_list(&v);
                for it in &arr {
                    out.push(self.info(it));
                }
                token = v.get("next_token").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty());
                if token.is_none() {
                    break;
                }
            }
            Ok(out)
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move {
            let port = *spec.ports.first()?;
            let id = http::checked_id(&info.upstream_id).ok()?;
            let url = self.url(&format!("api/v0/instances/{id}/"));
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await.ok()?;
            let inner = v.get("instances").cloned().unwrap_or(v);
            let ip = http::sget(&inner, "public_ipaddr");
            if ip.is_empty() {
                // Kein direktes IP-Feld: über den SSH-Host kann kein HTTP-Dienst gebaut werden → ehrlich None.
                return None;
            }
            // Ports ist die Liste der zusätzlich freigegebenen internen Ports; die externe Zuordnung hängt
            // von `ports` des Anbieters ab. Ohne eindeutige Zuordnung raten wir nicht – wir nutzen den
            // internen Port nur, wenn er in der Liste steht (der Health-Check entscheidet über Erreichbarkeit).
            let ports = inner.get("ports").and_then(Value::as_array).cloned().unwrap_or_default();
            let known = ports.iter().filter_map(Value::as_u64).any(|p| p == port as u64);
            if !known && !ports.is_empty() {
                return None;
            }
            http::checked_url(&format!("http://{ip}:{port}"))
        })
    }
}
