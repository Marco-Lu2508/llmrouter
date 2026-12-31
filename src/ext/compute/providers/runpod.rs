//! Runpod-Treiber: Pods (REST v2) und Serverless-vLLM-Endpunkte (Queue + Load-Balancer).
//!
//! Quelle: mitgelieferte Doku (`runpod/`, `runpod.index.txt`) plus die von der Doku verlinkte OpenAPI
//! `https://api.runpod.io/v2/openapi.json` (Basis `https://api.runpod.io/v2`, Bearer-Key).
//! - Angebote: `GET /v2/catalog/gpus` → `{gpus: [{id, name, pool, memory, price: {secure, community, serverless}}]}`.
//! - Pod starten: `POST /v2/pods` mit `{name, image, args|cmd, ports: ["8000/http"], disk, env, gpu: {id, count}, dataCenterIds?, stopAt, restarts}`.
//! - Pod lesen/stoppen/löschen: `GET /v2/pods/{id}`, `POST /v2/pods/{id}/action {action: start|stop|restart|terminate, stopAt?}`,
//!   `DELETE /v2/pods/{id}`; Liste: `GET /v2/pods` → `{pods: [...]}`.
//! - Serverless-Endpunkt: `POST /v2/serverless` (ContainerConfig + `type: QUEUE|LOAD_BALANCER`, `gpu: {pools, count}`, `workers`),
//!   lesen `GET /v2/serverless/{id}`, löschen `DELETE /v2/serverless/{id}`, Liste `GET /v2/serverless`.
//! - Laufzeit-URLs des Endpunkts stehen in `requestUrls` (Queue: `run/runSync/status/...`; LB: `base/health`).
//!   Jobs: `POST {run}` / `POST {runsync}`, Status `GET {status}/{jobId}` (Anbieter-Host `api.runpod.ai`).
//! - Dienst-URL eines Pods: `https://<podId>-<port>.proxy.runpod.net` (Doku `pods_configuration_expose_ports.md`).
//! - Marke: Pod-Name `lr-<install>-<code>` (Installations-Präfix aus der DB, siehe `store::mark_prefix`).
//! - Pod-Preis: `Pod.cost` (USD/Stunde, in jedem Status). Speicherpreis nach Doku `pods_pricing.md`:
//!   Container-Disk $0.10/GB/Monat, nur bei laufendem Pod → je Stunde `10¢/GB ÷ 720`. Verkehr: keine Gebühr
//!   („no fees for data ingress or egress“, `pods_pricing.md`) → `traffic_per_gb = 0`.
//! - `stopAt` (RFC 3339) begrenzt die Pod-Laufzeit anbieter-seitig; Serverless skaliert auf 0 (kein Stopp nötig, aber
//!   der Endpunkt wird gelöscht, damit keine Kosten entstehen).
//! - Stopp = **Terminate** (`action: terminate`): Ein bloßer `stop` behält die Platte und der Anbieter berechnet
//!   Volume-Disk weiter ($0.20/GB/Monat gestoppt, Doku) – erst Terminate beendet alle Kosten.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::super::driver::{Driver, DriverError, Fut, FutOpt, InstanceInfo, InstState, Offer, StartSpec, Started};
use super::super::http;
use super::Creds;

pub struct PodDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
    /// Aufruf-Timeout in Millisekunden (0 = Standard 30 s; Tests setzen kleine Werte).
    pub timeout_ms: u64,
}

impl PodDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        PodDriver { creds, client, timeout_ms: 0 }
    }
    pub fn with_timeout_ms(creds: Creds, client: reqwest::Client, ms: u64) -> Self {
        PodDriver { creds, client, timeout_ms: ms }
    }
    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.creds.base.trim_end_matches('/'))
    }
    fn pod_info(&self, v: &Value) -> InstanceInfo {
        let state = pod_state(http::sget(v, "status").as_str());
        InstanceInfo {
            upstream_id: http::sget(v, "id"),
            state,
            mark: http::sget(v, "name"),
            price_per_hour: http::fget(v, "cost"),
            storage_per_hour: None,
            traffic_per_gb: None,
            gpu_name: String::new(),
            started_at: http::sget(v, "startedAt").parse::<f64>().ok().or_else(|| http::iso_ts(&http::sget(v, "startedAt"))),
            raw_status: http::sget(v, "status"),
        }
    }
}

/// Runpod-Pod-Status → einheitlicher Zustand (Enum aus OpenAPI: PROVISIONING|STARTING|RUNNING|EXITED|ERROR|TERMINATED).
pub fn pod_state(s: &str) -> InstState {
    match s {
        "RUNNING" => InstState::Running,
        "STARTING" => InstState::Starting,
        "PROVISIONING" => InstState::Provisioning,
        "EXITED" | "TERMINATED" => InstState::Exited,
        "ERROR" => InstState::Error,
        _ => InstState::Provisioning,
    }
}

impl Driver for PodDriver {
    fn name(&self) -> &'static str {
        "runpod"
    }

    fn timeout(&self) -> std::time::Duration {
        if self.timeout_ms > 0 {
            std::time::Duration::from_millis(self.timeout_ms)
        } else {
            std::time::Duration::from_secs(30)
        }
    }

    fn offers<'a>(&'a self, gpu: &'a str, region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            let url = self.url("catalog/gpus");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("gpus").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut out = Vec::new();
            for (i, g) in arr.iter().enumerate() {
                let id = http::sget(g, "id");
                if !gpu.is_empty() && id != gpu && http::sget(g, "name") != gpu {
                    continue;
                }
                let price = g.get("price").cloned().unwrap_or(Value::Null);
                let secure = http::fget(&price, "secure").unwrap_or(0.0);
                let comm = http::fget(&price, "community").unwrap_or(0.0);
                let p = if secure > 0.0 { secure } else { comm };
                if p <= 0.0 || (max_price > 0.0 && p > max_price) {
                    continue;
                }
                // Speicherpreis aus der Doku: $0.10/GB/Monat ÷ 720 = $/GB/h (Container-Disk, nur laufend).
                let storage_per_gb_h = 0.10 / 720.0;
                out.push(Offer {
                    gpu: id,
                    label: http::sget(g, "name"),
                    price_per_hour: p,
                    storage_per_hour: storage_per_gb_h,
                    traffic_per_gb: 0.0, // Doku: keine Verkehrsgebühr bei Pods
                    region: region.to_string(),
                    vram_gb: http::fget(g, "memory"),
                    rank: i as i64,
                });
            }
            Ok(out)
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            if spec.gpu.is_empty() {
                return Err(DriverError::new("client", "Keine GPU in der Vorlage"));
            }
            let mut body = json!({
                "name": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark),
                "image": spec.image,
                "disk": (spec.disk_gb.max(10.0)) as i64,
                "gpu": {"id": spec.gpu, "count": 1},
                "env": spec.env,
            });
            if !spec.command.is_empty() {
                body["args"] = json!(spec.command);
            }
            let ports: Vec<String> = spec.ports.iter().map(|p| format!("{p}/http")).collect();
            if !ports.is_empty() {
                body["ports"] = json!(ports);
            }
            if !spec.region.is_empty() {
                body["dataCenterIds"] = json!([spec.region]);
            }
            if spec.max_seconds > 0 {
                body["stopAt"] = json!(http::to_iso(crate::core::now_ts() + spec.max_seconds as f64));
            }
            body["restarts"] = json!({"policy": "NEVER"});
            let url = self.url("pods");
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok((_st, v)) => {
                    let id = http::sget(&v, "id");
                    if id.is_empty() {
                        return Err(DriverError::new("bad_response", "Runpod-Pod ohne ID"));
                    }
                    let id = http::checked_id(&id)?;
                    Ok(Started { upstream_id: id, price_per_hour: http::fget(&v, "cost"), storage_per_hour: None, traffic_per_gb: None, unknown: false, ruleset_id: String::new() })
                }
                Err(e) if e.ambiguous => Ok(Started { upstream_id: String::new(), price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: true, ruleset_id: String::new() }),
                Err(e) => Err(e),
            }
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("pods/{id}"));
            match http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok((_st, v)) => Ok(self.pod_info(&v)),
                // 404 ist nur nach bestaetigtem Stopp ein Endzustand – der Reaper entscheidet ueber
                // `stop_missing_count` (zwei Abfragen), sonst wuerde ein Tippfehler ewig "stopping" loeschen.
                Err(e) if e.status == Some(404) => Err(DriverError::http(404, "client", "Pod nicht gefunden (404)")),
                Err(e) => Err(e),
            }
        })
    }

    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            // Terminate löscht auch die Platte (bei bloßem Stop berechnet der Anbieter sie weiter, Doku).
            let url = self.url(&format!("pods/{id}/action"));
            let body = json!({"action": "terminate"});
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok(_) => Ok(()),
                Err(e) if e.status == Some(404) => Ok(()), // schon weg → Ziel erreicht
                Err(e) => Err(e),
            }
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let url = self.url("pods");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("pods").and_then(Value::as_array).cloned().unwrap_or_default();
            Ok(arr.iter().map(|p| self.pod_info(p)).collect())
        })
    }

    fn set_stop_at<'a>(&'a self, upstream_id: &'a str, ts: f64) -> Fut<'a, ()> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("pods/{id}"));
            let body = json!({"stopAt": http::to_iso(ts)});
            http::call(&self.client, reqwest::Method::PATCH, &url, &self.creds.api_key, Some(&body), self.timeout()).await?;
            Ok(())
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move {
            let port = *spec.ports.first()?;
            let id = &info.upstream_id;
            if id.is_empty() {
                return None;
            }
            http::checked_url(&format!("https://{id}-{port}.proxy.runpod.net"))
        })
    }
}

/// Serverless-vLLM-Endpunkt (Queue oder Load-Balancer). Der Endpunkt wird je Sitzung angelegt und beim Stopp gelöscht.
pub struct ServerlessDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
}

impl ServerlessDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        ServerlessDriver { creds, client }
    }
    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.creds.base.trim_end_matches('/'))
    }
    fn endpoint_id(&self) -> String {
        self.creds.extra.get("endpoint_id").cloned().unwrap_or_default()
    }
    fn info(&self, v: &Value) -> InstanceInfo {
        InstanceInfo {
            upstream_id: http::sget(v, "id"),
            state: InstState::Running,
            mark: http::sget(v, "name"),
            price_per_hour: None,
            storage_per_hour: None,
            traffic_per_gb: None,
            gpu_name: String::new(),
            started_at: http::iso_ts(&http::sget(v, "createdAt")),
            raw_status: "endpoint".to_string(),
        }
    }
}

impl Driver for ServerlessDriver {
    fn name(&self) -> &'static str {
        "runpod"
    }

    fn offers<'a>(&'a self, gpu: &'a str, _region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            let url = self.url("catalog/gpus");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("gpus").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut out = Vec::new();
            for (i, g) in arr.iter().enumerate() {
                let pool = http::sget(g, "pool");
                if pool.is_empty() {
                    continue;
                }
                if !gpu.is_empty() && http::sget(g, "id") != gpu && http::sget(g, "name") != gpu && pool != gpu {
                    continue;
                }
                let price = g.get("price").cloned().unwrap_or(Value::Null);
                let sl = http::fget(&price, "serverless").unwrap_or(0.0);
                if sl <= 0.0 || (max_price > 0.0 && sl > max_price) {
                    continue;
                }
                out.push(Offer {
                    gpu: pool.clone(),
                    label: http::sget(g, "name"),
                    price_per_hour: sl,
                    // Serverless-Speicher nach Doku: ~$0.10/GB/Monat Container-Disk → /720 je Stunde.
                    storage_per_hour: 0.10 / 720.0,
                    traffic_per_gb: 0.0,
                    region: String::new(),
                    vram_gb: http::fget(g, "memory"),
                    rank: i as i64,
                });
            }
            Ok(out)
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            let existing = self.endpoint_id();
            if !existing.is_empty() {
                // Ausgerollter Endpunkt (Vorlage): verwenden, keine neue Anlage. Preis unbekannt → Schätzung aus dem Angebot.
                return Ok(Started { upstream_id: existing, price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: false, ruleset_id: String::new() });
            }
            let pool = if spec.gpu.is_empty() { String::new() } else { spec.gpu.clone() };
            let mut body = json!({
                "name": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark),
                "image": spec.image,
                "type": "LOAD_BALANCER",
                "workers": {"min": 1, "max": 1, "idleTimeout": 5},
                "env": spec.env,
            });
            if !pool.is_empty() {
                body["gpu"] = json!({"pools": [pool], "count": 1});
            }
            if !spec.command.is_empty() {
                body["args"] = json!(spec.command);
            }
            let url = self.url("serverless");
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok((_st, v)) => {
                    let id = http::sget(&v, "id");
                    if id.is_empty() {
                        return Err(DriverError::new("bad_response", "Runpod-Endpunkt ohne ID"));
                    }
                    Ok(Started { upstream_id: http::checked_id(&id)?, price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: false, ruleset_id: String::new() })
                }
                Err(e) if e.ambiguous => Ok(Started { upstream_id: String::new(), price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: true, ruleset_id: String::new() }),
                Err(e) => Err(e),
            }
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("serverless/{id}"));
            match http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok((_st, v)) => Ok(self.info(&v)),
                Err(e) if e.status == Some(404) => Ok(InstanceInfo { upstream_id: id, state: InstState::Exited, mark: String::new(), price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, gpu_name: String::new(), started_at: None, raw_status: "404".to_string() }),
                Err(e) => Err(e),
            }
        })
    }

    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("serverless/{id}"));
            match http::call(&self.client, reqwest::Method::DELETE, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok(_) => Ok(()),
                Err(e) if e.status == Some(404) => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let url = self.url("serverless");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("endpoints").and_then(Value::as_array).cloned().unwrap_or_default();
            Ok(arr.iter().map(|e| self.info(e)).collect())
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, _spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move {
            let id = http::checked_id(&info.upstream_id).ok()?;
            let url = self.url(&format!("serverless/{id}"));
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await.ok()?;
            let urls = v.get("requestUrls")?.clone();
            if let Some(base) = urls.get("base").and_then(Value::as_str) {
                return http::checked_url(base);
            }
            // Queue-Endpunkt: Basis aus der `run`-URL ableiten (gleicher Host/Pfad ohne /run).
            if let Some(run) = urls.get("run").and_then(Value::as_str) {
                let base = run.trim_end_matches("/run").trim_end_matches('/');
                let _ = id;
                return http::checked_url(base);
            }
            None
        })
    }
}

/// Umgebungsvariablen einer Vorlage in ein Objekt wandeln (leer = `{}`).
pub fn env_obj(env: &HashMap<String, String>) -> Value {
    Value::Object(env.iter().map(|(k, v)| (k.clone(), json!(v))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_states_mapped() {
        assert_eq!(pod_state("RUNNING"), InstState::Running);
        assert_eq!(pod_state("STARTING"), InstState::Starting);
        assert_eq!(pod_state("PROVISIONING"), InstState::Provisioning);
        assert_eq!(pod_state("EXITED"), InstState::Exited);
        assert!(pod_state("EXITED").terminal());
        assert!(!pod_state("RUNNING").terminal());
    }
}
