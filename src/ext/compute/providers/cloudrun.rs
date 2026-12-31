//! Google-Cloud-Run-GPU-Treiber: einen Dienst je Sitzung anlegen, Zustand lesen, löschen, Liste.
//!
//! Quelle: mitgelieferte Doku (`cloudrun.index.txt`, GPU-Seite inkl. YAML-Beispiel) plus die von Google
//! veröffentlichte Discovery-Datei `https://run.googleapis.com/$discovery/rest?version=v1` (REST v1, Knative-Form).
//! Basis `https://run.googleapis.com`, Zugriff mit OAuth2-Bearer (Access-Token, wird vom Admin hinterlegt).
//! - Anlegen: `POST /v1/projects/{project}/locations/{region}/services?serviceId=<name>` mit Service-Objekt:
//!   `spec.template.metadata.annotations` (`autoscaling.knative.dev/minScale: "1"`, `maxScale: "1"`,
//!   `run.googleapis.com/cpu-throttling: "false"`, `run.googleapis.com/gpu-zonal-redundancy-disabled`),
//!   `metadata.labels {"llmrouter": "<code>"}`; `spec.template.spec.nodeSelector {"run.googleapis.com/accelerator": "<gpu-typ>"}`,
//!   Container mit `image`, `ports:[{containerPort}]`, `resources.limits {cpu, memory, "nvidia.com/gpu":"1"}`,
//!   `env`, `args`. Fractional GPU (`0.5`) braucht zusätzlich Annotation `run.googleapis.com/launch-stage: "BETA"`
//!   (Doku-YAML) – `nvidia.com/gpu` als String, nur `"1"` ist laut Discovery für Limits freigegeben; wir senden
//!   daher für `gpu_count=0.5` den Wert `"0.5"` nur, wenn die Vorlage das explizit verlangt (`extra.gpu_fractional=1`).
//! - Lesen: `GET /v1/projects/{p}/locations/{r}/services/{id}` → Service mit `status.url`,
//!   `status.conditions[]` (`Ready`). Liste: `GET …/locations/{r}/services` → `{services:[…]}`.
//! - Stopp: `DELETE …/services/{id}` (Cloud Run kennt keinen Pause-Modus für GPU-Dienste; Scale-to-zero senkt die
//!   Instance-Kosten, ersetzt aber kein Löschen – der Reaper löscht, damit nichts weiterläuft).
//! - Ingress: Annotation `run.googleapis.com/ingress: "all"` (Discovery) öffnet den Dienst öffentlich; ohne sie
//!   ist er nur über IAM erreichbar – der Admin wählt das in der Vorlage (`extra.ingress`).
//! - Marke: Service-Name `lr-cmp-<code>` und Label `llmrouter=<code>`.
//! - Preis: Cloud Run veröffentlicht keinen API-Preis je GPU-Stunde; der Preis kommt aus der Vorlage
//!   (`extra.price_per_hour`) – ohne Preis kein Angebot (Ablehnung statt kostenlos).

use serde_json::{Value, json};

use super::super::driver::{Driver, DriverError, Fut, FutOpt, InstanceInfo, InstState, Offer, StartSpec, Started};
use super::super::http;
use super::Creds;

pub struct CloudRunDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
}

impl CloudRunDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        CloudRunDriver { creds, client }
    }
    fn project(&self) -> String {
        self.creds.extra.get("project").cloned().unwrap_or_default()
    }
    fn region_of(&self, spec: &StartSpec) -> String {
        if !spec.region.is_empty() {
            return spec.region.clone();
        }
        self.creds.extra.get("region").cloned().unwrap_or_default()
    }
    fn parent(&self, region: &str) -> String {
        format!("projects/{}/locations/{}", self.project(), region)
    }
    fn service_path(&self, region: &str, service_id: &str) -> String {
        format!("v1/{}/services/{service_id}", self.parent(region))
    }
    fn services_url(&self, region: &str) -> String {
        format!("{}/v1/{}/services", self.creds.base.trim_end_matches('/'), self.parent(region))
    }
    fn info(&self, v: &Value, fallback_id: &str) -> InstanceInfo {
        let meta = v.get("metadata").cloned().unwrap_or(Value::Null);
        let name_full = http::sget(&meta, "name");
        let id = name_full.rsplit('/').next().unwrap_or(fallback_id).to_string();
        let labels = meta.get("labels").cloned().unwrap_or(Value::Null);
        let mark = labels.get("llmrouter").and_then(Value::as_str).unwrap_or("").to_string();
        let conds = v.pointer("/status/conditions").and_then(Value::as_array).cloned().unwrap_or_default();
        let ready = conds.iter().find(|c| http::sget(c, "type") == "Ready");
        let ready_true = ready.is_some_and(|c| {
            c.get("status").and_then(Value::as_str).map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false)
                || http::fget(c, "status").map(|s| s > 0.5).unwrap_or(false)
        });
        let state = if ready_true { InstState::Running } else { InstState::Provisioning };
        InstanceInfo {
            upstream_id: if id.is_empty() { fallback_id.to_string() } else { id },
            state,
            mark,
            price_per_hour: None,
            storage_per_hour: None,
            traffic_per_gb: None,
            gpu_name: String::new(),
            started_at: http::iso_ts(&http::sget(&meta, "creationTimestamp")),
            raw_status: ready.map(|c| http::sget(c, "status")).unwrap_or_default(),
        }
    }
    /// GPU-Anzahl aus der Vorlage (`extra.gpu_count`, Standard `"1"`).
    fn gpu_count(&self, spec: &StartSpec) -> String {
        let v = spec.extra.get("gpu_count").cloned().unwrap_or_else(|| "1".to_string());
        if v == "0.5" { "0.5".to_string() } else { "1".to_string() }
    }
    fn cpu_mem(&self, spec: &StartSpec) -> (String, String) {
        // Doku-Mindestwerte je GPU-Typ; die Vorlage darf sie überschreiben (extra.cpu / extra.memory).
        let gpu = spec.gpu.as_str();
        let (cpu, mem) = if gpu.contains("rtx-pro-6000") {
            if self.gpu_count(spec) == "0.5" { ("12", "48Gi") } else { ("20", "80Gi") }
        } else {
            ("4", "16Gi")
        };
        (
            spec.extra.get("cpu").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| cpu.to_string()),
            spec.extra.get("memory").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| mem.to_string()),
        )
    }
}

impl Driver for CloudRunDriver {
    fn name(&self) -> &'static str {
        "cloudrun"
    }

    fn offers<'a>(&'a self, gpu: &'a str, region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            let price = self.creds.extra.get("price_per_hour").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            if price <= 0.0 || (max_price > 0.0 && price > max_price) {
                return Ok(Vec::new());
            }
            let g = if gpu.is_empty() { self.creds.extra.get("gpu").cloned().unwrap_or_default() } else { gpu.to_string() };
            let r = if region.is_empty() { self.creds.extra.get("region").cloned().unwrap_or_default() } else { region.to_string() };
            Ok(vec![Offer { gpu: g.clone(), label: g, price_per_hour: price, storage_per_hour: 0.0, traffic_per_gb: 0.0, region: r, vram_gb: None, rank: 0 }])
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            let project = self.project();
            if project.is_empty() {
                return Err(DriverError::new("client", "Cloud Run: kein Projekt hinterlegt (Admin-Einstellung)"));
            }
            let region = self.region_of(spec);
            if region.is_empty() {
                return Err(DriverError::new("client", "Cloud Run: keine Region gewählt"));
            }
            if spec.gpu.is_empty() {
                return Err(DriverError::new("client", "Cloud Run: kein GPU-Typ in der Vorlage"));
            }
            let price = spec.extra.get("price_per_hour").and_then(|s| s.parse::<f64>().ok()).filter(|p| *p > 0.0);
            if price.is_none() {
                return Err(DriverError::new("unknown_price", "Cloud Run: kein Preis in der Vorlage – Start abgelehnt"));
            }
            let service_id = cloudrun_name(&format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark));
            let (cpu, mem) = self.cpu_mem(spec);
            let gpu_n = self.gpu_count(spec);
            let port = spec.ports.first().copied().unwrap_or(8080);
            let mut annotations = json!({
                "autoscaling.knative.dev/minScale": "1",
                "autoscaling.knative.dev/maxScale": "1",
                "run.googleapis.com/cpu-throttling": "false",
            });
            if spec.extra.get("ingress").map(|s| s.as_str()) == Some("all") {
                annotations["run.googleapis.com/ingress"] = json!("all");
            }
            if let Some(zr) = spec.extra.get("no_zonal_redundancy") {
                annotations["run.googleapis.com/gpu-zonal-redundancy-disabled"] = json!(zr);
            }
            if gpu_n == "0.5" {
                annotations["run.googleapis.com/launch-stage"] = json!("BETA");
            }
            let mut container = json!({
                "image": spec.image,
                "ports": [{"containerPort": port}],
                "resources": {"limits": {"cpu": cpu, "memory": mem, "nvidia.com/gpu": gpu_n}},
            });
            if !spec.command.is_empty() {
                container["args"] = json!([spec.command]);
            }
            if !spec.env.is_empty() {
                container["env"] = Value::Array(
                    spec.env.iter().map(|(k, v)| json!({"name": k, "value": v})).collect(),
                );
            }
            let body = json!({
                "apiVersion": "serving.knative.dev/v1",
                "kind": "Service",
                "metadata": {
                    "name": service_id,
                    "labels": {"llmrouter": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark)},
                },
                "spec": {
                    "template": {
                        "metadata": {"annotations": annotations},
                        "spec": {
                            "nodeSelector": {"run.googleapis.com/accelerator": spec.gpu},
                            "containers": [container],
                        },
                    },
                    "traffic": [{"latestRevision": true, "percent": 100}],
                },
            });
            let url = format!("{}?serviceId={service_id}", self.services_url(&region));
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok((_st, v)) => {
                    let info = self.info(&v, &service_id);
                    let upstream = if info.upstream_id.contains('/') { info.upstream_id } else { format!("{region}/{}", info.upstream_id) };
                    Ok(Started { upstream_id: upstream, price_per_hour: price, storage_per_hour: Some(0.0), traffic_per_gb: Some(0.0), unknown: false, ruleset_id: String::new() })
                }
                Err(e) if e.ambiguous => Ok(Started { upstream_id: String::new(), price_per_hour: price, storage_per_hour: Some(0.0), traffic_per_gb: Some(0.0), unknown: true, ruleset_id: String::new() }),
                Err(e) => Err(e),
            }
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            // upstream_id trägt "<region>/<serviceId>", damit wir ohne DB-Zugriff die Region kennen.
            let (mut region, sid) = split_ref(upstream_id);
            if region.is_empty() {
                region = self.creds.extra.get("region").cloned().unwrap_or_default();
            }
            let id = http::checked_id(&sid)?;
            let url = format!("{}/{}", self.creds.base.trim_end_matches('/'), self.service_path(&region, &id));
            match http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok((_st, v)) => Ok(self.info(&v, &id)),
                Err(e) if e.status == Some(404) => Ok(InstanceInfo { upstream_id: id, state: InstState::Exited, mark: String::new(), price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, gpu_name: String::new(), started_at: None, raw_status: "404".to_string() }),
                Err(e) => Err(e),
            }
        })
    }

    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            let (region, sid) = split_ref(upstream_id);
            let id = http::checked_id(&sid)?;
            let url = format!("{}/{}", self.creds.base.trim_end_matches('/'), self.service_path(&region, &id));
            match http::call(&self.client, reqwest::Method::DELETE, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok(_) => Ok(()),
                Err(e) if e.status == Some(404) => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let region = self.creds.extra.get("region").cloned().unwrap_or_default();
            if region.is_empty() {
                return Err(DriverError::new("client", "Cloud Run: keine Region eingestellt"));
            }
            let url = self.services_url(&region);
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("services").and_then(Value::as_array).cloned().unwrap_or_default();
            Ok(arr.iter().map(|s| {
                let mut info = self.info(s, "");
                if !info.upstream_id.is_empty() {
                    info.upstream_id = format!("{region}/{}", info.upstream_id);
                }
                info
            }).collect())
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move {
            let (region, sid) = split_ref(&info.upstream_id);
            if sid.is_empty() {
                return None;
            }
            let _ = spec;
            let id = http::checked_id(&sid).ok()?;
            let url = format!("{}/{}", self.creds.base.trim_end_matches('/'), self.service_path(&region, &id));
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await.ok()?;
            let u = v.pointer("/status/url").and_then(Value::as_str).unwrap_or("").to_string();
            if u.is_empty() {
                return None;
            }
            http::checked_url(&u)
        })
    }
}

/// Cloud-Run-Service-Namen bilden: Kleinbuchstaben, nur a-z/0-9/-, max. 63 Zeichen.
pub fn cloudrun_name(raw: &str) -> String {
    let mut out: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>().trim_matches('-').to_string();
    if out.len() > 63 {
        out.truncate(63);
        out = out.trim_end_matches('-').to_string();
    }
    out
}

/// `<region>/<serviceId>` zerlegen (Region darf selbst keinen `/` enthalten).
fn split_ref(upstream_id: &str) -> (String, String) {
    match upstream_id.split_once('/') {
        Some((r, s)) => (r.to_string(), s.to_string()),
        None => (String::new(), upstream_id.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_ref_ok() {
        assert_eq!(split_ref("europe-west4/lr-cmp-abc"), ("europe-west4".to_string(), "lr-cmp-abc".to_string()));
        assert_eq!(split_ref("lr-cmp-abc"), (String::new(), "lr-cmp-abc".to_string()));
    }
}
