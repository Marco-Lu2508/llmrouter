//! Lambda-Treiber: Instanz-Typen, Start per `instance-operations/launch`, Terminieren, Liste.
//!
//! Quelle: mitgelieferte Doku (`lambda/`) plus die von der Doku verlinkte API-Übersicht
//! `https://docs.lambda.com/api/cloud` (Basis `https://cloud.lambda.com`, Bearer-Key, Antworten unter `data`).
//! - Angebote: `GET /api/v1/instance-types` → `{data: {<name>: {instance_type: {name, description,
//!   gpu_description, price_cents_per_hour, specs:{vcpus,memory_gib,storage_gib,gpus}}, regions_with_capacity_available:[{name}]}}}`.
//! - Start: `POST /api/v1/instance-operations/launch` mit `{region_name, instance_type_name, ssh_key_names,
//!   file_system_names?, hostname?, name, image:{id}, user_data, tags:[{key,value}], firewall_rulesets?, workspace_id?}`
//!   → `{data: {instance_ids: […]}}`. Der Startbefehl geht als cloud-init-`user_data` (runcmd aus der Vorlage).
//! - Lesen: `GET /api/v1/instances/{id}` → `{data: {id, name, ip, status, instance_type:{…}, tags, …}}`;
//!   Liste: `GET /api/v1/instances` → `{data: […]}`. Status-Werte: `booting|running|…` (aus den Beispielen).
//! - Terminieren: `POST /api/v1/instance-operations/terminate` mit `{instance_ids:[…]}` (Lambda kennt kein „Stopp“).
//! - Firewall: Standard ist nur SSH (Port 22) offen. Je Sitzung legen wir ein per-instance-Ruleset an
//!   (`POST /api/v1/firewall-rulesets` mit `{name, region, rules:[{protocol, port_range, source_network, description}]}`)
//!   und hängen es am Start an – ein Ruleset je Instanz, kein globales Regelwerk wird angefasst.
//! - Marke: `name = lr-cmp-<code>` und Tag `llmrouter=<code>`.
//! - Endpunkt: `http://<ip>:<Dienstport>` aus `ip` der Instanz; ohne `ip` (booting) noch keiner.

use serde_json::{Value, json};

use super::super::driver::{Driver, DriverError, Fut, FutOpt, InstanceInfo, InstState, Offer, StartSpec, Started};
use super::super::http;
use super::Creds;

pub struct LambdaDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
}

impl LambdaDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        LambdaDriver { creds, client }
    }
    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.creds.base.trim_end_matches('/'))
    }
    fn info(&self, v: &Value) -> InstanceInfo {
        let it = v.get("instance_type").cloned().unwrap_or(Value::Null);
        let price = http::fget(&it, "price_cents_per_hour").map(|c| c / 100.0);
        let mark = v
            .get("tags")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|t| http::sget(t, "key") == "llmrouter").map(|t| http::sget(t, "value")))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| http::sget(v, "name"));
        InstanceInfo {
            upstream_id: http::sget(v, "id"),
            state: lambda_state(http::sget(v, "status").as_str()),
            mark,
            price_per_hour: price,
            storage_per_hour: None,
            traffic_per_gb: None,
            gpu_name: http::sget(&it, "gpu_description"),
            started_at: http::iso_ts(&http::sget(v, "first_healthy")),
            raw_status: http::sget(v, "status"),
        }
    }
    /// Firewall-Ruleset für die Ports der Vorlage anlegen (Source: nur unsere Proxy-IPs wären ideal – der
    /// Anbieter kennt unsere öffentliche IP nicht zuverlässig; wir öffnen nur die Ports der Vorlage und
    /// dokumentieren das im Bericht als Annahme).
    async fn make_ruleset(&self, spec: &StartSpec) -> Result<Option<String>, DriverError> {
        if spec.ports.is_empty() {
            return Ok(None);
        }
        let name = format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark);
        let rules: Vec<Value> = spec
            .ports
            .iter()
            .map(|p| json!({"protocol": "tcp", "port_range": [*p, *p], "source_network": "0.0.0.0/0", "description": format!("llmrouter {name}")}))
            .collect();
        let mut body = json!({"name": name, "rules": rules});
        if let Some(ws) = self.creds.extra.get("workspace_id") {
            body["workspace_id"] = json!(ws);
        }
        if !spec.region.is_empty() {
            body["region"] = json!(spec.region);
        }
        let url = self.url("api/v1/firewall-rulesets");
        let (_st, v) = http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await?;
        let id = v.pointer("/data/id").and_then(Value::as_str).unwrap_or("").to_string();
        if id.is_empty() {
            return Err(DriverError::new("bad_response", "Lambda-Firewall ohne ID"));
        }
        Ok(Some(id))
    }
}

impl LambdaDriver {
    /// Das bei diesem Start angelegte Ruleset löschen (ID aus `extra.ruleset_id`, gesetzt von `sessions`).
    /// Ohne ID (ältere Sitzung) ist das ein No-op – wir raten nicht über eine Liste.
    async fn delete_rulesets_for(&self, _upstream_id: &str) -> Result<(), DriverError> {
        let rid = self.creds.extra.get("ruleset_id").cloned().unwrap_or_default();
        if rid.is_empty() {
            return Ok(());
        }
        let durl = self.url(&format!("api/v1/firewall-rulesets/{rid}"));
        match http::call(&self.client, reqwest::Method::DELETE, &durl, &self.creds.api_key, None, self.timeout()).await {
            Ok(_) => Ok(()),
            Err(e) if e.status == Some(404) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Lambda-Status → einheitlicher Zustand (`booting` aus den Doku-Beispielen; Rest defensiv).
pub fn lambda_state(s: &str) -> InstState {
    match s.to_ascii_lowercase().as_str() {
        "running" => InstState::Running,
        "booting" | "provisioning" | "pending" => InstState::Provisioning,
        "terminated" | "terminated_by_user" | "deleted" => InstState::Exited,
        "error" | "failed" => InstState::Error,
        _ => InstState::Starting,
    }
}

impl Driver for LambdaDriver {
    fn name(&self) -> &'static str {
        "lambda"
    }

    fn offers<'a>(&'a self, gpu: &'a str, region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            let url = self.url("api/v1/instance-types");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let data = v.get("data").cloned().unwrap_or(Value::Null);
            let mut out = Vec::new();
            if let Some(obj) = data.as_object() {
                let mut entries: Vec<(&String, &Value)> = obj.iter().collect();
                entries.sort_by_key(|(k, _)| k.as_str());
                for (i, (k, e)) in entries.iter().enumerate() {
                    let it = e.get("instance_type").cloned().unwrap_or(Value::Null);
                    let name = http::sget(&it, "name");
                    if !gpu.is_empty() && name.as_str() != k.as_str() && http::sget(&it, "gpu_description") != gpu {
                        continue;
                    }
                    let price = http::fget(&it, "price_cents_per_hour").map(|c| c / 100.0).unwrap_or(0.0);
                    if price <= 0.0 || (max_price > 0.0 && price > max_price) {
                        continue;
                    }
                    let regions = e
                        .get("regions_with_capacity_available")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().map(|r| http::sget(r, "name")).collect::<Vec<_>>())
                        .unwrap_or_default();
                    if !region.is_empty() && !regions.iter().any(|r| r == region) {
                        continue;
                    }
                    let _specs = it.get("specs").cloned().unwrap_or(Value::Null);
                    out.push(Offer {
                        gpu: name,
                        label: http::sget(&it, "description"),
                        price_per_hour: price,
                        storage_per_hour: 0.0,
                        traffic_per_gb: 0.0,
                        region: regions.first().cloned().unwrap_or_default(),
                        vram_gb: None,
                        rank: i as i64,
                    });
                }
            }
            Ok(out)
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            if spec.gpu.is_empty() {
                return Err(DriverError::new("client", "Kein Instanztyp in der Vorlage"));
            }
            let region = if spec.region.is_empty() {
                self.creds.extra.get("region").cloned().unwrap_or_default()
            } else {
                spec.region.clone()
            };
            if region.is_empty() {
                return Err(DriverError::new("client", "Keine Region gewählt (Vorlage oder Einstellung)"));
            }
            let ruleset = self.make_ruleset(spec).await?;
            let mut body = json!({
                "region_name": region,
                "instance_type_name": spec.gpu,
                "name": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark),
                "hostname": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark),
                "tags": [{"key": "llmrouter", "value": format!("{}{}", crate::ext::compute::store::mark_prefix(), spec.mark)}],
            });
            if !spec.image.is_empty() {
                body["image"] = json!({"id": spec.image});
            }
            if let Some(ssh) = self.creds.extra.get("ssh_key_name").filter(|s| !s.is_empty()) {
                body["ssh_key_names"] = json!([ssh]);
            } else {
                body["ssh_key_names"] = json!([]);
            }
            if !spec.command.is_empty() {
                body["user_data"] = json!(format!("#cloud-config\nruncmd:\n  - {}\n", spec.command.replace('\'', "'\"'\"'")));
            }
            if let Some(rs) = &ruleset {
                body["firewall_rulesets"] = json!([{"id": rs}]);
            }
            if let Some(ws) = self.creds.extra.get("workspace_id") {
                body["workspace_id"] = json!(ws);
            }
            let url = self.url("api/v1/instance-operations/launch");
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok((_st, v)) => {
                    let ids = v.pointer("/data/instance_ids").and_then(Value::as_array).cloned().unwrap_or_default();
                    let id = ids.first().and_then(Value::as_str).unwrap_or("").to_string();
                    if id.is_empty() {
                        return Err(DriverError::new("bad_response", "Lambda-Start ohne Instanz-ID"));
                    }
                    Ok(Started { upstream_id: http::checked_id(&id)?, price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: false, ruleset_id: ruleset.clone().unwrap_or_default() })
                }
                Err(e) if e.ambiguous => Ok(Started { upstream_id: String::new(), price_per_hour: None, storage_per_hour: None, traffic_per_gb: None, unknown: true, ruleset_id: ruleset.clone().unwrap_or_default() }),
                Err(e) => {
                    // Start schlug nach Ruleset-Anlage fehl: Ruleset sofort wieder loeschen.
                    if let Some(rs) = &ruleset {
                        let mut c2 = self.creds.clone();
                        c2.extra.insert("ruleset_id".to_string(), rs.clone());
                        let d2 = LambdaDriver::new(c2, self.client.clone());
                        let _ = d2.delete_rulesets_for("").await;
                    }
                    Err(e)
                },
            }
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url(&format!("api/v1/instances/{id}"));
            match http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await {
                Ok((_st, v)) => {
                    let inner = v.get("data").cloned().unwrap_or(v);
                    Ok(self.info(&inner))
                }
                Err(e) if e.status == Some(404) => Err(DriverError::http(404, "client", "Instanz nicht gefunden (404)")),
                Err(e) => Err(e),
            }
        })
    }

    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            let id = http::checked_id(upstream_id)?;
            let url = self.url("api/v1/instance-operations/terminate");
            let body = json!({"instance_ids": [id]});
            match http::call(&self.client, reqwest::Method::POST, &url, &self.creds.api_key, Some(&body), self.timeout()).await {
                Ok(_) => {}
                Err(e) if e.status == Some(404) => {}
                Err(e) => return Err(e),
            }
            // Zugehöriges Firewall-Ruleset aufräumen (sonst sammeln sich Regeln im Konto an).
            let _ = self.delete_rulesets_for(&id).await;
            Ok(())
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let url = self.url("api/v1/instances");
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await?;
            let arr = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            Ok(arr.iter().map(|x| self.info(x)).collect())
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move {
            let port = *spec.ports.first()?;
            let id = http::checked_id(&info.upstream_id).ok()?;
            let url = self.url(&format!("api/v1/instances/{id}"));
            let (_st, v) = http::call(&self.client, reqwest::Method::GET, &url, &self.creds.api_key, None, self.timeout()).await.ok()?;
            let inner = v.get("data").cloned().unwrap_or(v);
            let ip = http::sget(&inner, "ip");
            if ip.is_empty() {
                return None;
            }
            http::checked_url(&format!("http://{ip}:{port}"))
        })
    }
}
