//! Zustandsbehaftete Fakes je Anbieter: Sie kennen nur selbst vergebene IDs (sonst 404) und antworten in
//! den Formen aus der Doku. Zusätzlich: Start-Timeout nach Annahme (Runpod), Stopp schlägt zweimal fehl,
//! Dienst für Health-/Proxy-Checks (`/health`, SSE).
#![allow(dead_code)]

/// Flags zurücksetzen (vor jedem Test).
pub fn reset_flags() {
    *RUNPOD_HANG_START.lock() = false;
    *STOP_FAILS_LEFT.lock() = 0;
}

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use llmrouter::ext::compute::driver::{InstState, StartSpec};
use llmrouter::ext::compute::providers::runpod::{PodDriver, ServerlessDriver};
use llmrouter::ext::compute::providers::vast::VastDriver;
use llmrouter::ext::compute::providers::lambda::LambdaDriver;
use llmrouter::ext::compute::providers::cloudrun::CloudRunDriver;
use llmrouter::ext::compute::providers::modal::ModalDriver;
use llmrouter::ext::compute::providers::Creds;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::FakeUpstream;

/// Globale Fake-Zustände fuer Aussen-Insert/Entfernen in Tests (wie echte Anbieter-Aktivitaet von aussen).
pub static RP_EXTERNAL: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new()); // (id, name, status)
pub static RP_STOPPED_PODS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub static VAST_EXTERNAL: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());
pub static VAST_STOPPED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Pod von aussen in den Fake einfuegen (erscheint in der Liste, wie ein echter Start).
pub fn rp_insert_external(id: &str, name: &str, status: &str) {
    RP_EXTERNAL.lock().push((id.to_string(), name.to_string(), status.to_string()));
}
/// Pod von aussen entfernen (wie ein geloeschter Pod beim Anbieter).
pub fn rp_remove_external(id: &str) {
    RP_EXTERNAL.lock().retain(|(i, _, _)| i != id);
}
/// Vast-Instanz von aussen einfuegen.
pub fn vast_insert_external(id: &str, label: &str, status: &str) {
    VAST_EXTERNAL.lock().push((id.to_string(), label.to_string(), status.to_string()));
}
pub fn vast_remove_external(id: &str) {
    VAST_EXTERNAL.lock().retain(|(i, _, _)| i != id);
}

/// Runpod-Start „hängt“ (Antwort verloren, Instanz läuft trotzdem).
pub static RUNPOD_HANG_START: Mutex<bool> = Mutex::new(false);
/// Stopps, die mit 500 fehlschlagen sollen (zwei Fehlschläge, dann Erfolg).
pub static STOP_FAILS_LEFT: Mutex<i64> = Mutex::new(0);

pub fn spec(mark: &str, gpu: &str) -> StartSpec {
    StartSpec {
        mark: mark.to_string(),
        gpu: gpu.to_string(),
        image: "test-image:latest".to_string(),
        command: String::new(),
        ports: vec![8000],
        disk_gb: 20.0,
        env: HashMap::new(),
        max_seconds: 3600,
        region: String::new(),
        max_price_per_hour: 0.0,
        extra: HashMap::new(),
    }
}

pub fn runpod_pod_driver(base: &str) -> PodDriver {
    PodDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra: HashMap::new() }, reqwest::Client::new())
}

pub fn runpod_pod_driver_timeout(base: &str) -> PodDriver {
    PodDriver::with_timeout_ms(
        Creds { api_key: "test-token".to_string(), base: base.to_string(), extra: HashMap::new() },
        reqwest::Client::new(),
        300,
    )
}

pub fn runpod_serverless_driver(base: &str) -> ServerlessDriver {
    ServerlessDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra: HashMap::new() }, reqwest::Client::new())
}

pub fn vast_driver(base: &str) -> VastDriver {
    VastDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra: HashMap::new() }, reqwest::Client::new())
}

pub fn lambda_driver(base: &str) -> LambdaDriver {
    let mut extra = HashMap::new();
    extra.insert("region".to_string(), "us-west-1".to_string());
    LambdaDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra }, reqwest::Client::new())
}

pub fn cloudrun_driver(base: &str) -> CloudRunDriver {
    let mut extra = HashMap::new();
    extra.insert("project".to_string(), "test-project".to_string());
    extra.insert("region".to_string(), "europe-west4".to_string());
    extra.insert("price_per_hour".to_string(), "2.5".to_string());
    CloudRunDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra }, reqwest::Client::new())
}

pub fn modal_driver_no_endpoint(base: &str) -> ModalDriver {
    ModalDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra: HashMap::new() }, reqwest::Client::new())
}

pub fn modal_driver(base: &str) -> ModalDriver {
    let mut extra = HashMap::new();
    extra.insert("endpoint".to_string(), format!("{base}/svc"));
    extra.insert("price_per_hour".to_string(), "1.5".to_string());
    ModalDriver::new(Creds { api_key: "test-token".to_string(), base: base.to_string(), extra }, reqwest::Client::new())
}

// ---------------------------------------------------------------- Runpod

#[derive(Default)]
struct RpState {
    pods: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

fn rp_gpu() -> Value {
    json!({"gpus": [
        {"id": "NVIDIA GeForce RTX 4090-1-GPU", "name": "NVIDIA GeForce RTX 4090", "pool": "pool-4090", "memory": 24, "price": {"secure": 0.44, "community": 0.31, "serverless": 0.58}},
        {"id": "NVIDIA A100-80GB-1-GPU", "name": "NVIDIA A100 80GB", "pool": "pool-a100", "memory": 80, "price": {"secure": 1.49, "community": 0.89, "serverless": 1.89}}
    ]})
}

async fn rp_catalog() -> axum::Json<Value> {
    axum::Json(rp_gpu())
}

async fn rp_create_pod(State(st): State<Arc<RpState>>, axum::Json(body): axum::Json<Value>) -> Response {
    let id = {
        let mut n = st.counter.lock();
        *n += 1;
        format!("pod_test{}", *n)
    };
    let name = body.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let pod = json!({
        "id": id, "name": name, "status": "RUNNING", "cost": 0.44,
        "gpu": {"id": "NVIDIA GeForce RTX 4090-1-GPU", "count": 1},
        "createdAt": "2026-12-31T00:00:00Z"
    });
    st.pods.lock().insert(id.clone(), pod.clone());
    if name.contains("hang") || *RUNPOD_HANG_START.lock() {
        // Start annehmen und „hängen“: Der Client läuft in seinen Timeout.
        tokio::time::sleep(Duration::from_secs(35)).await;
    }
    axum::Json(pod).into_response()
}

async fn rp_get_pod(Path(id): Path<String>, State(st): State<Arc<RpState>>) -> Response {
    match st.pods.lock().get(&id).cloned() {
        Some(p) => axum::Json(p).into_response(),
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response(),
    }
}

async fn rp_list_pods(State(st): State<Arc<RpState>>) -> axum::Json<Value> {
    let mut pods: Vec<Value> = st.pods.lock().values().cloned().collect();
    for (id, name, status) in RP_EXTERNAL.lock().iter() {
        pods.push(json!({"id": id, "name": name, "status": status, "cost": 0.44}));
    }
    axum::Json(json!({"pods": pods}))
}

async fn rp_pod_action(State(st): State<Arc<RpState>>, Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    {
        let mut fails = STOP_FAILS_LEFT.lock();
        if *fails > 0 && (action == "stop" || action == "terminate") {
            *fails -= 1;
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "stop failed"}))).into_response();
        }
    }
    if action == "stop" || action == "terminate" {
        RP_STOPPED_PODS.lock().push(id.clone());
        let mut ext = RP_EXTERNAL.lock();
        for (eid, _, status) in ext.iter_mut() {
            if *eid == id {
                *status = "EXITED".to_string();
            }
        }
        drop(ext);
        let mut pods = st.pods.lock();
        if let Some(p) = pods.get_mut(&id) {
            p["status"] = json!("EXITED");
            return axum::Json(p.clone()).into_response();
        }
        return axum::Json(json!({"id": id, "status": "EXITED"})).into_response();
    }
    let mut pods = st.pods.lock();
    match pods.get_mut(&id) {
        Some(p) => {
            if action == "stop" || action == "terminate" {
                p["status"] = json!("EXITED");
            }
            axum::Json(p.clone()).into_response()
        }
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response(),
    }
}

async fn rp_delete_pod(Path(id): Path<String>, State(st): State<Arc<RpState>>) -> Response {
    if st.pods.lock().remove(&id).is_some() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response()
    }
}

async fn rp_create_endpoint(axum::Json(body): axum::Json<Value>) -> axum::Json<Value> {
    let name = body.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    axum::Json(json!({
        "id": "ep_test1", "name": name, "type": "LOAD_BALANCER",
        "requestUrls": {"base": "https://ep_test1.example.test", "health": "https://ep_test1.example.test/ping"},
        "createdAt": "2026-12-31T00:00:00Z"
    }))
}

async fn rp_list_endpoints() -> axum::Json<Value> {
    axum::Json(json!({"endpoints": [{"id": "ep_test1", "name": "lr-cmp-ep1", "type": "LOAD_BALANCER"}]}))
}

pub fn runpod_router() -> Router {
    let st = Arc::new(RpState::default());
    Router::new()
        .route("/catalog/gpus", get(rp_catalog))
        .route("/pods", post(rp_create_pod).get(rp_list_pods))
        .route("/pods/{id}", get(rp_get_pod).delete(rp_delete_pod))
        .route("/pods/{id}/action", post(rp_pod_action))
        .route("/serverless", post(rp_create_endpoint).get(rp_list_endpoints))
        .with_state(st)
}

// ---------------------------------------------------------------- Vast

#[derive(Default)]
struct VastState {
    inst: Mutex<HashMap<String, Value>>,
}

fn vast_offer() -> Value {
    json!({"offers": [{
        "id": 4242, "gpu_name": "RTX 4090", "dph_total": 0.35, "dph_base": 0.3,
        "storage_cost": 7.2, "inet_up_cost": 0.0, "inet_down_cost": 0.0,
        "gpu_ram": 24564, "geolocation": "US", "rentable": true, "verified": true
    }]})
}

async fn vast_bundles() -> axum::Json<Value> {
    axum::Json(vast_offer())
}

async fn vast_create(State(st): State<Arc<VastState>>, Path(offer): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    if offer != "4242" {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"success": false, "msg": "unknown offer"}))).into_response();
    }
    let label = body.get("label").and_then(Value::as_str).unwrap_or("").to_string();
    let inst = json!({
        "id": 12345, "actual_status": "running", "intended_status": "running",
        "label": label, "gpu_name": "RTX 4090", "gpu_ram": 24564, "num_gpus": 1,
        "dph_total": 0.35, "dph_base": 0.3, "storage_cost": 7.2,
        "disk_space": 20, "public_ipaddr": "203.0.113.10", "ports": [8000],
        "ssh_host": "ssh.example.test", "ssh_port": 12345, "geolocation": "US", "start_date": 1767225600.0
    });
    st.inst.lock().insert("12345".to_string(), inst);
    axum::Json(json!({"success": true, "new_contract": 12345, "instance_api_key": "cont-test"})).into_response()
}

async fn vast_get(Path(id): Path<String>, State(st): State<Arc<VastState>>) -> Response {
    match st.inst.lock().get(&id).cloned() {
        Some(i) => axum::Json(json!({"instances": i})).into_response(),
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"success": false, "msg": "not found"}))).into_response(),
    }
}

async fn vast_list(State(st): State<Arc<VastState>>) -> Response {
    let arr: Vec<Value> = st.inst.lock().values().cloned().collect();
    let n = arr.len() as i64;
    axum::Json(json!({"success": true, "instances": arr, "next_token": null, "instances_found": n, "total_instances": n})).into_response()
}

async fn vast_manage(State(st): State<Arc<VastState>>, Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    let state = body.get("state").and_then(Value::as_str).unwrap_or("");
    {
        let mut fails = STOP_FAILS_LEFT.lock();
        if *fails > 0 && state == "stopped" {
            *fails -= 1;
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"success": false}))).into_response();
        }
    }
    let mut map = st.inst.lock();
    match map.get_mut(&id) {
        Some(i) => {
            if state == "stopped" {
                i["actual_status"] = json!("stopped");
            }
            axum::Json(json!({"success": true})).into_response()
        }
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"success": false}))).into_response(),
    }
}

async fn vast_destroy(Path(id): Path<String>, State(st): State<Arc<VastState>>) -> Response {
    if st.inst.lock().remove(&id).is_some() {
        axum::Json(json!({"success": true})).into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"success": false}))).into_response()
    }
}

pub fn vast_router() -> Router {
    let st = Arc::new(VastState::default());
    Router::new()
        .route("/api/v0/bundles/", post(vast_bundles))
        .route("/api/v0/asks/{id}/", put(vast_create))
        .route("/api/v0/instances/{id}/", get(vast_get).put(vast_manage).delete(vast_destroy))
        .route("/api/v1/instances/", get(vast_list))
        .with_state(st)
}

// ---------------------------------------------------------------- Lambda

#[derive(Default)]
struct LamState {
    inst: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

fn lam_types() -> Value {
    json!({"data": {
        "gpu_1x_l40s": {
            "instance_type": {"name": "gpu_1x_l40s", "description": "1x L40S", "gpu_description": "NVIDIA L40S", "price_cents_per_hour": 99, "specs": {"vcpus": 28, "memory_gib": 200, "storage_gib": 1000, "gpus": 1}, "architecture": "x86_64"},
            "regions_with_capacity_available": [{"name": "us-west-1", "description": "California, USA"}]
        }
    }})
}

async fn lam_launch(State(st): State<Arc<LamState>>, axum::Json(body): axum::Json<Value>) -> Response {
    let id = {
        let mut n = st.counter.lock();
        *n += 1;
        format!("inst_lam{}", *n)
    };
    let name = body.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let tags = body.get("tags").cloned().unwrap_or(json!([]));
    let inst = json!({
        "id": id, "name": name, "ip": "198.51.100.23", "private_ip": "10.0.0.23",
        "status": "running",
        "instance_type": {"name": "gpu_1x_l40s", "description": "1x L40S", "gpu_description": "NVIDIA L40S", "price_cents_per_hour": 99, "specs": {"vcpus": 28, "memory_gib": 200, "storage_gib": 1000, "gpus": 1}},
        "tags": tags, "region": {"name": "us-west-1", "description": "California"},
        "first_healthy": "2026-12-31T00:00:00.000Z"
    });
    st.inst.lock().insert(id.clone(), inst);
    axum::Json(json!({"data": {"instance_ids": [id]}})).into_response()
}

async fn lam_get(Path(id): Path<String>, State(st): State<Arc<LamState>>) -> Response {
    match st.inst.lock().get(&id).cloned() {
        Some(i) => axum::Json(json!({"data": i})).into_response(),
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response(),
    }
}

async fn lam_list(State(st): State<Arc<LamState>>) -> axum::Json<Value> {
    let arr: Vec<Value> = st.inst.lock().values().cloned().collect();
    axum::Json(json!({"data": arr}))
}

async fn lam_terminate(State(st): State<Arc<LamState>>, axum::Json(body): axum::Json<Value>) -> Response {
    {
        let mut fails = STOP_FAILS_LEFT.lock();
        if *fails > 0 {
            *fails -= 1;
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "terminate failed"}))).into_response();
        }
    }
    if let Some(ids) = body.get("instance_ids").and_then(Value::as_array) {
        let mut map = st.inst.lock();
        for id in ids {
            if let Some(s) = id.as_str() {
                map.remove(s);
            }
        }
    }
    axum::Json(json!({"data": {"terminated": true}})).into_response()
}

async fn lam_ruleset(axum::Json(body): axum::Json<Value>) -> axum::Json<Value> {
    axum::Json(json!({"data": {"id": "rs_test1", "name": body.get("name").cloned().unwrap_or(Value::Null)}}))
}

async fn lam_delete_ruleset(Path(_id): Path<String>) -> Response {
    axum::Json(json!({"data": {"deleted": true}})).into_response()
}

pub fn lambda_router() -> Router {
    let st = Arc::new(LamState::default());
    Router::new()
        .route("/api/v1/instance-types", get(|| async { axum::Json(lam_types()) }))
        .route("/api/v1/instance-operations/launch", post(lam_launch))
        .route("/api/v1/instance-operations/terminate", post(lam_terminate))
        .route("/api/v1/instances", get(lam_list))
        .route("/api/v1/instances/{id}", get(lam_get))
        .route("/api/v1/firewall-rulesets", post(lam_ruleset))
        .route("/api/v1/firewall-rulesets/{id}", delete(lam_delete_ruleset))
        .with_state(st)
}

// ---------------------------------------------------------------- Cloud Run

#[derive(Default)]
struct CrState {
    svc: Mutex<HashMap<String, Value>>,
}

fn cr_service(project: &str, region: &str, id: &str, mark: &str) -> Value {
    json!({
        "apiVersion": "serving.knative.dev/v1", "kind": "Service",
        "metadata": {"name": format!("projects/{project}/locations/{region}/services/{id}"), "labels": {"llmrouter": mark}, "creationTimestamp": "2026-12-31T00:00:00Z"},
        "status": {"url": format!("https://{id}-abc-{project}.run.app"), "conditions": [{"type": "Ready", "status": "True"}]}
    })
}

async fn cr_create(State(st): State<Arc<CrState>>, Path((project, region)): Path<(String, String)>, req: axum::extract::Request) -> Response {
    let uri = req.uri().clone();
    let q: HashMap<String, String> = uri.query().map(|s| {
        s.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }).unwrap_or_default();
    let id = q.get("serviceId").cloned().unwrap_or_default();
    let (_parts, body) = req.into_parts();
    let v: Value = axum::body::to_bytes(body, 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let mark = v.pointer("/metadata/labels/llmrouter").and_then(Value::as_str).unwrap_or("").to_string();
    let svc = cr_service(&project, &region, &id, &mark);
    st.svc.lock().insert(format!("{region}/{id}"), svc.clone());
    axum::Json(svc).into_response()
}

async fn cr_get(Path((_project, region, id)): Path<(String, String, String)>, State(st): State<Arc<CrState>>) -> Response {
    match st.svc.lock().get(&format!("{region}/{id}")).cloned() {
        Some(s) => axum::Json(s).into_response(),
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response(),
    }
}

async fn cr_delete(Path((_p, region, id)): Path<(String, String, String)>, State(st): State<Arc<CrState>>) -> Response {
    if st.svc.lock().remove(&format!("{region}/{id}")).is_some() {
        axum::Json(json!({"done": true})).into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response()
    }
}

async fn cr_list(Path((_p, _region)): Path<(String, String)>, State(st): State<Arc<CrState>>) -> axum::Json<Value> {
    let arr: Vec<Value> = st.svc.lock().values().cloned().collect();
    axum::Json(json!({"services": arr, "metadata": {}}))
}

pub fn cloudrun_router() -> Router {
    let st = Arc::new(CrState::default());
    Router::new()
        .route("/v1/projects/{project}/locations/{region}/services", post(cr_create).get(cr_list))
        .route("/v1/projects/{project}/locations/{region}/services/{id}", get(cr_get).delete(cr_delete))
        .with_state(st)
}

// ---------------------------------------------------------------- Dienst (Modal / Proxy-Ziel)

async fn svc_health() -> axum::Json<Value> {
    axum::Json(json!({"ok": true}))
}

async fn svc_chat() -> axum::Json<Value> {
    axum::Json(json!({"id": "chatcmpl-test", "model": "test", "choices": [{"message": {"role": "assistant", "content": "hallo"}, "finish_reason": "stop"}]}))
}

async fn svc_sse() -> Response {
    let body = Body::from("data: {\"id\":\"1\"}\n\ndata: [DONE]\n\n");
    Response::builder().status(200).header("content-type", "text/event-stream").body(body).expect("sse")
}

pub fn wellness_router() -> Router {
    Router::new()
        .route("/svc/health", get(svc_health))
        .route("/health", get(svc_health))
        .route("/svc/v1/chat/completions", post(svc_chat))
        .route("/svc/v1/stream", get(svc_sse))
}

// Hilfsfunktionen für die API-Tests (kein Fake-State nötig).
pub async fn spawn_service() -> FakeUpstream {
    FakeUpstream::spawn(wellness_router()).await
}

pub fn _unused(_h: HeaderMap, _i: InstState) {}
