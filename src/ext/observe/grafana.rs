//! Grafana-Dashboard (JSON) für den Router. Port von `grafana_dashboard` aus observe.py.
use serde_json::{Value, json};

const SEL: &str = "job=~\"$job\",model=~\"$model\"";

fn ds() -> Value {
    json!({"type": "prometheus", "uid": "${datasource}"})
}

/// Ein Panel mit Targets (refId A, B, …). `opts` wird über das Grundgerüst gemischt.
fn panel(id: &mut i64, title: &str, typ: &str, targets: Vec<Value>, pos: [i64; 4], unit: Option<&str>, opts: Value) -> Value {
    *id += 1;
    let mut p = json!({
        "id": *id,
        "title": title,
        "type": typ,
        "datasource": ds(),
        "gridPos": {"x": pos[0], "y": pos[1], "w": pos[2], "h": pos[3]},
        "targets": targets.into_iter().enumerate().map(|(i, mut t)| {
            t["datasource"] = ds();
            t["refId"] = Value::from(((b'A' + i as u8) as char).to_string());
            t
        }).collect::<Vec<_>>(),
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {},
    });
    if let Some(u) = unit {
        p["fieldConfig"]["defaults"]["unit"] = Value::from(u);
    }
    if let Some(m) = opts.as_object() {
        for (k, v) in m {
            match k.as_str() {
                "options" => merge(&mut p["options"], v),
                "defaults" => merge(&mut p["fieldConfig"]["defaults"], v),
                "description" => p["description"] = v.clone(),
                _ => p[k] = v.clone(),
            }
        }
    }
    p
}

fn merge(dst: &mut Value, src: &Value) {
    if let (Some(d), Some(s)) = (dst.as_object_mut(), src.as_object()) {
        for (k, v) in s {
            d.insert(k.clone(), v.clone());
        }
    }
}

fn t(expr: &str, legend: &str) -> Value {
    // Python: `legend or "__auto"`
    let legend = if legend.is_empty() { "__auto" } else { legend };
    json!({"expr": expr, "legendFormat": legend})
}

fn ti(expr: &str, legend: &str) -> Value {
    let legend = if legend.is_empty() { "__auto" } else { legend };
    json!({"expr": expr, "legendFormat": legend, "instant": true, "range": false, "format": "table"})
}

fn stat_opts() -> Value {
    json!({"options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": false},
                       "colorMode": "value", "graphMode": "area", "textMode": "auto"}})
}

fn ts_opts() -> Value {
    json!({"options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": true},
                       "tooltip": {"mode": "multi", "sort": "desc"}},
           "defaults": {"custom": {"fillOpacity": 10, "lineWidth": 1, "showPoints": "never"}}})
}

pub fn dashboard() -> Value {
    let mut id = 0i64;
    let rate = format!("sum(rate(llmrouter_requests_total{{{SEL}}}[$__rate_interval]))");
    let err = format!("sum(rate(llmrouter_requests_total{{{SEL},status=~\"[45]..\"}}[$__rate_interval]))");
    let thresholds = json!({"thresholds": {"mode": "absolute", "steps": [
        {"color": "green", "value": null}, {"color": "orange", "value": 0.05}, {"color": "red", "value": 0.15}]}});
    let mut panels = vec![
        panel(&mut id, "Requests/s", "stat", vec![t(&rate, "")], [0, 0, 4, 4], Some("reqps"), stat_opts()),
        panel(&mut id, "Fehlerquote", "stat",
            vec![t(&format!("({err}) / clamp_min({rate}, 1e-9)"), "")], [4, 0, 4, 4], Some("percentunit"),
            json!({"description": "Anteil der Versuche mit HTTP-Status ≥ 400 (inkl. Fallback-Versuche).",
                   "defaults": thresholds, "options": stat_opts()["options"].clone()})),
        panel(&mut id, "Kosten im Zeitraum", "stat",
            vec![t(&format!("sum(increase(llmrouter_cost_usd_total{{{SEL}}}[$__range]))"), "")], [8, 0, 4, 4], Some("currencyUSD"), stat_opts()),
        panel(&mut id, "Tokens im Zeitraum", "stat",
            vec![t(&format!("sum(increase(llmrouter_tokens_total{{{SEL},type=~\"prompt|completion\"}}[$__range]))"), "")], [12, 0, 4, 4], Some("short"), stat_opts()),
        panel(&mut id, "Latenz p95", "stat",
            vec![t(&format!("histogram_quantile(0.95, sum by (le) (rate(llmrouter_request_latency_seconds_bucket{{{SEL}}}[$__rate_interval])))"), "")], [16, 0, 4, 4], Some("s"), stat_opts()),
        panel(&mut id, "Laufende Requests", "stat",
            vec![t("sum(llmrouter_inflight_requests{job=~\"$job\"}) or vector(0)", "")], [20, 0, 4, 4], Some("short"), stat_opts()),
        panel(&mut id, "Requests/s nach Modell", "timeseries",
            vec![t(&format!("sum by (model) (rate(llmrouter_requests_total{{{SEL}}}[$__rate_interval]))"), "{{model}}")], [0, 4, 12, 8], Some("reqps"), ts_opts()),
        panel(&mut id, "Fehlerquote nach Provider", "timeseries",
            vec![t(&format!("sum by (provider) (rate(llmrouter_requests_total{{{SEL},status=~\"[45]..\"}}[$__rate_interval])) / clamp_min(sum by (provider) (rate(llmrouter_requests_total{{{SEL}}}[$__rate_interval])), 1e-9)"), "{{provider}}")],
            [12, 4, 12, 8], Some("percentunit"), ts_opts()),
        panel(&mut id, "Kosten pro Stunde nach Modell", "timeseries",
            vec![t(&format!("sum by (model) (rate(llmrouter_cost_usd_total{{{SEL}}}[$__rate_interval])) * 3600"), "{{model}}")], [0, 12, 12, 8], Some("currencyUSD"), ts_opts()),
        panel(&mut id, "Tokens/s nach Art", "timeseries",
            vec![t(&format!("sum by (type) (rate(llmrouter_tokens_total{{{SEL}}}[$__rate_interval]))"), "{{type}}")], [12, 12, 12, 8], Some("short"), ts_opts()),
    ];
    let pct = |q: f64, metric: &str| t(&format!("histogram_quantile({q}, sum by (le) (rate({metric}_bucket{{{SEL}}}[$__rate_interval])))"), &format!("p{}", (q * 100.0) as i64));
    panels.push(panel(&mut id, "Latenz-Perzentile (erfolgreiche Requests)", "timeseries",
        vec![pct(0.5, "llmrouter_request_latency_seconds"), pct(0.9, "llmrouter_request_latency_seconds"), pct(0.99, "llmrouter_request_latency_seconds")],
        [0, 20, 12, 8], Some("s"), ts_opts()));
    panels.push(panel(&mut id, "Time to First Token (Streams)", "timeseries",
        vec![pct(0.5, "llmrouter_ttft_seconds"), pct(0.9, "llmrouter_ttft_seconds"), pct(0.99, "llmrouter_ttft_seconds")],
        [12, 20, 12, 8], Some("s"), ts_opts()));
    let bar = json!({"options": {"orientation": "horizontal", "displayMode": "gradient", "showUnfilled": true,
                                 "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": true}}});
    panels.push(panel(&mut id, "Top-Modelle (Requests im Zeitraum)", "bargauge",
        vec![ti(&format!("topk(10, sum by (model) (increase(llmrouter_requests_total{{{SEL}}}[$__range])))"), "{{model}}")],
        [0, 28, 12, 9], Some("short"), bar));
    panels.push(panel(&mut id, "Provider-Uptime (24 h)", "bargauge",
        vec![ti("min by (provider) (llmrouter_route_uptime_ratio{job=~\"$job\"})", "{{provider}}")],
        [12, 28, 12, 9], Some("percentunit"),
        json!({"options": {"orientation": "horizontal", "displayMode": "lcd", "showUnfilled": true,
                           "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": true}},
               "defaults": {"min": 0, "max": 1, "thresholds": {"mode": "absolute", "steps": [
                   {"color": "red", "value": null}, {"color": "orange", "value": 0.9}, {"color": "green", "value": 0.98}]}}})));
    panels.push(panel(&mut id, "Durchsatz je Route (tok/s, 24 h Median)", "timeseries",
        vec![t("llmrouter_route_tps{job=~\"$job\",model=~\"$model\"}", "{{model}} · {{provider}}")],
        [0, 37, 12, 8], Some("short"), ts_opts()));
    panels.push(panel(&mut id, "Export (Webhook/Langfuse/OTel)", "timeseries",
        vec![t("sum by (target, result) (rate(llmrouter_export_events_total{job=~\"$job\"}[$__rate_interval]))", "{{target}} {{result}}"),
             t("llmrouter_export_queue_length{job=~\"$job\"}", "Queue {{target}}")],
        [12, 37, 12, 8], Some("short"), ts_opts()));
    json!({
        "title": crate::brand::site_name(), "uid": "llmrouter-observe", "tags": [crate::brand::PRODUCT, "llm"], "timezone": "browser",
        "schemaVersion": 39, "version": 1, "editable": true, "refresh": "30s", "graphTooltip": 1,
        "time": {"from": "now-24h", "to": "now"},
        "description": format!("{} – Requests, Fehler, Kosten, Tokens, Latenz, Provider-Uptime (Prometheus /metrics).", crate::brand::site_name()),
        "templating": {"list": [
            {"name": "datasource", "label": "Datenquelle", "type": "datasource", "query": "prometheus", "current": {},
             "hide": 0, "refresh": 1, "regex": "", "options": []},
            {"name": "job", "label": "Job", "type": "query", "datasource": ds(),
             "query": {"query": "label_values(llmrouter_build_info, job)", "refId": "job"},
             "definition": "label_values(llmrouter_build_info, job)", "refresh": 1, "includeAll": true, "multi": false,
             "allValue": ".*", "current": {}, "hide": 0, "sort": 1, "options": []},
            {"name": "model", "label": "Modell", "type": "query", "datasource": ds(),
             "query": {"query": "label_values(llmrouter_requests_total{job=~\"$job\"}, model)", "refId": "model"},
             "definition": "label_values(llmrouter_requests_total{job=~\"$job\"}, model)", "refresh": 2,
             "includeAll": true, "multi": true, "allValue": ".*", "current": {}, "hide": 0, "sort": 1, "options": []},
        ]},
        "annotations": {"list": []},
        "panels": panels,
    })
}
