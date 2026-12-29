//! Per-Request-Budget- & Latenz-SLA-Header (`X-LR-Max-Cost`, `X-LR-Max-TTFT-Ms`).
//!
//! Fail-Closed: ungültige Werte (NaN, Inf, negativ, kein Zahlwert) → HTTP 400.

use axum::http::HeaderMap;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sla {
    pub max_cost: Option<f64>,
    pub max_ttft_ms: Option<f64>,
}

/// Parst `X-LR-Max-Cost` und `X-LR-Max-TTFT-Ms` strikt (Fail-Closed).
pub fn parse(headers: &HeaderMap) -> Result<Sla, String> {
    let mut out = Sla::default();
    if let Some(raw) = headers.get("x-lr-max-cost").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) {
        let v: f64 = raw.parse().map_err(|_| format!("Ungültiger X-LR-Max-Cost Header: '{raw}'"))?;
        if !v.is_finite() || v <= 0.0 {
            return Err("X-LR-Max-Cost muss eine endliche positive Zahl sein".into());
        }
        out.max_cost = Some(v);
    }
    if let Some(raw) = headers.get("x-lr-max-ttft-ms").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) {
        let v: f64 = raw.parse().map_err(|_| format!("Ungültiger X-LR-Max-TTFT-Ms Header: '{raw}'"))?;
        if !v.is_finite() || v <= 0.0 {
            return Err("X-LR-Max-TTFT-Ms muss eine endliche positive Zahl sein".into());
        }
        out.max_ttft_ms = Some(v);
    }
    Ok(out)
}

/// Filtert Kandidaten-Routen anhand der SLA-Grenzen.
/// Liefert `Ok(filtered)` oder `Err((http_status, message))` (`402` Cost, `422` TTFT).
pub fn filter_routes<R>(
    routes: Vec<R>,
    sla: &Sla,
    est_cost_fn: impl Fn(&R) -> f64,
    ttft_ms_fn: impl Fn(&R) -> Option<f64>,
) -> Result<Vec<R>, (u16, String)> {
    if sla.max_cost.is_none() && sla.max_ttft_ms.is_none() {
        return Ok(routes);
    }
    let mut after_cost = Vec::new();
    let mut cheapest = f64::INFINITY;
    for r in routes {
        if let Some(mc) = sla.max_cost {
            let est = est_cost_fn(&r);
            cheapest = cheapest.min(est);
            if !est.is_finite() || est > mc {
                continue;
            }
        }
        after_cost.push(r);
    }
    if sla.max_cost.is_some() && after_cost.is_empty() {
        return Err((
            402,
            format!(
                "Keine Route erfüllt X-LR-Max-Cost={:.6} – dieser Request kostet bis zu {cheapest:.6} $ (Prompt plus max_tokens). Ein kleineres max_tokens senkt die Obergrenze.",
                sla.max_cost.unwrap_or(0.0)
            ),
        ));
    }
    if let Some(mt) = sla.max_ttft_ms {
        let after_ttft: Vec<R> = after_cost
            .into_iter()
            .filter(|r| ttft_ms_fn(r).is_none_or(|t| t <= mt))
            .collect();
        if after_ttft.is_empty() {
            return Err((422, format!("Keine Route erfüllt X-LR-Max-TTFT-Ms={mt:.0}")));
        }
        return Ok(after_ttft);
    }
    Ok(after_cost)
}
