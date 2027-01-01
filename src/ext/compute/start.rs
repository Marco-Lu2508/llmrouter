//! Sitzung aus einer Vorlage starten. Eine Kette für `POST /v1/compute/sessions` und das Formular unter
//! `/settings/compute`, damit Budgets, Datenresidenz, Regeln und Sperren auf beiden Wegen gelten.
use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::v3::{admin_auth::is_admin_key, finops};
use crate::state::AppState;
use crate::{core, media_api, proxy};

use super::{billing, sessions, store};

/// Ablehnung mit fertiger Meldung; `code` nur, wo die API einen nennt.
pub struct Refused {
    pub status: u16,
    pub why: String,
    pub code: Option<&'static str>,
}

fn no(status: u16, why: impl Into<String>) -> Refused {
    Refused { status, why: why.into(), code: None }
}

/// Der Aufrufer hat Key und Nutzer angemeldet. `body`: `template_id` und optional `region`.
pub async fn start(st: &AppState, user: &Row, key: &Row, headers: &HeaderMap, body: &Value) -> Result<sessions::StartOutcome, Refused> {
    let template_id = body.get("template_id").and_then(Value::as_i64).unwrap_or(0);
    let region = body.get("region").and_then(Value::as_str).unwrap_or("").trim().chars().take(80).collect::<String>();
    if template_id <= 0 {
        return Err(no(400, "template_id fehlt"));
    }
    let Some(t) = db::q1("SELECT * FROM compute_templates WHERE id=?", &[&template_id]) else {
        return Err(no(404, "Vorlage nicht gefunden"));
    };
    if !store::may_use_template(user, &t) {
        return Err(no(403, "Vorlage für diesen Nutzer nicht freigegeben"));
    }
    // Die Geo-Zusage der Vorlage gilt nur für ihre eigene Region.
    let promised = t.opt_str("geo").is_some_and(|g| !g.is_empty() && g != "global");
    if promised && !region.is_empty() && region != t.str("region").trim() {
        return Err(no(400, "Die Region dieser Vorlage ist fest"));
    }
    // Datenresidenz: Pflicht von Key/Nutzer/Host gegen die Zusage der Vorlage (fail-closed).
    let host = proxy::prepare::request_host_of(headers);
    let wish = proxy::prepare::geo_wish_of(headers);
    let duties = proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish.as_deref(), &host);
    sessions::template_geo_ok(&t, &duties).map_err(|why| no(403, why))?;
    let model = billing::usage_model(t.str("provider"), t.str("gpu"));
    let (ok, status, why) = core::key_state(key, Some(&model), false);
    if !ok {
        return Err(no(status, crate::brand::msg(&why)));
    }
    // Erst das Angebot mit echtem Preis holen, dann Regeln und Reservierung mit diesem Preis
    // (nie mit dem Höchstpreis schätzen und nie mit 0 reservieren).
    let spec = sessions::spec_of_template(&t, "", &region);
    let offer = sessions::fetch_offer(&t, &spec, sessions::driver_for(&t, st).as_ref()).await.map_err(|e| {
        let (status, why) = sessions::map_driver_err(&e);
        no(status, why)
    })?;
    let Some((price, storage_rate, traffic_rate)) = offer.filter(|o| o.0 > 0.0 && o.0.is_finite()) else {
        return Err(no(422, "Kein Angebot mit bekanntem Preis für diese Vorlage – Start abgelehnt"));
    };
    let est = billing::start_estimate(price, t.i64("max_seconds"), storage_rate, t.opt_f64("disk_gb").unwrap_or(20.0));
    crate::ext::v3::enforce_media_policies(user, key, headers, body, &model, est).map_err(|(status, why)| Refused {
        status,
        why: crate::brand::msg(&why),
        code: Some(if status == 402 { "budget_exceeded" } else { "policy_block" }),
    })?;
    let (ok, why, _guard) = media_api::reserve(user, key, est);
    if !ok {
        return Err(no(429, crate::brand::msg(&why)));
    }
    core::gate::gate(key, user, core::gate::Use::Infer, None, true).map_err(|d| Refused { status: d.status, why: d.why, code: Some(d.kind) })?;
    // Guardrails auf den Start-Wunsch (region/template_id sind harmlos; trotzdem gleiche Tür wie überall).
    let probe = json!({"input": format!("compute {} {}", t.str("provider"), t.str("gpu")), "_lr_host": host});
    let (_checked, ge) = proxy::hooks::check_input(st, user, key, probe, "openai", "compute").await;
    if let Some(ge) = ge {
        return Err(no(u16::try_from(ge.status).unwrap_or(400), ge.message));
    }
    // Kontext für Buchung und Budgets; der Reaper hat keinen Request.
    let project_ref = headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or("");
    let from = sessions::StartCtx {
        endpoint: core::endpoints::current().map(|e| e.slug.clone()).unwrap_or_default(),
        project: finops::check_project_access(user.i64("id"), is_admin_key(key, user), project_ref, &model).map_err(|(status, why)| no(status, why))?.unwrap_or(0),
        tags: finops::extract_tags(headers, body),
    };
    sessions::start_session(st, user, key, &t, &region, (price, storage_rate, traffic_rate), &from).await.map_err(|(status, why)| no(status, why))
}
