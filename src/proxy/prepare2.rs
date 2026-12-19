//! Zweiter Teil von `prepare`: Tier-Prüfung, Routing-Begründung, Budget-Reservierung.
use serde_json::{Value, json};

use super::decision::{DecisionIn, route_decision};
use super::fields::int_or0;
use super::prepare::{PrepIn, Prepared, log_reject};
use super::util::{err, route_row, truthy, Rsp};
use crate::core::{self, Route};
use crate::db::{self, RowExt};
use crate::tiers;

fn set(body: &mut Value, k: &str, v: Value) {
    if let Some(o) = body.as_object_mut() {
        o.insert(k.to_string(), v);
    }
}

/// `1.234` → "1.234" (Tausenderpunkt) für die middle-out-Notiz.
fn dots(n: i64) -> String {
    super::util::group(n)
}

pub(super) fn finish(i: PrepIn) -> Result<Prepared, Rsp> {
    let PrepIn { in_fmt, endpoint, key, user, mut body, mut chk, model, variant, tier, web, mut routes, base, mut why_out, meta, cctx, signer_used, prof_raw, ck, mo_info, slug, ctx_used } = i;
    let uid = user.i64("id");
    if routes.is_empty() {
        let funds = db::q1(
            &format!(
                "SELECT 1 FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id \
                 WHERE r.model_id=? AND r.enabled=1 AND p.enabled=1 AND {} AND NOT {} LIMIT 1",
                core::routing::VIA_OK,
                core::routing::FUNDS_OK
            ),
            &[&model.i64("id")],
        );
        if funds.is_some() {
            return Err(err(in_fmt, 503, &format!("'{slug}' ist gerade nicht verfügbar (Anbieter-Konto) – der Admin ist informiert"), Some("model_unavailable")));
        }
        return Err(err(in_fmt, 503, &format!("Für '{slug}' ist gerade kein Provider verfügbar"), None));
    }
    if tier.as_deref() == Some("invalid") {
        return Err(err(in_fmt, 400, "Unbekanntes service_tier – erlaubt: standard, flex, fast (priority), ultrafast", Some("invalid_request_error")));
    }
    match tier.as_deref() {
        Some(t) if t != "standard" => {
            if !core::models::allowed_tiers_for(Some(user)).contains(t) {
                return Err(err(in_fmt, 403, &format!("Service-Tier '{t}' ist für deinen Account nicht freigeschaltet – bitte Admin fragen"), None));
            }
            for r in &routes {
                if tiers::factors(r, t, None).is_none() {
                    why_out.insert(r.route_id, format!("kein {t}-Tarif"));
                }
            }
            routes.retain(|r| tiers::factors(r, t, None).is_some());
            if routes.is_empty() {
                return Err(err(in_fmt, 400, &format!("'{slug}' bietet bei keinem Provider das Tier '{t}' an"), Some("invalid_request_error")));
            }
        }
        _ if endpoint != "embeddings" => {
            // Endpoints, die es NUR als Fast/Flex gibt (z. B. OpenRouter „…/fast“), nie für Standard-Requests nehmen
            routes.retain(|r| tiers::factors(r, "standard", None).is_some());
            if routes.is_empty() {
                let mut all: Vec<String> = core::routing::routes_for(model.i64("id"), None, Some(user))
                    .iter()
                    .flat_map(|r| tiers::available(&route_row(r), None))
                    .collect();
                all.sort_by_key(|t| tiers::TIERS.iter().position(|x| x == t).unwrap_or(99));
                all.dedup();
                all.sort();
                return Err(err(in_fmt, 400, &format!("'{slug}' gibt es nur mit service_tier ({})", all.join(", ")), Some("invalid_request_error")));
            }
        }
        _ => {}
    }
    set(&mut body, "_lr_tier", tier.clone().map(Value::from).unwrap_or(Value::Null));
    set(&mut body, "_lr_fmt", json!(in_fmt));
    set(&mut body, "_lr_ck", ck.clone().map(Value::from).unwrap_or(Value::Null));
    set(&mut body, "_lr_pt", json!(prof_raw));
    set(&mut body, "_lr_uid", json!(uid));
    let mut dec = route_decision(&DecisionIn { variant, meta: Some(&meta), ctx: ctx_used.as_ref(), signer: signer_used }, &base, &routes, &why_out);
    if let Some(a) = body.get("_lr_auto").filter(|v| truthy(Some(v))).and_then(Value::as_str) {
        dec.note = format!("{a} · {}", dec.note);
    }
    if let Some(p) = body.get("_lr_preset").filter(|v| truthy(Some(v))).and_then(Value::as_str) {
        dec.note = format!("Preset @preset/{p} · {}", dec.note);
    }
    if let Some(w) = web {
        set(&mut body, "_lr_web", w);
        dec.note = format!("Websuche über OpenRouter (Kosten laut OpenRouter) · {}", dec.note);
    }
    if let Some(mo) = mo_info.filter(|m| endpoint != "embeddings" && (m.removed != 0 || m.truncated != 0)) {
        let tr_s = if mo.truncated != 0 { format!(", {} Zeichen gekürzt", dots(mo.truncated)) } else { String::new() };
        dec.note = format!("middle-out: {} Nachrichten entfernt{tr_s} ({} → {} Tokens) · {}", mo.removed, dots(mo.before), dots(mo.after), dec.note);
    }
    if endpoint == "responses" {
        chk = {
            let mut c = chk;
            set(&mut c, "_lr_tier", tier.clone().map(Value::from).unwrap_or(Value::Null));
            set(&mut c, "service_tier", body.get("service_tier").cloned().unwrap_or(Value::Null));
            c
        };
    }
    // `_lr_*` (Geo-Host, Geo-Wunsch, No-Fallback) nur intern – nie zum Anbieter schicken.
    if let Some(o) = body.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
        o.remove("_lr_no_fallback");
    }
    // M1: parallele Requests pro Nutzer begrenzen + Budget reservieren, damit Limits nicht überzogen werden.
    // H1: gegen die TEUERSTE Kandidaten-Route reservieren (Fallback darf die Schätzung nicht sprengen).
    let (ok, why, ticket) = core::reserve_candidates(user, if endpoint == "responses" { &chk } else { &body }, Some(&routes), Some(key));
    if !ok {
        log_reject(user, Some(key), &slug, 429, &crate::brand::msg(&why), &body);
        return Err(err(in_fmt, 429, &crate::brand::msg(&why), Some("limit_exceeded")));
    }
    let _: Option<&Route> = None;
    let _ = int_or0(None);
    Ok(Prepared { model, routes, body, ticket, decision: dec, cctx })
}
