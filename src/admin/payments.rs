//! Freigaben & Abrechnung (`/admin/payments`): Monatsraster je Nutzer, Zahlung markieren/zurücknehmen, Zahlungslog,
//! Anbieter-Abgleich. Tupel-Lookups für das Template laufen über `tuples::Pairs`.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use minijinja::Value as MjValue;
use serde_json::{Value, json};

use super::helpers::{admin, ctx, fget, fstr, opt_float, page_v};
use super::tuples::{Pairs, ctx_mj};
use crate::billing_sync;
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::security::Session;
use crate::ui;
use crate::ui::req::{ReqInfo, parse_urlencoded};

/// GET /admin/payments
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let post = core::billing_mode() == "postpaid";
    let internal = core::billing_mode() == "internal";
    let m_now = core::month_of(None);
    let months = core::month_range(&m_now, 5, if post { 0 } else { 2 });
    let us = db::q("SELECT * FROM users WHERE role!='admin' ORDER BY active DESC, email", &[]);

    // Alle Zahlungen einmal laden (kein N+1): (user_id, month) → Zeile
    let mut paid_rows: HashMap<(i64, String), Row> = HashMap::new();
    for p in db::q("SELECT * FROM payments", &[]) {
        paid_rows.insert((p.i64("user_id"), p.str("month").to_string()), p);
    }

    let mut paid = Pairs::default();
    let mut bills = Pairs::default();
    let mut totals: HashMap<String, f64> = HashMap::new();
    let mut owed: HashMap<String, f64> = HashMap::new();
    for mm in &months {
        totals.insert(mm.clone(), 0.0);
        owed.insert(mm.clone(), 0.0);
    }
    for x in &us {
        let uid = x.i64("id");
        for mm in &months {
            let b = core::month_bill(x, mm);
            let is_paid = paid_rows.get(&(uid, mm.clone()));
            if let Some(p) = is_paid {
                paid.set(uid, mm, ui::json_value(Value::Object(p.clone())));
                *totals.entry(mm.clone()).or_default() += p.f64("amount");
            } else if !x.bool("exempt") {
                *owed.entry(mm.clone()).or_default() += b.f64("total");
            }
            bills.set(uid, mm, ui::json_value(Value::Object(b)));
        }
    }

    let log = db::q(
        "SELECT p.*, u.email, u.name FROM payments p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 30",
        &[],
    );
    let recon = db::q(
        "SELECT d.*, p.name pname, p.label plabel FROM provider_days d JOIN providers p ON p.id=d.provider_id \
         ORDER BY d.day DESC, p.name LIMIT 60",
        &[],
    );
    let recon_src: Vec<Value> = db::q("SELECT * FROM providers WHERE enabled=1", &[])
        .into_iter()
        .filter_map(|p| {
            let kind = match billing_sync::kind(Some(&p))? {
                billing_sync::Kind::OpenRouter => "openrouter",
                billing_sync::Kind::OpenAi => "openai",
                billing_sync::Kind::Anthropic => "anthropic",
            };
            let name = p.opt_str("label").filter(|l| !l.is_empty()).unwrap_or(p.str("name"));
            Some(json!({"name": name, "kind": kind}))
        })
        .collect();
    let est_open = db::q1(
        "SELECT COUNT(*) n, SUM(cost) c FROM usage WHERE cost_src='est' AND month=?",
        &[&m_now],
    )
    .map(Value::Object)
    .unwrap_or(Value::Null);
    let grace_days = db::get_setting("grace_days").parse::<i64>().unwrap_or(0);
    // feat-security: Einlöse-Codes (Gutscheine) — nur Hash + Präfix, nie Klartext.
    let codes = db::q("SELECT * FROM redemption_codes ORDER BY created_at DESC, id DESC LIMIT 100", &[]);

    let totals_j: serde_json::Map<String, Value> = totals.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let owed_j: serde_json::Map<String, Value> = owed.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let mut c = ctx_mj(ctx(vec![
        ("months", json!(months)),
        ("users", Value::Array(us.into_iter().map(Value::Object).collect())),
        ("log", Value::Array(log.into_iter().map(Value::Object).collect())),
        ("recon", Value::Array(recon.into_iter().map(Value::Object).collect())),
        ("recon_src", Value::Array(recon_src)),
        ("est_open", est_open),
        ("totals", Value::Object(totals_j)),
        ("owed", Value::Object(owed_j)),
        ("post", json!(post)),
        ("internal", json!(internal)),
        ("rate", json!(core::eur_rate())),
        ("prev_month", json!(core::prev_month(&m_now))),
        ("grace_days", json!(grace_days)),
        ("now_month", json!(m_now)),
        ("codes", Value::Array(codes.into_iter().map(Value::Object).collect())),
    ]));
    c.insert("paid".into(), paid.into_value());
    c.insert("bills".into(), bills.into_value());
    page_v(&req, &u, &s, "admin/payments.html", c)
}

/// GET/POST-Anzeige nach dem Erzeugen: Payments-Seite mit einmaliger Code-Liste (feat-security).
/// Wird von `security_ext::redeem::codes_create` nach dem Anlegen aufgerufen (die Routen
/// `/admin/codes*` liegen im Security-Router, die Seite hier rendert das Template).
pub fn page_with_new_codes(req: &ReqInfo, u: &Row, s: &Session, plains: &[String]) -> Response {
    let codes = db::q("SELECT * FROM redemption_codes ORDER BY created_at DESC, id DESC LIMIT 100", &[]);
    let mut c = ctx_mj(ctx(vec![
        ("months", json!(core::month_range(&core::month_of(None), 5, 0))),
        ("users", Value::Array(vec![])),
        ("log", Value::Array(vec![])),
        ("recon", Value::Array(vec![])),
        ("recon_src", Value::Array(vec![])),
        ("est_open", Value::Null),
        ("totals", json!({})),
        ("owed", json!({})),
        ("post", json!(false)),
        ("internal", json!(false)),
        ("rate", json!(core::eur_rate())),
        ("prev_month", json!(core::prev_month(&core::month_of(None)))),
        ("grace_days", json!(db::get_setting("grace_days").parse::<i64>().unwrap_or(0))),
        ("now_month", json!(core::month_of(None))),
        ("codes", Value::Array(codes.into_iter().map(Value::Object).collect())),
        ("new_codes", json!(plains)),
    ]));
    c.insert("paid".into(), Pairs::default().into_value());
    c.insert("bills".into(), Pairs::default().into_value());
    page_v(req, u, s, "admin/payments.html", c)
}

/// POST /admin/payments/toggle – Monat als bezahlt markieren bzw. Freigabe zurücknehmen.
pub async fn toggle(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !crate::core::features::personal_billing() {
        return super::helpers::err_go("/admin/payments", "Private Zahlungen sind bei Kostenstellen-Abrechnung deaktiviert.");
    }
    // Fehlende/ungültige Pflichtfelder → 422 (wie FastAPI). Bewusst kein Redirect: API-artige
    // Aufrufer (Tests/Skripte) erwarten den Status, Browser-Formulare liefern immer beide Felder.
    let (Some(uid), month) = (fget(&f, "user_id").and_then(|v| v.trim().parse::<i64>().ok()), fstr(&f, "month")) else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "Ungültige Eingabe").into_response();
    };
    if month.is_empty() {
        return (StatusCode::UNPROCESSABLE_ENTITY, "Ungültige Eingabe").into_response();
    }
    let back_in = fstr(&f, "back");
    let back = if back_in.starts_with("/admin") { back_in } else { "/admin/payments".to_string() };
    let Some(x) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return super::helpers::err_go(&back, "Ungültig");
    };
    if month.chars().count() != 7 {
        return super::helpers::err_go(&back, "Ungültig");
    }
    let label = ui::fmt::month(&MjValue::from(month.as_str()));
    let email = x.str("email").to_string();

    if core::is_paid(uid, &month) {
        db::ex("DELETE FROM payments WHERE user_id=? AND month=?", &[&uid, &month]);
        db::audit("payment_revoke", json!({"user": email, "month": month}), Some(u.i64("id")));
        return super::helpers::ok_go(&back, &format!("Freigabe {label} für {email} zurückgenommen"));
    }
    if core::billing_mode() == "postpaid" && month >= core::month_of(None) {
        return super::helpers::err_go(&back, &format!("{label} läuft noch – bezahlt wird nach Monatsende"));
    }
    let amount_in = fstr(&f, "amount");
    let amt = if amount_in.trim().is_empty() {
        let b = core::month_bill(&x, &month);
        // Vorkasse gibt den Monat zum festen Beitrag frei, so steht es auch auf der Seite und beim Nutzer.
        if core::billing_mode() == "prepaid" { b.f64("fee") } else { b.f64("total") }
    } else {
        match opt_float(&amount_in) {
            Some(a) => a,
            None => return super::helpers::err_go(&back, "Betrag ungültig"),
        }
    };
    if !(0.0..=100000.0).contains(&amt) {
        return super::helpers::err_go(&back, "Betrag ungültig");
    }
    let note = fstr(&f, "note").trim().to_string();
    let note_v: Option<String> = if note.is_empty() { None } else { Some(note) };
    let now = db::now();
    db::ex(
        "INSERT INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?)",
        &[&uid, &month, &amt, &note_v, &now],
    );
    db::audit("payment_mark", json!({"user": email, "month": month, "amount": amt}), Some(u.i64("id")));
    super::helpers::ok_go(&back, &format!("{email}: {label} als bezahlt markiert ({amt:.2} €)"))
}
