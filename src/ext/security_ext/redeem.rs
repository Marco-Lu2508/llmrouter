//! Redemption Codes (Gutscheine): Admin erzeugt Codes, Nutzer löst sie ein.
//!
//! Klartext-Codes (`LR-XXXX-XXXX-XXXX`) werden nur einmalig angezeigt — gespeichert werden Hash
//! (SHA-256, über `security::hash_key` HMAC) und ein kurzes Präfix. Einlösen läuft atomar in einer
//! Transaktion: aktiv, nicht abgelaufen, `used_count < max_uses`, nicht doppelt vom selben Nutzer.
//! Betrag wird in USD als Zahlung für den aktuellen Monat verbucht; `month_grant` schaltet einen
//! Monat frei. Fehlversuche werden gedrosselt (`throttled("redeem:…", 10, 900)`).
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::Form;
use crate::db::{self, Row, RowExt};
use crate::ui::{self, ReqInfo, client_ip, go, hit, need_user, throttled};

/// Zufälligen Code im Format `LR-XXXX-XXXX-XXXX` erzeugen (Alphabet ohne verwechselbare Zeichen).
/// Rejection Sampling: Bytes ≥ größtes Vielfaches der Alphabetlänge werden verworfen, damit die
/// Zeichenverteilung exakt gleichmäßig ist (statt Modulo-Verzerrung). Die erzeugten Codes bleiben
/// für das Alphabet deterministisch aus denselben Zufallsbytes ableitbar (Testbarkeit unverändert).
pub fn new_code() -> String {
    const A: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    // 248 = 8 × 31: Bytes darunter werden verworfen (Rejection Sampling gegen Modulo-Bias).
    const LIMIT: u8 = 248;
    let mut raw: Vec<u8> = Vec::with_capacity(12);
    let mut buf = [0u8; 32];
    while raw.len() < 12 {
        rand::fill(&mut buf);
        for b in buf {
            if b < LIMIT && raw.len() < 12 {
                raw.push(A[(b % A.len() as u8) as usize]);
            }
        }
    }
    let s: String = raw.iter().map(|x| *x as char).collect();
    format!("LR-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12])
}

/// Code normalisieren (Großbuchstaben, Gruppierung entfernen) für die Hash-Prüfung.
pub fn normalize_code(code: &str) -> String {
    code.trim().to_uppercase()
}

/// Hash eines Codes für die DB (HMAC wie bei API-Keys — kein Klartext im Bestand).
pub fn code_hash(code: &str) -> String {
    crate::security::hash_key(&normalize_code(code))
}

/// Kurzes, nicht geheimes Präfix zur Anzeige (erste Gruppe).
pub fn code_prefix(code: &str) -> String {
    let n = normalize_code(code);
    let parts: Vec<&str> = n.split('-').collect();
    if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        format!("{}-{}", parts[0], parts[1])
    } else {
        n.chars().take(7).collect()
    }
}

/// Code mit SHA-256-Hex (alternativ akzeptiert — für ältere Einträge/Kompatibilität).
fn code_hash_sha256(code: &str) -> String {
    hex::encode(<Sha256 as Digest>::digest(normalize_code(code).as_bytes()))
}

pub enum RedeemOutcome {
    Ok { amount: f64, month_granted: Option<String> },
    Invalid,
    Expired,
    Disabled,
    Exhausted,
    AlreadyUsed,
    /// Monat ist schon komplett bezahlt (`payments.amount` = NULL); der Code bleibt unverbraucht.
    MonthPaid,
}

/// Atomar einlösen (Transaktion). Schreibt `redemption_uses` + ggf. `payments`-Eintrag.
pub fn redeem(user_id: i64, raw_code: &str) -> Result<RedeemOutcome, rusqlite::Error> {
    let hash = code_hash(raw_code);
    let hash_alt = code_hash_sha256(raw_code);
    db::tx(|c| {
        let row = db::q1_on(c, "SELECT * FROM redemption_codes WHERE code_hash=? OR code_hash=?", rusqlite::params![hash, hash_alt])?;
        let Some(cd) = row else { return Ok(RedeemOutcome::Invalid) };
        if !cd.bool("active") {
            return Ok(RedeemOutcome::Disabled);
        }
        let now = db::now();
        if let Some(exp) = cd.opt_f64("expires_at").filter(|e| *e != 0.0) && now >= exp {
            return Ok(RedeemOutcome::Expired);
        }
        let id = cd.i64("id");
        if cd.i64("used_count") >= cd.i64("max_uses") {
            return Ok(RedeemOutcome::Exhausted);
        }
        let seen = db::q1_on(c, "SELECT 1 FROM redemption_uses WHERE code_id=? AND user_id=?", rusqlite::params![id, user_id])?;
        if seen.is_some() {
            return Ok(RedeemOutcome::AlreadyUsed);
        }
        let amount = cd.f64("amount_usd");
        let month_grant = cd.opt_str("month_grant").filter(|s| !s.trim().is_empty()).map(str::to_string);
        let month = month_grant.clone().unwrap_or_else(|| crate::core::month_of(None));
        let existing = db::q1_on(c, "SELECT id, amount FROM payments WHERE user_id=? AND month=?", rusqlite::params![user_id, month])?;
        if existing.as_ref().is_some_and(|p| p.opt_f64("amount").is_none()) {
            return Ok(RedeemOutcome::MonthPaid);
        }
        db::ex_count_on(c, "INSERT INTO redemption_uses(code_id, user_id, used_at) VALUES(?,?,?)", rusqlite::params![id, user_id, now])?;
        db::ex_count_on(c, "UPDATE redemption_codes SET used_count=used_count+1 WHERE id=?", rusqlite::params![id])?;
        if amount > 0.0 {
            let note = format!("Einlöse-Code {}", cd.opt_str("prefix").unwrap_or("LR-"));
            // payments hat UNIQUE(user_id, month) → bestehenden Eintrag auf-addieren
            match existing {
                Some(p) => {
                    let neu = p.f64("amount") + amount;
                    db::ex_count_on(c, "UPDATE payments SET amount=? WHERE id=?", rusqlite::params![neu, p.i64("id")])?;
                }
                None => {
                    db::ex_count_on(
                        c,
                        "INSERT INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?)",
                        rusqlite::params![user_id, month, amount, note, now],
                    )?;
                }
            }
        } else if let Some(m) = &month_grant {
            // reine Monats-Freischaltung ohne Betrag: Zahlungszeile mit 0 (Freigabe trägt)
            let note = format!("Einlöse-Code {}", cd.opt_str("prefix").unwrap_or("LR-"));
            if existing.is_none() {
                let _ = db::ex_count_on(
                    c,
                    "INSERT OR IGNORE INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?)",
                    rusqlite::params![user_id, m, 0.0, note, now],
                );
            }
        }
        Ok(RedeemOutcome::Ok { amount, month_granted: month_grant })
    })
}

/// Einlösecodes aus (Einstellung `codes_enabled`) oder Kostenstellen-Abrechnung.
fn redeem_disabled() -> bool {
    !crate::core::features::codes_enabled()
}

/// POST /settings/credits/redeem – Nutzer löst einen Code ein (mit Drossel gegen Brute-Force).
pub async fn redeem_handler(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if redeem_disabled() {
        return go("/settings/credits", None, Some("Einlösecodes sind ausgeschaltet."));
    }
    let uid = u.i64("id");
    let ip = crate::ui::session::rate_key_ip(&client_ip(&req));
    let bucket = format!("redeem:{uid}:{ip}");
    let acct_bucket = format!("redeem:{uid}");
    if throttled(&bucket, 10, 900.0) || throttled(&acct_bucket, 20, 900.0) {
        return go("/settings/credits", None, Some("Zu viele Fehlversuche – bitte später nochmal versuchen"));
    }
    let raw = f.s("code").trim().to_string();
    if raw.is_empty() || raw.chars().count() > 64 {
        hit(&bucket);
        hit(&acct_bucket);
        return go("/settings/credits", None, Some("Bitte einen Einlöse-Code eingeben"));
    }
    match redeem(uid, &raw) {
        Ok(out) => match out {
            RedeemOutcome::Ok { amount, month_granted } => {
                db::audit("code_redeem", json!({"amount_usd": amount, "month": month_granted}), Some(uid));
                let msg = match (amount > 0.0, month_granted.as_deref()) {
                    (true, Some(m)) => format!("Code eingelöst: {amount:.2} $ gutgeschrieben, Monat {m} freigeschaltet"),
                    (true, None) => format!("Code eingelöst: {amount:.2} $ gutgeschrieben"),
                    (false, Some(m)) => format!("Code eingelöst: Monat {m} freigeschaltet"),
                    _ => "Code eingelöst".to_string(),
                };
                go("/settings/credits", Some(&msg), None)
            }
            // Gutschein-Enumeration: dieselbe Meldung für unbekannt/abgelaufen/deaktiviert/aufgebraucht –
            // sonst lässt sich aus der Antwort ablesen, ob ein erratener Code existiert. Der genaue Grund
            // steht im Audit-Log für den Admin. „Schon von dir eingelöst" bleibt, weil der Nutzer das weiß.
            RedeemOutcome::Invalid | RedeemOutcome::Expired | RedeemOutcome::Disabled | RedeemOutcome::Exhausted => {
                let reason = match out {
                    RedeemOutcome::Invalid => "invalid",
                    RedeemOutcome::Expired => "expired",
                    RedeemOutcome::Disabled => "disabled",
                    _ => "exhausted",
                };
                db::audit("code_redeem_failed", json!({"reason": reason}), Some(uid));
                hit(&bucket);
                hit(&acct_bucket);
                go("/settings/credits", None, Some("Code ungültig"))
            }
            RedeemOutcome::MonthPaid => go("/settings/credits", None, Some("Dieser Monat ist schon vollständig bezahlt – der Code bleibt gültig")),
            RedeemOutcome::AlreadyUsed => {
                hit(&bucket);
                hit(&acct_bucket);
                go("/settings/credits", None, Some("Du hast diesen Code schon eingelöst"))
            }
        },
        Err(e) => {
            tracing::error!("redeem: {e}");
            go("/settings/credits", None, Some("Einlösen fehlgeschlagen – bitte später nochmal"))
        }
    }
}

// --- Admin (unter /admin/payments) -----------------------------------------------------------------------------------------------------

fn admin_ok(req: &ReqInfo, f: &Form) -> Result<(Row, crate::security::Session), Response> {
    ui::need_user(req, true, f.get("csrf"))
}

/// POST /admin/codes – 1–50 Codes erzeugen, einmalig anzeigen.
pub async fn codes_create(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match admin_ok(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if redeem_disabled() {
        return ui::go("/admin/payments", None, Some("Einlösecodes sind ausgeschaltet (Admin → Einstellungen → Abrechnung)."));
    }
    let count_raw = f.s("count").trim().to_string();
    let count: i64 = if count_raw.is_empty() { 1 } else { count_raw.parse().unwrap_or(-1) };
    if !(1..=50).contains(&count) {
        return ui::go("/admin/payments", None, Some("Bitte 1 bis 50 Codes erzeugen"));
    }
    let amount: f64 = f.s("amount_usd").trim().replace(',', ".").parse().unwrap_or(0.0);
    if !amount.is_finite() || !(0.0..=100_000.0).contains(&amount) {
        return ui::go("/admin/payments", None, Some("Betrag ungültig (0 bis 100.000 $)"));
    }
    let label: String = f.s("label").trim().chars().take(80).collect();
    let month_grant_raw = f.s("month_grant").trim().to_string();
    let month_grant: Option<String> = if month_grant_raw.is_empty() {
        None
    } else if month_grant_raw.len() == 7
        && month_grant_raw.as_bytes().get(4) == Some(&b'-')
        && month_grant_raw[..4].bytes().all(|b| b.is_ascii_digit())
        && month_grant_raw[5..].bytes().all(|b| b.is_ascii_digit())
        && matches!(month_grant_raw[5..].parse::<u32>(), Ok(1..=12))
    {
        Some(month_grant_raw)
    } else {
        return ui::go("/admin/payments", None, Some("Monat muss das Format JJJJ-MM haben (oder leer)"));
    };
    let max_uses_raw = f.s("max_uses").trim().to_string();
    let max_uses: i64 = if max_uses_raw.is_empty() { 1 } else { max_uses_raw.parse().unwrap_or(1) };
    if !(1..=1000).contains(&max_uses) {
        return ui::go("/admin/payments", None, Some("Max. Einlösungen je Code: 1 bis 1000"));
    }
    if amount <= 0.0 && month_grant.is_none() {
        return ui::go("/admin/payments", None, Some("Bitte Betrag oder Monats-Freischaltung angeben"));
    }
    let now = db::now();
    let expires_at: Option<f64> = {
        let d = f.s("expires_days").trim().to_string();
        if d.is_empty() {
            None
        } else {
            match d.replace(',', ".").parse::<f64>() {
                Ok(x) if x > 0.0 && x <= 36_500.0 => Some(now + x * 86400.0),
                _ => return ui::go("/admin/payments", None, Some("Gültigkeit in Tagen: Zahl größer als 0 oder leer")),
            }
        }
    };
    let mut plains: Vec<String> = Vec::new();
    for _ in 0..count {
        // Kollision praktisch ausgeschlossen; zur Sicherheit bis zu 5× neu würfeln
        for _try in 0..5 {
            let plain = new_code();
            let n = db::ex_count(
                "INSERT OR IGNORE INTO redemption_codes(code_hash, prefix, label, amount_usd, month_grant, max_uses, used_count, expires_at, active, created_by, created_at) VALUES(?,?,?,?,?,?,0,?,1,?,?)",
                &[&code_hash(&plain), &code_prefix(&plain), &label, &amount, &month_grant, &max_uses, &expires_at, &u.i64("id"), &now],
            );
            if n > 0 {
                plains.push(plain);
                break;
            }
        }
    }
    db::audit("codes_create", json!({"count": plains.len(), "amount_usd": amount, "month_grant": month_grant, "max_uses": max_uses}), Some(u.i64("id")));
    // Einmalig anzeigen (in der Session-Flash-ähnlichen Anzeige der Payments-Seite über Query nicht möglich:
    // stattdessen direkt hier als Banner rendern — Codes werden danach nie wieder gezeigt).
    render_codes_once(&req, &u, &_s, &plains)
}

fn render_codes_once(req: &ReqInfo, u: &Row, s: &crate::security::Session, plains: &[String]) -> Response {
    crate::admin::page_with_new_codes(req, u, s, plains)
}

/// POST /admin/codes/{id}/toggle
pub async fn code_toggle(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match admin_ok(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if redeem_disabled() {
        return ui::go("/admin/payments", None, Some("Einlösecodes sind ausgeschaltet (Admin → Einstellungen → Abrechnung)."));
    }
    let n = db::ex_count("UPDATE redemption_codes SET active=1-active WHERE id=?", &[&id]);
    if n == 0 {
        return (StatusCode::NOT_FOUND, "Code nicht gefunden").into_response();
    }
    db::audit("code_toggle", json!({"id": id}), Some(u.i64("id")));
    ui::go("/admin/payments", Some("Code umgeschaltet"), None)
}

/// POST /admin/codes/{id}/delete
pub async fn code_delete(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match admin_ok(&req, &f) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if redeem_disabled() {
        return ui::go("/admin/payments", None, Some("Einlösecodes sind ausgeschaltet (Admin → Einstellungen → Abrechnung)."));
    }
    let n = db::ex_count("DELETE FROM redemption_codes WHERE id=?", &[&id]);
    if n == 0 {
        return (StatusCode::NOT_FOUND, "Code nicht gefunden").into_response();
    }
    db::audit("code_delete", json!({"id": id}), Some(u.i64("id")));
    ui::go("/admin/payments", Some("Code gelöscht"), None)
}
