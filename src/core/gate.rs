//! Zentrale Key-Prüfung für alle Eingänge (Proxy, Gateways, Dateien, Worker, Moderation, Playground):
//! Sperren und Limits sind eine Eigenschaft des Keys, nicht des Pfads. Die Meldung in `Deny::why` ist
//! fertig (mit Markennamen-Präfix, wo es die bisherigen Texte schon waren) – Aufrufer übernehmen sie direkt.
use super::key::key_state;
use super::{access_state, limit_state, now_ts};
use crate::db::{self, Row, RowExt};

/// Wofür der Key benutzt wird – steuert Management-Key-Sperre und Aktiv-Prüfung.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    /// Inferenz und alles, was Kosten auslösen kann (Proxy, MCP, Realtime, Moderation, Batch-Worker).
    Infer,
    /// Datei-API (`/v1/files`) – wie Inferenz, inklusive Management-Key-Sperre.
    Files,
    /// Durchreichen an einen Provider (Passthrough, nur Administratoren).
    Pass,
    /// Web-Playground mit Session statt API-Key: der interne Playground-Key ist absichtlich inaktiv.
    Playground,
    /// Nur eigene Daten lesen (`/v1/key`, `/v1/generation`, Modellliste): aktiv, nicht abgelaufen, nicht gesperrt.
    Read,
    /// Eigene Ressourcen verwalten (Sub-Keys, Sitzungen, Projekte, Prompts …) und Admin-APIs: wie `Read`, aber ohne
    /// Management-Keys und mit SSO-Pflicht. Limits und Zahlungsstatus zählen nicht – sie dürfen niemanden aus der
    /// Verwaltung aussperren. Eine nötige Admin-Rolle prüft der Aufrufer.
    Manage,
}

/// Ablehnung der zentralen Prüfung: HTTP-Status, fertiger Meldungstext, Fehlerart für die API.
pub struct Deny {
    pub status: u16,
    pub why: String,
    pub kind: &'static str,
}

fn deny(status: u16, why: String, kind: &'static str) -> Deny {
    Deny { status, why, kind }
}

/// Ist der Key abgelaufen (`expires_at` gesetzt und in der Vergangenheit)?
pub fn is_expired(key: &Row) -> bool {
    key.opt_f64("expires_at").filter(|e| *e != 0.0).is_some_and(|e| now_ts() >= e)
}

/// Die eine Prüfung: aktiv, Ablauf, Key-Limit/-Modell/RPM (`key_state`), Monatsfreigabe und -limit
/// des Nutzers, Management-Key-Verbot, Team-Sperre/-Budget und Abteilungs-Sperre/-Budget.
pub fn gate(key: &Row, user: &Row, u: Use, model: Option<&str>, track_rpm: bool) -> Result<(), Deny> {
    check(key, user, u, model, track_rpm)?;
    if is_counted() {
        return Ok(());
    }
    // Erst GANZ AM ENDE konsumieren, damit abgelehnte Team-/Org-Requests kein Sub-Key-Kontingent verbrennen!
    if matches!(u, Use::Infer | Use::Files | Use::Pass | Use::Playground) { consume(key) } else { Ok(()) }
}

tokio::task_local! {
    static COUNTED: ();
}

/// Läuft gerade ein schon gezählter Request (`counted`)?
pub fn is_counted() -> bool {
    COUNTED.try_with(|()| ()).is_ok()
}

/// Führt `f` als Teil eines schon gezählten Requests aus: `gate` und `key_state` prüfen darin weiter alles, zählen aber nicht
/// noch einmal.
pub async fn counted<F: std::future::Future>(f: F) -> F::Output {
    COUNTED.scope((), f).await
}

/// Zählt den Request auf das Kontingent eines Ephemeral-Sub-Keys (bei normalen Keys ohne Wirkung).
pub fn consume(key: &Row) -> Result<(), Deny> {
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
        if let Err((st, msg)) = crate::ext::v3::ephemeral::consume_request(key.str("key_hash")) {
            return Err(Deny { status: st, why: msg, kind: "ephemeral_limit" });
        }
        // Key-Hash zentral im v3-Request-Kontext hinterlegen → greift für ALLE Endpunkte (auch Nicht-Chat!).
        crate::ext::v3::set_ephemeral_key(key.str("key_hash"));
    }
    Ok(())
}

/// Wie `gate`, verbraucht aber kein Kontingent. Für Eingänge, die mehrere Kandidaten prüfen; danach einmal `consume`.
pub fn check(key: &Row, user: &Row, u: Use, model: Option<&str>, track_rpm: bool) -> Result<(), Deny> {
    if u != Use::Playground && !key.bool("active") {
        return Err(deny(401, "API-Key deaktiviert".into(), "key_disabled"));
    }
    if u != Use::Manage
        && let Some(why) = crate::core::endpoints::key_denied(key)
    {
        return Err(deny(403, why, "endpoint_not_allowed"));
    }
    if matches!(u, Use::Read | Use::Manage) {
        if is_expired(key) {
            return Err(deny(401, crate::brand::msg("API-Key abgelaufen"), "key_expired"));
        }
        if let Some(ip) = crate::ext::security_ext::current_ip() {
            let raw = key.opt_str("ip_allowlist").unwrap_or("");
            if !raw.trim().is_empty() && !crate::ext::security_ext::ip::allowed(&ip, raw) {
                return Err(deny(403, "IP-Adresse nicht in der Allowlist dieses API-Keys".into(), "ip_not_allowed"));
            }
        }
        if ["admin_disabled", "org_disabled", "team_disabled"].iter().any(|f| key.bool(f)) {
            return Err(deny(403, "API-Key ist gesperrt".into(), "key_disabled"));
        }
        if u == Use::Manage {
            if crate::ext::api_extra::is_mgmt(key) {
                return Err(deny(403, crate::ext::api_extra::MGMT_BLOCK.into(), "management_key"));
            }
            // SSO-Pflicht (überfälliger Login) wie auf dem Inferenz-Weg.
            let (ok, st, why) = crate::ext::org::key_check(key, user);
            if !ok {
                return Err(deny(st, why, if st == 401 { "sso_login_required" } else { "key_disabled" }));
            }
        }
        return Ok(());
    }
    if key.bool("admin_disabled") {
        return Err(deny(403, "Key wurde von einem Admin gesperrt".into(), "key_disabled"));
    }
    let (ok, st, why) = key_state(key, model, track_rpm);
    if !ok {
        let kind = if st == 401 {
            "key_expired"
        } else if st == 403 {
            "model_not_allowed"
        } else {
            "limit_exceeded"
        };
        return Err(deny(st, crate::brand::msg(&why), kind));
    }
    // IP-Allowlist des Keys (feat-security): Client-IP kommt über den Request-Kontext
    // (`security_ext::CLIENT_IP`, gesetzt per Layer in `security_ext::router`). Ohne Kontext
    // (Worker ohne Request) wird nur geprüft, wenn eine IP bekannt ist — Rückwärtskompatibilität
    // der Signatur bleibt erhalten; Eingänge mit Request setzen den Kontext.
    if u != Use::Playground
        && let Some(ip) = crate::ext::security_ext::current_ip()
    {
        let raw = key.opt_str("ip_allowlist").unwrap_or("");
        if !raw.trim().is_empty() && !crate::ext::security_ext::ip::allowed(&ip, raw) {
            return Err(deny(403, "IP-Adresse nicht in der Allowlist dieses API-Keys".into(), "ip_not_allowed"));
        }
    }
    let (ok, why) = access_state(user);
    if !ok {
        return Err(deny(402, crate::brand::msg(&format!("{why}. Zahlung beim Admin melden.")), "payment_required"));
    }
    let (ok, why) = limit_state(user);
    if !ok {
        return Err(deny(429, crate::brand::msg(&why), "limit_exceeded"));
    }
    if matches!(u, Use::Infer | Use::Files | Use::Pass | Use::Playground) {
        if crate::ext::api_extra::is_mgmt(key) {
            return Err(deny(403, crate::ext::api_extra::MGMT_BLOCK.into(), "management_key"));
        }
        let (ok, st, why) = crate::ext::teams::check(key, user);
        if !ok {
            return Err(deny(st, crate::brand::msg(&why), "limit_exceeded"));
        }
        let (ok, st, why) = crate::ext::org::key_check(key, user);
        if !ok {
            let kind = match st {
                401 => "sso_login_required",
                402 => "budget_exceeded",
                _ => "key_disabled",
            };
            return Err(deny(st, why, kind));
        }
        // Subscription-Quota (user_subscriptions): blockt ab Erreichen des Perioden-Kontingents.
        // Eine abgelaufene Periode wird hier sofort zurückgesetzt, nicht erst beim stündlichen Aufräumen.
        if let Some(sub) = crate::ext::v3::subscriptions_api::current(user.i64("id"))
            && sub.exhausted()
        {
            return Err(deny(402, format!("Abo-Kontingent erschöpft ({})", sub.plan), "subscription_quota_exceeded"));
        }
    }
    Ok(())
}

/// Wie `gate`, lädt Key und Nutzer aber frisch aus der DB (Worker und laufende Sitzungen).
pub fn gate_fresh(key_id: i64, user_id: i64, u: Use, model: Option<&str>, track_rpm: bool) -> Result<(Row, Row), Deny> {
    let Some(key) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&key_id]) else {
        return Err(deny(401, "API-Key deaktiviert".into(), "key_disabled"));
    };
    let Some(user) = db::q1("SELECT * FROM users WHERE id=?", &[&user_id]) else {
        return Err(deny(401, "API-Key deaktiviert".into(), "key_disabled"));
    };
    gate(&key, &user, u, model, track_rpm)?;
    Ok((key, user))
}
