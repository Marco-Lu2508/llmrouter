//! Regelmäßiger Abgleich: für jede Identität des IdP die Person im Verzeichnis neu suchen.
//! Gefunden → `provision(.., Purpose::Sync)`; nicht gefunden → `provision::deprovision`.
//! Schutz: Server-/Bind-Fehler oder zu viele Sperrungen in einem Lauf → nichts ändern.
use serde_json::{Value, json};

use super::client;
use super::Cfg;
use crate::db::{self, RowExt};
use crate::ext::idp::{self, Idp};
use crate::ext::org::provision::{self, Purpose};

#[derive(Clone, Debug, Default)]
pub struct SyncState {
    pub ok: bool,
    pub n: i64,
    pub deact: i64,
    pub err: String,
}

pub fn read_status(idp_id: i64) -> Option<Value> {
    let raw = db::get_setting(&format!("ldap_sync_{idp_id}"));
    if raw.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(&raw).ok().filter(|v| v.is_object())
}

fn write_status(idp_id: i64, st: &SyncState) {
    let v = json!({"ts": db::now(), "ok": st.ok, "n": st.n, "deact": st.deact, "err": st.err});
    db::set_setting(&format!("ldap_sync_{idp_id}"), &v.to_string());
}

pub fn fmt_ts(ts: f64) -> String {
    chrono::DateTime::from_timestamp(ts.trunc() as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M").to_string())
        .unwrap_or_default()
}

fn due(idp: &Idp, cfg: &Cfg) -> bool {
    if cfg.sync_minutes <= 0 {
        return false;
    }
    match read_status(idp.id).and_then(|v| v.get("ts").and_then(|t| t.as_f64())) {
        Some(ts) => db::now() - ts >= cfg.sync_minutes as f64 * 60.0,
        None => true,
    }
}

/// Hintergrund-Abgleich aller fälligen LDAP-IdPs (wird jede Minute aufgerufen).
pub async fn sync_all() {
    for idp in idp::list(true) {
        if idp.kind != "ldap" {
            continue;
        }
        let cfg = Cfg::from_idp(&idp);
        if cfg.bind_dn.trim().is_empty() || !due(&idp, &cfg) {
            continue;
        }
        let _ = sync_one(&idp).await;
    }
}

/// Einen IdP jetzt abgleichen (Status wird in `ldap_sync_<id>` gespeichert).
pub async fn sync_one(idp: &Idp) -> SyncState {
    let cfg = Cfg::from_idp(idp);
    let subjects: Vec<String> = db::q("SELECT subject FROM user_identities WHERE idp_id=? ORDER BY subject", &[&idp.id])
        .iter()
        .map(|r| r.str("subject").to_string())
        .filter(|s| !s.trim().is_empty())
        .collect();
    let total = subjects.len() as i64;
    if total == 0 {
        let st = SyncState { ok: true, n: 0, deact: 0, err: String::new() };
        write_status(idp.id, &st);
        return st;
    }
    let abort = |st: SyncState| -> SyncState {
        write_status(idp.id, &st);
        db::audit("ldap_sync", json!({"idp": idp.id, "n": st.n, "deact": st.deact, "err": st.err}), None);
        st
    };
    let mut ldap = match client::connect(&cfg).await {
        Ok(v) => v,
        Err(e) => {
            return abort(SyncState { ok: false, n: 0, deact: 0, err: e });
        }
    };
    if let Err(e) = client::bind(&mut ldap, &cfg, cfg.bind_dn.trim(), &idp.secret()).await {
        let _ = ldap.unbind().await;
        return abort(SyncState { ok: false, n: 0, deact: 0, err: format!("Service-Bind fehlgeschlagen: {e}") });
    }
    // Phase 1: alle Personen suchen. Jeder Serverfehler bricht ab, bevor irgendetwas geändert wird.
    enum Found {
        Entry(client::Entry),
        Missing,
    }
    let mut results: Vec<(String, Found)> = Vec::with_capacity(subjects.len());
    for subj in &subjects {
        match client::find_by_subject(&mut ldap, &cfg, subj).await {
            Ok(Some(entry)) => results.push((subj.clone(), Found::Entry(entry))),
            Ok(None) => results.push((subj.clone(), Found::Missing)),
            Err(e) => {
                let _ = ldap.unbind().await;
                return abort(SyncState { ok: false, n: 0, deact: 0, err: format!("Suche fehlgeschlagen: {e}") });
            }
        }
    }
    // Schutzschwelle: mehr als 30 % Sperrungen (bei mindestens 5 Identitäten) → abbrechen.
    let would_deactivate = results
        .iter()
        .filter(|(_, f)| match f {
            Found::Missing => true,
            Found::Entry(e) => client::is_disabled(&cfg, e),
        })
        .count() as i64;
    if total >= 5 && would_deactivate * 100 > total * 30 {
        let _ = ldap.unbind().await;
        db::audit("ldap_sync_guard", json!({"idp": idp.id, "would": would_deactivate, "total": total}), None);
        return abort(SyncState {
            ok: false,
            n: total,
            deact: 0,
            err: format!("Schutzschwelle: {would_deactivate} von {total} würden gesperrt – es wurde nichts geändert"),
        });
    }
    // Phase 2: anwenden.
    let mut deact: i64 = 0;
    let mut first_err = String::new();
    for (subj, found) in &results {
        match found {
            Found::Missing => {
                if provision::deprovision(idp, subj, "ldap_sync_not_found") {
                    deact += 1;
                }
            }
            Found::Entry(entry) => {
                let groups = client::fetch_groups(&mut ldap, &cfg, entry).await;
                let ext = client::build_identity(&cfg, entry, groups);
                if let Err(msg) = provision::provision(idp, &ext, Purpose::Sync) && first_err.is_empty() {
                    first_err = msg;
                }
            }
        }
    }
    let _ = ldap.unbind().await;
    let st = SyncState { ok: true, n: total, deact, err: first_err };
    write_status(idp.id, &st);
    db::audit("ldap_sync", json!({"idp": idp.id, "n": st.n, "deact": st.deact, "err": st.err}), None);
    st
}
