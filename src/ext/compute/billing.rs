//! Laufzeit-Abrechnung: kleine Schritte nach Sekunden (+ Speicher + Verkehr), genau einmal gebucht.
//!
//! Jede Buchung schreibt eine `usage`-Zeile mit `gen_id = cmpb_<sitzungs-id>_<fensternummer>` und erhöht erst
//! danach die gebuchten Zähler in der Sitzung – ein Neustart mitten im Fenster bucht daher nichts doppelt
//! (der Schritt läuft einfach weiter, wo er war). Die Reservierung vor dem Start verhindert, dass ein Nutzer
//! mehr starten kann, als sein Budget hergibt; der Reaper stoppt, sobald das Budget erreicht ist.

use serde_json::{Value, json};

use crate::core::{self};
use crate::db::{self, Row, RowExt};
use crate::media_api::ceil8;

use super::store;

/// Abrechnungs-Schritt: alle 60 Sekunden buchen (klein genug für „Kosten live“, groß genug gegen Zeilenflut).
pub const STEP_SECONDS: f64 = 60.0;
/// Verkehrs-Schätzung je Proxy-Anfrage in GB, solange der Anbieter keine Zähler liefert (Anzeige, keine Buchung ohne Preis).
pub const PROXY_TRAFFIC_EST_GB: f64 = 0.001;

/// Preis je Stunde für eine Sitzung: Anbieter-Preis gewinnt, sonst Listenpreis aus den Angeboten, sonst None.
pub fn session_rate(s: &Row) -> Option<f64> {
    if let Some(p) = s.opt_f64("price_per_hour").filter(|p| *p > 0.0 && p.is_finite()) {
        return Some(p);
    }
    None
}

/// Schätzung für die Reservierung vor dem Start: Preis × Höchstdauer (aufgerundet), mindestens eine Stunde.
pub fn start_estimate(price_per_hour: f64, max_seconds: i64, storage_per_hour: f64, disk_gb: f64) -> f64 {
    let dur = if max_seconds > 0 { max_seconds as f64 } else { 3600.0 };
    ceil8((price_per_hour + storage_per_hour * disk_gb.max(0.0)) * dur.max(3600.0) / 3600.0)
}

/// Betrag für `seconds` Sekunden Laufzeit (+ Speicher + Verkehr) in USD, auf 1e-8 aufgerundet.
pub fn step_amount(seconds: f64, price_per_hour: f64, storage_per_hour: f64, disk_gb: f64, traffic_gb: f64, traffic_per_gb: f64) -> f64 {
    let secs = seconds.max(0.0);
    let v = secs / 3600.0 * (price_per_hour.max(0.0) + storage_per_hour.max(0.0) * disk_gb.max(0.0))
        + traffic_gb.max(0.0) * traffic_per_gb.max(0.0);
    ceil8(v)
}

/// Name im Verbrauch: `compute/<anbieter>/<gpu>`.
pub fn usage_model(provider: &str, gpu: &str) -> String {
    format!("compute/{provider}/{gpu}")
}

/// Eine Abrechnungs-Buchung genau einmal schreiben und die Sitzungs-Zähler in EINER Transaktion erhöhen:
/// Verbrauchszeile und bedingtes `UPDATE … WHERE billed_seconds=?` (Erwartungswert) als Sperre.
/// Absturz dazwischen lässt daher weder eine Zeile ohne Zähler noch einen hängenden Schritt zurück;
/// zwei Knoten können dasselbe Fenster nicht buchen (der zweite UPDATE trifft `billed_seconds` nicht mehr).
/// `expected_billed` muss der zu Beginn des Schrittes gelesene Wert sein.
pub fn book_step(s: &Row, window: i64, seconds: f64, traffic_gb: f64, now: f64, expected_billed: f64) -> bool {
    let rate = session_rate(s);
    let (price, storage) = match rate {
        Some(p) => (p, s.f64("storage_per_hour")),
        None => (0.0, 0.0),
    };
    let disk = store::disk_gb_of(s);
    let traffic_price = s.f64("traffic_per_gb");
    let amount =
        if s.i64("external") != 0 { ceil8(window_amount_units(s, seconds)) } else { step_amount(seconds, price, storage, disk, traffic_gb, traffic_price) };
    if amount <= 0.0 && seconds <= 0.0 {
        return false;
    }
    let gen_id = format!("cmpb_{}_{}", s.str("id"), window);
    let mut kw = Row::new();
    kw.insert("gen_id".into(), json!(gen_id.clone()));
    kw.insert("user_id".into(), json!(s.i64("user_id")));
    if let Some(kid) = s.opt_i64("key_id").filter(|k| *k > 0) {
        kw.insert("key_id".into(), json!(kid));
    }
    kw.insert("model".into(), json!(usage_model(s.str("provider"), s.str("gpu"))));
    kw.insert("provider".into(), json!(s.str("provider")));
    kw.insert("status".into(), json!(200));
    kw.insert("cost".into(), json!(amount));
    kw.insert("cost_output".into(), json!(amount));
    kw.insert("api_format".into(), json!("compute_billing"));
    kw.insert("media_kind".into(), json!("compute"));
    kw.insert("media_units".into(), json!(seconds));
    kw.insert(
        "media_detail".into(),
        json!(format!(
            "session={} seconds={:.1} window={} traffic_gb={:.4}",
            s.str("id"),
            seconds,
            window,
            traffic_gb
        )),
    );
    // Endpoint/Projekt/Tags des STARTS (der Reaper hat keinen Request-Kontext) – in der Sitzung gespeichert.
    if let Some(ep) = s.opt_str("endpoint_slug").filter(|v| !v.is_empty()) {
        kw.insert("endpoint".into(), json!(ep));
    }
    if s.i64("project_id") > 0 {
        kw.insert("project_id".into(), json!(s.i64("project_id")));
    }
    let tags: Vec<String> = serde_json::from_str::<Value>(s.opt_str("tags").unwrap_or("[]"))
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    if !tags.is_empty() {
        kw.insert("tags".into(), json!(crate::pyjson::dumps(&json!(tags))));
    }
    kw.insert("ts".into(), json!(now));
    crate::core::cost::prepare_usage_row(&mut kw);
    let (sql, vals) = crate::core::cost::usage_insert(&kw);
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let sid = s.str("id").to_string();
    let storage_add = seconds / 3600.0 * disk;
    let result = db::tx(|tx| {
        // BEGIN IMMEDIATE serialisiert: erst prüfen, ob dieses Fenster schon gebucht ist.
        let exists: i64 = tx.query_row("SELECT COUNT(*) FROM usage WHERE gen_id=?", [&gen_id], |r| r.get(0))?;
        if exists > 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let n = tx.execute(&sql, rusqlite::params_from_iter(refs.iter().copied()))?;
        if n == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let new_id = tx.last_insert_rowid();
        // Bedingte Zähler-Erhöhung NUR, wenn unser Erwartungswert noch gilt; sonst Rollback (kein Doppel).
        let upd = tx.execute(
            "UPDATE compute_sessions SET billed_seconds=billed_seconds+?, billed_storage_gb=billed_storage_gb+?, \
             billed_traffic_gb=billed_traffic_gb+?, cost_booked=cost_booked+? \
             WHERE id=? AND ABS(billed_seconds-?)<0.001",
            rusqlite::params![seconds, storage_add, traffic_gb, amount, sid, expected_billed],
        )?;
        if upd == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(new_id)
    });
    match result {
        Ok(id) => {
            // Usage-Hooks erst NACH dem Commit, im gespeicherten Start-Kontext (Tags/Projekt wie im Batch).
            kw.insert("id".into(), json!(id));
            let tags_v: Vec<String> = serde_json::from_str::<Value>(s.opt_str("tags").unwrap_or("[]"))
                .ok()
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
            let ctx = crate::ext::v3::ctx_of(tags_v, s.i64("project_id"));
            crate::ext::v3::run_with_ctx(Some(ctx), || {
                crate::ext::on_usage(&Value::Object(kw.clone()));
            });
            true
        }
        _ => false,
    }
}

/// Betrag externer Sitzungen (Colab): Units × Kurs, auf dieselbe Schrittweite bezogen.
fn window_amount_units(s: &Row, seconds: f64) -> f64 {
    let rate = s.f64("unit_rate");
    let units_per_hour = s.f64("units");
    if rate <= 0.0 || units_per_hour <= 0.0 {
        return 0.0;
    }
    units_per_hour * rate * seconds / 3600.0
}

/// Crash-Heilung je Fenster: usage-Zeile existiert, Zaehler fehlten (Absturz aelterer Versionen) → nachholen.
pub fn heal_crashed_window(s: &Row, window: i64, seconds: f64, now: f64) -> bool {
    let gen_id = format!("cmpb_{}_{}", s.str("id"), window);
    let row = match db::q1("SELECT id, cost FROM usage WHERE gen_id=?", &[&gen_id]) {
        Some(r) => r,
        None => return false,
    };
    let amount = row.f64("cost");
    let disk = store::disk_gb_of(s);
    let expected = s.f64("billed_seconds");
    let n = db::ex_count(
        "UPDATE compute_sessions SET billed_seconds=billed_seconds+?, billed_storage_gb=billed_storage_gb+?, cost_booked=cost_booked+? \
         WHERE id=? AND ABS(billed_seconds-?)<0.001",
        &[&seconds, &(seconds / 3600.0 * disk), &amount, &s.str("id"), &expected],
    );
    let _ = now; // now wird nur fuer den Aufrufer-Vertrag mitgefuehrt (Zukunfts-Fenster-Logik)
    n > 0
}

/// Alle fälligen Schritte einer aktiven Sitzung buchen. Gibt die gebuchten Kosten zurück (0 = nichts fällig).
/// Die Sperre per bedingtem UPDATE auf `billed_seconds` sorgt dafür, dass bei mehreren Knoten nicht doppelt gebucht wird.
pub fn bill_due(s: &Row, now: f64) -> f64 {
    let anchor = s.opt_f64("started_at").filter(|t| *t > 0.0).or_else(|| s.opt_f64("created_at")).unwrap_or(now);
    let elapsed = (now - anchor).max(0.0);
    let done = s.f64("billed_seconds");
    if elapsed - done < STEP_SECONDS {
        return 0.0;
    }
    // Fenster aus der laufenden Zeit ableiten – konstant über Neustarts hinweg.
    let mut booked_total = 0.0f64;
    let mut remaining = done;
    loop {
        let window = (remaining / STEP_SECONDS).floor() as i64 + 1;
        let window_end = window as f64 * STEP_SECONDS;
        if window_end > elapsed {
            break;
        }
        let secs = STEP_SECONDS.min(elapsed - remaining);
        // Sperre: nur buchen, wenn noch niemand das Fenster übernommen hat (billed_seconds unverändert seit Lesen).
        let cur = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&s.str("id")]);
        let cur_billed = cur.as_ref().map(|r| r.f64("billed_seconds")).unwrap_or(remaining);
        if (cur_billed - remaining).abs() > 0.001 {
            break; // anderer Knoten war schneller
        }
        let fresh = cur.unwrap_or_else(|| s.clone());
        if book_step(&fresh, window, secs, 0.0, now, remaining) {
            booked_total += if fresh.i64("external") != 0 {
                ceil8(window_amount_units(&fresh, secs))
            } else {
                step_amount(secs, session_rate(&fresh).unwrap_or(0.0), fresh.f64("storage_per_hour"), store::disk_gb_of(&fresh), 0.0, fresh.f64("traffic_per_gb"))
            };
            remaining += secs;
        } else if heal_crashed_window(&fresh, window, secs, now) {
            // Zeile existiert (Crash), Zaehler fehlten: nachholen und weitermachen statt haengen.
            remaining += secs;
        } else {
            break;
        }
        if remaining >= elapsed - 0.001 {
            break;
        }
    }
    // Restzeit unter einem Schritt wird beim Stopp als letztes Fenster gebucht (siehe `final_bill`).
    booked_total
}

/// Letzte Buchung beim Stopp: Restsekunden bis zum Endzeitpunkt als ein Fenster (Nummer = nächstes Fenster).
pub fn final_bill(s: &Row, ended_at: f64) -> f64 {
    let anchor = s.opt_f64("started_at").filter(|t| *t > 0.0).or_else(|| s.opt_f64("created_at")).unwrap_or(ended_at);
    let elapsed = (ended_at - anchor).max(0.0);
    let done = s.f64("billed_seconds");
    let rest = elapsed - done;
    if rest <= 0.0 {
        return 0.0;
    }
    let window = (done / STEP_SECONDS).floor() as i64 + 1;
    if book_step(s, window, rest, 0.0, ended_at, done) {
        if s.i64("external") != 0 {
            ceil8(window_amount_units(s, rest))
        } else {
            step_amount(rest, session_rate(s).unwrap_or(0.0), s.f64("storage_per_hour"), store::disk_gb_of(s), 0.0, s.f64("traffic_per_gb"))
        }
    } else {
        0.0
    }
}

/// Verkehr einer Sitzung verbuchen (Proxy-Zähler des Anbieters bzw. Schätzung), falls der Anbieter ihn berechnet.
pub fn book_traffic(s: &Row, traffic_gb: f64, now: f64) -> bool {
    let price = s.f64("traffic_per_gb");
    if price <= 0.0 || traffic_gb <= 0.0 {
        return false;
    }
    let window = 9_000_000i64 + (now / STEP_SECONDS) as i64;
    book_step(s, window, 0.0, traffic_gb, now, s.f64("billed_seconds"))
}

/// Ist das Budget durch diese Sitzung erreicht? Zentrale Prüfung: Key-Limit, Monatslimit (inkl. offenem
/// Betrag), Team-/Abteilungs-Sperren, Projekt-Budget, Tag-/Modellbudgets und Sub-Key-Grenzen.
/// Der Aufrufer übergibt `offener_betrag = live_cost - cost_booked` (noch nicht gebuchter Teil);
/// Gebuchtes steckt bereits in key_usage/month_usage – kein Doppelzaehlen.
pub fn budget_exhausted(user: &Row, key: Option<&Row>, offener_betrag: f64) -> bool {
    budget_exhausted_sess(user, key, offener_betrag, None)
}

/// Wie `budget_exhausted`, zusaetzlich mit Sitzungs-Kontext (Projekt/Tags/Modell fuer finops-Grenzen).
pub fn budget_exhausted_sess(user: &Row, key: Option<&Row>, offener_betrag: f64, sess: Option<&Row>) -> bool {
    // Geloeschter oder deaktivierter Key = Stopp (ohne Key keine Pruefung – die Sitzung darf nicht weiterlaufen).
    let Some(k) = key else { return true };
    // Admins haben keine Abkürzung: Ablauf des Keys, Projekt-, Tag- und Teambudgets gelten für sie wie im Chat-Proxy.
    // key_state mit None prüft nur Limits/Ablauf (keine Modellfreigabe – die Sitzung läuft bereits).
    let (ok, _st, _why) = crate::core::key_state(k, None, false);
    if !ok {
        return true;
    }
    // Monatskosten des Nutzers gegen sein Limit (inkl. offenem Betrag, der noch nicht gebucht ist).
    if let Some(cl) = user.opt_f64("monthly_cost_limit").filter(|x| *x != 0.0)
        && core::month_usage(user.i64("id"), None).f64("cost") + offener_betrag >= cl
    {
        return true;
    }
    // Key-Limit mit offenem Betrag (die Buchungen stecken schon in key_usage; offen fehlt noch).
    if let Some(lc) = k.opt_f64("limit_cost").filter(|x| *x != 0.0)
        && core::key_usage(k).f64("cost") + offener_betrag >= lc
    {
        return true;
    }
    // Projekt-/Tag-/Modellbudgets + Sub-Key-Grenzen (finops/ephemeral) mit dem gespeicherten Start-Kontext.
    if let Some(s) = sess {
        let tags: Vec<String> = serde_json::from_str::<Value>(s.opt_str("tags").unwrap_or("[]"))
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        let model = usage_model(s.opt_str("snap_provider").unwrap_or(""), s.opt_str("snap_gpu").unwrap_or(""));
        let now = core::now_ts();
        // Tag-/Modellbudgets: aktueller Verbrauch + offener Betrag gegen die Budget-Zeilen.
        if crate::ext::v3::finops::check_tag_and_model_budgets(k.i64("id"), &model, &tags, offener_betrag, crate::ext::v3::finops::active_boost("compute", now), now).is_err() {
            return true;
        }
        // Projekt-Budget: gespeicherte project_id gegen die Projekt-Grenze (inkl. offenem Betrag).
        let pid = s.i64("project_id");
        if pid > 0
            && let Some(lim) = db::q1("SELECT budget_monthly FROM projects WHERE id=?", &[&pid]).and_then(|p| p.opt_f64("budget_monthly")).filter(|x| *x > 0.0 && x.is_finite())
        {
            let month = core::month_of(None);
            let spent: f64 = db::q1("SELECT spent FROM project_spend WHERE project_id=? AND month=?", &[&pid, &month]).map(|r| r.f64("spent")).unwrap_or(0.0);
            if spent + offener_betrag >= lim {
                return true;
            }
        }
        // Abgelaufene, gesperrte oder ausgeschoepfte Sub-Keys beenden die Sitzung (sie merkt sich den Key in key_id).
        if crate::ext::v3::ephemeral::is_ephemeral_key_row(k) {
            // key_state oben prueft Ablauf + limit_cost der Sub-Key-Zeile bereits.
            // Zusaetzlich das Request-Kontingent: ausgeschoepft = Stopp.
            if crate::ext::v3::ephemeral::try_reserve_inflight(k.str("key_hash"), offener_betrag.max(0.0)).is_err() {
                return true;
            }
        }
    }
    // Team-/Abteilungssperren und -budgets zentral (Teams + Org): unabhängig vom Modellnamen.
    if let (false, _st2, _why2) = crate::ext::teams::check(k, user) {
        return true;
    }
    if let (false, _st3, _why3) = crate::ext::org::key_check(k, user) {
        return true;
    }
    // Beide kennen nur Gebuchtes; der offene Betrag dieser Sitzung kommt hier dazu.
    if let Some((Some(lim), _, used, _)) = Some(k.i64("team_id")).filter(|t| *t != 0).and_then(crate::ext::teams::check::team_limits)
        && used + offener_betrag >= lim
    {
        return true;
    }
    if user.str("role") != "admin"
        && let Some(d) = user.opt_i64("department_id")
        && crate::ext::org::budget::exceeded_with(d, offener_betrag, 0).is_some()
    {
        return true;
    }
    false
}


