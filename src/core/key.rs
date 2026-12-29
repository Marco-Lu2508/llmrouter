//! Key-Limits und Zustand (Ablauf, Limit, Modelle, RPM/TPM).

use super::*;

pub const KEY_RESETS: &[(&str, &str)] = &[
    ("never", "nie (Gesamtlimit)"),
    ("daily", "täglich"),
    ("weekly", "wöchentlich"),
    ("monthly", "monatlich"),
];

/// Beginn des Key-Limit-Zeitraums (Unix-Sekunden), `reset` = never|daily|weekly|monthly.
pub fn key_period_start(reset: &str, now: Option<f64>) -> f64 {
    let t = now.unwrap_or_else(now_ts);
    let Some(d) = local_at(t) else { return 0.0 };
    let day0 = |x: DateTime<chrono_tz::Tz>| x.date_naive().and_hms_opt(0, 0, 0);
    let naive = match reset {
        "daily" => day0(d),
        "weekly" => {
            let back = d.weekday().num_days_from_monday() as i64;
            (d.date_naive() - Duration::days(back)).and_hms_opt(0, 0, 0)
        }
        "monthly" => NaiveDate::from_ymd_opt(d.year(), d.month(), 1).and_then(|x| x.and_hms_opt(0, 0, 0)),
        _ => return 0.0,
    };
    naive
        .and_then(|n| crate::config::tz().from_local_datetime(&n).earliest())
        .map(|x| x.timestamp() as f64)
        .unwrap_or(0.0)
}

/// Verbrauch eines Keys im aktuellen Limit-Zeitraum.
pub fn key_usage(key: &Row) -> Row {
    let since = key_period_start(key.opt_str("limit_reset").unwrap_or("never"), None);
    let r = db::q1(
        "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n FROM usage \
         WHERE key_id=? AND ts>=? AND (status<400 OR completion_tokens>0)",
        &[&key.i64("id"), &since],
    )
    .unwrap_or_default();
    // Perioden-Übertrag aus Key-Rotation (liegt getrennt in key_carry, damit User-Balance nie doppelt zählt!).
    let (carry_c, carry_t) = db::q1(
        "SELECT carry_cost, carry_tokens FROM key_carry WHERE key_id=? AND period_start>=?",
        &[&key.i64("id"), &since],
    )
    .map(|cr| (cr.f64("carry_cost"), cr.i64("carry_tokens")))
    .unwrap_or((0.0, 0));
    // Bei limit_reset = "never" auch archivierte Monate einbeziehen (kein Lifetime-Limit-Reset nach 35 Tagen!).
    let (arch_c, arch_t, arch_n) = if key.opt_str("limit_reset").unwrap_or("never") == "never" {
        db::q1(
            "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COALESCE(SUM(requests),0) n FROM usage_archive_monthly WHERE key_id=?",
            &[&key.i64("id")],
        )
        .map(|ar| (ar.f64("c"), ar.i64("t"), ar.i64("n")))
        .unwrap_or((0.0, 0, 0))
    } else {
        (0.0, 0, 0)
    };
    let mut o = Row::new();
    // Rohwert behalten: COALESCE(SUM(cost),0) liefert ohne Zeilen die Ganzzahl 0 (Python: 0, nicht 0.0)
    if carry_c > 0.0 || arch_c > 0.0 {
        o.insert("cost".into(), Value::from(r.f64("c") + carry_c + arch_c));
    } else {
        o.insert("cost".into(), r.get("c").cloned().unwrap_or_else(|| Value::from(0)));
    }
    o.insert("tokens".into(), Value::from(r.i64("t") + carry_t + arch_t));
    o.insert("requests".into(), Value::from(r.i64("n") + arch_n));
    o.insert("since".into(), Value::from(since));
    o
}

/// → (ok, http_status, Grund). Prüft Ablauf, Key-Limit, erlaubte Modelle, Requests/Minute, Tokens/Minute.
pub fn key_state(key: &Row, model_slug: Option<&str>, count_rpm: bool) -> (bool, u16, String) {
    if let Some(exp) = key.opt_f64("expires_at").filter(|e| *e != 0.0)
        && now_ts() >= exp {
            return (false, 401, "API-Key abgelaufen".into());
        }
    let lc = key.opt_f64("limit_cost").filter(|x| *x != 0.0);
    let lt = key.opt_i64("limit_tokens").filter(|x| *x != 0);
    if lc.is_some() || lt.is_some() {
        let u = key_usage(key);
        let reset = key.opt_str("limit_reset").unwrap_or("never");
        let per = KEY_RESETS.iter().find(|(k, _)| *k == reset).map(|(_, v)| *v).unwrap_or("");
        if let Some(lc) = lc
            && u.f64("cost") >= lc {
                return (false, 429, format!("Key-Limit erreicht ({:.2} / {:.2} $, Reset: {per})", u.f64("cost"), lc));
            }
        if let Some(lt) = lt
            && u.i64("tokens") >= lt {
                return (false, 429, format!("Key-Token-Limit erreicht (Reset: {per})"));
            }
    }
    if let Some(slug) = model_slug
        && let Some(am) = key.opt_str("allowed_models").filter(|s| !s.is_empty()) {
            let lst: Vec<String> = serde_json::from_str::<Vec<Value>>(am)
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if !lst.is_empty() && !lst.iter().any(|m| crate::autorouter::glob_match(m, slug)) {
                return (false, 403, format!("Modell '{slug}' ist für diesen Key nicht freigegeben"));
            }
        }
    if let Some(slug) = model_slug
        && !crate::ext::v3::access_groups::key_allows_model(key, slug)
    {
        return (false, 403, format!("Modell '{slug}' ist durch die zugewiesene Access Group gesperrt"));
    }
    let rpm = key.opt_i64("rpm").filter(|x| *x != 0);
    if let (Some(rpm), true) = (rpm, count_rpm) {
        let r = super::limits::rpm_check(key.i64("id"), rpm);
        if !r {
            return (false, 429, format!("Rate-Limit des Keys: max. {rpm} Requests/Minute"));
        }
    }
    let tpm = key.opt_i64("tpm").filter(|x| *x != 0);
    if let (Some(tpm), true) = (tpm, count_rpm) {
        let used = key_tokens_minute(key.i64("id"));
        if used >= tpm {
            return (
                false,
                429,
                format!("Token-Limit des Keys: max. {} Tokens/Minute (gerade {})", group(tpm), group(used)),
            );
        }
    }
    (true, 200, String::new())
}

/// Tausender-Punkt wie Python `f"{n:,}".replace(",", ".")`.
fn group(n: i64) -> String {
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// Tokens (Prompt + Output) der letzten 60 s dieses Keys (2 s gecacht).
pub fn key_tokens_minute(key_id: i64) -> i64 {
    static TPM: LazyLock<Mutex<HashMap<i64, (f64, i64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let now = now_ts();
    if let Some((t, n)) = TPM.lock().get(&key_id).copied()
        && now - t < 2.0 {
            return n;
        }
    let n = db::q1(
        "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)+COALESCE(completion_tokens,0)),0) n FROM usage WHERE key_id=? AND ts>=?",
        &[&key_id, &(now - 60.0)],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0);
    let mut g = TPM.lock();
    if g.len() > 20000 {
        // Nur abgelaufene Einträge verwerfen (frische bleiben als Cache stehen) statt alles zu leeren –
        // eine Komplett-Leerung würde jeden gleichzeitigen TPM-Check zu einer DB-Abfrage machen.
        g.retain(|_, (t, _)| now - *t < 60.0);
        if g.len() > 20000 {
            prune_oldest(&mut g, 10000, now);
        }
    }
    g.insert(key_id, (now, n));
    n
}

/// Die ältesten `keep`-Einträge nach Zeitpunkt entfernen (letzter Ausweg bei Speichergrenze).
fn prune_oldest<V>(m: &mut HashMap<i64, (f64, V)>, keep: usize, now: f64) {
    let excess = m.len().saturating_sub(keep);
    if excess == 0 {
        return;
    }
    let mut times: Vec<(f64, i64)> = m.iter().map(|(k, (t, _))| (*t, *k)).collect();
    let _ = now;
    times.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, k) in times.into_iter().take(excess) {
        m.remove(&k);
    }
}

/// Mit der Hash-Funktion aus security.rs: API-Key → (Key, Nutzer), nur wenn beide aktiv.
/// Beide Zeilen bleiben VOLLSTÄNDIG (Aufrufer lesen beliebige Spalten aus `users`/`api_keys` –
/// ein projizierter JOIN würde fehlende Spalten zu Defaults machen). Die beiden Abfragen laufen
/// aber auf EINER Pool-Verbindung (ein Checkout statt zwei).
pub fn lookup_key(raw: &str) -> Option<(Row, Row)> {
    if raw.is_empty() {
        return None;
    }
    if crate::ext::v3::ephemeral::is_ephemeral_raw(raw) {
        return crate::ext::v3::ephemeral::lookup_row(raw);
    }
    let h = hash_key(raw);
    let c = db::conn().ok()?;
    let k = db::q1_on(&c, "SELECT * FROM api_keys WHERE key_hash=?", &[&h]).ok()??;
    if !k.bool("active") {
        return None;
    }
    let u = db::q1_on(&c, "SELECT * FROM users WHERE id=?", &[&k.i64("user_id")]).ok()??;
    if !u.bool("active") {
        return None;
    }
    Some((k, u))
}

/// Letzte `last_used_at`-Schreibzeit je Key (ms-Genauigkeit genügt; 60-s-Drossel siehe unten).
static TOUCH_LAST: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// „Zuletzt benutzt“ schreiben – gedrosselt auf einmal je 60 s je Key. Jeder Inference-Request würde
/// sonst einen synchronen WAL-Schreibzugriff (fsync) auslösen; für Anzeigezwecke genügt die grobe Zeit.
pub fn touch_key(key_id: i64) {
    let now = now_ts();
    {
        let mut g = TOUCH_LAST.lock();
        if let Some(last) = g.get(&key_id)
            && now - *last < 60.0 {
                return;
            }
        if g.len() > 20000 {
            g.retain(|_, t| now - *t < 120.0);
            if g.len() > 20000 {
                g.clear();
            }
        }
        g.insert(key_id, now);
    }
    db::ex("UPDATE api_keys SET last_used_at=? WHERE id=?", &[&now_ts(), &key_id]);
}
