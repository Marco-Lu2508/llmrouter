//! Nutzer & Freigaben: Liste, Detail, Bearbeiten, manuelle Buchung, Löschen, Key-Schalter.

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::helpers::{admin, arr, ctx, err_go, fall, fbool, fstr, ok_go, opt_float, parse_float, parse_int, page};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::pyjson;
use crate::ui::req::parse_urlencoded;
use crate::ui::req::ReqInfo;

/// GET /admin/users?q=…&dept=…
pub async fn list(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let q = req.query_param("q").unwrap_or("").to_string();
    let dept_raw = req.query_param("dept").unwrap_or("").trim().to_string();
    let dept_none = dept_raw == "0" || dept_raw.eq_ignore_ascii_case("none");
    let dept_filter: i64 = if dept_none { 0 } else { dept_raw.parse::<i64>().unwrap_or(0) };
    let strict = crate::ext::org::strict_cost_privacy();
    let m = core::month_of(None);
    let mut rows = Vec::new();
    for x in db::q("SELECT * FROM users ORDER BY role='admin' DESC, created_at", &[]) {
        if !q.is_empty() && !format!("{} {}", x.str("email"), x.opt_str("name").unwrap_or("")).to_lowercase().contains(&q.to_lowercase()) {
            continue;
        }
        if dept_none && x.opt_i64("department_id").is_some() {
            continue;
        }
        if dept_filter > 0 && x.opt_i64("department_id") != Some(dept_filter) {
            continue;
        }
        let (ok, why) = core::access_state(&x);
        let nkeys = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND active=1", &[&x.i64("id")]).map(|r| r.i64("n")).unwrap_or(0);
        let dept = x.opt_i64("department_id").and_then(crate::ext::org::model::get);
        let usage = if strict { json!({}) } else { Value::Object(core::month_usage(x.i64("id"), None)) };
        rows.push(json!({"u": x, "ok": ok, "why": why, "paid": core::is_paid(x.i64("id"), &m),
                         "usage": usage, "nkeys": nkeys,
                         "dept": dept.map(Value::Object).unwrap_or(Value::Null)}));
    }
    let depts: Vec<Value> = crate::ext::org::model::list().into_iter().map(Value::Object).collect();
    let internal = core::billing_mode() == "internal";
    page(&req, &u, &s, "admin/users.html", ctx(vec![
        ("rows", Value::Array(rows)), ("q", json!(q)), ("internal", json!(internal)),
        ("depts", Value::Array(depts)), ("dept_filter", json!(dept_filter)), ("dept_none", json!(dept_none)),
    ]))
}

/// GET /admin/users/{uid}
pub async fn detail(req: ReqInfo, Path(uid): Path<i64>) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(x) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return err_go("/admin/users", "Nutzer nicht gefunden");
    };
    let post = core::billing_mode() == "postpaid";
    let (ok, why) = core::access_state(&x);
    let months = core::month_range(&core::month_of(None), 9, if post { 0 } else { 2 });
    let mut paid = serde_json::Map::new();
    for p in db::q("SELECT * FROM payments WHERE user_id=?", &[&uid]) {
        paid.insert(p.str("month").to_string(), Value::Object(p));
    }
    let mut bills = serde_json::Map::new();
    for mm in &months {
        bills.insert(mm.clone(), Value::Object(core::month_bill(&x, mm)));
    }
    let strict = crate::ext::org::strict_cost_privacy();
    let hide_costs = strict && x.i64("id") != u.i64("id");
    let hist = if hide_costs {
        Vec::new()
    } else {
        db::q(
            "SELECT month, COUNT(*) n, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COALESCE(SUM(cost),0) c \
             FROM usage WHERE user_id=? AND status<400 GROUP BY month ORDER BY month DESC LIMIT 12",
            &[&uid],
        )
    };
    let recent = if hide_costs {
        Vec::new()
    } else {
        db::q("SELECT * FROM usage WHERE user_id=? AND model!='manual' ORDER BY id DESC LIMIT 25", &[&uid])
    };
    let manual = if hide_costs {
        Vec::new()
    } else {
        db::q("SELECT * FROM usage WHERE user_id=? AND model='manual' ORDER BY id DESC", &[&uid])
    };
    let keys = db::q("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC", &[&uid]);
    let all_models: Vec<Value> = db::q("SELECT slug FROM models WHERE enabled=1 ORDER BY slug", &[])
        .iter()
        .map(|r| json!(r.str("slug")))
        .collect();
    let allowed = crate::core::models::allowed_models(Some(&x)).unwrap_or_default();
    let blocked_patterns: Vec<Value> = crate::core::models::parse_patterns(&x.opt_str("blocked_models").unwrap_or("").replace(['[', ']', '"'], "").replace(',', "\n")).into_iter().map(Value::from).collect();
    // Exakte Slugs stehen schon in der Auswahlliste. Im Musterfeld wären sie doppelt und ließen sich dort nicht abwählen.
    let blocked_text = blocked_patterns.iter().filter(|v| !all_models.contains(v)).filter_map(|v| v.as_str()).collect::<Vec<_>>().join("\n");
    let eur_usd = db::get_setting("eur_usd");
    let eur_usd = if eur_usd.is_empty() { "1.0989".to_string() } else { eur_usd };
    let user_dept = x.opt_i64("department_id").and_then(crate::ext::org::model::get);
    let dept_roles = db::q(
        "SELECT r.*, d.name dname FROM dept_roles r JOIN departments d ON d.id=r.department_id WHERE r.user_id=? ORDER BY d.name COLLATE NOCASE, r.role",
        &[&uid],
    );
    let identities = db::q(
        "SELECT ui.idp_id, ui.email, ui.last_login_at, ui.last_sync_at, i.label idp_label, i.kind idp_kind \
         FROM user_identities ui JOIN idps i ON i.id=ui.idp_id WHERE ui.user_id=? ORDER BY i.label",
        &[&uid],
    );
    let auth_label = match x.str("auth_source").strip_prefix("idp:").and_then(|v| v.parse::<i64>().ok()) {
        Some(idp_id) => crate::ext::idp::by_id(idp_id).map(|i| format!("Identitätsanbieter: {}", i.label)).unwrap_or_else(|| "Identitätsanbieter".to_string()),
        None => "Lokal (Passwort)".to_string(),
    };
    let c = ctx(vec![
        ("x", Value::Object(x.clone())),
        ("ok", json!(ok)),
        ("why", json!(why)),
        ("months", json!(months)),
        ("first", json!(core::month_of(x.opt_f64("created_at")))),
        ("paid", Value::Object(paid)),
        ("hist", arr(hist)),
        ("bills", Value::Object(bills)),
        ("post", json!(post)),
        ("internal", json!(core::billing_mode() == "internal")),
        ("keys", arr(keys)),
        ("usage", if hide_costs { json!({}) } else { Value::Object(core::month_usage(uid, None)) }),
        ("hide_costs", json!(hide_costs)),
        ("recent", arr(recent)),
        ("manual", arr(manual)),
        ("eur_usd", json!(eur_usd)),
        ("all_models", Value::Array(all_models)),
        ("allowed", json!(allowed)),
        ("blocked", Value::Array(blocked_patterns)),
        ("blocked_text", json!(blocked_text)),
        ("depts", Value::Array(crate::ext::org::model::list().into_iter().map(Value::Object).collect())),
        ("user_dept", user_dept.map(Value::Object).unwrap_or(Value::Null)),
        ("dept_roles", arr(dept_roles)),
        ("identities", arr(identities)),
        ("auth_label", json!(auth_label)),
        ("geos", json!(crate::core::geo::GEOS.iter().map(|g| json!({"v": g, "l": g.to_uppercase()})).collect::<Vec<_>>())),
    ]);
    page(&req, &u, &s, "admin/user.html", c)
}

/// POST /admin/users/{uid} – Stammdaten, Rollen, Limits, Freigaben.
pub async fn update(req: ReqInfo, Path(uid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(x) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return err_go("/admin/users", "Nutzer nicht gefunden");
    };
    // „Manuell festlegen“ für eine vom IdP verwaltete Abteilung: nur die Abteilung ändern, sonst nichts.
    if super::helpers::fget(&f, "dept_manual").is_some() {
        let raw = fstr(&f, "department_id");
        let dept: Option<i64> = if raw.trim().is_empty() {
            None
        } else {
            match raw.trim().parse::<i64>().ok().filter(|d| crate::ext::org::model::get(*d).is_some()) {
                Some(d) => Some(d),
                None => return err_go(&format!("/admin/users/{uid}"), "Abteilung ungültig"),
            }
        };
        crate::ext::org::model::set_user_dept(uid, dept, "manual");
        db::audit("org_user_dept_manual", json!({"id": uid, "dept": dept}), Some(u.i64("id")));
        return ok_go(&format!("/admin/users/{uid}"), "Abteilung manuell festgelegt");
    }
    // Abteilung aus dem Hauptformular (Feld fehlt bei IdP-verwalteter Abteilung – dann unverändert lassen)
    let dept_apply: Option<Option<i64>> = match super::helpers::fget(&f, "department_id") {
        None => None,
        Some(raw) if raw.trim().is_empty() => Some(None),
        Some(raw) => match raw.trim().parse::<i64>().ok().filter(|d| crate::ext::org::model::get(*d).is_some()) {
            Some(d) => Some(Some(d)),
            None => return err_go(&format!("/admin/users/{uid}"), "Abteilung ungültig"),
        },
    };
    // `num(k, f)`: nur wenn nicht leer; Komma als Dezimaltrenner; ungültig → None (Python: ValueError im Aufrufer)
    let num_f = |k: &str| -> Option<f64> { opt_float(&fstr(&f, k)) };
    let num_i = |k: &str| -> Option<i64> {
        let t = fstr(&f, k);
        if t.trim().is_empty() { None } else { parse_int(&t) }
    };
    let role_in = fget_or(&f, "role", x.str("role"));
    if !matches!(role_in.as_str(), "user" | "finance" | "admin") {
        return err_go(&format!("/admin/users/{uid}"), "Rolle ungültig");
    }
    let active = fbool(&f, "active");
    if uid == u.i64("id") && (role_in != "admin" || !active) {
        return err_go(&format!("/admin/users/{uid}"), "Du kannst dich nicht selbst degradieren oder sperren");
    }
    let am: Vec<String> = fall(&f, "allowed_models").into_iter().filter(|v| !v.is_empty()).map(str::to_string).collect();
    // Sperren: Mehrfachauswahl (exakte Slugs) + Muster-Textfeld (eins pro Zeile)
    let mut blocked_raw: Vec<String> = fall(&f, "blocked_models").into_iter().filter(|v| !v.is_empty()).map(str::to_string).collect();
    blocked_raw.extend(crate::core::models::parse_patterns(&fstr(&f, "blocked_patterns")));
    let blocked = match crate::core::models::validate_patterns(&blocked_raw) {
        Ok(v) => v,
        Err(e) => return err_go(&format!("/admin/users/{uid}"), &e),
    };
    let blocked_v: Option<String> = crate::core::models::patterns_json(&blocked);
    let at: Vec<&str> = fall(&f, "allowed_tiers").into_iter().filter(|v| matches!(*v, "flex" | "fast" | "ultrafast")).collect();
    let mut tiers = vec!["standard"];
    tiers.extend(at);
    let tiers_json = pyjson::dumps(&json!(tiers));
    let name = fstr(&f, "name").trim().to_string();
    let name = if name.is_empty() { x.str("name").to_string() } else { name };
    let note = fstr(&f, "note").trim().to_string();
    let note_v: Option<String> = if note.is_empty() { None } else { Some(note) };
    let allowed_v: Option<String> = if am.is_empty() { None } else { Some(pyjson::dumps(&json!(am))) };
    // monthly_fee: leer = unverändert (bisheriger Wert), ungültig → Fehler statt still 0.
    // Vorher wurde ""/Garbage zu 0.0 und löschte eine bestehende Gebühr unbemerkt.
    let fee_raw = fstr(&f, "monthly_fee");
    let fee: f64 = if fee_raw.trim().is_empty() {
        x.f64("monthly_fee")
    } else {
        match opt_float(&fee_raw) {
            Some(v) if v.is_finite() && v >= 0.0 => v,
            _ => return err_go(&format!("/admin/users/{uid}"), "Monatsbeitrag (monthly_fee) ungültig – Zahl ≥ 0 erwartet (leer = unverändert)"),
        }
    };
    let tok = num_i("monthly_token_limit");
    let cost = num_f("monthly_cost_limit");
    let role_v = match role_in.as_str() {
        "admin" => "admin",
        "finance" => "finance",
        _ => "user",
    };
    // Herkunft der Rolle nur zurücksetzen, wenn die Rolle wirklich geändert wird – sonst bliebe ein vom IdP vergebener
    // Admin nach jedem Speichern (z. B. eines Limits) dauerhaft Admin, auch wenn der IdP ihn später herabstuft.
    let role_src_v: Option<String> = if role_v == x.str("role") { x.opt_str("role_src").map(str::to_string) } else { None };
    let geo_raw = fstr(&f, "required_geo");
    let geo_t = geo_raw.trim().to_lowercase();
    let geo_v: Option<String> = if geo_t.is_empty() {
        None
    } else if let Some(g) = crate::core::geo::norm(&geo_t) {
        Some(g.to_string())
    } else {
        return err_go(&format!("/admin/users/{uid}"), &format!("Unbekannte Datenresidenz „{geo_raw}“"));
    };
    db::ex("UPDATE users SET allowed_tiers=? WHERE id=?", &[&tiers_json, &uid]);
    db::ex(
        "UPDATE users SET name=?, monthly_fee=?, monthly_token_limit=?, monthly_cost_limit=?, allowed_models=?, blocked_models=?, exempt=?, \
         active=?, role=?, role_src=?, note=?, required_geo=? WHERE id=?",
        &[&name, &fee, &tok, &cost, &allowed_v, &blocked_v, &(fbool(&f, "exempt") as i64), &(active as i64), &role_v, &role_src_v, &note_v, &geo_v, &uid],
    );
    // no_fallback (strikter Kein-Failover-Modus je Nutzer): nur schreiben, wenn das Formular die Checkbox mitschickt
    if super::helpers::fget(&f, "no_fallback").is_some() {
        db::ex("UPDATE users SET no_fallback=? WHERE id=?", &[&i64::from(fbool(&f, "no_fallback")), &uid]);
    }
    crate::core::models::invalidate_rule_cache();
    crate::proxy::models::invalidate();
    crate::pages::cache::invalidate();
    if let Some(d) = dept_apply {
        crate::ext::org::model::set_user_dept(uid, d, "manual");
        db::audit("org_user_dept", json!({"id": uid, "dept": d}), Some(u.i64("id")));
    }
    db::audit("user_update", json!({"id": uid}), Some(u.i64("id")));
    ok_go(&format!("/admin/users/{uid}"), "Gespeichert")
}

/// `form.get(k) or default` als String.
fn fget_or(f: &[(String, String)], k: &str, default: &str) -> String {
    match super::helpers::fget(f, k) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => default.to_string(),
    }
}

/// POST /admin/users/{uid}/adjust – manuelle Buchung (model='manual', zählt in Verbrauch und Limits).
pub async fn adjust(req: ReqInfo, Path(uid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let here = format!("/admin/users/{uid}");
    let Some(target) = db::q1("SELECT id, department_id FROM users WHERE id=?", &[&uid]) else {
        return err_go("/admin/users", "Nutzer nicht gefunden");
    };
    let target_dept = target.opt_i64("department_id");
    let raw = fstr(&f, "amount").trim().replace(',', ".");
    let cur = fget_or(&f, "currency", "usd");
    let note_raw = fstr(&f, "note").trim().chars().take(200).collect::<String>();
    let mut note = if note_raw.is_empty() { "Manuelle Buchung".to_string() } else { note_raw };
    let Some(amt) = parse_float(&raw) else {
        return err_go(&here, "Betrag ungültig");
    };
    if amt.is_nan() || !amt.is_finite() {
        return err_go(&here, "Betrag ungültig");
    }
    if !(amt != 0.0 && amt.abs() <= 100000.0) {
        return err_go(&here, "Betrag muss ≠ 0 sein und zwischen −100.000 und 100.000 liegen (negative Beträge = Gutschrift/Abzug)");
    }
    let mut usd = amt;
    if cur == "eur" {
        let Some(rate) = parse_float(&fstr(&f, "rate")) else {
            return err_go(&here, "Kurs ungültig");
        };
        if !(0.5..=2.0).contains(&rate) {
            return err_go(&here, "Kurs EUR→USD unplausibel");
        }
        usd = (amt * rate * 1e6).round() / 1e6;
        note = format!("{note} ({amt:.2} € × {rate})");
    }
    let now = db::now();
    // Kollisionsfrei auch bei zwei Buchungen in derselben Millisekunde: Zeitstempel + Prozesszähler
    // + kurze Zufallskennung (vorher nur Millisekunden – parallele Admin-Klicks konnten kollidieren).
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let gen_id = format!("manual-{}-{}-{}", (now * 1000.0) as i64, seq, crate::security::token_hex(3));
    let month = core::month_of(None);
    db::ex(
        "INSERT INTO usage(gen_id, ts, month, user_id, department_id, model, provider, api_format, prompt_tokens, completion_tokens, cost, status, error) \
         VALUES(?,?,?,?,?,'manual',NULL,'manual',0,0,?,200,?)",
        &[&gen_id, &now, &month, &uid, &target_dept, &usd, &note],
    );
    // Org-/Team-Hooks (P2 #14): die manuelle Buchung muss Budget-Caches entwerten bzw.
    // fortschreiben, sonst zeigt die Abteilung bis zum TTL-Ablauf falsche Budgetwerte.
    // Die Buchung läuft NICHT über `record_usage` (direktes INSERT oben), daher hier explizit:
    // 1) Org-Budget-Cache invalidieren (Abteilung + Vorfahren werden beim nächsten Zugriff frisch
    //    aus der DB gerechnet – die Buchung zählt in `usage` und damit in den Monats-Summen),
    // 2) Team-On-Usage-Hook auslösen (Team-Budgets/Statistiken sehen die Buchung wie jeden Request).
    crate::ext::org::budget::invalidate();
    crate::ext::on_usage(&json!({
        "user_id": uid,
        "department_id": target_dept,
        "month": month,
        "cost": usd,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "status": 200,
        "model": "manual",
    }));
    db::audit("user_adjust", json!({"id": uid, "usd": usd, "note": note}), Some(u.i64("id")));
    ok_go(&here, &format!("{usd:+.2} $ gebucht"))
}

/// POST /admin/users/{uid}/delete
pub async fn delete(req: ReqInfo, Path(uid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if uid == u.i64("id") {
        return err_go(&format!("/admin/users/{uid}"), "Dich selbst löschen geht nicht");
    }
    // Offene Vector Stores kosten bei OpenAI weiter Speicher. Beim Löschen des Nutzers verschwänden sie aus der
    // Buchhaltung (ON DELETE CASCADE) → erst bei OpenAI aufräumen lassen (stündlicher Job), dann löschen.
    let open = db::q1("SELECT COUNT(*) n FROM oai_vector_stores WHERE user_id=? AND deleted_at IS NULL", &[&uid])
        .map(|r| r.i64("n"))
        .unwrap_or(0);
    // fix-files: offene Upstream-Dateien (Datei-Brücke) kosten ebenfalls weiter
    // Speicher beim Anbieter → gleiche Sperre mit Hinweis an den Admin.
    let open_files = crate::oai_store::filebridge::open_upstream_files(uid);
    // Compute: laufende GPU-Sitzungen erst stoppen (ON DELETE CASCADE wuerde die Sitzung wegwerfen,
    // die Maschine laeuft beim Anbieter weiter und kostet Geld).
    let open_compute = crate::ext::compute::store::open_sessions_of_user(uid);
    if open_compute > 0 {
        // Stopps ausloesen (Reaper bestaetigt; danach ist die Loeschung moeglich).
        crate::ext::compute::sessions::request_stop_user(uid, "user_deleted");
        crate::oai_store::common::mark_user_cleanup(uid);
        return err_go(
            &format!("/admin/users/{uid}"),
            &format!(
                "Der Nutzer hat noch {open_compute} laufende GPU-Sitzung(en). Sie werden jetzt gestoppt \
                 (Abrechnung endet mit der Anbieter-Bestaetigung) – danach lässt sich der Nutzer löschen."
            ),
        );
    }
    if open > 0 || open_files > 0 {
        crate::oai_store::common::mark_user_cleanup(uid);
        return err_go(
            &format!("/admin/users/{uid}"),
            &format!(
                "Der Nutzer hat noch {open} Vector Store(s) und {open_files} Datei(en) bei OpenAI. Sie werden jetzt im Hintergrund gelöscht \
                 (spätestens in einer Stunde) – danach lässt sich der Nutzer löschen."
            ),
        );
    }
    // Genmedia-Dateien des Nutzers physisch löschen, bevor die Zeilen per Cascade fallen.
    crate::ext::genmedia::store::delete_user_copies(uid);
    crate::ext::studio::library::delete_user_files(uid);
    // MCP-Verbindungen des Nutzers widerrufen und entfernen (Tokens liegen nicht in users, daher nicht per CASCADE).
    crate::ext::mcpx::credentials::disconnect_user(uid).await;
    db::ex("DELETE FROM users WHERE id=?", &[&uid]);
    db::audit("user_delete", json!({"id": uid}), Some(u.i64("id")));
    ok_go("/admin/users", "Nutzer gelöscht")
}

/// POST /admin/keys/{kid}/toggle
pub async fn key_toggle(req: ReqInfo, Path(kid): Path<i64>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (_u, _s) = match admin(&req, Some(&f)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(k) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]) else {
        return err_go("/admin/users", "Key nicht gefunden");
    };
    let now_active = !k.bool("active");
    let adm_dis = if now_active { 0 } else { 1 };
    db::ex("UPDATE api_keys SET active=?, admin_disabled=? WHERE id=?", &[&(now_active as i64), &adm_dis, &kid]);
    ok_go(&format!("/admin/users/{}", k.i64("user_id")), "Key umgeschaltet")
}

#[allow(dead_code)]
fn _row_unused(_: Row) {}
