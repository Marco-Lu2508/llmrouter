//! Anwenden der deklarativen Konfiguration in **einer** Transaktion (inkl. Prune).
//! Regel: fehlendes Feld = unverändert (Bestand bleibt), neu angelegte Zeilen bekommen
//! die Vorgabe. Geheimnisse werden nur verschlüsselt gespeichert; Guardrails/Alarme
//! werden über die in `declarative_managed` gespeicherte Zeilen-ID zugeordnet.
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};

use crate::db;
use crate::security;
use super::state::{has, val_top_str};
use super::*;

fn mark(c: &Connection, kind: &str, key: &str, now: f64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO declarative_managed(kind,natkey,created_at) VALUES(?,?,?) ON CONFLICT(kind,natkey) DO NOTHING",
        params![kind, key, now],
    )?;
    Ok(())
}
pub(crate) fn unmark(c: &Connection, kind: &str, key: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM declarative_managed WHERE kind=? AND natkey=?", params![kind, key])?;
    Ok(())
}
fn mark_id(c: &Connection, kind: &str, natkey: &str, id: i64, now: f64) -> rusqlite::Result<()> {
    mark(c, kind, natkey, now)?;
    // ID-Zeile als EIGENE Art (guardrail_id/alert_id) – numerische natkeys (Team "123") sind keine IDs.
    let id_kind = match kind {
        "guardrail" => "guardrail_id",
        "alert" => "alert_id",
        other => other,
    };
    c.execute(
        "INSERT INTO declarative_managed(kind,natkey,created_at) VALUES(?,?,?) ON CONFLICT(kind,natkey) DO NOTHING",
        params![id_kind, id.to_string(), now],
    )?;
    Ok(())
}

/// Ist dieser Schlüssel deklarativ verwaltet? (Oberfläche sperrt dann.)
/// Für Guardrails/Alarme ist der Schlüssel die Zeilen-ID (String), für den Rest der natürliche Schlüssel.
pub fn is_managed(kind: &str, key: &str) -> bool {
    let found = db::with_conn(|c| -> rusqlite::Result<bool> {
        Ok(c.query_row("SELECT 1 FROM declarative_managed WHERE kind=? AND natkey=?", params![kind, key], |_| Ok(())).optional()?.is_some())
    });
    found.unwrap_or(false)
}

/// Sperre per Zeilen-ID (Guardrails/Alarme in der Oberfläche).
pub fn is_managed_id(kind: &str, id: i64) -> bool {
    let id_kind = match kind {
        "guardrail" => "guardrail_id",
        "alert" => "alert_id",
        other => other,
    };
    // Übrige Arten sind unter ihrem Namen vermerkt, nicht unter der Zeilennummer.
    let sql = match kind {
        "provider" => "SELECT name FROM providers WHERE id=?",
        "model" => "SELECT slug FROM models WHERE id=?",
        "route" => "SELECT m.slug||'|'||p.name||'|'||r.upstream_model FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id WHERE r.id=?",
        "team" => "SELECT slug FROM teams WHERE id=?",
        "endpoint" => "SELECT slug FROM endpoints WHERE id=?",
        "mcp_server" => "SELECT name FROM mcp_servers WHERE id=?",
        _ => return is_managed(id_kind, &id.to_string()),
    };
    let key = db::with_conn(|c| c.query_row(sql, params![id], |r| r.get::<_, String>(0)).optional());
    key.ok().flatten().is_some_and(|k| is_managed(kind, &k))
}

/// Trennt Geheimnisse aus einer Guardrail-Config: bereinigter Klartext + verschlüsselte Felder.
fn split_secrets(cfg: &Value) -> (Value, String) {
    let mut clean = cfg.as_object().cloned().unwrap_or_default();
    let mut encs = Map::new();
    for plain in ["access_key", "secret_key", "session_token", "service_account"] {
        if let Some(v) = clean.remove(plain).and_then(|x| x.as_str().map(str::to_string)).filter(|x| !x.is_empty()) {
            encs.insert(format!("{plain}_enc"), json!(security::encrypt(&v)));
        }
    }
    clean.remove("access_key_enc");
    clean.remove("secret_key_enc");
    clean.remove("session_token_enc");
    clean.remove("service_account_enc");
    clean.remove("action");
    (Value::Object(clean), Value::Object(encs).to_string())
}

/// Gespeicherte ID einer verwalteten Guardrail/Alert-Zeile zum natürlichen Schlüssel.
/// Die ID-Zeile (natkey = ID) wird über die Datenzeile verknüpft: Wir suchen zuerst die
/// Datenzeile per Engine+URL/Kanal+Name und geben ihre ID zurück, wenn sie markiert ist.
fn guardrail_id_for(c: &Connection, g: &Value) -> Option<i64> {
    let engine = s(g, "engine");
    let url = s(g, "url");
    let natkey = guardrail_key(g);
    // 1) ID-Zeile, deren Daten zum natkey passt (mehrere Bedrock-Regeln mit gleicher URL
    //    werden über guardrail_id/template_id in config unterschieden).
    let mut st = c.prepare("SELECT id, COALESCE(config,''), COALESCE(config_enc,'') FROM external_guardrails WHERE engine=? AND url=? ORDER BY id").ok()?;
    let rows = st.query_map(params![engine, url], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))).ok()?;
    let mut fallback: Option<i64> = None;
    for row in rows.flatten() {
        let (id, plain, enc) = row;
        let cfg = load_any_config(&plain, &enc);
        let cand = json!({"engine": engine, "url": url, "config": cfg});
        if guardrail_key(&cand) == natkey {
            // Nur als verwaltet übernehmen, wenn die ID markiert ist ODER noch keine Markierung existiert
            // (Erstübernahme einer handangelegten Zeile mit gleichem Schlüssel).
            let marked = c
                .query_row("SELECT 1 FROM declarative_managed WHERE kind='guardrail' AND natkey=?", params![id.to_string()], |_| Ok(()))
                .optional()
                .ok()
                .flatten()
                .is_some();
            if marked {
                return Some(id);
            }
            if fallback.is_none() {
                fallback = Some(id);
            }
        }
    }
    // Erstübernahme nur, wenn es genau eine passende Zeile gibt (sonst neue Zeile anlegen).
    fallback
}

fn alert_id_for(c: &Connection, a: &Value) -> Option<i64> {
    let channel = s(a, "channel");
    let _name = s(a, "name");
    let natkey = alert_key(a);
    let rows: Vec<i64> = {
        let mut st = c.prepare("SELECT id FROM alert_rules WHERE channel=? ORDER BY id").ok()?;
        let m = st.query_map(params![channel], |r| r.get::<_, i64>(0)).ok()?;
        m.flatten().collect()
    };
    for id in &rows {
        // URL steht verschlüsselt (url_enc) oder – Altbestand – im Klartext.
        let row: Option<(String, String, String)> = c
            .query_row("SELECT url, COALESCE(url_enc,''), name FROM alert_rules WHERE id=?", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .ok()
            .flatten();
        if let Some((plain_url, enc_url, row_name)) = row {
            let eff_url = alert_url_of(&plain_url, &enc_url);
            let cand = json!({"channel": channel, "url": eff_url, "name": row_name});
            if alert_key(&cand) == natkey {
                let marked = c
                    .query_row("SELECT 1 FROM declarative_managed WHERE kind='alert_id' AND natkey=?", params![id.to_string()], |_| Ok(()))
                    .optional()
                    .ok()
                    .flatten()
                    .is_some();
                if marked {
                    return Some(*id);
                }
                return Some(*id);
            }
        }
    }
    None
}

/// Effektive Alert-URL (verschlüsselt bevorzugt, Altbestand Klartext).
pub fn alert_url_of(plain: &str, enc: &str) -> String {
    if !enc.trim().is_empty() {
        let d = security::decrypt(Some(enc));
        if !d.is_empty() {
            return d;
        }
    }
    plain.to_string()
}

/// Config aus Klartext- oder verschlüsselter Spalte (Altbestand wird beim Schreiben umgestellt).
fn load_any_config(plain: &str, enc: &str) -> Value {
    if !enc.trim().is_empty()
        && let Ok(v) = serde_json::from_str::<Value>(&security::decrypt(Some(enc)))
    {
        return v;
    }
    serde_json::from_str(plain).unwrap_or(json!({}))
}

/// Wendet die Konfiguration in **einer** Transaktion an (idempotent: ohne Änderung kein Schreibzugriff außer Markierungen).
/// Gibt eine Zusammenfassung zurück (angelegt/aktualisiert/entfernt/unverändert je Art).
pub fn apply(v: &Value) -> Result<Value, String> {
    validate(v)?;
    let now = db::now();
    let prune_want = v.get("prune").and_then(Value::as_bool) == Some(true);
    let items = |k: &str| -> Vec<Value> { v.get(k).and_then(Value::as_array).cloned().unwrap_or_default() };
    // Referenz- + Preisprüfung VOR der Transaktion (klare Meldung, neue Route ohne Preis = ablehnen:
    // ausdrückliche 0 ist erlaubt, fehlend bei neuer Route nicht).
    db::with_conn(|c| {
        for r in items("routes") {
            let model = s(&r, "model");
            let provider = s(&r, "provider");
            let up = s(&r, "upstream_model");
            let has_model = c.query_row("SELECT 1 FROM models WHERE slug=?", params![model], |_| Ok(())).optional()?.is_some()
                || items("models").iter().any(|m| s(m, "slug") == model);
            if !has_model {
                return Err(rusqlite::Error::InvalidParameterName(format!("Route verweist auf unbekanntes Modell '{model}'")));
            }
            let has_prov = c.query_row("SELECT 1 FROM providers WHERE name=?", params![provider], |_| Ok(())).optional()?.is_some()
                || items("providers").iter().any(|p| s(p, "name") == provider);
            if !has_prov {
                return Err(rusqlite::Error::InvalidParameterName(format!("Route verweist auf unbekannten Anbieter '{provider}'")));
            }
            // Neue Route (weder in DB noch als Modell/Anbieter neu in der Datei mit Preis) ohne Preis -> ablehnen.
            let exists = c
                .query_row(
                    "SELECT 1 FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id WHERE m.slug=? AND p.name=? AND r.upstream_model=?",
                    params![model, provider, up],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            // Medien-Routen haben ihren eigenen Preis (oder die Schätzung des Anbieters), keine Token-Preise.
            if !exists && r.get("media").is_none() && !(r.get("price_in").is_some() && r.get("price_out").is_some()) {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "Neue Route {model}|{provider}|{up} braucht price_in und price_out (ausdrückliche 0 ist erlaubt, fehlend nicht)"
                )));
            }
        }
        Ok(())
    })
    .map_err(|e| match e {
        rusqlite::Error::InvalidParameterName(m) => m,
        e => format!("Referenzprüfung: {e}"),
    })?;

    let mut counts = Map::new();
    let mut bump = |kind: &str, what: &str, n: i64| {
        let k = format!("{kind}.{what}");
        let cur = counts.get(&k).and_then(Value::as_i64).unwrap_or(0);
        counts.insert(k, json!(cur + n));
    };

    db::tx(|c| {
        apply_inner(c, v, &items, now, &mut bump)?;
        if prune_want {
            // Prune IN derselben Transaktion: nur verwaltete Einträge, die nicht mehr in der Datei stehen.
            // Fehler hier rollen alles zurück (kein stilles Verschlucken, kein falsches Zählen).
            prune_inner(c, v, &mut bump)?;
        }
        Ok::<(), rusqlite::Error>(())
    })
    .map_err(|e| match e {
        rusqlite::Error::InvalidParameterName(m) => m,
        e => format!("Anwenden fehlgeschlagen (Transaktion zurückgerollt): {e}"),
    })?;

    db::audit("declarative_apply", json!({"counts": Value::Object(counts.clone()), "prune": prune_want}), None);
    Ok(json!({"counts": Value::Object(counts), "prune": prune_want}))
}

fn apply_inner(c: &Connection, v: &Value, items: &dyn Fn(&str) -> Vec<Value>, now: f64, bump: &mut dyn FnMut(&str, &str, i64)) -> rusqlite::Result<()> {
    // Einstellungen (Geheimnisse über den vorhandenen Speicherweg: *_enc + encrypt).
    if let Some(Value::Object(st)) = v.get("settings") {
        for (k, val) in st {
            let raw = val_top_str(val);
            let want_s = if k.ends_with("_enc") && is_secret_key(k) {
                // Wert kam schon entschlüsselt aus ${ENV}/file: – verschlüsselt speichern.
                // (Vergleich über Entschlüsselung, damit es idempotent bleibt.)
                raw.clone()
            } else {
                raw.clone()
            };
            let cur: Option<String> = c.query_row("SELECT v FROM settings WHERE k=?", params![k], |r| r.get(0)).optional()?;
            let stored = if k.ends_with("_enc") {
                match &cur {
                    Some(cur_v) if security::try_decrypt(Some(cur_v)).ok().as_deref() == Some(want_s.as_str()) => cur_v.clone(),
                    _ => security::encrypt(&want_s),
                }
            } else {
                want_s.clone()
            };
            if cur.as_deref() != Some(stored.as_str()) {
                c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![k, stored])?;
                bump("setting", "updated", 1);
            } else {
                bump("setting", "unchanged", 1);
            }
            mark(c, "setting", k, now)?;
        }
    }
    // Anbieter (fehlend = unverändert)
    for p in items("providers") {
        let name = s(&p, "name");
        let key_plain = s(&p, "api_key");
        let existing: Option<(i64, String, String, String, i64, String)> = c
            .query_row("SELECT id,label,type,base_url,enabled,COALESCE(api_key_enc,'') FROM providers WHERE name=?", params![name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .optional()?;
        match existing {
            None => {
                let label = if has(&p, "label") && !s(&p, "label").is_empty() { s(&p, "label") } else { name.clone() };
                let ptype = if has(&p, "type") && !s(&p, "type").is_empty() { s(&p, "type") } else { "openai".to_string() };
                let enabled = if has(&p, "enabled") { i64::from(b(&p, "enabled", true)) } else { 1 };
                let enc = if key_plain.is_empty() { String::new() } else { security::encrypt(&key_plain) };
                c.execute(
                    "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,?,?,?,?,?)",
                    params![name, label, ptype, s(&p, "base_url"), enc, enabled, now],
                )?;
                bump("provider", "created", 1);
            }
            Some((id, cl, ct, cb, ce, cenc)) => {
                let label = if has(&p, "label") { s(&p, "label") } else { cl.clone() };
                let ptype = if has(&p, "type") && !s(&p, "type").is_empty() { s(&p, "type") } else { ct.clone() };
                let base_url = if has(&p, "base_url") { s(&p, "base_url") } else { cb.clone() };
                let enabled = if has(&p, "enabled") { i64::from(b(&p, "enabled", true)) } else { ce };
                let key_changed = !key_plain.is_empty() && security::try_decrypt(Some(&cenc)).ok().as_deref() != Some(key_plain.as_str());
                if cl != label || ct != ptype || cb != base_url || ce != enabled || key_changed {
                    let enc = if key_changed { security::encrypt(&key_plain) } else { cenc };
                    c.execute("UPDATE providers SET label=?,type=?,base_url=?,api_key_enc=?,enabled=? WHERE id=?", params![label, ptype, base_url, enc, enabled, id])?;
                    bump("provider", "updated", 1);
                } else {
                    bump("provider", "unchanged", 1);
                }
            }
        }
        mark(c, "provider", &name, now)?;
    }
    // Modelle
    for m in items("models") {
        let slug = s(&m, "slug");
        let existing: Option<(i64, String, i64)> = c
            .query_row("SELECT id,COALESCE(name,''),enabled FROM models WHERE slug=?", params![slug], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        match existing {
            None => {
                let name = if has(&m, "name") && !s(&m, "name").is_empty() { s(&m, "name") } else { slug.clone() };
                let enabled = if has(&m, "enabled") { i64::from(b(&m, "enabled", true)) } else { 1 };
                c.execute("INSERT INTO models(slug,name,enabled,created_at) VALUES(?,?,?,?)", params![slug, name, enabled, now])?;
                bump("model", "created", 1);
            }
            Some((id, cn, ce)) => {
                let name = if has(&m, "name") { s(&m, "name") } else { cn.clone() };
                let enabled = if has(&m, "enabled") { i64::from(b(&m, "enabled", true)) } else { ce };
                if cn != name || ce != enabled {
                    c.execute("UPDATE models SET name=?,enabled=? WHERE id=?", params![name, enabled, id])?;
                    bump("model", "updated", 1);
                } else {
                    bump("model", "unchanged", 1);
                }
            }
        }
        mark(c, "model", &slug, now)?;
    }
    // Routen (fehlender Preis bei Bestand = unverändert; neu nur mit beiden Preisen, ausdrückliche 0 erlaubt)
    for r in items("routes") {
        let model = s(&r, "model");
        let provider = s(&r, "provider");
        let up = s(&r, "upstream_model");
        let key = format!("{model}|{provider}|{up}");
        let mid: i64 = c.query_row("SELECT id FROM models WHERE slug=?", params![model], |x| x.get(0))?;
        let pid: i64 = c.query_row("SELECT id FROM providers WHERE name=?", params![provider], |x| x.get(0))?;
        let pin = fnum(&r, "price_in");
        let pout = fnum(&r, "price_out");
        let existing: Option<(i64, f64, f64, i64)> = c
            .query_row(
                "SELECT id,price_in,price_out,enabled FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?",
                params![mid, pid, up],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
            )
            .optional()?;
        match existing {
            None => {
                c.execute(
                    "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,?)",
                    params![mid, pid, up, pin.unwrap_or(0.0), pout.unwrap_or(0.0), i64::from(b(&r, "enabled", true))],
                )?;
                bump("route", "created", 1);
            }
            Some((id, cpin, cpout, ce)) => {
                let npin = pin.unwrap_or(cpin);
                let npout = pout.unwrap_or(cpout);
                let enabled = if has(&r, "enabled") { i64::from(b(&r, "enabled", true)) } else { ce };
                if (npin - cpin).abs() > 1e-12 || (npout - cpout).abs() > 1e-12 || ce != enabled {
                    c.execute("UPDATE routes SET price_in=?,price_out=?,enabled=? WHERE id=?", params![npin, npout, enabled, id])?;
                    bump("route", "updated", 1);
                } else {
                    bump("route", "unchanged", 1);
                }
            }
        }
        if let Some(media) = r.get("media").and_then(|m| media_norm(m.get("capabilities")?, m.get("price"))) {
            let cur: Option<String> = c.query_row("SELECT media_pricing FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", params![mid, pid, up], |x| x.get(0))?;
            if cur.as_deref().and_then(media_of_column).as_ref() != Some(&media) {
                let api: String = c.query_row("SELECT type FROM providers WHERE id=?", params![pid], |x| x.get(0))?;
                let caps = &media["capabilities"];
                let mut mp = json!({"kind": caps["kind"], "api": api, "gen_caps": caps});
                if let Some(p) = media.get("price") {
                    mp["gen_price"] = p.clone();
                }
                c.execute(
                    "UPDATE routes SET media_pricing=? WHERE model_id=? AND provider_id=? AND upstream_model=?",
                    params![crate::media_direct::dumps_sorted(&mp), mid, pid, up],
                )?;
                bump("route", "media_updated", 1);
            }
            if let Some(caps) = crate::ext::genmedia::caps::Caps::from_json(&media["capabilities"]) {
                let want = caps.kind.modality();
                c.execute("UPDATE models SET output_modalities=? WHERE id=? AND COALESCE(output_modalities,'')<>?", params![want, mid, want])?;
            }
        }
        mark(c, "route", &key, now)?;
    }
    // Teams
    for t in items("teams") {
        let slug = s(&t, "slug");
        let existing: Option<(i64, String, Option<f64>, Option<i64>)> = c
            .query_row("SELECT id,name,monthly_cost_limit,monthly_token_limit FROM teams WHERE slug=?", params![slug], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        match existing {
            None => {
                let name = if has(&t, "name") && !s(&t, "name").is_empty() { s(&t, "name") } else { slug.clone() };
                c.execute(
                    "INSERT INTO teams(name,slug,monthly_cost_limit,monthly_token_limit,created_at) VALUES(?,?,?,?,?)",
                    params![name, slug, fnum(&t, "monthly_cost_limit"), t.get("monthly_token_limit").and_then(Value::as_i64), now],
                )?;
                bump("team", "created", 1);
            }
            Some((id, cn, cmcl, cmtl)) => {
                let name = if has(&t, "name") { s(&t, "name") } else { cn.clone() };
                let mcl = if has(&t, "monthly_cost_limit") { fnum(&t, "monthly_cost_limit") } else { cmcl };
                let mtl = if has(&t, "monthly_token_limit") { t.get("monthly_token_limit").and_then(Value::as_i64) } else { cmtl };
                let same_cost = match (cmcl, mcl) { (Some(a), Some(b2)) => (a - b2).abs() < 1e-12, (None, None) => true, _ => false };
                if cn != name || !same_cost || cmtl != mtl {
                    c.execute("UPDATE teams SET name=?,monthly_cost_limit=?,monthly_token_limit=? WHERE id=?", params![name, mcl, mtl, id])?;
                    bump("team", "updated", 1);
                } else {
                    bump("team", "unchanged", 1);
                }
            }
        }
        mark(c, "team", &slug, now)?;
    }
    // Endpoints (fehlend = unverändert; sonst immer schreiben war nicht idempotent)
    for e in items("endpoints") {
        let slug = s(&e, "slug");
        #[allow(clippy::type_complexity)]
        let existing: Option<(i64, String, String, String, String, String, String, String, String, String, i64, i64, i64, i64)> = c
            .query_row(
                "SELECT id,name,description,host,geo,models_allow,models_block,providers_only,providers_ignore,sort,zdr,enabled,public,position FROM endpoints WHERE slug=?",
                params![slug],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?)),
            )
            .optional()?;
        let list_or = |field: &str, cur: &str| -> String {
            if has(&e, field) {
                json_list(&e, field)
            } else {
                cur.to_string()
            }
        };
        match existing {
            None => {
                c.execute(
                    "INSERT INTO endpoints(slug,name,description,host,geo,models_allow,models_block,providers_only,providers_ignore,sort,zdr,enabled,public,position,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    params![
                        slug,
                        if has(&e, "name") { s(&e, "name") } else { slug.clone() },
                        s(&e, "description"),
                        s(&e, "host"),
                        crate::core::geo::norm(&s(&e, "geo")).unwrap_or("global").to_string(),
                        json_list(&e, "models_allow"),
                        json_list(&e, "models_block"),
                        json_list(&e, "providers_only"),
                        json_list(&e, "providers_ignore"),
                        if has(&e, "sort") { s(&e, "sort") } else { String::new() },
                        i64::from(b(&e, "zdr", false)),
                        i64::from(b(&e, "enabled", true)),
                        i64::from(b(&e, "public", true)),
                        e.get("position").and_then(Value::as_i64).unwrap_or(0),
                        now,
                        now
                    ],
                )?;
                bump("endpoint", "created", 1);
            }
            Some((id, cn, cd, ch, cg, cma, cmb, cpo, cpi, cso, cz, ce, cpub, cpos)) => {
                let name = if has(&e, "name") { s(&e, "name") } else { cn.clone() };
                let desc = if has(&e, "description") { s(&e, "description") } else { cd.clone() };
                let host = if has(&e, "host") { crate::core::geo::host_only(&s(&e, "host")) } else { ch.clone() };
                let geo = if has(&e, "geo") && !s(&e, "geo").is_empty() { crate::core::geo::norm(&s(&e, "geo")).unwrap_or("global").to_string() } else { cg.clone() };
                let sort = if has(&e, "sort") { s(&e, "sort") } else { cso.clone() };
                let zdr = if has(&e, "zdr") { i64::from(b(&e, "zdr", false)) } else { cz };
                let enabled = if has(&e, "enabled") { i64::from(b(&e, "enabled", true)) } else { ce };
                let public = if has(&e, "public") { i64::from(b(&e, "public", true)) } else { cpub };
                let position = if has(&e, "position") { e.get("position").and_then(Value::as_i64).unwrap_or(0) } else { cpos };
                let ma = list_or("models_allow", &cma);
                let mb = list_or("models_block", &cmb);
                let po = list_or("providers_only", &cpo);
                let pi = list_or("providers_ignore", &cpi);
                let changed = cn != name || cd != desc || ch != host || cg != geo || cma != ma || cmb != mb || cpo != po || cpi != pi || cso != sort || cz != zdr || ce != enabled || cpub != public || cpos != position;
                if changed {
                    c.execute(
                        "UPDATE endpoints SET name=?,description=?,host=?,geo=?,models_allow=?,models_block=?,providers_only=?,providers_ignore=?,sort=?,zdr=?,enabled=?,public=?,position=?,updated_at=? WHERE id=?",
                        params![name, desc, host, geo, ma, mb, po, pi, sort, zdr, enabled, public, position, now, id],
                    )?;
                    bump("endpoint", "updated", 1);
                } else {
                    bump("endpoint", "unchanged", 1);
                }
            }
        }
        mark(c, "endpoint", &slug, now)?;
    }
    apply_inner_rest(c, v, items, now, bump)
}

fn apply_inner_rest(c: &Connection, _v: &Value, items: &dyn Fn(&str) -> Vec<Value>, now: f64, bump: &mut dyn FnMut(&str, &str, i64)) -> rusqlite::Result<()> {
    // MCP-Server (fehlend = unverändert). Eingebaute Namen `router`/`admin` sind
    // reserviert: Eine NEUE Zeile mit diesen Namen wird abgelehnt (bestehende
    // Zeilen behalten wie bisher Vorrang und werden nur aktualisiert).
    for m in items("mcp_servers") {
        let name = s(&m, "name");
        if crate::ext::mcpx_builtin::reserved_name(&name) {
            let exists: i64 = c.query_row("SELECT COUNT(*) FROM mcp_servers WHERE name=?", params![name], |r| r.get(0))?;
            if exists == 0 {
                return Err(rusqlite::Error::InvalidParameterName(format!("MCP-Server-Name '{name}' ist für einen eingebauten Server reserviert")));
            }
        }
        let auth_plain = s(&m, "auth_header");
        #[allow(clippy::type_complexity)]
        let existing: Option<(i64, String, String, i64, i64, String, Option<String>)> = c
            .query_row(
                "SELECT id,COALESCE(label,''),url,enabled,allow_all,allowed_user_ids,auth_header_enc FROM mcp_servers WHERE name=?",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        match existing {
            None => {
                c.execute(
                    "INSERT INTO mcp_servers(name,label,url,auth_header_enc,enabled,allow_all,allowed_user_ids,created_at) VALUES(?,?,?,?,?,?,'[]',?)",
                    params![
                        name,
                        s(&m, "label"),
                        s(&m, "url"),
                        if auth_plain.is_empty() { None } else { Some(security::encrypt(&auth_plain)) },
                        i64::from(b(&m, "enabled", true)),
                        i64::from(b(&m, "allow_all", false)),
                        now
                    ],
                )?;
                // allowed_user_ids nur bei Anlage setzen (danach fehlend = unverändert)
                if has(&m, "allowed_user_ids") {
                    c.execute("UPDATE mcp_servers SET allowed_user_ids=? WHERE name=?", params![json_list(&m, "allowed_user_ids"), name])?;
                }
                bump("mcp_server", "created", 1);
            }
            Some((id, cl, cu, ce, ca, cuid, cenc)) => {
                let label = if has(&m, "label") { s(&m, "label") } else { cl.clone() };
                let url = if has(&m, "url") { s(&m, "url") } else { cu.clone() };
                let enabled = if has(&m, "enabled") { i64::from(b(&m, "enabled", true)) } else { ce };
                let allow_all = if has(&m, "allow_all") { i64::from(b(&m, "allow_all", false)) } else { ca };
                let allowed = if has(&m, "allowed_user_ids") { json_list(&m, "allowed_user_ids") } else { cuid.clone() };
                let auth_changed = !auth_plain.is_empty()
                    && cenc.as_deref().and_then(|x| security::try_decrypt(Some(x)).ok()).as_deref() != Some(auth_plain.as_str());
                if cl != label || cu != url || ce != enabled || ca != allow_all || cuid != allowed || auth_changed {
                    let enc = if auth_changed { Some(security::encrypt(&auth_plain)) } else { cenc };
                    c.execute(
                        "UPDATE mcp_servers SET label=?,url=?,auth_header_enc=?,enabled=?,allow_all=?,allowed_user_ids=? WHERE id=?",
                        params![label, url, enc, enabled, allow_all, allowed, id],
                    )?;
                    bump("mcp_server", "updated", 1);
                } else {
                    bump("mcp_server", "unchanged", 1);
                }
            }
        }
        mark(c, "mcp_server", &name, now)?;
    }
    // Guardrails: Zuordnung über gespeicherte ID; fehlend = unverändert; enabled wird respektiert;
    // config/extra bereinigt + verschlüsselt; action als eigene Spaltenlogik (in config gespeichert + cfg_of liest sie).
    for g in items("guardrails") {
        let natkey = guardrail_key(&g);
        let engine = s(&g, "engine");
        let action_raw = if s(&g, "action").is_empty() { "block".to_string() } else { s(&g, "action") };
        let existing_id = guardrail_id_for(c, &g);
        // Vollständige aktuelle Zeile laden (für Vergleiche).
        #[allow(clippy::type_complexity)]
        let cur_full: Option<(String, String, String, i64, String, i64, String, String, String, i64, Option<f64>, String, String, String)> = match existing_id {
            Some(id) => c
                .query_row(
                    "SELECT url,COALESCE(secret_enc,''),on_error,enabled,geo,zdr,language,COALESCE(config,''),direction,timeout_ms,threshold,COALESCE(extra,''),COALESCE(config_enc,''),COALESCE(extra_enc,'') FROM external_guardrails WHERE id=?",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?)),
                )
                .optional()?,
            None => None,
        };
        let (mut url, mut secret_enc, mut on_error, mut enabled, mut geo, mut zdr, mut languages, mut config_plain, mut direction, mut timeout_ms, mut threshold, mut extra_plain, mut config_enc, mut extra_enc) = match &cur_full {
            Some((u, se, oe, en, ge, zd, la, cp, di, tm, th, ep, ce_, ee_)) => {
                (u.clone(), se.clone(), oe.clone(), *en, ge.clone(), *zd, la.clone(), cp.clone(), di.clone(), *tm, *th, ep.clone(), ce_.clone(), ee_.clone())
            }
            None => {
                let langs = crate::ext::v3::ext_guardrails::parse_languages(&s(&g, "language")).map(|l| l.join(",")).unwrap_or_else(|| "en".into());
                (
                    s(&g, "url"),
                    String::new(),
                    if s(&g, "on_error").is_empty() { "block".into() } else { s(&g, "on_error") },
                    if has(&g, "enabled") { i64::from(b(&g, "enabled", true)) } else { 1 },
                    if has(&g, "geo") && !s(&g, "geo").is_empty() { crate::core::geo::norm(&s(&g, "geo")).unwrap_or("global").to_string() } else { "global".into() },
                    i64::from(b(&g, "zdr", false)),
                    if has(&g, "language") { langs } else { "en".into() },
                    "{}".into(),
                    if s(&g, "direction").is_empty() { "input".into() } else { s(&g, "direction") },
                    g.get("timeout_ms").and_then(Value::as_i64).unwrap_or(5000).clamp(100, 30_000),
                    fnum(&g, "threshold"),
                    "{}".into(),
                    String::new(),
                    "{}".into(),
                )
            }
        };
        if cur_full.is_some() {
            if has(&g, "url") && !s(&g, "url").is_empty() { url = s(&g, "url"); }
            if has(&g, "on_error") { on_error = s(&g, "on_error"); }
            if has(&g, "enabled") { enabled = i64::from(b(&g, "enabled", true)); }
            if has(&g, "geo") && !s(&g, "geo").is_empty() { geo = crate::core::geo::norm(&s(&g, "geo")).unwrap_or("global").to_string(); }
            if has(&g, "zdr") { zdr = i64::from(b(&g, "zdr", false)); }
            if has(&g, "language") {
                languages = crate::ext::v3::ext_guardrails::parse_languages(&s(&g, "language")).map(|l| l.join(",")).unwrap_or(languages.clone());
            }
            if has(&g, "direction") { direction = s(&g, "direction"); }
            if has(&g, "timeout_ms") { timeout_ms = g.get("timeout_ms").and_then(Value::as_i64).unwrap_or(5000).clamp(100, 30_000); }
            if has(&g, "threshold") { threshold = fnum(&g, "threshold"); }
        }
        // Config/Extra: gesetzt -> bereinigt + verschlüsselt speichern; fehlend -> Bestand behalten
        // (Altbestand mit Klartext wird beim nächsten gesetzten Schreiben umgestellt).
        let (cfg_clean, cfg_enc_new) = if has(&g, "config") {
            let with_action = {
                let mut m = g.get("config").and_then(Value::as_object).cloned().unwrap_or_default();
                m.insert("action".into(), json!(action_raw));
                Value::Object(m)
            };
            split_secrets(&with_action)
        } else {
            (Value::Object(serde_json::from_str::<Map<String, Value>>(&config_plain).unwrap_or_default()), config_enc.clone())
        };
        let (extra_clean, extra_enc_new) = if has(&g, "extra") {
            split_secrets(g.get("extra").unwrap_or(&Value::Null))
        } else {
            (Value::Object(serde_json::from_str::<Map<String, Value>>(&extra_plain).unwrap_or_default()), extra_enc.clone())
        };
        if has(&g, "config") || cur_full.is_none() {
            config_plain = cfg_clean.to_string();
            config_enc = cfg_enc_new;
        }
        if has(&g, "extra") || cur_full.is_none() {
            extra_plain = extra_clean.to_string();
            extra_enc = extra_enc_new;
        }
        let secret_plain = s(&g, "secret");
        let secret_changed = !secret_plain.is_empty() && security::try_decrypt(Some(&secret_enc)).ok().as_deref() != Some(secret_plain.as_str());
        if secret_changed {
            secret_enc = security::encrypt(&secret_plain);
        }
        match existing_id {
            None => {
                c.execute(
                    "INSERT INTO external_guardrails(user_id,engine,url,secret_enc,on_error,enabled,geo,zdr,language,config,config_enc,direction,managed,timeout_ms,threshold,extra,extra_enc) VALUES(NULL,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?)",
                    params![engine, url, secret_enc, on_error, enabled, geo, zdr, languages, config_plain, config_enc, direction, timeout_ms, threshold, extra_plain, extra_enc],
                )?;
                let id = c.last_insert_rowid();
                mark_id(c, "guardrail", &natkey, id, now)?;
                bump("guardrail", "created", 1);
            }
            Some(id) => {
                let changed = cur_full.as_ref().is_some_and(|(u, se, oe, en, ge, zd, la, cp, di, tm, th, ep, ce_, _ee_)| {
                    u != &url || se != &secret_enc || oe != &on_error || en != &enabled || ge != &geo || zd != &zdr || la != &languages || cp != &config_plain || di != &direction || tm != &timeout_ms || th != &threshold || ep != &extra_plain || (!ce_.is_empty() && ce_ != &config_enc) || (!has(&g, "config") && !ce_.is_empty())
                });
                if changed || secret_changed {
                    c.execute(
                        "UPDATE external_guardrails SET url=?,secret_enc=?,on_error=?,enabled=?,geo=?,zdr=?,language=?,config=?,config_enc=?,direction=?,managed=1,timeout_ms=?,threshold=?,extra=?,extra_enc=? WHERE id=?",
                        params![url, secret_enc, on_error, enabled, geo, zdr, languages, config_plain, config_enc, direction, timeout_ms, threshold, extra_plain, extra_enc, id],
                    )?;
                    bump("guardrail", "updated", 1);
                } else {
                    bump("guardrail", "unchanged", 1);
                }
                mark_id(c, "guardrail", &natkey, id, now)?;
            }
        }
    }
    // Alarme: URL verschlüsselt (url_enc), Zuordnung über ID; enabled respektiert; fehlend = unverändert.
    for a in items("alerts") {
        let natkey = alert_key(&a);
        let channel = s(&a, "channel");
        let url_plain = s(&a, "url");
        let existing_id = alert_id_for(c, &a);
        #[allow(clippy::type_complexity)]
        let cur: Option<(String, String, String, i64, String, String, i64, i64, String, String)> = match existing_id {
            Some(id) => c
                .query_row(
                    "SELECT url,COALESCE(url_enc,''),event_filter,enabled,min_severity,link_url,throttle_seconds,repeat_seconds,name,COALESCE(secret_enc,'') FROM alert_rules WHERE id=?",
                    params![id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?, r.get::<_, String>(8)?, r.get::<_, String>(9)?)),
                )
                .optional()?,
            None => None,
        };
        let (cur_url_plain, cur_url_enc, cur_secret) = match &cur {
            Some((u, ue, _, _, _, _, _, _, _, se)) => (u.clone(), ue.clone(), se.clone()),
            None => (String::new(), String::new(), String::new()),
        };
        let eff_cur_url = alert_url_of(&cur_url_plain, &cur_url_enc);
        let url_changed = cur.is_some() && !url_plain.is_empty() && url_plain != eff_cur_url && !url_plain.ends_with('…');
        let secret_plain = s(&a, "secret");
        let secret_changed = !secret_plain.is_empty() && security::try_decrypt(Some(&cur_secret)).ok().as_deref() != Some(secret_plain.as_str());
        let url_enc = if cur.is_none() || url_changed {
            security::encrypt(&url_plain)
        } else if cur_url_enc.is_empty() && !eff_cur_url.is_empty() {
            security::encrypt(&eff_cur_url)
        } else {
            cur_url_enc.clone()
        };
        let stored_plain = if cur.is_none() || url_changed { String::new() } else { cur_url_plain.clone() };
        match existing_id {
            None => {
                c.execute(
                    "INSERT INTO alert_rules(channel,url,url_enc,secret_enc,event_filter,enabled,created_at,min_severity,link_url,throttle_seconds,repeat_seconds,managed,name) VALUES(?,?,?,? ,?,?,?, ?,?,?,?,1,?)",
                    params![
                        channel,
                        stored_plain,
                        url_enc,
                        if secret_plain.is_empty() { String::new() } else { security::encrypt(&secret_plain) },
                        s(&a, "event_filter"),
                        i64::from(b(&a, "enabled", true)),
                        now,
                        s(&a, "min_severity"),
                        s(&a, "link_url"),
                        a.get("throttle_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400),
                        a.get("repeat_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400),
                        s(&a, "name")
                    ],
                )?;
                let id = c.last_insert_rowid();
                mark_id(c, "alert", &natkey, id, now)?;
                bump("alert", "created", 1);
            }
            Some(id) => {
                let (cf, ce, cms, clink, cthr, crep, cname) = match &cur {
                    Some((_, _, ef, en, ms, lu, th, rp, nm, _)) => (ef.clone(), *en, ms.clone(), lu.clone(), *th, *rp, nm.clone()),
                    None => (String::new(), 1, String::new(), String::new(), 0, 0, String::new()),
                };
                let event_filter = if has(&a, "event_filter") { s(&a, "event_filter") } else { cf.clone() };
                let enabled = if has(&a, "enabled") { i64::from(b(&a, "enabled", true)) } else { ce };
                let min_sev = if has(&a, "min_severity") { s(&a, "min_severity") } else { cms.clone() };
                let link = if has(&a, "link_url") { s(&a, "link_url") } else { clink.clone() };
                let throttle = if has(&a, "throttle_seconds") { a.get("throttle_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400) } else { cthr };
                let repeat = if has(&a, "repeat_seconds") { a.get("repeat_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400) } else { crep };
                let name = if has(&a, "name") { s(&a, "name") } else { cname.clone() };
                let changed = url_changed || secret_changed || cf != event_filter || ce != enabled || cms != min_sev || clink != link || cthr != throttle || crep != repeat || cname != name || cur_url_enc.is_empty();
                if changed {
                    let enc_secret = if secret_changed && !secret_plain.is_empty() { security::encrypt(&secret_plain) } else { cur_secret.clone() };
                    c.execute(
                        "UPDATE alert_rules SET url=?,url_enc=?,secret_enc=?,event_filter=?,enabled=?,min_severity=?,link_url=?,throttle_seconds=?,repeat_seconds=?,managed=1,name=? WHERE id=?",
                        params![stored_plain, url_enc, enc_secret, event_filter, enabled, min_sev, link, throttle, repeat, name, id],
                    )?;
                    bump("alert", "updated", 1);
                } else {
                    bump("alert", "unchanged", 1);
                }
                mark_id(c, "alert", &natkey, id, now)?;
            }
        }
    }
    Ok(())
}

fn prune_inner(c: &Connection, v: &Value, bump: &mut dyn FnMut(&str, &str, i64)) -> rusqlite::Result<()> {
    let want = desired_map(v);
    let managed: Vec<(String, String)> = {
        let mut st = c.prepare("SELECT kind,natkey FROM declarative_managed")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.filter_map(|r| r.ok()).collect()
    };
    // Fällt ein Eintrag ohne prune aus der Datei, wird er hier (nur) unmarkiert –
    // in apply() ohne prune passiert das in prune_inner nicht (Aufrufer entscheidet).
    for (kind, key) in &managed {
        // ID-Zeilen (reine Zahl) gehören zu ihrem natkey-Eintrag: nur löschen, wenn
        // weder ID- noch natkey-Schlüssel im Wunsch stehen.
        if matches!(kind.as_str(), "guardrail_id" | "alert_id") {
            continue;
        }
        if want.contains_key(&(kind.clone(), key.clone())) {
            continue;
        }
        match kind.as_str() {
            "provider" => { c.execute("DELETE FROM providers WHERE name=?", params![key])?; }
            "model" => { c.execute("DELETE FROM models WHERE slug=?", params![key])?; }
            "route" => {
                let mut it = key.splitn(3, '|');
                let (mo, pr, up) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
                c.execute(
                    "DELETE FROM routes WHERE model_id=(SELECT id FROM models WHERE slug=?) AND provider_id=(SELECT id FROM providers WHERE name=?) AND upstream_model=?",
                    params![mo, pr, up],
                )?;
            }
            "team" => { c.execute("DELETE FROM teams WHERE slug=?", params![key])?; }
            "endpoint" => { c.execute("DELETE FROM endpoints WHERE slug=?", params![key])?; }
            "mcp_server" => { c.execute("DELETE FROM mcp_servers WHERE name=?", params![key])?; }
            "guardrail" => {
                // Nur die markierte Zeile (ID-Zeile zum natkey) löschen – nie alle mit gleicher Engine+URL.
                if let Some(id) = managed_id_for_natkey(c, kind, key) {
                    c.execute("DELETE FROM external_guardrails WHERE id=?", params![id])?;
                    unmark(c, "guardrail_id", &id.to_string())?;
                }
            }
            "alert" => {
                if let Some(id) = managed_id_for_natkey(c, kind, key) {
                    c.execute("DELETE FROM alert_rules WHERE id=?", params![id])?;
                    unmark(c, "alert_id", &id.to_string())?;
                }
            }
            "setting" => { c.execute("DELETE FROM settings WHERE k=?", params![key])?; }
            _ => {}
        }
        unmark(c, kind, key)?;
        bump(kind, "pruned", 1);
    }
    Ok(())
}

fn managed_id_for_natkey(c: &Connection, kind: &str, natkey: &str) -> Option<i64> {
    // ID-Zeile finden, deren Datenzeile zum natkey passt (Guardrail/Alert).
    // ID-Zeilen stehen unter der eigenen Art guardrail_id/alert_id.
    let id_kind = match kind {
        "guardrail" => "guardrail_id",
        "alert" => "alert_id",
        other => other,
    };
    let ids: Vec<i64> = {
        let mut st = c.prepare("SELECT natkey FROM declarative_managed WHERE kind=?").ok()?;
        let rows = st.query_map(params![id_kind], |r| r.get::<_, String>(0)).ok()?;
        rows.flatten().filter_map(|x| x.parse::<i64>().ok()).collect()
    };
    for id in ids {
        let cand = match kind {
            "guardrail" => c
                .query_row("SELECT engine||'|'||url FROM external_guardrails WHERE id=?", params![id], |r| r.get::<_, String>(0))
                .optional()
                .ok()
                .flatten()
                .map(|e| {
                    // Mit Kennung aus config vergleichen (wie guardrail_key).
                    let cfg: Value = c
                        .query_row("SELECT COALESCE(config,''), COALESCE(config_enc,'') FROM external_guardrails WHERE id=?", params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                        .optional()
                        .ok()
                        .flatten()
                        .map(|(p, e)| load_any_config(&p, &e))
                        .unwrap_or(json!({}));
                    let parts: Vec<&str> = e.splitn(2, '|').collect();
                    let g = json!({"engine": parts.first().copied().unwrap_or(""), "url": parts.get(1).copied().unwrap_or(""), "config": cfg});
                    guardrail_key(&g)
                }),
            "alert" => c
                .query_row("SELECT channel||'|'||COALESCE(NULLIF(name,''),url) FROM alert_rules WHERE id=?", params![id], |r| r.get::<_, String>(0))
                .optional()
                .ok()
                .flatten(),
            _ => None,
        };
        if cand.as_deref() == Some(natkey) {
            return Some(id);
        }
        // Alert mit verschlüsselter URL: natkey enthält die URL noch aus der Datei –
        // Vergleich über die entschlüsselte URL.
        if kind == "alert"
            && let Ok(Some((plain, enc, ch, nm))) = c.query_row("SELECT url, COALESCE(url_enc,''), channel, name FROM alert_rules WHERE id=?", params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))).optional()
        {
                let eff = alert_url_of(&plain, &enc);
                let cand2 = alert_key(&json!({"channel": ch, "url": eff, "name": nm}));
                if cand2 == natkey {
                    return Some(id);
                }
        }
    }
    None
}

/// Entfernt die Markierung für Einträge, die nicht mehr in der Datei stehen (ohne prune:
/// die Datenzeile bleibt, nur die Sperre fällt – sonst bliebe der Eintrag für immer gesperrt).
pub fn unmark_stale(v: &Value) -> Result<(), String> {
    let want = desired_map(v);
    db::tx(|c| {
        let managed: Vec<(String, String)> = {
            let mut st = c.prepare("SELECT kind,natkey FROM declarative_managed")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.filter_map(|r| r.ok()).collect()
        };
        for (kind, key) in &managed {
            if matches!(kind.as_str(), "guardrail_id" | "alert_id") {
                continue;
            }
            if !want.contains_key(&(kind.clone(), key.clone())) {
                unmark(c, kind, key)?;
                // Zugehörige ID-Zeile ebenfalls entfernen (Datenzeile bleibt bestehen).
                if let Some(id) = managed_id_for_natkey(c, kind, key) {
                    let id_kind = match kind.as_str() { "guardrail" => "guardrail_id", "alert" => "alert_id", other => other };
                    unmark(c, id_kind, &id.to_string())?;
                }
            }
        }
        Ok::<(), rusqlite::Error>(())
    })
    .map_err(|e| e.to_string())
}
