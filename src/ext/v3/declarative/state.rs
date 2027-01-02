//! Ist-Zustand und Vergleich für die deklarative Konfiguration (Diff-Grundlage).
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use super::*;

/// Aktueller Stand eines natürlichen Schlüssels als vergleichbares JSON (für Diff + Idempotenz).
fn current_state(c: &Connection, kind: &str, natkey: &str) -> Option<Value> {
    let q = |sql: &str, args: &[&dyn rusqlite::ToSql]| -> Option<Map<String, Value>> {
        let mut st = c.prepare(sql).ok()?;
        let names: Vec<String> = st.column_names().map(|x| x.to_string()).collect::<Vec<_>>().iter().map(|x| x.to_string()).collect();
        let mut rows = st.query(rusqlite::params_from_iter(args.iter().copied())).ok()?;
        let row = rows.next().ok().flatten()?;
        let mut m = Map::new();
        for (i, n) in names.iter().enumerate() {
            m.insert(n.clone(), crate::db::value_of(row.get_ref(i).ok()?));
        }
        Some(m)
    };
    let row = match kind {
        "provider" => q("SELECT name,label,type,base_url,enabled FROM providers WHERE name=?", &[&natkey]),
        "model" => q("SELECT slug,name,enabled FROM models WHERE slug=?", &[&natkey]),
        "route" => {
            let mut parts = natkey.splitn(3, '|');
            let (model, provider, up) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            q(
                "SELECT m.slug AS model, p.name AS provider, r.upstream_model, r.price_in, r.price_out, r.price_lock, r.enabled, r.media_pricing AS media \
                 FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id \
                 WHERE m.slug=? AND p.name=? AND r.upstream_model=?",
                &[&model, &provider, &up],
            )
            .map(|mut m| {
                let media = m.get("media").and_then(Value::as_str).and_then(media_of_column).unwrap_or(Value::Null);
                m.insert("media".into(), media);
                m
            })
        }
        "team" => q("SELECT slug,name,monthly_cost_limit,monthly_token_limit FROM teams WHERE slug=?", &[&natkey]),
        "endpoint" => q("SELECT slug,name,description,host,geo,models_allow,models_block,providers_only,providers_ignore,sort,zdr,enabled,public,position FROM endpoints WHERE slug=?", &[&natkey]),
        "mcp_server" => q("SELECT name,label,url,enabled,allow_all,allowed_user_ids FROM mcp_servers WHERE name=?", &[&natkey]),
        "guardrail" => {
            // Dieselbe Zuordnung wie beim Anwenden, sonst zeigte der Vergleich „neu“ für etwas, das es schon gibt.
            let id = natkey.parse::<i64>().ok().or_else(|| super::apply::guardrail_id_for(c, natkey, true));
            if let Some(id) = id {
                q("SELECT engine,url,on_error,enabled,geo,zdr,language,config,direction,timeout_ms,threshold,extra FROM external_guardrails WHERE id=?", &[&id])
            } else {
                None
            }
        }
        "alert" => {
            if let Ok(id) = natkey.parse::<i64>() {
                q("SELECT channel,url,event_filter,enabled,min_severity,link_url,throttle_seconds,repeat_seconds,name FROM alert_rules WHERE id=?", &[&id])
            } else {
                q("SELECT channel,url,event_filter,enabled,min_severity,link_url,throttle_seconds,repeat_seconds,name FROM alert_rules WHERE channel||'|'||COALESCE(NULLIF(name,''),url)=? ORDER BY id LIMIT 1", &[&natkey])
            }
        }
        "setting" => {
            let v: Option<String> = c.query_row("SELECT v FROM settings WHERE k=?", params![natkey], |r| r.get(0)).optional().ok().flatten();
            v.map(|x| {
                let mut m = Map::new();
                m.insert("k".to_string(), json!(natkey));
                m.insert("v".to_string(), json!(x));
                m
            })
            .or_else(|| {
                let mut m = Map::new();
                m.insert("k".to_string(), json!(natkey));
                Some(m)
            })
        }
        _ => None,
    };
    row.map(Value::Object)
}

/// Bereinigt einen Config-/Extra-Wert für Vergleich/Speichern: Bedrock-Zugangsdaten und
/// Model-Armor-SA werden entfernt (die stehen nur verschlüsselt in eigenen Spalten/Feldern),
/// `action` wird herausgelöst (eigene Spalte), Geheimnis-Marker bleiben nur als „gesetzt“.
pub fn clean_config(v: &Value) -> Value {
    let mut o = v.as_object().cloned().unwrap_or_default();
    for k in ["access_key", "secret_key", "session_token", "access_key_enc", "secret_key_enc", "session_token_enc", "service_account", "service_account_enc", "action"] {
        o.remove(k);
    }
    Value::Object(o)
}

pub(crate) fn has(v: &Value, k: &str) -> bool {
    v.get(k).is_some()
}

/// Gewünschter Stand je Eintrag als natürliches Schlüsselpaar (kind, natkey) → JSON (ohne Geheimnisse im Klartext-Vergleich:
/// Geheimnisse werden nur als „gesetzt“ verglichen, damit Diff/Export nie Klartext zeigt).
/// Regel: nur gesetzte Felder stehen im Wunsch – fehlendes Feld = unverändert (neu = Vorgabe in apply).
pub fn desired_map(v: &Value) -> BTreeMap<(String, String), Value> {
    let mut out: BTreeMap<(String, String), Value> = BTreeMap::new();
    let items = |k: &str| -> Vec<Value> { v.get(k).and_then(Value::as_array).cloned().unwrap_or_default() };
    for p in items("providers") {
        let key = s(&p, "name");
        if key.is_empty() { continue; }
        let mut m = Map::new();
        m.insert("name".into(), json!(key.clone()));
        if has(&p, "label") { m.insert("label".into(), json!(s(&p, "label"))); }
        if has(&p, "type") && !s(&p, "type").is_empty() { m.insert("type".into(), json!(s(&p, "type"))); }
        if has(&p, "base_url") { m.insert("base_url".into(), json!(s(&p, "base_url"))); }
        if has(&p, "enabled") { m.insert("enabled".into(), json!(b(&p, "enabled", true))); }
        m.insert("api_key_set".into(), json!(!s(&p, "api_key").is_empty()));
        out.insert(("provider".into(), key), Value::Object(m));
    }
    for m in items("models") {
        let key = s(&m, "slug");
        if key.is_empty() { continue; }
        let mut o = Map::new();
        o.insert("slug".into(), json!(key.clone()));
        if has(&m, "name") { o.insert("name".into(), json!(s(&m, "name"))); }
        if has(&m, "enabled") { o.insert("enabled".into(), json!(b(&m, "enabled", true))); }
        out.insert(("model".into(), key), Value::Object(o));
    }
    for r in items("routes") {
        let key = format!("{}|{}|{}", s(&r, "model"), s(&r, "provider"), s(&r, "upstream_model"));
        let mut o = Map::new();
        o.insert("model".into(), json!(s(&r, "model")));
        o.insert("provider".into(), json!(s(&r, "provider")));
        o.insert("upstream_model".into(), json!(s(&r, "upstream_model")));
        if has(&r, "price_in") { o.insert("price_in".into(), json!(fnum(&r, "price_in"))); }
        if has(&r, "price_out") { o.insert("price_out".into(), json!(fnum(&r, "price_out"))); }
        if has(&r, "price_lock") { o.insert("price_lock".into(), json!(b(&r, "price_lock", false))); }
        if has(&r, "enabled") { o.insert("enabled".into(), json!(b(&r, "enabled", true))); }
        if let Some(m) = r.get("media").and_then(|m| media_norm(m.get("capabilities")?, m.get("price"))) { o.insert("media".into(), m); }
        out.insert(("route".into(), key), Value::Object(o));
    }
    for t in items("teams") {
        let key = s(&t, "slug");
        if key.is_empty() { continue; }
        let mut o = Map::new();
        o.insert("slug".into(), json!(key.clone()));
        if has(&t, "name") { o.insert("name".into(), json!(s(&t, "name"))); }
        if has(&t, "monthly_cost_limit") { o.insert("monthly_cost_limit".into(), json!(t.get("monthly_cost_limit").cloned().unwrap_or(Value::Null))); }
        if has(&t, "monthly_token_limit") { o.insert("monthly_token_limit".into(), json!(t.get("monthly_token_limit").cloned().unwrap_or(Value::Null))); }
        out.insert(("team".into(), key), Value::Object(o));
    }
    for e in items("endpoints") {
        let key = s(&e, "slug");
        if key.is_empty() { continue; }
        let mut o = Map::new();
        o.insert("slug".into(), json!(key.clone()));
        for f in ["name", "description", "host", "geo", "sort"] {
            if has(&e, f) { o.insert(f.into(), json!(s(&e, f))); }
        }
        for f in ["models_allow", "models_block", "providers_only", "providers_ignore"] {
            if has(&e, f) {
                let xs: Vec<String> = match e.get(f) {
                    Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                    Some(Value::String(x)) => x.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect(),
                    _ => Vec::new(),
                };
                o.insert(f.into(), json!(xs));
            }
        }
        if has(&e, "zdr") { o.insert("zdr".into(), json!(b(&e, "zdr", false))); }
        if has(&e, "enabled") { o.insert("enabled".into(), json!(b(&e, "enabled", true))); }
        if has(&e, "public") { o.insert("public".into(), json!(b(&e, "public", true))); }
        if has(&e, "position") { o.insert("position".into(), json!(e.get("position").and_then(Value::as_i64).unwrap_or(0))); }
        out.insert(("endpoint".into(), key), Value::Object(o));
    }
    for m in items("mcp_servers") {
        let key = s(&m, "name");
        if key.is_empty() { continue; }
        let mut o = Map::new();
        o.insert("name".into(), json!(key.clone()));
        if has(&m, "label") { o.insert("label".into(), json!(s(&m, "label"))); }
        if has(&m, "url") { o.insert("url".into(), json!(s(&m, "url"))); }
        if has(&m, "enabled") { o.insert("enabled".into(), json!(b(&m, "enabled", true))); }
        if has(&m, "allow_all") { o.insert("allow_all".into(), json!(b(&m, "allow_all", false))); }
        if has(&m, "allowed_user_ids") {
            let v = match m.get("allowed_user_ids") {
                Some(Value::Array(a)) => json!(a.iter().filter_map(Value::as_i64).collect::<Vec<_>>()),
                _ => json!(m.get("allowed_user_ids").cloned().unwrap_or(json!([]))),
            };
            o.insert("allowed_user_ids".into(), v);
        }
        o.insert("auth_set".into(), json!(!s(&m, "auth_header").is_empty()));
        out.insert(("mcp_server".into(), key), Value::Object(o));
    }
    for g in items("guardrails") {
        let key = guardrail_key(&g);
        let mut o = Map::new();
        o.insert("engine".into(), json!(s(&g, "engine")));
        o.insert("url".into(), json!(s(&g, "url")));
        if !s(&g, "action").is_empty() { o.insert("action".into(), json!(s(&g, "action"))); }
        if has(&g, "on_error") { o.insert("on_error".into(), json!(s(&g, "on_error"))); }
        if has(&g, "enabled") { o.insert("enabled".into(), json!(b(&g, "enabled", true))); }
        if has(&g, "geo") { o.insert("geo".into(), json!(crate::core::geo::norm(&s(&g, "geo")).unwrap_or("global").to_string())); }
        if has(&g, "zdr") { o.insert("zdr".into(), json!(b(&g, "zdr", false))); }
        if has(&g, "language") {
            let langs = crate::ext::v3::ext_guardrails::parse_languages(&s(&g, "language")).map(|l| l.join(",")).unwrap_or_else(|| "en".into());
            o.insert("language".into(), json!(langs));
        }
        if has(&g, "direction") { o.insert("direction".into(), json!(s(&g, "direction"))); }
        if has(&g, "timeout_ms") { o.insert("timeout_ms".into(), json!(g.get("timeout_ms").and_then(Value::as_i64).unwrap_or(5000).clamp(100, 30_000))); }
        if has(&g, "threshold") { o.insert("threshold".into(), json!(fnum(&g, "threshold"))); }
        if has(&g, "config") { o.insert("config".into(), clean_config(g.get("config").unwrap_or(&Value::Null))); }
        if has(&g, "extra") { o.insert("extra".into(), clean_config(g.get("extra").unwrap_or(&Value::Null))); }
        o.insert("secret_set".into(), json!(!s(&g, "secret").is_empty()));
        out.insert(("guardrail".into(), key), Value::Object(o));
    }
    for a in items("alerts") {
        let key = alert_key(&a);
        let mut o = Map::new();
        o.insert("channel".into(), json!(s(&a, "channel")));
        // Webhook-URL ist selbst ein Geheimnis: im Wunsch/Diff nur als Marker, der Klartext
        // steht allein in der (verschluesselten) url_enc-Spalte bzw. wird dort verglichen.
        o.insert("url_set".into(), json!(!s(&a, "url").is_empty()));
        if has(&a, "event_filter") { o.insert("event_filter".into(), json!(s(&a, "event_filter"))); }
        if has(&a, "enabled") { o.insert("enabled".into(), json!(b(&a, "enabled", true))); }
        if has(&a, "min_severity") { o.insert("min_severity".into(), json!(s(&a, "min_severity"))); }
        if has(&a, "link_url") { o.insert("link_url".into(), json!(s(&a, "link_url"))); }
        if has(&a, "throttle_seconds") { o.insert("throttle_seconds".into(), json!(a.get("throttle_seconds").and_then(Value::as_i64).unwrap_or(0))); }
        if has(&a, "repeat_seconds") { o.insert("repeat_seconds".into(), json!(a.get("repeat_seconds").and_then(Value::as_i64).unwrap_or(0))); }
        if has(&a, "name") { o.insert("name".into(), json!(s(&a, "name"))); }
        o.insert("secret_set".into(), json!(!s(&a, "secret").is_empty()));
        out.insert(("alert".into(), key), Value::Object(o));
    }
    if let Some(Value::Object(st)) = v.get("settings") {
        for (k, val) in st {
            let shown = if is_secret_key(k) { redact_value(&val_top_str(val)) } else { val_top_str(val) };
            out.insert(("setting".into(), k.clone()), json!({"k": k, "v": shown}));
        }
    }
    out
}

pub(crate) fn val_top_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "1".into() } else { "0".into() },
        Value::Number(n) => n.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Natürlicher Schlüssel einer Guardrail-Zeile (Engine + URL, bei Bedrock/Armor plus Kennung). Eine Regel für Antworten ist eine
/// eigene: Ein- und Ausgang teilen sich oft Dienst und Adresse, und ohne Unterschied überschriebe die zweite die erste.
pub fn guardrail_key(g: &Value) -> String {
    let engine = s(g, "engine");
    let url = s(g, "url");
    let extra = match engine.as_str() {
        "bedrock_guardrail" => g.get("config").and_then(|c| c.get("guardrail_id")).and_then(Value::as_str).unwrap_or("").to_string(),
        "model_armor" => g.get("config").and_then(|c| c.get("template_id")).and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    };
    let out = if s(g, "direction") == "output" { "|output" } else { "" };
    if extra.is_empty() { format!("{engine}|{url}{out}") } else { format!("{engine}|{url}|{extra}{out}") }
}

/// Natürlicher Schlüssel einer Alert-Regel (Kanal + Name, sonst Kanal + URL).
pub fn alert_key(a: &Value) -> String {
    let ch = s(a, "channel");
    let name = s(a, "name");
    if name.is_empty() { format!("{ch}|{}", s(a, "url")) } else { format!("{ch}|{name}") }
}

/// Unterschied gewünschter Stand ↔ DB (nur Feldnamen und Werte ohne Geheimnisse).
pub fn diff(c: &Connection, v: &Value) -> Vec<Value> {
    let want = desired_map(v);
    let mut out = Vec::new();
    let mut existing_managed: BTreeMap<(String, String), ()> = BTreeMap::new();
    if let Ok(mut st) = c.prepare("SELECT kind, natkey FROM declarative_managed") {
        let mut rows = st.query([]).ok();
        while let Some(row) = rows.as_mut().and_then(|r| r.next().ok().flatten()) {
            if let (Ok(k), Ok(n)) = (row.get::<_, String>(0), row.get::<_, String>(1)) {
                existing_managed.insert((k, n), ());
            }
        }
    }
    for ((kind, key), w) in &want {
        let mut cur = current_state(c, kind, key);
        // Guardrail: `action` steht in config (cfg_of liest sie) – fuer den Vergleich danebenlegen.
        if kind == "guardrail"
            && let Some(Value::Object(co)) = cur.as_mut()
        {
            let cfg_txt = co.get("config").and_then(Value::as_str).unwrap_or("{}").to_string();
            let cfg: Value = serde_json::from_str(&cfg_txt).unwrap_or(json!({}));
            let act = cfg.get("action").and_then(Value::as_str).unwrap_or("block").to_string();
            co.insert("action".into(), json!(act));
            // config/extra bereinigt vergleichen (Geheimnisse herausloesen).
            if let Some(c) = co.get("config").cloned() {
                let cv: Value = serde_json::from_str(c.as_str().unwrap_or("{}")).unwrap_or(json!({}));
                co.insert("config".into(), clean_config(&cv));
            }
            if let Some(e) = co.get("extra").cloned() {
                let ev: Value = serde_json::from_str(e.as_str().unwrap_or("{}")).unwrap_or(json!({}));
                co.insert("extra".into(), clean_config(&ev));
            }
        }
        let cur = cur;
        match cur {
            None => out.push(json!({"kind": kind, "key": key, "change": "create", "desired": w})),
            Some(cur_v) => {
                // Nur die im Wunsch enthaltenen Felder vergleichen (Geheimnis-Marker ignorieren).
                let mut changed = Vec::new();
                if let (Some(wo), Some(co)) = (w.as_object(), cur_v.as_object()) {
                    for (fk, fv) in wo {
                        if fk.ends_with("_set") { continue; }
                        if co.get(fk) != Some(fv) {
                            // Zahlen/Booleans tolerant vergleichen (1 vs. true vs. 1.0 aus SQLite).
                            let same_num = match (co.get(fk), fv) {
                                (Some(Value::Number(a)), Value::Number(b)) => a.as_f64().zip(b.as_f64()).is_some_and(|(x, y)| (x - y).abs() < 1e-9),
                                (Some(Value::Number(a)), Value::Bool(b)) => a.as_i64().is_some_and(|x| x == i64::from(*b)),
                                (Some(Value::Bool(a)), Value::Number(b)) => b.as_i64().is_some_and(|x| x == i64::from(*a)),
                                (Some(Value::String(a)), Value::Object(_) | Value::Array(_)) if serde_json::from_str::<Value>(a).is_ok_and(|x| &x == fv) => true,
                                _ => false,
                            };
                            if !same_num { changed.push(fk.clone()); }
                        }
                    }
                }
                if !changed.is_empty() {
                    out.push(json!({"kind": kind, "key": key, "change": "update", "fields": changed, "desired": w, "current": cur_v}));
                }
            }
        }
    }
    // Verwaltete Einträge, die in der Datei fehlen: nur mit prune löschen (hier nur anzeigen).
    if v.get("prune").and_then(Value::as_bool) == Some(true) {
        for (kind, key) in existing_managed.keys() {
            if !want.contains_key(&(kind.clone(), key.clone())) {
                out.push(json!({"kind": kind, "key": key, "change": "prune"}));
            }
        }
    }
    out
}

