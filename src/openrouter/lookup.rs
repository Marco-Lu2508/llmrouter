//! Kind-Provider und Modell-Zuordnung (Python `_child`, `_model`).

use std::collections::HashMap;

use serde_json::Value;

use super::base;
use crate::db::{self, Row, RowExt};

/// Anbieter-Kind (type 'openrouter', via_id → Eltern) zum OpenRouter-Slug holen oder anlegen (Python `_child`).
/// Bekannte Kinder aus `children` werden nur bei geändertem Label aktualisiert (Dict bleibt unverändert, wie Python).
pub fn child(par: &Row, slug: &str, label: &str, children: &mut HashMap<String, Row>) -> Row {
    if let Some(c) = children.get(slug).cloned() {
        if !label.is_empty() && c.str("label") != label {
            db::ex("UPDATE providers SET label=? WHERE id=?", &[&label, &c.i64("id")]);
        }
        return c;
    }
    let mut name = slug.to_string();
    if db::q1("SELECT 1 FROM providers WHERE name=?", &[&name]).is_some() {
        name = format!("{slug}-or");
        if db::q1("SELECT 1 FROM providers WHERE name=?", &[&name]).is_some() {
            name = format!("{slug}-or{}", par.i64("id"));
        }
    }
    let base = par.opt_str("base_url").filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(base);
    let lab = if label.is_empty() { slug } else { label };
    let pid = db::ex(
        "INSERT INTO providers(name, label, type, base_url, token_field, stream_usage, enabled, created_at, via_id, or_slug,\
         batch_api, batch_factor) VALUES(?,?,'openrouter',?,'max_tokens',1,1,?,?,?,'local',1.0)",
        &[&name, &lab.to_string(), &base, &db::now(), &par.i64("id"), &slug],
    );
    let row = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]).unwrap_or_default();
    children.insert(slug.to_string(), row.clone());
    row
}

/// Unser Modell zu einem OpenRouter-Modell (Slug, canonical_slug, Alias, „-1.0“-Varianten) finden; sonst bei
/// scope 'all' neu anlegen. → (model_id, neu angelegt?) (Python `_model`).
pub fn model(m: &Value, scope: &str) -> (Option<i64>, bool) {
    let mid = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let canon = m.get("canonical_slug").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let mut row = db::q1("SELECT id FROM models WHERE slug=?", &[&mid]);
    if row.is_none()
        && let Some(c) = &canon
    {
        row = db::q1("SELECT id FROM models WHERE slug=?", &[c]);
    }
    if row.is_none() {
        row = db::q1(
            "SELECT id FROM models WHERE ','||REPLACE(COALESCE(aliases,''),' ','')||',' LIKE ?",
            &[&format!("%,{mid},%")],
        );
    }
    if row.is_none() {
        // OpenRouter lässt „-1.0“ weg (meta/muse-ember ↔ unser meta/muse-ember-1.0) → kein Doppelmodell anlegen
        let (a, b, c) = (format!("{mid}-1.0"), format!("{mid}-v1"), format!("{mid}-1"));
        row = db::q1("SELECT id FROM models WHERE slug IN (?,?,?)", &[&a, &b, &c]);
        if let (Some(r), "all") = (&row, scope) {
            let id = r.i64("id");
            let al = db::q1("SELECT aliases FROM models WHERE id=?", &[&id])
                .and_then(|x| x.opt_str("aliases").map(str::to_string))
                .filter(|s| !s.is_empty());
            let joined = match al {
                Some(a) => format!("{a}, {mid}"),
                None => mid.clone(),
            };
            db::ex("UPDATE models SET aliases=? WHERE id=?", &[&joined, &id]);
        }
    }
    if let Some(r) = row {
        return (Some(r.i64("id")), false);
    }
    if scope != "all" {
        return (None, false);
    }
    let mods: Vec<String> = m
        .get("architecture")
        .and_then(|a| a.get("input_modalities"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|x| matches!(*x, "text" | "image" | "file" | "audio" | "video"))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mods = if mods.is_empty() { vec!["text".to_string()] } else { mods };
    let name = m.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&mid).to_string();
    let desc: String = m.get("description").and_then(Value::as_str).unwrap_or("").chars().take(2000).collect();
    let desc = if desc.is_empty() { None } else { Some(desc) };
    let alias = canon.clone().filter(|c| *c != mid);
    let author = mid.split('/').next().unwrap_or("").to_string();
    let mods_s = mods.join(",");
    let new = db::ex(
        "INSERT INTO models(slug, name, author, description, aliases, input_modalities, enabled, created_at) VALUES(?,?,?,?,?,?,1,?)",
        &[&mid, &name, &author, &desc, &alias, &mods_s, &db::now()],
    );
    let released = m.get("created").and_then(Value::as_f64).filter(|t| *t != 0.0).map(crate::ui::fmt::date_f);
    let sp: Option<String> = m
        .get("supported_parameters")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","))
        .filter(|s| !s.is_empty());
    let ri = crate::catalog::reasoning_json(m);
    db::ex(
        "UPDATE models SET released_at=?, output_modalities='text', supported_params=?, reasoning_info=? WHERE id=?",
        &[&released, &sp, &ri, &new],
    );
    (Some(new), true)
}
