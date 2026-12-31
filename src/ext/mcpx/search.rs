//! Lokale Werkzeug-Suche über Namen, Beschreibung und Schema.
//!
//! Kein Netz, keine Embeddings: Token-Vergleich mit Gewichtung (Name schlägt
//! Beschreibung schlägt Schema). Bei 5.000 Werkzeugen bleibt das eine lineare
//! Durchsuchung der bereits gecachten Definitionen – weit unter 100 ms.

use serde_json::Value;

use super::catalog::ToolRef;

/// Suchbegriffe klein schreiben und in Worte zerlegen.
fn tokens(q: &str) -> Vec<String> {
    q.to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|t| t.len() >= 2)
        .map(str::to_string)
        .collect()
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text_of).collect::<Vec<_>>().join(" "),
        Value::Object(o) => o.iter().map(|(k, x)| format!("{k} {}", text_of(x))).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

/// Treffer (Punkte, Eintrag), beste zuerst. Leere Suche → erste `limit` Einträge.
pub fn search<'a>(tools: &'a [ToolRef], query: &str, limit: usize) -> Vec<(i64, &'a ToolRef)> {
    let toks = tokens(query);
    let limit = limit.clamp(1, 100);
    if toks.is_empty() {
        return tools.iter().take(limit).map(|t| (0, t)).collect();
    }
    let mut scored: Vec<(i64, &ToolRef)> = Vec::new();
    for t in tools {
        let name = t.name.to_lowercase();
        let desc = t.def.get("description").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let schema = text_of(t.def.get("inputSchema").unwrap_or(&Value::Null)).to_lowercase();
        let mut score: i64 = 0;
        for tok in &toks {
            if name.contains(tok.as_str()) {
                score += 10;
            }
            if desc.contains(tok.as_str()) {
                score += 3;
            }
            if schema.contains(tok.as_str()) {
                score += 1;
            }
        }
        if score > 0 {
            scored.push((score, t));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.fq.cmp(&b.1.fq)));
    scored.truncate(limit);
    scored
}

/// Kurzfassung für `search_tools` (ohne Schema).
pub fn summary(t: &ToolRef) -> Value {
    serde_json::json!({
        "name": t.fq,
        "title": t.def.get("title"),
        "description": t.def.get("description"),
        "server": t.alias,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tr(fq: &str, name: &str, def: Value) -> ToolRef {
        ToolRef { fq: fq.into(), alias: fq.split("__").next().unwrap_or("").into(), srv_id: 1, name: name.into(), def }
    }

    #[test]
    fn ranks_name_over_description() {
        let tools = vec![
            tr("gh__search_code", "search_code", json!({"description": "Suche im Code"})),
            tr("gh__delete_repo", "delete_repo", json!({"description": "search results entfernen"})),
            tr("gh__other", "other", json!({"description": "nichts"})),
        ];
        let hits = search(&tools, "search code", 10);
        assert_eq!(hits[0].1.fq, "gh__search_code");
        assert!(hits.iter().all(|(_, t)| t.fq != "gh__other"));
    }

    #[test]
    fn empty_query_returns_first() {
        let tools = vec![tr("a__x", "x", json!({})), tr("a__y", "y", json!({}))];
        assert_eq!(search(&tools, " ", 1).len(), 1);
    }
}
