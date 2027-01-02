//! Preise je MCP-Server und Werkzeug: kostenlos, Fixpreis oder vom Server gemeldet.
//!
//! Ein Server ganz ohne Preisregel ist kostenlos (die meisten sind es). Sobald eine Regel existiert, bedeutet ein
//! Werkzeug ohne passende Regel Ablehnung, damit der Betreiber nie draufzahlt. Beim Modus „gemeldet“ wird die Obergrenze vorher
//! reserviert und der gemeldete Wert (Pfad im Ergebnis) aufgerundet gebucht – über der
//! Obergrenze wird nicht ausgeführt. Gebucht wird nur bei Erfolg (`isError` und
//! JSON-RPC-Fehler kosten nichts); Name im Verbrauch: `mcp/ALIAS/TOOL`.

use serde_json::{Value, json};

use crate::autorouter::glob_match;
use crate::db::{self, Row, RowExt};
use crate::media_api::ceil8;

/// Preisart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Free,
    Fixed,
    Reported,
}

/// Gültige Preis-Regel eines Servers.
#[derive(Debug, Clone)]
pub struct Price {
    pub kind: Kind,
    /// Fixpreis in USD oder Obergrenze („gemeldet“).
    pub usd: f64,
    /// Pfad im Ergebnis (JSON-Pointer, z. B. `/structuredContent/cost_usd` oder `/cost`).
    pub path: String,
}

impl Price {
    /// Vor dem Aufruf zu reservierende Obergrenze (0 = nichts zu reservieren).
    pub fn reserve_usd(&self) -> f64 {
        match self.kind {
            Kind::Free => 0.0,
            Kind::Fixed => self.usd,
            Kind::Reported => self.usd,
        }
    }
}

/// Alle Preis-Zeilen eines Servers, jüngste zuerst (jüngster Eintrag schlägt ältere).
pub fn for_server(srv_id: i64) -> Vec<Row> {
    db::q("SELECT * FROM mcp_prices WHERE srv_id=? ORDER BY id DESC", &[&srv_id])
}

/// Kostenlos-Vorgabe für Server, bei denen der Nutzer selbst zahlt (eigenes Konto / BYOT).
pub fn free_for_user_mode(srv: &Row) -> bool {
    matches!(crate::ext::mcpx::credentials::mode_of(srv).as_str(), "oauth_user" | "byot")
}

/// Preis für ein Werkzeug. Fehlt eine Regel, entscheidet der Anmeldemodus
/// (`credentials::mode_of`, Tabelle `mcpx_server_auth`): `oauth_user`/`byot` → kostenlos
/// (Nutzer zahlt selbst), sonst unbekannt (= ablehnen). Server ganz ohne Preisregeln
/// bleiben kostenlos wie vor der Abrechnung (Bestandsschutz).
pub fn price_for(srv: &Row, tool: &str) -> Option<Price> {
    for r in for_server(srv.i64("id")) {
        if glob_match(r.str("pattern"), tool) {
            return parse_row(&r);
        }
    }
    if for_server(srv.i64("id")).is_empty() {
        return Some(Price { kind: Kind::Free, usd: 0.0, path: String::new() });
    }
    if free_for_user_mode(srv) {
        Some(Price { kind: Kind::Free, usd: 0.0, path: String::new() })
    } else {
        None
    }
}

fn parse_row(r: &Row) -> Option<Price> {
    let kind = match r.str("kind") {
        "free" => Kind::Free,
        "fixed" => Kind::Fixed,
        "reported" => Kind::Reported,
        _ => return None,
    };
    let usd = r.f64("usd");
    if kind != Kind::Free && (!usd.is_finite() || usd < 0.0) {
        return None;
    }
    if kind == Kind::Reported && (usd <= 0.0 || r.str("cost_path").trim().is_empty()) {
        return None; // ohne Obergrenze und Pfad keine Abrechnung möglich
    }
    Some(Price { kind, usd, path: r.str("cost_path").to_string() })
}

/// Endbetrag nach einem erfolgreichen Aufruf. `None` = gemeldeter Wert fehlt/ungültig
/// oder über der Obergrenze – dann wird der reservierte Betrag gebucht (Betreiber schützt sich),
/// der Aufruf selbst ist aber schon gelaufen; der Aufrufer entscheidet über die Meldung.
pub fn final_cost(p: &Price, result: Option<&Value>) -> f64 {
    match p.kind {
        Kind::Free => 0.0,
        Kind::Fixed => ceil8(p.usd),
        Kind::Reported => {
            let v = result.and_then(|r| r.pointer(&p.path)).and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0);
            match v {
                Some(c) if c <= p.usd => ceil8(c),
                _ => ceil8(p.usd),
            }
        }
    }
}

/// Verbrauch buchen (genau einmal je Aufruf, Aufrufer sorgt für Erfolg).
pub fn book(user: &Row, key: &Row, alias: &str, tool: &str, cost: f64, status: i64) {
    if cost <= 0.0 {
        return;
    }
    let mut kw = Row::new();
    kw.insert("gen_id".into(), json!(format!("mcp_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])));
    kw.insert("user_id".into(), json!(user.i64("id")));
    kw.insert("key_id".into(), json!(key.i64("id")));
    kw.insert("model".into(), json!(format!("mcp/{alias}/{tool}")));
    kw.insert("provider".into(), json!(alias));
    kw.insert("status".into(), json!(status));
    kw.insert("cost".into(), json!(ceil8(cost)));
    kw.insert("api_format".into(), json!("mcp"));
    kw.insert("latency_ms".into(), json!(0));
    crate::core::record_usage(kw);
}

/// Schreiben (Admin).
pub fn set_price(srv_id: i64, pattern: &str, kind: &str, usd: f64, cost_path: &str) {
    db::ex(
        "INSERT INTO mcp_prices(srv_id, pattern, kind, usd, cost_path, created_at) VALUES(?,?,?,?,?,?)",
        &[&srv_id, &pattern, &kind, &usd, &cost_path, &db::now()],
    );
}

/// Für die Admin-Anzeige.
pub fn prices_json(srv_id: i64) -> Value {
    json!(for_server(srv_id)
        .iter()
        .map(|r| json!({"id": r.i64("id"), "pattern": r.str("pattern"), "kind": r.str("kind"), "usd": r.f64("usd"), "cost_path": r.str("cost_path")}))
        .collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reported_cost_capped_and_rounded() {
        let p = Price { kind: Kind::Reported, usd: 0.5, path: "/cost".into() };
        assert_eq!(final_cost(&p, Some(&json!({"cost": 0.123456789}))), 0.12345679);
        assert_eq!(final_cost(&p, Some(&json!({"cost": 9.0}))), 0.5);
        assert_eq!(final_cost(&p, Some(&json!({}))), 0.5);
        assert_eq!(final_cost(&Price { kind: Kind::Free, usd: 0.0, path: String::new() }, None), 0.0);
    }
}
