//! Datenresidenz und Zero Data Retention für Zusatzdienste (Suche, MCP-Server, A2A-Agents). Der Router kennt deren
//! Standort nicht, der Admin sagt ihn zu (*Admin → Enterprise*). Ohne Zusage gilt `global` und „speichert Daten“.
use crate::core::geo::{Duties, service_satisfies};
use crate::db::get_setting;

#[derive(Clone, Copy)]
pub enum Service {
    Search,
    Mcp,
    A2a,
}

/// Err = (HTTP-Status, Meldung).
pub fn check(s: Service, duties: &Duties) -> Result<(), (u16, &'static str)> {
    if duties.unknown || duties.conflict {
        return Err((400, "Ungültige Datenresidenz"));
    }
    let (geo, zdr, no_geo, no_zdr) = match s {
        Service::Search => {
            ("search_geo", "search_zdr", "Search-Provider verletzt Datenresidenz-Pflicht", "Search-Provider verletzt ZDR-Pflicht dieses Endpoints")
        }
        Service::Mcp => ("mcp_default_geo", "mcp_default_zdr", "MCP-Server verletzt Datenresidenz-Pflicht", "MCP-Server verletzt ZDR-Pflicht dieses Endpoints"),
        Service::A2a => ("a2a_default_geo", "a2a_default_zdr", "A2A-Agent verletzt Datenresidenz-Pflicht", "A2A-Agent verletzt ZDR-Pflicht dieses Endpoints"),
    };
    if !service_satisfies(duties, &get_setting(geo)) {
        return Err((403, no_geo));
    }
    if (duties.zdr() || crate::core::endpoints::current().is_some_and(|ep| ep.zdr)) && get_setting(zdr) != "1" {
        return Err((403, no_zdr));
    }
    Ok(())
}
