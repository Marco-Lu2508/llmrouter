//! Geo-Kennzeichnung von Anbietern und Routen (Datenresidenz).
//!
//! - `providers.region`: wörtliche Region bzw. Endpunkt (`global`, `eu`, `us`, `eu-central-1`, `europe-west3`,
//!   `swedencentral` …). `providers.geo`: normalisierte Jurisdiktion (`global|eu|us|apac|uk|ch|…`).
//! - `routes.geo`: nur gesetzt, wenn eine Route von ihrem Anbieter abweicht (Bedrock-Profile `eu.`/`global.`,
//!   Azure-Deployment-Typen); sonst gilt die Geo des Anbieters.
//! - Unbekannt = keine Zusage: erfüllt nie eine Pflicht wie „nur EU“ (fail-closed).

use crate::db::RowExt;

/// Bekannte Geo-Werte (normalisiert).
pub const GEOS: &[&str] = &["global", "eu", "us", "apac", "uk", "ch", "ca", "au", "jp", "in", "br", "me"];

/// Freitext → normalisierte Geo (`EU`, `eu`, ` europe ` → `eu`); unbekannt → None.
pub fn norm(s: &str) -> Option<&'static str> {
    let v = s.trim().to_ascii_lowercase();
    let v = match v.as_str() {
        "europe" | "europa" | "eu-geo" => "eu",
        "usa" | "united states" => "us",
        "world" | "worldwide" | "weltweit" => "global",
        other => other,
    };
    GEOS.iter().copied().find(|g| *g == v)
}

/// Geo einer Cloud-Region (AWS, Google, Azure) oder eines Multi-Region-Endpunkts.
/// UK und Schweiz sind bewusst NICHT `eu` (Vertex schließt sie vom EU-Endpunkt aus; Datenresidenz-Zusagen gelten
/// für EU-Mitgliedstaaten). Unbekannte Regionen → `global` (keine Residenz-Zusage).
pub fn geo_of_region(region: &str) -> &'static str {
    let r = region.trim().to_ascii_lowercase();
    if let Some(g) = norm(&r) {
        return g;
    }
    // Vereinigtes Königreich / Schweiz zuerst (sonst greifen die EU-Präfixe)
    const UK: &[&str] = &["eu-west-2", "europe-west2", "uksouth", "ukwest"];
    const CH: &[&str] = &["eu-central-2", "europe-west6", "switzerlandnorth", "switzerlandwest"];
    if UK.contains(&r.as_str()) {
        return "uk";
    }
    if CH.contains(&r.as_str()) {
        return "ch";
    }
    // AWS: eu-*; Google: europe-*; Azure: Regionen in EU-Mitgliedstaaten
    const AZ_EU: &[&str] = &[
        "germanywestcentral", "germanynorth", "francecentral", "francesouth", "swedencentral", "swedensouth",
        "westeurope", "northeurope", "italynorth", "polandcentral", "spaincentral", "austriaeast", "belgiumcentral",
        "denmarkeast", "finlandcentral", "greececentral",
    ];
    if r.starts_with("eu-") || r.starts_with("europe-") || AZ_EU.contains(&r.as_str()) {
        return "eu";
    }
    const AZ_US: &[&str] = &[
        "eastus", "eastus2", "westus", "westus2", "westus3", "centralus", "northcentralus", "southcentralus",
        "westcentralus",
    ];
    if r.starts_with("us-") || AZ_US.contains(&r.as_str()) {
        return "us";
    }
    if r.starts_with("ca-") || r.starts_with("northamerica-northeast") || r.starts_with("canada") {
        return "ca";
    }
    if r.starts_with("ap-") || r.starts_with("asia-") || r.starts_with("australia") || r.starts_with("japan") {
        return "apac";
    }
    "global"
}

/// Erfüllt eine Route mit `route_geo` die Pflicht `required`? Keine Pflicht → immer. Pflicht gesetzt → nur exakt
/// gleiche, bekannte Geo (`eu` erfüllt `eu`; `global`, `uk`, unbekannt erfüllen `eu` nicht).
pub fn satisfies(required: Option<&str>, route_geo: Option<&str>) -> bool {
    let Some(req) = required.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(req) = norm(req) else {
        return false; // unbekannte Pflicht → nichts erfüllt sie (fail-closed)
    };
    if req == "global" {
        return true; // „global“ ist keine Einschränkung
    }
    route_geo.and_then(norm) == Some(req)
}

// --- Pflicht- und Key-Erstellungs-Regeln (ent-pol) ------------------------------------------------------------

/// Eine Pflicht-Quelle: Wert (normalisiert, falls erkennbar) + Anzeige-Name für Meldungen.
#[derive(Clone, Debug)]
pub struct ReqSource {
    pub geo: Option<&'static str>,
    pub raw: Option<String>,
    pub label: String,
}

fn req_of(raw: Option<&str>, label: &str) -> Option<ReqSource> {
    let r = raw?.trim();
    if r.is_empty() {
        return None;
    }
    Some(ReqSource { geo: norm(r), raw: Some(r.to_string()), label: label.to_string() })
}

/// Alle Pflicht-Quellen eines Nutzers/Keys (ohne Client-Wunsch): Key, Nutzer, Abteilungskette (nächste zuerst),
/// Setting. Jede Quelle mit eigenem Wert. Abteilungs-Werte kommen aus der DB (Kette über parent_id).
pub fn required_sources(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>) -> Vec<ReqSource> {
    let mut out: Vec<ReqSource> = Vec::new();
    if let Some(k) = key
        && let Some(s) = req_of(k.opt_str("required_geo"), "Key")
    {
        out.push(s);
    }
    if let Some(u) = user {
        if let Some(s) = req_of(u.opt_str("required_geo"), "Account") {
            out.push(s);
        }
        if let Some(d0) = u.opt_i64("department_id") {
            for did in crate::ext::org::model::ancestors(d0) {
                if let Some(d) = crate::ext::org::model::get(did)
                    && let Some(s) = req_of(d.opt_str("required_geo"), &format!("Abteilung {}", d.str("name")))
                {
                    out.push(s);
                }
            }
        }
    }
    let def = crate::db::get_setting("default_required_geo");
    if let Some(s) = req_of(Some(def.as_str()), "Einstellung") {
        out.push(s);
    }
    out
}

/// Wirksame Pflicht aus einer Quellenliste: `global`/leer fällt weg; sind zwei verschiedene echte Geos
/// vorhanden → `conflict=true` (nichts erfüllt sie). Unbekannte Pflicht-Werte werden wie ein Treffer behandelt
/// (fail-closed über `satisfies`-Logik der Aufrufer bzw. hier: Rückgabe `None` + conflict, wenn unbekannt gesetzt).
pub fn combine(required: &[Option<&str>]) -> (Option<&'static str>, bool) {
    let mut eff: Option<&'static str> = None;
    for r in required {
        let Some(r) = r.map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let Some(g) = norm(r) else { return (None, true) };
        if g == "global" {
            continue;
        }
        match eff {
            None => eff = Some(g),
            Some(e) if e == g => {}
            Some(_) => return (None, true),
        }
    }
    (eff, false)
}

/// Wirksame Pflicht (ohne Client-Wunsch): strengste Geo bzw. Konflikt.
pub fn effective_required(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>) -> (Option<&'static str>, bool) {
    let src = required_sources(user, key);
    let vals: Vec<Option<&str>> = src.iter().map(|s| s.raw.as_deref()).collect();
    combine(&vals)
}

/// Strengste Pflicht inkl. Client-Wunsch (darf nur verschärfen; Widerspruch Pflicht↔Wunsch = Konflikt):
/// Wünsche, die mit der Pflicht zusammenpassen (gleich oder `global` bei fehlender Pflicht), gelten.
pub fn effective_with_client(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>, wish: Option<&str>) -> (Option<&'static str>, bool) {
    let (base, conflict) = effective_required(user, key);
    if conflict {
        return (None, true);
    }
    let Some(w) = wish.map(str::trim).filter(|s| !s.is_empty()) else { return (base, false) };
    let Some(g) = norm(w) else { return (base, false) }; // unbekannter Wunsch → ignorieren (Pflicht bleibt)
    if g == "global" {
        return (base, false); // global lockert nie
    }
    match base {
        None => (Some(g), false),
        Some(b) if b == g => (Some(b), false),
        Some(_) => (None, true),
    }
}

/// Route-Geo einer Route (aus `pregion` abgeleitet, wenn `pgeo` fehlt – fail-closed: unbekannt → None).
pub fn route_geo(r: &crate::core::Route) -> Option<String> {
    if let Some(g) = r.pgeo.as_deref().filter(|s| !s.trim().is_empty()) {
        return Some(g.to_string());
    }
    r.pregion.as_deref().filter(|s| !s.trim().is_empty()).map(|p| geo_of_region(p).to_string())
}

/// Hostname aus einem Host-Wert (Port abtrennen, klein schreiben).
pub fn host_only(h: &str) -> String {
    let h = h.trim().to_lowercase();
    if let Some(rest) = h.strip_prefix('[') {
        // IPv6-Literal
        return rest.split(']').next().unwrap_or("").to_string();
    }
    h.split(':').next().unwrap_or("").trim().to_string()
}

/// Geo-Hosts aus der Einstellung `geo_hosts` (Zeilen `hostname = geo`); ungültige Zeilen werden übersprungen.
pub fn geo_hosts() -> Vec<(String, &'static str)> {
    let raw = crate::db::get_setting("geo_hosts");
    let mut out: Vec<(String, &'static str)> = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((h, g)) = line.split_once('=') else { continue };
        let host = host_only(h);
        let Some(geo) = norm(g.trim()) else { continue };
        if host.is_empty() || host.len() > 253 || !valid_hostname(&host) {
            continue;
        }
        if !out.iter().any(|(x, _)| x == &host) {
            out.push((host, geo));
        }
    }
    out
}

/// Pflicht-Geo eines Hosts (Hostname ohne Port, klein) bzw. None, wenn der Host nicht eingetragen ist.
pub fn host_required_geo(host: &str) -> Option<&'static str> {
    let h = host_only(host);
    if h.is_empty() {
        return None;
    }
    geo_hosts().into_iter().find(|(x, _)| x == &h).map(|(_, g)| g).filter(|g| *g != "global")
}

/// Ist `host` als global-Host eingetragen (bekannt, aber ohne Pflicht)?
pub fn host_is_global(host: &str) -> bool {
    let h = host_only(host);
    geo_hosts().iter().any(|(x, g)| x == &h && *g == "global")
}

/// Hostname validieren: `a–z 0–9 - .`, Labels nicht mit `-` beginnend/endlich, keine `..`.
pub fn valid_hostname(h: &str) -> bool {
    let h = h.trim().to_lowercase();
    if h.is_empty() || h.len() > 253 || h.starts_with('.') || h.ends_with('.') || h.contains("..") {
        return false;
    }
    h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
        && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}

/// Zeilen `hostname = geo` parsen + validieren (Admin-Formular `geo_hosts`). Fehler = Meldung für den Nutzer.
pub fn parse_geo_hosts(raw: &str) -> Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if out.len() >= 50 {
            return Err("Höchstens 50 Geo-Hosts".into());
        }
        let Some((h, g)) = t.split_once('=') else {
            return Err(format!("Zeile {}: erwartet „hostname = geo“ (z. B. eu.example.org = eu)", i + 1));
        };
        let host = host_only(h);
        if !valid_hostname(&host) {
            return Err(format!("Zeile {}: ungültiger Hostname „{}“", i + 1, h.trim()));
        }
        if seen.contains(&host) {
            return Err(format!("Zeile {}: Host „{host}“ doppelt", i + 1));
        }
        seen.push(host.clone());
        let Some(geo) = norm(g.trim()) else {
            return Err(format!("Zeile {}: unbekannte Geo „{}“ (erlaubt: {})", i + 1, g.trim(), GEOS.join(", ")));
        };
        out.push(format!("{host} = {geo}"));
    }
    Ok(out.join("\n"))
}

/// Key darf für `user` angelegt werden? (Admin immer; sonst Setting + Abteilungserbe + globale/Abteilungs-Maxima.)
/// Gibt (erlaubt, Meldung, max_keys) zurück. `max_keys` = None → unbegrenzt (bzw. 25er-Altgrenze je Aufrufer).
pub fn key_create_allowed(user: &crate::db::Row) -> (bool, String, Option<i64>) {
    use crate::db::RowExt;
    if user.str("role") == "admin" {
        return (true, String::new(), None);
    }
    let global_on = !matches!(crate::db::get_setting("keys_self_service").trim(), "0" | "false" | "no" | "off");
    let mut allowed = global_on;
    let mut max_keys: Option<i64> = parse_max(&crate::db::get_setting("max_keys_per_user"));
    if let Some(d0) = user.opt_i64("department_id") {
        for did in crate::ext::org::model::ancestors(d0) {
            if let Some(d) = crate::ext::org::model::get(did) {
                // Abteilungs-Key-Regel: "0"/"1", leer = erben. Die naechste gesetzte Ebene gewinnt (Kind schlaegt Eltern).
                if let Some(v) = d.opt_str("keys_self_service").map(str::trim).filter(|s| !s.is_empty()) {
                    allowed = v == "1";
                    break;
                }
            }
        }
        // Maxima je Ebene: kleinstes gesetztes gilt.
        if let Some(d0) = user.opt_i64("department_id") {
            for did in crate::ext::org::model::ancestors(d0) {
                if let Some(d) = crate::ext::org::model::get(did)
                    && let Some(m) = parse_max_opt(d.opt_str("max_keys_per_user"))
                {
                    max_keys = Some(match max_keys {
                        None => m,
                        Some(prev) => prev.min(m),
                    });
                }
            }
        }
    }
    let msg = if allowed {
        String::new()
    } else {
        "API-Key anlegen ist für deinen Account gesperrt – bitte einen Admin fragen".to_string()
    };
    (allowed, msg, max_keys)
}

fn parse_max(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok().filter(|n| *n > 0)
}

fn parse_max_opt(s: Option<&str>) -> Option<i64> {
    s.and_then(|x| x.trim().parse::<i64>().ok()).filter(|n| *n > 0)
}

/// Vollstaendige Key-Anlege-Pruefung inkl. Zaehlen: (ok, Meldung). Gezählt werden alle Keys des Nutzers außer dem
/// internen Playground-Key (inaktiv, Rohwert nie gespeichert – kein nutzbarer API-Key).
pub fn check_key_create(user: &crate::db::Row) -> Result<(), String> {
    let (allowed, msg, max_keys) = key_create_allowed(user);
    if !allowed {
        return Err(msg);
    }
    let n = crate::db::q1(
        "SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND NOT (name='Playground' AND prefix='(Web-Chat)')",
        &[&user.i64("id")],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0);
    if let Some(m) = max_keys
        && n >= m
    {
        return Err(format!("Maximal {m} Keys pro Account erreicht – bitte zuerst einen löschen"));
    }
    Ok(())
}

/// Darf `user` fuer einen eigenen Key diese Pflicht setzen? Nutzer darf nur verschaerfen:
/// leer/"global" immer erlaubt (lockert nie – die Art-Pflicht greift trotzdem), sonst muss der Wert mit
/// der Art-Pflicht vertraeglich sein (gleiche Geo oder keine Art-Pflicht). Admins alles.
pub fn check_key_geo_set(user: &crate::db::Row, want: &str) -> Result<Option<&'static str>, String> {
    let w = want.trim();
    if w.is_empty() {
        return Ok(None);
    }
    let Some(g) = norm(w) else {
        return Err(format!("Unbekannte Datenresidenz „{w}“ (erlaubt: keine, {})", GEOS.join(", ")));
    };
    if user.str("role") == "admin" {
        return Ok(Some(g));
    }
    let (art, conflict) = effective_required(Some(user), None);
    if conflict {
        return Err("Deine Pflichten widersprechen sich – Key-Pflicht kann so nicht gesetzt werden".into());
    }
    if let Some(a) = art
        && a != g
        && g != "global"
    {
        return Err(format!("Deine Datenresidenz-Pflicht ({a}) kann ein Key nicht lockern oder ändern – höchstens gleich oder strenger setzen"));
    }
    Ok(Some(g))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_map() {
        assert_eq!(geo_of_region("eu-central-1"), "eu");
        assert_eq!(geo_of_region("europe-west3"), "eu");
        assert_eq!(geo_of_region("germanywestcentral"), "eu");
        assert_eq!(geo_of_region("swedencentral"), "eu");
        assert_eq!(geo_of_region("eu-west-2"), "uk");
        assert_eq!(geo_of_region("europe-west6"), "ch");
        assert_eq!(geo_of_region("us-east-1"), "us");
        assert_eq!(geo_of_region("eastus2"), "us");
        assert_eq!(geo_of_region("global"), "global");
        assert_eq!(geo_of_region("EU"), "eu");
        assert_eq!(geo_of_region("ap-northeast-1"), "apac");
        assert_eq!(geo_of_region("mars-1"), "global");
    }

    #[test]
    fn residency() {
        assert!(satisfies(None, None));
        assert!(satisfies(Some(""), Some("global")));
        assert!(satisfies(Some("eu"), Some("EU")));
        assert!(!satisfies(Some("eu"), Some("global")));
        assert!(!satisfies(Some("eu"), Some("uk")));
        assert!(!satisfies(Some("eu"), None), "unbekannt erfüllt nie");
        assert!(!satisfies(Some("mond"), Some("eu")), "unbekannte Pflicht: nichts erfüllt sie");
        assert!(satisfies(Some("global"), None));
    }
}
