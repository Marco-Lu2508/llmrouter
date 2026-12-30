//! Geo-Kennzeichnung von Anbietern und Routen (Datenresidenz).
//!
//! - `providers.region`: wörtliche Region bzw. Endpunkt (`global`, `eu`, `us`, `eu-central-1`, `europe-west3`,
//!   `swedencentral` …). `providers.geo`: normalisierte Jurisdiktion (`global|eu|us|apac|uk|ch|…`).
//! - `routes.geo`: nur gesetzt, wenn eine Route von ihrem Anbieter abweicht (Bedrock-Profile `eu.`/`global.`,
//!   Azure-Deployment-Typen); sonst gilt die Geo des Anbieters.
//! - Unbekannt = keine Zusage: erfüllt nie eine Pflicht wie „nur EU“ (fail-closed).

use std::sync::Arc;

use crate::core::endpoints::Endpoint;
use crate::db::RowExt;

/// Bekannte Geo-Werte (normalisiert).
pub const GEOS: &[&str] = &["global", "eu", "us", "apac", "uk", "ch", "ca", "au", "jp", "in", "br", "me", "local"];

/// Freitext → normalisierte Geo (`EU`, `eu`, ` europe ` → `eu`); unbekannt → None.
pub fn norm(s: &str) -> Option<&'static str> {
    let v = s.trim().to_ascii_lowercase();
    let v = match v.as_str() {
        "europe" | "europa" | "eu-geo" => "eu",
        "usa" | "united states" => "us",
        "world" | "worldwide" | "weltweit" => "global",
        "on-prem" | "onprem" | "self-hosted" | "lan" => "local",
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

/// Eine Pflicht-Anforderung: normalisierte Geos (einzeln oder das Paar `{eu,local}`), `global` = keine
/// Einschränkung. Fail-closed: unbekannte Pflicht erfüllt nie etwas; das Paar `{eu,local}` darf nur ein
/// lokal-im-EU-Raum-Anbieter erfüllen (primär `local` mit `geo_also` containing `eu`), nie ein Cloud-Anbieter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Duties {
    pub eu: bool,
    pub local: bool,
    /// Eine einzelne, nicht-eu/local Geo (us, uk, …) – erfüllt nur exakt diese Geo.
    pub single: Option<&'static str>,
    pub conflict: bool,
    /// Pflicht war gesetzt, aber unbekannt/ungültig → nichts erfüllt sie.
    pub unknown: bool,
    /// Endpoints, auf die der API-Key festgelegt ist, in seiner Reihenfolge: Einer davon muss den Anbieter zulassen.
    /// Leere Liste = keiner verfügbar → nichts erfüllt sie.
    pub via: Option<Arc<Vec<Arc<Endpoint>>>>,
}

impl Duties {
    /// Keine Einschränkung (keine Pflicht oder nur `global`).
    pub fn none() -> Duties {
        Duties::default()
    }
    /// Ist irgendeine echte Pflicht gesetzt?
    pub fn is_restricted(&self) -> bool {
        self.eu || self.local || self.single.is_some() || self.conflict || self.unknown || self.via.is_some()
    }
    /// Verlangt jeder Endpoint des Keys Zero Data Retention?
    pub fn zdr(&self) -> bool {
        self.via.as_ref().is_some_and(|v| !v.is_empty() && v.iter().all(|e| e.zdr))
    }
    /// Meldung, wenn kein Anbieter die Pflichten für dieses Modell erfüllt.
    pub fn no_route(&self, slug: &str) -> String {
        if self.conflict || self.unknown {
            return format!("Kein Anbieter erfüllt die Datenresidenz für '{slug}' (widersprüchliche Pflichten)");
        }
        match self.via.as_deref().map(|v| via_names(v)) {
            Some(names) if names.is_empty() => format!("Kein Anbieter für '{slug}': Die Endpoints dieses API-Keys sind gelöscht, ausgeschaltet oder hier nicht erlaubt"),
            Some(names) => format!("Kein Anbieter für '{slug}' über die Endpoints dieses API-Keys ({names})"),
            None => format!("Kein Anbieter erfüllt die Datenresidenz {} für '{slug}'", self.label()),
        }
    }
    /// Kanonische Speicher-/Cache-Form (leer = keine Einschränkung).
    pub fn canon(&self) -> String {
        if self.conflict || self.unknown {
            return "conflict".to_string();
        }
        match (self.eu, self.local, self.single) {
            (true, true, _) => "eu+local".to_string(),
            (true, false, _) => "eu".to_string(),
            (false, true, _) => "local".to_string(),
            (false, false, Some(g)) => g.to_string(),
            _ => String::new(),
        }
    }
    /// Wie `canon`, aber mit den Endpoints des Keys: Darf der Request über mehrere laufen, stehen deren Pflichten als
    /// Alternativen (`eu|local`). Leer nur, wenn wirklich jeder Ort möglich ist. Für Regeln und gespeicherte Batches.
    pub fn policy(&self) -> String {
        let Some(via) = self.via.as_ref().filter(|_| !self.conflict && !self.unknown) else { return self.canon() };
        let mut out = std::collections::BTreeSet::new();
        for e in via.iter() {
            match combine_duties(&[duty_raw(self), e.required_geo()]).canon().as_str() {
                "" => return String::new(),
                "conflict" => {}
                g => {
                    out.insert(g.to_string());
                }
            }
        }
        if out.is_empty() { "conflict".into() } else { out.into_iter().collect::<Vec<_>>().join("|") }
    }
    /// Anzeige-Label für Meldungen (echte Pflicht, nie erfundene Annahme wie früher `"eu"`).
    pub fn label(&self) -> String {
        if self.conflict || self.unknown {
            return "widersprüchliche Pflichten".to_string();
        }
        match (self.eu, self.local, self.single) {
            (true, true, _) => "eu+lokal".to_string(),
            (true, false, _) => "eu".to_string(),
            (false, true, _) => "local".to_string(),
            (false, false, Some(g)) => g.to_string(),
            _ => "global".to_string(),
        }
    }
}

/// `Lokal → EU → Global`
pub fn via_names(v: &[Arc<Endpoint>]) -> String {
    v.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(" → ")
}

/// Festlegung des Keys auf Endpoints an die Pflichten hängen. Verlangen alle dieselbe Geo, gilt sie auch als Pflicht – so
/// sehen sie auch Zusatzdienste, Regeln und gespeicherte Batches.
pub fn with_key_endpoints(d: Duties, key: Option<&crate::db::Row>, host: &str) -> Duties {
    let Some(eps) = key.and_then(|k| crate::core::endpoints::of_key(k, host)) else { return d };
    if d.conflict || d.unknown {
        return d;
    }
    let same = eps.first().and_then(|e| e.required_geo()).filter(|g| eps.iter().all(|e| e.required_geo() == Some(*g)));
    let mut d = match same {
        Some(g) => combine_duties(&[duty_raw(&d), Some(g)]),
        None => d,
    };
    d.via = Some(Arc::new(eps));
    d
}

/// Lässt einer der Endpoints des Keys diese Route zu? Ok = (Platz in der Reihenfolge, Endpoint); ohne Festlegung (0, None).
pub fn admit_route(d: &Duties, r: &crate::core::Route) -> Option<(i64, Option<Arc<Endpoint>>)> {
    let Some(via) = &d.via else { return Some((0, None)) };
    let geo = route_geo(r);
    let i = via.iter().position(|e| e.allows_model(&r.mslug) && e.route_ok(r).is_ok() && endpoint_geo_ok(e, geo.as_deref(), r.pgeo_also.as_deref()))?;
    Some((i as i64, Some(via[i].clone())))
}

/// Wie `admit_route` für einen Anbieter-Datensatz (ID, ZDR-Zusage, Geo) samt übriger Pflichten; `slug` = Modell, falls bekannt.
pub fn admit_provider(d: &Duties, id: i64, zdr: i64, slug: Option<&str>, geo: Option<&str>, also: Option<&str>) -> bool {
    satisfies_all(d, geo, also)
        && d.via.as_ref().is_none_or(|v| v.iter().any(|e| slug.is_none_or(|s| e.allows_model(s)) && e.provider_ok(id, zdr) && endpoint_geo_ok(e, geo, also)))
}

fn endpoint_geo_ok(e: &Endpoint, geo: Option<&str>, also: Option<&str>) -> bool {
    e.required_geo().is_none_or(|g| base_satisfied(&duties_of(g), geo, also))
}

/// Route-Geos, die eine Pflicht erfüllen können: primäre Geo + `geo_also`-Zusätze (normalisiert, ohne `local`
/// als Zusatz einer Cloud-Primärgeo – Zusätze gelten nur für `eu`-Erfüllung eines `local`-Anbieters, s. `satisfies_all`).
pub fn route_geos(primary: Option<&str>, also: Option<&str>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    if let Some(p) = primary.and_then(norm) {
        out.push(p);
    }
    if let Some(a) = also {
        for part in a.split([',', ';', ' ']) {
            if let Some(g) = norm(part)
                && !out.contains(&g)
            {
                out.push(g);
            }
        }
    }
    out
}

/// Erfüllt eine Route (Primär-Geo + `geo_also`) alle Pflichten in `duties`?
/// - Keine Pflicht/`global` → immer (jede Route, auch `local`).
/// - `eu` → primär `eu`, oder primär `local` mit explizitem `eu` in `geo_also` (fail-closed: nacktes `local` ≠ `eu`).
/// - `local` → NUR primär `local` (nie Cloud).
/// - `{eu,local}` → primär `local` mit `eu` in `geo_also`.
/// - Einzel-Geo (`us`, …) → exakt diese Primär-Geo.
/// - Festgelegter Key → zusätzlich die Geo mindestens eines seiner Endpoints.
pub fn satisfies_all(duties: &Duties, route_primary: Option<&str>, route_also: Option<&str>) -> bool {
    base_satisfied(duties, route_primary, route_also) && duties.via.as_ref().is_none_or(|v| v.iter().any(|e| endpoint_geo_ok(e, route_primary, route_also)))
}

/// Datenresidenz allein, ohne die Endpoints des Keys.
pub fn base_satisfied(duties: &Duties, route_primary: Option<&str>, route_also: Option<&str>) -> bool {
    if duties.conflict || duties.unknown {
        return false;
    }
    if !(duties.eu || duties.local || duties.single.is_some()) {
        return true;
    }
    let prim = route_primary.and_then(norm);
    let also_has_eu = route_also.map(|a| a.split([',', ';', ' ']).any(|p| norm(p) == Some("eu"))).unwrap_or(false);
    if duties.eu && duties.local {
        return prim == Some("local") && also_has_eu;
    }
    if duties.eu {
        return prim == Some("eu") || (prim == Some("local") && also_has_eu);
    }
    if duties.local {
        return prim == Some("local");
    }
    match duties.single {
        Some(g) => prim == Some(g),
        None => true,
    }
}

/// Erfüllt ein Zusatzdienst (Suche, MCP, A2A, Guardrail) mit der zugesagten Geo `geo` die Pflichten? Leer oder
/// unbekannt zählt als `global`. Ein selbst betriebener Dienst (`local`) genügt auch einer EU-Pflicht.
pub fn service_satisfies(duties: &Duties, geo: &str) -> bool {
    if duties.conflict || duties.unknown {
        return false;
    }
    if let Some(via) = &duties.via
        && !via.iter().any(|e| e.required_geo().is_none_or(|g| service_satisfies(&duties_of(g), geo)))
    {
        return false;
    }
    let g = norm(geo).unwrap_or("global");
    match (duties.eu, duties.local, duties.single) {
        (_, true, _) => g == "local",
        (true, false, _) => matches!(g, "eu" | "local"),
        (false, false, Some(want)) => g == want,
        (false, false, None) => true,
    }
}

/// Erfüllt ein Anbieter-Datensatz (ohne `Route`) die Pflichten? Ohne eigene Geo zählt die seiner Region.
pub fn provider_satisfies(p: &crate::db::Row, duties: &Duties) -> bool {
    let set = |k: &str| p.opt_str(k).filter(|s| !s.trim().is_empty());
    let geo = set("geo").or_else(|| set("region").map(geo_of_region));
    admit_provider(duties, p.i64("id"), p.i64("zdr"), None, geo, p.opt_str("geo_also"))
}

/// Erfüllt eine Route mit `route_geo` die Pflicht `required`? Keine Pflicht → immer. Pflicht gesetzt → nur exakt
/// gleiche, bekannte Geo (`eu` erfüllt `eu`; `global`, `uk`, unbekannt erfüllen `eu` nicht).
/// Erweiterte Formen (Pflicht-Listen, `geo_also`, `{eu,local}`) laufen über `satisfies_all`.
pub fn satisfies(required: Option<&str>, route_geo: Option<&str>) -> bool {
    let Some(req) = required.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    // Mehrere Pflichten (z. B. "eu,local" oder "eu+local") als Pflichtenmenge werten.
    if req.contains(',') || req.contains('+') {
        let d = combine_duties(&req.split([',', '+']).map(Some).collect::<Vec<_>>());
        let prim = route_geo.and_then(norm);
        // Ohne geo_also kann ein einzelner Geo-Wert das Paar {eu,local} nie erfüllen.
        return satisfies_all(&d, prim, None);
    }
    let Some(reqn) = norm(req) else {
        return false; // unbekannte Pflicht → nichts erfüllt sie (fail-closed)
    };
    if reqn == "global" {
        return true; // „global“ ist keine Einschränkung
    }
    route_geo.and_then(norm) == Some(reqn)
}

// --- Pflicht- und Key-Erstellungs-Regeln (ent-pol) ------------------------------------------------------------

/// Eine Pflicht-Quelle: Wert (normalisiert, falls erkennbar) + Anzeige-Name für Meldungen.
#[derive(Clone, Debug)]
pub struct ReqSource {
    pub geo: Option<&'static str>,
    /// Pflichtenmenge dieser Quelle (normalisiert; `"eu,local"` → Paar {eu,local}).
    pub duties: Duties,
    pub raw: Option<String>,
    pub label: String,
}

fn req_of(raw: Option<&str>, label: &str) -> Option<ReqSource> {
    let r = raw?.trim();
    if r.is_empty() {
        return None;
    }
    Some(ReqSource { geo: norm(r), duties: duties_of(r), raw: Some(r.to_string()), label: label.to_string() })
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

/// Pflichtenmenge eines einzelnen Roh-Werts (`"eu"`, `"eu,local"`, `"eu+local"`); unbekannt → `unknown`.
pub fn duties_of(raw: &str) -> Duties {
    let mut d = Duties::default();
    let parts: Vec<&str> = raw.split([',', '+']).map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return d;
    }
    for p in &parts {
        let Some(g) = norm(p) else {
            d.unknown = true;
            return d;
        };
        if g == "global" {
            continue; // „global“ ist keine Einschränkung
        }
        match g {
            "eu" => d.eu = true,
            "local" => d.local = true,
            other => match d.single {
                None => d.single = norm(other),
                Some(s) if s == other => {}
                Some(_) => d.conflict = true,
            },
        }
    }
    if d.single.is_some() && (d.eu || d.local) {
        d.conflict = true; // z. B. "us,eu" – zwei verschiedene echte Geos
    }
    d
}

/// Pflichtenmengen mehrerer Quellen schneiden: `{eu}` + `{local}` = `{eu,local}` (legal), alles andere
/// Verschiedene (`{us}` + `{eu}`, Einzel-Geo + Paar, unbekannt) → Konflikt/fail-closed.
pub fn combine_duties(required: &[Option<&str>]) -> Duties {
    let mut acc = Duties::default();
    for r in required {
        let Some(r) = r.map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let d = duties_of(r);
        if d.unknown {
            return Duties { unknown: true, ..Default::default() };
        }
        if d.conflict {
            return Duties { conflict: true, ..Default::default() };
        }
        if !d.is_restricted() {
            continue; // nur "global"/leer
        }
        if acc.eu && acc.local {
            // Paar steht schon: nur gleiche Teile dürfen dazukommen.
            if (d.eu || d.local) && d.single.is_none() {
                acc.eu |= d.eu;
                acc.local |= d.local;
                continue;
            }
            return Duties { conflict: true, ..Default::default() };
        }
        if acc.single.is_some() {
            if d.single == acc.single && !d.eu && !d.local {
                continue;
            }
            return Duties { conflict: true, ..Default::default() };
        }
        if d.single.is_some() {
            if acc.eu || acc.local {
                return Duties { conflict: true, ..Default::default() };
            }
            acc.single = d.single;
            continue;
        }
        // eu/local-Teile vereinen (Paar-Bildung erlaubt).
        acc.eu |= d.eu;
        acc.local |= d.local;
    }
    acc
}

/// Aus einer Duties-Menge die alte Einzel-Geo-Form ableiten (None bei Paar/Konflikt/Einzel-nicht-eu-local).
fn duties_single(d: &Duties) -> Option<&'static str> {
    if d.conflict || d.unknown || (d.eu && d.local) {
        return None;
    }
    if d.eu {
        return Some("eu");
    }
    if d.local {
        return Some("local");
    }
    d.single
}

/// Wirksame Pflicht aus einer Quellenliste: `global`/leer fällt weg; sind zwei verschiedene echte Geos
/// vorhanden → `conflict=true` (nichts erfüllt sie). Unbekannte Pflicht-Werte werden wie ein Treffer behandelt
/// (fail-closed über `satisfies`-Logik der Aufrufer bzw. hier: Rückgabe `None` + conflict, wenn unbekannt gesetzt).
/// Zurück bleibt die Einzel-Geo (Signatur unverändert); `{eu,local}`-Paare sind hier Konflikt –
/// Aufrufer mit Duties-API (`effective_duties`) sehen das Paar exakt.
pub fn combine(required: &[Option<&str>]) -> (Option<&'static str>, bool) {
    let d = combine_duties(required);
    if d.conflict || d.unknown || (d.eu && d.local) {
        return (None, true);
    }
    (duties_single(&d), false)
}

/// Wirksame Pflicht (ohne Client-Wunsch) als Duties-Menge: strengste Pflicht bzw. Konflikt.
pub fn effective_duties(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>) -> Duties {
    let src = required_sources(user, key);
    let vals: Vec<Option<&str>> = src.iter().map(|s| s.raw.as_deref()).collect();
    combine_duties(&vals)
}

/// Wirksame Pflicht (ohne Client-Wunsch): strengste Geo bzw. Konflikt.
pub fn effective_required(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>) -> (Option<&'static str>, bool) {
    let src = required_sources(user, key);
    let vals: Vec<Option<&str>> = src.iter().map(|s| s.raw.as_deref()).collect();
    combine(&vals)
}

/// Strengste Pflicht inkl. Client-Wunsch (darf nur verschärfen; Widerspruch Pflicht↔Wunsch = Konflikt):
/// Wünsche, die mit der Pflicht zusammenpassen (gleich oder `global` bei fehlender Pflicht), gelten.
/// Unbekannter Wunsch → Konflikt/fail-closed (nie stillschweigend fallen lassen).
pub fn effective_with_client(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>, wish: Option<&str>) -> (Option<&'static str>, bool) {
    let d = effective_duties_with(user, key, wish);
    if d.conflict || d.unknown || (d.eu && d.local) {
        return (None, true);
    }
    (duties_single(&d), false)
}

/// Wie `effective_with_client`, aber als Duties-Menge (Paar `{eu,local}` bleibt erhalten).
pub fn effective_duties_with(user: Option<&crate::db::Row>, key: Option<&crate::db::Row>, wish: Option<&str>) -> Duties {
    let base = effective_duties(user, key);
    if base.conflict || base.unknown {
        return base;
    }
    let mut vals: Vec<Option<&str>> = Vec::new();
    // Basis als Roh-Werte zurückspeisen geht nicht verlustfrei – stattdessen direkt vereinen:
    let mut acc = base;
    if let Some(w) = wish.map(str::trim).filter(|s| !s.is_empty()) {
        vals.push(Some(w));
        let wd = combine_duties(&vals);
        if wd.unknown {
            return Duties { unknown: true, ..Default::default() };
        }
        if wd.conflict {
            return Duties { conflict: true, ..Default::default() };
        }
        if !wd.is_restricted() {
            return acc; // "global" lockert nie
        }
        // Wunsch mit Basis vereinen (Paar-Bildung eu+local erlaubt).
        let merged = combine_duties(&[
            duty_raw(&acc),
            duty_raw(&wd),
        ]);
        if merged.conflict || merged.unknown {
            return merged;
        }
        acc = merged;
    }
    acc
}

/// Roh-Form einer Duties-Menge für `combine_duties` (intern).
fn duty_raw(d: &Duties) -> Option<&str> {
    // Statische Strings genügen: nur eu/local/us/.../Paar kommen vor.
    match (d.eu, d.local, d.single) {
        (true, true, _) => Some("eu,local"),
        (true, false, _) => Some("eu"),
        (false, true, _) => Some("local"),
        (false, false, Some(g)) => Some(g),
        _ => None,
    }
}

/// Pflichtenmenge (mit Client-Wunsch) als Label für Fehlertexte: echte Pflicht oder leer bei keiner.
pub fn duties_label(d: &Duties) -> String {
    if !d.is_restricted() {
        return String::new();
    }
    d.label()
}

/// Route-Geo einer Route (aus `pregion` abgeleitet, wenn `pgeo` fehlt – fail-closed: unbekannt → None).
pub fn route_geo(r: &crate::core::Route) -> Option<String> {
    if let Some(g) = r.pgeo.as_deref().filter(|s| !s.trim().is_empty()) {
        return Some(g.to_string());
    }
    r.pregion.as_deref().filter(|s| !s.trim().is_empty()).map(|p| geo_of_region(p).to_string())
}

/// Alle Geos einer Route (Primär-Geo + `geo_also`, normalisiert) – für Anzeige/Filter.
pub fn route_geos_route(r: &crate::core::Route) -> Vec<&'static str> {
    route_geos(r.pgeo.as_deref(), r.pgeo_also.as_deref())
}

/// Ist `host` (Hostname oder IP, ohne Port) ein lokaler Host? Loopback, RFC1918, CGNAT
/// (100.64.0.0/10), Suffixe `.local`/`.home`/`.internal`/`.lan`, ein-Label-Hostnamen (z. B.
/// `nas`, `llm-server`) – alles, was nur im eigenen Netz auflöst. Öffentliche Hostnamen
/// (`api.openai.com`) sind nicht lokal.
pub fn is_local_host(host: &str) -> bool {
    let h = host_only(host);
    if h.is_empty() {
        return false;
    }
    let h = h.trim_end_matches('.');
    // IP-Literal?
    if let Ok(ip) = h.parse::<std::net::Ipv6Addr>() {
        return ip.is_loopback() || ip.is_unspecified()
            || (ip.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
            || (ip.segments()[0] & 0xfe00) == 0xfc00; // fc00::/7 unique-local
    }
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_private() {
            return true;
        }
        // LINK-LOCAL 169.254.0.0/16 formal kein private, aber lokal
        if o[0] == 169 && o[1] == 254 {
            return true;
        }
        // CGNAT 100.64.0.0/10
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return true;
        }
        return false;
    }
    let hl = h.to_lowercase();
    for suf in [".local", ".home", ".internal", ".lan"] {
        if hl.ends_with(suf) {
            return true;
        }
    }
    if hl == "localhost" {
        return true;
    }
    // Einzel-Label (kein Punkt) → nur per mDNS/DHCP/eigenem DNS erreichbar.
    !hl.contains('.')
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

/// Pflicht-Geo eines Hosts der Host-Kette: eigener Endpoint (synthetischer Host `<slug>.ep.invalid` oder eigener
/// Hostname) mit Datenresidenz; sonst None.
pub fn host_required_geo(host: &str) -> Option<&'static str> {
    crate::core::endpoints::by_host(host).and_then(|e| e.required_geo())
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

/// Key darf für `user` angelegt werden? (Admin immer; sonst Setting + Abteilungserbe + globale/Abteilungs-Maxima.)
/// Gibt (erlaubt, Meldung, max_keys) zurück. `max_keys` = None → unbegrenzt.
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

/// Ist noch Platz für einen weiteren Key? In derselben Transaktion wie das INSERT aufrufen, sonst kommen parallele Anfragen
/// darüber hinaus. Der interne Playground-Key zählt nicht.
pub fn check_key_quota(tx: &rusqlite::Connection, uid: i64, max_keys: Option<i64>) -> Result<(), String> {
    use crate::db::RowExt;
    let Some(m) = max_keys else { return Ok(()) };
    let n = crate::db::q1_on(tx, "SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND NOT (name='Playground' AND prefix='(Web-Chat)')", &[&uid])
        .map_err(|_| "Datenbankfehler".to_string())?
        .map_or(0, |r| r.i64("n"));
    if n >= m { Err(format!("Maximal {m} Keys pro Account erreicht – bitte zuerst einen löschen")) } else { Ok(()) }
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
    // Einzel-Geo oder Pflichtenpaar ("eu,local" / "eu+local"): alles andere ist unbekannt.
    let wd = duties_of(w);
    if wd.unknown || wd.conflict {
        return Err(format!("Unbekannte Datenresidenz „{w}“ (erlaubt: keine, {})", GEOS.join(", ")));
    }
    let g = match (wd.eu, wd.local, wd.single) {
        (true, true, _) => return check_key_duties_set(user, &wd),
        (_, _, Some(s)) => s,
        (true, false, _) => "eu",
        (false, true, _) => "local",
        _ => "global",
    };
    if user.str("role") == "admin" {
        return Ok(Some(g));
    }
    check_key_duties_set(user, &wd)
}

/// Lockert `want` die bisherige Pflicht `cur` eines Keys? Strenger ist nur, was die alte Pflicht weiter enthält, z. B.
/// `eu` → `eu+local`. `local` allein ist kein Ersatz für `eu`: Ein lokaler Anbieter zählt nur mit EU-Zusage als EU.
pub fn key_geo_relaxed(cur: &str, want: &str) -> bool {
    let (cur, want) = (cur.trim(), want.trim());
    if cur.is_empty() || !duties_of(cur).is_restricted() {
        return false;
    }
    let new = duties_of(want);
    if new.unknown || new.conflict {
        return !cur.eq_ignore_ascii_case(want);
    }
    want.is_empty() || duties_of(&format!("{cur}+{want}")).canon() != new.canon()
}

/// Key-Pflicht als Duties-Menge gegen die Art-Pflicht des Nutzers prüfen (darf nur verschärfen):
/// Gleiches oder Paar-Erweiterung (`eu` → `eu,local`, umgekehrt) ist erlaubt, Lockerung/Wechsel nicht.
fn check_key_duties_set(user: &crate::db::Row, wd: &Duties) -> Result<Option<&'static str>, String> {
    // Das Paar als Paar speichern: Ginge es hier verloren, stünde der Key ganz ohne Pflicht da.
    let g = if wd.eu && wd.local { Some("eu+local") } else { duties_single(wd) };
    if user.str("role") == "admin" {
        return Ok(g);
    }
    let art = effective_duties(Some(user), None);
    if art.conflict || art.unknown {
        return Err("Deine Pflichten widersprechen sich – Key-Pflicht kann so nicht gesetzt werden".into());
    }
    if !art.is_restricted() {
        return Ok(g);
    }
    // "global" lockert nie und ist immer erlaubt (Art-Pflicht greift trotzdem).
    if !wd.is_restricted() {
        return Ok(g);
    }
    let ok = if art.eu && art.local {
        wd.eu && wd.local && wd.single.is_none()
    } else if art.eu {
        (wd.eu && !wd.local && wd.single.is_none()) || (wd.eu && wd.local && wd.single.is_none())
    } else if art.local {
        (!wd.eu && wd.local && wd.single.is_none()) || (wd.eu && wd.local && wd.single.is_none())
    } else if let Some(s) = art.single {
        wd.single == Some(s) && !wd.eu && !wd.local
    } else {
        true
    };
    if !ok {
        return Err(format!(
            "Deine Datenresidenz-Pflicht ({}) kann ein Key nicht lockern oder ändern – höchstens gleich oder strenger setzen",
            art.label()
        ));
    }
    Ok(g)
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
    fn key_geo_may_only_get_stricter() {
        for (cur, want) in [("", "eu"), ("", ""), ("global", "us"), ("eu", "EU"), ("eu", "eu+local"), ("local", "eu,local"), ("eu+local", "local+eu"), ("us", "us")] {
            assert!(!key_geo_relaxed(cur, want), "{cur:?} -> {want:?}");
        }
        for (cur, want) in [("eu", ""), ("eu", "global"), ("eu", "us"), ("eu", "local"), ("local", "eu"), ("eu+local", "eu"), ("us", "eu"), ("mond", "eu"), ("eu", "mond")] {
            assert!(key_geo_relaxed(cur, want), "{cur:?} -> {want:?}");
        }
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
