//! IP-Allowlist je API-Key: Parser + Matcher für IPv4, IPv6 und CIDR (`/0..32` bzw. `/0..128`).
//!
//! Eingabe ist eine kommagetrennte oder zeilengetrennte Liste. Leer heißt: alle IPs erlaubt
//! (rückwärtskompatibel). Ungültige Einträge werden beim Speichern mit klarer Meldung abgelehnt;
//! eine nicht parsbare Client-IP ist bei gesetzter Allowlist nie erlaubt.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};
use std::collections::HashMap;

use parking_lot::Mutex;

#[derive(Debug, Clone, PartialEq)]
pub enum Net {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

/// Cache geparster Allowlists nach Rohstring (dieselbe Allowlist wird je API-Request geprüft –
/// das wiederholte Parsen aller CIDR-Einträge war reiner Overhead). Begrenzt, damit beliebig
/// viele verschiedene Rohwerte den Speicher nicht fluten.
type AllowEntry = Arc<Result<Vec<Net>, String>>;
static ALLOW_CACHE: LazyLock<Mutex<HashMap<String, AllowEntry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn cached_parse(raw: &str) -> Arc<Result<Vec<Net>, String>> {
    if let Some(v) = ALLOW_CACHE.lock().get(raw) {
        return v.clone();
    }
    let v = Arc::new(parse_allowlist(raw));
    let mut g = ALLOW_CACHE.lock();
    if g.len() > 4096 {
        g.clear();
    }
    g.insert(raw.to_string(), v.clone());
    v
}

/// Einträge parsen (Komma, Zeilenumbruch, Semikolon oder Leerzeichen als Trenner).
/// `Ok(vec![])` = keine Allowlist (alle IPs erlaubt). Fehlermeldung nennt den schlechten Eintrag.
pub const MAX_ALLOWLIST_ENTRIES: usize = 64;

pub fn parse_allowlist(raw: &str) -> Result<Vec<Net>, String> {
    let mut out = Vec::new();
    for part in raw.split([',', '\n', '\r', ';']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        // Material im Eintrag auf Leerzeichen prüfen: "1.2.3.4 5.6.7.8" ist keine gültige Eingabe
        if p.chars().any(|c| c.is_whitespace()) {
            return Err(format!("Ungültiger Allowlist-Eintrag: {p} (bitte durch Komma trennen)"));
        }
        if out.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(format!("Höchstens {MAX_ALLOWLIST_ENTRIES} Allowlist-Einträge erlaubt"));
        }
        let net = parse_entry(p).ok_or_else(|| format!("Ungültiger Allowlist-Eintrag: {p} (erlaubt: IPv4, IPv6, z. B. 192.168.0.0/16 oder 2001:db8::/32)"))?;
        out.push(net);
    }
    Ok(out)
}

fn parse_entry(s: &str) -> Option<Net> {
    match s.split_once('/') {
        Some((addr, bits)) => {
            let bits: u8 = bits.parse().ok()?;
            match addr.parse::<IpAddr>().ok()? {
                IpAddr::V4(a) => {
                    if bits > 32 {
                        return None;
                    }
                    Some(Net::V4(a, bits))
                }
                IpAddr::V6(a) => {
                    if bits > 128 {
                        return None;
                    }
                    Some(Net::V6(a, bits))
                }
            }
        }
        None => match s.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => Some(Net::V4(a, 32)),
            IpAddr::V6(a) => Some(Net::V6(a, 128)),
        },
    }
}

/// Gespeicherte Allowlist wieder in eine kanonische, lesbare Form bringen (fürs UI).
pub fn format_allowlist(nets: &[Net]) -> String {
    nets.iter()
        .map(|n| match n {
            Net::V4(a, b) if *b == 32 => a.to_string(),
            Net::V4(a, b) => format!("{a}/{b}"),
            Net::V6(a, b) if *b == 128 => a.to_string(),
            Net::V6(a, b) => format!("{a}/{b}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Ist `client` (IP-Text) von der Allowlist (`raw` aus der DB) erlaubt?
/// Leere Allowlist → erlaubt. Nicht parsbare Client-IP → nur ohne Allowlist erlaubt.
pub fn allowed(client: &str, raw: &str) -> bool {
    let parsed = cached_parse(raw);
    let nets = match &*parsed {
        Ok(n) => n,
        Err(_) => return false, // korrupte DB-Angabe: lieber sperren als öffnen
    };
    if nets.is_empty() {
        return true;
    }
    let Ok(ip) = client.trim().parse::<IpAddr>() else { return false };
    nets.iter().any(|n| matches(n, ip))
}

fn matches(net: &Net, ip: IpAddr) -> bool {
    match (net, ip) {
        (Net::V4(base, bits), IpAddr::V4(a)) => mask4(*base, *bits) == mask4(a, *bits),
        (Net::V4(base, bits), IpAddr::V6(a)) => match a.to_ipv4_mapped() {
            Some(v4) => mask4(*base, *bits) == mask4(v4, *bits),
            None => false,
        },
        (Net::V6(base, bits), IpAddr::V6(a)) => mask6(*base, *bits) == mask6(a, *bits),
        (Net::V6(base, bits), IpAddr::V4(a)) => mask6(*base, *bits) == mask6(Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a.octets()[0], a.octets()[1], a.octets()[2], a.octets()[3]]), *bits),
    }
}

fn mask4(a: Ipv4Addr, bits: u8) -> u32 {
    let m = if bits == 0 { 0u32 } else { u32::MAX << (32 - bits) };
    u32::from(a) & m
}

fn mask6(a: Ipv6Addr, bits: u8) -> u128 {
    let m = if bits == 0 { 0u128 } else { u128::MAX << (128 - bits) };
    u128::from(a) & m
}

/// Lock-Vergleich: Lockert `want_raw` die Allowlist gegenüber `cur_raw`?")
/// Lockern heißt: Eintrag entfernt (leer/leerer), Netz breiter (kleinere CIDR-Länge oder
/// zusätzlicher Eintrag) oder ein Eintrag ersetzt, der vorher enger war. Verschärfen
/// (engerer/zusätzlicher ohne Lockerung) ist erlaubt. Vereinfachte, konservative Prüfung:
/// `want` lockert, wenn es leer ist und `cur` nicht leer war, mehr Einträge hat als `cur`,
/// oder ein Eintrag aus `cur` in `want` fehlt/weiter gefasst ist.
pub fn allowlist_relaxed(cur_raw: &str, want_raw: &str) -> bool {
    let cur = parse_allowlist(cur_raw).unwrap_or_default();
    let want = parse_allowlist(want_raw).unwrap_or_default();
    if cur.is_empty() {
        return false; // war schon offen → nichts zu lockern
    }
    if want.is_empty() {
        return true; // Entfernen = Lockern
    }
    // Jeder neue Eintrag muss von einem alten Eintrag abgedeckt sein — sonst erlaubt
    // `want` IPs, die `cur` nicht erlaubte (Lockerung). Weglassen von Einträgen oder
    // engere CIDRs sind Verschärfungen und erlaubt.
    for w in &want {
        let mut covered = false;
        for c in &cur {
            if same_family(c, w) && covers(c, w) {
                covered = true;
                break;
            }
        }
        if !covered {
            return true;
        }
    }
    false
}

fn same_family(a: &Net, b: &Net) -> bool {
    matches!((a, b), (Net::V4(..), Net::V4(..)) | (Net::V6(..), Net::V6(..)))
}

/// Deckt `outer` den Eintrag `inner` vollständig ab?
fn covers(outer: &Net, inner: &Net) -> bool {
    match (outer, inner) {
        (Net::V4(o, ob), Net::V4(i, ib)) => ob <= ib && mask4(*o, *ob) == mask4(*i, *ob),
        (Net::V6(o, ob), Net::V6(i, ib)) => ob <= ib && mask6(*o, *ob) == mask6(*i, *ob),
        _ => false,
    }
}
