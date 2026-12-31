//! Adaptive Verteilung (`core::adaptive`): lernt je Route und je Anbieter-Schlüssel aus
//! TTFT, Durchsatz, Fehlerrate und 429 (mit `Retry-After`), vergisst über die Zeit und
//! erkundet mit kleinem Anteil kalte/genesene Kandidaten. Standard ist AUS
//! (`routing_mode` leer/`default`/`off`) – dann kostet die Auswahl im Request-Pfad
//! genau einen Setting-Lookup, sonst nichts.
//!
//! Harte Regeln gehen immer vor: Geo/ZDR/Endpoint/Pins/`no_fallback`/Preisgrenzen und die
//! Cache-Treue (warme Route, signierte Denkspur, Sticky-Pin) werden in `prepare`/`order_routes`/
//! `stages` entschieden; hier wird nur innerhalb der so entstehenden ersten Gruppe neu gewürfelt.
//! Eine teurere Route bekommt nur dann den Vorrang, wenn `adaptive_price_tolerance` > 0.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::LazyLock;

use serde_json::{json, Value};

use crate::bounded::Bounded;
use crate::core::route::Route;
use crate::core::{now_ts, routing::pin_first};
use crate::db::{self, RowExt};

/// Einstellbarer Modus der adaptiven Verteilung.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Komplett aus (Standard, wie bisher).
    Off,
    /// Nur Routen (entspricht dem alten `routing_mode=adaptive`).
    Routes,
    /// Nur Anbieter-Schlüssel im Pool.
    Keys,
    /// Routen und Schlüssel.
    Both,
}

impl Mode {
    /// Passt eine Routen-Entscheidung in diesen Modus?
    pub fn routes(self) -> bool {
        matches!(self, Mode::Routes | Mode::Both)
    }
    /// Passt eine Schlüssel-Entscheidung in diesen Modus?
    pub fn keys(self) -> bool {
        matches!(self, Mode::Keys | Mode::Both)
    }
    /// Setting-Text → Modus (leer/`default`/`off` = aus).
    pub fn parse(s: &str) -> Mode {
        match s.trim().to_ascii_lowercase().as_str() {
            "adaptive" | "routes" => Mode::Routes,
            "keys" => Mode::Keys,
            "both" => Mode::Both,
            _ => Mode::Off,
        }
    }
}

/// Globaler Modus aus der Einstellung `routing_mode` (ein DashMap-Lookup).
pub fn global_mode() -> Mode {
    Mode::parse(&db::get_setting("routing_mode"))
}

/// Modus aus dem Request-Header `X-LR-Routing`, falls der Header gesetzt ist.
/// `adaptive` bleibt wie bisher erlaubt; `off` schaltet für diese Anfrage ab.
pub fn header_mode(s: &str) -> Option<Mode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" => None,
        "off" | "default" => Some(Mode::Off),
        "adaptive" | "routes" => Some(Mode::Routes),
        "keys" => Some(Mode::Keys),
        "both" => Some(Mode::Both),
        _ => None,
    }
}

/// Wirksamer Modus für ein Modell: Header gewinnt, dann `models.adaptive_mode`
/// (NULL/leer = global), sonst der globale Modus. Das Modell-Feld wird pro Katalog-Generation
/// gecacht, damit ausgeschaltete Funktion keinen DB-Treffer je Request kostet.
pub fn mode_for(header: Option<&str>, slug: &str) -> Mode {
    if let Some(m) = header.and_then(header_mode) {
        return m;
    }
    let generation = db::gen_catalog();
    let key = (slug.to_string(), generation);
    if let Some(m) = MODEL_MODE.get(&key).map(|(_, v)| v) {
        return m;
    }
    let col = if slug.is_empty() {
        None
    } else {
        db::q1("SELECT adaptive_mode FROM models WHERE slug=?", &[&slug])
            .and_then(|r| r.opt_str("adaptive_mode").map(str::to_string))
            .filter(|s| !s.trim().is_empty())
    };
    let m = col.as_deref().map(Mode::parse).unwrap_or_else(global_mode);
    MODEL_MODE.put(key, m, now_ts());
    m
}

static MODEL_MODE: LazyLock<Bounded<(String, u64), Mode>> = LazyLock::new(|| Bounded::new(4096));

/// Einstellbare Parameter (Admin-Einstellungen mit sicheren Defaults und Grenzen).
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Wie viel teurer (Anteil, 0 = nie) eine adaptive Route höchstens sein darf.
    pub tolerance: f64,
    /// Erkundungsanteil in Prozent (0–50).
    pub explore_pct: f64,
    /// Halbwertszeit des Vergessens in Sekunden.
    pub half_life: f64,
    /// Effektive Mindest-Beobachtungen, ab denen ein Kandidat als „gemessen“ gilt.
    pub min_samples: f64,
}

fn setting_f64(k: &str, def: f64) -> f64 {
    db::get_setting(k).trim().parse::<f64>().ok().filter(|v| v.is_finite()).unwrap_or(def)
}

/// Parameter aus den Einstellungen lesen (nur aufgerufen, wenn die Funktion an ist).
pub fn params() -> Params {
    let tol_raw = setting_f64("adaptive_price_tolerance", 0.0);
    // Werte ≤ 1 sind Anteile (0.1 = 10 %), größere Werte lesen wir als Prozent (10 = 10 %).
    let tolerance = (if tol_raw > 1.0 { tol_raw / 100.0 } else { tol_raw }).clamp(0.0, 1.0);
    Params {
        tolerance,
        explore_pct: setting_f64("adaptive_explore_pct", 5.0).clamp(0.0, 50.0),
        half_life: setting_f64("adaptive_half_life_s", 300.0).clamp(30.0, 86_400.0),
        min_samples: setting_f64("adaptive_min_samples", 20.0).clamp(1.0, 10_000.0),
    }
}

/// Gelernter Zustand eines Kandidaten (Route oder Pool-Key).
#[derive(Clone, Copy, Debug, Default)]
pub struct Ent {
    /// EWMA der TTFT in ms (0 = unbekannt).
    pub ewma_ttft: f64,
    /// EWMA des Durchsatzes in Tok/s (0 = unbekannt).
    pub ewma_tps: f64,
    /// EWMA der Fehlerrate, zeitlich zerfallend (0–1).
    pub err: f64,
    /// Effektive Beobachtungszahl nach Zerfall (für Mindestmenge/Kälte).
    pub eff: f64,
    /// 429-Zähler (zerfällt mit).
    pub n429: f64,
    /// Bis zu diesem Zeitpunkt gekühlt (429/`Retry-After` oder Fehlerserie).
    pub cool_until: f64,
    /// Letzte Beobachtung (Unix-Sekunden).
    pub last: f64,
    fail_streak: u64,
    ok_streak: u64,
}

static ROUTES: LazyLock<Bounded<i64, Ent>> = LazyLock::new(|| Bounded::new(8192));
static KEYS: LazyLock<Bounded<(i64, i64), Ent>> = LazyLock::new(|| Bounded::new(8192));
static SEEDED: AtomicBool = AtomicBool::new(false);
static EXPLORE_CNT: AtomicU64 = AtomicU64::new(0);
static LAST_BCAST: AtomicU64 = AtomicU64::new(0);

/// Zerfall über die Zeit: Fehlerquote, effektive Zahl und 429-Zähler halbieren sich je Halbwertszeit.
fn decayed(e: &Ent, now: f64, hl: f64) -> (f64, f64, f64) {
    if e.last <= 0.0 || now <= e.last {
        return (e.err, e.eff, e.n429);
    }
    let f = 0.5f64.powf((now - e.last) / hl);
    if f < 1e-9 {
        return (0.0, 0.0, 0.0);
    }
    (e.err * f, e.eff * f, e.n429 * f)
}

/// Messwerte eines Versuchs (bündelt die vielen Aufruf-Argumente).
#[derive(Clone, Copy, Default)]
pub struct Obs {
    pub ttft: Option<f64>,
    pub tps: Option<f64>,
    pub retry_after: Option<f64>,
}

fn apply(e: &mut Ent, now: f64, ok: bool, status: u16, obs: Obs, hl: f64) {
    let (err, eff, n429) = decayed(e, now, hl);
    e.err = err;
    e.eff = eff;
    e.n429 = n429;
    e.eff = (e.eff + 1.0).min(1_000_000.0);
    if ok {
        e.err *= 0.85;
        e.ok_streak = e.ok_streak.saturating_add(1);
        e.fail_streak = 0;
        // Schnelle Erholung: drei Erfolge in Folge löschen jede Kühlung.
        if e.ok_streak >= 3 {
            e.cool_until = 0.0;
        }
    } else {
        e.err = e.err * 0.85 + 0.15;
        e.fail_streak = e.fail_streak.saturating_add(1);
        e.ok_streak = 0;
        if status == 429 {
            e.n429 += 1.0;
            let ra = obs.retry_after.filter(|v| v.is_finite() && *v > 0.0).unwrap_or(60.0).clamp(5.0, 3600.0);
            e.cool_until = e.cool_until.max(now + ra);
        } else if (status >= 500 || status == 401 || status == 403) && e.fail_streak >= 3 {
            e.cool_until = e.cool_until.max(now + 30.0);
        }
    }
    if let Some(t) = obs.ttft.filter(|v| v.is_finite() && *v > 0.0) {
        e.ewma_ttft = if e.ewma_ttft <= 0.0 { t } else { 0.8 * e.ewma_ttft + 0.2 * t };
    }
    if let Some(t) = obs.tps.filter(|v| v.is_finite() && *v > 0.0) {
        e.ewma_tps = if e.ewma_tps <= 0.0 { t } else { 0.8 * e.ewma_tps + 0.2 * t };
    }
    e.last = now;
}

/// Ergebnis einer Route melden (aus `on_usage`; TTFT/Durchsatz aus der Usage-Zeile).
pub fn record_route(route_id: i64, ok: bool, status: u16, ttft_ms: Option<f64>, tps: Option<f64>) {
    if route_id <= 0 {
        return;
    }
    ensure_seeded();
    let hl = params().half_life;
    let now = now_ts();
    ROUTES.update(route_id, now, |e| apply(e, now, ok, status, Obs { ttft: ttft_ms, tps, retry_after: None }, hl));
    broadcast_if_due(now);
}

/// Ergebnis eines Anbieter-Schlüssels melden (`key_id` 0 = primärer Provider-Key).
/// `retry_after_s` kommt bei 429 aus dem `Retry-After`-Header des Anbieters.
pub fn record_key(provider_id: i64, key_id: i64, ok: bool, status: u16, retry_after_s: Option<f64>) {
    if provider_id <= 0 || key_id < 0 {
        return;
    }
    let hl = params().half_life;
    let now = now_ts();
    KEYS.update((provider_id, key_id), now, |e| apply(e, now, ok, status, Obs { ttft: None, tps: None, retry_after: retry_after_s }, hl));
    broadcast_if_due(now);
}

/// Aktueller Zustand mit Zeit-Zerfall (None = noch nie gemessen).
fn ent_at(map: &Bounded<i64, Ent>, id: i64, now: f64, hl: f64) -> Option<Ent> {
    map.get(&id).map(|(_, mut e)| {
        let (err, eff, n429) = decayed(&e, now, hl);
        e.err = err;
        e.eff = eff;
        e.n429 = n429;
        e
    })
}

fn key_ent_at(provider_id: i64, key_id: i64, now: f64, hl: f64) -> Option<Ent> {
    KEYS.get(&(provider_id, key_id)).map(|(_, mut e)| {
        let (err, eff, n429) = decayed(&e, now, hl);
        e.err = err;
        e.eff = eff;
        e.n429 = n429;
        e
    })
}

/// Gewicht eines Kandidaten (0 < w ≤ ~2): Fehler und 429 strafen, TTFT/Durchsatz relativ zählen.
/// Unbekannt/kalt → `explore` (kleiner Erkundungsanteil statt vollem Gewicht).
pub fn weight_of(e: Option<Ent>, now: f64, p: &Params) -> (f64, bool) {
    let Some(e) = e else { return (0.35, true) };
    let cold = e.eff < p.min_samples
        || e.last <= 0.0
        || now - e.last > 600.0
        || (e.cool_until > 0.0 && e.cool_until <= now && now - e.cool_until < 600.0);
    // Latenzstrafe relativ zur 200-ms-Skala, bewusst steil: 40 ms ≈ 1,0; 200 ms ≈ 0,71;
    // 1000 ms ≈ 0,29; 5000 ms ≈ 0,08. So fällt eine langsame Route schnell im Anteil.
    let lat = if e.ewma_ttft > 0.0 { (200.0 / (200.0 + e.ewma_ttft)).powf(0.7) } else { 1.0 };
    let tps_f = if e.ewma_tps > 0.0 { (e.ewma_tps / (e.ewma_tps + 20.0)).sqrt() * 1.5 } else { 1.0 };
    let mut w = (1.0 - e.err.clamp(0.0, 0.98)).max(0.02) * lat * tps_f;
    if e.n429 >= 0.99 {
        w *= 0.25;
    }
    if e.cool_until > now {
        w = w.min(0.05);
    }
    let w = w.clamp(0.02, 2.0);
    if cold {
        // Kalte Kandidaten bleiben erreichbar, bekommen aber nur den Erkundungsanteil.
        // Gekühlte Kandidaten bleiben trotz Kälte fast bei null (429 schlägt Erkundung).
        if e.cool_until > now {
            (0.05, true)
        } else {
            (w.clamp(0.20, 0.35), true)
        }
    } else {
        (w, false)
    }
}

/// Gewicht einer Route (None = keine Messung → Erkundungswert).
pub fn route_weight(route_id: i64, now: f64, p: &Params) -> (f64, bool) {
    weight_of(ent_at(&ROUTES, route_id, now, p.half_life), now, p)
}

/// Gewicht eines Pool-Schlüssels (None = keine Messung → Erkundungswert).
pub fn key_weight(provider_id: i64, key_id: i64, now: f64, p: &Params) -> (f64, bool) {
    weight_of(key_ent_at(provider_id, key_id, now, p.half_life), now, p)
}

/// Ist der Kandidat gerade gekühlt (429/`Retry-After` oder Fehlerserie)?
pub fn route_cooling(route_id: i64, now: f64) -> bool {
    ROUTES.get(&route_id).is_some_and(|(_, e)| e.cool_until > now)
}

/// Aktueller Zustand (Admin-Ansicht/Zusammenfassung), zeitlich zerfallen.
pub fn route_ent(route_id: i64, now: f64, p: &Params) -> Option<Ent> {
    ent_at(&ROUTES, route_id, now, p.half_life)
}

/// Aktueller Schlüssel-Zustand (Admin-Ansicht/Zusammenfassung), zeitlich zerfallen.
pub fn key_ent(provider_id: i64, key_id: i64, now: f64, p: &Params) -> Option<Ent> {
    key_ent_at(provider_id, key_id, now, p.half_life)
}

/// Anzeigewert für eine Route (Gewicht × 100, Anteil in %).
#[derive(Clone, Debug)]
pub struct RouteView {
    pub route_id: i64,
    pub weight: f64,
    pub share_pct: f64,
    pub samples: f64,
    pub err_rate: f64,
    pub ttft_ms: Option<f64>,
    pub tps: Option<f64>,
    pub cooling: bool,
    pub cold: bool,
    pub n429: f64,
}

/// Gewichte aller Routen einer Liste (für die Admin-Ansicht und `route_why`).
pub fn views(routes: &[Route], now: f64, p: &Params) -> Vec<RouteView> {
    let mut ws: Vec<(f64, bool, Option<Ent>)> = Vec::with_capacity(routes.len());
    let mut sum = 0.0;
    for r in routes {
        let e = ent_at(&ROUTES, r.route_id, now, p.half_life);
        let (w, cold) = weight_of(e, now, p);
        sum += w;
        ws.push((w, cold, e));
    }
    routes
        .iter()
        .zip(ws)
        .map(|(r, (w, cold, e))| RouteView {
            route_id: r.route_id,
            weight: w,
            share_pct: if sum > 0.0 { w / sum * 100.0 } else { 0.0 },
            samples: e.map(|x| x.eff).unwrap_or(0.0),
            err_rate: e.map(|x| x.err).unwrap_or(0.0),
            ttft_ms: e.and_then(|x| (x.ewma_ttft > 0.0).then_some(x.ewma_ttft)),
            tps: e.and_then(|x| (x.ewma_tps > 0.0).then_some(x.ewma_tps)),
            cooling: e.is_some_and(|x| x.cool_until > now),
            cold,
            n429: e.map(|x| x.n429).unwrap_or(0.0),
        })
        .collect()
}

/// Erklärungs-Satz für `route_note` (deutsch, knapp).
pub fn explain_first(routes: &[Route], pick: usize, now: f64, p: &Params) -> String {
    let Some(chosen) = routes.get(pick) else { return String::new() };
    let (w, cold) = route_weight(chosen.route_id, now, p);
    let pin = if pin_first(chosen) != 0 { " (Abo zuerst)" } else { "" };
    if cold {
        format!("Adaptive Erkundung: {} (Gewicht {:.2}, noch wenig gemessen){pin}", chosen.pname, w)
    } else {
        format!("Adaptive Verteilung: {} (Gewicht {:.2}){pin}", chosen.pname, w)
    }
}

/// Zähler → Zahl in [0,1), gleichmäßig verteilt und ohne Häufung (Goldener Schnitt). Aufeinanderfolgende Anfragen
/// wechseln so zwischen den Kandidaten; „Zähler modulo Summe“ schickte bis zu 200 Anfragen am Stück an dieselbe Route.
pub fn spread(cnt: u64) -> f64 {
    (cnt.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 11) as f64 / (1u64 << 53) as f64
}

/// Index, in dessen Gewichtsanteil `x` (0..1) fällt; ohne Gewicht der erste.
pub fn index_at(weights: impl Iterator<Item = f64> + Clone, x: f64) -> usize {
    let mut rest = x * weights.clone().map(|w| w.max(0.0)).sum::<f64>();
    let mut last = 0;
    for (i, w) in weights.enumerate().filter(|(_, w)| *w > 0.0) {
        rest -= w;
        last = i;
        if rest < 0.0 {
            break;
        }
    }
    last
}

/// Gewichtete Auswahl innerhalb der übergebenen Kandidaten (alle harten Regeln und die Preis-Toleranz sind schon
/// angewendet). Liefert (Index in `routes`, Erkundung?). Der Erkundungsanteil (Prozent) geht an den kalten Kandidaten
/// mit dem kleinsten Gewicht, der Rest verteilt sich nach `weights`.
pub fn pick_index(routes: &[Route], weights: &[f64], colds: &[bool], explore_pct: f64) -> (usize, bool) {
    if routes.len() < 2 {
        return (0, false);
    }
    let mut x = spread(EXPLORE_CNT.fetch_add(1, Ordering::Relaxed));
    let weight = |i: usize| weights.get(i).copied().unwrap_or(0.35);
    let cold = (0..routes.len()).filter(|i| colds.get(*i).copied().unwrap_or(true)).min_by(|a, b| weight(*a).total_cmp(&weight(*b)));
    let share = (explore_pct / 100.0).clamp(0.0, 1.0);
    if let Some(c) = cold.filter(|_| share > 0.0) {
        if x < share {
            return (c, true);
        }
        x = (x - share) / (1.0 - share); // der übrige Bereich deckt wieder alle Gewichte ab
    }
    (index_at((0..routes.len()).map(weight), x), false)
}

/// Kandidaten einer Route für die adaptive Auswahl filtern: gleiche Endpoint-Stufe und
/// gleiches Abo-/Only-/Krank-Flag wie die erste Route, dazu Preis innerhalb der Toleranz
/// relativ zur günstigsten Route der Gruppe. Rückgabe: Indizes in `routes`.
pub fn group_indices(routes: &[Route], costs: &HashMap<i64, f64>, tol: f64) -> Vec<usize> {
    if routes.is_empty() {
        return Vec::new();
    }
    let first = &routes[0];
    let first_only = first_only_tier(first);
    let idx: Vec<usize> = routes
        .iter()
        .enumerate()
        .filter(|(_, r)| r.ep_tier == first.ep_tier && first_only_tier(r) == first_only)
        .map(|(i, _)| i)
        .collect();
    if tol <= 0.0 || idx.len() <= 1 {
        // Ohne Toleranz: nur gleich teure Routen (auf 0,1 % wie `same_rank` in `order.rs`).
        let best = idx
            .iter()
            .filter_map(|i| costs.get(&routes[*i].route_id).copied())
            .fold(f64::INFINITY, f64::min);
        if !best.is_finite() {
            return idx;
        }
        let lim = if best <= 0.0 { 0.0 } else { best * 1.001 };
        let eq: Vec<usize> = idx.iter().copied().filter(|i| costs.get(&routes[*i].route_id).copied().unwrap_or(f64::INFINITY) <= lim).collect();
        return if eq.is_empty() { idx } else { eq };
    }
    let best = idx
        .iter()
        .filter_map(|i| costs.get(&routes[*i].route_id).copied())
        .fold(f64::INFINITY, f64::min);
    if !best.is_finite() {
        return idx;
    }
    let lim = if best <= 0.0 { best + 1e-12 } else { best * (1.0 + tol) };
    idx.iter()
        .copied()
        .filter(|i| costs.get(&routes[*i].route_id).copied().unwrap_or(f64::INFINITY) <= lim)
        .collect()
}

fn first_only_tier(r: &Route) -> bool {
    r.has_only()
}


/// Auswahl für `stages::rank_routes`: neue Reihenfolge oder `None` (unverändert lassen).
/// Liefert (neue Reihenfolge, Index der gewählten Route in der NEUEN Liste ist 0,
/// Erkundung?, Grund). Die erste Gruppe entscheidet; Abo-Routen und Probes bleiben vorn,
/// Cache-Treue/Pin haben in `order_routes`/`stages` schon entschieden; hier wird nur
/// innerhalb der ersten Gruppe gewürfelt.
pub fn reorder(routes: &[Route], costs: &HashMap<i64, f64>, p: &Params, now: f64) -> Option<(Vec<Route>, String, bool)> {
    if routes.len() < 2 {
        return None;
    }
    let first = &routes[0];
    // Abo-zuerst und nur-Standard-Tier-Routen (Batch/Fast) werden von der adaptiven
    // Verteilung nicht angetastet – `order_routes` hat sie bewusst nach vorn/hinten gelegt.
    if pin_first(first) != 0 || first.has_only() {
        return None;
    }
    let idx = group_indices(routes, costs, p.tolerance);
    if idx.len() < 2 {
        return None;
    }
    let mut weights = Vec::with_capacity(idx.len());
    let mut colds = Vec::with_capacity(idx.len());
    let mut cands: Vec<Route> = Vec::with_capacity(idx.len());
    for i in &idx {
        let (w, cold) = route_weight(routes[*i].route_id, now, p);
        weights.push(w);
        colds.push(cold);
        cands.push(routes[*i].clone());
    }
    // Lange nicht versuchte Kandidaten wieder erkunden: nach 120 s ohne Versuch zählt
    // ein Kandidat als kalt (Erkundungsanteil), damit Genesene gefunden werden.
    let colds: Vec<bool> = colds
        .iter()
        .zip(&cands)
        .map(|(c, r)| {
            let ent = route_ent(r.route_id, now, p);
            // Kalt für Erkundung: wenig gemessen, lange nicht versucht ODER gerade gekühlt
            // vor Kurzem abgelaufen (Genesene zuerst wieder probieren).
            *c || ent.is_none_or(|e| e.last <= 0.0 || now - e.last > 120.0 || (e.cool_until > 0.0 && e.cool_until - now < 45.0 && e.cool_until - now > -600.0))
        })
        .collect();
    let (pick, exploring) = pick_index(&cands, &weights, &colds, p.explore_pct);
    if pick == 0 && idx[0] == 0 && !exploring && weights.first().copied().unwrap_or(0.0) >= weights.iter().copied().fold(0.0f64, f64::max) {
        // Auswahl fällt ohnehin auf die bisherige erste Route: Reihenfolge unverändert
        // (kein unnötiges Umsortieren, `route_why` bleibt wie heute). Steht die gewählte
        // Route aber nicht an Position 0 der Eingabeliste (z. B. nach Geo-Filter vorn),
        // ist das trotzdem dieselbe Reihenfolge – also gilt auch hier: nichts tun.
        return None;
    }
    if pick == 0 && idx[0] != 0 {
        // Gewählt ist die erste Gruppen-Route, die aber hinten steht: Sie muss nach vorn.
        let chosen = cands.remove(pick);
        let mut out: Vec<Route> = Vec::with_capacity(routes.len());
        out.push(chosen.clone());
        for (i, r) in routes.iter().enumerate() {
            if idx.contains(&i) {
                continue;
            }
            out.push(r.clone());
        }
        out.extend(cands);
        let why = explain_first(&[chosen], 0, now, p);
        return Some((out, why, exploring));
    }
    let chosen = cands.remove(pick);
    let mut out: Vec<Route> = Vec::with_capacity(routes.len());
    out.push(chosen.clone());
    out.extend(cands);
    // Restliche Routen (außerhalb der Gruppe) in bisheriger Reihenfolge dahinter.
    let chosen_id = chosen.route_id;
    for (i, r) in routes.iter().enumerate() {
        if idx.contains(&i) || r.route_id == chosen_id && idx.contains(&i) {
            continue;
        }
        if idx.contains(&i) {
            continue;
        }
        out.push(r.clone());
    }
    let why = explain_first(&[chosen], 0, now, p);
    Some((out, why, exploring))
}

/// Kurzer Stand nach Neustart: aus den letzten 15 Minuten der Usage-Tabelle seeden
/// (Median-TTFT/-Durchsatz und Fehlerquote je Route). Einmal je Prozess, nie blockierend
/// schiefgehend – bei leerer DB einfach nichts.
pub fn ensure_seeded() {
    if SEEDED.swap(true, Ordering::SeqCst) {
        return;
    }
    let now = now_ts();
    let rows = db::q(
        "SELECT route_id, status, ttft_ms, tps FROM usage WHERE ts>=? AND route_id IS NOT NULL AND route_id>0 ORDER BY id DESC LIMIT 5000",
        &[&(now - 900.0)],
    );
    if rows.is_empty() {
        return;
    }
    /// Seed-Sammlung je Route: TTFTs, Durchsätze, gezählt, Fehler, 429er.
    type SeedBag = (Vec<f64>, Vec<f64>, f64, f64, f64);
    let mut by: HashMap<i64, SeedBag> = HashMap::new();
    for r in &rows {
        let rid = r.i64("route_id");
        let e = by.entry(rid).or_default();
        let st = r.opt_i64("status").filter(|s| *s != 0);
        let ok = st.is_some_and(|s| s < 400);
        if !ok && st.is_some() {
            e.3 += 1.0;
            if st == Some(429) {
                e.4 += 1.0;
            }
        }
        e.2 += 1.0;
        if let Some(t) = r.opt_f64("ttft_ms").filter(|v| *v > 0.0) {
            e.0.push(t);
        }
        if let Some(t) = r.opt_f64("tps").filter(|v| *v > 0.0) {
            e.1.push(t);
        }
    }
    for (rid, (ttfts, tpss, n, fails, n429)) in by {
        let mut ent = Ent { eff: n.min(1000.0), last: now, ..Ent::default() };
        ent.err = if n > 0.0 { (fails / n).clamp(0.0, 0.98) } else { 0.0 };
        ent.n429 = n429;
        ent.ewma_ttft = crate::core::stats::median(&ttfts).unwrap_or(0.0);
        ent.ewma_tps = crate::core::stats::median(&tpss).unwrap_or(0.0);
        ROUTES.put(rid, ent, now);
    }
}

/// Zustand leeren (Tests).
pub fn clear_all() {
    ROUTES.clear();
    KEYS.clear();
    SEEDED.store(false, Ordering::SeqCst);
    EXPLORE_CNT.store(0, Ordering::Relaxed);
}

/// Alle gemessenen Routen-IDs (Admin-Ansicht/Schnappschuss).
pub fn known_routes() -> Vec<i64> {
    ROUTES.keys()
}

/// Alle gemessenen Schlüssel (Admin-Ansicht/Schnappschuss).
pub fn known_keys() -> Vec<(i64, i64)> {
    KEYS.keys()
}

/// Schnappschuss der gemessenen Zustände (für Cluster-Abgleich und Admin).
pub fn snapshot_full(now: f64, p: &Params) -> Value {
    let ent_json = |e: &Ent| {
        json!({
            "ttft": e.ewma_ttft, "tps": e.ewma_tps, "err": e.err, "eff": e.eff,
            "n429": e.n429, "cool": e.cool_until, "last": e.last,
        })
    };
    let routes: Vec<Value> = known_routes()
        .iter()
        .filter_map(|id| ent_at(&ROUTES, *id, now, p.half_life).map(|e| json!({"id": id, "ent": ent_json(&e)})))
        .collect();
    let keys: Vec<Value> = known_keys()
        .iter()
        .filter_map(|(pid, kid)| key_ent_at(*pid, *kid, now, p.half_life).map(|e| json!({"provider": pid, "key": kid, "ent": ent_json(&e)})))
        .collect();
    json!({"ts": now, "routes": routes, "keys": keys})
}

/// Schnappschuss eines anderen Knotens übernehmen (nur Werte, Kühlung nie in die Vergangenheit).
pub fn apply_remote(v: &Value, now: f64, p: &Params) {
    let parse = |o: &Value| -> Ent {
        let g = |k: &str| o.get(k).and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(0.0);
        Ent {
            ewma_ttft: g("ttft").max(0.0),
            ewma_tps: g("tps").max(0.0),
            err: g("err").clamp(0.0, 1.0),
            eff: g("eff").max(0.0),
            n429: g("n429").max(0.0),
            cool_until: g("cool").max(0.0),
            last: g("last"),
            ..Ent::default()
        }
    };
    if let Some(rs) = v.get("routes").and_then(Value::as_array) {
        for r in rs {
            let Some(id) = r.get("id").and_then(Value::as_i64).filter(|i| *i > 0) else { continue };
            let Some(e) = r.get("ent") else { continue };
            let mut ent = parse(e);
            // Kühlung eines fremden Knotens wirkt nur kurz nach vorn (kein veralteter Sperrwert).
            if ent.cool_until > 0.0 && ent.cool_until < now {
                ent.cool_until = 0.0;
            }
            if ent.cool_until > now + 3600.0 {
                ent.cool_until = now + 3600.0;
            }
            apply_remote_ent(&ROUTES, id, ent, now, p);
        }
    }
    if let Some(ks) = v.get("keys").and_then(Value::as_array) {
        for r in ks {
            let (Some(pid), Some(kid)) = (r.get("provider").and_then(Value::as_i64), r.get("key").and_then(Value::as_i64)) else { continue };
            if pid <= 0 || kid < 0 {
                continue;
            }
            let Some(e) = r.get("ent") else { continue };
            let mut ent = parse(e);
            if ent.cool_until > 0.0 && ent.cool_until < now {
                ent.cool_until = 0.0;
            }
            if ent.cool_until > now + 3600.0 {
                ent.cool_until = now + 3600.0;
            }
            KEYS.update((pid, kid), now, |cur| merge_ent(cur, ent, now, p));
        }
    }
}

fn apply_remote_ent(map: &Bounded<i64, Ent>, id: i64, ent: Ent, now: f64, p: &Params) {
    map.update(id, now, |cur| merge_ent(cur, ent, now, p));
}

/// Fernen Stand mit dem eigenen mischen: Messwerte mitteln (nach Gewicht), Kühlung als Max.
fn merge_ent(cur: &mut Ent, remote: Ent, now: f64, p: &Params) {
    let (cerr, ceff, cn429) = decayed(cur, now, p.half_life);
    cur.err = cerr;
    cur.eff = ceff;
    cur.n429 = cn429;
    let w_cur = (cur.eff + 1.0).max(1.0);
    let w_rem = (remote.eff + 1.0).max(1.0);
    let mix = |a: f64, b: f64| if a > 0.0 && b > 0.0 { (a * w_cur + b * w_rem) / (w_cur + w_rem) } else { a.max(b) };
    cur.ewma_ttft = mix(cur.ewma_ttft, remote.ewma_ttft);
    cur.ewma_tps = mix(cur.ewma_tps, remote.ewma_tps);
    cur.err = (cur.err * w_cur + remote.err.clamp(0.0, 1.0) * w_rem) / (w_cur + w_rem);
    cur.eff = (cur.eff + remote.eff).min(1_000_000.0);
    cur.n429 += remote.n429;
    cur.cool_until = cur.cool_until.max(remote.cool_until);
    cur.last = cur.last.max(remote.last).max(now);
}

/// Seltene, zusammengefasste Cluster-Meldung (n höchstens alle 60 s, nur mit aktivem Cluster).
fn broadcast_if_due(now: f64) {
    if !crate::ext::v3::pg_cluster::is_active() {
        return;
    }
    let prev = LAST_BCAST.swap(now as u64, Ordering::Relaxed) as f64;
    if now - prev < 60.0 {
        return;
    }
    let snap = snapshot_full(now, &params());
    crate::ext::v3::pg_cluster::broadcast_event("adaptive_stats", &snap.to_string());
}

/// Rechenaufwand der Auswahl messen (vorher/nachher): Dauer für N Durchläufe der
/// Routen-Auswahl ohne bzw. mit adaptiver Verteilung. Für Bericht und Tests.
pub fn bench_select(routes: &[Route], costs: &HashMap<i64, f64>, p: &Params, iters: usize) -> (f64, f64) {
    let now = now_ts();
    let t0 = std::time::Instant::now();
    let mut acc = 0usize;
    for _ in 0..iters {
        // Wie heute: erste Route (Preis-Sortierung in order_routes) bleibt stehen.
        acc += routes.first().map(|r| r.route_id as usize).unwrap_or(0);
    }
    let off = t0.elapsed().as_secs_f64() * 1e6 / iters.max(1) as f64;
    let t1 = std::time::Instant::now();
    for _ in 0..iters {
        if let Some((rs, _, _)) = reorder(routes, costs, p, now) {
            acc += rs.first().map(|r| r.route_id as usize).unwrap_or(0);
        } else {
            acc += routes.first().map(|r| r.route_id as usize).unwrap_or(0);
        }
    }
    let on = t1.elapsed().as_secs_f64() * 1e6 / iters.max(1) as f64;
    let _ = acc;
    (off, on)
}

