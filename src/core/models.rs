//! Port von core.py: Modell-Auflösung (Slug, Alias, Kurzname, :nitro/:floor/:fast/:eu), Zusammenführen von Modellen,
//! Slug-Normalform und Key-/Nutzer-Freigaben (allowed_models).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::bounded::Bounded;
use crate::db::{self, Row, RowExt};

/// Varianten-Suffixe (`:nitro` …) → Sortier-Schlüssel. Geo-Suffixe (`:eu`, `:us` …) stehen separat
/// in `GEO_SUFFIXES` und setzen die Datenresidenz nur für diesen Request (siehe `resolve_model_ex`).
pub const VARIANTS: &[(&str, &str)] = &[("nitro", "throughput"), ("floor", "price"), ("fast", "latency")];

static SLUG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$").expect("regex")
});
static DATE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[-_@]?(20\d{6}|\d{4}-\d{2}-\d{2})$").expect("regex"));
static LATEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-latest$").expect("regex"));
static NON_ALNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9]").expect("regex"));

/// Vergleichsschlüssel: Datum-Suffix weg, nur [a-z0-9].
pub fn norm(s: &str) -> String {
    let lower = s.to_lowercase();
    let tail = lower.rsplit('/').next().unwrap_or("");
    let t = DATE_SUFFIX.replace(tail, "");
    let t = LATEST.replace(&t, "");
    NON_ALNUM.replace_all(&t, "").into_owned()
}

/// Slug-Normalform autor/modell; alles andere wird abgewiesen (None).
pub fn clean_slug(s: Option<&str>) -> Option<String> {
    let s = s.unwrap_or("").trim();
    let s = if let Some((a, m)) = s.split_once('/') {
        format!("{}/{}", a.to_lowercase(), m.replace('/', "-"))
    } else {
        s.to_string()
    };
    SLUG_RE.is_match(&s).then_some(s)
}

/// Signatur bleibt erhalten; intern wird jetzt `resolve_model_ex` verwendet.
pub fn resolve_model(name: &str) -> Option<(Row, Option<&'static str>)> {
    resolve_model_ex(name).map(|(r, v, _)| (r, v))
}

/// Höchstzahl Ersatzmodelle je Modell.
pub const MAX_SUBSTITUTES: usize = 3;

fn csv(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', '\n']).map(str::trim).filter(|x| !x.is_empty())
}

/// Ersatzmodelle, die der Admin für `name` hinterlegt hat und die Nutzer und Key verwenden dürfen. Ohne Einstellung leer.
/// Suffixe des Originals (`:eu`, `:nitro`) gelten auch für den Ersatz; Ersatzmodelle des Ersatzes zählen nicht.
pub fn substitutes(name: &str, user: &Row, key: &Row) -> Vec<String> {
    let Some((m, _)) = resolve_model(name) else { return Vec::new() };
    let base = peel_suffixes(name).0;
    let suffix = name.strip_prefix(base.as_str()).unwrap_or("");
    let mut out: Vec<String> = Vec::new();
    for want in csv(m.opt_str("fallback_models").unwrap_or("")).take(MAX_SUBSTITUTES) {
        let Some((sub, _)) = resolve_model(want) else { continue };
        let slug = sub.str("slug");
        // Gelöschte Modelle nicht über die unscharfe Namenssuche durch ein ähnliches ersetzen
        let exact = slug == want || csv(sub.opt_str("aliases").unwrap_or("")).any(|a| a == want);
        if exact && slug != m.str("slug") && model_rule(Some(user), slug).is_ok() && crate::core::key_state(key, Some(slug), false).0 {
            let s = format!("{slug}{suffix}");
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Eingabe des Admins prüfen und in die Speicherform bringen (None = kein Ersatzmodell).
pub fn check_substitutes(own_slug: &str, own_id: i64, raw: &str) -> Result<Option<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for want in csv(raw) {
        let Some((m, _)) = resolve_model(want).filter(|_| peel_suffixes(want).0 == want) else {
            return Err(format!("Ersatzmodell '{}' gibt es nicht", want.chars().take(80).collect::<String>()));
        };
        let slug = m.str("slug").to_string();
        if m.i64("id") == own_id || slug == own_slug {
            return Err("Ein Modell kann nicht sein eigener Ersatz sein".into());
        }
        if !out.contains(&slug) {
            out.push(slug);
        }
    }
    if out.len() > MAX_SUBSTITUTES {
        return Err(format!("Höchstens {MAX_SUBSTITUTES} Ersatzmodelle"));
    }
    Ok((!out.is_empty()).then(|| out.join(", ")))
}

/// Nach dem Umbenennen eines Modells die Verweise der anderen nachziehen.
pub fn rename_substitute(old: &str, new: &str) {
    for r in db::q("SELECT id, fallback_models f FROM models WHERE fallback_models IS NOT NULL", &[]) {
        if csv(r.str("f")).any(|x| x == old) {
            let v = csv(r.str("f")).map(|x| if x == old { new } else { x }).collect::<Vec<_>>().join(", ");
            db::ex("UPDATE models SET fallback_models=? WHERE id=?", &[&v, &r.i64("id")]);
        }
    }
}

/// Suffixe (`:nitro`, `:eu`, `:local`, …) vom Namen schälen – gestapelt erlaubt:
/// `modell:eu:nitro`, `modell:local:nitro`, `modell:nitro:local` (Reihenfolge frei).
/// Gibt (Basisname, Variante, Geo) zurück; unbekannte Suffixe bleiben Teil des Namens.
pub fn peel_suffixes(name: &str) -> (String, Option<&'static str>, Option<&'static str>) {
    let mut cur = name.to_string();
    let mut variant: Option<&'static str> = None;
    let mut geo: Option<&'static str> = None;
    while let Some((base, suf)) = cur.rsplit_once(':') {
        if base.is_empty() || suf.is_empty() {
            break;
        }
        if variant.is_none()
            && let Some((_, v)) = VARIANTS.iter().find(|(k, _)| *k == suf)
        {
            variant = Some(*v);
            cur = base.to_string();
            continue;
        }
        if geo.is_none()
            && let Some(g) = crate::core::geo::norm(suf)
        {
            geo = Some(g);
            cur = base.to_string();
            continue;
        }
        break;
    }
    (cur, variant, geo)
}

/// Wie `resolve_model`, zusätzlich die Geo aus einem Suffix `:eu`/`:us`/… (gestapelte Suffixe werden
/// in einer Schleife geschält, z. B. `:eu:nitro`; beim Geo-Doppelsuffix gewinnt das erste geschälte).
pub fn resolve_model_ex(name: &str) -> Option<(Row, Option<&'static str>, Option<&'static str>)> {
    if name.is_empty() {
        return None;
    }
    let (name, variant, geo) = peel_suffixes(name);
    if let Some(m) = db::q1("SELECT * FROM models WHERE slug=? COLLATE NOCASE AND enabled=1", &[&name]) {
        return Some((m, variant, geo));
    }
    let rows = db::q("SELECT * FROM models WHERE enabled=1", &[]);
    let lname = name.to_lowercase();
    for r in &rows {
        if let Some(al) = r.opt_str("aliases").filter(|s| !s.is_empty())
            && al.split(',').any(|a| a.trim().to_lowercase() == lname) {
                return Some((r.clone(), variant, geo));
            }
    }
    let tail: Vec<&Row> = rows
        .iter()
        .filter(|r| r.str("slug").to_lowercase().rsplit('/').next().unwrap_or("") == lname)
        .collect();
    if tail.len() == 1 {
        return Some((tail[0].clone(), variant, geo));
    }
    let n = norm(&name);
    let loose: Vec<&Row> = rows.iter().filter(|r| norm(r.str("slug")) == n).collect();
    if loose.len() == 1 {
        return Some((loose[0].clone(), variant, geo));
    }
    None
}

/// Modell src in dst aufgehen lassen: Routen, Favoriten, Statistik-Slug, Aliase umhängen; src löschen.
/// Doppelte Route (gleicher Provider + Upstream-ID bzw. Provider) wird verworfen.
pub fn merge_models(src_id: i64, dst_id: i64) -> Result<(i64, i64), String> {
    if src_id == dst_id {
        return Ok((0, 0));
    }
    let s = db::q1("SELECT * FROM models WHERE id=?", &[&src_id]);
    let d = db::q1("SELECT * FROM models WHERE id=?", &[&dst_id]);
    let (Some(s), Some(d)) = (s, d) else { return Err("Modell nicht gefunden".into()) };
    let mut moved = 0i64;
    let mut dropped = 0i64;
    for r in db::q("SELECT * FROM routes WHERE model_id=?", &[&src_id]) {
        let rid = r.i64("id");
        let exact = db::q1(
            "SELECT 1 FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?",
            &[&dst_id, &r.i64("provider_id"), &r.str("upstream_model")],
        )
        .is_some();
        let by_provider = !exact && db::q1("SELECT 1 FROM routes WHERE model_id=? AND provider_id=?", &[&dst_id, &r.i64("provider_id")]).is_some();
        if exact || by_provider {
            db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
            dropped += 1;
        } else {
            db::ex("UPDATE routes SET model_id=? WHERE id=?", &[&dst_id, &rid]);
            moved += 1;
        }
    }
    db::ex(
        "INSERT OR IGNORE INTO favorites(user_id, model_id) SELECT user_id, ? FROM favorites WHERE model_id=?",
        &[&dst_id, &src_id],
    );
    db::ex("UPDATE usage SET model=? WHERE model=?", &[&d.str("slug"), &s.str("slug")]);
    db::ex("UPDATE batch_items SET model=? WHERE model=?", &[&d.str("slug"), &s.str("slug")]);
    let mut al: BTreeSet<String> = split_aliases(d.opt_str("aliases"));
    al.extend(split_aliases(s.opt_str("aliases")));
    al.insert(s.str("slug").to_string()); // alter Slug bleibt als Alias gültig
    al.remove(d.str("slug"));
    let joined = al.into_iter().collect::<Vec<_>>().join(",");
    let joined: Option<String> = if joined.is_empty() { None } else { Some(joined) };
    db::ex(
        "UPDATE models SET aliases=?, enabled=MAX(enabled, ?) WHERE id=?",
        &[&joined, &s.i64("enabled"), &dst_id],
    );
    if s.opt_f64("aa_intel").is_some() && d.opt_f64("aa_intel").is_none() {
        db::ex(
            "UPDATE models SET aa_intel=?, aa_coding=?, aa_agentic=?, aa_slug=?, aa_name=?, aa_updated=? WHERE id=?",
            &[
                &s.opt_f64("aa_intel"),
                &s.opt_f64("aa_coding"),
                &s.opt_f64("aa_agentic"),
                &s.opt_str("aa_slug"),
                &s.opt_str("aa_name"),
                &s.opt_f64("aa_updated"),
                &dst_id,
            ],
        );
    }
    db::ex("DELETE FROM models WHERE id=?", &[&src_id]);
    Ok((moved, dropped))
}

/// CLI `merge-models <alt>=<ziel> …`: doppelte Modelle zusammenführen (wie der Admin-Knopf; alter Slug bleibt Alias).
pub fn merge_cli(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| !a.contains('=')) {
        eprintln!("usage: merge-models <alter-slug>=<ziel-slug> [...]");
        return 2;
    }
    let cfg = crate::config::get();
    if let Err(e) = db::init(&cfg.db_path).and_then(|_| db::init_db().map_err(|e| e.to_string())) {
        eprintln!("DB: {e}");
        return 1;
    }
    let mut rc = 0;
    for a in args {
        let (src, dst) = a.split_once('=').unwrap_or_default();
        let s = db::q1("SELECT id FROM models WHERE slug=?", &[&src.trim()]);
        let d = db::q1("SELECT id FROM models WHERE slug=?", &[&dst.trim()]);
        let (Some(s), Some(d)) = (s, d) else {
            eprintln!("{a}: Modell nicht gefunden");
            rc = 1;
            continue;
        };
        match merge_models(s.i64("id"), d.i64("id")) {
            Ok((moved, dropped)) => {
                db::audit("model_merge", serde_json::json!({"from": src, "into": dst, "moved": moved, "dropped": dropped, "via": "cli"}), None);
                println!("{src} → {dst}: {moved} Routen übernommen, {dropped} doppelte verworfen");
            }
            Err(e) => {
                eprintln!("{a}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

fn split_aliases(s: Option<&str>) -> BTreeSet<String> {
    s.unwrap_or("").split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect()
}

/// Erlaubte Modell-Slugs des Nutzers (None = alle) – reine Nutzer-Freigabeliste, OHNE Abteilung/Sperren.
/// Nur noch für die Admin-Anzeige und als Baustein der zentralen Auswertung (`model_rule`) verwenden;
/// Eingangs-Prüfungen laufen über `model_rule`, Listen über `permitted_filter`.
pub fn allowed_models(user: Option<&Row>) -> Option<Vec<String>> {
    parse_list(user?.opt_str("allowed_models").filter(|s| !s.is_empty()))
}

/// JSON-Liste aus einer Spalte (leer/ungültig → None).
fn parse_list(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw?;
    match serde_json::from_str::<Value>(raw).ok()? {
        Value::Array(a) if !a.is_empty() => Some(a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()),
        _ => None,
    }
}

/// Muster-Liste aus einer Spalte (JSON-Array von Strings).
fn pattern_list(raw: Option<&str>) -> Vec<String> {
    parse_list(raw).unwrap_or_default()
}

/// Ein Muster passt auf einen Slug: exakter Slug oder Präfix mit `*` am Ende (z. B. `anthropic/*`, `openai/gpt-5*`),
/// case-insensitive. Der Slug wird vorher über die Slug-Normalform (`clean_slug`) gebracht.
pub fn pattern_matches(pat: &str, slug: &str) -> bool {
    let p = pat.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    let s = clean_slug(Some(slug)).unwrap_or_else(|| slug.trim().to_lowercase());
    if let Some(prefix) = p.strip_suffix('*') {
        s.to_lowercase().starts_with(prefix)
    } else {
        s.to_lowercase() == p
    }
}

/// Muster eingeben: Freigabeliste (None = keine Einschränkung) + Sperrliste eines Nutzers/Abteilung.
#[derive(Clone, Default)]
pub struct RuleSet {
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

/// Alle Modell-Regeln eines Nutzers: Nutzer-Spalten + Abteilung + Ober-Abteilungen (mit Namen für Meldungen).
#[derive(Clone)]
pub struct UserRules {
    pub user_allow: Vec<String>,
    pub user_block: Vec<String>,
    /// (Abteilungs-ID, -Name, Freigabe, Sperre) je Ebene, nächste zuerst.
    pub depts: Vec<(i64, String, Vec<String>, Vec<String>)>,
}

static RULE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Regel-Cache ungültig machen (nach Speichern von Modell-Regeln).
pub fn invalidate_rule_cache() {
    RULE_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

#[derive(Clone)]
struct RuleEntry {
    generation: u64,
    rules: std::sync::Arc<UserRules>,
}

static RULE_CACHE: LazyLock<Bounded<i64, RuleEntry>> = LazyLock::new(|| Bounded::new(50_000));

/// Regeln des Nutzers. Nutzer-Spalten (`allowed_models`/`blocked_models`) kommen aus der übergebenen
/// (bei API-Eingängen frisch geladenen) Zeile; der Abteilungs-Teil wird 60 s gecacht und per
/// `invalidate_rule_cache` sofort ungültig (Speichern von Abteilungs-Regeln ruft das auf).
pub fn user_rules(user: Option<&Row>) -> Option<UserRules> {
    let user = user?;
    let uid = user.i64("id");
    let user_allow = pattern_list(user.opt_str("allowed_models").filter(|s| !s.is_empty()));
    let user_block = pattern_list(user.opt_str("blocked_models").filter(|s| !s.is_empty()));
    let generation = RULE_GEN.load(std::sync::atomic::Ordering::Acquire);
    let now = db::now();
    let depts: Vec<(i64, String, Vec<String>, Vec<String>)> = if uid != 0 {
        if let Some(e) = RULE_CACHE.fresh(&uid, 60.0, now).filter(|e| e.generation == generation) {
            e.rules.depts.clone()
        } else {
            let mut v: Vec<(i64, String, Vec<String>, Vec<String>)> = Vec::new();
            if let Some(d0) = crate::ext::org::model::user_dept_cached(uid) {
                for did in crate::ext::org::model::ancestors(d0) {
                    if let Some(d) = crate::ext::org::model::get(did) {
                        v.push((
                            did,
                            d.str("name").to_string(),
                            pattern_list(d.opt_str("allowed_models").filter(|s| !s.is_empty())),
                            pattern_list(d.opt_str("blocked_models").filter(|s| !s.is_empty())),
                        ));
                    }
                }
            }
            let rules = std::sync::Arc::new(UserRules { user_allow: Vec::new(), user_block: Vec::new(), depts: v.clone() });
            RULE_CACHE.put(uid, RuleEntry { generation, rules }, now);
            v
        }
    } else {
        Vec::new()
    };
    Some(UserRules { user_allow, user_block, depts })
}

/// Ablehnungs-Grund einer Modell-Regel (Status immer 403 im Aufrufer).
#[derive(Clone, Debug)]
pub struct Deny {
    pub message: String,
}

impl Deny {
    fn blocked(slug: &str, dept_name: Option<&str>) -> Deny {
        Deny {
            message: match dept_name {
                Some(n) => format!("Modell '{slug}' ist für deine Abteilung ({n}) gesperrt"),
                None => format!("Modell '{slug}' ist für deinen Account gesperrt"),
            },
        }
    }
    fn not_allowed(slug: &str, dept_name: Option<&str>) -> Deny {
        Deny {
            message: match dept_name {
                Some(n) => format!("Modell '{slug}' ist für deine Abteilung ({n}) nicht freigegeben"),
                None => format!("Modell '{slug}' ist für deinen Account nicht freigegeben"),
            },
        }
    }
}

/// Zentrale Modell-Regel: darf `user` Modell `slug` nutzen?
/// Gesperrt, wenn ein Sperrmuster des Nutzers, seiner Abteilung oder einer Ober-Abteilung passt;
/// gibt es Freigabelisten (Nutzer, Abteilung, Ober-Abteilungen), muss das Modell JEDE nicht-leere
/// Liste erfüllen (Schnittmenge). Öffentlich (user=None) → immer erlaubt.
pub fn model_rule(user: Option<&Row>, slug: &str) -> Result<(), Deny> {
    // Eigener Endpoint: Modell-Freigabe gilt für jeden Request über ihn (auch ohne Nutzer-Regeln).
    if let Some(ep) = crate::core::endpoints::current()
        && let Some(message) = ep.model_denied(slug)
    {
        return Err(Deny { message });
    }
    let Some(u) = user else { return Ok(()) };
    let rules = user_rules(Some(u)).ok_or_else(|| Deny::not_allowed(slug, None))?;
    let s = clean_slug(Some(slug)).unwrap_or_default();
    let s = if s.is_empty() { slug.trim() } else { &s };
    if rules.user_block.iter().any(|p| pattern_matches(p, s)) {
        return Err(Deny::blocked(slug, None));
    }
    for (_id, name, _allow, block) in &rules.depts {
        if block.iter().any(|p| pattern_matches(p, s)) {
            return Err(Deny::blocked(slug, Some(name)));
        }
    }
    if !rules.user_allow.is_empty() && !rules.user_allow.iter().any(|p| pattern_matches(p, s)) {
        return Err(Deny::not_allowed(slug, None));
    }
    for (_id, name, allow, _block) in &rules.depts {
        if !allow.is_empty() && !allow.iter().any(|p| pattern_matches(p, s)) {
            return Err(Deny::not_allowed(slug, Some(name)));
        }
    }
    Ok(())
}

/// Filter für Listen: true = Modell für den Nutzer sichtbar/erlaubt.
pub fn permitted_filter(user: Option<&Row>) -> impl Fn(&str) -> bool + use<> {
    let rules = user_rules(user);
    let ep = crate::core::endpoints::current();
    move |slug: &str| {
        if let Some(e) = &ep
            && !e.allows_model(slug)
        {
            return false;
        }
        let Some(r) = &rules else { return true };
        let s = clean_slug(Some(slug));
        let s = s.as_deref().unwrap_or(slug);
        if r.user_block.iter().any(|p| pattern_matches(p, s)) {
            return false;
        }
        if r.depts.iter().any(|(_, _, _, b)| b.iter().any(|p| pattern_matches(p, s))) {
            return false;
        }
        if !r.user_allow.is_empty() && !r.user_allow.iter().any(|p| pattern_matches(p, s)) {
            return false;
        }
        if r.depts.iter().any(|(_, _, a, _)| !a.is_empty() && !a.iter().any(|p| pattern_matches(p, s))) {
            return false;
        }
        true
    }
}

/// Erlaubte Service-Tiers des Nutzers, geschnitten mit den Abteilungs-Tiers aller Ebenen
/// (bestehende Admin-Ausnahme in `tiers::allowed_for` bleibt: Admins bekommen alle Tiers,
/// Abteilungs-Tiers schneiden danach – Ausnahme bleibt für Tiers beibehalten, s. Task).
pub fn allowed_tiers_for(user: Option<&Row>) -> BTreeSet<String> {
    let mut set = crate::tiers::allowed_for(user);
    let Some(u) = user else { return set };
    let uid = u.i64("id");
    // Abteilungs-Tiers je Ebene: nicht-leere Liste schränkt ein (Standard immer erlaubt).
    let mut dept_tiers: Option<BTreeSet<String>> = None;
    if let Some(d0) = crate::ext::org::model::user_dept_cached(uid) {
        for did in crate::ext::org::model::ancestors(d0) {
            if let Some(d) = crate::ext::org::model::get(did) {
                let list = pattern_list(d.opt_str("allowed_tiers").filter(|s| !s.is_empty()));
                if list.is_empty() {
                    continue;
                }
                let s: BTreeSet<String> = list.iter().map(|t| t.to_lowercase()).collect();
                dept_tiers = Some(match dept_tiers {
                    None => s,
                    Some(prev) => prev.intersection(&s).cloned().collect(),
                });
            }
        }
    }
    if let Some(dt) = dept_tiers {
        // Admin-Ausnahme beibehalten: Admins werden nicht durch Abteilungs-Tiers beschnitten.
        if u.str("role") != "admin" {
            set = set.intersection(&dt).cloned().collect();
        }
    }
    set.insert("standard".into());
    set
}

/// Mustertext parsen: eins pro Zeile (oder Komma), Leerzeilen ignoriert. Validierung in `validate_patterns`.
pub fn parse_patterns(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.replace(',', "\n").lines() {
        let t = line.trim();
        if !t.is_empty() && !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// Muster validieren: max. 500, je ≤ 200 Zeichen, nur Slug-Zeichen + `*` am Ende.
/// Gibt normalisierte Muster (klein geschrieben, Slug-Normalform wo möglich) oder Fehlermeldung zurück.
pub fn validate_patterns(list: &[String]) -> Result<Vec<String>, String> {
    if list.len() > 500 {
        return Err("Zu viele Muster (höchstens 500)".into());
    }
    let mut out: Vec<String> = Vec::new();
    for p in list {
        let t = p.trim().to_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > 200 {
            return Err(format!("Muster zu lang (höchstens 200 Zeichen): {t:.40}…"));
        }
        let (base, star) = match t.strip_suffix('*') {
            Some(b) => (b, true),
            None => (t.as_str(), false),
        };
        if star && base.contains('*') {
            return Err(format!("Ungültiges Muster '{t}' – '*' nur am Ende"));
        }
        if base.is_empty() {
            if star {
                // "*" allein ist zulässig (alles)
                if !out.contains(&t) { out.push("*".into()); }
                continue;
            }
            continue;
        }
        // Slug-Zeichen: a–z 0–9 . _ - und ein '/' (Autor/Modell); ':' in Modellteilen erlaubt (Variants)
        let ok_chars = base.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':'));
        if !ok_chars {
            return Err(format!("Ungültiges Muster '{t}' – nur Slug-Zeichen und '*' am Ende"));
        }
        if base.starts_with('/') || base.contains("//") || (!star && base.ends_with('/')) {
            return Err(format!("Ungültiges Muster '{t}'"));
        }
        // Mit Slug-Normalform normalisieren, wo es ein gültiger Slug ist (exakte Muster).
        let norm = if star {
            // Präfix-Muster: Autor klein (wie clean_slug), Rest unverändert klein
            match base.split_once('/') {
                Some((a, m)) => format!("{}/{}", a.to_lowercase(), m.replace('/', "-")),
                None => base.to_string(),
            }
        } else {
            clean_slug(Some(base)).unwrap_or_else(|| base.to_string())
        };
        let full = if star { format!("{norm}*") } else { norm };
        if !out.contains(&full) {
            out.push(full);
        }
    }
    Ok(out)
}

/// JSON für eine Muster-Liste (None bei leer).
pub fn patterns_json(list: &[String]) -> Option<String> {
    if list.is_empty() { None } else { Some(serde_json::json!(list).to_string()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match() {
        assert!(pattern_matches("anthropic/*", "anthropic/claude-4"));
        assert!(pattern_matches("openai/gpt-5*", "openai/gpt-5-mini"));
        assert!(pattern_matches("OpenAI/GPT-X", "openai/gpt-x"));
        assert!(!pattern_matches("openai/gpt-x", "openai/gpt-y"));
        assert!(pattern_matches("*", "a/b"));
        assert!(!pattern_matches("", "a/b"));
    }

    #[test]
    fn validate_ok_and_bad() {
        assert_eq!(validate_patterns(&["anthropic/*".into()]).unwrap(), vec!["anthropic/*"]);
        assert_eq!(validate_patterns(&["OpenAI/GPT-X".into()]).unwrap(), vec!["openai/gpt-x"]);
        assert!(validate_patterns(&["bad line!!".into()]).is_err());
        assert!(validate_patterns(&["a*b".into()]).is_err());
        assert!(validate_patterns(&vec!["a/b".to_string(); 501]).is_err());
        assert!(validate_patterns(&["x".repeat(201)]).is_err());
        assert_eq!(parse_patterns("a/b\nc/d\n\n a/b "), vec!["a/b", "c/d"]);
    }
}
