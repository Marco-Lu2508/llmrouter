//! Laufende Vertex-Preise aus der Cloud-Billing-API (kostenlos, kein Modell-Aufruf).
//!
//! - Darf der Service-Account das Abrechnungskonto des Projekts lesen (Rolle „Billing Account Viewer“), gelten die
//!   **Vertragspreise** dieses Kontos samt ausgehandeltem Rabatt. Sonst die öffentlichen Listenpreise.
//! - Google kennt dort keine Modell-IDs, nur Bezeichnungen wie „Gemini Helium Global Text Output - Online Predictions“.
//!   Gewertet wird nur, was nach dem Modellnamen ausschließlich aus bekannten Wörtern besteht. Batch, Flex, Priority,
//!   Tuning und fremde Varianten fallen damit von selbst heraus.
//! - Im Zweifel der höhere Preis (Audio statt Text, erste statt letzter Mengenstufe): Der Betreiber zahlt nie drauf.
//! - Was fehlt oder unplausibel ist, kommt aus der eingebauten Tabelle. Fällt die API aus, gilt der letzte Stand.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use futures::StreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Entry, available, bearer, is_sa, region_of_base, scaled, table, warm};
use crate::bedrock::UrlMap;
use crate::db::{self, Row, RowExt};

const API: &str = "https://cloudbilling.googleapis.com";
/// Dienst „Vertex AI“ in der öffentlichen Preisliste.
const VERTEX_SERVICE: &str = "C7E2-9256-1C43";
/// So lange gilt ein Abruf.
const FRESH_S: f64 = 6.0 * 3600.0;

/// Preise eines Modells in $/1M.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Rates {
    pub pin: f64,
    pub pout: f64,
    pub cr: Option<f64>,
    pub cw: Option<f64>,
    /// Langkontext: (ab Prompt-Tokens >, in, out, cache_read, cache_write). `Some(None)` = laut Google gleicher Preis.
    pub long: Option<Option<super::Long>>,
}

/// Gespeicherter Stand eines Anbieters (`providers.price_feed`), je Upstream-ID.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Feed {
    pub at: f64,
    /// Preise stammen vom eigenen Abrechnungskonto
    pub contract: bool,
    pub list: BTreeMap<String, Rates>,
    pub own: BTreeMap<String, Rates>,
    /// Warum der letzte Abruf nicht ging
    pub err: Option<String>,
}

pub fn feed_of(p: &Row) -> Feed {
    p.opt_str("price_feed").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
}

/// Tabellenpreis (schon auf die Region umgerechnet) durch den laufenden Preis ersetzen. Mit eigenem Rabatt des Admins
/// zählt Listenpreis minus Rabatt, sonst der Vertragspreis.
pub fn apply(en: Entry, feed: &Feed, discount_pct: Option<f64>) -> Entry {
    let live = if discount_pct.is_some() { &feed.list } else { &feed.own };
    let en = match live.get(en.up) {
        Some(r) => {
            // Ohne eigene Langkontext-Angabe gilt die der Tabelle, aber nie weniger als der Grundpreis.
            let long = match r.long {
                Some(l) => l,
                None => en.long.map(|(t, a, b, c, d)| (t, a.max(r.pin), b.max(r.pout), c, d)),
            };
            Entry { pin: r.pin, pout: r.pout, cache_read: r.cr.or(en.cache_read), cache_write: r.cw.or(en.cache_write), long, ..en }
        }
        None => en,
    };
    match discount_pct {
        Some(d) => times(&en, 1.0 - d / 100.0),
        None => en,
    }
}

fn times(en: &Entry, f: f64) -> Entry {
    let m = |v: Option<f64>| v.map(|x| x * f);
    Entry {
        pin: en.pin * f,
        pout: en.pout * f,
        cache_read: m(en.cache_read),
        cache_write: m(en.cache_write),
        long: en.long.map(|(t, a, b, c, d)| (t, a * f, b * f, m(c), m(d))),
        ..*en
    }
}

/// Kleinbuchstaben, alles andere als Buchstaben und Ziffern wird zu einem Leerzeichen.
fn norm(s: &str) -> String {
    s.to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// So heißt das Modell in der Preisliste.
fn sku_name(up: &str) -> String {
    match up {
        "google/gemini-3.1-pro-preview" => "gemini 3 0 pro 3 1 pro 3 pro image".into(),
        "google/gemini-3-flash-preview" => "gemini 3 flash".into(),
        "xai/grok-4.20-reasoning" => "grok v4 20 reasoning maas".into(),
        "deepseek-ai/deepseek-v4.1-flash-1017-maas" => "deepseek v4 1 1017".into(),
        "meta/llama-4-maverick-17b-128e-instruct-maas" => "llama 4 maverick".into(),
        "meta/llama-4-scout-17b-16e-instruct-maas" => "llama 4 scout".into(),
        _ => norm(up.rsplit('/').next().unwrap_or(up).trim_end_matches("-maas")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    In,
    Out,
    Read,
    Write,
}

/// Was ein Eintrag der Preisliste für dieses Modell in dieser Region bepreist → (Art, ab Prompt-Token).
fn classify(desc: &str, name: &str, region: &str) -> Option<(Kind, i64)> {
    static CTX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"context window size (?:from )?(\d+)(?: to \d+)? tokens").expect("Regex"));
    static ZONE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:us|europe|asia|australia|northamerica|southamerica|me|africa) (?:north|south|east|west|central)[a-z]*\d+\b").expect("Regex"));
    let d = norm(desc);
    let d = d.strip_prefix("cloud vertex ai model garden model as a service ").unwrap_or(&d);
    let d = d.strip_prefix("openai ").unwrap_or(d);
    let mut rest = d.strip_prefix(name)?.strip_prefix(' ')?.replace("ttl 300 seconds", "");
    let mut from = 0;
    if let Some(c) = CTX.captures(&rest) {
        from = c[1].parse().ok()?;
        rest = CTX.replace(&rest, "").into_owned();
    }
    let mut zones: Vec<String> = ZONE.find_iter(&rest).map(|m| m.as_str().to_string()).collect();
    rest = ZONE.replace_all(&rest, "").into_owned();
    let (mut out, mut cache, mut write, mut media) = (false, false, false, Vec::new());
    for w in rest.split_whitespace() {
        match w {
            "global" | "regional" | "us" | "eu" => zones.push(w.into()),
            "text" | "image" | "video" | "audio" | "multimodal" => media.push(w),
            "output" => out = true,
            "caching" | "cache" | "cached" => cache = true,
            "write" => write = true,
            "long" => from = from.max(200_001),
            "input" | "read" | "online" | "predictions" | "prediction" | "token" | "tokens" => {}
            _ => return None,
        }
    }
    // „… Flash Lite Image Global Text Input“ ist ein anderes Modell; Bildausgabe rechnet der Router getrennt ab.
    if media.len() > 1 || (out && media.first().is_some_and(|m| *m != "text")) {
        return None;
    }
    let here = norm(region);
    let fits = zones.is_empty() || zones.iter().any(|z| *z == here || (z == "regional" && region != "global"));
    if !fits {
        return None;
    }
    let kind = match (out, cache, write) {
        (true, false, _) => Kind::Out,
        (false, true, true) => Kind::Write,
        (false, true, false) => Kind::Read,
        (false, false, _) => Kind::In,
        _ => return None,
    };
    Some((kind, from))
}

/// Einzelpreise zu einem Modell zusammensetzen; ohne Input- und Output-Preis nichts.
fn assemble(parts: &[(Kind, i64, f64)], en: &Entry) -> Option<Rates> {
    let top = |k: Kind, long: bool| parts.iter().filter(|p| p.0 == k && (p.1 > 0) == long).map(|p| p.2).reduce(f64::max);
    let (pin, pout) = (top(Kind::In, false)?, top(Kind::Out, false)?);
    let (cr, cw) = (top(Kind::Read, false), top(Kind::Write, false));
    let long = match (top(Kind::In, true), top(Kind::Out, true)) {
        (Some(a), Some(b)) => {
            let (c, d) = (top(Kind::Read, true), top(Kind::Write, true));
            let same = a == pin && b == pout && c.is_none_or(|c| Some(c) == cr) && d.is_none_or(|d| Some(d) == cw);
            let from = parts.iter().filter(|p| p.1 > 0).map(|p| p.1 - 1).min().unwrap_or(200_000);
            Some((!same).then(|| (en.long.map_or(from, |l| l.0.min(from)), a, b, c, d)))
        }
        _ => None,
    };
    Some(Rates { pin, pout, cr, cw, long })
}

/// Weicht der Listenpreis um mehr als das Vierfache von der Tabelle ab, ist eher die Zuordnung oder Einheit falsch.
fn plausible(r: &Rates, en: &Entry) -> bool {
    [(r.pin, en.pin), (r.pout, en.pout)].iter().all(|(a, b)| *a > 0.0 && a.is_finite() && (a / b) < 4.0 && (b / a) < 4.0)
}

/// Betrag aus `{units, nanos}`.
fn money(v: Option<&Value>) -> f64 {
    let Some(v) = v else { return 0.0 };
    let units = v.get("units").and_then(|u| u.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| u.as_f64())).unwrap_or(0.0);
    units + v.get("nanos").and_then(Value::as_f64).unwrap_or(0.0) / 1e9
}

/// Konto-Preis → (Liste, Vertrag) in $/1M. Ein Vertragspreis von 0 ist eine Aktion auf Zeit: dann zählt die Liste.
fn account_price(v: &Value) -> Option<(f64, f64)> {
    if v.get("currencyCode").and_then(Value::as_str) != Some("USD") {
        return None;
    }
    let rate = v.get("rate")?;
    let per = rate.pointer("/unitInfo/unitQuantity/value").and_then(|q| q.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| q.as_f64())).filter(|q| *q > 0.0)?;
    let tiers = rate.get("tiers")?.as_array()?;
    let top = |k: &str| tiers.iter().map(|t| money(t.get(k)) / per * 1e6).fold(0.0, f64::max);
    let list = top("listPrice");
    let own = top("contractPrice");
    (list > 0.0).then_some((list, if own > 0.0 { own } else { list }))
}

/// Öffentlicher Listenpreis in $/1M. Google kürzt dort auf ganze Nano-Dollar je Token, also um bis zu 0,001 $/1M.
fn public_price(sku: &Value) -> Option<f64> {
    let pe = sku.get("pricingInfo")?.as_array()?.last()?.get("pricingExpression")?;
    if pe.get("usageUnit").and_then(Value::as_str) != Some("count") {
        return None;
    }
    let top = pe.get("tieredRates")?.as_array()?.iter().map(|t| money(t.get("unitPrice")) * 1e6).fold(0.0, f64::max);
    (top > 0.0).then_some(top)
}

/// Gekürzter Listenpreis → Tabellenwert, wenn er dazu passt.
fn unrounded(r: Rates, en: &Entry) -> Rates {
    let fix = |x: f64, t: Option<f64>| t.filter(|t| (t - x).abs() < 0.001_001).unwrap_or(x);
    Rates { pin: fix(r.pin, Some(en.pin)), pout: fix(r.pout, Some(en.pout)), cr: r.cr.map(|x| fix(x, en.cache_read)), cw: r.cw.map(|x| fix(x, en.cache_write)), ..r }
}

struct Api<'a> {
    client: &'a reqwest::Client,
    map: UrlMap<'a>,
    token: String,
}

impl Api<'_> {
    async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, String> {
        let mut u = url::Url::parse(&format!("{API}/{path}")).map_err(|e| e.to_string())?;
        u.query_pairs_mut().extend_pairs(query);
        let mut waits = [1u64, 8].into_iter();
        loop {
            let r = self.client.get((self.map)(u.as_str())).bearer_auth(&self.token).timeout(Duration::from_secs(60)).send().await;
            let st = r.as_ref().map_or(0, |r| r.status().as_u16());
            // Überlast und Aussetzer: bei Hunderten Einzelpreisen kommt das vor.
            if (st == 0 || st == 429 || st >= 500) && let Some(s) = waits.next() {
                tokio::time::sleep(Duration::from_secs(s)).await;
                continue;
            }
            let r = r.map_err(|e| e.without_url().to_string())?;
            let b = crate::proxy::util::read_limited(r, 48 * 1024 * 1024).await.map_err(|_| "Antwort zu groß oder abgebrochen".to_string())?;
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            if st == 200 {
                return Ok(v);
            }
            let msg: String = v.pointer("/error/message").and_then(Value::as_str).unwrap_or("").chars().take(200).collect();
            return Err(format!("HTTP {st} {msg}").trim().to_string());
        }
    }

    /// Alle Seiten einer Liste.
    async fn all(&self, path: &str, key: &str, query: &[(&str, &str)]) -> Result<Vec<Value>, String> {
        let (mut out, mut page) = (Vec::new(), String::new());
        for _ in 0..40 {
            let mut q = query.to_vec();
            q.push(("pageSize", "5000"));
            if !page.is_empty() {
                q.push(("pageToken", &page));
            }
            let mut v = self.get(path, &q).await?;
            if let Some(Value::Array(a)) = v.get_mut(key).map(Value::take) {
                out.extend(a);
            }
            page = v.get("nextPageToken").and_then(Value::as_str).unwrap_or("").to_string();
            if page.is_empty() {
                break;
            }
        }
        Ok(out)
    }
}

/// Tabellenmodelle dieser Region mit ihrem Namen in der Preisliste.
fn wanted(region: &str) -> Vec<(Entry, String)> {
    table().iter().filter(|e| available(e.slug, region)).map(|e| (scaled(e, region != "global"), sku_name(e.up))).collect()
}

/// Preise des Abrechnungskontos → (Liste, Vertrag) je Upstream-ID.
async fn from_account(api: &Api<'_>, project: &str, region: &str) -> Result<(BTreeMap<String, Rates>, BTreeMap<String, Rates>), String> {
    let info = api.get(&format!("v1/projects/{project}/billingInfo"), &[]).await?;
    let acc = info.get("billingAccountName").and_then(Value::as_str).filter(|a| a.starts_with("billingAccounts/") && !a.contains("..")).ok_or("kein Abrechnungskonto")?.to_string();
    let want = wanted(region);
    let mut skus: Vec<(usize, Kind, i64, String)> = Vec::new();
    for s in api.all(&format!("v1beta/{acc}/services"), "billingAccountServices", &[]).await? {
        // Partner-Modelle stehen dort als eigene Dienste („Claude Opus 5.6“, „Muse Ember“).
        let n = norm(s.get("displayName").and_then(Value::as_str).unwrap_or(""));
        let ours = n == "vertex ai" || (n.contains(' ') && want.iter().any(|(_, w)| w.replace("v4 20", "4 20").starts_with(&n)));
        let Some(name) = s.get("name").and_then(Value::as_str).filter(|_| ours) else { continue };
        let filter = format!("billing_account_service=\"{name}\"");
        for k in api.all(&format!("v1beta/{acc}/skus"), "billingAccountSkus", &[("filter", &filter)]).await? {
            let (Some(id), Some(d)) = (k.get("name").and_then(Value::as_str), k.get("displayName").and_then(Value::as_str)) else { continue };
            for (i, (_, w)) in want.iter().enumerate() {
                if let Some((kind, from)) = classify(d, w, region) {
                    skus.push((i, kind, from, id.to_string()));
                }
            }
        }
    }
    if skus.is_empty() {
        return Err("keine passenden Preise im Abrechnungskonto".into());
    }
    let got: Vec<_> = futures::stream::iter(skus)
        .map(|(i, kind, from, id)| async move {
            let v = api.get(&format!("v1beta/{id}/price"), &[("currencyCode", "USD")]).await;
            (i, kind, from, v.ok().as_ref().and_then(account_price))
        })
        .buffer_unordered(6)
        .collect()
        .await;
    let (mut list, mut own) = (BTreeMap::new(), BTreeMap::new());
    for (i, (en, _)) in want.iter().enumerate() {
        let mine: Vec<_> = got.iter().filter(|g| g.0 == i).collect();
        // Ein fehlender Einzelpreis machte das Modell zu billig: dann lieber den alten Stand behalten.
        if mine.iter().any(|g| g.3.is_none()) {
            continue;
        }
        let side = |f: fn((f64, f64)) -> f64| assemble(&mine.iter().filter_map(|g| g.3.map(|p| (g.1, g.2, f(p)))).collect::<Vec<_>>(), en);
        if let (Some(l), Some(o)) = (side(|p| p.0), side(|p| p.1)) {
            if plausible(&l, en) {
                list.insert(en.up.to_string(), l);
                own.insert(en.up.to_string(), o);
            } else {
                tracing::warn!("Vertex-Preis für {} unplausibel ({} / {}), eingebaute Preise gelten weiter", en.up, l.pin, l.pout);
            }
        }
    }
    Ok((list, own))
}

/// Öffentliche Listenpreise. Partner-Modelle mit eigenem Dienst fehlen dort.
async fn from_public(api: &Api<'_>, region: &str) -> Result<BTreeMap<String, Rates>, String> {
    let want = wanted(region);
    let mut parts: Vec<Vec<(Kind, i64, f64)>> = vec![Vec::new(); want.len()];
    for k in api.all(&format!("v1/services/{VERTEX_SERVICE}/skus"), "skus", &[("currencyCode", "USD")]).await? {
        let Some(d) = k.get("description").and_then(Value::as_str) else { continue };
        for (i, (_, w)) in want.iter().enumerate() {
            if let (Some((kind, from)), Some(p)) = (classify(d, w, region), public_price(&k)) {
                parts[i].push((kind, from, p));
            }
        }
    }
    Ok(want.iter().zip(&parts).filter_map(|((en, _), p)| assemble(p, en).filter(|r| plausible(r, en)).map(|r| (en.up.to_string(), unrounded(r, en)))).collect())
}

/// Abruf und Abgleich im Hintergrund: Mit Abrechnungskonto sind es Hunderte Einzelpreise, das dauert ein bis zwei Minuten.
pub fn refresh_soon(client: &reqwest::Client) {
    let client = client.clone();
    tokio::spawn(async move {
        refresh(&client, true).await;
        super::sync();
        crate::proxy::models::invalidate();
        crate::pages::cache::invalidate();
    });
}

/// Preise aller Vertex-Anbieter abrufen, deren Stand älter als sechs Stunden ist (`force` = alle).
pub async fn refresh(client: &reqwest::Client, force: bool) {
    refresh_via(client, force, &|u: &str| u.to_string()).await;
}

/// Wie `refresh`, mit URL-Umschreiber für Tests.
pub async fn refresh_via(client: &reqwest::Client, force: bool, map: UrlMap<'_>) {
    for p in db::q("SELECT * FROM providers WHERE enabled=1 AND via_id IS NULL AND (type='vertex' OR base_url LIKE '%aiplatform%')", &[]) {
        let mut feed = feed_of(&p);
        let now = crate::core::now_ts();
        let key = crate::security::decrypt(p.opt_str("api_key_enc"));
        if (!force && now - feed.at < FRESH_S) || !is_sa(&key) {
            continue;
        }
        let base = p.str("base_url");
        let Some(project) = base.split("/projects/").nth(1).and_then(|r| r.split('/').next()).filter(|s| !s.is_empty()) else { continue };
        let region = region_of_base(base).unwrap_or_else(|| "global".into());
        warm(p.opt_str("api_key_enc")).await;
        feed.err = match bearer(&key) {
            Err(e) => Some(e),
            Ok(token) => {
                let api = Api { client, map, token };
                match from_account(&api, project, &region).await {
                    Ok((list, own)) => {
                        // Ausgelassene Modelle behalten ihren letzten Preis, solange er vom selben Konto stammt.
                        if !feed.contract {
                            feed.own.clear();
                        }
                        feed.list.extend(list);
                        feed.own.extend(own);
                        (feed.at, feed.contract) = (now, true);
                        None
                    }
                    // Vertragspreise hatten wir schon: bei einer Störung nicht auf Listenpreise springen.
                    Err(e) if feed.contract && !e.starts_with("HTTP 403") => Some(e),
                    Err(e) => match from_public(&api, &region).await {
                        Ok(list) => {
                            (feed.own, feed.list) = (list.clone(), list);
                            (feed.at, feed.contract) = (now, false);
                            Some(e)
                        }
                        Err(_) => Some(e),
                    },
                }
            }
        };
        if let Some(e) = &feed.err {
            tracing::info!("Vertex-Preise für „{}“: {e}", p.str("name"));
        }
        db::ex("UPDATE providers SET price_feed=? WHERE id=?", &[&json!(feed).to_string(), &p.i64("id")]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sku_names_match_only_the_normal_price() {
        let c = |d: &str, up: &str, region: &str| classify(d, &sku_name(up), region);
        let helium = "google/gemini-helium";
        assert_eq!(c("Gemini Helium Global Multimodal Input - Online Predictions", helium, "global"), Some((Kind::In, 0)));
        assert_eq!(c("Gemini Helium Global Multimodal Input Caching Read Online", helium, "global"), Some((Kind::Read, 0)));
        assert_eq!(c("Gemini Helium Regional Text Output - Online Predictions", helium, "us"), Some((Kind::Out, 0)));
        for (d, region) in [
            ("Gemini Helium Regional Text Output - Online Predictions", "global"),
            ("Gemini Helium Global Text Output - Online Predictions", "us"),
            ("Gemini Helium Global Text Output - Batch Predictions", "global"),
            ("Gemini Helium Global Text Output - Flex Predictions", "global"),
            ("Gemini Helium Global Multimodal Input Caching Read Priority", "global"),
            ("Gemini Helium Cyber Permissive Global Text Output - Online Predictions", "global"),
            ("CodeMender Gemini Helium Global Text Output", "global"),
        ] {
            assert_eq!(c(d, helium, region), None, "{d}");
        }
        // Flash ist nicht Flash Lite, Flash Lite nicht Flash Lite Image, Opus 5 nicht Opus 5.6.
        assert_eq!(c("Gemini 3.5 Flash Lite Global Text Input - Predictions", "google/gemini-3.5-flash", "global"), None);
        assert_eq!(c("Gemini 3.1 Flash Lite Image Global Text Input - Predictions", "google/gemini-3.1-flash-lite", "global"), None);
        assert_eq!(c("Claude Opus 5 6 — Input Tokens — global — Context Window Size from 0 to 200000 Tokens", "claude-opus-5", "global"), None);
        assert_eq!(c("Gemini 3.0 Pro / 3.1 Pro / 3 Pro Image - Image Output - Predictions", "google/gemini-3.1-pro-preview", "global"), None);
        assert_eq!(c("Gemini 3.0 Pro / 3.1 Pro / 3 Pro Image - Text Input Caching (Long)", "google/gemini-3.1-pro-preview", "global"), Some((Kind::Read, 200_001)));
        let opus = "claude-opus-5-6";
        assert_eq!(c("Claude Opus 5 6 — Input Cache Write Tokens (TTL 300 seconds) — global — Context Window Size 200001+ Tokens", opus, "global"), Some((Kind::Write, 200_001)));
        assert_eq!(c("Claude Opus 5 6 — Input Cache Write Tokens (TTL 3600 seconds) — global — Context Window Size from 0 to 200000 Tokens", opus, "global"), None);
        assert_eq!(c("Claude Opus 5 6 — Input Tokens — eu — Context Window Size from 0 to 200000 Tokens", opus, "eu"), Some((Kind::In, 0)));
        assert_eq!(c("Claude Opus 5 6 — Input Tokens — us — Context Window Size from 0 to 200000 Tokens", opus, "eu"), None);
        assert_eq!(c("Cloud Vertex AI Model Garden Model as a Service OpenAI gpt-oss-120b Input Token", "openai/gpt-oss-120b-maas", "global"), Some((Kind::In, 0)));
        assert_eq!(c("Cloud Vertex AI Model Garden Model as a Service DeepSeek V4.1-1017 Cached Text Input Tokens", "deepseek-ai/deepseek-v4.1-flash-maas", "global"), None);
    }

    #[test]
    fn prices_are_never_too_low() {
        let t = table();
        let en = t.iter().find(|e| e.up == "google/gemini-3.1-flash-lite").expect("Modell");
        // Audio teurer als Text, Mengenstufen: der höhere Preis zählt.
        let r = assemble(&[(Kind::In, 0, 0.25), (Kind::In, 0, 0.5), (Kind::Out, 0, 1.5)], en).expect("Preis");
        assert_eq!((r.pin, r.pout, r.long), (0.5, 1.5, None));
        assert_eq!(assemble(&[(Kind::In, 0, 0.25)], en), None);
        // Gleicher Preis über 200K: keine Langkontext-Stufe. Sonst gilt die kleinere Grenze.
        let claude = t.iter().find(|e| e.up == "claude-opus-5-6").expect("Modell");
        assert_eq!(assemble(&[(Kind::In, 0, 4.0), (Kind::Out, 0, 20.0), (Kind::In, 200_001, 4.0), (Kind::Out, 200_001, 20.0)], claude).expect("Preis").long, Some(None));
        let gpt = t.iter().find(|e| e.up == "gpt-6.2-sol").expect("Modell");
        let l = assemble(&[(Kind::In, 0, 2.0), (Kind::Out, 0, 10.0), (Kind::In, 272_001, 4.0), (Kind::Out, 272_001, 15.0)], gpt).expect("Preis").long;
        assert_eq!(l, Some(Some((272_000, 4.0, 15.0, None, None))));
        let price = |own: i64| json!({"currencyCode": "USD", "rate": {"unitInfo": {"unitQuantity": {"value": "1000000"}}, "tiers": [
            {"listPrice": {"units": "4"}, "contractPrice": {"units": own.to_string(), "nanos": 400_000_000}}, {"listPrice": {"units": "3"}, "contractPrice": {"units": "1"}}]}});
        assert_eq!(account_price(&price(3)), Some((4.0, 3.4)));
        let mut free = price(3);
        free["rate"]["tiers"] = json!([{"listPrice": {"units": "4"}, "contractPrice": {}}]);
        assert_eq!(account_price(&free), Some((4.0, 4.0)), "Gratis-Aktion: Liste zählt");
        free["currencyCode"] = json!("EUR");
        assert_eq!(account_price(&free), None);
        assert!(!plausible(&Rates { pin: 4000.0, pout: 20.0, ..Rates::default() }, claude));
    }
}
