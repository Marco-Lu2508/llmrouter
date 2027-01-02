//! Multi-Key-Pooling je Provider (feat-routing) und kostenloser 1-Klick-Provider-Test.
//!
//! Pool: Hat ein Provider Einträge in `provider_keys`, rotiert der Router gewichtet über
//! aktive, nicht gekühlte Pool-Keys (zusätzlich zum primären Key, falls vorhanden und nicht leer).
//! Ohne Pool-Einträge gilt wie bisher nur `providers.api_key_enc`.
//!
//! Fehlerpolitik: 429 → Cooldown (60 s, exponentiell bis 300 s); 401/403 → nach 3 Fehlern in
//! Folge Auto-Disable (`enabled=0`). Fehlertexte werden immer geschwärzt (`redact_cut`).
//!
//! Provider-Test: kostenloser Konnektivitäts-/Auth-Check über `GET {base}/models`
//! (10 s Timeout) – niemals Inferenz-Endpoints (`/chat/completions`, `/messages`).

use std::sync::LazyLock;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;


use crate::bounded::Bounded;
use crate::db::{self, RowExt};
use crate::security;
use crate::state::AppState;

/// Ein gewählter Schlüssel (Klartext nur hier im Speicher, `id = 0` = primärer Provider-Key).
#[derive(Debug, Clone)]
pub struct PickedKey {
    pub id: i64,
    pub plain: String,
}

/// Anzeige-Zeile eines Pool-Keys (niemals Klartext, nur Maske aus `hint`).
#[derive(Debug, Clone)]
pub struct PoolKeyView {
    pub id: i64,
    pub label: String,
    pub mask: String,
    pub enabled: bool,
    pub cooldown: bool,
    pub weight: i64,
    pub fail_count: i64,
    pub last_error: String,
}

/// Ergebnis des 1-Klick-Provider-Tests (JSON `{ok, status, latency_ms, models, message}`).
#[derive(Debug, Clone)]
pub struct ProviderTest {
    pub ok: bool,
    pub status: u16,
    pub latency_ms: i64,
    pub models: i64,
    pub message: String,
}

// --- Rundenzähler (atomar, prozessweit) ---------------------------------------------------

/// Gewichteter Round-Robin-Zähler je Gruppe (Provider-ID / Routen-Gruppenschlüssel).
static PICK_COUNTER: LazyLock<Bounded<i64, i64>> = LazyLock::new(|| Bounded::new(4096));
/// Der Schlüssel hängt an der Routen-Auswahl, und die kann ein Client über `provider.only`/`ignore` beliebig variieren.
static WEIGHT_COUNTER: LazyLock<Bounded<i64, i64>> = LazyLock::new(|| Bounded::new(16_384));

/// Provider-Test-Ergebnisse im Speicher (berührt das Schema nicht).
static LAST_TEST: LazyLock<Bounded<i64, ProviderTest>> = LazyLock::new(|| Bounded::new(4096));

/// Mono-Zähler für Gewicht-Gruppen ohne DB-Kontext (Rows in unit-Tests).
static GROUP_SEQ: AtomicI64 = AtomicI64::new(-1);

fn next_counter(map: &Bounded<i64, i64>, key: i64) -> i64 {
    map.update(key, db::now(), |e| {
        let v = *e;
        *e = v.wrapping_add(1);
        v
    })
}

/// Gewichtete Runde: `cnt` modulo Summe, dann die erste Route/Kkey mit kumuliertem Gewicht > cnt.
fn swrr_pick<T>(items: &[T], weights: &[i64], cnt: i64) -> usize {
    let total: i64 = weights.iter().sum();
    if total <= 0 {
        return 0;
    }
    let pos = cnt.rem_euclid(total);
    let mut acc = 0i64;
    for (i, w) in weights.iter().enumerate() {
        acc += (*w).max(1);
        if pos < acc {
            return i;
        }
    }
    items.len().saturating_sub(1)
}

/// Adaptive Schlüssel-Gewichte (nur wenn `routing_mode` Schlüssel umfasst; sonst None =
/// heutige Gewichte unverändert). Der Faktor kommt aus `core::adaptive` (Fehler, 429, Kälte).
fn adaptive_factors(provider_id: i64, candidates: &[(i64, String, i64)]) -> Option<Vec<i64>> {
    if !crate::core::adaptive::global_mode().keys() {
        return None;
    }
    let p = crate::core::adaptive::params();
    let now = crate::db::now();
    Some(
        candidates
            .iter()
            .map(|(id, _, base)| {
                let (w, _) = crate::core::adaptive::key_weight(provider_id, *id, now, &p);
                ((*base).max(1) as f64 * w * 100.0).round().max(1.0) as i64
            })
            .collect(),
    )
}

/// Gewichtungs-Zähler der Routen-Verteilung zurücksetzen (Tests).
pub fn clear_weight_counters() {
    WEIGHT_COUNTER.clear();
    PICK_COUNTER.clear();
}

/// Nächster Index einer Gleichwert-Gruppe per Smooth Weighted Round-Robin.
/// Alle Gewichte ≤ 1 (oder Gruppe aus einem Element) → Index 0 (deterministisch, Bestandsverhalten).
pub fn next_weighted_index(weights: &[i64], group_key: i64) -> usize {
    if weights.len() <= 1 || weights.iter().all(|w| *w <= 1) {
        return 0;
    }
    let cnt = next_counter(&WEIGHT_COUNTER, group_key);
    let dummy: Vec<()> = vec![(); weights.len()];
    swrr_pick(&dummy, weights, cnt)
}

/// Stabiler Gruppenschlüssel aller Routen einer `order_routes`-Liste (für die Gewichte-Zähler).
/// Die Routen-ID-Menge plus Sortiermodus ergibt bei gleichem Kandidatenkreis denselben Schlüssel,
/// damit sich die Gewichte über Requests hinweg fair verteilen.
pub fn route_group_key(route_ids: &[i64], sort: &str) -> i64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    let mut ids: Vec<i64> = route_ids.to_vec();
    ids.sort_unstable();
    ids.hash(&mut h);
    sort.hash(&mut h);
    (h.finish() % 1_000_000_007) as i64
}

/// Fallback-Gruppe ohne DB-Bezug (z. B. Rows in Tests): neuer Schlüssel je Aufruf ist hier
/// bewusst NICHT gewünscht – Aufrufer ohne stabilen Schlüssel nutzen GROUP_SEQ nur für
/// Nicht-Produktpfade. Produktcode nutzt `route_group_key`.
pub fn fresh_group_key() -> i64 {
    GROUP_SEQ.fetch_add(1, Ordering::Relaxed)
}

// --- Pool-Auswahl ---------------------------------------------------------------------------

struct PoolRow {
    id: i64,
    enc: String,
    weight: i64,
}

fn healthy_pool(provider_id: i64) -> Vec<PoolRow> {
    let now = db::now();
    db::q(
        "SELECT id, api_key_enc, weight, cooldown_until FROM provider_keys WHERE provider_id=? AND enabled=1 ORDER BY id",
        &[&provider_id],
    )
    .into_iter()
    .filter(|r| r.f64("cooldown_until") <= now)
    .map(|r| PoolRow { id: r.i64("id"), enc: r.str("api_key_enc").to_string(), weight: r.i64("weight").max(1) })
    .collect()
}

/// Hat der Provider überhaupt Pool-Einträge (auch deaktivierte/gekühlte)?
pub fn has_pool(provider_id: i64) -> bool {
    db::q1("SELECT 1 FROM provider_keys WHERE provider_id=? LIMIT 1", &[&provider_id]).is_some()
}

/// Nächster gesunder Key: Pool-Keys (gewichtet rotiert) plus – falls vorhanden und nicht leer –
/// der primäre Key mit Gewicht 1. Ohne Pool-Einträge nur der primäre Key. `None`, wenn keiner
/// gesund ist (alle Pool-Keys deaktiviert/gekühlt und kein primärer Key).
///
/// Wichtig: Die Rotation läuft über ALLE Kandidaten (auch den primären Key), damit ein
/// Failover-Versuch deterministisch einen ANDEREN Key als den gerade fehlgeschlagenen trifft –
/// dafür zeigt `pick_next_key` auf den Zähler hinter diesem Kandidaten.
pub fn pick_key(provider_id: i64, primary_plain: Option<&str>) -> Option<PickedKey> {
    let primary = primary_plain.filter(|p| !p.is_empty()).map(str::to_string);
    if !has_pool(provider_id) {
        return primary.map(|plain| PickedKey { id: 0, plain });
    }
    let healthy = healthy_pool(provider_id);
    let mut candidates: Vec<(i64, String, i64)> = healthy.iter().map(|r| (r.id, r.enc.clone(), r.weight)).collect();
    if let Some(p) = &primary {
        candidates.push((0, security::encrypt(p), 1));
    }
    if candidates.is_empty() {
        return None;
    }
    pick_from_candidates(provider_id, &candidates, next_counter(&PICK_COUNTER, provider_id))
}

/// Wie `pick_key`, aber für ein Gespräch immer derselbe Key, solange er gesund ist: Der Prompt-Cache gehört zum Konto des
/// Keys, eine Rotation würde ihn bei jedem Request verlieren. Gewichtetes Rendezvous-Hashing verteilt die Gespräche nach
/// Gewicht; fällt ein Key aus, wechseln nur dessen Gespräche.
pub fn pick_key_for(provider_id: i64, primary_plain: Option<&str>, conv: &str) -> Option<PickedKey> {
    use sha2::{Digest, Sha256};
    if !has_pool(provider_id) {
        return pick_key(provider_id, primary_plain);
    }
    let score = |id: i64, weight: i64| {
        let h = Sha256::digest(format!("{conv}|{id}").as_bytes());
        let n = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        -((n as f64 + 1.0) / (u64::MAX as f64 + 2.0)).ln() / weight.max(1) as f64
    };
    let pool = healthy_pool(provider_id);
    let best = pool.iter().map(|r| (score(r.id, r.weight), Some(r)));
    let primary = primary_plain.filter(|p| !p.is_empty());
    let (_, row) = best.chain(primary.map(|_| (score(0, 1), None))).min_by(|a, b| a.0.total_cmp(&b.0))?;
    let picked = match row {
        Some(r) => PickedKey { id: r.id, plain: security::decrypt(Some(&r.enc)) },
        None => PickedKey { id: 0, plain: primary.unwrap_or_default().to_string() },
    };
    Some(picked).filter(|p| !p.plain.is_empty())
}

fn pick_from_candidates(provider_id: i64, candidates: &[(i64, String, i64)], cnt: i64) -> Option<PickedKey> {
    if candidates.is_empty() {
        return None;
    }
    // Adaptive Schlüssel-Verteilung ist reines Multiplizieren der Basis-Gewichte (aus = wie heute).
    let idx = match adaptive_factors(provider_id, candidates) {
        // Feine Gewichte (×100): gestreut wählen, sonst gingen hunderte Anfragen am Stück an denselben Schlüssel.
        Some(w) => crate::core::adaptive::index_at(w.iter().map(|x| *x as f64), crate::core::adaptive::spread(cnt as u64)),
        None => swrr_pick(candidates, &candidates.iter().map(|c| c.2).collect::<Vec<_>>(), cnt),
    };
    let (id, enc, _) = &candidates[idx];
    let plain = security::decrypt(Some(enc));
    if plain.is_empty() {
        return None;
    }
    Some(PickedKey { id: *id, plain })
}

/// Erster aktiver Pool-Key ohne Rotation und Cooldown (Daten beim Anbieter hängen am Konto).
pub fn first_key(provider_id: i64) -> Option<PickedKey> {
    let r = db::q1("SELECT id, api_key_enc FROM provider_keys WHERE provider_id=? AND enabled=1 ORDER BY id LIMIT 1", &[&provider_id])?;
    Some(PickedKey { id: r.i64("id"), plain: security::decrypt(r.opt_str("api_key_enc")) }).filter(|k| !k.plain.is_empty())
}

/// Nächster gesunder Key eines Providers, der NICHT der gerade fehlgeschlagene ist
/// (für den sofortigen Key-Failover innerhalb derselben Route). `exclude_id = 0` = primärer Key.
pub fn pick_next_key(provider_id: i64, primary_plain: Option<&str>, exclude_id: i64) -> Option<PickedKey> {
    let primary = primary_plain.filter(|p| !p.is_empty()).map(str::to_string);
    if !has_pool(provider_id) {
        return None;
    }
    let healthy = healthy_pool(provider_id);
    let mut candidates: Vec<(i64, String, i64)> = healthy.iter().map(|r| (r.id, r.enc.clone(), r.weight)).collect();
    if let Some(p) = &primary {
        candidates.push((0, security::encrypt(p), 1));
    }
    if candidates.is_empty() {
        return None;
    }
    // Zähler um eins weiterdrehen → nächster Kandidat in der gewichteten Runde (ohne den gescheiterten).
    let cnt = next_counter(&PICK_COUNTER, provider_id);
    for step in 0..candidates.len() as i64 {
        if let Some(picked) = pick_from_candidates(provider_id, &candidates, cnt + step)
            && picked.id != exclude_id
        {
            return Some(picked);
        }
    }
    None
}

// --- Fehler-Rückmeldung ---------------------------------------------------------------------

fn cooldown_for(fail_count: i64) -> f64 {
    // 60 s, exponentiell (×2 je Fehler) bis 300 s Deckel.
    let shift = (fail_count - 1).clamp(0, 10) as u32;
    (60.0 * 2f64.powi(shift as i32)).min(300.0)
}

/// Fehler an einem Pool-Key melden: fail_count++, last_error geschwärzt.
/// 429 → Cooldown; 401/403 → ab dem 3. Fehler in Folge deaktiviert (Auto-Disable).
/// Andere Status (5xx/402/…) zählen nur (Cooldown erst ab 429-Semantik) – der Failover
/// auf den nächsten Key läuft trotzdem über `pick_next_key`.
pub fn report_key_error(key_id: i64, status: u16, msg: &str) {
    if key_id <= 0 {
        return;
    }
    report_key_error_retry(key_id, status, msg, None);
}

/// Wie [`report_key_error`], zusätzlich mit der `Retry-After`-Sekundenzahl des Anbieters (429).
pub fn report_key_error_retry(key_id: i64, status: u16, msg: &str, retry_after_s: Option<f64>) {
    if key_id <= 0 {
        return;
    }
    if let Some(pid) = db::q1("SELECT provider_id FROM provider_keys WHERE id=?", &[&key_id]).map(|r| r.i64("provider_id")) {
        crate::core::adaptive::record_key(pid, key_id, false, status, retry_after_s);
    }
    let cur = db::q1("SELECT fail_count, enabled FROM provider_keys WHERE id=?", &[&key_id]);
    let Some(cur) = cur else { return };
    let fails = cur.i64("fail_count") + 1;
    let error = crate::proxy::util::redact_cut(msg, 500);
    let now = db::now();
    match status {
        429 => {
            let until = now + cooldown_for(fails);
            db::ex(
                "UPDATE provider_keys SET fail_count=?, last_error=?, cooldown_until=? WHERE id=?",
                &[&fails, &error, &until, &key_id],
            );
        }
        401 | 403 if fails >= 3 => {
                db::ex(
                    "UPDATE provider_keys SET fail_count=?, last_error=?, enabled=0, cooldown_until=0 WHERE id=?",
                    &[&fails, &error, &key_id],
                );
        }
        401 | 403 => {
            db::ex(
                "UPDATE provider_keys SET fail_count=?, last_error=? WHERE id=?",
                &[&fails, &error, &key_id],
            );
        }
        _ => {
            db::ex(
                "UPDATE provider_keys SET fail_count=?, last_error=? WHERE id=?",
                &[&fails, &error, &key_id],
            );
        }
    }
}

/// Erfolg an einem Pool-Key: fail_count und Cooldown zurücksetzen.
/// Gedrosselt (60 s je Key): jeder erfolgreiche Request würde sonst einen synchronen
/// WAL-Schreibzugriff auslösen. Der In-Memory-Zustand (Cooldown) wird über die DB gelesen,
/// daher genügt die grobe Zeit für Anzeige/`last_used_at`.
static OK_LAST: LazyLock<crate::bounded::Bounded<i64, ()>> = LazyLock::new(|| crate::bounded::Bounded::new(20_000));

pub fn report_key_ok(key_id: i64) {
    if key_id <= 0 {
        return;
    }
    if let Some(pid) = db::q1("SELECT provider_id FROM provider_keys WHERE id=?", &[&key_id]).map(|r| r.i64("provider_id")) {
        crate::core::adaptive::record_key(pid, key_id, true, 200, None);
    }
    let now = db::now();
    if !OK_LAST.once_per(key_id, 60.0, now) {
        return;
    }
    db::ex(
        "UPDATE provider_keys SET fail_count=0, cooldown_until=0, last_used_at=? WHERE id=?",
        &[&now, &key_id],
    );
}

// --- Admin-CRUD-Datenbasis ------------------------------------------------------------------

/// Pool-Key hinzufügen (Key wird verschlüsselt gespeichert). Leere Keys → Fehlertext.
pub fn add_key(provider_id: i64, label: &str, plain: &str, weight: i64) -> Result<i64, String> {
    let plain = plain.trim();
    if plain.is_empty() {
        return Err("API-Key fehlt".into());
    }
    if plain.len() > 4096 {
        return Err("API-Key zu lang".into());
    }
    let label: String = label.chars().take(120).collect();
    let w = weight.clamp(1, 1000);
    Ok(db::ex(
        "INSERT INTO provider_keys(provider_id, label, api_key_enc, enabled, weight, cooldown_until, fail_count, created_at) VALUES(?,?,?,1,?,0,0,?)",
        &[&provider_id, &label, &security::encrypt(plain), &w, &db::now()],
    ))
}

/// Alle Pool-Keys eines Providers (nur Maske/Label/Status – nie Klartext).
pub fn list_keys(provider_id: i64) -> Vec<PoolKeyView> {
    let now = db::now();
    db::q(
        "SELECT id, label, api_key_enc, enabled, weight, cooldown_until, fail_count, last_error FROM provider_keys WHERE provider_id=? ORDER BY id",
        &[&provider_id],
    )
    .into_iter()
    .map(|r| PoolKeyView {
        id: r.i64("id"),
        label: r.str("label").to_string(),
        mask: security::hint(&security::decrypt(Some(r.str("api_key_enc")))),
        enabled: r.i64("enabled") != 0,
        cooldown: r.f64("cooldown_until") > now,
        weight: r.i64("weight"),
        fail_count: r.i64("fail_count"),
        last_error: r.opt_str("last_error").unwrap_or("").to_string(),
    })
    .collect()
}

/// Pool-Key umschalten (an/aus). Zurücksetzender Effekt auf fail_count/Cooldown beim Einschalten
/// ist bewusst NICHT enthalten: manuelles Aktivieren behält den Fehlerzähler (Transparenz im UI).
pub fn toggle_key(key_id: i64) {
    db::ex("UPDATE provider_keys SET enabled=1-enabled WHERE id=?", &[&key_id]);
}

/// Pool-Key löschen.
pub fn delete_key(key_id: i64) {
    db::ex("DELETE FROM provider_keys WHERE id=?", &[&key_id]);
}

// --- 1-Klick-Provider-Test ------------------------------------------------------------------

/// Letztes Testergebnis je Provider (In-Memory-Cache).
pub fn last_test(provider_id: i64) -> Option<ProviderTest> {
    LAST_TEST.get(&provider_id).map(|(_, t)| t)
}

fn remember_test(provider_id: i64, t: &ProviderTest) {
    LAST_TEST.put(provider_id, t.clone(), db::now());
}

/// Modellzahl aus einer JSON-Antwort (`data`-Liste oder reine Liste), sonst 0.
fn count_models(text: &str) -> i64 {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return 0 };
    let list = match &v {
        serde_json::Value::Object(o) => o.get("data").and_then(|d| d.as_array()),
        serde_json::Value::Array(a) => Some(a),
        _ => None,
    };
    list.map(|a| a.len() as i64).unwrap_or(0)
}

/// Kostenloser Konnektivitäts- & Auth-Check: `GET {base}/models` (Anthropic mit
/// `anthropic-version`-Header über `provider_headers`), 10 s Timeout. Für Azure/Bedrock/
/// Vertex ohne Inferenz: Azure/Vertex → Token-/Config-Check über die vorhandenen Helfer
/// (kein GET auf Inferenz-Pfad); Bedrock → Bestands-`list_models` (kostenlose Listen-API).
/// Ergebnis wird im In-Memory-Cache abgelegt (`last_test`).
pub async fn test_provider(state: &AppState, p: &db::Row) -> ProviderTest {
    let pid = p.i64("id");
    let ptype = p.str("type").to_string();
    let base = p.str("base_url").trim_end_matches('/').to_string();
    let t0 = std::time::Instant::now();
    let finish = |ok: bool, status: u16, models: i64, message: String| -> ProviderTest {
        let t = ProviderTest { ok, status, latency_ms: t0.elapsed().as_millis() as i64, models, message };
        remember_test(pid, &t);
        t
    };

    if base.is_empty() {
        return finish(false, 0, 0, "Keine Base-URL eingetragen".into());
    }

    // Azure: Entra-Token bzw. Key-Config prüfen, KEIN Inferenz-Call.
    if ptype == "azure" {
        let plain = security::decrypt(p.opt_str("api_key_enc"));
        if plain.trim().is_empty() {
            return finish(false, 0, 0, "Kein Key eingetragen".into());
        }
        // Nur ein Key: kostenlose Modell-Liste der Resource.
        if crate::azure::Creds::parse(&plain).arm().is_none() {
            let mut rq = state.0.client.get(format!("{}/openai/v1/models", base.trim_end_matches('/'))).timeout(std::time::Duration::from_secs(20));
            for (k, v) in crate::azure::azure_provider_headers(p) {
                rq = rq.header(k, v);
            }
            return match rq.send().await.map(|r| r.status().as_u16()) {
                Ok(200) => finish(true, 200, 0, "Key gültig. Deployments bitte als Route anlegen: Die Liste braucht die Entra-Anmeldung".into()),
                Ok(st) => finish(false, st, 0, format!("HTTP {st}")),
                Err(e) => finish(false, 0, 0, crate::proxy::util::redact_cut(&e.without_url().to_string(), 300)),
            };
        }
        // Deployment-Liste ist kostenlos (ARM/Data-Plane-Liste, keine Inferenz).
        let region = crate::azure::deployments::provider_region(&state.0.client, p, &plain).await.unwrap_or_default();
        let (items, err) = crate::azure::list_deployments(&state.0.client, &plain, &region).await;
        return match err {
            None => finish(true, 200, items.len() as i64, format!("{} Deployments gefunden", items.len())),
            Some(e) => finish(false, 0, 0, crate::proxy::util::redact_cut(&e, 300)),
        };
    }
    // Bedrock: kostenlose Modell-Listen-API (Signatur über den Bestands-Helfer).
    if ptype == "bedrock" {
        let key = security::decrypt(p.opt_str("api_key_enc"));
        let (items, err) = crate::bedrock::list_models(&state.0.client, &key, &base).await;
        return match err {
            None => finish(true, 200, items.len() as i64, format!("{} Modelle gefunden", items.len())),
            Some(e) => finish(false, 0, 0, crate::proxy::util::redact_cut(&e, 300)),
        };
    }
    // Vertex: Service-Account-JSON → Token holen (keine Inferenz). Ohne SA-JSON: Config-Fehler.
    if ptype == "vertex" || crate::vertex::is_sa(&security::decrypt(p.opt_str("api_key_enc"))) {
        let plain = security::decrypt(p.opt_str("api_key_enc"));
        return match crate::vertex::bearer(&plain) {
            Ok(tok) if !tok.is_empty() => finish(true, 200, 0, "Token gültig (kein Modell-Call)".into()),
            Ok(_) => finish(false, 0, 0, "Token leer".into()),
            Err(e) => finish(false, 0, 0, crate::proxy::util::redact_cut(&format!("Token-Fehler: {e}"), 300)),
        };
    }
    // Standard: GET {base}/models (OpenAI/OpenRouter/kompatibel + Anthropic mit Version-Header).
    let mut url = format!("{base}/models");
    if ptype == "anthropic" {
        url.push_str("?limit=1000");
    }
    let mut hm = reqwest::header::HeaderMap::new();
    for (k, v) in crate::proxy::credentials::provider_headers(p, None).await {
        if let (Ok(n), Ok(val)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(&v)) {
            hm.insert(n, val);
        }
    }
    if let Ok(u) = url::Url::parse(&url)
        && u.host_str().is_some_and(crate::proxy::util::is_always_blocked_ip)
    {
        return finish(false, 0, 0, "Zieladresse blockiert (Link-Local/Metadata)".into());
    }
    let resp = state.0.client.get(&url).headers(hm).timeout(Duration::from_secs(10)).send().await;
    let r = match resp {
        Ok(r) => r,
        Err(ex) => return finish(false, 0, 0, crate::proxy::util::redact_cut(&format!("Nicht erreichbar: {ex}"), 300)),
    };
    let status = r.status().as_u16();
    let bytes = match crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return finish(false, status, 0, format!("Antwort zu groß oder fehlerhaft: {e}")),
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if status >= 400 {
        let head: String = text.chars().take(300).collect();
        return finish(false, status, 0, crate::proxy::util::redact_cut(&format!("HTTP {status}: {head}"), 300));
    }
    let models = count_models(&text);
    finish(true, status, models, format!("Verbunden – {models} Modelle gefunden"))
}
