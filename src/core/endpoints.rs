//! Eigene Endpoints: zusätzliche API-Adressen mit festen Regeln – Datenresidenz, freigegebene Modelle, Anbieter,
//! Routing-Vorgabe, Zero Data Retention.
//!
//! Erreichbar über das Pfad-Präfix `/<slug>` vor jeder API-Wurzel (`/<slug>/v1/…`, `/<slug>/api/v1/…`,
//! `/<slug>/anthropic/v1/…`) und optional über einen eigenen Hostnamen. `web::pathfix` (äußerste Schicht) erkennt
//! den Endpoint, schreibt den Pfad auf die normale API-Wurzel um, setzt den internen Header [`HEADER`] (Client-Werte
//! werden vorher verworfen) und legt den Endpoint als Task-Local für den ganzen Request ab ([`current`]).
//!
//! Die Regeln greifen an den zentralen Stellen, durch die jeder Eingang läuft:
//! - Datenresidenz: `request_host_of` liefert `<slug>.ep.invalid`, `geo::host_required_geo` die Pflicht des
//!   Endpoints – so hängt sie auch an Hintergrund-Jobs (Batch, Background-Responses), die den Host speichern.
//! - Modelle: `core::models::model_rule` / `permitted_filter` (alle Eingänge und Listen).
//! - Anbieter und ZDR: `proxy::prepare::geo_filter_duties` (alle Eingänge, die Routen nach Pflichten filtern).
//! - Routing: `core::order::order_routes` (Client-Wunsch und Modell-Suffix gehen vor, dann Endpoint, dann global).
//!
//! Ein API-Key kann auf eine geordnete Liste von Endpoints festgelegt sein ([`of_key`]): Er erreicht dann nur Anbieter, die
//! einer davon zulässt, und zwar in dieser Reihenfolge (z. B. Lokal → EU → Global), auch über die Standard-Adresse.
//!
//! Endpoints verschärfen nur: sie lockern nie eine Pflicht von Key, Nutzer oder Abteilung.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::core::route::Route;
use crate::db::{self, Row, RowExt};

/// Interner Header mit dem Slug des erkannten Endpoints (nur von `web::pathfix` gesetzt).
pub const HEADER: &str = "x-lr-endpoint";
/// Endung des synthetischen Hosts, unter dem Pfad-Endpoints durch die Host-Kette laufen (RFC 6761: nie auflösbar).
pub const SYNTH: &str = ".ep.invalid";
/// Höchstzahl Endpoints.
pub const MAX: usize = 100;

/// Erste Pfad-Segmente, die die App selbst belegt (und API-Wurzeln) – nie als Endpoint-Slug.
pub const RESERVED: &[&str] = &[
    "a2a", "activity", "admin", "anthropic", "api", "apps", "assets", "auth", "batches", "ca", "ca.crt", "chat", "compare",
    "docs", "embeddings", "favicon.ico", "files", "health", "images", "keys", "lang", "login", "logout", "mcp",
    "media", "metrics", "model", "models", "oauth", "org", "passthrough", "playground", "providers", "rankings",
    "realtime", "robots.txt", "scim", "settings", "signup", "static", "stats", "status", "v1", "v1beta", "v2", "well-known",
    "www",
];

/// Routing-Vorgaben eines Endpoints (leer = globale Einstellung).
pub const SORTS: &[&str] = &["price", "throughput", "latency", "priority"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Endpoint {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    /// Eigener Hostname (klein, ohne Port) oder leer.
    pub host: String,
    /// Datenresidenz-Pflicht (normalisierte Geo) oder leer.
    pub geo: String,
    pub models_allow: Vec<String>,
    pub models_block: Vec<String>,
    pub providers_only: Vec<i64>,
    pub providers_ignore: Vec<i64>,
    /// MCP-Server dieses Endpoints (IDs, wie `providers_only`/`providers_ignore`).
    pub mcp_only: Vec<i64>,
    pub mcp_ignore: Vec<i64>,
    /// Routing-Vorgabe (`price`, `throughput`, `latency`, `priority`) oder leer.
    pub sort: String,
    /// Nur Anbieter mit Zero-Data-Retention-Zusage.
    pub zdr: bool,
    pub enabled: bool,
    /// In Doku und auf der Key-Seite zeigen.
    pub public: bool,
    pub position: i64,
}

fn json_strs(raw: &str) -> Vec<String> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect(),
        _ => Vec::new(),
    }
}

fn json_ids(raw: &str) -> Vec<i64> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(a)) => a.iter().filter_map(Value::as_i64).collect(),
        _ => Vec::new(),
    }
}

impl Endpoint {
    pub fn from_row(r: &Row) -> Endpoint {
        Endpoint {
            id: r.i64("id"),
            slug: r.str("slug").to_string(),
            name: r.str("name").to_string(),
            description: r.str("description").to_string(),
            host: r.str("host").to_string(),
            geo: r.str("geo").to_string(),
            models_allow: json_strs(r.str("models_allow")),
            models_block: json_strs(r.str("models_block")),
            providers_only: json_ids(r.str("providers_only")),
            providers_ignore: json_ids(r.str("providers_ignore")),
            mcp_only: json_ids(r.str("mcp_only")),
            mcp_ignore: json_ids(r.str("mcp_ignore")),
            sort: r.str("sort").to_string(),
            zdr: r.i64("zdr") != 0,
            enabled: r.i64("enabled") != 0,
            public: r.i64("public") != 0,
            position: r.i64("position"),
        }
    }

    /// Datenresidenz-Pflicht (`global` lockert nie und zählt nicht als Pflicht).
    pub fn required_geo(&self) -> Option<&'static str> {
        crate::core::geo::norm(&self.geo).filter(|g| *g != "global")
    }

    /// Synthetischer Host für die Host-Kette.
    pub fn synthetic_host(&self) -> String {
        format!("{}{SYNTH}", self.slug)
    }

    /// Darf das Modell über diesen Endpoint laufen? (Sperrmuster gehen vor, Freigabeliste schränkt ein.)
    pub fn allows_model(&self, slug: &str) -> bool {
        use crate::core::models::pattern_matches;
        if self.models_block.iter().any(|p| pattern_matches(p, slug)) {
            return false;
        }
        self.models_allow.is_empty() || self.models_allow.iter().any(|p| pattern_matches(p, slug))
    }

    /// Meldung, wenn das Modell hier nicht laufen darf.
    pub fn model_denied(&self, slug: &str) -> Option<String> {
        (!self.allows_model(slug)).then(|| format!("Modell '{slug}' ist über den Endpoint {} nicht freigegeben", self.name))
    }

    /// Darf eine Route über diesen Endpoint laufen? Err = Grund für die Routing-Erklärung.
    pub fn route_ok(&self, r: &Route) -> Result<(), String> {
        if !self.providers_only.is_empty() && !self.providers_only.contains(&r.provider_id) {
            return Err(format!("nicht über den Endpoint {} (Anbieter nicht freigegeben)", self.name));
        }
        if self.providers_ignore.contains(&r.provider_id) {
            return Err(format!("nicht über den Endpoint {} (Anbieter ausgenommen)", self.name));
        }
        if self.zdr && (r.is_free() || !r.pzdr.is_some_and(|z| z != 0)) {
            return Err(format!("nicht über den Endpoint {} (keine Zero Data Retention)", self.name));
        }
        Ok(())
    }

    /// Darf ein MCP-Server über diesen Endpoint laufen? (wie `provider_ok`, nur IDs)
    pub fn mcp_ok(&self, srv_id: i64) -> bool {
        if !self.mcp_only.is_empty() && !self.mcp_only.contains(&srv_id) {
            return false;
        }
        !self.mcp_ignore.contains(&srv_id)
    }

    /// Schränkt der Endpoint die Anbieter ein (nur/ohne/ZDR)?
    pub fn restricts_providers(&self) -> bool {
        !self.providers_only.is_empty() || !self.providers_ignore.is_empty() || self.zdr
    }

    /// Darf ein Provider-Datensatz (ohne komplette `Route`) über diesen Endpoint genutzt werden?
    pub fn provider_ok(&self, provider_id: i64, zdr: i64) -> bool {
        if !self.providers_only.is_empty() && !self.providers_only.contains(&provider_id) {
            return false;
        }
        if self.providers_ignore.contains(&provider_id) {
            return false;
        }
        if self.zdr && zdr == 0 {
            return false;
        }
        true
    }

    /// Hat der Endpoint überhaupt Regeln? (Sonst ist er nur eine weitere Adresse.)
    pub fn has_rules(&self) -> bool {
        self.required_geo().is_some()
            || !self.models_allow.is_empty()
            || !self.models_block.is_empty()
            || !self.providers_only.is_empty()
            || !self.providers_ignore.is_empty()
            || !self.sort.is_empty()
            || self.zdr
    }

    /// Basis-Adresse (ohne API-Wurzel): eigener Host bzw. öffentliche Adresse plus Präfix.
    pub fn base(&self, public_base: &str) -> String {
        let pb = public_base.trim_end_matches('/');
        if self.host.is_empty() {
            format!("{pb}/{}", self.slug)
        } else {
            let scheme = if pb.starts_with("http://") { "http" } else { "https" };
            format!("{scheme}://{}", self.host)
        }
    }

    /// Kurzfassung für Listen und Templates.
    pub fn to_json(&self, public_base: &str) -> Value {
        let labels = provider_labels();
        let names = |ids: &[i64]| -> Vec<String> { ids.iter().map(|i| labels.get(i).cloned().unwrap_or_else(|| format!("#{i}"))).collect() };
        let base = self.base(public_base);
        let prefix_base = format!("{}/{}", public_base.trim_end_matches('/'), self.slug);
        json!({
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "host": self.host,
            "geo": self.geo,
            "required_geo": self.required_geo(),
            "models_allow": self.models_allow,
            "models_block": self.models_block,
            "providers_only": self.providers_only,
            "providers_ignore": self.providers_ignore,
            "mcp_only": self.mcp_only,
            "mcp_ignore": self.mcp_ignore,
            "providers_only_l": names(&self.providers_only),
            "providers_ignore_l": names(&self.providers_ignore),
            "sort": self.sort,
            "zdr": self.zdr,
            "enabled": self.enabled,
            "public": self.public,
            "position": self.position,
            "has_rules": self.has_rules(),
            "base": base,
            "prefix_base": prefix_base,
            "openai": format!("{base}/api/v1"),
            "anthropic": base,
        })
    }
}

/// Anzeigenamen der Anbieter (Label, sonst Name).
fn provider_labels() -> std::collections::HashMap<i64, String> {
    db::q("SELECT id, COALESCE(NULLIF(label, ''), name) l FROM providers", &[]).iter().map(|r| (r.i64("id"), r.str("l").to_string())).collect()
}

// --- Request-Kontext ------------------------------------------------------------------------------------------------

tokio::task_local! {
    static CURRENT: Option<Arc<Endpoint>>;
}

/// Endpoint des laufenden Requests (None = Standard-Adresse oder außerhalb eines Requests).
pub fn current() -> Option<Arc<Endpoint>> {
    CURRENT.try_with(Clone::clone).ok().flatten()
}

/// Future im Kontext eines Endpoints (inkl. v3-Request-Abrechnungskontext) ausführen.
pub async fn scope<F: std::future::Future>(ep: Option<Arc<Endpoint>>, f: F) -> F::Output {
    CURRENT.scope(ep, crate::ext::v3::scope_ctx(f)).await
}

/// Nimmt Endpoint, Abrechnungs-Kontext, Client-IP und Sprache des Requests in eine eigene Aufgabe mit. Übernommen wird, was
/// beim Aufruf gilt, nicht erst beim ersten `poll`.
pub fn carry<F: std::future::Future>(f: F) -> impl std::future::Future<Output = F::Output> {
    let (ep, ctx) = (current(), crate::ext::v3::current_ctx_arc().unwrap_or_default());
    let (ip, lang) = (crate::ext::security_ext::current_ip(), crate::ui::i18n::cur_lang());
    // Auf den Heap: Die Handler sind groß, und jede Hülle hier kopierte sie sonst auf dem Stapel.
    let f = Box::pin(f);
    async move {
        let f = CURRENT.scope(ep, crate::ext::v3::scope_with(ctx, crate::ui::i18n::with_lang(lang, f)));
        match ip {
            Some(ip) => crate::ext::security_ext::CLIENT_IP.scope(ip, f).await,
            None => f.await,
        }
    }
}

/// Führt `f` zu Ende, auch wenn der Client auflegt. Sonst bräche der Handler mitten im bezahlten Aufruf ab: Der Anbieter
/// arbeitet und kostet, gebucht würde nichts.
pub async fn detached<F>(f: F) -> F::Output
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match tokio::spawn(carry(f)).await {
        Ok(v) => v,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => std::future::pending().await, // Laufzeit fährt herunter
    }
}

/// Wie `scope` für einen ganzen HTTP-Request: Auch der Antwort-Body läuft im Kontext. Streams erzeugen und buchen ihre
/// Kosten erst, nachdem der Handler längst zurück ist – ohne das fehlten ihnen Endpoint, Sub-Key, Tags und Projekt.
pub async fn scope_response<F>(ep: Option<Arc<Endpoint>>, f: F) -> axum::response::Response
where
    F: std::future::Future<Output = axum::response::Response>,
{
    use axum::body::HttpBody;
    let ctx = crate::ext::v3::Ctx::default();
    let resp = CURRENT.scope(ep.clone(), crate::ext::v3::scope_with(ctx.clone(), f)).await;
    if resp.body().size_hint().exact().is_some() {
        return resp; // fertiger Body: es läuft nichts mehr nach
    }
    let (parts, body) = resp.into_parts();
    axum::response::Response::from_parts(parts, axum::body::Body::new(ScopedBody { inner: Some(body), ep, ctx }))
}

/// Antwort-Body, dessen Abruf und Abbruch (`Drop`) im Kontext des Requests laufen.
struct ScopedBody {
    inner: Option<axum::body::Body>,
    ep: Option<Arc<Endpoint>>,
    ctx: crate::ext::v3::Ctx,
}

impl ScopedBody {
    fn enter<R>(ep: &Option<Arc<Endpoint>>, ctx: &crate::ext::v3::Ctx, f: impl FnOnce() -> R) -> R {
        CURRENT.sync_scope(ep.clone(), || crate::ext::v3::run_with_ctx(Some(ctx.clone()), f))
    }
}

impl axum::body::HttpBody for ScopedBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let me = self.get_mut();
        let Some(b) = me.inner.as_mut() else { return std::task::Poll::Ready(None) };
        Self::enter(&me.ep, &me.ctx, || std::pin::Pin::new(b).poll_frame(cx))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.as_ref().map(|b| b.size_hint()).unwrap_or_default()
    }
}

impl Drop for ScopedBody {
    fn drop(&mut self) {
        let inner = self.inner.take();
        Self::enter(&self.ep, &self.ctx, || drop(inner));
    }
}

/// Synchronen Code im Kontext eines Endpoints ausführen.
pub fn sync_scope<R>(ep: Option<Arc<Endpoint>>, f: impl FnOnce() -> R) -> R {
    CURRENT.sync_scope(ep, || crate::ext::v3::sync_scope_ctx(f))
}

/// Closure an den aktuellen Endpoint UND v3-Request-Kontext binden (für `spawn_blocking`).
pub fn bind<R>(f: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let ep = current();
    let v3_ctx = crate::ext::v3::current_ctx_arc();
    move || CURRENT.sync_scope(ep, || crate::ext::v3::run_with_ctx(v3_ctx, f))
}

// --- Cache ----------------------------------------------------------------------------------------------------------

static GEN: AtomicU64 = AtomicU64::new(1);
type All = Arc<Vec<Arc<Endpoint>>>;
static CACHE: LazyLock<Mutex<Option<(u64, f64, All)>>> = LazyLock::new(|| Mutex::new(None));

/// Cache verwerfen (nach jeder Änderung an `endpoints`).
pub fn invalidate() {
    GEN.fetch_add(1, Ordering::AcqRel);
    // Doku, Key-Seite und Modell-Listen zeigen Endpoints bzw. hängen von ihren Regeln ab
    crate::web::pagecache::clear();
    crate::proxy::models::invalidate();
}

/// Alle Endpoints (auch ausgeschaltete), sortiert nach Position und Name. 30 s gecacht.
pub fn all() -> All {
    let g = GEN.load(Ordering::Acquire);
    let now = db::now();
    if let Ok(c) = CACHE.lock()
        && let Some((cg, at, v)) = c.as_ref()
        && *cg == g
        && now - at < 30.0
    {
        return v.clone();
    }
    let v: All = Arc::new(
        db::q("SELECT * FROM endpoints ORDER BY position, name COLLATE NOCASE, id", &[]).iter().map(|r| Arc::new(Endpoint::from_row(r))).collect(),
    );
    if let Ok(mut c) = CACHE.lock() {
        *c = Some((g, now, v.clone()));
    }
    v
}

/// Endpoint nach Slug (auch ausgeschaltete).
pub fn by_slug(slug: &str) -> Option<Arc<Endpoint>> {
    let s = slug.trim().to_ascii_lowercase();
    all().iter().find(|e| e.slug == s).cloned()
}

/// Endpoint nach ID.
pub fn by_id(id: i64) -> Option<Arc<Endpoint>> {
    all().iter().find(|e| e.id == id).cloned()
}

/// Eingeschalteter Endpoint zu einem Host der Host-Kette: synthetischer Host (`<slug>.ep.invalid`) oder eigener
/// Hostname.
pub fn by_host(host: &str) -> Option<Arc<Endpoint>> {
    let h = crate::core::geo::host_only(host);
    if h.is_empty() {
        return None;
    }
    if let Some(slug) = h.strip_suffix(SYNTH) {
        return by_slug(slug).filter(|e| e.enabled);
    }
    all().iter().find(|e| e.enabled && !e.host.is_empty() && e.host == h).cloned()
}

/// Endpoint mit diesem eigenen Hostnamen – auch ausgeschaltet (pathfix weist Requests auf ausgeschaltete Hosts ab).
pub fn by_own_host(host: &str) -> Option<Arc<Endpoint>> {
    let h = crate::core::geo::host_only(host);
    if h.is_empty() {
        return None;
    }
    all().iter().find(|e| !e.host.is_empty() && e.host == h).cloned()
}

/// `/<slug>/<api…>` → (Endpoint, `/<api…>`), wenn `slug` ein eingeschalteter Endpoint ist und danach ein API-Pfad
/// folgt (`/v1/…`, `/api/v1/…`, `/anthropic/v1/…` oder ein POST-Endpunkt ohne `/v1`). Zwei-Segment-Pfade wie
/// Modellseiten (`/autor/modell`) bleiben unberührt.
pub fn split_path(path: &str, method: &str) -> Option<(Arc<Endpoint>, String)> {
    let rest = path.strip_prefix('/')?;
    let (first, tail) = rest.split_once('/')?;
    if first.is_empty() || tail.is_empty() {
        return None;
    }
    let tail = format!("/{tail}");
    let fixed = crate::web::pathfix::fix_path(&tail, Some(method));
    let api_deep = crate::web::pathfix::API_ROOTS.iter().any(|r| fixed.strip_prefix(r).is_some_and(|x| x.starts_with('/') && x.len() > 1));
    if !api_deep {
        return None;
    }
    let ep = by_slug(first).filter(|e| e.enabled)?;
    Some((ep, tail))
}

/// Wie `split_path`, aber auch für ausgeschaltete Endpoints (pathfix antwortet dann mit 404 statt durchzureichen).
pub fn split_path_disabled(path: &str, method: &str) -> Option<Arc<Endpoint>> {
    let rest = path.strip_prefix('/')?;
    let (first, tail) = rest.split_once('/')?;
    let fixed = crate::web::pathfix::fix_path(&format!("/{tail}"), Some(method));
    let api_deep = crate::web::pathfix::API_ROOTS.iter().any(|r| fixed.strip_prefix(r).is_some_and(|x| x.starts_with('/') && x.len() > 1));
    if !api_deep {
        return None;
    }
    by_slug(first).filter(|e| !e.enabled)
}

/// Eingeschaltete, öffentliche Endpoints als JSON (Doku, Key-Seite).
pub fn public_json(public_base: &str) -> Vec<Value> {
    all().iter().filter(|e| e.enabled && e.public).map(|e| e.to_json(public_base)).collect()
}

/// Alle Endpoints als JSON (Admin).
pub fn all_json(public_base: &str) -> Vec<Value> {
    all().iter().map(|e| e.to_json(public_base)).collect()
}

// --- Erlaubte Endpoints eines API-Keys ------------------------------------------------------------------------------

/// Höchstzahl Endpoints je Key.
pub const MAX_PER_KEY: usize = 20;

/// Endpoint-IDs eines Keys in seiner Reihenfolge; None = keine Einschränkung. Unlesbares gilt als leere Liste (sperrt).
pub fn key_ids(raw: Option<&str>) -> Option<Vec<i64>> {
    raw.map(str::trim).filter(|s| !s.is_empty()).map(json_ids)
}

/// Endpoints, über die der Key bei diesem Request laufen darf; None = keine Einschränkung. Gelöschte und ausgeschaltete
/// fallen weg – bleibt keiner übrig, ist der Key gesperrt. Läuft der Request selbst über einen Endpoint, zählt nur dieser.
pub fn of_key(key: &Row, host: &str) -> Option<Vec<Arc<Endpoint>>> {
    let ids = key_ids(key.opt_str("endpoints"))?;
    let here = current().or_else(|| by_host(host));
    Some(ids.into_iter().filter_map(by_id).filter(|e| e.enabled && here.as_ref().is_none_or(|h| h.id == e.id)).collect())
}

/// Meldung, wenn der Key über den Endpoint des laufenden Requests nicht benutzt werden darf.
pub fn key_denied(key: &Row) -> Option<String> {
    let here = current()?;
    let ids = key_ids(key.opt_str("endpoints"))?;
    (!ids.contains(&here.id)).then(|| format!("Dieser API-Key ist für den Endpoint {} nicht freigegeben", here.name))
}

/// Darf der Nutzer diesen Endpoint für seine Keys wählen?
fn selectable(e: &Endpoint, user: &Row) -> bool {
    e.enabled && (e.public || user.str("role") == "admin")
}

/// Auswahl für das Key-Formular: `[{id, name, geo, off}]`. Was am Key schon steht, bleibt wählbar – auch gelöschte Endpoints,
/// damit ein Key durch bloßes Speichern nie freier wird.
pub fn options(user: &Row, cur: &[i64]) -> Vec<Value> {
    let mut out: Vec<Value> = all()
        .iter()
        .filter(|e| selectable(e, user) || cur.contains(&e.id))
        .map(|e| json!({"id": e.id, "name": e.name, "geo": e.required_geo(), "off": !e.enabled}))
        .collect();
    out.extend(cur.iter().filter(|i| by_id(**i).is_none()).map(|i| json!({"id": i, "name": Value::Null, "geo": Value::Null, "off": true})));
    out
}

/// Gewählte Endpoints prüfen und in die Speicherform bringen (None = keine Einschränkung). `cur` = bisheriger Wert.
pub fn check_key_choice(user: &Row, cur: Option<&str>, want: &[i64]) -> Result<Option<String>, String> {
    let have = key_ids(cur).unwrap_or_default();
    let mut ids: Vec<i64> = Vec::new();
    for id in want {
        if !have.contains(id) && !by_id(*id).is_some_and(|e| selectable(&e, user)) {
            return Err("Diesen Endpoint kannst du für deinen Key nicht wählen".into());
        }
        if !ids.contains(id) {
            ids.push(*id);
        }
    }
    if ids.len() > MAX_PER_KEY {
        return Err(format!("Höchstens {MAX_PER_KEY} Endpoints je Key"));
    }
    Ok((!ids.is_empty()).then(|| json!(ids).to_string()))
}

/// `endpoints` der Keys-API (Liste von Slugs, `null`/leer = keine Einschränkung) in die Speicherform bringen.
pub fn check_key_slugs(user: &Row, cur: Option<&str>, v: Option<&Value>) -> Result<Option<String>, String> {
    let list = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("endpoints muss eine Liste von Endpoint-Namen sein, z. B. [\"local\", \"eu\"]".into()),
    };
    let mut ids = Vec::new();
    for x in list {
        let slug = x.as_str().unwrap_or("");
        let Some(e) = by_slug(slug) else {
            return Err(format!("Unbekannter Endpoint '{}'", slug.chars().take(40).collect::<String>()));
        };
        ids.push(e.id);
    }
    check_key_choice(user, cur, &ids)
}

/// Slugs der Endpoints eines Keys für die API; None = keine Einschränkung.
pub fn key_slugs(raw: Option<&str>) -> Option<Vec<String>> {
    key_ids(raw).map(|ids| ids.into_iter().filter_map(by_id).map(|e| e.slug.clone()).collect())
}

/// Lockert der Wechsel von `cur` nach `want` die Festlegung (entfernt sie oder nimmt Endpoints dazu)?
pub fn key_choice_relaxed(cur: Option<&str>, want: Option<&str>) -> bool {
    match (key_ids(cur), key_ids(want)) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(c), Some(w)) => w.iter().any(|i| !c.contains(i)),
    }
}

// --- Validierung & Speichern ----------------------------------------------------------------------------------------

/// Formulardaten eines Endpoints.
#[derive(Debug, Clone, Default)]
pub struct Input {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub host: String,
    pub geo: String,
    pub models_allow: String,
    pub models_block: String,
    pub providers_mode: String,
    pub providers: Vec<i64>,
    pub mcp_mode: String,
    pub mcp_servers: Vec<i64>,
    pub sort: String,
    pub zdr: bool,
    pub enabled: bool,
    pub public: bool,
}

/// Geprüfte Werte, fertig für die DB.
#[derive(Debug, Clone)]
pub struct Clean {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub host: String,
    pub geo: String,
    pub models_allow: Vec<String>,
    pub models_block: Vec<String>,
    pub providers_only: Vec<i64>,
    pub providers_ignore: Vec<i64>,
    pub mcp_only: Vec<i64>,
    pub mcp_ignore: Vec<i64>,
    pub sort: String,
    pub zdr: bool,
    pub enabled: bool,
    pub public: bool,
}

/// Slug-Form: `a-z 0-9 -`, 1–32 Zeichen, nicht mit `-` beginnend/endend.
pub fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Slug-Vorschlag aus einem Namen („EU Coding“ → `eu-coding`).
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().to_lowercase().chars() {
        let c = match c {
            'ä' => 'a',
            'ö' => 'o',
            'ü' => 'u',
            'ß' => 's',
            c => c,
        };
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let s: String = out.trim_matches('-').chars().take(32).collect();
    s.trim_end_matches('-').to_string()
}

fn patterns(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for p in raw.split(['\n', ',']) {
        let p = p.trim().to_lowercase();
        if p.is_empty() {
            continue;
        }
        if p.len() > 120 || p.chars().any(|c| c.is_whitespace()) || p.strip_suffix('*').unwrap_or(&p).contains('*') {
            return Err(format!("Ungültiges Modell-Muster „{p}“ (z. B. anthropic/* oder openai/gpt-5*)"));
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.len() > 200 {
        return Err("Höchstens 200 Modell-Muster".into());
    }
    Ok(out)
}

/// Eingaben prüfen. `id` = bestehender Endpoint (Bearbeiten) oder None (neu).
pub fn validate(inp: &Input, id: Option<i64>) -> Result<Clean, String> {
    let name = inp.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 60 {
        return Err("Name: 1–60 Zeichen".into());
    }
    let slug = if inp.slug.trim().is_empty() { slugify(&name) } else { inp.slug.trim().to_lowercase() };
    if !valid_slug(&slug) {
        return Err("Pfad: 1–32 Zeichen a–z, 0–9 und Bindestrich, nicht am Anfang oder Ende".into());
    }
    if RESERVED.contains(&slug.as_str()) {
        return Err(format!("Der Pfad „/{slug}“ ist schon belegt – bitte einen anderen wählen"));
    }
    let description: String = inp.description.trim().chars().take(300).collect();
    let host = crate::core::geo::host_only(&inp.host);
    if !host.is_empty() {
        if !crate::core::geo::valid_hostname(&host) || !host.contains('.') {
            return Err(format!("Ungültiger Hostname „{}“", inp.host.trim()));
        }
        if host.ends_with(SYNTH) {
            return Err(format!("Ungültiger Hostname „{}“", inp.host.trim()));
        }
    }
    let geo = match inp.geo.trim() {
        "" => String::new(),
        g => match crate::core::geo::norm(g) {
            Some("global") => String::new(),
            Some(n) => n.to_string(),
            None => return Err(format!("Unbekannte Datenresidenz „{g}“")),
        },
    };
    let models_allow = patterns(&inp.models_allow)?;
    let models_block = patterns(&inp.models_block)?;
    let known: BTreeSet<i64> = db::q("SELECT id FROM providers", &[]).iter().map(|r| r.i64("id")).collect();
    let mut provs: Vec<i64> = inp.providers.iter().copied().filter(|p| known.contains(p)).collect();
    provs.sort_unstable();
    provs.dedup();
    let (providers_only, providers_ignore) = match inp.providers_mode.as_str() {
        "only" if provs.is_empty() => return Err("Bei „Nur ausgewählte“ mindestens einen Anbieter auswählen".into()),
        "only" => (provs, Vec::new()),
        "ignore" => (Vec::new(), provs),
        _ => (Vec::new(), Vec::new()),
    };
    let known_mcp: BTreeSet<i64> = db::q("SELECT id FROM mcp_servers", &[]).iter().map(|r| r.i64("id")).collect();
    let mut mcps: Vec<i64> = inp.mcp_servers.iter().copied().filter(|p| known_mcp.contains(p)).collect();
    mcps.sort_unstable();
    mcps.dedup();
    let (mcp_only, mcp_ignore) = match inp.mcp_mode.as_str() {
        "only" if mcps.is_empty() => return Err("Bei „Nur ausgewählte“ mindestens einen MCP-Server auswählen".into()),
        "only" => (mcps, Vec::new()),
        "ignore" => (Vec::new(), mcps),
        _ => (Vec::new(), Vec::new()),
    };
    let sort = match inp.sort.trim() {
        "" => String::new(),
        s if SORTS.contains(&s) => s.to_string(),
        s => return Err(format!("Unbekannte Routing-Vorgabe „{s}“")),
    };
    let me = id.unwrap_or(0);
    let others = all();
    if others.iter().any(|e| e.id != me && e.slug == slug) {
        return Err(format!("Den Pfad „/{slug}“ hat schon ein anderer Endpoint"));
    }
    if !host.is_empty() && others.iter().any(|e| e.id != me && e.host == host) {
        return Err(format!("Den Host „{host}“ hat schon ein anderer Endpoint"));
    }
    if id.is_none() && others.len() >= MAX {
        return Err(format!("Höchstens {MAX} Endpoints"));
    }
    Ok(Clean {
        slug,
        name,
        description,
        host,
        geo,
        models_allow,
        models_block,
        providers_only,
        providers_ignore,
        mcp_only,
        mcp_ignore,
        sort,
        zdr: inp.zdr,
        enabled: inp.enabled,
        public: inp.public,
    })
}

/// Anlegen (`id` = None) oder ändern. Gibt die ID zurück.
pub fn save(c: &Clean, id: Option<i64>) -> i64 {
    let now = db::now();
    let ma = json!(c.models_allow).to_string();
    let mb = json!(c.models_block).to_string();
    let po = json!(c.providers_only).to_string();
    let pi = json!(c.providers_ignore).to_string();
    let mo = json!(c.mcp_only).to_string();
    let mi = json!(c.mcp_ignore).to_string();
    let zdr = i64::from(c.zdr);
    let en = i64::from(c.enabled);
    let pu = i64::from(c.public);
    let out = match id {
        Some(id) => {
            db::ex(
                "UPDATE endpoints SET slug=?, name=?, description=?, host=?, geo=?, models_allow=?, models_block=?, providers_only=?, \
                 providers_ignore=?, mcp_only=?, mcp_ignore=?, sort=?, zdr=?, enabled=?, public=?, updated_at=? WHERE id=?",
                &[&c.slug, &c.name, &c.description, &c.host, &c.geo, &ma, &mb, &po, &pi, &mo, &mi, &c.sort, &zdr, &en, &pu, &now, &id],
            );
            id
        }
        None => {
            let pos = db::q1("SELECT COALESCE(MAX(position), 0) + 1 p FROM endpoints", &[]).map(|r| r.i64("p")).unwrap_or(1);
            let new_id = db::conn().ok().and_then(|c| db::ids::next(&c, db::ids::Kind::Endpoint).ok());
            db::ex(
                "INSERT INTO endpoints(id, slug, name, description, host, geo, models_allow, models_block, providers_only, providers_ignore, \
                 mcp_only, mcp_ignore, sort, zdr, enabled, public, position, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                &[&new_id, &c.slug, &c.name, &c.description, &c.host, &c.geo, &ma, &mb, &po, &pi, &mo, &mi, &c.sort, &zdr, &en, &pu, &pos, &now, &now],
            )
        }
    };
    invalidate();
    out
}

/// Löschen.
pub fn delete(id: i64) -> bool {
    let n = db::ex_count("DELETE FROM endpoints WHERE id=?", &[&id]);
    invalidate();
    n > 0
}

/// Reihenfolge verschieben (`dir` < 0 = nach oben).
pub fn move_by(id: i64, dir: i64) {
    let list = all();
    let Some(i) = list.iter().position(|e| e.id == id) else { return };
    let j = if dir < 0 { i.checked_sub(1) } else { (i + 1 < list.len()).then_some(i + 1) };
    let Some(j) = j else { return };
    let mut ids: Vec<i64> = list.iter().map(|e| e.id).collect();
    ids.swap(i, j);
    for (pos, eid) in ids.iter().enumerate() {
        db::ex("UPDATE endpoints SET position=? WHERE id=?", &[&((pos as i64) + 1), eid]);
    }
    invalidate();
}

/// Nutzung je Endpoint der letzten `days` Tage: Slug → (Requests, Kosten).
pub fn usage_by_endpoint(days: i64) -> std::collections::HashMap<String, (i64, f64)> {
    let since = db::now() - (days as f64) * 86_400.0;
    db::q(
        "SELECT endpoint, COUNT(*) n, COALESCE(SUM(cost), 0) c FROM usage WHERE endpoint IS NOT NULL AND ts >= ? GROUP BY endpoint",
        &[&since],
    )
    .iter()
    .map(|r| (r.str("endpoint").to_string(), (r.i64("n"), r.f64("c"))))
    .collect()
}

/// Einmalig: alte Einstellung `geo_hosts` (Zeilen `hostname = geo`) in Endpoints übernehmen und leeren.
pub fn migrate_geo_hosts(c: &Connection) -> rusqlite::Result<()> {
    let raw: String = c.query_row("SELECT v FROM settings WHERE k='geo_hosts'", [], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(());
    }
    let now = db::now();
    let mut pos: i64 = c.query_row("SELECT COALESCE(MAX(position), 0) FROM endpoints", [], |r| r.get(0)).unwrap_or(0);
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((h, g)) = t.split_once('=') else { continue };
        let host = crate::core::geo::host_only(h);
        let Some(geo) = crate::core::geo::norm(g.trim()) else { continue };
        if !crate::core::geo::valid_hostname(&host) {
            continue;
        }
        let taken: i64 = c.query_row("SELECT COUNT(*) FROM endpoints WHERE host=?", [&host], |r| r.get(0)).unwrap_or(0);
        if taken > 0 {
            continue;
        }
        let mut base = slugify(host.split('.').next().unwrap_or("endpoint"));
        if base.is_empty() || RESERVED.contains(&base.as_str()) {
            base = format!("{}-host", if base.is_empty() { "endpoint" } else { &base });
        }
        let mut slug = base.clone();
        let mut n = 2;
        while c.query_row("SELECT COUNT(*) FROM endpoints WHERE slug=?", [&slug], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0 {
            slug = format!("{base}-{n}");
            n += 1;
        }
        let geo_v = if geo == "global" { "" } else { geo };
        let name = match geo {
            "global" => "Global".to_string(),
            g => g.to_uppercase(),
        };
        pos += 1;
        c.execute(
            "INSERT INTO endpoints(slug, name, description, host, geo, enabled, public, position, created_at, updated_at) VALUES(?,?,?,?,?,1,1,?,?,?)",
            rusqlite::params![slug, name, "", host, geo_v, pos, now, now],
        )?;
    }
    c.execute("UPDATE settings SET v='' WHERE k='geo_hosts'", [])?;
    invalidate();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("EU Coding"), "eu-coding");
        assert_eq!(slugify("  Größe & Tempo! "), "grose-tempo");
        assert_eq!(slugify("---"), "");
        assert!(valid_slug("eu"));
        assert!(valid_slug("eu-2"));
        assert!(!valid_slug("-eu"));
        assert!(!valid_slug("EU"));
        assert!(!valid_slug(""));
        assert!(!valid_slug("a/b"));
    }

    #[test]
    fn pattern_input() {
        assert_eq!(patterns("anthropic/*\nopenai/gpt-5*, openai/gpt-5*").unwrap(), vec!["anthropic/*", "openai/gpt-5*"]);
        assert!(patterns("an*thropic").is_err());
        assert!(patterns("a b").is_err());
        assert!(patterns("").unwrap().is_empty());
    }
}
