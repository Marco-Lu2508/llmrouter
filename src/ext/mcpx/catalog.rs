//! Werkzeugverzeichnis: alle erlaubten Server und Werkzeuge eines Nutzers bündeln.
//!
//! Fremde Server listet der Aufrufer gar nicht erst (Server-Freigabe in `gw_mcp::may_use`
//! plus Access Group); hier kommen nur noch Endpoint-Filter, Listen und Preise dazu.
//! Namen am ` /mcp`-Endpunkt: `alias__tool`, eindeutig gemacht und auf 128 Zeichen begrenzt.

use std::collections::HashMap;
use std::time::Instant;

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::gw_mcp;

/// Öffentlicher Werkzeug-Eintrag im Katalog.
#[derive(Debug, Clone)]
pub struct ToolRef {
    /// Öffentlicher Name (`alias__tool`).
    pub fq: String,
    /// Server-Alias (DB-Name).
    pub alias: String,
    /// Server-ID.
    pub srv_id: i64,
    /// Roher Werkzeugname beim Server.
    pub name: String,
    /// Unveränderte Werkzeug-Definition des Servers.
    pub def: Value,
}

/// Kollisionen über einen Hash des Werkzeugnamens auflösen (stabil, reihenfolgeunabhängig):
/// `alias__tool~<8 Hex>` aus SHA-256(tool). Ist auch das belegt, zählen wir weiter.
pub fn fq_name(alias: &str, tool: &str, taken: &std::collections::HashSet<String>) -> String {
    let mut base = format!("{alias}__{tool}");
    if base.chars().count() > 128 {
        base = base.chars().take(128).collect();
    }
    if !taken.contains(&base) {
        return base;
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(tool.as_bytes());
    let hex: String = hex::encode(&h.finalize()[..8]);
    let mut cand = format!("{base}~{hex}");
    if cand.chars().count() > 128 { cand = cand.chars().take(128).collect(); }
    if !taken.contains(&cand) {
        return cand;
    }
    let mut n = 2u32;
    loop {
        let c2 = format!("{cand}~{n}");
        let c2: String = if c2.chars().count() > 128 { c2.chars().take(128).collect() } else { c2 };
        if !taken.contains(&c2) {
            return c2;
        }
        n += 1;
    }
}

/// Darf der Nutzer diesen Server über den aktuellen Endpoint sehen?
/// Die Listen stehen am Endpoint (`mcp_only`/`mcp_ignore`, Server-IDs wie bei
/// `providers_only`/`providers_ignore`); ohne aktuellen Endpoint zählt nur der Server selbst.
pub fn endpoint_allows(srv: &Row) -> bool {
    let Some(ep) = crate::core::endpoints::current() else { return true };
    ep.mcp_ok(srv.i64("id"))
}

/// Server, die der Nutzer überhaupt benutzen darf (Aktiv, Freigabe, Access Group, Endpoint).
pub fn visible_servers(key: &Row, user: &Row) -> Vec<Row> {
    db::q("SELECT * FROM mcp_servers WHERE enabled=1 ORDER BY name", &[])
        .into_iter()
        .filter(|s| gw_mcp::may_use(s, user) && group_allows(key, user, s.str("name")) && endpoint_allows(s))
        .collect()
}

/// Access Group wie im Durchreicher (Admins ausgenommen, Sub-Keys nicht).
pub fn group_allows(key: &Row, user: &Row, server: &str) -> bool {
    (user.str("role") == "admin" && !crate::ext::v3::ephemeral::is_ephemeral_key_row(key))
        || crate::ext::v3::access_groups::allows_mcp(key.i64("id"), user.i64("id"), server)
}

/// Soll die Werkzeugliste durch Meta-Tools ersetzt werden?
/// Reihenfolge: Key-Einstellung (`mcp_meta_tools`: 0/1) → Header `x-lr-mcp-meta` → Schwelle (Standard 40).
pub fn use_meta(key: &Row, headers: Option<&axum::http::HeaderMap>, total: usize) -> bool {
    if let Some(v) = key.opt_str("mcp_meta_tools").filter(|s| !s.trim().is_empty()) {
        return v.trim() == "1";
    }
    if let Some(h) = headers
        && let Some(v) = h.get("x-lr-mcp-meta").and_then(|x| x.to_str().ok()).map(str::trim)
    {
        return matches!(v, "1" | "true" | "on");
    }
    total > threshold()
}

/// Schwelle ab dieser Werkzeugzahl (Einstellung `mcp_meta_threshold`, Standard 40).
pub fn threshold() -> usize {
    crate::db::get_setting("mcp_meta_threshold").trim().parse::<usize>().ok().filter(|n| *n > 0).unwrap_or(40)
}

/// Kurzer Cache je Nutzer, Key und Verbindung (Server → Werkzeuglisten). 30 s.
/// Schlüssel ist `(user_id, srv_id, key_hash)` – die Upstream-Sitzung gehört einem Key;
/// ein zweiter Key desselben Nutzers darf sie nicht erben.
type CacheKey = (i64, i64, String);
type CacheEntry = (Instant, Vec<Value>, Option<String>);

#[derive(Debug)]
pub struct Cache {
    map: std::sync::Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl Default for Cache {
    fn default() -> Self {
        Self { map: std::sync::Mutex::new(HashMap::new()) }
    }
}

impl Cache {
    fn ck(uid: i64, srv_id: i64, key_hash: &str) -> CacheKey {
        (uid, srv_id, key_hash.to_string())
    }
    pub fn get(&self, uid: i64, srv_id: i64, key_hash: &str) -> Option<(Vec<Value>, Option<String>)> {
        let mut m = self.map.lock().ok()?;
        let k = Self::ck(uid, srv_id, key_hash);
        let (at, tools, sid) = m.get(&k)?;
        if at.elapsed().as_secs() > 30 {
            m.remove(&k);
            return None;
        }
        // Zeit NICHT zurücksetzen: Ablauf bleibt an den Fetch gebunden.
        Some((tools.clone(), sid.clone()))
    }
    pub fn put(&self, uid: i64, srv_id: i64, key_hash: &str, tools: Vec<Value>, sid: Option<String>) {
        if let Ok(mut m) = self.map.lock() {
            if m.len() > 2048 {
                m.retain(|_, (at, _, _)| at.elapsed().as_secs() <= 30);
            }
            m.insert(Self::ck(uid, srv_id, key_hash), (Instant::now(), tools, sid));
        }
    }
    pub fn invalidate(&self, uid: i64) {
        if let Ok(mut m) = self.map.lock() {
            m.retain(|(u, _, _), _| *u != uid);
        }
    }
    pub fn invalidate_server(&self, srv_id: i64) {
        if let Ok(mut m) = self.map.lock() {
            m.retain(|(_, s, _), _| *s != srv_id);
        }
    }
}

/// Meta-Tools für den Such-Modus (immer dieselben Namen/Schemas).
pub fn meta_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "search_tools",
            "title": "Werkzeuge suchen",
            "description": "Search the bundled MCP tools by name, description and schema. Returns matching public names (alias__tool). Use describe_tool for the full definition, then call_tool.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string", "description": "Search terms"},
                "limit": {"type": "integer", "description": "Max results (default 20, max 100)"}
            }, "required": ["query"]}
        }),
        json!({
            "name": "describe_tool",
            "title": "Werkzeug beschreiben",
            "description": "Return the full definition (schema, annotations) of one bundled tool by its public name.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string", "description": "Public name, e.g. github__search_code"}
            }, "required": ["name"]}
        }),
        json!({
            "name": "call_tool",
            "title": "Werkzeug aufrufen",
            "description": "Call one bundled tool by its public name. All rules (lists, approvals, prices) apply exactly as for a direct call.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string"},
                "arguments": {"type": "object"}
            }, "required": ["name"]}
        }),
        json!({
            "name": "run_plan",
            "title": "Plan ausführen",
            "description": "Run several tool calls as a server-side plan (JSON steps, no code execution). Each step runs all checks. Arguments may reference earlier results with $0, $1, …",
            "inputSchema": {"type": "object", "properties": {
                "steps": {"type": "array", "items": {"type": "object", "properties": {
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"}
                }, "required": ["tool"]}, "description": "Max 20 steps"}
            }, "required": ["steps"]}
        }),
    ]
}

/// Ergebnis eines Katalog-Aufrufs (auch für Chat und eingebaute Tools).
#[derive(Debug, Clone)]
pub enum ToolOutcome {
    /// Fertiges Werkzeug-Ergebnis des Servers (`CallToolResult`).
    Ok { result: Value, cost: f64 },
    /// Menschliche Freigabe nötig; `approval_id` + Argument-Hash an den Aufrufer.
    NeedsApproval { approval_id: String, args_hash: String, tool: String },
    /// Anmeldung beim Upstream nötig (OAuth o. ä.); `url` zur Anmeldeseite (ggf. leer).
    NeedsLogin { url: String },
    /// Fehler mit Meldung (JSON-RPC-Fehler oder nicht erreichbar).
    Err { message: String, status: u16 },
}

/// Eingebaute Server registrieren sich hier. `call` bekommt den vollständigen Kontext
/// (besitzend, damit Tasks möglich sind): Nutzer, Key, Header, Host und Freigabe-ID stehen
/// zur Verfügung, damit eingebaute Werkzeuge dieselben Prüfungen durchlaufen und buchen können.
/// `visible(ctx)` entscheidet, ob der Server für diesen Key/Nutzer sichtbar ist.
pub trait LocalServer: Send + Sync {
    fn alias(&self) -> &str;
    fn tools(&self) -> Vec<Value>;
    fn visible(&self, _ctx: &Ctx) -> bool {
        true
    }
    fn call(&self, ctx: Ctx, tool: &str, args: Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolOutcome> + Send>>;
}

static LOCAL: std::sync::LazyLock<std::sync::Mutex<Vec<std::sync::Arc<dyn LocalServer>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

/// Eingebauten Server registrieren (Modul-Start oder Test).
pub fn register_local(s: std::sync::Arc<dyn LocalServer>) {
    if let Ok(mut v) = LOCAL.lock() {
        v.retain(|x| x.alias() != s.alias());
        v.push(s);
    }
}

/// Alle registrierten eingebaute Server.
pub fn local_servers() -> Vec<std::sync::Arc<dyn LocalServer>> {
    LOCAL.lock().map(|v| v.clone()).unwrap_or_default()
}

/// Eingebauter Server zu einem Alias.
pub fn local_server(alias: &str) -> Option<std::sync::Arc<dyn LocalServer>> {
    local_servers().into_iter().find(|s| s.alias() == alias)
}

/// Kontext eines Katalog-Aufrufs (Chat, Meta-Tools, `/mcp`).
/// Besitzend (keine Referenzen), damit Aufrufe in Tasks laufen können.
/// `clone()` ist billig genug für die Zwischenspeicherung in einem Request.
#[derive(Clone)]
pub struct Ctx {
    pub st: crate::state::AppState,
    pub key: Row,
    pub user: Row,
    pub headers: Option<axum::http::HeaderMap>,
    pub host: String,
    pub wish: Option<String>,
    /// Welcher Endpunkt ruft auf ("/mcp", "/mcp/router", "/mcp/admin") - eingebaute
    /// Server sehen nur Werkzeuge in ihrer Rolle (z. B. Admin nie ueber /mcp).
    pub endpoint: String,
    /// Freigabe-ID des Menschen (wenn der Aufrufer eine hat).
    pub approval_id: Option<String>,
    pub cache: std::sync::Arc<Cache>,
}

impl Ctx {
    /// Mit anderer Freigabe-ID (z. B. je Schritt eines Plans).
    pub fn with_approval(&self, id: Option<String>) -> Ctx {
        let mut c = self.clone();
        c.approval_id = id;
        c
    }

    /// Mit anderem Endpunkt (z. B. Manueller Direktaufruf des /mcp/router-Endpunkts).
    pub fn with_endpoint(&self, ep: &str) -> Ctx {
        let mut c = self.clone();
        c.endpoint = ep.to_string();
        c
    }
}

/// Katalog-Liste für Chat und eingebaute Tools (Meta-Modus inklusive).
pub async fn list(ctx: &Ctx) -> Vec<Value> {
    super::aggregate::list(ctx).await
}

/// Einzelaufruf für Chat und eingebaute Tools – dieselben Prüfungen wie `/mcp`.
pub async fn call(ctx: &Ctx, name: &str, args: Value) -> ToolOutcome {
    super::aggregate::call_tool(ctx, name, args).await
}
