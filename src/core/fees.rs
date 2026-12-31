//! Gebühren-Zähler für Hosted-/Server-Tools (Anbieter führt aus, Gebühr steht NICHT in Token-Preisen).
//!
//! Eiserne Regel: Der Betreiber darf nie mehr an den Anbieter zahlen, als er dem Nutzer berechnet.
//! Jede Gebühr kommt aus der ANTWORT des Anbieters (Usage/Output-Items), nie aus dem Request.
//! Was nicht sicher zählbar ist, bleibt blockiert (klare 400). Geprüft gegen die offiziellen
//! Preisseiten (Jede Zahl mit Doc-URL an der Tabelle):
//! - OpenAI: https://developers.openai.com/api/docs/pricing (Tools-Tabelle) +
//!   Tool-Guides (Shell/Code-Interpreter/Image/MCP/Computer).
//! - Anthropic: https://platform.claude.com/docs/en/about-claude/pricing (Web Search $10/1.000,
//!   Code Execution $0,05/Std. ab 5 min, Freikontingent NICHT eingerechnet;
//!   Web Fetch keine Zusatzgebühr) + Tool-Seiten (usage.iterations für Advisor/Compaction,
//!   inference_geo us 1,1×). Vertex (Google-managed) – Web Search $10/1.000 laut
//!   https://docs.cloud.google.com/model-garden/partner-models/pricing (Partner Models Pricing,
//!   “Web Search Request $10 per 1000 searches”). Bedrock: keine Server-Tool-Preiszeile in der
//!   offiziellen Preisliste gefunden (https://aws.amazon.com/bedrock/pricing/) – dort bleibt
//!   alles Gebührenpflichtige 400, bis ein Beleg vorliegt (s. `family`).

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::{Map, Value, json};

use crate::core::Route;
use crate::db::{self, RowExt};

// ---------------------------------------------------------------------------
// Preis-Tabelle (alle Beträge USD; Doc-URLs an jeder Zeile)
// ---------------------------------------------------------------------------

/// OpenAI Web-Suche: $10/1k Calls (+ Search-Content-Tokens zu Modellraten, stehen in `usage`).
/// Web search (incl. images) $10.00/1k; Preview (reasoning) $10/1k; Preview (andere) $25/1k
/// ohne Content-Tokens. Quelle: https://developers.openai.com/api/docs/pricing (Tools).
pub const OAI_WEB_SEARCH_PER_CALL: f64 = 10.0 / 1000.0;
/// Preview-Satz für andere Modelle ($25/1k). Unterscheidung: Tool-Typ `web_search_preview`
/// ohne Reasoning-Modell – der Router kennt die Reasoning-Eigenschaft nicht sicher;
/// konservativ immer den höheren Satz nehmen, wenn der Typ `web_search_preview` ist UND
/// das Modell kein Reasoning-Modell ist. Da `web_search` (neu) ohnehin $10 kostet und
/// Preview-Reasoning ebenfalls $10, ist nur Preview-nicht-Reasoning teurer ($25).
/// Wir lösen das über `preview_other` an der Aufrufstelle (kein Reasoning → $25).
pub const OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL: f64 = 25.0 / 1000.0;

/// OpenAI Container (Hosted Shell + Code Interpreter): pro 20-min-Session je Container,
/// minutenweise, 5-min-Minimum. Der Router bucht konservativ die volle 20-min-Session
/// (nie niedriger rechnen). 1 GB $0,03 / 4 GB $0,12 / 16 GB $0,48 / 64 GB $1,92.
/// Quelle: https://developers.openai.com/api/docs/pricing (Tools „Containers“).
/// Speicher-Stufen laut Code-Interpreter-Guide (1g Default, 4g, 16g, 64g):
/// https://developers.openai.com/api/docs/guides/tools-code-interpreter
pub fn oai_container_price(mem_gb: f64) -> f64 {
    if mem_gb >= 64.0 { 1.92 } else if mem_gb >= 16.0 { 0.48 } else if mem_gb >= 4.0 { 0.12 } else { 0.03 }
}

/// Container-Session-Fenster laut Doku: 20 Minuten Inaktivität → abgelaufen; danach neue Session.
/// Quelle: Code-Interpreter-Guide „Expiration“ (https://developers.openai.com/api/docs/guides/tools-code-interpreter)
/// und Container-API `expires_after {anchor: last_active_at, minutes: 20}` (Shell-Guide).
pub const OAI_CONTAINER_TTL_S: f64 = 20.0 * 60.0;

/// OpenAI File-Suche: $2,50/1k Calls (nur Responses) + Storage $0,10/GB-Tag (1 GB frei).
/// Quelle: https://developers.openai.com/api/docs/pricing (Tools). Ohne Vector-Store-API
/// bleibt das Tool blockiert (Speicher läuft zeitbasiert weiter – Dauerleck ohne Tagesabrechnung).
pub const OAI_FILE_SEARCH_PER_CALL: f64 = 2.50 / 1000.0;

/// OpenAI Bild-Generation im Responses-Tool: Bild-Output-Tokens zu Bildraten des Bild-Modells.
/// gpt-image-2.5-sunburst/flare + gpt-image-2: Image-Output $30/1M, Image-Input $8/1M,
/// Text-Input $5/1M (Cached $2/$1,25). Quelle: https://developers.openai.com/api/docs/pricing
/// („Images“) + Modellseite https://developers.openai.com/api/docs/models/gpt-image-2.5-sunburst.
/// Kein Preis pro Call – die Kosten stehen in den Bild-Tokens der `usage`.
pub const OAI_IMAGE_OUT_PER_MTOK: f64 = 30.0;
/// Bild-Tool ohne `image_tokens` in `usage` (Form nicht belegt bzw. Stream-Abbruch): je Bild konservativ so viele
/// Output-Tokens buchen wie das größte dokumentierte Format in höchster Qualität (≈ 6.240) plus Teilbilder –
/// nie 0 $ für ein erzeugtes Bild.
pub const OAI_IMAGE_FALLBACK_TOKENS: f64 = 8_000.0;

/// Gebühren-Parameter eines OpenAI-Requests für die Stream-Zählung: (Web-Suche-Preis je Call,
/// Container-GB code_interpreter, Container-GB shell) – größte deklarierte Größe je Typ (konservativ).
pub fn oai_fee_params(request_body: &Value) -> (f64, f64, f64) {
    let sizes = container_tool_sizes(request_body);
    let max_for = |ty: &str| sizes.iter().filter(|(t, _)| t == ty).map(|(_, g)| *g).fold(1.0_f64, f64::max);
    let main_model = request_body.get("model").and_then(Value::as_str).unwrap_or("");
    let preview_other = request_body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|ts| ts.iter().any(|t| t.get("type").and_then(Value::as_str) == Some("web_search_preview")))
        && !is_reasoning_model(main_model);
    let ws = if preview_other { OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL } else { OAI_WEB_SEARCH_PER_CALL };
    (ws, max_for("code_interpreter"), max_for("shell"))
}
/// Ist das Bild-Modell in der belegten Preisliste? (gpt-image-2, 2.5-sunburst/flare, 2.6-*)
/// Quelle: Preis-Seite „Images“ + Modellseiten (s. o.). Unbekannte Modelle → 400 statt schätzen.
pub fn oai_image_out_per_mtok_known(model: &str) -> bool {
    let m = model.to_lowercase();
    m.starts_with("gpt-image-2") || m.starts_with("gpt-image-2.5") || m.starts_with("gpt-image-2.6")
}
pub const OAI_IMAGE_IN_PER_MTOK: f64 = 8.0;

/// Anthropic Web-Suche: $10 USD pro 1.000 Suchen (+ Tokens). Jede Suche zählt 1, Fehler nicht.
/// Quelle: https://platform.claude.com/docs/en/about-claude/pricing („Web search tool“)
/// + https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool.
pub const AN_WEB_SEARCH_PER_CALL: f64 = 10.0 / 1000.0;

/// Anthropic Code Execution: $0,05/Std./Container, Mindestlaufzeit 5 min (ohne Web Search/Fetch
/// im Request: dann frei). Freikontingent (1.550 Std./Monat pro Org) wird NICHT eingerechnet,
/// weil es nicht pro Nutzer gilt (Betreiber-Entscheidung). Quelle: Pricing-Seite
/// („Code execution tool“) + https://platform.claude.com/docs/en/agents-and-tools/tool-use/code-execution-tool.
pub const AN_CODE_EXEC_PER_HOUR: f64 = 0.05;
pub const AN_CODE_EXEC_MIN_S: f64 = 5.0 * 60.0;

/// Anthropic Web Fetch: keine Zusatzgebühr (nur Tokens). Quelle: Pricing-Seite („Web fetch tool“).
pub const AN_WEB_FETCH_PER_CALL: f64 = 0.0;

/// `inference_geo: "us"`: 1,1× auf alle Token-Preise (inkl. Cache). Nur Claude ≥4.6.
/// Quelle: https://platform.claude.com/docs/en/about-claude/pricing („Data residency pricing“)
/// + https://platform.claude.com/docs/en/manage-claude/data-residency.
pub const GEO_US_FACTOR: f64 = 1.1;

/// Anbieter-Familie für Gebühren (gesetzliche Preise nur mit Doku-Beleg je Familie).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// OpenAI direkt (Responses nativ).
    OpenAi,
    /// Anthropic direkt (Claude API, first-party).
    AnthropicDirect,
    /// Anthropic auf Vertex/Google (Google-managed: Web-Suche $10/1k belegt; Anthropic-managed: Standardraten).
    Vertex,
    /// Bedrock: keine Server-Tool-Preiszeile in der offiziellen Liste – alles Gebührenpflichtige 400.
    Bedrock,
    /// Alles andere (OpenRouter u. ä.): keine bekannten Gebührensätze – 400.
    Other,
}

/// Familie aus der Route bestimmen. Bedrock-Invoke (`bedrock-runtime`/amazonaws) und
/// Mantle-und Azure-Foundry-Deployments ohne CCU-Beleg fallen auf `Other`/`Bedrock`.
pub fn family(route: &Route) -> Family {
    let base = route.base_url.to_lowercase();
    let pname = route.pname.to_lowercase();
    if route.ptype == "anthropic" {
        // Azure Foundry (Claude): keine belegten Server-Tool-Sätze → wie unbekannt (fail-closed)
        if crate::azure::is_azure_route(route) {
            return Family::Other;
        }
        if base.contains("bedrock-runtime") || base.contains("amazonaws.com") || route_upstream_bedrock(route) {
            return Family::Bedrock;
        }
        if base.contains("aiplatform.googleapis.com") || pname.contains("vertex") || vertex_key(route) {
            return Family::Vertex;
        }
        // Nur die echte Claude-API zählt als Anthropic direkt – fremde Anthropic-kompatible Anbieter (Reseller,
        // Proxys) haben eigene oder keine Server-Tool-Preise → Other (fail-closed)
        if base.contains("api.anthropic.com") || pname == "anthropic" || pname.starts_with("anthropic-") {
            return Family::AnthropicDirect;
        }
        return Family::Other;
    }
    if route.ptype == "openai" {
        // Echte OpenAI-API direkt (api.openai.com oder Provider-Name „openai“ wie in is_native).
        if base.contains("api.openai.com") || pname == "openai" {
            return Family::OpenAi;
        }
        return Family::Other;
    }
    Family::Other
}

fn route_upstream_bedrock(route: &Route) -> bool {
    route.upstream_model.starts_with("eu.") || route.upstream_model.starts_with("us.") || route.upstream_model.starts_with("global.")
}

fn vertex_key(route: &Route) -> bool {
    route.api_key_enc.as_deref().map(|k| crate::security::decrypt(Some(k))).is_some_and(|k| crate::vertex::is_sa(&k))
}

/// Darf diese Route gebührenpflichtige Server-/Hosted-Tools ausführen?
/// Nur Familien mit belegten Sätzen (OpenAi, AnthropicDirect, Vertex-Web-Suche).
/// Bedrock/Other: kein Beleg → 400 (s. Aufrufer).
pub fn fee_tools_allowed(route: &Route) -> bool {
    matches!(family(route), Family::OpenAi | Family::AnthropicDirect | Family::Vertex)
}

// ---------------------------------------------------------------------------
// Gezählte Gebühren (Ergebnis der Antwort-Auswertung)
// ---------------------------------------------------------------------------

/// Gezählte Gebühren eines Requests (aus der Anbieter-Antwort, nie aus dem Request).
#[derive(Clone, Debug, Default)]
pub struct Fees {
    /// Summe aller Gebühren in USD (wird als eigener Posten zu cost addiert).
    pub total: f64,
    /// OpenAI/Anthropic Web-Suchen (Calls).
    pub web_search_calls: i64,
    /// Container-Sessions (OpenAI neu; Anthropic Code-Execution-Requests ohne Web-Tool).
    pub container_sessions: i64,
    /// OpenAI Code-Interpreter-Calls (Info; Gebühr steht in container_sessions).
    pub code_interpreter_calls: i64,
    /// OpenAI Bild-Generierungs-Calls.
    pub image_calls: i64,
    /// Anthropic Code-Execution-Requests (Info).
    pub code_exec_requests: i64,
    /// Anthropic Advisor-Iterationen (Info; Gebühr = deren Token-Kosten, s. iterations).
    pub advisor_calls: i64,
    /// Compaction-Iterationen (Schwelle + On-Demand; Gebühr = deren Token-Kosten).
    pub compaction_calls: i64,
    /// Bild-Output-Tokens (OpenAI usage-Bilddetails) – für die Anzeige.
    pub image_out_tokens: i64,
    /// OpenAI File-Search-Calls (Responses, $2,50/1k laut Preis-Seite).
    pub file_search_calls: i64,
}

impl Fees {
    pub fn is_zero(&self) -> bool { self.total <= 0.0 && self.web_search_calls == 0 && self.container_sessions == 0 }

    /// Spalten für die usage-Zeile (eigene Spalten, damit Statistik/Abteilungskosten sie zeigen).
    pub fn cols(&self) -> crate::db::Row {
        let mut m = crate::db::Row::new();
        let mut put = |k: &str, v: serde_json::Value| { m.insert(k.to_string(), v); };
        put("fee_cost", json!(self.total));
        put("web_search_calls", json!(self.web_search_calls));
        put("container_sessions", json!(self.container_sessions));
        put("image_calls", json!(self.image_calls));
        put("advisor_calls", json!(self.advisor_calls));
        put("compaction_calls", json!(self.compaction_calls));
        put("image_out_tokens", json!(self.image_out_tokens));
        put("file_search_calls", json!(self.file_search_calls));
        m
    }

    /// `fee_details` für Antworten (`usage.fee_details` / Top-Level), nur gesetzte Felder.
    pub fn details(&self) -> Value {
        let mut o = Map::new();
        o.insert("fee_cost".into(), json!(self.total));
        if self.web_search_calls != 0 { o.insert("web_search_calls".into(), json!(self.web_search_calls)); }
        if self.container_sessions != 0 { o.insert("container_sessions".into(), json!(self.container_sessions)); }
        if self.image_calls != 0 { o.insert("image_calls".into(), json!(self.image_calls)); }
        if self.advisor_calls != 0 { o.insert("advisor_calls".into(), json!(self.advisor_calls)); }
        if self.compaction_calls != 0 { o.insert("compaction_calls".into(), json!(self.compaction_calls)); }
        if self.file_search_calls != 0 { o.insert("file_search_calls".into(), json!(self.file_search_calls)); }
        Value::Object(o)
    }
}

fn num(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.parse().unwrap_or(0.0),
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        _ => 0.0,
    }
}

fn int(v: Option<&Value>) -> i64 { num(v) as i64 }

// ---------------------------------------------------------------------------
// OpenAI Responses: aus output[] / usage / Stream-Items zählen
// ---------------------------------------------------------------------------

/// Speicher-Size aus der Tool-Konfiguration (Request) je Tool-Typ:
/// code_interpreter.container.memory_limit ("1g"|"4g"|"16g"|"64g", Default 1 GB – Guide belegt),
/// shell.environment.memory_limit (analog; Default 1 GB – Containers-API `1g` im Beispiel).
/// Rückgabe: (Tool-Typ, GB). Container-Items im Output tragen nur die ID – die Größe kommt
/// aus der Konfiguration (Aufgabe: „Größe aus der Tool-Konfiguration, Standard laut Doku“).
pub fn container_tool_sizes(request_body: &Value) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    let Some(tools) = request_body.get("tools").and_then(Value::as_array) else { return out };
    for t in tools {
        let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
        let gb = match ty {
            "code_interpreter" => {
                let c = t.get("container");
                parse_gb(c.and_then(|c| c.get("memory_limit")).and_then(Value::as_str))
            }
            "shell" => {
                let e = t.get("environment");
                parse_gb(e.and_then(|e| e.get("memory_limit")).and_then(Value::as_str))
            }
            _ => continue,
        };
        out.push((ty.to_string(), gb));
    }
    out
}

fn parse_gb(s: Option<&str>) -> f64 {
    match s {
        Some(v) => {
            let t = v.trim().trim_end_matches(['g', 'G']);
            t.parse::<f64>().ok().filter(|x| *x > 0.0).unwrap_or(1.0)
        }
        None => 1.0, // Default 1 GB (Code-Interpreter-Guide: „Leaving out memory_limit keeps the default 1 GB tier“)
    }
}

/// Belegte Reasoning-Familien (M3): nur für sie gilt der $10-Preview-Satz belegbar.
/// Umgekehrt (Default) ist alles andere „andere“ mit $25/1k (Preis-Seite „Web search
/// preview (other models) $25.00/1k calls“,
/// https://developers.openai.com/api/docs/pricing). Die positive Liste ist bewusst
/// eng (o-Serie, GPT-5-Reasoning, codex) – unbekannte Modelle fallen auf $25.
pub fn is_reasoning_model(upstream_model: &str) -> bool {
    let m = upstream_model.to_lowercase();
    // Belegte Reasoning-Familien (gpt-5-Reihe ab gpt-5/o3/o4 + Codex).
    const REASONING: &[&str] = &["o1-", "o3-", "o4-", "codex-"];
    if REASONING.iter().any(|p| m.starts_with(p)) {
        return true;
    }
    // GPT-5-Hauptmodell (ohne "-chat"/"-mini" als reine Chat-Variante): gpt-5* ist
    // Reasoning; gpt-5-chat/gpt-5-mini gelten als „andere" (Preview $25).
    if m.starts_with("gpt-5")
        && !m.starts_with("gpt-5-chat") && !m.starts_with("gpt-5-mini") && !m.starts_with("gpt-5-nano")
    {
        return true;
    }
    // Exakte Kurzformen ohne Suffix.
    matches!(m.as_str(), "o1" | "o3" | "o4" | "gpt-5" | "codex-mini" | "codex-mini-latest")
}

/// Container-ID aus einem Output-/Stream-Item (code_interpreter_call.container_id;
/// shell_call trägt keine Container-ID in der Doku – dort zählt der Aufruf als neue Session,
/// es sei denn, die Environment war `container_reference` mit bekannter ID).
fn item_container_id(item: &Value) -> Option<String> {
    item.get("container_id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
        .or_else(|| item.get("environment").and_then(|e| e.get("container_id")).and_then(Value::as_str).map(str::to_string))
}

/// Session-Registry: bekannte Container-IDs mit Ablauf (20 min). Neue ID = neue Session;
/// bekannte ID vor Ablauf = Wiederverwendung (keine Doppelzählung); nach Ablauf erneut zählen.
struct ContainerReg {
    // container_id → (last_seen_s, gb)
    seen: HashMap<String, (f64, f64)>,
}

static REGISTRY: LazyLock<Mutex<ContainerReg>> = LazyLock::new(|| Mutex::new(ContainerReg { seen: HashMap::new() }));

/// Für Tests: Registry leeren.
pub fn clear_containers() {
    REGISTRY.lock().seen.clear();
}

/// Eine Container-Nutzung melden. Rückgabe: Gebühr (0 wenn Wiederverwendung innerhalb des Fensters).
/// `cid=None` (Hosted Shell ohne ID in der Antwort): immer neue Session (konservativ).
/// Persistenz: Die Registry lebt im Prozess; zusätzlich wird sie in `fee_containers` gespiegelt,
/// damit ein Neustart die Wiederverwendung noch kennt (Ablauf 20 min, s. `seen_recent`).
pub fn container_fee(cid: Option<&str>, gb: f64, now_s: f64) -> f64 {
    let price = oai_container_price(gb);
    let Some(cid) = cid.filter(|s| !s.is_empty()) else { return price };
    // DB-Spiegel zuerst (Neustart/Parallel sicher): frische Zeile → Wiederverwendung.
    let fresh = db::q1("SELECT last_seen, mem_gb FROM fee_containers WHERE container_id=?", &[&cid])
        .map(|r| (r.f64("last_seen"), r.f64("mem_gb")))
        .unwrap_or((0.0, gb));
    let mut reg = REGISTRY.lock();
    // Ablauf zählt ab dem LETZTEN Sehen wohin die DB zeigt: der Prozess-Spiegel kann der DB
    // hinterherhängen (nach Neustart) oder voraus sein – maßgeblich ist die DB-Zeile, wenn sie
    // existiert (Test/Neustart stellt sie zurück). Nur wenn keine DB-Zeile da ist, gilt der Spiegel.
    let last = if fresh.0 > 0.0 { fresh.0 } else { reg.seen.get(cid).copied().map(|(t, _)| t).unwrap_or(0.0) };
    let reused = last > 0.0 && (now_s - last) < OAI_CONTAINER_TTL_S && (now_s - last) >= 0.0;
    reg.seen.insert(cid.to_string(), (now_s, gb));
    if reg.seen.len() > 10000 { reg.seen.clear(); }
    drop(reg);
    db::ex("INSERT INTO fee_containers(container_id, mem_gb, last_seen, first_seen) VALUES(?,?,?,?) \
            ON CONFLICT(container_id) DO UPDATE SET last_seen=excluded.last_seen, mem_gb=excluded.mem_gb",
        &[&cid, &gb, &now_s, &now_s]);
    if reused { 0.0 } else { price }
}

/// OpenAI-Gebühren aus einer fertigen Responses-Antwort zählen (non-stream + Background).
/// `request_body` liefert Container-Größen (Konfiguration); `user_id` scannt die Sessions
/// je Nutzer (fremde Container-IDs zählen nicht als Wiederverwendung desselben Nutzers —
/// die Registry ist global je Container-ID, was korrekt ist: eine Container-ID gehört
/// einem Konto; Wiederverwendung durch denselben Nutzer wird so erkannt).
/// `now_s`: Buchungszeitpunkt (für Ablauf/Fake-Uhren in Tests).
/// `seen_containers`: bereits im Stream gesehene Container-IDs (Stream-Abbruch) – werden
/// hier nicht doppelt gezählt, weil `container_fee` die Wiederverwendung erkennt.
pub fn fees_from_oai_response(resp: &Value, request_body: Option<&Value>, now_s: f64) -> Fees {
    let mut f = Fees::default();
    let sizes = request_body.map(container_tool_sizes).unwrap_or_default();
    // M1: größte deklarierte Größe je Typ (Maximum wie im Stream-Pfad) – bei mehreren
    // code_interpreter/shell-Tools unterschiedlicher Größe nie die kleinste nehmen.
    let gb_for = |ty: &str| -> f64 {
        sizes.iter().filter(|(t, _)| t == ty).map(|(_, g)| *g).fold(1.0_f64, f64::max)
    };
    let main_model = request_body.and_then(|b| b.get("model")).and_then(Value::as_str).unwrap_or("").to_string();
    // Tool-Typ je web_search-Call für Preview-Satz: aus der Konfiguration (Request) – wenn
    // `web_search_preview` konfiguriert ist und das (Haupt-)Modell kein Reasoning-Modell ist,
    // gilt $25/1k statt $10/1k (Preis-Seite).
    let preview_other = request_body
        .and_then(|b| b.get("tools")).and_then(Value::as_array)
        .map(|ts| ts.iter().any(|t| t.get("type").and_then(Value::as_str) == Some("web_search_preview")))
        .unwrap_or(false) && !is_reasoning_model(&main_model);
    let ws_price = if preview_other { OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL } else { OAI_WEB_SEARCH_PER_CALL };

    let items: Vec<Value> = resp.get("output").and_then(Value::as_array).cloned().unwrap_or_default();
    count_oai_items(&items, &mut f, ws_price, gb_for("code_interpreter"), gb_for("shell"), now_s);

    // Bild-Tokens aus usage: output_tokens_details.image_tokens (neue Form) – Bildkosten
    // zu $30/1M (s. o.). Bild-Input bleibt im Hauptmodell-Tarif (steht in input_tokens) —
    // nur der Bild-Output wird als Gebühr separat bewegt (Offenlegung in cost_details).
    // M4 (Befund geprüft, Doku gelesen): Die offiziellen Preis-/Guide-Seiten belegen,
    // dass image_tokens in usage.output_tokens enthalten sind (Details sind Teilmenge
    // der Totals: „Responses API requests include the mainline model's token usage in
    // addition to image generation costs“, https://developers.openai.com/api/docs/guides/image-generation;
    // Preis-Seite https://developers.openai.com/api/docs/pricing listet Bild-Output
    // $30/1M getrennt). Der Token-Posten in bill_f rechnet ct zum Hauptmodell-Output –
    // die Bild-Tokens stünden damit doppelt. Das herauszurechnen hieße, die
    // Hauptmodell-Tokenbuchung zu verändern (außerhalb der erlaubten Dateien:
    // src/responses/native.rs ist für diesen Task gesperrt). Bis der native Pfad das
    // unterstützt, bleibt die Doppelzählung bewusst als Überbuchung in die sichere
    // Richtung (Betreiber zahlt nie drauf) – s. Abschlussmeldung.
    let usage = resp.get("usage");
    f.image_out_tokens = oai_image_out_tokens(usage);
    if f.image_calls > 0 {
        if f.image_out_tokens > 0 {
            f.total += f.image_out_tokens as f64 * OAI_IMAGE_OUT_PER_MTOK / 1e6;
        } else {
            f.total += f.image_calls as f64 * OAI_IMAGE_FALLBACK_TOKENS * OAI_IMAGE_OUT_PER_MTOK / 1e6;
        }
    }
    f
}

/// Bild-Output-Tokens aus OpenAI-usage (`output_tokens_details.image_tokens`).
pub fn oai_image_out_tokens(usage: Option<&Value>) -> i64 {
    let Some(u) = usage else { return 0 };
    let Some(det) = u.get("output_tokens_details") else { return 0 };
    int(det.get("image_tokens"))
}

/// Items zählen (Output-Array oder Stream-Items). Container-Gebühren über `container_fee`.
fn count_oai_items(items: &[Value], f: &mut Fees, ws_price: f64, ci_gb: f64, shell_gb: f64, now_s: f64) {
    // M2: höchstens eine Hosted-Shell-Session je Tool-Konfiguration und Antwort zählen.
    // `shell_call`-Items ohne Container-ID bezogen sich bisher jede auf eine neue
    // 20-min-Session; der Container lebt aber über Aufrufe hinweg weiter (Anbieter
    // berechnet die Session, nicht den Aufruf) – Überbuchung zulasten der Nutzer.
    let mut shell_seen_idless = false;
    for it in items {
        match it.get("type").and_then(Value::as_str) {
            Some("web_search_call") => {
                f.web_search_calls += 1;
                f.total += ws_price;
            }
            Some("code_interpreter_call") => {
                f.code_interpreter_calls += 1;
                let gb = {
                    let c = it.get("container");
                    c.and_then(|c| c.get("memory_limit")).and_then(Value::as_str).map(|s| parse_gb(Some(s))).unwrap_or(ci_gb)
                };
                let fee = container_fee(item_container_id(it).as_deref(), gb, now_s);
                if fee > 0.0 { f.container_sessions += 1; f.total += fee; }
            }
            Some("shell_call") => {
                let cid = item_container_id(it);
                if cid.is_none() {
                    // M2: nur die erste ID-lose Shell-Session dieser Antwort zählen.
                    if shell_seen_idless {
                        continue;
                    }
                    shell_seen_idless = true;
                }
                let fee = container_fee(cid.as_deref(), shell_gb, now_s);
                if fee > 0.0 { f.container_sessions += 1; f.total += fee; }
            }
            Some("image_generation_call") => {
                f.image_calls += 1;
            }
            Some("file_search_call") => {
                // $2,50/1k Calls (Preis-Seite, Tools) – nur Responses. Das Tool läuft
                // nur nativ mit eigenen Store-IDs (Gate in responses/native.rs).
                f.file_search_calls += 1;
                f.total += OAI_FILE_SEARCH_PER_CALL;
            }
            _ => {}
        }
    }
}

/// Stream-Schritt: ein `response.output_item.added`-Item sofort als Gebühr verbuchen
/// (Abbruch mitten im Stream behält die gesehenen Gebühren). Der Aufrufer addiert die
/// Rückgabe zur laufenden Summe und merkt sich Container-IDs (s. `StreamFees`).
#[derive(Clone, Default)]
pub struct StreamFees {
    pub fees: Fees,
    /// Container-IDs, die in diesem Stream schon gezählt wurden (kein Doppel bei completed).
    pub container_ids: std::collections::HashSet<String>,
    /// M2 (Stream): wurde in diesem Stream schon eine ID-lose Shell-Session gezählt?
    pub shell_idless_seen: bool,
}

impl StreamFees {
    /// Ein Item aus einem added-Event verarbeiten. `added`-Items können `status: in_progress`
    /// tragen; web_search_call/image_generation_call zählen beim ersten Sehen (konservativ:
    /// der Anbieter hat den Call begonnen – Kosten entstehen; die Task verlangt:
    /// „bereits gesehene Gebühren-Items trotzdem buchen“).
    pub fn on_item(&mut self, item: &Value, ws_price: f64, ci_gb: f64, shell_gb: f64, now_s: f64) {
        // M2 (Stream): ID-lose shell_calls desselben Streams nur einmal als Session zählen.
        if item.get("type").and_then(Value::as_str) == Some("shell_call")
            && item_container_id(item).is_none()
        {
            if self.shell_idless_seen {
                return;
            }
            self.shell_idless_seen = true;
        }
        let one = match item.get("type").and_then(Value::as_str) {
            Some("web_search_call" | "image_generation_call" | "code_interpreter_call" | "shell_call" | "file_search_call") => vec![item.clone()],
            _ => return,
        };
        count_oai_items(&one, &mut self.fees, ws_price, ci_gb, shell_gb, now_s);
        if item.get("type").and_then(Value::as_str) == Some("image_generation_call") {
            // Abbruch ohne Final-usage: Bild nie gratis (finish() ersetzt das durch die Final-Zählung)
            self.fees.total += OAI_IMAGE_FALLBACK_TOKENS * OAI_IMAGE_OUT_PER_MTOK / 1e6;
        }
        if let Some(cid) = item_container_id(item) {
            self.container_ids.insert(cid);
        }
    }

    /// Am Stream-Ende mit dem finalen Response-Objekt abgleichen: Gebühren aus `completed`
    /// (Output-Array) minus bereits im Stream gezählte – ohne Doppelzählung. Einfacher und
    /// sicherer Weg: Der Aufrufer nutzt entweder Stream-Zählung ODER Final-Zählung.
    /// Diese Methode nimmt die Final-Zählung und ersetzt die Stream-Summe, wenn die
    /// Final-Antwort alle Items enthält (Normalfall); bei Abbruch ohne Final bleibt die
    /// Stream-Summe stehen. Container-IDs aus dem Stream sind in der Registry vorgemerkt,
    /// sodass die Final-Zählung sie als Wiederverwendung erkennt (kein Doppel).
    pub fn finish(&mut self, resp: &Value, request_body: Option<&Value>, now_s: f64) -> Fees {
        let fin = fees_from_oai_response(resp, request_body, now_s);
        // Wenn die Final-Antwort leer ist (Abbruch), Stream-Summe behalten.
        if resp.get("output").and_then(Value::as_array).is_none_or(|a| a.is_empty()) && self.fees.total > 0.0 {
            return self.fees.clone();
        }
        // Final enthält alles: Stream-Gebühren für Items, die im Final vorkommen, sind durch
        // Registry-Wiederverwendung (Container) bzw. ws/image-Doppel – web_search würde in
        // beiden Zählungen stehen. Daher: Stream-Summe verwerfen und Final nehmen, außer
        // Final zählt weniger Web-Suchen als der Stream gesehen hat (Partial am Ende) —
        // dann gilt das Maximum (nie niedriger).
        let mut out = fin;
        if self.fees.web_search_calls > out.web_search_calls {
            let d = self.fees.web_search_calls - out.web_search_calls;
            out.web_search_calls = self.fees.web_search_calls;
            // M3: Differenz zum tatsächlich verwendeten Satz (Preview $25 statt fest
            // $10; der Stream wurde mit demselben Satz aus dem Request gezählt).
            let rate = oai_fee_params(request_body.unwrap_or(&Value::Null)).0;
            out.total += d as f64 * rate;
        }
        if self.fees.image_calls > out.image_calls {
            let d = self.fees.image_calls - out.image_calls;
            out.image_calls = self.fees.image_calls;
            // Im Stream gesehene Bilder, die im Final fehlen: konservativ je Bild nachbuchen
            out.total += d as f64 * OAI_IMAGE_FALLBACK_TOKENS * OAI_IMAGE_OUT_PER_MTOK / 1e6;
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Anthropic: usage.server_tool_use + usage.iterations
// ---------------------------------------------------------------------------

/// Anthropic Code Execution: Gebühr auf `max(5 min, gemessene Dauer)` stützen (H4).
/// `duration_s` = gemessene Request-/Stream-Dauer (Untergrenze der Container-Zeit lt. Doku:
/// „Execution time has a minimum of 5 minutes … billed at $0.05 USD per hour, per container“,
/// https://platform.claude.com/docs/en/about-claude/pricing). Ohne Dauer: konservativ 15 min
/// Pauschale statt der 5-min-Untergrenze (nie 0 $). Die Zählung selbst steht in
/// `fees_from_an_usage`; hier wird nur der Code-Execution-Anteil auf die Dauer hochgerechnet.
pub fn fees_from_an_usage_d(usage: Option<&Value>, code_exec_free: bool, duration_s: Option<f64>) -> Fees {
    let mut f = fees_from_an_usage(usage, code_exec_free);
    if !code_exec_free && f.code_exec_requests > 0 {
        let secs = duration_s.map(|d| d.max(AN_CODE_EXEC_MIN_S)).unwrap_or(900.0);
        let want = f.code_exec_requests as f64 * AN_CODE_EXEC_PER_HOUR * (secs / 3600.0);
        let cur = f.code_exec_requests as f64 * AN_CODE_EXEC_PER_HOUR * (AN_CODE_EXEC_MIN_S / 3600.0);
        if want > cur {
            f.total += want - cur;
        }
    }
    f
}

/// Gebühr aus `usage.server_tool_use` (direkt + Vertex mit Web-Suche belegt).
/// Code Execution: nur wenn im REQUEST kein web_search_20260209+/web_fetch_20260209+
/// enthalten ist (sonst gebührenfrei, Preis-Doc) – die Request-Tools kennt nur der Aufrufer,
/// daher `code_exec_free` als Parameter. Ohne diese Info (Stream-Abbruch) → konservativ zählen.
/// `now_s` ungenutzt (Mindestdauer ist pauschal 5 min je Request).
pub fn fees_from_an_usage(usage: Option<&Value>, code_exec_free: bool) -> Fees {
    let mut f = Fees::default();
    let Some(u) = usage.filter(|v| v.is_object()) else { return f };
    if let Some(stu) = u.get("server_tool_use").and_then(Value::as_object) {
        let ws = int(stu.get("web_search_requests"));
        if ws > 0 {
            f.web_search_calls += ws;
            f.total += ws as f64 * AN_WEB_SEARCH_PER_CALL;
        }
        let ce = int(stu.get("code_execution_requests"));
        if ce > 0 {
            f.code_exec_requests += ce;
            if !code_exec_free {
                f.container_sessions += ce;
                f.total += ce as f64 * AN_CODE_EXEC_PER_HOUR * (AN_CODE_EXEC_MIN_S / 3600.0);
            }
        }
        // web_fetch_requests: keine Zusatzgebühr (belegt) – nicht zählen.
    }
    f
}

/// Ist Code Execution in diesem Request gebührenfrei? (Web-Suche/Fetch _20260209+ dabei.)
pub fn an_code_exec_free(request_body: Option<&Value>) -> bool {
    let Some(tools) = request_body.and_then(|b| b.get("tools")).and_then(Value::as_array) else { return false };
    tools.iter().any(|t| {
        let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
        (ty.starts_with("web_search_") && ty.strip_prefix("web_search_").map(|s| s >= "20260209").unwrap_or(false))
            || (ty.starts_with("web_fetch_") && ty.strip_prefix("web_fetch_").map(|s| s >= "20260209").unwrap_or(false))
    })
}

/// Iterationen aus `usage.iterations[]` mit ihren Modell-Raten abrechnen.
/// Rückgabe: (advisor_Kosten, compaction_Kosten, advisor_calls, compaction_calls,
///            advisor_Tokens_in/out, compaction_Tokens_in/out) – der Aufrufer addiert
/// advisor+compaction als Gebühr und bucht message-Iterationen NICHT doppelt
/// (Top-Level ist bereits die Summe aller Executor-Iterationen – Doc belegt).
/// Iterations-Typ `compaction` läuft auf dem Request-Modell (Doc: „Same model for summarization“,
/// https://platform.claude.com/docs/en/build-with-claude/compaction-threshold);
/// `advisor_message` trägt `model` (Doc-Beispiel) – ohne Modellangabe gilt das Request-Modell
/// (konservativ, wenn das Advisor-Modell teurer ist, unterschätzt das! Daher: fehlt `model`,
/// gilt die teuerste bekannte Rate der Route? Nein – der Aufrufer übergibt `advisor_model`
/// aus dem Tool (Request) als Obergrenze: billigstes sicheres Vorgehen ist, das im Tool
/// angegebene Modell zu raten; fehlt es in der Iteration, buche mit dem Tool-Modell).
pub struct IterationFees {
    pub advisor_cost: f64,
    pub compaction_cost: f64,
    pub advisor_calls: i64,
    pub compaction_calls: i64,
}

fn iter_tokens_cost(it: &Value, price_in: f64, price_out: f64, cache_read_price: f64, cache_write_price: f64) -> f64 {
    let plain_in = int(it.get("input_tokens"));
    let rd = int(it.get("cache_read_input_tokens"));
    let (w5, w1) = iter_cache(it);
    let out = int(it.get("output_tokens"));
    plain_in as f64 * price_in / 1e6
        + rd as f64 * cache_read_price / 1e6
        + w5 as f64 * cache_write_price / 1e6
        + w1 as f64 * cache_write_price * 1.6 / 1e6
        + out as f64 * price_out / 1e6
}

fn iter_cache(it: &Value) -> (i64, i64) {
    let (rd, w5, w1) = crate::translate::cache_counts(Some(it));
    let _ = rd;
    (w5, w1)
}

/// Iterationen auswerten. `rates_for(model)` liefert (in, out, cache_read, cache_write) pro MTok
/// (effektive Preise der Zielroute des Modells); `advisor_model_hint` = Modell aus dem Tool
/// (falls die Iteration kein `model` trägt). `family_ok=false` (Bedrock) → alles 400 beim Aufrufer.
/// Rückgabe None, wenn Iterationen mit unbekanntem Typ vorkommen und nicht sicher zugeordnet
/// werden können (fail-closed: Aufrufer muss dann 400 geben statt zu unterschätzen).
/// H5: `rates_for` muss für Advisor-Modelle die **teuerste bekannte Rate des Anbieters**
/// liefern, wenn das Iterations-Modell fehlt oder keine Route hat – Erfahrungen zeigen,
/// dass Executor-Raten (z. B. Sonnet) deutlich unter Advisor-Raten (z. B. Opus) liegen.
/// Der Aufrufer übergibt daher in `rates_for` bereits die teurerte Rate für unbekannte
/// Modelle; hier genügt es, das Modell aus der Iteration zu nehmen, sonst den Hint,
/// sonst den Executor – die Teuerst-Rate steckt in der `rates_for`-Auflösung (s. billing.rs).
pub fn iteration_fees(
    usage: Option<&Value>,
    rates_for: &dyn Fn(&str) -> (f64, f64, f64, f64),
    executor_model: &str,
    advisor_model_hint: Option<&str>,
) -> Option<IterationFees> {
    let mut out = IterationFees { advisor_cost: 0.0, compaction_cost: 0.0, advisor_calls: 0, compaction_calls: 0 };
    let Some(iters) = usage.and_then(|u| u.get("iterations")).and_then(Value::as_array) else { return Some(out) };
    for it in iters {
        let ty = it.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "message" => {} // bereits in Top-Level (Summe aller Executor-Iterationen, Doc)
            "compaction" => {
                let (pin, pout, pcr, pcw) = rates_for(executor_model);
                out.compaction_cost += iter_tokens_cost(it, pin, pout, pcr, pcw);
                out.compaction_calls += 1;
            }
            "advisor_message" => {
                // H5: fehlt das Modell in der Iteration UND im Tool-Hint, übergeben wir
                // einen leeren Modellnamen – `rates_for("")` liefert die teuerste
                // bekannte Rate des Anbieters (nie die Executor-Rate).
                let model = it.get("model").and_then(Value::as_str)
                    .or(advisor_model_hint).unwrap_or("");
                let (pin, pout, pcr, pcw) = rates_for(model);
                out.advisor_cost += iter_tokens_cost(it, pin, pout, pcr, pcw);
                out.advisor_calls += 1;
            }
            // Unbekannte Iterationstypen: teuerste bekannte Rate (nie Executor/0 $).
            other => {
                let _ = other;
                let (pin, pout, pcr, pcw) = rates_for("");
                out.compaction_cost += iter_tokens_cost(it, pin, pout, pcr, pcw);
                out.compaction_calls += 1;
            }
        }
    }
    Some(out)
}

/// Advisor-Modell aus dem Request-Tool (`tools[].advisor.model`) – Obergrenze für Iterationen ohne `model`.
pub fn advisor_model_of(request_body: Option<&Value>) -> Option<String> {
    let tools = request_body.and_then(|b| b.get("tools")).and_then(Value::as_array)?;
    for t in tools {
        let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
        if ty.starts_with("advisor")
            && let Some(m) = t.get("model").and_then(Value::as_str)
        {
            return Some(m.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Reservierung (Schätzung): mögliche Gebühr vorab einpreisen
// ---------------------------------------------------------------------------

/// Advisor-/Compaction-Schätzung (M7): an Prompt-Größe und Zielmodell-Raten gekoppelt
/// statt Pauschalen (0,05/0,10 $). Größenordnung: eine Iteration liest den relevanten
/// Kontext (Prompt-Anteil über der Schwelle bzw. ~25 % des Prompts) und schreibt eine
/// Zusammenfassung (~2.000 Output-Tokens). Routenpreise kommen aus der Zielroute
/// (Advisor-Modell bzw. Executor) – ohne Route bleibt die alte Pauschale als Untergrenze.
fn iteration_estimate(request_body: &Value, route: &Route, prompt_tok: i64) -> f64 {
    let mut total = 0.0f64;
    // Prompt-Größe aus messages/input (Zeichen/3, wie est_request) – billig und sicher.
    let pt = if prompt_tok > 0 {
        prompt_tok
    } else {
        let src = request_body.get("messages").or_else(|| request_body.get("input"))
            .cloned().unwrap_or(Value::Null);
        (crate::pyjson::dumps(&src).chars().count() as i64) / 3
    };
    let tools = request_body.get("tools").and_then(Value::as_array);
    let advisor_in = tools.is_some_and(|ts| ts.iter().any(|t| t.get("type").and_then(Value::as_str).is_some_and(|ty| ty.starts_with("advisor"))));
    let has_compact = request_body.get("compaction").is_some_and(|v| !v.is_null())
        || request_body.get("context_management").and_then(|c| c.get("edits")).and_then(Value::as_array)
            .is_some_and(|edits| edits.iter().any(|e| e.get("type").and_then(Value::as_str).map(|t| t.starts_with("compact")).unwrap_or(false)));
    if advisor_in {
        let model = advisor_model_of(Some(request_body)).unwrap_or_else(|| route.upstream_model.clone());
        // Iteration liest ~50 % des Prompts (mind. 5k) und schreibt ~4k Output
        // (Größenordnung echter Advisor-/Compaction-Iterationen, Doc-Beispiele).
        let p = prices_for_model(&model, route, pt);
        let in_tok = ((pt / 2).max(5_000)) as f64;
        total += (in_tok * p.0 + 4_000.0 * p.1) / 1e6;
    }
    if has_compact {
        // Compaction summarisiert den Anteil über der Schwelle (bzw. ~75 % des Prompts).
        let p = prices_for_model(&route.upstream_model.clone(), route, pt);
        let in_tok = ((pt * 3 / 4).max(10_000)) as f64;
        total += (in_tok * p.0 + 4_000.0 * p.1) / 1e6;
    }
    total
}

/// (Input-, Output-Preis pro MTok) für ein Zielmodell auf einer Route (M7):
/// Route zum Modell beim selben Anbieter (provider_id), sonst die teuerste bekannte Rate
/// desselben Anbieters (nie billiger als der Anbieter — sonst unterschätzt die Reservierung
/// einen teuren Advisor, dessen Route nur unter anderem Namen liegt), sonst die gegebene Route.
/// Die `effective_prices_r`-Auflösung bleibt die einzige Preisquelle.
fn prices_for_model(model: &str, route: &Route, pt: i64) -> (f64, f64) {
    use crate::core::prices::effective_prices_r;
    if model == route.upstream_model || model.is_empty() {
        let p = effective_prices_r(route, pt, None, false, None);
        return (p.in_, p.out);
    }
    if route.provider_id > 0
        && let Some(row) = db::q1(
            &format!("SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, {} ptype, {} base_url, \
             COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.token_field, p.stream_usage, p.cache_key, \
             COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
             p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, \
             m.slug mslug, p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo, \
             CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
             FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
             WHERE r.upstream_model=? AND r.enabled=1 AND p.enabled=1 AND p.id=? ORDER BY r.priority, r.id LIMIT 1",
             crate::core::routing::PTYPE_SQL, crate::core::routing::BASE_SQL),
            &[&model, &route.provider_id],
        ) {
        let r2 = Route::from_row(&row);
        if r2.provider_id == route.provider_id {
            let p = effective_prices_r(&r2, pt, None, false, None);
            return (p.in_, p.out);
        }
    }
    // Keine Route zum Zielmodell: teuerste bekannte Rate des Anbieters als Untergrenze.
    if route.provider_id > 0
        && let Some(row) = db::q1(
            &format!("SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, {} ptype, {} base_url, \
             COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, p.token_field, p.stream_usage, p.cache_key, \
             COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
             p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, \
             m.slug mslug, p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo, \
             CASE WHEN r.geo IS NOT NULL AND r.geo<>'' THEN NULL ELSE p.geo_also END pgeo_also, COALESCE(p.no_fallback,0) pno_fb \
             FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
             WHERE p.id=? AND r.enabled=1 AND p.enabled=1 \
             ORDER BY (r.price_in + r.price_out) DESC, r.id LIMIT 1",
             crate::core::routing::PTYPE_SQL, crate::core::routing::BASE_SQL),
            &[&route.provider_id],
        ) {
        let r2 = Route::from_row(&row);
        if r2.provider_id == route.provider_id {
            let p = effective_prices_r(&r2, pt, None, false, None);
            return (p.in_, p.out);
        }
    }
    let p = effective_prices_r(route, pt, None, false, None);
    (p.in_, p.out)
}

/// Konservative Gebührenschätzung für `reserve`/`est_request` aus dem Request:
/// - OpenAI: max_tool_calls (sonst 10) × Web-Suche-Satz; plus eine Container-Session zum
///   konfigurierten Speicher (Default 1 GB) je Container-Tool; plus Bilder (n=1, hoher Satz).
///   Bild-Calls sind tokenbasiert – die Schätzung über `max_output_tokens` unterschätzt sie,
///   daher ein pauschaler Zuschlag je Bild-Tool (1 Bild ≈ 0,05 $ ist die Größenordnung aus
///   der Preisliste $30/1M × ~1700 Bild-Tokens ≈ $0,05; wir nehmen $0,20 als Decke).
/// - Anthropic direkt/Vertex: max_uses je Server-Tool (sonst 10) × Satz; Code Execution
///   5-min-Mindestdauer; Advisor/Compaction: Iterationen sind tokenbasiert – M7 koppelt
///   die Schätzung an Prompt-Größe und Zielmodell-Raten statt Pauschalen (s. iteration_estimate).
pub fn estimate_fee(request_body: &Value, route: Option<&Route>) -> f64 {
    let Some(route) = route else { return 0.0 };
    let fam = family(route);
    if matches!(fam, Family::Bedrock | Family::Other) { return 0.0 }
    let max_calls = request_body.get("max_tool_calls").and_then(Value::as_f64).map(|v| v as i64)
        .filter(|v| *v > 0).unwrap_or(10);
    let mut total = 0.0f64;
    let Some(tools) = request_body.get("tools").and_then(Value::as_array) else { return 0.0 };
    for t in tools {
        let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
        match fam {
            Family::OpenAi => {
                if ty == "web_search" || ty == "web_search_preview" {
                    let price = if ty == "web_search_preview" && !is_reasoning_model(&route.upstream_model) {
                        OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL
                    } else { OAI_WEB_SEARCH_PER_CALL };
                    total += max_calls as f64 * price;
                } else if ty == "code_interpreter" {
                    let gb = parse_gb(t.get("container").and_then(|c| c.get("memory_limit")).and_then(Value::as_str));
                    total += oai_container_price(gb);
                } else if ty == "shell" && crate::proxy::tools::is_hosted_shell(t) {
                    let gb = parse_gb(t.get("environment").and_then(|e| e.get("memory_limit")).and_then(Value::as_str));
                    total += oai_container_price(gb);
                } else if ty == "image_generation" {
                    total += 0.20; // Decke je Bild-Call (s. o.)
                } else if ty == "file_search" {
                    total += max_calls as f64 * OAI_FILE_SEARCH_PER_CALL;
                }
                // mcp / computer: keine Zusatzgebühr belegt → 0 (computer bleibt 400).
            }
            Family::AnthropicDirect | Family::Vertex => {
                if ty.starts_with("web_search") {
                    let mu = t.get("max_uses").and_then(Value::as_f64).map(|v| v as i64).filter(|v| *v > 0).unwrap_or(10);
                    total += mu as f64 * AN_WEB_SEARCH_PER_CALL;
                } else if ty.starts_with("code_execution") {
                    // Ohne Web-Tool im Request: 5-min-Mindestdauer. Mit Web-Tool: frei.
                    // (Hier pauschal ansetzen – die Buchung entscheidet exakt.)
                    total += AN_CODE_EXEC_PER_HOUR * (900.0 / 3600.0);
                }
                // Advisor: M7 – unten über iteration_estimate (Prompt+Raten) statt Pauschale.
            }
            _ => {}
        }
    }
    // M7: Advisor-/Compaction-Iterationen an Prompt-Größe + Zielmodell-Raten koppeln.
    if matches!(fam, Family::AnthropicDirect | Family::Vertex) {
        total += iteration_estimate(request_body, route, 0);
    }
    total
}

/// `inference_geo: "us"` für diese Route erlaubt (Anthropic direkt/Platform-on-AWS/Vertex-Anthropic-managed
/// laut Preis-Doc; Google-managed/Bedrock: unabhängige Regionalpreise, kein Feld). Der Router
/// lässt das Feld nur für `AnthropicDirect` durch (sicherste Lesart der Doc) – Vertex wird
/// über den Pflege-Stand der Routenpreise abgedeckt, nicht über dieses Feld.
pub fn geo_us_allowed(route: &Route) -> bool {
    matches!(family(route), Family::AnthropicDirect)
}

/// Darf `inference_geo: "us"` durchgelassen werden? Feldwert prüfen: nur `"us"`/`"global"` sind belegt;
/// alles andere → 400 beim Aufrufer.
pub fn geo_us_factor_of(body: &Value) -> Option<f64> {
    match body.get("inference_geo").and_then(Value::as_str) {
        Some("us") => Some(GEO_US_FACTOR),
        Some("global") | None => Some(1.0),
        _ => None, // unbekannter Wert → 400
    }
}
