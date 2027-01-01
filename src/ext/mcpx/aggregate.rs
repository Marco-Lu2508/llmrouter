//! Bündelung: Listen holen, Namen vergeben, Aufrufe durch alle Prüfungen schicken.
//!
//! Reihenfolge je Werkzeug-Aufruf (wie bei sonstigen kostenpflichtigen Eingängen):
//! Anmeldung → Body → Rechte (`key_state` mit Name `mcp/ALIAS/TOOL`, Access Group,
//! Geo/ZDR über `core::geo`) → `media_api::policies` → `media_api::reserve` → `admit` →
//! Guardrails → Anbieter → `core::record_usage`. Ein toter Server blockiert die Liste
//! der anderen nicht (alle Listen parallel, Zeitgrenze je Server + Hinweis im Katalog).
//! Fehlschläge werden NICHT als leere Liste gecacht.

use std::collections::HashSet;
use std::time::Instant;

use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

use super::billing;
use super::catalog::{Ctx, ToolOutcome, ToolRef, fq_name, use_meta};
use super::{approval, rules, upstream};

/// Zeitgrenze je Server beim Listenholen.
const LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Katalog eines Nutzers: Werkzeuge (Upstream + lokal), Meta-Modus und Server-Hinweise.
pub struct Bundle {
    pub tools: Vec<ToolRef>,
    pub meta: bool,
    pub notes: Vec<String>,
    /// Eingebaute Server, die für diesen Kontext sichtbar sind (alias → Server-Objekt).
    pub local: Vec<std::sync::Arc<dyn crate::ext::mcpx::catalog::LocalServer>>,
}

impl Bundle {
    /// Öffentlicher Name → Upstream-Eintrag.
    pub fn find(&self, fq: &str) -> Option<&ToolRef> {
        self.tools.iter().find(|t| t.fq == fq)
    }
    /// Lokaler Eintrag zu einem öffentlichen Namen (`alias__tool`).
    pub fn find_local(&self, fq: &str) -> Option<(std::sync::Arc<dyn crate::ext::mcpx::catalog::LocalServer>, String)> {
        let (alias, tool) = fq.split_once("__")?;
        self.local.iter().find(|s| s.alias() == alias).map(|s| (s.clone(), tool.to_string()))
    }
    /// Alle öffentlichen Namen (Suche/Plan) – Upstream und lokal gemischt.
    pub fn all_tools(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self.tools.iter().map(|t| {
            let mut d = t.def.clone();
            if let Some(o) = d.as_object_mut() {
                o.insert("name".into(), json!(t.fq));
            }
            d
        }).collect();
        for s in &self.local {
            for d in s.tools() {
                let mut d = d.clone();
                let raw = d.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                if let Some(o) = d.as_object_mut() {
                    o.insert("name".into(), json!(format!("{}__{raw}", s.alias())));
                }
                out.push(d);
            }
        }
        out
    }
    /// Für die Suche: Upstream-Einträge plus lokale (als ToolRef ohne srv_id).
    pub fn search_refs(&self) -> Vec<ToolRef> {
        let mut out = self.tools.clone();
        for s in &self.local {
            for d in s.tools() {
                let name = d.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                out.push(ToolRef { fq: format!("{}__{name}", s.alias()), alias: s.alias().to_string(), srv_id: -1, name, def: d });
            }
        }
        out
    }
}

/// Sichtbare eingebaute Server für diesen Kontext (Sichtbarkeits-Hook `visible(ctx)`).
pub fn visible_local(ctx: &Ctx) -> Vec<std::sync::Arc<dyn crate::ext::mcpx::catalog::LocalServer>> {
    crate::ext::mcpx::catalog::local_servers()
        .into_iter()
        .filter(|s| s.visible(ctx))
        .filter(|s| {
            // Endpunkt-Rolle: Admin nie über /mcp gebündelt, Router/Admin am
            // eigenen Endpunkt nur ihr Server (Admin zusätzlich nur mit Schalter
            // über `visible`). Externe lokale Server (Tests) laufen wie bisher.
            match s.alias() {
                "admin" => ctx.endpoint == "/mcp/admin",
                "router" => ctx.endpoint != "/mcp/admin",
                _ => true,
            }
        })
        .collect()
}

/// Sammelt alle Werkzeuge der sichtbaren Server (parallel, je Server Zeitgrenze).
/// Fehlschläge werden nicht gecacht; Erfolge laufen über den 30-s-Cache je (Nutzer, Server, Key).
pub async fn bundle(ctx: &Ctx) -> Bundle {
    // Eingebaute Endpunkte (/mcp/router, /mcp/admin): nur den eigenen
    // eingebauten Server laden — keine fremden Server ansprechen.
    if ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin" {
        return Bundle { tools: Vec::new(), meta: false, notes: Vec::new(), local: visible_local(ctx) };
    }
    let uid = ctx.user.i64("id");
    let kh = ctx.key.str("key_hash").to_string();
    let servers = super::catalog::visible_servers(&ctx.key, &ctx.user);
    // Geo/ZDR verletzende Server gar nicht erst ansprechen (auch für tools/list).
    let (allowed_servers, mut notes) = split_geo_ok(ctx, servers);

    // Listen parallel holen (ein toter Server wartet nicht auf die anderen).
    type FetchResult = Result<(Vec<Value>, Option<String>), String>;
    let mut fetched: Vec<(Row, FetchResult)> = Vec::new();
    let mut handles = Vec::new();
    for srv in allowed_servers {
        if let Some(v) = ctx.cache.get(uid, srv.i64("id"), &kh) {
            fetched.push((srv, Ok(v)));
            continue;
        }
        let st = ctx.st.clone();
        let srv_c = srv.clone();
        let user_c = ctx.user.clone();
        let kh_c = kh.clone();
        let headers_c = ctx.headers.clone();
        handles.push(tokio::spawn(async move {
            let fut = async {
                let sid = upstream::init_session(&st, &srv_c, &user_c, &kh_c, headers_c.as_ref()).await.ok().flatten();
                upstream::list_tools(&st, &srv_c, &user_c, &kh_c, headers_c.as_ref(), sid.as_deref()).await
            };
            let r = tokio::time::timeout(LIST_TIMEOUT, fut).await;
            let res = match r {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(upstream::UpErr::NeedsLogin(u))) => Err(format!("Anmeldung nötig: {u}")),
                Ok(Err(upstream::UpErr::Msg(m))) => Err(m),
                Err(_) => Err("Zeitgrenze beim Listenholen".to_string()),
            };
            (srv_c, res)
        }));
    }
    for h in handles {
        if let Ok(item) = h.await {
            fetched.push(item);
        }
    }

    let mut tools: Vec<ToolRef> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    let sub = crate::ext::v3::mcp_next::key_patterns(&kh);
    for (srv, res) in fetched {
        let alias = srv.str("name").to_string();
        let (defs, sid) = match res {
            Ok(v) => v,
            Err(e) => {
                notes.push(format!("{alias}: {e}"));
                continue; // Fehlschlag NICHT cachen
            }
        };
        ctx.cache.put(uid, srv.i64("id"), &kh, defs.clone(), sid);
        let (allow, deny) = rules::lists_for(&srv);
        for def in defs {
            let Some(name) = def.get("name").and_then(Value::as_str) else { continue };
            let fq = fq_name(&alias, name, &taken);
            taken.insert(fq.clone());
            if let Some(pats) = &sub
                && !crate::ext::v3::mcp_next::tool_allowed(pats, &alias, name)
            {
                continue;
            }
            if !rules::listed(&allow, &deny, name, &fq) {
                continue;
            }
            tools.push(ToolRef { fq, alias: alias.clone(), srv_id: srv.i64("id"), name: name.to_string(), def });
        }
    }

    let local = visible_local(ctx);
    let total = tools.len() + local.iter().map(|s| s.tools().len()).sum::<usize>();
    let meta = use_meta(&ctx.key, ctx.headers.as_ref(), total);
    Bundle { tools, meta, notes, local }
}

/// Server herausfiltern, die Geo/ZDR verletzen (kein Upstream-Kontakt für Listen).
fn split_geo_ok(ctx: &Ctx, servers: Vec<Row>) -> (Vec<Row>, Vec<String>) {
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&ctx.user), Some(&ctx.key), ctx.wish.as_deref(), &ctx.host);
    let mut ok = Vec::new();
    let mut notes = Vec::new();
    for srv in servers {
        match check_geo_zdr(&srv, &duties) {
            Ok(()) => ok.push(srv),
            Err((_, why)) => notes.push(format!("{}: {why}", srv.str("name"))),
        }
    }
    (ok, notes)
}

/// Alle Kosten-Prüfungen vor dem Aufruf. `Err` = (HTTP-Status, Meldung).
pub fn pre_checks(ctx: &Ctx, srv: &Row, tool: &str, est: f64) -> Result<(), (u16, String)> {
    let alias = srv.str("name");
    let model = format!("mcp/{alias}/{tool}");
    let (ok, status, why) = crate::core::key_state(&ctx.key, Some(&model), false);
    if !ok {
        return Err((status, crate::brand::msg(&why)));
    }
    if !super::catalog::group_allows(&ctx.key, &ctx.user, alias) {
        return Err((403, "MCP-Server durch zugewiesene Access Group gesperrt".into()));
    }
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&ctx.user), Some(&ctx.key), ctx.wish.as_deref(), &ctx.host);
    check_geo_zdr(srv, &duties)?;
    let body = json!({"tool": tool});
    let empty = HeaderMap::new();
    crate::media_api::policies(ctx.headers.as_ref().unwrap_or(&empty), &ctx.user, &ctx.key, &body, &model, est)
        .map_err(|r| (r.status().as_u16(), "Richtlinie abgelehnt".into()))?;
    Ok(())
}

/// Geo und ZDR dieses Servers gegen die Pflichten des Aufrufers (Vorbelegung aus den
/// bestehenden Standardwerten `mcp_default_geo`/`mcp_default_zdr`).
pub fn check_geo_zdr(srv: &Row, duties: &crate::core::geo::Duties) -> Result<(), (u16, String)> {
    if duties.unknown || duties.conflict {
        return Err((400, "Ungültige Datenresidenz".into()));
    }
    let geo = geo_of(srv);
    if !crate::core::geo::service_satisfies(duties, &geo) {
        return Err((403, "MCP-Server verletzt Datenresidenz-Pflicht".into()));
    }
    let need_zdr = duties.zdr() || crate::core::endpoints::current().is_some_and(|ep| ep.zdr);
    if need_zdr && !zdr_of(srv) {
        return Err((403, "MCP-Server verletzt ZDR-Pflicht dieses Endpoints".into()));
    }
    Ok(())
}

/// Geo eines Servers: eigener Eintrag, sonst Standardwert.
pub fn geo_of(srv: &Row) -> String {
    let own = srv.str("mcp_geo").trim();
    if !own.is_empty() {
        return own.to_string();
    }
    db::get_setting("mcp_default_geo")
}

/// ZDR eines Servers: eigener Eintrag, sonst Standardwert.
pub fn zdr_of(srv: &Row) -> bool {
    match srv.opt_i64("mcp_zdr") {
        Some(v) => v != 0,
        None => db::get_setting("mcp_default_zdr") == "1",
    }
}

/// EIN Tor für beide Wege (`/mcp` und `/mcp/NAME`): Liste, Freigabe, Preis, Reservierung,
/// Rechte/Geo/ZDR (`pre_checks`); gezählt wird beim Aufrufer. Gibt bei Erfolg den zu haltenden Guard und den
/// Preis zurück; `Err(outcome)` ist bereits fertig für den Aufrufer (Freigabe/Fehler).
/// Die Freigabe-Prüfung läuft über `rules::check_approval` mit der Einstellung am Server.
pub async fn gate_call(
    ctx: &Ctx,
    srv: &Row,
    tool: &str,
    def: &Value,
    args: &Value,
) -> Result<(billing::Price, Option<crate::media_api::bill::ReserveGuard>), ToolOutcome> {
    let fq = format!("{}__{}", srv.str("name"), tool);
    if !rules::allowed(srv, tool, &fq) {
        return Err(ToolOutcome::Err { message: "Werkzeug durch Server-Regeln gesperrt".into(), status: 403 });
    }
    let price = match billing::price_for(srv, tool) {
        Some(p) => p,
        None => return Err(ToolOutcome::Err { message: format!("Kein Preis für Werkzeug {tool} hinterlegt"), status: 402 }),
    };
    if let Err((id, hash)) = rules::check_approval(srv, tool, def, ctx.approval_id.as_deref(), args, ctx.user.i64("id")) {
        return Err(ToolOutcome::NeedsApproval { approval_id: id, args_hash: hash, tool: fq });
    }
    if let Err((status, why)) = pre_checks(ctx, srv, tool, price.reserve_usd()) {
        return Err(ToolOutcome::Err { message: why, status });
    }
    let (ok, why, guard) = crate::media_api::reserve(&ctx.user, &ctx.key, price.reserve_usd());
    if !ok {
        return Err(ToolOutcome::Err { message: crate::brand::msg(&why), status: 429 });
    }
    Ok((price, guard))
}

/// Führt einen Werkzeug-Aufruf durch alle Prüfungen aus (siehe Modul-Doku).
pub async fn call(ctx: &Ctx, bundle: &Bundle, fq: &str, args: Value) -> ToolOutcome {
    // Eingebaute Server zuerst (eigenes Tor: Sichtbarkeit, Access Group, Sub-Key, Freigabe, Endpoint).
    if let Some(out) = call_local(ctx, bundle, fq, args.clone()).await {
        return out;
    }
    let Some(t) = bundle.find(fq) else {
        return ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {fq}"), status: 404 };
    };
    let Some(srv) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&t.srv_id]) else {
        return ToolOutcome::Err { message: "MCP-Server unbekannt".into(), status: 404 };
    };
    let t0 = Instant::now();
    let kh = ctx.key.str("key_hash").to_string();

    let (price, _guard) = match gate_call(ctx, &srv, &t.name, &t.def, &args).await {
        Ok(v) => v,
        Err(o) => return o,
    };
    // Zählt den Aufruf (Requests/Minute, Sub-Key). Der direkte Weg `/mcp/NAME` hat das für seinen Request schon getan.
    if let Err(d) = crate::core::gate::gate(&ctx.key, &ctx.user, crate::core::gate::Use::Infer, None, true) {
        return ToolOutcome::Err { message: d.why, status: d.status };
    }
    // Colab: EIN Tor (Kurs/Beitz/Reservierung); Wächter lebt bis nach dem Eintragen.
    let _colab_guard = match crate::ext::mcpx_builtin::colab::admit(&srv, &ctx.user, &ctx.key, &t.name, &args) {
        Ok(g) => g,
        Err((status, why)) => return ToolOutcome::Err { message: why, status },
    };
    // Guardrails auf den Argumenten (maskierter Stand wird weitergeschickt).
    let mut args = match guard_args(ctx, args).await {
        Ok(a) => a,
        Err(o) => return o,
    };
    crate::ext::mcpx_builtin::colab::prepare_args(&srv, &ctx.user, &t.name, &mut args);
    let failed = |message: String, status: u16| {
        crate::ext::mcpx_builtin::colab::on_failure(&srv, &ctx.user, &ctx.key, &t.name, &args, &message);
        ToolOutcome::Err { message, status }
    };

    let cached_sid = ctx.cache.get(ctx.user.i64("id"), t.srv_id, &kh).and_then(|(_, sid)| sid);
    let args_for_call = args.clone();
    let reply = match upstream::call_upstream(&ctx.st, &srv, &ctx.user, &kh, ctx.headers.as_ref(), "tools/call", json!({"name": t.name, "arguments": args_for_call.clone()}), 42, cached_sid.as_deref()).await {
        Ok(r) => r,
        Err(crate::ext::mcpx::upstream::UpErr::NeedsLogin(url)) => return ToolOutcome::NeedsLogin { url },
        Err(crate::ext::mcpx::upstream::UpErr::Msg(e)) => {
            if e.contains("HTTP 404") || e.contains("404") {
                // Sitzung abgelaufen: einmal neu initialisieren und wiederholen.
                if let Ok(Some(fresh)) = upstream::init_session(&ctx.st, &srv, &ctx.user, &kh, ctx.headers.as_ref()).await {
                    match upstream::call_upstream(&ctx.st, &srv, &ctx.user, &kh, ctx.headers.as_ref(), "tools/call", json!({"name": t.name, "arguments": args_for_call}), 43, Some(&fresh)).await {
                        Ok(r2) => r2,
                        Err(upstream::UpErr::NeedsLogin(url)) => return ToolOutcome::NeedsLogin { url },
                        Err(upstream::UpErr::Msg(e2)) => return failed(e2, 502),
                    }
                } else {
                    return failed(e, 502);
                }
            } else {
                return failed(e, 502);
            }
        }
    };
    if let Some(e) = &reply.error {
        return failed(e.clone(), reply.status.max(400));
    }
    let original = reply.result.clone().unwrap_or(Value::Null);
    let success = original.get("isError") != Some(&Value::Bool(true));
    // Kosten aus dem ORIGINAL bestimmen und buchen – vor der Ausgabeprüfung.
    // Fehlt der gemeldete Preis, wird die Obergrenze gebucht (Betreiber schützt sich).
    let cost = billing::final_cost(&price, Some(&original));
    if success {
        billing::book(&ctx.user, &ctx.key, &t.alias, &t.name, cost, i64::from(reply.status));
    }
    // Colab-Beobachtung (Aggregator-Weg): erfolgreiche Aufrufe verfolgen.
    let mut shown = reply.result.clone();
    if success {
        crate::ext::mcpx_builtin::colab::on_success(&srv, &ctx.user, &ctx.key, &t.name, &args, &original);
        if let Some(r) = shown.as_mut() {
            crate::ext::mcpx_builtin::colab::filter_result(&srv, &ctx.user, &t.name, r);
        }
    } else {
        crate::ext::mcpx_builtin::colab::on_failure(&srv, &ctx.user, &ctx.key, &t.name, &args, &original.to_string());
    }
    // Ausgabe-Prüfung (wie beim Durchreicher).
    match guard_reply(ctx, shown).await {
        Ok(v) => {
            crate::ext::v3::mcp_next::log_tool_call(ctx.user.i64("id"), ctx.key.i64("id"), &t.alias, &t.name, "{}", i64::from(reply.status), t0.elapsed().as_millis() as i64);
            ToolOutcome::Ok { result: v, cost }
        }
        Err(o) => o,
    }
}

/// Aufruf eines eingebaute Servers (mit denselben Prüfungen: Sichtbarkeit, Access Group,
/// Sub-Key-Liste, Endpoint, Freigabe). `None` = kein lokaler Treffer.
async fn call_local(ctx: &Ctx, _bundle: &Bundle, fq: &str, args: Value) -> Option<ToolOutcome> {
    let (alias, tool) = fq.split_once("__")?;
    let srv_impl = crate::ext::mcpx::catalog::local_server(alias)?;
    // Endpunkt-Rolle: Admin nie über /mcp, Router/Admin nur am eigenen Endpunkt.
    match alias {
        "admin" if ctx.endpoint != "/mcp/admin" => {
            return Some(ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {fq}"), status: 404 });
        }
        "router" if ctx.endpoint == "/mcp/admin" => {
            return Some(ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {fq}"), status: 404 });
        }
        _ => {}
    }
    if !srv_impl.visible(ctx) {
        return Some(ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {fq}"), status: 404 });
    }
    if !crate::ext::mcpx::catalog::group_allows(&ctx.key, &ctx.user, alias) {
        return Some(ToolOutcome::Err { message: "MCP-Server durch zugewiesene Access Group gesperrt".into(), status: 403 });
    }
    let kh = ctx.key.str("key_hash");
    if let Some(pats) = crate::ext::v3::mcp_next::key_patterns(kh)
        && !crate::ext::v3::mcp_next::tool_allowed(&pats, alias, tool)
    {
        return Some(ToolOutcome::Err { message: "Werkzeug durch Sub-Key gesperrt".into(), status: 403 });
    }
    // Freigabe: eingebaute Server tragen keine DB-Zeile; ihr Alias ist srv_id -1 und die
    // Freigabe bindet an (srv_id=-1, tool). Vorschlag aus der Definition; Einstellung
    // „suggested“ des (virtuellen) Servers.
    let def = srv_impl.tools().into_iter().find(|d| d.get("name").and_then(Value::as_str) == Some(tool))?;
    let suggested = rules::suggested_level(&def);
    // Eingebaute Server (router/admin) führen ihre Freigabe selbst (write_gate/
    // confirm_gate mit clean-Argumenten) – hier keine zweite Freigabe anlegen.
    let is_builtin = matches!(alias, "router" | "admin");
    if !is_builtin && suggested == rules::LEVEL_SUGGESTED {
        let fake_srv = {
            let mut r = Row::new();
            r.insert("id".into(), json!(-1));
            r.insert("name".into(), json!(alias));
            r.insert("approval_suggest".into(), json!("suggested"));
            r
        };
        if let Err((id, hash)) = rules::check_approval(&fake_srv, tool, &def, ctx.approval_id.as_deref(), &args, ctx.user.i64("id")) {
            return Some(ToolOutcome::NeedsApproval { approval_id: id, args_hash: hash, tool: fq.to_string() });
        }
    }
    // Zählt den Aufruf wie bei externen Servern. Bezahlte Werkzeuge gehen dahinter durch die üblichen Eingänge; dort zählt
    // derselbe Aufruf nicht noch einmal.
    use crate::core::gate;
    if let Err(d) = gate::gate(&ctx.key, &ctx.user, gate::Use::Infer, None, true) {
        return Some(ToolOutcome::Err { message: d.why, status: d.status });
    }
    Some(match gate::counted(srv_impl.call(ctx.clone(), tool, args)).await {
        ToolOutcome::Ok { result, cost } => match guard_reply(ctx, Some(result)).await {
            Ok(result) => ToolOutcome::Ok { result, cost },
            Err(o) => o,
        },
        other => other,
    })
}

async fn guard_args(ctx: &Ctx, args: Value) -> Result<Value, ToolOutcome> {
    let mut probe = json!({"input": {"_wrap": [json!({"arguments": args})]}, "_lr_host": ctx.host});
    if let Some(w) = &ctx.wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (checked, ge) = crate::proxy::hooks::check_input(&ctx.st, &ctx.user, &ctx.key, probe, "openai", "mcp").await;
    if let Some(ge) = ge {
        return Err(ToolOutcome::Err { message: ge.message, status: u16::try_from(ge.status).unwrap_or(400) });
    }
    let done = checked.pointer("/input/_wrap/0/arguments").cloned().unwrap_or(Value::Null);
    Ok(done)
}

/// Ausgabe-Prüfung eines Ergebnisses: lokale Regeln und externe (Datenresidenz und ZDR wie bei der Anfrage).
pub(super) async fn guard_reply(ctx: &Ctx, result: Option<Value>) -> Result<Value, ToolOutcome> {
    let mut v = result.unwrap_or(Value::Null);
    let mut req = json!({"_lr_host": ctx.host});
    if let Some(w) = &ctx.wish {
        req["_lr_geo_wish"] = json!(w);
    }
    if let Some(chk) = crate::ext::v3::ext_output::OutCheck::new(&ctx.user, &ctx.key, &req)
        && let Err(why) = chk.json(&mut v).await
    {
        return Err(ToolOutcome::Err { message: format!("Antwort durch Output-Guardrail blockiert ({why})"), status: 502 });
    }
    if crate::ext::v3::output_guard::enabled() {
        let terms = crate::ext::v3::output_guard::terms(&ctx.user, &ctx.key);
        if let Err(reason) = crate::ext::v3::output_guard::check_json(&mut v, &terms) {
            return Err(ToolOutcome::Err { message: format!("Antwort durch Output-Guardrail blockiert ({reason})"), status: 502 });
        }
    }
    Ok(v)
}

/// Katalog-Liste für Chat/Tools (öffentliche Namen + Definitionen, Meta-Modus).
pub async fn list(ctx: &Ctx) -> Vec<Value> {
    let b = bundle(ctx).await;
    b.all_tools()
}

/// Einzelaufruf für Chat/eingebaute Tools mit denselben Prüfungen wie `/mcp`.
pub async fn call_tool(ctx: &Ctx, name: &str, args: Value) -> ToolOutcome {
    let b = bundle(ctx).await;
    if ["search_tools", "describe_tool", "call_tool", "run_plan"].contains(&name) {
        return run_meta(ctx, &b, name, args).await;
    }
    call(ctx, &b, name, args).await
}

/// Meta-Tools (Suche, Beschreibung, Aufruf, Plan) gegen den Katalog – lokale Werkzeuge inklusive.
pub async fn run_meta(ctx: &Ctx, b: &Bundle, name: &str, args: Value) -> ToolOutcome {
    // Meta-Werkzeuge gibt es nur am gebündelten /mcp (nicht an /mcp/router|admin).
    if ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin" {
        return ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {name}"), status: 404 };
    }
    match name {
        "search_tools" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("");
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
            let refs = b.search_refs();
            let hits = super::search::search(&refs, q, limit);
            let items: Vec<Value> = hits.iter().map(|(_, t)| super::search::summary(t)).collect();
            ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": serde_json::to_string(&items).unwrap_or_default()}], "structuredContent": {"tools": items}}), cost: 0.0 }
        }
        "describe_tool" => {
            let n = args.get("name").and_then(Value::as_str).unwrap_or("");
            if let Some(t) = b.find(n) {
                return ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": t.def.to_string()}], "structuredContent": t.def.clone()}), cost: 0.0 };
            }
            if let Some((srv_impl, tool)) = b.find_local(n)
                && let Some(def) = srv_impl.tools().into_iter().find(|d| d.get("name").and_then(Value::as_str) == Some(tool.as_str()))
            {
                return ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": def.to_string()}], "structuredContent": def}), cost: 0.0 };
            }
            ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {n}"), status: 404 }
        }
        "call_tool" => {
            let n = args.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let a = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            call(ctx, b, &n, a).await
        }
        "run_plan" => run_plan(ctx, b, &args).await,
        _ => ToolOutcome::Err { message: format!("Unbekanntes Meta-Tool {name}"), status: 404 },
    }
}

/// Meta-Tools öffentlich (der Endpunkt ruft sie ohne Bundle-Aufbau je Aufruf).
pub async fn run_meta_pub(ctx: &Ctx, b: &Bundle, name: &str, args: Value) -> ToolOutcome {
    run_meta(ctx, b, name, args).await
}

/// „Code Mode“ ohne Code: ein Plan aus Werkzeug-Schritten, serverseitig ausgeführt.
/// Zuerst werden ALLE Freigaben der Schritte eingeholt (ohne einen Schritt auszuführen);
/// braucht ein Schritt eine Freigabe, kommt `NeedsApproval` mit `plan_id` zurück – der Mensch
/// gibt sie frei, der Aufruf wird mit allen Freigaben wiederholt, ohne dass frühere Schritte
/// noch einmal laufen und erneut kosten. Verweise: `$N` (ganzes Argument), `$N.text`,
/// `$N.structuredContent/<pointer>` – ersetzt in EINEM Durchgang (Ergebnisse werden nicht erneut gescannt).
/// Jeder Schritt durchläuft `call()` mit allen Prüfungen; Fehler brechen den Plan ab.
async fn run_plan(ctx: &Ctx, b: &Bundle, args: &Value) -> ToolOutcome {
    let steps = match args.get("steps").and_then(Value::as_array) {
        Some(s) if !s.is_empty() && s.len() <= 20 => s.clone(),
        _ => return ToolOutcome::Err { message: "steps muss 1 bis 20 Schritte haben".into(), status: 400 },
    };
    let mut results: Vec<Value> = args.get("prior").and_then(Value::as_array).cloned().unwrap_or_default();
    let known = results.len();
    let too_big = |i: usize| ToolOutcome::Err { message: format!("Schritt {i}: Argumente nach dem Einsetzen zu groß (max. {} MB)", MAX_PLAN_ARGS >> 20), status: 413 };

    // Phase 1: Freigaben aller Schritte VORAB prüfen (ohne Ausführung, ohne Kosten).
    // Eine Freigabe gilt genau diesem Werkzeug mit genau diesen Argumenten. Hängen sie vom Ergebnis eines Schritts aus
    // demselben Plan ab, gibt es noch nichts freizugeben: ablehnen, bevor etwas läuft und kostet.
    for (i, step) in steps.iter().enumerate() {
        let tool = step.get("tool").and_then(Value::as_str).unwrap_or("");
        if tool.is_empty() {
            return ToolOutcome::Err { message: format!("Schritt {i}: tool fehlt"), status: 400 };
        }
        if let Some(t) = b.find(tool) {
            let Some(srv) = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&t.srv_id]) else { continue };
            let raw_args = step.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let mode = rules::approval_mode(&srv);
            if mode == "off" {
                continue;
            }
            let suggested = if mode == "suggested" { rules::suggested_level(&t.def) } else { rules::LEVEL_NEVER };
            if rules::needs_approval(&srv, &t.name, suggested) {
                // Phase 1 PRÜFT nur (kein Verbrauch): die Freigabe wird in Phase 2 durch
                // `call()` mit derselben ID verbraucht. Sonst wäre sie nach Phase 1 weg
                // und Phase 2 legte eine neue an, ohne je auszuführen.
                if refers_to(&raw_args, known..known + i) {
                    return ToolOutcome::Err {
                        message: format!("Schritt {i} ({tool}) braucht eine Freigabe und nutzt das Ergebnis eines früheren Schritts – die Schritte davor zuerst einzeln ausführen und ihre Ergebnisse als `prior` mitgeben"),
                        status: 400,
                    };
                }
                let Some(resolved) = resolve_refs(&raw_args, &results) else { return too_big(i) };
                let provided = step_approval(args, i);
                let ok = provided.as_deref().is_some_and(|id| approval::is_approved(id, ctx.user.i64("id"), t.srv_id, &t.name, &resolved));
                if !ok {
                    let (id, hash) = approval::create_with_cost(ctx.user.i64("id"), t.srv_id, &t.name, &resolved, 0.0);
                    return ToolOutcome::NeedsApproval { approval_id: id, args_hash: hash, tool: tool.to_string() };
                }
            }
        }
    }

    // Phase 2: ausführen. Jeder Schritt läuft durch `call()`; die Schritt-Freigabe wird
    // dort (mit `ctx.approval_id` je Schritt) genau einmal verbraucht. Phase 1 hat sie
    // nur geprüft, nicht verbraucht.
    let (mut total, mut size) = (0.0f64, 0usize);
    for (i, step) in steps.iter().enumerate() {
        let tool = step.get("tool").and_then(Value::as_str).unwrap_or("").to_string();
        let raw_args = step.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let Some(resolved) = resolve_refs(&raw_args, &results) else { return too_big(i) };
        let step_ctx = ctx.with_approval(step_approval(args, i));
        match call(&step_ctx, b, &tool, resolved).await {
            ToolOutcome::Ok { result, cost } => {
                if result.get("isError") == Some(&Value::Bool(true)) {
                    return ToolOutcome::Err { message: format!("Schritt {i} ({tool}): Werkzeug-Fehler"), status: 502 };
                }
                total += cost;
                size += result.to_string().len();
                if size > MAX_PLAN_RESULTS {
                    return ToolOutcome::Err { message: format!("Schritt {i} ({tool}): Ergebnisse des Plans zu groß (max. {} MB)", MAX_PLAN_RESULTS >> 20), status: 413 };
                }
                results.push(result);
            }
            ToolOutcome::NeedsApproval { approval_id, args_hash, tool } => {
                return ToolOutcome::NeedsApproval { approval_id, args_hash, tool };
            }
            ToolOutcome::NeedsLogin { url } => return ToolOutcome::NeedsLogin { url },
            ToolOutcome::Err { message, status } => {
                return ToolOutcome::Err { message: format!("Schritt {i} ({tool}): {message}"), status };
            }
        }
    }
    ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": serde_json::to_string(&results).unwrap_or_default()}], "structuredContent": {"steps": results}}), cost: total }
}

fn step_approval(args: &Value, i: usize) -> Option<String> {
    args.get("approvals").and_then(Value::as_array).and_then(|a| a.get(i)).and_then(Value::as_str).map(str::to_string)
}

/// Argumente eines Schritts nach dem Einsetzen. Ohne Grenze macht eine kleine Anfrage mit vielen Verweisen auf ein großes
/// Ergebnis daraus Gigabytes.
const MAX_PLAN_ARGS: usize = 4 << 20;

/// Alle Ergebnisse eines Plans zusammen; sie bleiben bis zum Schluss im Speicher.
const MAX_PLAN_RESULTS: usize = 32 << 20;

/// Verweis am Anfang von `s`: Nummer, Ziel (`None` = Text, sonst JSON-Pointer) und Länge im Text.
/// `$N.text`, `$N.structuredContent/<pointer>`, `$N.structuredContent.text` (nur am Ende).
fn reference(s: &str) -> Option<(usize, Option<String>, usize)> {
    let rest = s.strip_prefix('$')?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let n = rest[..digits].parse().ok()?;
    let after = &rest[digits..];
    if after.starts_with(".text") {
        return Some((n, None, 1 + digits + 5));
    }
    let ptr = after.strip_prefix(".structuredContent")?;
    let head = 1 + digits + ".structuredContent".len();
    if ptr == ".text" {
        return Some((n, None, head + 5));
    }
    let p = ptr.strip_prefix('/')?;
    let len = p.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | '$')).unwrap_or(p.len());
    Some((n, Some(format!("/structuredContent/{}", &p[..len])), head + 1 + len))
}

/// Ganzes Argument `$N`.
fn whole_ref(s: &str) -> Option<usize> {
    s.strip_prefix('$')?.trim().parse().ok()
}

/// Verweist `v` auf eines der Ergebnisse in `range`?
fn refers_to(v: &Value, range: std::ops::Range<usize>) -> bool {
    match v {
        Value::String(s) => {
            whole_ref(s).is_some_and(|n| range.contains(&n)) || s.match_indices('$').any(|(i, _)| reference(&s[i..]).is_some_and(|(n, ..)| range.contains(&n)))
        }
        Value::Array(a) => a.iter().any(|x| refers_to(x, range.clone())),
        Value::Object(o) => o.values().any(|x| refers_to(x, range.clone())),
        _ => false,
    }
}

/// Ersetzt Verweise in einem Durchgang (Ergebnis-Texte werden nicht erneut gescannt):
/// ganzes Argument `$N`, Teilersetzung siehe `reference`. `None`, wenn mehr als `MAX_PLAN_ARGS` herauskäme.
fn resolve_refs(v: &Value, results: &[Value]) -> Option<Value> {
    // Länge jedes Ergebnisses nur einmal messen.
    let sizes: Vec<std::cell::OnceCell<usize>> = results.iter().map(|_| std::cell::OnceCell::new()).collect();
    let mut left = MAX_PLAN_ARGS;
    resolve_in(v, results, &sizes, &mut left)
}

fn resolve_in(v: &Value, results: &[Value], sizes: &[std::cell::OnceCell<usize>], left: &mut usize) -> Option<Value> {
    let mut take = |n: usize| -> Option<()> {
        *left = left.checked_sub(n)?;
        Some(())
    };
    match v {
        Value::String(s) => {
            if let Some(n) = whole_ref(s)
                && let Some(r) = results.get(n)
            {
                take(*sizes[n].get_or_init(|| r.to_string().len()))?;
                return Some(r.clone());
            }
            let mut out = String::new();
            let mut i = 0;
            while i < s.len() {
                let next = s[i..].find('$').map_or(s.len(), |p| i + p);
                take(next - i)?;
                out.push_str(&s[i..next]);
                i = next;
                if i == s.len() {
                    break;
                }
                let found = reference(&s[i..]).and_then(|(n, ptr, len)| {
                    let r = results.get(n)?;
                    match ptr {
                        None => Some((r.pointer("/content/0/text").and_then(Value::as_str).map_or(std::borrow::Cow::Borrowed(""), Into::into), len)),
                        Some(p) => Some((r.pointer(&p).map(|v| v.as_str().map_or_else(|| v.to_string().into(), Into::into))?, len)),
                    }
                });
                let (text, len): (std::borrow::Cow<str>, usize) = found.unwrap_or(("$".into(), 1));
                take(text.len())?;
                out.push_str(&text);
                i += len;
            }
            Some(Value::String(out))
        }
        Value::Array(a) => a.iter().map(|x| resolve_in(x, results, sizes, left)).collect::<Option<Vec<_>>>().map(Value::Array),
        Value::Object(o) => o.iter().map(|(k, x)| Some((k.clone(), resolve_in(x, results, sizes, left)?))).collect::<Option<serde_json::Map<_, _>>>().map(Value::Object),
        other => Some(other.clone()),
    }
}
