//! Port von app/ext/__init__.py: Erweiterungs-Module (Schema/Migrationen, Router, Links, Docs, Hooks).
//!
//! Reihenfolge: api_extra, observe, teams, idp, org, gateway_extra (org migriert Spalten von teams/users/usage).
pub mod api_extra;
pub mod compute;
pub mod gateway_extra;
pub mod genmedia;
pub mod gw_guard;
pub mod gw_guard_ui;
pub mod gw_mcp;
pub mod gw_pass;
pub mod gw_realtime;
pub mod idp;
pub mod mcpx;
pub mod mcpx_builtin;
pub mod observe;
pub mod org;
pub mod security_ext;
pub mod skills;
pub mod studio;
pub mod teams;
pub mod v3;

use rusqlite::Connection;

type Migrations = &'static [(&'static str, &'static str, &'static str)];
type Docs = &'static [(&'static str, &'static str, &'static str, &'static str)];

/// (Schema, Migrationen) je Modul in MODULES-Reihenfolge.
fn schemas() -> [(&'static str, Migrations); 15] {
    [
        (api_extra::SCHEMA, api_extra::MIGRATIONS),
        (observe::SCHEMA, observe::MIGRATIONS),
        (teams::SCHEMA, teams::MIGRATIONS),
        (idp::SCHEMA, idp::MIGRATIONS),
        (org::SCHEMA, org::MIGRATIONS),
        (gateway_extra::SCHEMA, gateway_extra::MIGRATIONS),
        (v3::SCHEMA, v3::MIGRATIONS),
        (v3::once::SCHEMA, &[]),
        (gw_mcp::sessions::SCHEMA, gw_mcp::sessions::MIGRATIONS),
        (mcpx::SCHEMA, mcpx::MIGRATIONS),
        (genmedia::SCHEMA, genmedia::MIGRATIONS),
        (compute::SCHEMA, compute::MIGRATIONS),
        // mcpx_builtin nach compute: mcpx_colab_sessions verweist auf compute_sessions.
        (mcpx_builtin::SCHEMA, mcpx_builtin::MIGRATIONS),
        (skills::SCHEMA, skills::MIGRATIONS),
        (studio::SCHEMA, studio::MIGRATIONS),
    ]
}

/// ext.apply_schema(conn)
pub fn apply_schema(c: &Connection) -> rusqlite::Result<()> {
    for (schema, migrations) in schemas() {
        if !schema.trim().is_empty() {
            c.execute_batch(schema)?;
        }
        crate::db::init_add_missing_columns(c, migrations)?;
    }
    c.execute_batch(security_ext::PENDING_SYNC_SCHEMA)?;
    if !idp::scim::SCHEMA.trim().is_empty() {
        c.execute_batch(idp::scim::SCHEMA)?;
    }
    idp::migrate_legacy(c)?;
    v3::access_groups::migrate(c)?;
    v3::ext_guardrails::migrate(c)?;
    genmedia::migrate(c)?;
    v3::prompts::migrate(c)?;
    v3::subscriptions::migrate(c)?;
    Ok(())
}

/// ext.routers() → ein Router (Python: je Modul `include_router`, in MODULES-Reihenfolge, vor proxy.router).
pub fn routers() -> Vec<axum::Router<crate::state::AppState>> {
    vec![
        api_extra::router(),
        observe::router(),
        teams::router(),
        idp::router(),
        org::router(),
        // Eingebaute MCP-Server (/mcp/router, /mcp/admin) + Colab-Beobachtung.
        // Vor gw_mcp (gateway_extra): /mcp/router und /mcp/admin müssen VOR dem
        // Durchreicher /mcp/{name} greifen, sonst schluckt er sie als Namen.
        mcpx_builtin::router(),
        mcpx_builtin::pages::router(),
        gateway_extra::router(),
        security_ext::router(),
        v3::router(),
        mcpx::router(),
        genmedia::router(),
        compute::router(),
        skills::router(),
        studio::router(),
    ]
}

/// ext.admin_links() → (Label, URL, Icon); Links ausgeschalteter Module (Teams, SSO, Abteilungen) fehlen.
pub fn admin_links() -> Vec<(&'static str, &'static str, &'static str)> {
    use crate::core::features::{Module, module_on};
    let mut out = Vec::new();
    out.extend_from_slice(api_extra::ADMIN_LINKS);
    out.extend_from_slice(observe::ADMIN_LINKS);
    if module_on(Module::Teams) {
        out.extend_from_slice(teams::ADMIN_LINKS);
    }
    if module_on(Module::Sso) {
        out.extend_from_slice(idp::ADMIN_LINKS);
    }
    if module_on(Module::Departments) {
        out.extend_from_slice(org::ADMIN_LINKS);
    }
    out.extend_from_slice(gateway_extra::ADMIN_LINKS);
    out.extend_from_slice(v3::ADMIN_LINKS);
    for l in [mcpx::ADMIN_LINKS, genmedia::ADMIN_LINKS, compute::ADMIN_LINKS, skills::ADMIN_LINKS, studio::ADMIN_LINKS] {
        out.extend_from_slice(l);
    }
    out
}

/// ext.settings_links() (ohne ausgeschaltete Module)
pub fn settings_links() -> Vec<(&'static str, &'static str, &'static str)> {
    use crate::core::features::{Module, module_on};
    let mut out = Vec::new();
    out.extend_from_slice(api_extra::SETTINGS_LINKS);
    out.extend_from_slice(observe::SETTINGS_LINKS);
    if module_on(Module::Teams) {
        out.extend_from_slice(teams::SETTINGS_LINKS);
    }
    if module_on(Module::Sso) {
        out.extend_from_slice(idp::SETTINGS_LINKS);
    }
    if module_on(Module::Departments) {
        out.extend_from_slice(org::SETTINGS_LINKS);
    }
    out.extend_from_slice(gateway_extra::SETTINGS_LINKS);
    for l in [mcpx::SETTINGS_LINKS, genmedia::SETTINGS_LINKS, compute::SETTINGS_LINKS, skills::SETTINGS_LINKS, studio::SETTINGS_LINKS] {
        out.extend_from_slice(l);
    }
    out
}

/// ext.docs() → (Template, Anker-ID, Titel, Icon); Doku ausgeschalteter Module fehlt.
pub fn docs() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    use crate::core::features::{Module, module_on};
    let mut l: Vec<Docs> = vec![api_extra::DOCS, observe::DOCS];
    if module_on(Module::Teams) {
        l.push(teams::DOCS);
    }
    if module_on(Module::Sso) {
        l.push(idp::DOCS);
    }
    if module_on(Module::Departments) {
        l.push(org::DOCS);
    }
    l.push(gateway_extra::DOCS);
    l.iter().flat_map(|x| x.iter().copied()).collect()
}

/// ext.on_usage(kw): Hooks nach record_usage (Fehler/Panics der Module dürfen nie einen Request kaputtmachen).
pub fn on_usage(kw: &serde_json::Value) {
    for f in [observe::on_usage as fn(&serde_json::Value), teams::on_usage, org::on_usage, v3::on_usage] {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(kw)));
    }
    // Compute: Nutzung ueber das Katalog-Modell zaehlt als Aktivitaet der Sitzung (Anbieter compute-<sid>).
    compute::on_usage_activity(kw);
}

/// ext.startup(client): Hintergrund-Start der Module (nicht mit LR_NO_BACKGROUND).
pub async fn startup(state: crate::state::AppState) {
    observe::startup();
    idp::startup(state.clone()).await;
    v3::startup(state.clone()).await;
    mcpx::startup(state.clone()).await;
    mcpx_builtin::startup(state.clone()).await;
    genmedia::startup(state.clone()).await;
    compute::startup(state.clone()).await;
    skills::startup(state.clone()).await;
    studio::startup(state).await;
}
