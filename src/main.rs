use std::net::SocketAddr;

use llmrouter::state::AppState;
use llmrouter::{app, config, db, lifespan};

fn main() {
    // CLI-Unterbefehle laufen ohne Server/Tokio (Docker-HEALTHCHECK, Deploy-Vorprüfung)
    match std::env::args().nth(1).as_deref() {
        Some("health") => std::process::exit(llmrouter::selfcheck::health_cli()),
        Some("selfcheck") => std::process::exit(llmrouter::selfcheck::selfcheck_cli()),
        Some("audit-verify") => std::process::exit(llmrouter::ext::v3::audit_chain::cli()),
        Some("edge") => std::process::exit(llmrouter::ext::v3::edge_daemon::cli(&std::env::args().skip(2).collect::<Vec<_>>())),
        Some("vertex-setup") => std::process::exit(llmrouter::vertex::setup_cli(&std::env::args().skip(2).collect::<Vec<_>>())),
        Some("merge-models") => std::process::exit(llmrouter::core::models::merge_cli(&std::env::args().skip(2).collect::<Vec<_>>())),
        Some("config") => std::process::exit(llmrouter::ext::v3::declarative::cli(&std::env::args().skip(2).collect::<Vec<_>>())),
        Some("serve") | None => {}
        Some(other) => {
            eprintln!("unbekannter Befehl: {other} (health | selfcheck | audit-verify | edge | vertex-setup | merge-models | config | serve)");
            std::process::exit(2);
        }
    }
    serve();
}

#[tokio::main]
async fn serve() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cfg = match config::try_get() {
        Ok(c) => c.clone(),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    if config::secret_weak(&cfg.secret) {
        tracing::warn!("LR_SECRET_KEY ist schwach (wenige verschiedene Zeichen) – bitte mit `openssl rand -base64 48` neu erzeugen (R6-4)");
    }
    if let Ok(ps) = std::env::var("LR_PROXY_SECRET") {
        let p = ps.trim();
        if !p.is_empty() && (p == "PROXY_SECRET" || p.len() < 24) {
            tracing::warn!("LR_PROXY_SECRET ist schwach oder noch der Beispielwert 'PROXY_SECRET' (< 24 Zeichen) – bitte sofort mit `openssl rand -hex 32` ersetzen!");
        }
    }
    if let Err(e) = db::init(&cfg.db_path).and_then(|_| db::init_db().map_err(|e| e.to_string())) {
        tracing::error!("DB-Init fehlgeschlagen: {e}");
        std::process::exit(1);
    }
    // Deklarative Konfiguration (LR_CONFIG_FILE) in einer Transaktion anwenden; fehlerhafte Datei = Abbruch.
    if let Err(e) = llmrouter::ext::v3::declarative::apply_from_env() {
        tracing::error!("{e}");
        std::process::exit(1);
    }
    let state = AppState::new(cfg.clone());
    lifespan::startup(&state).await;
    let router = app(state.clone());
    // LR_BIND: Listen-Adresse (Standard 0.0.0.0 für Container; ohne Container z. B. 127.0.0.1 hinter dem Reverse Proxy)
    let ip: std::net::IpAddr = match std::env::var("LR_BIND").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        None => std::net::IpAddr::from([0, 0, 0, 0]),
        Some(v) => match v.trim_start_matches('[').trim_end_matches(']').parse() {
            Ok(ip) => ip,
            Err(_) => {
                tracing::error!("LR_BIND={v} ist keine IP-Adresse");
                std::process::exit(1);
            }
        },
    };
    let addr = SocketAddr::from((ip, cfg.port));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("{} {} auf {addr}", llmrouter::brand::PRODUCT, config::VERSION);
    let drain_s: u64 = std::env::var("LR_STOP_GRACE_SECONDS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(30).clamp(1, 300);
    let served = axum::serve(llmrouter::web::nodelay(listener), router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(stop_signal())
        .await;
    if let Err(e) = served {
        tracing::error!("serve: {e}");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(drain_s), lifespan::shutdown_tasks(&state)).await;
}

/// SIGTERM bzw. Ctrl-C → graceful stop.
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::select! {
        _ = ctrl_c => {},
        _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending::<()>().await } } => {},
    }
}
