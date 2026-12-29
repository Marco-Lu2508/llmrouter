//! Port von lifespan() und den Hilfsschleifen aus app/main.py.
use std::time::Duration;

use regex::Regex;

use crate::state::AppState;
use crate::{aa, admin, batch, billing_sync, catalog, db, ext, funds, media_video, openrouter, or_icons, provider_sync, reasoning, responses};

/// EZB-Referenzkurs EUR→USD einmal täglich (kostenlos, ohne Key). Für die €-Rechnungen.
pub async fn fx_loop(state: AppState) {
    let re = Regex::new(r"currency=.USD.\s+rate=.([0-9.]+)").expect("regex");
    loop {
        let r = state.client.get("https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml").timeout(Duration::from_secs(20)).send().await;
        if let Ok(resp) = r
            && let Ok(raw) = crate::proxy::util::read_limited(resp, 8 * 1024 * 1024).await
            && let Ok(text) = String::from_utf8(raw)
                && let Some(m) = re.captures(&text)
                    && let Ok(v) = m[1].parse::<f64>()
                        && v > 0.5 && v < 2.0 {
                            db::set_setting("eur_usd", &m[1]);
                        }
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}

/// Beim Start: Thinking-Fähigkeiten der Claude-Modelle von Anthropic /v1/models (kostenlos) aktualisieren.
pub async fn sync_caps(state: AppState) {
    let res: Result<(), String> = async {
        for p in db::q("SELECT * FROM providers WHERE type='anthropic' AND enabled=1", &[]) {
            admin::sync_reasoning_caps(&state, &p).await?;
        }
        catalog::sync_models(&state).await?;
        reasoning::sync_api_efforts(&state).await?;
        Ok(())
    }
    .await;
    if let Err(e) = res {
        let short: String = format!("{e:?}").chars().take(200).collect();
        db::audit("caps_sync_error", serde_json::json!({"error": crate::proxy::util::redact_cut(&short, 200)}), None);
    }
}

/// Start-Phase (nach db::init + init_db). Mit LR_NO_BACKGROUND nur or_icons::apply().
pub async fn startup(state: &AppState) {
    if state.config.no_background {
        // lokale Tests mit Prod-Kopie: keine Worker/Syncs (Batches einreichen, Videos pollen, Provider-Syncs …)
        or_icons::apply();
        return;
    }
    batch::start(state.clone());
    responses::background::start(state.clone()); // Background-Jobs pollen + terminal buchen (überlebt Neustart)
    media_video::start(state.clone()); // Video-Jobs + Kosten-Nachprüfung (Medien)
    aa::start(state.clone());
    tokio::spawn(sync_caps(state.clone()));
    tokio::spawn(fx_loop(state.clone()));
    tokio::spawn(provider_sync::run_loop(state.clone()));
    tokio::spawn(openrouter::run_loop(state.clone()));
    tokio::spawn(or_icons::run_loop(state.clone()));
    tokio::spawn(funds::run_loop(state.clone())); // Guthaben prüfen, leere Konten raus
    tokio::spawn(billing_sync::run_loop(state.clone())); // Tagesabgleich mit echten Anbieter-Kosten
    tokio::spawn(crate::oai_store::billing::run_loop(state.clone())); // Vector-Speicher GB-Tage buchen (DB-Zeitstempel)
    ext::startup(state.clone()).await;
}

/// Beenden: Worker stoppen.
pub async fn shutdown_tasks(state: &AppState) {
    if state.config.no_background {
        return;
    }
    aa::stop().await;
    batch::stop().await;
    media_video::stop().await;
    ext::v3::pg_cluster::signal_shutdown();
    db::flush_writes().await;
    let _ = ext::observe::queue::flush(3.0).await;
}
