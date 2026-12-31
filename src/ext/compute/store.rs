//! Schema und Vorlagen: Anbieter-Einstellungen, Sitzungs-Templates des Admins, Import-Sitzung (Colab-Schnittstelle).
//!
//! Vorlagen sind die einzige Möglichkeit für Nutzer, eine Sitzung zu starten – freie Images/GPU-Werte kommen nie
//! aus dem Request, nur aus dieser Tabelle. Die `allowed_*`-Listen (JSON) schränken ein, wer eine Vorlage nutzen darf;
//! leere Listen bedeuten „alle“ bzw. bei Nutzer-IDs „nur Admins“ (fail-closed wie beim MCP-Gateway).

use crate::db::{self, Row, RowExt};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS compute_templates(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  label TEXT,
  provider TEXT NOT NULL,                       -- runpod | vast | lambda | modal | cloudrun
  gpu TEXT NOT NULL,                            -- GPU-Bezeichnung je Anbieter (Admin gibt sie vor)
  image TEXT NOT NULL,
  command TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT '{}',       -- JSON-Objekt Key → Wert (Klartext, admin-sichtbar)
  environment_enc TEXT NOT NULL DEFAULT '',    -- verschlüsselte Umgebung (Geheimnisse, nur „gesetzt“ in der UI)
  ports TEXT NOT NULL DEFAULT '[]',             -- JSON-Liste der Container-Ports, erster = Dienst-Port
  disk_gb REAL NOT NULL DEFAULT 20,
  health_path TEXT NOT NULL DEFAULT '/health',
  max_price_per_hour REAL NOT NULL DEFAULT 0,   -- 0 = keine Obergrenze (Angebotspreis gilt, unbekannt = ablehnen)
  max_seconds INTEGER NOT NULL DEFAULT 3600,    -- Höchstdauer je Sitzung (0 = nur Leerlauf/Budget stoppen)
  max_total_seconds INTEGER NOT NULL DEFAULT 0, -- Obergrenze der Gesamtdauer ueber Verlaengerungen (0 = Hoechstdauer)
  startup_seconds INTEGER NOT NULL DEFAULT 900, -- Startfrist: bis dahin zaehlen Health-Fehler nicht (vLLM laedt oft laenger)
  svc_key_env TEXT NOT NULL DEFAULT 'LR_SESSION_KEY', -- Umgebungsvariable des Sitzungs-Schluessels im Dienst
  idle_seconds INTEGER NOT NULL DEFAULT 900,    -- Leerlauf, nach dem gestoppt wird (0 = aus)
  region TEXT NOT NULL DEFAULT '',              -- Standort-Wunsch (Regionsname, Data-Center-ID, Cloud-Run-Region)
  geo TEXT NOT NULL DEFAULT 'global',           -- zugesagte Datenresidenz der Vorlage (global|eu|us|apac|uk|ch|ca|au|jp|in|br|me|local)
  zdr INTEGER NOT NULL DEFAULT 0,               -- Vorlage verspricht Zero Data Retention
  model TEXT NOT NULL DEFAULT '',               -- optionales Katalog-Modell, als dessen Route die Sitzung eingetragen wird
  extra TEXT NOT NULL DEFAULT '{}',             -- anbieter-spezifische Zusatzfelder (JSON)
  allowed_user_ids TEXT NOT NULL DEFAULT '[]',
  allowed_team_ids TEXT NOT NULL DEFAULT '[]',
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_compute_tpl_provider ON compute_templates(provider, name);
CREATE TABLE IF NOT EXISTS compute_sessions(
  id TEXT PRIMARY KEY,                          -- unsere Sitzungs-ID (cmp_<hex>)
  mark TEXT NOT NULL UNIQUE,                    -- erkennbare Marke beim Anbieter (Name/Label/Tag)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER,
  template_id INTEGER REFERENCES compute_templates(id) ON DELETE SET NULL,
  provider TEXT NOT NULL,
  gpu TEXT NOT NULL,
  upstream_id TEXT,                             -- Anbieter-ID, nach Start oder Abgleich
  status TEXT NOT NULL,                         -- starting|running|stopping|stopped|failed|orphan
  price_per_hour REAL,                          -- vom Anbieter genannter Preis (NULL = unbekannt → nicht starten/weiterbuchen zum Listenpreis)
  storage_per_hour REAL NOT NULL DEFAULT 0,
  traffic_per_gb REAL NOT NULL DEFAULT 0,
  billed_seconds REAL NOT NULL DEFAULT 0,       -- bereits abgerechnete Sekunden (Neustart-sicher, keine Doppelbuchung)
  billed_storage_gb REAL NOT NULL DEFAULT 0,    -- bereits abgerechnete GB-Stunden Speicher
  billed_traffic_gb REAL NOT NULL DEFAULT 0,
  cost_booked REAL NOT NULL DEFAULT 0,          -- insgesamt gebuchte Kosten in USD (Anzeige „Kosten live“)
  last_activity REAL,                           -- letzter Proxy-/Nutzungs-Zeitstempel (Leerlauf-Erkennung)
  last_check REAL,                              -- letzter Health-/Status-Check
  health_fail INTEGER NOT NULL DEFAULT 0,       -- aufeinanderfolgende fehlgeschlagene Health-Checks
  stop_reason TEXT,                             -- Warum gestoppt wird (idle|max_duration|budget|locked|health|user|admin|orphan)
  stop_attempts INTEGER NOT NULL DEFAULT 0,
  stop_requested_at REAL,
  route_id INTEGER,                             -- eingetragene Katalog-Route (wird beim Stopp entfernt)
  model_slug TEXT,
  endpoint_url TEXT,                            -- Basis-URL des Dienstes (nach Health-Check, nie an Fremde)
  error TEXT,
  created_at REAL, started_at REAL, ended_at REAL,
  expires_at REAL,                              -- created_at + Höchstdauer (verlängerbar)
  external INTEGER NOT NULL DEFAULT 0,          -- 1 = Start/Stopp meldet ein anderes Modul (Colab)
  endpoint_slug TEXT NOT NULL DEFAULT '',       -- eigener Endpoint des Starts (fuer die Verbrauchszeile)
  project_id INTEGER NOT NULL DEFAULT 0,        -- autorisiertes Projekt des Starts
  tags TEXT NOT NULL DEFAULT '[]',              -- Tags des Starts (JSON-Liste)
  stop_missing_count INTEGER NOT NULL DEFAULT 0,-- 404-Abfragen nach bestaetigtem Stopp (zwei noetig)
  delete_done INTEGER NOT NULL DEFAULT 0,       -- Instanz-Loeschung bestaetigt (Platte weg)
  svc_key_enc TEXT NOT NULL DEFAULT '',        -- zufälliger Dienst-Schlüssel (verschlüsselt, wird dem Dienst als Env gegeben)
  snap_provider TEXT NOT NULL DEFAULT '',       -- Snapshot der Verbindungsdaten (Vorlage kann wegfallen)
  snap_gpu TEXT NOT NULL DEFAULT '',
  snap_image TEXT NOT NULL DEFAULT '',
  snap_command TEXT NOT NULL DEFAULT '',
  snap_env_enc TEXT NOT NULL DEFAULT '',        -- verschlüsselte Umgebung der Vorlage (Snapshot)
  snap_ports TEXT NOT NULL DEFAULT '[]',
  snap_disk_gb REAL NOT NULL DEFAULT 0,
  snap_health_path TEXT NOT NULL DEFAULT '/health',
  snap_max_seconds INTEGER NOT NULL DEFAULT 0,
  snap_idle_seconds INTEGER NOT NULL DEFAULT 0,
  snap_model TEXT NOT NULL DEFAULT '',
  snap_extra TEXT NOT NULL DEFAULT '{}',
  snap_region TEXT NOT NULL DEFAULT '',
  created_inst_id TEXT NOT NULL DEFAULT '',     -- Installations-Marke bei Erstellung
  ruleset_id TEXT NOT NULL DEFAULT '',          -- Lambda-Firewall-Ruleset (wird beim Stopp gelöscht)
  orphan_seen INTEGER NOT NULL DEFAULT 0,       -- Abgleiche ohne Fund (Start unklar)
  alarm_sent INTEGER NOT NULL DEFAULT 0,        -- echter Alarm wurde ausgelöst
  tick_lock TEXT NOT NULL DEFAULT '',           -- Reaper-Sperre (Knoten-ID + Zeitstempel, bedingtes UPDATE)
  ready_at REAL,                                -- Zeitpunkt der ersten Bereitschaft (Leerlauf zaehlt erst ab hier)
  snap_startup_seconds INTEGER NOT NULL DEFAULT 900,
  snap_svc_key_env TEXT NOT NULL DEFAULT 'LR_SESSION_KEY',
  tick_lock_at REAL,
  external_ref TEXT,                            -- Referenz des meldenden Moduls (z. B. Colab-Sitzungs-ID)
  units REAL NOT NULL DEFAULT 0,                -- Compute Units externer Sitzungen
  unit_rate REAL NOT NULL DEFAULT 0,            -- Umrechnungskurs USD je Unit
  deleted_at REAL
);
CREATE INDEX IF NOT EXISTS idx_compute_sess_user ON compute_sessions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_compute_sess_status_time ON compute_sessions(status, created_at);
CREATE INDEX IF NOT EXISTS idx_compute_sess_mark ON compute_sessions(mark);
CREATE TABLE IF NOT EXISTS compute_orphans(
  id INTEGER PRIMARY KEY,
  provider TEXT NOT NULL,
  upstream_id TEXT NOT NULL,
  mark TEXT NOT NULL,
  action TEXT NOT NULL,                         -- reported|stop
  seen_count INTEGER NOT NULL DEFAULT 0,        -- Abgleiche, in denen die Instanz gesehen wurde
  first_seen_at REAL,
  created_at REAL,
  UNIQUE(provider, upstream_id)
);
CREATE TABLE IF NOT EXISTS compute_install(
  id INTEGER PRIMARY KEY CHECK(id=1),
  inst_id TEXT NOT NULL,                        -- zufällige Installations-Kennung (Marken-Präfix)
  created_at REAL
);
"#;

/// Anbieter, die dieser Baustein kennt.
pub const PROVIDERS: &[&str] = &["runpod", "vast", "lambda", "modal", "cloudrun"];

/// Ist `name` ein bekannter Anbieter?
pub fn known_provider(name: &str) -> bool {
    PROVIDERS.contains(&name)
}

/// ID-Liste (JSON-Array) aus einer Zelle lesen.
pub fn id_list(raw: Option<&str>) -> Vec<i64> {
    let Some(s) = raw.filter(|s| !s.trim().is_empty()) else { return Vec::new() };
    serde_json::from_str::<serde_json::Value>(s)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_i64().or_else(|| x.as_str().and_then(|t| t.parse().ok())))
        .filter(|x| *x > 0)
        .collect()
}

/// String-Liste (JSON-Array) aus einer Zelle lesen.
pub fn str_list(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.filter(|s| !s.trim().is_empty()) else { return Vec::new() };
    serde_json::from_str::<serde_json::Value>(s)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_str().map(|t| t.trim().to_string()))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Ports einer Vorlage (Container-Ports; der erste ist der Dienst-Port).
pub fn template_ports(t: &Row) -> Vec<u16> {
    str_list(t.opt_str("ports"))
        .iter()
        .filter_map(|s| s.parse::<u16>().ok())
        .filter(|p| *p > 0)
        .collect()
}

/// Wer darf eine Vorlage nutzen? Admins immer; sonst Nutzerliste (wenn gesetzt) ODER Teammitgliedschaft
/// (wenn Teamliste gesetzt). Gibt es weder Listen noch Teams, dürfen alle – wie bei den MCP-Servern.
pub fn may_use_template(user: &Row, t: &Row) -> bool {
    if user.str("role") == "admin" {
        return true;
    }
    let uid = user.i64("id");
    let users = id_list(t.opt_str("allowed_user_ids"));
    if users.contains(&uid) {
        return true;
    }
    let teams = id_list(t.opt_str("allowed_team_ids"));
    if !teams.is_empty() {
        for tid in &teams {
            if db::q1("SELECT 1 FROM team_members WHERE team_id=? AND user_id=?", &[tid, &uid]).is_some() {
                return true;
            }
        }
        return false;
    }
    users.is_empty()
}

/// Sitzung als JSON für API/UI (ohne interne Felder, Kosten live aus den gebuchten Beträgen).
pub fn session_json(s: &Row) -> serde_json::Value {
    use serde_json::json;
    let live = live_cost(s, crate::core::now_ts());
    json!({
        "id": s.str("id"),
        "template_id": s.opt_i64("template_id"),
        "provider": s.str("provider"),
        "gpu": s.str("gpu"),
        "status": s.str("status"),
        "price_per_hour": s.opt_f64("price_per_hour"),
        "cost_usd": live,
        "cost_booked_usd": s.f64("cost_booked"),
        "billed_seconds": s.f64("billed_seconds"),
        "created_at": s.opt_f64("created_at"),
        "started_at": s.opt_f64("started_at"),
        "ended_at": s.opt_f64("ended_at"),
        "expires_at": s.opt_f64("expires_at"),
        "last_activity": s.opt_f64("last_activity"),
        "stop_reason": s.opt_str("stop_reason"),
        "model": s.opt_str("model_slug"),
        "error": s.opt_str("error"),
        "external": s.i64("external") != 0,
        "units": s.f64("units"),
    })
}

/// Bereits gebuchte Kosten plus die noch nicht gebuchte laufende Zeit (Anzeige „Kosten live“).
pub fn live_cost(s: &Row, now: f64) -> f64 {
    let booked = s.f64("cost_booked");
    let active = matches!(s.str("status"), "starting" | "running" | "stopping");
    if !active {
        return booked;
    }
    let anchor = s.opt_f64("started_at").filter(|t| *t > 0.0).or_else(|| s.opt_f64("created_at")).unwrap_or(now);
    let pending_secs = (now - anchor - s.f64("billed_seconds")).max(0.0);
    let rate = s.opt_f64("price_per_hour").filter(|p| *p > 0.0).unwrap_or(0.0);
    let storage = s.f64("storage_per_hour");
    let disk = disk_gb_of(s);
    booked + pending_secs / 3600.0 * (rate + storage * disk)
}

/// Platten-Größe einer Sitzung für die Speicher-Abrechnung: aus dem SNAPSHOT (die Vorlage darf
/// geloescht oder geaendert sein), nie aus der aktuellen Vorlage.
pub fn disk_gb_of(s: &Row) -> f64 {
    if let Some(d) = s.opt_f64("snap_disk_gb").filter(|d| *d > 0.0) {
        return d;
    }
    // Alt-Sitzungen ohne Snapshot: Vorlage als Fallback, sonst 10 GB (nie 0 – Speicher kostet Geld).
    if let Some(tid) = s.opt_i64("template_id")
        && let Some(t) = db::q1("SELECT disk_gb FROM compute_templates WHERE id=?", &[&tid])
    {
        let d = t.f64("disk_gb");
        if d > 0.0 {
            return d;
        }
    }
    10.0
}

/// Installations-Kennung (zufällig, in der DB gespeichert): Nur Marken mit diesem Präfix gelten als unsere.
/// Zwei Installationen am selben Anbieter-Konto beenden sich so nicht gegenseitig.
pub fn install_id() -> String {
    if let Some(r) = db::q1("SELECT inst_id FROM compute_install WHERE id=1", &[]) {
        let v = r.str("inst_id").to_string();
        if !v.is_empty() {
            return v;
        }
    }
    let v = format!("i{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    db::ex("INSERT OR IGNORE INTO compute_install(id, inst_id, created_at) VALUES(1, ?, ?)", &[&v, &db::now()]);
    db::q1("SELECT inst_id FROM compute_install WHERE id=1", &[]).map(|r| r.str("inst_id").to_string()).unwrap_or(v)
}

/// Marken-Präfix dieser Installation (z. B. `lr-i<id>-`).
pub fn mark_prefix() -> String {
    format!("lr-{}-", install_id())
}

/// Ist diese Anbieter-Marke von DIESER Installation?
pub fn mark_is_ours(mark: &str) -> bool {
    mark.starts_with(&mark_prefix())
}

/// Umgebung einer Vorlage entschlüsseln (Geheimnisse). Rückgabe: (env-Map, klartext-freie Anzeige-Keys).
pub fn template_env(t: &Row) -> std::collections::HashMap<String, String> {
    let mut out: std::collections::HashMap<String, String> = Default::default();
    // Klartext-Umgebung (Kompatibilität) – kann Geheimnisse enthalten, wird beim Speichern migriert.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t.str("environment"))
        && let Some(o) = v.as_object()
    {
        for (k, val) in o {
            if let Some(s) = val.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    // Verschlüsselte Umgebung gewinnt (überschreibt Klartext-Schlüssel).
    let enc = t.str("environment_enc");
    if !enc.is_empty() {
        let plain = crate::security::decrypt(Some(enc));
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&plain)
            && let Some(o) = v.as_object()
        {
            for (k, val) in o {
                if let Some(s) = val.as_str() {
                    out.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    out
}

/// Umgebungs-Karte verschlüsseln (für die Ablage).
pub fn encrypt_env(env: &std::collections::HashMap<String, String>) -> String {
    let v: serde_json::Map<String, serde_json::Value> = env.iter().map(|(k, val)| (k.clone(), serde_json::json!(val))).collect();
    crate::security::encrypt(&serde_json::Value::Object(v).to_string())
}

/// Alle aktiven Sitzungen (für Reaper und Abgleich).
pub fn active_sessions() -> Vec<Row> {
    db::q(
        "SELECT * FROM compute_sessions WHERE status IN ('starting','running','stopping') AND deleted_at IS NULL ORDER BY created_at",
        &[],
    )
}

/// Beendete Sitzungen, deren Instanz beim Anbieter noch nicht geloescht ist (die Platte kostet weiter).
/// Seltener versuchte zuerst, damit dauerhaft scheiternde die uebrigen nicht verdraengen.
pub fn undeleted_sessions() -> Vec<Row> {
    db::q(
        "SELECT * FROM compute_sessions WHERE status IN ('stopped','failed') AND delete_done=0 AND COALESCE(upstream_id,'')!='' ORDER BY stop_attempts, created_at LIMIT 50",
        &[],
    )
}

/// Zahl offener (laufender) Sitzungen eines Nutzers (fuer die Loesch-Sperre).
pub fn open_sessions_of_user(uid: i64) -> i64 {
    if db::q1("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compute_sessions'", &[]).is_none() {
        return 0;
    }
    db::q1(
        "SELECT COUNT(*) n FROM compute_sessions WHERE user_id=? AND status IN ('starting','running','stopping') AND deleted_at IS NULL",
        &[&uid],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0)
}

/// Sitzung laden (ohne Nutzer-Filter – der Aufrufer prüft die Zugehörigkeit).
pub fn session_by_id(id: &str) -> Option<Row> {
    db::q1("SELECT * FROM compute_sessions WHERE id=? AND deleted_at IS NULL", &[&id])
}
