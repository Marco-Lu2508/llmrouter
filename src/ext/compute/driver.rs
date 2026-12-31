//! Anbieter-Vertrag („Treiber“) für GPU-Rechenzeit auf Abruf: Angebote, Start, Zustand, Stopp, Liste und erreichbarer Endpunkt.
//!
//! Jeder Treiber kennt die REST-API genau eines Anbieters (Runpod, Vast.ai, Lambda, Modal, Cloud Run) und trägt bei
//! jedem Start eine erkennbare Marke (Name/Label/Tag), damit der Abgleich später auch Instanzen findet, deren
//! Start-Antwort verloren ging. `stop` ist „auslösen und auf Bestätigung warten“ – erst ein bestätigter Stopp beendet
//! die Abrechnung. `endpoint` liefert die Basis-URL des Dienstes in der Instanz; der Proxy leitet erst nach
//! bestandenem Health-Check dorthin um.
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// Zukunft eines Treiber-Aufrufs (ohne neue Crate: `async_trait` wäre die einzige Alternative).
pub type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;
/// Zukunft eines `endpoint`-Aufrufs.
pub type FutOpt<'a> = Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>>;

/// Einheitlicher Fehler aller Treiber. `class` steuert, ob die Sitzung weiterläuft, abbricht oder der Start „unklar“ bleibt.
#[derive(Debug, Clone)]
pub struct DriverError {
    /// maschinenlesbare Art: `unreachable|timeout|auth|client|unknown_price|unsupported|bad_response`
    pub class: String,
    /// HTTP-Status des Anbieters, falls vorhanden.
    pub status: Option<u16>,
    /// kurze, ungefährliche Meldung (nie Zugangsdaten!).
    pub message: String,
    /// Der Anbieter hat den Start angenommen, die Antwort ging aber verloren – der Abgleich muss nach der Marke suchen.
    pub ambiguous: bool,
}

impl DriverError {
    pub fn new(class: &str, message: impl Into<String>) -> Self {
        DriverError { class: class.to_string(), status: None, message: message.into(), ambiguous: false }
    }
    pub fn http(status: u16, class: &str, message: impl Into<String>) -> Self {
        DriverError { class: class.to_string(), status: Some(status), message: message.into(), ambiguous: false }
    }
    /// Timeout NACH der Annahme durch den Anbieter: die Instanz läuft möglicherweise schon.
    pub fn ambiguous_timeout(message: impl Into<String>) -> Self {
        DriverError { class: "timeout".to_string(), status: None, message: message.into(), ambiguous: true }
    }
    /// Der Aufruf ist klar gescheitert und sicher NICHT angekommen (Verbindungsaufbau) – kein Abgleich nötig.
    pub fn unreachable(message: impl Into<String>) -> Self {
        DriverError::new("unreachable", message)
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.class)
    }
}

impl std::error::Error for DriverError {}

/// Laufzeit-Zustand einer Instanz beim Anbieter, einheitlich für alle Treiber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InstState {
    /// wird gerade bereitgestellt (Image laden, Container startet)
    #[default]
    Provisioning,
    /// läuft, Dienst antwortet aber noch nicht gesund
    Starting,
    /// läuft und ist erreichbar
    Running,
    /// gestoppt (z. B. Runpod-Pod gestoppt, Vast gestoppt) – kein GPU-Preis mehr, Platte ggf. weiter
    Stopped,
    /// beendet/gelöscht oder Prozess abgestürzt
    Exited,
    /// Fehlerzustand beim Anbieter
    Error,
}

impl InstState {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstState::Provisioning => "provisioning",
            InstState::Starting => "starting",
            InstState::Running => "running",
            InstState::Stopped => "stopped",
            InstState::Exited => "exited",
            InstState::Error => "error",
        }
    }
    /// Endzustand: keine Abrechnung mehr, kein weiterer Stopp nötig.
    pub fn terminal(&self) -> bool {
        matches!(self, InstState::Stopped | InstState::Exited | InstState::Error)
    }
}

/// Alles, was beim Anbieter zu einer Instanz bekannt ist.
#[derive(Debug, Clone, Default)]
pub struct InstanceInfo {
    /// Anbieter-ID der Instanz (Pod-/Contract-/Instanz-ID, Service-Name).
    pub upstream_id: String,
    /// Zustand beim Anbieter.
    pub state: InstState,
    /// Tagebuch-Name/Label/Tag, unter dem wir die Instanz wiederfinden (unser Sitzungs-Code).
    pub mark: String,
    /// Preis pro Stunde in USD, wie ihn der Anbieter nennt (None = unbekannt → ablehnen).
    pub price_per_hour: Option<f64>,
    /// Speicherpreis pro Stunde in USD (Runpod: `diskAmount` des Pod-Preises kommt separat; Vast: `storage_cost`).
    pub storage_per_hour: Option<f64>,
    /// Verkehrspreis pro GB in USD, falls der Anbieter ihn berechnet (Vast: `inet_up_cost`/`inet_down_cost`).
    pub traffic_per_gb: Option<f64>,
    /// GPU-Anzeige (z. B. „NVIDIA RTX 4090“).
    pub gpu_name: String,
    /// Start-Zeitpunkt (Unix-Sekunden), falls der Anbieter ihn meldet.
    pub started_at: Option<f64>,
    /// Roher Anbieter-Zustand, für Fehlersuche (wird nie an Clients gegeben).
    pub raw_status: String,
}

/// Ein Angebot eines Anbieters (GPU mit Preis).
#[derive(Debug, Clone, Default)]
pub struct Offer {
    /// Anbieter-Bezeichnung der GPU (z. B. Runpod-GPU-ID, Vast-GPU-Name, Lambda-Typname, Modal-GPU-String, Cloud-Run-GPU-Typ).
    pub gpu: String,
    /// Anzeige-Name.
    pub label: String,
    /// Preis pro Stunde in USD für EINE GPU (Listen- oder Angebots-Preis).
    pub price_per_hour: f64,
    /// Speicherpreis pro Stunde in USD (0 = unbekannt bzw. nicht gesondert berechnet).
    pub storage_per_hour: f64,
    /// Verkehrspreis pro GB in USD (0 = nicht berechnet).
    pub traffic_per_gb: f64,
    /// Standort/Region des Angebots, leer = überall.
    pub region: String,
    /// VRAM in GB, falls bekannt.
    pub vram_gb: Option<f64>,
    /// Reihenfolge-Vorschlag des Anbieters (Position im Angebots-Ergebnis).
    pub rank: i64,
}

/// Start-Parameter aus einer Vorlage (der Nutzer wählt nie freie Werte, nur die Vorlage des Admins).
#[derive(Debug, Clone, Default)]
pub struct StartSpec {
    /// unser Sitzungs-Code als Marke – steht im Namen/Label/Tag der Instanz.
    pub mark: String,
    /// GPU-Bezeichnung je Anbieter (aus der Vorlage).
    pub gpu: String,
    /// Container-Image des Admins (bei Lambda: Image-ID, bei Modal die ausgerollte App-Adresse, siehe `mod`-Doku im Bericht).
    pub image: String,
    /// Startbefehl (Runpod `args`, Vast `args`, Lambda `user_data`, Cloud Run `args`, Modal: leer).
    pub command: String,
    /// freie Ports des Dienstes (Container-Ports), der erste ist der Dienst-Port.
    pub ports: Vec<u16>,
    /// Speicher in GB (Container-Disk bzw. Instanz-Platte).
    pub disk_gb: f64,
    /// Umgebungsvariablen (Key → Wert), gesammelt aus Vorlage + Sitzungs-Code.
    pub env: HashMap<String, String>,
    /// Höchstdauer in Sekunden: Anbieter-seitige Stoppuhr setzen, wo unterstützt (Runpod `stopAt`, Vast über `duration`-Filter nicht –
    /// dort erzwingt unser Reaper; Cloud Run über `timeoutSeconds`-Annotation ist nicht in der Doku belegt → Reaper).
    pub max_seconds: i64,
    /// vom Nutzer gewünschter Standort (Region/Data-Center-ID), leer = Anbieter wählt.
    pub region: String,
    /// Höchstpreis je Stunde in USD (Vorlage) – Angebote darüber werden nie gestartet.
    pub max_price_per_hour: f64,
    /// Cloud-Run-spezifisch: CPU/Memory der Revision (leer = GPU-Typ-Standard).
    pub extra: HashMap<String, String>,
}

/// Ergebnis eines Starts: `unknown` bedeutet „Antwort verloren, Instanz läuft evtl. schon“ – der Abgleich sucht nach der Marke.
#[derive(Debug, Clone, Default)]
pub struct Started {
    pub upstream_id: String,
    /// Lambda: angelegtes Firewall-Ruleset (wird beim Stopp gelöscht).
    pub ruleset_id: String,
    /// Preis pro Stunde in USD, wie ihn der Anbieter beim Start nennt (None = erst beim Status klar).
    pub price_per_hour: Option<f64>,
    pub storage_per_hour: Option<f64>,
    pub traffic_per_gb: Option<f64>,
    /// Die Start-Antwort ging verloren; die Instanz wurde (noch) nicht bestätigt.
    pub unknown: bool,
}

/// Vertrag je Anbieter. Alle Methoden sind idempotent gedacht: `stop` darf mehrfach kommen, `status` nach `stop` muss
/// den Endzustand melden, damit der Reaper die Abrechnung beenden kann.
pub trait Driver: Send + Sync {
    /// Kurzname des Anbieters (`runpod`, `vast`, `lambda`, `modal`, `cloudrun`) – Teil des Abrechnungs-Namens `compute/<name>/<gpu>`.
    fn name(&self) -> &'static str;
    /// Angebote für eine GPU-Bezeichnung (leer = alle auf der Vorlage erlaubten).
    fn offers<'a>(&'a self, gpu: &'a str, region: &'a str, max_price_per_hour: f64) -> Fut<'a, Vec<Offer>>;
    /// Instanz starten. Bei verloren gegangener Antwort: `Started { unknown: true }` mit der Marke, nicht raten.
    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started>;
    /// Zustand einer Instanz lesen.
    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo>;
    /// Stopp auslösen. Der Aufrufer wartet danach per `status`, bis der Endzustand bestätigt ist.
    fn stop<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, ()>;
    /// Alle Instanzen des Kontos (für den Abgleich: unbekannte mit unserer Marke melden und beenden).
    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>>;
    /// Erreichbare Basis-URL des Dienstes; Standard: Treiber liefert sie selbst, sonst `None`.
    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, spec: &'a StartSpec) -> FutOpt<'a> {
        let _ = (info, spec);
        Box::pin(async { None })
    }
    /// Automatischen Stopp beim Anbieter nachziehen (Runpod `stopAt` per PATCH). Standard: No-op.
    fn set_stop_at<'a>(&'a self, _upstream_id: &'a str, _ts: f64) -> Fut<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    /// Timeout je Aufruf (Start/Status/Stopp): großzügig, aber endlich – ein hängender Anbieter darf keinen Worker blockieren.
    fn timeout(&self) -> Duration {
        Duration::from_secs(30)
    }
}
