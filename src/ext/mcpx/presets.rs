//! Vorlagen bekannter MCP-Dienste: Adresse, Scopes und ob eigene Client-Daten nötig sind.
//! Nur belegte Werte (offizielle Metadaten-Adressen der Anbieter); leer bedeutet: nicht belegt.
use serde_json::{Value, json};

/// Eine Vorlage: feste Adresse und Scopes, flags für nötige eigene Client-Daten und CIMD.
#[derive(Debug, Clone)]
pub struct Preset {
    pub slug: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub scopes: &'static [&'static str],
    pub needs_client: bool,
    pub cimd: bool,
    pub note: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        slug: "higgsfield",
        label: "Higgsfield",
        url: "https://mcp.higgsfield.ai/mcp",
        scopes: &["openid", "email", "offline_access"],
        needs_client: false,
        cimd: true,
        note: "CIMD wird angezeigt; ohne eigene Daten genügt die öffentliche URL.",
    },
    Preset {
        slug: "github",
        label: "GitHub",
        url: "https://api.githubcopilot.com/mcp/",
        scopes: &["repo", "read:org", "read:user"],
        needs_client: true,
        cimd: false,
        note: "Eigene OAuth-App nötig (Client-ID und Geheimnis beim Admin eintragen).",
    },
    Preset {
        slug: "linear",
        label: "Linear",
        url: "https://mcp.linear.app/mcp",
        scopes: &["read", "write", "openid", "email"],
        needs_client: false,
        cimd: true,
        note: "CIMD wird angezeigt; ohne eigene Daten genügt die öffentliche URL.",
    },
    Preset {
        slug: "atlassian",
        label: "Jira / Atlassian",
        url: "https://mcp.atlassian.com/v1/mcp",
        scopes: &[],
        needs_client: false,
        cimd: false,
        note: "Adresse belegt; Scopes liefert die Erkennung zur Laufzeit.",
    },
    Preset {
        slug: "notion",
        label: "Notion",
        url: "https://mcp.notion.com/mcp",
        scopes: &["default"],
        needs_client: false,
        cimd: true,
        note: "CIMD wird angezeigt; ohne eigene Daten genügt die öffentliche URL.",
    },
    Preset {
        slug: "google-colab",
        label: "Google Colab",
        url: "https://colaboratory.googleapis.com/mcp",
        scopes: &["https://www.googleapis.com/auth/colaboratory"],
        needs_client: true,
        cimd: false,
        note: "Google verlangt eine eigene OAuth-App (kein CIMD/DCR belegt).",
    },
    Preset {
        slug: "google-drive",
        label: "Google Drive",
        url: "https://drivemcp.googleapis.com/mcp/v1",
        scopes: &["https://www.googleapis.com/auth/drive.readonly"],
        needs_client: true,
        cimd: false,
        note: "Google verlangt eine eigene OAuth-App (kein CIMD/DCR belegt).",
    },
];

pub fn by_slug(slug: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.slug == slug)
}

/// Vorlagen für die Oberfläche (JSON mit Adresse, Scopes und Hinweisen).
pub fn presets_json() -> Vec<Value> {
    PRESETS
        .iter()
        .map(|p| {
            json!({
                "slug": p.slug,
                "label": p.label,
                "url": p.url,
                "scopes": p.scopes.join(" "),
                "needs_client": p.needs_client,
                "cimd": p.cimd,
                "note": p.note,
            })
        })
        .collect()
}
