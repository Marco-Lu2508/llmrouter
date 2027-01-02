//! Zugangsdaten an der Form erkennen: reiner API-Key oder Entra-Client-Credentials-JSON.
//! Debug zeigt nie das Secret.
use serde_json::Value;

use crate::db::{Row, RowExt};

/// ARM-Ziel (nur wenn im Entra-JSON vorhanden – ohne: Datenebene geht, Import nicht).
#[derive(Clone, Debug)]
pub struct ArmTarget {
    pub subscription_id: String,
    pub resource_group: String,
    pub account_name: String,
}

/// Beide Formen des Azure-Keys einer Provider-Zeile.
#[derive(Clone)]
pub enum Creds {
    Key(String),
    Entra {
        tenant_id: String,
        client_id: String,
        client_secret: String,
        arm: Option<ArmTarget>,
    },
}

impl Creds {
    /// Aus dem entschlüsselten `api_key_enc` (leer → leerer Key).
    pub fn parse(plain: &str) -> Creds {
        let t = plain.trim();
        if t.starts_with('{')
            && let Ok(v) = serde_json::from_str::<Value>(t)
            && let (Some(tid), Some(cid), Some(sec)) = (get(&v, "tenant_id"), get(&v, "client_id"), get(&v, "client_secret"))
        {
            let arm = match (get(&v, "subscription_id"), get(&v, "resource_group"), get(&v, "account_name")) {
                (Some(s), Some(r), Some(a)) => Some(ArmTarget {
                    subscription_id: s.to_string(),
                    resource_group: r.to_string(),
                    account_name: a.to_string(),
                }),
                _ => None,
            };
            return Creds::Entra { tenant_id: tid.to_string(), client_id: cid.to_string(), client_secret: sec.to_string(), arm };
        }
        Creds::Key(t.to_string())
    }

    /// Aus einer Provider-Zeile (`api_key_enc` entschlüsseln).
    pub fn from_provider(p: &Row) -> Creds {
        Creds::parse(&crate::security::decrypt(p.opt_str("api_key_enc")))
    }

    /// Aus einer Route (`api_key_enc` der Route).
    pub fn from_route(r: &crate::core::Route) -> Creds {
        Creds::parse(&crate::security::decrypt(r.api_key_enc.as_deref()))
    }

    pub fn is_entra(&self) -> bool {
        matches!(self, Creds::Entra { .. })
    }

    /// Reiner Schlüssel (nur Key-Form).
    pub fn key(&self) -> Option<&str> {
        match self {
            Creds::Key(k) => Some(k),
            _ => None,
        }
    }

    pub fn tenant_id(&self) -> Option<&str> {
        match self {
            Creds::Entra { tenant_id, .. } => Some(tenant_id),
            _ => None,
        }
    }

    pub fn client_id(&self) -> Option<&str> {
        match self {
            Creds::Entra { client_id, .. } => Some(client_id),
            _ => None,
        }
    }

    pub fn client_secret(&self) -> Option<&str> {
        match self {
            Creds::Entra { client_secret, .. } => Some(client_secret),
            _ => None,
        }
    }

    /// ARM-Ziel (subscription/resource_group/account), falls alle drei vorliegen.
    pub fn arm(&self) -> Option<&ArmTarget> {
        match self {
            Creds::Entra { arm: Some(a), .. } => Some(a),
            _ => None,
        }
    }
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Creds::Key(k) => write!(f, "Key(…{})", crate::security::hint(k)),
            Creds::Entra { tenant_id, client_id, .. } => write!(f, "Entra(tenant={tenant_id}, client={client_id})"),
        }
    }
}

fn get<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Entra-JSON aus den Admin-Formularfeldern bauen (Werte werden nie im Klartext angezeigt).
pub fn entra_json(tenant_id: &str, client_id: &str, client_secret: &str, sub: &str, rg: &str, acc: &str) -> String {
    let mut m = serde_json::Map::new();
    m.insert("tenant_id".into(), Value::String(tenant_id.trim().to_string()));
    m.insert("client_id".into(), Value::String(client_id.trim().to_string()));
    m.insert("client_secret".into(), Value::String(client_secret.to_string()));
    for (k, v) in [("subscription_id", sub), ("resource_group", rg), ("account_name", acc)] {
        if !v.trim().is_empty() {
            m.insert(k.into(), Value::String(v.trim().to_string()));
        }
    }
    Value::Object(m).to_string()
}
