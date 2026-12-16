//! Konstanten und Tabellen aus app/reasoning.py (1:1, gleiche Reihenfolge).

/// Stufen in aufsteigender Reihenfolge.
pub const ORDER: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh", "max"];

/// Budget (Tokens, exklusiv oben) → Stufe.
pub const BUDGET_TO_EFFORT: &[(i64, &str)] = &[
    (2048, "minimal"),
    (4096, "low"),
    (16000, "medium"),
    (32000, "high"),
    (64000, "xhigh"),
];

/// Fallback, wenn der Katalog das Modell nicht kennt (aus den Provider-Dokus). `None` = keine Stufen-Steuerung.
pub const PROVIDER_EFFORTS: &[(&str, Option<&[&str]>)] = &[
    ("openai", Some(&["none", "minimal", "low", "medium", "high", "xhigh"])),
    ("google", Some(&["none", "minimal", "low", "medium", "high", "xhigh"])),
    ("meta", Some(&["minimal", "low", "medium", "high", "xhigh", "max"])), // „none“ → 400 bei Muse
    ("deepseek", Some(&["none", "low", "high", "max"])),
    ("mimo", Some(&["none", "low", "medium", "high"])), // live geprüft: API validiert genau diese
    ("xai", Some(&["low", "medium", "high", "xhigh"])),
    ("mistral", Some(&["none", "low", "medium", "high"])),
    ("kimi", Some(&["low", "high", "max"])),
    ("minimax", Some(&["low", "medium", "high", "xhigh", "max"])),
    ("cohere", Some(&["none", "high"])),
    ("groq", Some(&["none", "low", "medium", "high"])),
    ("deepinfra", Some(&["none", "low", "medium", "high"])),
    ("ollama", Some(&["none", "low", "medium", "high"])),
    ("zai", None),
    ("qwen", None),
    ("tencent", None),
    ("ling", None),
    ("plain", None),
    ("bedrock", Some(&["low", "medium", "high"])), // nur gpt-oss; andere Open-Modelle: nichts senden
    ("generic", None),
];

/// (Stufen, abschaltbar, default) – Qwen-Tabelle.
pub type QwenLevel = (&'static [&'static str], bool, Option<&'static str>);
/// (Stufen, default) – Responses-Tabelle.
pub type ResponsesLevel = (&'static [&'static str], Option<&'static str>);

/// Qwen Cloud (auch Token Plan): (Stufen, abschaltbar, default) pro Upstream-Modell.
pub const QWEN_LEVELS: &[(&str, QwenLevel)] = &[
    ("qwen4-max", (&["low", "high", "xhigh"], true, Some("high"))),
    ("qwen4-max-preview", (&["low", "high", "xhigh"], true, Some("high"))),
    ("qwen3.8-max", (&["low", "medium", "xhigh"], true, Some("xhigh"))),
    ("qwen3.8-max-0902", (&["low", "medium", "xhigh"], true, Some("xhigh"))),
    ("qwen3.8-flash", (&["low", "medium", "xhigh"], true, Some("xhigh"))),
    // 3.7/3.6: Doku nennt keine Abbildung, die API validiert none…xhigh (live geprüft)
    ("qwen3.7-max", (&["minimal", "low", "medium", "high", "xhigh"], true, None)),
    ("qwen3.7-plus", (&["minimal", "low", "medium", "high", "xhigh"], true, None)),
    ("qwen3.6-flash", (&["minimal", "low", "medium", "high", "xhigh"], true, None)),
    ("glm-5.3", (&["low", "high", "max"], false, Some("max"))), // denkt immer, enable_thinking:false → 400
    ("glm-5.4", (&["low", "high", "max"], false, Some("max"))),
    ("glm-5.2", (&["high", "max"], true, Some("high"))), // low/medium → high
    ("deepseek-v4-pro", (&["high", "max"], true, Some("high"))), // 'none' lehnt die API ab
    ("deepseek-v4-pro-0813", (&["low", "high", "max"], true, Some("high"))),
    ("deepseek-v4-flash-0731", (&["low", "high", "max"], true, Some("high"))),
    ("deepseek-v4.1-flash", (&["low", "high", "max"], true, Some("high"))),
    ("deepseek-v4.1-flash-1017", (&["low", "high", "max"], true, Some("high"))),
    ("kimi-k3.1-pro", (&["low", "medium", "high", "max"], false, Some("max"))),
    ("kimi-k3", (&["low", "high", "max"], true, Some("max"))),
];

/// OpenAI Responses-API: (Stufen, default) laut Modellseite. Chat Completions validiert strenger.
pub const OPENAI_RESPONSES_LEVELS: &[(&str, ResponsesLevel)] = &[
    ("gpt-6.3-astra", (&["low", "medium", "high", "xhigh", "max"], None)), // Persistent Reasoning: ohne effort
    ("gpt-6.2-astra", (&["low", "medium", "high", "xhigh", "max"], None)), // none → 400
    ("gpt-6.2-sol", (&["low", "medium", "high", "xhigh", "max"], None)),
    ("gpt-6.1-sol", (&["low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-6.1-terra", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-6-astra", (&["low", "medium", "high", "xhigh", "max"], None)),
    ("gpt-6-sol", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-6-luna", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-5.6-sol", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-5.6-terra", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-5.6-luna", (&["none", "low", "medium", "high", "xhigh", "max"], Some("medium"))),
    ("gpt-5.5-pro", (&["medium", "high", "xhigh"], Some("high"))),
    ("gpt-5.4-pro", (&["medium", "high", "xhigh"], Some("medium"))),
    ("gpt-5.2-pro", (&["medium", "high", "xhigh"], None)),
    ("gpt-5-pro", (&["high"], Some("high"))),
    ("gpt-5.3-codex", (&["low", "medium", "high", "xhigh"], None)),
];

/// Chat Completions: Defaults laut Modellseite (ohne Responses-Einträge; die kommen aus OPENAI_RESPONSES_LEVELS).
pub const OPENAI_DEFAULTS: &[(&str, &str)] = &[
    ("gpt-5.5", "medium"),
    ("gpt-5.4", "none"),
    ("gpt-5.4-mini", "none"),
    ("gpt-5.4-nano", "none"),
    ("gpt-5.2", "none"),
    ("gpt-5.1", "none"),
    ("gpt-5", "medium"),
];

/// Provider, die nur Basis-Stufen sicher kennen (Katalog ohne Stufen-Liste).
pub const SAFE_EFFORTS: &[(&str, &[&str])] = &[
    ("openai", &["low", "medium", "high"]),
    ("google", &["low", "medium", "high"]),
    ("meta", &["low", "medium", "high"]),
    ("deepseek", &["none", "low", "high", "max"]),
];

/// Provider, die die Denkspur vom letzten Turn zurück brauchen (sonst 400 bei Tool-Calls).
pub const KEEPS_REASONING_CONTENT: &[&str] = &["deepseek", "mimo", "kimi", "minimax", "zai", "qwen"];

/// Host-Teilstring → Dialekt (Reihenfolge wichtig, erster Treffer gewinnt).
pub const HOST_STYLES: &[(&str, &str)] = &[
    ("deepseek", "deepseek"),
    ("xiaomimimo", "mimo"),
    ("meta.ai", "meta"),
    ("llama.com", "meta"),
    ("generativelanguage", "google"),
    ("openai.com", "openai"),
    ("api.z.ai", "zai"),
    ("moonshot", "kimi"),
    ("qwencloudapi", "qwen"),
    ("tencentcloudmaas", "tencent"),
    ("minimax", "minimax"),
    ("cohere", "cohere"),
    ("ant-ling", "ling"),
    ("ollama.com", "ollama"),
    ("groq.com", "groq"),
    ("deepinfra.com", "deepinfra"),
    ("openrouter.ai", "openrouter"),
    ("bedrock-runtime", "bedrock"),
    ("x.ai", "xai"),
    ("mistral.ai", "mistral"),
];

/// Anzeige-Labels (Python LABEL).
pub const LABEL: &[(&str, &str)] = &[
    ("none", "aus"),
    ("minimal", "minimal"),
    ("low", "low"),
    ("medium", "medium"),
    ("high", "high"),
    ("xhigh", "xhigh"),
    ("max", "max"),
];

/// Qwen-Standard-Budget, wenn kein thinking_budget gesetzt ist.
pub const QWEN_DEFAULT_BUDGET: i64 = 32768;

pub fn lookup<V: Copy>(table: &[(&str, V)], k: &str) -> Option<V> {
    table.iter().find(|(a, _)| *a == k).map(|(_, v)| *v)
}

/// Stufenliste in ORDER-Reihenfolge, nur die bekannten Stufen aus `wanted`.
pub fn ordered(wanted: &[&str]) -> Vec<&'static str> {
    ORDER.iter().copied().filter(|e| wanted.contains(e)).collect()
}
