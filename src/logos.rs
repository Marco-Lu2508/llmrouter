//! Port von app/logos.py: Marken-Logos für Modell-Autoren, Provider und Apps.
//!
//! Reihenfolge: gebündelte Icons zuerst (mitgelieferte OpenRouter-Icons `static/logos/or/` – der Ordner
//! fehlt absichtlich im Repo, weil diese Icons lizenzrechtlich nicht weitergegeben werden dürfen – und
//! LobeHub-SVGs/Favicons `static/logos/*`), dann nachgeladene OpenRouter-Icons (`orx/`), sonst
//! Buchstaben-Avatar (ui::alogo_html). Dateien kommen aus dem eingebetteten Static.
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use parking_lot::RwLock;
use regex::Regex;
use serde_json::{Map, Value};

use crate::assets::Static;

pub static OR_ALIASES: &[(&str, &str)] = &[
    ("google", "google"), ("gemini", "google"), ("google-ai-studio", "google-ai-studio"),
    ("vertex", "google-vertex"), ("bedrock", "amazon-bedrock"), ("aws", "amazon"),
    ("qwen-tokenplan", "qwen"), ("qwencloud", "qwen"), ("tencent-tokenhub", "tencent"),
    ("moonshot", "moonshotai"), ("kimi", "moonshotai"), ("zai", "z-ai"),
    ("zhipu", "z-ai"), ("xai", "x-ai"), ("grok", "x-ai"),
    ("mistral", "mistralai"), ("llama", "meta-llama"), ("seed", "bytedance-seed"),
    ("bytedance", "bytedance-seed"), ("togetherai", "together"), ("fireworks-ai", "fireworks"),
    ("rekaai", "reka"), ("inference-net", "inference-net"), ("akashml", "akashml"),
    ("claude-on-aws", "claude-on-aws"),
];

pub static ALIASES: &[(&str, &str)] = &[
    ("openai", "openai"), ("anthropic", "anthropic"), ("claude", "claude"),
    ("google", "gemini"), ("gemini", "gemini"), ("google-ai-studio", "gemini"), ("aistudio", "gemini"), ("google-aistudio", "gemini"),
    ("vertex", "vertexai"), ("google-vertex", "vertexai"), ("vertex-ai", "vertexai"), ("deepseek", "deepseek"),
    ("meta-llama", "meta"), ("meta", "meta"), ("llama", "meta"),
    ("mistralai", "mistral"), ("mistral", "mistral"), ("x-ai", "xai"),
    ("xai", "xai"), ("grok", "grok"), ("qwen", "qwen"),
    ("alibaba", "alibaba"), ("moonshotai", "kimi"), ("moonshot", "kimi"),
    ("kimi", "kimi"), ("z-ai", "zai"), ("zai", "zai"),
    ("zhipu", "zhipu"), ("thudm", "zhipu"), ("nvidia", "nvidia"),
    ("xiaomi", "xiaomimimo"), ("minimax", "minimax"), ("cohere", "cohere"),
    ("amazon", "aws"), ("aws", "aws"), ("bedrock", "bedrock"),
    ("amazon-bedrock", "bedrock"), ("azure", "azure"), ("microsoft", "microsoft"),
    ("perplexity", "perplexity"), ("groq", "groq"), ("cerebras", "cerebras"),
    ("together", "together"), ("togetherai", "together"), ("fireworks", "fireworks"),
    ("fireworks-ai", "fireworks"), ("openrouter", "openrouter"), ("huggingface", "huggingface"),
    ("ollama", "ollama"), ("bytedance", "bytedance"), ("doubao", "doubao"),
    ("tencent", "hunyuan"), ("hunyuan", "hunyuan"), ("stepfun", "stepfun"),
    ("baidu", "baidu"), ("ai21", "ai21"), ("liquid", "liquid"),
    ("inception", "inception"), ("vllm", "vllm"), ("novita", "novita"),
    ("deepinfra", "deepinfra"), ("sambanova", "sambanova"), ("hyperbolic", "hyperbolic"),
    ("lmstudio", "lmstudio"), ("nousresearch", "nousresearch"), ("inflection", "inflection"),
    ("01-ai", "zeroone"), ("baichuan", "baichuan"), ("inclusionai", "ling"),
    ("ling", "ling"), ("ant-ling", "ling"),
    ("qwencloud", "qwen"), ("tencent-tokenhub", "hunyuan"), ("ollama-cloud", "ollama"),
    ("internlm", "internlm"), ("replicate", "replicate"), ("cloudflare", "cloudflare"),
    ("kiro", "kiro"), ("kiro-private", "kiro"), ("radixark", "radixark"),
    ("ibm", "ibm"), ("ibm-granite", "ibm"), ("granite", "ibm"),
    ("watsonx", "ibm"), ("thinkingmachines", "thinkingmachines"), ("thinking-machines", "thinkingmachines"),
    ("baai", "baai"), ("parasail", "parasail"), ("siliconflow", "siliconcloud"),
    ("venice", "venice"), ("nebius", "nebius"), ("streamlake", "streamlake"),
    ("digitalocean", "digitalocean"), ("relace", "relace"), ("baseten", "baseten"),
    ("wafer", "wafer"), ("inference-net", "inference"), ("akashml", "akashchat"),
    ("crusoe", "crusoe"), ("chutes", "chutes"), ("morph", "morph"),
    ("reka", "reka"), ("rekaai", "reka"), ("inceptron", "inceptron"),
    ("aion-labs", "aionlabs"), ("nextbit", "nextbit"), ("io-net", "ionet"),
    ("sakana", "sakana"), ("friendli", "friendli"), ("featherless", "featherless"),
    ("antdigital", "antgroup"), ("upstage", "upstage"), ("perceptron", "perceptron"),
    ("seed", "bytedance"), ("bytedance-seed", "bytedance"), ("inferact-vllm", "vllm"),
    ("claude-on-aws", "claude"), ("reflection", "reflection"), ("coreweave", "coreweave"),
    ("doubleword", "doubleword"), ("ionstream", "ionstream"), ("kt", "kt"),
    ("makora", "makora"), ("open-inference", "open-inference"), ("pearl-research", "pearl-research"),
    ("primalabs", "primalabs"), ("river", "river"), ("tenstorrent", "tenstorrent"),
    ("unbiased", "unbiased"), ("darkbloom", "darkbloom"), ("mancer", "mancer"),
    ("modal", "modal"), ("modelrun", "modelrun"), ("near-ai", "near-ai"),
    ("ambient", "ambient"), ("decart", "decart"), ("primeintellect", "primeintellect"),
    ("sail-research", "sail-research"), ("nex-agi", "nex-agi"), ("dekallm", "dekallm"),
    ("particle-ai", "particle-ai"), ("claude code", "claudecode"), ("cursor", "cursor"),
    ("cline", "cline"), ("roo code", "roocode"), ("kilo code", "kilocode"),
    ("open webui", "openwebui"), ("github", "github"), ("vercel", "vercel"),
    ("hermes", "nousresearch"),
];

pub static MONO_PREF: &[&str] = &["cursor", "github", "grok", "groq", "ollama", "openrouter", "replicate", "vercel", "xai"];

/// Dateinamen direkt unter static/logos (wie `os.listdir`, inkl. Unterordner-Namen).
static FILES: LazyLock<HashSet<String>> = LazyLock::new(|| {
    Static::iter()
        .filter_map(|p| p.strip_prefix("logos/").map(|r| r.split('/').next().unwrap_or("").to_string()))
        .filter(|s| !s.is_empty())
        .collect()
});

/// Farbige Logos, die großteils fast schwarz sind – durch eigene Farben oder `currentColor`, das in `<img>` schwarz
/// rendert. Auf dunkler Kachel wären sie nicht zu erkennen. Sie bekommen eine helle
/// Kachel wie PNG-Logos (Klasse `png`), kein Filter – die Akzentfarbe bleibt unverfälscht.
pub static LIGHT_TILE: &[&str] = &[
    "aws-color.svg", "cerebras-color.svg", "deepinfra-color.svg", "kimi-color.svg", "modelrun-color.svg", "reflection-color.svg", "zeroone-color.svg",
];

/// Ob die Datei eine helle Kachel braucht (siehe [`LIGHT_TILE`]).
pub fn needs_light_tile(fname: Option<&str>) -> bool {
    fname.is_some_and(|f| LIGHT_TILE.contains(&f))
}

/// Schlüssel → (Pfad unter /static/logos, im Dark-Mode invertieren)
type Index = IndexMap<String, (String, bool)>;

fn parse_index(raw: &[u8], prefix: &str, only_with_file: bool) -> Index {
    let mut out = Index::new();
    if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(raw) {
        for (k, v) in m {
            let f = v.get("f").and_then(|x| x.as_str()).unwrap_or("");
            if only_with_file && f.is_empty() {
                continue;
            }
            let inv = v.get("inv").map(truthy).unwrap_or(false);
            out.insert(k, (format!("{prefix}{f}"), inv));
        }
    }
    out
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

static BUNDLED: LazyLock<Index> = LazyLock::new(|| match Static::get("logos/or/index.json") {
    Some(f) => parse_index(&f.data, "or/", false),
    None => Index::new(),
});

static OR_INDEX: LazyLock<RwLock<Index>> = LazyLock::new(|| RwLock::new(BUNDLED.clone()));
static OR_INV: LazyLock<RwLock<HashMap<String, bool>>> = LazyLock::new(|| RwLock::new(reindex(&BUNDLED)));

fn reindex(ix: &Index) -> HashMap<String, bool> {
    let mut inv: HashMap<String, bool> = HashMap::new();
    for (p, i) in ix.values() {
        let e = inv.entry(p.clone()).or_insert(false);
        *e = *e || *i;
    }
    inv
}

/// Alle Dateipfade des OpenRouter-Index (für Tests: jede Datei muss im Static liegen).
pub fn or_index_paths() -> Vec<String> {
    let mut v: Vec<String> = OR_INDEX.read().values().map(|(p, _)| p.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// Zur Laufzeit nachgeladene OpenRouter-Icons (or_icons: `{schlüssel: {"f": datei, "inv": bool}}`) einblenden.
pub fn set_extra(extra: &Map<String, Value>) {
    let raw = serde_json::to_vec(&Value::Object(extra.clone())).unwrap_or_default();
    let mut ix = parse_index(&raw, "orx/", true);
    for (k, v) in BUNDLED.iter() {
        ix.insert(k.clone(), v.clone());
    }
    *OR_INV.write() = reindex(&ix);
    *OR_INDEX.write() = ix;
}

static OR_ALIAS_MAP: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| OR_ALIASES.iter().copied().collect());
static ALIAS_MAP: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| ALIASES.iter().copied().collect());
static OR_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[-_](or|direct|eu|us|global|private|tokenplan|tokenhub|cloud|api)$").expect("regex"));
static NON_ALNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("regex"));

/// → "or/<datei>" mit dem Icon, das OpenRouter für diesen Autor/Anbieter zeigt, sonst None.
pub fn or_logo(key: Option<&str>) -> Option<String> {
    let key = key?;
    let ix = OR_INDEX.read();
    if key.is_empty() || ix.is_empty() {
        return None;
    }
    let k = key.trim().to_lowercase();
    let k0 = k.split('/').next().unwrap_or("").to_string();
    let mut cands: Vec<String> = vec![k.clone(), k0.clone()];
    for c in [&k, &k0] {
        cands.push(NON_ALNUM.replace_all(c, "-").trim_matches('-').to_string());
        cands.push(OR_SUFFIX.replace(c, "").into_owned());
    }
    for c in cands {
        let c = OR_ALIAS_MAP.get(c.as_str()).map(|s| s.to_string()).unwrap_or(c);
        if let Some((p, _)) = ix.get(&c) {
            return Some(p.clone());
        }
    }
    None
}

/// → Dateiname unter /static/logos oder None. Bevorzugt die farbige Variante.
/// Reihenfolge bei `color`: gebündelte OpenRouter-Icons (or/), dann gebündelte LobeHub-Icons,
/// und erst danach nachgeladene OpenRouter-Icons (orx/) – gebündelte Logos schlagen Downloads immer.
pub fn logo_file(key: Option<&str>, color: bool) -> Option<String> {
    let key = key.filter(|k| !k.is_empty())?;
    if color
        && let Some(f) = or_logo(Some(key))
        && !f.starts_with("orx/")
    {
        return Some(f);
    }
    if let Some(f) = bundled_logo_file(key, color) {
        return Some(f);
    }
    if color
        && let Some(f) = or_logo(Some(key))
    {
        return Some(f);
    }
    None
}

/// Gebündeltes LobeHub-Icon zu `key` (ohne OpenRouter-Icons). Bevorzugt die farbige Variante.
fn bundled_logo_file(key: &str, color: bool) -> Option<String> {
    let k = key.trim().to_lowercase();
    let mut base: Option<&str> = ALIAS_MAP.get(k.as_str()).copied().filter(|s| !s.is_empty());
    if base.is_none() {
        base = ALIAS_MAP.get(k.split('/').next().unwrap_or("")).copied().filter(|s| !s.is_empty());
    }
    if base.is_none() {
        let squashed = NON_ALNUM.replace_all(&k, "").into_owned();
        base = ALIAS_MAP.get(squashed.as_str()).copied().filter(|s| !s.is_empty());
    }
    if base.is_none() {
        // Provider-Namen wie "anthropic-eu", "openai-direct" → Präfix
        for (a, b) in ALIASES {
            if k.starts_with(&format!("{a}-")) || k.starts_with(&format!("{a}_")) {
                base = Some(b);
                break;
            }
        }
    }
    let base = base?;
    if color && !MONO_PREF.contains(&base) && FILES.contains(&format!("{base}-color.svg")) {
        return Some(format!("{base}-color.svg"));
    }
    if FILES.contains(&format!("{base}.svg")) {
        return Some(format!("{base}.svg"));
    }
    let png = format!("{base}.png");
    FILES.contains(&png).then_some(png)
}

/// Monochrome Logos nutzen currentColor – im Dunkelmodus hell einfärben (OpenRouter-Icons: deren dark:invert).
/// Farbige Logos mit `currentColor`-Anteil ([`LIGHT_TILE`]) sind kein Mono – sie erhalten eine helle Kachel.
pub fn is_mono(fname: Option<&str>) -> bool {
    let Some(f) = fname else { return false };
    if f.starts_with("or/") || f.starts_with("orx/") {
        return OR_INV.read().get(f).copied().unwrap_or(false);
    }
    !f.is_empty() && f.ends_with(".svg") && !f.ends_with("-color.svg")
}
