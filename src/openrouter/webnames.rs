//! Anzeigenamen der OpenRouter-Website (Python `web_names`, `NAMES_EVERY`): „Nebius Token Factory“, „Baidu Qianfan“ …
//! Die API (/providers, provider_name) liefert oft nur Kurzformen → aus dem `<title>` der Anbieter-Seite.

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use regex::Regex;
use serde_json::{Map, Value};

use super::{site, CONCURRENCY};

/// Anzeigenamen der Website täglich neu holen.
pub const NAMES_EVERY: f64 = 86400.0;

static TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<title>([^<]{1,120})</title>").expect("regex"));
static SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*(Models)?\s*\|\s*OpenRouter\s*$").expect("regex"));

/// GET mit bis zu 5 Weiterleitungen (Python `follow_redirects=True`; der gemeinsame Client folgt nie selbst).
async fn get_follow(client: &reqwest::Client, url: &str) -> Option<(u16, String)> {
    let mut cur = url.to_string();
    for _ in 0..6 {
        let r = client
            .get(&cur)
            .header("User-Agent", "Mozilla/5.0 (llmrouter-sync)")
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .ok()?;
        let st = r.status();
        if st.is_redirection() {
            let loc = r.headers().get("location")?.to_str().ok()?.to_string();
            cur = r.url().join(&loc).ok()?.to_string();
            continue;
        }
        let code = st.as_u16();
        let body = String::from_utf8_lossy(&crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.ok()?).into_owned();
        return Some((code, body));
    }
    None
}

/// Ein Name aus dem Seitentitel; ungültig/zu lang/„openrouter“ → None.
fn name_from(body: &str) -> Option<String> {
    let t = TITLE.captures(body)?.get(1)?.as_str().to_string();
    let un = html_escape::decode_html_entities(&t).to_string();
    let name = SUFFIX.replace(&un, "").trim().to_string();
    (!name.is_empty() && name.to_lowercase() != "openrouter" && name.chars().count() <= 60).then_some(name)
}

/// slug → Anzeigename der Website (nur Treffer).
pub async fn web_names(client: &reqwest::Client, slugs: &BTreeSet<String>) -> Map<String, Value> {
    let site = site();
    let res: Vec<(String, Option<String>)> = stream::iter(slugs.iter().cloned())
        .map(|slug| {
            let url = format!("{site}/provider/{slug}");
            async move {
                let name = match get_follow(client, &url).await {
                    Some((200, body)) => name_from(&body),
                    _ => None,
                };
                (slug, name)
            }
        })
        .buffered(CONCURRENCY)
        .collect()
        .await;
    res.into_iter().filter_map(|(k, v)| v.map(|n| (k, Value::from(n)))).collect()
}

#[cfg(test)]
mod tests {
    use super::name_from;

    #[test]
    fn title_to_name() {
        assert_eq!(name_from("<title>Baidu Qianfan Models | OpenRouter</title>").as_deref(), Some("Baidu Qianfan"));
        assert_eq!(name_from("<title>Nebius &amp; Co | OpenRouter</title>").as_deref(), Some("Nebius & Co"));
        assert_eq!(name_from("<title>OpenRouter</title>"), None);
        assert_eq!(name_from("<title>Models | OpenRouter</title>"), None);
        assert_eq!(name_from("kein titel"), None);
    }
}
