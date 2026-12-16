//! Kleiner HTTP-Client mit eigenem Cookie-Topf (Python: TestClient `c`): keine Redirects, Cookies löschbar/lesbar.
use std::collections::BTreeMap;
use std::sync::Mutex;

use reqwest::header::{COOKIE, HeaderMap, LOCATION, SET_COOKIE};

pub struct R {
    pub status: u16,
    pub headers: HeaderMap,
    pub text: String,
}

fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

impl R {
    pub fn loc(&self) -> String {
        self.headers.get(LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }
    fn param(&self, name: &str) -> String {
        let loc = self.loc();
        let Some((_, q)) = loc.split_once('?') else { return String::new() };
        q.split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
            .map(decode)
            .unwrap_or_default()
    }
    /// `err=`-Parameter der Weiterleitung (Python `err_of`).
    pub fn err(&self) -> String {
        self.param("err")
    }
    /// `msg=`-Parameter der Weiterleitung (Python `msg_of`).
    pub fn msg(&self) -> String {
        self.param("msg")
    }
    pub fn header(&self, name: &str) -> String {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }
}

pub struct C {
    base: String,
    http: reqwest::Client,
    jar: Mutex<BTreeMap<String, String>>,
}

pub fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().copied()).finish()
}

impl C {
    pub fn new(base: &str) -> C {
        let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client");
        C { base: base.to_string(), http, jar: Mutex::new(BTreeMap::new()) }
    }

    pub fn clear(&self) {
        self.jar.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.jar.lock().unwrap_or_else(|e| e.into_inner()).get(name).cloned()
    }

    fn cookie_header(&self) -> String {
        let j = self.jar.lock().unwrap_or_else(|e| e.into_inner());
        j.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }

    fn absorb(&self, h: &HeaderMap) {
        let mut j = self.jar.lock().unwrap_or_else(|e| e.into_inner());
        for v in h.get_all(SET_COOKIE) {
            let Ok(s) = v.to_str() else { continue };
            let mut parts = s.split(';');
            let Some((name, val)) = parts.next().and_then(|p| p.split_once('=')) else { continue };
            let gone = val.is_empty() || parts.any(|p| p.trim().eq_ignore_ascii_case("max-age=0"));
            if gone {
                j.remove(name.trim());
            } else {
                j.insert(name.trim().to_string(), val.to_string());
            }
        }
    }

    async fn finish(&self, rb: reqwest::RequestBuilder) -> R {
        let resp = rb.header(COOKIE, self.cookie_header()).send().await.expect("request");
        self.absorb(resp.headers());
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        R { status, headers, text }
    }

    pub async fn get(&self, path: &str) -> R {
        self.finish(self.http.get(format!("{}{path}", self.base))).await
    }

    pub async fn get_q(&self, path: &str, pairs: &[(&str, &str)]) -> R {
        self.get(&format!("{path}?{}", query(pairs))).await
    }

    pub async fn post(&self, path: &str, form: &[(&str, &str)]) -> R {
        self.finish(self.http.post(format!("{}{path}", self.base)).form(form)).await
    }
}
