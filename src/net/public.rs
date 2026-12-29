//! Öffentlicher HTTP-Client für URLs aus Upstream-Antworten / Nutzerdaten (Bild-/Video-Ergebnis-URLs,
//! Icon-Downloads). Anbieter-Base-URLs, IdPs und MCP-Server sind admin-konfiguriert und laufen bewusst
//! über den normalen Client (`state.rs`) – dieser Client hier gilt nur für fremdgesteuerte URLs.
//!
//! Schutz: nur https (http nur mit Test-Schalter `LR_ALLOW_PRIVATE_FETCH=1`), nach der DNS-Auflösung
//! werden private/Loopback/Link-Local/CGNAT/Multicast/Reserve-IPs verweigert (eigener
//! `reqwest::dns::Resolve`, daher kein TOCTOU zwischen Prüfung und Connect), Redirects nur manuell
//! mit derselben Prüfung je Hop, Antwortgröße wird streamend begrenzt.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Test-Schalter: private Ziele + http für Fake-Server auf 127.0.0.1 erlauben. Wirkt nur in Debug-/Test-Builds –
/// im Release-Image ist er wirkungslos (dort gibt es nur die gezielte Freigabe `LR_FETCH_ALLOW_HOSTS`).
pub fn allow_private() -> bool {
    cfg!(debug_assertions) && matches!(std::env::var("LR_ALLOW_PRIVATE_FETCH").as_deref(), Ok("1") | Ok("true") | Ok("yes"))
}

/// Betreiber-Freigabe für Hosts im eigenen Netz (z. B. ein lokaler Bild-Server, dessen Ergebnis-URLs auf
/// `http://192.168.…` zeigen): `LR_FETCH_ALLOW_HOSTS=comfy.lan,192.168.1.20` **plus** optionale DB-gestützte
/// Enterprise-LAN-Allowlist (`settings.lan_allowlist`, audit-geloggt über `/admin/enterprise`, kein Neustart nötig!).
/// Nur genau diese Hosts, auch per http. Default bleibt strikt fail-closed.
pub fn host_allowed(host: &str) -> bool {
    static ENV_HOSTS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        std::env::var("LR_FETCH_ALLOW_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase())
            .filter(|h| !h.is_empty())
            .collect()
    });
    if host_in(&ENV_HOSTS, host) {
        return true;
    }
    if crate::db::pool().is_some() {
        let raw = crate::db::get_setting("lan_allowlist");
        if !raw.trim().is_empty() {
            let db_hosts: Vec<String> = raw
                .split([',', '\n', ';'])
                .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase())
                .filter(|h| !h.is_empty())
                .collect();
            return host_in(&db_hosts, host);
        }
    }
    false
}

/// Exakter Host-Vergleich gegen eine Freigabeliste (keine Subdomains, keine Präfixe).
fn host_in(list: &[String], host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase();
    list.contains(&h)
}

/// IPv4-Bereiche, die nie Ziel eines öffentlichen Abrufs sein dürfen.
pub fn ipv4_blocked(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_loopback() // 127/8
        || ip.is_link_local() // 169.254/16 (inkl. Cloud-Metadaten 169.254.169.254)
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xc0) == 0x40) // 100.64/10 CGNAT
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] & 0xf0) == 0xf0 // 240/4 reserviert (inkl. 255.255.255.255)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18/15 Benchmarking
}

/// IPv6-Bereiche, die nie Ziel sein dürfen (ULA, Link-Local, Loopback, Multicast, Documentation, Transition-Netze).
pub fn ipv6_blocked(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_blocked(v4);
    }
    let s = ip.segments();
    // IPv4-compatible (::/96), NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), SIIT (::ffff:0:0:0/96),
    // 6to4 (2002::/16), Teredo (2001::/32), Site-Local (fec0::/10)
    let is_transition = (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0)
        || (s[0] & 0xffc0) == 0xfec0;
    is_transition
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_unique_local() // fc00::/7
        || ip.is_unicast_link_local() // fe80::/10
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 Documentation
        || (s[0] & 0xffc0) == 0x0100 // 100::/64 Discard-Only
}

/// Ist diese IP als Ziel eines öffentlichen Abrufs verboten?
pub fn ip_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_blocked(v4),
        IpAddr::V6(v6) => ipv6_blocked(v6),
    }
}

/// Host einer URL (geparst, kleingeschrieben) – nie Substring-Vergleich auf der ganzen URL.
pub fn host_of(url_str: &str) -> Option<String> {
    url::Url::parse(url_str).ok().and_then(|u| u.host_str().map(str::to_lowercase))
}

/// `host` ist `domain` oder endet auf `.domain` (echter Host-Vergleich, kein Präfix).
pub fn host_is(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.').to_lowercase();
    let d = domain.trim_end_matches('.').to_lowercase();
    h == d || h.ends_with(&format!(".{d}"))
}

/// Ermittelter Host einer Basis-URL passt zu `domain` (== oder Subdomain).
pub fn base_host_is(base: &str, domain: &str) -> bool {
    host_of(base).is_some_and(|h| host_is(&h, domain))
}

/// URL für den öffentlichen Abruf prüfen: Schema https (http nur mit Test-Schalter), Host vorhanden,
/// IP-Literal nicht verboten, "localhost" verboten (ohne Schalter).
pub fn check_url(u: &url::Url) -> Result<(), String> {
    let host = u.host_str().ok_or("kein Host")?;
    let freed = allow_private() || host_allowed(host);
    let ok_scheme = u.scheme() == "https" || (freed && u.scheme() == "http");
    if !ok_scheme {
        return Err(format!("Schema {} nicht erlaubt", u.scheme()));
    }
    if !freed {
        let host_no_dot = host.trim_end_matches('.');
        if host_no_dot.eq_ignore_ascii_case("localhost") || host_no_dot.ends_with(".localhost") {
            return Err("localhost nicht erlaubt".into());
        }
        // IPv6-Hosts kommen aus host_str() mit [klammern] – für den IP-Parse abstreifen.
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>()
            && ip_blocked(ip)
        {
            return Err(format!("verbotene Ziel-IP {host}"));
        }
    }
    Ok(())
}

/// DNS-Resolver, der jede aufgelöste Adresse prüft (vor dem Connect, kein TOCTOU).
#[derive(Debug, Default)]
pub struct GuardResolver;

impl reqwest::dns::Resolve for GuardResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map(|it| it.collect())
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            if addrs.is_empty() {
                return Err("keine Adresse".into());
            }
            if !allow_private() && !host_allowed(&host) {
                for a in &addrs {
                    if ip_blocked(a.ip()) {
                        return Err(format!("verbotene Ziel-IP {} für {host}", a.ip()).into());
                    }
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Öffentlicher Client: eigener DNS-Guard, keine Redirects (werden manuell geprüft), kein Proxy aus
/// der Umgebung (sonst liefe der Abruf über einen Proxy am DNS-Guard vorbei).
/// Der Client wird einmal gebaut und wiederverwendet (`OnceLock`): Connection-Pool und DNS-Guard
/// bleiben identisch, nur der Aufbau (TLS-Config) wird gespart.
pub fn client() -> reqwest::Client {
    if cfg!(debug_assertions) && std::env::var("LR_FETCH_CA").is_ok_and(|v| !v.trim().is_empty()) {
        return build_client();
    }
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(build_client).clone()
}

fn build_client() -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(std::time::Duration::from_secs(900))
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(GuardResolver);
    // Test-CA (nur Debug-/Test-Builds: LR_FETCH_CA = Pfad zu einer PEM-Datei mit der Fake-CA).
    if cfg!(debug_assertions)
        && let Ok(path) = std::env::var("LR_FETCH_CA")
        && let Ok(pem) = std::fs::read(path.trim())
        && let Ok(cert) = reqwest::Certificate::from_pem(&pem)
    {
        b = b.add_root_certificate(cert);
    }
    b.build().unwrap_or_else(|e| {
        tracing::error!("Öffentlicher HTTP-Client: {e}");
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(GuardResolver)
            .build()
            .expect("HTTP-Client ohne Redirects bauen")
    })
}

/// GET über den öffentlichen Client, Redirects (max. 5) manuell mit Prüfung je Hop.
/// `headers` werden nur an denselben Origin (`scheme` + `host` + `port`) gesendet.
pub async fn get_checked(url: &url::Url, headers: &[(String, String)]) -> Option<reqwest::Response> {
    let client = client();
    let mut cur = url.clone();
    let origin_of = |u: &url::Url| (u.scheme().to_ascii_lowercase(), u.host_str().map(str::to_lowercase), u.port_or_known_default());
    let first_origin = origin_of(&cur);
    for hop in 0..=5 {
        if check_url(&cur).is_err() {
            return None;
        }
        let mut rb = client.get(cur.clone()).timeout(std::time::Duration::from_secs(120));
        if hop == 0 || origin_of(&cur) == first_origin {
            for (k, v) in headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
        }
        let r = rb.send().await.ok()?;
        if r.status().is_redirection() {
            if hop == 5 {
                return None;
            }
            let loc = r.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok())?;
            cur = cur.join(loc).ok()?;
            continue;
        }
        return Some(r);
    }
    None
}

/// Body streamend lesen und bei Überschreiten von `limit` abbrechen (None). Liefert (Bytes, Content-Type).
pub async fn fetch_limited(url: &url::Url, headers: &[(String, String)], limit: usize) -> Option<(Vec<u8>, String)> {
    let mut r = get_checked(url, headers).await?;
    if r.status().as_u16() >= 400 {
        return None;
    }
    let ct = r
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream")
        .to_string();
    let mut out: Vec<u8> = Vec::new();
    loop {
        match r.chunk().await {
            Ok(Some(chunk)) => {
                if out.len() + chunk.len() > limit {
                    return None;
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    Some((out, ct))
}

#[cfg(test)]
mod unit {
    #[test]
    fn allow_hosts_exact_only() {
        let l = vec!["comfy.lan".to_string(), "192.168.1.20".to_string(), "::1".to_string()];
        assert!(super::host_in(&l, "COMFY.lan."));
        assert!(super::host_in(&l, "192.168.1.20"));
        assert!(super::host_in(&l, "[::1]"));
        assert!(!super::host_in(&l, "evil.comfy.lan"));
        assert!(!super::host_in(&l, "comfy.lan.evil.example"));
        assert!(!super::host_in(&l, "192.168.1.2"));
    }

    use super::*;

    #[test]
    fn blocked_ip_ranges() {
        for s in ["127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "198.18.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "ff02::1"] {
            assert!(ip_blocked(s.parse().unwrap()), "{s} muss gesperrt sein");
        }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!ip_blocked(s.parse().unwrap()), "{s} muss erlaubt sein");
        }
    }

    #[test]
    fn host_matching() {
        assert!(host_is("api.openai.com", "api.openai.com"));
        assert!(host_is("api.deepinfra.com", "deepinfra.com"));
        assert!(!host_is("deepinfra.com.evil.example", "deepinfra.com"));
        assert!(!host_is("evil.example", "deepinfra.com"));
        assert!(base_host_is("https://api.openai.com/v1", "api.openai.com"));
        assert!(!base_host_is("https://evil.example/api.openai.com", "api.openai.com"));
        assert!(!base_host_is("https://api.openai.com.evil.example/v1", "api.openai.com"));
    }

    #[test]
    fn check_url_rejects_private_literals() {
        for u in ["https://127.0.0.1/x", "https://169.254.169.254/latest", "https://10.1.2.3/x", "https://[::1]/x", "http://example.org/x", "https://localhost/x"] {
            assert!(check_url(&url::Url::parse(u).unwrap()).is_err(), "{u} muss abgelehnt werden");
        }
        assert!(check_url(&url::Url::parse("https://example.org/x").unwrap()).is_ok());
    }
}
