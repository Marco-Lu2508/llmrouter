//! Fake-LDAP-Server für Tests (ldap3_proto::LdapCodec auf 127.0.0.1).
//! Simple-Bind gegen feste Nutzer, Suche mit einfacher Filterauswertung (inkl. objectGUID-Byte-Filter
//! und In-Chain-Regel für verschachtelte Gruppen), optional LDAPS mit rcgen-CA und StartTLS-Upgrade.
//! Hinweis: ldap3_proto dekodiert Filterwerte als UTF-8-String – die Test-GUID-Bytes werden daher
//! als ASCII gewählt; der Bytevergleich im Filter läuft trotzdem über denselben Pfad.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::{SinkExt, StreamExt};
use ldap3_proto::LdapCodec;
use ldap3_proto::proto::{
    LdapBindCred, LdapBindResponse, LdapExtendedResponse, LdapFilter, LdapMsg, LdapOp, LdapPartialAttribute,
    LdapResult, LdapResultCode, LdapSearchResultEntry, LdapSearchScope,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::codec::Framed;

pub const AD_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";
pub const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

/// 16 ASCII-Bytes als Fake-GUID (siehe Modul-Hinweis).
pub fn fake_guid(tag: &str) -> Vec<u8> {
    let mut v: Vec<u8> = tag.bytes().collect();
    v.resize(16, b'0');
    v.truncate(16);
    v
}

pub fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|part| match part.split_once('=') {
            Some((k, v)) => format!("{}={}", k.trim().to_lowercase(), v.trim().to_lowercase()),
            None => part.trim().to_lowercase(),
        })
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub dn: String,
    pub attrs: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    pub fn new(dn: &str) -> Entry {
        Entry { dn: dn.to_string(), attrs: Vec::new() }
    }
    pub fn attr(mut self, name: &str, vals: &[&str]) -> Entry {
        self.attrs.push((name.to_string(), vals.iter().map(|v| v.as_bytes().to_vec()).collect()));
        self
    }
    pub fn attr_bytes(mut self, name: &str, vals: Vec<Vec<u8>>) -> Entry {
        self.attrs.push((name.to_string(), vals));
        self
    }
    pub fn get(&self, name: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (k, v) in &self.attrs {
            if k.eq_ignore_ascii_case(name) {
                out.extend(v.iter().cloned());
            }
        }
        out
    }
    pub fn set(&mut self, name: &str, vals: &[&str]) {
        self.attrs.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.attrs.push((name.to_string(), vals.iter().map(|v| v.as_bytes().to_vec()).collect()));
    }
    pub fn texts(&self, name: &str) -> Vec<String> {
        self.get(name).iter().map(|b| String::from_utf8_lossy(b).to_string()).collect()
    }
    pub fn first(&self, name: &str) -> Option<String> {
        self.texts(name).into_iter().find(|s| !s.trim().is_empty())
    }
}

#[derive(Clone)]
pub struct Directory {
    pub entries: Vec<Entry>,
    pub svc_dn: String,
    pub svc_pw: String,
    pub passwords: HashMap<String, String>, // normalisierte DN → Passwort
}

impl Directory {
    pub fn new(svc_dn: &str, svc_pw: &str) -> Directory {
        Directory { entries: Vec::new(), svc_dn: svc_dn.to_string(), svc_pw: svc_pw.to_string(), passwords: HashMap::new() }
    }
    pub fn add(mut self, e: Entry) -> Directory {
        self.entries.push(e);
        self
    }
    pub fn with_password(mut self, dn: &str, pw: &str) -> Directory {
        self.passwords.insert(normalize_dn(dn), pw.to_string());
        self
    }
    pub fn find_dn(&self, dn: &str) -> Option<&Entry> {
        let n = normalize_dn(dn);
        self.entries.iter().find(|e| normalize_dn(&e.dn) == n)
    }
    pub fn remove_dn(&mut self, dn: &str) {
        let n = normalize_dn(dn);
        self.entries.retain(|e| normalize_dn(&e.dn) != n);
    }
    pub fn entry_mut(&mut self, dn: &str) -> Option<&mut Entry> {
        let n = normalize_dn(dn);
        self.entries.iter_mut().find(|e| normalize_dn(&e.dn) == n)
    }
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub struct FakeLdap {
    pub addr: SocketAddr,
    pub dir: Arc<Mutex<Directory>>,
    /// Alle Bind-DNs in Reihenfolge (für „kein Bind mit leerem Passwort“-Prüfungen o. ä.).
    pub binds: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeLdap {
    pub async fn spawn(dir: Directory) -> FakeLdap {
        let (f, _ca) = FakeLdap::spawn_inner(dir, None, None).await;
        f
    }

    /// LDAPS-Server mit eigener CA. Liefert (Server, CA-PEM für den Client).
    pub async fn spawn_tls(dir: Directory) -> (FakeLdap, String) {
        let (ca_pem, acceptor) = make_tls();
        let (f, _) = FakeLdap::spawn_inner(dir, Some(acceptor.clone()), Some(acceptor)).await;
        (f, ca_pem)
    }

    /// Klartext-LDAP mit StartTLS-Upgrade (eigene CA). Liefert (Server, CA-PEM).
    pub async fn spawn_starttls(dir: Directory) -> (FakeLdap, String) {
        let (ca_pem, acceptor) = make_tls();
        let (f, _) = FakeLdap::spawn_inner(dir, None, Some(acceptor)).await;
        (f, ca_pem)
    }

    async fn spawn_inner(dir: Directory, wrap_now: Option<TlsAcceptor>, upgrade: Option<TlsAcceptor>) -> (FakeLdap, ()) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let dir = Arc::new(Mutex::new(dir));
        let binds = Arc::new(Mutex::new(Vec::new()));
        let d2 = dir.clone();
        let b2 = binds.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let (d, b, t) = (d2.clone(), b2.clone(), wrap_now.clone());
                let up = upgrade.clone();
                tokio::spawn(async move {
                    let acc = up;
                    let conn = match t {
                        Some(acc2) => match acc2.accept(stream).await {
                            Ok(ts) => Conn::Tls(Box::new(ts)),
                            Err(_) => return,
                        },
                        None => Conn::Plain(stream),
                    };
                    let _ = handle_conn(conn, d, b, acc).await;
                });
            }
        });
        (FakeLdap { addr, dir, binds, task }, ())
    }

    pub fn ldap_url(&self) -> String {
        format!("ldap://{}", self.addr)
    }
    pub fn ldaps_url(&self) -> String {
        format!("ldaps://{}", self.addr)
    }
    pub fn stop(&mut self) {
        self.task.abort();
    }
}

impl Drop for FakeLdap {
    fn drop(&mut self) {
        self.task.abort();
    }
}


/// Erste PEM-Sektion als DER (für rcgen-Ausgaben in Tests).
fn pem_first_der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).expect("pem der")
}

/// Test-CA + Serverzertifikat (SAN 127.0.0.1) → (CA-PEM, Acceptor).
pub fn make_tls() -> (String, TlsAcceptor) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_kp = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name.push(DnType::CommonName, "Test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_kp).expect("ca cert");

    let leaf_kp = KeyPair::generate().expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf params");
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.distinguished_name.push(DnType::CommonName, "127.0.0.1");
    let leaf = leaf_params.signed_by(&leaf_kp, &ca).expect("leaf cert");

    let cert = CertificateDer::from(pem_first_der(leaf.pem().as_str()));
    let pk8 = PrivatePkcs8KeyDer::from(pem_first_der(leaf_kp.serialize_pem().as_str()));
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(pk8))
        .expect("server cert");
    (ca.pem(), TlsAcceptor::from(std::sync::Arc::new(config)))
}

/// `\xx`-Escapes in einen Byte-Wert auflösen (BER-Werte kommen bereits unescaped an).
fn unescape_filter_value(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 2 < b.len() && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16) {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn values_equal(a: &[u8], b: &[u8]) -> bool {
    if let (Ok(sa), Ok(sb)) = (std::str::from_utf8(a), std::str::from_utf8(b)) {
        sa.trim().eq_ignore_ascii_case(sb.trim())
    } else {
        a == b
    }
}

fn in_chain(entry: &Entry, want_dn: &str, dir: &Directory) -> bool {
    let want = normalize_dn(want_dn);
    let mut stack: Vec<String> = entry.texts("member");
    let mut visited: HashSet<String> = HashSet::new();
    while let Some(dn) = stack.pop() {
        let n = normalize_dn(&dn);
        if n == want {
            return true;
        }
        if !visited.insert(n.clone()) {
            continue;
        }
        if let Some(g) = dir.find_dn(&dn) {
            for m in g.texts("member") {
                stack.push(m);
            }
        }
    }
    false
}

pub fn eval_filter(f: &LdapFilter, e: &Entry, dir: &Directory) -> bool {
    match f {
        LdapFilter::And(v) => v.iter().all(|x| eval_filter(x, e, dir)),
        LdapFilter::Or(v) => v.iter().any(|x| eval_filter(x, e, dir)),
        LdapFilter::Not(x) => !eval_filter(x, e, dir),
        LdapFilter::Equality(attr, val) => {
            let target = unescape_filter_value(val);
            e.get(attr).iter().any(|v| values_equal(v, &target))
        }
        LdapFilter::Approx(attr, val) => {
            let target = unescape_filter_value(val);
            e.get(attr).iter().any(|v| values_equal(v, &target))
        }
        LdapFilter::Present(attr) => !e.get(attr).is_empty(),
        LdapFilter::GreaterOrEqual(attr, val) => {
            let t = val.to_lowercase();
            e.texts(attr).iter().any(|v| v.to_lowercase() >= t)
        }
        LdapFilter::LessOrEqual(attr, val) => {
            let t = val.to_lowercase();
            e.texts(attr).iter().any(|v| v.to_lowercase() <= t)
        }
        LdapFilter::Substring(attr, sub) => {
            let init = sub.initial.as_ref().map(|s| s.to_lowercase());
            let fin = sub.final_.as_ref().map(|s| s.to_lowercase());
            let anys: Vec<String> = sub.any.iter().map(|s| s.to_lowercase()).collect();
            e.texts(attr).iter().any(|v| {
                let v = v.to_lowercase();
                if let Some(i0) = &init && !v.starts_with(i0.as_str()) {
                    return false;
                }
                let mut rest = v.as_str();
                if let Some(i0) = &init {
                    rest = rest.strip_prefix(i0.as_str()).unwrap_or(rest);
                }
                for a in &anys {
                    match rest.find(a.as_str()) {
                        Some(pos) => rest = &rest[pos + a.len()..],
                        None => return false,
                    }
                }
                match &fin {
                    Some(fi) => rest.ends_with(fi.as_str()),
                    None => true,
                }
            })
        }
        LdapFilter::Extensible(mra) => {
            let target = String::from_utf8_lossy(&unescape_filter_value(&mra.match_value)).to_string();
            if mra.matching_rule.as_deref() == Some(AD_IN_CHAIN) {
                return in_chain(e, &target, dir);
            }
            match &mra.type_ {
                Some(t) => {
                    let tb = target.as_bytes();
                    e.get(t).iter().any(|v| values_equal(v, tb))
                }
                None => match &mra.matching_rule {
                    Some(_) => false,
                    None => e.texts("member").iter().any(|v| values_equal(v.as_bytes(), target.as_bytes())),
                },
            }
        }
    }
}

fn in_scope(entry_dn: &str, base: &str, scope: &LdapSearchScope) -> bool {
    let ed = normalize_dn(entry_dn);
    let b = normalize_dn(base);
    match scope {
        LdapSearchScope::Base => ed == b,
        LdapSearchScope::OneLevel => {
            let parent = ed.split_once(',').map(|(_, rest)| rest.to_string()).unwrap_or_default();
            parent == b
        }
        LdapSearchScope::Subtree => b.is_empty() || ed == b || ed.ends_with(&format!(",{b}")),
        LdapSearchScope::Children => !b.is_empty() && ed.ends_with(&format!(",{b}")),
    }
}

fn result(code: LdapResultCode) -> LdapResult {
    LdapResult { code, matcheddn: String::new(), message: String::new(), referral: Vec::new() }
}

async fn handle_conn(
    conn: Conn,
    dir: Arc<Mutex<Directory>>,
    binds: Arc<Mutex<Vec<String>>>,
    acceptor: Option<TlsAcceptor>,
) -> std::io::Result<()> {
    let mut framed = Framed::new(conn, LdapCodec::default());
    'outer: while let Some(next) = framed.next().await {
        let msg = match next {
            Ok(m) => m,
            Err(_) => break,
        };
        let msgid = msg.msgid;
        let mut upgrade = false;
        let resp: Option<LdapOp> = match msg.op {
            LdapOp::BindRequest(req) => {
                binds.lock().map(|mut b| b.push(req.dn.clone())).ok();
                let code = {
                    let d = dir.lock().map_err(|_| std::io::Error::other("lock"))?;
                    match &req.cred {
                        LdapBindCred::Simple(pw) => {
                            let dn = req.dn.trim();
                            if (dn.is_empty() && pw.is_empty())
                                || (normalize_dn(dn) == normalize_dn(&d.svc_dn) && *pw == d.svc_pw)
                                || d.passwords.get(&normalize_dn(dn)).is_some_and(|p| p == pw)
                            {
                                LdapResultCode::Success
                            } else if dn.contains('@')
                                && d.entries.iter().any(|e| {
                                    (e.first("userPrincipalName").is_some_and(|v| v.eq_ignore_ascii_case(dn))
                                        || e.first("mail").is_some_and(|v| v.eq_ignore_ascii_case(dn)))
                                        && d.passwords.get(&normalize_dn(&e.dn)).is_some_and(|p| p == pw)
                                })
                            {
                                // UPN-/Mail-Bind wie AD
                                LdapResultCode::Success
                            } else {
                                LdapResultCode::InvalidCredentials
                            }
                        }
                        _ => LdapResultCode::AuthMethodNotSupported,
                    }
                };
                Some(LdapOp::BindResponse(LdapBindResponse { res: result(code), saslcreds: None }))
            }
            LdapOp::UnbindRequest => break 'outer,
            LdapOp::SearchRequest(req) => {
                let found: Vec<(String, Vec<LdapPartialAttribute>)>;
                let code;
                {
                    let d = dir.lock().map_err(|_| std::io::Error::other("lock"))?;
                    let mut matched: Vec<&Entry> = d
                        .entries
                        .iter()
                        .filter(|e| in_scope(&e.dn, &req.base, &req.scope) && eval_filter(&req.filter, e, &d))
                        .collect();
                    let limited = req.sizelimit > 0 && matched.len() as i32 > req.sizelimit;
                    if limited {
                        matched.truncate(req.sizelimit as usize);
                    }
                    code = if limited { LdapResultCode::SizeLimitExceeded } else { LdapResultCode::Success };
                    found = matched
                        .iter()
                        .map(|e| {
                            let attrs: Vec<(String, Vec<Vec<u8>>)> =
                                if req.attrs.is_empty() || req.attrs.iter().any(|a| a == "*") {
                                    e.attrs.clone()
                                } else {
                                    e.attrs.iter().filter(|(k, _)| req.attrs.iter().any(|a| a.eq_ignore_ascii_case(k))).cloned().collect()
                                };
                            (e.dn.clone(), attrs.into_iter().map(|(atype, vals)| LdapPartialAttribute { atype, vals }).collect())
                        })
                        .collect();
                }
                for (dn, attributes) in found {
                    let entry_op = LdapOp::SearchResultEntry(LdapSearchResultEntry { dn, attributes });
                    if framed.feed(LdapMsg { msgid, op: entry_op, ctrl: Vec::new() }).await.is_err() {
                        break 'outer;
                    }
                }
                Some(LdapOp::SearchResultDone(result(code)))
            }
            LdapOp::ExtendedRequest(req) => {
                if req.name == STARTTLS_OID {
                    upgrade = true;
                    Some(LdapOp::ExtendedResponse(LdapExtendedResponse { res: result(LdapResultCode::Success), name: None, value: None }))
                } else {
                    Some(LdapOp::ExtendedResponse(LdapExtendedResponse {
                        res: result(LdapResultCode::OperationsError),
                        name: None,
                        value: None,
                    }))
                }
            }
            LdapOp::AddRequest(_) => Some(LdapOp::AddResponse(result(LdapResultCode::OperationsError))),
            LdapOp::ModifyRequest(_) => Some(LdapOp::ModifyResponse(result(LdapResultCode::OperationsError))),
            LdapOp::DelRequest(_) => Some(LdapOp::DelResponse(result(LdapResultCode::OperationsError))),
            LdapOp::ModifyDNRequest(_) => Some(LdapOp::ModifyDNResponse(result(LdapResultCode::OperationsError))),
            LdapOp::CompareRequest(_) => Some(LdapOp::CompareResult(result(LdapResultCode::OperationsError))),
            LdapOp::AbandonRequest(_) => None,
            _ => None,
        };
        if let Some(op) = resp {
            if framed.feed(LdapMsg { msgid, op, ctrl: Vec::new() }).await.is_err() {
                break;
            }
            if framed.flush().await.is_err() {
                break;
            }
        }
        if upgrade {
            let parts = framed.into_parts();
            let Conn::Plain(tcp) = parts.io else { break };
            let Some(acc) = acceptor.clone() else { break };
            match acc.accept(tcp).await {
                Ok(ts) => {
                    framed = Framed::new(Conn::Tls(Box::new(ts)), LdapCodec::default());
                    continue 'outer;
                }
                Err(_) => break,
            }
        }
    }
    Ok(())
}
