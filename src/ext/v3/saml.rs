//! Echte SAML-2.0-XMLDSig-Verifikation via `roxmltree` + `ring` (100 % pure Rust, distroless-tauglich, XSW-resistent!).
//!
//! Schutz gegen **XML Signature Wrapping (XSW)**:
//! - **Genau eine** `<Assertion>` im gesamten Dokument
//! - `<Signature>` muss **direktes Kind** von `<Assertion>` sein (und genau eine!)
//! - `<Object>`-Elemente innerhalb `<Signature>` werden **strikt abgelehnt**
//! - `<Reference URI="#<assertion_id>">` wird **exakt** gegen `Assertion/@ID` geprüft
//! - `<CanonicalizationMethod>` und `<Transforms>` werden strikt auf erlaubte W3C-Algorithmen geprüft
//! - **Exclusive XML Canonicalization (W3C `xml-exc-c14n#`)** inkl. `InclusiveNamespaces PrefixList`
//!   und `#WithComments` / C14N 1.0 für `<ds:SignedInfo>` und die enveloped `<Assertion>`
//! - `<SignatureMethod Algorithm="...rsa-sha256">` und `<DigestMethod Algorithm="...sha256">` Pflicht
//! - `Conditions`, `Audience`, `Subject`, `NameID`, `SubjectConfirmationData` werden **ausschließlich**
//!   über **direkte Kind-Pfade** (`children()`) gelesen — niemals `descendants()`!
//! - `NotOnOrAfter`, `Audience`, `NameID` **zwingend** (Fail-Closed)
//! - **SP-initiiertes `AuthnRequest` (`GET /auth/saml/login`)** mit HTTP-Redirect-Binding (DEFLATE + Base64)
//!   und atomarem **`InResponseTo`-Tracking** (TTL 300 s, Einmalverbrauch; optional Pflicht über
//!   `saml_require_in_response_to = "1"`)
//! - **Assertion-ID-Replay-Store** (einmalige Verwendung)
//! - **2FA-Schutz**: Ist für den Nutzer TOTP aktiv, wird keine Session ohne 2FA ausgestellt (`403`)!

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::sync::LazyLock;

use axum::Json;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use parking_lot::Mutex;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use roxmltree::{Document, Node, NodeId};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};

static SEEN_ASSERTION_IDS: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING_REQUEST_IDS: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

const MAX_SEEN_IDS: usize = 50_000;
const MAX_PENDING_IDS: usize = 20_000;
const AUTHN_REQUEST_TTL_S: f64 = 300.0;

const C14N_EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const C14N_EXC_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_10_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub assertion_id: String,
    pub name_id: String,
    pub audience: String,
    pub in_response_to: Option<String>,
    pub not_on_or_after: u64,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone)]
struct C14nMode {
    exclusive: bool,
    with_comments: bool,
    inclusive_prefixes: BTreeSet<String>,
}

const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const SAML_REQ_COOKIE: &str = "lr_saml_req";

fn direct_child<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    node.children().find(|n| n.is_element() && n.tag_name().name() == name)
}

fn direct_children<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && n.tag_name().name() == name).collect()
}

fn direct_child_ns<'a, 'b>(node: Node<'a, 'b>, ns: &str, name: &str) -> Option<Node<'a, 'b>> {
    node.children().find(|n| n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == name)
}

fn direct_children_ns<'a, 'b>(node: Node<'a, 'b>, ns: &str, name: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == name).collect()
}

/// Liest ein einzelnes ASN.1 DER TLV `(tag, value_slice, next_offset)` bounds-checked.
fn der_read_tlv(data: &[u8], off: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(off)?;
    let lb = *data.get(off + 1)?;
    let (len, hdr_end) = if (lb & 0x80) == 0 {
        (lb as usize, off + 2)
    } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let ls = data.get(off + 2..off + 2 + n)?;
        let mut v = 0usize;
        for &b in ls {
            v = v.checked_shl(8)?.checked_add(b as usize)?;
        }
        (v, off + 2 + n)
    };
    let end = hdr_end.checked_add(len)?;
    let val = data.get(hdr_end..end)?;
    Some((tag, val, end))
}

/// Extrahiert die RSA-`RSAPublicKey`-DER-Bytes aus einem X.509 `SubjectPublicKeyInfo` (SPKI), falls passend.
fn der_spki_to_rsa_pkcs1(data: &[u8]) -> Option<&[u8]> {
    let (t, seq, end) = der_read_tlv(data, 0)?;
    if t != 0x30 || end != data.len() {
        return None;
    }
    let (at, alg_seq, pos) = der_read_tlv(seq, 0)?;
    if at != 0x30 {
        return None;
    }
    // rsaEncryption OID: 1.2.840.113549.1.1.1 (06 09 2a 86 48 86 f7 0d 01 01 01)
    let (ot, oid, _) = der_read_tlv(alg_seq, 0)?;
    if ot != 0x06 || oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
        return None;
    }
    let (bt, bits, b_end) = der_read_tlv(seq, pos)?;
    if bt != 0x03 || b_end != seq.len() || bits.first() != Some(&0) {
        return None;
    }
    Some(&bits[1..])
}

/// Akzeptiert rohes PKCS#1 `RSAPublicKey` DER, X.509 `SubjectPublicKeyInfo` (SPKI)
/// **und** komplette X.509-Zertifikate (extrahiert jeweils die PKCS#1-RSA-Key-Bytes für `ring`).
fn extract_rsa_pkcs1_key(der: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    // 1) Direktes SPKI
    if let Some(pk) = der_spki_to_rsa_pkcs1(der) {
        return std::borrow::Cow::Borrowed(pk);
    }
    // 2) Komplettes X.509-Zertifikat: Certificate -> TBSCertificate (Felder 0..6, optional [0] Version)
    if let Some((0x30, cert, c_end)) = der_read_tlv(der, 0)
        && c_end == der.len()
        && let Some((0x30, tbs, _)) = der_read_tlv(cert, 0)
    {
        let mut pos = 0usize;
        if let Some((0xa0, _, next)) = der_read_tlv(tbs, pos) {
            pos = next; // optional version [0]
        }
        // serialNumber, signature, issuer, validity, subject überspringen (5 Felder)
        let mut ok = true;
        for _ in 0..5 {
            if let Some((_, _, next)) = der_read_tlv(tbs, pos) {
                pos = next;
            } else {
                ok = false;
                break;
            }
        }
        if ok && let Some((0x30, _, spki_end)) = der_read_tlv(tbs, pos)
            && let Some(pk) = der_spki_to_rsa_pkcs1(&tbs[pos..spki_end])
        {
            return std::borrow::Cow::Borrowed(pk);
        }
    }
    // 3) Fallback: bereits rohes PKCS#1 RSAPublicKey DER
    std::borrow::Cow::Borrowed(der)
}

/// Nimmt PEM oder Base64-DER (X.509-Zertifikat, SPKI, PKCS#1) aus dem Admin-Formular und liefert reines Base64-DER.
pub fn normalize_idp_key(raw: &str) -> Result<String, &'static str> {
    const BAD: &str = "SAML IdP-Zertifikat: kein gültiges RSA-Zertifikat bzw. kein RSA-Public-Key (PEM oder Base64-DER, mind. 2048 Bit)";
    let b64: String = raw.lines().filter(|l| !l.trim_start().starts_with("-----")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| BAD)?;
    let key = extract_rsa_pkcs1_key(&der);
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    let ok = matches!(der_read_tlv(&key, 0), Some((0x30, seq, end)) if end == key.len()
        && matches!(der_read_tlv(seq, 0), Some((0x02, modulus, next)) if modulus.len() >= 256
            && matches!(der_read_tlv(seq, next), Some((0x02, _, e)) if e == seq.len())));
    if ok { Ok(b64) } else { Err(BAD) }
}

/// `Set-Cookie` für die Browser-Bindung. Mit `__Host-`-Präfix (sichere Cookies) verlangen Browser `Path=/` –
/// jeder andere Pfad lässt sie das Cookie stillschweigend verwerfen. `SameSite=None`, weil der IdP per POST zurückkommt.
fn saml_req_cookie(name: &str, value: &str, max_age: u32, secure: bool) -> String {
    let attrs = if secure { "Path=/; HttpOnly; SameSite=None; Secure" } else { "Path=/auth/saml/acs; HttpOnly; SameSite=Lax" };
    format!("{name}={value}; {attrs}; Max-Age={max_age}")
}

fn set_saml_req_cookie(resp: &mut Response, value: &str, max_age: u32) {
    let c = saml_req_cookie(&crate::config::cookie_name(SAML_REQ_COOKIE), value, max_age, crate::config::get().secure_cookies);
    if let Ok(hv) = header::HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

fn sign_saml_req_cookie(req_id: &str) -> String {
    format!("{req_id}.{}", crate::security::hmac_hex(format!("saml_req:{req_id}").as_bytes()))
}

fn verify_saml_req_cookie(val: &str, expected_req_id: &str) -> bool {
    let Some((rid, sig)) = val.trim().rsplit_once('.') else {
        return false;
    };
    let expected_sig = crate::security::hmac_hex(format!("saml_req:{rid}").as_bytes());
    crate::security::compare_digest(sig.as_bytes(), expected_sig.as_bytes())
        && crate::security::compare_digest(rid.as_bytes(), expected_req_id.as_bytes())
}

/// Liest einen strikt eindeutigen Textwert: erlaubt **genau 1 Text-Kindknoten** und lehnt
/// Kommentare, Element-Kinder und Processing Instructions ab (Schutz vor CVE-2017-11427!).
fn strict_text(node: Node<'_, '_>, label: &'static str) -> Result<String, &'static str> {
    let mut text: Option<&str> = None;
    for child in node.children() {
        if child.is_text() {
            if text.is_some() {
                return Err(label);
            }
            text = child.text();
        } else {
            // XML-Kommentare, Elemente oder PIs innerhalb von NameID/Audience/Digest/Sig sind verboten!
            return Err(label);
        }
    }
    let val = text.map(str::trim).unwrap_or("");
    if val.is_empty() {
        return Err(label);
    }
    Ok(val.to_string())
}

/// Parst das explizite Präfix eines Attributs direkt aus dem Roh-XML-Start-Tag (vermeidet
/// Verwechslungen, wenn zwei Präfixe dieselbe Namespace-URI binden).
fn raw_attr_prefix<'a>(xml: &'a str, node: Node<'a, '_>, local_name: &str, ns_uri: &str) -> Option<&'a str> {
    let slice = &xml[node.range()];
    // Start-Tag-Ende unter Beachtung von gequoteten Attributwerten (z. B. attr="a>b") finden!
    let mut tag_end = None;
    let mut in_q: Option<u8> = None;
    for (idx, b) in slice.bytes().enumerate() {
        match in_q {
            Some(q) if b == q => in_q = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => in_q = Some(b),
            None if b == b'>' => {
                tag_end = Some(idx);
                break;
            }
            None => {}
        }
    }
    let start_tag = &slice[..tag_end?];
    let mut rest = start_tag;
    while let Some(eq) = rest.find('=') {
        let before = rest[..eq].trim_end();
        let name_start = before.rfind(|c: char| c.is_whitespace() || c == '<').map(|i| i + 1).unwrap_or(0);
        let qn = &before[name_start..];
        if let Some((p, loc)) = qn.split_once(':')
            && loc == local_name
            && node.lookup_namespace_uri(Some(p)) == Some(ns_uri)
        {
            return Some(p);
        }
        rest = &rest[eq + 1..];
        let trimmed = rest.trim_start();
        if let Some(q) = trimmed.chars().next() && (q == '"' || q == '\'') {
            let after_q = &trimmed[1..];
            if let Some(close) = after_q.find(q) {
                rest = &after_q[close + 1..];
            } else {
                break;
            }
        }
    }
    None
}

fn xml_escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

fn qname(node: Node<'_, '_>) -> String {
    match node.lookup_prefix(node.tag_name().namespace().unwrap_or("")) {
        Some(p) if !p.is_empty() => format!("{p}:{}", node.tag_name().name()),
        _ => node.tag_name().name().to_string(),
    }
}

/// Liefert das explizite Präfix eines Elements anhand des originalen Roh-XML-Start-Tags.
fn raw_prefix<'a>(xml: &'a str, node: Node<'a, '_>) -> &'a str {
    let slice = &xml[node.range()];
    let after_lt = slice.strip_prefix('<').unwrap_or(slice);
    let end = after_lt.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(after_lt.len());
    let name = &after_lt[..end];
    match name.split_once(':') {
        Some((p, _)) => p,
        None => "",
    }
}

fn raw_qname(xml: &str, node: Node<'_, '_>) -> String {
    let p = raw_prefix(xml, node);
    if p.is_empty() {
        node.tag_name().name().to_string()
    } else {
        format!("{p}:{}", node.tag_name().name())
    }
}

fn collect_in_scope_ns<'a>(node: Node<'a, '_>) -> BTreeMap<String, &'a str> {
    let mut map = BTreeMap::new();
    let mut chain = Vec::new();
    let mut cur = Some(node);
    while let Some(n) = cur {
        if n.is_element() {
            chain.push(n);
        }
        cur = n.parent();
    }
    for n in chain.into_iter().rev() {
        for ns in n.namespaces() {
            let p = ns.name().unwrap_or("").to_string();
            if p == "xml" {
                continue;
            }
            if p.is_empty() && ns.uri().is_empty() {
                map.remove("");
            } else {
                map.insert(p, ns.uri());
            }
        }
    }
    map
}

fn parse_prefix_list(node: Node<'_, '_>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(inc) = direct_child(node, "InclusiveNamespaces")
        && let Some(pl) = inc.attribute("PrefixList")
    {
        for tok in pl.split_whitespace() {
            if tok == "#default" {
                set.insert(String::new());
            } else {
                set.insert(tok.to_string());
            }
        }
    }
    set
}

fn c14n_mode_from_alg(alg: &str, holder: Node<'_, '_>) -> Result<C14nMode, &'static str> {
    let (exclusive, with_comments) = match alg {
        C14N_EXC => (true, false),
        C14N_EXC_COMMENTS => (true, true),
        C14N_10 => (false, false),
        C14N_10_COMMENTS => (false, true),
        _ => return Err("Nicht unterstützter XML-Canonicalization-Algorithmus"),
    };
    let inclusive_prefixes = if exclusive { parse_prefix_list(holder) } else { BTreeSet::new() };
    Ok(C14nMode { exclusive, with_comments, inclusive_prefixes })
}

/// Kanonisiert ein `roxmltree`-Element nach W3C Exclusive C14N (`xml-exc-c14n#`) oder C14N 1.0.
/// `skip_id` entfernt eine direkte `<Signature>` (Enveloped-Signature-Transform) ohne Byte-Slicing.
pub fn canonicalize_node(xml: &str, root: Node<'_, '_>, exclusive: bool, with_comments: bool, inclusive_prefixes: &BTreeSet<String>, skip_id: Option<NodeId>) -> Vec<u8> {
    let mut out = String::new();
    let mode = C14nMode { exclusive, with_comments, inclusive_prefixes: inclusive_prefixes.clone() };
    let initial_ns = BTreeMap::new();
    render_element(xml, root, &mode, &initial_ns, skip_id, &mut out);
    out.into_bytes()
}

fn render_element(
    xml: &str,
    node: Node<'_, '_>,
    mode: &C14nMode,
    rendered_ns: &BTreeMap<String, String>,
    skip_id: Option<NodeId>,
    out: &mut String,
) {
    if Some(node.id()) == skip_id {
        return;
    }
    let elem_qname = {
        let rq = raw_qname(xml, node);
        if rq.is_empty() { qname(node) } else { rq }
    };
    let elem_prefix = raw_prefix(xml, node).to_string();

    out.push('<');
    out.push_str(&elem_qname);

    let in_scope = collect_in_scope_ns(node);
    let mut ns_to_render: BTreeMap<String, String> = BTreeMap::new();
    let mut next_rendered = rendered_ns.clone();

    if mode.exclusive {
        // Sichtbar genutzte Präfixe: Element-Präfix, Attribut-Präfixe und InclusiveNamespaces PrefixList
        let mut needed: BTreeSet<String> = BTreeSet::new();
        needed.insert(elem_prefix.clone());
        for attr in node.attributes() {
            if let Some(ns_uri) = attr.namespace()
                && ns_uri != XML_NS_URI
                && let Some(p) = raw_attr_prefix(xml, node, attr.name(), ns_uri)
                    .or_else(|| node.lookup_prefix(ns_uri))
                && !p.is_empty()
            {
                needed.insert(p.to_string());
            }
        }
        // W3C Exc-C14N: InclusiveNamespaces PrefixList gilt auf JEDEM Element im Node-Set (nicht nur Root)!
        for p in &mode.inclusive_prefixes {
            if in_scope.contains_key(p) || (p.is_empty() && rendered_ns.contains_key("")) {
                needed.insert(p.clone());
            }
        }
        for p in needed {
            let uri = in_scope.get(&p).copied().unwrap_or("");
            let prev = rendered_ns.get(&p).map(String::as_str).unwrap_or("");
            if p.is_empty() {
                if uri.is_empty() {
                    if !prev.is_empty() {
                        ns_to_render.insert(String::new(), String::new());
                        next_rendered.remove("");
                    }
                } else if prev != uri {
                    ns_to_render.insert(String::new(), uri.to_string());
                    next_rendered.insert(String::new(), uri.to_string());
                }
            } else if !uri.is_empty() && prev != uri {
                ns_to_render.insert(p.clone(), uri.to_string());
                next_rendered.insert(p.clone(), uri.to_string());
            }
        }
    } else {
        // C14N 1.0: alle In-Scope-Namespaces auf Subset-Root, danach Änderungen
        let cur_default = in_scope.get("").copied().unwrap_or("");
        let prev_default = rendered_ns.get("").map(String::as_str).unwrap_or("");
        if cur_default.is_empty() {
            if !prev_default.is_empty() {
                ns_to_render.insert(String::new(), String::new());
                next_rendered.remove("");
            }
        } else if prev_default != cur_default {
            ns_to_render.insert(String::new(), cur_default.to_string());
            next_rendered.insert(String::new(), cur_default.to_string());
        }
        for (p, uri) in &in_scope {
            if p.is_empty() {
                continue;
            }
            if rendered_ns.get(p).map(String::as_str) != Some(*uri) {
                ns_to_render.insert(p.clone(), (*uri).to_string());
                next_rendered.insert(p.clone(), (*uri).to_string());
            }
        }
    }

    // Namespace-Deklarationen sortiert ausgeben ("" vor allen Präfixen)
    for (p, uri) in &ns_to_render {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        out.push_str(&xml_escape_attr(uri));
        out.push('"');
    }

    // Normale Attribute sortiert nach (namespace_uri, local_name)
    let mut attrs: Vec<(&str, &str, String, &str)> = Vec::new();
    for attr in node.attributes() {
        let ns_uri = attr.namespace().unwrap_or("");
        let aqname = if ns_uri == XML_NS_URI {
            format!("xml:{}", attr.name())
        } else if !ns_uri.is_empty() {
            match raw_attr_prefix(xml, node, attr.name(), ns_uri).or_else(|| node.lookup_prefix(ns_uri)) {
                Some(p) if !p.is_empty() => format!("{p}:{}", attr.name()),
                _ => attr.name().to_string(),
            }
        } else {
            attr.name().to_string()
        };
        attrs.push((ns_uri, attr.name(), aqname, attr.value()));
    }
    attrs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    for (_, _, aqname, val) in attrs {
        out.push(' ');
        out.push_str(&aqname);
        out.push_str("=\"");
        out.push_str(&xml_escape_attr(val));
        out.push('"');
    }
    out.push('>');

    for child in node.children() {
        if Some(child.id()) == skip_id {
            continue;
        }
        if child.is_element() {
            render_element(xml, child, mode, &next_rendered, skip_id, out);
        } else if child.is_text() {
            if let Some(t) = child.text() {
                out.push_str(&xml_escape_text(t));
            }
        } else if child.is_comment() && mode.with_comments
            && let Some(c) = child.text()
        {
            out.push_str("<!--");
            out.push_str(c);
            out.push_str("-->");
        }
    }

    out.push_str("</");
    out.push_str(&elem_qname);
    out.push('>');
}

/// Prüft und verbraucht eine Assertion-ID atomar in SQLite + RAM (Replay-Schutz über Neustarts/Nodes).
pub fn consume_assertion_id(id: &str, exp_ts: f64, now: f64) -> Result<(), &'static str> {
    let clean = id.trim();
    if clean.is_empty() {
        return Err("SAML Assertion ID fehlt");
    }
    let store_exp = exp_ts.max(now + 300.0);
    // Persistenter Atom-Insert in SQLite OHNE globalen Mutex über DB-I/O!
    // Fail-closed: echte Constraint-Kollision = Replay; DB-Fehler/BUSY = eigener Fehler (kein fail-open!).
    db::ex("DELETE FROM saml_seen_assertions WHERE expires_at <= ?", &[&now]);
    let conn = db::conn().map_err(|_| "SAML Replay-Speicher nicht verfügbar")?;
    match conn.execute(
        "INSERT INTO saml_seen_assertions(assertion_id, expires_at) VALUES(?, ?)",
        rusqlite::params![clean, store_exp],
    ) {
        Ok(_) => {}
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
            return Err("SAML Replay erkannt (Assertion ID bereits verwendet)");
        }
        Err(_) => return Err("SAML Replay-Speicher nicht verfügbar"),
    }
    let mut map = SEEN_ASSERTION_IDS.lock();
    map.retain(|_, exp| *exp > now);
    if map.len() >= MAX_SEEN_IDS
        && let Some(oldest) = map.iter().min_by(|a, b| a.1.total_cmp(b.1)).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(clean.to_string(), store_exp);
    Ok(())
}

/// Registriert eine neue SP-initiierte `AuthnRequest`-ID persistent in SQLite + RAM.
/// Verdrängt bei Überlast keine aktiven legitimen Anfragen anderer Nutzer!
pub fn register_request_id(id: &str, now: f64) -> Result<(), String> {
    let exp = now + AUTHN_REQUEST_TTL_S;
    db::ex("DELETE FROM saml_pending_requests WHERE expires_at <= ?", &[&now]);
    if db::q1("SELECT COUNT(*) n FROM saml_pending_requests", &[]).map(|r| r.i64("n")).unwrap_or(0) >= MAX_PENDING_IDS as i64 {
        return Err("SAML Request-Speicher ausgelastet, bitte später erneut versuchen".to_string());
    }
    db::ex("INSERT OR REPLACE INTO saml_pending_requests(request_id, expires_at) VALUES(?, ?)", &[&id, &exp]);
    let mut map = PENDING_REQUEST_IDS.lock();
    map.retain(|_, e| *e > now);
    if map.len() < MAX_PENDING_IDS {
        map.insert(id.to_string(), exp);
    }
    Ok(())
}

/// Prüft und verbraucht eine `InResponseTo`-ID atomar in SQLite (einmalige Verwendung, TTL 300 s).
pub fn consume_request_id(id: &str, now: f64) -> Result<(), &'static str> {
    let clean = id.trim();
    if clean.is_empty() {
        return Err("SAML InResponseTo fehlt");
    }
    db::ex("DELETE FROM saml_pending_requests WHERE expires_at <= ?", &[&now]);
    let removed = db::ex_count("DELETE FROM saml_pending_requests WHERE request_id=? AND expires_at > ?", &[&clean, &now]);
    PENDING_REQUEST_IDS.lock().remove(clean);
    if removed > 0 {
        Ok(())
    } else {
        Err("SAML InResponseTo unbekannt oder abgelaufen")
    }
}

/// Baut ein SP-initiiertes `<samlp:AuthnRequest>` und eine HTTP-Redirect-URL (DEFLATE + Base64).
pub fn build_authn_request_redirect(idp_sso_url: &str, sp_entity_id: &str, acs_url: &str, now: f64) -> Result<(String, String), String> {
    let target = url::Url::parse(idp_sso_url).map_err(|_| "Ungültige saml_idp_sso_url".to_string())?;
    if !matches!(target.scheme(), "https" | "http") {
        return Err("saml_idp_sso_url muss http(s) nutzen".to_string());
    }
    if target.scheme() == "http"
        && !matches!(target.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
    {
        return Err("saml_idp_sso_url muss HTTPS nutzen".to_string());
    }
    let req_id = format!("_lr_{}", crate::security::token_hex(16));
    let issue_instant = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let req_xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{ts}" Destination="{dest}" AssertionConsumerServiceURL="{acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>{iss}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>"#,
        id = xml_escape_attr(&req_id),
        ts = xml_escape_attr(&issue_instant),
        dest = xml_escape_attr(idp_sso_url),
        acs = xml_escape_attr(acs_url),
        iss = xml_escape_text(sp_entity_id),
    );
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(req_xml.as_bytes()).map_err(|_| "DEFLATE fehlgeschlagen".to_string())?;
    let compressed = enc.finish().map_err(|_| "DEFLATE-Abschluss fehlgeschlagen".to_string())?;
    let saml_req = base64::engine::general_purpose::STANDARD.encode(compressed);

    let mut out_url = target;
    out_url.query_pairs_mut().append_pair("SAMLRequest", &saml_req);
    register_request_id(&req_id, now)?;
    Ok((req_id, out_url.to_string()))
}

/// Verifiziert eine SAML-2.0-Response/-Assertion mit strikter XSW-Abwehr und echtem Exclusive-C14N.
pub fn verify_assertion(
    xml: &str,
    idp_rsa_der: &[u8],
    expected_audience: &str,
    expected_acs_url: &str,
    now_ts: f64,
) -> Result<VerifiedAssertion, &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let doc = Document::parse(xml).map_err(|_| "Ungültiges SAML-XML")?;

    // XSW-Abwehr 1: Root muss <samlp:Response> sein, Status muss Success sein,
    // und genau EINE <saml:Assertion> darf als DIREKTES Kind von <Response> existieren!
    let root = doc.root_element();
    if root.tag_name().name() != "Response" || root.tag_name().namespace() != Some(NS_SAMLP) {
        return Err("Ungültiges SAML Response Root-Element oder Namespace");
    }
    let status_node = direct_child_ns(root, NS_SAMLP, "Status").ok_or("SAML Status fehlt")?;
    let status_code = direct_child_ns(status_node, NS_SAMLP, "StatusCode").ok_or("SAML StatusCode fehlt")?;
    if status_code.attribute("Value") != Some(STATUS_SUCCESS) {
        return Err("SAML StatusCode ist nicht Success");
    }
    let all_assertions = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Assertion")
        .count();
    let direct_assertions = direct_children_ns(root, NS_SAML, "Assertion");
    if all_assertions != 1 {
        return Err("Es muss genau eine SAML Assertion vorhanden sein");
    }
    if direct_assertions.len() != 1 {
        return Err("Ungültiger SAML Assertion XML-Namespace");
    }
    let assertion = direct_assertions[0];
    let assertion_id = assertion.attribute("ID").unwrap_or("").trim().to_string();
    if assertion_id.is_empty() {
        return Err("SAML Assertion ID fehlt");
    }

    // XSW-Abwehr 2: Genau EINE <ds:Signature> als DIREKTES Kind der <saml:Assertion>!
    let any_sigs = direct_children(assertion, "Signature");
    let sigs = direct_children_ns(assertion, NS_DS, "Signature");
    if any_sigs.len() != 1 {
        return Err("SAML Assertion muss genau eine direkte Kind-Signature enthalten");
    }
    if sigs.len() != 1 {
        return Err("Ungültiger XMLDSig Signature XML-Namespace");
    }
    let sig_node = sigs[0];

    // XSW-Abwehr 3: Keine <Object>-Elemente innerhalb <Signature> zulassen!
    if sig_node.descendants().any(|n| n.is_element() && n.tag_name().name() == "Object") {
        return Err("XMLDSig Object-Elemente sind verboten (XSW-Schutz)");
    }

    let signed_info = direct_child_ns(sig_node, NS_DS, "SignedInfo").ok_or("XMLDSig SignedInfo fehlt")?;
    let sig_val_node = direct_child_ns(sig_node, NS_DS, "SignatureValue").ok_or("XMLDSig SignatureValue fehlt")?;
    let sig_clean: String = strict_text(sig_val_node, "XMLDSig SignatureValue ungültig")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_clean.as_bytes()).map_err(|_| "SignatureValue Base64 ungültig")?;

    // CanonicalizationMethod für <SignedInfo> (Default: Exclusive C14N ohne Kommentare)
    let si_c14n = if let Some(cm) = direct_child_ns(signed_info, NS_DS, "CanonicalizationMethod") {
        c14n_mode_from_alg(cm.attribute("Algorithm").unwrap_or(""), cm)?
    } else {
        C14nMode { exclusive: true, with_comments: false, inclusive_prefixes: BTreeSet::new() }
    };

    let sig_method = direct_child_ns(signed_info, NS_DS, "SignatureMethod").ok_or("XMLDSig SignatureMethod fehlt")?;
    if sig_method.attribute("Algorithm") != Some(ALG_RSA_SHA256) {
        return Err("Nur XMLDSig RSA-SHA256 ist erlaubt");
    }

    let refs = direct_children_ns(signed_info, NS_DS, "Reference");
    if refs.len() != 1 {
        return Err("XMLDSig SignedInfo muss genau eine Reference enthalten");
    }
    let ref_node = refs[0];
    let ref_uri = ref_node.attribute("URI").unwrap_or("");
    if ref_uri != format!("#{assertion_id}") {
        return Err("XMLDSig Reference URI stimmt nicht mit Assertion ID überein");
    }

    // Transforms prüfen: genau einmal enveloped-signature ist PFLICHT, höchstens eine C14N-Transform!
    let mut ref_c14n = C14nMode { exclusive: true, with_comments: false, inclusive_prefixes: BTreeSet::new() };
    let mut saw_enveloped = false;
    let mut saw_c14n = false;
    if let Some(transforms) = direct_child_ns(ref_node, NS_DS, "Transforms") {
        for tr in direct_children_ns(transforms, NS_DS, "Transform") {
            let alg = tr.attribute("Algorithm").unwrap_or("");
            if alg == TRANSFORM_ENVELOPED {
                if saw_enveloped {
                    return Err("Doppelter enveloped-signature Transform ist verboten");
                }
                saw_enveloped = true;
                continue;
            }
            if saw_c14n {
                return Err("Doppelter C14N-Transform ist verboten");
            }
            ref_c14n = c14n_mode_from_alg(alg, tr)?;
            saw_c14n = true;
        }
    }
    if !saw_enveloped {
        return Err("XMLDSig enveloped-signature Transform ist Pflicht");
    }

    let digest_method = direct_child_ns(ref_node, NS_DS, "DigestMethod").ok_or("XMLDSig DigestMethod fehlt")?;
    if digest_method.attribute("Algorithm") != Some(ALG_SHA256) {
        return Err("Nur XMLDSig SHA-256 DigestMethod ist erlaubt");
    }
    let digest_node = direct_child_ns(ref_node, NS_DS, "DigestValue").ok_or("XMLDSig DigestValue fehlt")?;
    let digest_clean: String = strict_text(digest_node, "XMLDSig DigestValue ungültig")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let expected_digest = base64::engine::general_purpose::STANDARD.decode(digest_clean.as_bytes()).map_err(|_| "DigestValue Base64 ungültig")?;

    // 1) RSA-SHA256-Signatur über das kanonisierte <SignedInfo>-Element (akzeptiert PKCS#1, SPKI & X.509-Cert!).
    let rsa_key_bytes = extract_rsa_pkcs1_key(idp_rsa_der);
    let si_canon = canonicalize_node(xml, signed_info, si_c14n.exclusive, si_c14n.with_comments, &si_c14n.inclusive_prefixes, None);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_key_bytes.as_ref())
        .verify(&si_canon, &sig_bytes)
        .map_err(|_| "XMLDSig RSA-SHA256 Signatur über kanonisiertes SignedInfo ungültig")?;

    // 2) Enveloped SHA-256 Digest über die kanonisierte Assertion OHNE direkte Kind-<Signature> prüfen.
    let a_canon = canonicalize_node(xml, assertion, ref_c14n.exclusive, ref_c14n.with_comments, &ref_c14n.inclusive_prefixes, Some(sig_node.id()));
    let actual_digest = Sha256::digest(&a_canon);
    if !crate::security::compare_digest(&actual_digest, &expected_digest) {
        return Err("XMLDSig DigestValue stimmt nicht überein");
    }

    // XSW-Abwehr 4: Eindeutige direkte Kind-Elemente mit SAML-Namespace (genau 1 Subject, 1 Conditions, 1 NameID, 1 SCD)!
    let subjects = direct_children_ns(assertion, NS_SAML, "Subject");
    if subjects.len() != 1 {
        return Err("SAML Assertion muss genau ein Subject enthalten");
    }
    let subject = subjects[0];
    let scs = direct_children_ns(subject, NS_SAML, "SubjectConfirmation");
    if scs.len() != 1 {
        return Err("SAML Subject muss genau ein SubjectConfirmation enthalten");
    }
    if scs[0].attribute("Method").unwrap_or("") != "urn:oasis:names:tc:SAML:2.0:cm:bearer" {
        return Err("SAML SubjectConfirmation Method muss bearer sein");
    }
    let scds = direct_children_ns(scs[0], NS_SAML, "SubjectConfirmationData");
    if scds.len() != 1 {
        return Err("SAML SubjectConfirmation muss genau ein SubjectConfirmationData enthalten");
    }
    let scd = scds[0];

    // SubjectConfirmationData/@NotOnOrAfter ist Pflicht (Fail-Closed).
    let scd_noa = scd.attribute("NotOnOrAfter").ok_or("SAML SubjectConfirmationData/@NotOnOrAfter fehlt")?;
    let scd_noa_dt = DateTime::parse_from_rfc3339(scd_noa).map_err(|_| "SAML SubjectConfirmationData/@NotOnOrAfter ungültig")?;
    if now_ts - 60.0 >= scd_noa_dt.timestamp() as f64 {
        return Err("SAML SubjectConfirmationData abgelaufen");
    }
    if !expected_acs_url.is_empty() {
        let rec = scd.attribute("Recipient").ok_or("SAML Recipient fehlt")?;
        if rec != expected_acs_url {
            return Err("SAML Recipient stimmt nicht überein");
        }
        if let Some(dest) = doc.root_element().attribute("Destination")
            && dest != expected_acs_url
        {
            return Err("SAML Destination stimmt nicht überein");
        }
    }
    // InResponseTo AUSSCHLIESSLICH aus der signierten SubjectConfirmationData übernehmen!
    let in_response_to = scd.attribute("InResponseTo").map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    let conds_list = direct_children_ns(assertion, NS_SAML, "Conditions");
    if conds_list.len() != 1 {
        return Err("SAML Assertion muss genau ein Conditions-Element enthalten");
    }
    let conds = conds_list[0];
    if let Some(nb) = conds.attribute("NotBefore") {
        let dt = DateTime::parse_from_rfc3339(nb).map_err(|_| "SAML NotBefore ungültig")?;
        if now_ts + 60.0 < dt.timestamp() as f64 {
            return Err("SAML-Assertion noch nicht gültig (NotBefore)");
        }
    }
    let noa_str = conds.attribute("NotOnOrAfter").ok_or("SAML NotOnOrAfter fehlt")?;
    let noa_dt = DateTime::parse_from_rfc3339(noa_str).map_err(|_| "SAML NotOnOrAfter ungültig")?;
    let noa_ts = noa_dt.timestamp() as f64;
    if now_ts - 60.0 >= noa_ts {
        return Err("SAML-Assertion abgelaufen (NotOnOrAfter)");
    }

    let aud_restrs = direct_children_ns(conds, NS_SAML, "AudienceRestriction");
    if aud_restrs.len() != 1 {
        return Err("SAML Conditions muss genau eine AudienceRestriction enthalten");
    }
    let audiences = direct_children_ns(aud_restrs[0], NS_SAML, "Audience");
    if audiences.len() != 1 {
        return Err("SAML AudienceRestriction muss genau eine Audience enthalten");
    }
    let audience = strict_text(audiences[0], "SAML Audience ungültig (Kommentare/Elemente verboten)")?;
    if expected_audience.is_empty() || audience != expected_audience {
        return Err("SAML Audience stimmt nicht überein");
    }

    let name_ids = direct_children_ns(subject, NS_SAML, "NameID");
    if name_ids.len() != 1 {
        return Err("SAML Subject muss genau eine NameID enthalten");
    }
    let name_id = strict_text(name_ids[0], "SAML NameID ungültig (Kommentare/Elemente verboten)")?;

    // Optionale SAML-Gruppen-Attribute aus <saml:AttributeStatement> (direktes Kind der signierten Assertion).
    let mut groups: Vec<String> = Vec::new();
    for stmt in direct_children_ns(assertion, NS_SAML, "AttributeStatement") {
        for attr in direct_children_ns(stmt, NS_SAML, "Attribute") {
            let aname = attr.attribute("Name").unwrap_or("").to_ascii_lowercase();
            if matches!(
                aname.as_str(),
                "groups" | "group" | "memberof" | "roles" | "role" | "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
            ) {
                for val_n in direct_children_ns(attr, NS_SAML, "AttributeValue") {
                    if let Ok(gv) = strict_text(val_n, "SAML AttributeValue ungültig")
                        && !groups.contains(&gv)
                    {
                        groups.push(gv);
                    }
                }
            }
        }
    }

    Ok(VerifiedAssertion {
        assertion_id,
        name_id,
        audience,
        in_response_to,
        not_on_or_after: noa_dt.timestamp().max(0) as u64,
        groups,
    })
}

/// GET /auth/saml/login — startet SP-initiiertes SAML-2.0-SSO (rate-limitiert, DEFLATE + Base64 `AuthnRequest`).
pub async fn login_handler(req: Request) -> Response {
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&crate::ui::ReqInfo::from_parts(&req.into_parts().0)));
    let bucket = format!("saml_login:{ip}");
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let sso_url = db::get_setting("saml_idp_sso_url");
    let sp_entity_id = db::get_setting("saml_sp_entity_id");
    let acs_url = db::get_setting("saml_acs_url");
    if sso_url.trim().is_empty() || sp_entity_id.trim().is_empty() || acs_url.trim().is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "SAML SSO-URL, SP Entity ID oder ACS-URL nicht konfiguriert"})),
        )
            .into_response();
    }
    crate::ui::hit(&bucket);
    match build_authn_request_redirect(sso_url.trim(), sp_entity_id.trim(), acs_url.trim(), db::now()) {
        Ok((req_id, redirect_url)) => {
            let mut resp = Redirect::temporary(&redirect_url).into_response();
            resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            set_saml_req_cookie(&mut resp, &sign_saml_req_cookie(&req_id), 300);
            resp
        }
        Err(m) => (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response(),
    }
}

/// POST /auth/saml/acs — echter, XSW-resistenter SAML-2.0-ACS mit Exc-C14N & `InResponseTo`-Prüfung.
pub async fn acs_handler(req: Request) -> Response {
    let pub_b64 = db::get_setting("saml_idp_pubkey_der_b64");
    let aud = db::get_setting("saml_sp_entity_id");
    let acs_url = db::get_setting("saml_acs_url");
    let expected_idp_iss = db::get_setting("saml_idp_entity_id");
    // Login-CSRF-Schutz: InResponseTo ist standardmäßig PFLICHT (Opt-Out nur via "0").
    let require_irt = db::get_setting("saml_require_in_response_to") != "0";
    if pub_b64.trim().is_empty() || aud.trim().is_empty() || acs_url.trim().is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "SAML IdP-Public-Key, SP Entity ID oder ACS-URL nicht konfiguriert"}))).into_response();
    }
    let pub_clean: String = pub_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(pub_clean.as_bytes()) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "SAML Public-Key ungültig"}))).into_response();
    };
    let (parts, body) = req.into_parts();
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&crate::ui::ReqInfo::from_parts(&parts)));
    let bucket = format!("saml:{ip}");
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let form_pairs: Vec<(String, String)> = url::form_urlencoded::parse(&raw)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let saml_b64 = form_pairs
        .iter()
        .find(|(k, _)| k == "SAMLResponse")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned());
    let saml_clean: String = saml_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let xml = match base64::engine::general_purpose::STANDARD.decode(saml_clean.as_bytes()) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => saml_b64,
    };
    let relay_next = form_pairs
        .iter()
        .find(|(k, _)| k == "RelayState")
        .map(|(_, v)| crate::ui::safe_next(Some(v.as_str())))
        .unwrap_or_else(|| "/".to_string());
    let now = db::now();
    let assertion = match verify_assertion(&xml, &der, aud.trim(), acs_url.trim(), now) {
        Ok(a) => a,
        Err(m) => {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
        }
    };
    // Optionales <saml:Issuer>-Element gegen saml_idp_entity_id prüfen, wenn konfiguriert.
    if !expected_idp_iss.trim().is_empty()
        && let Ok(doc) = Document::parse(&xml)
    {
        let iss_ok = direct_child_ns(doc.root_element(), NS_SAML, "Assertion")
            .and_then(|a| direct_child_ns(a, NS_SAML, "Issuer"))
            .and_then(|i| strict_text(i, "SAML Issuer ungültig").ok())
            .is_some_and(|i| i == expected_idp_iss.trim());
        if !iss_ok {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "SAML Issuer stimmt nicht überein"}))).into_response();
        }
    }
    // InResponseTo + Browser-Bindungs-Cookie gegen Login-CSRF!
    let info_req = crate::ui::ReqInfo::from_parts(&parts);
    let saml_cname = crate::config::cookie_name(SAML_REQ_COOKIE);
    let req_cookie_val = info_req.cookie(&saml_cname);
    match assertion.in_response_to.as_deref() {
        Some(irt) => {
            let cookie_ok = req_cookie_val.as_deref().is_some_and(|cv| verify_saml_req_cookie(cv, irt));
            if !cookie_ok || consume_request_id(irt, now).is_err() {
                crate::ui::hit(&bucket);
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "SAML InResponseTo unbekannt, abgelaufen oder Browser-Bindung fehlt"}))).into_response();
            }
        }
        None if require_irt => {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "SAML InResponseTo erforderlich (SP-initiiertes SSO)"}))).into_response();
        }
        None => {}
    }
    if let Err(m) = consume_assertion_id(&assertion.assertion_id, assertion.not_on_or_after as f64, now) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
    }
    let Some(user) = db::q1("SELECT * FROM users WHERE LOWER(email)=LOWER(?) AND active=1", &[&assertion.name_id]) else {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Unbekannter oder gesperrter SAML-Nutzer"}))).into_response();
    };
    // SAML-Gruppen-Mapping: wenn im IdP-Katalog ein SAML-IdP hinterlegt ist, Gruppen direkt synchronisieren.
    // Vor der 2FA-Abzweigung, sonst bekämen Nutzer mit 2FA ihre Gruppen nie abgeglichen.
    if !assertion.groups.is_empty()
        && let Some(idp) = crate::ext::idp::by_slug("saml")
    {
        crate::ext::org::groups::apply_groups(user.i64("id"), &idp, &assertion.groups, None, None);
    }
    // 2FA respektieren: wie bei OIDC/LDAP sauber über maybe_challenge() führen!
    let mut resp = match crate::ext::security_ext::totp_handlers::maybe_challenge(&info_req, &user, &relay_next) {
        Some(challenge) => challenge,
        None => {
            db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&now, &user.i64("id")]);
            let mut r = Redirect::to(&relay_next).into_response();
            *r.status_mut() = StatusCode::SEE_OTHER;
            crate::pages::set_session(r, &user)
        }
    };
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    set_saml_req_cookie(&mut resp, "", 0); // Bindung ist verbraucht
    resp
}

/// GET /auth/saml/metadata — SP-Metadata-XML für den IdP (z. B. Keycloak/Okta/Entra).
pub async fn metadata_handler() -> Response {
    let sp_entity = db::get_setting("saml_sp_entity_id");
    let acs_url = db::get_setting("saml_acs_url");
    if sp_entity.trim().is_empty() || acs_url.trim().is_empty() {
        return (StatusCode::NOT_FOUND, "SAML SP ist nicht konfiguriert").into_response();
    }
    let esc_sp = html_escape::encode_double_quoted_attribute(sp_entity.trim());
    let esc_acs = html_escape::encode_double_quoted_attribute(acs_url.trim());
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{esc_sp}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{esc_acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/samlmetadata+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::HeaderName::from_static("x-content-type-options"), "nosniff"),
        ],
        xml,
    )
        .into_response()
}

/// Verifiziert ein IdP-initiiertes SAML-2.0-`<LogoutRequest>` (XSW- & Comment-Truncation-resistent).
pub fn verify_logout_request(
    xml: &str,
    idp_rsa_der: &[u8],
    expected_idp_issuer: &str,
    expected_slo_url: Option<&str>,
    now_ts: f64,
) -> Result<(String, String, u64), &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let doc = Document::parse(xml).map_err(|_| "Ungültiges SAML-XML")?;
    let lrs: Vec<Node> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "LogoutRequest")
        .collect();
    if lrs.len() != 1 {
        return Err("Es muss genau ein SAML LogoutRequest vorhanden sein");
    }
    let lr = lrs[0];
    if lr.tag_name().namespace() != Some("urn:oasis:names:tc:SAML:2.0:protocol") {
        return Err("Ungültiger SAML LogoutRequest XML-Namespace");
    }
    let req_id = lr.attribute("ID").unwrap_or("").trim().to_string();
    if req_id.is_empty() {
        return Err("SAML LogoutRequest ID fehlt");
    }
    if let Some(exp_dest) = expected_slo_url.filter(|s| !s.is_empty())
        && let Some(dest) = lr.attribute("Destination")
        && dest != exp_dest
    {
        return Err("SAML LogoutRequest Destination stimmt nicht überein");
    }
    let mut exp_ts = (now_ts + 300.0).max(0.0) as u64;
    if let Some(noa_str) = lr.attribute("NotOnOrAfter") {
        let noa_dt = DateTime::parse_from_rfc3339(noa_str).map_err(|_| "SAML LogoutRequest NotOnOrAfter ungültig")?;
        if now_ts - 60.0 >= noa_dt.timestamp() as f64 {
            return Err("SAML LogoutRequest abgelaufen");
        }
        exp_ts = noa_dt.timestamp().max(0) as u64;
    }
    let sigs = direct_children(lr, "Signature");
    if sigs.len() != 1 {
        return Err("SAML LogoutRequest muss genau eine direkte Kind-Signature enthalten");
    }
    let sig_node = sigs[0];
    if sig_node.tag_name().namespace() != Some("http://www.w3.org/2000/09/xmldsig#") {
        return Err("Ungültiger XMLDSig Signature XML-Namespace");
    }
    if sig_node.descendants().any(|n| n.is_element() && n.tag_name().name() == "Object") {
        return Err("XMLDSig Object-Elemente sind verboten (XSW-Schutz)");
    }
    let signed_info = direct_child_ns(sig_node, NS_DS, "SignedInfo").ok_or("XMLDSig SignedInfo fehlt")?;
    let sig_val_node = direct_child_ns(sig_node, NS_DS, "SignatureValue").ok_or("XMLDSig SignatureValue fehlt")?;
    let sig_clean: String = strict_text(sig_val_node, "XMLDSig SignatureValue ungültig")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_clean.as_bytes()).map_err(|_| "SignatureValue Base64 ungültig")?;
    let si_c14n = if let Some(cm) = direct_child_ns(signed_info, NS_DS, "CanonicalizationMethod") {
        c14n_mode_from_alg(cm.attribute("Algorithm").unwrap_or(""), cm)?
    } else {
        C14nMode { exclusive: true, with_comments: false, inclusive_prefixes: BTreeSet::new() }
    };
    let sig_method = direct_child_ns(signed_info, NS_DS, "SignatureMethod").ok_or("XMLDSig SignatureMethod fehlt")?;
    if sig_method.attribute("Algorithm") != Some(ALG_RSA_SHA256) {
        return Err("Nur XMLDSig RSA-SHA256 ist erlaubt");
    }
    let refs = direct_children_ns(signed_info, NS_DS, "Reference");
    if refs.len() != 1 {
        return Err("XMLDSig SignedInfo muss genau eine Reference enthalten");
    }
    let ref_node = refs[0];
    if ref_node.attribute("URI").unwrap_or("") != format!("#{req_id}") {
        return Err("XMLDSig Reference URI stimmt nicht mit LogoutRequest ID überein");
    }
    let mut ref_c14n = C14nMode { exclusive: true, with_comments: false, inclusive_prefixes: BTreeSet::new() };
    let mut saw_enveloped = false;
    let mut saw_c14n = false;
    if let Some(transforms) = direct_child_ns(ref_node, NS_DS, "Transforms") {
        for tr in direct_children_ns(transforms, NS_DS, "Transform") {
            let alg = tr.attribute("Algorithm").unwrap_or("");
            if alg == TRANSFORM_ENVELOPED {
                if saw_enveloped {
                    return Err("Doppelter enveloped-signature Transform ist verboten");
                }
                saw_enveloped = true;
                continue;
            }
            if saw_c14n {
                return Err("Doppelter C14N-Transform ist verboten");
            }
            ref_c14n = c14n_mode_from_alg(alg, tr)?;
            saw_c14n = true;
        }
    }
    if !saw_enveloped {
        return Err("XMLDSig enveloped-signature Transform ist Pflicht");
    }
    let digest_method = direct_child_ns(ref_node, NS_DS, "DigestMethod").ok_or("XMLDSig DigestMethod fehlt")?;
    if digest_method.attribute("Algorithm") != Some(ALG_SHA256) {
        return Err("Nur XMLDSig SHA-256 DigestMethod ist erlaubt");
    }
    let digest_node = direct_child_ns(ref_node, NS_DS, "DigestValue").ok_or("XMLDSig DigestValue fehlt")?;
    let digest_clean: String = strict_text(digest_node, "XMLDSig DigestValue ungültig")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let expected_digest = base64::engine::general_purpose::STANDARD.decode(digest_clean.as_bytes()).map_err(|_| "DigestValue Base64 ungültig")?;
    let rsa_key_bytes = extract_rsa_pkcs1_key(idp_rsa_der);
    let si_canon = canonicalize_node(xml, signed_info, si_c14n.exclusive, si_c14n.with_comments, &si_c14n.inclusive_prefixes, None);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_key_bytes.as_ref())
        .verify(&si_canon, &sig_bytes)
        .map_err(|_| "XMLDSig RSA-SHA256 Signatur über LogoutRequest ungültig")?;
    let lr_canon = canonicalize_node(xml, lr, ref_c14n.exclusive, ref_c14n.with_comments, &ref_c14n.inclusive_prefixes, Some(sig_node.id()));
    let actual_digest = Sha256::digest(&lr_canon);
    if !crate::security::compare_digest(&actual_digest, &expected_digest) {
        return Err("XMLDSig DigestValue stimmt nicht überein");
    }
    if !expected_idp_issuer.trim().is_empty() {
        let iss = direct_child(lr, "Issuer")
            .ok_or("SAML LogoutRequest Issuer fehlt")
            .and_then(|n| strict_text(n, "SAML LogoutRequest Issuer ungültig"))?;
        if iss != expected_idp_issuer.trim() {
            return Err("SAML LogoutRequest Issuer stimmt nicht überein");
        }
    }
    let name_ids = direct_children(lr, "NameID");
    if name_ids.len() != 1 {
        return Err("SAML LogoutRequest muss genau ein NameID enthalten");
    }
    let name_id = strict_text(name_ids[0], "SAML LogoutRequest NameID ungültig")?;
    Ok((req_id, name_id, exp_ts))
}

/// POST /auth/saml/slo — Single Logout (IdP-initiiertes signiertes SAML-LogoutRequest ODER
/// SP-initiierter Logout mit Same-Origin/Sec-Fetch-Site- & CSRF-Schutz).
/// Kein Fallback auf unpräfixte `lr_s`-Cookies bei `LR_SECURE_COOKIES=1`!
pub async fn slo_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&info));
    let bucket = format!("saml_slo:{ip}");
    if crate::ui::throttled(&bucket, 30, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let form_pairs: HashMap<String, String> = url::form_urlencoded::parse(&raw)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let saml_req_opt = form_pairs
        .get("SAMLRequest")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
            trimmed.starts_with('<').then_some(trimmed)
        });

    if let Some(saml_in) = saml_req_opt {
        let pub_b64 = db::get_setting("saml_idp_pubkey_der_b64");
        if pub_b64.trim().is_empty() {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "SAML IdP-Public-Key nicht konfiguriert"}))).into_response();
        }
        let pub_clean: String = pub_b64.chars().filter(|c| !c.is_whitespace()).collect();
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(pub_clean.as_bytes()) else {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "SAML Public-Key ungültig"}))).into_response();
        };
        let saml_clean: String = saml_in.chars().filter(|c| !c.is_whitespace()).collect();
        let xml = match base64::engine::general_purpose::STANDARD.decode(saml_clean.as_bytes()) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => saml_in,
        };
        let expected_idp_iss = db::get_setting("saml_idp_entity_id");
        let expected_slo_url = {
            let configured = db::get_setting("saml_acs_url");
            if let Ok(u) = url::Url::parse(configured.trim()) {
                u.origin().ascii_serialization().starts_with("http").then(|| format!("{}/auth/saml/slo", u.origin().ascii_serialization()))
            } else {
                None
            }
        };
        let now = db::now();
        let (req_id, name_id, exp_ts) = match verify_logout_request(&xml, &der, expected_idp_iss.trim(), expected_slo_url.as_deref(), now) {
            Ok(x) => x,
            Err(m) => {
                crate::ui::hit(&bucket);
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
            }
        };
        if let Err(m) = consume_assertion_id(&format!("slo:{req_id}"), exp_ts as f64, now) {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
        }
        if let Some(u) = db::q1("SELECT id FROM users WHERE LOWER(email)=LOWER(?)", &[&name_id]) {
            db::ex("UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", &[&now, &u.i64("id")]);
        }
        let cname = crate::config::cookie_name(crate::ui::COOKIE);
        if let Some(raw_cookie) = info.cookie(&cname)
            && let Some(s) = crate::security::read_session(Some(&raw_cookie))
        {
            crate::ui::session::revoke(&s);
        }
        let resp = (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"ok": true, "logged_out": true})),
        )
            .into_response();
        return crate::pages::delete_session(resp);
    }

    // SP-initiierter Logout (ohne SAMLRequest): Same-Origin/Sec-Fetch-Site + CSRF-Pflicht!
    // (Notwendig, weil /auth/saml/slo für IdP-initiierte POSTs in API_PREFIXES steht.)
    let origin = info.header("origin").unwrap_or("");
    let host = info.header("host").unwrap_or("");
    let allow_http = !crate::config::get().secure_cookies;
    if !origin.is_empty() && origin != format!("https://{host}") && !(allow_http && origin == format!("http://{host}")) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "Fremde Herkunft (Origin) – Request abgelehnt"}))).into_response();
    }
    if info.header("sec-fetch-site") == Some("cross-site") {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "Cross-Site-Request abgelehnt"}))).into_response();
    }
    if crate::ui::current(&info).is_none() {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "authentication required"}))).into_response();
    }
    let csrf = info.header("x-csrf-token").or_else(|| form_pairs.get("csrf").map(String::as_str));
    let (_u, s) = match crate::ui::need_user(&info, false, csrf) {
        Ok(x) => x,
        Err(r) => return r,
    };
    crate::ui::session::revoke(&s);
    let resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"ok": true, "logged_out": true})),
    )
        .into_response();
    crate::pages::delete_session(resp)
}

#[cfg(test)]
mod cookie_tests {
    use super::saml_req_cookie;

    /// RFC 6265bis: `__Host-` nur mit `Secure`, `Path=/` und ohne `Domain`.
    #[test]
    fn host_prefix_rules() {
        for (v, age) in [("x.sig", 300), ("", 0)] {
            let c = saml_req_cookie("__Host-lr_saml_req", v, age, true);
            let attrs: Vec<&str> = c.split("; ").skip(1).collect();
            assert!(attrs.contains(&"Path=/") && attrs.contains(&"Secure") && attrs.contains(&"SameSite=None"), "{c}");
            assert!(!c.contains("Domain"));
        }
        assert!(saml_req_cookie("lr_saml_req", "x", 300, false).contains("Path=/auth/saml/acs"));
    }
}
