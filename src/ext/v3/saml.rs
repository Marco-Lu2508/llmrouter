//! Echte SAML-2.0-XMLDSig-Verifikation via `roxmltree` + `aws-lc-rs` (distroless-tauglich, XSW-resistent).
//!
//! Schutz gegen **XML Signature Wrapping (XSW)**:
//! - **Genau eine** `<Assertion>` im gesamten Dokument
//! - `<Signature>` muss **direktes Kind** der `<Assertion>` oder, falls diese unsigniert ist, der `<Response>` sein (genau eine)
//! - `<Object>`-Elemente innerhalb `<Signature>` werden **strikt abgelehnt**
//! - `<Reference URI="#<assertion_id>">` wird **exakt** gegen die `ID` des signierten Elements geprüft
//! - `<CanonicalizationMethod>` und `<Transforms>` werden strikt auf erlaubte W3C-Algorithmen geprüft
//! - **Exclusive XML Canonicalization (W3C `xml-exc-c14n#`)** inkl. `InclusiveNamespaces PrefixList`
//!   und `#WithComments` / C14N 1.0 für `<ds:SignedInfo>` und die enveloped `<Assertion>`
//! - RSA (ab 2048 Bit) oder ECDSA mit SHA-256, SHA-384 oder SHA-512; SHA-1 wird abgelehnt
//! - `Conditions`, `Audience`, `Subject`, `NameID`, `SubjectConfirmationData` werden **ausschließlich**
//!   über **direkte Kind-Pfade** (`children()`) gelesen — niemals `descendants()`!
//! - `NotOnOrAfter`, `Audience`, `NameID` **zwingend** (Fail-Closed)
//! - **SP-initiiertes `AuthnRequest` (`GET /auth/saml/login`)** mit HTTP-Redirect-Binding (DEFLATE + Base64).
//!   Die Request-ID ist zustandslos HMAC-signiert mit Zeitstempel (kein DB-Schreiben pro GET!); verbraucht wird
//!   sie erst beim ACS über `ext::v3::once` (einmalig). Alte `saml_pending_requests`-Zeilen werden noch
//!   akzeptiert, bis sie auslaufen (5 min), und laufen dann weg.
//! - **Assertion-ID-Replay-Store** (einmalige Verwendung, nur SQLite – kein RAM-Cache mehr)
//! - **2FA-Schutz**: Ist für den Nutzer TOTP aktiv, wird keine Session ohne 2FA ausgestellt (`403`)!

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;

use axum::Json;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey, VerificationAlgorithm,
};
use roxmltree::{Node, NodeId};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::db::{self, RowExt};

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
    /// `<saml:Issuer>` der Assertion, falls vorhanden.
    pub issuer: Option<String>,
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
const NS_EC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_DS_MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const SAML_REQ_COOKIE: &str = "lr_saml_req";

fn direct_children<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && n.tag_name().name() == name).collect()
}

fn direct_child_ns<'a, 'b>(node: Node<'a, 'b>, ns: &str, name: &str) -> Option<Node<'a, 'b>> {
    node.children().find(|n| n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == name)
}

fn direct_children_ns<'a, 'b>(node: Node<'a, 'b>, ns: &str, name: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == name).collect()
}

/// Genau ein direktes Kind dieses Namens, und zwar im richtigen Namespace. Ein zweites gleichnamiges Element aus einem
/// fremden Namespace zählt mit und macht die Nachricht ungültig (sonst ließe sich ein Doppelgänger unterschieben).
fn only_child_ns<'a, 'b>(node: Node<'a, 'b>, ns: &str, name: &str) -> Option<Node<'a, 'b>> {
    let all = direct_children(node, name);
    (all.len() == 1 && all[0].tag_name().namespace() == Some(ns)).then(|| all[0])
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

/// Öffentlicher Schlüssel des IdP.
enum IdpKey<'a> {
    /// PKCS#1 `RSAPublicKey`
    Rsa(&'a [u8]),
    /// Kurve (256, 384, 521) und unkomprimierter Punkt
    Ec(u16, &'a [u8]),
}

/// Schlüssel aus einem X.509 `SubjectPublicKeyInfo` (SPKI).
fn spki_key(data: &[u8]) -> Option<IdpKey<'_>> {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
    const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
    let (0x30, seq, end) = der_read_tlv(data, 0)? else { return None };
    let (0x30, alg_seq, pos) = der_read_tlv(seq, 0)? else { return None };
    let (0x06, oid, params) = der_read_tlv(alg_seq, 0)? else { return None };
    let (0x03, bits, b_end) = der_read_tlv(seq, pos)? else { return None };
    if end != data.len() || b_end != seq.len() || bits.first() != Some(&0) {
        return None;
    }
    let key = &bits[1..];
    if oid == RSA {
        return Some(IdpKey::Rsa(key));
    }
    if oid != EC {
        return None;
    }
    let (0x06, curve, _) = der_read_tlv(alg_seq, params)? else { return None };
    let (bits, len) = match curve {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => (256, 32),
        [0x2b, 0x81, 0x04, 0x00, 0x22] => (384, 48),
        [0x2b, 0x81, 0x04, 0x00, 0x23] => (521, 66),
        _ => return None,
    };
    (key.len() == 1 + 2 * len && key[0] == 4).then_some(IdpKey::Ec(bits, key))
}

/// Akzeptiert X.509-Zertifikate, X.509 `SubjectPublicKeyInfo` (SPKI) und rohes PKCS#1 `RSAPublicKey` DER.
/// Kein stiller Fallback: Was weder SPKI noch Zertifikat ist, zählt nur als rohes PKCS#1, wenn es exakt
/// als solches parst (siehe `normalize_idp_key`); sonst gilt der Wert als ungültig (M2).
fn idp_key(der: &[u8]) -> Option<IdpKey<'_>> {
    fn from_cert(der: &[u8]) -> Option<IdpKey<'_>> {
        let (0x30, cert, end) = der_read_tlv(der, 0)? else { return None };
        let (0x30, tbs, _) = der_read_tlv(cert, 0)? else { return None };
        if end != der.len() {
            return None;
        }
        let mut pos = match der_read_tlv(tbs, 0)? {
            (0xa0, _, next) => next, // optional version [0]
            _ => 0,
        };
        // serialNumber, signature, issuer, validity, subject überspringen (5 Felder)
        for _ in 0..5 {
            pos = der_read_tlv(tbs, pos)?.2;
        }
        let (_, _, spki_end) = der_read_tlv(tbs, pos)?;
        spki_key(&tbs[pos..spki_end])
    }
    spki_key(der).or_else(|| from_cert(der))
}

/// Ist `der` exakt ein parsbares PKCS#1-`RSAPublicKey` (Modulus ≥ 2048 Bit)?
fn is_pkcs1_rsa(der: &[u8]) -> bool {
    matches!(der_read_tlv(der, 0), Some((0x30, seq, end)) if end == der.len()
        && matches!(der_read_tlv(seq, 0), Some((0x02, modulus, next)) if modulus.len() >= 256
            && matches!(der_read_tlv(seq, next), Some((0x02, _, e)) if e == seq.len())))
}

/// Nimmt PEM oder Base64-DER (X.509-Zertifikat, SPKI, PKCS#1) aus dem Admin-Formular und liefert reines Base64-DER.
pub fn normalize_idp_key(raw: &str) -> Result<String, &'static str> {
    const BAD: &str = "SAML IdP-Zertifikat: kein gültiges Zertifikat bzw. kein Public Key (PEM oder Base64-DER; RSA ab 2048 Bit oder ECDSA P-256/P-384/P-521)";
    let b64: String = raw.lines().filter(|l| !l.trim_start().starts_with("-----")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| BAD)?;
    if cert_expired(&der, db::now() as i64) {
        return Err("SAML IdP-Zertifikat ist abgelaufen – bitte ein gültiges Zertifikat eintragen");
    }
    let ok = match idp_key(&der) {
        Some(IdpKey::Ec(..)) => true,
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } (aus SPKI/Zertifikat)
        Some(IdpKey::Rsa(key)) => is_pkcs1_rsa(key),
        // Rohes PKCS#1 direkt (kein SPKI, kein Zertifikat): nur akzeptieren, wenn es exakt so parst.
        None => is_pkcs1_rsa(&der),
    };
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

/// Parst eine ASN.1-Zeit (UTCTime `0x17` = `YYMMDDHHMMSSZ`, GeneralizedTime `0x18` = `YYYYMMDDHHMMSSZ`)
/// in Unix-Sekunden. Nur die in Zertifikaten übliche `Z`-Form; sonst `None`.
fn asn1_time(tag: u8, val: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(val).ok()?.trim();
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let (year, rest) = match tag {
        0x17 if s.len() == 13 && s.ends_with('Z') && digits(&s[..12]) => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..12])
        }
        0x18 if s.len() == 15 && s.ends_with('Z') && digits(&s[..14]) => (s[..4].parse().ok()?, &s[4..14]),
        _ => return None,
    };
    let (mo, d, h, mi, se) = (
        rest[0..2].parse::<i64>().ok()?,
        rest[2..4].parse::<i64>().ok()?,
        rest[4..6].parse::<i64>().ok()?,
        rest[6..8].parse::<i64>().ok()?,
        rest[8..10].parse::<i64>().ok()?,
    );
    let dt = chrono::NaiveDate::from_ymd_opt(year as i32, mo as u32, d as u32)?.and_hms_opt(h as u32, mi as u32, se as u32)?;
    Some(dt.and_utc().timestamp())
}

/// Gültigkeitsfenster (notBefore, notAfter) eines X.509-Zertifikats, sonst `None` (SPKI/rohes PKCS#1).
fn cert_validity(der: &[u8]) -> Option<(i64, i64)> {
    let (0x30, cert, end) = der_read_tlv(der, 0)? else { return None };
    let (0x30, tbs, _) = der_read_tlv(cert, 0)? else { return None };
    if end != der.len() {
        return None;
    }
    let mut pos = match der_read_tlv(tbs, 0)? {
        (0xa0, _, next) => next,
        _ => 0,
    };
    // serialNumber, signature, issuer überspringen – dann validity SEQUENCE
    for _ in 0..3 {
        pos = der_read_tlv(tbs, pos)?.2;
    }
    let (0x30, validity, _) = der_read_tlv(tbs, pos)? else { return None };
    let (tag1, nb, p1) = der_read_tlv(validity, 0)?;
    let (tag2, na, _) = der_read_tlv(validity, p1)?;
    Some((asn1_time(tag1, nb)?, asn1_time(tag2, na)?))
}

/// Ist das in `der` steckende (X.509-)Zertifikat abgelaufen? `false` für SPKI/PKCS#1 (kein Ablauf-Konzept)
/// und für nicht parsebare Daten (die lehnt `normalize_idp_key` schon beim Speichern ab).
pub fn cert_expired(der: &[u8], now_ts: i64) -> bool {
    cert_validity(der).is_some_and(|(_, na)| now_ts > na)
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
    if let Some(inc) = direct_child_ns(node, NS_EC, "InclusiveNamespaces")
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
    render_element(xml, root, &mode, &initial_ns, skip_id, true, &mut out);
    out.into_bytes()
}

/// Geerbte `xml:*`-Attribute (xml:lang/xml:space/xml:base) der Vorfahren des Subset-Roots – bei inklusiver
/// C14N 1.0 müssen sie am Apex miterscheinen (W3C REC-xml-c14n: "xml:* attributes are inherited").
/// Nur am Apex, nur wenn der Apex sie nicht selbst trägt (eigenes Attribut gewinnt). Der `xml`-Präfix
/// selbst ist vordefiniert und wird nie als Namespace-Deklaration ausgegeben.
fn inherited_xml_attrs(node: Node<'_, '_>) -> Vec<(&'static str, String)> {
    let own: std::collections::HashSet<&str> = node.attributes().filter(|a| a.namespace() == Some(XML_NS_URI)).map(|a| a.name()).collect();
    let mut found: Vec<(&'static str, String)> = Vec::new();
    let mut cur = node.parent();
    while let Some(par) = cur {
        if par.is_element() {
            for a in par.attributes().filter(|a| a.namespace() == Some(XML_NS_URI)) {
                let (qname, local): (&'static str, &str) = match a.name() {
                    "lang" => ("xml:lang", "lang"),
                    "space" => ("xml:space", "space"),
                    "base" => ("xml:base", "base"),
                    _ => continue,
                };
                if !own.contains(local) && !found.iter().any(|(n, _)| *n == qname) {
                    found.push((qname, a.value().to_string()));
                }
            }
        }
        cur = par.parent();
    }
    found
}

fn render_element(
    xml: &str,
    node: Node<'_, '_>,
    mode: &C14nMode,
    rendered_ns: &BTreeMap<String, String>,
    skip_id: Option<NodeId>,
    apex: bool,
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
    let mut attrs: Vec<(String, String, String, String)> = Vec::new();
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
        attrs.push((ns_uri.to_string(), attr.name().to_string(), aqname, attr.value().to_string()));
    }
    // C14N 1.0 am Apex: geerbte xml:*-Attribute der Vorfahren mit aufnehmen (Sortierung gilt mit).
    if apex && !mode.exclusive {
        for (qname, val) in inherited_xml_attrs(node) {
            let local = qname.strip_prefix("xml:").unwrap_or(qname);
            attrs.push((XML_NS_URI.to_string(), local.to_string(), qname.to_string(), val));
        }
    }
    attrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, aqname, val) in attrs {
        out.push(' ');
        out.push_str(&aqname);
        out.push_str("=\"");
        out.push_str(&xml_escape_attr(&val));
        out.push('"');
    }
    out.push('>');

    for child in node.children() {
        if Some(child.id()) == skip_id {
            continue;
        }
        if child.is_element() {
            render_element(xml, child, mode, &next_rendered, skip_id, false, out);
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

/// Prüft und verbraucht eine Assertion-ID atomar in SQLite (Replay-Schutz über Neustarts/Nodes).
/// Kein RAM-Cache mehr: Die DB-Zeile IST der Schutz (der Cache wurde nie gelesen, nur beschrieben).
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
    Ok(())
}

/// Zustandslose SP-Request-ID: `_lr_<ts>_<random>_<hmac>` – HMAC über "saml-req:<ts>:<random>" mit dem
/// Server-Signierschlüssel. Beim Start (GET) wird NICHTS geschrieben (M2: kein unauthentifizierter
/// DB-Fill); verbraucht wird sie erst beim ACS über `once` ("saml_req"). Wer die ID nicht selbst erzeugt
/// hat (kein gültiges HMAC / abgelaufen), kann keine fremde InResponseTo einlösen.
fn mint_request_id(now: f64) -> String {
    let ts = now as i64;
    let rnd = crate::security::token_hex(16);
    let sig = crate::security::hmac_hex(format!("saml-req:{ts}:{rnd}").as_bytes());
    format!("_lr_{ts}_{rnd}_{sig}")
}

/// Prüft eine zustandslose Request-ID: HMAC gültig, Zeitstempel frisch (höchstens AUTHN_REQUEST_TTL_S alt,
/// höchstens 60 s Zukunftstoleranz). Gibt den Zeitstempel zurück (für das once-Ablaufdatum).
fn verify_request_id(id: &str, now: f64) -> Option<i64> {
    let mut it = id.strip_prefix("_lr_")?.split('_');
    let ts: i64 = it.next()?.parse().ok()?;
    let rnd = it.next()?;
    let sig = it.next()?;
    if it.next().is_some() {
        return None;
    }
    if ts < 0 || (now as i64 - ts) > AUTHN_REQUEST_TTL_S as i64 || (ts - now as i64) > 60 {
        return None;
    }
    let want = crate::security::hmac_hex(format!("saml-req:{ts}:{rnd}").as_bytes());
    crate::security::compare_digest(sig.as_bytes(), want.as_bytes()).then_some(ts)
}

/// Prüft und verbraucht eine `InResponseTo`-ID einmalig (TTL 300 s).
/// Neu: zustandslose HMAC-ID – Verbrauch über `once` beim ersten Einlösen.
/// Alt: Zeile in `saml_pending_requests` (vor diesem Update erzeugt) wird noch akzeptiert, bis sie ausläuft.
pub fn consume_request_id(id: &str, now: f64) -> Result<(), &'static str> {
    let clean = id.trim();
    if clean.is_empty() {
        return Err("SAML InResponseTo fehlt");
    }
    if let Some(ts) = verify_request_id(clean, now) {
        let exp = (ts as f64 + AUTHN_REQUEST_TTL_S).max(now + 60.0);
        return if crate::ext::v3::once::consume("saml_req", clean, exp + 1.0) {
            Ok(())
        } else {
            Err("SAML InResponseTo bereits verwendet")
        };
    }
    // Altbestand: beim Start früher in saml_pending_requests geschrieben. Nur noch bis zum Ablauf akzeptieren.
    db::ex("DELETE FROM saml_pending_requests WHERE expires_at <= ?", &[&now]);
    let removed = db::ex_count("DELETE FROM saml_pending_requests WHERE request_id=? AND expires_at > ?", &[&clean, &now]);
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
        && !target.host_str().is_some_and(crate::net::public::is_loopback_host)
    {
        return Err("saml_idp_sso_url muss HTTPS nutzen".to_string());
    }
    let req_id = mint_request_id(now);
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
    Ok((req_id, out_url.to_string()))
}

/// Prüft die Enveloped-Signature eines Elements (`Response`, `Assertion` oder `LogoutRequest`) mit XSW-Abwehr.
fn verify_enveloped(xml: &str, node: Node<'_, '_>, idp_key_der: &[u8]) -> Result<(), &'static str> {
    let id = node.attribute("ID").unwrap_or("").trim();
    if id.is_empty() {
        return Err("ID des signierten SAML-Elements fehlt");
    }
    let sig_node = only_child_ns(node, NS_DS, "Signature").ok_or("SAML Assertion muss genau eine direkte Kind-Signature im XMLDSig-Namespace enthalten")?;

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
    // Kein stiller Fallback mehr (M2): Rohdaten, die weder SPKI noch Zertifikat sind, sind ungültig –
    // nur ein exakt parsbares PKCS#1-`RSAPublicKey` zählt als roher RSA-Schlüssel.
    let key = match idp_key(idp_key_der) {
        Some(k) => k,
        None if is_pkcs1_rsa(idp_key_der) => IdpKey::Rsa(idp_key_der),
        None => return Err("SAML IdP-Schlüssel ungültig (kein Zertifikat, kein SPKI, kein RSAPublicKey)"),
    };
    let (alg, key): (&dyn VerificationAlgorithm, &[u8]) = match (sig_method.attribute("Algorithm").unwrap_or("").strip_prefix(NS_DS_MORE), key) {
        (Some("rsa-sha256"), IdpKey::Rsa(k)) => (&RSA_PKCS1_2048_8192_SHA256, k),
        (Some("rsa-sha384"), IdpKey::Rsa(k)) => (&RSA_PKCS1_2048_8192_SHA384, k),
        (Some("rsa-sha512"), IdpKey::Rsa(k)) => (&RSA_PKCS1_2048_8192_SHA512, k),
        (Some("ecdsa-sha256"), IdpKey::Ec(256, k)) => (&ECDSA_P256_SHA256_FIXED, k),
        (Some("ecdsa-sha384"), IdpKey::Ec(384, k)) => (&ECDSA_P384_SHA384_FIXED, k),
        (Some("ecdsa-sha512"), IdpKey::Ec(521, k)) => (&ECDSA_P521_SHA512_FIXED, k),
        _ => return Err("XMLDSig-Signaturverfahren passt nicht: erlaubt sind RSA und ECDSA mit SHA-256, SHA-384 oder SHA-512, passend zum hinterlegten Zertifikat"),
    };

    let refs = direct_children_ns(signed_info, NS_DS, "Reference");
    if refs.len() != 1 {
        return Err("XMLDSig SignedInfo muss genau eine Reference enthalten");
    }
    let ref_node = refs[0];
    let ref_uri = ref_node.attribute("URI").unwrap_or("");
    if ref_uri != format!("#{id}") {
        return Err("XMLDSig Reference URI stimmt nicht mit der ID des signierten Elements überein");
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
    let digest: fn(&[u8]) -> Vec<u8> = match digest_method.attribute("Algorithm").unwrap_or("") {
        "http://www.w3.org/2001/04/xmlenc#sha256" => |b| Sha256::digest(b).to_vec(),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => |b| Sha384::digest(b).to_vec(),
        "http://www.w3.org/2001/04/xmlenc#sha512" => |b| Sha512::digest(b).to_vec(),
        _ => return Err("XMLDSig DigestMethod nicht erlaubt (nur SHA-256, SHA-384 oder SHA-512)"),
    };
    let digest_node = direct_child_ns(ref_node, NS_DS, "DigestValue").ok_or("XMLDSig DigestValue fehlt")?;
    let digest_clean: String = strict_text(digest_node, "XMLDSig DigestValue ungültig")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let expected_digest = base64::engine::general_purpose::STANDARD.decode(digest_clean.as_bytes()).map_err(|_| "DigestValue Base64 ungültig")?;

    // 1) Signatur über das kanonisierte <SignedInfo>
    let si_canon = canonicalize_node(xml, signed_info, si_c14n.exclusive, si_c14n.with_comments, &si_c14n.inclusive_prefixes, None);
    UnparsedPublicKey::new(alg, key).verify(&si_canon, &sig_bytes).map_err(|_| "XMLDSig-Signatur ungültig")?;

    // 2) Digest über das kanonisierte Element OHNE seine direkte Kind-<Signature>
    let canon = canonicalize_node(xml, node, ref_c14n.exclusive, ref_c14n.with_comments, &ref_c14n.inclusive_prefixes, Some(sig_node.id()));
    if !crate::security::compare_digest(&digest(&canon), &expected_digest) {
        return Err("XMLDSig DigestValue stimmt nicht überein");
    }
    Ok(())
}

/// Verifiziert eine SAML-2.0-Response/-Assertion mit strikter XSW-Abwehr und echtem Exclusive-C14N.
pub fn verify_assertion(
    xml: &str,
    idp_key_der: &[u8],
    expected_audience: &str,
    expected_acs_url: &str,
    now_ts: f64,
) -> Result<VerifiedAssertion, &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let doc = super::ext_auth_guards::parse_xml(xml).map_err(|_| "Ungültiges SAML-XML")?;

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

    // XSW-Abwehr 2: Signiert ist die Assertion selbst oder die ganze Response (so liefern es viele IdPs, z. B. ADFS und
    // Entra ID je nach Einstellung). Geprüft wird immer das Element, aus dem danach gelesen wird; trägt die Assertion eine
    // Signatur, muss diese stimmen.
    if direct_children(assertion, "Signature").is_empty() && !direct_children(root, "Signature").is_empty() {
        verify_enveloped(xml, root, idp_key_der)?;
    } else {
        verify_enveloped(xml, assertion, idp_key_der)?;
    }

    let issuer = match direct_children(assertion, "Issuer").len() {
        0 => None,
        _ => Some(only_child_ns(assertion, NS_SAML, "Issuer").ok_or("SAML Issuer ungültig").and_then(|n| strict_text(n, "SAML Issuer ungültig"))?),
    };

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
        issuer,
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
    // Abgelaufenes IdP-Zertifikat: warnen, aber NICHT aussperren (viele IdPs signieren mit selbstsignierten
    // Zertifikaten über ihr Ablaufdatum hinaus weiter – Sichtbarkeit statt Lockout, M2).
    if cert_expired(&der, now as i64) {
        tracing::warn!("SAML IdP-Zertifikat ist abgelaufen – bitte ein gültiges Zertifikat eintragen (Login bleibt erlaubt)");
        db::audit("saml_cert_expired_login", json!({"hint": "cert expired, login allowed"}), None);
    }
    let assertion = match verify_assertion(&xml, &der, aud.trim(), acs_url.trim(), now) {
        Ok(a) => a,
        Err(m) => {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
        }
    };
    if expected_idp_iss.trim().is_empty() {
        // Bestehende Installation ohne Issuer-Pin: warnen, aber weiterarbeiten (kein Lockout, M2).
        tracing::warn!("SAML: saml_idp_entity_id ist leer – Issuer wird nicht geprüft. Bitte in den Einstellungen eintragen.");
    } else if assertion.issuer.as_deref() != Some(expected_idp_iss.trim()) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "SAML Issuer stimmt nicht überein"}))).into_response();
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
    // H1: Vor einer 2FA-Challenge darf der Account NICHT verändert werden (Gruppen, Abteilung, Rolle,
    // last_login_at). Ohne 2FA bleibt das Verhalten wie bisher (Gruppen sofort anwenden).
    let has_2fa = crate::ext::security_ext::totp_handlers::is_enabled(user.i64("id"));
    let mut resp = if has_2fa {
        // Identität serverseitig zurückhalten; angewendet wird sie erst nach bestandener Challenge.
        // Gibt es keinen SAML-IdP in der DB (reine Settings-Konfiguration), wird nur last_login_at nach 2FA gesetzt.
        let sync = crate::ext::idp::by_slug("saml").map(|idp| {
            (
                idp.id,
                crate::ext::org::provision::ExtIdentity {
                    subject: assertion.name_id.clone(),
                    email: Some(assertion.name_id.clone()),
                    email_verified: Some(true),
                    groups: assertion.groups.clone(),
                    ..Default::default()
                },
            )
        });
        match crate::ext::security_ext::totp_handlers::maybe_challenge_sync(&info_req, &user, &relay_next, sync) {
            Some(challenge) => challenge,
            None => {
                // 2FA wurde gerade deaktiviert o. ä. – normaler Login wie ohne 2FA.
                if !assertion.groups.is_empty()
                    && let Some(idp) = crate::ext::idp::by_slug("saml")
                {
                    crate::ext::org::groups::apply_groups(user.i64("id"), &idp, &assertion.groups, None, None);
                }
                db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&now, &user.i64("id")]);
                let mut r = Redirect::to(&relay_next).into_response();
                *r.status_mut() = StatusCode::SEE_OTHER;
                crate::pages::set_session(r, &user)
            }
        }
    } else {
        if !assertion.groups.is_empty()
            && let Some(idp) = crate::ext::idp::by_slug("saml")
        {
            crate::ext::org::groups::apply_groups(user.i64("id"), &idp, &assertion.groups, None, None);
        }
        db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&now, &user.i64("id")]);
        let mut r = Redirect::to(&relay_next).into_response();
        *r.status_mut() = StatusCode::SEE_OTHER;
        crate::pages::set_session(r, &user)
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
    idp_key_der: &[u8],
    expected_idp_issuer: &str,
    expected_slo_url: Option<&str>,
    now_ts: f64,
) -> Result<(String, String, u64), &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let doc = super::ext_auth_guards::parse_xml(xml).map_err(|_| "Ungültiges SAML-XML")?;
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
    // Signierte Nachrichten tragen laut SAML-Bindings immer ein Destination – ohne es ließe sich eine für einen anderen
    // Dienst bestimmte Abmeldung hier einspielen.
    if let Some(exp_dest) = expected_slo_url.filter(|s| !s.is_empty()) {
        match lr.attribute("Destination") {
            None => return Err("SAML LogoutRequest Destination fehlt"),
            Some(dest) if dest != exp_dest => return Err("SAML LogoutRequest Destination stimmt nicht überein"),
            Some(_) => {}
        }
    }
    let time = |s: &str| DateTime::parse_from_rfc3339(s).map(|d| d.timestamp() as f64);
    let exp_ts = match (lr.attribute("NotOnOrAfter"), lr.attribute("IssueInstant")) {
        (Some(noa), _) => {
            let noa = time(noa).map_err(|_| "SAML LogoutRequest NotOnOrAfter ungültig")?;
            if now_ts - 60.0 >= noa {
                return Err("SAML LogoutRequest abgelaufen");
            }
            noa
        }
        // NotOnOrAfter ist optional (z. B. bei Keycloak): Dann zählt der Ausstellungszeitpunkt, höchstens 5 Minuten alt.
        (None, Some(issued)) => {
            let issued = time(issued).map_err(|_| "SAML LogoutRequest IssueInstant ungültig")?;
            if (now_ts - issued).abs() > 300.0 {
                return Err("SAML LogoutRequest abgelaufen");
            }
            issued + 360.0
        }
        (None, None) => return Err("SAML LogoutRequest ohne Zeitangabe (NotOnOrAfter oder IssueInstant)"),
    };
    let exp_ts = exp_ts.max(0.0) as u64;
    if only_child_ns(lr, NS_DS, "Signature").is_none() {
        return Err("SAML LogoutRequest muss genau eine direkte Kind-Signature im XMLDSig-Namespace enthalten");
    }
    verify_enveloped(xml, lr, idp_key_der)?;
    if !expected_idp_issuer.trim().is_empty() {
        let iss = only_child_ns(lr, NS_SAML, "Issuer")
            .ok_or("SAML LogoutRequest Issuer fehlt")
            .and_then(|n| strict_text(n, "SAML LogoutRequest Issuer ungültig"))?;
        if iss != expected_idp_issuer.trim() {
            return Err("SAML LogoutRequest Issuer stimmt nicht überein");
        }
    }
    let name_node = only_child_ns(lr, NS_SAML, "NameID").ok_or("SAML LogoutRequest muss genau ein NameID enthalten")?;
    let name_id = strict_text(name_node, "SAML LogoutRequest NameID ungültig")?;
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
            crate::ext::security_ext::sessions::revoke_all(u.i64("id"));
            db::audit("saml_slo", json!({"by": "idp"}), Some(u.i64("id")));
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
