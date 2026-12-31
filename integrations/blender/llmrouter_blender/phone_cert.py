"""Selbst-signiertes X.509-Zertifikat in reiner Python (kein ``openssl``).

Browser verlangen für ``DeviceOrientation`` einen sicheren Kontext
(HTTPS). Diese Datei erzeugt ein RSA-2048-Schlüsselpaar und ein
selbst-signiertes Zertifikat (SHA-256 mit RSA, SAN = LAN-IP) nur mit
der Standardbibliothek — unter Windows gibt es ``openssl`` meist
nicht, und eine stille HTTP-Rückfalleinstellung würde den Sensor
ohne Meldung unbrauchbar machen. Schlägt die Erzeugung fehl, wirft
``ensure_phone_cert`` eine klare Meldung mit Anleitung.
"""

import base64
import datetime
import hashlib
import math
import os
import secrets
import stat
import struct


class CertError(RuntimeError):
    """Zertifikat konnte nicht erzeugt werden (Meldung für den Nutzer)."""


# ----------------------------------------------------------------------
# DER-Abkürzungen (nur was unten gebraucht wird)
# ----------------------------------------------------------------------
def _len_bytes(n):
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag, content):
    return bytes([tag]) + _len_bytes(len(content)) + content


def _seq(content):
    return _tlv(0x30, content)


def _set(content):
    return _tlv(0x31, content)


def _int(value):
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _tlv(0x02, body)


def _oid(numbers):
    values = [numbers[0] * 40 + numbers[1]] + list(numbers[2:])
    out = b""
    for v in values:
        stack = [v & 0x7F]
        v >>= 7
        while v:
            stack.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(stack))
    return _tlv(0x06, out)


def _utf8(text):
    return _tlv(0x0C, text.encode("utf-8"))


def _utc(moment):
    return _tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _bitstring(body):
    return _tlv(0x03, b"\x00" + body)


def _octetstring(body):
    return _tlv(0x04, body)


def _null():
    return _tlv(0x05, b"")


def _explicit(number, content):
    return _tlv(0xA0 + number, content)


def _alg_sha256_rsa():
    return _seq(_oid([1, 2, 840, 113549, 1, 1, 11]) + _null())


def _alg_rsa():
    return _seq(_oid([1, 2, 840, 113549, 1, 1, 1]) + _null())


# ----------------------------------------------------------------------
# RSA-Schlüssel (Miller-Rabin + kleiner Sieb-Sieb)
# ----------------------------------------------------------------------
_SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def _is_probable_prime(n, rounds=12):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if any(candidate % p == 0 for p in _SMALL_PRIMES):
            continue
        if _is_probable_prime(candidate):
            return candidate


def generate_rsa(bits=2048):
    """RSA-Schlüssel erzeugen -> (n, e, d, p, q)."""
    if bits < 1024 or bits % 2:
        raise CertError("RSA-Bits muss gerade und mindestens 1024 sein")
    half = bits // 2
    while True:
        p = _gen_prime(half)
        q = _gen_prime(half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = math.lcm(p - 1, q - 1)
        e = 65537
        try:
            d = pow(e, -1, lam)
        except ValueError:
            continue
        return n, e, d, p, q


def _ip_bytes(ip_text):
    parts = str(ip_text).strip().split(".")
    if len(parts) != 4:
        raise CertError(f"Keine IPv4-Adresse: {ip_text!r}")
    out = bytearray()
    for part in parts:
        try:
            value = int(part, 10)
        except ValueError:
            raise CertError(f"Keine IPv4-Adresse: {ip_text!r}")
        if not (0 <= value <= 255) or str(value) != part.lstrip("0") and part not in ("0",):
            # Führende Nullen tolerant, aber Wertebereich hart prüfen.
            if not (0 <= value <= 255):
                raise CertError(f"Keine IPv4-Adresse: {ip_text!r}")
        out.append(value)
    return bytes(out)


def build_certificate(ip_text, days=825, bits=2048):
    """Selbst-signiertes Zertifikat + Privatschlüssel als PEM-Strings.

    Rückgabe: (cert_pem, key_pem). Subjekt/Issuer = CN=<IP>, SAN-IP = IP,
    BasicConstraints CA:TRUE (Browser akzeptieren selbst-signiert hier
    als Ausnahme, die der Nutzer einmal bestätigt).
    """
    ip = _ip_bytes(ip_text)
    n, e, d, p, q = generate_rsa(bits)
    name = _seq(_set(_seq(_oid([2, 5, 4, 3]) + _utf8(str(ip_text).strip()))))
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now - datetime.timedelta(days=1)
    not_after = now + datetime.timedelta(days=int(days))
    spki = _seq(_alg_rsa() + _bitstring(_seq(_int(n) + _int(e))))
    san = _seq(bytes([0x87, 4]) + ip)
    ext_san = _seq(_oid([2, 5, 29, 17]) + _octetstring(san))
    ext_bc = _seq(_oid([2, 5, 29, 19]) + _tlv(0x01, b"\xff")
                  + _octetstring(_seq(_tlv(0x01, b"\xff"))))
    extensions = _explicit(3, _seq(ext_san + ext_bc))
    serial = secrets.randbits(63) + 1
    tbs = _seq(
        _explicit(0, _int(2))
        + _int(serial)
        + _alg_sha256_rsa()
        + name
        + _seq(_utc(not_before) + _utc(not_after))
        + name
        + spki
        + extensions)
    digest_info = (bytes.fromhex("3031300d060960864801650304020105000420")
                   + hashlib.sha256(tbs).digest())
    k = (n.bit_length() + 7) // 8
    if k < len(digest_info) + 11:
        raise CertError("RSA-Schlüssel zu klein für SHA-256")
    em = b"\x00\x01" + b"\xff" * (k - len(digest_info) - 3) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    cert_der = _seq(tbs + _alg_sha256_rsa() + _bitstring(sig))
    priv_der = _seq(
        _int(0) + _int(n) + _int(e) + _int(d) + _int(p) + _int(q)
        + _int(d % (p - 1)) + _int(d % (q - 1)) + _int(pow(q, -1, p)))
    return _pem("CERTIFICATE", cert_der), _pem("RSA PRIVATE KEY", priv_der)


def _pem(label, der):
    body = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


def ensure_phone_cert(cert_path, key_path, ip_text):
    """Zertifikat erzeugen, falls nicht vorhanden (Schlüssel 0600).

    Ohne Zertifikat geht der Lagesensor im Browser nicht — deshalb
    keine HTTP-Rückfalleinstellung: Bei Fehlern klare Meldung mit dem
    openssl-Hinweis für manuelle Erzeugung.
    """
    if os.path.isfile(cert_path) and os.path.isfile(key_path):
        return cert_path, key_path
    try:
        cert_pem, key_pem = build_certificate(ip_text)
    except Exception as exc:
        raise CertError(
            f"Selbst-signiertes Zertifikat konnte nicht erzeugt werden ({exc}). "
            "Ohne HTTPS lehnt der Browser die Lagesensoren ab; es wird nicht "
            "still auf HTTP zurückgefallen. Manuell erzeugen (falls openssl "
            "vorhanden ist) und phone.crt/phone.key in denselben Ordner legen: "
            "openssl req -x509 -newkey rsa:2048 -nodes -keyout phone.key "
            "-out phone.crt -days 825 "
            f"-subj \"/CN={ip_text}\" -addext \"subjectAltName=IP:{ip_text}\"") from exc
    directory = os.path.dirname(os.path.abspath(key_path))
    os.makedirs(directory, exist_ok=True)
    # Von Anfang an 0600 und erst fertig unter dem richtigen Namen (Windows kennt 0600 nicht, dort schützt das Nutzerverzeichnis).
    tmp = f"{key_path}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(key_pem)
        os.replace(tmp, key_path)
    except BaseException:
        os.unlink(tmp)
        raise
    with open(cert_path, "w", encoding="utf-8") as fh:
        fh.write(cert_pem)
    return cert_path, key_path
