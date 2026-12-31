"""Handy-Kamera-Server (LAN, HTTPS) — Netzschicht ohne ``bpy``.

Ablauf: Der Nutzer startet das Tracking per Knopfdruck in Blender.
Dieser Server erzeugt ein Einmal-Token, ein selbst-signiertes
Zertifikat (Anleitung steht in der README: Browser verlangen für
``DeviceOrientation`` einen sicheren Kontext) und eine URL mit
Token. Die Seite auf dem Handy liest ``deviceorientation`` und
schickt Winkel über WebSocket (RFC 6455, hier handgerollt — keine
Fremdbibliothek). Gültig ist nur ein Gerät, nur für ein Zeitlimit;
danach schließt der Server von sich aus. Die eigentliche
Kamera-Anwendung läuft im Haupt-Thread (``main.py`` bekommt die
Samples über eine Queue).
"""

import base64
import hashlib
import json
import queue
import secrets
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from . import cammath
    from . import validation as V
except Exception:  # pragma: no cover
    import cammath  # type: ignore
    import validation as V  # type: ignore

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_TOKEN_FAILS = 10  # falsche Tokens je Adresse und Minute
MAX_WS_FRAME = 65536


def ws_accept_key(client_key):
    """Sec-WebSocket-Accept aus dem Client-Schlüssel (RFC 6455)."""
    digest = hashlib.sha1((client_key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_text(text):
    """Text-Frame (Server -> Client, unmaskiert)."""
    payload = text.encode("utf-8")
    n = len(payload)
    if n < 126:
        header = bytes([0x81, n])
    elif n < 65536:
        header = bytes([0x81, 126]) + struct.pack("!H", n)
    else:
        header = bytes([0x81, 127]) + struct.pack("!Q", n)
    return header + payload


def decode_ws_frame(data):
    """Ein Client-Frame dekodieren -> (opcode, payload_bytes) oder None."""
    if len(data) < 2:
        return None
    opcode = data[0] & 0x0F
    masked = bool(data[1] & 0x80)
    length = data[1] & 0x7F
    offset = 2
    if length == 126:
        if len(data) < 4:
            return None
        length = struct.unpack("!H", data[2:4])[0]
        offset = 4
    elif length == 127:
        if len(data) < 10:
            return None
        length = struct.unpack("!Q", data[2:10])[0]
        offset = 10
    if length > MAX_WS_FRAME:
        return None
    if not masked:
        # RFC 6455: Client→Server-Frames sind maskiert; unmaskiert = Protokollfehler.
        return None
    mask = b""
    if masked:
        if len(data) < offset + 4:
            return None
        mask = data[offset:offset + 4]
        offset += 4
    if len(data) < offset + length:
        return None
    payload = bytearray(data[offset:offset + length])
    if masked:
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)


def frame_total_len(data):
    """Gesamtlänge des ersten Frames, oder None wenn noch zu kurz/ungültig.

    Der Handler schließt die Verbindung, sobald ein Header mehr als
    MAX_WS_FRAME ankündigt oder unmaskiert ist — der Puffer wächst nie
    über eine Frame-Grenze hinaus.
    """
    if len(data) < 2:
        return None
    if not (data[1] & 0x80):
        return -1  # unmaskiert -> schliessen
    length = data[1] & 0x7F
    offset = 2
    if length == 126:
        if len(data) < 4:
            return None
        length = struct.unpack("!H", data[2:4])[0]
        offset = 4
    elif length == 127:
        if len(data) < 10:
            return None
        length = struct.unpack("!Q", data[2:10])[0]
        offset = 10
    if length > MAX_WS_FRAME:
        return -1
    return offset + 4 + length


def parse_sample(obj):
    """Prüft ein Handy-Sample und gibt (alpha, beta, gamma) zurück."""
    if not isinstance(obj, dict):
        raise V.ValidationError("Sample muss ein Objekt sein")
    a = V.opt_float("alpha", obj.get("alpha"), lo=-720.0, hi=720.0)
    b = V.opt_float("beta", obj.get("beta"), lo=-720.0, hi=720.0)
    g = V.opt_float("gamma", obj.get("gamma"), lo=-720.0, hi=720.0)
    return (a, b, g)


PHONE_PAGE = """<!doctype html>
<meta charset="utf-8">
<title>LLM Router Kamera</title>
<style>body{font-family:system-ui;margin:16px}button{font-size:20px;padding:12px 20px}</style>
<h2>Kamera-Tracking</h2>
<p id="s">Bereit. Tippe auf Start, erlaube die Bewegungssensoren und bewege das Handy.</p>
<button id="b">Start</button>
<script>
const token = new URLSearchParams(location.search).get('t') || '';
let ws = null;
const status = document.getElementById('s');
document.getElementById('b').onclick = async () => {
  if (typeof DeviceOrientationEvent !== 'undefined' &&
      typeof DeviceOrientationEvent.requestPermission === 'function') {
    try { await DeviceOrientationEvent.requestPermission(); } catch(e) {}
  }
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws?t=' + encodeURIComponent(token));
  ws.onopen = () => { status.textContent = 'Verbunden – Handy bewegen.'; };
  ws.onclose = () => { status.textContent = 'Verbindung geschlossen.'; };
  ws.onerror = () => { status.textContent = 'Fehler bei der Verbindung.'; };
  window.addEventListener('deviceorientation', (ev) => {
    if (!ws || ws.readyState !== 1) return;
    if (ev.alpha === null || ev.beta === null || ev.gamma === null) return;
    ws.send(JSON.stringify({alpha: ev.alpha, beta: ev.beta, gamma: ev.gamma}));
  });
};
</script>
"""


class PhoneServer:
    """HTTPS-Seite + WebSocket auf dem LAN; nur ein Gerät, nur befristet."""

    def __init__(self, host="0.0.0.0", port=8443, ttl_seconds=600,
                 cert_file=None, key_file=None, token=None):
        self.host = host
        self.port = int(port)
        self.ttl = float(ttl_seconds)
        self.cert_file = cert_file
        self.key_file = key_file
        self.token = token or secrets.token_urlsafe(24)
        self.samples = queue.Queue(maxsize=4096)
        self._httpd = None
        self._thread = None
        self._started_at = None
        self._used = False
        self._token_consumed = False
        self._lock = threading.Lock()
        self._fails = {}  # Adresse -> Zeitpunkte falscher Tokens
        self.error = ""

    def blocked(self, ip):
        """Zu viele falsche Tokens von dieser Adresse in der letzten Minute?"""
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._fails.get(ip, []) if now - t < 60.0]
            if recent:
                self._fails[ip] = recent
            else:
                self._fails.pop(ip, None)
            return len(recent) >= MAX_TOKEN_FAILS

    def note_fail(self, ip):
        with self._lock:
            if len(self._fails) > 1000:
                self._fails.clear()
            self._fails.setdefault(ip, []).append(time.monotonic())

    @property
    def deadline(self):
        if self._started_at is None:
            return None
        return self._started_at + self.ttl

    def expired(self):
        d = self.deadline
        return d is not None and time.monotonic() >= d

    def make_context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)
        return ctx

    def page_url(self, lan_ip):
        ip = lan_ip or "127.0.0.1"
        scheme = "https" if self.cert_file else "http"
        return f"{scheme}://{ip}:{self.port}/?t={self.token}"

    def ws_url(self, lan_ip):
        ip = lan_ip or "127.0.0.1"
        scheme = "wss" if self.cert_file else "ws"
        return f"{scheme}://{ip}:{self.port}/ws?t={self.token}"

    def start(self):
        if self._httpd is not None:
            return
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send(self, status, body, ctype="text/html; charset=utf-8"):
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; script-src 'unsafe-inline'; "
                                 "style-src 'unsafe-inline'; connect-src 'self' ws: wss:; "
                                 "base-uri 'none'; form-action 'none'")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                host = self.headers.get("Host", "")
                if not V.host_is_ip_or_local(host) or not V.origin_matches_host(self.headers.get("Origin"), host):
                    self._send(403, "Herkunft wird nicht akzeptiert.")
                    return
                if outer.blocked(self.client_address[0]):
                    self._send(429, "Zu viele falsche Versuche. Bitte eine Minute warten.")
                    return
                path = self.path.split("?")[0]
                query = self.path[len(path):]
                token = ""
                for part in query.lstrip("?").split("&"):
                    if part.startswith("t="):
                        token = part[2:]
                if path == "/ws":
                    self._handle_ws(token)
                    return
                if path in ("/", "/index.html"):
                    if outer._token_consumed:
                        self._send(403, "Token bereits verbraucht.")
                        return
                    if not V.token_matches(outer.token, token):
                        outer.note_fail(self.client_address[0])
                        self._send(403, "Token ungültig oder abgelaufen.")
                        return
                    if outer.expired():
                        self._send(410, "Zeitlimit erreicht. Bitte in Blender neu starten.")
                        return
                    self._send(200, PHONE_PAGE)
                    return
                self._send(404, "Nicht gefunden.")

            def _handle_ws(self, token):
                if outer._token_consumed:
                    self._send(403, "Token ungültig.")
                    return
                if not V.token_matches(outer.token, token):
                    outer.note_fail(self.client_address[0])
                    self._send(403, "Token ungültig.")
                    return
                with outer._lock:
                    if outer._used:
                        self._send(409, "Nur ein Handy gleichzeitig erlaubt.")
                        return
                    # Token wird mit der ersten WebSocket-Verbindung verbraucht:
                    # danach weder neue Seite noch zweites Gerät mit demselben Token.
                    outer._used = True
                    outer._token_consumed = True
                key = self.headers.get("Sec-WebSocket-Key", "")
                if not key:
                    with outer._lock:
                        outer._used = False
                        outer._token_consumed = False
                    self._send(400, "Kein WebSocket-Schlüssel.")
                    return
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", ws_accept_key(key))
                self.end_headers()
                conn = self.connection
                conn.settimeout(1.0)
                buf = b""
                try:
                    while not outer.expired():
                        try:
                            chunk = conn.recv(8192)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf += chunk
                        if len(buf) > MAX_WS_FRAME + 64:
                            break  # zu viel ohne gültigen Frame -> schliessen
                        while True:
                            total = frame_total_len(buf)
                            if total is None:
                                break
                            if total < 0:
                                return  # unmaskiert/zu gross -> Verbindung schliessen
                            parsed = decode_ws_frame(buf[:total])
                            if parsed is None:
                                break
                            opcode, payload = parsed
                            # Verbrauchte Bytes abschneiden (Frame-Länge neu bestimmen)
                            consumed = _frame_len(buf)
                            buf = buf[consumed:]
                            if opcode == 8:
                                return
                            if opcode == 9:
                                conn.sendall(bytes([0x8A, 0]) + b"")
                                continue
                            if opcode != 1:
                                continue
                            try:
                                obj = json.loads(payload.decode("utf-8"))
                                sample = parse_sample(obj)
                            except Exception:
                                continue
                            try:
                                outer.samples.put_nowait(sample)
                            except queue.Full:
                                pass
                finally:
                    try:
                        conn.sendall(encode_ws_text(
                            json.dumps({"type": "bye", "reason": "Zeitlimit oder Ende"})))
                    except Exception:
                        pass
                    with outer._lock:
                        outer._used = False

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        if self.cert_file and self.key_file:
            # Handshake je Verbindung mit Zeitgrenze (get_request), nie am
            # lauschenden Socket: eine hängende Verbindung blockiert sonst alle.
            ssl_ctx = self.make_context()
            orig_get_request = self._httpd.get_request

            def get_request_with_tls(_orig=orig_get_request, _ctx=ssl_ctx):
                sock, addr = _orig()
                sock.settimeout(5.0)
                try:
                    return _ctx.wrap_socket(sock, server_side=True), addr
                except (ssl.SSLError, OSError):
                    try:
                        sock.close()
                    except OSError:
                        pass
                    raise

            self._httpd.get_request = get_request_with_tls
        self._started_at = time.monotonic()
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True,
                                        name="llmrouter-phone")
        self._thread.start()

    def stop(self):
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        self._thread = None
        self._started_at = None


def _frame_len(data):
    if len(data) < 2:
        return len(data)
    length = data[1] & 0x7F
    offset = 2
    if length == 126:
        length = struct.unpack("!H", data[2:4])[0]
        offset = 4
    elif length == 127:
        length = struct.unpack("!Q", data[2:10])[0]
        offset = 10
    if data[1] & 0x80:
        offset += 4
    return offset + length


def primary_lan_ip():
    """Ermittelt die LAN-IP über einen UDP-Socket (ohne Senden)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.0.1", 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()
