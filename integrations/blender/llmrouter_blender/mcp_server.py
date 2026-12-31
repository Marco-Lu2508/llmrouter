"""Lokaler MCP-Server (nur 127.0.0.1) — Netzschicht ohne ``bpy``.

Streamable HTTP im vereinfachten, dokumentierten Umfang: ``POST /mcp``
nimmt JSON-RPC 2.0 (``initialize``, ``ping``, ``tools/list``,
``tools/call``). Aktionen, die Blender berühren, werden als
``(tool, args)`` in eine Queue gelegt; der Haupt-Thread in
``main.py`` führt sie aus und antwortet über einen ``Future``.
Netzwerkzugriff läuft im Hintergrund-Thread, ``bpy`` nie hier.

Sicherheit: Bind nur an 127.0.0.1, Bearer-Token Pflicht (konstanter
Vergleich), Host-Header muss Loopback sein, Origin darf nur lokal
oder leer sein. Abschaltbar über die Einstellung bzw. ``stop()``.
"""

import json
import queue
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from . import protocol as P
    from . import validation as V
except Exception:  # pragma: no cover
    import protocol as P  # type: ignore
    import validation as V  # type: ignore

MAX_BODY = 1_000_000


class JobFuture:
    def __init__(self):
        self._event = threading.Event()
        self._value = None
        self._error = None

    def set_result(self, value):
        self._value = value
        self._event.set()

    def set_error(self, exc):
        self._error = exc
        self._event.set()

    def result(self, timeout=120.0):
        if not self._event.wait(timeout):
            raise TimeoutError("Haupt-Thread hat nicht rechtzeitig geantwortet")
        if self._error is not None:
            raise self._error
        return self._value


def handle_rpc(payload, dispatch):
    """Reine JSON-RPC-Auswertung; ``dispatch(tool, args) -> dict``.

    Gibt ``(http_status, antwort_dict_oder_None)`` zurück. Notifications
    (ohne ``id``) erhalten ``None``. Fehler sind MCP-konform als
    JSON-RPC-Fehler oder Werkzeugfehler abgebildet.
    """
    if not isinstance(payload, dict):
        return 400, _rpc_error(None, -32600, "Ungültige Anfrage: Objekt erwartet")
    method = payload.get("method")
    req_id = payload.get("id", None)
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    if method is None:
        return 400, _rpc_error(req_id, -32600, "Methode fehlt")
    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return 202, None
    if method == "initialize":
        return 200, {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "protocolVersion": P.PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": P.SERVER_NAME, "version": P.SERVER_VERSION},
            },
        }
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": req_id,
                     "result": {"tools": P.tool_definitions()}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in P.TOOL_NAMES:
            return 200, {"jsonrpc": "2.0", "id": req_id,
                         "result": P.make_error(f"Unbekanntes Werkzeug: {name!r}")}
        try:
            validator = P.VALIDATORS.get(name)
            clean = validator(args) if validator else args
            result = dispatch(name, clean)
        except V.ValidationError as exc:
            return 200, {"jsonrpc": "2.0", "id": req_id, "result": P.make_error(str(exc))}
        except Exception as exc:  # Fehlertext ohne Stacktrace nach außen
            return 200, {"jsonrpc": "2.0", "id": req_id,
                         "result": P.make_error(f"{type(exc).__name__}: {exc}")}
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": P.make_result(result, name)}
    return 200, _rpc_error(req_id, -32601, f"Unbekannte Methode: {method}")


def _rpc_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def new_token():
    return secrets.token_urlsafe(32)


class MCPServer:
    """HTTP-Server auf Loopback; Aktionen laufen über ``self.queue``."""

    def __init__(self, host="127.0.0.1", port=8765, token=None, project_dir_getter=None):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("MCP-Server darf nur auf Loopback binden (127.0.0.1)")
        self.host = host
        self.port = int(port)
        self.token = token or new_token()
        self.queue = queue.Queue()
        self._httpd = None
        self._thread = None
        self.project_dir_getter = project_dir_getter or (lambda: "")

    @property
    def url(self):
        return f"http://{self.host}:{self.port}/mcp"

    def dispatch_and_wait(self, tool, args, timeout=180.0):
        """Vom HTTP-Thread aufgerufen: an Haupt-Thread übergeben, warten."""
        fut = JobFuture()
        self.queue.put((tool, args, fut))
        return fut.result(timeout=timeout)

    def start(self):
        if self._httpd is not None:
            return
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # keine Logs mit Pfaden/Tokens
                pass

            def _send(self, status, body_obj):
                body = b"" if body_obj is None else json.dumps(body_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _allowed(self):
                """Pfad, Host, Origin und Token prüfen – für jede Methode, sonst verriete GET das Add-on an fremde Seiten."""
                if not V.host_is_loopback(self.headers.get("Host", "")):
                    self._send(403, _rpc_error(None, -32600, "Host wird nicht akzeptiert"))
                    return False
                if not V.origin_is_local(self.headers.get("Origin")):
                    self._send(403, _rpc_error(None, -32600, "Origin wird nicht akzeptiert"))
                    return False
                auth = self.headers.get("Authorization", "")
                provided = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                if not V.token_matches(outer.token, provided):
                    self._send(401, _rpc_error(None, -32600, "Token fehlt oder falsch"))
                    return False
                if self.path.split("?")[0] != "/mcp":
                    self._send(404, _rpc_error(None, -32600, "Nicht gefunden"))
                    return False
                return True

            def do_GET(self):
                if self._allowed():
                    self._send(200, {"status": "ok", "server": P.SERVER_NAME})

            def do_POST(self):
                if not self._allowed():
                    return
                length = self.headers.get("Content-Length")
                try:
                    n = int(length or 0)
                except ValueError:
                    n = 0
                if n < 0 or n > MAX_BODY:
                    self._send(413, _rpc_error(None, -32600, "Anfrage zu groß"))
                    return
                raw = self.rfile.read(n) if n else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    self._send(400, _rpc_error(None, -32700, "Kein gültiges JSON"))
                    return
                status, answer = handle_rpc(payload, outer.dispatch_and_wait)
                self._send(status, answer)

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True,
                                        name="llmrouter-mcp")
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
