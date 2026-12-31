"""Client für die Medien-API des LLM Router — reine Logik, kein ``bpy``.

Vertrag (echte Router-API, ``POST /v1/media/generations`` usw.):

- Modelle: ``GET /v1/media/models`` → ``data[]`` mit ``id`` und
  ``capabilities[]`` (``kind``, ``modes``, ``inputs``, ``params`` …) sowie
  ``endpoints[]`` (Anbieter/Preis je Route).
- Schätzung: ``POST /v1/media/estimate`` mit ``model``, ``mode``, ``prompt``,
  ``params``, ``inputs``, ``n`` → ``estimated_cost``, ``currency``, ``provider``.
- Erzeugung: ``POST /v1/media/generations`` (gleicher Body + ``Idempotency-Key``),
  ``GET …/{id}`` mit ``status``, ``content_urls``, ``usage.cost``;
  ``POST …/{id}/cancel`` (409 heißt: läuft weiter und wird berechnet).
- Eingaben: ``inputs: [{"role": ..., "url": ...}]`` — lokale Dateien werden
  vorher über ``POST /v1/files`` (multipart) hochgeladen und als ``file_…``
  referenziert (nie als lokaler Pfad).

Sicherheit: HTTP mit anschließendem Schlüssel nur an Loopback-Hosts, außer
der Nutzer hat ``allow_insecure_http`` ausdrücklich gesetzt. Weiterleitungen
werden nicht befolgt (der Schlüssel darf nie an einen anderen Host wandern).
Zugangsdaten werden nie geloggt.
"""

import json
import mimetypes
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit

try:
    from . import validation as V
except Exception:  # pragma: no cover
    import validation as V  # type: ignore

TERMINAL = ("completed", "failed", "blocked", "canceled", "cancelled", "expired")
ACTIVE = ("queued", "in_progress", "running", "pending")

# Art (lokale UI) → Fähigkeiten-Kind der Router-API.
KIND_MAP = {"image": "image", "video": "video", "audio": "audio", "3d": "model3d", "model3d": "model3d"}
# Art → Arbeitsweise (mode), wenn der Nutzer keine vorgibt.
MODE_BY_KIND = {
    "image": "text-to-image",
    "video": "text-to-video",
    "audio": "text-to-audio",
    "model3d": "text-to-3d",
}


class MediaError(RuntimeError):
    """Fehler vom Router oder Netz; ``status`` ist der HTTP-Code (oder 0)."""

    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = int(status or 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Folgt keiner Weiterleitung: Der Schlüssel darf den Host nie wechseln."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _join(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/")


def _load_json(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise MediaError(f"Antwort ist kein gültiges JSON: {exc}")


def is_loopback_host(host):
    h = (host or "").strip().lower().strip("[]")
    return h in ("127.0.0.1", "::1", "localhost") or h.startswith("127.")


def check_base_url(base_url, allow_insecure_http=False):
    """Prüft die Router-Adresse. HTTP mit Schlüssel nur an Loopback —
    außer der Nutzer hat das ausdrücklich erlaubt (allow_insecure_http)."""
    base = (base_url or "").strip()
    if not base:
        raise ValueError("Router-Adresse fehlt (Einstellungen)")
    parts = urlsplit(base)
    if parts.scheme not in ("http", "https"):
        raise ValueError("Router-Adresse muss mit http:// oder https:// beginnen")
    if parts.scheme == "http" and not allow_insecure_http and not is_loopback_host(parts.hostname):
        raise ValueError(
            "HTTP ohne TLS an eine Nicht-Loopback-Adresse würde den API-Schlüssel "
            "im Klartext senden. Bitte https verwenden oder in den Einstellungen "
            "'HTTP mit Schlüssel erlauben' ausdrücklich aktivieren.")
    return base


def multipart_body(filename, data, content_type, purpose="batch"):
    """Baut einen multipart/form-data-Body wie ``POST /v1/files`` erwartet."""
    boundary = "llmrouter-" + uuid.uuid4().hex
    safe_name = (filename or "eingabe").replace('"', "").replace("\r", "").replace("\n", "")
    ct = content_type or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="purpose"\r\n\r\n{purpose}\r\n'
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        f"Content-Type: {ct}\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
    return head + bytes(data) + tail, f"multipart/form-data; boundary={boundary}"


def decide_cost(estimated_cost, confirm_required, spent_today, daily_limit):
    """Kosten-Gate für kostenpflichtige Starts (reine Logik).

    Gibt ``("ok", "")`` frei, ``("confirm", meldung)`` wenn der Nutzer in
    Blender bestätigen muss, oder ``("deny", meldung)`` wenn das Tageslimit
    überschritten wäre. Tageslimit (0 = aus) schlägt die Rückfrage, solange
    die Summe des Tages unter dem Limit bleibt.
    """
    est = float(estimated_cost or 0.0)
    limit = float(daily_limit or 0.0)
    spent = float(spent_today or 0.0)
    if limit > 0:
        if spent + est <= limit:
            return "ok", ""
        return "deny", (f"Tageslimit erreicht: heute {spent:.2f} USD ausgegeben, "
                        f"dieser Start kostet {est:.2f} USD (Limit {limit:.2f} USD).")
    if confirm_required:
        return "confirm", f"Kostenbestätigung nötig: {est:.2f} USD."
    return "ok", ""


class MediaClient:
    """Dünner HTTP-Client; alle Methoden sind für Hintergrund-Threads gedacht."""

    def __init__(self, base_url, api_key, timeout=120.0, opener=None,
                 allow_insecure_http=False):
        self.base_url = check_base_url(base_url, allow_insecure_http)
        self.timeout = float(timeout)
        if opener is None:
            self._opener = urllib.request.build_opener(_NoRedirect()).open
        else:
            self._opener = opener
        self._api_key = api_key or ""
        self._cancel = threading.Event()

    # -- Transport -----------------------------------------------------
    def cancel(self):
        self._cancel.set()

    def reset_cancel(self):
        self._cancel.clear()

    @property
    def cancelled(self):
        return self._cancel.is_set()

    def _request(self, method, path, body=None, extra_headers=None, raw=False):
        url = _join(self.base_url, path)
        data = None
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                payload = resp.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            raise MediaError(f"Router antwortet mit {exc.code}: {detail or exc.reason}", status=exc.code)
        except urllib.error.URLError as exc:
            raise MediaError(f"Router nicht erreichbar: {exc.reason}")
        except TimeoutError as exc:
            raise MediaError(f"Zeitüberschreitung beim Router: {exc}")
        if raw:
            return payload
        return _load_json(payload) if payload else {}

    # -- Modelle --------------------------------------------------------
    def list_models(self):
        data = self._request("GET", "/v1/media/models")
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            return data["data"]
        if isinstance(data, list):
            return data
        return []

    def list_generations(self, limit=20, status=None):
        """Eigene Aufträge des Routers (GET /v1/media/generations)."""
        path = "/v1/media/generations?limit=" + str(int(limit))
        if status:
            path += "&status=" + str(status)
        data = self._request("GET", path)
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            return data["data"]
        if isinstance(data, list):
            return data
        return []

    def get_model(self, author, name):
        author = V.opt_id("author", author)
        name = V.opt_id("name", name)
        return self._request("GET", f"/v1/media/models/{author}/{name}")

    # -- Schätzung & Erzeugung -----------------------------------------
    def estimate(self, payload):
        return self._request("POST", "/v1/media/estimate", body=payload)

    def submit_generation(self, payload, idempotency_key=None):
        key = idempotency_key or str(uuid.uuid4())
        return self._request(
            "POST", "/v1/media/generations", body=payload,
            extra_headers={"Idempotency-Key": key})

    def generation(self, job_id):
        job_id = V.opt_job_id("job_id", job_id)
        return self._request("GET", f"/v1/media/generations/{job_id}")

    def cancel_generation(self, job_id):
        """Bricht ab. 409 vom Router heißt: Abbruch nicht bestätigt –
        der Auftrag läuft weiter und wird normal berechnet."""
        job_id = V.opt_job_id("job_id", job_id)
        return self._request("POST", f"/v1/media/generations/{job_id}/cancel", body={})

    def content(self, job_id, index=0):
        job_id = V.opt_job_id("job_id", job_id)
        n = V.opt_int("index", index, lo=0, hi=10000)
        return self._request("GET", f"/v1/media/generations/{job_id}/content/{n}", raw=True)

    def upload_file(self, data, filename, content_type=None):
        """Lädt eine lokale Datei über ``POST /v1/files`` hoch und gibt die
        ``file_…``-ID zurück (für ``inputs`` der Erzeugung)."""
        body, ctype = multipart_body(filename, data, content_type)
        req = urllib.request.Request(
            _join(self.base_url, "/v1/files"), data=body, method="POST",
            headers={"Content-Type": ctype, "Accept": "application/json",
                     **({"Authorization": f"Bearer {self._api_key}"} if self._api_key else {})})
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                payload = resp.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            raise MediaError(f"Upload abgelehnt ({exc.code}): {detail}", status=exc.code)
        except urllib.error.URLError as exc:
            raise MediaError(f"Router nicht erreichbar: {exc.reason}")
        obj = _load_json(payload) if payload else {}
        fid = obj.get("id") if isinstance(obj, dict) else None
        if not fid:
            raise MediaError("Upload-Antwort ohne Datei-ID")
        return str(fid)

    def wait_for(self, job_id, on_progress=None, poll_interval=2.0, max_wait=None):
        """Pollt bis zum Endzustand; ``on_progress(job)`` bei jeder Änderung.

        Gibt das fertige Job-Objekt zurück. Bei lokalem Abbruch wird der
        Abbruch an den Router gemeldet; ein 409 dort bedeutet, dass der
        Auftrag weiterläuft und berechnet wird (Meldung im Fehlertext).
        """
        started = time.monotonic()
        last_status = None
        while True:
            if self.cancelled:
                try:
                    self.cancel_generation(job_id)
                except MediaError as exc:
                    if exc.status == 409:
                        raise MediaError(
                            "Abbruch abgelehnt: Der Auftrag läuft weiter und wird "
                            "normal berechnet.", status=409)
                    raise
                except Exception:
                    pass
                raise MediaError("Vorgang abgebrochen")
            if max_wait is not None and time.monotonic() - started > float(max_wait):
                raise MediaError("Zeitlimit beim Warten auf das Ergebnis erreicht")
            job = self.generation(job_id)
            status = str(job.get("status", "")).lower()
            if on_progress and status != last_status:
                on_progress(job)
            last_status = status
            if status in TERMINAL:
                return job
            if status not in ACTIVE and status:
                pass
            wait = min(15.0, float(poll_interval) * 1.5) if status == "queued" else float(poll_interval)
            if self._cancel.wait(wait):
                continue


def capabilities_of(model):
    """Erste capabilities-Dict eines Modells (kann leer sein)."""
    for cap in (model or {}).get("capabilities") or []:
        if isinstance(cap, dict):
            return cap
    return {}


def model_roles(model):
    """Eingabe-Rollen, die das Modell anbietet (capabilities.inputs)."""
    roles = []
    for cap in (model or {}).get("capabilities") or []:
        if isinstance(cap, dict):
            for item in cap.get("inputs") or []:
                if isinstance(item, dict) and item.get("role"):
                    roles.append(str(item["role"]))
                elif isinstance(item, str) and item:
                    roles.append(item)
    return roles


def pick_role(roles, wanted):
    """Waehlt eine passende Rolle aus der Liste oder gibt '' zurueck."""
    lower = {str(r).lower(): str(r) for r in roles or []}
    for want in wanted:
        if str(want).lower() in lower:
            return lower[str(want).lower()]
    return ""


def aspect_ratios_of(model):
    """Erlaubte Seitenverhaeltnisse aus capabilities (aspect_ratios oder params)."""
    ratios = []
    for cap in (model or {}).get("capabilities") or []:
        if not isinstance(cap, dict):
            continue
        for v in cap.get("aspect_ratios") or []:
            if v and str(v) not in ratios:
                ratios.append(str(v))
        for param in cap.get("params") or []:
            if isinstance(param, dict) and param.get("name") == "aspect_ratio":
                for v in param.get("values") or []:
                    if v is not None and str(v) not in ratios:
                        ratios.append(str(v))
    return ratios


def lengths_of(model):
    """Erlaubte Laengen (Sekunden) aus capabilities.lengths / duration-Param."""
    lengths = []
    for cap in (model or {}).get("capabilities") or []:
        if not isinstance(cap, dict):
            continue
        for v in cap.get("lengths") or []:
            try:
                lengths.append(float(v))
            except (TypeError, ValueError):
                pass
        for param in cap.get("params") or []:
            if isinstance(param, dict) and param.get("name") in ("duration", "length"):
                for v in param.get("values") or []:
                    try:
                        lengths.append(float(v))
                    except (TypeError, ValueError):
                        pass
    out = []
    for v in lengths:
        if v not in out:
            out.append(v)
    return out


def model_kind(model):
    """Art eines Modells aus ``capabilities[].kind`` (echte API-Form)."""
    for cap in model.get("capabilities") or []:
        if isinstance(cap, dict) and cap.get("kind"):
            return str(cap["kind"]).lower()
    return ""


def pick_model(models, kind, preferred=None):
    """Wählt ein Modell der gewünschten Art aus der Router-Liste.

    Die Art steht je Endpunkt in ``capabilities[].kind`` (z. B. ``model3d``);
    ``kind`` darf lokal ``3d`` heißen. Gibt ``(modell, id)`` zurück.
    """
    want = KIND_MAP.get((kind or "").lower(), (kind or "").lower())
    candidates = []
    for m in models or []:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or "")
        if not want or model_kind(m) == want:
            candidates.append((mid, m))
    if preferred:
        for mid, m in candidates:
            if mid == preferred:
                return m, mid
    if candidates:
        return candidates[0][1], candidates[0][0]
    return None, ""


def format_estimate(estimate):
    """Menschlich lesbare Kostenschätzung (``estimated_cost``/``currency``/``provider``)."""
    if not isinstance(estimate, dict):
        return "Kostenschätzung nicht verfügbar"
    amount = estimate.get("estimated_cost")
    if amount is None:
        amount = estimate.get("cost")
    currency = estimate.get("currency") or "USD"
    parts = []
    if amount is not None:
        parts.append(f"{amount} {currency}".strip())
    if estimate.get("provider"):
        parts.append(f"Anbieter {estimate['provider']}")
    if estimate.get("model"):
        parts.append(f"Modell {estimate['model']}")
    return ", ".join(parts) if parts else "Kostenschätzung gelesen"


def job_cost(job):
    """Endkosten eines Jobs: ``usage.cost`` (echte API), Fallback ``cost``."""
    if not isinstance(job, dict):
        return None
    usage = job.get("usage") if isinstance(job.get("usage"), dict) else {}
    if usage.get("cost") is not None:
        return usage["cost"]
    return job.get("cost")


def build_generation_payload(model_id, prompt, kind=None, mode=None, aspect_ratio=None,
                             params=None, inputs=None, n=1):
    """Baut den POST-Body für ``/v1/media/generations`` (echte API-Form):
    ``model``, ``mode``, ``prompt``, ``params``, ``inputs``, ``n``."""
    payload = {}
    if model_id:
        payload["model"] = model_id
    m = mode
    if not m and kind:
        m = MODE_BY_KIND.get(KIND_MAP.get(str(kind).lower(), str(kind).lower()))
    if m:
        payload["mode"] = m
    if prompt is not None:
        payload["prompt"] = prompt
    merged = dict(params or {})
    if aspect_ratio:
        merged.setdefault("aspect_ratio", aspect_ratio)
    if merged:
        payload["params"] = merged
    if inputs:
        payload["inputs"] = [{"role": r, "url": u} for (r, u) in inputs]
    if n and int(n) != 1:
        payload["n"] = int(n)
    return payload
