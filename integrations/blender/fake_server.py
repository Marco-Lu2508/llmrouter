# Fake-Server für die Medien-API (nur für Tests, nur 127.0.0.1).
#
# Bildet die echte Router-API nach (capabilities/endpoints, Schätzung mit
# estimated_cost, Erzeugung mit mode/params/inputs/n, usage.cost,
# content_urls). Unbekannte Felder werden mit 400 abgelehnt — wie der
# Vertrag, den der echte Router über seine Parameterprüfung vorgibt.
# Zustandsbehaftet: dieselbe Idempotency-Key liefert denselben Job.
# Erfundene IDs antworten 404. Keine echten Anbieter, keine Kosten.

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c63606060f80f00010401005fe5c34b"
    "0000000049454e44ae426082")
GLB_MIN = b"glTF" + (12).to_bytes(4, "little") + (2).to_bytes(4, "little")

def _caps(kind, modes, inputs=None, params=None, extra=None):
    c = {"kind": kind, "modes": modes, "inputs": inputs or [], "params": params or [],
         "aspect_ratios": [], "resolutions": [], "lengths": [], "audio": False,
         "camera": False, "draft": False, "seed": False, "max_outputs": 4}
    if extra:
        c.update(extra)
    return c

def _model(mid, name, caps, price, per="request"):
    return {"id": mid, "name": name, "description": "", "created": 1798692000,
            "architecture": {"input_modalities": ["text", "image"],
                             "output_modalities": ["image"]},
            "capabilities": [caps],
            "endpoints": [{"provider_name": "fake-anbieter", "provider_tag": "",
                           "driver": "higgsfield", "pricing": {},
                           "gen_price": {"amount": price, "per": per}}]}

MODELS = [
    _model("fake/image-1", "image-1",
           _caps("image", ["text-to-image", "image-to-image"],
                 inputs=[{"role": "reference", "min": 0, "max": 1,
                          "formats": ["image/png", "image/jpeg"], "max_bytes": 0}],
                 params=[{"name": "aspect_ratio", "type": "enum",
                          "values": ["1:1", "16:9"], "default": "16:9"}],
                 extra={"resolutions": ["512x512", "1024x1024"],
                        "aspect_ratios": ["1:1", "16:9"]}), 0.10),
    _model("fake/video-1", "video-1",
           _caps("video", ["text-to-video", "image-to-video"],
                 inputs=[{"role": "start_frame", "min": 0, "max": 1,
                          "formats": ["image/png", "image/jpeg"], "max_bytes": 0}],
                 params=[{"name": "duration", "type": "enum", "values": [5, 10], "default": 5},
                         {"name": "aspect_ratio", "type": "enum",
                          "values": ["16:9", "9:16"], "default": "16:9"}],
                 extra={"lengths": [5.0, 10.0]}), 0.50),
    _model("fake/model3d-1", "model3d-1",
           _caps("model3d", ["text-to-3d", "image-to-3d"]), 0.80),
    _model("fake/audio-1", "audio-1",
           _caps("audio", ["text-to-audio"]), 0.05),
]
PRICES = {m["id"]: m["endpoints"][0]["gen_price"]["amount"] for m in MODELS}
KINDS = {m["id"]: m["capabilities"][0]["kind"] for m in MODELS}
ALLOWED_BODY = {"model", "mode", "prompt", "negative_prompt", "params", "inputs", "n", "provider"}
UPLOAD_KINDS = {"image": PNG_1PX, "image/png": PNG_1PX}


class FakeMediaServer:
    def __init__(self, host="127.0.0.1", port=0, polls_to_complete=2):
        self.host = host
        self.port = int(port)
        self.polls_to_complete = int(polls_to_complete)
        self.jobs = {}
        self.by_key = {}
        self.requests = []  # (method, path, headers-dict)
        self.uploads = {}   # file_id -> (filename, bytes)
        self._httpd = None
        self._thread = None
        self._lock = threading.Lock()

    @property
    def base_url(self):
        return f"http://{self.host}:{self.port}"

    def start(self):
        outer = self

        def job_out(job):
            out = {k: v for k, v in job.items() if not k.startswith("_")}
            if job["status"] == "completed":
                out["content_urls"] = [f"/v1/media/generations/{job['id']}/content/0"]
                out["usage"] = {"cost": job.get("_cost", 0.1)}
                out["cost"] = job.get("_cost", 0.1)
            out["provider"] = "higgsfield"
            return out

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send(self, status, body, ctype="application/json"):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode("utf-8")
                elif isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _err(self, status, message, code="invalid_request_error"):
                self._send(status, {"error": {"message": message, "type": code, "code": code}})

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b"{}"
                try:
                    return json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    return {}

            def _check_body(self, body):
                unknown = sorted(set(body.keys()) - ALLOWED_BODY)
                if unknown:
                    self._err(400, f"Unbekannte Felder: {', '.join(unknown)}")
                    return False
                if "parameters" in body or "images" in body or "kind" in body:
                    self._err(400, "kind/parameters/images gibt es nicht (params/inputs verwenden)")
                    return False
                for inp in body.get("inputs") or []:
                    if not isinstance(inp, dict) or set(inp.keys()) - {"role", "url"}:
                        self._err(400, "inputs-Einträge brauchen genau role und url")
                        return False
                if "params" in body and not isinstance(body["params"], dict):
                    self._err(400, "params muss ein Objekt sein")
                    return False
                return True

            def do_GET(self):
                outer._note(self)
                parts = [p for p in self.path.split("?")[0].split("/") if p]
                if parts == ["v1", "media", "models"]:
                    self._send(200, {"object": "list", "data": MODELS})
                    return
                if len(parts) == 5 and parts[:3] == ["v1", "media", "models"]:
                    for m in MODELS:
                        if m["id"].split("/")[0] == parts[3] and m["id"].split("/", 1)[1] == parts[4]:
                            self._send(200, m)
                            return
                    self._send(404, {"error": {"message": "unbekanntes Modell"}})
                    return
                if parts == ["v1", "media", "generations"]:
                    # Eigene Aufträge des Routers (Liste, wie der echte Router).
                    with outer._lock:
                        jobs = sorted(outer.jobs.values(),
                                      key=lambda j: j.get("created_at", 0), reverse=True)
                        data = [job_out(j) for j in jobs]
                    self._send(200, {"object": "list", "data": data})
                    return
                if len(parts) >= 4 and parts[:3] == ["v1", "media", "generations"]:
                    job_id = parts[3]
                    with outer._lock:
                        job = outer.jobs.get(job_id)
                        if job is None:
                            self._send(404, {"error": {"message": "unbekannter Job"}})
                            return
                        if len(parts) == 4:
                            job["polls"] += 1
                            if job["status"] == "queued" and job["polls"] >= outer.polls_to_complete:
                                job["status"] = "completed"
                            elif job["status"] == "queued":
                                job["status"] = "in_progress"
                            elif job["status"] == "in_progress" and job["polls"] >= outer.polls_to_complete:
                                job["status"] = "completed"
                            self._send(200, job_out(job))
                            return
                        if len(parts) == 6 and parts[4] == "content":
                            if job["status"] != "completed":
                                self._send(409, {"error": {"message": "noch nicht fertig"}})
                                return
                            kind = job.get("_kind", "image")
                            if kind == "model3d":
                                self._send(200, GLB_MIN, "model/gltf-binary")
                            elif kind == "video":
                                self._send(200, b"FAKE-MP4", "video/mp4")
                            elif kind == "audio":
                                self._send(200, b"FAKE-AUDIO", "audio/mpeg")
                            else:
                                self._send(200, PNG_1PX, "image/png")
                            return
                    self._send(404, {"error": {"message": "unbekannt"}})
                    return
                self._send(404, {"error": {"message": "unbekannte Route"}})

            def do_POST(self):
                outer._note(self)
                parts = [p for p in self.path.split("?")[0].split("/") if p]
                if parts == ["v1", "files"]:
                    self._upload()
                    return
                body = self._body()
                if not self._check_body(body):
                    return
                if parts == ["v1", "media", "estimate"]:
                    model_id = body.get("model", "")
                    if model_id not in PRICES:
                        # Wie der echte Router: nur bekannte Modelle mit Preis.
                        self._err(404, f"Unbekanntes Modell '{model_id}'")
                        return
                    self._send(200, {"model": model_id, "estimated_cost": PRICES[model_id],
                                     "currency": "USD", "provider": "fake-anbieter",
                                     "driver": "higgsfield"})
                    return
                if parts == ["v1", "media", "generations"]:
                    key = self.headers.get("Idempotency-Key", "")
                    with outer._lock:
                        if key and key in outer.by_key:
                            self._send(200, job_out(outer.jobs[outer.by_key[key]]))
                            return
                        if not body.get("model"):
                            self._err(400, "Feld 'model' fehlt")
                            return
                        if body["model"] not in PRICES:
                            self._err(404, f"Unbekanntes Modell '{body['model']}'")
                            return
                        if not (body.get("prompt") or body.get("inputs")):
                            self._err(400, "Feld 'prompt' fehlt")
                            return
                        for inp in body.get("inputs") or []:
                            url = inp.get("url", "")
                            if url.startswith("file_") and url not in outer.uploads:
                                self._err(400, f"Eingabe '{inp.get('role')}' ist ein unbekannter Upload")
                                return
                        job_id = "gen_" + uuid.uuid4().hex[:24]
                        kind = KINDS.get(body["model"], "image")
                        job = {"id": job_id, "object": "media.generation",
                               "model": body["model"], "status": "queued",
                               "mode": body.get("mode") or "text-to-" + kind,
                               "created_at": 1798692000,
                               "polling_url": f"/v1/media/generations/{job_id}",
                               "events_url": f"/v1/media/generations/{job_id}/events",
                               "polls": 0, "_kind": kind,
                               "_cost": PRICES.get(body["model"], 0.1)}
                        outer.jobs[job_id] = job
                        if key:
                            outer.by_key[key] = job_id
                        self._send(201, job_out(job))
                        return
                if len(parts) == 5 and parts[:3] == ["v1", "media", "generations"] and parts[4] == "cancel":
                    with outer._lock:
                        job = outer.jobs.get(parts[3])
                        if job is None:
                            self._send(404, {"error": {"message": "unbekannter Job"}})
                            return
                        if str(body.get("prompt", "")).startswith("__reject_cancel__"):
                            self._err(409, "Abbrechen wurde vom Anbieter nicht bestätigt — der Auftrag läuft weiter und wird normal abgeschlossen, sobald er fertig ist", "cancel_rejected")
                            return
                        job["status"] = "canceled"
                        self._send(200, job_out(job))
                        return
                self._send(404, {"error": {"message": "unbekannte Route"}})

            def _upload(self):
                # Minimaler multipart-Empfang: file-Feld + purpose.
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                ctype = self.headers.get("Content-Type", "")
                boundary = ctype.split("boundary=", 1)[-1].strip().strip('"') if "boundary=" in ctype else ""
                fname, data = "datei", b""
                if boundary:
                    delim = ("--" + boundary).encode()
                    for part in raw.split(delim):
                        if b'name="file"' in part:
                            head, _, rest = part.partition(b"\r\n\r\n")
                            data = rest[:-2] if rest.endswith(b"\r\n") else rest
                            for line in head.decode("utf-8", "replace").split("\r\n"):
                                if "filename=" in line:
                                    fname = line.split("filename=", 1)[1].strip().strip('"')
                if not data:
                    self._err(400, "Feld 'file' fehlt (multipart/form-data)")
                    return
                fid = "file_" + uuid.uuid4().hex[:20]
                with outer._lock:
                    outer.uploads[fid] = (fname, data)
                self._send(200, {"id": fid, "object": "file", "bytes": len(data),
                                 "filename": fname, "purpose": "batch"})

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def _note(self, handler):
        with self._lock:
            self.requests.append((handler.command, handler.path,
                                  dict(handler.headers.items())))

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
