#!/usr/bin/env python3
"""Vertragstest: Blender-``MediaClient`` gegen die echte Rust-Binary.

Startet einen zustandsbehafteten Fake-Anbieter (fal-Formen, nur Loopback),
seedet eine frische Router-DB (Nutzer, API-Key, Anbieter, Modell, Route mit
``gen_caps``/``gen_price``) und startet ``llmrouter`` (Debug-Build) mit
leerer DB. Dann laufen Modelle, Schätzung, Start, Status, Inhalt, Abbruch
und Bild-als-Start-Frame über den echten Client.

Ohne Rust-Binary (``--binary`` oder ``LR_BINARY``) wird sauber übersprungen
(Exit 0 mit Hinweis). Keine echten Anbieter, keine Kosten.

Aufruf (Repo-Wurzel):
  cargo build --locked   (über cargo-slot.sh)
  python3 integrations/blender/scripts/contract_test.py --binary target/debug/llmrouter
"""

import base64
import hashlib
import hmac as hmac_mod
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

SECRET = "contract-test-secret-key-0123456789abcdef"
FAKE_PROVIDER_KEY = "test-key-id:test-secret"

CAPS_VIDEO = {
    "kind": "video", "modes": ["text-to-video", "image-to-video"],
    "inputs": [{"role": "start_frame", "min": 0, "max": 1,
                "formats": ["image/png", "image/jpeg"], "field": "image_url"}],
    "params": [
        {"name": "duration", "type": "enum", "values": [5, 10], "default": 5},
        {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16"], "default": "16:9"},
    ],
    "endpoint": "fal-ai/flux-tiny", "max_outputs": 4,
}


def fernet_token(secret, plaintext):
    key = base64.urlsafe_b64encode(hashlib.sha256(b"lr-enc:" + secret.encode()).digest())
    from cryptography.fernet import Fernet
    return Fernet(key).encrypt(plaintext.encode()).decode()


def hash_api_key(secret, raw):
    sign = hashlib.sha256(b"lr-sign:" + secret.encode()).digest()
    return hmac_mod.new(sign, raw.encode(), hashlib.sha256).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class FalFake:
    """fal-Queue-Formen wie in tests/genmedia.rs (nur selbst vergebene IDs)."""

    def __init__(self):
        self.jobs = {}
        self.upload = None
        self.lock = threading.Lock()

    def start(self):
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status, body, ctype="application/json"):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                elif isinstance(body, str):
                    body = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b"{}"
                try:
                    return json.loads(raw.decode()) if raw else {}
                except Exception:
                    return {}

            def do_POST(self):
                parts = [p for p in self.path.split("?")[0].split("/") if p]
                if parts == ["fal-ai", "flux-tiny"]:
                    body = self._body()
                    rid = uuid.uuid4().hex
                    with fake.lock:
                        fake.jobs[rid] = {"status": "IN_QUEUE", "prompt": body.get("prompt", "")}
                    self._send(200, {"request_id": rid, "gateway_request_id": rid})
                    return
                if parts == ["storage", "upload", "initiate"]:
                    self._body()
                    host = self.headers.get("Host", "127.0.0.1")
                    self._send(200, {"upload_url": f"http://{host}/hochladen/presigned",
                                     "file_url": f"http://{host}/file/hochgeladen.png"})
                    return
                if parts == ["v1", "models", "pricing", "estimate"]:
                    self._body()
                    self._send(200, {"currency": "USD", "status": "complete", "confidence": "exact",
                                     "cost_subtotal": "0.050000000", "cost_total": "0.050000000",
                                     "items": [{"endpoint_id": "fal-ai/flux-tiny",
                                                "cost_total": "0.050000000"}]})
                    return
                self._send(404, {"detail": "unknown"})

            def do_PUT(self):
                parts = [p for p in self.path.split("?")[0].split("/") if p]
                n = int(self.headers.get("Content-Length") or 0)
                data = self.rfile.read(n) if n else b""
                if len(parts) == 5 and parts[2] == "requests" and parts[4] == "cancel":
                    with fake.lock:
                        job = fake.jobs.get(parts[3])
                        if job is not None:
                            job["status"] = "CANCELED"
                    self._send(200, {"status": "OK"})
                    return
                with fake.lock:
                    fake.upload = data
                self._send(200, "")

            def do_GET(self):
                parts = [p for p in self.path.split("?")[0].split("/") if p]
                host = self.headers.get("Host", "127.0.0.1")
                if len(parts) == 5 and parts[2] == "requests" and parts[4] == "status":
                    rid = parts[3]
                    with fake.lock:
                        job = fake.jobs.get(rid)
                        if job is None:
                            self._send(200, {"status": "NOT_FOUND"})
                            return
                        if job["status"] == "IN_QUEUE":
                            job["status"] = "IN_PROGRESS"
                            self._send(200, {"status": "IN_PROGRESS", "request_id": rid})
                            return
                        if job["status"] == "CANCELED":
                            self._send(200, {"status": "CANCELED", "request_id": rid})
                            return
                        self._send(200, {"status": "COMPLETED", "request_id": rid,
                                         "response_url": "x"})
                        return
                if len(parts) == 4 and parts[2] == "requests":
                    rid = parts[3]
                    with fake.lock:
                        job = fake.jobs.get(rid)
                    if job is None:
                        self._send(404, {"detail": "not found"})
                        return
                    self._send(200, {"images": [{"url": f"http://{host}/file/bild.png",
                                                  "content_type": "image/png",
                                                  "file_name": "bild.png", "file_size": 128}],
                                     "seed": 7})
                    return
                if len(parts) == 5 and parts[2] == "requests" and parts[4] == "cancel":
                    self._send(200, {"status": "OK"})
                    return
                if parts == ["hochladen", "presigned"]:
                    self._send(200, "")
                    return
                if parts[:1] == ["file"]:
                    self._send(200, b"FAKE-PNG-BYTES-0123456789", "image/png")
                    return
                self._send(404, {"detail": "unknown"})

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        httpd.daemon_threads = True
        self.port = httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        return httpd


def seed_db(db_path, fake_base):
    now = time.time()
    raw_key = "sk-lr-v1-" + uuid.uuid4().hex * 2
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA foreign_keys=ON")
    cur = con.execute(
        "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,?,1,?)",
        ("contract@example.org", "x" , "user", 1, now))
    uid = cur.lastrowid
    con.execute(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        (uid, "contract", raw_key[-4:], hash_api_key(SECRET, raw_key), now))
    pid = con.execute(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) "
        "VALUES(?,?,?,?,?,?,1,?,?,?,1,?,0)",
        ("fal-contract", "fal-contract", "fal", fake_base,
         fernet_token(SECRET, FAKE_PROVIDER_KEY), "{}", now, 0.0, "local", "eu")).lastrowid
    mid = con.execute(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,?,?,?,?)",
        ("test/fal-video", "test/fal-video", "test", 1, now, "video", "text,image")).lastrowid
    mp = {"kind": "video", "api": "", "gen_caps": CAPS_VIDEO,
          "gen_price": {"amount": 0.05, "per": "request"}}
    con.execute(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) "
        "VALUES(?,?,?,0,1,0,0,?)",
        (mid, pid, "fal-ai/flux-tiny", json.dumps(mp, sort_keys=True, separators=(",", ":"))))
    con.commit()
    con.close()
    return raw_key


def main():
    binary = None
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--binary" and i + 1 < len(args):
            binary = args[i + 1]
    binary = binary or os.environ.get("LR_BINARY", "")
    if not binary or not os.path.isfile(binary):
        print("SKIP: keine Rust-Binary (target/debug/llmrouter bauen oder --binary/LR_BINARY setzen)")
        return 0

    from llmrouter_blender.media_client import MediaClient, MediaError, build_generation_payload, pick_model

    fake = FalFake()
    httpd = fake.start()
    tmp = tempfile.mkdtemp(prefix="lr-contract-")
    db_path = os.path.join(tmp, "llmrouter.db")
    gen_dir = os.path.join(tmp, "genmedia")
    os.makedirs(gen_dir, exist_ok=True)
    port = free_port()
    env = dict(os.environ)
    env.update({
        "LR_DB_PATH": db_path, "LR_SECRET_KEY": SECRET, "LR_PORT": str(port),
        "LR_BIND": "127.0.0.1", "LR_ALLOW_PRIVATE_FETCH": "1",
        "LR_GENMEDIA_DIR": gen_dir, "LR_NO_BACKGROUND": "",
    })
    proc = subprocess.Popen([os.path.abspath(binary)], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    failures = []
    try:
        # Warten, bis der Server antwortet (leere DB wird beim Start angelegt).
        deadline = time.time() + 60
        up = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                import urllib.request as u
                with u.urlopen(f"http://127.0.0.1:{port}/v1/media/models", timeout=2) as r:
                    up = r.status == 200
                break
            except Exception:
                time.sleep(0.5)
        if not up:
            out = ""
            try:
                out = proc.stdout.read(4000) if proc.stdout else ""
            except Exception:
                pass
            print(f"FAIL: Router nicht gestartet. Ausgabe: {out[:2000]}")
            return 1
        # DB wurde beim Start initialisiert; jetzt seeden (Anbieter/Modell/Key).
        api_key = seed_db(db_path, fake.base)
        client = MediaClient(f"http://127.0.0.1:{port}", api_key, timeout=30)

        def check(name, fn):
            try:
                fn()
                print(f"ok: {name}")
            except Exception as exc:
                failures.append(f"{name}: {exc}")
                print(f"FAIL: {name}: {exc}")

        def t_models():
            models = client.list_models()
            _m, mid = pick_model(models, "video")
            assert mid == "test/fal-video", f"Modellwahl: {mid} aus {[m.get('id') for m in models]}"

        def t_estimate():
            est = client.estimate(build_generation_payload("test/fal-video", "Meer", kind="video"))
            assert est["estimated_cost"] > 0, est
            assert est["currency"] == "USD", est

        def t_generate_and_content():
            job = client.submit_generation(build_generation_payload("test/fal-video", "Meer bei Nacht", kind="video"),
                                           idempotency_key="contract-1")
            done = client.wait_for(job["id"], poll_interval=0.5, max_wait=60)
            assert done["status"] == "completed", done
            assert done.get("content_urls"), done
            data = client.content(job["id"], 0)
            assert data, "leerer Inhalt"

        def t_start_frame_upload():
            fid = client.upload_file(b"\x89PNG-contractframe", "ansicht.png")
            assert fid.startswith("file_"), fid
            job = client.submit_generation(build_generation_payload(
                "test/fal-video", "Bewege dich", kind="video", mode="image-to-video",
                inputs=[("start_frame", fid)]), idempotency_key="contract-2")
            done = client.wait_for(job["id"], poll_interval=0.5, max_wait=60)
            assert done["status"] == "completed", done

        def t_cancel():
            job = client.submit_generation(build_generation_payload("test/fal-video", "Abbruch", kind="video"),
                                           idempotency_key="contract-3")
            try:
                client.cancel_generation(job["id"])
            except MediaError as exc:
                # 409 = läuft weiter (ehrlich anzeigen statt Erfolg melden)
                assert exc.status in (200, 409), exc.status
                print(f"  Hinweis: Abbruch {exc.status}: {exc}")
                return
            final = client.generation(job["id"])
            assert final["status"] in ("canceled", "completed", "in_progress", "queued"), final

        check("modelle", t_models)
        check("schaetzung", t_estimate)
        check("start/status/inhalt", t_generate_and_content)
        check("bild-als-start-frame", t_start_frame_upload)
        check("abbruch", t_cancel)
    finally:
        try:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            httpd.shutdown()
        except Exception:
            pass
    if failures:
        print("VERTRAGSTEST FEHLGESCHLAGEN:", "; ".join(failures))
        return 1
    print("VERTRAGSTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
