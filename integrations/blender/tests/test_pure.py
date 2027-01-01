"""Tests für die reine Logik (ohne ``bpy``).

Start: ``python -m unittest discover -s tests -v`` aus
``integrations/blender/``. Kein Blender nötig; der Medien-Fake
läuft auf Loopback.
"""

import base64
import os
import socket
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "llmrouter_blender"))

from llmrouter_blender import cammath, protocol as P, validation as V  # noqa: E402
from llmrouter_blender import scene_plan  # noqa: E402
from llmrouter_blender.media_client import MediaClient, MediaError, build_generation_payload, decide_cost, pick_model  # noqa: E402
from llmrouter_blender.mcp_server import MCPServer, handle_rpc  # noqa: E402
from fake_server import FakeMediaServer  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ExrTypes(unittest.TestCase):
    """Ganzzahl-Kanäle (UINT) haben im EXR-Format 4 Bytes."""

    def test_uint_channel_next_to_float(self):
        import struct
        import tempfile

        from llmrouter_blender import exr_read

        def attr(name, kind, raw):
            return name.encode() + b"\0" + kind.encode() + b"\0" + struct.pack("<I", len(raw)) + raw

        def channel(name, kind):
            return name.encode() + b"\0" + struct.pack("<iiii", kind, 0, 1, 1)

        head = struct.pack("<II", 20000630, 2 | 0x1000)
        head += attr("channels", "chlist", channel("Id", 0) + channel("Z", 2) + b"\0")
        head += attr("chunkCount", "int", struct.pack("<i", 1))
        head += attr("compression", "compression", b"\0")
        head += attr("dataWindow", "box2i", struct.pack("<4i", 0, 0, 1, 0))
        head += attr("name", "string", b"teil") + b"\0" + b"\0"
        pixels = struct.pack("<2I", 70000, 5) + struct.pack("<2f", 1.5, 2.5)
        chunk = struct.pack("<iiI", 0, 0, len(pixels)) + pixels
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.exr")
            with open(path, "wb") as fh:
                fh.write(head + struct.pack("<Q", len(head) + 8) + chunk)
            planes, width, height = exr_read.read_parts(path)["teil"]
        self.assertEqual((width, height), (2, 1))
        self.assertEqual(planes["Id"], [70000.0, 5.0])
        self.assertEqual(planes["Z"], [1.5, 2.5])


class CammathTests(unittest.TestCase):
    def test_look_at_straight_ahead(self):
        e = cammath.look_at_euler_xyz((0, -5, 1), (0, 0, 1))
        self.assertAlmostEqual(e[0], 0.0, places=5)
        self.assertAlmostEqual(e[1], 0.0, places=5)
        self.assertAlmostEqual(e[2], 0.0, places=5)

    def test_look_at_right_and_up(self):
        e = cammath.look_at_euler_xyz((0, 0, 0), (5, 0, 0))
        self.assertAlmostEqual(e[2], 90.0, places=4)
        e2 = cammath.look_at_euler_xyz((0, 0, 0), (0, 0, 5))
        self.assertAlmostEqual(e2[0], -90.0, places=4)

    def test_look_at_same_point_rejected(self):
        with self.assertRaises(ValueError):
            cammath.look_at_euler_xyz((1, 1, 1), (1, 1, 1))

    def test_euler_matrix_identity_and_translation(self):
        m = cammath.euler_xyz_to_matrix4((0, 0, 0))
        self.assertEqual(cammath.matrix4_apply(m, (1, 2, 3)), (1.0, 2.0, 3.0))
        w = cammath.matrix_world((10, 20, 30), (0, 0, 0))
        self.assertEqual(cammath.matrix4_apply(w, (0, 0, 0)), (10.0, 20.0, 30.0))

    def test_smooth_angle_wraps_short_way(self):
        v = cammath.smooth_angle_deg(350.0, 10.0, 0.5)
        self.assertAlmostEqual(v, 360.0, places=6)
        v2 = cammath.smooth_angle_deg(10.0, 350.0, 0.5)
        self.assertAlmostEqual(v2, 0.0, places=6)

    def test_angle_smoother_converges(self):
        s = cammath.AngleSmoother(alpha=0.5)
        s.push((0.0, 0.0, 0.0))
        out = s.push((10.0, 20.0, 30.0))
        self.assertEqual(out, (5.0, 10.0, 15.0))

    def test_device_mapping_with_base(self):
        e = cammath.device_to_camera_euler(90.0, 10.0, -12.0, base_euler_xyz=(80.0, 0.0, 0.0))
        self.assertEqual(e, (90.0, -12.0, -90.0))

    def test_pad_path_smooth(self):
        self.assertAlmostEqual(cammath.pad_path("f", 5, 1, 9), 5.0, places=6)
        self.assertLess(cammath.pad_path("f", 3, 1, 9), 3.0)

    def test_vec3_rejects_junk(self):
        with self.assertRaises(ValueError):
            cammath.vec3("x", (1, 2))
        with self.assertRaises(ValueError):
            cammath.vec3("x", (1, 2, float("nan")))


class ValidationTests(unittest.TestCase):
    def test_safe_rel_path_ok(self):
        self.assertEqual(V.safe_rel_path("p", "a/b/c.glb", (".glb",)), "a/b/c.glb")
        self.assertEqual(V.safe_rel_path("p", "./a\\b.glb", (".glb",)), "a/b.glb")

    def test_safe_rel_path_rejects_escape(self):
        for bad in ("../x.glb", "/abs/x.glb", "a/../../x.glb", "C:/x.glb"):
            with self.assertRaises(V.ValidationError, msg=bad):
                V.safe_rel_path("p", bad, (".glb",))

    def test_safe_rel_path_suffix(self):
        with self.assertRaises(V.ValidationError):
            V.safe_rel_path("p", "film.txt", (".mp4",))

    def test_host_loopback(self):
        self.assertTrue(V.host_is_loopback("127.0.0.1:8765"))
        self.assertTrue(V.host_is_loopback("localhost"))
        self.assertTrue(V.host_is_loopback("[::1]:8765"))
        self.assertFalse(V.host_is_loopback("evil.example:8765"))
        self.assertFalse(V.host_is_loopback("192.168.1.5:8765"))
        self.assertFalse(V.host_is_loopback("127.0.0.1:8765@evil.com"))
        self.assertFalse(V.host_is_loopback("[::1].evil.com"))
        self.assertFalse(V.host_is_loopback(""))

    def test_symlink_does_not_leave_project(self):
        import tempfile
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            os.symlink(outside, os.path.join(base, "raus"))
            with self.assertRaises(V.ValidationError):
                V.resolve_under(base, "raus/x.glb")
            self.assertEqual(V.resolve_under(base, "neu/x.glb"),
                             os.path.join(os.path.realpath(base), "neu", "x.glb"))

    def test_phone_host_and_origin(self):
        for ok in ("192.168.1.5:8443", "[fe80::1]:8443", "localhost"):
            self.assertTrue(V.host_is_ip_or_local(ok), ok)
        for bad in ("evil.example:8443", "", None, "1.2.3.4.evil.com", "999.1.1.1"):
            self.assertFalse(V.host_is_ip_or_local(bad), bad)
        self.assertTrue(V.origin_matches_host("https://192.168.1.5:8443", "192.168.1.5:8443"))
        self.assertTrue(V.origin_matches_host(None, "192.168.1.5:8443"))
        self.assertFalse(V.origin_matches_host("https://evil.example", "192.168.1.5:8443"))
        self.assertFalse(V.origin_matches_host("https://192.168.1.5:9999", "192.168.1.5:8443"))

    def test_origin_local(self):
        self.assertTrue(V.origin_is_local(None))
        self.assertTrue(V.origin_is_local(""))
        self.assertTrue(V.origin_is_local("http://127.0.0.1:8765"))
        self.assertTrue(V.origin_is_local("https://localhost"))
        self.assertFalse(V.origin_is_local("https://evil.example"))
        self.assertFalse(V.origin_is_local("http://192.168.1.9"))

    def test_token_compare(self):
        self.assertTrue(V.token_matches("abc", "abc"))
        self.assertFalse(V.token_matches("abc", "abd"))
        self.assertFalse(V.token_matches("", "x"))

    def test_opt_int_rejects_bool_and_fraction(self):
        with self.assertRaises(V.ValidationError):
            V.opt_int("n", True)
        with self.assertRaises(V.ValidationError):
            V.opt_int("n", 1.5)
        self.assertEqual(V.opt_int("n", 3.0), 3)


class ProtocolTests(unittest.TestCase):
    def test_tool_list_shape(self):
        names = [t["name"] for t in P.tool_definitions()]
        self.assertEqual(set(names), set(P.TOOL_NAMES))
        for t in P.tool_definitions():
            self.assertIn("inputSchema", t)

    def test_camera_move_validation(self):
        ok = P.validate_camera_move({"kind": "dolly", "start": [0, -5, 1],
                                     "end": [0, 0, 1], "frame_start": 1, "frame_end": 48})
        self.assertEqual(ok["kind"], "dolly")
        with self.assertRaises(V.ValidationError):
            P.validate_camera_move({"kind": "dolly", "start": [0, 0, 0]})  # end fehlt
        with self.assertRaises(V.ValidationError):
            P.validate_camera_move({"kind": "zoom", "frame_start": 1, "frame_end": 2})
        with self.assertRaises(V.ValidationError):
            P.validate_camera_move({"kind": "orbit", "frame_start": 1, "frame_end": 2,
                                    "radius": 0})

    def test_block_scene_validation(self):
        ok = P.validate_block_scene({"description": "Turm", "items": [{"name": "A"}]})
        self.assertEqual(ok["collection"], "Blocking")
        with self.assertRaises(V.ValidationError):
            P.validate_block_scene({"items": "kein-array"})

    def test_import_glb_path_rules(self):
        ok = P.validate_import_glb({"path": "assets/haus.glb"})
        self.assertEqual(ok["path"], "assets/haus.glb")
        with self.assertRaises(V.ValidationError):
            P.validate_import_glb({"path": "../haus.glb"})
        with self.assertRaises(V.ValidationError):
            P.validate_import_glb({"path": "haus.png"})

    def test_generate_media_validation(self):
        ok = P.validate_generate_media({"kind": "3d", "prompt": "Haus"})
        self.assertEqual(ok["kind"], "3d")
        self.assertEqual(ok["params"], {})
        ok2 = P.validate_generate_media({"kind": "video", "prompt": "Meer", "mode": "image-to-video",
                                         "inputs": [{"role": "start_frame", "url": "file_x"}],
                                         "input_image": "ansicht.png", "n": 2})
        self.assertEqual(ok2["inputs"][0]["role"], "start_frame")
        self.assertEqual(ok2["n"], 2)
        with self.assertRaises(V.ValidationError):
            P.validate_generate_media({"kind": "3d", "prompt": "  "})
        with self.assertRaises(V.ValidationError):
            P.validate_generate_media({"kind": "3d", "prompt": "x", "extra": 1})


class ScenePlanTests(unittest.TestCase):
    def test_from_description_shapes_and_positions(self):
        items = scene_plan.parse_description(
            "Ein Würfel links; eine Kugel rechts; ein Zylinder in der Mitte")
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0]["shape"], "CUBE")
        self.assertLess(items[0]["location"][0], 0)
        self.assertEqual(items[1]["shape"], "SPHERE")
        self.assertGreater(items[1]["location"][0], 0)
        self.assertEqual(items[2]["shape"], "CYLINDER")

    def test_items_override(self):
        items = scene_plan.parse_description("", items=[
            {"name": "Turm", "shape": "cylinder", "location": [1, 2, 3], "scale": 2}])
        self.assertEqual(items[0]["shape"], "CYLINDER")
        self.assertEqual(items[0]["scale"], (2.0, 2.0, 2.0))

    def test_empty_description(self):
        self.assertEqual(scene_plan.parse_description(""), [])


class MediaClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = FakeMediaServer(port=free_port(), polls_to_complete=3)
        cls.fake.start()

    @classmethod
    def tearDownClass(cls):
        cls.fake.stop()

    def client(self):
        return MediaClient(self.fake.base_url, "test-token", timeout=10)

    def test_models_and_single(self):
        models = self.client().list_models()
        self.assertEqual(len(models), 4)
        one = self.client().get_model("fake", "image-1")
        self.assertEqual(one["capabilities"][0]["kind"], "image")
        self.assertIn("endpoints", one)
        # pick_model liest die Art aus capabilities[].kind.
        _m, mid = pick_model(models, "video")
        self.assertEqual(mid, "fake/video-1")
        _m3, mid3 = pick_model(models, "3d")
        self.assertEqual(mid3, "fake/model3d-1")
        with self.assertRaises(MediaError) as ctx:
            self.client().get_model("fake", "gibtsnicht")
        self.assertEqual(ctx.exception.status, 404)

    def test_estimate(self):
        est = self.client().estimate(build_generation_payload("fake/image-1", "Katze", kind="image"))
        self.assertEqual(est["estimated_cost"], 0.10)
        self.assertEqual(est["currency"], "USD")
        self.assertEqual(est["provider"], "fake-anbieter")

    def test_submit_poll_content_and_idempotency(self):
        c = self.client()
        payload = build_generation_payload("fake/image-1", "Katze", kind="image", aspect_ratio="16:9")
        job = c.submit_generation(payload, idempotency_key="k1")
        again = c.submit_generation(payload, idempotency_key="k1")
        self.assertEqual(job["id"], again["id"])
        done = c.wait_for(job["id"], poll_interval=0.05)
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["usage"]["cost"], 0.10)
        self.assertTrue(done["content_urls"][0].endswith("/content/0"))
        data = c.content(job["id"], 0)
        self.assertTrue(data.startswith(b"\x89PNG"))

    def test_cancel_path(self):
        c = self.client()
        job = c.submit_generation(build_generation_payload("fake/video-1", "Meer", kind="video"))
        c.cancel_generation(job["id"])
        final = c.generation(job["id"])
        self.assertEqual(final["status"], "canceled")

    def test_fake_rejects_invented_fields(self):
        # Die alte erfundene Form muss der Fake mit 400 ablehnen.
        with self.assertRaises(MediaError) as ctx:
            self.client().submit_generation({"kind": "image", "prompt": "x", "parameters": {}, "images": []})
        self.assertEqual(ctx.exception.status, 400)

    def test_upload_roundtrip_as_input(self):
        c = self.client()
        fid = c.upload_file(b"\x89PNG-fake", "ansicht.png")
        self.assertTrue(fid.startswith("file_"))
        job = c.submit_generation(build_generation_payload(
            "fake/video-1", "Bewege dich", kind="video",
            inputs=[("start_frame", fid)]))
        self.assertEqual(job["status"], "queued")
        done = c.wait_for(job["id"], poll_interval=0.05)
        self.assertEqual(done["status"], "completed")

    def test_unknown_job_404(self):
        with self.assertRaises(MediaError) as ctx:
            self.client().generation("unbekannt123")
        self.assertEqual(ctx.exception.status, 404)

    def test_local_cancel_event(self):
        c = self.client()
        # Langsamer Fake: Job bleibt lange in Arbeit, der Abbruch gewinnt.
        self.fake.polls_to_complete = 10_000
        try:
            job = c.submit_generation(build_generation_payload("fake/image-1", "Baum", kind="image"))
            c.reset_cancel()

            def stop():
                time.sleep(0.15)
                c.cancel()

            t = threading.Thread(target=stop)
            t.start()
            with self.assertRaises(MediaError):
                c.wait_for(job["id"], poll_interval=0.05)
            t.join(timeout=5)
            # Der Server hat den Abbruch erhalten.
            self.assertEqual(c.generation(job["id"])["status"], "canceled")
        finally:
            self.fake.polls_to_complete = 3


class CostGateAndHttpTests(unittest.TestCase):
    def test_decide_cost_confirm_and_limit(self):
        self.assertEqual(decide_cost(0.5, True, 0.0, 0.0)[0], "confirm")
        self.assertEqual(decide_cost(0.5, False, 0.0, 0.0)[0], "ok")
        self.assertEqual(decide_cost(0.5, True, 0.0, 10.0)[0], "ok")
        self.assertEqual(decide_cost(0.5, True, 9.8, 10.0)[0], "deny")

    def test_http_key_only_loopback(self):
        with self.assertRaises(ValueError):
            MediaClient("http://router.example", "test-token")
        c = MediaClient("http://router.example", "test-token", allow_insecure_http=True)
        self.assertIn("router.example", c.base_url)
        MediaClient("http://127.0.0.1:8080", "test-token")  # Loopback ok
        MediaClient("https://router.example", "test-token")

    def test_redirect_not_followed(self):
        import http.server as hs

        class H(hs.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/geklaut")
                self.end_headers()

        srv = hs.ThreadingHTTPServer(("127.0.0.1", 0), H)
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = MediaClient(f"http://127.0.0.1:{srv.server_address[1]}", "test-token", timeout=5)
            with self.assertRaises(MediaError) as ctx:
                c.list_models()
            self.assertEqual(ctx.exception.status, 302)
        finally:
            srv.shutdown()


class McpRpcTests(unittest.TestCase):
    def test_initialize_and_tools(self):
        status, ans = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                                 lambda t, a: {})
        self.assertEqual(status, 200)
        self.assertEqual(ans["result"]["serverInfo"]["name"], "llmrouter-blender")
        status, ans = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                                 lambda t, a: {})
        self.assertEqual(len(ans["result"]["tools"]), len(P.TOOL_NAMES))

    def test_tools_call_dispatch_and_validation_error(self):
        seen = {}

        def dispatch(tool, args):
            seen[tool] = args
            return {"ok": True}

        status, ans = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                  "params": {"name": "import_glb",
                                             "arguments": {"path": "a/b.glb"}}}, dispatch)
        self.assertEqual(status, 200)
        self.assertFalse(ans["result"]["isError"])
        self.assertIn("import_glb", seen)
        status, ans = handle_rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                  "params": {"name": "import_glb",
                                             "arguments": {"path": "../b.glb"}}}, dispatch)
        self.assertTrue(ans["result"]["isError"])

    def test_notification_no_answer(self):
        status, ans = handle_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"},
                                 lambda t, a: {})
        self.assertEqual(status, 202)
        self.assertIsNone(ans)

    def test_unknown_tool(self):
        status, ans = handle_rpc({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                  "params": {"name": "rm_rf", "arguments": {}}},
                                 lambda t, a: {})
        self.assertTrue(ans["result"]["isError"])


class McpHttpTests(unittest.TestCase):
    """End-to-end über HTTP: Token, Host, Origin und Queue-Weitergabe."""

    @classmethod
    def setUpClass(cls):
        cls.server = MCPServer(port=free_port(), token="test-token")
        cls.server.start()
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def _post(self, payload, token="test-token", host=None, origin=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json", "Connection": "close"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if host:
            headers["Host"] = host
        if origin:
            headers["Origin"] = origin
        conn.request("POST", "/mcp", body=str(payload).encode() if isinstance(payload, str) else _json(payload), headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_wrong_token_401(self):
        status, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "ping"}, token="falsch")
        self.assertEqual(status, 401)

    def test_bad_host_403(self):
        status, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               host="evil.example")
        self.assertEqual(status, 403)

    def test_bad_origin_403(self):
        status, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               origin="https://evil.example")
        self.assertEqual(status, 403)

    def test_tools_call_roundtrip_through_queue(self):
        result_box = {}

        def consumer():
            tool, args, fut = self.server.queue.get(timeout=10)
            result_box["tool"] = tool
            result_box["args"] = args
            fut.set_result({"echo": args, "ok": True})

        t = threading.Thread(target=consumer)
        t.start()
        status, body = self._post({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                   "params": {"name": "scene_info", "arguments": {}}})
        t.join(timeout=10)
        self.assertEqual(status, 200)
        self.assertEqual(result_box["tool"], "scene_info")
        self.assertIn(b"structuredContent", body)


class PhoneAndQrTests(unittest.TestCase):
    def test_ws_accept_key_known_vector(self):
        from llmrouter_blender.phone_server import ws_accept_key
        # RFC-6455-Beispiel aus der Spezifikation.
        self.assertEqual(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                         "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_ws_frame_roundtrip(self):
        from llmrouter_blender.phone_server import decode_ws_frame, encode_ws_text
        # Client-Frame (maskiert) selbst bauen.
        payload = b'{"alpha":1}'
        mask = b"\x01\x02\x03\x04"
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frame = bytes([0x81, 0x80 | len(payload)]) + mask + masked
        opcode, got = decode_ws_frame(frame)
        self.assertEqual(opcode, 1)
        self.assertEqual(got, payload)
        self.assertIsNone(decode_ws_frame(b"\x81"))
        # Unmaskierter Client-Frame wird abgelehnt (Verbindung schliessen statt lesen).
        self.assertIsNone(decode_ws_frame(bytes([0x81, 0x02]) + b"hi"))
        # Server-Frame (unmaskiert) wird vom Client-seitigen Decoder abgelehnt;
        # die Laenge kennt frame_total_len nur fuer maskierte Client-Frames.
        self.assertIsNone(decode_ws_frame(encode_ws_text("Hallo")))

    def test_parse_sample_rejects_junk(self):
        from llmrouter_blender.phone_server import parse_sample
        self.assertEqual(parse_sample({"alpha": 1, "beta": 2, "gamma": 3}), (1.0, 2.0, 3.0))
        with self.assertRaises(V.ValidationError):
            parse_sample({"alpha": "x", "beta": 2, "gamma": 3})

    def test_qr_matrix_and_pbm(self):
        from llmrouter_blender import qr
        m = qr.make_matrix("https://192.168.1.20:8443/?t=test-token-1234567890")
        size = len(m)
        self.assertTrue(21 <= size <= 41)
        # Finder-Muster in drei Ecken (7x7, Rand dunkel).
        def finder_dark(x0, y0):
            return m[y0][x0] and m[y0][x0 + 6] and m[y0 + 6][x0] and m[y0 + 6][x0 + 6] \
                and not m[y0 + 1][x0 + 1]
        self.assertTrue(finder_dark(0, 0))
        self.assertTrue(finder_dark(size - 7, 0))
        self.assertTrue(finder_dark(0, size - 7))
        pbm = qr.to_pbm(m)
        self.assertTrue(pbm.startswith("P1\n"))
        with self.assertRaises(ValueError):
            qr.make_matrix("x" * 200)

    def test_phone_key_is_private_from_the_start(self):
        import stat
        import tempfile
        from llmrouter_blender import phone_cert
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "phone.key")
            with open(key, "w") as fh:
                fh.write("alt")
            os.chmod(key, 0o644)
            phone_cert.ensure_phone_cert(os.path.join(d, "phone.crt"), key, "127.0.0.1")
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
            self.assertEqual(sorted(os.listdir(d)), ["phone.crt", "phone.key"])

    def test_phone_limits_guesses_and_foreign_pages(self):
        import http.client
        from llmrouter_blender.phone_server import MAX_TOKEN_FAILS, PhoneServer
        server = PhoneServer(host="127.0.0.1", port=free_port(), ttl_seconds=30)
        server.start()

        def get(path, **headers):
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            conn.request("GET", path, headers=headers)
            status = conn.getresponse().status
            conn.close()
            return status
        try:
            self.assertEqual(get(f"/ws?t={server.token}", Origin="https://evil.example"), 403)
            self.assertEqual(get(f"/?t={server.token}", Host="evil.example"), 403)
            self.assertEqual(get(f"/?t={server.token}"), 200)
            for _ in range(MAX_TOKEN_FAILS):
                self.assertEqual(get("/ws?t=falsch"), 403)
            self.assertEqual(get(f"/?t={server.token}"), 429)
        finally:
            server.stop()

    def test_mcp_get_needs_token(self):
        import http.client
        server = MCPServer(port=free_port(), token="test-token")
        server.start()

        def get(**headers):
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            conn.request("GET", "/mcp", headers=headers)
            status = conn.getresponse().status
            conn.close()
            return status
        try:
            self.assertEqual(get(), 401)
            self.assertEqual(get(Origin="https://evil.example"), 403)
            self.assertEqual(get(Authorization="Bearer test-token"), 200)
        finally:
            server.stop()

    def test_phone_token_consumed_after_ws(self):
        import http.client
        from llmrouter_blender.phone_server import PhoneServer
        server = PhoneServer(host="127.0.0.1", port=free_port(), ttl_seconds=30)
        server.start()
        try:
            # Token direkt verbrauchen (erste WS-Verbindung simulieren).
            server._token_consumed = True
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            conn.request("GET", f"/?t={server.token}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 403)
            conn.close()
        finally:
            server.stop()

    def test_phone_server_token_and_sample_queue(self):
        import http.client
        import json as _json
        from llmrouter_blender.phone_server import PhoneServer, decode_ws_frame
        server = PhoneServer(host="127.0.0.1", port=free_port(), ttl_seconds=30)
        server.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            conn.request("GET", "/?t=falsch")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 403)
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            conn.request("GET", f"/?t={server.token}")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 200)
            self.assertIn(b"DeviceOrientationEvent", body)
            self.assertIn("content-security-policy", {k.lower(): v for k, v in resp.getheaders()})
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            conn.close()
            # Zweites Gerät wird abgewiesen (nur eines aktiv).
            used = {"v": False}
            server._used = True  # simuliert aktives Gerät
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            headers = {"Connection": "Upgrade", "Upgrade": "websocket",
                       "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
                       "Sec-WebSocket-Version": "13"}
            conn.request("GET", f"/ws?t={server.token}", headers=headers)
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 409)
            conn.close()
        finally:
            server.stop()


def _json(obj):
    import json as _j
    return _j.dumps(obj).encode("utf-8")


if __name__ == "__main__":
    unittest.main(verbosity=2)
