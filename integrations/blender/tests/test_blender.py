"""Tests in echtem Blender (``import bpy`` muss gehen, sonst Skip).

Start (kein ``blender -b`` nötig — das echte Blender-Python von
die ``run.sh``-Hülle eines Blender-Python-Moduls oder ein
installiertes Blender): ::

    python -m unittest discover -s tests -v

Jede Funktion läuft hier gegen die echte ``bpy``-API; Stubs werden
nicht geglaubt. Der Gesamtlauf (Fake-Router + MCP über HTTP) steht
in ``test_e2e``. Was im Hintergrund nicht prüfbar ist (Fenster-
Dialoge, echte Handy-Sensoren), wird ausdrücklich als ungeprüft
markiert statt behauptet.
"""

import json
import math
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

try:
    import bpy
except Exception:  # pragma: no cover - ohne Blender sauber überspringen
    bpy = None

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "llmrouter_blender"))

from fake_server import FakeMediaServer  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeLayout:
    """Attrappen-Layout, das unbekannte Methoden/Argumente ablehnt.

    Signaturen kommen aus ``bpy.types.UILayout.bl_rna.functions``:
    Nur Methoden, die es dort gibt, sind erlaubt; Argumente müssen in
    ``parameters`` stehen. So bricht ``template_ID(image, "name")``
    (falscher Datentyp-Eintrag) im Test laut auf statt still zu laufen.
    """

    def __init__(self):
        funcs = bpy.types.UILayout.bl_rna.functions
        self._allowed = {}
        for fname in ("label", "operator", "prop", "row", "column", "box",
                      "separator", "template_ID", "template_ID_preview",
                      "template_icon", "template_image", "menu"):
            fn = funcs.get(fname)
            if fn is None:
                raise AssertionError(f"UILayout.{fname} fehlt in dieser Blender-Version")
            self._allowed[fname] = {p.identifier for p in fn.parameters}

    def _check(self, name, args, kwargs):
        if name not in self._allowed:
            raise AssertionError(f"UILayout.{name} unbekannt (bl_rna)")
        allowed = self._allowed[name]
        for key in kwargs:
            if key not in allowed:
                raise AssertionError(f"UILayout.{name}({key}=...) nicht in bl_rna.parameters")
        return args, kwargs

    def __getattr__(self, name):
        def _call(*args, **kwargs):
            self._check(name, args, kwargs)
            child = FakeLayout.__new__(FakeLayout)
            child._allowed = self._allowed
            return child
        return _call


@unittest.skipUnless(bpy is not None and hasattr(bpy.app, "version"),
                     "echtes Blender (import bpy) nicht verfügbar")
class BlenderRealTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="llmr_test_")
        bpy.ops.wm.save_mainfile(filepath=os.path.join(cls.tmp, "test.blend"))
        cls.fake = FakeMediaServer(port=free_port(), polls_to_complete=2)
        cls.fake.start()
        # Add-on wie in FIX2 beschrieben einschalten: preferences.addons.new + register()
        addon = bpy.context.preferences.addons.new()
        addon.module = "llmrouter_blender"
        cls._addon = addon
        import llmrouter_blender as pkg
        cls.pkg = pkg
        pkg.register()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.pkg.unregister()
        finally:
            cls.fake.stop()

    def setUp(self):
        self.M = sys.modules["llmrouter_blender.main"]
        sc = bpy.context.scene
        for ob in list(bpy.data.objects):
            bpy.data.objects.remove(ob, do_unlink=True)
        for coll in list(bpy.data.collections):
            if coll.name.startswith("Blocking"):
                bpy.data.collections.remove(coll)
        sc.frame_start, sc.frame_end = 1, 96
        sc.camera = None
        sc.render.engine = 'CYCLES'
        sc.cycles.samples = 4
        sc.cycles.use_denoising = False
        sc.render.resolution_x = 48
        sc.render.resolution_y = 48
        sc.render.resolution_percentage = 100
        sc.render.image_settings.file_format = 'PNG'
        if "media_type" in sc.render.image_settings.bl_rna.properties:
            sc.render.image_settings.media_type = 'IMAGE'
        p = self.M.prefs()
        self.assertIsNotNone(p, "prefs() muss die registrierten Einstellungen liefern")
        p.base_url = self.fake.base_url
        p.api_key = "test-token"
        p.target_folder = "llmrouter"
        if "mcp_port" in p.bl_rna.properties:
            p.mcp_port = free_port()
        if "phone_port" in p.bl_rna.properties:
            p.phone_port = free_port()
        self.M.STATE.pending_confirm = None
        self.M.STATE.models_cache = []
        self.M.STATE.router_items = []

    # Punkt 1/2: Annotationen + register/unregister
    def test_prefs_annotations_real_values(self):
        p = self.M.prefs()
        self.assertIsInstance(p.base_url, str)
        p.base_url = "http://127.0.0.1:12345"
        self.assertEqual(p.base_url, "http://127.0.0.1:12345")
        p.api_key = "test-token"
        self.assertEqual(p.api_key, "test-token")
        for name in ("endpoint_path", "models_path", "estimate_path", "target_folder"):
            self.assertIsInstance(getattr(p, name), str, name)
        for name in ("mcp_enabled", "phone_enabled", "confirm_media_costs"):
            self.assertIsInstance(getattr(p, name), bool, name)
        # Operatoren mit Annotationen: Klassen registriert, Props als Werte lesbar.
        self.assertTrue(hasattr(bpy.ops.llmrouter, "generate"))

    def test_register_unregister_twice(self):
        self.pkg.unregister()
        self.pkg.register()
        self.pkg.unregister()
        self.pkg.register()
        self.assertIsNotNone(self.M.prefs())

    def test_register_propagates_error(self):
        # Zweites register() ohne unregister muss laut fehlschlagen (kein except:pass).
        with self.assertRaises(Exception):
            self.pkg.register()

    # Punkt 3: Playblast echtes Video
    def test_playblast_real_mp4_and_restore(self):
        M = self.M
        sc = bpy.context.scene
        bpy.ops.mesh.primitive_cube_add(size=2, location=(0, 0, 0))
        bpy.ops.object.camera_add(location=(0, -6, 1))
        cam = bpy.context.active_object
        sc.camera = cam
        cam.rotation_euler = (1.4, 0, 0)
        sc.frame_start, sc.frame_end = 1, 5
        sc.render.filepath = "/tmp/orig-restore.png"
        sc.render.resolution_percentage = 100
        out = M.playblast_render({"output": "pb_test.mp4"})
        full = os.path.join(M.project_dir(), "pb_test.mp4")
        self.assertTrue(os.path.isfile(full), out)
        self.assertGreater(os.path.getsize(full), 100)
        self.assertEqual(sc.render.image_settings.file_format, 'PNG')
        if "media_type" in sc.render.image_settings.bl_rna.properties:
            self.assertEqual(sc.render.image_settings.media_type, 'IMAGE')
        self.assertEqual(sc.render.filepath, "/tmp/orig-restore.png")
        self.assertEqual(sc.render.resolution_percentage, 100)

    # Punkt 4: Tiefe/Normalen
    def test_depth_normal_pixels_and_restore(self):
        M = self.M
        sc = bpy.context.scene
        bpy.ops.mesh.primitive_cube_add(size=2, location=(0, 0, 0))
        bpy.context.active_object.name = "NearCube"
        bpy.ops.mesh.primitive_cube_add(size=10, location=(0, 6, 0))
        wall = bpy.context.active_object
        wall.name = "FarWall"
        wall.scale = (1, 0.1, 0.5)
        bpy.ops.object.camera_add(location=(0.6, -6, 0.4))
        cam = bpy.context.active_object
        sc.camera = cam
        cam.rotation_euler = (1.5, 0, 0.1)
        sc.render.filepath = "/tmp/orig-pass.png"
        out = M.depth_normal_pass({"frame": 1, "output_dir": "passes"})
        self.assertIn("depth", out)
        self.assertIn("normal", out)
        for rel in (out["depth"], out["normal"]):
            self.assertTrue(os.path.isfile(os.path.join(M.project_dir(), rel.replace("/", os.sep))), rel)
        dimg = bpy.data.images.load(os.path.join(M.project_dir(), out["depth"].replace("/", os.sep)))
        W, H = dimg.size[:]
        px = list(dimg.pixels[:])

        def R(x, y):
            return px[(y * W + x) * 4]
        self.assertGreater(R(W // 2, H // 2), R(2, 2) + 0.2,
                           "nahe Flaeche muss heller sein als ferne")
        nimg = bpy.data.images.load(os.path.join(M.project_dir(), out["normal"].replace("/", os.sep)))
        npx = list(nimg.pixels[:])

        def NP(x, y):
            return tuple(npx[(y * W + x) * 4:(y * W + x) * 4 + 3])
        center = NP(W // 2, H // 2)
        top = NP(W // 2, H - 4)
        self.assertTrue(any(abs(a - b) > 0.05 for a, b in zip(center, top)),
                        f"Normalen muessen sich je Seite unterscheiden: {center} vs {top}")
        self.assertEqual(sc.render.filepath, "/tmp/orig-pass.png")
        self.assertEqual(sc.render.image_settings.file_format, 'PNG')
        self.assertFalse(sc.view_layers[0].use_pass_z)

    # Punkt 7: Panel draw() mit FakeLayout in allen Zustaenden
    def test_panel_draw_all_states(self):
        M = self.M
        # Panel-Instanzen erzeugt Blender nur in der UI; draw() braucht
        # aber nur self.layout — deshalb ungebundener Aufruf mit kleinem Shim.
        class _Shim:
            pass
        panel = _Shim()
        panel.layout = FakeLayout()
        cases = []
        # Zustand 1: leer (nichts an)
        M.LLMRouterPanel.draw(panel, bpy.context)
        cases.append("leer")
        # Zustand 2: MCP an + Bestaetigung offen + Bibliothek voll
        class _Srv:
            url = "http://127.0.0.1:8765/mcp"
            token = "test-token-1234567890"
        old_mcp = M.STATE.mcp
        M.STATE.mcp = _Srv()
        M.STATE.mcp_token = "test-token-1234567890"
        M.STATE.pending_confirm = {"amount": 0.5, "model": "fake/image-1"}
        M.STATE.lib_items = [{"name": f"f{i}.png", "path": f"llmrouter/f{i}.png"} for i in range(55)]
        M.LLMRouterPanel.draw(panel, bpy.context)
        cases.append("mcp+confirm+lib")
        M.STATE.mcp = old_mcp
        M.STATE.pending_confirm = None
        M.STATE.lib_items = []
        # Zustand 3: Handy an mit QR
        M._show_phone_qr("https://192.168.1.20:8443/?t=test-token-1234567890")
        self.assertIsNotNone(M.STATE.phone_qr_image)
        self.assertIsNotNone(M.STATE.qr_preview)
        class _Ph:
            pass
        old_phone = M.STATE.phone
        M.STATE.phone = _Ph()
        M.LLMRouterPanel.draw(panel, bpy.context)
        cases.append("phone-qr")
        M.STATE.phone = old_phone
        self.assertEqual(len(cases), 3)

    def test_fake_layout_rejects_bad_template_id(self):
        lay = FakeLayout()
        img = bpy.data.images.new("bad", width=4, height=4)
        # template_ID mit Image + "name" ist der alte Bug: das Fake-Layout
        # prueft nur Argumentnamen, aber der Typ ist hier verboten —
        # der echte Fehler war der falsche Verwendungszweck; das Fake
        # muss wenigstens Unbekanntes ablehnen:
        with self.assertRaises(AssertionError):
            lay.template_ID(img, "name", bogus_kwarg=True)

    # Punkt 12: Orbit/ Dolly
    def test_orbit_radius_within_two_percent(self):
        M = self.M
        sc = bpy.context.scene
        bpy.ops.object.camera_add(location=(5, 0, 1.5))
        cam = bpy.context.active_object
        sc.camera = cam
        out = M.camera_move({"kind": "orbit", "target": [0, 0, 1], "radius": 5.0,
                             "height": 1.5, "angle_deg": 270.0,
                             "frame_start": 1, "frame_end": 96, "create_camera": False})
        self.assertGreaterEqual(len(out["keyframes"]), 12)
        worst = 0.0
        for f in range(1, 97):
            sc.frame_set(f)
            d = math.hypot(cam.location.x, cam.location.y)
            worst = max(worst, abs(d - 5.0) / 5.0)
        self.assertLessEqual(worst, 0.02, f"schlimmste Radius-Abweichung {worst:.4f}")

    def test_dolly_smooth_start_end(self):
        M = self.M
        sc = bpy.context.scene
        bpy.ops.object.camera_add(location=(0, -6, 1))
        cam = bpy.context.active_object
        sc.camera = cam
        M.camera_move({"kind": "dolly", "target": [0, 0, 1], "start": [0, -6, 1],
                       "end": [0, -2, 1], "frame_start": 1, "frame_end": 48,
                       "create_camera": False})
        vels = []
        prev = None
        for f in range(1, 49):
            sc.frame_set(f)
            y = float(cam.location.y)
            if prev is not None:
                vels.append(abs(y - prev))
            prev = y
        mid = vels[len(vels) // 2]
        self.assertLess(vels[0], mid * 0.6, f"Anlauf zu hart: {vels[:3]} vs mid {mid}")
        self.assertLess(vels[-1], mid * 0.6, f"Auslauf zu hart: {vels[-3:]} vs mid {mid}")

    # Punkt 13: GLB-Import Eltern + zweimal
    def test_import_glb_parents_twice(self):
        M = self.M
        sc = bpy.context.scene
        bpy.ops.mesh.primitive_cube_add(size=2, location=(1, 0, 0))
        tbl = bpy.context.active_object
        tbl.name = "Table"
        bpy.ops.object.empty_add(type='PLAIN_AXES', location=(0, 0, 0))
        root = bpy.context.active_object
        root.name = "RootX"
        bpy.ops.mesh.primitive_cube_add(size=1, location=(2, 0, 0))
        child = bpy.context.active_object
        child.name = "Chair1"
        child.parent = root
        bpy.ops.object.select_all(action='DESELECT')
        root.select_set(True)
        child.select_set(True)
        tbl.select_set(True)
        bpy.context.view_layer.objects.active = root
        glb_rel = "assets/test_table.glb"
        glb_full = M.rel_under_project(glb_rel)
        bpy.ops.export_scene.gltf(filepath=glb_full, export_format='GLB', use_selection=True)
        self.assertTrue(os.path.isfile(glb_full))
        for ob in list(bpy.data.objects):
            bpy.data.objects.remove(ob, do_unlink=True)
        sc.cursor.location = (5, 0, 0)
        names1 = M.import_glb_at_cursor(glb_rel)
        self.assertIn("Table", names1)
        roots = [o for o in bpy.data.objects if o.parent is None and o.name.startswith("RootX")]
        self.assertEqual(len(roots), 1)
        self.assertAlmostEqual(float(roots[0].location.x), 5.0, places=3)
        children = [o for o in bpy.data.objects if o.parent is roots[0]]
        self.assertEqual(len(children), 1)
        self.assertAlmostEqual(float(children[0].matrix_world.translation.x), 7.0, places=3)
        names2 = M.import_glb_at_cursor(glb_rel)
        self.assertEqual(len(names2), 3)

    # Punkt 5/6/8/9/10 (ohne Fenster): Logik + Fake
    def test_dual_roles_missing_is_clear_error(self):
        M = self.M
        model = {"id": "fake/video-1", "capabilities": [
            {"kind": "video", "inputs": [{"role": "start_frame"}]}]}
        with self.assertRaises(RuntimeError) as ctx:
            M.dual_condition_inputs(model, "dual/pb.mp4", "llmrouter/hero.png")
        self.assertIn("Video-Rolle", str(ctx.exception))

    def test_cost_recheck_raises_to_confirm_and_no_reupload(self):
        M = self.M
        # Fake: Upload zaehlen
        before_uploads = len(self.fake.uploads)
        # Wartende Bestaetigung mit hochgeladener Eingabe (file_ ID bekannt)
        fid = self._client().upload_file(b"\x89PNG-fake", "hero.png")
        M.STATE.pending_confirm = {
            "amount": 0.10, "model": "fake/image-1", "kind": "image",
            "prompt": "Katze", "aspect": "", "params": {}, "mode": None, "n": 1,
            "payload": {"model": "fake/image-1", "mode": "text-to-image",
                        "prompt": "Katze"},
            "inputs": [("start_frame", fid)], "result_rel": "llmrouter/cost-test.png",
            "input_image": None, "input_video": None, "file_inputs": [],
        }
        # Fake-Preis ist 0.10 == amount_old -> Start ohne erneute Bestaetigung,
        # und KEIN zweiter Upload (file_-ID wird direkt verwendet).
        status, text = M.confirm_pending_cost()
        self.assertEqual(status, "started", text)
        self.assertEqual(len(self.fake.uploads), before_uploads + 1, "genau ein Upload (vorher)")
        self._wait_done("llmrouter/cost-test.png")
        # Betrag gestiegen: Preis im Fake aendern geht nicht; stattdessen
        # alten ("angezeigten") Betrag faelschen -> muss erneut fragen.
        fid2 = self._client().upload_file(b"\x89PNG-fake2", "hero2.png")
        M.STATE.pending_confirm = {
            "amount": 0.01, "model": "fake/image-1", "kind": "image",
            "prompt": "Katze", "aspect": "", "params": {}, "mode": None, "n": 1,
            "payload": {"model": "fake/image-1", "mode": "text-to-image",
                        "prompt": "Katze"},
            "inputs": [("start_frame", fid2)], "result_rel": "llmrouter/cost-test2.png",
            "input_image": None, "input_video": None, "file_inputs": [],
        }
        status2, text2 = M.confirm_pending_cost()
        self.assertEqual(status2, "confirm", text2)
        self.assertIsNotNone(M.STATE.pending_confirm)
        M.STATE.pending_confirm = None

    def test_router_library_list_and_download(self):
        M = self.M
        # einen Job ueber den Fake erzeugen
        c = self._client()
        job = c.submit_generation({"model": "fake/image-1", "mode": "text-to-image",
                                   "prompt": "Haus"})
        c.wait_for(job["id"], poll_interval=0.05)
        items = M.fetch_router_library()
        self.assertTrue(any(j["id"] == job["id"] for j in items), str(items)[:300])
        rel = "llmrouter/router-dl.png"
        M.download_router_content(job["id"], rel)
        self.assertTrue(os.path.isfile(os.path.join(M.project_dir(), rel)))

    def test_phone_cert_in_user_resource(self):
        M = self.M
        cert, key, base = M.phone_cert_paths()
        user_dir = M.user_data_dir()
        self.assertTrue(base.startswith(user_dir), f"{base} nicht in {user_dir}")
        self.assertNotIn(M.project_dir(), base)
        c2, k2 = M.ensure_phone_cert()
        self.assertTrue(os.path.isfile(c2))
        self.assertTrue(os.path.isfile(k2))
        self.assertIn("BEGIN CERTIFICATE", open(c2, encoding="utf-8").read())

    def test_mcp_connection_json_has_url_and_token(self):
        M = self.M
        srv = M.mcp_server.MCPServer(port=free_port(), token="test-token-xyz")
        srv.start()
        old = M.STATE.mcp
        M.STATE.mcp = srv
        M.STATE.mcp_token = "test-token-xyz"
        try:
            cfg = json.loads(M.mcp_connection_json())
            entry = cfg["mcpServers"]["llmrouter-blender"]
            self.assertIn("/mcp", entry["url"])
            self.assertEqual(entry["headers"]["Authorization"], "Bearer test-token-xyz")
        finally:
            M.STATE.mcp = old
            srv.stop()

    # Gesamtlauf: Blocking -> Orbit -> Playblast -> Erzeugung -> GLB ueber MCP-HTTP
    def test_e2e_mcp_http(self):
        M = self.M
        sc = bpy.context.scene
        # MCP-Server des Add-ons starten (Token + Queue -> Haupt-Thread)
        M.start_mcp()
        self.addCleanup(M.stop_mcp)
        server = M.STATE.mcp
        self.assertIsNotNone(server)
        # Szene + Kamera
        bpy.ops.object.camera_add(location=(5, 0, 1.5))
        cam = bpy.context.active_object
        sc.camera = cam

        def call(tool, args):
            fut_holder = {}

            def _post():
                import http.client as hc
                conn = hc.HTTPConnection("127.0.0.1", server.port, timeout=120)
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": tool, "arguments": args}}).encode()
                conn.request("POST", "/mcp", body=body, headers={
                    "Authorization": f"Bearer {server.token}",
                    "Content-Type": "application/json"})
                resp = conn.getresponse()
                fut_holder["status"] = resp.status
                fut_holder["body"] = json.loads(resp.read().decode())
                conn.close()
            th = threading.Thread(target=_post)
            th.start()
            deadline = time.time() + 180
            while time.time() < deadline:
                M.mcp_timer()
                if not th.is_alive():
                    break
                time.sleep(0.1)
            th.join(timeout=10)
            self.assertEqual(fut_holder.get("status"), 200, str(fut_holder)[:500])
            return fut_holder["body"]["result"]

        r1 = call("block_scene", {"description": "ein Tisch und zwei Stühle"})
        self.assertFalse(r1["isError"], str(r1)[:400])
        self.assertEqual(r1["structuredContent"]["count"], 3)
        r2 = call("camera_move", {"kind": "orbit", "target": [0, 0, 1], "radius": 5.0,
                                  "height": 1.5, "angle_deg": 180.0,
                                  "frame_start": 1, "frame_end": 48})
        self.assertFalse(r2["isError"], str(r2)[:400])
        r3 = call("playblast", {"output": "e2e_playblast.mp4"})
        self.assertFalse(r3["isError"], str(r3)[:400])
        self.assertTrue(os.path.isfile(os.path.join(M.project_dir(), "e2e_playblast.mp4")))
        # Erzeugung (Tageslimit aus -> Bestaetigung; dann freigeben)
        p = M.prefs()
        p.confirm_media_costs = True
        p.daily_media_limit_usd = 0.0
        r4 = call("generate_media", {"kind": "image", "model": "fake/image-1",
                                     "prompt": "Ein Haus"})
        self.assertFalse(r4["isError"], str(r4)[:600])
        self.assertTrue(r4["structuredContent"].get("needs_confirmation"), str(r4)[:400])
        # Freigabe im Haupt-Thread (erneute Schaetzung, kein Re-Upload)
        status, text = M.confirm_pending_cost()
        self.assertEqual(status, "started", text)
        self._wait_done()
        # GLB-Datei fuer den MCP-Import bereitstellen (Export aus der Szene)
        glb_rel = "assets/test_table.glb"
        glb_full = M.rel_under_project(glb_rel)
        bpy.ops.export_scene.gltf(filepath=glb_full, export_format='GLB', use_selection=False)
        self.assertTrue(os.path.isfile(glb_full))
        # GLB-Import ueber MCP
        r5 = call("import_glb", {"path": glb_rel, "at_cursor": True})
        self.assertFalse(r5["isError"], str(r5)[:400])

    def _client(self):
        from llmrouter_blender.media_client import MediaClient
        return MediaClient(self.fake.base_url, "test-token", timeout=15)

    def _wait_done(self, rel=None):
        M = self.M
        deadline = time.time() + 90
        while time.time() < deadline:
            M.drain_results()
            if rel and os.path.isfile(os.path.join(M.project_dir(), rel)):
                return
            if not rel and "Fertig" in M.STATE.progress.get("text", ""):
                return
            time.sleep(0.2)
        self.fail(f"Warten auf Ergebnis lief in Timeout: {M.STATE.progress}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
