"""Blender-Adapter: UI, Threads und ``bpy``-Arbeit.

Dieses Modul ist das einzige, das ``bpy`` berührt. Regeln:
- Netz (Router, MCP-HTTP, Handy-WS) läuft in Hintergrund-Threads.
- ``bpy``-Zugriff nur im Haupt-Thread: MCP-Aufträge kommen über eine
  Queue, Fortschritt über eine zweite Queue; ein Timer im Haupt-Thread
  führt beides aus. Rendering (Playblast/Check) läuft im Haupt-Thread
  als Operator, weil ``bpy.ops.render.render`` das verlangt.
- Der API-Schlüssel steht nur in den Add-on-Einstellungen
  (``AddonPreferences``), nie in der .blend-Datei und nie in Logs.
"""

import json
import math
import os
import queue
import struct
import threading
import zlib
import time

import bpy
from bpy.props import BoolProperty, EnumProperty, FloatProperty, IntProperty, StringProperty
from bpy.types import AddonPreferences, Operator, Panel
from bpy.utils import previews

try:
    from . import (cammath, exr_read, mcp_server, media_client, phone_cert, phone_server,
                   protocol as P, qr, scene_plan, validation as V)
except Exception:  # pragma: no cover - Direktstart ohne Paket
    import cammath, exr_read, mcp_server, media_client, phone_cert, phone_server  # type: ignore
    import protocol as P, qr, scene_plan, validation as V  # type: ignore

ADDON_ID = __package__ or "llmrouter_blender"


def prefs():
    addon = bpy.context.preferences.addons.get(ADDON_ID)
    return addon.preferences if addon else None


def project_dir():
    """Projektordner: .blend-Verzeichnis oder Fallback unter dem Nutzerprofil."""
    path = bpy.path.abspath("//")
    if path and os.path.isdir(path):
        return path
    return os.path.join(os.path.expanduser("~"), "llmrouter-blender")


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)
    return path


def rel_under_project(rel):
    base = os.path.abspath(project_dir())
    cand = V.resolve_under(base, rel)
    ensure_dir(os.path.dirname(cand) or base)
    return cand


# ----------------------------------------------------------------------
# Zustandsverwaltung (Haupt-Thread)
# ----------------------------------------------------------------------
class State:
    def __init__(self):
        self.mcp = None
        self.phone = None
        self.phone_timer = None
        self.phone_base = None
        self.phone_reference = None
        self.phone_smoother = None
        self.phone_record = False
        self.phone_qr_image = None
        self.qr_preview = None  # ImagePreviewCollection fuer das QR-Bild
        self.mcp_token = ""
        self.models_cache = []  # gecachte Modellliste des Routers (Dialoge)
        self.router_items = []  # eigene Aufträge des Routers (Bibliothek)
        self.result_queue = queue.Queue()
        self.progress = {"text": "", "running": False}
        self.client = None
        self.client_lock = threading.Lock()
        self.gen_thread = None
        self.lib_items = []
        self.pending_confirm = None  # (betrag, modell, payload-fuer-spaeteren Start)
        self.spent_day = ""
        self.spent_today = 0.0


STATE = State()


def report(text, ok=True):
    STATE.progress["text"] = text
    STATE.progress["running"] = False
    print(f"[llmrouter] {text}")


def report_progress(text, running=True):
    STATE.progress["text"] = text
    STATE.progress["running"] = running


# ----------------------------------------------------------------------
# Einstellungen
# ----------------------------------------------------------------------
class LLMRouterPrefs(AddonPreferences):
    bl_idname = ADDON_ID

    base_url: StringProperty(
        name="Router-Adresse", description="Basis-URL des LLM Router (z. B. https://router.example)",
        default="http://127.0.0.1:8080")
    api_key: StringProperty(
        name="API-Schlüssel", description="Schlüssel für den Router (wird nie in der .blend gespeichert)",
        default="", subtype='PASSWORD')
    endpoint_path: StringProperty(
        name="Endpoint (Erzeugung)", description="Pfad der Medien-Erzeugung",
        default="/v1/media/generations")
    models_path: StringProperty(
        name="Endpoint (Modelle)", description="Pfad der Modellliste",
        default="/v1/media/models")
    estimate_path: StringProperty(
        name="Endpoint (Schätzung)", description="Pfad der Kostenschätzung",
        default="/v1/media/estimate")
    target_folder: StringProperty(
        name="Zielordner (relativ)", description="Ordner im Projekt für Ergebnisse (relativ)",
        default="llmrouter")
    mcp_enabled: BoolProperty(name="MCP-Server aktiv (Loopback)", default=False)
    mcp_port: IntProperty(name="MCP-Port", default=8765, min=1, max=65535)
    phone_enabled: BoolProperty(name="Handy-Kamera erlauben", default=False)
    phone_port: IntProperty(name="Handy-Port", default=8443, min=1, max=65535)
    phone_smooth: FloatProperty(name="Glättung (0–1)", default=0.35, min=0.01, max=1.0)
    confirm_media_costs: BoolProperty(
        name="MCP-Erzeugung: Kosten bestätigen",
        description="Vor jedem kostenpflichtigen Start über den lokalen MCP-Server Betrag und Modell in Blender bestätigen lassen",
        default=True)
    daily_media_limit_usd: FloatProperty(
        name="MCP-Erzeugung: Tageslimit (USD, 0 = aus)",
        description="Erlaubt MCP-Erzeugung ohne Rückfrage, solange die Summe des Tages unter diesem Limit bleibt",
        default=0.0, min=0.0, max=100000.0)
    allow_insecure_http: BoolProperty(
        name="HTTP mit Schlüssel erlauben",
        description="Erlaubt http:// an Nicht-Loopback-Adressen (Schlüssel dann im Klartext – nur im eigenen Netz)",
        default=False)

    def draw(self, context):
        layout = self.layout
        layout.label(text="LLM Router", icon='URL')
        layout.prop(self, "base_url")
        layout.prop(self, "api_key")
        layout.prop(self, "endpoint_path")
        layout.prop(self, "models_path")
        layout.prop(self, "estimate_path")
        layout.prop(self, "target_folder")
        box = layout.box()
        box.label(text="Lokaler MCP-Server (nur 127.0.0.1, mit Token)")
        box.prop(self, "mcp_enabled")
        box.prop(self, "mcp_port")
        row = box.row()
        row.operator("llmrouter.mcp_toggle", text="MCP ein/aus")
        box2 = layout.box()
        box2.label(text="Handy-Kamera (nur auf Knopfdruck aktiv)")
        box2.prop(self, "phone_enabled")
        box2.prop(self, "phone_port")
        box2.prop(self, "phone_smooth")
        box3 = layout.box()
        box3.label(text="Kosten & Sicherheit (MCP-Erzeugung)")
        box3.prop(self, "confirm_media_costs")
        box3.prop(self, "daily_media_limit_usd")
        box3.prop(self, "allow_insecure_http")


def get_client():
    p = prefs()
    if p is None:
        raise RuntimeError("Add-on-Einstellungen nicht verfügbar")
    if not p.base_url.strip():
        raise RuntimeError("Router-Adresse fehlt (Einstellungen)")
    with STATE.client_lock:
        if STATE.client is None:
            STATE.client = media_client.MediaClient(
                p.base_url.strip(), p.api_key.strip(),
                allow_insecure_http=bool(getattr(p, "allow_insecure_http", False)))
        return STATE.client


def make_client():
    """Neuer Client je Vorgang (eigene Abbruch-Flagge)."""
    p = prefs()
    if p is None or not p.base_url.strip():
        raise RuntimeError("Router-Adresse fehlt (Einstellungen)")
    return media_client.MediaClient(
        p.base_url.strip(), p.api_key.strip(),
        allow_insecure_http=bool(getattr(p, "allow_insecure_http", False)))


# ----------------------------------------------------------------------
# Hintergrund-Erzeugung (Netz im Thread, bpy im Haupt-Thread)
# ----------------------------------------------------------------------
def _today_str():
    return time.strftime("%Y-%m-%d")


def spent_today_now():
    if STATE.spent_day != _today_str():
        STATE.spent_day = _today_str()
        STATE.spent_today = 0.0
    return STATE.spent_today


def add_spent(amount):
    try:
        STATE.spent_today = spent_today_now() + float(amount or 0.0)
    except (TypeError, ValueError):
        pass


def _gen_worker(client, kind, model, prompt, aspect, params, result_rel, estimate_first,
                mode=None, inputs=None, n=1, require_confirm=False,
                input_image=None, input_video=None, file_inputs=None):
    """Läuft im Hintergrund-Thread: schätzen, erzeugen, herunterladen."""
    try:
        STATE.result_queue.put(("progress", "Schätzung läuft …"))
        # Lokale Eingabe-Dateien hochladen (Upload-Weg des Routers), nie als Pfad senden.
        # Bereits hochgeladene file_…-IDs (inputs) werden nicht erneut hochgeladen;
        # bei Kosten-Freigabe (require_confirm=False nach Bestätigung) läuft der
        # Start mit genau diesen IDs weiter — geprüft in den Tests über den Fake.
        up_inputs = [(r, u) for (r, u) in (inputs or [])]
        _file_jobs = [(r, role) for (role, r) in (file_inputs or [])]
        _file_jobs += [(input_image, "start_frame"), (input_video, "video")]
        for rel, role in _file_jobs:
            if rel and not str(rel).startswith("file_"):
                full = V.resolve_under(project_dir(), rel)
                with open(full, "rb") as fh:
                    data = fh.read()
                fid = client.upload_file(data, os.path.basename(full))
                up_inputs.append((role, fid))
                STATE.result_queue.put(("progress", f"Eingabe hochgeladen: {os.path.basename(full)}"))
        payload = media_client.build_generation_payload(
            model, prompt, kind=kind, mode=mode, aspect_ratio=aspect,
            params=params, inputs=up_inputs, n=n)
        est = None
        if estimate_first:
            try:
                est = client.estimate(payload)
            except media_client.MediaError as exc:
                STATE.result_queue.put(("error", f"Schätzung fehlgeschlagen: {exc}"))
                return
            STATE.result_queue.put(
                ("progress", f"Schätzung: {media_client.format_estimate(est)} – starte Erzeugung …"))
        if require_confirm:
            STATE.result_queue.put(("confirm", {
                "amount": (est or {}).get("estimated_cost") if isinstance(est, dict) else None,
                "model": model or (est or {}).get("model", "") if isinstance(est, dict) else model,
                "payload": payload, "kind": kind, "result_rel": result_rel,
                "prompt": prompt, "aspect": aspect, "params": params,
                "mode": mode, "inputs": up_inputs, "n": n,
                "input_image": input_image, "input_video": input_video,
                "file_inputs": file_inputs}))
            return
        job = client.submit_generation(payload)
        job_id = job.get("id")
        if not job_id:
            STATE.result_queue.put(("error", "Router hat keine Job-ID zurückgegeben"))
            return
        STATE.result_queue.put(("progress", f"Job {job_id} läuft …"))

        def on_prog(j):
            STATE.result_queue.put(
                ("progress", f"Job {job_id}: {j.get('status', '')} …"))

        done = client.wait_for(job_id, on_progress=on_prog, poll_interval=2.0)
        status = str(done.get("status", "")).lower()
        if status != "completed":
            STATE.result_queue.put(
                ("error", f"Erzeugung endete mit Status '{status}': {done.get('error', '')}"))
            return
        data = client.content(job_id, 0)
        rel = V.safe_rel_path("output", result_rel)
        base = project_dir()
        cand = V.resolve_under(base, rel)
        ensure_dir(os.path.dirname(cand) or base)
        with open(cand, "wb") as fh:
            fh.write(data)
        add_spent(media_client.job_cost(done))
        STATE.result_queue.put(
            ("done", {"path": rel, "kind": kind, "model": model,
                      "estimate": media_client.format_estimate(est) if est else "",
                      "cost": media_client.job_cost(done),
                      "job_id": job_id}))
    except media_client.MediaError as exc:
        STATE.result_queue.put(("error", f"{exc}"))
    except Exception as exc:  # Fehlertext ohne Stacktrace in die UI
        STATE.result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


def estimate_amount(payload):
    """Kostenschaetzung neu holen und Betrag zurueckgeben (Haupt-Thread nicht noetig)."""
    client = make_client()
    est = client.estimate(payload)
    if isinstance(est, dict):
        return est.get("estimated_cost"), est
    return None, est


def _amount_changed(old, new):
    """True, wenn sich der Betrag (wesentlich) geaendert hat."""
    try:
        o = float(old or 0.0)
        n = float(new or 0.0)
    except (TypeError, ValueError):
        return old != new
    return abs(n - o) > 1e-9


def confirm_pending_cost():
    """Wartende MCP-Erzeugung freigeben — mit erneuter Schaetzung.

    Zwischen Freigabe und Start wird neu geschaetzt und mit dem
    angezeigten Betrag verglichen: Steigt er, bleibt die Bestaetigung
    offen (erneut fragen) statt teurer zu starten. Der hochgeladene
    Eingang (file_…-IDs in ``inputs``) wird nicht erneut hochgeladen:
    Der Start laeuft mit genau diesen IDs über ``start_generation``
    (input_image/input_video bleiben leer, weil schon hochgeladen).
    Rückgabe: ("confirm", text) wenn erneut gefragt werden muss,
    sonst ("started", "") bzw. ("error", text).
    """
    pend = STATE.pending_confirm
    if not pend:
        return "error", "Keine wartende Kostenbestaetigung."
    amount_old = pend.get("amount")
    payload = pend.get("payload") or {}
    try:
        amount_new, _est = estimate_amount(payload)
    except Exception as exc:
        return "error", f"Erneute Schaetzung fehlgeschlagen: {exc}"
    if _amount_changed(amount_old, amount_new):
        STATE.pending_confirm = dict(pend)
        STATE.pending_confirm["amount"] = amount_new
        return ("confirm",
                f"Betrag gestiegen: {amount_old} -> {amount_new} USD. "
                "Bitte erneut im Panel freigeben.")
    STATE.pending_confirm = None
    started = start_generation(
        pend.get("kind") or "image", payload.get("model", "") or pend.get("model", "") or "",
        pend.get("prompt") or "", pend.get("aspect") or "",
        pend.get("params") or {}, result_rel=pend.get("result_rel"),
        estimate_first=False, mode=pend.get("mode"), inputs=pend.get("inputs") or [],
        n=pend.get("n") or 1, require_confirm=False,
        input_image=None, input_video=None,
        file_inputs=pend.get("file_inputs") or [])
    if not started:
        return "error", STATE.progress["text"] or "Start fehlgeschlagen."
    return "started", ""


def _roles_for(model, wanted_video=("video",), wanted_still=("start_frame", "reference", "image")):
    """Passende Rollen fuer Playblast-Video / Hero-Frame eines Modells finden."""
    roles = model_roles_of(model) if model else []
    return (media_client.pick_role(roles, wanted_video),
            media_client.pick_role(roles, wanted_still))


def model_roles_of(model):
    return media_client.model_roles(model)


def dual_condition_inputs(model, playblast_rel, hero_rel):
    """Rollen fuer Playblast+Hero (Punkt 8): fehlende Rolle = klare Meldung.

    Gibt [(role, rel), ...] mit relativen Projektpfaden zurück; der
    Upload erfolgt später über input_image/input_video bzw. inputs.
    Hier nur die Rollenwahl + Fehlermeldung (rein, testbar ohne bpy-Netz).
    """
    roles = model_roles_of(model)
    video_role = media_client.pick_role(roles, ("video", "reference_video", "input_video"))
    still_role = media_client.pick_role(roles, ("start_frame", "reference", "image", "first_frame"))
    if not video_role:
        raise RuntimeError(
            "Das gewählte Modell bietet keine Video-Rolle "
            f"(capabilities.inputs: {roles or 'keine'}); Playblast kann nicht "
            "als Video-Eingabe gesendet werden. Kein stilles Weglassen.")
    if not still_role:
        raise RuntimeError(
            "Das gewählte Modell bietet keine Startbild-Rolle "
            f"(capabilities.inputs: {roles or 'keine'}); der Hero-Frame kann "
            "nicht als Referenz gesendet werden. Kein stilles Weglassen.")
    return [(video_role, playblast_rel), (still_role, hero_rel)]


def fetch_router_library(limit=20):
    """Eigene Aufträge des Routers laden (GET /v1/media/generations)."""
    client = make_client()
    items = client.list_generations(limit=limit)
    STATE.router_items = items
    return items


def download_router_content(job_id, rel, index=0):
    """Inhalt eines Router-Jobs in den Zielordner laden (rel = Projekt-relativ)."""
    client = make_client()
    data = client.content(job_id, index)
    rel = V.safe_rel_path("output", rel)
    full = V.resolve_under(project_dir(), rel)
    ensure_dir(os.path.dirname(full) or project_dir())
    with open(full, "wb") as fh:
        fh.write(data)
    return rel


def start_generation(kind, model, prompt, aspect="", params=None, result_rel=None,
                     estimate_first=True, mode=None, inputs=None, n=1,
                     require_confirm=False, input_image=None, input_video=None, file_inputs=None):
    p = prefs()
    if p is None:
        report("Einstellungen nicht verfügbar.", ok=False)
        return False
    base = V.safe_rel_path("target_folder", p.target_folder or "llmrouter")
    if result_rel is None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        ext = {"image": "png", "video": "mp4", "3d": "glb", "audio": "mp3"}[kind]
        result_rel = f"{base}/{kind}-{stamp}.{ext}"
    client = make_client()
    client.reset_cancel()
    STATE.client = client
    if STATE.gen_thread and STATE.gen_thread.is_alive():
        report("Es läuft bereits eine Erzeugung; bitte Abbrechen oder warten.", ok=False)
        return False
    STATE.gen_thread = threading.Thread(
        target=_gen_worker,
        args=(client, kind, model, prompt, aspect, params or {}, result_rel, estimate_first,
              mode, inputs or [], n, require_confirm, input_image, input_video, file_inputs or []),
        daemon=True, name="llmrouter-gen")
    STATE.gen_thread.start()
    report_progress(f"{kind}-Erzeugung gestartet …")
    return True


def cancel_generation():
    client = STATE.client
    if client is not None:
        client.cancel()
    report_progress("Abbruch angefordert …")


def drain_results():
    """Timer im Haupt-Thread: Ergebnisse/Fortschritt aus der Queue."""
    changed = False
    while True:
        try:
            kind, payload = STATE.result_queue.get_nowait()
        except queue.Empty:
            break
        changed = True
        if kind == "models":
            STATE.models_cache = list(payload or [])
            report_progress(f"{len(STATE.models_cache)} Modelle vom Router geladen.")
        elif kind == "progress":
            report_progress(str(payload))
        elif kind == "confirm":
            STATE.pending_confirm = payload
            amt = payload.get("amount")
            report_progress(
                f"Kostenbestätigung nötig: {amt} USD für Modell {payload.get('model') or '–'} – "
                f"im Panel freigeben oder ablehnen.")
        elif kind == "error":
            report(str(payload), ok=False)
        elif kind == "done":
            _on_generation_done(payload)
    if changed:
        for area in bpy.context.screen.areas if bpy.context.screen else []:
            if area.type == 'VIEW_3D':
                area.tag_redraw()
    return 0.5


def _on_generation_done(info):
    path = info.get("path", "")
    report(f"Fertig: {path}" + (f" ({info['estimate']})" if info.get("estimate") else ""))
    if info.get("kind") == "3d" and path:
        try:
            import_glb_at_cursor(path)
            report(f"3D-Modell importiert: {path}")
        except Exception as exc:
            report(f"Import fehlgeschlagen ({exc}); Datei liegt unter {path}", ok=False)
    elif info.get("kind") == "image" and path:
        try:
            load_image_into_scene(path)
        except Exception as exc:
            report(f"Bild geladen, aber nicht angezeigt ({exc}): {path}", ok=False)
    STATE.progress["running"] = False


def load_image_into_scene(rel):
    full = V.resolve_under(project_dir(), rel)
    img = bpy.data.images.load(full, check_existing=True)
    img.name = os.path.basename(rel)
    # Als Referenz im Viewer anzeigen geht headless nicht sicher; stattdessen
    # eine Bild-Ebene (Image Empty) am Cursor anlegen, wenn möglich.
    try:
        bpy.ops.object.empty_add(type='IMAGE', location=tuple(bpy.context.scene.cursor.location))
        ob = bpy.context.active_object
        ob.data = img
        ob.name = img.name
    except Exception as exc:
        # Bild ist geladen; nur die Anzeige als Empty-Ueberlagerung fehlt.
        print(f"[llmrouter] Bild-Empty nicht angelegt ({exc}); Bild: {img.name}")
    return img


def import_glb_at_cursor(rel):
    """GLB importieren und Wurzel(n) an den 3D-Cursor setzen.

    Eltern-Objekte der importierten Hierarchie werden mitbewegt, indem
    nur die Wurzeln (ohne Eltern) verschoben werden — Kinder behalten
    ihre matrix_parent_inverse und folgen im Weltraum korrekt.
    """
    full = V.resolve_under(project_dir(), rel)
    if not os.path.isfile(full):
        raise RuntimeError(f"GLB-Datei fehlt: {rel}")
    before = set(bpy.data.objects.keys())
    bpy.ops.import_scene.gltf(filepath=full)
    new_objs = [o for o in bpy.data.objects if o.name not in before]
    if not new_objs:
        raise RuntimeError(f"GLB-Import hat keine Objekte erzeugt: {rel}")
    cursor = tuple(bpy.context.scene.cursor.location)
    # Depsgraph aktualisieren, damit matrix_world der Wurzeln stimmt.
    bpy.context.view_layer.update()
    for ob in new_objs:
        if ob.parent is None:
            # matrix_world der Wurzel um den Cursor-Vektor verschieben;
            # location ist bei Wurzeln ohne Parent gleich der Translation.
            ob.location = (float(ob.matrix_world.translation[0]) + float(cursor[0]),
                           float(ob.matrix_world.translation[1]) + float(cursor[1]),
                           float(ob.matrix_world.translation[2]) + float(cursor[2]))
    bpy.context.view_layer.update()
    return [o.name for o in new_objs]


# ----------------------------------------------------------------------
# Szenen-Aktionen (Haupt-Thread, MCP + UI teilen sich diese Funktionen)
# ----------------------------------------------------------------------
def scene_info():
    sc = bpy.context.scene
    cam = sc.camera
    return {
        "scene": sc.name,
        "frame_start": sc.frame_start,
        "frame_end": sc.frame_end,
        "fps": sc.render.fps / max(1, sc.render.fps_base),
        "resolution": [sc.render.resolution_x, sc.render.resolution_y],
        "camera": cam.name if cam else None,
        "camera_location": [round(float(v), 4) for v in cam.location] if cam else None,
        "objects": [
            {"name": o.name, "type": o.type,
             "location": [round(float(v), 4) for v in o.location]}
            for o in list(bpy.data.objects)[:200]],
        "object_count": len(bpy.data.objects),
        "project_dir": project_dir(),
        "collections": [c.name for c in bpy.data.collections],
    }


def _ensure_collection(name):
    coll = bpy.data.collections.get(name)
    if coll is None:
        coll = bpy.data.collections.new(name)
        bpy.context.scene.collection.children.link(coll)
    return coll


def block_scene(args):
    items_in = args.get("items")
    parsed = scene_plan.parse_description(args.get("description", ""), items_in)
    if not parsed:
        raise V.ValidationError("Keine Platzhalter erkannt (Beschreibung oder items angeben)")
    coll_name = args.get("collection") or "Blocking"
    if args.get("clear_existing"):
        old = bpy.data.collections.get(coll_name)
        if old:
            for ob in list(old.objects):
                bpy.data.objects.remove(ob, do_unlink=True)
    coll = _ensure_collection(coll_name)
    created = []
    for item in parsed:
        shape = item["shape"]
        loc = item["location"]
        if shape == "PLANE":
            bpy.ops.mesh.primitive_plane_add(size=2.0, location=loc)
        elif shape == "SPHERE":
            bpy.ops.mesh.primitive_uv_sphere_add(radius=0.5, location=loc)
        elif shape == "CYLINDER":
            bpy.ops.mesh.primitive_cylinder_add(radius=0.5, depth=1.0, location=loc)
        elif shape == "CONE":
            bpy.ops.mesh.primitive_cone_add(radius1=0.5, radius2=0.0, depth=1.0, location=loc)
        elif shape == "TORUS":
            bpy.ops.mesh.primitive_torus_add(major_radius=0.6, minor_radius=0.2, location=loc)
        else:
            bpy.ops.mesh.primitive_cube_add(size=1.0, location=loc)
        ob = bpy.context.active_object
        ob.name = item["name"]
        ob.scale = item["scale"]
        # In Ziel-Sammlung verschieben (Operator legt in aktiver Sammlung an).
        for linked in list(ob.users_collection):
            linked.objects.unlink(ob)
        coll.objects.link(ob)
        created.append({"name": ob.name, "shape": shape,
                        "location": [round(float(v), 4) for v in loc]})
    return {"created": created, "collection": coll_name, "count": len(created)}


def active_or_new_camera(create=False):
    sc = bpy.context.scene
    cam = sc.camera
    if cam is None and create:
        bpy.ops.object.camera_add(location=(0.0, -6.0, 2.0))
        cam = bpy.context.active_object
        sc.camera = cam
    if cam is None:
        raise V.ValidationError(
            "Keine Kamera in der Szene. Mit create_camera=true eine anlegen oder "
            "selbst eine Kamera erstellen und als aktiv setzen.")
    return cam


def camera_move(args):
    kind = args["kind"]
    fs, fe = int(args["frame_start"]), int(args["frame_end"])
    target = tuple(args.get("target") or (0.0, 0.0, 0.0))
    cam = active_or_new_camera(bool(args.get("create_camera")))
    keyframes = []

    def key_at(frame, pos, euler=None):
        cam.location = pos
        if euler is not None:
            cam.rotation_euler = (math.radians(euler[0]), math.radians(euler[1]),
                                  math.radians(euler[2]))
        else:
            e = cammath.look_at_euler_xyz(pos, target)
            cam.rotation_euler = (math.radians(e[0]), math.radians(e[1]), math.radians(e[2]))
        cam.keyframe_insert(data_path="location", frame=frame)
        cam.keyframe_insert(data_path="rotation_euler", frame=frame)
        keyframes.append({"frame": frame,
                          "location": [round(float(v), 4) for v in pos]})

    def _smooth_t(f):
        # Weicher Verlauf: Frame auf [0,1] falten, dann Smoothstep.
        if fe <= fs:
            return 0.0
        u = (float(f) - float(fs)) / float(fe - fs)
        u = min(1.0, max(0.0, u))
        return u * u * (3.0 - 2.0 * u)

    def _frames_dense():
        # Keys dicht genug setzen, damit Interpolation die Kurve trifft:
        # Dolly/Crane alle 6, Orbit zusaetzlich mindestens alle 15 Grad.
        frames = set()
        span = fe - fs
        step = 6 if fe > fs else 0
        f = fs
        while f <= fe:
            frames.add(f)
            f += step or 1
        frames.add(fe)
        return sorted(frames)

    if kind in ("dolly", "crane"):
        start, end = tuple(args["start"]), tuple(args["end"])
        for f in _frames_dense():
            key_at(f, cammath.lerp(start, end, _smooth_t(f)))
    elif kind == "orbit":
        radius = float(args["radius"])
        height = args.get("height")
        angle = float(args.get("angle_deg", 180.0))
        start_pos = tuple(args["start"]) if args.get("start") else None
        if start_pos is None:
            start_pos = (target[0] + radius, target[1], target[2] + (height or 0.0))
        base_ang = math.atan2(start_pos[1] - target[1], start_pos[0] - target[0])
        h = float(height) if height is not None else (start_pos[2] - target[2])
        # Mindestens ein Key je 15 Grad Drehung, plus die dichte Framefolge.
        nseg = max(1, int(abs(angle) / 15.0)) if angle else 1
        frames = set(_frames_dense())
        for i in range(nseg + 1):
            tt = i / float(nseg)
            # Smoothstep-Umkehr ist nicht noetig: Frame aus t linear ableiten,
            # der Key traegt die geglaettete Position zu diesem Frame.
            f = int(round(fs + (fe - fs) * tt)) if fe > fs else fs
            frames.add(f)
        for f in sorted(frames):
            tt = _smooth_t(f)
            a = base_ang + math.radians(angle * tt)
            pos = (target[0] + radius * math.cos(a),
                   target[1] + radius * math.sin(a),
                   target[2] + h)
            key_at(f, pos)
    elif kind == "rail":
        pts = [tuple(p) for p in args["path"]]
        # Katmull-Rom-ähnlich: einfache lineare Interpolation über Path-Segmente
        # mit je einem Keyframe pro Punkt (Frame gleichverteilt).
        n = len(pts)
        for i, pos in enumerate(pts):
            f = fs if n == 1 else round(fs + (fe - fs) * i / (n - 1))
            key_at(int(f), pos)
    return {"camera": cam.name, "kind": kind, "keyframes": keyframes,
            "frame_start": fs, "frame_end": fe}


def check_renders(args):
    sc = bpy.context.scene
    fs, fe = sc.frame_start, sc.frame_end
    frames = args.get("frames") or sorted({fs, (fs + fe) // 2, fe})
    percent = int(args.get("percent") or 25)
    _p = prefs()
    _folder = (_p.target_folder if _p else "") or "llmrouter"
    base = V.safe_rel_path("output", _folder + "/checks")
    outdir = ensure_dir(V.resolve_under(project_dir(), base))
    old_percent = sc.render.resolution_percentage
    old_path = sc.render.filepath
    old_current = sc.frame_current
    try:
        sc.render.resolution_percentage = percent
        rendered = []
        for f in frames:
            sc.frame_set(int(f))
            name = f"check_{int(f):04d}.png"
            sc.render.filepath = os.path.join(outdir, name)
            bpy.ops.render.render(write_still=True)
            rendered.append({"frame": int(f), "file": f"{base}/{name}"})
        return {"rendered": rendered, "percent": percent}
    finally:
        sc.render.resolution_percentage = old_percent
        sc.render.filepath = old_path
        sc.frame_set(old_current)


def _restore_render_settings(sc, saved):
    """Alle veraenderten Render-Einstellungen zuruecksetzen (auch im Fehlerfall)."""
    img = sc.render.image_settings
    ff = sc.render.ffmpeg
    try:
        img.file_format = saved["file_format"]
    except Exception as exc:
        print(f"[llmrouter] Restore file_format: {exc}")
    try:
        img.media_type = saved["media_type"]
    except Exception as exc:
        print(f"[llmrouter] Restore media_type: {exc}")
    try:
        ff.format = saved["ff_format"]
        ff.codec = saved["ff_codec"]
    except Exception as exc:
        print(f"[llmrouter] Restore ffmpeg: {exc}")
    sc.render.filepath = saved["filepath"]
    sc.render.resolution_percentage = saved["percent"]
    sc.frame_set(saved["frame"])


def _video_settings(sc):
    img = sc.render.image_settings
    # Blender 5: erst media_type VIDEO, dann FFMPEG-Format. Blender 4.2-4.5
    # kennt media_type nicht; dort greift file_format='FFMPEG' direkt.
    if "media_type" in img.bl_rna.properties:
        img.media_type = 'VIDEO'
    img.file_format = 'FFMPEG'
    sc.render.ffmpeg.format = 'MPEG4'
    sc.render.ffmpeg.codec = 'H264'


def playblast_render(args):
    """Playblast als echtes Video (MP4/H.264).

    Mit Fenster: OpenGL-Animation der aktiven Ansicht (view_context aus dem
    Kontext; der Operator kennt weder type noch filepath — Ausgabe laeuft
    ueber die Render-Einstellungen). Ohne Fenster (Hintergrund): normale
    Animation in kleiner Aufloesung, ebenfalls als MP4. Rueckgabe ist der
    Pfad der wirklich vorhandenen Datei; fehlt sie, ist das ein Fehler.
    """
    sc = bpy.context.scene
    rel = args.get("output") or "playblast.mp4"
    rel = V.safe_rel_path("output", rel, (".mp4", ".avi", ".mov"))
    full = rel_under_project(rel)
    saved = {
        "filepath": sc.render.filepath,
        "file_format": sc.render.image_settings.file_format,
        "media_type": (sc.render.image_settings.media_type
                       if "media_type" in sc.render.image_settings.bl_rna.properties else None),
        "ff_format": sc.render.ffmpeg.format,
        "ff_codec": sc.render.ffmpeg.codec,
        "percent": sc.render.resolution_percentage,
        "frame": sc.frame_current,
    }
    mode = "render"
    try:
        _video_settings(sc)
        sc.render.filepath = full
        if bpy.app.background:
            # Kein GL-Kontext: OpenGL-Aufruf wuerde den Prozess abbrechen.
            # Stattdessen normale Animation, klein (75 %), als MP4.
            if sc.render.resolution_percentage > 75:
                sc.render.resolution_percentage = 75
            bpy.ops.render.render(animation=True)
        else:
            # Mit Fenster: OpenGL der aktiven 3D-Ansicht (view_context).
            try:
                vc = None
                area = bpy.context.area
                if area is not None and area.type == 'VIEW_3D':
                    vc = area
                if vc is not None:
                    bpy.ops.render.opengl(animation=True, view_context=vc)
                else:
                    bpy.ops.render.opengl(animation=True)
                mode = "opengl"
            except Exception as exc:
                print(f"[llmrouter] OpenGL-Playblast fehlgeschlagen ({exc}); normale Animation.")
                # Kein gueltiger View-Kontext (z. B. Panel ohne 3D-Ansicht):
                # normale Animation als MP4 ist der ehrliche Fallback.
                if sc.render.resolution_percentage > 75:
                    sc.render.resolution_percentage = 75
                bpy.ops.render.render(animation=True)
                mode = "render-fallback"
        if not os.path.isfile(full):
            raise RuntimeError(
                f"Playblast-Datei fehlt nach dem Rendern: {rel} "
                f"(Modus {mode}); Render-Einstellungen wurden zurückgesetzt.")
        return {"output": rel, "path": full, "type": "FFmpeg",
                "mode": mode, "format": "MP4/H264"}
    finally:
        _restore_render_settings(sc, saved)


def _write_png16_gray(path, values, width, height):
    """16-Bit-Graustufen-PNG schreiben (Werte 0..1, Zeile 0 = oben)."""
    def chunk(kind, payload):
        body = kind + payload
        return (struct.pack(">I", len(payload)) + body
                + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF))
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # Filter: keiner
        row = values[y * width:(y + 1) * width]
        for v in row:
            iv = int(round(max(0.0, min(1.0, float(v))) * 65535.0))
            raw += struct.pack(">H", iv)
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 16, 0, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw)))
    png += chunk(b"IEND", b"")
    with open(path, "wb") as fh:
        fh.write(png)


def _write_png_rgb(path, pixels, width, height):
    """RGB-PNG (8 Bit) schreiben; pixels = Liste (r,g,b) je Pixel, Zeile 0 = oben."""
    def chunk(kind, payload):
        body = kind + payload
        return (struct.pack(">I", len(payload)) + body
                + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF))
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            r, g, b = pixels[y * width + x]
            raw += bytes((int(round(max(0.0, min(1.0, float(r))) * 255.0)),
                          int(round(max(0.0, min(1.0, float(g))) * 255.0)),
                          int(round(max(0.0, min(1.0, float(b))) * 255.0))))
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw)))
    png += chunk(b"IEND", b"")
    with open(path, "wb") as fh:
        fh.write(png)


def depth_normal_pass(args):
    """Tiefe + Normalen eines Frames als zwei PNG-Dateien.

    Weg (4.2 bis 5.x, ohne den Nutzer-Compositor anzufassen): View-Layer-
    Pässe Z/Normal einschalten, eine unkomprimierte Multi-Layer-EXR
    rendern und daraus Depth (normalisiert, nah = hell, 16 Bit) und
    Normalen (0..1) als PNG schreiben. Der Compositor des Nutzers
    (``compositing_node_group`` alt: ``node_tree``) wird nie gelesen
    oder verändert — in 5.2 stürzt ein gesetzter Compositor in der
    Hintergrund-Umgebung sogar ab, daher geht der Weg bewusst an ihm
    vorbei. Alle veränderten Einstellungen werden im ``finally``
    zurückgesetzt; Fehler werden nicht verschluckt.
    """
    sc = bpy.context.scene
    frame = int(args["frame"])
    out_rel = V.safe_rel_path("output_dir", args.get("output_dir") or "renders/pass")
    outdir = ensure_dir(V.resolve_under(project_dir(), out_rel))
    view_layer = sc.view_layers[0]
    saved = {
        "use_pass_z": bool(view_layer.use_pass_z),
        "use_pass_normal": bool(view_layer.use_pass_normal),
        "filepath": sc.render.filepath,
        "file_format": sc.render.image_settings.file_format,
        "media_type": (sc.render.image_settings.media_type
                       if "media_type" in sc.render.image_settings.bl_rna.properties else None),
        "exr_codec": (sc.render.image_settings.exr_codec
                      if "exr_codec" in sc.render.image_settings.bl_rna.properties else None),
        "frame": sc.frame_current,
    }
    try:
        view_layer.use_pass_z = True
        view_layer.use_pass_normal = True
        img = sc.render.image_settings
        if "media_type" in img.bl_rna.properties:
            img.media_type = 'MULTI_LAYER_IMAGE'
        img.file_format = 'OPEN_EXR_MULTILAYER'
        if "exr_codec" in img.bl_rna.properties:
            # Unkomprimiert rendern, damit exr_read.py die Teile lesen kann.
            img.exr_codec = 'NONE'
        exr_path = os.path.join(outdir, f"pass_{frame:04d}.exr")
        sc.render.filepath = exr_path
        sc.frame_set(frame)
        bpy.ops.render.render(write_still=True)
        if not os.path.isfile(exr_path):
            raise RuntimeError(f"EXR-Pass-Datei fehlt nach dem Rendern: {exr_path}")
        parts = exr_read.read_parts(exr_path)
        depth_plane = None
        normal_planes = None
        width = height = 0
        for part_name, (planes, w, h) in parts.items():
            for cname, vals in planes.items():
                if cname.endswith(".Depth.Z"):
                    depth_plane, width, height = vals, w, h
                elif cname.endswith(".Normal.X"):
                    # X/Y/Z gehoeren zum selben Teil (gleiche Groesse).
                    try:
                        normal_planes = (vals, planes[cname[:-1] + "Y"],
                                         planes[cname[:-1] + "Z"])
                        width, height = w, h
                    except KeyError:
                        normal_planes = None
        if depth_plane is None:
            raise RuntimeError("EXR enthält keinen Depth-Kanal (ViewLayer-Depth)")
        if normal_planes is None:
            raise RuntimeError("EXR enthält keine Normalen-Kanäle (ViewLayer-Normal)")
        finite = [v for v in depth_plane if math.isfinite(v) and v < 1e8]
        if not finite:
            raise RuntimeError("Depth-Kanal enthält keine endlichen Tiefenwerte")
        dmin, dmax = min(finite), max(finite)
        span = (dmax - dmin) or 1.0
        # Nah = hell: invertiert normalisieren auf 0..1.
        depth_norm = []
        for v in depth_plane:
            if not math.isfinite(v) or v >= 1e8:
                depth_norm.append(0.0)  # Hintergrund = fern = dunkel
            else:
                depth_norm.append(1.0 - (float(v) - dmin) / span)
        nx, ny, nz = normal_planes
        normals = []
        for i in range(width * height):
            # Welt-Normalen (-1..1) auf 0..1 mappen.
            normals.append(((float(nx[i]) + 1.0) * 0.5,
                            (float(ny[i]) + 1.0) * 0.5,
                            (float(nz[i]) + 1.0) * 0.5))
        depth_name = f"depth_{frame:04d}.png"
        normal_name = f"normal_{frame:04d}.png"
        _write_png16_gray(os.path.join(outdir, depth_name), depth_norm, width, height)
        _write_png_rgb(os.path.join(outdir, normal_name), normals, width, height)
        # EXR-Zwischendatei entfernen (nur die zwei PNGs sind das Ergebnis).
        try:
            os.remove(exr_path)
        except OSError as exc:
            print(f"[llmrouter] EXR-Zwischendatei nicht entfernt: {exc}")
        return {"frame": frame, "output_dir": out_rel,
                "depth": f"{out_rel}/{depth_name}",
                "normal": f"{out_rel}/{normal_name}",
                "width": width, "height": height,
                "depth_min": round(dmin, 4), "depth_max": round(dmax, 4)}
    finally:
        view_layer.use_pass_z = saved["use_pass_z"]
        view_layer.use_pass_normal = saved["use_pass_normal"]
        img = sc.render.image_settings
        try:
            img.file_format = saved["file_format"]
        except Exception as exc:
            print(f"[llmrouter] Restore file_format: {exc}")
        if saved["media_type"] is not None and "media_type" in img.bl_rna.properties:
            try:
                img.media_type = saved["media_type"]
            except Exception as exc:
                print(f"[llmrouter] Restore media_type: {exc}")
        if saved["exr_codec"] is not None and "exr_codec" in img.bl_rna.properties:
            try:
                img.exr_codec = saved["exr_codec"]
            except Exception as exc:
                print(f"[llmrouter] Restore exr_codec: {exc}")
        sc.render.filepath = saved["filepath"]
        sc.frame_set(saved["frame"])


def import_glb_tool(args):
    names = import_glb_at_cursor(args["path"])
    return {"path": args["path"], "imported": names}


# ----------------------------------------------------------------------
# MCP-Brücke (Netz-Thread -> Queue -> Haupt-Thread)
# ----------------------------------------------------------------------
def run_mcp_tool(tool, args):
    """Im Haupt-Thread ausgeführt (Timer zieht aus der MCP-Queue)."""
    if tool == "scene_info":
        return scene_info()
    if tool == "block_scene":
        return block_scene(args)
    if tool == "camera_move":
        return camera_move(args)
    if tool == "check_renders":
        return check_renders(args)
    if tool == "playblast":
        return playblast_render(args)
    if tool == "depth_normal_pass":
        return depth_normal_pass(args)
    if tool == "import_glb":
        return import_glb_tool(args)
    if tool == "generate_media":
        kind = args["kind"]
        model = args.get("model") or ""
        inputs = [(i["role"], i["url"]) for i in args.get("inputs") or []]
        # Kosten-Gate: Ohne Tageslimit muss der Nutzer jeden Betrag in Blender
        # bestätigen. Die Schaetzung hier ist kostenlos; der Start laeuft erst
        # nach Freigabe (Panel) oder bei ausreichendem Tageslimit.
        client = make_client()
        payload = media_client.build_generation_payload(
            model, args["prompt"], kind=kind, mode=args.get("mode"),
            aspect_ratio=args.get("aspect_ratio") or "", params=args.get("params") or {},
            inputs=inputs, n=args.get("n") or 1)
        est = client.estimate(payload)
        amount = est.get("estimated_cost") if isinstance(est, dict) else None
        prefs_now = prefs()
        confirm = bool(getattr(prefs_now, "confirm_media_costs", True)) if prefs_now else True
        limit = float(getattr(prefs_now, "daily_media_limit_usd", 0.0) or 0.0) if prefs_now else 0.0
        decision, why = media_client.decide_cost(amount, confirm, spent_today_now(), limit)
        if decision == "deny":
            raise RuntimeError(why)
        started = start_generation(
            kind, model, args["prompt"],
            args.get("aspect_ratio") or "", args.get("params") or {},
            estimate_first=True, mode=args.get("mode"), inputs=inputs,
            n=args.get("n") or 1, require_confirm=(decision == "confirm"),
            input_image=args.get("input_image"), input_video=args.get("input_video"))
        if not started:
            raise RuntimeError("Erzeugung konnte nicht gestartet werden")
        if decision == "confirm":
            return {"started": False, "needs_confirmation": True,
                    "estimated_cost": amount, "currency": "USD",
                    "model": model or (est.get("model") if isinstance(est, dict) else ""),
                    "provider": est.get("provider") if isinstance(est, dict) else "",
                    "note": "Bitte Betrag und Modell im Blender-Panel freigeben; "
                            "danach startet die Erzeugung automatisch."}
        return {"started": True, "kind": kind, "estimated_cost": amount,
                "note": "Läuft im Hintergrund; Ergebnis erscheint in der Fortschrittszeile "
                        "und als fertige Datei im Zielordner."}
    raise V.ValidationError(f"Unbekanntes Werkzeug: {tool}")


def drain_mcp_queue():
    server = STATE.mcp
    if server is None:
        return
    while True:
        try:
            tool, args, fut = server.queue.get_nowait()
        except queue.Empty:
            break
        try:
            result = run_mcp_tool(tool, args)
            fut.set_result(result)
        except Exception as exc:
            fut.set_error(exc)


def mcp_timer():
    drain_mcp_queue()
    drain_results()
    drain_phone_samples()
    return 0.25


def start_mcp():
    p = prefs()
    if p is None:
        return
    if STATE.mcp is not None:
        return
    token = mcp_server.new_token()
    server = mcp_server.MCPServer(host="127.0.0.1", port=p.mcp_port, token=token,
                                   project_dir_getter=project_dir)
    server.start()
    STATE.mcp = server
    # Token nur im UI-Panel anzeigen (nicht loggen, nicht in Datei schreiben).
    report_progress(f"MCP läuft: {server.url} (Token im Panel sichtbar)")
    STATE.mcp_token = token


def stop_mcp():
    if STATE.mcp is not None:
        STATE.mcp.stop()
        STATE.mcp = None
        STATE.mcp_token = ""
        report("MCP-Server gestoppt.")


# ----------------------------------------------------------------------
# Handy-Kamera (Server-Thread -> Queue -> Haupt-Thread)
# ----------------------------------------------------------------------
def _release_qr_preview():
    """QR-Vorschau freigeben (Preview-Collection schliessen)."""
    coll = getattr(STATE, "qr_preview", None)
    if coll is not None:
        try:
            previews.remove(coll)
        except Exception as exc:
            print(f"[llmrouter] QR-Vorschau freigeben: {exc}")
        STATE.qr_preview = None


def user_data_dir():
    """Nutzerverzeichnis von Blender (nie der Projektordner, der geteilt wird)."""
    try:
        path = bpy.utils.user_resource('CONFIG')
    except Exception as exc:
        # Fallback nur, wenn Blender die API nicht kennt: HOME-basierter Pfad.
        print(f"[llmrouter] user_resource CONFIG fehlgeschlagen: {exc}")
        path = os.path.join(os.path.expanduser("~"), ".config", "blender")
    return ensure_dir(os.path.join(path, "llmrouter-blender"))


def phone_cert_paths():
    # Zertifikat, Schluessel und QR gehoeren ins Nutzerverzeichnis von
    # Blender (bpy.utils.user_resource), nicht in den Projektordner.
    base = ensure_dir(os.path.join(user_data_dir(), "phone"))
    cert = os.path.join(base, "phone.crt")
    key = os.path.join(base, "phone.key")
    return cert, key, base


def ensure_phone_cert():
    """Selbst-signiertes Zertifikat in reiner Python erzeugen (ohne openssl).

    Schlaegt das fehl, kommt eine klare Meldung mit Anleitung (CertError);
    es wird nie still auf HTTP zurueckgefallen, weil der Browser sonst die
    Lagesensoren verweigert.
    """
    cert, key, _base = phone_cert_paths()
    ip = phone_server.primary_lan_ip()
    return phone_cert.ensure_phone_cert(cert, key, ip)


def start_phone():
    p = prefs()
    if p is None or not p.phone_enabled:
        report("Handy-Kamera ist in den Einstellungen deaktiviert.", ok=False)
        return False
    if STATE.phone is not None:
        return True
    try:
        cert, key = ensure_phone_cert()
    except Exception as exc:
        # Ohne HTTPS verweigert der Browser die Sensoren: ehrlich abbrechen
        # statt still auf HTTP zurueckzufallen.
        report(f"Handy-Kamera nicht gestartet: {exc}", ok=False)
        raise
    server = phone_server.PhoneServer(host="0.0.0.0", port=p.phone_port,
                                      ttl_seconds=600, cert_file=cert, key_file=key)
    server.start()
    STATE.phone = server
    STATE.phone_base = None
    STATE.phone_reference = None
    STATE.phone_smoother = cammath.AngleSmoother(alpha=float(p.phone_smooth))
    STATE.phone_record = False
    ip = phone_server.primary_lan_ip()
    url = server.page_url(ip)
    _show_phone_qr(url)
    report_progress(f"Handy bereit: {url} (10 Min, nur auf Knopfdruck aktiv)")
    return True


def _qr_pixels(matrix, border=2):
    """QR-Matrix in RGBA-Pixel (Bottom-up, wie Blender-Bilder)."""
    size = len(matrix) + border * 2
    pixels = []
    for y in range(size):
        for x in range(size):
            mx = x - border
            my = (size - 1 - y) - border
            dark = bool(matrix[my][mx]) if (0 <= mx < len(matrix) and 0 <= my < len(matrix)) else False
            v = 0.0 if dark else 1.0
            pixels.extend((v, v, v, 1.0))
    return pixels, size


def _show_phone_qr(url):
    """QR als Vorschau-Bild im Panel anzeigen.

    PBM kann Blender nicht laden (frueher: leeres Bild); deshalb Pixel
    direkt in ein Image schreiben, als PNG ins Nutzerverzeichnis sichern
    und eine Preview-Collection laden (icon_id fuer template_icon/label).
    """
    try:
        matrix = qr.make_matrix(url)
        pixels, size = _qr_pixels(matrix)
        base = ensure_dir(os.path.join(user_data_dir(), "phone"))
        png_path = os.path.join(base, "phone-qr.png")
        old = bpy.data.images.get("llmrouter-phone-qr")
        if old is not None:
            bpy.data.images.remove(old)
        img = bpy.data.images.new("llmrouter-phone-qr", width=size, height=size, alpha=False)
        img.pixels = pixels
        img.update()
        img.filepath_raw = png_path
        img.file_format = 'PNG'
        img.save()
        _release_qr_preview()
        pcol = previews.new()
        pcol.load("phone_qr", png_path, 'IMAGE')
        STATE.qr_preview = pcol
        STATE.phone_qr_image = img
    except Exception as exc:
        report(f"QR konnte nicht erzeugt werden ({exc}); URL steht in der Fortschrittszeile.", ok=False)


def stop_phone():
    if STATE.phone is not None:
        STATE.phone.stop()
        STATE.phone = None
    report("Handy-Kamera gestoppt.")


def drain_phone_samples():
    server = STATE.phone
    if server is None:
        return
    if server.expired():
        stop_phone()
        return
    cam = None
    if bpy.context.scene and bpy.context.scene.camera:
        cam = bpy.context.scene.camera
    if cam is None:
        # Ohne Kamera Samples verwerfen statt Queue zu füllen.
        while True:
            try:
                server.samples.get_nowait()
            except queue.Empty:
                break
        return
    if STATE.phone_smoother is None:
        STATE.phone_smoother = cammath.AngleSmoother(alpha=0.35)
    frame = bpy.context.scene.frame_current
    latest = None
    while True:
        try:
            latest = server.samples.get_nowait()
        except queue.Empty:
            break
    if latest is None:
        return
    smoothed = STATE.phone_smoother.push(latest)
    if STATE.phone_reference is None:
        STATE.phone_reference = smoothed
        STATE.phone_base = tuple(cam.rotation_euler)
        return
    delta = cammath.relative_euler(STATE.phone_reference, smoothed)
    e = cammath.apply_delta_euler(
        tuple(math.degrees(v) for v in STATE.phone_base), delta)
    cam.rotation_euler = (math.radians(e[0]), math.radians(e[1]), math.radians(e[2]))
    if STATE.phone_record:
        cam.keyframe_insert(data_path="rotation_euler", frame=frame)


def zero_phone():
    STATE.phone_reference = None
    if STATE.phone_smoother:
        STATE.phone_smoother.reset()
    report("Handy-Nullpunkt gesetzt (nächstes Sample ist Referenz).")


def _load_models_async():
    """Modellliste des Routers im Hintergrund laden (Netz nie im Haupt-Thread)."""
    if STATE.gen_thread and STATE.gen_thread.is_alive():
        return

    def _worker():
        try:
            client = make_client()
            models = client.list_models()
            STATE.result_queue.put(("models", models))
        except Exception as exc:
            STATE.result_queue.put(("progress", f"Modellliste nicht geladen: {exc}"))

    th = threading.Thread(target=_worker, daemon=True, name="llmrouter-models")
    th.start()
    STATE.models_thread = th


def _model_by_id(model_id):
    for m in getattr(STATE, "models_cache", []) or []:
        if isinstance(m, dict) and str(m.get("id") or "") == model_id:
            return m
    return None


def _resolve_model(kind, model_id):
    """Modellwahl: explizite ID gewinnt, sonst erstes Modell der Art aus dem Cache."""
    if model_id:
        return model_id
    models = getattr(STATE, "models_cache", []) or []
    if models:
        _m, mid = media_client.pick_model(models, kind)
        if mid:
            return mid
    return ""


def _check_aspect_length(model, kind, aspect, length_s, model_id=""):
    """Art/Verhältnis/Länge gegen capabilities prüfen (klare Meldung statt 400)."""
    target = model
    if target is None and model_id:
        target = _model_by_id(model_id)
    if target is None:
        return
    ratios = media_client.aspect_ratios_of(target)
    if aspect and ratios and aspect not in ratios:
        raise RuntimeError(
            f"Seitenverhältnis {aspect!r} wird vom Modell nicht angeboten "
            f"(erlaubt: {', '.join(ratios)}).")
    lengths = media_client.lengths_of(target)
    if length_s and float(length_s) > 0 and lengths:
        if not any(abs(float(length_s) - v) < 1e-9 for v in lengths):
            raise RuntimeError(
                f"Länge {length_s}s wird vom Modell nicht angeboten "
                f"(erlaubt: {', '.join(str(v) for v in lengths)}).")


# ----------------------------------------------------------------------
# Operatoren
# ----------------------------------------------------------------------
class LLMRouterGenerate(Operator):
    bl_idname = "llmrouter.generate"
    bl_label = "Generate Image / Video / 3D"
    bl_description = "Startet eine Erzeugung über den Router (mit Schätzung vorher)"
    bl_options = {'REGISTER', 'UNDO'}

    kind: EnumProperty(name="Art", items=[
        ("image", "Bild", "Bild erzeugen"),
        ("video", "Video", "Video erzeugen"),
        ("3d", "3D", "3D-Modell erzeugen"),
        ("audio", "Audio", "Ton erzeugen")], default="image")
    model: StringProperty(name="Modell (leer = Standard)", default="")
    prompt: StringProperty(name="Prompt", default="", subtype='NONE')
    aspect: StringProperty(name="Seitenverhältnis", default="")
    input_image: StringProperty(
        name="Eingabe-Bild (relativ, z. B. Ansicht/Playblast)",
        description="Wird über den Upload des Routers als Start-Frame/Referenz gesendet",
        default="")
    input_video: StringProperty(
        name="Eingabe-Video (relativ)",
        description="Wird über den Upload des Routers als Video-Eingabe gesendet",
        default="")
    length_s: FloatProperty(name="Length (s, 0 = default)", default=0.0, min=0.0, max=3600.0)
    use_view_as_input: BoolProperty(
        name="Aktuelle Ansicht als Start-Frame",
        description="Rendert die Ansicht und sendet sie als Eingabe (Bild/Video)",
        default=False)

    def draw(self, context):
        layout = self.layout
        layout.prop(self, "kind")
        layout.prop(self, "model")
        layout.prop(self, "prompt")
        layout.prop(self, "aspect")
        layout.prop(self, "length_s")
        layout.prop(self, "input_image")
        layout.prop(self, "input_video")
        layout.prop(self, "use_view_as_input")
        # Modellliste des Routers (cache) als Auswahlhilfe anzeigen.
        models = getattr(STATE, "models_cache", []) or []
        if models:
            box = layout.box()
            box.label(text=f"Router models: {len(models)}")
            for m in models[:12]:
                mid = str(m.get("id") or "")
                mk = media_client.model_kind(m) if isinstance(m, dict) else ""
                box.label(text=f"{mid} ({mk})" if mk else mid)

    def invoke(self, context, event):
        # Modelle des Routers laden (Hintergrund-Thread: Netz nie hier).
        _load_models_async()
        return context.window_manager.invoke_props_dialog(self)

    def execute(self, context):
        if not self.prompt.strip():
            self.report({'ERROR'}, "Prompt fehlt.")
            return {'CANCELLED'}
        # Dialog-Werte auf die Router-Fähigkeiten prüfen (Art/Verhältnis/Länge).
        model = _resolve_model(self.kind, self.model.strip())
        _check_aspect_length(model, self.kind, self.aspect.strip(), self.length_s)
        in_img = self.input_image.strip() or None
        if self.use_view_as_input:
            # Ansichts-Bild rendern (wie Playblast-Einzelbild) und als Eingabe nutzen.
            p2 = prefs()
            base2 = V.safe_rel_path("target_folder", (p2.target_folder or "llmrouter") if p2 else "llmrouter")
            stamp = time.strftime("%Y%m%d-%H%M%S")
            rel = f"{base2}/view-input-{stamp}.png"
            full = rel_under_project(rel)
            sc = bpy.context.scene
            old = sc.render.filepath
            try:
                if bpy.app.background:
                    sc.render.filepath = full
                    bpy.ops.render.render(write_still=True)
                else:
                    try:
                        bpy.ops.render.opengl(write_still=True, filepath=full)
                    except Exception as exc:
                        print(f"[llmrouter] OpenGL-Ansicht fehlgeschlagen ({exc}); normaler Render.")
                        sc.render.filepath = full
                        bpy.ops.render.render(write_still=True)
            finally:
                sc.render.filepath = old
            in_img = rel
        params = {}
        if self.length_s and float(self.length_s) > 0:
            params["duration"] = int(round(float(self.length_s)))
        resolved = _resolve_model(self.kind, self.model.strip())
        started = start_generation(
            self.kind, resolved, self.prompt.strip(),
            self.aspect.strip(), params, estimate_first=True,
            input_image=in_img, input_video=self.input_video.strip() or None)
        if not started:
            self.report({'ERROR'}, STATE.progress["text"] or "Start fehlgeschlagen.")
            return {'CANCELLED'}
        self.report({'INFO'}, "Erzeugung läuft … (Fortschritt unten)")
        return {'FINISHED'}


class LLMRouterEstimate(Operator):
    bl_idname = "llmrouter.estimate"
    bl_label = "Estimate costs"
    bl_description = "Holt die Kostenschätzung für die aktuelle Eingabe"

    kind: EnumProperty(name="Art", items=[
        ("image", "Bild", ""), ("video", "Video", ""), ("3d", "3D", ""),
        ("audio", "Audio", "")], default="image")
    model: StringProperty(name="Modell", default="")
    prompt: StringProperty(name="Prompt", default="")
    aspect: StringProperty(name="Seitenverhältnis", default="")
    length_s: FloatProperty(name="Length (s, 0 = default)", default=0.0, min=0.0, max=3600.0)

    def draw(self, context):
        layout = self.layout
        layout.prop(self, "kind")
        layout.prop(self, "model")
        layout.prop(self, "prompt")
        layout.prop(self, "aspect")
        layout.prop(self, "length_s")
        models = getattr(STATE, "models_cache", []) or []
        if models:
            box = layout.box()
            box.label(text=f"Router models: {len(models)}")
            for m in models[:12]:
                box.label(text=str(m.get("id") or "") if isinstance(m, dict) else str(m))

    def invoke(self, context, event):
        _load_models_async()
        return context.window_manager.invoke_props_dialog(self)

    def execute(self, context):
        try:
            resolved = _resolve_model(self.kind, self.model.strip())
            _check_aspect_length(None, self.kind, self.aspect.strip(), self.length_s, model_id=resolved)
            params = {}
            if self.length_s and float(self.length_s) > 0:
                params["duration"] = int(round(float(self.length_s)))
            client = make_client()
            payload = media_client.build_generation_payload(
                resolved, self.prompt.strip(), kind=self.kind,
                aspect_ratio=self.aspect.strip(), params=params)
            est = client.estimate(payload)
            text = media_client.format_estimate(est)
            STATE.result_queue.put(("progress", f"Schätzung: {text}"))
            self.report({'INFO'}, f"Schätzung: {text}")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterConfirmCost(Operator):
    bl_idname = "llmrouter.confirm_cost"
    bl_label = "Approve cost and start"
    bl_description = "Startet die wartende MCP-Erzeugung mit dem angezeigten Betrag"

    def execute(self, context):
        # Zwischen Freigabe und Start wird neu geschätzt (confirm_pending_cost):
        # Steigt der Betrag, bleibt die Bestätigung offen statt teurer zu starten.
        status, text = confirm_pending_cost()
        if status == "confirm":
            self.report({'WARNING'}, text)
            return {'CANCELLED'}
        if status == "error":
            self.report({'ERROR'}, text)
            return {'CANCELLED'}
        self.report({'INFO'}, "Erzeugung gestartet …")
        return {'FINISHED'}


class LLMRouterRejectCost(Operator):
    bl_idname = "llmrouter.reject_cost"
    bl_label = "Reject cost"
    bl_description = "Verwirft die wartende MCP-Erzeugung"

    def execute(self, context):
        STATE.pending_confirm = None
        report_progress("MCP-Erzeugung verworfen (keine Freigabe).")
        self.report({'INFO'}, "Verworfen.")
        return {'FINISHED'}


class LLMRouterCancel(Operator):
    bl_idname = "llmrouter.cancel"
    bl_label = "Cancel generation"
    bl_description = "Bricht die laufende Erzeugung ab"

    def execute(self, context):
        cancel_generation()
        self.report({'INFO'}, "Abbruch angefordert.")
        return {'FINISHED'}


class LLMRouterBlock(Operator):
    bl_idname = "llmrouter.block"
    bl_label = "Block scene (clay)"
    bl_description = "Legt Platzhalter aus der Beschreibung an (Undo möglich)"
    bl_options = {'REGISTER', 'UNDO'}

    description: StringProperty(name="Beschreibung", default="", subtype='NONE')

    def draw(self, context):
        self.layout.prop(self, "description")

    def invoke(self, context, event):
        return context.window_manager.invoke_props_dialog(self)

    def execute(self, context):
        try:
            result = block_scene({"description": self.description, "items": None,
                                  "collection": "Blocking", "clear_existing": False})
            self.report({'INFO'}, f"{result['count']} Platzhalter angelegt.")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterViewRender(Operator):
    bl_idname = "llmrouter.view_render"
    bl_label = "View to image"
    bl_description = "Rendert die aktuelle 3D-Ansicht als Bild in den Zielordner"
    bl_options = {'REGISTER', 'UNDO'}

    def execute(self, context):
        # OpenGL-Render der aktiven Ansicht; Fallback: normaler Render.
        p = prefs()
        base = V.safe_rel_path("target_folder", (p.target_folder or "llmrouter") if p else "llmrouter")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        rel = f"{base}/view-{stamp}.png"
        full = rel_under_project(rel)
        sc = bpy.context.scene
        old = sc.render.filepath
        try:
            if bpy.app.background:
                sc.render.filepath = full
                bpy.ops.render.render(write_still=True)
            else:
                try:
                    bpy.ops.render.opengl(write_still=True, filepath=full)
                except Exception as exc:
                    print(f"[llmrouter] OpenGL-Ansicht fehlgeschlagen ({exc}); normaler Render.")
                    sc.render.filepath = full
                    bpy.ops.render.render(write_still=True)
            self.report({'INFO'}, f"Bild gespeichert: {rel}")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}
        finally:
            sc.render.filepath = old


class LLMRouterPlayblastOp(Operator):
    bl_idname = "llmrouter.playblast"
    bl_label = "Playblast to video"
    bl_description = "Erzeugt ein Vorschauvideo des Zeitbereichs"
    bl_options = {'REGISTER', 'UNDO'}

    def execute(self, context):
        try:
            out = playblast_render({"output": None, "playblast_type": "FFmpeg"})
            self.report({'INFO'}, f"Playblast: {out['output']} ({out['mode']})")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterDualCondition(Operator):
    bl_idname = "llmrouter.dual_condition"
    bl_label = "Playblast + hero frame to video"
    bl_description = "Renders playblast and hero frame, uploads both with the roles the model offers"
    bl_options = {'REGISTER', 'UNDO'}

    model: StringProperty(name="Model", default="")
    prompt: StringProperty(name="Prompt", default="")

    def draw(self, context):
        layout = self.layout
        layout.prop(self, "model")
        layout.prop(self, "prompt")

    def invoke(self, context, event):
        _load_models_async()
        return context.window_manager.invoke_props_dialog(self)

    def execute(self, context):
        if not self.prompt.strip():
            self.report({'ERROR'}, "Prompt fehlt.")
            return {'CANCELLED'}
        try:
            result = dual_condition_generate(self.model.strip(), self.prompt.strip())
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}
        self.report({'INFO'}, f"Dual conditioning started: {result}")
        return {'FINISHED'}


def dual_condition_generate(model_id, prompt):
    """Playblast + Hero-Frame erzeugen, hochladen, mit Rollen senden.

    Rollen kommen aus ``capabilities.inputs`` des gewählten Modells:
    fehlt die Video- oder Startbild-Rolle, klare Meldung statt
    Weglassen. Sind Modell-Rollen vorhanden, Tiefen-/Normalen-Pass
    als zusätzliche Eingaben, wenn das Modell eine passende Rolle
    (depth/normal) anbietet.
    """
    resolved = _resolve_model("video", model_id)
    model = _model_by_id(resolved) if resolved else None
    if model is None:
        # Modellinfo frisch holen (Netz hier im Hintergrund-Thread des Aufrufers
        # bzw. Haupt-Thread beim Operator — klein, aber ehrlich: ohne Info
        # keine Rollenprüfung möglich).
        try:
            client = make_client()
            author_name = resolved.split("/", 1) if resolved and "/" in resolved else None
            if author_name and len(author_name) == 2:
                model = client.get_model(author_name[0], author_name[1])
        except Exception as exc:
            raise RuntimeError(
                f"Modell '{resolved}' nicht gefunden / Rollen unbekannt: {exc}") from exc
    if model is None:
        raise RuntimeError("Kein Video-Modell gewählt (capabilities.inputs unbekannt).")
    # Playblast + Hero erzeugen (Haupt-Thread-Arbeit).
    stamp = time.strftime("%Y%m%d-%H%M%S")
    pb_rel = f"dual/playblast-{stamp}.mp4"
    pb = playblast_render({"output": pb_rel})
    pb_rel = pb["output"]
    sc = bpy.context.scene
    p = prefs()
    base = V.safe_rel_path("target_folder", (p.target_folder or "llmrouter") if p else "llmrouter")
    f = sc.frame_current
    hero_rel = f"{base}/hero_{f:04d}-{stamp}.png"
    hero_full = rel_under_project(hero_rel)
    old_path = sc.render.filepath
    try:
        sc.render.filepath = hero_full
        bpy.ops.render.render(write_still=True)
    finally:
        sc.render.filepath = old_path
    if not os.path.isfile(hero_full):
        raise RuntimeError(f"Hero-Frame fehlt: {hero_rel}")
    pairs = dual_condition_inputs(model, pb_rel, hero_rel)
    # Alle Eingaben als (Rolle, relativer Pfad): der Worker laedt jede
    # Datei einmal hoch und sendet sie mit genau der Rolle, die das
    # Modell in capabilities.inputs anbietet (kein stilles Weglassen).
    file_inputs = list(pairs)
    # Tiefe/Normalen als Eingabe, wenn das Modell passende Rollen hat.
    roles = model_roles_of(model)
    depth_role = media_client.pick_role(roles, ("depth", "depth_map", "depth_pass"))
    normal_role = media_client.pick_role(roles, ("normal", "normal_map", "normal_pass"))
    if depth_role or normal_role:
        dn = depth_normal_pass({"frame": f, "output_dir": f"{base}/pass-{stamp}"})
        if depth_role:
            file_inputs.append((depth_role, dn["depth"]))
        if normal_role:
            file_inputs.append((normal_role, dn["normal"]))
    started = start_generation(
        "video", resolved, prompt, "", {}, estimate_first=True,
        mode=None, inputs=[], n=1, require_confirm=False,
        input_image=None, input_video=None, file_inputs=file_inputs)
    if not started:
        raise RuntimeError(STATE.progress["text"] or "Dual-Start fehlgeschlagen.")
    return {"playblast": pb_rel, "hero": hero_rel, "roles": file_inputs,
            "note": "Playblast + Hero-Frame mit Modell-Rollen hochgeladen; "
                    "Tiefe/Normalen nur bei passender Rolle des Modells."}


class LLMRouterHeroFrame(Operator):
    bl_idname = "llmrouter.hero_frame"
    bl_label = "Hero frame to image"
    bl_description = "Rendert den aktuellen Frame als Vollbild (Doppelsteuerung zum Playblast)"
    bl_options = {'REGISTER', 'UNDO'}

    def execute(self, context):
        p = prefs()
        base = V.safe_rel_path("target_folder", (p.target_folder or "llmrouter") if p else "llmrouter")
        f = bpy.context.scene.frame_current
        rel = f"{base}/hero_{f:04d}.png"
        full = rel_under_project(rel)
        sc = bpy.context.scene
        old = sc.render.filepath
        try:
            sc.render.filepath = full
            bpy.ops.render.render(write_still=True)
            self.report({'INFO'}, f"Hero-Frame: {rel}")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}
        finally:
            sc.render.filepath = old


class LLMRouterImportGlb(Operator):
    bl_idname = "llmrouter.import_glb"
    bl_label = "Import GLB at cursor"
    bl_description = "Importiert eine .glb aus dem Projektordner am 3D-Cursor"
    bl_options = {'REGISTER', 'UNDO'}

    filepath: StringProperty(name="Pfad", subtype='FILE_PATH')

    def invoke(self, context, event):
        p = prefs()
        start = project_dir()
        if p and p.target_folder:
            cand = os.path.join(start, p.target_folder)
            if os.path.isdir(cand):
                start = cand
        context.window_manager.fileselect_add(self)
        return {'RUNNING_MODAL'}

    def execute(self, context):
        try:
            # Nur Dateien unterhalb des Projektordners akzeptieren.
            rel = os.path.relpath(os.path.abspath(self.filepath), os.path.abspath(project_dir()))
            rel = V.safe_rel_path("path", rel.replace(os.sep, "/"), (".glb", ".gltf"))
            names = import_glb_at_cursor(rel)
            self.report({'INFO'}, f"Importiert: {', '.join(names) or rel}")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterLibraryRefresh(Operator):
    bl_idname = "llmrouter.library_refresh"
    bl_label = "Refresh library"
    bl_description = "Sucht erzeugte Medien im Zielordner"

    def execute(self, context):
        STATE.lib_items = scan_library()
        self.report({'INFO'}, f"{len(STATE.lib_items)} Dateien gefunden.")
        return {'FINISHED'}


class LLMRouterLibraryImport(Operator):
    bl_idname = "llmrouter.library_import"
    bl_label = "Import from library"
    bl_description = "Importiert die gewählte Bibliotheksdatei"
    bl_options = {'REGISTER', 'UNDO'}

    path: StringProperty(name="Pfad", default="")

    def execute(self, context):
        rel = self.path
        if not rel:
            self.report({'ERROR'}, "Keine Datei gewählt.")
            return {'CANCELLED'}
        try:
            lower = rel.lower()
            if lower.endswith((".glb", ".gltf")):
                names = import_glb_at_cursor(rel)
                self.report({'INFO'}, f"Importiert: {', '.join(names)}")
            elif lower.endswith((".png", ".jpg", ".jpeg", ".webp")):
                load_image_into_scene(rel)
                self.report({'INFO'}, f"Bild geladen: {rel}")
            else:
                self.report({'INFO'}, f"Datei liegt bereit: {rel} (kein Direktimport)")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterRouterDownload(Operator):
    bl_idname = "llmrouter.router_download"
    bl_label = "Download from router library"
    bl_description = "Downloads a router generation (image/GLB/video) into the target folder"
    bl_options = {'REGISTER', 'UNDO'}

    job_id: StringProperty(name="Job-ID", default="")
    kind: StringProperty(name="Kind (image/video/3d)", default="image")

    def execute(self, context):
        if not self.job_id.strip():
            self.report({'ERROR'}, "Keine Job-ID gewählt.")
            return {'CANCELLED'}
        try:
            p = prefs()
            base = V.safe_rel_path("target_folder", (p.target_folder or "llmrouter") if p else "llmrouter")
            ext = {"image": "png", "video": "mp4", "3d": "glb"}.get((self.kind or "image").lower(), "png")
            rel = f"{base}/router-{self.job_id.strip()}.{ext}"
            download_router_content(self.job_id.strip(), rel)
            if (self.kind or "").lower() == "3d":
                import_glb_at_cursor(rel)
                self.report({'INFO'}, f"GLB importiert: {rel}")
            elif (self.kind or "").lower() == "image":
                load_image_into_scene(rel)
                self.report({'INFO'}, f"Bild geladen: {rel}")
            else:
                self.report({'INFO'}, f"Video liegt bereit: {rel} (Referenz-Clip)")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


class LLMRouterMcpToggle(Operator):
    bl_idname = "llmrouter.mcp_toggle"
    bl_label = "Toggle local MCP server"
    bl_description = "Startet/stoppt den lokalen MCP-Server (nur 127.0.0.1)"

    def execute(self, context):
        if STATE.mcp is None:
            start_mcp()
        else:
            stop_mcp()
        return {'FINISHED'}


class LLMRouterCopyConnection(Operator):
    bl_idname = "llmrouter.copy_connection"
    bl_label = "Copy MCP connection (JSON)"
    bl_description = "Copies the ready-made MCP client configuration (address + token)"
    bl_options = {'REGISTER'}

    def execute(self, context):
        if STATE.mcp is None:
            self.report({'ERROR'}, "MCP server is not running.")
            return {'CANCELLED'}
        text = mcp_connection_json()
        if not copy_to_clipboard(text):
            # Kein Clipboard-Zugriff (z. B. Hintergrund): Konfiguration im
            # Dialog zeigen, damit der Nutzer sie selbst kopieren kann.
            return context.window_manager.invoke_props_dialog(self)
        self.report({'INFO'}, "MCP-Verbindung in die Zwischenablage kopiert.")
        return {'FINISHED'}

    def draw(self, context):
        layout = self.layout
        layout.label(text="MCP connection (copy manually):")
        for line in mcp_connection_json().splitlines():
            layout.label(text=line)


def mcp_connection_json():
    """Fertige JSON-Konfiguration für MCP-Clients (Adresse + Token)."""
    server = STATE.mcp
    url = server.url if server is not None else "http://127.0.0.1:8765/mcp"
    token = getattr(STATE, "mcp_token", "") or (server.token if server is not None else "")
    config = {
        "mcpServers": {
            "llmrouter-blender": {
                "url": url,
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }
    return json.dumps(config, indent=2, ensure_ascii=False)


def copy_to_clipboard(text):
    """Text in die Zwischenablage kopieren; False, wenn nicht verfügbar.

    Blender 5.2 hat keine programmatische Clipboard-API im Hintergrund;
    mit Fenster geht ``bpy.ops.text.copy`` über einen temporären
    Textblock mit Kontext-Override. Schlägt das fehl, gibt der Aufrufer
    den Text im Dialog aus (nie stillschweigend „kopiert“ melden).
    """
    try:
        block = bpy.data.texts.new("llmrouter-clipboard")
        block.clear()
        block.write(text)
        block.lines.active = block.lines[0] if block.lines else None
        # Auswahl des gesamten Textes setzen (für text.copy).
        try:
            for line in block.lines:
                line.select = True
        except Exception as exc:
            # Ohne Auswahl kopiert text.copy leer — dann ehrlich False melden.
            print(f"[llmrouter] Clipboard-Auswahl: {exc}")
        area = None
        for a in (bpy.context.screen.areas if bpy.context.screen else []):
            if a.type == 'TEXT_EDITOR':
                area = a
                break
        if area is None:
            bpy.data.texts.remove(block)
            return False
        with bpy.context.temp_override(area=area, space_data=bpy.context.space_data):
            bpy.ops.text.copy()
        bpy.data.texts.remove(block)
        return True
    except Exception as exc:
        print(f"[llmrouter] Clipboard: {exc}")
        return False


class LLMRouterPhoneToggle(Operator):
    bl_idname = "llmrouter.phone_toggle"
    bl_label = "Toggle phone tracking"
    bl_description = "Startet/stoppt das Handy-Tracking (nur auf Knopfdruck aktiv)"
    bl_options = {'REGISTER', 'UNDO'}

    def execute(self, context):
        if STATE.phone is None:
            if start_phone():
                self.report({'INFO'}, "Handy-Tracking aktiv (QR im Panel).")
            else:
                self.report({'ERROR'}, STATE.progress["text"])
                return {'CANCELLED'}
        else:
            stop_phone()
        return {'FINISHED'}


class LLMRouterPhoneZero(Operator):
    bl_idname = "llmrouter.phone_zero"
    bl_label = "Set phone zero point"
    bl_description = "Setzt die aktuelle Handy-Lage als Nullpunkt"

    def execute(self, context):
        zero_phone()
        self.report({'INFO'}, "Nullpunkt gesetzt.")
        return {'FINISHED'}


class LLMRouterPhoneRecord(Operator):
    bl_idname = "llmrouter.phone_record"
    bl_label = "Toggle phone keyframe recording"
    bl_description = "Nimmt die Handy-Bewegung als Keyframes auf"

    def execute(self, context):
        STATE.phone_record = not STATE.phone_record
        self.report({'INFO'}, "Aufnahme an." if STATE.phone_record else "Aufnahme aus.")
        return {'FINISHED'}


def scan_library():
    p = prefs()
    base_rel = V.safe_rel_path("target_folder", (p.target_folder or "llmrouter") if p else "llmrouter")
    base = V.resolve_under(project_dir(), base_rel)
    items = []
    if not os.path.isdir(base):
        return items
    exts = (".png", ".jpg", ".jpeg", ".webp", ".mp4", ".mov", ".glb", ".gltf", ".mp3", ".wav")
    for root, _dirs, files in os.walk(base):
        for name in sorted(files):
            if name.lower().endswith(exts):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, project_dir()).replace(os.sep, "/")
                items.append({"name": name, "path": rel})
    items.sort(key=lambda d: d["path"])
    return items


def _router_kind_of(job):
    """Art eines Router-Jobs aus mode/kind ableiten (fuer Vorschau/Import)."""
    mode = str((job or {}).get("mode") or "")
    if "3d" in mode:
        return "3d"
    if "video" in mode:
        return "video"
    if "audio" in mode:
        return "audio"
    return "image"


class LLMRouterRouterRefresh(Operator):
    bl_idname = "llmrouter.router_refresh"
    bl_label = "Refresh router jobs"
    bl_description = "Loads your finished generations from the router"

    def execute(self, context):
        try:
            items = fetch_router_library()
            self.report({'INFO'}, f"{len(items)} Router-Aufträge geladen.")
            return {'FINISHED'}
        except Exception as exc:
            self.report({'ERROR'}, str(exc))
            return {'CANCELLED'}


CLASSES = [
    LLMRouterPrefs,
    LLMRouterGenerate, LLMRouterEstimate, LLMRouterCancel,
    LLMRouterConfirmCost, LLMRouterRejectCost, LLMRouterBlock,
    LLMRouterViewRender, LLMRouterPlayblastOp, LLMRouterHeroFrame,
    LLMRouterImportGlb, LLMRouterLibraryRefresh, LLMRouterLibraryImport,
    LLMRouterMcpToggle, LLMRouterCopyConnection, LLMRouterDualCondition,
    LLMRouterRouterDownload, LLMRouterRouterRefresh,
    LLMRouterPhoneToggle, LLMRouterPhoneZero, LLMRouterPhoneRecord,
]


# ----------------------------------------------------------------------
# Panel in der 3D-Ansicht (N-Leiste, Registerkarte „LLM Router")
# ----------------------------------------------------------------------
class LLMRouterPanel(Panel):
    bl_idname = "VIEW3D_PT_llmrouter"
    bl_label = "LLM Router"
    bl_space_type = 'VIEW_3D'
    bl_region_type = 'UI'
    bl_category = "LLM Router"

    def draw(self, context):
        layout = self.layout
        layout.label(text="Erzeugung", icon='WORLD')
        layout.operator("llmrouter.generate", text="Bild/Video/3D erzeugen")
        layout.operator("llmrouter.estimate", text="Kosten schätzen")
        layout.operator("llmrouter.cancel", text="Abbrechen")
        if STATE.pending_confirm:
            pend = STATE.pending_confirm
            box = layout.box()
            box.label(text=f"Kostenbestätigung: {pend.get('amount')} USD — {pend.get('model') or 'Modell'}")
            box.operator("llmrouter.confirm_cost", text="Freigeben und starten")
            box.operator("llmrouter.reject_cost", text="Ablehnen")

        prog = STATE.progress
        if prog.get("text"):
            row = layout.row()
            row.label(text=prog["text"][-120:], icon='TIME' if prog.get("running") else 'CHECKMARK')

        layout.separator()
        layout.label(text="Blocken & Kamera", icon='CUBE')
        layout.operator("llmrouter.block", text="Szene blocken (Clay)")
        mo = layout.operator("llmrouter.import_glb", text="GLB am Cursor importieren")

        layout.separator()
        layout.label(text="Ausgabe", icon='RENDER_STILL')
        layout.operator("llmrouter.view_render", text="Ansicht → Bild")
        layout.operator("llmrouter.playblast", text="Playblast → Video")
        layout.operator("llmrouter.hero_frame", text="Hero-Frame → Bild")
        layout.operator("llmrouter.dual_condition", text="Playblast + Hero-Frame → Video")

        layout.separator()
        layout.label(text="MCP (lokal)", icon='PLUGIN')
        if STATE.mcp is None:
            layout.operator("llmrouter.mcp_toggle", text="Server starten")
        else:
            layout.label(text=f"Läuft: {STATE.mcp.url}")
            # Token nie nur haelb zeigen: vollstaendige Konfiguration kopieren.
            layout.operator("llmrouter.copy_connection", text="Verbindung kopieren")
            layout.operator("llmrouter.mcp_toggle", text="Server stoppen")

        layout.separator()
        layout.label(text="Handy-Kamera", icon='CAMERA_DATA')
        if STATE.phone is None:
            layout.operator("llmrouter.phone_toggle", text="Tracking starten (QR)")
        else:
            layout.operator("llmrouter.phone_toggle", text="Tracking stoppen")
            layout.operator("llmrouter.phone_zero", text="Nullpunkt setzen")
            layout.operator("llmrouter.phone_record",
                            text="Aufnahme: AN" if STATE.phone_record else "Aufnahme: AUS")
            qr_icon = None
            coll = getattr(STATE, "qr_preview", None)
            if coll is not None:
                try:
                    qr_icon = coll["phone_qr"].icon_id
                except Exception as exc:
                    print(f"[llmrouter] QR-Icon: {exc}")
                    qr_icon = None
            if qr_icon:
                layout.template_icon(qr_icon, scale=6.0)
                layout.label(text="QR mit dem Handy scannen.")
            elif STATE.phone_qr_image is not None:
                layout.label(text="QR-Bild liegt im Nutzerverzeichnis (phone-qr.png).")
        layout.label(text="Einstellungen: Router-Adresse, Schlüssel, Pfade, "
                          "Ordner, MCP- und Handy-Ports.")

        layout.separator()
        layout.label(text="Bibliothek", icon='FILE_FOLDER')
        layout.operator("llmrouter.library_refresh", text="Aktualisieren")
        if not STATE.lib_items:
            layout.label(text="Noch keine Dateien (nach Erzeugung aktualisieren).")
        else:
            for item in STATE.lib_items[:50]:
                row = layout.row(align=True)
                row.label(text=item["name"])
                op = row.operator("llmrouter.library_import", text="Import")
                op.path = item["path"]
        # Eigene fertige Aufträge des Routers (GET /v1/media/generations).
        layout.label(text="Router-Aufträge")
        routers = getattr(STATE, "router_items", []) or []
        if not routers:
            layout.label(text="Keine Router-Aufträge geladen (Import-Knopf unten).")
        else:
            for job in routers[:20]:
                row = layout.row(align=True)
                jid = str(job.get("id") or "")
                row.label(text=f"{jid} {job.get('status', '')}"[:48])
                kind = str(job.get("model") or "")
                op = row.operator("llmrouter.router_download", text="Laden")
                op.job_id = jid
                op.kind = _router_kind_of(job)
        layout.operator("llmrouter.router_refresh", text="Router-Aufträge laden")
        return None



# UI-Uebersetzungen (deutsch). Die bl_label-Texte sind englisch (Projektsprache);
# hier steht die deutsche Fassung je Textschluessel (Blender-Uebersetzungs-API).
_TRANSLATIONS = {
    "de_DE": {
        ("*", "Generate Image / Video / 3D"): "Bild/Video/3D erzeugen",
        ("*", "Estimate costs"): "Kosten schaetzen",
        ("*", "Cancel generation"): "Erzeugung abbrechen",
        ("*", "Approve cost and start"): "Kosten freigeben und starten",
        ("*", "Reject cost"): "Kosten ablehnen",
        ("*", "Block scene (clay)"): "Szene blocken (Clay)",
        ("*", "View to image"): "Ansicht -> Bild",
        ("*", "Playblast to video"): "Playblast -> Video",
        ("*", "Hero frame to image"): "Hero-Frame -> Bild",
        ("*", "Playblast + hero frame to video"): "Playblast + Hero-Frame -> Video",
        ("*", "Import GLB at cursor"): "GLB am Cursor importieren",
        ("*", "Refresh library"): "Bibliothek aktualisieren",
        ("*", "Import from library"): "Aus Bibliothek importieren",
        ("*", "Download from router library"): "Vom Router herunterladen",
        ("*", "Toggle local MCP server"): "Lokalen MCP-Server ein/aus",
        ("*", "Copy MCP connection (JSON)"): "Verbindung kopieren (JSON)",
        ("*", "Toggle phone tracking"): "Handy-Tracking ein/aus",
        ("*", "Set phone zero point"): "Handy-Nullpunkt setzen",
        ("*", "Toggle phone keyframe recording"): "Handy-Aufnahme ein/aus",
        ("*", "LLM Router"): "LLM Router",
    },
}


def register():
    # Fehler durchlassen: Ein still fehlgeschlagener Start ("except: pass")
    # hat frueher ein halb registriertes Add-on ohne Einstellungen hinterlassen.
    # Bei Fehler wird alles bisher Registrierte sauber zurueckgerollt.
    registered = []
    try:
        for cls in CLASSES + [LLMRouterPanel]:
            bpy.utils.register_class(cls)
            registered.append(cls)
        if not bpy.app.timers.is_registered(mcp_timer):
            bpy.app.timers.register(mcp_timer, first_interval=0.25)
        try:
            bpy.app.translations.register(ADDON_ID, _TRANSLATIONS)
        except Exception as exc:
            # Ohne i18n-Support weiterlaufen; englische Labels bleiben gueltig.
            print(f"[llmrouter] Uebersetzungen: {exc}")
    except Exception as exc:
        print(f"[llmrouter] register fehlgeschlagen ({exc}); Rollback laeuft.")
        for cls in reversed(registered):
            try:
                bpy.utils.unregister_class(cls)
            except Exception as exc:
                print(f"[llmrouter] Rollback fehlgeschlagen fuer {cls.__name__}: {exc}")
        raise


def unregister():
    # Server/Timer stoppen; Fehler werden gemeldet, aber das Aufraeumen geht
    # weiter, damit kein halber Zustand zurueckbleibt.
    try:
        stop_phone()
    except Exception as exc:
        print(f"[llmrouter] Handy-Stopp: {exc}")
    try:
        stop_mcp()
    except Exception as exc:
        print(f"[llmrouter] MCP-Stopp: {exc}")
    if bpy.app.timers.is_registered(mcp_timer):
        bpy.app.timers.unregister(mcp_timer)
    try:
        bpy.app.translations.unregister(ADDON_ID)
    except Exception as exc:
        print(f"[llmrouter] Uebersetzungen abmelden: {exc}")
    _release_qr_preview()
    for cls in reversed(CLASSES + [LLMRouterPanel]):
        bpy.utils.unregister_class(cls)
