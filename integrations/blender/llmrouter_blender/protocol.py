"""MCP-Tool-Definitionen und reine Werkzeug-Logik (ohne ``bpy``).

Der MCP-Server spricht JSON-RPC 2.0 über Streamable HTTP (einfache
POST-Anfragen, kein Session-Lifecycle nötig). Die hier definierten
Werkzeuge haben feste Schemas; die eigentliche Blender-Arbeit
geschieht in ``main.py`` über den Haupt-Thread. Alles Prüfbare —
Schema, Parameterregeln, Antwortformen — steht hier, damit es ohne
Blender getestet werden kann.
"""

import json

try:
    from . import validation as V
except Exception:  # pragma: no cover
    import validation as V  # type: ignore

PROTOCOL_VERSION = "2025-03-26"
SERVER_NAME = "llmrouter-blender"
SERVER_VERSION = "0.1.0"

# Werkzeugnamen sind stabil; Clients können sich darauf verlassen.
TOOL_NAMES = (
    "scene_info",
    "block_scene",
    "camera_move",
    "check_renders",
    "playblast",
    "depth_normal_pass",
    "import_glb",
    "generate_media",
)


def tool_definitions():
    """MCP-``tools/list``-Antwort mit festen JSON-Schemas."""
    return [
        {
            "name": "scene_info",
            "description": "Info über aktive Szene, Kamera, Objekte, Zeitbereich und Projektordner.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "block_scene",
            "description": "Clay-Blocking: legt einfache Platzhalter (Würfel/Kugeln/Zylinder) aus einer Szenenbeschreibung an. Jede Änderung ist ein Undo-Schritt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "description": {"type": "string", "description": "Textbeschreibung der Szene"},
                    "items": {"type": "array", "items": {"type": "object"}},
                    "collection": {"type": "string"},
                    "clear_existing": {"type": "boolean", "default": False},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "camera_move",
            "description": "Kamerafahrt anlegen: dolly, orbit, crane oder rail. Legt Keyframes an; Undo möglich.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["dolly", "orbit", "crane", "rail"]},
                    "target": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                    "start": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                    "end": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                    "path": {"type": "array", "items": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3}},
                    "frame_start": {"type": "integer"},
                    "frame_end": {"type": "integer"},
                    "radius": {"type": "number"},
                    "height": {"type": "number"},
                    "angle_deg": {"type": "number"},
                    "create_camera": {"type": "boolean", "default": False},
                },
                "required": ["kind"],
                "additionalProperties": False,
            },
        },
        {
            "name": "check_renders",
            "description": "Prüfbilder an Anfang, Mitte und Ende des Zeitbereichs rendern (klein, schnell).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "percent": {"type": "integer", "default": 25},
                    "frames": {"type": "array", "items": {"type": "integer"}},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "playblast",
            "description": "Playblast (OpenGL-Vorschauvideo oder Bildsequenz-Fallback) im Projektordner erzeugen.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "output": {"type": "string", "description": "Relativer Zielpfad im Projektordner"},
                    "playblast_type": {"type": "string", "enum": ["FFmpeg", "Anim"], "default": "FFmpeg"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "depth_normal_pass",
            "description": "Depth- und Normal-Pass eines Frames rendern (für Compositing/Analyse).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "frame": {"type": "integer"},
                    "output_dir": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "import_glb",
            "description": "Eine .glb-Datei aus dem Projektordner importieren (am 3D-Cursor, wenn gewünscht).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relativer Pfad im Projektordner"},
                    "at_cursor": {"type": "boolean", "default": True},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "generate_media",
            "description": "Bild-, Video-, Audio- oder 3D-Erzeugung über den LLM Router starten. Vor dem kostenpflichtigen Start muss der Nutzer den Betrag in Blender bestätigen (oder ein Tageslimit gilt).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["image", "video", "audio", "3d"]},
                    "model": {"type": "string"},
                    "mode": {"type": "string"},
                    "prompt": {"type": "string"},
                    "aspect_ratio": {"type": "string"},
                    "params": {"type": "object"},
                    "inputs": {"type": "array", "items": {"type": "object", "properties": {"role": {"type": "string"}, "url": {"type": "string"}}, "required": ["role", "url"]}},
                    "n": {"type": "integer", "minimum": 1, "maximum": 16},
                    "input_image": {"type": "string", "description": "Relativer Pfad im Projektordner (wird hochgeladen, Start-Frame/Referenz)"},
                    "input_video": {"type": "string", "description": "Relativer Pfad im Projektordner (wird hochgeladen)"},
                },
                "required": ["kind", "prompt"],
                "additionalProperties": False,
            },
        },
    ]


def _reject_unknown(tool, args, allowed):
    if not isinstance(args, dict):
        raise V.ValidationError(f"Argumente für '{tool}' müssen ein Objekt sein")
    extra = sorted(set(args.keys()) - set(allowed))
    if extra:
        raise V.ValidationError(
            f"Unbekannte Parameter für '{tool}': {', '.join(extra)}")


def validate_block_scene(args):
    """Prüft ``block_scene`` und gibt normalisierte Platzhalter zurück."""
    _reject_unknown("block_scene", args, {"description", "items", "collection", "clear_existing"})
    description = V.opt_str("description", args.get("description"), "", max_len=2000)
    items = args.get("items")
    if items is not None and not isinstance(items, list):
        raise V.ValidationError("'items' muss eine Liste sein")
    if items is not None and len(items) > 64:
        raise V.ValidationError("'items' enthält zu viele Platzhalter (höchstens 64)")
    collection = V.opt_str("collection", args.get("collection"), "Blocking", max_len=64)
    clear = V.opt_bool("clear_existing", args.get("clear_existing"), False)
    return {"description": description, "items": items, "collection": collection,
            "clear_existing": clear}


def validate_camera_move(args):
    """Prüft ``camera_move`` je nach Art und gibt Normalform zurück."""
    _reject_unknown("camera_move", args,
                    {"kind", "target", "start", "end", "path", "frame_start", "frame_end",
                     "radius", "height", "angle_deg", "create_camera"})
    kind = V.opt_enum("kind", args.get("kind"), {"dolly", "orbit", "crane", "rail"})
    fs = V.opt_int("frame_start", args.get("frame_start"), lo=1, hi=1_000_000)
    fe = V.opt_int("frame_end", args.get("frame_end"), lo=1, hi=1_000_000)
    if fe < fs:
        raise V.ValidationError("frame_end muss größer oder gleich frame_start sein")
    target = V.opt_vec3("target", args.get("target"), default=(0.0, 0.0, 0.0))
    out = {"kind": kind, "frame_start": fs, "frame_end": fe, "target": target,
           "create_camera": V.opt_bool("create_camera", args.get("create_camera"), False)}
    if kind == "dolly":
        out["start"] = V.opt_vec3("start", args.get("start"))
        out["end"] = V.opt_vec3("end", args.get("end"))
    elif kind == "orbit":
        out["radius"] = V.opt_float("radius", args.get("radius"), lo=0.0, hi=10000.0, lo_exclusive=True)
        out["height"] = V.opt_float("height", args.get("height"), default=None, lo=-10000.0, hi=10000.0)
        out["angle_deg"] = V.opt_float("angle_deg", args.get("angle_deg"), default=180.0, lo=-720.0, hi=720.0)
        if args.get("start") is not None:
            out["start"] = V.opt_vec3("start", args.get("start"))
    elif kind == "crane":
        out["start"] = V.opt_vec3("start", args.get("start"))
        out["end"] = V.opt_vec3("end", args.get("end"))
    elif kind == "rail":
        out["path"] = V.opt_vec3_list("path", args.get("path"), lo_len=2, hi_len=64)
        out["end_frame_points"] = None
    return out


def validate_check_renders(args):
    _reject_unknown("check_renders", args, {"percent", "frames"})
    percent = V.opt_int("percent", args.get("percent"), default=25, lo=1, hi=100)
    frames = args.get("frames")
    if frames is not None:
        if not isinstance(frames, list) or len(frames) > 16:
            raise V.ValidationError("'frames' muss eine Liste mit höchstens 16 Frames sein")
        frames = [V.opt_int(f"frames[{i}]", f, lo=1, hi=1_000_000) for i, f in enumerate(frames)]
    return {"percent": percent, "frames": frames}


def validate_playblast(args):
    _reject_unknown("playblast", args, {"output", "playblast_type"})
    output = args.get("output")
    if output is None:
        output = V.safe_rel_path("output", "playblast.mp4", allowed_suffixes=(".mp4", ".avi", ".mov"))
    else:
        output = V.safe_rel_path("output", output, allowed_suffixes=(".mp4", ".avi", ".mov"))
    ptype = V.opt_enum("playblast_type", args.get("playblast_type"), {"FFmpeg", "Anim"}, default="FFmpeg")
    return {"output": output, "playblast_type": ptype}


def validate_depth_normal(args):
    _reject_unknown("depth_normal_pass", args, {"frame", "output_dir"})
    frame = V.opt_int("frame", args.get("frame"), lo=1, hi=1_000_000)
    out_dir = args.get("output_dir") or "renders/pass"
    out_dir = V.safe_rel_path("output_dir", out_dir)
    return {"frame": frame, "output_dir": out_dir}


def validate_import_glb(args):
    _reject_unknown("import_glb", args, {"path", "at_cursor"})
    path = V.safe_rel_path("path", args.get("path"), allowed_suffixes=(".glb", ".gltf"))
    at_cursor = V.opt_bool("at_cursor", args.get("at_cursor"), True)
    return {"path": path, "at_cursor": at_cursor}


def validate_generate_media(args):
    _reject_unknown("generate_media", args,
                    {"kind", "model", "mode", "prompt", "aspect_ratio", "params",
                     "inputs", "n", "input_image", "input_video"})
    kind = V.opt_enum("kind", args.get("kind"), {"image", "video", "audio", "3d"})
    prompt = V.opt_str("prompt", args.get("prompt"), allow_empty=False, max_len=4000)
    model = args.get("model")
    if model is not None:
        model = V.opt_str("model", model, max_len=256)
    mode = args.get("mode")
    if mode is not None:
        mode = V.opt_str("mode", mode, max_len=64)
    aspect = args.get("aspect_ratio")
    if aspect is not None:
        aspect = V.opt_str("aspect_ratio", aspect, max_len=16)
    params = args.get("params")
    if params is not None and not isinstance(params, dict):
        raise V.ValidationError("'params' muss ein Objekt sein")
    inputs = args.get("inputs") or []
    if not isinstance(inputs, list) or len(inputs) > 16:
        raise V.ValidationError("'inputs' muss eine Liste mit höchstens 16 Einträgen sein")
    clean_inputs = []
    for i, it in enumerate(inputs):
        if not isinstance(it, dict):
            raise V.ValidationError(f"'inputs[{i}]' muss ein Objekt sein")
        role = V.opt_str(f"inputs[{i}].role", it.get("role"), allow_empty=False, max_len=64)
        url = V.opt_str(f"inputs[{i}].url", it.get("url"), allow_empty=False, max_len=4096)
        clean_inputs.append({"role": role, "url": url})
    n = V.opt_int("n", args.get("n"), default=1, lo=1, hi=16)
    img = args.get("input_image")
    if img is not None:
        img = V.safe_rel_path("input_image", img, allowed_suffixes=(".png", ".jpg", ".jpeg", ".webp"))
    vid = args.get("input_video")
    if vid is not None:
        vid = V.safe_rel_path("input_video", vid, allowed_suffixes=(".mp4", ".mov", ".webm"))
    return {"kind": kind, "model": model, "mode": mode, "prompt": prompt,
            "aspect_ratio": aspect, "params": dict(params or {}),
            "inputs": clean_inputs, "n": n,
            "input_image": img, "input_video": vid}


VALIDATORS = {
    "block_scene": validate_block_scene,
    "camera_move": validate_camera_move,
    "check_renders": validate_check_renders,
    "playblast": validate_playblast,
    "depth_normal_pass": validate_depth_normal,
    "import_glb": validate_import_glb,
    "generate_media": validate_generate_media,
    "scene_info": lambda a: {},
}


def make_result(payload, tool=""):
    """Einheitliche MCP-Erfolgsantwort (text + strukturiert)."""
    text = json.dumps(payload, ensure_ascii=False)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": False,
    }


def make_error(message):
    return {
        "content": [{"type": "text", "text": str(message)}],
        "isError": True,
    }
