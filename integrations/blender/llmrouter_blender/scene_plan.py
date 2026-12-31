"""Szenenplanung aus einer Textbeschreibung — reine Logik.

Die Funktion zerlegt eine Beschreibung in Platzhalter ("Clay-Blocking").
Sie ist bewusst einfach und deterministisch: bekannte Formen-Wörter
(Würfel, Kugel, Zylinder …) und Positions-Wörter (links, rechts,
vorne, hinten, oben, unten, Mitte) werden gelesen, alles andere wird
als benannter Würfel in einer Reihe angelegt. Nichts wird geraten,
was nicht im Text steht; die Regeln stehen hier und sind getestet.
"""

import re

try:
    from . import validation as V
except Exception:  # pragma: no cover
    import validation as V  # type: ignore

SHAPES = {
    "würfel": "CUBE", "wuerfel": "CUBE", "cube": "CUBE", "box": "CUBE", "kiste": "CUBE",
    "kugel": "SPHERE", "ball": "SPHERE", "sphere": "SPHERE",
    "zylinder": "CYLINDER", "cylinder": "CYLINDER", "säule": "CYLINDER", "saeule": "CYLINDER",
    "kegel": "CONE", "cone": "CONE",
    "ebene": "PLANE", "plane": "PLANE", "boden": "PLANE", "bodenplatte": "PLANE",
    "tube": "CYLINDER", "rohr": "CYLINDER",
    "torus": "TORUS", "ring": "TORUS",
}

# Positions-Wörter -> Vielfaches der Schrittweite (auf der jeweiligen Achse).
POS_WORDS = {
    "links": ("x", -1.0), "left": ("x", -1.0),
    "rechts": ("x", 1.0), "right": ("x", 1.0),
    "vorne": ("y", -1.0), "front": ("y", -1.0), "vorn": ("y", -1.0),
    "hinten": ("y", 1.0), "back": ("y", 1.0), "hinten": ("y", 1.0),
    "oben": ("z", 1.0), "above": ("z", 1.0), "hoch": ("z", 1.0),
    "unten": ("z", -1.0), "below": ("z", -1.0),
    "mitte": ("x", 0.0), "center": ("x", 0.0), "zentriert": ("x", 0.0),
}

# Mengen-Woerter: Zahlwort/Ziffer -> Anzahl ("zwei Stuehle", "2 chairs").
# Deutsch und Englisch; die Mehrzahl dahinter muss nicht geaendert werden.
QUANTITY_WORDS = {
    "ein": 1, "eine": 1, "einer": 1, "eines": 1, "einem": 1, "einen": 1,
    "zwei": 2, "drei": 3, "vier": 4, "fuenf": 5, "fünf": 5,
    "sechs": 6, "sieben": 7, "acht": 8, "neun": 9, "zehn": 10,
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4,
    "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9, "10": 10,
}


def _quantity_of(tokens):
    """Erste Mengen-Angabe in den Tokens (Zahlwort oder Ziffer), sonst 1."""
    for tok in tokens:
        if tok in QUANTITY_WORDS:
            return QUANTITY_WORDS[tok]
    return 1


STOP = {
    "und", "ein", "eine", "einer", "eines", "der", "die", "das", "ein",
    "auf", "in", "im", "am", "an", "steht", "liegt", "ist", "war", "wird",
    "mit", "ohne", "neben", "über", "unter", "zwischen", "bei", "als",
    "and", "the", "a", "an", "of", "on", "in", "is", "stands", "sits",
    "platz", "platziere", "lege", "stelle", "erzeuge", "mach", "mach",
}

_SPLIT = re.compile(r"[;.\n]+|,\s+(?=(?:ein|eine|zwei|drei|vier|fünf|fuenf|sechs|sie|acht|neun|zehn|der|die|das|[0-9])\b)", re.IGNORECASE)
# Segmentgrenze: "und <Menge>" oder "<Menge>" nach "und" beginnt eine neue Angabe.
_SEGMENT_SPLIT = re.compile(r"\s+(?:und|and)\s+(?=(?:[0-9]+|ein|eine|zwei|drei|vier|fünf|fuenf|sechs|sieben|acht|neun|zehn|one|two|three|four|five|six|seven|eight|nine|ten)\b)", re.IGNORECASE)


def _tokens(text):
    return re.findall(r"[A-Za-zÄÖÜäöüß0-9\-]+", text.lower())


def parse_description(description, items=None):
    """Wandelt Beschreibung + optionale Item-Liste in Platzhalter um.

    Rückgabe: Liste von ``{name, shape, location, scale}``. Explizite
    ``items`` (vom MCP-Client) haben Vorrang und werden streng geprüft.
    """
    out = []
    if items:
        for i, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise V.ValidationError(f"items[{i}] muss ein Objekt sein")
            name = V.opt_str(f"items[{i}].name", raw.get("name"), f"Block{i + 1}", max_len=64)
            shape_word = str(raw.get("shape") or raw.get("type") or "cube").lower()
            shape = SHAPES.get(shape_word, shape_word.upper() if shape_word.upper() in
                               {"CUBE", "SPHERE", "CYLINDER", "CONE", "PLANE", "TORUS", "TORUS"} else "CUBE")
            loc = V.opt_vec3(f"items[{i}].location", raw.get("location"), default=(0.0, 0.0, 0.5))
            scale_in = raw.get("scale")
            if scale_in is None:
                scale = (1.0, 1.0, 1.0)
            elif isinstance(scale_in, (int, float)) and not isinstance(scale_in, bool):
                s = V.opt_float(f"items[{i}].scale", scale_in, lo=0.01, hi=1000.0)
                scale = (s, s, s)
            else:
                scale = V.opt_vec3(f"items[{i}].scale", scale_in, default=(1.0, 1.0, 1.0))
                scale = tuple(min(1000.0, max(0.01, float(c))) for c in scale)
            out.append({"name": name, "shape": shape, "location": loc, "scale": scale})
        return out

    text = (description or "").strip()
    if not text:
        return []
    # Erst nach Grob-Trennern (Semikolon/Punkt/Komma vor neuer Angabe)
    # teilen, dann jede Teilangabe an Mengen-Grenzen ("und zwei ...")
    # in eigene Angaben zerlegen — sonst frisst der erste Mengenwert
    # ("ein Tisch und zwei Stühle") die zweite Angabe.
    coarse = [c.strip() for c in _SPLIT.split(text) if c.strip()]
    clauses = []
    for chunk in coarse or [text]:
        parts = _SEGMENT_SPLIT.split(chunk)
        clauses.extend(p.strip() for p in parts if p.strip())
    if not clauses:
        clauses = [text]
    step = 2.2
    seen_names = set()

    def _unique_name(base):
        name = base
        n = 2
        while name in seen_names:
            name = f"{base}{n}"
            n += 1
        seen_names.add(name)
        return name

    for idx, clause in enumerate(clauses):
        toks = _tokens(clause)
        shape = "CUBE"
        shape_found = False
        for t in toks:
            if t in SHAPES:
                shape = SHAPES[t]
                shape_found = True
                break
        # Name: erstes Inhaltswort, das weder Form noch Stoppwort ist.
        name = ""
        for t in toks:
            if (t not in SHAPES and t not in STOP and t not in POS_WORDS
                    and t not in QUANTITY_WORDS and t not in ("platz", "platziere", "lege", "stelle")):
                name = t
                break
        if not name:
            name = f"Objekt{idx + 1}"
        base = name[:1].upper() + name[1:]
        loc = [0.0, 0.0, 0.5]
        for t in toks:
            if t in POS_WORDS:
                axis, mult = POS_WORDS[t]
                i = {"x": 0, "y": 1, "z": 2}[axis]
                if axis == "z":
                    loc[i] = 0.5 + mult * 1.2
                else:
                    loc[i] = mult * step + (idx - (len(clauses) - 1) / 2.0) * 0.0
        has_pos = any(t in POS_WORDS for t in toks)
        count = _quantity_of(toks)
        # Mengen: "ein Tisch und zwei Stuehle" -> 1 Tisch + 2 Stuehle,
        # nebeneinander gestaffelt statt uebereinander.
        total_before = len(out)
        for k in range(count):
            item_name = base if count == 1 and k == 0 else base if k == 0 else ""
            if k == 0:
                item_name = _unique_name(base)
            else:
                item_name = _unique_name(base)
            item_loc = list(loc)
            if not has_pos:
                item_loc[0] = ((total_before + k) - (len(clauses) - 1) / 2.0) * step if count == 1 else (total_before + k) * step - count * step / 2.0
            elif count > 1:
                item_loc[0] += (k - (count - 1) / 2.0) * step
            if shape == "PLANE":
                item_loc[2] = 0.0
            scale = (2.0, 2.0, 0.1) if shape == "PLANE" else (1.0, 1.0, 1.0)
            out.append({"name": item_name, "shape": shape,
                        "location": tuple(item_loc), "scale": scale})
    return out
