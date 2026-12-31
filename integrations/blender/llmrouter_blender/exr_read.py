"""EXR-Mehrkanal-Lesen in reiner Python (nur NO_COMPRESSION).

Blender schreibt Tiefen-/Normalen-Pässe als mehrteilige
(Multi-Part-)EXR-Datei mit den Teilen ``<ViewLayer>.Combined``,
``<ViewLayer>.Depth`` und ``<ViewLayer>.Normal``. Diese Datei liest
daraus die Kanäle ``Depth.Z`` sowie ``Normal.X/Y/Z`` — ohne
OpenEXR-Bibliothek, nur für unkomprimierte Scanline-Chunks
(``compression == NO_COMPRESSION``). Alles andere wird mit einer
klaren Meldung abgelehnt statt falsch gelesen.
"""

import math
import struct


class ExrError(ValueError):
    """Die EXR-Datei passt nicht zum erwarteten Format."""


def _parse_header(data, pos):
    """Liest einen Teil-Kopf; Rückgabe (Attribute, Position hinter dem Kopf).

    Der Kopf endet mit einem leeren Attributnamen (ein NUL-Byte).
    In Blenders Multi-Part-Dateien steht die Offset-Tabelle direkt
    hinter diesem Byte; die Tabelle wird deshalb ab der Position
    hinter dem NUL-Byte gelesen (erste Chunk-Offset dort).
    """
    attrs = {}
    while True:
        if pos >= len(data):
            raise ExrError("EXR-Header unerwartet zu Ende")
        end = data.find(b"\x00", pos)
        if end < 0:
            raise ExrError("EXR-Header fehlerhaft")
        name = data[pos:end].decode("utf-8", "replace")
        if not name:
            return attrs, end + 1
        pos = end + 1
        end2 = data.find(b"\x00", pos)
        if end2 < 0:
            raise ExrError("EXR-Header fehlerhaft")
        pos = end2 + 1
        if pos + 4 > len(data):
            raise ExrError("EXR-Header abgeschnitten")
        size = struct.unpack("<I", data[pos:pos + 4])[0]
        pos += 4
        if pos + size > len(data):
            raise ExrError("EXR-Header abgeschnitten")
        attrs[name] = data[pos:pos + size]
        pos += size


def _channel_list(raw):
    channels = []  # (name, pixel_type) — Typ 2 = FLOAT (32 Bit)
    i = 0
    while i < len(raw) and raw[i] != 0:
        end = raw.find(b"\x00", i)
        if end < 0:
            raise ExrError("EXR-Kanalliste fehlerhaft")
        name = raw[i:end].decode("utf-8", "replace")
        i = end + 1
        if i + 16 > len(raw):
            raise ExrError("EXR-Kanalliste abgeschnitten")
        ptype = struct.unpack("<i", raw[i:i + 4])[0]
        i += 16  # Typ(4) + pLinear/Reserviert(4) + x/y-Sampling(8)
        channels.append((name, ptype))
    return channels


_SIZEOF = {0: 2, 1: 2, 2: 4}  # UINT/HALF/FLOAT


def _half_to_float(bits):
    # IEEE-754-Halbgenauigkeit in Python-Float wandeln.
    sign = -1.0 if bits & 0x8000 else 1.0
    exp = (bits >> 10) & 0x1F
    frac = bits & 0x3FF
    if exp == 0:
        if frac == 0:
            return sign * 0.0
        return sign * (frac / 1024.0) * (2.0 ** -14)
    if exp == 31:
        return sign * (math.inf if frac == 0 else math.nan)
    return sign * (1.0 + frac / 1024.0) * (2.0 ** (exp - 15))


def read_parts(path):
    """Liest alle Teile einer unkomprimierten Multi-Part-EXR-Datei.

    Rückgabe: ``{teil_name: {kanal_name: [float je Pixel, zeilenweise
    von oben]}}`` plus ``(breite, hoehe)`` je Teil. Indizes der Pixel
    wie in der Datei: Zeile 0 = oben.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 8 or data[:4] != b"\x76\x2f\x31\x01":
        raise ExrError("Keine EXR-Datei (Magic fehlt)")
    pos = 8
    parts = []
    table_pos = None
    while pos < len(data):
        attrs, after = _parse_header(data, pos)
        if "channels" not in attrs or "chunkCount" not in attrs:
            break
        parts.append(attrs)
        # Der nächste Teil-Kopf beginnt direkt hinter dem NUL-Byte.
        # Nach dem letzten Kopf folgt die Offset-Tabelle; sie beginnt
        # in Blenders Multi-Part-Dateien zwei Bytes hinter dem
        # Kopfende (NUL-Byte + ein weiteres Byte), ihr erstes uint64
        # ist die erste Chunk-Position. Die robuste Bestimmung unten
        # (Offsets gegen Dateigrenze/Chunktitel prüfen) fängt das ab.
        table_pos = after
        pos = after
        if pos >= len(data) or not (32 <= data[pos] < 127):
            break
    if not parts or table_pos is None:
        raise ExrError("EXR enthält keine Teile")
    total_chunks = 0
    for attrs in parts:
        total_chunks += struct.unpack("<I", attrs["chunkCount"][:4])[0]
    # Offset-Tabellenbeginn bestimmen: Kandidaten table_pos-1..+2 testen;
    # gültig ist, dessen Offsets alle in der Datei liegen und deren
    # Chunks zu den Teilen passen (erster Chunkwert = Teilindex 0).
    pos = None
    for cand in range(max(0, table_pos - 1), min(len(data), table_pos + 3)):
        if cand + total_chunks * 8 > len(data):
            continue
        trial = [struct.unpack("<Q", data[cand + i * 8:cand + i * 8 + 8])[0]
                 for i in range(total_chunks)]
        if not all(0 < o < len(data) for o in trial):
            continue
        first = struct.unpack("<i", data[trial[0]:trial[0] + 4])[0]
        if first == 0:
            pos = cand
            break
    if pos is None:
        raise ExrError("EXR-Offsettabelle nicht gefunden")
    if pos + total_chunks * 8 > len(data):
        raise ExrError("EXR-Offsettabelle abgeschnitten")
    offsets = [struct.unpack("<Q", data[pos + i * 8:pos + i * 8 + 8])[0]
               for i in range(total_chunks)]
    result = {}
    chunk_index = 0
    for attrs in parts:
        name = attrs.get("name", b"?").decode("utf-8", "replace")
        compression = attrs["compression"][0] if attrs.get("compression") else 0
        if compression != 0:
            raise ExrError(
                f"EXR-Teil '{name}': Kompression {compression} wird nicht "
                "unterstützt (nur NO_COMPRESSION wird gelesen)")
        lo_x, lo_y, hi_x, hi_y = struct.unpack("<4i", attrs["dataWindow"][:16])
        width = hi_x - lo_x + 1
        height = hi_y - lo_y + 1
        channels = _channel_list(attrs["channels"])
        for cname, ptype in channels:
            if ptype not in _SIZEOF:
                raise ExrError(f"EXR-Kanal '{cname}': unbekannter Pixeltyp {ptype}")
        nch = len(channels)
        count = struct.unpack("<I", attrs["chunkCount"][:4])[0]
        # NO_COMPRESSION: ein Chunk je Scanline, Kanäle nacheinander.
        planes = {cname: [0.0] * (width * height) for cname, _ in channels}
        bytes_per_line = width * sum(_SIZEOF[t] for _, t in channels)
        for ci in range(count):
            off = offsets[chunk_index]
            chunk_index += 1
            if off + 12 > len(data):
                raise ExrError("EXR-Chunk außerhalb der Datei")
            # Multipart-Chunk: Teilindex(i32) + y(i32) + Bytezahl(u32) + Daten.
            part_index, y_coord, chunk_bytes = struct.unpack("<iiI", data[off:off + 12])
            row = y_coord - lo_y
            if not (0 <= row < height):
                continue
            chunk = data[off + 12:off + 12 + chunk_bytes]
            if len(chunk) < bytes_per_line:
                raise ExrError("EXR-Chunk abgeschnitten")
            cur = 0
            for cname, ptype in channels:
                plane = planes[cname]
                base = row * width
                if ptype == 2:
                    vals = struct.unpack(f"<{width}f", chunk[cur:cur + width * 4])
                    cur += width * 4
                    plane[base:base + width] = vals
                elif ptype == 1:
                    vals = struct.unpack(f"<{width}H", chunk[cur:cur + width * 2])
                    cur += width * 2
                    for i, bits in enumerate(vals):
                        plane[base + i] = _half_to_float(bits)
                else:
                    vals = struct.unpack(f"<{width}H", chunk[cur:cur + width * 2])
                    cur += width * 2
                    for i, v in enumerate(vals):
                        plane[base + i] = float(v)
        result[name] = (planes, width, height)
    return result
