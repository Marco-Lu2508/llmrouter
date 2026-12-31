"""Strenge Eingabeprüfung — reine Logik ohne ``bpy``.

Jedes MCP-Argument und jede Einstellung läuft hier durch. Fehler sind
verständlich formuliert (deutsch), damit ein Mensch im Blender-Log
und ein MCP-Client die Ursache ohne Quelltext lesen kann. Nichts
hier erwartet ``bpy``; Pfade werden immer relativ zum Projektordner
geprüft, nie absolut aus der Ferne.
"""

import math
import ipaddress
import os
import re


class ValidationError(ValueError):
    """Eingabe läuft gegen eine Regel; Text ist für Nutzer lesbar."""


def _num(name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"'{name}' muss eine Zahl sein (bekommen: {type(value).__name__})")
    v = float(value)
    if not math.isfinite(v):
        raise ValidationError(f"'{name}' muss endlich sein")
    return v


def opt_bool(name, value, default=False):
    if value is None:
        return bool(default)
    if not isinstance(value, bool):
        raise ValidationError(f"'{name}' muss wahr oder falsch sein")
    return value


def opt_int(name, value, default=None, lo=None, hi=None):
    if value is None:
        if default is None:
            raise ValidationError(f"'{name}' fehlt")
        return int(default)
    if isinstance(value, bool) or not isinstance(value, int):
        # JSON-Zahlen kommen oft als float; ganze Werte akzeptieren.
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        else:
            raise ValidationError(f"'{name}' muss eine ganze Zahl sein")
    if lo is not None and value < lo:
        raise ValidationError(f"'{name}' muss mindestens {lo} sein (bekommen: {value})")
    if hi is not None and value > hi:
        raise ValidationError(f"'{name}' darf höchstens {hi} sein (bekommen: {value})")
    return int(value)


def opt_float(name, value, default=None, lo=None, hi=None, lo_exclusive=False):
    if value is None:
        if default is None:
            raise ValidationError(f"'{name}' fehlt")
        return float(default)
    v = _num(name, value)
    if lo is not None:
        if lo_exclusive and not v > lo:
            raise ValidationError(f"'{name}' muss größer als {lo} sein (bekommen: {v:g})")
        if not lo_exclusive and v < lo:
            raise ValidationError(f"'{name}' muss mindestens {lo:g} sein (bekommen: {v:g})")
    if hi is not None and v > hi:
        raise ValidationError(f"'{name}' darf höchstens {hi:g} sein (bekommen: {v:g})")
    return v


def opt_str(name, value, default="", max_len=None, allow_empty=True):
    if value is None:
        value = default
    if not isinstance(value, str):
        raise ValidationError(f"'{name}' muss Text sein")
    if not allow_empty and not value.strip():
        raise ValidationError(f"'{name}' darf nicht leer sein")
    if max_len is not None and len(value) > max_len:
        raise ValidationError(f"'{name}' ist zu lang (höchstens {max_len} Zeichen)")
    return value


def opt_enum(name, value, allowed, default=None):
    if value is None:
        if default is None:
            raise ValidationError(f"'{name}' fehlt")
        return default
    if value not in allowed:
        raise ValidationError(
            f"'{name}' muss eines von {sorted(allowed)} sein (bekommen: {value!r})")
    return value


def opt_vec3(name, value, default=None):
    if value is None:
        if default is None:
            raise ValidationError(f"'{name}' fehlt (drei Zahlen erwartet)")
        return tuple(float(x) for x in default)
    try:
        from .cammath import vec3 as _v3
    except Exception:  # pragma: no cover - Direktimport ohne Paket
        from cammath import vec3 as _v3  # type: ignore
    try:
        return _v3(name, value)
    except ValueError as exc:
        raise ValidationError(str(exc))


def opt_vec3_list(name, value, lo_len=1, hi_len=None):
    if value is None:
        raise ValidationError(f"'{name}' fehlt")
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"'{name}' muss eine Liste von Tripeln sein")
    if hi_len is not None and len(value) > hi_len:
        raise ValidationError(f"'{name}' enthält zu viele Punkte (höchstens {hi_len})")
    if len(value) < lo_len:
        raise ValidationError(f"'{name}' braucht mindestens {lo_len} Punkt(e)")
    return [opt_vec3(f"{name}[{i}]", item) for i, item in enumerate(value)]


_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")


def opt_id(name, value):
    """Sichere Kennung (Modell, Job, Sammlung) ohne Pfadzeichen."""
    v = opt_str(name, value, allow_empty=False)
    if not _ID_RE.match(v):
        raise ValidationError(f"'{name}' enthält ungültige Zeichen: {v!r}")
    return v


def opt_job_id(name, value):
    if isinstance(value, int) and not isinstance(value, bool):
        if value <= 0:
            raise ValidationError(f"'{name}' muss positiv sein")
        return str(value)
    return opt_id(name, value)


def safe_rel_path(name, value, allowed_suffixes=None):
    """Relativer Pfad nur unterhalb des Projektordners.

    Absolute Pfade und ``..``-Ausbrüche werden abgelehnt; der
    Rückgabewert ist immer relativ (POSIX-getrennt), damit Aufrufer
    ihn gefahrlos unter den Projektordner legen können.
    """
    raw = opt_str(name, value, allow_empty=False)
    if "\x00" in raw:
        raise ValidationError(f"'{name}' enthält ungültige Zeichen")
    # Windows-Trenner und Laufwerksbuchstaben wie POSIX behandeln.
    norm = raw.replace("\\", "/")
    if re.match(r"^[A-Za-z]:", norm) or norm.startswith("/"):
        raise ValidationError(f"'{name}' muss relativ zum Projektordner sein: {raw!r}")
    parts = []
    for part in norm.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValidationError(f"'{name}' darf nicht aus dem Projektordner hinaus: {raw!r}")
        parts.append(part)
    if not parts:
        raise ValidationError(f"'{name}' darf nicht leer sein")
    rel = "/".join(parts)
    if allowed_suffixes:
        lower = rel.lower()
        if not any(lower.endswith(s.lower()) for s in allowed_suffixes):
            raise ValidationError(
                f"'{name}' muss auf {_suffixes_text(allowed_suffixes)} enden: {raw!r}")
    return rel


def _suffixes_text(suffixes):
    return ", ".join(suffixes)


def resolve_under(base, rel):
    """``rel`` (schon geprüft) sicher unter ``base`` auflösen."""
    # realpath statt abspath: Ein Symlink im Projektordner führte sonst nach draußen.
    base_abs = os.path.realpath(base)
    cand = os.path.realpath(os.path.join(base_abs, rel.replace("/", os.sep)))
    if os.path.commonpath([base_abs, cand]) != base_abs:
        raise ValidationError("Pfad verlässt den Projektordner")
    return cand


def host_is_loopback(host_header):
    """Prüft den Host-Header: nur 127.0.0.1 / localhost / ::1 erlaubt."""
    if not host_header or not isinstance(host_header, str):
        return False
    # Der ganze Header muss passen, sonst ginge auch „127.0.0.1:8765@fremd“ durch.
    return re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?",
                        host_header.strip().lower()) is not None


def origin_matches_host(origin, host_header):
    """Origin (falls gesendet) muss genau die Adresse sein, unter der die Seite läuft."""
    if not origin:
        return True
    if not isinstance(origin, str) or not host_header:
        return False
    m = re.fullmatch(r"https?://([^/@\s]+)", origin.strip().lower())
    return m is not None and m.group(1) == host_header.strip().lower()


def host_is_ip_or_local(host_header):
    """Nur IP-Adressen und localhost: Fremde Namen (DNS-Rebinding) fallen durch."""
    if not isinstance(host_header, str):
        return False
    m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[0-9.]+|localhost)(:\d{1,5})?", host_header.strip().lower())
    if m is None:
        return False
    host = m.group(1).strip("[]")
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def origin_is_local(origin):
    """Origin leer oder lokal (http/https auf Loopback) ist erlaubt."""
    if origin is None or origin == "":
        return True
    if not isinstance(origin, str):
        return False
    m = re.match(r"^https?://(\[[^\]]+\]|[^/:\s]+)(:\d+)?/?$", origin.strip())
    if not m:
        return False
    host = m.group(1).strip("[]").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def token_matches(expected, provided):
    """Konstantenzeit-Vergleich für Sitzungstoken."""
    if not isinstance(expected, str) or not isinstance(provided, str):
        return False
    if not expected or not provided:
        return False
    import hmac
    return hmac.compare_digest(expected, provided)


def clamp_frames(lo, hi, hard_lo=1, hard_hi=1_000_000):
    a = opt_int("frame_start", lo, lo=hard_lo, hi=hard_hi)
    b = opt_int("frame_end", hi, lo=hard_lo, hi=hard_hi)
    if b < a:
        raise ValidationError("frame_end muss größer oder gleich frame_start sein")
    return a, b
