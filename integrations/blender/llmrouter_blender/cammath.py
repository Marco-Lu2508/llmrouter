"""Kameramathematik in reiner Python (kein ``bpy``).

Konventionen, passend zu Blender:
- Welt: X rechts, Y nach hinten, Z oben (rechtshändig).
- Euler-Winkel in Grad, Reihenfolge XYZ (Blender-Standard).
- Matrizen sind 4x4-Tupel in Zeilenmajor-Reihenfolge.

Die Funktionen hier werden von der MCP-Kamerasteuerung, dem
Handy-Tracking und den Tests genutzt. Sie rechnen ausschließlich
mit Tupeln und Listen, damit sie außerhalb von Blender laufen.
"""

import math

IDENTITY = (1.0, 0.0, 0.0, 0.0,
            0.0, 1.0, 0.0, 0.0,
            0.0, 0.0, 1.0, 0.0,
            0.0, 0.0, 0.0, 1.0)


def _finite(name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} muss eine Zahl sein")
    v = float(value)
    if not math.isfinite(v):
        raise ValueError(f"{name} muss endlich sein")
    return v


def vec3(name, value):
    """Prüft ein 3er-Koordinatentripel und gibt es als Float-Tupel zurück."""
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise ValueError(f"{name} muss drei Zahlen enthalten")
    return tuple(_finite(f"{name}[{i}]", value[i]) for i in range(3))


def pad_path(name, value, lo, hi):
    """Lineare Interpolation mit Weichstart/-ende (Smoothstep)."""
    if lo > hi:
        raise ValueError("Start muss vor Ende liegen")
    if hi == lo:
        return float(lo)
    t = (_finite(name, value) - float(lo)) / (float(hi) - float(lo))
    t = min(1.0, max(0.0, t))
    return float(lo) + t * t * (3.0 - 2.0 * t) * (float(hi) - float(lo))


def lerp(a, b, t):
    return tuple(float(a[i]) + (float(b[i]) - float(a[i])) * float(t) for i in range(3))


def look_at_euler_xyz(pos, target):
    """Euler (XYZ, Grad), sodass die Kamera von ``pos`` nach ``target`` schaut.

    Blender-Kameras zeigen entlang ihrer lokalen -Z-Achse. Aus der
    Blickrichtung (Ziel minus Position) werden Nick und Gier bestimmt;
    der Roll bleibt 0 (kein verdrehtes Bild).
    """
    pos = vec3("pos", pos)
    target = vec3("target", target)
    dx, dy, dz = target[0] - pos[0], target[1] - pos[1], target[2] - pos[2]
    dist = math.sqrt(dx * dx + dy * dy + dz * dz)
    if dist < 1e-9:
        raise ValueError("Position und Ziel müssen verschieden sein")
    # Gier um Z: Kamera -Z zeigt in +Y-Richtung gedreht.
    yaw = math.degrees(math.atan2(dx, dy))
    # Nick um X: positive Blickrichtung nach oben = negatives X-Euler.
    pitch = math.degrees(math.atan2(dz, math.hypot(dx, dy)))
    return (round(-pitch, 6), 0.0, round(yaw, 6))


def orbit_euler_xyz(pos, center, up_hint_z=1.0):
    """Euler für eine Kamera bei ``pos``, die auf ``center`` zielt."""
    return look_at_euler_xyz(pos, center)


def euler_xyz_to_matrix4(euler_deg):
    """XYZ-Euler (Grad) in eine 4x4-Matrix (Zeilenmajor)."""
    rx, ry, rz = (math.radians(float(euler_deg[0])),
                  math.radians(float(euler_deg[1])),
                  math.radians(float(euler_deg[2])))
    cx, sx = math.cos(rx), math.sin(rx)
    cy, sy = math.cos(ry), math.sin(ry)
    cz, sz = math.cos(rz), math.sin(rz)
    # R = Rz * Ry * Rx (Blender XYZ-Reihenfolge, intrinsisch/extrinsisch äquivalent hier)
    m00 = cz * cy
    m01 = cz * sy * sx - sz * cx
    m02 = cz * sy * cx + sz * sx
    m10 = sz * cy
    m11 = sz * sy * sx + cz * cx
    m12 = sz * sy * cx - cz * sx
    m20 = -sy
    m21 = cy * sx
    m22 = cy * cx
    return (m00, m01, m02, 0.0,
            m10, m11, m12, 0.0,
            m20, m21, m22, 0.0,
            0.0, 0.0, 0.0, 1.0)


def matrix4_mul(a, b):
    """4x4-Matrixprodukt a*b (Zeilenmajor-Tupel)."""
    out = []
    for r in range(4):
        for c in range(4):
            s = 0.0
            for k in range(4):
                s += a[r * 4 + k] * b[k * 4 + c]
            out.append(s)
    return tuple(out)


def matrix4_apply(m, v):
    """Wendet eine 4x4-Matrix auf einen Punkt (x, y, z) an."""
    x, y, z = float(v[0]), float(v[1]), float(v[2])
    return (m[0] * x + m[1] * y + m[2] * z + m[3],
            m[4] * x + m[5] * y + m[6] * z + m[7],
            m[8] * x + m[9] * y + m[10] * z + m[11])


def translation_matrix4(pos):
    x, y, z = vec3("pos", pos)
    return (1.0, 0.0, 0.0, x,
            0.0, 1.0, 0.0, y,
            0.0, 0.0, 1.0, z,
            0.0, 0.0, 0.0, 1.0)


def matrix_world(pos, euler_xyz_deg):
    """Weltmatrix aus Position und XYZ-Euler (Grad)."""
    return matrix4_mul(translation_matrix4(pos), euler_xyz_to_matrix4(euler_xyz_deg))


def smooth_angle_deg(prev, new, alpha):
    """Exponentielle Glättung eines Winkels über die 360°-Grenze hinweg."""
    a = _finite("alpha", alpha)
    if not 0.0 < a <= 1.0:
        raise ValueError("alpha muss zwischen 0 und 1 liegen")
    p = _finite("prev", prev)
    n = _finite("new", new)
    # Kürzester Drehweg: Differenz auf [-180, 180) falten.
    diff = (n - p + 180.0) % 360.0 - 180.0
    return p + diff * a


def wrap_angle_deg(value):
    """Winkel auf [0, 360) falten."""
    v = _finite("value", value)
    return v % 360.0


class AngleSmoother:
    """Glatte drei Winkel (Alpha/Beta/Gamma) unabhängig über Wrap-Grenzen."""

    def __init__(self, alpha=0.35):
        a = _finite("alpha", alpha)
        if not 0.0 < a <= 1.0:
            raise ValueError("alpha muss zwischen 0 und 1 liegen")
        self.alpha = a
        self._state = None

    def reset(self):
        self._state = None

    def push(self, angles):
        """Nimmt (alpha, beta, gamma) in Grad und gibt geglättete Werte zurück."""
        vals = vec3("angles", angles)
        if self._state is None:
            self._state = vals
            return vals
        self._state = tuple(
            smooth_angle_deg(self._state[i], vals[i], self.alpha) for i in range(3))
        return self._state


def device_to_camera_euler(alpha_deg, beta_deg, gamma_deg, base_euler_xyz=None):
    """Handy-Lage (DeviceOrientation) in Kamera-Euler (XYZ, Grad) übersetzen.

    Das Handy liefert Alpha (Kompass, 0=Nord), Beta (Neigung vorn/hinten)
    und Gamma (Neigung links/rechts). Für die Szene interessiert nur die
    relative Drehung gegenüber dem Nullpunkt: ``base_euler_xyz`` ist die
    Kamera-Ausrichtung beim Nullen, die Handy-Deltas werden darauf
    addiert. Dadurch muss niemand die Handy-Achsen zu Blender-Achsen
    umrechnen; der Nullpunkt entscheidet, was „geradeaus" heißt.
    """
    a = _finite("alpha", alpha_deg)
    b = _finite("beta", beta_deg)
    g = _finite("gamma", gamma_deg)
    base = (0.0, 0.0, 0.0) if base_euler_xyz is None else vec3("base_euler_xyz", base_euler_xyz)
    # Beta -> Nick (X), Gamma -> Roll-Achse (Z der Szene wird Y-Euler),
    # Alpha -> Gier (Z). Vorzeichen: Handy kippt nach vorn = Kamera schaut
    # weiter nach unten, also positives Beta = positiver X-Euler.
    return (base[0] + b, base[1] + g, base[2] - a)


def relative_euler(reference, current):
    """Differenz current - reference je Achse (ohne Wrap-Faltung)."""
    r = vec3("reference", reference)
    c = vec3("current", current)
    return (c[0] - r[0], c[1] - r[1], c[2] - r[2])


def apply_delta_euler(base, delta):
    """``delta`` auf ``base`` addieren (XYZ-Euler, Grad)."""
    b = vec3("base", base)
    d = vec3("delta", delta)
    return (b[0] + d[0], b[1] + d[1], b[2] + d[2])
