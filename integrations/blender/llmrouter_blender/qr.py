"""QR-Code-Erzeugung in reiner Python (kein ``bpy``, keine Fremdlib).

Erzeugt eine QR-Matrix als Liste von Listen (True = dunkel) für
Byte-Payloads. Implementiert der Reihe nach, was ein Decoder
braucht: Galois-Feld, Reed-Solomon, Maskenwahl und
Format-/Versionsinformation. Bewusst klein gehalten (bis Version
10), weil die Handy-URL kurz ist; längere Texte werden klar
abgelehnt statt still zu scheitern.
"""

# Galois-Feld GF(256) mit Generatorpolynom x^8+x^4+x^3+x^2+1 (0x11D).
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_divisor(deg):
    # Generator (x-a^0)(x-a^1)...(x-a^(deg-1)) in GF(256), Koeffizienten
    # von der höchsten zur niedrigsten Potenz, führender Koeffizient 1.
    result = [1]
    root = 1
    for _ in range(deg):
        # Mit (x - root) multiplizieren: neue = alte*x XOR alte*(-root)=alte*root
        nxt = [0] * (len(result) + 1)
        for j, c in enumerate(result):
            nxt[j] ^= c
            nxt[j + 1] ^= _mul(c, root)
        result = nxt
        root = _mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    # Polynomdivision: EC = Rest von data * x^deg geteilt durch divisor.
    deg = len(divisor) - 1
    result = list(data) + [0] * deg
    for i in range(len(data)):
        coef = result[i]
        if coef:
            for j in range(len(divisor)):
                result[i + j] ^= _mul(divisor[j], coef)
    return result[len(data):]


def _bit_len(n):
    return n.bit_length()


# (EC-Codewords je Block, Anzahl Blöcke Gruppe 1/2) für Fehlerkorrektur M.
_EC_TABLE = {
    1: (10, [1, 0]), 2: (16, [1, 0]), 3: (26, [1, 0]), 4: (18, [2, 0]),
    5: (24, [2, 0]), 6: (16, [4, 0]), 7: (18, [4, 0]), 8: (22, [2, 2]),
    9: (22, [3, 2]), 10: (26, [2, 2]),
}
# Gesamte Codewörter je Version.
_TOTAL_CW = {1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346}
# Byte-Kapazität bei M.
_BYTE_CAP = {1: 14, 2: 26, 3: 42, 4: 62, 5: 84, 6: 106, 7: 122, 8: 152, 9: 180, 10: 213}


def _choose_version(nbytes):
    # Nur Versionen 1–6: deren Ausrichtungsmuster sind hier exakt
    # implementiert und gegen eine Referenzbibliothek geprüft. Die
    # Handy-URL (IP, Port, Token) bleibt deutlich unter 106 Bytes.
    for v in range(1, 7):
        if nbytes <= _BYTE_CAP[v]:
            return v
    raise ValueError(
        "QR-Text ist zu lang (höchstens 106 Bytes; die Handy-URL bleibt darunter)")


def _data_codewords(payload, version):
    bits = []

    def put(value, length):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)  # Byte-Modus
    put(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        put(b, 8)
    total_bits = _TOTAL_CW[version] * 8
    ec_len, (g1, g2) = _EC_TABLE[version]
    num_blocks = g1 + g2
    data_total = _TOTAL_CW[version] - ec_len * num_blocks
    cap_bits = data_total * 8
    put(0, min(4, cap_bits - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    pads = (0xEC, 0x11)
    i = 0
    while len(bits) < cap_bits:
        put(pads[i % 2], 8)
        i += 1
    return bits


def _blocks(bits, version):
    ec_len, (g1, g2) = _EC_TABLE[version]
    total = _TOTAL_CW[version]
    data_total = total - ec_len * (g1 + g2)
    short_block = total // (g1 + g2)
    long_count = total % (g1 + g2)
    blocks = []
    # Kurze Blöcke zuerst (Gruppe 1), dann lange (Gruppe 2).
    k = 0
    raw = []
    for _ in range(g1):
        raw.append(short_block - ec_len)
    for _ in range(g2):
        raw.append(short_block + 1 - ec_len)
    pos = 0
    for blen in raw:
        block = []
        for _ in range(blen):
            byte = 0
            for _ in range(8):
                byte = (byte << 1) | bits[pos]
                pos += 1
            block.append(byte)
        blocks.append(block)
    divisor = _rs_divisor(ec_len)
    out = []
    ecs = []
    maxlen = max(len(b) for b in blocks)
    for i in range(maxlen):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for b in blocks:
        ecs.append(_rs_remainder(b, divisor))
    for i in range(ec_len):
        for e in ecs:
            out.append(e[i])
    # Restbits je Version (0..7) als 0 anhängen.
    rest = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}[version]
    final_bits = []
    for byte in out:
        for i in range(7, -1, -1):
            final_bits.append((byte >> i) & 1)
    final_bits.extend([0] * rest)
    return final_bits


def _size(version):
    return 17 + 4 * version


def _base_matrix(version):
    size = _size(version)
    m = [[None] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_fn(x, y, val):
        if 0 <= x < size and 0 <= y < size:
            m[y][x] = val
            func[y][x] = True

    def finder(cx, cy):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if not (0 <= x < size and 0 <= y < size):
                    continue
                dist = max(abs(dx), abs(dy))
                set_fn(x, y, dist != 2 and dist != 4)

    finder(3, 3)
    finder(size - 4, 3)
    finder(3, size - 4)
    # Timing-Muster
    for i in range(size):
        if not func[6][i]:
            set_fn(i, 6, i % 2 == 0)
        if not func[i][6]:
            set_fn(6, i, i % 2 == 0)
    # Ausrichtungspunkte
    if version >= 2:
        coords = _alignment_coords(version)
        for cy in coords:
            for cx in coords:
                if (cx == 6 and cy == 6) or (cx == 6 and cy == size - 7) or \
                        (cx == size - 7 and cy == 6):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        set_fn(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    # Dunkles Modul + reservierte Formatbereiche
    set_fn(8, size - 8, True)
    for i in range(9):
        if m[8][i] is None:
            func[8][i] = True
            m[8][i] = False
        if m[i][8] is None:
            func[i][8] = True
            m[i][8] = False
    for i in range(8):
        if m[8][size - 1 - i] is None:
            func[8][size - 1 - i] = True
            m[8][size - 1 - i] = False
        if m[size - 1 - i][8] is None:
            func[size - 1 - i][8] = True
            m[size - 1 - i][8] = False
    if version >= 7:
        for i in range(6):
            for j in range(3):
                func[size - 11 + j][i] = True
                func[i][size - 11 + j] = True
                m[size - 11 + j][i] = False
                m[i][size - 11 + j] = False
    return m, func


def _alignment_coords(version):
    first, last = 6, _size(version) - 7
    if version == 1:
        return []
    if version == 2:
        return [6, 18]
    # Schrittweiten aus der Spezifikation (vereinfacht angenähert, für
    # die hier verwendeten kurzen URLs reicht Version <= 6 sicher;
    # höhere Versionen werden vom Aufrufer vermieden).
    steps = {3: 22, 4: 26, 5: 30, 6: 34, 7: 22, 8: 24, 9: 26, 10: 28}
    step = steps.get(version, 26)
    coords = [first]
    pos = last
    while len(coords) < 7 and pos > first + step:
        coords.insert(1, pos)
        pos -= step
    coords.append(last)
    return sorted(set(coords))


def _place_data(m, func, bits):
    size = len(m)
    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for c in (col, col - 1):
                if func[row][c]:
                    continue
                bit = bits[idx] if idx < len(bits) else 0
                idx += 1
                m[row][c] = bool(bit)
        upward = not upward
        col -= 2


def _format_bits(mask):
    # 5 Datenbits (EC-Level M=00, dann Maske), BCH(15,5) mit Generator
    # 0x537, XOR-Maske 0x5412. Verifiziert gegen die Spec-Tabelle, z. B.
    # (M, Maske 0) = 101010000010010, (L, Maske 0) = 111011111000100.
    data = (0b00 << 3) | mask
    d = data << 10
    g = 0b10100110111
    for i in range(14, 9, -1):
        if d & (1 << i):
            d ^= g << (i - 10)
    return (d | (data << 10)) ^ 0x5412


def _version_bits(version):
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | (rem & 0xFFF)


def _apply_format(m, mask, version):
    # Platzierung nach ISO/IEC 18004: Bit i (0 = LSB) landet an festen
    # Positionen; die dunkle Modulzelle (8, size-8) ist immer dunkel
    # und gehört zu keiner der beiden Format-Kopien.
    size = len(m)
    bits = _format_bits(mask)

    def bit(i):
        return bool((bits >> i) & 1)

    # Vertikale Kopie oben links (Spalte 8): Bit 0..5 in Zeilen 0..5,
    # Bit 6 in Zeile 7, Bit 7 in Zeile 8, Bit 8 in (8,8), Bit 9..14
    # in Zeilen size-15+9 .. size-1. Zeile 6 ist Timing.
    for i in range(6):
        m[i][8] = bit(i)
    m[7][8] = bit(6)
    m[8][8] = bit(7)
    # Bit 8 in der horizontalen Kopie und Bit 9..14 vertikal unten:
    for i in range(9, 15):
        m[size - 15 + i][8] = bit(i)
    # Horizontale Kopie (Zeile 8).
    for i in range(8):
        m[8][size - 1 - i] = bit(i)
    m[8][8] = bit(8)
    for i in range(9, 15):
        m[8][15 - i - 1] = bit(i)
    m[size - 8][8] = True
    if version >= 7:
        vb = _version_bits(version)
        vval = [(vb >> i) & 1 for i in range(17, -1, -1)]
        for i in range(18):
            m[i // 3][size - 11 + i % 3] = bool(vval[i])
            m[size - 11 + i % 3][i // 3] = bool(vval[i])


def _mask_bit(mask, x, y):
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (y // 2 + x // 3) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x * y) % 3 + (x + y) % 2) % 2 == 0


def _penalty(m):
    size = len(m)
    score = 0
    # Regel 1: Reihen gleicher Module
    for row in m:
        run = 1
        for i in range(1, size):
            if row[i] == row[i - 1]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    for x in range(size):
        run = 1
        for y in range(1, size):
            if m[y][x] == m[y - 1][x]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    # Regel 2: 2x2-Blöcke
    for y in range(size - 1):
        for x in range(size - 1):
            if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                score += 3
    # Regel 4: Verhältnis dunkel/hell
    dark = sum(1 for row in m for c in row if c)
    total = size * size
    percent = dark * 100 // total
    score += abs(percent - 50) // 5 * 10
    return score


def make_matrix(text):
    """QR-Matrix (Liste von Zeilen, True = dunkel) für kurzen Text."""
    if not isinstance(text, str) or not text:
        raise ValueError("QR-Text darf nicht leer sein")
    payload = text.encode("utf-8")
    version = _choose_version(len(payload))
    bits = _blocks(_data_codewords(payload, version), version)
    best = None
    best_mask = 0
    best_score = None
    for mask in range(8):
        m, func = _base_matrix(version)
        _place_data(m, func, bits)
        for y in range(len(m)):
            for x in range(len(m)):
                if not func[y][x] and _mask_bit(mask, x, y):
                    m[y][x] = not m[y][x]
        _apply_format(m, mask, version)
        score = _penalty(m)
        if best_score is None or score < best_score:
            best_score = score
            best_mask = mask
            best = [row[:] for row in m]
    return best


def to_pbm(matrix, border=4):
    """PBM-Text (P1) — lässt sich ohne Zusatzbibliothek als Bild nutzen."""
    size = len(matrix)
    lines = ["P1", f"{size + 2 * border} {size + 2 * border}"]
    for y in range(-border, size + border):
        row = []
        for x in range(-border, size + border):
            dark = 0 <= x < size and 0 <= y < size and matrix[y][x]
            row.append("1" if dark else "0")
        lines.append(" ".join(row))
    return "\n".join(lines) + "\n"
