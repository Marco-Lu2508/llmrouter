#!/usr/bin/env python3
"""Paketiert die Extension als ZIP für Blender (Install from Disk).

Aufruf: ``python3 scripts/build_zip.py`` → ``dist/llmrouter_blender.zip``
mit ``blender_manifest.toml`` an der Wurzel des Archivs. Keine
Abhängigkeiten außer der Standardbibliothek.
"""

import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # integrations/blender/
PKG = os.path.join(ROOT, "llmrouter_blender")
DIST = os.path.join(ROOT, "dist")
OUT = os.path.join(DIST, "llmrouter_blender.zip")

SKIP_SUFFIXES = (".pyc", "~")
SKIP_DIRS = {"__pycache__"}


def collect():
    files = []
    for dirpath, dirnames, filenames in os.walk(PKG):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name.endswith(SKIP_SUFFIXES):
                continue
            full = os.path.join(dirpath, name)
            arc = os.path.relpath(full, PKG).replace(os.sep, "/")
            files.append((full, arc))
    return files


def main():
    if not os.path.isfile(os.path.join(PKG, "blender_manifest.toml")):
        print("blender_manifest.toml fehlt im Paketordner", file=sys.stderr)
        return 1
    if not os.path.isfile(os.path.join(PKG, "__init__.py")):
        print("__init__.py fehlt im Paketordner", file=sys.stderr)
        return 1
    os.makedirs(DIST, exist_ok=True)
    files = collect()
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for full, arc in files:
            zf.write(full, arc)
    print(f"{OUT} ({len(files)} Dateien)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
