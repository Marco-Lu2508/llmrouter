"""Startet den Fake-Medien-Server für Headless-Tests.

Aufruf (aus integrations/blender/):
  python3 scripts/run_fake.py [port]

Der Server läuft auf 127.0.0.1 und bildet die Medien-API des Routers
nach (Modelle, Schätzung, Erzeugung, Abbruch, Inhalt). Die Adresse
wird auf der ersten Zeile ausgegeben, z. B. http://127.0.0.1:8766
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from fake_server import FakeMediaServer  # noqa: E402


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    server = FakeMediaServer(host="127.0.0.1", port=port)
    server.start()
    print(server.base_url, flush=True)
    try:
        import threading
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
