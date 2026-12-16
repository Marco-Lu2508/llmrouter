# Betrieb

Das Image enthält nur das Binary `/usr/local/bin/llmrouter` (Templates und Assets sind eingebettet) und läuft als
uid 10001 ohne Shell (distroless). Auf Platte liegt nur das Volume `/data`:

| Pfad | Zweck |
|---|---|
| `/data/llmrouter.db` (+ `-wal`, `-shm`) | SQLite-Datenbank (`LR_DB_PATH`) |
| `/data/or_icons/` | nachgeladene Anbieter-Icons (Cache, darf fehlen) |

`./data` muss uid 10001 gehören: `mkdir -p data && sudo chown -R 10001:10001 data`.

Unterbefehle: `serve` (Standard), `health` (für den Docker-Healthcheck), `selfcheck` (prüft `.env` und DB nur
lesend: entschlüsselbare Geheimnisse, Passwort-Hashes, Sessions – Exit 0 = alles ok).

## Reverse Proxy

Der Router spricht nur HTTP. Davor gehört ein Proxy mit TLS. Wichtig: Streaming (SSE) ohne Puffer, lange Timeouts
(Reasoning-Modelle denken mehrere Minuten), WebSockets für `/v1/realtime` und das Proxy-Geheimnis
(`LR_PROXY_SECRET` als Header `X-LR-Proxy`), damit die App der weitergereichten Client-IP (`X-Real-IP`) vertraut.

- [`nginx.conf`](nginx.conf) – nginx mit Login-Drossel, SSE und WebSockets
- [`Caddyfile`](Caddyfile) – Caddy mit automatischem Zertifikat

Danach in *Admin → Einstellungen* die **öffentliche URL** setzen (z. B. `https://llm.example.org`). Sie wird für
Doku-Beispiele, Client-Konfigurationen und die Redirect-URIs der SSO-Anbieter benutzt.

## Backup

SQLite im WAL-Modus nie per `cp` im laufenden Betrieb sichern, sondern über die Backup-API:

```bash
python3 -c "import sqlite3; a=sqlite3.connect('data/llmrouter.db'); b=sqlite3.connect('backup.db'); a.backup(b); b.close()"
```

Die `.env` gehört mit ins Backup: ohne `LR_SECRET_KEY` sind gespeicherte Anbieter-Keys und SSO-Geheimnisse nicht
mehr lesbar.

## Update

```bash
git pull && docker compose build && docker compose up -d
docker compose exec llmrouter /usr/local/bin/llmrouter health; echo "exit=$?"
```

Beim Start migriert das Binary das Schema nur additiv (neue Tabellen/Spalten). Vor großen Updates: Backup wie oben,
dann `selfcheck` gegen eine Kopie: `docker run --rm --env-file .env -v $PWD/kopie:/data llmrouter:latest selfcheck`.

## Staging

```bash
docker run -d --name llmrouter-stg --env-file .env -e LR_NO_BACKGROUND=1 -e LR_SECURE_COOKIES=0 \
  -v $PWD/kopie:/data -p 127.0.0.1:8001:8000 llmrouter:latest
```

`LR_NO_BACKGROUND=1` schaltet alle Hintergrund-Jobs ab (keine Anbieter-Calls, kein LDAP-Abgleich).
