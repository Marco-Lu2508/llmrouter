# Operations

The image contains only the binary `/usr/local/bin/llmrouter` (templates and assets are
embedded) and runs as uid 10001 without a shell (distroless). On disk there is only the
`/data` volume:

| Path | Purpose |
|---|---|
| `/data/llmrouter.db` (+ `-wal`, `-shm`) | SQLite database (`LR_DB_PATH`) |
| `/data/or_icons/` | Downloaded provider icons (cache, may be missing) |

`./data` must belong to uid 10001: `mkdir -p data && sudo chown -R 10001:10001 data`.

Subcommands: `serve` (default), `health` (for the Docker health check), `selfcheck` (checks
`.env` and DB read-only: decryptable secrets, password hashes, sessions — exit 0 = everything
OK), `vertex-setup` (creates/updates the Vertex AI provider from a service-account JSON passed on
stdin).

## Reverse proxy

The router speaks only HTTP. A proxy with TLS belongs in front of it. Important: streaming
(SSE) without buffering, long timeouts (reasoning models think for several minutes), WebSockets
for `/v1/realtime`, and the proxy secret (`LR_PROXY_SECRET` as header `X-LR-Proxy`) so the app
trusts the forwarded client IP (`X-Real-IP`).

- [`nginx.conf`](nginx.conf) — nginx with login throttling, SSE, and WebSockets
- [`Caddyfile`](Caddyfile) — Caddy with automatic certificate; login throttling needs the `caddy-ratelimit` module
  (block included as a comment)

Both allow `/metrics` only from private networks and never expose `/internal/`.

Afterwards, set the **public URL** in *Admin → Settings* (e.g. `https://llm.example.org`). It
is used for doc examples, client configurations, and the redirect URIs of the SSO providers.

## Backup

Never back up SQLite in WAL mode with `cp` during operation; use the backup API instead:

```bash
python3 -c "import sqlite3; a=sqlite3.connect('data/llmrouter.db'); b=sqlite3.connect('backup.db'); a.backup(b); b.close()"
```

The `.env` belongs in the backup: without `LR_SECRET_KEY`, stored provider keys and SSO secrets
are no longer readable.

## Update

```bash
git pull && docker compose build && docker compose up -d
docker compose exec llmrouter /usr/local/bin/llmrouter health; echo "exit=$?"
```

At startup the binary migrates the schema additively only (new tables/columns). Before major
updates: back up as above, then run `selfcheck` against a copy:
`docker run --rm --env-file .env -v $PWD/copy:/data llmrouter:latest selfcheck`.

## Staging

```bash
docker run -d --name llmrouter-stg --env-file .env -e LR_NO_BACKGROUND=1 -e LR_SECURE_COOKIES=0 \
  -v $PWD/copy:/data -p 127.0.0.1:8001:8000 llmrouter:latest
```

`LR_NO_BACKGROUND=1` disables all background jobs (no provider calls, no LDAP sync).
