# LLM Router

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Marco-Lu2508/llmrouter.svg)](https://github.com/Marco-Lu2508/llmrouter/releases)
[![Docker](https://img.shields.io/badge/Docker-ghcr.io%2Fmarco-lu2508%2Fllmrouter-2496ED?logo=docker&logoColor=white)](https://github.com/Marco-Lu2508/llmrouter)

> **Lean by default, everything is a setting.** Out of the box, LLM Router runs at a single URL
> with a single SQLite file. Teams, departments & cost centers, SSO, billing style, redemption
> codes, cost privacy and custom endpoints are separate switches under *Admin → Settings* —
> turn on exactly what you need, nothing else changes.

A self-hosted LLM gateway: clients speak the OpenAI, Responses, or Anthropic APIs, the router
picks the matching provider (cheapest, cache-aware, with fallbacks), bills the real cost, and
enforces limits. Externally it is OpenAI- and Anthropic-compatible; internally it serves many
providers — as usable for individuals as for companies with many departments. It runs as a
single static binary (Rust, axum, SQLite, minijinja) in a distroless image; templates and
assets are embedded.

Self-hosted, OpenRouter-compatible LLM gateway in Rust — one binary (`llmrouter`), one SQLite
file. One API key for every provider, real cost accounting, budgets, a modern bilingual (`EN` / `DE`)
web console, and optional enterprise identity (OIDC SSO, LDAP/Active Directory, SCIM, departments
with scoped cost views).

| Switch (*Admin → Settings*) | Default | What it does |
|---|---|---|
| **Teams** (`mod_teams`) | on | Shared budgets and keys for small groups |
| **Departments & cost centers** (`mod_departments`) | off | Hierarchical departments, budgets, model rules, department heads, `/org` cost views |
| **Sign-in & SSO** (`mod_sso`) | off | OIDC (Entra ID, Keycloak, Authentik, Google, Okta), LDAP/AD, SCIM provisioning |
| **Billing** (`billing_mode`) | after month end | Invoice after month end, prepaid, or internal cost-center billing (no personal invoices) |
| **Redemption codes** (`codes_enabled`) | on | Vouchers for credit or monthly access |
| **Cost privacy** (`privacy_hide_user_costs`) | off | Nobody sees other people's spend — only own, per-department and total |
| **Custom endpoints** (*Admin → Endpoints*) | none | Extra base URLs such as `/eu/api/v1` or `eu.llm.example.org` with fixed rules |

A module with data in it (departments, identity providers, teams) stays on until the data is gone,
so budgets, rules and SSO sign-ins never stop applying silently. Turning a module off only hides
menus and pages; nothing is deleted.

### Connecting Hermes Agent

LLM Router works out of the box with [Hermes Agent](https://hermes-agent.nousresearch.com/docs) over OpenAI Chat Completions, Anthropic Messages, or OpenAI Responses (including custom CA via `ssl_ca_cert`):

```yaml
# ~/.hermes/config.yaml  (put LLMROUTER_API_KEY=sk-lr-v1-... in ~/.hermes/.env)
providers:
  llmrouter:
    name: LLM Router
    base_url: https://llm.example.org/api/v1
    key_env: LLMROUTER_API_KEY
    api_mode: chat_completions          # or anthropic_messages (/anthropic/v1) / codex_responses
model:
  provider: llmrouter
  default: anthropic/claude-sonnet-5.5
```

## Quick Start

### Docker

Prebuilt image from the GitHub Container Registry (built by
[`.github/workflows/docker.yml`](.github/workflows/docker.yml)):
`ghcr.io/marco-lu2508/llmrouter:latest` (or a pinned version such as `:2.3.0`).

```bash
mkdir llmrouter && cd llmrouter
curl -fsSLO https://raw.githubusercontent.com/Marco-Lu2508/llmrouter/main/docker-compose.yml
curl -fsSL  https://raw.githubusercontent.com/Marco-Lu2508/llmrouter/main/.env.example -o .env
# Set LR_SECRET_KEY (at least 32 characters, NEVER change it again - provider keys are encrypted with it):
sed -i "s|^LR_SECRET_KEY=.*|LR_SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')|" .env
docker compose up -d
```

Build it yourself instead of pulling the image: clone the repository and run
`docker compose up -d --build` (uncomment `build: .` in `docker-compose.yml`).

Then open `http://localhost:8000`: **the first account to register becomes the admin.**
Afterwards create a provider with an API key under *Admin → Providers*, enable models under
*Admin → Models*, and create a key under *Settings → API Keys*. The Compose file binds only to
`127.0.0.1:8000`; for operation on a network, put a reverse proxy with TLS in front (examples
in [`deploy/`](deploy/README.md)).

```bash
curl http://localhost:8000/api/v1/chat/completions \
  -H "Authorization: Bearer $LLMROUTER_API_KEY" -H "content-type: application/json" \
  -d '{"model": "openai/gpt-5-mini", "messages": [{"role": "user", "content": "Hello!"}]}'
```

### Local (without container)

```bash
cargo build --release
echo "LR_SECRET_KEY=$(openssl rand -hex 32)" > .env.dev   # generate once and keep it!
set -a; . ./.env.dev; set +a
LR_SECURE_COOKIES=0 LR_BIND=127.0.0.1 LR_DB_PATH=./dev.db cargo run --release -- serve
```

Binary subcommands: `serve` (default), `health` (health check), `selfcheck` (checks
configuration and DB read-only), `vertex-setup`, `merge-models`.

## Features

### Core features

- **One key for everything:** your own API keys (`sk-lr-v1-...`) per tool, with a monthly
  limit (costs or tokens), expiry date, allowed models, rate limits (RPM/TPM), and optional
  **IPv4/IPv6 CIDR IP allowlists**. In prepaid mode access becomes active as soon as the admin
  has approved your month (or you redeem a voucher code) — otherwise you get `402`.
- **Account security & redemption codes:** built-in **TOTP 2FA** with one-time backup codes,
  **active session management** (view devices/IPs and revoke individual sessions), and
  admin-generated **redemption codes** for credits or monthly access grants.
- **English and German throughout:** pages, docs, admin console, chat, and API error messages
  follow the language switch, the browser's `Accept-Language`, or the instance default
  (*Admin → Settings → Default language*, used for API clients without a language header).
- **Web console & analytics:** light & dark interface with a `⌘K`
  command palette, an **Admin Analytics Dashboard** (5-KPI strip, per-model health banner,
  stacked cost/call charts over `24h` / `7d` / `30d`), a **Model Square** card grid with
  1-click slug copy, `/1M` ↔ `/1K` pricing toggle, and uptime bars, plus filtered **Usage Logs**
  with live KPI summaries, cache indicators, and CSV export.
- **Chat & Studio:** multi-model chat in the browser (up to four models side by side, Markdown with
  code copy, collapsible reasoning, edit and regenerate, attachments, reasoning and service-tier
  controls, per-chat cost, Markdown export), with tools, media generation, a private library, a cast
  and storyboards on the same page. See [Chat & Studio](#chat--studio).
- **Model catalog and rankings:** all enabled models with prices, context, benchmarks
  (Intelligence Index), and throughput; machine-readable via `GET /api/v1/models`.
- **Presets and auto-router:** model + fallbacks + provider preferences under one name
  (`@preset/coding`); `router/auto` estimates the difficulty and picks a suitable model.
- **Cascade:** `router/cascade` starts with the first model of a list the admin sets (cheapest first)
  and moves on when a reply is empty, invalid JSON although JSON was requested, or a refusal. Every
  step is billed; streaming clients get the accepted reply as a stream. For any other model, send
  `X-LR-Cascade: 1`, optionally with `X-LR-Cascade-Model: <slug>` as the only escalation target.
  "No fallback" (key, user, or request) also switches the cascade off, and every step counts against
  the request limit of an ephemeral key.
- **Prompt cache affinity:** a conversation stays with the same provider, the same pool key, and the
  same server at the provider. The router sends a key per conversation where the provider documents
  one: `prompt_cache_key` for OpenAI, Azure, xAI, Mistral, Fireworks, Together, DeepInfra, Cerebras,
  Moonshot, Meta, and OpenRouter, or the header `x-session-affinity` for Cloudflare and Baseten. For
  your own servers behind a load balancer, choose the field or a header in the provider settings. A
  client's own `prompt_cache_key` or `session_id` takes precedence. If a provider rejects the field,
  the request is repeated without it.
- **Scoped ephemeral sub-keys:** a normal key can mint short-lived sub-keys (`POST /v1/keys/ephemeral`)
  that are strictly narrower than their parent (TTL, request and cost caps, model intersection, geo).
  They never inherit the parent's A2A agent grants and see no agents in `/api/agents` or the hub.
  For MCP, `allowed_mcp_tools` defaults to **nothing**: a missing or empty list means no MCP tools at all,
  `["*"]` allows everything, otherwise glob patterns (`server.tool`, `!negations` win) apply to
  `tools/call`, and `resource:<glob>` / `prompt:<glob>` (or `"*"`) gate `resources/read` and `prompts/get`.
  `tools/list` results are filtered to the allowed tools; other methods are refused. MCP sessions of a
  sub-key stay bound to that sub-key — parent and sibling sub-keys cannot use or delete them.
- **WASM sandbox (off by default):** hosted WASM modules run only when an admin switches
  `wasm_sandbox_on` on under *Admin → Enterprise* (`POST /api/v1/sandbox/wasm`); module size
  (256 KB), structure, memory, and instructions are limited.
- **Outbound webhooks (observability & alerts):** every delivery carries `X-LLMRouter-Timestamp`
  (unix seconds) and a stable `X-LLMRouter-Event-ID` for dedupe. With a webhook secret, the legacy
  `X-LLMRouter-Signature` (`sha256=` over the exact body, alerts: `X-LR-Signature`) is unchanged, and a
  second signature over `"<timestamp>.<body>"` is sent as `X-LLMRouter-Signature-Timestamp` — verify it
  and reject timestamps outside ±5 minutes to stop replays. On partial batch failure only the
  undelivered events are resent.
- **Local edge daemon:** `llmrouter edge` proxies coding-agent traffic and only forwards its key to
  a fixed list of client paths: chat, messages, responses, models, media, files, batches, search, realtime,
  MCP servers, A2A agents and similar. Everything else is refused, including admin, keys, prompts, projects,
  reports, sandbox, passthrough, SCIM and metrics. A non-loopback
  bind (`LLMROUTER_EDGE_ALLOW_NON_LOOPBACK=1`) additionally requires `LLMROUTER_EDGE_TOKEN`, which
  clients send as their API key (`Authorization: Bearer` or `x-api-key`); without it the daemon refuses to
  start.
- **Data residency for add-on services:** external guardrails, search, MCP servers, and A2A agents run
  outside the router, so the admin states where each of them runs and whether it stores data
  (*Admin → Enterprise*). Requests with a residency or ZDR requirement never reach a service that does
  not match. With the PII vault on, the data types you selected there (e-mail, phone, IBAN, card numbers,
  API keys, optionally IPs) and your own terms are masked before a prompt goes to an external guardrail or
  to moderation.
- **Output guardrails (off by default):** answers from chat, messages, responses (including WebSocket and
  background), stored conversations, realtime sessions, MCP servers, A2A agents, web search, and vector store search are checked for PII, leaks, and
  the blocked terms from your guardrails (global, account, key). Streams are stopped before a match reaches
  the client. In realtime sessions the check uses the text and the transcript, not the sound itself: a hit ends the
  answer, but audio sent before its transcript has already been played. Passthrough and batch results are not checked.
- **IdP sign-in for the API (off by default):** text endpoints (chat, messages, responses, completions,
  embeddings, Gemini) accept a JWT (RS256/384/512, ES256/384, EdDSA) from your identity provider instead of an API key. Files, batches,
  WebSockets, and background jobs still need a key.
- **Fallbacks, multi-key pooling, and weighted routing:** if a provider fails (429/5xx/timeout,
  including rejection with 400), the request automatically moves on to the next one; **multi-key
  pools** per provider rotate keys with automatic 429 cooldown and 401/403 auto-disable;
  **weighted load balancing** (`routes.weight`) splits traffic across equal-rank routes; free
  **1-click provider health checks** test connectivity and latency without paid inference calls.
  Model fallback via `models: [...]` or optional substitute models set by the admin, `provider.order/only/ignore/sort/max_price/zdr`, tiers
  (Flex/Priority/Ultrafast), `:nitro`/`:floor`/`:batch` suffixes, and `~...-latest`.
- **Realtime, Responses WebSocket, and batch:** realtime conversations (GPT-Live, Translate,
  Live-Transcribe, token or minute tariffs), **OpenAI Responses WebSocket mode**
  (`GET /v1/responses` upgrade) with full ownership and per-turn fee accounting, and batch via
  `/v1/batches` resp. `/v1/messages/batches` (usually 50% cheaper, depending on the provider).
- **Activity and costs:** for every request, the activity view shows provider, costs
  (input/cache/output separately), cache hit rate, and routing reason; monthly consumption in
  € (API prices net in $).

### Custom endpoints

Under *Admin → Endpoints* you create extra base URLs that the router serves next to the default
one — every API key works on all of them unless it is restricted to some:

- **Path or own host:** each endpoint is reachable at `<public-url>/<slug>/api/v1` (OpenAI) and
  `<public-url>/<slug>` (Anthropic), optionally also under its own hostname such as
  `eu.llm.example.org` (DNS and reverse proxy are up to you).
- **Fixed rules per endpoint:** data residency (e.g. EU only, local only), allowed and blocked
  models (`anthropic/*`), providers (only / all except), routing order (cheapest, fastest,
  lowest latency, priority) and zero data retention.
- **Only ever stricter:** an endpoint never relaxes a requirement of the key, user or department.
  Turned off, its path answers `404` and its own host `403` — nothing runs without its rules.
- **Endpoints per API key:** on the keys page (or with `"endpoints": ["local", "eu"]` in the Keys
  API) a user restricts a key to some of your endpoints in a fixed order, e.g. Local → EU → Global.
  The router tries them in that order and never leaves the list, whichever address the request
  uses. The choice only appears once you have created endpoints. A deleted endpoint never opens a
  key: if none is left, the key is blocked.
- **Visible where it matters:** public endpoints are listed in the docs and on the keys page;
  usage is recorded per endpoint (requests and spend in the admin list).

### Optional enterprise features

Completely optional — each block below is its own switch under *Admin → Settings → Modules*.

- **SSO via OIDC** with any number of providers: Microsoft Entra ID, Keycloak, Authentik,
  Google Workspace, Okta, generic (code flow with PKCE, strict token verification, Entra
  group overage via Microsoft Graph).
- **LDAP/LDAPS** for Active Directory, OpenLDAP, and Authentik LDAP: bind account, nested
  groups, own CA, regular sync with automatic locking of departed users (with a protection
  threshold at > 30% lockouts).
- **SCIM 2.0** for automatic provisioning/deprovisioning from Entra ID, Authentik, or Okta
  (token shown in plaintext once, tenant URL `/scim/v2/<slug>`).
- **Departments** (hierarchical): members manually, from an attribute, from the OU hierarchy
  (`dept_from_ou`, `ou_root`, DN claim resp. Graph DN for Entra hybrid), or via **group
  mappings** (group → department/role/team, incl. OU DNs). Priority: explicit mapping >
  OU automation > attribute; a manually set department sticks.
- **Roles:** department head (own department incl. sub-departments only), Finance (see
  everything, set budgets, export CSV), Viewer (read-only), Admin. Group roles apply only to
  the IdP for which the mapping was created; the last active admin always remains admin.
- **Costs under `/org`:** department heads see only their area, Finance sees everything.
  Budgets per cost center (costs/tokens + warning threshold), key blocking by the head, CSV
  export (`/org/export.csv`, semicolon + BOM) per cost center.
- **Model rules per department/user/key:** allow lists (`allowed_models`) and block lists
  (`blocked_models`, also per user) plus allowed tiers (`allowed_tiers`) — patterns are exact
  or a prefix with `*` (`anthropic/*`). Rules inherit down the department chain, allow lists
  are intersected, **blocks beat allows** (result `403`). On a key, web search and the WASM sandbox count as
  models too (`search/tavily`, `sandbox/wasm`): a key limited to certain models needs them in its list.
- **EU-only data residency:** mandatory per key, user, or department (inherited) plus a global
  setting — unknown geo never satisfies a mandate (fail-closed). A **custom endpoint** with a
  residency rule (`/eu/api/v1` or `eu.llm.example.org`) runs only over matching providers; no
  endpoint relaxes a mandate. Client-side: `provider.data_residency`/`provider.region` or suffix `:eu`.
- **Key rule:** who may create keys themselves and how many (`keys_self_service`,
  `max_keys_per_user` — globally adjustable, overridable per department; admins unlimited).
- **Cost privacy:** one switch hides every person's spend from everyone but themselves (admins see
  only per-department and total spend); individual reporting for department heads can be
  disabled separately, and departments below the minimum size (default 3 people) show no
  numbers, so totals do not reveal individuals (*Admin → Settings → Privacy*).

Step by step for admins: the **`/docs/admin`** page in the running app (visible to admins
only; non-admins receive `404`).

### Chat & Studio

- **One bar for everything:** text, images, PDF and code files, microphone input, read-aloud, and the commands `/image`, `/video`, `/3d` and `/skill:…`.
- **Tools in the chat:** switch on MCP servers and the built-in router tools per chat. The agent loop runs on the server and survives a closed tab. Every step shows its status and cost; writing or expensive calls wait for your approval, and a run can carry its own cost limit.
- **Media inline:** images, video, audio and 3D models appear in the conversation. One click turns a result into the start frame, end frame or reference of the next one. Controls are built from the capabilities of the model, plus camera, lens, motion and light, which can be saved as looks.
- **Variants:** up to four at once, each with its own progress.
- **Library, cast and storyboard:** results and uploads are private to the user. Characters, props and places are inserted with `@name`. A storyboard renders several shots in one go, optionally continuing each shot from the last frame of the previous one.
- **Preview:** HTML, SVG and Mermaid run next to the chat in a sandbox without network access.
- **Sync:** chats stay in the browser by default. If the administrator allows it, each user can opt in to encrypted sync between devices.

### MCP platform

- **One endpoint for all servers.** `/mcp` bundles every MCP server the caller may use; tools are named `alias__tool`. `/mcp/<name>` still reaches a single server. Above a configurable number of tools (40) the list is replaced by the meta tools `search_tools`, `describe_tool`, `call_tool` and `run_plan`, so large servers do not flood the context.
- **Sign-in per server**: a fixed header (default), none, one OAuth connection for everybody, one per user (*Settings → Connections*), or the caller's own token per request in `x-mcp-<alias>-<header>`. OAuth 2.1 with PKCE, discovery, client ID metadata documents or dynamic registration, encrypted tokens and automatic refresh. Templates for Higgsfield, GitHub, Linear, Atlassian, Notion, Google Colab and Google Drive.
- **Rules**: region and zero data retention per server, allow and deny lists for tools, `mcp_only` / `mcp_ignore` per endpoint, and human approval for writing or expensive tools (valid once, for ten minutes, for exactly these arguments).
- **Billing** per server or tool: free, fixed price, or the price reported by the server with a reserved maximum. Only successful calls are charged; unknown prices are rejected.
- **Built-in servers:** `/mcp/router` offers the router itself as tools (images, video, audio, 3D, transcription, web search, prompts, credits, WASM). `/mcp/admin` manages keys, teams, budgets, providers, prices and logs. It is off by default, works only with administrator keys that were enabled for it, and every change needs approval.
- **Google Colab:** runtimes started through the Colab MCP server are tracked, billed in compute units with a shared account, and stopped on idle, maximum duration or exhausted budget.

### Media, 3D and ComfyUI

- `GET /v1/media/models` describes every model: modes, input roles (start frame, end frame, reference, video, audio, mask), parameters with allowed values, aspect ratios, lengths, audio and camera control. Requests are checked against it before anything is charged.
- `POST /v1/media/estimate` quotes a request, `POST /v1/media/generations` starts it. Jobs can be polled, followed over SSE (`/events`), listed and cancelled. Results are copied to the router and served from `/content/{n}`; provider URLs never reach clients.
- The estimate is reserved up front and charged once on completion. A cancellation is refunded only when the provider confirms it.
- Drivers: Higgsfield, fal.ai, Replicate, Runware, Runway, Kling, Luma, MiniMax, Meshy, Tripo3D, Rodin and ComfyUI (local and cloud). ComfyUI workflows are uploaded in API format, mapped to parameters and published as normal catalog models. Where a provider documents no price in USD, the route needs a price rule.
- **Skills** (`/v1/skills`, `/skills`) bundle instructions, references, model roles and allowed tools, versioned and importable as a `SKILL.md` ZIP. A skill never grants more than the key allows. `POST /v1/media/compile` turns a structured shot (camera, lens, light, timing, negatives) into the prompt format of the target model family.
- **Draft, check, final** (`POST /v1/media/pipelines`): render a cheap draft, let a vision model check the actual file against a checklist, then run the expensive final render, optionally with the approved draft as start frame. The checker must be able to see what it checks: video drafts need a model with video input.

### Blender add-on

[`integrations/blender`](integrations/blender/README.md) connects Blender 4.2 or newer to the router: scene blocking, import of generated models at the cursor, viewport to image, playblast to video, a local MCP server with fixed routines instead of free Python, and camera moves recorded with a phone in the local network.

### On-demand GPU compute

Administrators define templates (provider, GPU, image, ports, health path, maximum price and duration, idle timeout, allowed users and teams, region). Users start sessions only from these templates with `POST /v1/compute/sessions` and reach them through `/v1/compute/sessions/{id}/proxy/…`. GPU seconds, storage and traffic are billed in small steps against the usual budgets. A background job stops sessions on idle, maximum duration, exhausted budget, lockout or failed health checks and keeps retrying until the provider confirms the stop.

Providers: Runpod (pods and serverless), Vast.ai, Lambda, Modal and Google Cloud Run. Modal has no API to start apps, so its app must already be deployed.

### Adaptive routing and cache control

Off by default. With `routing_mode` set to `adaptive`, `keys` or `both`, routes and provider keys are weighted by observed latency, throughput, errors and 429 responses, with a small share for exploration; nodes of a cluster exchange their measurements. Region, endpoint rules, explicit provider order, price limits and conversation affinity always win. `X-LR-Routing` overrides the mode per request. The response cache accepts a TTL, bypass, read-only or write-only mode, similarity threshold and namespace per request, within limits set by the administrator.

### Guardrail presets, alerts, Helm and configuration file

- External guardrails on input and output: Presidio, AWS Bedrock Guardrails, Azure AI Content Safety and Google Model Armor. Actions are `block`, `mask` (Presidio and Bedrock) and `report`. Streams are checked in sections: text is released only after it has been checked.
- Alerts to Slack and Microsoft Teams (workflow webhooks) with minimum severity and throttling.
- Helm chart in `deploy/helm/llmrouter`: one replica with SQLite, or several with PostgreSQL.
- `LR_CONFIG_FILE` points to a YAML or JSON file with providers, models, routes, teams, endpoints, MCP servers, guardrails and settings. It is validated and applied in one transaction at startup; secrets are `${ENV}` or `file:` references. `llmrouter config validate|diff|export` helps in CI. Media models are described on their route:

  ```yaml
  version: 1
  providers:
    - {name: fal, type: fal, base_url: "https://queue.fal.run", api_key: "${FAL_KEY}"}
  models:
    - {slug: example/film}
  routes:
    - model: example/film
      provider: fal
      upstream_model: fal-ai/example/image-to-video
      media:
        capabilities:
          kind: video
          modes: [text-to-video, image-to-video]
          inputs: [{role: start_frame, max: 1, field: image_url}]
          params: [{name: duration, type: enum, values: [5, 10], default: 5}]
        price: {amount: 0.1, per: second}
  ```

## Upstream providers

The admin creates providers under *Admin → Providers* (main key encrypted, never shown again):

| Type | What it is | Notes |
|---|---|---|
| OpenAI-compatible | Any OpenAI-compatible endpoint | Base URL + key |
| Anthropic Messages | Native Claude API | Thinking, prompt caching, fast mode 1:1 |
| OpenRouter | Real providers behind OpenRouter | Own reconciliation under *Providers & Reconciliation* |
| Azure / Microsoft Foundry (`type=azure`) | Foundry/Azure OpenAI resource | Base = resource host without path; dialect per route (`azure-openai`/`azure-anthropic`/`azure-responses`); `model` = deployment name; prices from the Azure Retail Prices API (no price = no import; PTU and Claude in Foundry manually) |
| Vertex AI (Google) | `llmrouter vertex-setup <project> [global\|eu\|us\|<region>] < service-account.json` | One provider for Gemini, Claude, Muse, GPT, Grok and open models; non-global: Gemini, Claude and GPT +10%. Prices come from Google Cloud Billing, including your contract prices, and can be overridden |
| AWS Bedrock | AWS Bedrock via API key | Checkbox "Import global profiles" (default off = EU `eu.` only) |
| Kiro | Kiro via API key (`ksk_...`), base = region (`q.us-east-1`/`q.eu-central-1`) | Models are named `kiro/<model>` |
| OpenAI-compatible (own) | Local servers such as Ollama/shims | `LR_PLAIN_UPSTREAMS` for plain-text upstreams |

## Billing & strict cost accounting

- **Principle:** the operator never pays more to the provider than is charged to the user.
  Costs come from real provider prices (incl. cache, reasoning, and media tokens); where the
  provider has no cost interface, aborted requests are estimated conservatively and corrected
  later (booking in the activity view).
- **Tool fees** (hosted/server tools run at the provider and cost money outside the token
  prices) are **counted only from the provider response** (`src/core/fees.rs`, table with
  doc URLs) — e.g. web search $10/1,000, container sessions, image tokens; if a fee cannot be
  counted safely, you get `400` instead of a guess.
- **Background discounts:** `completion_window` `2h` = 30% (factor 0.7), `8h` = 40%
  (factor 0.6) below standard.
- **Realtime minutes:** GPT-Live active $0.05 / standby $0.02, Translate $0.034,
  Live-Transcribe $0.017 per minute (measured server-side, rounded up to started seconds).
- **Long context:** from a prompt-length threshold, the higher price applies to the whole
  request (stated on the model page).
- **Cache writes:** Anthropic 1.25x for 5 min, 2x for 1 h; cache reads usually ~10% of the
  input price.
- **Modes:** postpaid (monthly invoice), prepaid (approve the month in advance), or cost
  centers (no invoices, budgets only) — configurable under *Admin → Settings*. VAT is added on
  consumption in € (rate and start month configurable); API prices are net in $.

## Vector Stores, Containers, Conversations & Files

Everything is passed through only where the provider itself supports it (otherwise `400`), and
always belongs to the user who created it: foreign IDs yield `404` and never reach the provider.

- **OpenAI Vector Stores** (`/v1/vector_stores` incl. `/files`, `/file_batches`, `/search`) and
  **Containers** (`/v1/containers` incl. `/files`): only via an OpenAI route directly (Azure:
  `400`), only with your own files from `/v1/files`.
  - Storage: **$0.10 per GB and day**, hourly from `usage_bytes`, rounded up; the first free GB
    applies at OpenAI per organization and is not passed on to users. On deletion the remainder
    is booked; users with open stores can only be deleted once the stores have been cleaned up
    at OpenAI.
  - `file_search` in Responses: only with your own `vector_store_ids`, **$2.50 per 1,000 calls**.
  - Container creation books the session fee by `memory_limit` (1/4/16/64 GB); reuse within the
    same 20-minute period is not double-counted.
- **Files to OpenAI:** `POST /v1/files` stores locally; only when your own file is used in a
  native Responses request (`input_file`/`input_image`/`input_audio`), a Vector Store, or a
  Container does the router upload it to the OpenAI account chosen for that purpose (once per
  account, IDs translated back and forth). `DELETE /v1/files/{id}` also deletes those copies.
  Raw provider file IDs are rejected; in Chat format and in batch rows, please send contents
  inline (`file_data`).
- **OpenAI Conversations** (`/v1/conversations` incl. `/items`): `conversation` in
  `/v1/responses` only with your own ID and via the same OpenAI account; stored items cost
  nothing extra according to OpenAI.
- **Batch** also for `endpoint: "/v1/responses"`: batch discount only on tokens, tool fees
  always in full; rows with fees that cannot be counted from the result are rejected.
- **Anthropic Files** (`/v1/files` with `anthropic-version` header resp. `x-api-key`; without
  these headers the OpenAI Files API applies): upload, list, retrieve, delete — Anthropic
  direct only. File references (`source.type: "file"`) in Messages only with your own file and
  via the same provider account; storage is free according to Anthropic.

## Configuration (environment variables)

All `LR_*` variables are read at startup. Only `LR_SECRET_KEY` is required; everything else has
a default and some of it can be fine-tuned via the UI (*Admin → Settings*) (e.g.
`max_parallel` — the admin setting beats the env value, see footnote).

| Variable | Default | Meaning |
|---|---|---|
| `LR_SECRET_KEY` | - (**required**, ≥ 32 characters) | Key for sessions, key HMAC, and all encrypted secrets (provider keys, SSO secrets). Never change it again, otherwise stored keys become unreadable; back it up with `.env`. |
| `LR_SECRET_KEY_PREVIOUS` | empty | Previous master secret(s) for key rotation (comma-separated), or `LR_SECRET_KEY_PREVIOUS_FILE` (one per line). Only used to decrypt old values; new values always use `LR_SECRET_KEY`. Rotate by setting a new `LR_SECRET_KEY`, keeping the old one here, then remove it once all secrets have been re-saved. |
| `LR_DB_PATH` | `/data/llmrouter.db` | SQLite file (WAL). |
| `LR_PORT` | `8000` | HTTP port. |
| `LR_BIND` | `0.0.0.0` | Listen address. Without a container, behind a local reverse proxy: `127.0.0.1`. |
| `LR_SECURE_COOKIES` | `1` | Cookies only over HTTPS (`1/true/yes/on` = on, `0/false/no/off` = off, otherwise startup error). For a pure HTTP test locally: `0`. |
| `LR_PROXY_SECRET` | empty | Shared secret with the reverse proxy (header `X-LR-Proxy`). Only then does `X-Real-IP` count as the client IP (throttling, logs) and `X-Forwarded-Host` count for endpoint hosts. |
| `LR_MAX_PARALLEL` | `32` | Parallel upstream requests per account (upper limit; overridden by the admin setting, see below). |
| `LR_NO_BACKGROUND` | empty | Set (non-empty) = no background jobs (sync, reconciliation, icon loading) - for tests/staging. |
| `LR_EGRESS_RELAYS` | empty | `host=ip:port,...` - outbound TLS connections to `host` (lowercased) via a fixed address (only destinations on port 443). |
| `LR_CA_CERT` | empty | Path to your own CA (PEM, < 64 KB). Served under `/ca.crt`; the docs then show certificate hints. |
| `LR_CA_NAME` | `<slug>-ca.crt` | File name of the CA in the docs. |
| `LR_PLAIN_UPSTREAMS` | empty | Comma-separated parts of base URLs that only tolerate text without reasoning parameters (e.g. `shim.example.org:8765,other.example.org`). |
| `LR_FETCH_ALLOW_HOSTS` | empty | Hosts on your own network from which the router may load result URLs (images/videos), e.g. `media.example.org,files.example.org`. Otherwise it only loads public `https` destinations. |
| `LR_PAGE_CACHE` | `1` | `0` disables the page cache for expensive GET pages. |
| `LR_LDAP_REQUIRE_VERIFY` | off | `1` refuses LDAP connections with "skip certificate check" enabled, so nobody can turn off verification in the web interface |
| `LR_ALLOW_PRIVATE_FETCH` | off | **Debug/test builds only:** `1`/`true`/`yes` allows `http` and private destinations as fetch targets (`LR_FETCH_ALLOW_HOSTS` still applies; ineffective in release builds). |
| `LR_FETCH_CA` | empty | **Debug/test builds only:** Path to a PEM CA additionally trusted by the fetch client (fake upstreams in tests). |
| `LR_AZURE_TOKEN_BASE` | empty | **Tests only:** Base URL (only `http://127.0.0.1...`/`http://localhost...` is accepted) to which the fixed Entra token URL is rewritten. Production: empty (real Entra URL). |
| `LR_DI_API` | `https://api.deepinfra.com` | Base URL of the DeepInfra API for direct media routes (tests set a fake server). |
| `LR_OR_SITE` | `https://openrouter.ai` | OpenRouter website base (icons/links; tests set a fake server). |
| `LR_OR_BASE` | `https://openrouter.ai/api/v1` | OpenRouter API base (tests set a fake server). |
| `LR_OR_MIN_MODELS` | `50` | Minimum number of models for a valid OpenRouter reconciliation (tests lower the value). |
| `LLMROUTER_EDGE_ALLOW_NON_LOOPBACK` | empty | `1` allows the edge daemon to bind a non-loopback address (LAN mode). |
| `LLMROUTER_EDGE_TOKEN` | empty | **Required in LAN mode:** token clients send as their API key; the daemon refuses to start without it. |
| `LLMROUTER_EDGE_HOSTS` | empty | Host names accepted in LAN mode (comma-separated, in addition to any IP host). |
| `LR_CONFIG_FILE` | empty | YAML or JSON configuration file, validated and applied at startup (see above). |
| `LR_GENMEDIA_DIR` | `genmedia` next to the database | Folder for generated media. |
| `LR_STUDIO_DIR` | `studio` next to the database | Folder for library uploads and thumbnails. |
| `TZ` | `Europe/Berlin` | Time zone for month boundaries and displays. |

**Footnote on `LR_MAX_PARALLEL`:** the active parallel value comes from the admin setting
`max_parallel` (default 32, range 1-1000); the env value is only the startup default that the
UI overwrites. `LR_INDEXES` in `src/db/init.rs` is not an env switch, but the SQL index
definition at DB startup.

The admin sets the name, public URL, registration, billing mode, and everything else in the UI
(*Admin → Settings*). The name (`site_name`) also determines the examples in the docs (e.g.
`LLMROUTER_API_KEY`, provider ID `llmrouter` in client configurations).

## Enterprise quick setup (optional)

In detail: **`/docs/admin`** in the app (admins only). In short:

0. *Admin → Settings → Modules*: turn on **Sign-in & SSO** and **Departments & cost centers**
   (and, if wanted, *Billing → Internal (cost centers)* and *Privacy → Cost privacy*).
1. *Admin → Sign-in & SSO → New provider*: pick a template (Microsoft Entra ID, Keycloak,
   Authentik, Google, Okta, generic; Active Directory, OpenLDAP, Authentik LDAP). The page
   shows the redirect URI for the app registration (`<public-url>/auth/oidc/<slug>/callback`).
2. For Entra ID: app registration (Web), enter the redirect URI, create a client secret, and
   under *Token configuration* add the groups claim (security groups, object IDs). Issuer:
   `https://login.microsoftonline.com/<tenant-id>/v2.0`. With many groups, enable the Graph
   overage (permission `GroupMember.Read.All`).
3. For Authentik: create an OAuth2/OpenID provider + application, scope
   `openid profile email` and a property mapping for `groups`. Issuer:
   `https://authentik.example.org/application/o/<slug>/`.
4. For Active Directory: service account (bind account) with read rights,
   `ldaps://dc.example.org:636`, base DN, filter `(&(objectClass=user)(sAMAccountName={u}))`,
   nested groups on. Optional "take department from OU" (`dept_from_ou`) + `ou_root`
   (e.g. `OU=Company,DC=example,DC=org`) — the hierarchy follows the OU structure.
5. *Admin → Organization*: create departments (with cost center and budget) and set **group
   mappings**, e.g. `GG-LLM-Sales → Sales department`,
   `GG-LLM-Sales-Leads → Sales department lead`, `GG-LLM-Admins → Admin`.
   The most recently delivered groups are shown for clicking. Admin and Finance roles apply
   only to the provider for which the mapping was created; with several matching mappings the
   highest role wins, for the department the highest priority.
   **Priority:** explicit mapping > OU automation > attribute; a manually set department sticks.
6. Optional SCIM: generate a SCIM token in the provider (plaintext is shown once) and enter
   the tenant URL (`/scim/v2/<slug>`) + token in the IdP.
7. **Data residency:** set a mandate per key/user/department or globally
   (`default_required_geo`); for an EU address create an endpoint under *Admin → Endpoints*
   (path `/eu`, optionally host `eu.llm.example.org`, rule *EU only*). For own hosts configure the
   reverse proxy to pass `Host` or `X-Forwarded-Host` plus `X-LR-Proxy` (`LR_PROXY_SECRET`).
8. Turn off password login for non-admins once SSO is running.

## Security

See [SECURITY.md](SECURITY.md).

## Development & Testing

```bash
cargo test            # all tests (fake upstreams on 127.0.0.1, no real provider calls)
cargo clippy --all-targets -- -D warnings
echo "LR_SECRET_KEY=$(openssl rand -hex 32)" > .env.dev   # generate once and keep it!
set -a; . ./.env.dev; set +a
LR_SECURE_COOKIES=0 LR_BIND=127.0.0.1 LR_DB_PATH=./dev.db cargo run -- serve
```

## License

Apache-2.0. Crate/binary: `llmrouter`. Please report vulnerabilities confidentially, see
[SECURITY.md](SECURITY.md).
