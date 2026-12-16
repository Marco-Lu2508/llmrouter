# LLM Router

> Self-hosted, OpenRouter-compatible LLM gateway in Rust – one binary (`llmrouter`), one SQLite file.
> One API key for every provider, real cost accounting, budgets, a web UI, and enterprise identity
> (OIDC SSO, LDAP/Active Directory, SCIM, departments with scoped cost views). UI and docs are in German.

Ein selbst gehosteter Gateway für Sprachmodelle: Clients sprechen die OpenAI-, Responses- oder
Anthropic-API, der Router wählt den passenden Anbieter (günstigster, Cache-bewusst, mit Fallbacks),
rechnet die echten Kosten ab und setzt Limits durch. Nach außen ist er OpenAI- und Anthropic-kompatibel,
nach innen bedient er viele Anbieter – für Privatpersonen genauso nutzbar wie für Firmen mit vielen
Abteilungen. Betrieben wird er als einzelnes statisches Binary (Rust, axum, SQLite, minijinja) im
distroless-Image; Templates und Assets sind eingebettet.

## Funktionen

### Für Privatpersonen

- **Ein Key für alles:** Eigene API-Keys (`sk-lr-v1-…`) pro Tool, mit Monatslimit (Kosten oder Tokens),
  Ablaufdatum, erlaubten Modellen und Rate-Limits (RPM/TPM). Im Prepaid-Modus ist der Zugang aktiv,
  sobald der Admin deinen Monat freigegeben hat – sonst kommt `402`.
- **Chat, Playground und Medien:** Chat- und Medien-Playground im Browser; Bilder, Video, Sprache
  (TTS/STT), Embeddings und Rerank über dieselben Endpunkte wie bei OpenRouter.
- **Modellkatalog und Rankings:** Alle freigeschalteten Modelle mit Preisen, Kontext, Benchmarks
  (Intelligence-Index) und Durchsatz; maschinenlesbar über `GET /api/v1/models`.
- **Presets und Auto-Router:** Modell + Fallbacks + Provider-Vorgaben unter einem Namen
  (`@preset/coding`); `router/auto` schätzt die Schwierigkeit und wählt ein passendes Modell.
- **Fallbacks und Routing:** Fällt ein Anbieter aus (429/5xx/Timeout, auch Ablehnung mit 400), geht
  der Request automatisch zum nächsten; Modell-Fallback über `models: [...]` wie bei OpenRouter.
  `provider.order/only/ignore/sort/max_price/zdr` wie bei OpenRouter, Tiers (Flex/Priority/Ultrafast),
  `:nitro`/`:floor`/`:batch`-Suffixe und `~…-latest`.
- **Realtime und Batch:** Realtime-Gespräche (GPT-Live, Translate, Live-Transcribe, Token-Tarife oder
  Minuten-Tarife); Batch über `/v1/batches` bzw. `/v1/messages/batches` (meist 50 % billiger, je nach Anbieter).
- **Aktivität und Kosten:** Pro Request stehen Anbieter, Kosten (Input/Cache/Output getrennt),
  Cache-Quote und Routing-Grund in der Aktivität; Monatsverbrauch in € (API-Preise netto in $).

### Für Firmen

- **SSO über OIDC** mit beliebig vielen Anbietern: Microsoft Entra ID, Keycloak, Authentik, Google
  Workspace, Okta, generisch (Code-Flow mit PKCE, strikte Token-Prüfung, Entra-Gruppenüberlauf über
  Microsoft Graph).
- **LDAP/LDAPS** für Active Directory, OpenLDAP und Authentik-LDAP: Bind-Konto, verschachtelte
  Gruppen, eigene CA, regelmäßiger Abgleich mit automatischem Sperren ausgeschiedener Nutzer
  (mit Schutzschwelle bei > 30 % Sperrungen).
- **SCIM 2.0** für automatisches Anlegen/Sperren aus Entra ID, Authentik oder Okta (Token einmalig
  im Klartext, Tenant-URL `/scim/v2/<slug>`).
- **Abteilungen** (hierarchisch): Mitglieder manuell, aus einem Attribut, aus der OU-Hierarchie
  (`dept_from_ou`, `ou_root`, DN-Claim bzw. Graph-DN bei Entra hybrid) oder über
  **Gruppen-Zuordnungen** (Gruppe → Abteilung/Rolle/Team, inkl. OU-DNs). Vorrang:
  explizite Zuordnung > OU-Automatik > Attribut; manuell gesetzte Abteilung bleibt.
- **Rollen:** Abteilungsleitung (nur eigene Abteilung inkl. Unterabteilungen), Finanzen (alles sehen,
  Budgets setzen, CSV exportieren), Viewer (nur lesen), Admin. Gruppen-Rollen gelten nur für den IdP,
  für den die Zuordnung angelegt ist; der letzte aktive Admin bleibt immer Admin.
- **Kosten unter `/org`:** Abteilungsleitungen sehen nur ihren Bereich, Finanzen alles. Budgets je
  Kostenstelle (Kosten/Tokens + Warnschwelle), Key-Sperre durch die Leitung, CSV-Export
  (`/org/export.csv`, Semikolon + BOM) je Kostenstelle.
- **Modell-Regeln je Abteilung/Nutzer/Key:** Freigabe- (`allowed_models`) und Sperr-Listen
  (`blocked_models`, auch pro Nutzer) sowie erlaubte Tiers (`allowed_tiers`) – Muster exakt oder
  Präfix mit `*` (`anthropic/*`). Regeln vererben sich über die Abteilungskette, Freigabe-Listen
  werden geschnitten, **Sperren schlagen Freigaben** (Ergebnis `403`).
- **Datenresidenz „nur EU“:** Pflicht je Key, Nutzer oder Abteilung (wird vererbt) plus globaler
  Einstellung – unbekannte Geo erfüllt nie eine Pflicht (fail-closed). **Geo-Hosts**
  (`eu.… = eu`): Anfragen über den EU-Host laufen nur über EU-Anbieter; ein Global-Host lockert
  keine Pflicht. Client-seitig: `provider.data_residency`/`provider.region` oder Suffix `:eu`.
- **Key-Regel:** Wer Keys selbst anlegen darf und wie viele (`keys_self_service`,
  `max_keys_per_user` – global einstellbar, je Abteilung überschreibbar; Admins unbegrenzt).
- **Datenschutz-Modus:** Einzelauswertung pro Person abschaltbar; Abteilungen unter der Mindestgröße
  (Standard 3 Personen) zeigen keine Zahlen, damit Summen keine Einzelpersonen verraten.

Schritt für Schritt für Admins: die Seite **`/docs/admin`** in der laufenden App (nur für Admins
sichtbar; Nicht-Admins erhalten `404`).

## Anbieter

Anbieter legt der Admin unter *Admin → Provider* an (Haupt-Key verschlüsselt, nie wieder angezeigt):

| Typ | Was er ist | Hinweis |
|---|---|---|
| OpenAI-kompatibel | Jeder OpenAI-kompatible Endpunkt | Base-URL + Key |
| Anthropic Messages | Native Claude-API | Thinking, Prompt-Caching, Fast-Mode 1:1 |
| OpenRouter | Echte Anbieter hinter OpenRouter | Eigener Abgleich unter *Anbieter & Abgleich* |
| Azure / Microsoft Foundry (`type=azure`) | Foundry-/Azure-OpenAI-Resource | Base = Resource-Host ohne Pfad; Dialekt je Route (`azure-openai`/`azure-anthropic`/`azure-responses`); `model` = Deployment-Name; Preise aus der Azure Retail Prices API (kein Preis = kein Import; PTU und Claude in Foundry manuell) |
| Vertex (Google) | `llmrouter vertex-setup <projekt> [global\|eu\|us\|<region>] < service-account.json` | Non-global: Google-Modelle +10 % |
| Bedrock | AWS Bedrock per API-Key | Checkbox „Globale Profile importieren“ (Standard aus = nur EU `eu.`) |
| Kiro | Kiro per API-Key (`ksk_…`), Base = Region (`q.us-east-1`/`q.eu-central-1`) | Modelle heißen `kiro/<modell>` |
| OpenAI-kompatibel (eigene) | Lokale Server wie Ollama/Shims | `LR_PLAIN_UPSTREAMS` für reine Text-Upstreams |

## Abrechnung

- **Grundsatz:** Der Betreiber zahlt nie mehr an den Anbieter, als er dem Nutzer berechnet.
  Kosten kommen aus echten Anbieterpreisen (inkl. Cache-, Reasoning- und Medien-Tokens); wo der
  Anbieter keine Kosten-Schnittstelle hat, werden Abbrüche konservativ geschätzt und später
  korrigiert (Buchung in der Aktivität).
- **Tool-Gebühren** (Hosted-/Server-Tools laufen beim Anbieter und kosten außerhalb der
  Token-Preise) werden **nur aus der Anbieter-Antwort gezählt** (`src/core/fees.rs`, Tabelle mit
  Doc-URLs) – z. B. Web-Suche $10/1.000, Container-Sessions, Bild-Tokens; lässt sich eine Gebühr
  nicht sicher zählen, gibt es `400` statt zu schätzen.
- **Background-Rabatte:** `completion_window` `2h` = 30 %, `8h` = 40 % unter Standard (Faktor 0,7/0,6).
- **Realtime-Minuten:** GPT-Live aktiv $0,05 / Standby $0,02, Translate $0,034, Live-Transcribe
  $0,017 je Minute (serverseitig gemessen, auf angefangene Sekunden aufgerundet).
- **Langkontext:** Ab einer Prompt-Länge gilt der höhere Preis für den ganzen Request
  (steht auf der Modellseite).
- **Cache-Writes:** Anthropic 1,25× für 5 min, 2× für 1 h; Cache-Reads meist ~10 % des Input-Preises.
- **Modi:** Nachträglich (Monatsrechnung), Prepaid (Monat vorher freigeben) oder Kostenstellen
  (keine Rechnungen, nur Budgets) – einstellbar unter *Admin → Einstellungen*. MwSt kommt auf den
  Verbrauch in € (Satz und Startmonat einstellbar); API-Preise sind netto in $.

## Vector Stores, Container, Conversations & Dateien

Alles wird nur durchgereicht, wo der Anbieter es selbst kann (sonst `400`), und gehört immer dem Nutzer,
der es angelegt hat: fremde IDs ergeben `404` und gehen nie an den Anbieter.

- **OpenAI Vector Stores** (`/v1/vector_stores` inkl. `/files`, `/file_batches`, `/search`) und
  **Containers** (`/v1/containers` inkl. `/files`): nur über eine OpenAI-Route direkt (Azure: `400`),
  nur mit eigenen Dateien aus `/v1/files`.
  - Speicher: **$0,10 pro GB und Tag**, stündlich aus `usage_bytes`, aufgerundet; das freie erste GB
    gilt bei OpenAI pro Organisation und wird nicht an Nutzer weitergegeben. Beim Löschen wird der Rest
    gebucht; Nutzer mit offenen Stores lassen sich erst löschen, wenn die Stores bei OpenAI aufgeräumt sind.
  - `file_search` in Responses: nur mit eigenen `vector_store_ids`, **$2,50 je 1.000 Aufrufe**.
  - Container-Erstellung bucht die Session-Gebühr nach `memory_limit` (1/4/16/64 GB); Wiederverwendung
    im selben 20-Minuten-Zeitraum zählt nicht doppelt.
- **Dateien zu OpenAI:** `POST /v1/files` speichert lokal; erst wenn eine eigene Datei in einem nativen
  Responses-Request (`input_file`/`input_image`/`input_audio`), einem Vector Store oder Container genutzt wird,
  lädt der Router sie zum dafür gewählten OpenAI-Konto hoch (einmal je Konto, IDs werden hin und zurück
  übersetzt). `DELETE /v1/files/{id}` löscht auch diese Kopien. Rohe Anbieter-Datei-IDs werden abgelehnt;
  im Chat-Format und in Batch-Zeilen Inhalte bitte inline senden (`file_data`).
- **OpenAI Conversations** (`/v1/conversations` inkl. `/items`): `conversation` in `/v1/responses` nur
  mit eigener ID und über dasselbe OpenAI-Konto; gespeicherte Items kosten laut OpenAI nichts extra.
- **Batch** auch für `endpoint: "/v1/responses"`: Batch-Rabatt nur auf Tokens, Tool-Gebühren immer voll;
  Zeilen mit Gebühren, die sich nicht aus dem Ergebnis zählen lassen, werden abgelehnt.
- **Anthropic Files** (`/v1/files` mit `anthropic-version`-Header bzw. `x-api-key`; ohne diese Header gilt
  die OpenAI-Files-API): Upload, Liste, Abruf, Löschen – nur Anthropic direkt. Datei-Referenzen
  (`source.type: "file"`) in Messages nur mit eigener Datei und über dasselbe Anbieter-Konto; Speicher
  laut Anthropic kostenlos.

## Schnellstart

### Docker

Fertiges Image aus der GitHub Container Registry (gebaut von [`.github/workflows/docker.yml`](.github/workflows/docker.yml)):
`ghcr.io/marco-lu2508/llmrouter:latest` (bzw. eine feste Version wie `:2.1.0`).

```bash
mkdir llmrouter && cd llmrouter
curl -fsSLO https://raw.githubusercontent.com/Marco-Lu2508/llmrouter/main/docker-compose.yml
curl -fsSL  https://raw.githubusercontent.com/Marco-Lu2508/llmrouter/main/.env.example -o .env
# LR_SECRET_KEY setzen (mindestens 32 Zeichen, NIE wieder ändern – damit sind Anbieter-Keys verschlüsselt):
sed -i "s|^LR_SECRET_KEY=.*|LR_SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')|" .env
docker compose up -d
```

Selbst bauen statt Image ziehen: Repository klonen und `docker compose up -d --build`
(in `docker-compose.yml` dafür `build: .` einkommentieren).

Dann `http://localhost:8000` öffnen: **der erste Account, der sich registriert, wird Admin.**
Danach unter *Admin → Provider* einen Anbieter mit API-Key anlegen, unter *Admin → Modelle*
Modelle freischalten und unter *Einstellungen → API-Keys* einen Key erzeugen. Die Compose-Datei
bindet nur an `127.0.0.1:8000`; für den Betrieb im Netz einen Reverse Proxy mit TLS davor setzen
(Beispiele in [`deploy/`](deploy/README.md)).

```bash
curl http://localhost:8000/api/v1/chat/completions \
  -H "Authorization: Bearer $LLMROUTER_API_KEY" -H "content-type: application/json" \
  -d '{"model": "openai/gpt-5-mini", "messages": [{"role": "user", "content": "Hallo!"}]}'
```

### Lokal (ohne Container)

```bash
cargo build --release
echo "LR_SECRET_KEY=$(openssl rand -hex 32)" > .env.dev   # einmal erzeugen und behalten!
set -a; . ./.env.dev; set +a
LR_SECURE_COOKIES=0 LR_BIND=127.0.0.1 LR_DB_PATH=./dev.db cargo run --release -- serve
```

Unterbefehle des Binaries: `serve` (Standard), `health` (Healthcheck), `selfcheck` (prüft
Konfiguration und DB nur lesend), `vertex-setup`, `merge-models`.
## Konfiguration (Umgebung)

Alle `LR_*`-Variablen werden beim Start gelesen. Pflicht ist nur `LR_SECRET_KEY`; alles andere hat
einen Standard und kann über die Oberfläche (*Admin → Einstellungen*) teils feiner eingestellt
werden (z. B. `max_parallel` – die Admin-Einstellung schlägt den Env-Wert, siehe Fußnote).

| Variable | Standard | Bedeutung |
|---|---|---|
| `LR_SECRET_KEY` | – (**Pflicht**, ≥ 32 Zeichen) | Schlüssel für Sessions, Key-HMAC und alle verschlüsselten Geheimnisse (Anbieter-Keys, SSO-Secrets). Nie wieder ändern, sonst sind gespeicherte Keys unlesbar; mit `.env` sichern. |
| `LR_DB_PATH` | `/data/llmrouter.db` | SQLite-Datei (WAL). |
| `LR_PORT` | `8000` | HTTP-Port. |
| `LR_BIND` | `0.0.0.0` | Listen-Adresse. Ohne Container hinter einem lokalen Reverse Proxy: `127.0.0.1`. |
| `LR_SECURE_COOKIES` | `1` | Cookies nur über HTTPS (`1/true/yes/on` an, `0/false/no/off` aus, sonst Startfehler). Für reinen HTTP-Test lokal `0`. |
| `LR_PROXY_SECRET` | leer | Gemeinsames Geheimnis mit dem Reverse Proxy (Header `X-LR-Proxy`). Nur dann gelten `X-Real-IP` als Client-IP (Drosselung, Logs) und `X-Forwarded-Host` für Geo-Hosts. |
| `LR_MAX_PARALLEL` | `32` | Parallele Upstream-Requests pro Account (Obergrenze; wird von der Admin-Einstellung überstimmt, s. u.). |
| `LR_NO_BACKGROUND` | leer | Gesetzt (nicht leer) = keine Hintergrund-Jobs (Sync, Abgleiche, Icon-Laden) – für Tests/Staging. |
| `LR_EGRESS_RELAYS` | leer | `host=ip:port,…` – ausgehende TLS-Verbindungen zu `host` (klein) über eine feste Adresse (nur Ziele auf Port 443). |
| `LR_CA_CERT` | leer | Pfad zu einer eigenen CA (PEM, < 64 KB). Wird unter `/ca.crt` angeboten; die Doku zeigt dann Zertifikats-Hinweise. |
| `LR_CA_NAME` | `<slug>-ca.crt` | Dateiname der CA in der Doku. |
| `LR_PLAIN_UPSTREAMS` | leer | Kommagetrennte Teile von Base-URLs, die nur Text ohne Reasoning-Parameter vertragen (z. B. `203.0.113.5:8765,shim.example.local`). |
| `LR_FETCH_ALLOW_HOSTS` | leer | Hosts im eigenen Netz, von denen der Router Ergebnis-URLs (Bilder/Videos) laden darf, z. B. `bild.example.local,192.0.2.20`. Sonst lädt er nur öffentliche `https`-Ziele. |
| `LR_PAGE_CACHE` | `1` | `0` schaltet den Seiten-Cache für teure GET-Seiten ab. |
| `LR_ALLOW_PRIVATE_FETCH` | aus | **Nur Debug-/Test-Builds:** `1`/`true`/`yes` erlaubt `http` und private Ziele als Fetch-Ziele (`LR_FETCH_ALLOW_HOSTS` gilt trotzdem/weiter; im Release wirkungslos). |
| `LR_FETCH_CA` | leer | **Nur Debug-/Test-Builds:** Pfad zu einer PEM-CA, die der Fetch-Client zusätzlich vertraut (Fake-Upstreams in Tests). |
| `LR_AZURE_TOKEN_BASE` | leer | **Nur Tests:** Basis-URL (nur `http://127.0.0.1…`/`http://localhost…` wird akzeptiert), auf die die feste Entra-Token-URL umgeschrieben wird. Produktion: leer (echte Entra-URL). |
| `LR_DI_API` | `https://api.deepinfra.com` | Basis-URL der DeepInfra-API für direkte Medien-Routen (Tests setzen einen Fake-Server). |
| `LR_OR_SITE` | `https://openrouter.ai` | Website-Basis von OpenRouter (Icons/Links; Tests setzen einen Fake-Server). |
| `LR_OR_BASE` | `https://openrouter.ai/api/v1` | API-Basis von OpenRouter (Tests setzen einen Fake-Server). |
| `LR_OR_MIN_MODELS` | `50` | Mindestzahl Modelle für einen gültigen OpenRouter-Abgleich (Tests senken den Wert). |
| `TZ` | `Europe/Berlin` | Zeitzone für Monatsgrenzen und Anzeigen. |

**Fußnote zu `LR_MAX_PARALLEL`:** Der parallel aktive Wert kommt aus der Admin-Einstellung
`max_parallel` (Standard 32, Bereich 1–1000); der Env-Wert ist nur der Start-Standard, den die
Oberfläche überschreibt. `LR_INDEXES` in `src/db/init.rs` ist kein Env-Schalter, sondern die
SQL-Indexdefinition beim DB-Start.

Name, öffentliche URL, Registrierung, Abrechnungsmodus und alles Weitere stellt der Admin in der
Oberfläche ein (*Admin → Einstellungen*). Der Name (`site_name`) bestimmt auch die Beispiele in
der Doku (z. B. `LLMROUTER_API_KEY`, Provider-ID `llmrouter` in Client-Konfigurationen).

## Enterprise einrichten (Kurzfassung)

Ausführlich: **`/docs/admin`** in der App (nur für Admins). Kurz:

1. *Admin → Anmeldung & SSO → Neuer Anbieter*: Vorlage wählen (Microsoft Entra ID, Keycloak,
   Authentik, Google, Okta, generisch; Active Directory, OpenLDAP, Authentik-LDAP). Die Seite
   zeigt die Redirect-URI für die App-Registrierung (`<öffentliche-url>/auth/oidc/<slug>/callback`).
2. Bei Entra ID: App-Registrierung (Web), Redirect-URI eintragen, Client-Secret anlegen, unter
   *Token-Konfiguration* den Gruppen-Claim (Sicherheitsgruppen, Objekt-IDs) hinzufügen. Issuer:
   `https://login.microsoftonline.com/<tenant-id>/v2.0`. Bei vielen Gruppen den Graph-Überlauf
   aktivieren (Berechtigung `GroupMember.Read.All`).
3. Bei Authentik: OAuth2/OpenID-Provider + Anwendung anlegen, Scope `openid profile email` und
   ein Property-Mapping für `groups`. Issuer: `https://authentik.example.org/application/o/<slug>/`.
4. Bei Active Directory: Service-Account (Bind-Konto) mit Leserechten, `ldaps://dc.firma.example:636`,
   Basis-DN, Filter `(&(objectClass=user)(sAMAccountName={u}))`, verschachtelte Gruppen an.
   Optional „Abteilung aus der OU übernehmen“ (`dept_from_ou`) + `ou_root`
   (z. B. `OU=Firma,DC=firma,DC=example`) – Hierarchie folgt der OU-Struktur.
5. *Admin → Organisation*: Abteilungen anlegen (mit Kostenstelle und Budget) und
   **Gruppen-Zuordnungen** setzen, z. B. `GG-LLM-Vertrieb → Abteilung Vertrieb`,
   `GG-LLM-Vertrieb-Leitung → Abteilungsleitung Vertrieb`, `GG-LLM-Admins → Admin`.
   Die zuletzt gelieferten Gruppen werden zum Anklicken angezeigt. Admin- und Finanzen-Rollen
   gelten nur für den Anbieter, für den die Zuordnung angelegt ist; bei mehreren passenden
   Zuordnungen gilt die höchste Rolle, für die Abteilung die höchste Priorität.
   **Vorrang:** explizite Zuordnung > OU-Automatik > Attribut; manuell gesetzte Abteilung bleibt.
6. Optional SCIM: im Anbieter ein SCIM-Token erzeugen (Klartext wird einmal gezeigt) und
   Tenant-URL (`/scim/v2/<slug>`) + Token im IdP eintragen.
7. **Datenresidenz:** Pflicht je Key/Nutzer/Abteilung oder global (`default_required_geo`) setzen;
   Geo-Hosts unter *Admin → Einstellungen* eintragen (`eu.llm.example.org = eu`). Dazu den
   Reverse Proxy so einstellen, dass er `Host` oder `X-Forwarded-Host` plus `X-LR-Proxy`
   (`LR_PROXY_SECRET`) durchreicht.
8. Passwort-Login für Nicht-Admins abschalten, sobald SSO läuft.

## Sicherheit

Siehe [SECURITY.md](SECURITY.md).

## Entwicklung

```bash
cargo test            # alle Tests (Fake-Upstreams auf 127.0.0.1, keine echten Anbieter-Calls)
cargo clippy --all-targets -- -D warnings
echo "LR_SECRET_KEY=$(openssl rand -hex 32)" > .env.dev   # einmal erzeugen und behalten
set -a; . ./.env.dev; set +a
LR_SECURE_COOKIES=0 LR_BIND=127.0.0.1 LR_DB_PATH=./dev.db cargo run -- serve
```

## Lizenz

Apache-2.0. Crate/Binary: `llmrouter`. Sicherheitslücken bitte vertraulich melden, siehe
[SECURITY.md](SECURITY.md).
