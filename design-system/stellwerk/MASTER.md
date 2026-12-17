# Design-System „Stellwerk“

Quelle der Wahrheit für Farben, Schrift, Abstände und Komponenten. Umgesetzt in `app/static/refine.css`
(liegt als letztes Stylesheet über `app/static/app.css`; app.css bleibt darunter, alles ist umkehrbar).

## Idee
Der Router ist das Stellwerk, das jeden Request auf das richtige Gleis (Anbieter) legt.
- **Logo:** eine Weiche – ein Gleis teilt sich in zwei (`templates/_logo.html`, Favicon in `base.html`).
- **Ruhig und technisch**, Struktur über Haarlinien und Flächen. Schatten nur für schwebende Elemente.
- **Ein mutiger Moment pro Seite.** Startseite: die Live-Tafel „Gerade gefragt“ (echte Daten, Zeile blinkt
  bernsteinfarben, wenn gerade ein Request für das Modell durchläuft).

## Farben (Tokens, alte Namen bleiben)
| Token | Hell | Dunkel | Wofür |
|---|---|---|---|
| `--bg` | `#f7f8fa` | `#0c111a` | Seite |
| `--card` | `#ffffff` | `#121925` | Flächen |
| `--fg` / `--fg2` / `--mut` | `#111a2b` / `#3d475a` / `#5f6a7f` | `#e8edf4` / `#bac4d1` / `#97a2b3` | Text 1/2/3 |
| `--line` / `--line2` | `#e8ebf0` / `#eef0f4` | `#232c3a` / `#1b2330` | Linien (feine Haarlinien `#e8ebf0`, Card-Rahmen etwas stärker) |
| `--acc` | `#0b7a84` (Petrol) | `#3cb5be` | Aktionen, aktive Zustände, Links |
| `--acc-fg` | `#fff` | `#06262a` | Text auf Akzent |
| `--sig` | `#d99100` | `#f0b542` | **nur** „läuft gerade“ (Live-Punkte, Live-Leiste) |
| `--ok` / `--warn` / `--bad` (+`-bg`) | | | Status |

Regeln: Akzent nie als Fläche für ganze Bereiche. Bernstein nirgends sonst. Kein OpenRouter-Lila mehr.
Diagramm-Palette: `stats.PALETTE` (Petrol zuerst, dann Bernstein, Indigo, Rose, Grün, Blau …).

## Schrift
- **IBM Plex Sans** (variabel 100–700) für alles, **IBM Plex Mono** für Slugs/Code. Lokal unter
  `app/static/fonts/` (OFL, Lizenz liegt daneben). Keine fremden Server.
- Basis 14,5/1,6. H1 26 (Startseite 42–64, `clamp`), H2 19, H3 15. Doku-Text 15/1,7.
- Zahlen immer `tabular-nums`.

## Radien & Abstände
Controls 7 px, Flächen 10 px, große Panels 14 px, Pills 6 px. Kopfzeile 60 px, Seitenbreite 1320 px, Seitenrand 28 px (mobil 16 px).

## Komponenten (Auszug)
- **Buttons:** `.btn` (Rahmen), `.btn.pri` (Akzent), `.btn.ghost`, Größen `.sm` / `.lg`.
- **Navigation:** aktiver Eintrag oben = Text + 2 px Akzentlinie unten; Seitennav = Fläche + 2 px Akzentbalken links.
- **Tabellen:** Kopf 12,5 px `--mut` auf leicht getönter Fläche, Zeilen-Hover.
- **Leerer Zustand:** genau einer pro Seite (`.emptyx`): Icon, Satz, was hier erscheinen wird, 1–3 Aktionen.
  Nie sechs Kästen mit „0“.
- **Modellkarte:** links Name/Beschreibung/Meta, rechts Preisblock (Input, Output, AA-Index) bündig.
- **Preise:** `pm`-Filter: ab $1 immer zwei Nachkommastellen ($2.00), darunter mindestens zwei ($0.10, $0.042).
- **Admin-Analysen:** eine Report-Karte mit 5 KPI-Zellen (haarfeine Trennlinien), darunter Health-Banner
  (Erfolgsrate, Ø Latenz, Ø Durchsatz) und gestapelte Modell-Diagramme (Inline-SVG, 6-Farben-Palette).
- **Model Square:** 3-Spalten-Grid mit 5 Bändern (Kopf, Beschreibung, Dreier-Preisblock Input/Output/Cache
  mit `/1M`–`/1K`-Umschalter, Kontext/Tarife, Telemetrie mit 18-Segment-Uptime).
- **Logs:** KPI-Summary-Chips mit linkem Akzentbalken; Tabelle ohne Vertikallinien, farbige Initial-Avatare,
  Cache-Pfeile (↓ Read / ↑ Write), Timing-Akzent links neben TTFT.
- **Command Palette (⌘K):** Overlay-Modal (`max-height: calc(100vh - 32px)`), Live-Modell-Suche + Schnellnavigation.
- **Sprache:** `DE/EN`-Umschalter im Header (`i18n.js`, `lr_lang`), Standard `de`.
- **Dark Mode:** Obsidian `#0c111a`/`#121925`, Kontraste ≥ WCAG AA, kein weißer Scrollbar-
  Button (`*::-webkit-scrollbar-button{display:none}`), keine Schatten auf ruhenden Karten.

## Verboten (Tells)
Eyebrow-Großbuchstaben über Überschriften, Verlaufs-Text, Glas-Karten, Schatten auf ruhenden Karten,
zwei gleich starke Primär-Buttons, „Stats-Banner“ als Deko, erfundene Zahlen. Jede Zahl auf der Startseite ist echt.
