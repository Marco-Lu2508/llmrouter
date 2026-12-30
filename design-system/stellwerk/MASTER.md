# Design-System „Stellwerk“

Quelle der Wahrheit für Farben, Schrift, Abstände und Komponenten. Umgesetzt in `app/static/app.css`
(Ebene `base`) und `app/static/util.css` (Ebene `util`: Hilfsklassen, gewinnen immer). Breakpoints: 1180, 980, 760 und 640 px.

## Idee
Der Router ist das Stellwerk, das jeden Request auf das richtige Gleis (Anbieter) legt.
- **Logo:** eine Weiche – ein Gleis teilt sich in zwei (`templates/_logo.html`, Favicon in `base.html`).
- **Ruhig und technisch**, Struktur über Haarlinien und Flächen. Schatten nur für schwebende Elemente.
- **Ein mutiger Moment pro Seite.** Startseite: die Live-Tafel „Gerade gefragt“ (echte Daten, Zeile blinkt
  bernsteinfarben, wenn gerade ein Request für das Modell durchläuft).

## Farben (Tokens, alte Namen bleiben)
| Token | Hell | Dunkel | Wofür |
|---|---|---|---|
| `--bg` | `#f8fafc` | `#0b0e14` | Seite |
| `--card` | `#ffffff` | `#111622` | Flächen |
| `--fg` / `--fg2` / `--mut` | `#0f172a` / `#334155` / `#5b6b82` | `#f1f5f9` / `#cbd5e1` / `#8b98ad` | Text 1/2/3 |
| `--line` / `--line2` | `#e5e7eb` / `#f1f5f9` | `rgba(255,255,255,.09)` / `rgba(255,255,255,.05)` | Linien (feine Haarlinien, Card-Rahmen etwas stärker) |
| `--acc` | `#2563eb` (Blau) | `#60a5fa` | Links, aktive Zustände, Symbole, Rahmen |
| `--acc-fill` | `#2563eb` | `#2563eb` | Flächen mit weißer Schrift: Hauptknopf, Schalter, Logo |
| `--acc-fg` | `#ffffff` | `#ffffff` | Text auf `--acc-fill` |
| `--sig` | `#f59e0b` | `#f59e0b` | **nur** „läuft gerade“ (Live-Punkte, Live-Leiste) |
| `--ok` / `--warn` / `--bad` (+`-bg`) | | | Status |

Regeln: Akzent nie als Fläche für ganze Bereiche. Bernstein nirgends sonst.
Diagramm-Palette: `stats.PALETTE`.

## Schrift
- **IBM Plex Sans** (variabel 100–700) für alles, **IBM Plex Mono** für Slugs/Code. Lokal unter
  `app/static/fonts/` (OFL, Lizenz liegt daneben). Keine fremden Server.
- Basis 14,5/1,6. H1 26 (Startseite 42–64, `clamp`), H2 19, H3 15. Doku-Text 15/1,7.
- Zahlen immer `tabular-nums`.

## Radien & Abstände
Controls 7 px, Flächen 10 px, große Panels 14 px, Pills 6 px. Kopfzeile 54 px (`--hdr-h`), Seitenbreite 1320 px (App-Shell 1480 px), Seitenrand 28 px (mobil 16 px).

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
