// Sprachumschalter DE/EN: speichert in localStorage + Cookie `lr_lang` (Standard: de,
// damit alle deutschen Server-Texte unverändert bleiben). Schaltet die Haupt-UI-Elemente
// clientseitig zwischen Deutsch und Englisch um.
(() => {
  const D = document;
  const SAVED = (() => {
    try { return localStorage.getItem("lr-lang") || document.cookie.match(/(?:^|; )lr_lang=([^;]*)/)?.[1] || "de"; } catch { return "de"; }
  })();

  const DE = {
    "Modelle": "Models", "Rankings": "Rankings", "Chat": "Chat", "Playground": "Playground",
    "Doku": "Docs", "Keys": "Keys", "Organisation": "Organization", "Admin": "Admin",
    "Anmelden": "Sign in", "Registrieren": "Sign up", "Suchen": "Search", "Strg": "Ctrl",
    "Hell / Dunkel": "Light / Dark", "Hell/Dunkel": "Light/Dark", "Abmelden": "Sign out",
    "Einstellungen": "Settings", "Aktivität": "Activity", "Credits": "Credits",
    "Zum Inhalt springen": "Skip to content", "Account-Menü": "Account menu",
    "Modell wählen": "Choose a model", "Modelle suchen…": "Search models…",
    "Übersicht": "Overview", "Nutzer": "Users", "Abrechnung": "Billing", "Provider": "Providers",
    "Logs": "Logs", "Admin-Anleitung": "Admin guide", "Request-Logs": "Request logs",
    "Anmeldung & SSO": "Sign-in & SSO", "MCP-Server": "MCP servers", "Teams": "Teams",
    "Analysen": "Analytics", "Nutzung, Kosten und Gesundheit im Überblick": "Usage, spend, and reliability at a glance",
    "Ausgaben": "Spend", "API-Preise, Erfolg": "API prices, succeeded", "Requests pro Minute": "Requests per minute",
    "Tokens pro Minute": "Tokens per minute", "Erfolgsrate": "Success rate", "Ø Latenz": "Avg latency",
    "Ø Durchsatz": "Avg throughput", "24h Fehler / Fallbacks": "24h errors / fallbacks", "Hinweis": "Note",
    "Kostenverteilung nach Modell": "Cost distribution by model",
    "Gestapelter Verlauf der Tages- bzw. Stundenkosten": "Stacked daily or hourly spend",
    "Balken": "Bars", "Fläche": "Area", "Aufruf-Trend nach Modell": "Request trend by model",
    "Verlauf der Requests je Modell": "Requests per model over time", "Rangliste": "Ranking",
    "Alle löschen": "Delete all", "Neuer Chat": "New chat", "Chats durchsuchen…": "Search chats…",
    "Vergleichen": "Compare", "Filter zurücksetzen": "Reset filters", "Zurücksetzen": "Reset",
    "Angepinnt": "Pinned", "Liste": "List", "Tabelle": "Table", "Raster": "Grid",
    "Nur Fehler": "Errors only", "nur Fehler": "Errors only", "Filtern": "Filter",
    "Modell-Typ": "Model type", "Alle": "All", "Eingabe-Modalitäten": "Input modalities",
    "Bild": "Image", "Datei": "File", "Kontext & Output": "Context & output",
    "Preis pro 1M Tokens": "Price per 1M tokens", "Intelligenz & Effizienz": "Intelligence & efficiency",
    "Unterstützte Parameter": "Supported parameters", "Tarife": "Tiers", "Geschwindigkeit": "Speed",
    "Veröffentlicht": "Released", "Modell-Autoren": "Model authors",
    "Beliebtheit": "Popularity", "Günstigste": "Cheapest", "Klügste": "Smartest",
    "Effizienteste": "Most efficient", "Schnellste": "Fastest", "Neueste": "Newest",
    "Noch keine 24h-Messwerte": "No 24h telemetry yet",
    "alle Nutzer": "All users", "alle Modelle": "All models", "alle Provider": "All providers",
    "Von": "From", "bis": "to", "Gesamt-Kosten": "Total spend", "Treffer": "Matches",
    "Zeit": "Time", "Modell": "Model", "Tempo": "Speed", "Kosten": "Cost",
  };

  const set = (t) => { try { localStorage.setItem("lr-lang", t); } catch { /* privatmodus */ } D.cookie = `lr_lang=${t}; path=/; max-age=${60 * 60 * 24 * 365}; samesite=lax`; };

  function apply(lang) {
    const dict = lang === "en" ? DE : null;
    D.documentElement.lang = lang === "en" ? "en" : "de";
    D.querySelectorAll("[data-lang-toggle]").forEach((b) => {
      b.textContent = lang.toUpperCase();
      b.setAttribute("aria-label", lang === "en" ? "Sprache: Deutsch" : "Language: English");
    });
    if (!dict) return;
    const walk = (node) => {
      if (node.nodeType === 3) {
        const t = node.nodeValue.trim();
        if (dict[t] && node.nodeValue.includes(t)) {
          node.nodeValue = node.nodeValue.replace(t, dict[t]);
        } else if (t.endsWith(" Kontext")) {
          node.nodeValue = node.nodeValue.replace(" Kontext", " Context");
        } else if (t.includes("Modelle verfügbar")) {
          node.nodeValue = node.nodeValue.replace("Modelle verfügbar", "models available").replace("Preise pro 1 Mio. Tokens", "Prices per 1M tokens").replace("Preise pro Einheit", "Prices per unit");
        }
        return;
      }
      if (node.nodeType !== 1 || node.tagName === "SCRIPT" || node.tagName === "TEXTAREA") return;
      node.childNodes.forEach(walk);
      for (const a of ["placeholder", "aria-label", "title"]) {
        const v = node.getAttribute?.(a);
        if (v && dict[v.trim()]) node.setAttribute(a, dict[v.trim()]);
      }
      if (node.tagName === "INPUT" && node.placeholder && dict[node.placeholder.trim()]) node.placeholder = dict[node.placeholder.trim()];
    };
    walk(D.body);
  }

  const cur = SAVED === "en" ? "en" : "de";
  if (D.readyState === "loading") D.addEventListener("DOMContentLoaded", () => apply(cur), { once: true });
  else apply(cur);

  D.addEventListener("click", (e) => {
    const b = e.target.closest("[data-lang-toggle]");
    if (!b) return;
    e.preventDefault();
    const next = (b.textContent.trim().toLowerCase() === "en" ? "de" : "en");
    set(next);
    if (next === "de") location.reload();
    else apply(next);
  });
  window.lrLang = () => cur;
})();
