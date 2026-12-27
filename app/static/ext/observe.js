// Admin → Monitoring: Export-Status alle 5 s aktualisieren (kein Inline-JS wegen CSP)
(() => {
  "use strict";
  const body = document.getElementById("obs-status");
  if (!body) return;
  const fmt = (ts) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" }) : "–");
  const num = (v) => Number(v || 0).toLocaleString(window.LR_LANG === "en" ? "en-US" : "de-DE");
  const pill = (on) => {
    const s = document.createElement("span");
    s.className = on ? "pill ok" : "pill";
    s.textContent = window.LR_TR ? (on ? LR_TR("an", "on") : LR_TR("aus", "off")) : (on ? "an" : "aus");
    return s;
  };
  const set = (row, f, node) => {
    const td = row.querySelector('[data-f="' + f + '"]');
    if (!td) return;
    td.textContent = "";
    if (typeof node === "string") td.textContent = node;
    else td.appendChild(node);
  };
  let inFlight = false;
  async function tick() {
    if (document.hidden || inFlight) return;
    inFlight = true;
    let j;
    try {
      const r = await fetch("/admin/observability/status", { headers: { accept: "application/json" }, credentials: "same-origin" });
      if (!r.ok || r.redirected) return;
      j = await r.json();
    } catch (e) { return; } finally { inFlight = false; }
    for (const [name, t] of Object.entries(j.targets || {})) {
      const row = body.querySelector('[data-obs-target="' + CSS.escape(name) + '"]');
      if (!row) continue;
      set(row, "on", pill(t.on));
      set(row, "sent", num(t.sent));
      set(row, "failed", num(t.failed));
      set(row, "dropped", num(t.dropped));
      set(row, "queue", num(t.queue));
      set(row, "last_ok_ts", fmt(t.last_ok_ts));
      if (t.last_error) {
        const s = document.createElement("span");
        s.style.color = "var(--bad)";
        s.textContent = t.last_error + (t.last_error_ts ? " (" + fmt(t.last_error_ts) + ")" : "");
        set(row, "last_error", s);
      } else set(row, "last_error", "–");
    }
  }
  setInterval(tick, 5000);
})();
