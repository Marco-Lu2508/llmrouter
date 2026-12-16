// Seiten-Skripte (CSP-konform, kein Inline-JS). Daten kommen aus <script type="application/json" id="…">.
(() => {
  const D = document;
  const $ = (s, r = D) => r.querySelector(s);
  const $$ = (s, r = D) => [...r.querySelectorAll(s)];
  const json = (id) => { const el = D.getElementById(id); return el ? JSON.parse(el.textContent) : null; };
  const esc = (s) => String(s ?? "").replace(/[&<>"'`]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
  window.lrEsc = esc;
  const css = (c) => (/^(#[0-9a-f]{3,8}|var\(--[a-z0-9-]+\)|rgba?\([0-9.,\s%]+\)|hsl\([0-9.,\s%a-z]+\))$/i.test(String(c)) ? c : "#94a3b8");

  // ---- generische Formular-Helfer (ersetzen onclick/onchange) --------------------
  D.addEventListener("change", (e) => {
    const t = e.target;
    if (t.matches("[data-autosubmit]") && t.form) t.form.submit();
    if (t.matches("[data-ctx-slider]")) {
      const steps = t.dataset.ctxSlider.split(",").map(Number);
      const hid = D.getElementById("ctxv"); if (hid) hid.value = steps[+t.value] || "";
      t.form && t.form.submit();
    }
  });
  D.addEventListener("input", (e) => {
    const t = e.target;
    if (t.matches("[data-autosubmit-debounce]")) { clearTimeout(t._t); t._t = setTimeout(() => t.form && t.form.submit(), 350); }
    if (t.matches("[data-ctx-slider]")) {
      const lab = ["alle", "4K", "16K", "32K", "64K", "128K", "256K", "1M"]; const sp = t.nextElementSibling && t.nextElementSibling.children[0];
      if (sp) sp.textContent = lab[+t.value] || "";
    }
    if (t.matches("[data-filter-rows]")) {
      const v = t.value.toLowerCase().split(/\s+/).filter(Boolean);
      $$(t.dataset.filterRows).forEach((r) => (r.hidden = !v.every((x) => (r.dataset.id || "").includes(x))));
    }
  });
  D.addEventListener("submit", (e) => {
    const f = e.target;
    if (f.matches("[data-confirm]") && !confirm(f.dataset.confirm)) e.preventDefault();
  });
  D.addEventListener("click", (e) => {
    const t = e.target.closest("[data-theme-toggle],[data-confirm-if-delete],[data-check-all],[data-href]");
    if (!t) return;
    if (t.matches("[data-theme-toggle]")) { e.preventDefault(); lrTheme(); }
    if (t.matches("[data-confirm-if-delete]") && t.form && t.form.action && t.form.elements.action && t.form.elements.action.value === "delete" && !confirm(t.dataset.confirmIfDelete)) e.preventDefault();
    if (t.matches("[data-check-all]")) $$(t.dataset.checkAll).forEach((c) => (c.checked = t.checked));
    if (t.matches("[data-href]") && !e.target.closest("a,button,input")) location.href = t.dataset.href;
  });
  // Autofokus Suchfeld mit Cursor ans Ende
  const ms = $("#msearch[data-focus-end]"); if (ms) { ms.focus(); ms.setSelectionRange(ms.value.length, ms.value.length); }

  // ---- Live-Tabellen (Status-Zelle) ---------------------------------------------------
  const stCell = (g) => g.active ? '<span class="pill ok"><span class="dot live"></span> schreibt</span>'
    : (g.status && g.status < 400 ? '<span class="pill">fertig</span>' : `<span class="pill bad">${esc(g.status || "Fehler")}</span>`);

  // ---- Startseite ------------------------------------------------------------------
  const home = json("home-data");
  if (home && $("#homebars")) {
    const cols = ["#2f80ed", "#12c7a0", "#f5a623", "#f97316"], split = [0.38, 0.27, 0.2, 0.15];
    lrStack($("#homebars"), home.daily.map((x) => x.day.slice(8, 10) + "." + x.day.slice(5, 7) + "."),
      cols.map((c, i) => ({ name: i < 3 ? home.names[i] || "–" : "Andere", color: c, values: home.daily.map((x) => Math.round(x.tokens * split[i])) })));
    const lanes = $$("#uplanes .cells");
    lanes.forEach((l) => (l.innerHTML = "<i></i>".repeat(36)));
    let t = 0;
    const step = () => {
      lanes.forEach((l) => {
        const c = l.children, k = t % 36, f = +l.dataset.flaky;
        if (k === 0) [...c].forEach((x) => (x.className = ""));
        c[k].className = (f === 0 && k > 10 && k < 16) || (f === 1 && k > 22 && k < 27) || (f === 2 && k === 31) ? "bad" : "ok";
      });
      t++;
    };
    for (let i = 0; i < 30; i++) step();
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) setInterval(step, 240);
  }

  // ---- Rankings / Aktivität / Admin-Übersicht: Balken ------------------------------------
  const rk = json("rank-data"); if (rk && $("#wk")) lrStack($("#wk"), rk.labels, rk.series);
  const actCharts = () => {           // auch nach Live-Aktualisierung (frische Daten im ausgetauschten Block)
    const act = json("activity-data");
    if (!act) return;
    lrStack($("#ch-cost"), act.labels, act.charts.cost, { fmt: lrFmt.usd });
    lrStack($("#ch-tokens"), act.labels, act.charts.tokens);
    lrStack($("#ch-requests"), act.labels, act.charts.requests, { fmt: lrFmt.int });
  };
  actCharts();
  window.lrActCharts = actCharts;
  const ov = json("overview-data");
  if (ov && $("#ovbars")) {
    lrStack($("#ovbars"), ov.map((d) => d.day.slice(8, 10) + "." + d.day.slice(5, 7) + "."), [{ name: "Requests", color: "var(--acc)", values: ov.map((d) => d.requests) }], { fmt: lrFmt.int });
    (async function poll() {
      try {
        const d = await (await fetch("/api/live")).json(); const all = [...d.active, ...d.recent].slice(0, 10);
        $("#ld").hidden = !d.active.length;
        const sm = d.summary, ls = $("#lsum");
        if (ls) {
          ls.hidden = !d.active.length;
          ls.innerHTML = d.active.length && sm ? `<b>Gesamtdurchsatz jetzt ${lrFmt.tps(sm.tps)}</b> · ${sm.n} parallel · ${lrFmt.int(sm.tokens)} Tokens` +
            (sm.waiting ? ` <span class="mut">· ${sm.waiting} ${sm.waiting === 1 ? "wartet" : "warten"} auf erste Tokens</span>` : "") +
            (sm.users || []).map((u) => `<span class="pill">${esc(u.user)}: ${u.n}× · ${lrFmt.tps(u.tps)}</span>`).join("") +
            (sm.models || []).slice(0, 6).map((m) => `<span class="pill mono">${m.n}× ${esc(m.model)} · ${lrFmt.tps(m.tps)}</span>`).join("") : "";
        }
        $("#lr").innerHTML = all.length ? all.map((g) => `<tr><td>${stCell(g)}</td><td class="small">${esc(g.user)}</td><td class="mono small">${esc(g.model)}</td><td>${esc(g.provider)}</td><td class="num">${lrFmt.int(g.tokens)}</td><td class="num">${lrFmt.tps(g.active && g.tps_now != null ? g.tps_now : g.tps)}</td><td class="num">${lrFmt.ms(g.ttft_ms)}</td></tr>`).join("") : '<tr><td colspan="7" class="mut">Gerade nichts los.</td></tr>';
        setTimeout(poll, d.active.length ? 1000 : 3000);
      } catch (e) { setTimeout(poll, 5000); }
    })();
  }

  // ---- Admin: Provider-Vorlagen + Import -------------------------------------------
  const pre = $("#preset");
  if (pre) pre.addEventListener("change", () => {
    const o = pre.selectedOptions[0]; if (!o.value) return; const f = $("#newp");
    f.elements.name.value = o.value; f.elements.label.value = o.dataset.label; f.elements.type.value = o.dataset.type;
    f.elements.base_url.value = o.dataset.url; f.elements.token_field.value = o.dataset.tf; f.elements.api_key.focus();
    if (f.elements.tie_prefer) f.elements.tie_prefer.checked = o.dataset.tie === "1";
  });
  const ptype = $("#pt"), khint = $("#kirohint");
  if (ptype && khint) {
    const sync = () => { const k = ptype.value === "kiro"; khint.hidden = !k; if (k) { const pv = $("#pprivate"); if (pv && !pv.dataset.touched) pv.checked = true; }
      const oh = $("#orhint"); if (oh) oh.hidden = ptype.value !== "openrouter"; };
    ptype.addEventListener("change", sync); if (pre) pre.addEventListener("change", sync); sync();
    const pv = $("#pprivate"); if (pv) pv.addEventListener("change", () => { pv.dataset.touched = "1"; });
  }
  $$("[data-login-gate]").forEach((el) => el.addEventListener("click", (e) => { e.preventDefault(); location.href = el.dataset.loginGate; }));
  const imp = $("#importform");
  if (imp) {
    const rows = $$("tbody tr", imp);
    const count = () => ($("#cnt").textContent = $$("input[name=mid]:checked", imp).length);
    $("#flt").addEventListener("input", () => { const v = $("#flt").value.toLowerCase().split(/\s+/).filter(Boolean); rows.forEach((r) => (r.hidden = !v.every((t) => r.dataset.id.includes(t)))); });
    $$("[data-sel]", imp).forEach((b) => b.addEventListener("click", () => {
      const m = b.dataset.sel;
      rows.forEach((r) => { const c = r.querySelector("input[name=mid]"); if (!c || c.disabled) return; c.checked = m === "sug" ? r.dataset.sug === "1" : m === "vis" ? !r.hidden : false; });
      count();
    }));
    imp.addEventListener("change", (e) => { if (e.target.name === "mid") count(); });
    // Nur die ausgewählten Zeilen absenden – sonst werden es bei großen Katalogen >1000 Felder
    imp.addEventListener("submit", () => {
      rows.forEach((r) => {
        const c = r.querySelector("input[name=mid]");
        if (!c || !c.checked) r.querySelectorAll("input,select,textarea").forEach((x) => { x.disabled = true; });
      });
    });
  }

  // ---- Modellseite: Performance + Live ------------------------------------------------
  const md = json("model-data");
  if (md) {
    lrStack($("#actbars"), md.act.labels, md.act.series);
    let days = 7, first = true;
    const fmts = { throughput: lrFmt.tps, latency: lrFmt.ms, e2e: lrFmt.ms };
    const drawPerf = (perf) => {
      for (const k of ["throughput", "latency", "e2e"]) {
        const ser = perf[k].filter((s) => s.points.some((v) => v != null)).map((s) => ({ ...s, color: css(s.color) }));
        lrLines($("#pc-" + k), perf.labels, ser, { fmt: fmts[k], h: 160, zero: k === "throughput" });
        const ord = ser.slice().sort((a, b) => (k === "throughput" ? (b.avg || 0) - (a.avg || 0) : (a.avg || 1e12) - (b.avg || 1e12)));
        $("#pl-" + k).innerHTML = ord.slice(0, 4).map((s) => `<div><span class="dot" style="background:${s.color}"></span><span class="ell grow">${esc(s.name)}</span><span class="mut xs">Ø</span><span class="num">${fmts[k](s.avg)}</span></div>`).join("");
      }
    };
    $$("#perfDays button").forEach((b) => b.addEventListener("click", () => { days = +b.dataset.d; $$("#perfDays button").forEach((x) => x.classList.toggle("on", x === b)); tick(true); }));
    async function tick(force) {
      try {
        const d = await (await fetch(`/api/live/model/${encodeURI(md.slug)}?pct=${encodeURIComponent(md.pct)}&days=${days}`)).json();
        if (first || force) { drawPerf(d.perf); first = false; }
        for (const p of d.providers) {
          const row = D.querySelector(`tr[data-route="${+p.route_id}"]`); if (!row) continue;
          const rt = (g) => (g.tps_now != null ? g.tps_now : g.tps) || 0;
          const live = d.active.filter((g) => g.provider === p.provider && rt(g));
          const tot = live.reduce((a, g) => a + rt(g), 0);
          row.querySelector("[data-f=now]").innerHTML = live.length ? `<span class="dot live"></span> gerade ${live.length > 1 ? `${live.length}× · zusammen ${lrFmt.tps(tot)} <span class="mut">(Ø ${lrFmt.tps(tot / live.length)})</span>` : lrFmt.tps(tot)}` : p.tps_now ? `15 Min: ${lrFmt.tps(p.tps_now)}` : "";
        }
        const sm = d.summary || { n: d.active.length, tps: 0 };
        $("#liveNow").innerHTML = d.active.length ? `<span class="dot live"></span> ${sm.n} ${sm.n === 1 ? "schreibt" : "schreiben"} gerade${sm.tps ? (sm.n > 1 ? ` · zusammen ${lrFmt.tps(sm.tps)} (Ø ${lrFmt.tps(sm.tps / sm.n)})` : " · " + lrFmt.tps(sm.tps)) : ""}` : "";
        const all = [...d.active, ...d.recent].slice(0, 10);
        $("#liveRows").innerHTML = all.length ? all.map((g) => `<tr><td>${stCell(g)}</td><td>${esc(g.provider)}</td><td class="num r">${lrFmt.int(g.tokens)}</td><td class="num r">${lrFmt.tps(g.active && g.tps_now != null ? g.tps_now : g.tps)}</td><td class="num r">${lrFmt.ms(g.ttft_ms)}</td><td class="num r">${(+g.age_s).toLocaleString("de-DE")}s</td></tr>`).join("") : '<tr><td colspan="6" class="mut">Gerade schreibt niemand mit diesem Modell.</td></tr>';
        setTimeout(tick, d.active.length ? 1000 : 4000);
      } catch (e) { setTimeout(tick, 6000); }
    }
    tick();
  }
})();

// ---- Ortszeit des Nutzers: alle Zeitstempel mit data-localtime in der Browser-Zeitzone anzeigen ----------
(() => {
  const D = document;
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const f = {
    datetime: new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }),
    date: new Intl.DateTimeFormat("de-DE", { day: "numeric", month: "long", year: "numeric" }),
    time: new Intl.DateTimeFormat("de-DE", { hour: "2-digit", minute: "2-digit" }),
    wd: new Intl.DateTimeFormat("de-DE", { weekday: "short" }),
    short: new Intl.DateTimeFormat("de-DE", { day: "numeric", month: "short", year: "numeric" }),
  };
  const fmt = (ts, kind) => (f[kind] || f.datetime).format(new Date(ts * 1000));
  const localtimes = (root = D) => root.querySelectorAll("[data-localtime]").forEach((el) => {
    const ts = +el.dataset.localtime; if (!ts) return;
    el.textContent = fmt(ts, el.dataset.fmt);
    el.title = tz;
  });
  localtimes();
  window.lrLocaltime = localtimes;
  // Zeittarif-Fenster (UTC-Zeitstempel vom Server) in Ortszeit, eine Zeile pro Wochentag
  D.querySelectorAll("[data-tpwin]").forEach((el) => {
    let wins; try { wins = JSON.parse(el.querySelector("[data-tpwin-data]").textContent); } catch (e) { return; }
    const now = Date.now() / 1000, lab = el.dataset.label || "Peak";
    const cur = wins.find((w) => w.start <= now && now < w.end);
    const next = wins.find((w) => w.start > now);
    const dayKey = (t) => new Date(t * 1000).toDateString();
    const byDay = new Map();
    wins.filter((w) => w.end > now && w.start < now + 7 * 86400).forEach((w) => {
      const k = dayKey(w.start);
      if (!byDay.has(k)) byDay.set(k, { wd: f.wd.format(new Date(w.start * 1000)), t: [] });
      const t = `${f.time.format(new Date(w.start * 1000))}–${f.time.format(new Date(w.end * 1000))}`;
      if (!byDay.get(k).t.includes(t)) byDay.get(k).t.push(t);
    });
    const st = el.querySelector("[data-tpstate]");
    if (st) {
      st.textContent = cur ? `Gerade ${lab} – bis ${f.time.format(new Date(cur.end * 1000))} Uhr` : next ? `Nächste ${lab}-Zeit: ${f.wd.format(new Date(next.start * 1000))} ${f.time.format(new Date(next.start * 1000))} Uhr` : "";
      st.classList.toggle("on", !!cur);
    }
    const tz0 = el.querySelector("[data-tptz]"); if (tz0) tz0.textContent = `(deine Zeitzone: ${tz})`;
    const ls = el.querySelector("[data-tplist]");
    if (ls && byDay.size) {
      // nach Wochentag Mo→So sortieren, Tage ohne Fenster als „frei“ nennen
      const order = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];
      const m = new Map();
      byDay.forEach((v) => { const k = v.wd.replace(".", ""); if (!m.has(k)) m.set(k, v.t); });
      ls.innerHTML = "";
      order.filter((d) => m.has(d)).forEach((d) => { const li = D.createElement("li"); const b = D.createElement("b"); b.textContent = d; li.append(b, " " + m.get(d).join(", ")); ls.appendChild(li); });
      const free = order.filter((d) => !m.has(d));
      if (free.length) { const li = D.createElement("li"); li.className = "free"; const b = D.createElement("b"); b.textContent = free.join(", "); li.append(b, " keine " + lab + "-Zeiten"); ls.appendChild(li); }
    }
  });
  // Key-Formular: Ablaufdatum + Zeitzonen-Offset
  D.querySelectorAll("[data-keyform]").forEach((fm) => {
    const tzn = fm.querySelector("[data-tzname]"); if (tzn) tzn.value = tz;
    const sel = fm.querySelector("[data-exp-select]"), dt = fm.querySelector("[data-exp-date]");
    if (!sel || !dt) return;
    const min = new Date(Date.now() + 86400000).toISOString().slice(0, 10); dt.min = min;
    sel.addEventListener("change", () => { dt.hidden = sel.value !== "date"; if (!dt.hidden) dt.focus(); });
    fm.addEventListener("submit", (e) => {
      if (sel.value !== "date") return;
      if (!dt.value) { e.preventDefault(); dt.focus(); dt.reportValidity && dt.setCustomValidity("Bitte Datum wählen"); dt.reportValidity(); return; }
      const o = D.createElement("option"); o.value = dt.value; sel.appendChild(o); sel.value = dt.value;
    });
    dt.addEventListener("input", () => dt.setCustomValidity(""));
  });
})();

// ---- Modal-Dialoge (<dialog>) öffnen/schließen ---------------------------------
(() => {
  const D = document;
  D.addEventListener("click", (e) => {
    const o = e.target.closest("[data-open-dialog]");
    if (o) {
      const d = D.getElementById(o.dataset.openDialog);
      if (d && d.showModal) { e.preventDefault(); D.querySelectorAll(".pop.open").forEach((x) => x.classList.remove("open")); d.showModal(); }
    }
    const c = e.target.closest("[data-close-dialog]");
    if (c) { const d = c.closest("dialog"); if (d) d.close(); }
    if (e.target.tagName === "DIALOG" && e.target.classList.contains("dlg")) {   // Klick auf den Hintergrund
      const r = e.target.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) e.target.close();
    }
  });
})();

// ---- Live-Ansicht der Nutzerseiten (Credits, Aktivität, Keys, Batches) ---------------------------------
// Fragt /api/live/me ab: laufende eigene Requests → Leiste mit Tokens/tok/s; ändert sich die Revision (neuer Request,
// Buchung, Zahlung …), werden die mit data-swap markierten Bereiche frisch vom Server geholt und ausgetauscht.
// Kein Austausch, solange darin etwas offen/fokussiert ist (Menü, Eingabe) – dann beim nächsten Durchlauf.
(() => {
  const D = document;
  const root = D.querySelector("[data-live-me]");
  if (!root || !window.fetch) return;
  const strip = D.getElementById("live-me");
  const esc = window.lrEsc || ((x) => String(x ?? ""));
  const F = window.lrFmt || { int: String, tps: String, ms: String };
  let rev = root.dataset.rev, pending = false, timer = null, busy = false;

  const busyIn = (el) => el.contains(D.activeElement) && D.activeElement !== D.body ||
    el.querySelector(".pop.open, .menu.open, details[open], dialog[open]");

  async function swap() {
    const blocks = [...D.querySelectorAll("[data-swap][id]")];
    if (!blocks.length) return true;
    if (blocks.some(busyIn)) return false;
    const r = await fetch(location.href, { headers: { "X-Live": "1" }, credentials: "same-origin" });
    if (!r.ok || r.redirected) return true;
    const doc = new DOMParser().parseFromString(await r.text(), "text/html");
    for (const el of blocks) {
      const nw = doc.getElementById(el.id);
      if (!nw || busyIn(el)) continue;
      const fresh = D.importNode(nw, true);
      el.replaceWith(fresh);
      fresh.classList.add("lv-upd");
      setTimeout(() => fresh.classList.remove("lv-upd"), 900);
      if (window.lrLocaltime) window.lrLocaltime(fresh);
    }
    if (window.lrActCharts) window.lrActCharts();
    return true;
  }

  const rate = (g) => (g.tps_now != null ? g.tps_now : g.tps);
  function paint(active, sum) {
    if (!strip) return;
    strip.hidden = !active.length;
    if (!active.length) { strip.innerHTML = ""; return; }
    if (active.length === 1 || !sum) {           // einzelner Request: wie bisher, mit aktueller Rate
      strip.innerHTML = '<span class="dot live"></span><b>Läuft gerade</b>' + active.map((g) =>
        `<span class="lvg"><span class="mono">${esc(g.model)}</span> <span class="mut">· ${esc(g.provider)}</span> · ${F.int(g.tokens)} Tokens` +
        `${rate(g) ? " · " + F.tps(rate(g)) : ""}${g.ttft_ms == null ? ' <span class="mut">· wartet auf erste Tokens</span>' : ""}</span>`).join("");
      return;
    }
    // mehrere parallel (Agent mit Subagenten): Gesamtdurchsatz + je Modell zusammengefasst
    const groups = sum.models || [], shown = groups.slice(0, 6);
    strip.innerHTML = `<span class="dot live"></span><b>${sum.n} laufen parallel</b>` +
      `<span class="lvg lvsum">gesamt <b>${F.tps(sum.tps)}</b> · ${F.int(sum.tokens)} Tokens${sum.waiting ? ` <span class="mut">· ${sum.waiting} ${sum.waiting === 1 ? "wartet" : "warten"} auf erste Tokens</span>` : ""}</span>` +
      shown.map((m) => `<span class="lvg"><b>${m.n}×</b> <span class="mono">${esc(m.model)}</span> <span class="mut">· ${esc((m.providers || []).join(", "))}</span> · ${F.tps(m.tps)}` +
        `${m.n > 1 && m.tps ? ` <span class="mut">(Ø ${F.tps(m.tps / m.n)})</span>` : ""} · ${F.int(m.tokens)} Tokens</span>`).join("") +
      (groups.length > shown.length ? `<span class="lvg mut">+${groups.length - shown.length} weitere Modelle</span>` : "");
  }

  async function poll() {
    timer = null;
    if (D.hidden || busy) return;
    busy = true;
    let active = [];
    try {
      const r = await fetch("/api/live/me", { credentials: "same-origin", cache: "no-store" });
      if (r.status === 401) { busy = false; return; }          // abgemeldet → nicht weiter fragen
      const d = await r.json();
      active = d.active || [];
      paint(active, d.summary);
      if (d.rev !== rev || pending) {
        pending = !(await swap());
        if (!pending) rev = d.rev;
      }
    } catch (e) { /* Netz weg – später erneut */ }
    busy = false;
    timer = setTimeout(poll, active.length ? 1500 : 4000);
  }
  D.addEventListener("visibilitychange", () => { if (!D.hidden && !timer && !busy) poll(); });
  timer = setTimeout(poll, 1500);
})();

// ---- Startseite: Live-Anzeige der Tafel (letzter Request, Zeile kurz hervorheben) ------------------------------
(() => {
  const D = document;
  const box = D.getElementById("board-live");
  if (!box || !window.fetch) return;
  const esc = window.lrEsc || ((x) => String(x ?? ""));
  let lab = {}; try { lab = Object.fromEntries(JSON.parse((D.getElementById("home-plabels") || {}).textContent || "[]")); } catch (e) { /* egal */ }
  const name = (slug) => { const r = D.querySelector(`.board-t tr[data-slug="${CSS.escape(slug || "")}"] .bd-m b`); return r ? r.textContent : String(slug || "").split("/").pop(); };
  const ago = (s) => (s < 60 ? `vor ${Math.max(1, Math.round(s))} s` : s < 3600 ? `vor ${Math.round(s / 60)} min` : "");
  let last = null, timer = null;
  async function poll() {
    timer = null;
    if (D.hidden) return;
    try {
      const d = await (await fetch("/api/live", { cache: "no-store", credentials: "same-origin" })).json();
      const act = d.active || [], a = act[0], r = (d.recent || [])[0], s = d.summary;
      const g = a || r;
      if (g) {
        const short = (n) => (window.lrFmt ? lrFmt.short(n) : n);
        if (act.length > 1 && s) {                 // mehrere gleichzeitig: zusammengefasst (Anzahl, Gesamtdurchsatz)
          const ms = s.models || [], top = ms[0];
          const what = ms.length === 1 ? `${top.n}× ${name(top.model)}` : `${s.n} Requests (${ms.slice(0, 2).map((m) => `${m.n}× ${name(m.model)}`).join(", ")}${ms.length > 2 ? ", …" : ""})`;
          const tps = s.tps ? `, gesamt ${window.lrFmt ? lrFmt.tps(s.tps) : Math.round(s.tps) + " tok/s"}` : "";
          box.innerHTML = `<span class="dot"></span><span>${esc(what)} laufen gerade${esc(tps)}, ${esc(short(s.tokens))} Tokens</span>`;
        } else {
          const prov = lab[g.provider] || g.provider || "";
          const tok = g.tokens ? `, ${short(g.tokens)} Tokens` : "";
          const when = a ? "läuft gerade" : ago(g.age_s || 0);
          box.innerHTML = `<span class="dot"></span><span>${esc(name(g.model))} über ${esc(prov)}${esc(tok)}${when ? ", " + esc(when) : ""}</span>`;
        }
        box.classList.toggle("on", !!a || (g.age_s || 0) < 30);
        box.hidden = false;
        const id = g.id + (a ? ":a" : ":r");
        if (id !== last) {
          const row = D.querySelector(`.board-t tr[data-slug="${CSS.escape(g.model || "")}"]`);
          if (row && last !== null) { row.classList.remove("hit"); void row.offsetWidth; row.classList.add("hit"); }
          last = id;
        }
        timer = setTimeout(poll, a ? 1500 : 4000);
        return;
      }
    } catch (e) { /* später erneut */ }
    timer = setTimeout(poll, 6000);
  }
  D.addEventListener("visibilitychange", () => { if (!D.hidden && !timer) poll(); });
  poll();
})();
