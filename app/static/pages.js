// Seiten-Skripte (CSP-konform, kein Inline-JS). Daten kommen aus <script type="application/json" id="…">.
(() => {
  const D = document;
  const $ = (s, r = D) => r.querySelector(s);
  const $$ = (s, r = D) => [...r.querySelectorAll(s)];
  const json = (id) => { const el = D.getElementById(id); return el ? JSON.parse(el.textContent) : null; };
  const esc = window.lrE;   // aus app.js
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
      const lab = [tr("alle", "all"), "4K", "16K", "32K", "64K", "128K", "256K", "1M"]; const sp = t.nextElementSibling && t.nextElementSibling.children[0];
      if (sp) sp.textContent = lab[+t.value] || "";
    }
    if (t.matches("[data-filter-rows]")) {
      const v = t.value.toLowerCase().split(/\s+/).filter(Boolean);
      $$(t.dataset.filterRows).forEach((r) => (r.hidden = !v.every((x) => (r.dataset.id || "").includes(x))));
    }
  });
  D.addEventListener("submit", (e) => {
    const f = e.target;
    // Erst fragen, dann mit demselben Button erneut absenden
    const b = e.submitter, del = b && b.dataset.confirmIfDelete && f.elements.action && f.elements.action.value === "delete";
    const ask = (b && b.dataset.confirm) || (del && b.dataset.confirmIfDelete) || f.dataset.confirm;
    if (!ask || f.lrConfirmed) return;
    e.preventDefault(); e.stopImmediatePropagation();
    lrConfirm(ask, { danger: !!del || !!(b && b.classList.contains("danger")) }).then((yes) => {
      if (!yes) return;
      f.lrConfirmed = true; f.requestSubmit(b && b.form === f ? b : undefined); f.lrConfirmed = false;
    });
  }, true);
  D.addEventListener("click", (e) => {
    const t = e.target.closest("[data-theme-toggle],[data-check-all],[data-href]");
    if (!t) return;
    if (t.matches("[data-theme-toggle]")) { e.preventDefault(); lrTheme(); }
    if (t.matches("[data-check-all]")) $$(t.dataset.checkAll).forEach((c) => (c.checked = t.checked));
    if (t.matches("[data-href]")) openRow(t, e);
  });
  // Tabellenzeile als Link: Strg/⌘/Umschalt und mittlere Maustaste öffnen einen neuen Tab, Text markieren öffnet nichts.
  const openRow = (row, e) => {
    if (e.target.closest("a,button,input,select,textarea,label,summary") || String(getSelection())) return;
    if (e.button === 1 || e.ctrlKey || e.metaKey || e.shiftKey) window.open(row.dataset.href, "_blank", "noopener");
    else location.href = row.dataset.href;
  };
  D.addEventListener("auxclick", (e) => { const t = e.button === 1 && e.target.closest("[data-href]"); if (t) openRow(t, e); });
  // Autofokus Suchfeld mit Cursor ans Ende
  const ms = $("#msearch[data-focus-end]"); if (ms) { ms.focus(); ms.setSelectionRange(ms.value.length, ms.value.length); }

  const tr = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  // ---- Live-Tabellen (Status-Zelle) ---------------------------------------------------
  const stCell = (g) => g.active ? `<span class="pill ok"><span class="dot live"></span> ${tr("schreibt", "writing")}</span>`
    : (g.status && g.status < 400 ? `<span class="pill">${tr("fertig", "done")}</span>` : `<span class="pill bad">${esc(g.status || tr("Fehler", "Error"))}</span>`);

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
  const lrBody = $("#lr");
  if (lrBody) {
    const hideU = lrBody.dataset.hideUser === "1";
    let lrTimer = null;
    const schedLive = (ms) => { clearTimeout(lrTimer); if (!D.hidden) lrTimer = setTimeout(poll, ms); };
    async function poll() {
      lrTimer = null;
      if (D.hidden) return;
      try {
        const res = await fetch("/api/live");
        if (!res.ok) { schedLive(5000); return; }
        const d = await res.json(); const all = [...d.active, ...d.recent].slice(0, 10);
        if ($("#ld")) $("#ld").hidden = !d.active.length;
        const sm = d.summary, ls = $("#lsum");
        if (ls) {
          ls.hidden = !d.active.length;
          ls.innerHTML = d.active.length && sm ? `<b>${lrFmt.tps(sm.tps)}</b> · ${sm.n} ${tr("parallel", "concurrent")} · ${lrFmt.int(sm.tokens)} Tokens` +
            (sm.waiting ? ` <span class="mut">· ${sm.waiting} ${tr("wartend", "waiting")}</span>` : "") +
            (hideU ? "" : (sm.users || []).map((u) => `<span class="pill">${esc(u.user)}: ${u.n}× · ${lrFmt.tps(u.tps)}</span>`).join("")) +
            (sm.models || []).slice(0, 6).map((m) => `<span class="pill mono">${m.n}× ${esc(m.model)} · ${lrFmt.tps(m.tps)}</span>`).join("") : "";
        }
        const cols = hideU ? 6 : 7;
        lrBody.innerHTML = all.length ? all.map((g) => `<tr><td>${stCell(g)}</td>${hideU ? "" : `<td class="small">${esc(g.user)}</td>`}<td class="mono small">${esc(g.model)}</td><td>${esc(g.provider)}</td><td class="num">${lrFmt.int(g.tokens)}</td><td class="num">${lrFmt.tps(g.active && g.tps_now != null ? g.tps_now : g.tps)}</td><td class="num">${lrFmt.ms(g.ttft_ms)}</td></tr>`).join("") : `<tr><td colspan="${cols}" class="mut">–</td></tr>`;
        schedLive(d.active.length ? 1000 : 3000);
      } catch (e) { schedLive(5000); }
    }
    D.addEventListener("visibilitychange", () => { if (!D.hidden && !lrTimer) poll(); });
    poll();
  }

  // ---- Admin-Analysen: Console-Charts (Stacked Bar / Gradient Area, Multi-Spline / Donut / Ranking) --------
  const msData = json("model-series");
  if (msData && $("#cost-chart-svg")) {
    const C6 = ["#22c55e", "#2563eb", "#f97316", "#06b6d4", "#facc15", "#7c3aed", "#94a3b8"];
    const fmtUSD = (v) => lrFmt.usd(v);
    const fmtInt = (v) => lrFmt.int(v);
    const shortName = (n) => { const s = String(n || ""); return s.includes("/") ? s.split("/").pop() : s; };
    const niceMax = (v) => { if (v <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))); for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p; return 10 * p; };
    const shortLab = (s) => { const t = String(s || ""); return t.length > 5 && /^\d{4}-\d{2}/.test(t) ? t.slice(5) : t; };
    const clamp = (v, a, b) => Math.max(Math.min(a, b), Math.min(Math.max(a, b), v));
    const smooth = (pts) => {
      if (pts.length < 2) return pts.length ? `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}` : "";
      let d = `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
      for (let i = 0; i < pts.length - 1; i++) {
        const p0 = pts[Math.max(0, i - 1)], p1 = pts[i], p2 = pts[i + 1], p3 = pts[Math.min(pts.length - 1, i + 2)];
        const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = clamp(p1[1] + (p2[1] - p0[1]) / 6, p1[1], p2[1]);
        const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = clamp(p2[1] - (p3[1] - p1[1]) / 6, p1[1], p2[1]);
        d += `C${c1x.toFixed(1)} ${c1y.toFixed(1)} ${c2x.toFixed(1)} ${c2y.toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)} `;
      }
      return d;
    };
    const attachTip = (svg, rows) => {
      const hit = svg.querySelector(".hit");
      if (!hit) return;
      hit.onmousemove = (ev) => { const r = rows(ev, svg); if (r) lrTip(ev, r); };
      hit.onmouseleave = () => { lrTip(null, null); const h = svg.querySelector(".hov"); if (h) h.setAttribute("opacity", "0"); };
    };
    const drawStack = (mode) => {
      const svg = $("#cost-chart-svg"), empty = $("#cost-chart-empty"), legend = $("#cost-chart-legend");
      const series = (msData.cost || []).map((s, i) => ({ ...s, color: C6[i % C6.length] }));
      const labels = msData.labels || [];
      const totals = labels.map((_, i) => series.reduce((a, s) => a + (+s.values[i] || 0), 0));
      const has = totals.some((v) => v > 0);
      legend.innerHTML = series.map((s) => `<span class="leg-item"><span class="leg-sq" data-bg="${css(s.color)}"></span>${esc(shortName(s.name))}</span>`).join("");
      lrPaint(legend);
      if (!has) { svg.innerHTML = ""; empty.hidden = false; empty.style.display = "block"; svg.hidden = true; return; }
      empty.hidden = true; empty.style.display = "none"; svg.hidden = false;
      const W = Math.max(320, Math.round(svg.clientWidth || 720)), H = 260, PL = 54, PR = 18, PB = 28, PT = 14;
      const mxRaw = Math.max(...totals, 0);
      const yStep = mxRaw >= 4 ? Math.ceil(niceMax(mxRaw / 4)) : niceMax(mxRaw / 4);
      const mx = Math.max(0.01, yStep * 4);
      const plotW = Math.max(80, W - PL - PR);
      const slot = plotW / Math.max(1, labels.length);
      const X = (i) => mode === "area"
        ? PL + (i * plotW) / Math.max(1, labels.length - 1)
        : PL + slot * (i + 0.5);
      const Y = (v) => H - PB - (v / mx) * (H - PB - PT);
      const maxLabels = Math.max(2, Math.floor(plotW / 68));
      const step = Math.max(1, Math.ceil(labels.length / maxLabels));
      let defs = "<defs>";
      series.forEach((s, idx) => {
        defs += `<linearGradient id="cg${idx}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${css(s.color)}" stop-opacity="0.34"/><stop offset="100%" stop-color="${css(s.color)}" stop-opacity="0.03"/></linearGradient>`;
      });
      defs += "</defs>";
      let out = defs;
      for (let k = 0; k <= 4; k++) {
        const v = yStep * k, yy = Y(v);
        const lbl = mx >= 10 ? "$" + Math.round(v) : (mx >= 1 ? "$" + v.toFixed(2) : fmtUSD(v));
        out += `<line x1="${PL}" x2="${W - PR}" y1="${yy.toFixed(1)}" y2="${yy.toFixed(1)}" stroke="var(--line)" stroke-width="1"${k > 0 ? ' stroke-dasharray="3 3"' : ""}/><text x="${PL - 10}" y="${(yy + 3.5).toFixed(1)}" font-size="11" text-anchor="end" fill="var(--mut)">${esc(lbl)}</text>`;
      }
      labels.forEach((l, i) => {
        const isLast = i === labels.length - 1;
        const lastStep = Math.floor((labels.length - 1) / step) * step;
        const tooClose = !isLast && i === lastStep && (labels.length - 1 - i) * slot < 56;
        if ((i % step === 0 && !tooClose) || isLast) {
          out += `<text x="${X(i).toFixed(1)}" y="${H - 8}" font-size="11" text-anchor="middle" fill="var(--mut)">${esc(shortLab(l))}</text>`;
        }
      });
      if (mode === "area") {
        let cum = labels.map(() => 0);
        series.forEach((s, idx) => {
          const topPts = labels.map((_, i) => [X(i), Y(cum[i] + (+s.values[i] || 0))]);
          const botPts = labels.map((_, i) => [X(i), Y(cum[i])]).reverse();
          const lineD = smooth(topPts);
          const areaD = `${lineD} L${botPts.map((p) => `${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" L")} Z`;
          out += `<path d="${areaD}" fill="url(#cg${idx})"/><path d="${lineD}" fill="none" stroke="${css(s.color)}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`;
          cum = cum.map((v, i) => v + (+s.values[i] || 0));
        });
      } else {
        const bw = Math.max(10, Math.min(44, slot * 0.64));
        let cum = labels.map(() => 0);
        series.forEach((s) => {
          labels.forEach((_, i) => {
            const v = +s.values[i] || 0; if (!v) return;
            const y1 = Y(cum[i] + v), y0 = Y(cum[i]), h = Math.max(1.5, y0 - y1);
            const isTop = cum[i] + v >= totals[i] - 1e-9;
            if (isTop && h >= 4) {
              const x = X(i) - bw / 2, r = Math.min(4, bw / 4, h / 2);
              out += `<path d="M${x.toFixed(1)} ${(y1 + r).toFixed(1)} Q${x.toFixed(1)} ${y1.toFixed(1)} ${(x + r).toFixed(1)} ${y1.toFixed(1)} L${(x + bw - r).toFixed(1)} ${y1.toFixed(1)} Q${(x + bw).toFixed(1)} ${y1.toFixed(1)} ${(x + bw).toFixed(1)} ${(y1 + r).toFixed(1)} L${(x + bw).toFixed(1)} ${y0.toFixed(1)} L${x.toFixed(1)} ${y0.toFixed(1)} Z" fill="${css(s.color)}"/>`;
            } else {
              out += `<rect x="${(X(i) - bw / 2).toFixed(1)}" y="${y1.toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" fill="${css(s.color)}"/>`;
            }
            cum[i] += v;
          });
        });
      }
      out += `<line class="hov" x1="0" x2="0" y1="${PT}" y2="${H - PB}" stroke="var(--fg2)" stroke-dasharray="3 3" opacity="0"/><rect class="hit" x="${PL}" y="0" width="${plotW}" height="${H}" fill="transparent"/>`;
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.style.height = H + "px"; svg.innerHTML = out;
      attachTip(svg, (ev) => {
        const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) / r.width) * W;
        const i = mode === "area"
          ? Math.max(0, Math.min(labels.length - 1, Math.round(((px - PL) / plotW) * (labels.length - 1))))
          : Math.max(0, Math.min(labels.length - 1, Math.floor((px - PL) / slot)));
        const hov = svg.querySelector(".hov"); if (hov) { hov.setAttribute("x1", X(i)); hov.setAttribute("x2", X(i)); hov.setAttribute("opacity", ".45"); }
        const rows = series.filter((s) => +s.values[i] > 0).sort((a, b) => (+b.values[i] || 0) - (+a.values[i] || 0)).map((s) => `<div><span class="dot" data-bg="${css(s.color)}"></span><span>${esc(shortName(s.name))}</span><span>${esc(fmtUSD(+s.values[i] || 0))}</span></div>`).join("");
        return `<div class="h">${esc(labels[i])} · ${esc(fmtUSD(totals[i]))}</div>${rows}`;
      });
    };
    $$("[data-chart-mode]").forEach((b) => b.addEventListener("click", () => { $$("[data-chart-mode]").forEach((x) => x.classList.toggle("on", x === b)); drawStack(b.dataset.chartMode); }));
    let resizeT = null;
    addEventListener("resize", () => {
      clearTimeout(resizeT);
      resizeT = setTimeout(() => {
        const b = $("[data-chart-mode].on"); drawStack(b ? b.dataset.chartMode : "bar");
        const t = $("[data-trend-mode].on"); drawTrend(t ? t.dataset.trendMode : "trend");
      }, 100);
    });

    const drawTrend = (mode) => {
      const svg = $("#trend-chart-svg"), empty = $("#trend-chart-empty"), rank = $("#trend-rank"), dist = $("#trend-dist"), legend = $("#trend-chart-legend");
      const series = (msData.requests || []).map((s, i) => ({ ...s, color: C6[i % C6.length] }));
      const labels = msData.labels || [];
      const has = series.some((s) => s.values.some((v) => +v > 0));
      if (legend) legend.innerHTML = mode === "trend" ? series.map((s) => `<span class="leg-item"><span class="leg-sq" data-bg="${css(s.color)}"></span>${esc(shortName(s.name))}</span>`).join("") : "";
      if (legend) lrPaint(legend);
      if (dist) { dist.hidden = true; dist.style.display = "none"; }
      rank.hidden = true; rank.style.display = "none";
      if (mode === "dist" && dist) {
        svg.hidden = true; svg.style.display = "none"; empty.hidden = true; empty.style.display = "none";
        dist.hidden = false; dist.style.display = "flex";
        const rows = series.map((s) => ({ name: shortName(s.name), color: s.color, n: s.values.reduce((a, v) => a + (+v || 0), 0) })).filter((r) => r.n > 0).sort((a, b) => b.n - a.n);
        const tot = rows.reduce((a, r) => a + r.n, 0);
        if (!tot) { dist.innerHTML = `<div class="chart-empty">${esc(empty.textContent)}</div>`; return; }
        const R = 74, C = 2 * Math.PI * R;
        let off = 0;
        const arcs = rows.map((r) => {
          const frac = r.n / tot, len = Math.max(2, frac * C - 2.5);
          const el = `<circle cx="96" cy="96" r="${R}" fill="none" stroke="${css(r.color)}" stroke-width="24" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 96 96)"/>`;
          off += frac * C;
          return el;
        }).join("");
        const list = rows.map((r) => `<div class="na-drow"><span class="leg-sq" data-bg="${css(r.color)}"></span><span class="ell">${esc(r.name)}</span><span class="num mut">${(r.n / tot * 100).toFixed(1)}%</span><b class="num">${esc(fmtInt(r.n))}</b></div>`).join("");
        dist.innerHTML = `<svg class="na-donut-svg" viewBox="0 0 192 192" width="192" height="192">${arcs}<text x="96" y="92" text-anchor="middle" font-size="22" font-weight="700" fill="var(--fg)">${esc(fmtInt(tot))}</text><text x="96" y="110" text-anchor="middle" font-size="11" fill="var(--mut)">Requests</text></svg><div class="na-dlist">${list}</div>`;
        lrPaint(dist);
        return;
      }
      if (mode === "rank") {
        svg.hidden = true; svg.style.display = "none"; empty.hidden = true; empty.style.display = "none";
        rank.hidden = false; rank.style.display = "";
        const rows = (msData.ranking || []).map((r, i) => ({ ...r, color: C6[i % C6.length] })).sort((a, b) => (b.cost || 0) - (a.cost || 0));
        const mxr = Math.max(0.0001, ...rows.map((r) => r.cost || 0));
        const tot = rows.reduce((a, r) => a + (r.cost || 0), 0) || 1;
        rank.innerHTML = rows.length ? rows.map((r) => `<div class="rank-row"><span class="leg-sq" data-bg="${css(r.color)}"></span><span class="rank-name ell" title="${esc(r.name)}">${esc(shortName(r.name))}</span><span class="rank-bar"><i data-w="${Math.max(2, ((r.cost || 0) / mxr) * 100).toFixed(1)}" data-bg="${css(r.color)}"></i></span><span class="num xs mut">${((r.cost || 0) / tot * 100).toFixed(1)}%</span><span class="num">${esc(fmtUSD(r.cost || 0))}</span></div>`).join("") : `<div class="chart-empty">${esc(empty.textContent)}</div>`;
        lrPaint(rank);
        return;
      }
      if (!has) { svg.innerHTML = ""; svg.hidden = true; svg.style.display = "none"; empty.hidden = false; empty.style.display = "block"; return; }
      empty.hidden = true; empty.style.display = "none"; svg.hidden = false; svg.style.display = "block";
      const W = Math.max(320, Math.round(svg.clientWidth || 720)), H = 240, PL = 48, PR = 20, PB = 28, PT = 14;
      const mxv = Math.max(1, ...series.flatMap((s) => s.values.map((v) => +v || 0)));
      const yStep = Math.max(1, Math.ceil(niceMax(mxv / 4)));
      const mx = yStep * 4;
      const plotW = Math.max(80, W - PL - PR);
      const X = (i) => PL + (i * plotW) / Math.max(1, labels.length - 1);
      const Y = (v) => H - PB - (v / mx) * (H - PB - PT);
      const step = Math.max(1, Math.ceil(labels.length / 8));
      let out = "";
      for (let k = 0; k <= 4; k++) {
        const v = yStep * k, yy = Y(v);
        out += `<line x1="${PL}" x2="${W - PR}" y1="${yy.toFixed(1)}" y2="${yy.toFixed(1)}" stroke="var(--line)" stroke-width="1"${k > 0 ? ' stroke-dasharray="3 3"' : ""}/><text x="${PL - 10}" y="${(yy + 3.5).toFixed(1)}" font-size="11" text-anchor="end" fill="var(--mut)">${esc(fmtInt(v))}</text>`;
      }
      labels.forEach((l, i) => { if (i % step === 0 || i === labels.length - 1) out += `<text x="${X(i).toFixed(1)}" y="${H - 8}" font-size="11" text-anchor="middle" fill="var(--mut)">${esc(shortLab(l))}</text>`; });
      series.forEach((s) => {
        const pts = labels.map((_, i) => [X(i), Y(+s.values[i] || 0)]);
        const lineD = smooth(pts);
        out += `<path d="${lineD}" fill="none" stroke="${css(s.color)}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`;
        pts.forEach((p) => { out += `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="2.8" fill="var(--card)" stroke="${css(s.color)}" stroke-width="1.8"/>`; });
      });
      out += `<line class="hov" x1="0" x2="0" y1="${PT}" y2="${H - PB}" stroke="var(--fg2)" stroke-dasharray="3 3" opacity="0"/><rect class="hit" x="${PL}" y="0" width="${plotW}" height="${H}" fill="transparent"/>`;
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.style.height = H + "px"; svg.innerHTML = out;
      attachTip(svg, (ev) => {
        const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) / r.width) * W;
        const i = Math.max(0, Math.min(labels.length - 1, Math.round(((px - PL) / Math.max(1, plotW)) * (labels.length - 1))));
        const hov = svg.querySelector(".hov"); if (hov) { hov.setAttribute("x1", X(i)); hov.setAttribute("x2", X(i)); hov.setAttribute("opacity", ".45"); }
        const rows = series.filter((s) => +s.values[i] > 0).sort((a, b) => (+b.values[i] || 0) - (+a.values[i] || 0)).map((s) => `<div><span class="dot" data-bg="${css(s.color)}"></span><span>${esc(shortName(s.name))}</span><span>${esc(fmtInt(+s.values[i] || 0))}</span></div>`).join("");
        return `<div class="h">${esc(labels[i])}</div>${rows || '<span class="mut">–</span>'}`;
      });
    };
    $$("[data-trend-mode]").forEach((b) => b.addEventListener("click", () => { $$("[data-trend-mode]").forEach((x) => x.classList.toggle("on", x === b)); drawTrend(b.dataset.trendMode); }));
    drawStack("bar");
    drawTrend("trend");
  }

  // ---- Modelle: Preis-Einheit /1M ↔ /1K (ohne Reload) ---------------------------------------
  const priceBtns = $$("[data-price-unit-btn]");
  if (priceBtns.length) {
    const fmtK = (v) => { const n = (parseFloat(String(v || "").replace(/[^0-9.,-]/g, "").replace(",", ".")) || 0) / 1000; if (n === 0) return "$0"; const d = n >= 1 ? 2 : n >= 0.01 ? 4 : n >= 0.0001 ? 6 : 7; return "$" + n.toFixed(d).replace(/0+$/, "").replace(/\.$/, ""); };
    priceBtns.forEach((b) => b.addEventListener("click", () => {
      priceBtns.forEach((x) => x.classList.toggle("on", x === b));
      const k = b.dataset.priceUnitBtn === "1K";
      $$("[data-price]").forEach((el) => { const raw = el.getAttribute("data-price-1m") || ""; el.textContent = k ? fmtK(raw) : raw; });
      $$("[data-price-unit]").forEach((el) => { el.textContent = k ? "/1K" : "/1M"; });
      $$("[data-price-unit-txt]").forEach((el) => { el.dataset.pv = el.dataset.pv || el.textContent.trim(); if (k) el.textContent = fmtK(el.dataset.pv); else el.textContent = el.dataset.pv; });
    }));
  }

  // ---- Admin: Provider-Vorlagen + Import -------------------------------------------
  const pre = $("#preset");
  if (pre) pre.addEventListener("change", () => {
    const o = pre.selectedOptions[0]; if (!o.value) return; const f = $("#newp");
    f.elements.name.value = o.value; f.elements.label.value = o.dataset.label; f.elements.type.value = o.dataset.type;
    f.elements.base_url.value = o.dataset.url; f.elements.token_field.value = o.dataset.tf; f.elements.api_key.focus();
    if (f.elements.tie_prefer) f.elements.tie_prefer.checked = o.dataset.tie === "1";
  });
  // Lokale KI-Server-Vorlagen: Name/Label/URL + Geo local (+ geo_also eu) + striktes No-Failover eintragen.
  $$("[data-local-preset]").forEach((b) => b.addEventListener("click", () => {
    const f = $("#newp"); if (!f) return;
    $$("[data-local-preset]").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    if (f.elements.name) f.elements.name.value = b.dataset.name || "";
    if (f.elements.label) f.elements.label.value = b.dataset.label || "";
    if (f.elements.type) f.elements.type.value = "openai";
    if (f.elements.base_url) f.elements.base_url.value = b.dataset.url || "";
    const geoEl = f.querySelector('[name="geo"]');
    if (geoEl) geoEl.value = b.dataset.geo || "local";
    const alsoEl = f.querySelector('[name="geo_also"]');
    if (alsoEl) alsoEl.value = b.dataset.geoAlso || "eu";
    if (f.elements.no_fallback) f.elements.no_fallback.checked = true;
    if (f.elements.api_key) f.elements.api_key.focus();
  }));
  const ptype = $("#pt"), khint = $("#kirohint");
  if (ptype && khint) {
    const sync = () => { const k = ptype.value === "kiro"; khint.hidden = !k; if (k) { const pv = $("#pprivate"); if (pv && !pv.dataset.touched) pv.checked = true; }
      const oh = $("#orhint"); if (oh) oh.hidden = ptype.value !== "openrouter";
      const az = $("#azfields"); if (az) az.hidden = ptype.value !== "azure"; };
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
    const disabledBySubmit = [];
    imp.addEventListener("submit", () => {
      disabledBySubmit.length = 0;
      rows.forEach((r) => {
        const c = r.querySelector("input[name=mid]");
        if (!c || !c.checked) r.querySelectorAll("input,select,textarea").forEach((x) => {
          if (!x.disabled) { x.disabled = true; disabledBySubmit.push(x); }
        });
      });
    });
    // BFCache: bei Browser-Zurück deaktivierte Felder wieder freigeben
    window.addEventListener("pageshow", () => {
      disabledBySubmit.forEach((x) => { x.disabled = false; });
      disabledBySubmit.length = 0;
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
        $("#pl-" + k).innerHTML = ord.slice(0, 4).map((s) => `<div><span class="dot" data-bg="${css(s.color)}"></span><span class="ell grow">${esc(s.name)}</span><span class="mut xs">Ø</span><span class="num">${fmts[k](s.avg)}</span></div>`).join("");
        lrPaint($("#pl-" + k));
      }
    };
    let tickTimer = null, tickSeq = 0;
    const schedTick = (ms) => { clearTimeout(tickTimer); if (!D.hidden) tickTimer = setTimeout(() => tick(false), ms); };
    const locNum = (D.documentElement.lang || "de").toLowerCase().startsWith("en") ? "en-US" : "de-DE";
    $$("#perfDays button").forEach((b) => b.addEventListener("click", () => { days = +b.dataset.d; $$("#perfDays button").forEach((x) => x.classList.toggle("on", x === b)); tick(true); }));
    async function tick(force) {
      if (D.hidden && !force) return;
      clearTimeout(tickTimer);
      tickTimer = null;
      const mySeq = ++tickSeq;
      try {
        const res = await fetch(`/api/live/model/${String(md.slug).split("/").map(encodeURIComponent).join("/")}?pct=${encodeURIComponent(md.pct)}&days=${days}`);
        if (mySeq !== tickSeq) return;
        if (!res.ok) { schedTick(6000); return; }
        const d = await res.json();
        if (mySeq !== tickSeq) return;
        if (first || force) { drawPerf(d.perf); first = false; }
        for (const p of d.providers) {
          const row = D.querySelector(`tr[data-route="${+p.route_id}"]`); if (!row) continue;
          const nowEl = row.querySelector("[data-f=now]"); if (!nowEl) continue;
          const rt = (g) => (g.tps_now != null ? g.tps_now : g.tps) || 0;
          const live = d.active.filter((g) => g.provider === p.provider && rt(g));
          const tot = live.reduce((a, g) => a + rt(g), 0);
          nowEl.innerHTML = live.length ? `<span class="dot live"></span> ${tr("gerade", "now")} ${live.length > 1 ? `${live.length}× · ${tr("zusammen", "combined")} ${lrFmt.tps(tot)} <span class="mut">(Ø ${lrFmt.tps(tot / live.length)})</span>` : lrFmt.tps(tot)}` : p.tps_now ? `15 ${tr("Min", "min")}: ${lrFmt.tps(p.tps_now)}` : "";
        }
        const sm = d.summary || { n: d.active.length, tps: 0 };
        const liveNowEl = $("#liveNow");
        if (liveNowEl) liveNowEl.innerHTML = d.active.length ? `<span class="dot live"></span> ${sm.n} ${sm.n === 1 ? tr("schreibt", "writing") : tr("schreiben", "writing")} ${tr("gerade", "now")}${sm.tps ? (sm.n > 1 ? ` · ${tr("zusammen", "combined")} ${lrFmt.tps(sm.tps)} (Ø ${lrFmt.tps(sm.tps / sm.n)})` : " · " + lrFmt.tps(sm.tps)) : ""}` : "";
        const all = [...d.active, ...d.recent].slice(0, 10);
        const liveRowsEl = $("#liveRows");
        if (liveRowsEl) liveRowsEl.innerHTML = all.length ? all.map((g) => `<tr><td>${stCell(g)}</td><td>${esc(g.provider)}</td><td class="num r">${lrFmt.int(g.tokens)}</td><td class="num r">${lrFmt.tps(g.active && g.tps_now != null ? g.tps_now : g.tps)}</td><td class="num r">${lrFmt.ms(g.ttft_ms)}</td><td class="num r">${(+g.age_s).toLocaleString(locNum)}s</td></tr>`).join("") : `<tr><td colspan="6" class="mut">${tr("Gerade schreibt niemand mit diesem Modell.", "Nobody is writing with this model right now.")}</td></tr>`;
        schedTick(d.active.length ? 1000 : 4000);
      } catch (e) { if (mySeq === tickSeq) schedTick(6000); }
    }
    D.addEventListener("visibilitychange", () => { if (!D.hidden && !tickTimer) tick(false); });
    tick(false);
  }
})();

// ---- Ortszeit des Nutzers: alle Zeitstempel mit data-localtime in der Browser-Zeitzone anzeigen ----------
(() => {
  const D = document;
  const isEn = (D.documentElement.lang || "de").toLowerCase().startsWith("en");
  const loc = isEn ? "en-US" : "de-DE";
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const f = {
    datetime: new Intl.DateTimeFormat(loc, { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }),
    date: new Intl.DateTimeFormat(loc, { day: "numeric", month: "long", year: "numeric" }),
    time: new Intl.DateTimeFormat(loc, { hour: "2-digit", minute: "2-digit" }),
    wd: new Intl.DateTimeFormat(loc, { weekday: "short" }),
    short: new Intl.DateTimeFormat(loc, { day: "numeric", month: "short", year: "numeric" }),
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
      const dt = new Date(w.start * 1000);
      const k = dayKey(w.start);
      if (!byDay.has(k)) byDay.set(k, { dow: dt.getDay(), wd: f.wd.format(dt), t: [] });
      const t = `${f.time.format(dt)}–${f.time.format(new Date(w.end * 1000))}`;
      if (!byDay.get(k).t.includes(t)) byDay.get(k).t.push(t);
    });
    const st = el.querySelector("[data-tpstate]");
    if (st) {
      const tr2 = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
      st.textContent = cur ? tr2("Gerade", "Now") + " " + lab + " \u2013 " + tr2("bis", "until") + " " + f.time.format(new Date(cur.end * 1000)) + (isEn ? "" : " Uhr") : next ? tr2("N\u00e4chste", "Next") + " " + lab + (isEn ? " window: " : "-Zeit: ") + f.wd.format(new Date(next.start * 1000)) + " " + f.time.format(new Date(next.start * 1000)) + (isEn ? "" : " Uhr") : "";
      st.classList.toggle("on", !!cur);
    }
    const tz0 = el.querySelector("[data-tptz]"); if (tz0) tz0.textContent = `(${window.LR_TR ? LR_TR("deine Zeitzone", "your timezone") : "deine Zeitzone"}: ${tz})`;
    const ls = el.querySelector("[data-tplist]");
    if (ls && byDay.size) {
      // nach Wochentag Mo→So (getDay: 1..6, 0) sprachunabhängig sortieren
      const order = [1, 2, 3, 4, 5, 6, 0];
      const wdNames = new Map(order.map((dow) => [dow, f.wd.format(new Date(Date.UTC(2024, 0, dow === 0 ? 7 : dow, 12))).replace(".", "")]));
      const m = new Map();
      byDay.forEach((v) => { if (!m.has(v.dow)) m.set(v.dow, v.t); });
      ls.innerHTML = "";
      order.filter((d) => m.has(d)).forEach((d) => { const li = D.createElement("li"); const b = D.createElement("b"); b.textContent = wdNames.get(d); li.append(b, " " + m.get(d).join(", ")); ls.appendChild(li); });
      const free = order.filter((d) => !m.has(d)).map((d) => wdNames.get(d));
      if (free.length) { const li = D.createElement("li"); li.className = "free"; const b = D.createElement("b"); b.textContent = free.join(", "); li.append(b, " " + (window.LR_TR ? LR_TR("keine", "no") : "keine") + " " + lab + (window.LR_TR ? LR_TR("-Zeiten", " windows") : "-Zeiten")); ls.appendChild(li); }
    }
  });
  // Key-Formular: Ablaufdatum + Zeitzonen-Offset (auch nach Live-Swap neu binden)
  function initKeyforms(root) {
    const scope = root && root.querySelectorAll ? root : D;
    const forms = scope.matches && scope.matches("[data-keyform]") ? [scope] : [...scope.querySelectorAll("[data-keyform]")];
    const d = new Date(Date.now() + 86400000);
    const minLocal = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    forms.forEach((fm) => {
      if (fm.dataset.kfBound) return;
      fm.dataset.kfBound = "1";
      const tzn = fm.querySelector("[data-tzname]"); if (tzn) tzn.value = tz;
      const sel = fm.querySelector("[data-exp-select]"), dt = fm.querySelector("[data-exp-date]");
      if (!sel || !dt) return;
      dt.min = minLocal;
      sel.addEventListener("change", () => { dt.hidden = sel.value !== "date"; if (!dt.hidden) dt.focus(); });
      fm.addEventListener("submit", (e) => {
        if (sel.value !== "date") return;
        if (!dt.value) { e.preventDefault(); dt.focus(); dt.reportValidity && dt.setCustomValidity(window.LR_TR ? LR_TR("Bitte Datum wählen", "Please pick a date") : "Bitte Datum wählen"); dt.reportValidity(); return; }
        const o = D.createElement("option"); o.value = dt.value; sel.appendChild(o); sel.value = dt.value;
      });
      dt.addEventListener("input", () => dt.setCustomValidity(""));
    });
  }
  window.lrInitKeyforms = initKeyforms;
  initKeyforms(D);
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
  const esc = window.lrE;
  const F = window.lrFmt || { int: String, tps: String, ms: String };
  let rev = root.dataset.rev, pending = false, timer = null, busy = false;

  const busyIn = (el) => el.contains(D.activeElement) && D.activeElement !== D.body ||
    el.querySelector('.pop.open, .menu.open, details[open], dialog[open], .lr-sel-btn[aria-expanded="true"]');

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
      window.lrPaint(fresh);
      if (window.lrLocaltime) window.lrLocaltime(fresh);
      if (window.lrInitKeyforms) window.lrInitKeyforms(fresh);
      if (window.lrEnhanceSelects) window.lrEnhanceSelects(fresh);
    }
    if (window.lrActCharts) window.lrActCharts();
    return true;
  }

  const rate = (g) => (g.tps_now != null ? g.tps_now : g.tps);
  function paint(active, sum) {
    const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
    if (!strip) return;
    strip.hidden = !active.length;
    if (!active.length) { strip.innerHTML = ""; return; }
    if (active.length === 1 || !sum) {           // einzelner Request: wie bisher, mit aktueller Rate
      strip.innerHTML = '<span class="dot live"></span><b>' + TR("Läuft gerade", "Running now") + '</b>' + active.map((g) =>
        `<span class="lvg"><span class="mono">${esc(g.model)}</span> <span class="mut">· ${esc(g.provider)}</span> · ${F.int(g.tokens)} Tokens` +
        `${rate(g) ? " · " + F.tps(rate(g)) : ""}${g.ttft_ms == null ? ` <span class="mut">· ${TR("wartet auf erste Tokens", "waiting for first tokens")}</span>` : ""}</span>`).join("");
      return;
    }
    // mehrere parallel (Agent mit Subagenten): Gesamtdurchsatz + je Modell zusammengefasst
    const groups = sum.models || [], shown = groups.slice(0, 6);
    strip.innerHTML = `<span class="dot live"></span><b>${sum.n} ${TR("laufen parallel", "running in parallel")}</b>` +
      `<span class="lvg lvsum">${TR("gesamt", "total")} <b>${F.tps(sum.tps)}</b> · ${F.int(sum.tokens)} Tokens${sum.waiting ? ` <span class="mut">· ${sum.waiting} ${sum.waiting === 1 ? TR("wartet", "waiting") : TR("warten", "waiting")} ${TR("auf erste Tokens", "for first tokens")}</span>` : ""}</span>` +
      shown.map((m) => `<span class="lvg"><b>${m.n}×</b> <span class="mono">${esc(m.model)}</span> <span class="mut">· ${esc((m.providers || []).join(", "))}</span> · ${F.tps(m.tps)}` +
        `${m.n > 1 && m.tps ? ` <span class="mut">(Ø ${F.tps(m.tps / m.n)})</span>` : ""} · ${F.int(m.tokens)} Tokens</span>`).join("") +
      (groups.length > shown.length ? `<span class="lvg mut">+${groups.length - shown.length} ${TR("weitere Modelle", "more models")}</span>` : "");
  }

  async function poll() {
    timer = null;
    if (D.hidden || busy) return;
    busy = true;
    let active = [];
    try {
      const r = await fetch("/api/live/me", { credentials: "same-origin", cache: "no-store" });
      if (r.status === 401) { busy = false; return; }          // abgemeldet → nicht weiter fragen
      if (!r.ok) { busy = false; if (!D.hidden) timer = setTimeout(poll, 5000); return; }
      const d = await r.json();
      active = d.active || [];
      paint(active, d.summary);
      if (d.rev !== rev || pending) {
        pending = !(await swap());
        if (!pending) rev = d.rev;
      }
    } catch (e) { /* Netz weg – später erneut */ }
    busy = false;
    if (!D.hidden) timer = setTimeout(poll, active.length ? 1500 : 4000);
  }
  D.addEventListener("visibilitychange", () => { if (!D.hidden && !timer && !busy) poll(); });
  timer = setTimeout(poll, 1500);
})();

// ---- Startseite: Live-Anzeige der Tafel (letzter Request, Zeile kurz hervorheben) ------------------------------
(() => {
  const D = document;
  const box = D.getElementById("board-live");
  if (!box || !window.fetch) return;
  const esc = window.lrE;
  let lab = {}; try { lab = Object.fromEntries(JSON.parse((D.getElementById("home-plabels") || {}).textContent || "[]")); } catch (e) { /* egal */ }
  const name = (slug) => { const r = D.querySelector(`.board-t tr[data-slug="${CSS.escape(slug || "")}"] .bd-m b`); return r ? r.textContent : String(slug || "").split("/").pop(); };
  const ago = (s) => {
    const isEn = (D.documentElement.lang || "de").toLowerCase().startsWith("en");
    if (s < 60) { const n = Math.max(1, Math.round(s)); return isEn ? `${n} s ago` : `vor ${n} s`; }
    if (s < 3600) { const n = Math.round(s / 60); return isEn ? `${n} min ago` : `vor ${n} min`; }
    return "";
  };
  let last = null, timer = null;
  async function poll() {
    timer = null;
    if (D.hidden) return;
    try {
      const res = await fetch("/api/live", { cache: "no-store", credentials: "same-origin" });
      if (res.status === 401) return;          // abgemeldet → nicht weiter fragen
      if (!res.ok) { timer = setTimeout(poll, 15000); return; }
      const d = await res.json();
      const act = d.active || [], a = act[0], r = (d.recent || [])[0], s = d.summary;
      const g = a || r;
      if (g) {
        const short = (n) => (window.lrFmt ? lrFmt.short(n) : n);
        if (act.length > 1 && s) {                 // mehrere gleichzeitig: zusammengefasst (Anzahl, Gesamtdurchsatz)
          const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
          const ms = s.models || [], top = ms[0];
          const what = ms.length === 1 ? `${top.n}× ${name(top.model)}` : `${s.n} Requests (${ms.slice(0, 2).map((m) => `${m.n}× ${name(m.model)}`).join(", ")}${ms.length > 2 ? ", …" : ""})`;
          const tps = s.tps ? `, ${TR("gesamt", "total")} ${window.lrFmt ? lrFmt.tps(s.tps) : Math.round(s.tps) + " tok/s"}` : "";
          box.innerHTML = `<span class="dot"></span><span>${esc(what)} ${TR("laufen gerade", "running now")}${esc(tps)}, ${esc(short(s.tokens))} Tokens</span>`;
        } else {
          const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
          const prov = lab[g.provider] || g.provider || "";
          const tok = g.tokens ? `, ${short(g.tokens)} Tokens` : "";
          const when = a ? TR("läuft gerade", "running now") : ago(g.age_s || 0);
          box.innerHTML = `<span class="dot"></span><span>${esc(name(g.model))} ${TR("über", "via")} ${esc(prov)}${esc(tok)}${when ? ", " + esc(when) : ""}</span>`;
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


/* Admin → Einstellungen: Abschnitts-Navigation, Abrechnungs-abhängige Felder, ungespeicherte Änderungen */
(function () {
  var form = document.getElementById('setform');
  if (!form) return;
  var nav = document.querySelector('.set-nav');
  // Felder je Abrechnungsmodus (data-bm="postpaid prepaid"); ohne JS bleibt alles sichtbar
  function syncBilling() {
    var cur = (form.querySelector('input[name=billing_mode]:checked') || {}).value || 'postpaid';
    document.querySelectorAll('[data-bm]').forEach(function (el) {
      el.hidden = el.getAttribute('data-bm').split(' ').indexOf(cur) < 0;
    });
  }
  form.querySelectorAll('input[name=billing_mode]').forEach(function (r) { r.addEventListener('change', syncBilling); });
  syncBilling();
  // Ungespeicherte Änderungen markieren
  var dirty = document.getElementById('set-dirty');
  var start = new URLSearchParams(new FormData(form)).toString();
  function check() { if (dirty) dirty.hidden = new URLSearchParams(new FormData(form)).toString() === start; }
  form.addEventListener('input', check);
  form.addEventListener('change', check);
  form.addEventListener('submit', function () { start = new URLSearchParams(new FormData(form)).toString(); });
  window.addEventListener('beforeunload', function (e) {
    if (dirty && !dirty.hidden) { e.preventDefault(); e.returnValue = ''; }
  });
  // Aktiven Abschnitt in der Navigation hervorheben
  if (nav && 'IntersectionObserver' in window) {
    var links = {};
    nav.querySelectorAll('a[href^="#"]').forEach(function (a) { links[a.getAttribute('href').slice(1)] = a; });
    var vis = {};
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { vis[e.target.id] = e.isIntersecting ? e.intersectionRatio : 0; });
      var best = null, bestTop = Infinity;
      Object.keys(links).forEach(function (id) {
        var el = document.getElementById(id);
        if (!el || !vis[id]) return;
        var t = Math.abs(el.getBoundingClientRect().top);
        if (t < bestTop) { bestTop = t; best = id; }
      });
      if (!best) return;
      Object.keys(links).forEach(function (id) { links[id].classList.toggle('on', id === best); });
      var a = links[best];
      if (a && nav.scrollWidth > nav.clientWidth) {
        var l = a.offsetLeft - 8;
        if (l < nav.scrollLeft || l + a.offsetWidth > nav.scrollLeft + nav.clientWidth) nav.scrollTo({ left: l, behavior: 'smooth' });
      }
    }, { rootMargin: '-80px 0px -55% 0px', threshold: [0, 0.01, 0.5, 1] });
    Object.keys(links).forEach(function (id) { var el = document.getElementById(id); if (el) io.observe(el); });
  }
})();


/* Admin → Endpoint bearbeiten: Pfad aus dem Namen, Adress-Vorschau, Anbieter-Auswahl, Modelle hinzufügen */
(function () {
  var form = document.getElementById('epform');
  if (!form) return;
  var pb = form.getAttribute('data-pb') || '';
  var name = document.getElementById('ep-name'), slug = document.getElementById('ep-slug'), host = document.getElementById('ep-host');
  function slugify(s) {
    return s.toLowerCase().replace(/ä/g, 'a').replace(/ö/g, 'o').replace(/ü/g, 'u').replace(/ß/g, 's')
      .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32).replace(/-+$/, '');
  }
  function preview() {
    var s = (slug.value || slugify(name.value) || 'eu').trim();
    var base = pb.replace(/\/+$/, '') + '/' + s;
    var oa = document.getElementById('pv-openai'), an = document.getElementById('pv-anthropic'), cu = document.getElementById('pv-curl');
    if (oa) oa.textContent = base + '/api/v1';
    if (an) an.textContent = base;
    if (cu) cu.textContent = cu.textContent.replace(/^curl \S+/, 'curl ' + base + '/api/v1/chat/completions');
    var h = (host.value || '').trim().toLowerCase(), row = document.getElementById('pv-host-row');
    if (row) { row.hidden = !h; var ph = document.getElementById('pv-host'); if (ph) ph.textContent = 'https://' + h + '/api/v1'; }
  }
  if (slug.hasAttribute('data-auto')) {
    name.addEventListener('input', function () { if (slug.hasAttribute('data-auto')) slug.value = slugify(name.value); preview(); });
  }
  slug.addEventListener('input', function () { slug.removeAttribute('data-auto'); slug.value = slug.value.toLowerCase(); preview(); });
  name.addEventListener('input', preview);
  host.addEventListener('input', preview);
  preview();
  // Anbieter-Liste nur bei „nur …“ / „alle außer …“
  var grid = document.getElementById('ep-provs');
  function syncProv() {
    var m = (form.querySelector('input[name=providers_mode]:checked') || {}).value || 'all';
    if (grid) { grid.classList.toggle('off', m === 'all'); grid.querySelectorAll('input').forEach(function (c) { c.disabled = m === 'all'; }); }
  }
  form.querySelectorAll('input[name=providers_mode]').forEach(function (r) { r.addEventListener('change', syncProv); });
  syncProv();
  // Modell aus der Liste in Freigabe/Sperre übernehmen
  var pick = document.getElementById('ep-mpick');
  form.querySelectorAll('[data-ep-add]').forEach(function (b) {
    b.addEventListener('click', function () {
      var v = (pick.value || '').trim().toLowerCase();
      if (!v) { pick.focus(); return; }
      var ta = document.getElementById(b.getAttribute('data-ep-add'));
      var lines = ta.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean);
      if (lines.indexOf(v) < 0) lines.push(v);
      ta.value = lines.join('\n');
      ta.dispatchEvent(new Event('input', { bubbles: true }));
      pick.value = '';
      pick.focus();
    });
  });
  // Ungespeicherte Änderungen nicht still verlieren
  var start = new URLSearchParams(new FormData(form)).toString(), sent = false;
  form.addEventListener('submit', function () { sent = true; });
  window.addEventListener('beforeunload', function (e) {
    if (!sent && new URLSearchParams(new FormData(form)).toString() !== start) { e.preventDefault(); e.returnValue = ''; }
  });
})();

/* Admin → Endpoint: Anbieter filtern und Auswahl zählen */
(function () {
  var grid = document.getElementById('ep-provs'), q = document.getElementById('ep-pfilter'), cnt = document.getElementById('ep-pcount');
  if (!grid || !q) return;
  function count() {
    var n = grid.querySelectorAll('input:checked').length;
    if (cnt) cnt.textContent = n ? n + ' ' + (cnt.getAttribute('data-label') || '') : '';
  }
  q.addEventListener('input', function () {
    var s = q.value.trim().toLowerCase();
    grid.querySelectorAll('.ep-prov').forEach(function (l) { l.hidden = !!s && l.textContent.toLowerCase().indexOf(s) < 0; });
  });
  grid.addEventListener('change', count);
  count();
})();
