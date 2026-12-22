// Hero-Orbit – interaktiv wie bei OpenRouter.
// Knoten = eingetragene Provider (echte Logos), kleine Punkte = deren Modelle.
// Hover: Knoten/Modell hervorheben + Tooltip; Klick: Modellseite bzw. Modelle des Providers.
(() => {
  const cv = document.getElementById("orbit");
  if (!cv) return;
  const data = JSON.parse(document.getElementById("orbit-data").textContent || "[]");
  const tip = document.getElementById("orbit-tip");
  const ctx = cv.getContext("2d");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const dark = () => document.documentElement.classList.contains("dark");

  // deterministischer Zufall pro Provider/Modell (stabile Positionen beim Neuladen)
  const hash = (s) => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return (h >>> 0) / 4294967295; };
  const rng = (seed) => { let x = Math.floor(seed * 2147483646) + 1; return () => (x = (x * 16807) % 2147483647) / 2147483647; };

  const imgCache = {};
  const loadImg = (src) => {
    if (!src) return null;
    if (imgCache[src]) return imgCache[src];
    const im = new Image(); im.decoding = "async"; im.src = src; im.onload = () => (needDraw = true);
    return (imgCache[src] = im);
  };

  // Ringe (px bei 1440 Breite). Belegung: wichtigste Provider innen; je nach Anzahl werden
  // nur so viele Ringe genutzt wie nötig und die Knoten gleichmäßig verteilt (keine Ballung).
  const RINGS = [175, 290, 415, 550, 700];
  const CAP = [3, 5, 7, 9, 12];
  const maxTok = Math.max(1, ...data.map((p) => p.tokens || 0));
  const NODES = [];
  const perRing = [];
  {
    let left = data.length;
    // Füllen: so dass äußere Ringe mehr tragen, aber nicht überladen
    const want = data.length <= 3 ? [data.length] : data.length <= 8 ? [2, 3, 3] : data.length <= 15 ? [3, 4, 4, 4] : [3, 5, 7, 9, 12];
    for (let i = 0; i < want.length && left > 0; i++) { const n = Math.min(want[i], CAP[i], left); perRing.push(n); left -= n; }
    for (let i = perRing.length; left > 0 && i < RINGS.length; i++) { const n = Math.min(CAP[i], left); perRing.push(n); left -= n; }
  }
  let k = 0;
  perRing.forEach((cnt, ri) => {
    const off = ri * 1.3 + 0.4;
    for (let j = 0; j < cnt; j++, k++) {
      const p = data[k], r = rng(hash(p.key));
      const node = {
        p, ri, th: off + (j / cnt) * Math.PI * 2 + (r() - 0.5) * (Math.PI / cnt) * 0.4,
        sp: 0.000022 * [1.4, 1.0, 0.8, 0.62, 0.5][ri] * (ri % 2 ? -1 : 1),
        weight: 0.35 + 0.65 * Math.sqrt((p.tokens || 0) / maxTok),
        img: loadImg(p.logo),
      };
      // Modelle = Satelliten in einer kleinen Wolke um den Provider; Größe nach Tokens
      const mt = Math.max(1, ...p.models.map((m) => m.t || 0));
      const nm = p.models.length;
      node.sats = p.models.map((m, i) => {
        const rr = rng(hash(m.slug + p.key));
        return { m, a: (i / Math.max(1, nm)) * Math.PI * 2 + rr() * 0.8, r: 46 + rr() * 22 + (i % 3) * 12,
                 s: 2 + 2.4 * Math.sqrt((m.t || 0) / mt), sp: (rr() > 0.5 ? 1 : -1) * (0.00006 + rr() * 0.00005) };
      });
      const dr = rng(hash(p.key + "dust"));
      node.dust = Array.from({ length: 5 + Math.round(node.weight * 10) }, () => ({ a: dr() * 6.283, r: 22 + dr() * 70, s: 0.6 + dr() * 0.9, c: 0.1 + dr() * 0.2 }));
      NODES.push(node);
    }
  });
  const usedRings = RINGS.slice(0, Math.max(3, perRing.length + 1));

  let W = 0, H = 0, cx = 0, cy = 0, S = 1, TR = 0, mouse = null, hover = null, needDraw = true, raf = 0;
  const size = () => {
    const dpr = Math.min(2, devicePixelRatio || 1);
    W = cv.clientWidth; H = cv.clientHeight; cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const cr = cv.getBoundingClientRect();
    // rechte Kante des Textblocks (ohne H1, die liegt oberhalb der Scheibe)
    TR = 0;
    document.querySelectorAll(".orhero-in > :not(h1)").forEach((e) => { const b = e.getBoundingClientRect(); if (b.width) TR = Math.max(TR, b.right - cr.left); });
    if (W > 900) {
      const free = Math.min(W, (W + 1232) / 2 + 60) - TR - 24;   // Platz rechts vom Text bis Containerkante
      const outer = RINGS[usedRings.length - 2] || RINGS[0]; // äußerster belegter Ring
      S = Math.min(1.15, Math.max(0.55, (free / 2 - 30) / outer));
      cx = TR + free / 2 + 12;
    } else {
      const outer = RINGS[usedRings.length - 2] || RINGS[0];
      S = Math.max(0.3, (W / 2 - 34) / outer); cx = W * 0.5; TR = 0;
    }
    cy = H * 0.5; needDraw = true;
  };

  function hazeBlob(x, y, rx, ry, a, rgb) {
    ctx.save(); ctx.translate(x, y); ctx.scale(1, ry / rx);
    const g = ctx.createRadialGradient(0, 0, 0, 0, 0, rx); g.addColorStop(0, `rgba(${rgb},${a})`); g.addColorStop(1, `rgba(${rgb},0)`);
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(0, 0, rx, 0, 6.283); ctx.fill(); ctx.restore();
  }

  // Positionen berechnen (einmal pro Frame), für Zeichnen + Hit-Test
  let placed = [];
  function layout() {
    placed = NODES.map((n) => {
      const rx = RINGS[n.ri] * S, z = Math.sin(n.th);
      const x = cx + Math.cos(n.th) * rx, y = cy + z * rx * 0.3, f = (z + 1) / 2;
      const sc = (0.86 + f * 0.24) * (W > 900 ? Math.max(0.85, S) : 0.7);
      const sats = n.sats.map((s) => ({ s, x: x + Math.cos(s.a) * s.r * sc * (1 + n.weight * 0.3), y: y + Math.sin(s.a) * s.r * sc * 0.62 }));
      const fade = W > 900 ? Math.max(0, Math.min(1, (x - TR + 10) / 50)) : 1;
      return { n, x, y, z, f, sc, fade, rad: (20 + n.weight * 7) * (W > 900 ? Math.max(0.8, sc) : 0.75), sats };
    }).sort((a, b) => a.z - b.z);
  }

  function hitTest(mx, my) {
    for (let i = placed.length - 1; i >= 0; i--) {
      const P = placed[i];
      if (P.fade < 0.5) continue;
      for (const q of P.sats) if ((mx - q.x) ** 2 + (my - q.y) ** 2 < Math.max(36, (q.s.s * P.sc + 4) ** 2)) return { kind: "model", P, q };
    }
    for (let i = placed.length - 1; i >= 0; i--) {
      const P = placed[i];
      if (P.fade < 0.5) continue;
      if ((mx - P.x) ** 2 + (my - P.y) ** 2 < (P.rad + 6) ** 2) return { kind: "provider", P };
    }
    return null;
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    const D = dark(), ink = D ? "246,246,248" : "3,8,10", haze = D ? "190,196,214" : "120,130,150";
    hazeBlob(cx + 40 * S, cy - 130 * S, 470 * S, 85 * S, D ? 0.09 : 0.13, haze);
    hazeBlob(cx - 80 * S, cy + 40 * S, 540 * S, 75 * S, D ? 0.07 : 0.11, haze);
    hazeBlob(cx + 170 * S, cy + 160 * S, 360 * S, 55 * S, D ? 0.05 : 0.08, haze);
    for (const rr of usedRings) {
      const rx = rr * S, ry = rx * 0.3; ctx.lineWidth = 1;
      const mk = (a) => { const g = ctx.createLinearGradient(cx - rx, 0, cx + rx, 0);
        const l = Math.max(0, Math.min(1, (TR - (cx - rx)) / (2 * rx))), r = Math.max(0, Math.min(1, (W - 30 - (cx - rx)) / (2 * rx)));
        g.addColorStop(0, `rgba(${ink},0)`); g.addColorStop(Math.min(0.98, l + 0.06), `rgba(${ink},${a})`);
        g.addColorStop(Math.max(l + 0.07, Math.min(0.99, r - 0.12)), `rgba(${ink},${a})`); g.addColorStop(Math.min(1, Math.max(r, l + 0.08)), `rgba(${ink},0)`); return g; };
      ctx.strokeStyle = mk(D ? 0.07 : 0.06); ctx.beginPath(); ctx.ellipse(cx, cy, rx, ry, 0, Math.PI, Math.PI * 2); ctx.stroke();
      ctx.strokeStyle = mk(D ? 0.16 : 0.18); ctx.beginPath(); ctx.ellipse(cx, cy, rx, ry, 0, 0, Math.PI); ctx.stroke();
    }
    const hn = hover ? hover.P.n : null, hs = hover && hover.kind === "model" ? hover.q.s : null;
    for (const P of placed) {
      const { n, x, y, f, sc, rad } = P;
      const focus = hn === n, dim = hn && !focus;
      const fade = P.fade;  // links unter dem Text ausblenden
      if (fade <= 0.02) continue;
      const al = (0.62 + f * 0.38) * (dim ? 0.22 : 1) * fade;
      // Deko-Staub
      for (const d of n.dust) {
        const dx = x + Math.cos(d.a) * d.r * sc, dy = y + Math.sin(d.a) * d.r * sc * 0.4;
        ctx.fillStyle = `rgba(${ink},${d.c * al})`; ctx.beginPath(); ctx.arc(dx, dy, d.s * sc, 0, 6.283); ctx.fill();
      }
      // Modelle: Linie + Punkt
      for (const q of P.sats) {
        const isH = hs === q.s;
        ctx.lineWidth = focus ? 0.9 : 0.6;
        ctx.strokeStyle = focus ? "rgba(118,36,244,.55)" : `rgba(${ink},${0.1 * al})`;
        ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(q.x, q.y); ctx.stroke();
        const r = (q.s.s + (isH ? 2.5 : focus ? 0.8 : 0)) * sc;
        ctx.fillStyle = isH ? "#7624f4" : focus ? "rgba(118,36,244,.75)" : `rgba(${ink},${(D ? 0.65 : 0.55) * al})`;
        ctx.beginPath(); ctx.arc(q.x, q.y, r, 0, 6.283); ctx.fill();
        if (isH) { ctx.strokeStyle = "rgba(118,36,244,.35)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(q.x, q.y, r + 5, 0, 6.283); ctx.stroke(); }
      }
      // Provider-Badge
      const R = rad * (focus ? 1.18 : 1);
      ctx.save(); ctx.globalAlpha = dim ? 0.28 * fade : Math.min(1, al + 0.15);
      ctx.shadowColor = D ? "rgba(0,0,0,.6)" : "rgba(3,8,10,.18)"; ctx.shadowBlur = focus ? 16 : 9; ctx.shadowOffsetY = 2;
      ctx.fillStyle = D ? "#16161c" : "#fff"; ctx.beginPath(); ctx.arc(x, y, R, 0, 6.283); ctx.fill();
      ctx.shadowColor = "transparent";
      ctx.lineWidth = focus ? 2 : 1; ctx.strokeStyle = focus ? "rgba(118,36,244,.85)" : D ? "rgba(255,255,255,.12)" : "rgba(3,8,10,.08)";
      ctx.stroke();
      if (focus) { ctx.lineWidth = 6; ctx.strokeStyle = "rgba(118,36,244,.14)"; ctx.beginPath(); ctx.arc(x, y, R + 5, 0, 6.283); ctx.stroke(); }
      const im = n.img, L = R * 1.2;
      if (im && im.complete && im.naturalWidth) {
        if (D && n.p.mono) ctx.filter = "invert(1)";
        ctx.drawImage(im, x - L / 2, y - L / 2, L, L); ctx.filter = "none";
      } else {
        ctx.fillStyle = D ? "#f4f4f6" : "#03080a"; ctx.font = `700 ${Math.round(R * 0.95)}px "Plus Jakarta Sans",sans-serif`;
        ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(n.p.initial, x, y + 0.5);
      }
      ctx.restore();
    }
  }

  let tipKey = "";
  function showTip(h, mx, my) {
    if (!h) { tip.hidden = true; tipKey = ""; cv.style.cursor = "default"; return; }
    cv.style.cursor = "pointer";
    const k = h.P.n.p.key + "|" + (h.kind === "model" ? h.q.s.m.slug : "") + "|" + dark();
    if (k !== tipKey) { tipKey = k; fillTip(h); }
    placeTip(h);
  }
  function fillTip(h) {
    const inv = (x) => (dark() && x ? " class=\"inv\"" : "");
    const p = h.P.n.p, e = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const usd = (v) => (v ? "$" + (+v).toFixed(v < 1 ? 3 : 2).replace(/\.?0+$/, "") : "$0");
    const T = (de, en) => (window.LR_TR ? window.LR_TR(de, en) : de);
    if (h.kind === "model") {
      const m = h.q.s.m;
      tip.innerHTML = `<div class="ot-h">${m.logo ? `<img src="${e(m.logo)}" alt="">` : ""}<b>${e(m.name)}</b></div>
        <div class="ot-s mono">${e(m.slug)}</div>
        <div class="ot-r"><span>${usd(m.pin)} in · ${usd(m.pout)} out <span class=\"mut\">/ 1M</span></span>${m.ctx ? `<span>${Math.round(m.ctx / 1000)}K ${T("Kontext", "context")}</span>` : ""}</div>
        <div class="ot-r mut"><span>${T("über", "via")} ${e(p.name)}</span>${m.t ? `<span>${lrFmt.short(m.t)} ${T("Tokens / 30 Tage", "tokens / 30 days")}</span>` : ""}</div>`;
    } else {
      const ms = p.models.slice().sort((a, b) => (b.t || 0) - (a.t || 0));
      tip.innerHTML = `<div class="ot-h">${p.logo ? `<img src="${e(p.logo)}" alt=""${inv(p.mono)}>` : ""}<b>${e(p.name)}</b><span class="pill">${p.type === "anthropic" ? "Anthropic-API" : T("OpenAI-kompatibel", "OpenAI-compatible")}</span></div>
        <div class="ot-s">${ms.length} ${ms.length === 1 ? T("Modell", "model") : T("Modelle", "models")}${p.tokens ? " · " + lrFmt.short(p.tokens) + T(" Tokens / 30 Tage", " tokens / 30 days") : ""}</div>
        <ul>${ms.slice(0, 6).map((m) => `<li>${m.logo ? `<img src="${e(m.logo)}" alt="">` : "<i></i>"}<span>${e(m.name)}</span><span class="mut">${usd(m.pin)}/M</span></li>`).join("")}${ms.length > 6 ? `<li class="mut">+ ${ms.length - 6} ${T("weitere", "more")}</li>` : ""}</ul>`;
    }
    tip.hidden = false;
  }
  function placeTip(h) {
    const r = cv.getBoundingClientRect(), tw = tip.offsetWidth, th = tip.offsetHeight;
    const ax = h.kind === "model" ? h.q.x : h.P.x, ay = h.kind === "model" ? h.q.y : h.P.y;
    const gap = (h.kind === "model" ? 10 : h.P.rad * 1.18 + 14);
    let tx = ax + gap, ty = ay - th / 2;
    if (tx + tw > r.width - 8) tx = ax - gap - tw;
    ty = Math.max(8, Math.min(r.height - th - 8, ty));
    tip.style.transform = `translate(${tx + cv.offsetLeft}px,${ty + cv.offsetTop}px)`;
  }

  cv.addEventListener("mousemove", (ev) => {
    const r = cv.getBoundingClientRect(); mouse = [ev.clientX - r.left, ev.clientY - r.top];
    const h = hitTest(mouse[0], mouse[1]);
    const key = (x) => (x ? x.P.n.p.key + "|" + (x.q ? x.q.s.m.slug : "") : "");
    const changed = key(h) !== key(hover);
    hover = h; if (changed) needDraw = true; showTip(h, mouse[0], mouse[1]);
  });
  cv.addEventListener("mouseleave", () => { hover = null; mouse = null; needDraw = true; showTip(null); });
  cv.addEventListener("click", () => {
    if (!hover) return;
    if (hover.kind === "model") location.href = "/" + hover.q.s.m.slug;
    else location.href = "/models?provider=" + encodeURIComponent(hover.P.n.p.name);
  });
  // Touch: erstes Tippen = Tooltip, zweites = öffnen
  cv.addEventListener("touchstart", (ev) => {
    const t = ev.touches[0], r = cv.getBoundingClientRect(), h = hitTest(t.clientX - r.left, t.clientY - r.top);
    if (h && hover && h.P.n === hover.P.n && (h.q && h.q.s) === (hover.q && hover.q.s)) return; // click folgt
    if (h) { ev.preventDefault(); hover = h; needDraw = true; showTip(h, t.clientX - r.left, t.clientY - r.top); }
  }, { passive: false });

  let last = performance.now(), visible = true;
  new IntersectionObserver((es) => { visible = es[0].isIntersecting; if (visible && !raf) loop(last); }).observe(cv);
  function loop(t) {
    raf = 0;
    const dt = Math.min(64, t - last); last = t;
    // beim Hovern bremst die Scheibe stark ab, damit man zielen kann
    const slow = hover ? 0.08 : 1;
    if (!reduce) NODES.forEach((n) => { n.th += n.sp * dt * slow; n.sats.forEach((s) => (s.a += s.sp * dt * slow)); });
    layout();
    if (!reduce || needDraw) { draw(); needDraw = false; }
    if (hover) {
      // Positionen der gehoverten Elemente aus dem aktuellen Frame holen (Tooltip wandert mit)
      const P = placed.find((x) => x.n === hover.P.n);
      if (P) hover = hover.kind === "model" ? { kind: "model", P, q: P.sats.find((y) => y.s === hover.q.s) || hover.q } : { kind: "provider", P };
      const h2 = mouse ? hitTest(mouse[0], mouse[1]) : null;
      if (h2) hover = h2;
      showTip(hover, mouse ? mouse[0] : 0, mouse ? mouse[1] : 0);
    }
    if (visible && !document.hidden) raf = requestAnimationFrame(loop);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden && visible && !raf) { last = performance.now(); raf = requestAnimationFrame(loop); } });
  addEventListener("resize", () => { size(); layout(); draw(); });
  new MutationObserver(() => { needDraw = true; layout(); draw(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  size(); layout(); draw();
  if (!data.length) document.getElementById("orbit-empty").hidden = false;
  raf = requestAnimationFrame(loop);
})();
