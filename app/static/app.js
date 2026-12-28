// UI – kein Framework, nur kleine Helfer.
(() => {
  const D = document;
  // Escaping für alles, was per innerHTML gerendert wird (Daten von Providern/Nutzern sind nicht vertrauenswürdig)
  const E = (v) => String(v ?? "").replace(/[&<>"'`]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
  const C = (c) => (/^(#[0-9a-f]{3,8}|var\(--[a-z0-9-]+\)|rgba?\([0-9.,\s%]+\)|hsla?\([0-9.,\s%a-z]+\))$/i.test(String(c)) ? c : "#94a3b8");
  const N = (v) => (Number.isFinite(+v) ? +v : 0);
  window.lrE = E;
  let saved = null;
  try { saved = localStorage.getItem("lr-theme"); } catch {}
  if (saved === "dark") D.documentElement.classList.add("dark");
  window.lrTheme = () => {
    const dark = D.documentElement.classList.toggle("dark");
    try { localStorage.setItem("lr-theme", dark ? "dark" : "light"); } catch {}
  };
  // Tastenkürzel-Hinweis passend zum System (⌘ nur auf Apple-Geräten)
  if (!/Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)) D.addEventListener("DOMContentLoaded", () => {
    const klabel = (D.documentElement.lang || "de").toLowerCase().startsWith("en") ? "Ctrl" : "Strg";
    D.querySelectorAll(".kbd kbd").forEach((k) => { if (k.textContent === "⌘") k.textContent = klabel; });
  });
  const CSRF = () => (D.querySelector('meta[name="csrf"]') || {}).content || "";
  window.lrCSRF = CSRF;

  // ---- Formatierung (sprachabhängig) -----------------------------------------
  const LOC = (D.documentElement.lang || "de").toLowerCase().startsWith("en") ? "en-US" : "de-DE";
  const nf = (d) => new Intl.NumberFormat(LOC, { maximumFractionDigits: d, minimumFractionDigits: 0 });
  window.lrFmt = {
    tps: (v) => (v ? nf(v >= 100 ? 0 : 1).format(v) + " tok/s" : "--"),
    ms: (v) => (v == null ? "--" : nf(2).format(v / 1000) + "s"),
    pct: (v) => (v == null ? "–" : nf(2).format(v * 100) + "%"),
    int: (v) => nf(0).format(v || 0),
    short: (v) => {
      v = +v || 0;
      for (const [d, s] of [[1e12, "T"], [1e9, "B"], [1e6, "M"], [1e3, "K"]]) if (Math.abs(v) >= d) return nf(1).format(v / d) + s;
      return String(Math.round(v));
    },
    usd: (v) => (v == null ? "–" : "$" + (v === 0 ? "0" : v < 0.01 ? nf(5).format(v) : nf(2).format(v))),
  };

  // ---- Klicks: Menüs, Kopieren, Tabs, Favoriten, Popovers ---------------------
  D.addEventListener("click", async (e) => {
    const m = e.target.closest("[data-menu]");
    D.querySelectorAll(".menu.open,.pop.open").forEach((x) => {
      if (!x.contains(e.target)) {
        x.classList.remove("open");
        const trig = x.querySelector("[data-menu]");
        if (trig) trig.setAttribute("aria-expanded", "false");
      }
    });
    if (m) {
      const boxMenu = m.closest(".menu,.pop");
      if (boxMenu) {
        const isOpen = boxMenu.classList.toggle("open");
        m.setAttribute("aria-expanded", String(isOpen));
      }
      e.preventDefault();
    }
    const cp = e.target.closest("[data-copy]");
    if (cp) {
      e.preventDefault();
      const txt = cp.dataset.copyText || (() => { const sel = cp.getAttribute("data-copy"); const el = sel ? D.querySelector(sel) : cp.parentElement.querySelector("pre,code"); return el ? (el.value || el.innerText).trim() : cp.dataset.text; })();
      if (txt === undefined || txt === null) return;
      try { await navigator.clipboard.writeText(txt); } catch { const ta = D.createElement("textarea"); ta.value = txt; D.body.appendChild(ta); ta.select(); D.execCommand("copy"); ta.remove(); }
      if (cp._copyOrig === undefined) cp._copyOrig = cp.innerHTML;
      clearTimeout(cp._copyTimer);
      const copied = window.LR_TR ? LR_TR("Kopiert", "Copied") : "Kopiert";
      cp.innerHTML = cp.classList.contains("icon") ? "✓" : copied;
      cp.classList.add("copied");
      cp._copyTimer = setTimeout(() => { cp.innerHTML = cp._copyOrig; cp.classList.remove("copied"); }, 1300);
    }
    const ct = e.target.closest("[data-codetab]");
    if (ct) {
      const g = ct.closest("[data-codegroup]");
      g.querySelectorAll("[data-codetab]").forEach((b) => b.classList.toggle("on", b === ct));
      g.querySelectorAll("[data-codepane]").forEach((p) => (p.hidden = p.dataset.codepane !== ct.dataset.codetab));
    }
    const st = e.target.closest("[data-fav]");
    if (st) {
      e.preventDefault(); e.stopPropagation();
      try {
        const r = await fetch("/api/favorite", { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": CSRF() }, body: JSON.stringify({ slug: st.dataset.fav }) });
        if (r.status === 401 || r.redirected) { location.href = "/login?next=" + encodeURIComponent(location.pathname); return; }
        if (!r.ok) { if (r.status === 403) alert(window.LR_TR ? LR_TR("Sitzung abgelaufen – bitte Seite neu laden.", "Session expired – please reload the page.") : "Sitzung abgelaufen – bitte Seite neu laden."); return; }
        const j = await r.json();
        D.querySelectorAll(`[data-fav="${CSS.escape(st.dataset.fav)}"]`).forEach((x) => x.classList.toggle("on", j.on));
      } catch {}
    }
    const sm = e.target.closest("[data-showmore]");
    if (sm) { const c = sm.closest(".clamp"); c.classList.toggle("open"); const lbl = sm.querySelector("span"); if (lbl) lbl.textContent = c.classList.contains("open") ? (window.LR_TR ? LR_TR("Weniger anzeigen", "Show less") : "Weniger anzeigen") : (window.LR_TR ? LR_TR("Mehr anzeigen", "Show more") : "Mehr anzeigen"); }
  });

  // „Mehr anzeigen“ nur, wenn die Beschreibung tatsächlich abgeschnitten ist
  const fitClamp = () => D.querySelectorAll(".clamp").forEach((c) => {
    if (c.classList.contains("open")) return;
    const t = c.querySelector(".txt"), b = c.querySelector("[data-showmore]");
    if (t && b) b.hidden = t.scrollHeight <= t.clientHeight + 2;
  });
  fitClamp(); addEventListener("resize", fitClamp);

  // ---- Globale Suche (⌘K / Strg+K / "/") -------------------------------------
  let MODELS_P = null;
  const loadModels = () => {
    if (!MODELS_P) {
      MODELS_P = fetch("/api/frontend/models")
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
        .then((j) => j.data || [])
        .catch((e) => { MODELS_P = null; throw e; });
    }
    return MODELS_P;
  };
  const score = (m, q) => {
    const s = (m.slug + " " + m.name).toLowerCase(); let sc = 0;
    for (const t of q.split(/\s+/).filter(Boolean)) { const i = s.indexOf(t); if (i < 0) return -1; sc += i === 0 ? 3 : 1; }
    return sc + Math.min(3, (m.tokens7 || 0) / 1e6);
  };
  const box = D.getElementById("hsugg"), inp = D.getElementById("gsearch");
  const cmdk = D.getElementById("cmdk"), cmdkIn = D.getElementById("cmdk-input"), cmdkList = D.getElementById("cmdk-list");
  const safeLogo = (raw) => {
    if (!raw || typeof raw !== "string") return "";
    try {
      const doc = new DOMParser().parseFromString(raw, "text/html");
      const n = doc.body.firstElementChild;
      if (!n || n.tagName !== "SPAN") return "";
      const cls = (n.getAttribute("class") || "").replace(/[^\w\s-]/g, "");
      const st = (n.getAttribute("style") || "").replace(/[^a-zA-Z0-9\s:#%.,()\-;]/g, "");
      if (/url\s*\(|expression\s*\(|@import/i.test(st)) return "";
      const img = n.firstElementChild;
      if (img && img.tagName === "IMG") {
        const src = img.getAttribute("src") || "";
        if (!src.startsWith("/static/logos/") || src.includes("..")) return "";
        const w = Math.max(8, Math.min(128, parseInt(img.getAttribute("width") || "18", 10) || 18));
        const h = Math.max(8, Math.min(128, parseInt(img.getAttribute("height") || String(w), 10) || w));
        return `<span class="${E(cls)}" style="${E(st)}" aria-hidden="true"><img src="${E(src)}" alt="" width="${w}" height="${h}" loading="lazy" decoding="async"></span>`;
      }
      return `<span class="${E(cls)}" style="${E(st)}" aria-hidden="true">${E((n.textContent || "").slice(0, 4))}</span>`;
    } catch { return ""; }
  };
  if (inp && box && !cmdk) {
    let idx = 0, items = [];
    const draw = async () => {
      const q = inp.value.trim().toLowerCase();
      // Embeddings nur zeigen, wenn gezielt danach gesucht wird (embed, e5, bge …)
      const wantEmb = /embed|e5|bge|minilm|mpnet|gte|clip/.test(q);
      const ms = (await loadModels().catch(() => [])).filter((m) => wantEmb || m.kind !== "embed");
      items = (q ? ms.map((m) => [score(m, q), m]).filter((x) => x[0] >= 0).sort((a, b) => b[0] - a[0]).map((x) => x[1]) : ms.slice().sort((a, b) => (b.tokens7 || 0) - (a.tokens7 || 0))).slice(0, 8);
      idx = 0;
      box.innerHTML = `<div class="grp">${window.LR_TR ? LR_TR("Modelle", "Models") : "Modelle"}</div>` + (items.length ? items.map((m, i) => `<a href="/${E(m.slug)}" class="${i === idx ? "on" : ""}">${safeLogo(m.logo)}<span class="grow"><span class="ell" style="display:block;font-weight:500">${E(m.name)}</span><span class="xs mut mono">${E(m.slug)}</span></span><span class="xs mut">${E(m.ctx)}</span></a>`).join("") : `<div class="empty">${window.LR_TR ? LR_TR("Kein Treffer", "No matches") : "Kein Treffer"}</div>`)
        + `<div class="grp">${window.LR_TR ? LR_TR("Seiten", "Pages") : "Seiten"}</div><a href="/models?q=${encodeURIComponent(inp.value)}">${window.LR_TR ? LR_TR("Alle Modelle durchsuchen …", "Browse all models …") : "Alle Modelle durchsuchen …"}</a><a href="/rankings">Rankings</a><a href="/chat">Chat</a>`;
      box.classList.add("open");
    };
    inp.addEventListener("focus", draw); inp.addEventListener("input", draw);
    inp.addEventListener("keydown", (e) => {
      const as = [...box.querySelectorAll("a")];
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); idx = (idx + (e.key === "ArrowDown" ? 1 : -1) + as.length) % Math.max(1, as.length); as.forEach((a, i) => a.classList.toggle("on", i === idx)); }
      if (e.key === "Enter") { e.preventDefault(); const a = as[idx]; if (a) location.href = a.href; else location.href = "/models?q=" + encodeURIComponent(inp.value); }
      if (e.key === "Escape") { e.preventDefault(); inp.blur(); box.classList.remove("open"); }
    });
    D.addEventListener("click", (e) => { if (!e.target.closest(".hsearch")) box.classList.remove("open"); });
  }
  D.addEventListener("keydown", (e) => {
    const ae = D.activeElement;
    const typing = !!ae && (/INPUT|TEXTAREA|SELECT/.test(ae.tagName || "") || ae.isContentEditable);
    // ⌘K/Strg+K öffnet die Command-Palette (eigener Handler unten); hier nur den "/"-Shortcut ohne Tippen.
    if (e.key === "/" && !typing) {
      if (cmdk && window.lrCmdk) { e.preventDefault(); window.lrCmdk.open(); }
      else if (inp) { e.preventDefault(); inp.focus(); inp.select(); }
    }
  });

  // ---- Command Palette (⌘K / Ctrl+K): Modal mit Live-Modell-Suche + Schnellnavigation ----
  if (cmdk && cmdkIn && cmdkList) {
    const isAuth = cmdk.dataset.auth === "1";
    const isAdmin = cmdk.dataset.admin === "1";
    const NAV = [
      [window.LR_TR ? LR_TR("Modelle", "Models") : "Modelle", "/models"],
      ["Chat", "/chat"],
      ["Playground", "/playground"],
      ["Rankings", "/rankings"],
      ...(isAuth ? [["Keys", "/settings/keys"], [window.LR_TR ? LR_TR("Aktivität", "Activity") : "Aktivität", "/settings/activity"]] : []),
      [window.LR_TR ? LR_TR("Doku", "Docs") : "Doku", "/docs"],
      ...(isAdmin ? [["Admin", "/admin"]] : []),
    ];
    let cIdx = 0, cItems = [];
    const navMatches = (q) => NAV.filter(([label]) => label.toLowerCase().includes(q));
    const drawCmdk = async () => {
      const q = cmdkIn.value.trim().toLowerCase();
      const wantEmb = /embed|e5|bge|minilm|mpnet|gte|clip/.test(q);
      const ms = (await loadModels().catch(() => [])).filter((m) => wantEmb || m.kind !== "embed");
      const models = (q ? ms.map((m) => [score(m, q), m]).filter((x) => x[0] >= 0).sort((a, b) => b[0] - a[0]).map((x) => x[1]) : ms.slice().sort((a, b) => (b.tokens7 || 0) - (a.tokens7 || 0))).slice(0, 7);
      const pages = navMatches(q);
      cItems = [
        ...models.map((m) => ({ href: "/" + m.slug, title: m.name, sub: m.slug, logo: m.logo || "" })),
        ...pages.map(([label, href]) => ({ href, title: label, sub: window.LR_TR ? LR_TR("Seite", "Page") : "Seite", logo: "" })),
      ];
      cIdx = 0;
      if (!cItems.length) { cmdkList.innerHTML = `<div class="cmdk-empty">${window.LR_TR ? LR_TR("Keine Treffer", "No matches") : "Keine Treffer"}</div>`; return; }
      const grp = (label) => `<div class="cmdk-grp">${label}</div>`;
      let html = "";
      if (models.length) html += grp(window.LR_TR ? LR_TR("Modelle", "Models") : "Modelle") + models.map((m, i) => `<a href="/${E(m.slug)}" data-i="${i}" class="${i === cIdx ? "on" : ""}">${safeLogo(m.logo)}<span class="grow"><span class="ell" style="display:block;font-weight:500">${E(m.name)}</span><span class="xs mut mono">${E(m.slug)}</span></span><span class="xs mut">${E(m.ctx)}</span></a>`).join("");
      if (pages.length) html += grp(window.LR_TR ? LR_TR("Seiten", "Pages") : "Seiten") + pages.map(([label, href], j) => { const i = models.length + j; return `<a href="${href}" data-i="${i}" class="${i === cIdx ? "on" : ""}"><span class="grow" style="font-weight:500">${E(label)}</span><span class="xs mut">${window.LR_TR ? LR_TR("Seite", "Page") : "Seite"}</span></a>`; }).join("");
      cmdkList.innerHTML = html;
      cmdkList.querySelectorAll("a[data-i]").forEach((a) => {
        a.addEventListener("mousemove", () => { cIdx = +a.dataset.i; cmdkList.querySelectorAll("a").forEach((x) => x.classList.toggle("on", +x.dataset.i === cIdx)); });
        a.addEventListener("click", (ev) => { ev.preventDefault(); goCmdk(cItems[+a.dataset.i]?.href || a.getAttribute("href")); });
      });
    };
    const goCmdk = (href) => { if (href) location.href = href; };
    const openCmdk = () => { if (!cmdk.hidden) return; if (box) box.classList.remove("open"); cmdk.hidden = false; cmdkIn.value = ""; drawCmdk(); requestAnimationFrame(() => cmdkIn.focus()); };
    const closeCmdk = () => { cmdk.hidden = true; };
    window.lrCmdk = { open: openCmdk, close: closeCmdk };
    cmdkIn.addEventListener("input", drawCmdk);
    cmdkIn.addEventListener("keydown", (e) => {
      const as = [...cmdkList.querySelectorAll("a[data-i]")];
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        cIdx = (cIdx + (e.key === "ArrowDown" ? 1 : -1) + as.length) % Math.max(1, as.length);
        as.forEach((a) => a.classList.toggle("on", +a.dataset.i === cIdx));
        as[cIdx]?.scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter") {
        e.preventDefault();
        const a = as[cIdx] || cItems[cIdx];
        if (a?.href) goCmdk(a.href);
      } else if (e.key === "Escape") { e.preventDefault(); closeCmdk(); }
    });
    cmdk.addEventListener("click", (e) => { if (e.target === cmdk) closeCmdk(); });
    D.addEventListener("keydown", (e) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); cmdk.hidden ? openCmdk() : closeCmdk(); }
      if (e.key === "Escape" && !cmdk.hidden) { e.preventDefault(); closeCmdk(); }
    });
    D.querySelectorAll("[data-cmdk-open]").forEach((btn) => btn.addEventListener("click", openCmdk));
    // Mobile Public-Navigation (.pub-mob-menu) bei Klick außerhalb oder Escape schließen.
    D.addEventListener("click", (e) => {
      D.querySelectorAll(".pub-mob-menu[open]").forEach((m) => { if (!m.contains(e.target)) m.open = false; });
    });
    D.addEventListener("keydown", (e) => {
      if (e.key === "Escape") D.querySelectorAll(".pub-mob-menu[open]").forEach((m) => { m.open = false; });
    });
    // Klick oder Enter/Space auf die globale Suche öffnet die Palette; Tab-Fokus allein nicht.
    const hs = D.querySelector(".hsearch");
    if (inp) {
      inp.readOnly = true;
      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCmdk(); }
      });
    }
    if (hs) hs.addEventListener("click", (e) => { if (e.target === inp || e.target.closest(".kbd")) { e.preventDefault(); openCmdk(); } });
  }

  // ---- L-Frame Sidebar Toggle (Desktop einklappen + Mobile Drawer) -----------
  const sbBtn = D.getElementById("sb-toggle"), shell = D.getElementById("app-shell"), sbDrop = D.getElementById("sb-backdrop");
  if (sbBtn && shell) {
    const isMob = () => innerWidth <= 960;
    try { if (!isMob() && localStorage.getItem("lr-sb") === "1") shell.classList.add("sb-collapsed"); } catch {}
    const setOpen = (on) => {
      shell.classList.toggle("sb-open", on);
      if (sbDrop) sbDrop.hidden = !on;
      sbBtn.setAttribute("aria-expanded", String(on));
    };
    sbBtn.addEventListener("click", () => {
      if (isMob()) { setOpen(!shell.classList.contains("sb-open")); return; }
      const col = shell.classList.toggle("sb-collapsed");
      sbBtn.setAttribute("aria-expanded", String(!col));
      try { localStorage.setItem("lr-sb", col ? "1" : "0"); } catch {}
    });
    if (sbDrop) sbDrop.addEventListener("click", () => setOpen(false));
    D.addEventListener("keydown", (e) => { if (e.key === "Escape" && shell.classList.contains("sb-open")) { e.preventDefault(); setOpen(false); } });
  }

  // ---- Scroll-Spy für .sidenav + sticky Sub-Header + "nach oben" ---------------
  window.addEventListener("load", () => {
    const nav = D.querySelector(".sidenav[data-spy]");
    if (nav) {
      const links = [...nav.querySelectorAll('a[href^="#"]')];
      const secs = links.map((a) => D.querySelector(a.getAttribute("href"))).filter(Boolean);
      const io = new IntersectionObserver((es) => {
        const vis = secs.filter((s) => { const r = s.getBoundingClientRect(); return r.top < 200 && r.bottom > 140; });
        const cur = vis[0] || null;
        if (cur) links.forEach((a) => a.classList.toggle("on", a.getAttribute("href") === "#" + cur.id));
      }, { rootMargin: "-120px 0px -60% 0px", threshold: [0, 1] });
      secs.forEach((s) => io.observe(s));
    }
    const sub = D.querySelector(".sticky-sub"), anchor = D.querySelector("[data-sticky-anchor]");
    const tt = D.querySelector(".totop");
    const onS = () => {
      if (sub && anchor) sub.classList.toggle("show", anchor.getBoundingClientRect().bottom < 56);
      if (tt) tt.classList.toggle("show", scrollY > 900);
    };
    addEventListener("scroll", onS, { passive: true }); onS();
    if (tt) tt.onclick = () => scrollTo({ top: 0, behavior: "smooth" });
  });

  // ---- Charts -------------------------------------------------------------
  const tip = () => D.getElementById("charttip") || Object.assign(D.body.appendChild(D.createElement("div")), { id: "charttip", className: "charttip" });
  window.lrTip = (ev, html) => { const t = tip(); if (!html) { t.style.display = "none"; return; } t.innerHTML = html; t.style.display = "block";
    const x = Math.min(innerWidth - t.offsetWidth - 12, ev.clientX + 14), y = Math.max(8, ev.clientY - t.offsetHeight - 12); t.style.left = x + "px"; t.style.top = y + "px"; };

  // Liniendiagramm: series=[{name,color,points:[v|null]}], labels=[..]
  window.lrLines = (svg, labels, series, opt = {}) => {
    const W = Math.max(280, Math.round(svg.clientWidth || 600)), H = opt.h || 170, P = opt.axis === false ? 6 : 40, PB = opt.axis === false ? 6 : 20;
    const all = series.flatMap((s) => s.points).filter((v) => v != null);
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.style.height = H + "px";
    const prev = svg.parentElement && svg.parentElement.querySelector(":scope > .chart-empty");
    if (prev) prev.remove();
    if (!all.length) {
      svg.innerHTML = ""; svg.style.height = Math.min(H, 120) + "px";
      const d = D.createElement("div"); d.className = "chart-empty";
      d.textContent = opt.empty || (window.LR_TR ? LR_TR("Noch keine Messwerte – entstehen, sobald jemand das Modell nutzt.", "No measurements yet — they appear once the model is used.") : "Noch keine Messwerte – entstehen, sobald jemand das Modell nutzt.");
      svg.after(d); return;
    }
    let mn = opt.zero ? 0 : Math.min(...all), mx = Math.max(...all); if (mx === mn) { mx = mx * 1.2 + 1; mn = opt.zero ? 0 : mn * 0.8; }
    const yfmt = (v) => (v === 0 ? "0" : (opt.fmtY || opt.fmt || lrFmt.short)(v));
    const n = labels.length, x = (i) => P + (i * (W - P - 6)) / Math.max(1, n - 1), y = (v) => H - PB - ((v - mn) / (mx - mn)) * (H - PB - 8);
    let out = "";
    if (opt.axis !== false) {
      for (let k = 0; k <= 2; k++) { const v = mn + ((mx - mn) * k) / 2, yy = y(v); out += `<line x1="${P}" x2="${W}" y1="${yy}" y2="${yy}" stroke="var(--line2)"/><text x="${P - 6}" y="${k === 0 ? yy - 2 : yy + 4}" font-size="10.5" text-anchor="end" fill="var(--mut)">${yfmt(v)}</text>`; }
      const step = Math.max(1, Math.round(n / 4)); labels.forEach((l, i) => { if (i % step === 0 || i === n - 1) out += `<text x="${x(i)}" y="${H - 4}" font-size="10.5" text-anchor="middle" fill="var(--mut)">${E(l)}</text>`; });
    }
    for (const s of series) {
      let d = "", pen = false, singles = "";
      const idx = s.points.map((v, i) => (v == null ? -1 : i)).filter((i) => i >= 0);
      idx.forEach((i, k) => { d += (k ? "L" : "M") + x(i).toFixed(1) + " " + y(s.points[i]).toFixed(1) + " "; });
      if (idx.length <= 3) idx.forEach((i) => (singles += `<circle cx="${x(i)}" cy="${y(s.points[i])}" r="2.8" fill="${C(s.color)}"/>`));
      out += `<path d="${d}" fill="none" stroke="${C(s.color)}" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"/>${singles}`;
    }
    out += `<line class="hov" x1="0" x2="0" y1="4" y2="${H - PB}" stroke="var(--fg2)" stroke-dasharray="3 3" opacity="0"/><rect x="${P}" y="0" width="${W - P}" height="${H}" fill="transparent" class="hit"/>`;
    svg.innerHTML = out;
    const hit = svg.querySelector(".hit"), hov = svg.querySelector(".hov");
    hit.onmousemove = (ev) => {
      const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) / r.width) * W, i = Math.max(0, Math.min(n - 1, Math.round(((px - P) / (W - P - 6)) * (n - 1))));
      hov.setAttribute("x1", x(i)); hov.setAttribute("x2", x(i)); hov.setAttribute("opacity", ".5");
      const rows = series.filter((s) => s.points[i] != null).sort((a, b) => b.points[i] - a.points[i]).map((s) => `<div><span class="dot" style="background:${C(s.color)}"></span><span>${E(s.name)}</span><span>${E((opt.fmt || lrFmt.short)(s.points[i]))}</span></div>`).join("");
      lrTip(ev, `<div class="h">${E(labels[i])}</div>${rows || `<span class="mut">${window.LR_TR ? LR_TR("keine Daten", "no data") : "keine Daten"}</span>`}`);
    };
    hit.onmouseleave = () => { hov.setAttribute("opacity", "0"); lrTip(null, null); };
  };

  // gestapelte Balken: labels=[..], series=[{name,color,values:[..]}]
  window.lrStack = (el, labels, series, opt = {}) => {
    const n = labels.length, tot = labels.map((_, i) => series.reduce((a, s) => a + (s.values[i] || 0), 0)), mx = Math.max(0, ...tot) || 1;   // nicht auf ≥ 1 klemmen – sonst sind Tage mit < 1 $ unsichtbar
    el.classList.toggle("empty", !tot.some(Boolean));
    el.innerHTML = labels.map((l, i) => `<div data-i="${i}" style="height:${N(tot[i] ? Math.max(2, (tot[i] / mx) * 100) : 1.2)}%">${series.map((s) => s.values[i] ? `<i style="height:${N((s.values[i] / tot[i]) * 100)}%;background:${C(s.color)}"></i>` : "").join("")}</div>`).join("");
    el.querySelectorAll("[data-i]").forEach((b) => {
      b.onmousemove = (ev) => { const i = +b.dataset.i; const rows = series.filter((s) => s.values[i]).sort((a, c) => c.values[i] - a.values[i]).slice(0, 10).map((s) => `<div><span class="dot" style="background:${C(s.color)}"></span><span>${E(s.name)}</span><span>${E((opt.fmt || lrFmt.short)(s.values[i]))}</span></div>`).join("");
        lrTip(ev, `<div class="h">${E(labels[i])} · ${E((opt.fmt || lrFmt.short)(tot[i]))}</div>${rows || `<span class="mut">${window.LR_TR ? LR_TR("nichts", "nothing") : "nichts"}</span>`}`); };
      b.onmouseleave = () => lrTip(null, null);
    });
  };
})();
