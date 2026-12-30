// UI – kein Framework, nur kleine Helfer.
(() => {
  const D = document, W = window;
  // Escaping für alles, was per innerHTML gerendert wird (Daten von Providern/Nutzern sind nicht vertrauenswürdig)
  const E = (v) => String(v ?? "").replace(/[&<>"'`]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
  const C = (c) => (/^(#[0-9a-f]{3,8}|var\(--[a-z0-9-]+\)|rgba?\([0-9.,\s%]+\)|hsla?\([0-9.,\s%a-z]+\))$/i.test(String(c)) ? c : "#94a3b8");
  const N = (v) => (Number.isFinite(+v) ? +v : 0);
  // Modellseite. Ohne führende Schrägstriche, sonst würde aus "/x" die fremde Adresse "//x".
  const mUrl = (slug) => "/" + String(slug).replace(/^[\/\\]+/, "");
  // Farben und Maße aus Daten: Die CSP verbietet style-Attribute in HTML, über das DOM gesetzt sind sie erlaubt.
  window.lrPaint = (root) => root.querySelectorAll("[data-bg],[data-h],[data-w]").forEach((e) => {
    if (e.dataset.bg) e.style.background = C(e.dataset.bg);
    if (e.dataset.h) e.style.height = N(e.dataset.h) + "%";
    if (e.dataset.w) e.style.width = N(e.dataset.w) + "%";
  });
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
    // Klicks in einer Auswahlliste oder einem Kalender schließen das Fenster darunter nicht. Der Pfad gilt auch, wenn das
    // Element beim Klick schon entfernt wurde.
    const path = e.composedPath();
    const inList = path.some((n) => n instanceof Element && n.classList.contains("lr-sel-pop"));
    if (!inList) D.querySelectorAll(".menu.open,.pop.open").forEach((x) => {
      if (!path.includes(x)) {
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
        if (isOpen) placePop(boxMenu);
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
        if (!r.ok) { if (r.status === 403) lrAlert(window.LR_TR ? LR_TR("Sitzung abgelaufen – bitte Seite neu laden.", "Session expired – please reload the page.") : "Sitzung abgelaufen – bitte Seite neu laden."); return; }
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
      const img = n.firstElementChild;
      if (img && img.tagName === "IMG") {
        const src = img.getAttribute("src") || "";
        if (!src.startsWith("/static/logos/") || src.includes("..")) return "";
        const w = Math.max(8, Math.min(128, parseInt(img.getAttribute("width") || "18", 10) || 18));
        const h = Math.max(8, Math.min(128, parseInt(img.getAttribute("height") || String(w), 10) || w));
        return `<span class="${E(cls)}" aria-hidden="true"><img src="${E(src)}" alt="" width="${w}" height="${h}" loading="lazy" decoding="async"></span>`;
      }
      return `<span class="${E(cls)}" aria-hidden="true">${E((n.textContent || "").slice(0, 4))}</span>`;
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
      box.innerHTML = `<div class="grp">${window.LR_TR ? LR_TR("Modelle", "Models") : "Modelle"}</div>` + (items.length ? items.map((m, i) => `<a href="${E(mUrl(m.slug))}" class="${i === idx ? "on" : ""}">${safeLogo(m.logo)}<span class="grow"><span class="u-d-block u-fw-500 ell">${E(m.name)}</span><span class="xs mut mono">${E(m.slug)}</span></span><span class="xs mut">${E(m.ctx)}</span></a>`).join("") : `<div class="empty">${window.LR_TR ? LR_TR("Kein Treffer", "No matches") : "Kein Treffer"}</div>`)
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
        ...models.map((m) => ({ href: mUrl(m.slug), title: m.name, sub: m.slug, logo: m.logo || "" })),
        ...pages.map(([label, href]) => ({ href, title: label, sub: window.LR_TR ? LR_TR("Seite", "Page") : "Seite", logo: "" })),
      ];
      cIdx = 0;
      if (!cItems.length) { cmdkList.innerHTML = `<div class="cmdk-empty">${window.LR_TR ? LR_TR("Keine Treffer", "No matches") : "Keine Treffer"}</div>`; return; }
      const grp = (label) => `<div class="cmdk-grp">${label}</div>`;
      let html = "";
      if (models.length) html += grp(window.LR_TR ? LR_TR("Modelle", "Models") : "Modelle") + models.map((m, i) => `<a href="${E(mUrl(m.slug))}" data-i="${i}" class="${i === cIdx ? "on" : ""}">${safeLogo(m.logo)}<span class="grow"><span class="u-d-block u-fw-500 ell">${E(m.name)}</span><span class="xs mut mono">${E(m.slug)}</span></span><span class="xs mut">${E(m.ctx)}</span></a>`).join("");
      if (pages.length) html += grp(window.LR_TR ? LR_TR("Seiten", "Pages") : "Seiten") + pages.map(([label, href], j) => { const i = models.length + j; return `<a href="${href}" data-i="${i}" class="${i === cIdx ? "on" : ""}"><span class="u-fw-500 grow">${E(label)}</span><span class="xs mut">${window.LR_TR ? LR_TR("Seite", "Page") : "Seite"}</span></a>`; }).join("");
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
    const isMob = () => innerWidth <= 980;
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
  // Rückfrage bzw. Hinweis im eigenen Dialog. Ergebnis: true = bestätigt.
  let asks = 0;
  const ask = (msg, opt = {}) => new Promise((done) => {
    const t = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
    const d = D.createElement("dialog"); d.className = "dlg dlg-w-sm"; d.setAttribute("role", "alertdialog");
    const p = D.createElement("p"); p.className = "dlg-msg"; p.id = "lr-ask-" + ++asks; p.textContent = msg; d.setAttribute("aria-labelledby", p.id);
    const end = (v) => { d.close(); d.remove(); done(v); };
    const row = D.createElement("div"); row.className = "row gap-8 dlg-act";
    const mk = (cls, txt, v) => { const b = D.createElement("button"); b.type = "button"; b.className = cls; b.textContent = txt; b.addEventListener("click", () => end(v)); return b; };
    const ok = mk("btn " + (opt.danger ? "danger" : "pri"), opt.info ? "OK" : (opt.ok || t("Bestätigen", "Confirm")), true);
    if (!opt.info) row.append(mk("btn", t("Abbrechen", "Cancel"), false));
    row.append(ok); d.append(p, row); D.body.appendChild(d);
    d.addEventListener("cancel", (e) => { e.preventDefault(); end(false); });
    d.showModal(); (opt.danger && row.firstChild !== ok ? row.firstChild : ok).focus();
  });
  window.lrConfirm = (msg, opt) => ask(msg, opt);
  window.lrAlert = (msg) => ask(msg, { info: true });

  window.lrTip = (ev, html) => { const t = tip(); if (!html) { t.style.display = "none"; return; } t.innerHTML = html; lrPaint(t); t.style.display = "block";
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
      const rows = series.filter((s) => s.points[i] != null).sort((a, b) => b.points[i] - a.points[i]).map((s) => `<div><span class="dot" data-bg="${C(s.color)}"></span><span>${E(s.name)}</span><span>${E((opt.fmt || lrFmt.short)(s.points[i]))}</span></div>`).join("");
      lrTip(ev, `<div class="h">${E(labels[i])}</div>${rows || `<span class="mut">${window.LR_TR ? LR_TR("keine Daten", "no data") : "keine Daten"}</span>`}`);
    };
    hit.onmouseleave = () => { hov.setAttribute("opacity", "0"); lrTip(null, null); };
  };

  // gestapelte Balken: labels=[..], series=[{name,color,values:[..]}]
  window.lrStack = (el, labels, series, opt = {}) => {
    const n = labels.length, tot = labels.map((_, i) => series.reduce((a, s) => a + (s.values[i] || 0), 0)), mx = Math.max(0, ...tot) || 1;   // nicht auf ≥ 1 klemmen – sonst sind Tage mit < 1 $ unsichtbar
    el.classList.toggle("empty", !tot.some(Boolean));
    el.innerHTML = labels.map((l, i) => `<div data-i="${i}" data-h="${N(tot[i] ? Math.max(2, (tot[i] / mx) * 100) : 1.2)}">${series.map((s) => s.values[i] ? `<i data-h="${N((s.values[i] / tot[i]) * 100)}" data-bg="${C(s.color)}"></i>` : "").join("")}</div>`).join("");
    lrPaint(el);
    el.querySelectorAll("[data-i]").forEach((b) => {
      b.onmousemove = (ev) => { const i = +b.dataset.i; const rows = series.filter((s) => s.values[i]).sort((a, c) => c.values[i] - a.values[i]).slice(0, 10).map((s) => `<div><span class="dot" data-bg="${C(s.color)}"></span><span>${E(s.name)}</span><span>${E((opt.fmt || lrFmt.short)(s.values[i]))}</span></div>`).join("");
        lrTip(ev, `<div class="h">${E(labels[i])} · ${E((opt.fmt || lrFmt.short)(tot[i]))}</div>${rows || `<span class="mut">${window.LR_TR ? LR_TR("nichts", "nothing") : "nichts"}</span>`}`); };
      b.onmouseleave = () => lrTip(null, null);
    });
  };

  // ---- Fixed-Positioning + Auto-Flip für .pop > .popbox (kein Abschneiden in .tbl-card) ----
  // Setzt eine position:fixed-Box und gleicht aus, falls ein Vorfahre (transform, filter) das Bezugssystem verschiebt.
  const pinTo = (box, left, top) => {
    box.style.left = `${Math.round(left)}px`; box.style.top = `${Math.round(top)}px`;
    const r = box.getBoundingClientRect(), dx = Math.round(left - r.left), dy = Math.round(top - r.top);
    if (dx || dy) { box.style.left = `${Math.round(left) + dx}px`; box.style.top = `${Math.round(top) + dy}px`; }
  };
  // Unter dem Auslöser, bei Platzmangel darüber.
  const flipTop = (r, h, gap) => {
    const vh = W.innerHeight;
    return Math.max(8, r.bottom + gap + h > vh - 8 && r.top - h - gap > 8 ? r.top - h - gap : Math.min(r.bottom + gap, vh - h - 8));
  };
  // Der Chat positioniert sein Einstellungsfeld selbst (eigene Regel für kleine Bildschirme).
  const placePop = (pop) => {
    const box = pop.querySelector(":scope > .popbox"), trig = pop.querySelector(":scope > [data-menu]");
    if (!box || !trig || pop.closest(".chatbar")) return;
    box.classList.add("lr-fixed");
    const r = trig.getBoundingClientRect(), bw = box.offsetWidth;
    pinTo(box, Math.max(8, Math.min(r.right - bw, W.innerWidth - bw - 8)), flipTop(r, box.offsetHeight, 6));
  };

  // ---- Stellwerk Multi-Select-Enhancer (für <select multiple>) ----
  // Suchfelder gehören nicht zum Formular: Enter darf nicht absenden, Tippen das Formular nicht als geändert markieren.
  const filterInput = (cls, ph) => {
    const q = D.createElement("input");
    q.type = "search"; q.className = cls; q.placeholder = ph; q.setAttribute("aria-label", ph); q.autocomplete = "off";
    ["input", "change"].forEach((t) => q.addEventListener(t, (e) => e.stopPropagation()));
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") e.preventDefault(); });
    return q;
  };
  const TX = (de, en) => (W.LR_TR ? W.LR_TR(de, en) : de);
  const txtOf = (o) => (o.textContent || o.value).trim();
  const enhanceMultiSelect = (sel) => {
    if (sel.dataset.lrEnhanced || sel.dataset.native != null) return;
    sel.dataset.lrEnhanced = "1";
    sel.hidden = true;
    const wrap = D.createElement("div"); wrap.className = "lr-msel"; wrap.setAttribute("role", "group");
    if (sel.labels && sel.labels[0]) wrap.setAttribute("aria-label", sel.labels[0].textContent.trim());
    const opts = Array.from(sel.options);
    const list = D.createElement("div"); list.className = "lr-msel-list";
    const items = opts.map((o) => {
      const lab = D.createElement("label"); lab.className = "lr-msel-item";
      const cb = D.createElement("input"); cb.type = "checkbox"; cb.checked = o.selected; cb.disabled = o.disabled || sel.disabled;
      cb.addEventListener("change", (e) => { e.stopPropagation(); o.selected = cb.checked; sel.dispatchEvent(new Event("change", { bubbles: true })); });
      const sp = D.createElement("span"); sp.textContent = txtOf(o);
      lab.append(cb, sp); list.appendChild(lab);
      return { lab, cb, o, txt: txtOf(o).toLowerCase() };
    });
    if (opts.length >= 6) {
      const q = filterInput("lr-msel-q", TX("Filtern …", "Filter …"));
      q.addEventListener("input", () => {
        const v = q.value.trim().toLowerCase();
        items.forEach((it) => { it.lab.hidden = !!v && !it.txt.includes(v); });
      });
      wrap.appendChild(q);
    }
    wrap.appendChild(list);
    sel.insertAdjacentElement("afterend", wrap);
    if (sel.form) sel.form.addEventListener("reset", () => setTimeout(() => items.forEach((it) => { it.cb.checked = it.o.selected; })));
  };

  // ---- Eigene Auswahlliste für alle nativen <select> ----
  // Das native <select> bleibt im DOM und behält Name, Wert und Events; der Button zeigt nur seinen Zustand.
  let openSel = null;   // { btn, close, place } der offenen Liste
  const enhanceSelect = (sel) => {
    if (sel.dataset.lrEnhanced || sel.dataset.native != null || sel.multiple || sel.size > 1) return;
    sel.dataset.lrEnhanced = "1";
    const wrap = D.createElement("div"); wrap.className = "lr-sel";
    const btn = D.createElement("button"); btn.type = "button"; btn.className = "lr-sel-btn";
    // Breite und Abstand der Vorlage gelten für die Hülle, Klassen und Innenabstand für den Button.
    [...sel.classList].forEach((c) => { if (/^u-(w|minw|maxw|flex|m|m[tblr])-/.test(c)) { sel.classList.remove(c); wrap.classList.add(c); } });
    if (sel.classList.contains("na-pill-in")) btn.classList.add("na-pill-in");
    if (wrap.classList.contains("u-w-auto") || sel.classList.contains("na-pill-in")) wrap.classList.add("lr-auto");
    if (sel.classList.contains("grow")) wrap.classList.add("grow");
    sel.parentNode.insertBefore(wrap, sel);
    sel.classList.add("lr-sel-native"); sel.tabIndex = -1;
    btn.setAttribute("aria-haspopup", "listbox"); btn.setAttribute("aria-expanded", "false");
    const lbl = D.createElement("span"); lbl.className = "lr-sel-lbl";
    btn.appendChild(lbl); wrap.append(sel, btn);
    const name = sel.getAttribute("aria-label") || (sel.labels && sel.labels[0] ? sel.labels[0].textContent.trim() : "");

    const sync = () => {
      const o = sel.options[sel.selectedIndex];
      lbl.textContent = o ? txtOf(o) : "";
      btn.disabled = sel.disabled;
      if (sel.validity.valid) wrap.classList.remove("bad");
      if (name) btn.setAttribute("aria-label", `${name}: ${lbl.textContent}`);
    };
    sync();
    sel.addEventListener("change", sync);
    // Optionen, die Skripte später austauschen, sowie disabled …
    new MutationObserver(() => { sync(); if (openSel && openSel.btn === btn) openSel.close(); })
      .observe(sel, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["disabled", "selected"] });
    // … und `select.value = x` aus Skripten: das löst weder ein Event noch eine Mutation aus.
    ["value", "selectedIndex"].forEach((p) => {
      const d = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, p);
      Object.defineProperty(sel, p, { configurable: true, get() { return d.get.call(this); }, set(v) { d.set.call(this, v); sync(); } });
    });
    if (sel.form) sel.form.addEventListener("reset", () => setTimeout(sync));
    // Klick aufs <label> fokussiert das native Element → an den Button weiterreichen. Ausnahme: Fehlt eine Pflichtangabe,
    // hängt der Browser-Hinweis am nativen Element und verschwindet, sobald es den Fokus verliert.
    sel.addEventListener("invalid", () => wrap.classList.add("bad"));
    sel.addEventListener("focus", () => { if (!wrap.classList.contains("bad")) btn.focus(); });
    sel.addEventListener("keydown", (e) => {
      if (["Enter", " ", "ArrowDown", "ArrowUp"].includes(e.key)) { e.preventDefault(); btn.focus(); open(); }
    });

    const pick = (i) => {
      const changed = i !== sel.selectedIndex;
      if (openSel) openSel.close();
      btn.focus();
      if (!changed) return;
      sel.selectedIndex = i;
      // Wie nativ: erst input, dann change. Autosubmit hängt in pages.js an change.
      ["input", "change"].forEach((t) => sel.dispatchEvent(new Event(t, { bubbles: true })));
    };
    const open = () => {
      if (openSel) openSel.close();
      const pop = D.createElement("div"); pop.className = "lr-sel-pop"; pop.setAttribute("role", "listbox");
      if (name) pop.setAttribute("aria-label", name);
      const opts = Array.from(sel.options);
      let q = null, grp = null, hi = sel.selectedIndex;
      if (opts.length >= 8) { q = filterInput("lr-sel-q", TX("Suchen …", "Search …")); pop.appendChild(q); }
      const items = opts.map((o, i) => {
        const g = o.parentNode.tagName === "OPTGROUP" ? o.parentNode : null;
        if (g && g !== grp) { const h = D.createElement("div"); h.className = "lr-sel-grp"; h.textContent = g.label; pop.appendChild(h); }
        grp = g;
        const b = D.createElement("button"); b.type = "button"; b.className = "lr-sel-opt"; b.tabIndex = -1;
        b.setAttribute("role", "option"); b.setAttribute("aria-selected", String(i === sel.selectedIndex));
        b.textContent = txtOf(o); b.disabled = o.disabled || !!(g && g.disabled); b.hidden = o.hidden;
        if (i === sel.selectedIndex) b.classList.add("on");
        b.addEventListener("click", () => pick(i));
        pop.appendChild(b);
        return { b, o, txt: txtOf(o).toLowerCase() };
      });
      const usable = (x) => x && !x.b.hidden && !x.b.disabled;
      const paint = (scroll) => items.forEach((x, i) => {
        x.b.classList.toggle("hi", i === hi && usable(x));
        if (scroll && i === hi) x.b.scrollIntoView({ block: "nearest" });
      });
      const move = (from, step) => { for (let k = from; k >= 0 && k < items.length; k += step) if (usable(items[k])) { hi = k; break; } paint(true); };
      // Offene <dialog> liegen im Top-Layer über allem in <body> – die Liste muss in denselben Dialog.
      (sel.closest("dialog") || D.body).appendChild(pop);
      const place = () => {
        const r = btn.getBoundingClientRect();
        if (!btn.isConnected || !r.width || r.bottom < 0 || r.top > W.innerHeight) return close();
        pop.style.minWidth = `${Math.max(160, Math.round(r.width))}px`;
        pinTo(pop, Math.max(8, Math.min(r.left, W.innerWidth - pop.offsetWidth - 8)), flipTop(r, pop.offsetHeight, 4));
      };
      const onOut = (e) => { if (!pop.contains(e.target) && !btn.contains(e.target)) close(); };
      const onKey = (e) => {
        const act = {
          Escape: () => { close(); btn.focus(); },
          ArrowDown: () => move(hi + 1, 1), ArrowUp: () => move(hi - 1, -1),
          Enter: () => { if (usable(items[hi])) pick(hi); },
        };
        if (!q) Object.assign(act, { Home: () => move(0, 1), End: () => move(items.length - 1, -1), " ": act.Enter });
        if (e.key === "Tab") return close();
        if (act[e.key]) { e.preventDefault(); e.stopPropagation(); act[e.key](); return; }
        if (!q && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {   // Anfangsbuchstabe wie beim nativen Select
          const c = e.key.toLowerCase(), n = items.length;
          for (let k = 1; k <= n; k++) { const j = (hi + k + n) % n; if (usable(items[j]) && items[j].txt.startsWith(c)) { hi = j; paint(true); break; } }
        }
      };
      const close = () => {
        pop.remove();
        btn.setAttribute("aria-expanded", "false");
        D.removeEventListener("mousedown", onOut);
        D.removeEventListener("keydown", onKey, true);
        if (openSel && openSel.btn === btn) openSel = null;
      };
      if (q) q.addEventListener("input", () => {
        const v = q.value.trim().toLowerCase();
        items.forEach((x) => { x.b.hidden = x.o.hidden || (!!v && !x.txt.includes(v)); });
        pop.querySelectorAll(".lr-sel-grp").forEach((h) => { h.hidden = !!v; });
        hi = items.findIndex(usable);
        paint(true);
      });
      D.addEventListener("mousedown", onOut);
      D.addEventListener("keydown", onKey, true);
      openSel = { btn, pop, close, place };
      btn.setAttribute("aria-expanded", "true");
      place();
      paint(true);
      if (q) q.focus({ preventScroll: true });
    };
    btn.addEventListener("click", () => { if (openSel && openSel.btn === btn) openSel.close(); else open(); });
    btn.addEventListener("keydown", (e) => {
      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !(openSel && openSel.btn === btn)) { e.preventDefault(); open(); }
    });
  };

  // ---- Vorschläge aus <datalist> in der eigenen Liste. `data-multi`: mehrere Werte, durch Komma getrennt. ----
  const enhanceCombo = (inp) => {
    const src = D.getElementById(inp.getAttribute("list") || "");
    if (!src || inp.dataset.lrEnhanced) return;
    inp.dataset.lrEnhanced = "1"; inp.removeAttribute("list"); inp.autocomplete = "off";
    inp.setAttribute("role", "combobox"); inp.setAttribute("aria-expanded", "false"); inp.setAttribute("aria-autocomplete", "list");
    const all = Array.from(src.options, (o) => o.value), multi = inp.dataset.multi != null;
    let me = null, hi = -1;
    const part = () => (multi ? inp.value.slice(inp.value.lastIndexOf(",") + 1) : inp.value).trim().toLowerCase();
    const close = () => { if (me && openSel === me) openSel = null; if (me) me.pop.remove(); me = null; hi = -1; inp.setAttribute("aria-expanded", "false"); };
    const pick = (v) => {
      const cut = multi ? inp.value.lastIndexOf(",") + 1 : 0;
      inp.value = (cut ? inp.value.slice(0, cut) + " " : "") + v;
      ["input", "change"].forEach((t) => inp.dispatchEvent(new Event(t, { bubbles: true })));
      close(); inp.focus();
    };
    const show = () => {
      const q = part(), hits = all.filter((v) => v.toLowerCase().includes(q) && v.toLowerCase() !== q).slice(0, 50);
      if (!hits.length) return close();
      if (!me) {
        if (openSel) openSel.close();
        const pop = D.createElement("div"); pop.className = "lr-sel-pop"; pop.setAttribute("role", "listbox");
        pop.addEventListener("mousedown", (e) => e.preventDefault()); // auch an der Bildlaufleiste bleibt der Fokus im Feld
        (inp.closest("dialog") || D.body).appendChild(pop);
        me = openSel = { btn: inp, pop, close, place: () => {
          const r = inp.getBoundingClientRect();
          if (!inp.isConnected || !r.width || r.bottom < 0 || r.top > W.innerHeight) return close();
          pop.style.minWidth = `${Math.round(r.width)}px`;
          pinTo(pop, Math.max(8, Math.min(r.left, W.innerWidth - pop.offsetWidth - 8)), flipTop(r, pop.offsetHeight, 4));
        } };
        inp.setAttribute("aria-expanded", "true");
      }
      hi = -1;
      me.pop.replaceChildren(...hits.map((v) => {
        const b = D.createElement("button"); b.type = "button"; b.className = "lr-sel-opt"; b.tabIndex = -1; b.setAttribute("role", "option"); b.textContent = v;
        b.addEventListener("mousedown", () => pick(v));
        return b;
      }));
      me.place();
    };
    inp.addEventListener("input", (e) => { if (e.isTrusted) show(); });
    inp.addEventListener("click", show);
    inp.addEventListener("blur", close);
    inp.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" && !me) { e.preventDefault(); return show(); }
      if (!me) return;
      const o = me.pop.children;
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault(); hi = (hi + (e.key === "ArrowDown" ? 1 : -1) + o.length) % o.length;
        Array.from(o).forEach((b, i) => b.classList.toggle("hi", i === hi)); o[hi].scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" && hi >= 0) { e.preventDefault(); pick(o[hi].textContent); }
    });
  };

  // ---- Datumsfelder: Das native Feld behält Name, Wert und Prüfung, Anzeige und Kalender sind überall gleich. ----
  const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const parseIso = (v) => { const m = /^(\d{4})-(\d\d)-(\d\d)$/.exec(v || ""); return m ? new Date(+m[1], +m[2] - 1, +m[3]) : null; };
  const enhanceDate = (inp) => {
    if (inp.dataset.lrEnhanced) return;
    inp.dataset.lrEnhanced = "1";
    const loc = D.documentElement.lang === "en" ? "en-GB" : "de-DE", fmt = (d, o) => d.toLocaleDateString(loc, o);
    const wrap = D.createElement("div"); wrap.className = "lr-date";
    const btn = D.createElement("button"); btn.type = "button"; btn.className = "lr-sel-btn"; btn.setAttribute("aria-haspopup", "dialog"); btn.setAttribute("aria-expanded", "false");
    if (inp.classList.contains("na-pill-in")) { btn.classList.add("na-pill-in"); wrap.classList.add("lr-auto"); }
    const lbl = D.createElement("span"); lbl.className = "lr-sel-lbl"; btn.appendChild(lbl);
    const name = inp.getAttribute("aria-label") || (inp.labels && inp.labels[0] ? inp.labels[0].textContent.trim() : "");
    inp.parentNode.insertBefore(wrap, inp); wrap.append(inp, btn); inp.classList.add("lr-sel-native"); inp.tabIndex = -1;
    const sync = () => {
      const d = parseIso(inp.value);
      lbl.textContent = d ? fmt(d, { day: "2-digit", month: "2-digit", year: "numeric" }) : (name || TX("Datum wählen", "Pick a date"));
      lbl.classList.toggle("mut", !d); wrap.hidden = inp.hidden; btn.disabled = inp.disabled;
      if (inp.validity.valid) wrap.classList.remove("bad");
      btn.setAttribute("aria-label", name && d ? `${name}: ${lbl.textContent}` : lbl.textContent);
    };
    const nat = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    Object.defineProperty(inp, "value", { configurable: true, get() { return nat.get.call(this); }, set(v) { nat.set.call(this, v); sync(); } });
    new MutationObserver(sync).observe(inp, { attributes: true, attributeFilter: ["hidden", "disabled", "min", "max", "required"] });
    inp.addEventListener("change", sync); inp.addEventListener("focus", () => { if (!wrap.classList.contains("bad")) btn.focus(); });
    inp.addEventListener("invalid", () => wrap.classList.add("bad"));
    if (inp.form) inp.form.addEventListener("reset", () => setTimeout(sync));
    sync();
    const set = (v) => { inp.value = v; ["input", "change"].forEach((t) => inp.dispatchEvent(new Event(t, { bubbles: true }))); if (openSel) openSel.close(); btn.focus(); };
    const open = () => {
      if (openSel) openSel.close();
      const ok = (v) => (!inp.min || v >= inp.min) && (!inp.max || v <= inp.max);
      const clamp = (d) => { const v = iso(d); return (inp.min && v < inp.min && parseIso(inp.min)) || (inp.max && v > inp.max && parseIso(inp.max)) || d; };
      let cur = clamp(parseIso(inp.value) || new Date());
      const pop = D.createElement("div"); pop.className = "lr-sel-pop lr-cal"; pop.setAttribute("role", "dialog"); pop.setAttribute("aria-label", name || TX("Datum", "Date")); pop.tabIndex = -1;
      const mk = (cls, txt, on, aria) => { const b = D.createElement("button"); b.type = "button"; b.className = cls; b.textContent = txt; if (aria) b.setAttribute("aria-label", aria); b.addEventListener("click", on); return b; };
      const go = (days, months) => {
        const n = new Date(cur);
        if (months) { n.setDate(1); n.setMonth(n.getMonth() + months); n.setDate(Math.min(cur.getDate(), new Date(n.getFullYear(), n.getMonth() + 1, 0).getDate())); } else n.setDate(n.getDate() + days);
        cur = months ? n : clamp(n); draw(true);
      };
      const draw = (focus) => {
        const head = D.createElement("div"); head.className = "lr-cal-h";
        const t = D.createElement("b"); t.textContent = fmt(cur, { month: "long", year: "numeric" }); t.setAttribute("aria-live", "polite");
        head.append(mk("btn ghost icon sm", "‹", () => go(0, -1), TX("Voriger Monat", "Previous month")), t, mk("btn ghost icon sm", "›", () => go(0, 1), TX("Nächster Monat", "Next month")));
        const grid = D.createElement("div"); grid.className = "lr-cal-g";
        for (let i = 0; i < 7; i++) { const w = D.createElement("span"); w.textContent = fmt(new Date(2024, 0, 1 + i), { weekday: "short" }).slice(0, 2); grid.appendChild(w); }
        const first = new Date(cur.getFullYear(), cur.getMonth(), 1), last = new Date(cur.getFullYear(), cur.getMonth() + 1, 0).getDate(), today = iso(new Date());
        // Ist der Tag gesperrt, den nächstgelegenen wählbaren des Monats nehmen
        const near = clamp(cur); if (near.getMonth() === cur.getMonth() && near.getFullYear() === cur.getFullYear()) cur = near;
        for (let d = 1; d <= last; d++) {
          const day = new Date(cur.getFullYear(), cur.getMonth(), d), v = iso(day);
          const b = mk("lr-cal-d", String(d), () => set(v), fmt(day, { weekday: "long", day: "numeric", month: "long", year: "numeric" }));
          if (d === 1) b.classList.add("c" + ((first.getDay() + 6) % 7 + 1));
          b.classList.toggle("on", v === inp.value); b.classList.toggle("now", v === today); b.disabled = !ok(v); b.tabIndex = d === cur.getDate() && !b.disabled ? 0 : -1;
          grid.appendChild(b);
        }
        const foot = D.createElement("div"); foot.className = "lr-cal-f";
        const now = mk("btn ghost sm", TX("Heute", "Today"), () => set(today)); now.disabled = !ok(today); foot.append(now);
        if (!inp.required) foot.append(mk("btn ghost sm", TX("Leeren", "Clear"), () => set("")));
        pop.replaceChildren(head, grid, foot);
        if (focus) { const f = pop.querySelector('.lr-cal-d[tabindex="0"]'); (f || pop).focus({ preventScroll: true }); }
      };
      const place = () => {
        const r = btn.getBoundingClientRect();
        if (!btn.isConnected || !r.width || r.bottom < 0 || r.top > W.innerHeight) return close();
        pinTo(pop, Math.max(8, Math.min(r.left, W.innerWidth - pop.offsetWidth - 8)), flipTop(r, pop.offsetHeight, 4));
      };
      const onOut = (e) => { if (!pop.contains(e.target) && !btn.contains(e.target) && e.target.isConnected) close(); };
      const close = () => { pop.remove(); btn.setAttribute("aria-expanded", "false"); D.removeEventListener("mousedown", onOut); if (openSel && openSel.btn === btn) openSel = null; };
      pop.addEventListener("keydown", (e) => {
        const act = { ArrowLeft: [-1], ArrowRight: [1], ArrowUp: [-7], ArrowDown: [7], PageUp: [0, -1], PageDown: [0, 1] }[e.key];
        if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); btn.focus(); }
        else if (act) { e.preventDefault(); go(...act); }
      });
      pop.addEventListener("focusout", (e) => { if (e.relatedTarget && !pop.contains(e.relatedTarget) && e.relatedTarget !== btn) close(); });
      (inp.closest("dialog") || D.body).appendChild(pop); D.addEventListener("mousedown", onOut);
      openSel = { btn, pop, close, place }; btn.setAttribute("aria-expanded", "true"); draw(false); place(); draw(true);
    };
    btn.addEventListener("click", () => { if (openSel && openSel.btn === btn) openSel.close(); else open(); });
  };

  // Offene Listen und Menüs folgen ihrem Auslöser.
  const follow = (e) => {
    const t = e.target;
    if (openSel && !(t instanceof Node && openSel.pop.contains(t))) openSel.place();
    D.querySelectorAll(".pop.open").forEach((p) => { if (!(t instanceof Node && t !== D && p.contains(t))) placePop(p); });
  };
  W.addEventListener("resize", follow);
  W.addEventListener("scroll", follow, { capture: true, passive: true });

  // Auch für nachgeladene Bereiche (Live-Austausch in pages.js).
  W.lrEnhanceSelects = (root = D) => {
    root.querySelectorAll("select[multiple]").forEach(enhanceMultiSelect);
    root.querySelectorAll("select").forEach(enhanceSelect);
    root.querySelectorAll("input[list]").forEach(enhanceCombo);
    root.querySelectorAll('input[type="date"]').forEach(enhanceDate);
  };
  W.lrEnhanceSelects();
})();
