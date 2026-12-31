(() => {
'use strict';
// ---- Grundlagen ----
const $ = (id) => document.getElementById(id);
const CD = JSON.parse($('chat-data').textContent || '{}');
const T = (de, en) => (window.LR_TR ? window.LR_TR(de, en) : de);
const IC = CD.icons || {};
const MODELS = (CD.models || []).map((x) => x.slug);
const INFO = Object.fromEntries((CD.models || []).map((x) => [x.slug, x]));
const MAX_MODELS = 4, MAX_IMG = 4, MAX_IMG_INPUT = 25e6, IMG_SIDE = 2048, IMG_KEEP = 1.5e6, MAX_IMG_URL = 8e6, MAX_ROOMS = 200;
const ORDER = ['minimal', 'low', 'medium', 'high', 'xhigh', 'max'];
const TIER_ORDER = ['flex', 'fast', 'ultrafast'];
const ENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
const esc = (s) => String(s ?? '').replace(/[&<>"'`]/g, (c) => ENT[c]);
const usd = (v) => (window.lrFmt ? lrFmt.usd(v) : '$' + (+v).toFixed(5));
const int = (v) => (window.lrFmt ? lrFmt.int(v) : String(Math.round(v || 0)));
const isMac = /Mac|iPhone|iPad|iPod/i.test((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent);
const MOD = isMac ? '⌘' : T('Strg', 'Ctrl');
const S = window.LRS; // Studio-Kern (studio.js): Medien-Aufträge, Eingaben, Dateien
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const num = (v) => (typeof v === 'number' && isFinite(v) ? v : null);

// ---- Speicher: je Nutzer, nur dieser Browser; Inhalt gilt als unvertrauenswürdig ----
const KEY = 'lr-chat:' + (CD.uid || 0), KEY_CUR = KEY + ':cur';
function readStore() {
  let raw = null;
  try {
    // Keine Legacy-Übernahme von 'lr-rooms' ohne Nutzerbindung (verhindert Cross-User-Leak im geteilten Browser).
    raw = localStorage.getItem(KEY);
  } catch { /* Speicher gesperrt */ }
  let arr; try { arr = JSON.parse(raw || '[]'); } catch { arr = []; }
  return (Array.isArray(arr) ? arr : []).map(sanitizeRoom).filter(Boolean);
}
const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : typeof v === 'number' && isFinite(v) ? String(v) : '');
const SLUG_RE = /^[\w.:@+~-]+(?:\/[\w.:@+~-]+)+$/, MAX_COLS_KEPT = 12;
const names = (a, n) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string' && /^[\w.-]{1,64}$/.test(x)).slice(0, n) : []);
const vars = (o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.fromEntries(Object.entries(o).filter(([k, v]) => /^[\w-]{1,64}$/.test(k) && typeof v === 'string').slice(0, 30).map(([k, v]) => [k, v.slice(0, 4000)])) : {});
const ID = (p) => new RegExp('^' + p + '_[\\w-]{4,80}$');
const JOB = ID('gen'), ATT = ID('att'), RUN = ID('run'), APPR = /^[\w-]{4,80}$/;
const okUrl = (u) => typeof u === 'string' && /^\/api\/studio\/[\w./-]+$/.test(u) && !u.includes('..');
const MK = ['image', 'video', 'audio', '3d', 'speech'];
const jobsOf = (a) => (Array.isArray(a) ? a.filter((j) => j && (JOB.test(j.id) || typeof j.error === 'string') && MK.includes(j.kind)).slice(0, 8).map((j) => ({ id: JOB.test(j.id) ? j.id : '', kind: j.kind, model: str(j.model, 200), ...(num(j.est) != null ? { est: j.est } : {}), ...(num(j.cost) != null ? { cost: j.cost } : {}), ...(j.error ? { error: str(j.error, 500) } : {}) })) : []);
const mediaOf = (a) => (Array.isArray(a) ? a.filter((x) => x && MK.includes(x.kind) && okUrl(x.url)).slice(0, 8).map((x) => ({ kind: x.kind, url: x.url, ref: str(x.ref, 200) })) : []);
// Schritte einer Antwort mit Werkzeugen: Text und Aufrufe in ihrer Reihenfolge
const blocksOf = (a) => (Array.isArray(a) ? a.filter((b) => b && (b.t === 'text' || b.t === 'tool')).slice(0, 200).map((b) => (b.t === 'text' ? { t: 'text', text: str(b.text, 500000) }
  : { t: 'tool', id: str(b.id, 120), title: str(b.title, 200), server: str(b.server, 80), args: str(b.args, 4000), status: str(b.status, 24), msg: str(b.msg, 500), text: str(b.text, 4000), err: !!b.err, ...(num(b.est) != null ? { est: b.est } : {}), ...(num(b.cost) != null ? { cost: b.cost } : {}), ...(typeof b.appr === 'string' && APPR.test(b.appr) ? { appr: b.appr } : {}), ...(typeof b.login === 'string' && /^\/[\w?=&%./-]*$/.test(b.login) && !b.login.startsWith('//') ? { login: b.login } : {}), jobs: jobsOf(b.jobs), media: mediaOf(b.media) })) : []);
function sanitizeRoom(r) {
  if (!r || typeof r !== 'object' || typeof r.id !== 'string' || !r.id) return null;
  const title = str(r.title, 120);
  const room = {
    id: r.id.slice(0, 40), title: title === 'Neuer Chat' || title === 'New chat' ? '' : title,
    created: num(r.created) || Date.now(), updated: num(r.updated) || num(r.created) || Date.now(),
    models: [...new Set((Array.isArray(r.models) ? r.models : []).filter((m) => typeof m === 'string' && INFO[m]))].slice(0, MAX_MODELS),
    msgs: {}, system: str(r.system, 20000), temperature: str(r.temperature, 8), max_tokens: str(r.max_tokens, 9),
    reasoning: str(r.reasoning, 12), tier: str(r.tier, 12), turn: 0, max_usd: str(r.max_usd, 8),
    tools: names(r.tools, 40), skill: str(r.skill, 80), skill_vars: vars(r.skill_vars), rev: Number.isInteger(r.rev) ? r.rev : 0,
  };
  const src = r.msgs && typeof r.msgs === 'object' ? r.msgs : {};
  // Nur Spalten mit plausibler Modell-ID behalten (Müll/Fremdschlüssel fliegen raus); aktive Modelle zuerst, Rest gedeckelt
  const cols = Object.entries(src)
    .filter(([m, a]) => typeof m === 'string' && m.length <= 200 && (INFO[m] || SLUG_RE.test(m)) && Array.isArray(a) && a.length)
    .sort(([a], [b]) => (room.models.includes(b) ? 1 : 0) - (room.models.includes(a) ? 1 : 0))
    .slice(0, MAX_COLS_KEPT);
  // Altbestand ohne Turn-IDs: Spalten am Ende ausrichten (kürzere Spalte = später zugeschaltetes Modell)
  const users = (a) => a.filter((x) => x && x.role === 'user').length;
  const maxU = Math.max(0, ...cols.map(([, a]) => users(a)));
  let maxT = -1;
  for (const [m, a] of cols) {
    let k = maxU - users(a) - 1; const out = [];
    for (const x of a) {
      if (!x || typeof x !== 'object' || (x.role !== 'user' && x.role !== 'assistant')) continue;
      if (x.role === 'user') k = Number.isInteger(x.tid) ? x.tid : k + 1;
      const y = { role: x.role, content: str(x.content, 500000), tid: Number.isInteger(x.tid) ? x.tid : Math.max(0, k) };
      if (x.role === 'user') { const n = Array.isArray(x.images) ? x.images.length : +x.imgcount || 0; if (n) y.imgcount = Math.min(n, 16);
        const at = (Array.isArray(x.atts) ? x.atts : []).filter((a) => a && ATT.test(a.id)).slice(0, 10).map((a) => ({ id: a.id, kind: str(a.kind, 12), name: str(a.name, 200) })); if (at.length) y.atts = at; }
      else {
        const jb = jobsOf(x.jobs), bl = blocksOf(x.blocks); if (jb.length) y.jobs = jb; if (bl.length) y.blocks = bl;
        if (typeof x.run === 'string' && RUN.test(x.run)) { y.run = x.run; if (x.live) y.live = true; }
        if (typeof x.reasoning === 'string' && x.reasoning) y.reasoning = x.reasoning.slice(0, 500000);
        if (typeof x.error === 'string' && x.error) y.error = x.error.slice(0, 2000);
        if (x.err && !y.error) { y.error = y.content.replace(/^⚠\s*/, ''); y.content = ''; }
        if (x.aborted || (x.meta && x.meta.aborted) || x.streaming) y.aborted = true;
        if (typeof x.gen === 'string' && /^[\w-]{1,80}$/.test(x.gen)) y.gen = x.gen;
        if (x.meta && typeof x.meta === 'object' && !x.meta.aborted) {
          const mt = {}, M = x.meta;
          if (typeof M.prov === 'string') mt.prov = M.prov.slice(0, 80);
          if (typeof M.tier === 'string') mt.tier = M.tier.slice(0, 16);
          if (typeof M.fin === 'string') mt.fin = M.fin.slice(0, 24);
          for (const f of ['pt', 'ct', 'rt', 'tps', 'ttft', 'cost']) if (num(M[f]) != null) mt[f] = M[f];
          y.meta = mt;
        }
      }
      maxT = Math.max(maxT, y.tid); out.push(y);
    }
    room.msgs[m] = out;
  }
  room.turn = Math.max(maxT + 1, Number.isInteger(r.turn) ? r.turn : 0);
  return room;
}
function serialize(list) {
  return list.slice(0, MAX_ROOMS).map((r) => ({ ...r, msgs: Object.fromEntries(Object.entries(r.msgs).map(([m, a]) => [m, a.map((x) => {
    const y = { ...x }; delete y.thinkOpen; delete y._st;
    if (y.streaming) { delete y.streaming; if (y.run) y.live = true; else y.aborted = true; } // Läufe mit Werkzeugen gehen auf dem Server weiter
    if (y.images) { y.imgcount = y.images.length; delete y.images; }
    return y;
  })])) }));
}
let rooms = readStore(), curId = null, storeWarned = false;
try { curId = localStorage.getItem(KEY_CUR); } catch { /* egal */ }
const dirty = new Set(), gone = new Set();
const cur = () => rooms.find((r) => r.id === curId);
const touch = (r) => { r.updated = Date.now(); dirty.add(r.id); };
// Zusammenführen mit dem Stand anderer Tabs: lokal geänderte/laufende Räume gewinnen, sonst die neuere Fassung
function merge() {
  const stored = readStore(), local = new Map(rooms.map((r) => [r.id, r]));
  const keep = (id) => dirty.has(id) || busy.has(id);
  const out = [];
  for (const s of stored) {
    if (gone.has(s.id)) continue;
    const l = local.get(s.id);
    out.push(l && (keep(s.id) || l.updated >= s.updated) ? l : s); // neuere Fassung gewinnt; gleich alt → lokale (hat Bilder im Speicher)
  }
  for (const r of rooms) if (!out.some((x) => x.id === r.id) && !gone.has(r.id) && keep(r.id)) out.push(r);
  out.sort((a, b) => b.updated - a.updated);
  rooms = out;
}
function save() {
  merge();
  let data = serialize(rooms), ok = false;
  for (let a = 0; a < 8 && !ok; a++) {
    try { localStorage.setItem(KEY, JSON.stringify(data)); ok = true; }
    catch {
      data = a === 0 ? data.map((r, i) => (i < 3 ? r : { ...r, msgs: Object.fromEntries(Object.entries(r.msgs).map(([m, x]) => [m, x.map((y) => ({ ...y, reasoning: undefined }))])) }))
        : data.slice(0, Math.max(1, Math.floor(data.length * 0.7)));
      if (!storeWarned) { storeWarned = true; toast(T('Browser-Speicher voll – ältere Chats wurden gekürzt.', 'Browser storage full – older chats were trimmed.')); }
    }
  }
  try { localStorage.setItem(KEY_CUR, curId || ''); } catch { /* egal */ }
  for (const id of gone) syncLater(id);
  for (const id of [...dirty]) if (!busy.has(id)) { dirty.delete(id); syncLater(id); }
  gone.clear();
}
addEventListener('storage', (e) => {
  if (e.key !== KEY || editing || renaming) return;
  merge(); if (!cur()) curId = rooms[0] && rooms[0].id; if (!cur()) newRoom(); else drawAll();
});
addEventListener('pagehide', () => { try { save(); } catch { /* egal */ } });

// ---- Markdown: erst nur & < > " ' escapen, dann bekannte Muster; Code und Links per Platzhalter geschützt ----
const MENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escMd = (s) => String(s).replace(/[&<>"']/g, (c) => MENT[c]);
function safeHref(u) {
  const d = String(u).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  try { const x = new URL(d); return (x.protocol === 'http:' || x.protocol === 'https:') && x.host ? x.href : null; } catch { return null; }
}
const aTag = (h) => `<a href="${esc(h)}" target="_blank" rel="noopener noreferrer nofollow" class="link">`;
function emph(s) {
  return s
    .replace(/\*\*\*(?=\S)([^\n]*?\S)\*\*\*/g, '<b><i>$1</i></b>')
    .replace(/\*\*(?=\S)([^\n]*?\S)\*\*/g, '<b>$1</b>')
    .replace(/(^|[^\w])__(?=\S)([^\n]*?\S)__(?!\w)/g, '$1<b>$2</b>')
    .replace(/(^|[^\w*])\*(?=[^\s*])([^*\n]*?[^\s*])\*(?![\w*])/g, '$1<i>$2</i>')
    .replace(/(^|[^\w])_(?=[^\s_])([^_\n]*?[^\s_])_(?!\w)/g, '$1<i>$2</i>')
    .replace(/~~(?=\S)([^\n]*?\S)~~/g, '<s>$1</s>')
    .replace(/&lt;br\s*\/?&gt;/gi, '<br>');
}
function inline(s) {
  s = String(s ?? '').replace(/[\u0000\u0001]/g, '');
  const slots = [], put = (h) => '\u0000' + (slots.push(h) - 1) + '\u0001';
  s = s.replace(/(`+)(?!`)([\s\S]*?[^`])\1(?!`)/g, (_, b, c) => put(`<code>${c.replace(/^ (.+) $/, '$1')}</code>`));
  const url = '(https?:\\/\\/(?:(?!&(?:quot|#39|lt|gt);)[^\\s<()]|\\([^\\s<()]*\\))+)';
  s = s.replace(new RegExp('!\\[([^\\]\\n]*)\\]\\(\\s*' + url + '(?:\\s+&quot;[^\\n]*?&quot;)?\\s*\\)', 'g'), (m, t, u) => { const h = safeHref(u); return h ? put(aTag(h) + (emph(t) || esc(h)) + '</a>') : t; });
  s = s.replace(new RegExp('\\[([^\\]\\n]+)\\]\\(\\s*' + url + '(?:\\s+&quot;[^\\n]*?&quot;)?\\s*\\)', 'g'), (m, t, u) => { const h = safeHref(u); return h ? put(aTag(h) + emph(t) + '</a>') : m; });
  s = s.replace(/(^|[^\w/=@&#;-]|&quot;|&#39;)(https?:\/\/(?:(?!&(?:quot|#39|lt|gt);)[^\s<\u0000])+)/g, (m, p, u) => {
    let tail = '';
    while (/[.,;:!?'"*_~\]]$/.test(u) || (u.endsWith(')') && !u.includes('('))) { tail = u.slice(-1) + tail; u = u.slice(0, -1); }
    const h = safeHref(u); return h ? p + put(aTag(h) + u + '</a>') + tail : m;
  });
  s = emph(s);
  for (let pass = 0; pass < 3 && /\u0000\d+\u0001/.test(s); pass++) {
    const next = s.replace(/\u0000(\d+)\u0001/g, (m, i) => (slots[+i] !== undefined ? slots[+i] : m));
    if (next === s) break;
    s = next;
  }
  return s;
}
const LIST_RE = /^(\s*)([-*+]|(\d{1,9})[.)])(\s+)(.*)$/;
const FENCE_RE = /^(\s{0,3})(`{3,}|~{3,})\s*([\w+#.-]*)[^`]*$/;
const SEP_RE = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;
const isTable = (L, i) => i + 1 < L.length && L[i].includes('|') && SEP_RE.test(L[i + 1]) && L[i + 1].includes('-') && (L[i + 1].includes('|') || L[i].trim().startsWith('|'));
const isHr = (l) => /^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(l);
function startsBlock(L, i) {
  const l = L[i];
  if (FENCE_RE.test(l) || /^\s{0,3}#{1,6}\s/.test(l) || isHr(l) || /^\s{0,3}&gt;/.test(l) || isTable(L, i)) return true;
  const m = l.match(LIST_RE); return !!(m && m[5].trim() && (!m[3] || +m[3] === 1));
}
function safeLogo(raw) {
  if (!raw || typeof raw !== 'string') return '';
  try {
    const doc = new DOMParser().parseFromString(raw, 'text/html');
    const n = doc.body.firstElementChild;
    if (!n || n.tagName !== 'SPAN') return '';
    const cls = (n.getAttribute('class') || '').replace(/[^\w\s-]/g, '');
    const img = n.firstElementChild;
    if (img && img.tagName === 'IMG') {
      const src = img.getAttribute('src') || '';
      if (!src.startsWith('/static/logos/') || src.includes('..')) return '';
      const w = Math.max(8, Math.min(128, parseInt(img.getAttribute('width') || '18', 10) || 18));
      const h = Math.max(8, Math.min(128, parseInt(img.getAttribute('height') || String(w), 10) || w));
      return `<span class="${esc(cls)}" aria-hidden="true"><img src="${esc(src)}" alt="" width="${w}" height="${h}" loading="lazy" decoding="async"></span>`;
    }
    return `<span class="${esc(cls)}" aria-hidden="true">${esc((n.textContent || '').slice(0, 4))}</span>`;
  } catch { return ''; }
}
const PREV = { html: 'html', svg: 'svg', mermaid: 'mermaid' };
function codeBlock(lang, code) {
  const safeLang = esc(lang || 'code');
  const clsLang = (lang || '').toLowerCase().replace(/\+\+/g, 'pp').replace(/#/g, 'sharp').replace(/[^a-z0-9_-]/g, '');
  return `<div class="codeblk"><div class="codeh"><span>${safeLang}</span><button type="button" class="cbtn" data-copycode>${IC.copy || ''} ${T('Kopieren', 'Copy')}</button>${PREV[clsLang] || code.split('\n').length > 14 ? `<button type="button" class="cbtn" data-preview="${PREV[clsLang] || 'code'}">${S.IC.code || ''} ${PREV[clsLang] ? T('Vorschau', 'Preview') : T('Daneben öffnen', 'Open beside')}</button>` : ''}</div><pre><code${clsLang ? ` class="lang-${clsLang}"` : ''}>${code}</code></pre></div>`;
}
function cells(l) {
  return l.trim().replace(/^\|/, '').replace(/\|$/, '').replace(/\\\|/g, '\u0002').split('|').map((c) => c.replace(/\u0002/g, '|').trim());
}
function table(L, i) {
  const head = cells(L[i]), al = cells(L[i + 1]).map((c) => (/^:-+:$/.test(c) ? ' class="al-c"' : /^-+:$/.test(c) ? ' class="al-r"' : ''));
  i += 2; const body = [];
  while (i < L.length && L[i].trim() && L[i].includes('|')) body.push(cells(L[i++]));
  const td = (tag, r) => head.map((_, k) => `<${tag}${al[k] || ''}>${inline(r[k] || '')}</${tag}>`).join('');
  return [`<div class="mdtbl"><table><thead><tr>${td('th', head)}</tr></thead><tbody>${body.map((r) => `<tr>${td('td', r)}</tr>`).join('')}</tbody></table></div>`, i];
}
function list(L, i, depth = 0) {
  const m0 = L[i].match(LIST_RE), base = m0[1].length, ordered = !!m0[3], items = [];
  let loose = false;
  while (i < L.length) {
    const m = L[i].match(LIST_RE);
    if (!m || m[1].length > base + 1 || m[1].length < base || !!m[3] !== ordered) break;
    const ind = m[1].length + m[2].length + Math.min(m[4].length, 4);
    const body = [m[5]]; i++;
    while (i < L.length) {
      const l = L[i];
      if (!l.trim()) {
        const nx = L[i + 1]; if (nx === undefined) break;
        const lead = nx.match(/^\s*/)[0].length, nm = nx.match(LIST_RE);
        if (lead >= base + 2) { body.push(''); i++; continue; }
        if (nm && nm[1].length >= base && nm[1].length <= base + 1 && !!nm[3] === ordered) { loose = true; i++; }
        break;
      }
      const lead = l.match(/^\s*/)[0].length, lm = l.match(LIST_RE);
      if (lm && lead <= base + 1) break;
      if (lead < base + 2 && startsBlock(L, i)) break;
      body.push(l.slice(Math.min(lead, ind))); i++;
    }
    items.push(body);
  }
  const start = ordered && +m0[3] !== 1 ? ` start="${+m0[3]}"` : '';
  const tag = ordered ? 'ol' : 'ul';
  return [`<${tag}${start}>${items.map((b) => `<li>${blocks(b, !loose, depth + 1)}</li>`).join('')}</${tag}>`, i];
}
function blocks(L, tight, depth = 0) {
  if (depth > 16) return L.map((ln) => `<p>${inline(ln)}</p>`).join('');
  const out = []; let i = 0;
  while (i < L.length) {
    const ln = L[i];
    const f = ln.match(FENCE_RE);
    if (f) {
      const fc = f[2][0], fl = f[2].length, ind = f[1].length, buf = []; i++;
      const close = new RegExp('^\\s{0,3}' + (fc === '`' ? '`' : '~') + '{' + fl + ',}\\s*$');
      while (i < L.length && !close.test(L[i])) buf.push(L[i++].replace(new RegExp('^ {0,' + ind + '}'), ''));
      i++; out.push(codeBlock(f[3], buf.join('\n'))); continue;
    }
    if (isTable(L, i)) { const [h, ni] = table(L, i); out.push(h); i = ni; continue; }
    const h = ln.match(/^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (h) { const n = Math.min(5, h[1].length + 2); out.push(`<h${n} class="mdh">${inline(h[2])}</h${n}>`); i++; continue; }
    if (isHr(ln)) { out.push('<hr>'); i++; continue; }
    if (/^\s{0,3}&gt;/.test(ln)) { const q = []; while (i < L.length && /^\s{0,3}&gt;/.test(L[i])) q.push(L[i++].replace(/^\s{0,3}&gt;\s?/, '')); out.push(`<blockquote>${blocks(q, false, depth + 1)}</blockquote>`); continue; }
    if (LIST_RE.test(ln) && ln.match(LIST_RE)[5].trim()) { const [hh, ni] = list(L, i, depth); out.push(hh); i = ni; continue; }
    if (!ln.trim()) { i++; continue; }
    const para = [ln.trim()]; i++;
    while (i < L.length && L[i].trim() && !startsBlock(L, i)) para.push(L[i++].trim());
    const html = para.map(inline).join('<br>');
    out.push(tight ? `<span class="tp">${html}</span>` : `<p>${html}</p>`);
  }
  return out.join('');
}
const md = (src) => blocks(escMd(String(src || '')).replace(/\r\n?/g, '\n').split('\n'));

// ---- Modell-Fähigkeiten und wirksame Einstellungen ----
const rlOf = (m) => (INFO[m] && INFO[m].rl) || null;
function reasoningOpts(r) {
  const rls = r.models.map(rlOf).filter(Boolean);
  const lv = new Set(); let off = false, toggle = false, dflt = null, doff = false;
  for (const x of rls) {
    (x.levels || []).forEach((l) => lv.add(l));
    if (x.can_off) off = true;
    if (x.mode === 'toggle') toggle = true;
    if (dflt == null && !doff) { if (x.default_off) doff = true; else if (x.default) dflt = x.default; }
  }
  if (!rls.length) return [];
  const dl = doff ? T('aus', 'off') : dflt === 'an' ? T('an', 'on') : dflt;
  const opts = [['', T('Standard', 'Default') + (dl ? ` (${dl})` : '')]];
  if (off) opts.push(['none', T('aus', 'off')]);
  if (toggle && !lv.size) opts.push(['high', T('an', 'on')]);
  ORDER.filter((l) => lv.has(l)).forEach((l) => opts.push([l, l]));
  return opts;
}
const effReasoning = (r) => { const v = r.reasoning || ''; return reasoningOpts(r).some((o) => o[0] === v) ? v : ''; };
const commonTiers = (r) => TIER_ORDER.filter((t) => r.models.length && r.models.every((m) => ((INFO[m] && INFO[m].tiers) || []).includes(t)));
const effTier = (r) => (commonTiers(r).includes(r.tier) ? r.tier : '');
function temperatureOf(r) { const v = parseFloat(String(r.temperature).replace(',', '.')); return isFinite(v) ? Math.min(2, Math.max(0, v)) : null; }
function maxTokensOf(r) { const v = parseInt(r.max_tokens, 10); return v >= 1 ? Math.min(v, 1e7) : null; }
const customSettings = (r) => !!((r.system || '').trim() || temperatureOf(r) != null || maxTokensOf(r) != null || effReasoning(r) || effTier(r) || +r.max_usd);

// ---- Laufende Anfragen je Raum ----
const busy = new Map(); // roomId → Set<AbortController>
const isBusy = (r) => !!(r && busy.has(r.id));
function stopRoom(r) { const s = r && busy.get(r.id); if (s) s.forEach((c) => c.abort()); }

// ---- Chats ----
function newRoom(models) {
  const base = cur();
  const r = { id: Math.random().toString(36).slice(2, 12) + Date.now().toString(36), title: '', created: Date.now(), updated: Date.now(),
    models: (models || (base && base.models) || MODELS.slice(0, 1)).filter((m) => INFO[m]).slice(0, MAX_MODELS),
    msgs: {}, system: '', temperature: '', max_tokens: '', reasoning: '', tier: '', turn: 0, max_usd: '', tools: (base && base.tools || []).slice(), skill: '', skill_vars: {}, rev: 0 };
  rooms.unshift(r); curId = r.id; dirty.add(r.id); save(); drawAll();
  return r;
}
const roomEmpty = (r) => !Object.values(r.msgs).some((a) => a.length);
const roomCost = (r) => Object.values(r.msgs).flat().reduce((s, x) => s + (x.meta && num(x.meta.cost) ? x.meta.cost : 0), 0)
  + [...new Map(Object.values(r.msgs).flat().flatMap((x) => x.jobs || []).filter((j) => j.id).map((j) => [j.id, j.cost || 0])).values()].reduce((a, b) => a + b, 0); // ein Medien-Auftrag steht in jeder Spalte, zählt aber einmal
const titleOf = (r) => r.title || T('Neuer Chat', 'New chat');
function autoTitle(text, nimg) {
  const t = String(text || '').replace(/\s+/g, ' ').trim();
  if (!t) return nimg ? T('Bild', 'Image') : '';
  return t.length > 60 ? t.slice(0, 57).replace(/\s+\S*$/, '') + '…' : t;
}
function selectRoom(id) {
  if (editing) editing = null;
  curId = id; try { localStorage.setItem(KEY_CUR, id); } catch { /* egal */ }
  drawAll(); if (innerWidth <= 980) setSide(false);
}
function deleteRoom(id) {
  const r = rooms.find((x) => x.id === id); if (!r) return;
  stopRoom(r);
  const idx = rooms.indexOf(r);
  rooms.splice(idx, 1); gone.add(id); dirty.delete(id);
  if (curId === id) curId = rooms[0] && rooms[0].id;
  save();
  if (!rooms.length) newRoom(); else drawAll();
  if (!roomEmpty(r)) undoToast(T('Chat gelöscht', 'Chat deleted'), () => { gone.delete(id); rooms.splice(Math.min(idx, rooms.length), 0, r); dirty.add(id); curId = id; save(); drawAll(); });
}
let renaming = null;
function drawRooms() {
  const q = ($('rsearch').value || '').toLowerCase().trim();
  const hit = (r) => !q || titleOf(r).toLowerCase().includes(q) || Object.values(r.msgs).some((a) => a.some((x) => (x.content || '').toLowerCase().includes(q)));
  const list = rooms.slice().sort((a, b) => b.updated - a.updated).filter(hit);
  $('rcount').textContent = rooms.length === 1 ? T('1 Chat', '1 chat') : `${rooms.length} ${T('Chats', 'chats')}`;
  $('rooms').innerHTML = list.map((r) => {
    const on = r.id === curId, ren = renaming === r.id;
    const name = ren ? `<input class="rname" value="${esc(r.title)}" maxlength="120" aria-label="${T('Neuer Name', 'New name')}" data-rename="${esc(r.id)}">`
      : `<span class="ell rt">${esc(titleOf(r))}</span>${isBusy(r) ? '<span class="dot live" aria-hidden="true"></span>' : ''}`;
    return `<div class="room ${on ? 'on' : ''}" role="listitem" data-id="${esc(r.id)}" tabindex="0" title="${esc(titleOf(r))}"${on ? ' aria-current="true"' : ''}>${name}`
      + (ren ? '' : `<span class="rbtns"><button type="button" class="x" data-ren="${esc(r.id)}" aria-label="${T('Umbenennen', 'Rename')}" title="${T('Umbenennen', 'Rename')}">${IC.edit || ''}</button><button type="button" class="x" data-del="${esc(r.id)}" aria-label="${T('Löschen', 'Delete')}" title="${T('Löschen', 'Delete')}">${IC.x || '✕'}</button></span>`) + '</div>';
  }).join('') || `<div class="empty small">${q ? T('Nichts gefunden', 'Nothing found') : T('Keine Chats', 'No chats')}</div>`;
  const ri = $('rooms').querySelector('.rname'); if (ri) { ri.focus(); ri.select(); }
  const r = cur(), c = r ? roomCost(r) : 0;
  $('roomcost').textContent = c ? `${T('Dieser Chat', 'This chat')}: ${usd(c)}` : '';
}
function finishRename(input, ok) {
  const r = rooms.find((x) => x.id === input.dataset.rename); renaming = null;
  if (r && ok) { const t = input.value.replace(/\s+/g, ' ').trim().slice(0, 120); r.title = t; touch(r); save(); }
  drawRooms();
}
$('rooms').addEventListener('click', (e) => {
  const del = e.target.closest('[data-del]'), ren = e.target.closest('[data-ren]');
  if (del) { e.stopPropagation(); deleteRoom(del.dataset.del); return; }
  if (ren) { e.stopPropagation(); renaming = ren.dataset.ren; drawRooms(); return; }
  if (e.target.closest('.rname')) return;
  const el = e.target.closest('.room'); if (el && el.dataset.id !== curId) selectRoom(el.dataset.id);
  else if (el && innerWidth <= 980) setSide(false);
});
$('rooms').addEventListener('dblclick', (e) => { const el = e.target.closest('.room'); if (el && !e.target.closest('button,.rname')) { renaming = el.dataset.id; drawRooms(); } });
$('rooms').addEventListener('keydown', (e) => {
  if (e.target.classList.contains('rname')) {
    if (e.key === 'Enter') { e.preventDefault(); finishRename(e.target, true); }
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finishRename(e.target, false); }
    return;
  }
  const el = e.target.closest('.room'); if (!el || e.target !== el) return;
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectRoom(el.dataset.id); }
  if (e.key === 'F2') { e.preventDefault(); renaming = el.dataset.id; drawRooms(); }
});
$('rooms').addEventListener('focusout', (e) => { if (e.target.classList.contains('rname')) setTimeout(() => { if (renaming === e.target.dataset.rename) finishRename(e.target, true); }, 0); });
let undoT;
function undoToast(text, undo) {
  const el = $('undo'); el.hidden = false;
  el.innerHTML = `<span>${esc(text)}</span><button type="button" class="btn ghost sm">${T('Rückgängig', 'Undo')}</button>`;
  el.querySelector('button').onclick = () => { el.hidden = true; clearTimeout(undoT); undo(); };
  clearTimeout(undoT); undoT = setTimeout(() => { el.hidden = true; }, 7000);
}
function toast(text) { const el = $('undo'); el.hidden = false; el.innerHTML = `<span>${esc(text)}</span>`; clearTimeout(undoT); undoT = setTimeout(() => { el.hidden = true; }, 6000); }

// ---- Kopfzeile: Modelle und Einstellungen ----
function drawBar() {
  const r = cur();
  $('chips').innerHTML = r.models.map((m) => `<span class="mchip">${safeLogo(INFO[m].logo)}<a href="/${esc(m.replace(/^[\/\\]+/, ''))}" class="small" target="_blank" rel="noopener" title="${esc(m)}">${esc(INFO[m].name)}</a><button type="button" aria-label="${T('Entfernen', 'Remove')}: ${esc(INFO[m].name)}" title="${T('Entfernen', 'Remove')}" data-rm="${esc(m)}">${IC.x || '✕'}</button></span>`).join('');
  $('sys').value = r.system || ''; $('temp').value = r.temperature || ''; $('maxt').value = r.max_tokens || ''; $('maxusd').value = r.max_usd || ''; drawTools();
  const ro = reasoningOpts(r), sel = $('reff');
  sel.innerHTML = (ro.length ? ro : [['', T('kein Reasoning', 'no reasoning')]]).map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join('');
  sel.disabled = ro.length < 2; sel.value = effReasoning(r);
  const ct = commonTiers(r), ts = $('tier');
  const TL = { flex: T('Flex – günstiger', 'Flex – cheaper'), fast: T('Fast – schneller', 'Fast – faster'), ultrafast: 'Ultrafast' };
  ts.innerHTML = [['', T('Standard', 'Default')], ...ct.map((t) => [t, TL[t]])].map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join('');
  ts.disabled = !ct.length; ts.value = effTier(r);
  $('setbtn').classList.toggle('on', customSettings(r));
}
$('chips').addEventListener('click', (e) => {
  const b = e.target.closest('[data-rm]'); if (!b) return;
  const r = cur(); r.models = r.models.filter((x) => x !== b.dataset.rm); touch(r); save(); drawAll();
});
document.querySelectorAll('[data-setting]').forEach((el) => {
  el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', () => {
    const r = cur(); if (!r) return;
    r[el.dataset.setting] = el.value.slice(0, el.dataset.setting === 'system' ? 20000 : 12); touch(r); save();
    $('setbtn').classList.toggle('on', customSettings(r));
  });
});
// Zahlenfelder beim Verlassen auf gültige Werte bringen (Temperatur 0–2, Max. Tokens ≥ 1)
$('temp').addEventListener('change', () => { const r = cur(), v = temperatureOf({ temperature: $('temp').value }); r.temperature = v == null ? '' : String(v); $('temp').value = r.temperature; touch(r); save(); drawBar(); });
$('maxt').addEventListener('change', () => { const r = cur(), v = maxTokensOf({ max_tokens: $('maxt').value }); r.max_tokens = v == null ? '' : String(v); $('maxt').value = r.max_tokens; touch(r); save(); drawBar(); });
$('resetset').addEventListener('click', () => { const r = cur(); Object.assign(r, { system: '', temperature: '', max_tokens: '', reasoning: '', tier: '', max_usd: '' }); touch(r); save(); drawBar(); });

// ---- Startseite eines leeren Chats ----
const PROMPTS = [
  [T('9.9 oder 9.11?', '9.9 or 9.11?'), T('Welche Zahl ist größer: 9.9 oder 9.11?', 'Which number is larger: 9.9 or 9.11?')],
  [T('Erdbeer-Test', 'Strawberry test'), T('Wie viele r stecken in „Strawberry“?', 'How many r’s are in “strawberry”?')],
  [T('Gedicht-Rätsel', 'Poem puzzle'), T('Schreib ein 12-zeiliges Gedicht über Router.', 'Write a 12-line poem about routers.')],
  [T('Python-Bug', 'Python bug'), T('Warum ist [] == False falsch, aber not [] wahr?', 'Why is [] == False false, but not [] true?')],
  [T("Erklär's einfach", 'Explain it simply'), T('Wie funktioniert WireGuard in 5 Sätzen?', 'How does WireGuard work, in 5 sentences?')],
  [T('Plan', 'Plan'), T('Plane mir ein Homelab-Backup-Konzept.', 'Plan a backup concept for my homelab.')],
];
const CARDS = [
  { t: T('Flaggschiff-Modelle', 'Flagship models'), d: T('Die stärksten Modelle der großen Labore im direkten Vergleich', 'The strongest models of the big labs side by side'), a: ['openai', 'anthropic', 'google', 'x-ai'], k: 'top' },
  { t: T('Coding-Modelle', 'Coding models'), d: T('Für Code, Refactoring und Fehlersuche', 'For code, refactoring and debugging'), a: ['anthropic', 'openai', 'qwen', 'mistralai', 'deepseek'], k: 'code' },
  { t: T('Reasoning-Modelle', 'Reasoning models'), d: T('Denken länger nach – für knifflige Aufgaben', 'Think longer – for tricky problems'), a: ['deepseek', 'openai', 'google', 'anthropic', 'qwen'], k: 'reason' },
  { t: T('Schnell & günstig', 'Fast & cheap'), d: T('Kurze Antworten für wenig Geld', 'Short answers for little money'), a: ['google', 'deepseek', 'mistralai', 'meta-llama', 'qwen', 'openai'], k: 'cheap' },
];
// Auswahl je Karte aus den tatsächlich verfügbaren Modellen (MODELS ist nach Nutzung sortiert)
function cardPick(c) {
  const out = [];
  for (const au of c.a) {
    if (out.length >= 3) break;
    const mine = MODELS.filter((m) => INFO[m].author === au && !out.includes(m));
    let m = null;
    if (c.k === 'top') m = mine[0];
    if (c.k === 'code') m = mine.slice(0, 12).find((x) => /cod(e|er|ex|estral)|devstral/i.test(x + ' ' + INFO[x].name)) || mine[0];
    if (c.k === 'reason') m = mine.find((x) => rlOf(x));
    if (c.k === 'cheap') m = mine.slice(0, 6).sort((x, y) => ((+INFO[x].pin || 0) + (+INFO[x].pout || 0)) - ((+INFO[y].pin || 0) + (+INFO[y].pout || 0)))[0];
    if (m) out.push(m);
  }
  return out;
}
function emptyHtml(r) {
  const cards = CARDS.map((c) => ({ ...c, p: cardPick(c) })).filter((c) => c.p.length);
  return `<div class="empty-chat">${r.models.length ? '' : `<p class="mut">${T('Wähle oben ein oder mehrere Modelle – bis zu 4 antworten nebeneinander.', 'Pick one or more models above — up to 4 answer side by side.')}</p>`}
    <h2 class="chat-hello">${T('Womit fangen wir an?', 'What shall we start with?')}</h2>
    ${cards.length ? `<div class="ccards">${cards.map((c) => `<button type="button" class="ccard" data-pick="${esc(JSON.stringify(c.p))}" title="${esc(c.p.map((m) => INFO[m].name).join(', '))}"><b>${esc(c.t)}</b><span class="cdesc">${esc(c.d)}</span><span class="cmods xs mut ell">${esc(c.p.map((m) => INFO[m].name).join(' · '))}</span><span class="logos">${c.p.map((m) => safeLogo(INFO[m].logo)).join('')}</span></button>`).join('')}</div>` : ''}
    <div class="prompts">${PROMPTS.map(([t, s]) => `<button type="button" class="prompt" data-p="${esc(s)}"><b>${esc(t)}</b><span>${esc(s)}</span></button>`).join('')}</div></div>`;
}

// ---- Spalten und Nachrichten ----
let editing = null; // { room, m, i }
function metaHtml(x) {
  const mt = x.meta || {}, parts = [];
  if (mt.prov) parts.push(`<span>${esc(mt.prov)}</span>`);
  if (mt.tier && mt.tier !== 'standard' && mt.tier !== 'default') parts.push(`<span class="pill">${esc(mt.tier === 'priority' ? 'fast' : mt.tier)}</span>`);
  if (num(mt.pt) != null || num(mt.ct) != null) parts.push(`<span title="${T('Eingabe → Ausgabe', 'input → output')}${mt.rt ? ' · ' + int(mt.rt) + ' ' + T('Denk-Tokens', 'reasoning tokens') : ''}">${int(mt.pt)} → ${int(mt.ct)} tok</span>`);
  if (num(mt.tps)) parts.push(`<span>${lrFmt.tps(mt.tps)}</span>`);
  if (num(mt.ttft) != null) parts.push(`<span title="${T('Zeit bis zum ersten Token', 'time to first token')}">TTFT ${lrFmt.ms(mt.ttft)}</span>`);
  if (num(mt.cost) != null) parts.push(`<span>${usd(mt.cost)}</span>`);
  if (mt.fin === 'length') parts.push(`<span class="pill warn">${T('Token-Limit erreicht', 'token limit reached')}</span>`);
  if (x.aborted) parts.push(`<span class="pill">${T('abgebrochen', 'stopped')}</span>`);
  return parts.join('');
}
function imgsHtml(x, m) {
  const n = (x.images && x.images.length) || +x.imgcount || 0;
  if (!n) return '';
  // Spalte eines Modells ohne Bildverständnis: Bild sichtbar lassen, aber klar machen, dass es nicht mitging
  const blind = !!(m && INFO[m] && !INFO[m].img);
  const note = blind ? `<div class="xs mut imgnote">${T('Nicht gesendet – Modell kann keine Bilder', 'Not sent – model cannot read images')}</div>` : '';
  if (x.images && x.images.length) return `<div class="msgimgs${blind ? ' off' : ''}">${x.images.map((u) => `<img src="${esc(u)}" alt="${T('Bild', 'Image')}" class="msgimg">`).join('')}</div>${note}`;
  return `<div class="xs mut">${n === 1 ? T('1 Bild (nicht gespeichert)', '1 image (not stored)') : `${n} ${T('Bilder (nicht gespeichert)', 'images (not stored)')}`}</div>${note}`;
}
function msgHtml(r, m, x, i, lastA) {
  const lock = isBusy(r);
  if (x.role === 'user') {
    if (editing && editing.room === r && editing.m === m && editing.i === i) {
      return `<div class="msg user editing" data-i="${i}">${imgsHtml(x, m)}<textarea class="editbox" aria-label="${T('Nachricht bearbeiten', 'Edit message')}">${esc(x.content)}</textarea><div class="editbar"><span class="xs mut grow">${T('Ersetzt diese und alle folgenden Nachrichten in allen Spalten.', 'Replaces this and all later messages in every column.')}</span><button type="button" class="btn ghost sm" data-act="cancel-edit">${T('Abbrechen', 'Cancel')}</button><button type="button" class="btn pri sm" data-act="save-edit" data-i="${i}">${T('Senden', 'Send')}</button></div></div>`;
    }
    return `<div class="msg user" data-i="${i}">${imgsHtml(x, m)}${attsHtml(x)}<div class="utext">${esc(x.content)}</div><div class="macts">${lock ? '' : `<button type="button" data-act="edit" data-i="${i}" title="${T('Bearbeiten', 'Edit')}" aria-label="${T('Bearbeiten', 'Edit')}">${IC.edit || ''}</button>`}<button type="button" data-act="copy" data-i="${i}" title="${T('Kopieren', 'Copy')}" aria-label="${T('Kopieren', 'Copy')}">${IC.copy || ''}</button></div></div>`;
  }
  const thinking = x.streaming && !x.content;
  const open = x.thinkOpen != null ? x.thinkOpen : thinking;
  const think = x.reasoning ? `<details class="think" data-i="${i}"${open ? ' open' : ''}><summary>${IC.brain || ''} ${T('Denkprozess', 'Reasoning')}${thinking ? ' …' : ''}</summary><div class="thinkbody mdx">${md(x.reasoning)}</div></details>` : '';
  const typing = x.streaming && !x.content && !x.reasoning && !(x.blocks || []).length ? '<span class="typing" aria-label="…"><i></i><i></i><i></i></span>' : '';
  const body = x.blocks ? x.blocks.map((b, k) => (b.t === 'text' ? `<div class="mdx">${md(b.text)}</div>` : toolHtml(b, x, i, k))).join('') : x.jobs ? `<div class="st-batch n${x.jobs.length > 1 ? (x.jobs.length > 2 ? 4 : 2) : 1}">${jobsHtml(x.jobs, i)}</div>` : x.content ? `<div class="mdx">${md(x.content)}</div>` : (!x.streaming && !x.error && !x.reasoning && !x.aborted ? `<div class="mdx mut"><i>${T('(leere Antwort)', '(empty answer)')}</i></div>` : '');
  const err = x.error ? `<div class="merr" role="alert">${IC.alert || '⚠'} <span>${esc(x.error)}</span></div>` : '';
  const acts = x.streaming ? '' : `<div class="macts">${metaHtml(x)}<span class="grow"></span>${x.content ? `<button type="button" data-act="copy" data-i="${i}" title="${T('Kopieren', 'Copy')}" aria-label="${T('Antwort kopieren', 'Copy answer')}">${IC.copy || ''}</button>${speech && !x.jobs ? `<button type="button" data-act="say" data-i="${i}" title="${T('Vorlesen', 'Read aloud')}" aria-label="${T('Antwort vorlesen', 'Read answer aloud')}">${S.IC.audio || ''}</button>` : ''}` : ''}${lastA && !x.jobs && !lock ? `<button type="button" data-act="retry" title="${T('Neu generieren', 'Regenerate')}" aria-label="${T('Neu generieren', 'Regenerate')}">${IC.retry || ''}</button>` : ''}</div>`;
  return `<div class="msg assistant${x.error ? ' err' : ''}" data-i="${i}"${x.streaming ? ' aria-busy="true"' : ''}>${think}${typing}${body}${err}${acts}</div>`;
}
const colSel = (m) => `.chatcol[data-m="${CSS.escape(m)}"]`;
function colInner(r, m) {
  const arr = r.msgs[m] || [];
  const lastA = arr.map((x) => x.role).lastIndexOf('assistant');
  const lastU = arr.map((x) => x.role).lastIndexOf('user');
  const lastI = Math.max(lastA, lastU);
  if (!arr.length) return `<div class="joinnote xs mut">${T('Steigt ab der nächsten Nachricht ein – frühere Nachrichten kennt dieses Modell nicht.', 'Joins from the next message – this model has not seen the earlier messages.')}</div>`;
  return arr.map((x, i) => msgHtml(r, m, x, i, i === lastI && x.role === 'assistant')).join('')
    + (lastU > lastA && !isBusy(r) ? `<div class="macts noans"><span class="xs mut">${T('Keine Antwort', 'No answer')}</span><span class="grow"></span><button type="button" data-act="retry" title="${T('Antwort holen', 'Get answer')}" aria-label="${T('Antwort holen', 'Get answer')}">${IC.retry || ''}</button></div>` : '');
}
let drawnRoom = null, pinBottom = null; // pinBottom: true = alle Spalten, Set = nur diese Modelle beim nächsten Zeichnen ans Ende
function drawCols() {
  const r = cur(), cols = $('cols'), pin = pinBottom; pinBottom = null;
  const prev = new Map([...cols.querySelectorAll('.chatcol')].map((c) => [c.dataset.m, { top: c.scrollTop, bottom: c.scrollHeight - c.scrollTop - c.clientHeight < 60 }]));
  const same = drawnRoom === r.id; drawnRoom = r.id;
  if (roomEmpty(r)) {
    cols.className = 'chatcols cempty'; cols.innerHTML = emptyHtml(r);
    return;
  }
  cols.className = 'chatcols' + (r.models.length === 1 ? ' one' : '');
  if (!r.models.length) { cols.innerHTML = `<div class="empty-chat"><p class="mut">${T('Keine Modelle in diesem Chat – füge oben eins hinzu.', 'No models in this chat – add one above.')}</p></div>`; return; }
  cols.innerHTML = r.models.map((m) => `<div class="chatcol" data-m="${esc(m)}"><div class="colh">${safeLogo(INFO[m].logo)}<b class="ell">${esc(INFO[m].name)}</b><span class="grow"></span><span class="livechip" data-live></span></div><div data-msgs>${colInner(r, m)}</div></div>`).join('');
  hydrate(cols);
  cols.querySelectorAll('.chatcol').forEach((c) => {
    const p = prev.get(c.dataset.m), force = pin === true || (pin && pin.has(c.dataset.m));
    c.scrollTop = !force && same && p && !p.bottom ? p.top : c.scrollHeight;
  });
  const eb = cols.querySelector('.editbox');
  if (eb) { fit(eb, 320); eb.focus({ preventScroll: true }); eb.setSelectionRange(eb.value.length, eb.value.length); eb.closest('.msg').scrollIntoView({ block: 'nearest' }); }
}
// Nur die laufende Nachricht neu zeichnen (gedrosselt per requestAnimationFrame); nicht scrollen, wenn hochgescrollt
const pending = new Map(); let rafId = 0;
function schedule(r, m, i) {
  pending.set(r.id + '\u0000' + m, [r, m, i]);
  if (!rafId) rafId = requestAnimationFrame(flush);
}
function flush() {
  rafId = 0; const jobs = [...pending.values()]; pending.clear();
  for (const [r, m, i] of jobs) paintMsg(r, m, i);
}
function paintMsg(r, m, i) {
  if (r !== cur()) return;
  const col = document.querySelector(colSel(m)); if (!col) return;
  const box = col.querySelector('[data-msgs]'), x = (r.msgs[m] || [])[i]; if (!x || !box) return;
  const near = col.scrollHeight - col.scrollTop - col.clientHeight < 60;
  const old = box.querySelector(`:scope > .msg[data-i="${i}"]`);
  const tb = old && old.querySelector('.thinkbody'), tNear = tb ? tb.scrollHeight - tb.scrollTop - tb.clientHeight < 30 : true;
  if (!old || !x.streaming) { box.innerHTML = colInner(r, m); }
  else { const t = document.createElement('div'); t.innerHTML = msgHtml(r, m, x, i, false); old.replaceWith(t.firstElementChild); }
  hydrate(box);
  const nb = box.querySelector(`:scope > .msg[data-i="${i}"] .thinkbody`); if (nb && tNear) nb.scrollTop = nb.scrollHeight;
  if (near) col.scrollTop = col.scrollHeight;
  liveChip(r, m);
}
function liveChip(r, m) {
  const col = document.querySelector(colSel(m)), l = col && col.querySelector('[data-live]'); if (!l) return;
  const x = (r.msgs[m] || []).slice(-1)[0];
  if (!x || !x.streaming) { l.innerHTML = ''; return; }
  const st = x._st || {};
  let t = T('wartet…', 'waiting…');
  if (st.first) {
    const el = (performance.now() - st.first) / 1000;
    t = !x.content && x.reasoning ? T('denkt…', 'thinking…') : el > 0.5 ? lrFmt.tps(st.chars / 4 / el) : T('schreibt…', 'writing…');
  }
  l.innerHTML = `<span class="dot live"></span> ${esc(t)}`;
}
function drawAll() {
  if (!cur()) { if (rooms.length) curId = rooms[0].id; else { newRoom(); return; } }
  drawRooms(); drawBar(); drawCols(); upd();
}

// ---- Aktionen in Nachrichten: Kopieren, Code kopieren, Bearbeiten, Neu generieren ----
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* Fallback unten */ }
  const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select(); let ok = false; try { ok = document.execCommand('copy'); } catch { ok = false; } ta.remove(); return ok;
}
function flash(b, html, ms) { const o = b.innerHTML; b.innerHTML = html; b.disabled = true; setTimeout(() => { b.innerHTML = o; b.disabled = false; }, ms || 1300); }
$('cols').addEventListener('click', async (e) => {
  const sm = e.target.closest('.think > summary');
  if (sm) { // Denkprozess auf/zu: Wahl des Nutzers merken (überlebt das Neuzeichnen beim Streamen)
    const d = sm.parentElement, col = d.closest('.chatcol'), x = col && (cur().msgs[col.dataset.m] || [])[+d.dataset.i];
    if (x) x.thinkOpen = !d.open; return;
  }
  const cc = e.target.closest('[data-copycode]');
  if (cc) { const ok = await copyText(cc.closest('.codeblk').querySelector('code').textContent); flash(cc, `${ok ? IC.check || '' : IC.alert || ''} ${ok ? T('Kopiert', 'Copied') : T('Kopieren fehlgeschlagen', 'Copy failed')}`); return; }
  const pv = e.target.closest('[data-preview]');
  if (pv) { openArtifact(pv.dataset.preview, pv.closest('.codeblk').querySelector('code').textContent, pv); return; }
  const card = e.target.closest('[data-pick]');
  if (card) { const r = cur(); let p = []; try { p = JSON.parse(card.dataset.pick); } catch { p = []; } p = p.filter((m) => INFO[m]); if (p.length) { r.models = p.slice(0, MAX_MODELS); touch(r); save(); drawAll(); inp.focus(); } return; }
  const pr = e.target.closest('[data-p]');
  if (pr) { inp.value = pr.dataset.p; fit(inp, 240); inp.focus(); upd(); return; }
  const b = e.target.closest('[data-act]'); if (!b) return;
  const r = cur(), col = b.closest('.chatcol'), m = col && col.dataset.m; if (!m) return;
  const arr = r.msgs[m] || [], i = +b.dataset.i, act = b.dataset.act;
  if (act === 'approve' || act === 'deny') { decide(b, arr[i], act); return; }
  if (act === 'say') { say(b, arr[i]); return; }
  if (act === 'copy') { const ok = await copyText((arr[i] && arr[i].content) || ''); flash(b, ok ? IC.check || '✓' : IC.alert || '!'); return; }
  if (isBusy(r)) return;
  if (act === 'retry') { // letzte Antwort dieses Modells verwerfen und neu holen (nur diese Spalte)
    while (arr.length && arr[arr.length - 1].role === 'assistant') arr.pop();
    if (!arr.length) return;
    pinBottom = new Set([m]);
    touch(r); save(); drawCols(); runModels(r, [m]); return;
  }
  if (act === 'edit') { editing = { room: r, m, i }; drawCols(); return; }
  if (act === 'cancel-edit') { editing = null; drawCols(); return; }
  if (act === 'save-edit') { const ta = col.querySelector('.editbox'); submitEdit(r, m, i, ta ? ta.value : ''); }
});
$('cols').addEventListener('keydown', (e) => {
  if (!e.target.classList.contains('editbox')) return;
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); editing = null; drawCols(); }
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); const col = e.target.closest('.chatcol'); submitEdit(cur(), col.dataset.m, editing ? editing.i : -1, e.target.value); }
});
$('cols').addEventListener('input', (e) => { if (e.target.classList.contains('editbox')) fit(e.target, 320); });
// Bearbeiten kürzt den Verlauf in ALLEN Spalten ab diesem Turn und schickt die neue Fassung an alle Modelle des Chats
function submitEdit(r, m, i, text) {
  const x = (r.msgs[m] || [])[i]; editing = null;
  if (!x || x.role !== 'user') { drawCols(); return; }
  text = String(text || '').trim();
  const imgs = x.images ? x.images.slice() : [], atts = x.atts ? x.atts.slice() : [];
  if (!text && !imgs.length && !atts.length) { drawCols(); return; }
  const tid = x.tid;
  for (const k of Object.keys(r.msgs)) { const a = r.msgs[k], cut = a.findIndex((y) => y.tid >= tid); if (cut >= 0) a.splice(cut); }
  sendTurn(r, text, imgs, atts);
}

// ---- Modell-Auswahl ----
let pidx = 0, pOpener = null;
function openPicker() {
  pOpener = document.activeElement; $('picker').classList.add('open'); $('psearch').value = ''; pidx = 0; $('phint').textContent = ''; drawPicker(); $('psearch').focus();
}
function closePicker() { if (!$('picker').classList.contains('open')) return; $('picker').classList.remove('open'); if (pOpener && pOpener.focus) pOpener.focus(); else inp.focus(); }
const ctxTxt = (n) => (n >= 1e6 ? (n / 1e6).toFixed(n % 1e6 ? 1 : 0) + 'M' : n >= 1000 ? Math.round(n / 1000) + 'K' : n ? String(n) : '');
const price = (v) => (v == null || v === '' ? '–' : '$' + +(+v).toFixed(3));
function drawPicker() {
  const q = $('psearch').value.toLowerCase().split(/\s+/).filter(Boolean), r = cur();
  const all = MODELS.filter((m) => q.every((t) => (m + ' ' + INFO[m].name + ' ' + (INFO[m].author || '')).toLowerCase().includes(t)));
  const list = all.slice(0, 150);
  pidx = Math.min(pidx, Math.max(0, list.length - 1));
  $('plist').innerHTML = list.map((m, i) => {
    const I = INFO[m], sel = r.models.includes(m), tags = [];
    if (I.img) tags.push(T('Bilder', 'Images'));
    if (I.rl) tags.push('Reasoning');
    if ((I.tiers || []).length) tags.push((I.tiers || []).map((t) => t[0].toUpperCase() + t.slice(1)).join('/'));
    const cx = ctxTxt(+I.ctx || 0); if (cx) tags.push(cx);
    return `<div class="it ${i === pidx ? 'on' : ''} ${sel ? 'sel' : ''}" role="option" aria-selected="${sel}" id="pit${i}" data-m="${esc(m)}">${safeLogo(I.logo)}<div class="u-minw-0 grow"><div class="u-fw-500 ell">${esc(I.name)}</div><div class="xs mut mono ell">${esc(m)}${tags.length ? ' · ' + esc(tags.join(' · ')) : ''}</div></div><span class="xs mut num" title="${T('Preis je 1 Mio. Tokens (Ein/Aus)', 'Price per 1M tokens (in/out)')}">${price(I.pin)}/${price(I.pout)}</span>${sel ? `<span class="pill acc">${IC.check || '✓'}</span>` : ''}</div>`;
  }).join('') || `<div class="empty">${T('Nichts gefunden', 'Nothing found')}</div>`;
  if (all.length > list.length) $('plist').insertAdjacentHTML('beforeend', `<div class="empty xs">${all.length - list.length} ${T('weitere – Suche eingrenzen', 'more – refine your search')}</div>`);
  $('psearch').setAttribute('aria-activedescendant', list.length ? 'pit' + pidx : '');
  const on = $('plist').querySelector('.it.on'); if (on) on.scrollIntoView({ block: 'nearest' });
}
function toggleModel(m) {
  const r = cur();
  if (r.models.includes(m)) r.models = r.models.filter((x) => x !== m);
  else if (r.models.length >= MAX_MODELS) { $('phint').textContent = T(`Maximal ${MAX_MODELS} Modelle pro Chat – erst eins entfernen.`, `At most ${MAX_MODELS} models per chat – remove one first.`); return; }
  else r.models = [...r.models, m];
  $('phint').textContent = ''; touch(r); save(); drawAll(); drawPicker();
}
$('plist').addEventListener('click', (e) => { const it = e.target.closest('.it'); if (it) { pidx = +it.id.slice(3) || 0; toggleModel(it.dataset.m); } });
$('psearch').addEventListener('input', () => { pidx = 0; drawPicker(); });
$('psearch').addEventListener('keydown', (e) => {
  const n = $('plist').querySelectorAll('.it').length;
  if (e.key === 'ArrowDown') { pidx = Math.min(n - 1, pidx + 1); drawPicker(); e.preventDefault(); }
  if (e.key === 'ArrowUp') { pidx = Math.max(0, pidx - 1); drawPicker(); e.preventDefault(); }
  if (e.key === 'Enter') { const it = $('plist').querySelectorAll('.it')[pidx]; if (it) toggleModel(it.dataset.m); e.preventDefault(); }
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closePicker(); }
});
$('picker').addEventListener('click', (e) => { if (e.target.id === 'picker') closePicker(); });
$('pclose').addEventListener('click', closePicker);
$('addmodel').addEventListener('click', openPicker);

// ---- Bilder anhängen (Datei, Drag & Drop, Einfügen) – große Bilder werden verkleinert ----
let attach = [], docs = [], loading = 0;
function drawAttach() {
  $('attachs').innerHTML = attach.map((u, i) => `<span class="att"><img src="${esc(u)}" alt=""><button type="button" data-ri="${i}" aria-label="${T('Bild entfernen', 'Remove image')}">${IC.x || '✕'}</button></span>`).join('') + docs.map((a, i) => `<span class="att st-doc">${S.IC[a.kind === 'video' ? 'video' : a.kind === 'audio' ? 'audio' : 'file'] || ''}<span class="ell">${esc(a.name)}</span><button type="button" data-rd="${i}" aria-label="${T('Datei entfernen', 'Remove file')}">${IC.x || '✕'}</button></span>`).join('') + (loading ? '<span class="att load"><span class="typing"><i></i><i></i><i></i></span></span>' : '');
  upd();
}
$('attachs').addEventListener('click', (e) => { const b = e.target.closest('[data-ri]'); if (b) { attach.splice(+b.dataset.ri, 1); drawAttach(); } const d = e.target.closest('[data-rd]'); if (d) { docs.splice(+d.dataset.rd, 1); drawAttach(); } });
const readURL = (blob) => new Promise((res, rej) => { const rd = new FileReader(); rd.onload = () => res(rd.result); rd.onerror = () => rej(rd.error); rd.readAsDataURL(blob); });
// Echtes Format aus den Magic Bytes: Anbieter prüfen den Medientyp (PNG-Endung mit JPEG-Inhalt → 400)
async function sniff(f) {
  const b = new Uint8Array(await f.slice(0, 12).arrayBuffer());
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return 'image/gif';
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return '';
}
// Dekodieren: createImageBitmap, sonst <img> (ältere Browser) – null, wenn das Bild kaputt ist
async function loadImg(f) {
  try { const b = await createImageBitmap(f); return { src: b, w: b.width, h: b.height, close: () => b.close && b.close() }; } catch { /* Fallback über <img> */ }
  const u = URL.createObjectURL(f);
  try {
    const im = new Image(); im.src = u; await im.decode();
    if (!im.naturalWidth) throw new Error('leer');
    return { src: im, w: im.naturalWidth, h: im.naturalHeight, close: () => URL.revokeObjectURL(u) };
  } catch { URL.revokeObjectURL(u); return null; }
}
async function prepImage(f) {
  const only = T('Nur PNG, JPEG, WebP oder GIF', 'Only PNG, JPEG, WebP or GIF'), broken = T('Bild nicht lesbar (beschädigt oder falsches Format)', 'Cannot read image (corrupt or wrong format)');
  if (f.type && !/^image\//.test(f.type)) throw new Error(only);
  if (f.size > MAX_IMG_INPUT) throw new Error(T('Bild zu groß (max. 25 MB)', 'Image too large (max. 25 MB)'));
  const type = await sniff(f);
  if (!type) throw new Error(f.type && !/^image\/(png|jpeg|webp|gif)$/.test(f.type) ? only : broken);
  const im = await loadImg(f);
  if (!im) throw new Error(broken);
  const big = Math.max(im.w, im.h) > IMG_SIDE;
  if (type === 'image/gif' || (!big && f.size <= IMG_KEEP)) { // GIF unverändert (Animation), kleine Bilder im Original
    im.close();
    if (f.size > MAX_IMG_URL * 0.74) throw new Error(T('Bild zu groß', 'Image too large'));
    return readURL(f.type === type ? f : new Blob([f], { type }));
  }
  const s = Math.min(1, IMG_SIDE / Math.max(im.w, im.h)), w = Math.max(1, Math.round(im.w * s)), h = Math.max(1, Math.round(im.h * s));
  const c = document.createElement('canvas'); c.width = w; c.height = h; const g = c.getContext('2d'); g.drawImage(im.src, 0, 0, w, h);
  let alpha = false;
  if (type !== 'image/jpeg') { // Transparenz grob prüfen (Vorschau 64 px), dann PNG statt JPEG
    const t = document.createElement('canvas'); t.width = t.height = 64; const tg = t.getContext('2d'); tg.drawImage(im.src, 0, 0, 64, 64);
    const d = tg.getImageData(0, 0, 64, 64).data; for (let k = 3; k < d.length; k += 4) if (d[k] < 250) { alpha = true; break; }
  }
  im.close();
  const url = alpha ? c.toDataURL('image/png') : c.toDataURL('image/jpeg', 0.88);
  if (url.length > MAX_IMG_URL) throw new Error(T('Bild zu groß', 'Image too large'));
  return url;
}
async function addFiles(files) {
  for (const f of [...files]) {
    const img = /^image\/(png|jpeg|webp|gif)$/.test(f.type) || !!(await sniff(f));
    if (!img || gen) { // Dokumente und Eingaben für die Medien-Erzeugung liegen auf dem Server
      if (docs.length >= 10) { hint(T('max. 10 Dateien pro Nachricht', 'max. 10 files per message')); break; }
      loading++; drawAttach();
      try { const a = await S.upload(f); if (gen) S.setRef(a.kind === 'image' ? 'reference' : a.kind, a); else docs.push({ id: a.id, kind: a.kind, name: a.name || f.name }); } catch (err) { hint(`${f.name}: ${err.message}`); }
      loading--; drawAttach(); continue;
    }
    if (attach.length + loading >= MAX_IMG) { hint(T(`max. ${MAX_IMG} Bilder pro Nachricht`, `max. ${MAX_IMG} images per message`)); break; }
    loading++; drawAttach();
    try { attach.push(await prepImage(f)); } catch (err) { hint((f.name ? f.name + ': ' : '') + (err && err.message ? err.message : T('Bild nicht lesbar', 'Unreadable image'))); }
    loading--; drawAttach();
  }
}
$('file').addEventListener('change', (e) => { addFiles(e.target.files); e.target.value = ''; });
document.addEventListener('paste', (e) => {
  if (e.target !== inp) return;
  const fs = [...((e.clipboardData && e.clipboardData.items) || [])].filter((it) => it.kind === 'file').map((it) => it.getAsFile()).filter(Boolean);
  if (fs.length) { e.preventDefault(); addFiles(fs); }
});
let dragN = 0;
const hasFiles = (e) => [...((e.dataTransfer && e.dataTransfer.types) || [])].includes('Files');
$('chatmain').addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); dragN++; $('f').classList.add('drag'); });
$('chatmain').addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
$('chatmain').addEventListener('dragleave', () => { dragN = Math.max(0, dragN - 1); if (!dragN) $('f').classList.remove('drag'); });
$('chatmain').addEventListener('drop', (e) => { if (!hasFiles(e)) return; e.preventDefault(); dragN = 0; $('f').classList.remove('drag'); addFiles(e.dataTransfer.files); });

// ---- Eingabe ----
const inp = $('inp'), sendBtn = $('send');
let hintT, hintMsg = '';
function hint(t) { hintMsg = t; clearTimeout(hintT); hintT = setTimeout(() => { hintMsg = ''; upd(); }, 4000); upd(); }
function fit(ta, max) { ta.style.height = 'auto'; ta.style.height = Math.min(max, ta.scrollHeight) + 'px'; }
function upd() {
  const r = cur(); if (!r) return;
  const run = isBusy(r);
  sendBtn.disabled = !run && (loading > 0 || (gen ? !gen.model : (!inp.value.trim() && !attach.length && !docs.length) || !r.models.length));
  sendBtn.innerHTML = run ? IC.stop || '■' : IC.send || '↑';
  sendBtn.classList.toggle('stop', run);
  sendBtn.setAttribute('aria-label', run ? T('Stoppen (Esc)', 'Stop (Esc)') : T('Senden', 'Send'));
  sendBtn.title = run ? T('Stoppen (Esc)', 'Stop (Esc)') : T('Senden (Enter)', 'Send (Enter)');
  const noimg = attach.length ? r.models.filter((m) => !INFO[m].img) : [];
  const h = $('hint');
  if (hintMsg) { h.textContent = hintMsg; h.className = 'xs chint warn'; return; }
  if (noimg.length) { h.textContent = `${T('Kann keine Bilder – bekommt nur den Text', 'Cannot read images – gets the text only')}: ${noimg.map((m) => INFO[m].name).join(', ')}`; h.className = 'xs chint warn'; return; }
  h.className = 'xs mut chint';
  if (gen) { h.textContent = gen.note || ''; if (gen.note && gen.est == null) h.className = 'xs chint warn'; return; }
  h.textContent = !r.models.length ? T('Erst ein Modell hinzufügen', 'Add a model first') : r.models.length > 1 ? `${T('an', 'to')} ${r.models.length} ${T('Modelle', 'models')}` : '';
}
inp.addEventListener('input', () => { fit(inp, 240); upd(); drawSlash(); if (gen) quote(); });
inp.addEventListener('keydown', (e) => { if (slashKey(e)) return; if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); $('f').requestSubmit(); } });
$('f').addEventListener('submit', (e) => {
  e.preventDefault();
  const r = cur(); if (!r) return;
  if (isBusy(r)) { stopRoom(r); return; }
  const text = inp.value.trim();
  if (loading) return;
  if (gen) { genTurn(r, text); return; }
  if (!text && !attach.length && !docs.length) return;
  if (!r.models.length) { openPicker(); return; }
  const imgs = attach.slice(), atts = docs.slice(); attach = []; docs = []; drawAttach();
  inp.value = ''; fit(inp, 240); closeSlash();
  sendTurn(r, text, imgs, atts);
});

// ---- Senden: neue Nachricht an alle Modelle des Chats, parallel ----
function sendTurn(r, text, imgs, atts = []) {
  const tid = r.turn++;
  for (const m of r.models) (r.msgs[m] ||= []).push({ role: 'user', content: text, tid, ...(imgs.length ? { images: imgs } : {}), ...(atts.length ? { atts } : {}) });
  if (!r.title) r.title = autoTitle(text, imgs.length) || (atts[0] && atts[0].name) || '';
  pinBottom = true; // eigene neue Nachricht immer zeigen, auch wenn vorher hochgescrollt
  touch(r); save(); drawAll();
  runModels(r, r.models.slice());
}
async function runModels(r, models) {
  if (!busy.has(r.id)) busy.set(r.id, new Set());
  dirty.add(r.id);
  if (r === cur()) { drawCols(); upd(); drawRooms(); }
  await Promise.all(models.map((m) => runOne(r, m).catch((err) => console.error('Chat', m, err))));
  if (!busy.get(r.id) || !busy.get(r.id).size) busy.delete(r.id);
  touch(r); save();
  if (r === cur()) { drawCols(); upd(); if (document.activeElement === document.body) inp.focus(); }
  drawRooms();
}
function apiUser(x, m) {
  const text = x.content || '';
  if (x.atts && x.atts.length)
    return { role: 'user', content: [...(text ? [{ type: 'text', text }] : []), ...x.atts.map((a) => ({ type: 'attachment', id: a.id })), ...((x.images && INFO[m] && INFO[m].img ? x.images : []).map((u) => ({ type: 'image_url', image_url: { url: u } })))] };
  if (x.images && x.images.length && INFO[m] && INFO[m].img)
    return { role: 'user', content: [...(text ? [{ type: 'text', text }] : []), ...x.images.map((u) => ({ type: 'image_url', image_url: { url: u } }))] };
  return { role: 'user', content: text || ((x.images && x.images.length) || x.imgcount ? `[${T('Bild', 'Image')}]` : '') };
}
function historyOf(r, m) {
  const out = [];
  for (const x of r.msgs[m] || []) {
    if (x.streaming) continue;
    if (x.role === 'user') {
      const u = apiUser(x, m), prev = out[out.length - 1];
      // Turn ohne Antwort (Fehler/Abbruch): aufeinanderfolgende reine Text-Nachrichten zusammenlegen
      if (prev && prev.role === 'user' && typeof prev.content === 'string' && typeof u.content === 'string') prev.content = [prev.content, u.content].filter(Boolean).join('\n\n');
      else out.push(u);
    } else if (x.content) out.push({ role: 'assistant', content: x.content });
  }
  if ((r.system || '').trim()) out.unshift({ role: 'system', content: r.system.trim() });
  return out;
}
function bodyFor(r, m) {
  const body = { model: m, messages: historyOf(r, m), stream: true, stream_options: { include_usage: true } };
  const t = temperatureOf(r); if (t != null) body.temperature = t;
  const mx = maxTokensOf(r); if (mx != null) body.max_tokens = mx;
  const re = effReasoning(r), rl = rlOf(m);
  if (re && rl) body.reasoning = re === 'none' ? { enabled: false } : { effort: re };
  const ti = effTier(r); if (ti && ((INFO[m] && INFO[m].tiers) || []).includes(ti)) body.service_tier = ti;
  return body;
}
async function errText(resp) {
  let msg = '';
  const txt = await resp.text().catch(() => '');
  try {
    const j = JSON.parse(txt);
    const e = j.error;
    msg = (e && (typeof e === 'string' ? e : e.message)) || (typeof j.detail === 'string' ? j.detail : Array.isArray(j.detail) ? j.detail.map((d) => d.msg).join('; ') : '') || j.message || '';
  } catch { msg = txt.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300); }
  const S = resp.status;
  if (S === 401) return T('Sitzung abgelaufen – bitte neu anmelden.', 'Session expired – please sign in again.');
  if (S === 403 && /csrf/i.test(msg)) return T('Sitzung veraltet – Seite neu laden.', 'Session out of date – reload the page.');
  const pre = S === 402 ? T('Guthaben oder Budget erschöpft', 'Credits or budget exhausted') : S === 429 ? T('Zu viele Anfragen', 'Too many requests') : S === 413 ? T('Anfrage zu groß', 'Request too large') : '';
  return [pre, msg].filter(Boolean).join(': ') || `HTTP ${S}`;
}
// SSE robust lesen: CRLF, Kommentare, mehrzeilige data-Felder, Rest am Ende
async function readSSE(body, onData) {
  const rd = body.getReader(), dec = new TextDecoder(); let buf = '', data = [];
  const line = (l) => {
    if (l.endsWith('\r')) l = l.slice(0, -1);
    if (!l) { if (data.length) { const d = data.join('\n'); data = []; onData(d); } return; }
    if (l[0] === ':') return;
    if (l.startsWith('data:')) data.push(l.slice(5).replace(/^ /, ''));
  };
  for (;;) {
    const { done, value } = await rd.read();
    buf += done ? dec.decode() : dec.decode(value, { stream: true });
    let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); line(l); }
    if (done) { if (buf) line(buf); line(''); return; }
  }
}
function applyChunk(out, j) {
  if (j.error) { const e = j.error; throw Object.assign(new Error((typeof e === 'string' ? e : e.message) || T('Fehler beim Anbieter', 'Provider error')), { mid: true }); }
  if (j.usage) out._st.usage = j.usage;
  if (j.service_tier) out._st.tier = j.service_tier;
  for (const c of j.choices || []) {
    const d = c.delta || c.message || {};
    const p = typeof d.content === 'string' ? d.content : '';
    const rs = typeof d.reasoning_content === 'string' && d.reasoning_content ? d.reasoning_content : typeof d.reasoning === 'string' ? d.reasoning : '';
    if ((p || rs) && !out._st.first) out._st.first = performance.now();
    out._st.chars += p.length + rs.length; out.content += p; if (rs) out.reasoning = (out.reasoning || '') + rs;
    if (c.finish_reason) out._st.fin = c.finish_reason;
  }
}
async function runOne(r, m) {
  const arr = r.msgs[m] || (r.msgs[m] = []);
  const last = arr[arr.length - 1]; if (!last || last.role !== 'user') return;
  if (await needsRun(r, m)) return runAgent(r, m, arr, last);
  const body = bodyFor(r, m);
  const out = { role: 'assistant', content: '', reasoning: '', tid: last.tid, streaming: true, _st: { t0: performance.now(), first: 0, chars: 0 } };
  arr.push(out); const idx = arr.length - 1;
  const ctrl = new AbortController(); busy.get(r.id).add(ctrl);
  schedule(r, m, idx);
  const tick = setInterval(() => { if (r === cur()) liveChip(r, m); }, 500);
  let prov = '';
  try {
    const resp = await fetch('/api/chat', { method: 'POST', signal: ctrl.signal, headers: { 'content-type': 'application/json', accept: 'text/event-stream, application/json', 'x-csrf-token': lrCSRF(), 'x-title': 'Web-Chat' }, body: JSON.stringify(body) });
    out.gen = resp.headers.get('x-generation-id') || undefined; prov = resp.headers.get('x-llmrouter-provider') || '';
    if (!resp.ok) throw new Error(await errText(resp));
    const ct = resp.headers.get('content-type') || '';
    if (resp.redirected || /text\/html/i.test(ct)) throw new Error(T('Sitzung abgelaufen – bitte neu anmelden.', 'Session expired – please sign in again.'));
    if (/application\/json/i.test(ct)) applyChunk(out, await resp.json());
    else await readSSE(resp.body, (d) => { if (d === '[DONE]') return; let j; try { j = JSON.parse(d); } catch { return; } applyChunk(out, j); schedule(r, m, idx); });
  } catch (err) {
    if (err && err.name === 'AbortError') out.aborted = true;
    else {
      out.error = err && err.mid ? `${T('Abgebrochen', 'Interrupted')}: ${err.message}`
        : err instanceof TypeError && /fetch|network|load failed/i.test(err.message) ? T('Keine Verbindung zum Server', 'No connection to the server') : String((err && err.message) || err);
      try { ctrl.abort(); } catch { /* Verbindung schließen */ }
    }
  } finally {
    clearInterval(tick);
    const st = out._st, u = st.usage || {}, gen = st.first ? (performance.now() - st.first) / 1000 : 0;
    const ctok = num(u.completion_tokens) != null ? u.completion_tokens : st.chars ? Math.round(st.chars / 4) : null;
    const mt = {};
    if (prov) mt.prov = prov;
    if (st.tier) mt.tier = st.tier;
    if (num(u.prompt_tokens) != null) mt.pt = u.prompt_tokens;
    if (ctok != null) mt.ct = ctok;
    if (u.completion_tokens_details && num(u.completion_tokens_details.reasoning_tokens)) mt.rt = u.completion_tokens_details.reasoning_tokens;
    if (ctok && gen > 0.25) mt.tps = ctok / gen;
    if (st.first) mt.ttft = st.first - st.t0;
    if (num(u.cost) != null) mt.cost = u.cost;
    if (st.fin) mt.fin = st.fin;
    out.meta = mt;
    delete out._st; delete out.streaming;
    if (!out.reasoning) delete out.reasoning;
    const s = busy.get(r.id); if (s) s.delete(ctrl);
    touch(r);
    if (r === cur()) paintMsg(r, m, idx);
  }
  if (out.gen) genInfo(r, m, out);
}
// Kosten und Messwerte aus der Abrechnung holen (der Stream liefert keine Kosten)
async function genInfo(r, m, out) {
  for (let k = 0; k < 3; k++) {
    let resp;
    try { resp = await fetch('/api/chat/generation?id=' + encodeURIComponent(out.gen), { headers: { accept: 'application/json' } }); } catch { return; }
    if (resp.status === 404) { await sleep(1500); continue; }
    if (!resp.ok) return;
    const j = await resp.json().catch(() => null); if (!j) return;
    const mt = out.meta || (out.meta = {});
    if (j.provider) mt.prov = String(j.provider).slice(0, 80);
    if (j.service_tier) mt.tier = String(j.service_tier).slice(0, 16);
    if (num(j.prompt_tokens) != null) mt.pt = j.prompt_tokens;
    if (num(j.completion_tokens) != null) mt.ct = j.completion_tokens;
    if (num(j.reasoning_tokens)) mt.rt = j.reasoning_tokens;
    if (num(j.tps)) mt.tps = j.tps;
    if (num(j.ttft_ms) != null) mt.ttft = j.ttft_ms;
    if (num(j.cost) != null) mt.cost = j.cost;
    if (j.finish_reason) mt.fin = String(j.finish_reason).slice(0, 24);
    touch(r); save();
    if (r === cur() && !isBusy(r)) { const i = (r.msgs[m] || []).indexOf(out); if (i >= 0) paintMsg(r, m, i); }
    if (r === cur()) drawRooms();
    return;
  }
}

// ---- Export als Markdown ----
$('export').addEventListener('click', () => {
  const r = cur(); if (!r || roomEmpty(r)) { hint(T('Nichts zu exportieren', 'Nothing to export')); return; }
  const d = new Date(), c = roomCost(r);
  const parts = [`# ${titleOf(r)}`, '', `_${T('Exportiert', 'Exported')} ${d.toLocaleString()} · ${T('Modelle', 'Models')}: ${r.models.map((m) => INFO[m] ? INFO[m].name : m).join(', ') || '–'}${c ? ' · ' + T('Kosten', 'Cost') + ': ' + usd(c) : ''}_`, ''];
  if ((r.system || '').trim()) parts.push('**System-Prompt:**', '', '> ' + r.system.trim().replace(/\n/g, '\n> '), '');
  const cols = [...r.models, ...Object.keys(r.msgs).filter((m) => !r.models.includes(m) && r.msgs[m].length)];
  for (const m of cols) {
    const a = r.msgs[m] || []; if (!a.length) continue;
    const name = INFO[m] ? INFO[m].name : m;
    parts.push('---', '', `## ${name}`, '');
    for (const x of a) {
      if (x.role === 'user') { parts.push(`**${T('Du', 'You')}:**${x.imgcount || (x.images && x.images.length) ? ` _(${T('mit Bild', 'with image')})_` : ''}`, '', x.content || '', ''); continue; }
      parts.push(`**${name}:**`, '');
      if (x.reasoning) parts.push('<details><summary>' + T('Denkprozess', 'Reasoning') + '</summary>', '', x.reasoning, '', '</details>', '');
      if (x.content) parts.push(x.content, '');
      if (x.error) parts.push(`> **${T('Fehler', 'Error')}:** ${String(x.error).replace(/\n/g, '\n> ')}`, '');
      if (x.aborted) parts.push(`_(${T('abgebrochen', 'stopped')})_`, '');
    }
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([parts.join('\n')], { type: 'text/markdown;charset=utf-8' }));
  a.download = (titleOf(r).replace(/[^\p{L}\p{N} _-]+/gu, '').trim().slice(0, 60) || 'chat') + '.md';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 3000);
});

// ---- Antworten mit Werkzeugen: Der Lauf passiert auf dem Server und übersteht Neuladen und Verbindungsabbrüche ----
const running = new Map(); // Lauf-ID → Nachricht, damit ein Lauf nie doppelt verfolgt wird
async function needsRun(r, m) {
  if (r.tools.length || r.skill || (r.msgs[m] || []).some((x) => x.atts && x.atts.length)) return true;
  const last = [...(r.msgs[m] || [])].reverse().find((x) => x.role === 'user'), at = ((last && last.content) || '').match(/@[\p{L}\p{N}_-]+/gu);
  if (!at) return false;
  try { const c = new Set((await S.cast()).map((x) => '@' + x.name.toLowerCase())); return at.some((x) => c.has(x.toLowerCase())); } catch { return false; }
}
async function runAgent(r, m, arr, last) {
  const b = bodyFor(r, m), body = { model: m, messages: b.messages, max_steps: 20 };
  for (const k of ['temperature', 'max_tokens', 'reasoning', 'service_tier']) if (b[k] != null) body[k] = b[k];
  if (r.tools.length) body.tools_enabled = r.tools;
  if (+r.max_usd > 0) body.max_cost_usd = +r.max_usd;
  if (r.skill) { body.skill = r.skill; body.skill_vars = r.skill_vars || {}; }
  const out = { role: 'assistant', content: '', reasoning: '', tid: last.tid, streaming: true, blocks: [], _st: { t0: performance.now(), first: 0, chars: 0, seq: -1 } };
  arr.push(out);
  await followRun(r, m, out, (sig, on) => S.sse('chat', { method: 'POST', body, signal: sig }, on));
}
// Ereignisse lesen; reißt die Verbindung ab, ab der letzten Nummer weiterlesen
async function followRun(r, m, out, first) {
  if (!busy.has(r.id)) busy.set(r.id, new Set());
  const ctrl = new AbortController(), net = new AbortController(); busy.get(r.id).add(ctrl);
  const idx = () => (r.msgs[m] || []).indexOf(out), paint = () => { const i = idx(); if (i >= 0) schedule(r, m, i); };
  let ended = false, stopping = false;
  const stop = () => { // Stoppen heißt: Lauf auf dem Server beenden, nicht nur wegsehen
    stopping = true; if (!out.run) return;
    S.api(`runs/${encodeURIComponent(out.run)}/cancel`, { body: {} }).catch(() => {}); setTimeout(() => net.abort(), 4000);
  };
  ctrl.signal.addEventListener('abort', () => { stop(); if (!out.run) setTimeout(() => net.abort(), 4000); });
  const on = (_, e) => {
    if (!e || !Number.isInteger(e.seq) || e.seq <= out._st.seq) return; out._st.seq = e.seq;
    if (e.kind === 'run') { out.run = str(e.payload.run_id, 90); running.set(out.run, out); touch(r); save(); if (stopping) stop(); }
    if (e.kind === 'done') ended = true;
    runEvent(out, e.kind, e.payload || {}); paint();
  };
  paint(); const tick = setInterval(() => { if (r === cur()) liveChip(r, m); }, 500);
  let err = null;
  try {
    let go = first, tries = 0;
    while (!ended && !net.signal.aborted) {
      const at = out._st.seq;
      try { await (go ? go(net.signal, on) : S.sse(`runs/${encodeURIComponent(out.run)}/events?after=${out._st.seq}`, { signal: net.signal }, on)); }
      catch (e) { if (e.name === 'AbortError') break; if (!out.run || (e.status && e.status < 500 && e.status !== 429)) { err = e; break; } }
      go = null; if (out._st.seq > at) tries = 0;
      if (ended) break;
      if (!out.run) { err = new Error(T('Der Server hat den Lauf nicht gestartet', 'The server did not start the run')); break; }
      if (++tries > 8) { err = new Error(T('Verbindung verloren – Seite neu laden, um den Lauf weiter anzusehen', 'Connection lost – reload to keep watching this run')); break; }
      await sleep(Math.min(8000, 400 * 2 ** tries));
    }
  } finally {
    clearInterval(tick); running.delete(out.run);
    if (err) out.error = err.message; if (stopping && !ended) out.aborted = true;
    if (ended || !err) delete out.live; else if (out.run && !err.status) out.live = true;
    const st = out._st; out.meta = { ...(out.meta || {}), ...(st.first ? { ttft: st.first - st.t0 } : {}) };
    delete out._st; delete out.streaming; if (!out.reasoning) delete out.reasoning;
    const s = busy.get(r.id); if (s) { s.delete(ctrl); }
    touch(r); const i = idx(); if (r === cur() && i >= 0) paintMsg(r, m, i);
  }
}
function runEvent(out, kind, p) {
  const st = out._st, tool = (id) => out.blocks.find((b) => b.t === 'tool' && b.id === id);
  if (kind === 'delta' && p.text) {
    if (!st.first) st.first = performance.now(); st.chars += p.text.length; out.content += p.text;
    const l = out.blocks[out.blocks.length - 1]; if (l && l.t === 'text') l.text += p.text; else out.blocks.push({ t: 'text', text: p.text });
  } else if (kind === 'reasoning') { if (!st.first) st.first = performance.now(); st.chars += (p.text || '').length; out.reasoning = (out.reasoning || '') + (p.text || ''); }
  else if (kind === 'tool_call') { if (out.content && !/\n$/.test(out.content)) out.content += '\n\n'; if (!tool(p.call_id)) out.blocks.push({ t: 'tool', id: p.call_id, title: p.title || p.tool || p.name, server: p.server || '', args: Object.keys(p.arguments || {}).length ? JSON.stringify(p.arguments, null, 2).slice(0, 4000) : '', est: num(p.est_usd) ?? undefined, status: 'running', jobs: [], media: [] }); }
  else if (kind === 'tool_status') { const b = tool(p.call_id); if (b) { b.status = p.status; b.msg = p.message || ''; if (p.login_url) b.login = p.login_url; if (p.status !== 'waiting_approval') delete b.appr; } }
  else if (kind === 'approval_required') { const b = tool(p.call_id); if (b) { b.status = 'waiting_approval'; b.appr = p.approval_id; if (num(p.est_usd) != null) b.est = p.est_usd; } }
  else if (kind === 'media_job') { const b = tool(p.call_id); if (b && !b.jobs.some((j) => j.id === p.job_id)) b.jobs.push({ id: p.job_id, kind: p.media_kind, model: p.model }); }
  else if (kind === 'tool_result') { const b = tool(p.call_id); if (b) { b.text = String(p.text || '').slice(0, 4000); b.err = !!p.is_error; b.cost = num(p.cost_usd) ?? undefined; if (!['denied', 'canceled', 'over_budget', 'needs_login'].includes(b.status)) b.status = p.is_error ? 'error' : 'done'; if (!b.jobs.length) b.media = mediaOf(p.media); } }
  else if (kind === 'cost') out.meta = { ...(out.meta || {}), cost: num(p.spent_usd) ?? 0 };
  else if (kind === 'notice') out.blocks.push({ t: 'text', text: `*${p.message || p.code}*` });
  else if (kind === 'done') { out.meta = { ...(out.meta || {}), cost: num(p.spent_usd) ?? 0 }; if (p.status === 'canceled') out.aborted = true; else if (p.status !== 'done') out.error = (p.error && p.error.message) || T('Der Lauf wurde unterbrochen', 'The run was interrupted'); }
}
// Nach dem Neuladen: laufende Antworten von vorn nachspielen und weiterverfolgen
function resumeRuns() {
  for (const r of rooms) for (const [m, a] of Object.entries(r.msgs)) for (const x of a) {
    if (!x.live || !x.run || running.has(x.run) || x.streaming) continue;
    delete x.error; delete x.aborted; Object.assign(x, { content: '', reasoning: '', blocks: [], streaming: true, _st: { t0: performance.now(), first: 0, chars: 0, seq: -1 } });
    running.set(x.run, x);
    followRun(r, m, x, null).finally(() => { if (busy.get(r.id) && !busy.get(r.id).size) busy.delete(r.id); touch(r); save(); if (r === cur()) { drawCols(); upd(); } drawRooms(); });
  }
  drawRooms(); upd();
}
const TS = { running: T('läuft', 'running'), waiting_approval: T('wartet auf dich', 'waiting for you'), approved: T('erlaubt, läuft', 'approved, running'), denied: T('abgelehnt', 'denied'), needs_login: T('Anmeldung nötig', 'sign-in needed'), done: T('fertig', 'done'), error: T('Fehler', 'error'), canceled: T('abgebrochen', 'canceled'), over_budget: T('über dem Limit', 'over budget') };
const TC = { done: 'ok', error: 'bad', denied: 'warn', needs_login: 'warn', waiting_approval: 'warn', over_budget: 'bad' };
function toolHtml(b, x, i, k) {
  const wait = b.status === 'waiting_approval' && b.appr && x.run && x.streaming, run = ['running', 'approved'].includes(b.status);
  const more = b.args || b.text ? `<details class="st-more"><summary>${T('Einzelheiten', 'Details')}</summary>${b.args ? `<pre>${esc(b.args)}</pre>` : ''}${b.text ? `<pre>${esc(b.text)}</pre>` : ''}</details>` : '';
  return `<div class="st-tool${wait ? ' wait' : ''}" data-k="${k}"><div class="row wrap">${run && x.streaming ? '<span class="dot live" aria-hidden="true"></span>' : S.IC.plug || ''}<b class="ell">${esc(b.title)}</b>${b.server ? `<span class="xs mut">${esc(b.server)}</span>` : ''}<span class="grow"></span>${b.cost ? `<span class="xs mut">${usd(b.cost)}</span>` : b.est && !['done', 'error', 'denied'].includes(b.status) ? `<span class="xs mut">~${usd(b.est)}</span>` : ''}<span class="pill ${TC[b.status] || ''}">${esc(TS[b.status] || b.status)}</span></div>
    ${b.msg ? `<div class="xs mut">${esc(b.msg)}</div>` : ''}
    ${wait ? `<div class="st-ask-row"><span class="small">${b.est ? `${T('Darf das ausgeführt werden? Voraussichtlich', 'Allow this? Estimated')} ${usd(b.est)}` : T('Darf das ausgeführt werden?', 'Allow this?')}</span>${b.args ? `<pre>${esc(b.args)}</pre>` : ''}<span class="row"><button type="button" class="btn pri sm" data-act="approve" data-i="${i}" data-appr="${esc(b.appr)}">${T('Erlauben', 'Allow')}</button><button type="button" class="btn sm" data-act="deny" data-i="${i}" data-appr="${esc(b.appr)}">${T('Ablehnen', 'Deny')}</button></span></div>` : ''}
    ${b.status === 'needs_login' ? `<a class="btn sm" href="${esc(b.login || '/settings/connections')}" target="_blank" rel="noopener">${T('Jetzt anmelden', 'Sign in now')}</a>` : ''}
    ${b.jobs && b.jobs.length ? `<div class="st-batch n${b.jobs.length > 1 ? 2 : 1}">${jobsHtml(b.jobs, i)}</div>` : (b.media || []).map(S.mediaHtml).join('')}${wait ? '' : more}</div>`;
}
async function decide(b, x, act) {
  if (!x || !x.run) return; const row = b.closest('.st-ask-row'); row.querySelectorAll('button').forEach((q) => { q.disabled = true; });
  try { await S.api(`runs/${encodeURIComponent(x.run)}/${act}`, { body: { approval_id: b.dataset.appr } }); }
  catch (e) { S.fail(e); if (e.status !== 409) row.querySelectorAll('button').forEach((q) => { q.disabled = false; }); }
}
const attsHtml = (x) => (x.atts || []).map((a) => `<a class="st-doc small" href="/api/studio/attachments/${esc(a.id)}/content" target="_blank" rel="noopener">${S.IC.file || ''}<span class="ell">${esc(a.name || a.kind)}</span></a>`).join('');

// ---- Medien-Karten: Platzhalter durch lebende Karten ersetzen, damit Player beim Neuzeichnen nicht neu laden ----
const cards = new Map();
const jobsHtml = (js, i) => js.map((j, k) => (j.id ? `<div data-jobslot="${esc(j.id)}" data-i="${i}" data-kind="${esc(j.kind)}" data-model="${esc(j.model || '')}"${num(j.est) != null ? ` data-est="${j.est}"` : ''}></div>` : `<div class="st-skel off bad" data-k="${k}">${esc(j.error || T('Nicht gestartet', 'Not started'))}</div>`)).join('');
function hydrate(root) {
  root.querySelectorAll('[data-jobslot]').forEach((s) => {
    const col = s.closest('.chatcol'), m = col ? col.dataset.m : '', id = s.dataset.jobslot, key = curId + '|' + m + '|' + id;
    let el = cards.get(key);
    if (!el || el._live === false) {
      el = document.createElement('div'); const r = cur(); cards.set(key, el); if (cards.size > 300) cards.delete(cards.keys().next().value);
      s.replaceWith(el);
      S.jobCard(el, id, { kind: s.dataset.kind, model: s.dataset.model, est: s.dataset.est != null ? +s.dataset.est : null }, (j) => {
        let hit = false; for (const a of Object.values(r.msgs)) for (const x of a) for (const q of [...(x.jobs || []), ...(x.blocks || []).flatMap((b) => b.jobs || [])]) if (q.id === id && q.cost !== +j.cost && num(+j.cost) != null) { q.cost = +j.cost; hit = true; }
        if (hit) { touch(r); save(); if (r === cur()) drawRooms(); }
      });
    } else s.replaceWith(el);
  });
}

// ---- Medien im Chat erzeugen: /image, /video, /3d, /audio ----
let gen = null, genT, genAc; // {kind, model, form, n, est, note}
async function setGen(kind) {
  if (!kind) { gen = null; $('genbar').hidden = true; $('genbar').innerHTML = ''; upd(); inp.focus(); return; }
  let list; try { list = (await S.models()).filter((m) => m.kind === kind && m.caps); } catch (e) { S.fail(e); return; }
  if (!list.length) { hint(T('Für diese Art gibt es gerade kein Modell', 'No model available for this type')); return; }
  let pre = ''; try { pre = localStorage.getItem('lr-gen:' + kind) || ''; } catch { /* egal */ }
  gen = { kind, n: 1, est: null, model: list.find((m) => m.slug === pre) || list[0], list };
  const g = $('genbar'); g.hidden = false;
  g.innerHTML = `<div class="row wrap"><b class="small">${esc(S.KINDS[kind])}</b><label class="sr" for="genm">${T('Modell', 'Model')}</label><select id="genm">${list.map((m) => `<option value="${esc(m.slug)}"${m === gen.model ? ' selected' : ''}>${esc(m.name)}</option>`).join('')}</select>
    <span class="seg" role="group" aria-label="${T('Varianten', 'Variants')}">${[1, 2, 4].map((n) => `<button type="button" data-gn="${n}" class="${n === 1 ? 'on' : ''}" aria-pressed="${n === 1}">${n === 4 ? '2×2' : n + '×'}</button>`).join('')}</span><span class="grow"></span><button type="button" class="btn ghost icon sm" data-gx aria-label="${T('Zurück zum Text', 'Back to text')}">${IC.x || '✕'}</button></div>
    <details class="st-more"><summary>${S.IC.settings || ''} ${T('Einstellungen', 'Settings')}</summary><div id="genopts"></div></details>`;
  gen.form = S.optionForm($('genopts'), quote); await gen.form.set(gen.model, null); quote(); upd(); inp.focus();
}
$('genbar').addEventListener('change', async (e) => { if (e.target.id !== 'genm') return; gen.model = gen.list.find((m) => m.slug === e.target.value); try { localStorage.setItem('lr-gen:' + gen.kind, gen.model.slug); } catch { /* egal */ } await gen.form.set(gen.model); quote(); });
$('genbar').addEventListener('click', (e) => {
  if (e.target.closest('[data-gx]')) { setGen(null); return; }
  const n = e.target.closest('[data-gn]'); if (!n) return; gen.n = +n.dataset.gn;
  $('genbar').querySelectorAll('[data-gn]').forEach((b) => { b.classList.toggle('on', b === n); b.setAttribute('aria-pressed', String(b === n)); }); quote();
});
function quote() {
  clearTimeout(genT); if (genAc) genAc.abort(); if (!gen) return; gen.est = null; gen.note = '';
  genT = setTimeout(async () => {
    const g = gen; if (!g) return; let b;
    try { b = S.request(g.model, inp.value.trim() || '…', g.form.read()); } catch (e) { g.note = e.message; upd(); return; }
    genAc = new AbortController();
    try { const v = await S.estimate(b, genAc.signal); g.est = v.estimated_cost; g.note = `~${usd(v.estimated_cost * g.n)}`; } catch (e) { if (e.name === 'AbortError') return; g.note = e.message; }
    if (gen === g) upd();
  }, 450);
}
S.traySubs.add(() => { if (gen) quote(); });
// Bild als Start-/Endbild abgelegt: gleich zu einer Art wechseln, die es annimmt (Referenz → Bild, sonst Video)
const takes = (m, role) => ((m && m.caps && m.caps.inputs) || []).some((i) => i.role === role);
addEventListener('lrs-ref', (e) => { if (!$('chatmain').hidden) e.wait.push(fitModel(e.detail)); });
async function fitModel(role) {
  if (gen && takes(gen.model, role)) return true;
  const kind = role === 'reference' && !gen ? 'image' : 'video'; await setGen(kind);
  const m = gen && !takes(gen.model, role) && gen.list.find((x) => takes(x, role)); if (m) { $('genm').value = m.slug; $('genm').dispatchEvent(new Event('change', { bubbles: true })); }
  return !!m || !!(gen && takes(gen.model, role));
}
async function genTurn(r, text) {
  const g = gen, needs = !(g.model.caps.inputs || []).some((i) => i.min > 0); if (g.sending) return;
  if (!text && needs) { hint(T('Beschreibe, was entstehen soll', 'Describe what to create')); return; }
  let b; try { b = S.request(g.model, text, g.form.read()); } catch (e) { hint(e.message); return; }
  if (!r.models.length && MODELS.length) r.models = [MODELS[0]];
  if (!r.models.length) { S.fail(new Error(T('Ohne Text-Modell bitte „Erzeugen“ verwenden', 'Without a text model please use “Create”'))); return; }
  g.sending = true; sendBtn.disabled = true;
  try {
    const est = g.est, js = (await S.start(g.model, b, g.n)).map((t) => ({ id: t.job_id || '', kind: g.kind, model: t.model, ...(num(t.est) != null || num(est) != null ? { est: num(t.est) ?? est } : {}), ...(t.error ? { error: t.error } : {}) }));
    const tid = r.turn++, note = `[${S.KINDS[g.kind]} ${T('erzeugt', 'generated')}: ${text}]`;
    for (const m of r.models) (r.msgs[m] ||= []).push({ role: 'user', content: text, tid }, { role: 'assistant', content: note, tid, jobs: js.map((j) => ({ ...j })) });
    if (!r.title) r.title = autoTitle(text, 1);
    inp.value = ''; fit(inp, 240); S.tray.splice(0); S.traySubs.forEach((f) => f()); pinBottom = true; touch(r); save(); drawAll();
  } catch (e) { S.fail(e); } finally { g.sending = false; upd(); }
}

// ---- Befehle: „/“ am Anfang, „@“ für die Besetzung ----
let slash = [], sIdx = 0, sReq = 0;
const CMDS = [['image', T('Bild erzeugen', 'Create an image'), 'image'], ['video', T('Video erzeugen', 'Create a video'), 'video'], ['3d', T('3D-Modell erzeugen', 'Create a 3D model'), 'cube'], ['audio', T('Audio erzeugen', 'Create audio'), 'audio']];
const skillList = async () => (await S.load('skills', 'skills')).data || [];
function closeSlash() { slash = []; $('slash').hidden = true; inp.removeAttribute('aria-activedescendant'); }
async function drawSlash() {
  const no = ++sReq, v = inp.value.slice(0, inp.selectionStart), c = !gen && /^\/([\w:.-]*)$/.exec(v), a = /(?:^|\s)@([\p{L}\p{N}_-]*)$/u.exec(v);
  if (!c && !a) { closeSlash(); return; }
  let l = [];
  if (c) {
    const q = c[1].toLowerCase(); l = CMDS.map(([k, d, i]) => ({ k: '/' + k, d, i, run: () => { inp.value = ''; fit(inp, 240); setGen(k); } }));
    try { l = l.concat((await skillList()).map((s) => ({ k: '/skill:' + s.slug, d: s.name + (s.description ? ' – ' + s.description : ''), i: 'zap', run: () => { inp.value = ''; fit(inp, 240); pickSkill(s); } }))); } catch { /* ohne Skills */ }
    l = l.filter((x) => x.k.slice(1).toLowerCase().includes(q));
  } else {
    try { l = (await S.cast()).filter((x) => x.name.toLowerCase().startsWith(a[1].toLowerCase())).map((x) => ({ k: '@' + x.name, d: x.description, i: 'user', run: () => { const p = inp.selectionStart, s = p - a[1].length - 1; inp.setRangeText('@' + x.name + ' ', s, p, 'end'); inp.focus(); upd(); if (gen) quote(); } })); } catch { l = []; }
  }
  if (no !== sReq) return; if (!l.length) { closeSlash(); return; }
  slash = l.slice(0, 12); sIdx = Math.min(sIdx, slash.length - 1); paintSlash();
}
function paintSlash() {
  $('slash').hidden = false; inp.setAttribute('aria-activedescendant', 'sl' + sIdx);
  $('slash').innerHTML = slash.map((x, i) => `<div role="option" id="sl${i}" class="${i === sIdx ? 'on' : ''}" aria-selected="${i === sIdx}" data-si="${i}">${S.IC[x.i] || ''}<b>${esc(x.k)}</b><span class="mut small ell">${esc(x.d || '')}</span></div>`).join('');
  const on = $('slash').querySelector('.on'); if (on) on.scrollIntoView({ block: 'nearest' });
}
function slashKey(e) {
  if (!slash.length || e.isComposing) return false;
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { sIdx = (sIdx + (e.key === 'ArrowDown' ? 1 : slash.length - 1)) % slash.length; paintSlash(); }
  else if (e.key === 'Enter' || e.key === 'Tab') { const x = slash[sIdx]; closeSlash(); sIdx = 0; x.run(); }
  else if (e.key === 'Escape') { e.stopPropagation(); closeSlash(); } else return false;
  e.preventDefault(); return true;
}
$('slash').addEventListener('mousedown', (e) => { const d = e.target.closest('[data-si]'); if (!d) return; e.preventDefault(); const x = slash[+d.dataset.si]; closeSlash(); x.run(); });
inp.addEventListener('blur', () => setTimeout(closeSlash, 150));

// ---- Werkzeuge: MCP-Server und Skill für diesen Chat ----
let conns = null;
function drawTools() {
  const r = cur(); if (!r) return; const n = r.tools.length + (r.skill ? 1 : 0);
  $('toolcnt').textContent = n ? String(n) : T('Werkzeuge', 'Tools'); $('toolbtn').classList.toggle('on', n > 0);
}
function closeTools() { $('toolbox').hidden = true; $('toolbtn').setAttribute('aria-expanded', 'false'); }
$('toolbtn').addEventListener('click', async () => {
  if (!$('toolbox').hidden) { closeTools(); return; }
  $('toolbox').hidden = false; $('toolbtn').setAttribute('aria-expanded', 'true'); paintTools();
  try { conns = (await S.api('connectors')).data || []; } catch (e) { conns = conns || []; S.fail(e); }
  let sk = []; try { sk = await skillList(); } catch { /* ohne Skills */ } paintTools(sk);
});
document.addEventListener('mousedown', (e) => { if (!$('toolbox').hidden && !e.target.closest('#toolbox,#toolbtn')) closeTools(); });
function paintTools(sk) {
  const r = cur(), box = $('toolbox');
  if (!conns) { box.innerHTML = `<div class="mut small">${T('Lädt…', 'Loading…')}</div>`; return; }
  box.innerHTML = `<b class="small">${T('Werkzeuge für diesen Chat', 'Tools for this chat')}</b>` + (conns.map((c) => {
    const n = (c.tools || []).length, ask = (c.tools || []).filter((t) => t.needs_approval).length;
    return `<label class="st-conn"><input type="checkbox" data-conn="${esc(c.name)}"${r.tools.includes(c.name) ? ' checked' : ''}${c.state === 'ready' ? '' : ' disabled'}><span class="grow"><b>${esc(c.label || c.name)}</b><span class="xs mut">${c.state === 'ready' ? `${n} ${T('Werkzeuge', 'tools')}${ask ? ` · ${ask} ${T('mit Rückfrage', 'ask first')}` : ''}` : c.state === 'needs_login' ? T('Anmeldung nötig', 'Sign-in needed') : T('Nicht erreichbar', 'Unavailable')}</span></span>${c.state === 'needs_login' ? `<a class="btn sm" href="${esc(/^\/(?!\/)/.test(c.login_url || '') ? c.login_url : '/settings/connections')}">${T('Anmelden', 'Sign in')}</a>` : ''}</label>`;
  }).join('') || `<div class="mut small">${T('Noch keine Dienste freigegeben', 'No services available yet')}</div>`)
    + (sk && sk.length ? `<label class="small" for="skillsel">Skill</label><select id="skillsel"><option value="">${T('Keiner', 'None')}</option>${sk.map((s) => `<option value="${esc(s.slug)}"${s.slug === r.skill ? ' selected' : ''}>${esc(s.name)}</option>`).join('')}</select>` : '')
    + `<div class="xs mut">${T('Schreibende und teure Aufrufe fragen vorher nach.', 'Writing and expensive calls ask first.')}</div>`;
}
$('toolbox').addEventListener('change', async (e) => {
  const r = cur(), c = e.target.dataset.conn;
  if (c) { r.tools = e.target.checked ? [...new Set([...r.tools, c])] : r.tools.filter((x) => x !== c); touch(r); save(); drawTools(); }
  if (e.target.id === 'skillsel') { const s = (await skillList()).find((x) => x.slug === e.target.value); if (s) pickSkill(s); else { r.skill = ''; r.skill_vars = {}; touch(r); save(); drawTools(); } }
});
async function pickSkill(s) {
  const r = cur(), vs = s.variables || []; let v = {};
  if (vs.length) {
    v = await new Promise((res) => {
      const d = document.createElement('dialog'); d.className = 'st-form';
      d.innerHTML = `<form method="dialog" class="stack"><b>${esc(s.name)}</b>${vs.map((x, i) => `<div class="mfield"><label for="sv${i}">${esc(x.description || x.name)}</label><input id="sv${i}" data-v="${esc(x.name)}" value="${esc((r.skill === s.slug && r.skill_vars[x.name]) || x.default || '')}" maxlength="4000"${x.required ? ' required' : ''}></div>`).join('')}<div class="row u-jc-flex-end"><button type="button" class="btn ghost" data-no>${T('Abbrechen', 'Cancel')}</button><button class="btn pri">${T('Verwenden', 'Use')}</button></div></form>`;
      const end = (o) => { d.close(); d.remove(); res(o); };
      d.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); end(Object.fromEntries([...d.querySelectorAll('[data-v]')].map((x) => [x.dataset.v, x.value]))); });
      d.querySelector('[data-no]').addEventListener('click', () => end(null)); d.addEventListener('cancel', (e) => { e.preventDefault(); end(null); }); document.body.append(d); d.showModal();
    });
    if (!v) { paintTools(await skillList().catch(() => [])); return; }
  }
  r.skill = s.slug; r.skill_vars = v; touch(r); save(); drawTools(); hint(`${T('Skill aktiv', 'Skill active')}: ${s.name}`); inp.focus();
}

// ---- Vorschau neben dem Chat: läuft abgeschottet in einem eigenen Rahmen ohne Netz und ohne Zugriff auf die Seite ----
function closeArtifact() { $('art').hidden = true; $('art').innerHTML = ''; cw.classList.remove('st-split'); }
async function openArtifact(kind, code, b) {
  if (b) b.disabled = true;
  try {
    const a = await S.api('artifacts', { body: { kind, title: titleOf(cur()).slice(0, 80), content: code } }), u = `/api/studio/artifact/${encodeURIComponent(a.id)}`;
    const el = $('art'); el.hidden = false; cw.classList.add('st-split');
    el.innerHTML = `<div class="row st-arth"><b class="small grow">${T('Vorschau', 'Preview')} · ${esc(kind.toUpperCase())}</b><a class="btn ghost icon sm" href="${u}" target="_blank" rel="noopener" aria-label="${T('In neuem Tab öffnen', 'Open in new tab')}" title="${T('In neuem Tab öffnen', 'Open in new tab')}">${S.IC.chevr || '↗'}</a><button type="button" class="btn ghost icon sm" data-artx aria-label="${T('Schließen', 'Close')}">${IC.x || '✕'}</button></div><iframe sandbox="allow-scripts" src="${u}" title="${T('Vorschau', 'Preview')}"></iframe>`;
  } catch (e) { S.fail(e); } finally { if (b) b.disabled = false; }
}
$('art').addEventListener('click', (e) => { if (e.target.closest('[data-artx]')) closeArtifact(); });

// ---- Sprache: aufnehmen und vorlesen ----
let speech = false, rec = null, player = null;
S.settings().then((s) => {
  speech = !!s.speech_model; if (speech && cur()) drawCols();
  $('mic').hidden = !(s.transcription_model && navigator.mediaDevices && window.MediaRecorder);
}, () => {});
$('mic').addEventListener('click', async () => {
  if (rec) { rec.stop(); return; }
  let st; try { st = await navigator.mediaDevices.getUserMedia({ audio: true }); } catch { hint(T('Mikrofon nicht freigegeben', 'Microphone not allowed')); return; }
  const type = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4'].find((t) => MediaRecorder.isTypeSupported(t)), parts = [];
  rec = new MediaRecorder(st, type ? { mimeType: type } : {}); const mic = $('mic'); mic.classList.add('rec'); mic.innerHTML = S.IC.stop || '■'; mic.setAttribute('aria-label', T('Aufnahme beenden', 'Stop recording'));
  const max = setTimeout(() => rec && rec.stop(), 5 * 60e3);
  rec.ondataavailable = (e) => { if (e.data.size) parts.push(e.data); };
  rec.onstop = async () => {
    clearTimeout(max); st.getTracks().forEach((t) => t.stop()); const mt = (rec.mimeType || 'audio/webm').split(';')[0]; rec = null;
    mic.classList.remove('rec'); mic.innerHTML = S.IC.mic || ''; mic.setAttribute('aria-label', T('Sprache aufnehmen', 'Record speech'));
    if (!parts.length) return; mic.disabled = true; hint(T('Wird in Text umgewandelt…', 'Transcribing…'));
    try { const f = new FormData(); f.append('file', new File(parts, 'aufnahme.' + (mt.includes('mp4') ? 'm4a' : 'webm'), { type: mt })); const j = await S.api('transcribe', { body: f }); if (j.text) { inp.setRangeText((inp.value && !/\s$/.test(inp.value) ? ' ' : '') + j.text.trim(), inp.selectionStart, inp.selectionEnd, 'end'); fit(inp, 240); } hintMsg = ''; upd(); inp.focus(); }
    catch (e) { S.fail(e); } mic.disabled = false;
  };
  rec.start();
});
async function say(b, x) {
  if (player) { const same = player.btn === b; player.a.pause(); URL.revokeObjectURL(player.a.src); player = null; if (same) return; }
  const t = String((x && x.content) || '').replace(/```[\s\S]*?```/g, ' ').replace(/[*_`#>|]/g, '').trim().slice(0, 4000); if (!t) return;
  b.disabled = true;
  try { const r = await S.api('speech', { body: { input: t }, raw: true }); const a = new Audio(URL.createObjectURL(await r.blob())); player = { a, btn: b }; a.onended = () => { URL.revokeObjectURL(a.src); player = null; }; await a.play(); }
  catch (e) { S.fail(e); } b.disabled = false;
}

// ---- Abgleich zwischen Geräten (nur wenn der Betreiber ihn erlaubt und der Nutzer ihn einschaltet) ----
let syncOn = false, syncT = 0; const syncQ = new Set();
function syncLater(id) { if (!syncOn) return; syncQ.add(id); clearTimeout(syncT); syncT = setTimeout(pushSync, 1500); }
async function pushSync() {
  for (const id of [...syncQ]) {
    syncQ.delete(id); const r = rooms.find((x) => x.id === id);
    try {
      if (!r) { if (!cur() || cur().id !== id) await S.api(`conversations/${encodeURIComponent(id)}`, { method: 'DELETE' }); continue; }
      if (roomEmpty(r)) continue;
      const c = await S.api('conversations', { body: { id, title: titleOf(r), rev: r.rev || undefined, messages: [], data: serialize([r])[0] } }); r.rev = c.rev;
    } catch (e) {
      if (e.status === 409 && e.body && e.body.data) { const n = sanitizeRoom(e.body.data); if (n) { n.id = id; n.rev = e.body.rev; if (r.updated > n.updated) { r.rev = n.rev; syncQ.add(id); syncT = setTimeout(pushSync, 1500); } else adopt(n); } }
      else if (!e.status || e.status >= 500) { syncQ.add(id); syncT = setTimeout(pushSync, 15000); return; }
      else if (e.status !== 404) console.warn('Abgleich', e.message);
    }
  }
  storeRevs();
}
const storeRevs = () => { try { localStorage.setItem(KEY, JSON.stringify(serialize(rooms))); } catch { /* voll: beim nächsten Speichern gekürzt */ } };
function adopt(n) { const i = rooms.findIndex((x) => x.id === n.id); if (i >= 0) { if (busy.has(n.id)) return; rooms[i] = n; } else rooms.push(n); if (n.id === curId) drawAll(); else drawRooms(); }
async function pullSync() {
  const l = (await S.api('conversations')).data || [], have = new Map(l.map((c) => [c.id, c]));
  for (const c of l) { const r = rooms.find((x) => x.id === c.id); if (r && (r.rev || 0) >= c.rev) continue; const d = await S.api(`conversations/${encodeURIComponent(c.id)}`), n = sanitizeRoom(d.data); if (n) { n.id = c.id; n.rev = d.rev; if (r && r.updated > n.updated) { r.rev = d.rev; syncLater(r.id); } else adopt(n); } }
  if (l.length < 500) for (const r of rooms.slice()) if (r.rev && !have.has(r.id) && !busy.has(r.id)) rooms.splice(rooms.indexOf(r), 1); // anderswo gelöscht
  for (const r of rooms) if (!r.rev) syncLater(r.id);
  storeRevs(); if (!cur()) curId = rooms[0] && rooms[0].id; drawAll(); resumeRuns();
}
async function startSync() {
  let s; try { s = (await S.settings()).sync; } catch { return; }
  if (!s || !s.global) return;
  const note = () => { $('synconoff').checked = syncOn; $('localnote').textContent = syncOn ? T('Chats werden verschlüsselt auf dem Server gespeichert.', 'Chats are stored encrypted on the server.') : T('Chats bleiben nur in diesem Browser.', 'Chats stay in this browser only.'); };
  $('syncbox').hidden = false; syncOn = !!s.on; note(); if (syncOn) pullSync().catch(S.fail);
  $('synconoff').addEventListener('change', async (e) => {
    try {
      if (e.target.checked) { await S.api('sync', { body: { on: true } }); syncOn = true; await pullSync(); }
      else if (await lrConfirm(T('Abgleich ausschalten und alle Chats auf dem Server löschen? In diesem Browser bleiben sie.', 'Turn off sync and delete all chats on the server? They stay in this browser.'), { danger: true })) { await S.api('conversations/purge', { body: {} }); syncOn = false; rooms.forEach((r) => { r.rev = 0; }); storeRevs(); }
    } catch (err) { S.fail(err); } note();
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && syncOn) pullSync().catch(() => {}); });
}

// ---- Seitenleiste, Tastatur, Start ----
const cw = $('cw');
function setSide(open) { cw.classList.toggle('side-open', open); $('openside').setAttribute('aria-expanded', String(open)); }
$('hideside').addEventListener('click', () => { if (innerWidth <= 980) setSide(false); else { cw.classList.add('collapsed'); $('openside').setAttribute('aria-expanded', 'false'); } });
$('openside').addEventListener('click', () => { if (innerWidth <= 980) setSide(!cw.classList.contains('side-open')); else { cw.classList.remove('collapsed'); $('openside').setAttribute('aria-expanded', 'true'); } });
cw.addEventListener('click', (e) => { if (e.target.closest('[data-side]')) { setSide(true); return; } if (cw.classList.contains('side-open') && !e.target.closest('.chatside') && !e.target.closest('#openside')) setSide(false); });
$('newroom').addEventListener('click', () => { const r = cur(); if (r && roomEmpty(r) && !r.title) { inp.focus(); if (innerWidth <= 980) setSide(false); return; } newRoom(); inp.focus(); if (innerWidth <= 980) setSide(false); });
$('rsearch').addEventListener('input', drawRooms);
$('clearrooms').addEventListener('click', async () => {
  if (!rooms.some((r) => !roomEmpty(r))) return;
  if (!await lrConfirm(T('Alle Chats in diesem Browser löschen?', 'Delete all chats in this browser?'), { danger: true })) return;
  rooms.forEach(stopRoom); rooms.forEach((r) => { gone.add(r.id); }); rooms = []; dirty.clear(); curId = null; save(); newRoom();
});
document.addEventListener('keydown', (e) => {
  const mod = e.metaKey || e.ctrlKey;
  if (mod && !e.altKey && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); if ($('picker').classList.contains('open')) closePicker(); else openPicker(); return; }
  if (mod && !e.altKey && e.key === '/') { e.preventDefault(); $('newroom').click(); return; }
  if (e.key !== 'Escape' || e.defaultPrevented) return;
  if ($('picker').classList.contains('open')) { closePicker(); return; }
  if (!$('toolbox').hidden) { closeTools(); $('toolbtn').focus(); return; }
  if (!$('art').hidden) { closeArtifact(); return; }
  if (gen) { setGen(null); return; }
  const pop = document.querySelector('.chatbar .pop.open'); if (pop) { pop.classList.remove('open'); $('setbtn').focus(); return; }
  if (cw.classList.contains('side-open')) { setSide(false); return; }
  const r = cur(); if (isBusy(r)) { e.preventDefault(); stopRoom(r); }
});
document.querySelectorAll('.chatwrap kbd[data-mod]').forEach((k) => { k.textContent = MOD; });
const mq = matchMedia('(max-width: 640px)');
inp.dataset.phLong = inp.placeholder;
const ph = () => { inp.placeholder = mq.matches ? inp.dataset.phShort : inp.dataset.phLong; };
ph(); if (mq.addEventListener) mq.addEventListener('change', ph);
try {
  const pre = (CD.pre || []).filter((m) => INFO[m]).slice(0, MAX_MODELS);
  if (pre.length) {
    const r = cur();
    if (r && roomEmpty(r)) { r.models = pre; touch(r); save(); drawAll(); } else newRoom(pre);
    try { if (!/view=/.test(location.search)) history.replaceState(null, '', location.pathname); } catch { /* egal */ }
  } else if (!cur()) { if (rooms.length) { curId = rooms[0].id; drawAll(); } else newRoom(); }
  else drawAll();
} catch (err) {
  console.error('Chat-Init', err);
  try { rooms = rooms.filter((r) => r.id !== curId); curId = null; newRoom(); } catch { /* nichts mehr zu retten */ }
}
resumeRuns(); startSync();
if (S.SD.view === 'chat') inp.focus();
})();
