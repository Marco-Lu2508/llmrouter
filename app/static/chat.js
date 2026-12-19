(() => {
const CD = JSON.parse(document.getElementById('chat-data').textContent);
const MODELS = CD.models.map(x => x.slug);
const INFO = Object.fromEntries(CD.models.map(x => [x.slug, x]));
const PRE = CD.pre;
const SENDICON = CD.sendicon, COPYI = CD.copyicon, EDITI = CD.editicon, RETRYI = CD.retryicon, BRAINI = CD.brainicon;
const PROMPTS = [["9.9 oder 9.11?","Welche Zahl ist größer?"],["Erdbeer-Test","Wie viele r stecken in „Strawberry“?"],["Gedicht-Rätsel","Schreib ein 12-zeiliges Gedicht über Router"],["Python-Bug","Warum ist [] == False falsch, aber not [] wahr?"],["Erklär's einfach","Wie funktioniert WireGuard in 5 Sätzen?"],["Plan","Plane mir ein Homelab-Backup-Konzept"]];
const CARDS = [["Flaggschiff-Modelle", ["openai","anthropic","google","x-ai"]],["Coding-Modelle", ["anthropic","openai","deepseek","qwen"]],["Reasoning-Modelle", ["deepseek","openai","google","anthropic"]],["Schnell & günstig", ["groq","deepseek","google","mistralai"]]];
const CARD_DESC = { "Flaggschiff-Modelle": "Die stärksten Modelle der großen Labore im direkten Vergleich", "Coding-Modelle": "Für Code, Refactoring und Fehlersuche", "Reasoning-Modelle": "Denken länger nach, für knifflige Aufgaben", "Schnell & günstig": "Kurze Antworten für wenig Geld" };
const MAX_IMG = 4, MAX_IMG_BYTES = 6e6;
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));

// ---- Speicher (nur dieser Browser). Bilder werden NICHT dauerhaft gespeichert (localStorage-Limit) ----
let rooms = [], curId = localStorage.getItem('lr-room');
try { rooms = JSON.parse(localStorage.getItem('lr-rooms') || '[]'); } catch { rooms = []; }
if (!Array.isArray(rooms)) rooms = [];
rooms = rooms.filter(r => r && typeof r === 'object' && r.id).map(r => ({ title: 'Chat', msgs: {}, ...r, models: (Array.isArray(r.models) ? r.models : []).filter(m => INFO[m]), msgs: (r.msgs && typeof r.msgs === 'object') ? r.msgs : {} }));
function save() {
  const slim = rooms.slice(0, 100).map(r => ({ ...r, msgs: Object.fromEntries(Object.entries(r.msgs || {}).map(([m, a]) =>
    [m, a.map(x => x.images ? { ...x, images: undefined, imgcount: x.images.length } : x)])) }));
  try { localStorage.setItem('lr-rooms', JSON.stringify(slim)); }
  catch { rooms = rooms.slice(0, Math.max(5, Math.floor(rooms.length / 2))); try { localStorage.setItem('lr-rooms', JSON.stringify(slim.slice(0, rooms.length))); } catch {} }
  localStorage.setItem('lr-room', curId); drawRooms();
}
const cur = () => rooms.find(r => r.id === curId);
function newRoom(models) {
  const r = { id: Math.random().toString(36).slice(2), title: 'Neuer Chat', created: Date.now(), models: (models || (cur() && cur().models) || MODELS.slice(0, 1)).filter(m => INFO[m]),
              msgs: {}, system: '', temperature: '', max_tokens: '', reasoning: '', tier: '' };
  rooms.unshift(r); curId = r.id; save(); draw();
}
const roomCost = (r) => Object.values(r.msgs || {}).flat().reduce((s, x) => s + (x.meta && x.meta.cost ? +x.meta.cost : 0), 0);
function drawRooms() {
  const q = ($('rsearch').value || '').toLowerCase();
  const list = rooms.filter(r => !q || r.title.toLowerCase().includes(q) || Object.values(r.msgs || {}).flat().some(x => (x.content || '').toLowerCase().includes(q)));
  $('rcount').textContent = rooms.length + ' Chat' + (rooms.length === 1 ? '' : 's');
  $('rooms').innerHTML = list.map(r => `<div class="room ${r.id === curId ? 'on' : ''}" data-id="${esc(r.id)}" title="${esc(r.title)}"><span class="ell">${esc(r.title)}</span><button class="x" data-del="${esc(r.id)}" aria-label="${window.LR_TR ? LR_TR('Löschen', 'Delete') : 'Löschen'}">✕</button></div>`).join('') || `<div class="empty small">${window.LR_TR ? LR_TR('Keine Chats', 'No chats') : 'Keine Chats'}</div>`;
  $('rooms').querySelectorAll('.room').forEach(el => {
    el.onclick = (e) => { if (e.target.dataset.del) { rooms = rooms.filter(r => r.id !== e.target.dataset.del); if (curId === e.target.dataset.del) curId = rooms[0] && rooms[0].id; if (!rooms.length) return newRoom(); save(); draw(); return; } curId = el.dataset.id; save(); draw(); if (innerWidth < 900) $('cw').classList.remove('side-open'); };
    el.ondblclick = () => { const r = rooms.find(x => x.id === el.dataset.id); const t = prompt(window.LR_TR ? LR_TR('Chat umbenennen', 'Rename chat') : 'Chat umbenennen', r.title); if (t && t.trim()) { r.title = t.trim().slice(0, 80); save(); } };
  });
  const r = cur(); const c = r ? roomCost(r) : 0;
  $('roomcost').textContent = c ? `${window.LR_TR ? LR_TR('Dieser Chat', 'This chat') : 'Dieser Chat'}: ${lrFmt.usd(c)}` : '';
}

// ---- Markdown (eigener, sicherer Renderer: erst escapen, dann nur bekannte Muster) ----
// URL aus escapetem Text erneut prüfen: erst Entities dekodieren, dann nur http(s) mit Host zulassen.
function safeLink(u) {
  const d = String(u).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  try { const x = new URL(decodeURI(d)); return (x.protocol === 'http:' || x.protocol === 'https:') && x.host ? x.href : null; } catch { return null; }
}
function inline(s) {
  return s.replace(/`([^`\n]+)`/g, (_, c) => `<code>${c}</code>`)
    .replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>').replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<i>$2</i>')
    .replace(/~~([^~\n]+)~~/g, '<s>$1</s>')
    .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, t, u) => { const h = safeLink(u); return h ? `<a href="${esc(h)}" target="_blank" rel="noopener noreferrer" class="link">${t}</a>` : t; })
    .replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (_, p, u) => { const h = safeLink(u); return h ? `${p}<a href="${esc(h)}" target="_blank" rel="noopener noreferrer" class="link">${esc(h)}</a>` : p + u; });
}
function md(src) {
  const out = []; const lines = String(src || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])).split('\n'); let i = 0;
  while (i < lines.length) {
    const ln = lines[i];
    const fence = ln.match(/^```\s*([\w+#.-]*)\s*$/);
    if (fence) {
      const buf = []; i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) buf.push(lines[i++]);
      i++;
      out.push(`<div class="codeblk"><div class="codeh"><span>${fence[1] || 'code'}</span><button type="button" class="cbtn" data-copycode>${COPYI} ${window.LR_TR ? LR_TR('Kopieren', 'Copy') : 'Kopieren'}</button></div><pre><code>${buf.join('\n')}</code></pre></div>`);
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(ln) && i + 1 < lines.length && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[i + 1]) && lines[i + 1].includes('-')) {
      const row = (l) => l.trim().replace(/^\||\|$/g, '').split('|').map(c => inline(c.trim()));
      const head = row(ln); i += 2; const body = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) body.push(row(lines[i++]));
      out.push(`<div class="mdtbl"><table><thead><tr>${head.map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>${body.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
      continue;
    }
    const h = ln.match(/^(#{1,4})\s+(.*)$/);
    if (h) { out.push(`<h${h[1].length + 2} class="mdh">${inline(h[2])}</h${h[1].length + 2}>`); i++; continue; }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(ln)) {
      const ordered = /^\s*\d/.test(ln); const items = [];
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) items.push(inline(lines[i++].replace(/^\s*([-*+]|\d+[.)])\s+/, '')));
      out.push(`<${ordered ? 'ol' : 'ul'}>${items.map(x => `<li>${x}</li>`).join('')}</${ordered ? 'ol' : 'ul'}>`);
      continue;
    }
    if (/^&gt;\s?/.test(ln)) { const q = []; while (i < lines.length && /^&gt;\s?/.test(lines[i])) q.push(inline(lines[i++].replace(/^&gt;\s?/, ''))); out.push(`<blockquote>${q.join('<br>')}</blockquote>`); continue; }
    if (/^\s*(---|\*\*\*)\s*$/.test(ln)) { out.push('<hr>'); i++; continue; }
    if (!ln.trim()) { i++; continue; }
    const para = []; while (i < lines.length && lines[i].trim() && !/^(```|#{1,4}\s|\s*([-*+]|\d+[.)])\s|&gt;)/.test(lines[i])) para.push(inline(lines[i++]));
    out.push(`<p>${para.join('<br>')}</p>`);
  }
  return out.join('');
}

// ---- Zeichnen ----
function draw() {
  const r = cur(); if (!r) return newRoom();
  $('sys').value = r.system || ''; $('temp').value = r.temperature || ''; $('maxt').value = r.max_tokens || '';
  fillReasoning(r); fillTier(r);
  $('chips').innerHTML = r.models.map(m => `<span class="mchip">${INFO[m].logo}<a href="/${esc(m)}" class="small" style="font-weight:500" target="_blank">${esc(INFO[m].name)}</a><button aria-label="${window.LR_TR ? LR_TR('Entfernen', 'Remove') : 'Entfernen'}" data-rm="${esc(m)}">✕</button></span>`).join('');
  $('chips').querySelectorAll('[data-rm]').forEach(b => b.onclick = () => { r.models = r.models.filter(x => x !== b.dataset.rm); save(); draw(); });
  const empty = !Object.values(r.msgs).some(a => a.length);
  if (empty) {
    $('cols').style.display = 'block';
    $('cols').innerHTML = `<div class="empty-chat">${r.models.length ? '' : `<p class="mut">${window.LR_TR ? LR_TR('Wähle oben ein oder mehrere Modelle – bis zu 4 antworten nebeneinander.', 'Pick one or more models above — up to 4 answer side by side.') : 'Wähle oben ein oder mehrere Modelle – bis zu 4 antworten nebeneinander.'}</p>`}
      <h2 class="chat-hello">${window.LR_TR ? LR_TR('Womit fangen wir an?', 'What shall we start with?') : 'Womit fangen wir an?'}</h2>
      <div class="ccards">${CARDS.map(([t, a]) => `<button class="ccard" data-auth="${esc(JSON.stringify(a))}"><b>${t}</b><span class="cdesc">${esc(CARD_DESC[t] || '')}</span><span class="logos">${a.map(x => logoFor(x)).join('')}</span></button>`).join('')}</div>
      <div class="prompts">${PROMPTS.map(([t, s]) => `<button class="prompt" data-p="${esc(s)}"><b>${t}</b><span>${s}</span></button>`).join('')}</div></div>`;
    $('cols').querySelectorAll('.ccard').forEach(b => b.onclick = () => { const a = JSON.parse(b.dataset.auth); const pick = []; for (const au of a) { const m = MODELS.find(x => INFO[x].author === au && !pick.includes(x)); if (m) pick.push(m); } if (pick.length) { r.models = pick.slice(0, 3); save(); draw(); } });
    $('cols').querySelectorAll('.prompt').forEach(b => b.onclick = () => { inp.value = b.dataset.p; inp.focus(); upd(); });
  } else {
    $('cols').style.display = 'grid'; $('cols').classList.toggle('one', r.models.length === 1);
    $('cols').innerHTML = r.models.map(m => `<div class="chatcol" data-m="${esc(m)}"><div class="colh">${INFO[m].logo}<b class="ell">${esc(INFO[m].name)}</b><span class="grow"></span><span class="livechip" data-live></span></div><div data-msgs></div></div>`).join('');
    for (const m of r.models) renderCol(m, true);
  }
  upd(); drawRooms();
}
function fillReasoning(r) {
  const sel = $('reff');
  const ORDER = ['minimal', 'low', 'medium', 'high', 'xhigh', 'max'];
  const rls = (r.models || []).map(m => INFO[m] && INFO[m].rl).filter(Boolean);
  const lv = new Set(); let off = false, toggle = false, dflt = null;
  for (const x of rls) { (x.levels || []).forEach(l => lv.add(l)); if (x.can_off) off = true; if (x.mode === 'toggle') toggle = true; if (!dflt && x.default) dflt = x.default; }
  const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  const opts = [['', rls.length ? `${TR('Standard', 'Default')}${dflt ? ' (' + dflt + ')' : ''}` : TR('kein Reasoning', 'no reasoning')]];
  if (off) opts.push(['none', TR('aus', 'off')]);
  if (toggle && !lv.size) opts.push(['high', TR('an', 'on')]);
  ORDER.filter(l => lv.has(l)).forEach(l => opts.push([l, l]));
  sel.innerHTML = opts.map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join('');
  sel.disabled = !rls.length;
  sel.value = opts.some(o => o[0] === (r.reasoning || '')) ? (r.reasoning || '') : '';
}
// Service-Tier: nur Tiers, die ALLE gewählten Modelle können (sonst würde ein Modell mit 400 abbrechen)
function fillTier(r) {
  const sel = $('tier'); const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  const L = { flex: TR('Flex – günstiger', 'Flex – cheaper'), fast: TR('Fast – schneller', 'Fast – faster'), ultrafast: 'Ultrafast' };
  const sets = (r.models || []).map(m => new Set((INFO[m] && INFO[m].tiers) || []));
  const common = ['flex', 'fast', 'ultrafast'].filter(t => sets.length && sets.every(s => s.has(t)));
  sel.innerHTML = [['', TR('Standard', 'Default')], ...common.map(t => [t, L[t]])].map(([v, t]) => `<option value="${v}">${t}</option>`).join('');
  sel.disabled = !common.length;
  sel.value = common.includes(r.tier) ? r.tier : '';
}
function logoFor(a) { const m = MODELS.find(x => INFO[x].author === a); return m ? INFO[m].logo : ''; }
function metaHtml(mt) {
  if (!mt || typeof mt !== 'object') return '';
  if (mt.aborted) return '<span class="xs mut">abgebrochen</span>';
  return `<span>${esc(mt.prov)}</span>${mt.tier && mt.tier !== 'standard' ? `<span class="pill">${esc(mt.tier)}</span>` : ''}<span>${lrFmt.int(mt.pt)} in · ${lrFmt.int(mt.ct)} out</span>${mt.tps ? `<span>${lrFmt.tps(mt.tps)}</span>` : ''}${mt.ttft != null ? `<span>TTFT ${lrFmt.ms(mt.ttft)}</span>` : ''}${mt.cost != null ? `<span>${lrFmt.usd(+mt.cost)}</span>` : ''}`;
}
function msgHtml(x, i, m, last) {
  const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  const imgs = (x.images || []).map(u => `<img src="${esc(u)}" alt="${TR('Bild', 'Image')}" class="msgimg">`).join('') + (x.imgcount && !x.images ? `<div class="xs mut">${x.imgcount} ${TR('Bild', 'image')}${x.imgcount > 1 ? TR('(nicht gespeichert)', 's (not stored)') : ''}</div>` : '');
  if (x.role === 'user') return `<div class="msg user" data-i="${i}">${imgs}<div class="mdx">${md(x.content)}</div><div class="macts"><button type="button" data-act="edit" data-i="${i}" title="${TR('Bearbeiten', 'Edit')}" aria-label="${TR('Bearbeiten', 'Edit')}">${EDITI}</button><button type="button" data-act="copy" data-i="${i}" title="${TR('Kopieren', 'Copy')}" aria-label="${TR('Kopieren', 'Copy')}">${COPYI}</button></div></div>`;
  const think = x.reasoning ? `<details class="think" ${!x.content && x.streaming ? 'open' : ''}><summary>${BRAINI} ${TR('Denkprozess', 'Reasoning')}${x.streaming && !x.content ? ' …' : ''}</summary><div>${esc(x.reasoning)}</div></details>` : '';
  const typing = x.streaming && !x.content && !x.reasoning ? '<span class="typing"><i></i><i></i><i></i></span>' : '';
  return `<div class="msg assistant${x.err ? ' err' : ''}" data-i="${i}">${think}${typing}<div class="mdx">${x.err ? esc(x.content) : md(x.content)}</div>
    ${x.streaming ? '' : `<div class="macts">${metaHtml(x.meta)}<span class="grow"></span><button type="button" data-act="copy" data-i="${i}" title="${TR('Kopieren', 'Copy')}" aria-label="${TR('Antwort kopieren', 'Copy answer')}">${COPYI}</button>${last ? `<button type="button" data-act="retry" data-m="${esc(m)}" title="${TR('Neu generieren', 'Regenerate')}" aria-label="${TR('Neu generieren', 'Regenerate')}">${RETRYI}</button>` : ''}</div>`}</div>`;
}
function renderCol(m, force) {
  const col = document.querySelector(`.chatcol[data-m="${CSS.escape(m)}"] [data-msgs]`); if (!col) return;
  const box = col.parentElement, atBottom = force || box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  const arr = cur().msgs[m] || [];
  const lastA = arr.map(x => x.role).lastIndexOf('assistant');
  col.innerHTML = arr.map((x, i) => msgHtml(x, i, m, i === lastA)).join('');
  if (atBottom) box.scrollTop = box.scrollHeight;
}
// Aktionen in Nachrichten (Kopieren, Code kopieren, Bearbeiten, Neu generieren)
$('cols').addEventListener('click', async (e) => {
  const cc = e.target.closest('[data-copycode]');
  if (cc) { await navigator.clipboard.writeText(cc.closest('.codeblk').querySelector('code').innerText); const o = cc.innerHTML; cc.innerHTML = '✓ ' + (window.LR_TR ? LR_TR('Kopiert', 'Copied') : 'Kopiert'); setTimeout(() => { cc.innerHTML = o; }, 1400); return; }
  const b = e.target.closest('[data-act]'); if (!b || busy) return;
  const r = cur(), colm = b.closest('.chatcol').dataset.m, i = +b.dataset.i;
  if (b.dataset.act === 'copy') { await navigator.clipboard.writeText(r.msgs[colm][i].content || ''); b.innerHTML = '✓'; setTimeout(() => { b.innerHTML = COPYI; }, 1200); }
  if (b.dataset.act === 'retry') {   // letzte Antwort dieses Modells verwerfen und neu holen
    const a = r.msgs[colm]; while (a.length && a[a.length - 1].role === 'assistant') a.pop();
    save(); draw(); await runAll([colm]);
  }
  if (b.dataset.act === 'edit') {    // Nachricht + alles danach (in ALLEN Spalten an derselben Stelle) zurück ins Eingabefeld
    const x = r.msgs[colm][i]; inp.value = x.content || ''; pending = (x.images || []).slice(); drawAttach();
    const userIdx = r.msgs[colm].slice(0, i + 1).filter(y => y.role === 'user').length - 1;
    for (const mm of Object.keys(r.msgs)) { let n = -1; const a = r.msgs[mm]; const cut = a.findIndex(y => y.role === 'user' && ++n === userIdx); if (cut >= 0) a.splice(cut); }
    save(); draw(); inp.focus(); inp.dispatchEvent(new Event('input'));
  }
});

// ---- Picker ----
let pidx = 0;
function openPicker() { $('picker').classList.add('open'); $('psearch').value = ''; drawPicker(); $('psearch').focus(); }
function closePicker() { $('picker').classList.remove('open'); }
function drawPicker() {
  const q = $('psearch').value.toLowerCase().split(/\s+/).filter(Boolean), r = cur();
  const list = MODELS.filter(m => q.every(t => (m + ' ' + INFO[m].name).toLowerCase().includes(t))).slice(0, 80);
  pidx = Math.min(pidx, Math.max(0, list.length - 1));
  $('plist').innerHTML = list.map((m, i) => `<div class="it ${i === pidx ? 'on' : ''} ${r.models.includes(m) ? 'sel' : ''}" data-m="${esc(m)}">${INFO[m].logo}<div class="grow"><div style="font-weight:500">${esc(INFO[m].name)}</div><div class="xs mut mono">${esc(m)}${INFO[m].img ? ' · ' + (window.LR_TR ? LR_TR('Bilder', 'Images') : 'Bilder') : ''}${INFO[m].rl ? ' · Reasoning' : ''}</div></div><span class="xs mut num">$${+(+INFO[m].pin).toFixed(3)}/$${+(+INFO[m].pout).toFixed(3)}</span>${r.models.includes(m) ? '<span class="pill acc">✓</span>' : ''}</div>`).join('') || `<div class="empty">${window.LR_TR ? LR_TR('Nichts gefunden', 'Nothing found') : 'Nichts gefunden'}</div>`;
  $('plist').querySelectorAll('.it').forEach(el => el.onclick = () => toggleModel(el.dataset.m));
  const on = $('plist').querySelector('.it.on'); if (on) on.scrollIntoView({ block: 'nearest' });
}
function toggleModel(m) { const r = cur(); r.models = r.models.includes(m) ? r.models.filter(x => x !== m) : [...r.models, m].slice(-4); save(); draw(); drawPicker(); }
$('psearch').oninput = () => { pidx = 0; drawPicker(); };
$('psearch').onkeydown = (e) => { const its = [...$('plist').querySelectorAll('.it')]; if (e.key === 'ArrowDown') { pidx = Math.min(its.length - 1, pidx + 1); drawPicker(); e.preventDefault(); } if (e.key === 'ArrowUp') { pidx = Math.max(0, pidx - 1); drawPicker(); e.preventDefault(); } if (e.key === 'Enter' && its[pidx]) { toggleModel(its[pidx].dataset.m); } if (e.key === 'Escape') closePicker(); };
$('picker').onclick = (e) => { if (e.target.id === 'picker') closePicker(); };
document.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'j') { e.preventDefault(); openPicker(); }
  if ((e.metaKey || e.ctrlKey) && e.key === '/') { e.preventDefault(); newRoom(); }
  if (e.key === 'Escape' && busy) ctrls.forEach(c => c.abort());
});

// ---- Bilder anhängen (Datei, Drag & Drop, Einfügen) ----
let pending = [];
function drawAttach() {
  $('attachs').innerHTML = pending.map((u, i) => `<span class="att"><img src="${esc(u)}" alt=""><button type="button" data-ri="${i}" aria-label="${window.LR_TR ? LR_TR('Bild entfernen', 'Remove image') : 'Bild entfernen'}">✕</button></span>`).join('');
  $('attachs').querySelectorAll('[data-ri]').forEach(b => b.onclick = () => { pending.splice(+b.dataset.ri, 1); drawAttach(); upd(); });
  upd();
}
function addFiles(files) {
  for (const f of files) {
    if (f.type !== undefined && !/^image\/(png|jpeg|webp|gif)$/.test(f.type)) continue;
    if (pending.length >= MAX_IMG) { hint((window.LR_TR ? LR_TR('max.', 'max.') : 'max.') + ` ${MAX_IMG} ` + (window.LR_TR ? LR_TR('Bilder', 'images') : 'Bilder')); break; }
    if (f.size > MAX_IMG_BYTES) { hint(window.LR_TR ? LR_TR('Bild zu groß (max. 6 MB)', 'Image too large (max. 6 MB)') : 'Bild zu groß (max. 6 MB)'); continue; }
    const rd = new FileReader(); rd.onload = () => { pending.push(rd.result); drawAttach(); }; rd.readAsDataURL(f);
  }
}
$('file').addEventListener('change', (e) => { addFiles(e.target.files); e.target.value = ''; });
document.addEventListener('paste', (e) => { if (e.target !== $('inp')) return; const fs = [...(e.clipboardData.files || [])]; if (fs.length) { e.preventDefault(); addFiles(fs); } });
['dragover', 'drop'].forEach(t => $('f').addEventListener(t, (e) => { e.preventDefault(); if (t === 'drop') addFiles(e.dataTransfer.files); $('f').classList.toggle('drag', t === 'dragover'); }));
$('f').addEventListener('dragleave', () => $('f').classList.remove('drag'));
let hintT;
function hint(t) { $('hint').textContent = t; clearTimeout(hintT); hintT = setTimeout(upd, 2500); }

// ---- Senden – an alle gewählten Modelle parallel ----
const inp = $('inp'), send = $('send');
function upd() {
  const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  const r = cur();
  send.disabled = !busy && ((!inp.value.trim() && !pending.length) || !(r && r.models.length));
  send.innerHTML = busy ? '■' : SENDICON; send.setAttribute('aria-label', busy ? TR('Stoppen', 'Stop') : TR('Senden', 'Send'));
  const noimg = pending.length && r ? r.models.filter(m => !INFO[m].img) : [];
  $('hint').textContent = noimg.length ? `${TR('kann keine Bilder', 'cannot handle images')}: ${noimg.map(m => INFO[m].name).join(', ')}` : (r && r.models.length > 1 ? `${TR('an', 'to')} ${r.models.length} ${TR('Modelle', 'models')}` : '');
}
inp.addEventListener('input', () => { inp.style.height = 'auto'; inp.style.height = Math.min(240, inp.scrollHeight) + 'px'; upd(); });
inp.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); $('f').requestSubmit(); } });
let busy = false, ctrls = [];
$('f').onsubmit = async (e) => {
  e.preventDefault();
  if (busy) { ctrls.forEach(c => c.abort()); return; }
  const text = inp.value.trim(), r = cur(); if ((!text && !pending.length) || !r.models.length) return;
  const imgs = pending.slice(); pending = []; drawAttach();
  inp.value = ''; inp.style.height = 'auto';
  if (r.title === 'Neuer Chat') r.title = (text || 'Bild').slice(0, 48);
  for (const m of r.models) (r.msgs[m] ||= []).push({ role: 'user', content: text, ...(imgs.length ? { images: imgs } : {}) });
  save(); draw();
  await runAll(r.models);
};
async function runAll(models) {
  const r = cur(); busy = true; upd();
  await Promise.all(models.map(m => runOne(r, m)));
  busy = false; ctrls = []; save(); upd(); drawRooms(); inp.focus();
}
function apiMsg(x, m) {
  if (x.role === 'user' && x.images && x.images.length && INFO[m].img)
    return { role: 'user', content: [...(x.content ? [{ type: 'text', text: x.content }] : []), ...x.images.map(u => ({ type: 'image_url', image_url: { url: u } }))] };
  return { role: x.role, content: x.content || (x.images ? '[Bild]' : '') };
}
async function runOne(r, m) {
  const hist = r.msgs[m].filter(x => !x.err && !(x.meta && x.meta.aborted && !x.content)).map(x => apiMsg(x, m));
  if (r.system) hist.unshift({ role: 'system', content: r.system });
  const out = { role: 'assistant', content: '', reasoning: '', streaming: true }; r.msgs[m].push(out);
  const ctrl = new AbortController(); ctrls.push(ctrl);
  const body = { model: m, messages: hist, stream: true, stream_options: { include_usage: true } };
  if (r.temperature !== '' && r.temperature != null) body.temperature = +r.temperature;
  if (r.max_tokens) body.max_tokens = +r.max_tokens;
  if (r.reasoning === 'none') body.reasoning = { enabled: false };
  else if (r.reasoning) body.reasoning = { effort: r.reasoning };
  if (r.tier && (INFO[m].tiers || []).includes(r.tier)) body.service_tier = r.tier;
  const t0 = performance.now(); let first = null, chars = 0, usage = null, prov = '', tier = null, raf = 0;
  const live = () => document.querySelector(`.chatcol[data-m="${CSS.escape(m)}"] [data-live]`);
  const paint = () => { if (raf) return; raf = requestAnimationFrame(() => { raf = 0; renderCol(m);
    const el = first ? (performance.now() - first) / 1000 : 0, l = live();
    if (l) l.innerHTML = first ? `<span class="dot live"></span> ${lrFmt.tps(el > .25 ? (chars / 4) / el : null)}` : (window.LR_TR ? LR_TR('wartet…', 'waiting…') : 'wartet…'); }); };
  renderCol(m, true);
  try {
    const resp = await fetch('/api/chat', { method: 'POST', signal: ctrl.signal, headers: { 'content-type': 'application/json', 'x-csrf-token': lrCSRF(), 'x-title': 'Web-Chat' }, body: JSON.stringify(body) });
    prov = resp.headers.get('x-llmrouter-provider') || '';
    if (!resp.ok) { const j = await resp.json().catch(() => ({})); throw new Error((j.error && j.error.message) || ('HTTP ' + resp.status)); }
    const rd = resp.body.getReader(), dec = new TextDecoder(); let buf = '';
    for (;;) {
      const { done, value } = await rd.read(); if (done) break;
      buf += dec.decode(value, { stream: true }); let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
        if (!line.startsWith('data:')) continue; const d = line.slice(5).trim(); if (d === '[DONE]') continue;
        let j; try { j = JSON.parse(d); } catch { continue; }
        if (j.error) throw new Error(j.error.message || 'Fehler');
        if (j.usage) usage = j.usage;
        if (j.service_tier) tier = j.service_tier;
        for (const c of j.choices || []) { const dl = c.delta || {}; const p = dl.content || '', rs = dl.reasoning || dl.reasoning_content || '';
          if ((p || rs) && first === null) first = performance.now(); chars += p.length + rs.length; out.content += p; out.reasoning += rs; }
      }
      paint();
    }
    const gen = first ? (performance.now() - first) / 1000 : 0, ct = usage ? usage.completion_tokens : Math.round(chars / 4);
    out.meta = { prov, tier: tier === 'priority' ? 'fast' : tier === 'default' ? null : tier, pt: usage ? usage.prompt_tokens : 0, ct, tps: gen > .1 ? ct / gen : null, ttft: first ? first - t0 : null, cost: usage && usage.cost != null ? usage.cost : null };
    if (!out.content && !out.reasoning) out.content = window.LR_TR ? LR_TR('_(leere Antwort)_', '_(empty answer)_') : '_(leere Antwort)_';
  } catch (err) {
    if (err.name === 'AbortError') out.meta = { aborted: true };
    else { out.content = '⚠ ' + err.message; out.err = true; }
  }
  delete out.streaming;
  if (raf) cancelAnimationFrame(raf);
  const l = live(); if (l) l.innerHTML = '';
  renderCol(m);
}

// ---- Export als Markdown ----
$('export').addEventListener('click', () => {
  const r = cur(); if (!r) return;
  const parts = [`# ${r.title}`, ''];
  for (const m of r.models) {
    parts.push(`## ${INFO[m] ? INFO[m].name : m}`, '');
    for (const x of r.msgs[m] || []) parts.push(`**${x.role === 'user' ? 'Du' : 'Antwort'}:**`, '', x.content || '', '');
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([parts.join('\n')], { type: 'text/markdown' }));
  a.download = (r.title || 'chat').replace(/[^\w äöüÄÖÜß-]+/g, '').trim().slice(0, 40) + '.md'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
});



$('hideside').addEventListener('click', () => { $('cw').classList.add('collapsed'); $('cw').classList.remove('side-open'); });
$('openside').addEventListener('click', () => { if (innerWidth < 900) $('cw').classList.toggle('side-open'); else $('cw').classList.remove('collapsed'); });
$('cw').addEventListener('click', (e) => { if ($('cw').classList.contains('side-open') && !e.target.closest('.chatside') && !e.target.closest('#openside')) $('cw').classList.remove('side-open'); });
$('newroom').addEventListener('click', () => newRoom());
$('rsearch').addEventListener('input', drawRooms);
$('clearrooms').addEventListener('click', () => { if (confirm('Alle Chats löschen?')) { rooms = []; save(); newRoom(); } });
$('addmodel').addEventListener('click', openPicker);
document.querySelectorAll('[data-setting]').forEach(el => el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', () => { cur()[el.dataset.setting] = el.value; save(); }));
try {
if (innerWidth < 600) inp.placeholder = 'Frag irgendwas…';
if (!/Mac|iPhone|iPad/.test(navigator.platform)) document.querySelectorAll('.chatwrap kbd.k').forEach(k => { if (k.textContent === '⌘') k.textContent = 'Strg'; });
if (PRE.length) newRoom(PRE); else if (!cur()) newRoom(); else draw();
drawRooms();
} catch (err) { console.error('Chat-Init', err); try { rooms = rooms.filter(r => r.id !== curId); curId = null; newRoom(); } catch {} }
inp.focus();
})();
