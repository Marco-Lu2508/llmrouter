// Studio-Ansichten: Mediathek, Besetzung, Storyboard. „Erzeugen“ steckt in media.js, der Chat in chat.js.
(() => {
'use strict';
const S = window.LRS, { $, D, T, IC, esc, usd, api, fail, toast, KINDS } = S;
const VIEWS = ['chat', 'create', 'library', 'cast', 'board'];
const opened = new Set();
let view = S.SD.view || 'chat';
// ---- Umschalten zwischen den Ansichten (ohne Neuladen, laufende Antworten bleiben erhalten) ----
function show(v, push) {
  view = VIEWS.includes(v) ? v : 'chat';
  D.querySelectorAll('[data-pane]').forEach((p) => { p.hidden = p.dataset.pane !== view; });
  D.querySelectorAll('[data-view]').forEach((a) => { const on = a.dataset.view === view; a.classList.toggle('on', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  $('cw').classList.toggle('st-view', view !== 'chat');
  if (push) history.pushState({ v: view }, '', view === 'chat' ? '/chat' : `/chat?view=${view}`);
  if (innerWidth <= 980) $('cw').classList.remove('side-open');
  if (!opened.has(view)) { opened.add(view); if (view === 'library') lib(true); if (view === 'cast') drawCast(true); if (view === 'board') boards(); }
  else if (view === 'library') lib(true);
  dispatchEvent(new CustomEvent('lrs-view', { detail: view }));
}
D.addEventListener('click', (e) => { const a = e.target.closest('[data-view]'); if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return; e.preventDefault(); show(a.dataset.view, true); });
addEventListener('popstate', () => show(new URLSearchParams(location.search).get('view') || (location.pathname === '/playground' ? 'create' : 'chat')));
S.show = show;
const empty = (icon, title, text) => `<div class="st-empty">${IC[icon] || ''}<b>${esc(title)}</b><span class="mut small">${esc(text)}</span></div>`;

// ---- Mediathek ----
let next = null, items = [], libReq = 0;
async function lib(fresh) {
  const f = new FormData($('lib-f')), q = new URLSearchParams(); const no = ++libReq;
  for (const [k, v] of f) if (v) q.set(k, v);
  q.set('limit', '48'); if (!fresh && next) q.set('before', next);
  try {
    const r = await api(`assets?${q}`); if (no !== libReq) return;
    items = fresh ? r.data : items.concat(r.data); next = r.next || null; drawLib();
    if (fresh) { const c = await api('collections'); $('lib-cols').innerHTML = (c.data || []).map((x) => `<option value="${esc(x.name || x)}">`).join(''); }
  } catch (e) { if (no === libReq) $('lib-g').innerHTML = `<div class="flash bad small">${esc(e.message)}</div>`; }
}
function drawLib() {
  $('lib-g').innerHTML = items.map((x) => `<button type="button" class="st-tile" data-asset="${esc(x.id)}" title="${esc(x.prompt || x.name || '')}">${S.thumb(x)}${x.kind !== 'image' ? `<span class="st-kind">${IC[x.kind === '3d' ? 'cube' : x.kind] || ''}</span>` : ''}${x.favorite ? `<span class="st-fav">${IC.star || ''}</span>` : ''}<span class="st-cap ell">${esc(x.prompt || x.name || KINDS[x.kind] || x.kind)}</span></button>`).join('')
    || empty('image', T('Noch nichts hier', 'Nothing here yet'), T('Erzeugte Bilder, Videos, Töne und 3D-Modelle landen automatisch in dieser Mediathek. Nur du siehst sie.', 'Generated images, videos, audio and 3D models are collected here automatically. Only you can see them.'));
  $('lib-more').hidden = !next;
}
$('lib-f').addEventListener('input', (() => { let t; return () => { clearTimeout(t); t = setTimeout(() => lib(true), 250); }; })());
$('lib-f').addEventListener('submit', (e) => { e.preventDefault(); lib(true); });
$('lib-more').addEventListener('click', () => lib(false));
$('lib-up').addEventListener('click', async () => {
  const f = await S.pickFile('image/*,video/*,audio/*,.glb'); if (!f) return;
  const fd = new FormData(); fd.append('file', f, f.name);
  try { await api('assets', { body: fd }); await lib(true); toast(T('Hochgeladen', 'Uploaded')); } catch (e) { fail(e); }
});
$('lib-g').addEventListener('click', (e) => { const b = e.target.closest('[data-asset]'); if (b) detail(items.find((x) => x.id === b.dataset.asset)); });
function dialog(cls, html, label) {
  const d = D.createElement('dialog'); d.className = cls; d.setAttribute('aria-label', label || '');
  d.innerHTML = html; d.addEventListener('close', () => d.remove());
  d.addEventListener('click', (e) => { if (e.target === d || e.target.closest('[data-close]')) d.close(); });
  D.body.append(d); d.showModal(); return d;
}
function detail(x) {
  if (!x) return;
  const pr = Object.entries(x.params || {}).filter(([, v]) => v != null && typeof v !== 'object');
  const d = dialog('st-detail', `<div class="st-dmedia">${S.mediaHtml({ kind: x.kind, url: x.url, ref: x.ref })}</div><div class="st-dinfo">
    <div class="row between"><b>${esc(KINDS[x.kind] || x.kind)}</b><button type="button" class="btn ghost icon sm" data-close aria-label="${T('Schließen', 'Close')}">${IC.x || '✕'}</button></div>
    ${x.prompt ? `<p class="st-prompt">${esc(x.prompt)}</p>` : ''}
    <div class="xs mut">${esc([x.model, new Date(x.created_at * 1000).toLocaleString(), ...pr.map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join(' · '))}</div>
    <label for="dcol">${T('Sammlung', 'Collection')}</label><input id="dcol" list="lib-cols" value="${esc(x.collection || '')}" maxlength="80">
    <div class="row wrap"><button type="button" class="btn sm" data-d="fav">${IC.star || ''} ${x.favorite ? T('Kein Favorit mehr', 'Remove favourite') : T('Favorit', 'Favourite')}</button>
    ${x.prompt ? `<button type="button" class="btn sm" data-d="again">${IC.retry || ''} ${T('Noch einmal verwenden', 'Reuse')}</button>` : ''}
    <button type="button" class="btn sm" data-d="cast">${IC.users || ''} ${T('In die Besetzung', 'Add to cast')}</button>
    <button type="button" class="btn ghost sm" data-d="del">${IC.x || ''} ${T('Löschen', 'Delete')}</button></div></div>`, KINDS[x.kind]);
  const patch = async (b) => { try { await api(`assets/${encodeURIComponent(x.id)}`, { method: 'PATCH', body: b }); Object.assign(x, b); drawLib(); } catch (e) { fail(e); } };
  d.querySelector('#dcol').addEventListener('change', (e) => patch({ collection: e.target.value.trim() }));
  d.querySelector('.st-dinfo').addEventListener('click', async (e) => {
    const a = (e.target.closest('[data-d]') || {}).dataset; if (!a) return;
    if (a.d === 'fav') { await patch({ favorite: !x.favorite }); d.close(); detail(x); }
    if (a.d === 'again') { d.close(); show('create', true); dispatchEvent(new CustomEvent('lrs-reuse', { detail: x })); }
    if (a.d === 'cast') { d.close(); show('cast', true); castForm({ kind: 'character', name: '', description: '', refs: x.kind === 'image' ? [x.ref] : [] }); }
    if (a.d === 'del') {
      if (!await lrConfirm(T('Diese Datei endgültig löschen?', 'Delete this file permanently?'), { danger: true })) return;
      try { await api(`assets/${encodeURIComponent(x.id)}`, { method: 'DELETE' }); items = items.filter((y) => y !== x); drawLib(); d.close(); } catch (err) { fail(err); }
    }
  });
}
// Bild aus der Mediathek wählen (für Besetzung und Storyboard); löst mit {ref, url, kind} auf
async function pickAsset(kind) {
  let list = []; try { list = (await api(`assets?kind=${kind || 'image'}&limit=48`)).data; } catch (e) { fail(e); }
  return new Promise((res) => {
    const d = dialog('st-pick', `<div class="row between"><b>${T('Bild wählen', 'Choose image')}</b><span class="row"><button type="button" class="btn sm" data-up>${IC.plus || ''} ${T('Hochladen', 'Upload')}</button><button type="button" class="btn ghost icon sm" data-close aria-label="${T('Schließen', 'Close')}">${IC.x || '✕'}</button></span></div><div class="st-grid">${list.map((x, i) => `<button type="button" class="st-tile" data-i="${i}" title="${esc(x.prompt || x.name || '')}">${S.thumb(x)}</button>`).join('') || `<span class="mut small">${T('Noch keine Bilder in der Mediathek', 'No images in the library yet')}</span>`}</div>`, T('Bild wählen', 'Choose image'));
    d.addEventListener('click', async (e) => {
      const b = e.target.closest('[data-i]'); if (b) { d.close(); res(list[+b.dataset.i]); return; }
      if (e.target.closest('[data-up]')) { const f = await S.pickFile('image/png,image/jpeg,image/webp'); if (!f) return; try { const a = await S.upload(f); d.close(); res(a); } catch (err) { fail(err); } }
    });
    d.addEventListener('close', () => res(null)); // nach einer Auswahl wirkungslos
  });
}
// Adresse zu einem Verweis (nur eigene Pfade)
function refUrl(ref) {
  const m = /^(gen_[\w-]+)\/content\/(\d+)$/.exec(ref || '');
  if (m) return `/api/studio/media/${m[1]}/content/${m[2]}`;
  if (/^asset_[\w-]+$/.test(ref || '')) return `/api/studio/assets/${ref}/content`;
  if (/^att_[\w-]+$/.test(ref || '')) return `/api/studio/attachments/${ref}/content`;
  return '';
}

// ---- Besetzung ----
const CK = { character: T('Figur', 'Character'), prop: T('Gegenstand', 'Prop'), place: T('Ort', 'Place') };
async function drawCast(fresh) {
  try {
    const l = await S.cast(fresh);
    $('cast-g').innerHTML = l.map((c, i) => `<article class="card st-castc"><button type="button" class="st-castimg" data-ce="${i}" aria-label="${T('Bearbeiten', 'Edit')}: ${esc(c.name)}">${(c.refs || [])[0] ? S.thumb({ kind: 'image', url: refUrl(c.refs[0]) }) : `<span class="st-ph">${IC.user || ''}</span>`}</button><div><b>@${esc(c.name)}</b> <span class="pill">${esc(CK[c.kind] || c.kind)}</span><p class="small fg2">${esc(c.description)}</p></div></article>`).join('')
      || empty('users', T('Noch niemand in der Besetzung', 'No cast yet'), T('Lege Figuren, Gegenstände und Orte mit Beschreibung und Bildern an. Danach genügt @Name im Prompt, im Chat und im Storyboard.', 'Add characters, props and places with a description and images. Then @name is enough in prompts, chat and storyboards.'));
  } catch (e) { $('cast-g').innerHTML = `<div class="flash bad small">${esc(e.message)}</div>`; }
}
$('cast-new').addEventListener('click', () => castForm({ kind: 'character', name: '', description: '', refs: [] }));
$('cast-g').addEventListener('click', async (e) => { const b = e.target.closest('[data-ce]'); if (b) castForm((await S.cast())[+b.dataset.ce]); });
function castForm(c) {
  let refs = (c.refs || []).slice();
  const d = dialog('st-form', `<form class="stack" method="dialog"><div class="row between"><b>${c.id ? T('Eintrag bearbeiten', 'Edit entry') : T('Neuer Eintrag', 'New entry')}</b><button type="button" class="btn ghost icon sm" data-close aria-label="${T('Schließen', 'Close')}">${IC.x || '✕'}</button></div>
    <div class="st-params"><div class="mfield"><label for="cn">Name</label><input id="cn" required maxlength="60" pattern="[\\p{L}\\p{N}_\\-]+" title="${T('Buchstaben, Ziffern, - und _', 'Letters, digits, - and _')}" value="${esc(c.name)}"></div>
    <div class="mfield"><label for="ck">${T('Art', 'Type')}</label><select id="ck">${Object.entries(CK).map(([k, l]) => `<option value="${k}"${k === c.kind ? ' selected' : ''}>${l}</option>`).join('')}</select></div></div>
    <div class="mfield"><label for="cd">${T('Beschreibung', 'Description')}</label><textarea id="cd" rows="4" maxlength="4000" placeholder="${T('Aussehen, Kleidung, Besonderheiten', 'Appearance, clothing, details')}">${esc(c.description)}</textarea></div>
    <div class="mfield"><span class="small">${T('Referenzbilder', 'Reference images')}</span><div class="st-tray" data-refs></div></div>
    <div class="row">${c.id ? `<button type="button" class="btn ghost" data-del>${T('Löschen', 'Delete')}</button>` : ''}<span class="grow"></span><button type="submit" class="btn pri">${T('Speichern', 'Save')}</button></div></form>`, T('Besetzung', 'Cast'));
  const draw = () => { d.querySelector('[data-refs]').innerHTML = refs.map((r, i) => `<span class="st-ref">${S.thumb({ kind: 'image', url: refUrl(r) })}<button type="button" data-rr="${i}" aria-label="${T('Entfernen', 'Remove')}">${IC.x || '✕'}</button></span>`).join('') + (refs.length < 8 ? `<button type="button" class="btn sm" data-ra>${IC.plus || ''} ${T('Bild', 'Image')}</button>` : ''); };
  draw();
  d.addEventListener('click', async (e) => {
    const rr = e.target.closest('[data-rr]'); if (rr) { refs.splice(+rr.dataset.rr, 1); draw(); }
    if (e.target.closest('[data-ra]')) { const x = await pickAsset('image'); if (x) { refs.push(x.ref); draw(); } }
    if (e.target.closest('[data-del]') && await lrConfirm(T('Eintrag löschen?', 'Delete entry?'), { danger: true })) { try { await api(`cast/${encodeURIComponent(c.id)}`, { method: 'DELETE' }); d.close(); drawCast(true); } catch (err) { fail(err); } }
  });
  d.querySelector('form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('cast', { body: { id: c.id, kind: d.querySelector('#ck').value, name: d.querySelector('#cn').value.trim(), description: d.querySelector('#cd').value.trim(), refs } }); d.close(); drawCast(true); }
    catch (err) { fail(err); }
  });
}

// ---- Storyboard ----
let board = null, poll = 0, dirty = false, saving = null, boardModels = [];
const ST = { draft: T('Entwurf', 'Draft'), pending: T('Offen', 'Pending'), rendering: T('Wird erzeugt', 'Rendering'), running: T('Wird erzeugt', 'Rendering'), done: T('Fertig', 'Done'), completed: T('Fertig', 'Done'), failed: T('Fehler', 'Failed'), partial: T('Teilweise fertig', 'Partly done'), needs_frame: T('Bild nötig', 'Needs a frame') };
async function boards(sel) {
  try {
    const l = (await api('storyboards')).data || [];
    $('sb-sel').innerHTML = l.map((b) => `<option value="${esc(b.id)}">${esc(b.title || T('Ohne Titel', 'Untitled'))}</option>`).join('');
    const id = sel || (board && board.id) || (l[0] && l[0].id);
    if (id) { $('sb-sel').value = id; await openBoard(id); } else { board = null; drawBoard(); }
  } catch (e) { $('sb-shots').innerHTML = `<div class="flash bad small">${esc(e.message)}</div>`; }
}
async function openBoard(id) { board = await api(`storyboards/${encodeURIComponent(id)}`); dirty = false; if (!boardModels.length) boardModels = (await S.models()).filter((m) => m.caps && ['image', 'video'].includes(m.kind)); drawBoard(); watch(); }
$('sb-sel').addEventListener('change', async (e) => { const id = e.target.value; try { await saveBoard(); await openBoard(id); } catch (err) { fail(err); } });
$('sb-new').addEventListener('click', async () => {
  const t = await S.ask(T('Titel des Storyboards', 'Storyboard title')); if (!t) return;
  try { await saveBoard(); const b = await api('storyboards', { body: { title: t, chain: false, parallel: true, shots: [] } }); await boards(b.id); addShot(); } catch (e) { fail(e); }
});
$('sb-del').addEventListener('click', async () => {
  if (!board || !await lrConfirm(T('Storyboard löschen? Fertige Aufnahmen bleiben in der Mediathek.', 'Delete storyboard? Finished shots stay in the library.'), { danger: true })) return;
  try { await api(`storyboards/${encodeURIComponent(board.id)}`, { method: 'DELETE' }); board = null; await boards(); } catch (e) { fail(e); }
});
function addShot() {
  if (!board) return;
  const p = board.shots[board.shots.length - 1];
  board.shots.push({ id: '', prompt: '', model: (p && p.model) || (boardModels[0] && boardModels[0].slug) || '', mode: (p && p.mode) || '', params: p ? { ...p.params } : {}, shot: p ? { ...(p.shot || {}) } : {}, look_id: (p && p.look_id) || '', cast_ids: [], start_ref: null, end_ref: null, status: 'pending' });
  mark(); drawBoard(); const ta = $('sb-shots').querySelector('.st-shot:last-of-type textarea'); if (ta) ta.focus();
}
$('sb-add').addEventListener('click', addShot);
const busyShot = (s) => ['running', 'rendering'].includes(s.status);
function drawBoard() {
  const has = !!board; $('sb-bar').hidden = !has;
  if (!has) { $('sb-shots').innerHTML = empty('film', T('Noch kein Storyboard', 'No storyboard yet'), T('Plane mehrere Aufnahmen hintereinander und erzeuge sie in einem Durchgang.', 'Plan several shots in a row and render them in one go.')); return; }
  $('sb-chain').checked = !!board.chain; $('sb-state').textContent = ST[board.status] || board.status || '';
  $('sb-shots').innerHTML = board.shots.map((s, i) => {
    const m = boardModels.find((x) => x.slug === s.model), roles = ((m && m.caps && m.caps.inputs) || []).map((x) => x.role), media = s.output || null;
    const frame = (role, key) => (roles.includes(role) ? `<div class="st-frame"><span class="xs mut">${esc(S.ROLES[role])}</span>${s[key] ? `<span class="st-ref">${S.thumb({ kind: 'image', url: refUrl(s[key]) })}<button type="button" data-sc="${key}" aria-label="${T('Entfernen', 'Remove')}">${IC.x || '✕'}</button></span>` : `<button type="button" class="btn sm" data-sf="${key}">${IC.plus || ''} ${T('Wählen', 'Choose')}</button>`}</div>` : '');
    return `<li class="card st-shot" data-s="${i}"><div class="st-shoth row wrap"><b>${i + 1}</b><span class="pill ${s.status === 'done' ? 'ok' : s.status === 'failed' ? 'bad' : busyShot(s) ? 'acc' : s.status === 'needs_frame' ? 'warn' : ''}">${esc(ST[s.status] || s.status)}</span><span class="grow"></span>
      <button type="button" class="btn ghost icon sm" data-sa="up" ${i ? '' : 'disabled'} aria-label="${T('Nach vorn', 'Move up')}">↑</button><button type="button" class="btn ghost icon sm" data-sa="down" ${i < board.shots.length - 1 ? '' : 'disabled'} aria-label="${T('Nach hinten', 'Move down')}">↓</button><button type="button" class="btn ghost icon sm" data-sa="copy" aria-label="${T('Duplizieren', 'Duplicate')}">${IC.copy || ''}</button><button type="button" class="btn ghost icon sm" data-sa="del" aria-label="${T('Löschen', 'Delete')}">${IC.x || '✕'}</button></div>
      <div class="st-shotb"><div class="st-shotv">${s.job_id ? '<div data-shotjob></div>' : media ? S.mediaHtml(media) : `<span class="st-ph">${IC.film || ''}</span>`}</div>
      <div class="st-shotf"><textarea rows="3" maxlength="4000" data-sk="prompt" aria-label="${T('Was passiert in dieser Aufnahme?', 'What happens in this shot?')}" placeholder="${T('Was passiert in dieser Aufnahme? @Name fügt jemanden aus der Besetzung ein.', 'What happens in this shot? @name inserts someone from the cast.')}">${esc(s.prompt)}</textarea>
      <div class="row wrap"><select data-sk="model" aria-label="${T('Modell', 'Model')}">${boardModels.map((x) => `<option value="${esc(x.slug)}"${x.slug === s.model ? ' selected' : ''}>${esc(x.name)}</option>`).join('')}</select></div><div class="st-frames">${frame('start_frame', 'start_ref')}${frame('end_frame', 'end_ref')}</div>
      <details class="st-more" data-opts><summary>${IC.settings || ''} ${T('Einstellungen', 'Settings')}</summary><div data-form></div></details>
      ${s.error ? `<div class="xs st-err">${esc(s.error)}</div>` : ''}
      ${['failed', 'done', 'needs_frame'].includes(s.status) && s.id ? `<div class="row wrap">${s.status === 'needs_frame' ? `<button type="button" class="btn sm" data-sa="frame">${IC.image || ''} ${T('Letztes Bild der vorigen Aufnahme verwenden', 'Use last frame of previous shot')}</button>` : `<button type="button" class="btn sm" data-sa="retry">${IC.retry || ''} ${s.status === 'done' ? T('Neu erzeugen (kostet erneut)', 'Render again (charged again)') : T('Noch einmal', 'Retry')}</button>`}</div>` : ''}</div></div></li>`;
  }).join('') || empty('film', T('Noch keine Aufnahme', 'No shots yet'), T('Füge die erste Aufnahme hinzu.', 'Add the first shot.'));
  D.querySelectorAll('#sb-shots .st-shot').forEach((li) => { const s = board.shots[+li.dataset.s], el = li.querySelector('[data-shotjob]'), m = boardModels.find((x) => x.slug === s.model); if (el) S.jobCard(el, s.job_id, { kind: (m && m.kind) || 'video', model: (m && m.name) || s.model }); });
  $('sb-go').disabled = !board.shots.length || board.shots.some(busyShot) || board.status === 'rendering';
}
const mark = () => { dirty = true; clearTimeout(saving); saving = setTimeout(() => saveBoard().catch(fail), 1200); };
async function saveBoard() {
  clearTimeout(saving); if (!board || !dirty) return; dirty = false;
  const sent = board, b = await api('storyboards', { body: { id: board.id, title: board.title, chain: board.chain, parallel: board.parallel, shots: board.shots.map((s) => ({ id: s.id || undefined, prompt: s.prompt, model: s.model, mode: s.mode || '', params: s.params || {}, shot: s.shot || {}, look_id: s.look_id || undefined, start_ref: s.start_ref, end_ref: s.end_ref, cast_ids: s.cast_ids || [] })) } });
  // Nur vergebene IDs und Zustände übernehmen: Während des Speicherns kann weiter getippt worden sein
  if (board === sent) (b.shots || []).forEach((n, i) => { const s = board.shots[i]; if (s && (!s.id || s.id === n.id)) { s.id = n.id; s.status = n.status; s.job_id = n.job_id; s.error = n.error; } });
}
const shotOf = (el) => { const li = el.closest('[data-s]'); return li ? [board.shots[+li.dataset.s], +li.dataset.s, li] : []; };
$('sb-shots').addEventListener('input', (e) => { const k = e.target.dataset.sk; if (!k) return; const [s] = shotOf(e.target); s[k] = e.target.value; if (k === 'model') { s.params = {}; s.mode = ''; drawBoard(); } mark(); });
$('sb-shots').addEventListener('toggle', (e) => {
  const d = e.target.closest && e.target.closest('[data-opts]'); if (!d || e.target !== d || !d.open || d.dataset.ready) return;
  d.dataset.ready = '1'; const [s] = shotOf(d), m = boardModels.find((x) => x.slug === s.model);
  const f = S.optionForm(d.querySelector('[data-form]'), () => { try { const v = f.read(); s.params = v.params; s.shot = v.shot; s.look_id = v.look_id; mark(); } catch { /* Pflichtfeld noch leer */ } });
  f.set(m, s).catch(fail);
}, true);
$('sb-shots').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-sa],[data-sf],[data-sc]'); if (!b) return; const [s, i] = shotOf(b); const a = b.dataset.sa;
  try {
    if (b.dataset.sf) { const x = await pickAsset('image'); if (x) { s[b.dataset.sf] = x.ref; mark(); drawBoard(); } return; }
    if (b.dataset.sc) { s[b.dataset.sc] = null; mark(); drawBoard(); return; }
    if (a === 'up' || a === 'down') { const j = a === 'up' ? i - 1 : i + 1; [board.shots[i], board.shots[j]] = [board.shots[j], board.shots[i]]; mark(); drawBoard(); }
    if (a === 'copy') { board.shots.splice(i + 1, 0, { ...structuredClone(s), id: '', job_id: null, status: 'pending', error: null }); mark(); drawBoard(); }
    if (a === 'del') { if (s.job_id && !await lrConfirm(T('Aufnahme entfernen? Das Ergebnis bleibt in der Mediathek.', 'Remove shot? The result stays in the library.'))) return; board.shots.splice(i, 1); mark(); drawBoard(); }
    if (a === 'retry') { b.disabled = true; await saveBoard(); await api(`shots/${encodeURIComponent(s.id)}/retry`, { body: {} }); await openBoard(board.id); }
    if (a === 'frame') { b.disabled = true; const p = board.shots[i - 1]; if (!p || !p.job_id) throw new Error(T('Die vorige Aufnahme hat kein Video', 'The previous shot has no video')); const at = await S.videoFrame(`/api/studio/media/${p.job_id}/content/0`, 'last'); await api(`shots/${encodeURIComponent(s.id)}/frame`, { body: { ref: at.ref } }); await openBoard(board.id); }
  } catch (err) { b.disabled = false; fail(err); }
});
$('sb-chain').addEventListener('change', (e) => { board.chain = e.target.checked; board.parallel = !board.chain; mark(); });
$('sb-go').addEventListener('click', async () => {
  const go = $('sb-go'), open = board.shots.findIndex((s) => s.status !== 'done' && !s.prompt.trim() && !s.start_ref);
  if (open >= 0) { toast(`${T('Aufnahme', 'Shot')} ${open + 1}: ${T('Beschreibung fehlt', 'description missing')}`, true); $('sb-shots').querySelectorAll('textarea')[open].focus(); return; }
  go.disabled = true;
  try {
    await saveBoard(); const id = encodeURIComponent(board.id), est = await api(`storyboards/${id}/estimate`, { body: {} });
    if (await lrConfirm(`${T('Alle offenen Aufnahmen erzeugen? Voraussichtliche Kosten:', 'Render all open shots? Estimated cost:')} ${usd(est.estimated_total)}`)) { started = board.id; framed.clear(); await api(`storyboards/${id}/render`, { body: {} }); await openBoard(board.id); }
  } catch (e) { fail(e); } finally { if (board) go.disabled = board.shots.some(busyShot); }
});
// Fortschritt nachladen, solange etwas läuft
let started = ''; const framed = new Set();
function watch() {
  clearTimeout(poll); if (!board || !(board.status === 'rendering' || board.shots.some(busyShot) || (started === board.id && board.shots.some((s) => s.status === 'needs_frame' && !framed.has(s.id))))) return;
  poll = setTimeout(async () => {
    const id = board && board.id; if (!id) return;
    try {
      const n = await api(`storyboards/${encodeURIComponent(id)}/progress`); if (!board || board.id !== id) return;
      const sig = (b) => JSON.stringify([b.status, b.shots.map((s) => [s.id, s.status, s.job_id, s.error])]);
      const nf = started === id && n.shots.findIndex((s) => s.status === 'needs_frame');
      if (nf > 0 && n.shots[nf - 1].job_id && !framed.has(n.shots[nf].id)) { // Kette: Startbild aus dem vorigen Video, einmal je Aufnahme
        if (D.hidden) { watch(); return; } // Bild erst holen, wenn der Tab wieder zu sehen ist
        framed.add(n.shots[nf].id); board = n; drawBoard();
        try { const at = await S.videoFrame(`/api/studio/media/${n.shots[nf - 1].job_id}/content/0`, 'last'); await api(`shots/${encodeURIComponent(n.shots[nf].id)}/frame`, { body: { ref: at.ref } }); } catch (e) { fail(e); }
        await openBoard(id); return;
      }
      if (sig(n) !== sig(board) && !dirty) { board = n; if (!$('sb-shots').contains(D.activeElement) || !/TEXTAREA|INPUT|SELECT/.test(D.activeElement.tagName)) drawBoard(); }
    } catch (e) { if (e.status === 404) return; }
    watch();
  }, D.hidden ? 8000 : 2500);
}
addEventListener('pagehide', () => { if (dirty) saveBoard().catch(() => {}); });

// Ablage in allen Ansichten gleich halten
const trays = () => D.querySelectorAll('[data-tray]').forEach((t) => { t.innerHTML = S.trayHtml(); t.hidden = !S.tray.length; });
S.traySubs.add(trays); trays();
S.pickAsset = pickAsset; S.refUrl = refUrl;
show(view);
})();
