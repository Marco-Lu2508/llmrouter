// Studio-Kern: Verbindung zu /api/studio, laufende Medien-Aufträge, Ergebnis-Karten, Eingaben und Modell-Optionen.
// Wird vom Chat (chat.js) und von den Studio-Ansichten (studio-views.js) benutzt.
window.LRS = (() => {
'use strict';
const D = document, $ = (id) => D.getElementById(id);
const SD = JSON.parse(($('studio-data') || {}).textContent || '{}');
const IC = SD.icons || {};
const T = (de, en) => (window.LR_TR ? window.LR_TR(de, en) : de);
const esc = window.lrE;
const usd = (v) => (v == null || !isFinite(v) ? '–' : lrFmt.usd(+v));
const KINDS = { image: T('Bild', 'Image'), video: 'Video', '3d': '3D', audio: 'Audio', speech: T('Sprache', 'Speech'), transcription: T('Transkription', 'Transcription') };
const ROLES = { start_frame: T('Startbild', 'Start frame'), end_frame: T('Endbild', 'End frame'), reference: T('Referenz', 'Reference'), video: 'Video', audio: 'Audio', mask: T('Maske', 'Mask'), image: T('Bild', 'Image') };
const FINAL = ['completed', 'failed', 'blocked', 'canceled', 'expired'];
const base = '/api/studio';

// ---- Verbindung ----
class ApiError extends Error { constructor(status, msg, body) { super(msg); this.status = status; this.body = body; } }
async function errorOf(r) {
  const txt = await r.text().catch(() => ''); let j = null, msg = '';
  try { j = JSON.parse(txt); msg = (j.error && (j.error.message || j.error)) || j.detail || j.message || ''; } catch { msg = txt.replace(/<[^>]*>/g, ' ').trim().slice(0, 200); }
  if (r.status === 401) msg = T('Sitzung abgelaufen – bitte neu anmelden.', 'Session expired – please sign in again.');
  return new ApiError(r.status, String(msg || `HTTP ${r.status}`), j);
}
async function api(path, opt = {}) {
  const form = opt.body instanceof FormData, headers = { accept: 'application/json', ...opt.headers };
  const method = opt.method || (opt.body ? 'POST' : 'GET');
  if (method !== 'GET') headers['x-csrf-token'] = lrCSRF();
  if (opt.body && !form) headers['content-type'] = 'application/json';
  let r;
  try { r = await fetch(path.startsWith('/') ? path : `${base}/${path}`, { method, headers, signal: opt.signal, body: opt.body ? (form ? opt.body : JSON.stringify(opt.body)) : undefined }); }
  catch (e) { if (e.name === 'AbortError') throw e; throw new ApiError(0, T('Keine Verbindung zum Server', 'No connection to the server')); }
  if (!r.ok) throw await errorOf(r);
  return opt.raw ? r : r.json();
}
// SSE lesen; onEvent(kind, data). Gibt nach dem Ende des Stroms zurück.
async function sse(path, opt, onEvent) {
  const r = await api(path, { ...opt, raw: true, headers: { ...(opt && opt.headers), accept: 'text/event-stream' } });
  const rd = r.body.getReader(), dec = new TextDecoder(); let buf = '', ev = '', data = [];
  const line = (l) => {
    if (!l) { if (data.length) { let j = null; try { j = JSON.parse(data.join('\n')); } catch { /* kein JSON */ } if (j) onEvent(ev, j); } ev = ''; data = []; return; }
    if (l.startsWith('event:')) ev = l.slice(6).trim();
    else if (l.startsWith('data:')) data.push(l.slice(5).replace(/^ /, ''));
  };
  for (;;) {
    const { done, value } = await rd.read();
    buf += done ? dec.decode() : dec.decode(value, { stream: true });
    let i; while ((i = buf.indexOf('\n')) >= 0) { line(buf.slice(0, i).replace(/\r$/, '')); buf = buf.slice(i + 1); }
    if (done) { line(''); return; }
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let toastT;
function toast(text, bad) {
  let el = $('st-toast');
  if (!el) { el = D.createElement('div'); el.id = 'st-toast'; el.setAttribute('role', 'status'); D.body.append(el); }
  el.className = 'st-toast' + (bad ? ' bad' : ''); el.textContent = text; el.hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => { el.hidden = true; }, bad ? 7000 : 3500);
}
const fail = (e) => { if (e && e.name !== 'AbortError') toast(e.message || String(e), true); };

// ---- Modelle, Looks, Besetzung (einmal laden) ----
const once = {};
const load = (key, path, fresh) => { if (fresh || !once[key]) { once[key] = api(path); once[key].catch(() => { delete once[key]; }); } return once[key]; };
const models = async () => (await load('models', 'models')).media || [];
const looks = async (fresh) => (await load('looks', 'looks', fresh)).data || [];
const cast = async (fresh) => (await load('cast', 'cast', fresh)).data || [];
const settings = () => load('settings', 'settings');

// ---- Eingaben („Ablage“): ein Klick auf ein Ergebnis legt es als Start-, Endbild oder Referenz ab ----
const tray = [];
const traySubs = new Set();
const trayChanged = () => traySubs.forEach((f) => f());
function setRef(role, item) {
  if (role !== 'reference') { const i = tray.findIndex((x) => x.role === role); if (i >= 0) tray.splice(i, 1); }
  else if (tray.filter((x) => x.role === 'reference').length >= 8) { toast(T('Höchstens 8 Referenzen', 'At most 8 references'), true); return; }
  if (!tray.some((x) => x.role === role && x.ref === item.ref)) tray.push({ role, ref: item.ref, url: item.url, kind: item.kind || 'image', name: item.name || '' });
  trayChanged();
  // Die sichtbare Ansicht wechselt bei Bedarf zu einem passenden Modell und meldet, ob es die Eingabe annimmt.
  const ev = new CustomEvent('lrs-ref', { detail: role }); ev.wait = []; dispatchEvent(ev);
  return Promise.all(ev.wait).then((r) => !r.includes(false), () => false);
}
const placed = (role, ok) => toast(ok ? `${ROLES[role]} ✓ – ${T('gilt für die nächste Erzeugung', 'applies to the next generation')}` : `${ROLES[role]}: ${T('abgelegt, aber das gewählte Modell nimmt das nicht an', 'kept, but the selected model does not accept it')}`, !ok);
function dropRef(i) { tray.splice(i, 1); trayChanged(); }
function thumb(x) {
  const k = x.kind || 'image';
  if (k === 'image' && x.url) return `<img src="${esc(x.thumb_url || x.url)}" alt="" loading="lazy" decoding="async">`;
  if (k === 'video' && x.url) return `<video src="${esc(x.url)}#t=0.1" muted preload="metadata" playsinline></video>`;
  return `<span class="st-ph">${IC[k === '3d' ? 'cube' : k] || IC.file || ''}</span>`;
}
// Ergebnis ohne Verweis (Bild als data:-URL aus der klassischen Bild-API): erst hochladen
async function ensureRef(it) {
  if (it.ref) return it;
  let blob;
  if (it.url.startsWith('data:')) {
    const [h, b] = it.url.split(','), bin = atob(b), u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    blob = new Blob([u], { type: h.slice(5).split(';')[0] });
  } else blob = await (await api(it.url, { raw: true })).blob();
  const a = await upload(new File([blob], `ergebnis.${(blob.type.split('/')[1] || 'bin').split('+')[0]}`, { type: blob.type }));
  it.ref = a.ref; return { ...it, kind: a.kind || it.kind, url: a.url || it.url };
}
const trayHtml = () => tray.map((x, i) => `<span class="st-ref" title="${esc(x.name)}">${thumb(x)}<span class="st-role">${esc(ROLES[x.role] || x.role)}</span><button type="button" data-dropref="${i}" aria-label="${T('Entfernen', 'Remove')}: ${esc(ROLES[x.role] || x.role)}">${IC.x || '✕'}</button></span>`).join('');
async function upload(file) {
  const f = new FormData(); f.append('file', file, file.name || 'datei');
  return api('attachments', { body: f });
}
function pickFile(accept) {
  return new Promise((res) => { const i = D.createElement('input'); i.type = 'file'; i.accept = accept || ''; i.onchange = () => res(i.files[0] || null); i.oncancel = () => res(null); i.click(); });
}
// Einzelbild aus einem Video (für „letztes Bild als Startbild“): im Browser ausschneiden und hochladen
async function videoFrame(url, where) {
  const v = D.createElement('video'); v.muted = true; v.preload = 'auto'; v.src = url;
  // Mit Zeitgrenze: In verdeckten Tabs laden manche Browser kein Video, sonst wartete der Ablauf ewig.
  const on = (ev) => new Promise((ok, no) => {
    const bad = () => no(new Error(T('Das letzte Bild ließ sich nicht aus dem Video holen', 'Could not get the last frame from the video'))), t = setTimeout(bad, 20000);
    v.addEventListener(ev, () => { clearTimeout(t); ok(); }, { once: true }); v.addEventListener('error', bad, { once: true });
  });
  await on('loadeddata');
  const end = isFinite(v.duration) ? v.duration : 0;
  const t = where === 'last' ? Math.max(0, end - 0.05) : Math.min(end, Math.max(0, +where || 0));
  if (Math.abs(v.currentTime - t) > 0.01) { const p = on('seeked'); v.currentTime = t; await p; }
  const c = D.createElement('canvas'); c.width = v.videoWidth; c.height = v.videoHeight; c.getContext('2d').drawImage(v, 0, 0);
  const blob = await new Promise((r) => c.toBlob(r, 'image/png'));
  return upload(new File([blob], where === 'last' ? 'last-frame.png' : 'frame.png', { type: 'image/png' }));
}

// ---- Aufträge verfolgen: eine Abfrage je Auftrag, mehrere Zuhörer. Bewusst kein Dauerstrom je Auftrag: Browser erlauben
// über HTTP/1.1 nur sechs Verbindungen, ein Raster würde den laufenden Chat blockieren. ----
const jobs = new Map();
function track(id, cb) {
  let j = jobs.get(id);
  if (!j) { j = { last: null, subs: new Set(), on: false }; jobs.set(id, j); }
  j.subs.add(cb); if (j.last) cb(j.last);
  if (!j.on && !(j.last && FINAL.includes(j.last.status))) follow(id, j);
  return () => j.subs.delete(cb);
}
async function follow(id, j) {
  j.on = true;
  for (let wait = 1200; j.subs.size; wait = Math.min(6000, wait * 1.15)) {
    try { j.last = await api(`media/${encodeURIComponent(id)}`); }
    catch (e) { if ([401, 403, 404].includes(e.status)) j.last = { id, status: 'failed', error: { message: e.message } }; }
    if (j.last) j.subs.forEach((f) => f(j.last));
    if (j.last && FINAL.includes(j.last.status)) break;
    await sleep(D.hidden ? Math.max(wait, 5000) : wait);
  }
  j.on = false;
}
const outputs = (job, kind) => (job.content_urls || []).map((_, i) => ({ kind, url: `${base}/media/${encodeURIComponent(job.id)}/content/${i}`, ref: `${job.id}/content/${i}` }));

// ---- Ergebnis-Karte ----
const act = (a, icon, label, x) => `<button type="button" class="btn ghost sm" data-ma="${a}" title="${esc(label)}" aria-label="${esc(label)}">${IC[icon] || ''}${x ? `<span>${esc(x)}</span>` : ''}</button>`;
function mediaHtml(o) {
  const u = esc(o.url);
  let view = `<a class="btn sm" href="${u}" download>${IC.download || ''} ${T('Herunterladen', 'Download')}</a>`;
  if (o.kind === 'image') view = `<img src="${u}" alt="${T('Erzeugtes Bild', 'Generated image')}" loading="lazy" decoding="async" data-zoom>`;
  if (o.kind === 'video') view = `<video src="${u}" controls playsinline preload="metadata"></video>`;
  if (o.kind === 'audio' || o.kind === 'speech') view = `<audio src="${u}" controls preload="metadata"></audio>`;
  if (o.kind === '3d') view = `<div class="st-3d" data-3d="${u}"><button type="button" class="btn sm" data-ma="view3d">${IC.cube || ''} ${T('3D ansehen', 'View in 3D')}</button></div>`;
  const refs = o.kind === 'image' ? act('start_frame', 'chevl', T('Als Startbild verwenden', 'Use as start frame'), T('Start', 'Start')) + act('end_frame', 'chevr', T('Als Endbild verwenden', 'Use as end frame'), T('Ende', 'End')) + act('reference', 'image', T('Als Referenz verwenden', 'Use as reference'), T('Referenz', 'Reference'))
    : o.kind === 'video' ? act('lastframe', 'chevl', T('Letztes Bild als Startbild', 'Last frame as start frame'), T('Letztes Bild', 'Last frame')) + act('video', 'video', T('Als Video-Eingabe verwenden', 'Use as video input'), T('Eingabe', 'Input'))
    : o.kind === 'audio' ? act('audio', 'audio', T('Als Audio-Eingabe verwenden', 'Use as audio input'), T('Eingabe', 'Input')) : '';
  return `<figure class="st-out" data-ref="${esc(o.ref || '')}" data-url="${u}" data-kind="${esc(o.kind)}">${view}<figcaption class="row wrap">${refs}<span class="grow"></span><a class="btn ghost sm" href="${u}" download title="${T('Herunterladen', 'Download')}" aria-label="${T('Herunterladen', 'Download')}">${IC.download || ''}</a></figcaption></figure>`;
}
// Karte für einen Auftrag; `info`: {kind, model, prompt, est}. Zeichnet sich bei jeder Änderung selbst neu.
function jobCard(el, id, info = {}, onDone) {
  el.classList.add('st-job'); el.dataset.job = id;
  const t0 = Date.now(); let last = null, done = false;
  const draw = () => {
    const j = last, st = j ? j.status : 'queued';
    if (st === 'completed') { el.innerHTML = outputs(j, info.kind).map(mediaHtml).join('') + `<div class="xs mut row wrap"><span class="ell">${esc(info.model || j.model || '')}</span><span>${usd(j.cost)}</span></div>`; return; }
    if (FINAL.includes(st)) {
      const why = j.error && j.error.message ? j.error.message : st === 'canceled' ? T('Abgebrochen', 'Canceled') : T('Fehlgeschlagen', 'Failed');
      el.innerHTML = `<div class="st-skel off${st === 'canceled' ? '' : ' bad'}">${IC.alert || ''}<span>${esc(why)}</span>${+j.cost ? `<span class="xs mut">${T('berechnet', 'charged')}: ${usd(j.cost)}</span>` : ''}</div>`; return;
    }
    const p = j && +j.progress ? Math.max(0, Math.min(100, j.progress <= 1 ? j.progress * 100 : +j.progress)) : 0;
    const s = Math.round((Date.now() - t0) / 1000);
    el.innerHTML = `<div class="st-skel" aria-busy="true"><span>${st === 'queued' ? T('Wartet', 'Queued') : T('Wird erzeugt', 'Generating')} · ${s} s</span>${p ? `<span class="st-prog"><i data-w="${p}"></i></span>` : ''}<span class="xs mut">${esc(info.model || '')}${info.est != null ? ` · ~${usd(info.est)}` : ''}</span><button type="button" class="btn ghost sm" data-ma="cancel">${T('Abbrechen', 'Cancel')}</button></div>`;
    lrPaint(el);
  };
  draw();
  el._live = true; // abgehängte, unfertige Karten gelten als tot und werden neu angelegt
  const tick = setInterval(() => { if (done || !el.isConnected) { clearInterval(tick); if (!done) { off(); el._live = false; } return; } if (!el.contains(D.activeElement)) draw(); }, 1000);
  let off = () => {}; off = track(id, (j) => { last = j; const end = FINAL.includes(j.status); if (end && done) return; done = end; draw(); if (end && onDone) onDone(j, j.status === 'completed' ? outputs(j, info.kind) : []); });
}
D.addEventListener('click', async (e) => {
  const dr = e.target.closest('[data-dropref]'); if (dr) { dropRef(+dr.dataset.dropref); return; }
  const z = e.target.closest('[data-zoom]'); if (z) { zoom(z.src); return; }
  const b = e.target.closest('[data-ma]'); if (!b) return;
  const a = b.dataset.ma, o = b.closest('.st-out'), item = o && { ref: o.dataset.ref, url: o.dataset.url, kind: o.dataset.kind };
  try {
    if (a === 'cancel') { b.disabled = true; await api(`media/${encodeURIComponent(b.closest('.st-job').dataset.job)}/cancel`, { method: 'POST', body: {} }); return; }
    if (a === 'view3d') { b.disabled = true; await show3d(b.closest('[data-3d]')); return; }
    if (a === 'lastframe') { b.disabled = true; try { const at = await videoFrame(item.url, 'last'); placed('start_frame', await setRef('start_frame', at)); } finally { b.disabled = false; } return; }
    if (item && ROLES[a]) { b.disabled = true; const it = await ensureRef(item); o.dataset.ref = it.ref; b.disabled = false; placed(a, await setRef(a, it)); }
  } catch (err) { b.disabled = false; fail(err); }
});
function zoom(src) {
  const d = D.createElement('dialog'); d.className = 'st-zoom'; d.setAttribute('aria-label', T('Bildansicht', 'Image view'));
  d.innerHTML = `<img src="${esc(src)}" alt="">`; d.addEventListener('click', () => d.close()); d.addEventListener('close', () => d.remove());
  D.body.append(d); d.showModal();
}
let v3d;
async function show3d(el) {
  el.classList.add('on'); el.innerHTML = `<span class="mut small">${T('3D-Modell lädt…', 'Loading 3D model…')}</span>`;
  try { v3d ||= import(SD.viewer3d); const [m, r] = await Promise.all([v3d, api(el.dataset['3d'], { raw: true })]); await m.show(el, await r.arrayBuffer()); }
  catch (e) { el.classList.remove('on'); el.innerHTML = `<a class="btn sm" href="${esc(el.dataset['3d'])}" download>${IC.download || ''} ${T('Vorschau nicht möglich – herunterladen', 'No preview – download')}</a>`; console.warn('3D', e); }
}

// ---- Modell-Optionen aus der Fähigkeiten-Beschreibung ----
const NAMES = { aspect_ratio: T('Seitenverhältnis', 'Aspect ratio'), duration: T('Länge (s)', 'Length (s)'), length: T('Länge (s)', 'Length (s)'), resolution: T('Auflösung', 'Resolution'), size: T('Größe', 'Size'), quality: T('Qualität', 'Quality'), seed: 'Seed', n: T('Anzahl', 'Count'), num_images: T('Anzahl', 'Count'), negative_prompt: T('Nicht zeigen', 'Avoid'), audio: T('Mit Ton', 'With sound'), generate_audio: T('Mit Ton', 'With sound'), camera: T('Kamera', 'Camera'), style: T('Stil', 'Style'), voice: T('Stimme', 'Voice') };
const pname = (n) => NAMES[n] || n.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
const MOVES = [['static', T('Stativ', 'Static')], ['push_in', T('Heranfahren', 'Push in')], ['pull_out', T('Wegfahren', 'Pull out')], ['pan_left', T('Schwenk links', 'Pan left')], ['pan_right', T('Schwenk rechts', 'Pan right')], ['tilt_up', T('Neigen hoch', 'Tilt up')], ['tilt_down', T('Neigen runter', 'Tilt down')], ['orbit', T('Umkreisen', 'Orbit')], ['crane_up', T('Kran hoch', 'Crane up')], ['tracking', T('Mitfahren', 'Tracking')], ['handheld', T('Handkamera', 'Handheld')]];
const ANGLES = [['eye_level', T('Augenhöhe', 'Eye level')], ['low_angle', T('Froschperspektive', 'Low angle')], ['high_angle', T('Von oben', 'High angle')], ['top_down', T('Senkrecht von oben', 'Top down')], ['dutch_angle', T('Gekippt', 'Dutch angle')], ['over_the_shoulder', T('Über die Schulter', 'Over the shoulder')]];
const LENSES = [14, 24, 35, 50, 85, 135], STOPS = ['f/1.4', 'f/2', 'f/2.8', 'f/5.6', 'f/11'];
const options = (list, v) => `<option value="">–</option>` + list.map((o) => { const [k, l] = Array.isArray(o) ? o : [o, o]; return `<option value="${esc(k)}"${String(k) === String(v ?? '') ? ' selected' : ''}>${esc(l)}</option>`; }).join('');
let uid = 0;
const fld = (label, html, id) => `<div class="mfield"><label for="${id}">${esc(label)}</label>${html}</div>`;
function paramHtml(p, v) {
  const id = `sp${++uid}`, a = `id="${id}" data-p="${esc(p.name)}" data-t="${esc(p.type)}"`, list = p.values || [], known = (x) => !list.length || list.some((y) => String(y) === String(x)), val = v != null && known(v) ? v : p.default;
  if (p.type === 'boolean') return `<label class="chk small"><input type="checkbox" ${a}${val ? ' checked' : ''}> ${esc(pname(p.name))}</label>`;
  if ((p.values || []).length) return fld(pname(p.name), `<select ${a}>${p.required || p.default != null ? '' : '<option value="">–</option>'}${p.values.map((x) => `<option value="${esc(JSON.stringify(x))}"${String(x) === String(val) ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select>`, id);
  if (p.type === 'integer' || p.type === 'number') return fld(pname(p.name), `<input type="number" inputmode="decimal" ${a}${p.min != null ? ` min="${+p.min}"` : ''}${p.max != null ? ` max="${+p.max}"` : ''} step="${p.type === 'integer' ? 1 : 'any'}" value="${esc(val ?? '')}" placeholder="${p.min != null && p.max != null ? `${+p.min} – ${+p.max}` : ''}">`, id);
  return fld(pname(p.name), `<input type="text" ${a} value="${esc(val ?? '')}" maxlength="2000">`, id);
}
// Baut das Formular in `el`; Rückgabe: {read(), set(model, values)}. `read` wirft bei fehlenden Pflichtfeldern.
function optionForm(el, onChange) {
  let model = null, keep = {};
  const shotKeys = ['camera_move', 'camera_angle', 'focal_mm', 'aperture', 'light', 'style', 'negative'];
  const readRaw = () => {
    const params = {}, shot = {};
    el.querySelectorAll('[data-p]').forEach((i) => {
      if (i.closest('[hidden]')) return;
      const n = i.dataset.p, t = i.dataset.t;
      if (i.type === 'checkbox') { params[n] = i.checked; return; }
      if (i.value === '') return;
      params[n] = i.tagName === 'SELECT' ? JSON.parse(i.value) : t === 'integer' || t === 'number' ? +i.value : i.value;
    });
    el.querySelectorAll('[data-shot]').forEach((i) => { if (i.value.trim()) shot[i.dataset.shot] = i.type === 'number' || i.dataset.shot === 'focal_mm' ? +i.value : i.value.trim(); });
    const look = el.querySelector('[data-look]');
    return { params, shot, look_id: (look && look.value) || '' };
  };
  // Optionen, die von einer anderen abhängen, nur zeigen, wenn sie gelten
  const depend = () => {
    const v = readRaw().params;
    ((model && model.caps && model.caps.params) || []).forEach((p) => {
      if (!p.depends_on) return;
      const i = el.querySelector(`[data-p="${CSS.escape(p.name)}"]`), w = i && (i.closest('.mfield') || i.closest('label'));
      if (w) w.hidden = !(p.depends_on.values || []).some((x) => String(x) === String(v[p.depends_on.param]));
    });
  };
  async function set(m, values) {
    if (model) keep = { ...keep, ...readRaw() };
    if (values) keep = { params: values.params || {}, shot: values.shot || {}, look_id: values.look_id || '' };
    model = m;
    const c = (m && m.caps) || {}, P = keep.params || {}, S = keep.shot || {};
    const main = ['aspect_ratio', 'duration', 'length', 'resolution', 'size', 'quality', 'audio', 'generate_audio'];
    const ps = (c.params || []).filter((p) => !['n', 'num_images', 'num_outputs', 'negative_prompt'].includes(p.name));
    const first = ps.filter((p) => main.includes(p.name) || p.required), rest = ps.filter((p) => !first.includes(p));
    const visual = ['image', 'video'].includes(c.kind);
    const ids = shotKeys.map(() => `sp${++uid}`);
    el.innerHTML = `<div class="st-params">${first.map((p) => paramHtml(p, P[p.name])).join('')}</div>`
      + (visual ? `<details class="st-more"${Object.keys(S).length || keep.look_id ? ' open' : ''}><summary>${IC.camera || ''} ${T('Kamera, Licht & Look', 'Camera, light & look')}</summary><div class="st-params">
          ${fld('Look', `<select data-look id="sp${++uid}"><option value="">–</option></select>`, `sp${uid}`)}
          ${c.kind === 'video' ? fld(T('Kamerafahrt', 'Camera move'), `<select data-shot="camera_move" id="${ids[0]}">${options(MOVES, S.camera_move)}</select>`, ids[0]) : ''}
          ${fld(T('Blickwinkel', 'Angle'), `<select data-shot="camera_angle" id="${ids[1]}">${options(ANGLES, S.camera_angle)}</select>`, ids[1])}
          ${fld(T('Brennweite', 'Focal length'), `<select data-shot="focal_mm" id="${ids[2]}">${options(LENSES.map((l) => [l, `${l} mm`]), S.focal_mm)}</select>`, ids[2])}
          ${fld(T('Blende', 'Aperture'), `<select data-shot="aperture" id="${ids[3]}">${options(STOPS, S.aperture)}</select>`, ids[3])}
          ${fld(T('Licht', 'Light'), `<input data-shot="light" id="${ids[4]}" value="${esc(S.light || '')}" maxlength="300" placeholder="${T('z. B. goldene Stunde', 'e.g. golden hour')}">`, ids[4])}
          ${fld(T('Stil', 'Style'), `<input data-shot="style" id="${ids[5]}" value="${esc(S.style || '')}" maxlength="300" placeholder="${T('z. B. 35-mm-Film', 'e.g. 35mm film')}">`, ids[5])}
          ${fld(T('Nicht zeigen', 'Avoid'), `<input data-shot="negative" id="${ids[6]}" value="${esc(S.negative || '')}" maxlength="500">`, ids[6])}
        </div><button type="button" class="btn ghost sm" data-savelook>${IC.plus || ''} ${T('Als Look speichern', 'Save as look')}</button></details>` : '')
      + (rest.length ? `<details class="st-more"><summary>${IC.settings || ''} ${T('Weitere Optionen', 'More options')}</summary><div class="st-params">${rest.map((p) => paramHtml(p, P[p.name])).join('')}</div></details>` : '');
    depend();
    if (visual) await fillLooks(keep.look_id);
  }
  async function fillLooks(sel, fresh) {
    const s = el.querySelector('[data-look]'); if (!s) return;
    try { const l = await looks(fresh); s.innerHTML = options(l.map((x) => [x.id, x.name]), sel); } catch { /* ohne Looks weiter */ }
  }
  el.addEventListener('input', () => { depend(); if (onChange) onChange(); });
  el.addEventListener('click', async (e) => {
    if (!e.target.closest('[data-savelook]')) return;
    const s = readRaw().shot, name = await ask(T('Name für den Look', 'Name for the look'));
    if (!name) return;
    try {
      const l = await api('looks', { body: { name, visibility: 'private', camera: [s.camera_move, s.camera_angle].filter(Boolean).join(', '), lens: [s.focal_mm ? `${s.focal_mm} mm` : '', s.aperture].filter(Boolean).join(', '), light: s.light || '', color: s.style || '', negative: s.negative || '' } });
      await fillLooks(l.id, true); toast(T('Look gespeichert', 'Look saved'));
    } catch (err) { fail(err); }
  });
  const read = () => {
    const r = readRaw();
    const miss = ((model && model.caps && model.caps.params) || []).find((p) => p.required && r.params[p.name] == null && el.querySelector(`[data-p="${CSS.escape(p.name)}"]`));
    if (miss) throw new Error(`${pname(miss.name)}: ${T('Angabe fehlt', 'value missing')}`);
    return r;
  };
  return { set, read, get model() { return model; } };
}
// Kurze Eingabe im Dialog (statt prompt())
function ask(label, value) {
  return new Promise((res) => {
    const d = D.createElement('dialog'); d.className = 'st-ask';
    d.innerHTML = `<form method="dialog"><label for="st-ask-i">${esc(label)}</label><input id="st-ask-i" maxlength="120" required value="${esc(value || '')}"><div class="row u-jc-flex-end mt-12"><button type="button" class="btn ghost" data-no>${T('Abbrechen', 'Cancel')}</button><button class="btn pri" type="submit">${T('Speichern', 'Save')}</button></div></form>`;
    const end = (v) => { d.close(); d.remove(); res(v); };
    d.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); end(d.querySelector('input').value.trim()); });
    d.querySelector('[data-no]').addEventListener('click', () => end(null));
    d.addEventListener('cancel', (e) => { e.preventDefault(); end(null); });
    D.body.append(d); d.showModal(); d.querySelector('input').select();
  });
}
// Anfrage aus Modell, Prompt, Optionen und Ablage. Meldet Eingaben, die das Modell nicht annimmt.
function request(model, prompt, opt) {
  const caps = model.caps || {}, roles = new Map((caps.inputs || []).map((i) => [i.role, i]));
  const bad = tray.find((x) => !roles.has(x.role));
  if (bad) throw new Error(`${model.name}: ${T('nimmt keine Eingabe dieser Art an', 'does not accept this input')} (${ROLES[bad.role] || bad.role})`);
  for (const [r, i] of roles) if (i.min > 0 && tray.filter((x) => x.role === r).length < i.min) throw new Error(`${model.name}: ${T('braucht', 'needs')} ${ROLES[r] || r}`);
  const b = { model: model.slug, prompt, params: opt.params || {} };
  if (Object.keys(opt.shot || {}).length) b.shot = opt.shot;
  if (opt.look_id) b.look_id = opt.look_id;
  if (tray.length) b.inputs = tray.map((x) => ({ role: x.role, url: x.ref }));
  return b;
}
const estimate = (body, signal) => api('media/estimate', { body, signal });
// 1 Auftrag oder Raster (2–4). Rückgabe: [{job_id, media_kind, model, est, error}]
async function start(model, body, n = 1) {
  if (n > 1) {
    const r = await api('batch', { body: { ...body, n } });
    return r.tiles.map((t) => ({ job_id: t.job_id, kind: t.media_kind || model.kind, model: model.name, est: t.estimated_cost, error: t.error && t.error.message }));
  }
  const j = await api('media', { body, headers: { 'idempotency-key': crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}` } });
  return [{ job_id: j.id, kind: model.kind, model: model.name }];
}
return { D, $, SD, IC, T, esc, usd, KINDS, ROLES, FINAL, api, sse, sleep, toast, fail, models, looks, cast, settings, load, tray, traySubs, setRef, dropRef, trayHtml, thumb, upload, pickFile, videoFrame, ensureRef, track, outputs, mediaHtml, jobCard, zoom, optionForm, request, estimate, start, ask, ApiError };
})();
