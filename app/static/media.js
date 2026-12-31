// „Erzeugen“ im Studio: Bild, Video, 3D, Audio, Sprachausgabe, Transkription, Rerank.
// Modelle mit Fähigkeiten-Beschreibung laufen als Auftrag über /api/studio/media, alle übrigen wie bisher über /api/media/*
// (Session + CSRF). Prüfungen und Abrechnung sind überall dieselben wie in der API.
(function () {
  'use strict';
  const D = JSON.parse(document.getElementById('media-data').textContent || '{}');
  let kind = D.kind || 'image';
  const ICONS = JSON.parse((document.getElementById('media-icons') || {}).textContent || '{}');
  const $ = (id) => document.getElementById(id);
  const sel = $('mmodel'), fields = $('mfields'), out = $('mresults'), empty = $('mempty'), price = $('mprice');
  const TR = (de, en) => (window.LR_TR ? LR_TR(de, en) : de);
  const LABEL = { image: TR('Bild erzeugen', 'Generate image'), video: TR('Video erzeugen', 'Generate video'), speech: TR('Vorlesen', 'Read aloud'), transcription: TR('Transkribieren', 'Transcribe'), rerank: TR('Sortieren', 'Rank'), '3d': TR('3D-Modell erzeugen', 'Generate 3D model'), audio: TR('Audio erzeugen', 'Generate audio') };
  const S = window.LRS;
  let gen = [], form = null, tries = 1; // Modelle mit Fähigkeiten, deren Formular, Anzahl
  // nie günstiger anzeigen als berechnet → aufrunden
  const fmtUsd = (v) => { if (v == null || isNaN(v)) return '–'; const nd = v >= 0.001 ? 4 : 6; const y = Math.ceil(Math.round(v * 10 ** nd * 1e6) / 1e6) / 10 ** nd; let t = y.toFixed(nd).replace(/0+$/, ''); if ((t.split('.')[1] || '').length < 2) t = y.toFixed(2); return '$' + t; };

  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'text') e.textContent = v; else if (k === 'cls') e.className = v; else e.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids) if (k != null) e.append(k);
    return e;
  }
  function field(label, input, hint) {
    const id = 'f-' + Math.random().toString(36).slice(2, 8);
    input.id = id;
    return el('div', { cls: 'mfield' }, el('label', { for: id, text: label }), input, hint ? el('div', { cls: 'xs mut', text: hint }) : null);
  }
  function select(name, values, def) {
    const s = el('select', { name });
    for (const v of values) s.append(el('option', { value: String(v), text: String(v), selected: String(v) === String(def) }));
    return s;
  }
  const models = () => { const g = gen.filter((m) => m.kind === kind), have = new Set(g.map((m) => m.slug)); return [...g, ...((D.models || {})[kind] || []).filter((m) => !have.has(m.slug))]; };
  const current = () => models().find((m) => m.slug === sel.value) || models()[0];
  const enumOf = (p) => (Array.isArray(p) ? (p.length ? p : null) : (p && p.type === 'enum' && Array.isArray(p.values) ? p.values : null));

  let jobRunning = false;
  const blobUrls = [];
  const pollCtrls = new Set();
  const MAX_VIDEO_POLL_MS = 10 * 60 * 1000;
  window.addEventListener('pagehide', () => {
    for (const c of pollCtrls) c.abort();
    pollCtrls.clear();
    while (blobUrls.length) URL.revokeObjectURL(blobUrls.pop());
  });

  function renderModels() {
    sel.innerHTML = '';
    const ms = models();
    for (const m of ms) sel.append(el('option', { value: m.slug, text: m.name, selected: m.slug === D.pre }));
    $('mgo').disabled = jobRunning || !ms.length;
    if (!ms.length) price.textContent = TR('Für diese Art gibt es gerade kein Modell.', 'No model available for this type right now.');
    renderFields();
  }

  function renderFields() {
    const m = current();
    fields.innerHTML = '';
    $('mgolabel').textContent = LABEL[kind];
    if (!m) return;
    price.textContent = m.price != null ? `${TR('ab', 'from')} ${fmtUsd(m.price)} / ${m.unit}` : TR('Preis nach Verbrauch (echter Anbieterpreis + Gebühr)', 'Pay-per-use price (real provider price + fee)');
    if (m.caps) { capsFields(m); return; }
    const p = m.params || {};
    if (kind === 'image') {
      const needImg = !!(p.input_references && p.input_references.min > 0);
      fields.append(field(needImg ? TR('Prompt (falls das Modell einen braucht)', 'Prompt (if the model needs one)') : 'Prompt', el('textarea', { name: 'prompt', rows: 5, required: !needImg, placeholder: needImg ? TR('z. B. was ersetzt oder geändert werden soll', 'e.g. what should be replaced or changed') : TR('Ein roter Fuchs als Astronaut im All, Studiolicht', 'A red fox as an astronaut in space, studio lighting') })));
      if (enumOf(p.size)) fields.append(field(TR('Größe', 'Size'), select('size', enumOf(p.size), enumOf(p.size)[0])));
      if (enumOf(p.aspect_ratio)) fields.append(field(TR('Seitenverhältnis', 'Aspect ratio'), select('aspect_ratio', enumOf(p.aspect_ratio), enumOf(p.aspect_ratio).includes('1:1') ? '1:1' : '')));
      if (enumOf(p.resolution)) fields.append(field(TR('Auflösung', 'Resolution'), select('resolution', enumOf(p.resolution), enumOf(p.resolution)[0])));
      if (enumOf(p.quality)) fields.append(field(TR('Qualität', 'Quality'), select('quality', enumOf(p.quality), 'auto')));
      if (p.n && p.n.max > 1) fields.append(field(TR('Anzahl', 'Count'), el('input', { name: 'n', type: 'number', min: 1, max: Math.min(p.n.max, 4), value: 1 })));
      if (p.input_references && p.input_references.max > 0) fields.append(field(needImg ? TR('Eingabebild (nötig)', 'Input image (required)') : TR('Referenzbilder (optional)', 'Reference images (optional)'), el('input', { name: 'refs', type: 'file', accept: 'image/png,image/jpeg,image/webp', multiple: p.input_references.max > 1, required: needImg }), needImg ? TR('Dieses Modell bearbeitet ein vorhandenes Bild', 'This model edits an existing image') : TR(`bis ${p.input_references.max} Bilder – dann Bild-zu-Bild`, `up to ${p.input_references.max} images – then image-to-image`)));
      if (p.mask) fields.append(field(TR('Maske (optional)', 'Mask (optional)'), el('input', { name: 'mask', type: 'file', accept: 'image/png' }), TR('Weiß = Bereich, der bearbeitet wird', 'White = area that gets edited')));
    } else if (kind === 'video') {
      fields.append(field('Prompt', el('textarea', { name: 'prompt', rows: 5, required: true, placeholder: TR('Langsame Kamerafahrt auf ein Neon-Schild im Regen', 'Slow camera move towards a neon sign in the rain') })));
      const durs = (p.durations || []).filter((d) => d > 0);
      if (durs.length) fields.append(field(TR('Dauer (s)', 'Duration (s)'), select('duration', durs, durs.includes(5) ? 5 : durs[0])));
      if ((p.resolutions || []).length) fields.append(field(TR('Auflösung', 'Resolution'), select('resolution', p.resolutions, p.resolutions.includes('720p') ? '720p' : p.resolutions[0])));
      if ((p.aspect_ratios || []).length) fields.append(field(TR('Seitenverhältnis', 'Aspect ratio'), select('aspect_ratio', p.aspect_ratios, p.aspect_ratios.includes('16:9') ? '16:9' : p.aspect_ratios[0])));
      if ((p.sizes || []).length && !(p.resolutions || []).length) fields.append(field(TR('Größe', 'Size'), select('size', p.sizes, p.sizes[0])));
      if (p.audio) { const c = el('input', { type: 'checkbox', name: 'generate_audio', checked: true }); fields.append(el('label', { cls: 'row small gap-6' }, c, document.createTextNode(TR('mit Ton', 'with sound')))); }
      if ((p.frame_images || []).length) fields.append(field(TR('Startbild (optional)', 'Start image (optional)'), el('input', { name: 'first', type: 'file', accept: 'image/png,image/jpeg,image/webp' }), TR('Bild-zu-Video', 'Image-to-video')));
      fields.append(el('div', { cls: 'xs fg2', text: TR('Videos dauern meist 30 s bis einige Minuten und kosten pro Sekunde – vor dem Start wird die Obergrenze gegen dein Limit geprüft.', 'Videos usually take 30 s to a few minutes and are billed per second – before the start, the maximum cost is checked against your limit.') }));
    } else if (kind === 'speech') {
      fields.append(field('Text', el('textarea', { name: 'input', rows: 6, required: true, maxlength: 4000, placeholder: TR('Hallo! Dieser Text wird vorgelesen.', 'Hello! This text will be read aloud.') })));
      const voices = enumOf(p.voice);
      if (voices) fields.append(field(TR('Stimme', 'Voice'), select('voice', voices, voices[0])));
      else fields.append(field(TR('Stimme', 'Voice'), el('input', { name: 'voice', placeholder: TR('z. B. alloy', 'e.g. alloy') }), TR('Stimmen-ID des Modells', 'Voice ID of the model')));
      const fm = enumOf(p.response_format) || ['mp3'];
      fields.append(field('Format', select('response_format', fm.filter((x) => ['mp3', 'wav', 'opus', 'aac', 'flac'].includes(x)).length ? fm.filter((x) => ['mp3', 'wav', 'opus', 'aac', 'flac'].includes(x)) : fm, fm.includes('mp3') ? 'mp3' : fm[0])));
      if (p.speed) fields.append(field(TR('Tempo', 'Speed'), el('input', { name: 'speed', type: 'number', step: '0.05', min: p.speed.min || 0.25, max: p.speed.max || 4, value: 1 })));
    } else if (kind === 'transcription') {
      fields.append(field(TR('Audiodatei', 'Audio file'), el('input', { name: 'file', type: 'file', required: true, accept: 'audio/*,.mp3,.wav,.m4a,.ogg,.webm,.flac,.aac' }), 'max. 25 MB · mp3, wav, m4a, ogg, webm, flac, aac'));
      fields.append(field(TR('Sprache (optional)', 'Language (optional)'), el('input', { name: 'language', placeholder: 'de', maxlength: 5 })));
    } else if (kind === 'rerank') {
      fields.append(field(TR('Suchanfrage', 'Query'), el('input', { name: 'query', required: true, placeholder: TR('Wie setze ich einen Reverse Proxy auf?', 'How do I set up a reverse proxy?') })));
      fields.append(field(TR('Dokumente (eins pro Zeile)', 'Documents (one per line)'), el('textarea', { name: 'documents', rows: 8, required: true, placeholder: TR('Caddy konfigurieren\nPizza backen\nnginx als Reverse Proxy', 'Configure Caddy\nBake pizza\nnginx as a reverse proxy') })));
      fields.append(field('Top N (optional)', el('input', { name: 'top_n', type: 'number', min: 1, max: 100 })));
    }
  }

  // ---- Modelle mit Fähigkeiten-Beschreibung: Formular, Eingaben, Kosten und Raster kommen aus dem Modell selbst ----
  let estT, estAc, lastEst = null;
  function capsFields(m) {
    const c = m.caps, roles = c.inputs || [], keepText = capsFields.text || '';
    const ta = el('textarea', { name: 'prompt', rows: 5, maxlength: 20000, placeholder: kind === '3d' ? TR('Ein geschnitzter Holzfuchs, matt lackiert', 'A carved wooden fox, matte varnish') : kind === 'audio' ? TR('Ruhiger Lo-Fi-Beat mit Regen', 'Calm lo-fi beat with rain') : TR('Ein roter Fuchs läuft durch frischen Schnee, Morgenlicht', 'A red fox walks through fresh snow, morning light') });
    ta.value = keepText; ta.addEventListener('input', () => { capsFields.text = ta.value; quote(); });
    fields.append(field('Prompt', ta, TR('@Name setzt jemanden aus deiner Besetzung ein', '@name inserts someone from your cast')));
    if (roles.length) {
      const box = el('div', { cls: 'st-inputs' });
      for (const r of roles) {
        const b = el('button', { type: 'button', cls: 'btn sm', 'data-addrole': r.role, text: '+ ' + (S.ROLES[r.role] || r.role) + (r.min > 0 ? ' *' : '') });
        b.addEventListener('click', async () => { const x = ['start_frame', 'end_frame', 'reference', 'mask', 'image'].includes(r.role) ? await S.pickAsset('image') : await S.pickAsset(r.role); if (x) S.setRef(r.role, x); });
        box.append(b);
      }
      fields.append(el('div', { cls: 'mfield' }, el('span', { cls: 'small', text: TR('Eingaben', 'Inputs') }), el('div', { cls: 'st-tray', 'data-tray': '' }), box));
      S.traySubs.forEach((f) => f());
    }
    const holder = el('div', { cls: 'st-opts' }); fields.append(holder);
    if (!form || form.el !== holder) { const old = form; form = S.optionForm(holder, quote); form.el = holder; form.set(m, reuse || (old && old.keep) || null).then(quote, S.fail); reuse = null; }
    const seg = el('div', { cls: 'seg', role: 'group', 'aria-label': TR('Anzahl', 'Count') });
    for (const n of [1, 2, 4]) { const b = el('button', { type: 'button', cls: n === tries ? 'on' : '', 'aria-pressed': String(n === tries), text: n === 4 ? '2×2' : n + '×' }); b.addEventListener('click', () => { tries = n; seg.querySelectorAll('button').forEach((x) => { const on = x === b; x.classList.toggle('on', on); x.setAttribute('aria-pressed', String(on)); }); quote(); }); seg.append(b); }
    fields.append(el('div', { cls: 'mfield' }, el('span', { cls: 'small', text: TR('Varianten gleichzeitig', 'Variants at once') }), seg));
    quote();
  }
  let reuse = null;
  // Kosten vorab: nach kurzer Pause schätzen, veraltete Anfragen verwerfen
  function quote() {
    clearTimeout(estT); if (estAc) estAc.abort(); lastEst = null;
    const m = current(); if (!m || !m.caps || !form) return;
    try { form.keep = form.read(); } catch { /* Pflichtfeld noch leer */ }
    estT = setTimeout(async () => {
      let b; try { b = S.request(m, (fields.querySelector('[name=prompt]') || {}).value || '…', form.read()); } catch (e) { price.textContent = e.message; return; }
      const ac = estAc = new AbortController();
      try { const e = await S.estimate(b, ac.signal); lastEst = e.estimated_cost; price.textContent = `${TR('Voraussichtlich', 'Estimated')} ${fmtUsd(e.estimated_cost * tries)}${tries > 1 ? ` (${tries} × ${fmtUsd(e.estimated_cost)})` : ''}`; }
      catch (e) { if (e.name !== 'AbortError') price.textContent = e.message; }
    }, 450);
  }
  S.traySubs.add(() => { if (current() && current().caps) quote(); });
  async function capsSubmit(m) {
    const text = (fields.querySelector('[name=prompt]') || {}).value.trim(), needs = !(m.caps.inputs || []).some((i) => i.min > 0);
    if (!text && needs) { fields.querySelector('[name=prompt]').focus(); return; }
    let b; try { b = S.request(m, text, form.read()); } catch (e) { S.fail(e); return; }
    const go = $('mgo'); go.disabled = true;
    const c = el('div', { cls: 'card mres' }, el('div', { cls: 'small st-prompt', text: text || m.name })), g = el('div', { cls: 'st-batch n' + tries }); c.append(g);
    for (let i = 0; i < tries; i++) g.append(el('div', { cls: 'st-skel', 'aria-busy': 'true', text: TR('Wird gestartet', 'Starting') }));
    empty.hidden = true; out.prepend(c);
    try {
      const est = lastEst, tiles = await S.start(m, b, tries); g.innerHTML = '';
      for (const t of tiles) { const d = el('div', {}); g.append(d); if (t.job_id) S.jobCard(d, t.job_id, { ...t, est: t.est != null ? t.est : est }); else { d.className = 'st-skel off bad'; d.textContent = t.error || TR('Nicht gestartet', 'Not started'); } }
    } catch (e) { g.replaceWith(el('div', { cls: 'flash bad small', text: e.message })); }
    go.disabled = !models().length;
  }
  // Ergebnis als Eingabe abgelegt: zu einem Modell wechseln, das sie annimmt
  addEventListener('lrs-ref', (ev) => {
    const role = ev.detail, takes = (m) => ((m && m.caps && m.caps.inputs) || []).some((i) => i.role === role);
    if (document.getElementById('chatmain').hidden === false || takes(current())) return;
    const m = gen.find((x) => x.kind === (role === 'reference' ? 'image' : 'video') && takes(x)) || gen.find(takes); if (!m) { ev.wait.push(false); return; }
    S.show('create', !location.search.includes('view=create')); D.pre = m.slug; setKind(m.kind);
  });
  addEventListener('lrs-reuse', (ev) => { const x = ev.detail; const go = () => { reuse = { params: x.params || {} }; capsFields.text = x.prompt || ''; D.pre = x.model; setKind(x.kind === 'audio' && !gen.some((m) => m.slug === x.model) ? 'speech' : x.kind); }; if (gen.length) go(); else loaded.then(go); });

  const fileB64 = (f) => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = rej; r.readAsDataURL(f); });

  async function api(path, opts) {
    const method = ((opts && opts.method) || 'GET').toUpperCase();
    const hdrs = Object.assign({}, opts && opts.headers);
    if (method !== 'GET' && method !== 'HEAD' && !hdrs['x-csrf-token'] && typeof window.lrCSRF === 'function') {
      hdrs['x-csrf-token'] = window.lrCSRF();
    }
    const r = await fetch('/api/media/' + path, Object.assign({}, opts, { headers: hdrs }));
    if (!r.ok) {
      let msg = r.status + '';
      try { const j = await r.json(); msg = (j.error && j.error.message) || JSON.stringify(j); } catch (_) { /* Text */ }
      throw new Error(msg);
    }
    return r;
  }
  const jsonPost = (path, body) => api(path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': window.lrCSRF(), 'x-title': 'Playground' }, body: JSON.stringify(body) });

  function card(title) {
    empty.hidden = true;
    const meta = el('div', { cls: 'xs mut' });
    const body = el('div', { cls: 'mbody' }, el('div', { cls: 'mut small', text: TR('läuft…', 'running…') }));
    const c = el('div', { cls: 'card mres' }, el('div', { cls: 'row between small' }, el('b', { text: title }), meta), body);
    out.prepend(c);
    return { c, body, meta };
  }
  const costText = (v, prov) => [prov, v != null ? fmtUsd(Number(v)) : null].filter(Boolean).join(' · ');

  async function submit(ev) {
    ev.preventDefault();
    const m = current();
    if (!m) return;
    if (m.caps) { capsSubmit(m); return; }
    const f = new FormData($('mform'));
    const go = $('mgo');
    jobRunning = true;
    go.disabled = true;
    const { body, meta } = card(m.name);
    try {
      if (kind === 'image') {
        const b = { model: m.slug, prompt: f.get('prompt'), response_format: 'b64_json' };
        for (const k of ['aspect_ratio', 'resolution', 'quality', 'size']) if (f.get(k)) b[k] = f.get(k);
        if (!b.prompt) delete b.prompt;
        if (f.get('n')) b.n = Number(f.get('n'));
        const mk = fields.querySelector('[name=mask]');
        if (mk && mk.files[0]) b.mask = await fileB64(mk.files[0]);
        const refs = [...(fields.querySelector('[name=refs]') || { files: [] }).files];
        if (refs.length) b.input_references = await Promise.all(refs.map(async (x) => ({ type: 'image_url', image_url: { url: await fileB64(x) } })));
        const j = await (await jsonPost('images', b)).json();
        body.innerHTML = '';
        const g = el('div', { cls: 'mgrid' });
        for (const im of j.data || []) {
          let src = im.b64_json ? `data:${im.media_type || 'image/png'};base64,${im.b64_json}` : im.url;
          // Nur ungefährliche Bildquellen zulassen (R3-6): https oder eigene data:image-URL
          if (/^data:image\/(png|jpeg|webp|gif);base64,/i.test(src)) { /* ok */ }
          else { try { const u = new URL(src); if (u.protocol !== 'https:') src = null; } catch { src = null; } }
          if (!src) continue;
          g.insertAdjacentHTML('beforeend', S.mediaHtml({ kind: 'image', url: src }));
        }
        body.append(g);
        meta.textContent = costText(j.usage && j.usage.cost, j.provider);
      } else if (kind === 'video') {
        const b = { model: m.slug, prompt: f.get('prompt') };
        if (f.get('duration')) b.duration = Number(f.get('duration'));
        for (const k of ['resolution', 'aspect_ratio', 'size']) if (f.get(k)) b[k] = f.get(k);
        if (fields.querySelector('[name=generate_audio]')) b.generate_audio = !!f.get('generate_audio');
        const first = fields.querySelector('[name=first]');
        if (first && first.files[0]) b.frame_images = [{ type: 'image_url', image_url: { url: await fileB64(first.files[0]) }, frame_type: 'first_frame' }];
        let j = await (await jsonPost('videos', b)).json();
        const st = el('div', { cls: 'small mut', text: TR('eingereicht – warte auf den Anbieter…', 'submitted – waiting for provider…') });
        body.innerHTML = ''; body.append(st);
        const t0 = Date.now();
        const ac = new AbortController();
        pollCtrls.add(ac);
        try {
          while (!['completed', 'failed', 'cancelled', 'expired'].includes(j.status)) {
            if (Date.now() - t0 > MAX_VIDEO_POLL_MS) {
              throw new Error(TR('Zeitüberschreitung beim Warten auf das Video (10 Min).', 'Timed out waiting for the video (10 min).'));
            }
            await new Promise((r, rej) => {
              const tm = setTimeout(r, 5000);
              ac.signal.addEventListener('abort', () => { clearTimeout(tm); rej(new Error(TR('Abgebrochen', 'Cancelled'))); }, { once: true });
            });
            j = await (await api('videos/' + encodeURIComponent(j.id), { signal: ac.signal })).json();
            st.textContent = `${j.status}${j.progress != null ? ' · ' + Math.round(j.progress) + ' %' : ''} · ${Math.round((Date.now() - t0) / 1000)} s`;
          }
        } finally {
          pollCtrls.delete(ac);
        }
        if (j.status !== 'completed') throw new Error((j.error && j.error.message) || j.status);
        body.innerHTML = '';
        body.append(el('video', { controls: true, src: '/api/media/videos/' + encodeURIComponent(j.id) + '/content' }));
        meta.textContent = costText(j.usage && j.usage.cost);
      } else if (kind === 'speech') {
        const b = { model: m.slug, input: f.get('input'), response_format: f.get('response_format') || 'mp3' };
        if (f.get('voice')) b.voice = f.get('voice');
        if (f.get('speed')) b.speed = Number(f.get('speed'));
        const r = await jsonPost('speech', b);
        const url = URL.createObjectURL(await r.blob());
        blobUrls.push(url);
        body.innerHTML = '';
        body.append(el('audio', { controls: true, src: url }), el('a', { cls: 'link small', href: url, download: 'sprache.' + b.response_format, text: TR('Herunterladen', 'Download') }));
        meta.textContent = costText(r.headers.get('x-llmrouter-cost'));
      } else if (kind === 'transcription') {
        const fd = new FormData();
        fd.append('model', m.slug);
        fd.append('file', f.get('file'));
        if (f.get('language')) fd.append('language', f.get('language'));
        const j = await (await api('transcriptions', { method: 'POST', headers: { 'x-csrf-token': window.lrCSRF(), 'x-title': 'Playground' }, body: fd })).json();
        body.innerHTML = '';
        body.append(el('div', { cls: 'mtext', text: j.text || '' }));
        meta.textContent = costText(j.usage && j.usage.cost);
      } else if (kind === 'rerank') {
        const docs = String(f.get('documents') || '').split('\n').map((s) => s.trim()).filter(Boolean);
        const b = { model: m.slug, query: f.get('query'), documents: docs };
        if (f.get('top_n')) b.top_n = Number(f.get('top_n'));
        const j = await (await jsonPost('rerank', b)).json();
        body.innerHTML = '';
        const ol = el('ol', { cls: 'mrank' });
        for (const x of j.results || []) ol.append(el('li', {}, el('span', { text: docs[x.index] != null ? docs[x.index] : '#' + x.index }), el('span', { cls: 'xs mut', text: ' ' + Number(x.relevance_score || 0).toFixed(3) })));
        body.append(ol);
        meta.textContent = costText(j.usage && j.usage.cost, j.provider);
      }
    } catch (e) {
      body.innerHTML = '';
      body.append(el('div', { cls: 'flash bad small', text: String(e.message || e) }));
    } finally {
      jobRunning = false;
      go.disabled = !models().length;
    }
  }

  sel.addEventListener('change', () => { D.pre = sel.value; renderFields(); });
  $('mform').addEventListener('submit', submit);
  document.querySelectorAll('.tabs [data-kind]').forEach((a) => a.addEventListener('click', (ev) => {
    ev.preventDefault();
    if (jobRunning) return;
    D.pre = ''; setKind(a.dataset.kind);
    history.replaceState(history.state, '', '/chat?view=create&kind=' + kind);
  }));
  function setKind(k) {
    kind = k;
    document.querySelectorAll('.tabs [data-kind]').forEach((x) => x.classList.toggle('on', x.dataset.kind === k));
    const v = $('mvids'); if (v) v.hidden = kind !== 'video';
    const ic = $('memptyi'); if (ic && ICONS[kind]) ic.innerHTML = ICONS[kind];
    renderModels();
  }
  renderModels();
  const loaded = S.models().then((l) => {
    gen = l.filter((m) => m.caps);
    document.querySelectorAll('.tabs [data-kind]').forEach((a) => { const n = a.querySelector('.cnt'), k = kind; kind = a.dataset.kind; if (n) n.textContent = models().length; kind = k; });
    if (gen.some((m) => m.kind === kind)) renderModels();
  }, (e) => console.warn('Studio-Modelle', e.message));
})();
