/* Capsight Live: the live layer on top of the Capsight web UI.

   The desktop app serves Capsight with window.CAPSIGHT_APP = { version, os, stream } and an access key in the
   address (#key=…). This script turns the Capture page into the Live page: it reads the streaming service's
   status every second, analyses the newest slice of traffic with Capsight's detection engine every few seconds,
   keeps every detection it has seen, and can hand any window of traffic to the full analyser. Opening a capture
   file is still there, from the start page. */
(() => {
  const APP = window.CAPSIGHT_APP;
  if (!APP) return;
  document.documentElement.classList.add('live-app');
  document.title = 'Capsight Live';

  // ---- access key: from the address once, then the tab's session storage; never left in the address bar
  const KEYS = 'capsight-live-key';
  const m = location.hash.match(/key=([\w-]+)/);
  if (m) { try { sessionStorage.setItem(KEYS, m[1]); } catch (e) {} history.replaceState(null, '', location.pathname + '#capture'); }
  const key = () => { try { return sessionStorage.getItem(KEYS) || ''; } catch (e) { return ''; } };

  const LV = { st: null, hist: [], dets: new Map(), lastA: 0, cost: 0, busy: false, span: 60, conn: true, auth: true, pk: 0, prot: [], talk: [], built: false, wasState: '' };
  const SPANS = [[60, '1 minute'], [300, '5 minutes'], [900, '15 minutes']];

  async function api(path, body, bin) {
    const r = await fetch(APP.stream + path, { method: body ? 'POST' : 'GET', cache: 'no-store', headers: Object.assign({ 'X-Capsight-Key': key() }, body ? { 'Content-Type': 'application/json' } : {}), body: body ? JSON.stringify(body) : undefined });
    if (r.status === 401) { LV.auth = false; throw new Error('Access key missing or wrong'); }
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || 'HTTP ' + r.status);
    LV.auth = true;
    return bin ? { buf: await r.arrayBuffer(), n: +(r.headers.get('X-Capsight-Packets') || 0) } : r.json();
  }

  // ---- replace the Capture page's helper logic with the live dashboard
  capTick = async function liveTick() {
    clearTimeout(CP.timer);
    if (!CP.on) return;
    try { LV.st = await api('/api/status'); LV.conn = true; }
    catch (e) { LV.conn = LV.auth ? false : LV.conn; LV.st = null; }
    if (LV.st) {
      const now = Date.now();
      LV.hist.push({ t: now, pps: LV.st.pps, bps: LV.st.bps });
      while (LV.hist.length && now - LV.hist[0].t > 300000) LV.hist.shift();
    }
    capRender();
    if (LV.st && LV.st.state === 'running') analyse();
    CP.timer = setTimeout(capTick, 1000);
  };
  capRender = function liveRender() {
    const el = $('#cp-main'); if (!el) return;
    const conn = $('#cp-conn');
    const ok = LV.conn && LV.auth && LV.st;
    conn.className = 'cp-conn ' + (ok ? 'ok' : '');
    conn.innerHTML = ok ? `<i></i>Capsight Live ${esc(APP.version)} · streaming service 127.0.0.1:${esc(LV.st.stream_port || '')}` : '<i></i>' + (!LV.auth ? 'No access key' : 'Not connected');
    if (!LV.built || !$('#lv-root')) build(el);
    update();
  };

  function build(el) {
    el.innerHTML = `<div id="lv-root">
      <div class="card cp-card lv-bar">
        <div class="lv-state"><span class="lv-dot" id="lv-dot"></span><div><b id="lv-st">Connecting…</b><span class="cp-muted" id="lv-sub"></span></div></div>
        <div class="lv-kpis"><div><span>Packets</span><b id="lv-pk">–</b></div><div><span>Packets/s</span><b id="lv-pps">–</b></div><div><span>Throughput</span><b id="lv-bps">–</b></div><div><span>Kept in memory</span><b id="lv-win">–</b></div></div>
        <div class="lv-actions">
          <button class="pbtn line sm" id="lv-pause">Pause</button>
          <label class="lv-rec" title="Also write the traffic to rotating files in ~/Capsight/Live"><input type="checkbox" id="lv-rec"> Record to disk</label>
          <span class="lv-sp"></span>
          <label class="cp-muted" for="lv-span">Last</label><select id="lv-span">${SPANS.map(([s, l]) => `<option value="${s}" ${s === LV.span ? 'selected' : ''}>${l}</option>`).join('')}</select>
          <button class="pbtn line sm" id="lv-save">Save</button>
          <button class="pbtn fill sm" id="lv-open">Analyse in full</button>
        </div>
      </div>
      <div id="lv-alert"></div>
      <div class="grid lv-grid">
        <div class="card c8"><div class="card-h"><h3>Traffic</h3><span class="sub">packets per second, last 5 minutes</span></div><div class="card-b"><div class="chart" id="lv-chart"></div></div></div>
        <div class="card c4"><div class="card-h"><h3>Interfaces</h3><span class="sub" id="lv-ifn"></span></div><div class="card-b"><div class="bars" id="lv-ifs"></div></div></div>
        <div class="card c7"><div class="card-h"><h3>Live detections</h3><span class="sub" id="lv-dmeta">analysing the newest traffic every few seconds</span></div><div class="card-b"><div id="lv-dets" class="lv-dets"></div></div></div>
        <div class="card c5"><div class="card-h"><h3>Attack tactics</h3><span class="sub">since this page opened</span></div><div class="card-b"><div class="chart rdr" id="lv-rdr"></div></div></div>
        <div class="card c6"><div class="card-h"><h3>Protocols</h3><span class="sub" id="lv-wsub">in the analysed window</span></div><div class="card-b"><div class="bars" id="lv-pr"></div></div></div>
        <div class="card c6"><div class="card-h"><h3>Busiest hosts</h3><span class="sub">in the analysed window</span></div><div class="card-b"><div class="bars" id="lv-tk"></div></div></div>
      </div>
      <p class="cp-muted lv-foot">Everything stays on this computer. Other tools can read the same live stream: <code>curl -sN "${esc(APP.stream)}/api/stream?key=…" | wireshark -k -i -</code></p>
    </div>`;
    LV.built = true;
    $('#lv-pause').onclick = async () => { const run = LV.st && ['running', 'starting'].includes(LV.st.state); $('#lv-pause').disabled = true; try { const r = await api('/api/capture', { action: run ? 'stop' : 'start' }); if (r.error) toast(r.error); } catch (e) { toast(e.message); } $('#lv-pause').disabled = false; capTick(); };
    $('#lv-rec').onchange = async e => { try { await api('/api/record', { on: e.target.checked }); toast(e.target.checked ? 'Recording to ~/Capsight/Live' : 'Recording stopped'); } catch (er) { toast(er.message); } };
    $('#lv-span').onchange = e => { LV.span = +e.target.value; LV.lastA = 0; };
    $('#lv-save').onclick = () => grab('save');
    $('#lv-open').onclick = () => grab('open');
  }

  const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  async function grab(what, then) {
    const b = $(what === 'save' ? '#lv-save' : '#lv-open'); if (b) b.disabled = true;
    try {
      const w = await api('/api/window?sec=' + LV.span + '&max=' + (what === 'save' ? 256 << 20 : 64 << 20), null, true);
      if (!w.n) { toast('No traffic in the last ' + SPANS.find(s => s[0] === LV.span)[1] + ' yet.'); return; }
      const name = 'capsight-live-' + stamp() + '.pcapng';
      if (what === 'save') { await offerSave(name, new Blob([w.buf], { type: 'application/octet-stream' })); return; }
      await openFile(new File([w.buf], name));
      if (then) then();
    } catch (e) { toast(e.message); }
    finally { if (b) b.disabled = false; }
  }

  // ---- analysis: Capsight's engine on the newest window of traffic; detections accumulate across windows
  const dkey = d => d.type + '|' + d.src + '|' + d.dst + '|' + d.title.replace(/\d+/g, '#');
  async function analyse() {
    const now = performance.now();
    if (LV.busy || now - LV.lastA < Math.max(4000, LV.cost * 3)) return;
    LV.busy = true; LV.lastA = now;
    try {
      const w = await api('/api/window?sec=' + LV.span + '&max=' + (24 << 20), null, true);
      if (w.n) {
        const t0 = performance.now();
        const cap = await loadCapture(new Uint8Array(w.buf), 'live');
        LV.cost = performance.now() - t0;
        LV.pk = cap.pk.length;
        const fresh = [];
        for (const d of cap.threats) {
          const k = dkey(d), e = LV.dets.get(k);
          if (e) { e.d = d; e.last = Date.now(); e.n++; }
          else { LV.dets.set(k, { d, first: Date.now(), last: Date.now(), n: 1 }); fresh.push(d); }
        }
        const prot = new Map(), talk = new Map();
        for (const r of cap.pk) { const s = r.s; prot.set(s.proto, (prot.get(s.proto) || 0) + 1); if (s.src) talk.set(s.src, (talk.get(s.src) || 0) + r.len); if (s.dst) talk.set(s.dst, (talk.get(s.dst) || 0) + r.len); }
        LV.prot = [...prot].sort((a, b) => b[1] - a[1]).slice(0, 8);
        LV.talk = [...talk].sort((a, b) => b[1] - a[1]).slice(0, 8);
        const loud = fresh.filter(d => SEV_RANK[d.sev] >= 3);
        if (loud.length) toast('Live: ' + loud[0].title + (loud.length > 1 ? ' (+' + (loud.length - 1) + ' more)' : ''));
        updateAnalysis();
      }
    } catch (e) { /* next round */ }
    LV.busy = false;
  }

  // ---- drawing
  const fmtRate = b => b >= 1e9 ? (b / 1e9).toFixed(2) + ' Gb/s' : b >= 1e6 ? (b / 1e6).toFixed(1) + ' Mb/s' : b >= 1e3 ? (b / 1e3).toFixed(0) + ' kb/s' : b + ' b/s';
  function update() {
    const st = LV.st, a = $('#lv-alert');
    const state = !LV.auth ? 'auth' : !LV.conn ? 'down' : st ? st.state : 'connecting';
    const n = st ? st.interfaces.length : 0;
    $('#lv-dot').className = 'lv-dot ' + ({ running: 'on', starting: 'wait', error: 'bad', auth: 'bad', down: 'bad' }[state] || '');
    $('#lv-st').textContent = { running: 'Capturing on ' + n + ' interface' + (n === 1 ? '' : 's'), starting: 'Waiting for the first packets…', stopped: 'Capture paused', error: 'Capture stopped with an error', auth: 'This page has no access key', down: 'The Capsight Live app is not answering', connecting: 'Connecting…' }[state];
    $('#lv-sub').textContent = st ? (st.tool ? st.tool + (st.elevation ? ' (' + st.elevation + ')' : '') + ' · ' : '') + (st.filter ? 'filter: ' + st.filter : 'all traffic') : '';
    $('#lv-pk').textContent = st ? fmtNum(st.packets) : '–';
    $('#lv-pps').textContent = st ? fmtNum(Math.round(st.pps)) : '–';
    $('#lv-bps').textContent = st ? fmtRate(st.bps) : '–';
    $('#lv-win').textContent = st ? fmtDur(st.window.seconds) + ' · ' + fmtBytes(st.window.bytes) : '–';
    $('#lv-pause').textContent = st && ['running', 'starting'].includes(st.state) ? 'Pause' : 'Resume';
    $('#lv-pause').disabled = !st;
    if (st) $('#lv-rec').checked = st.recording.on;
    const msg = {
      auth: 'Open this page from the Capsight Live window (<b>Open Capsight in your browser</b>): the button adds a one-time access key to the address, which keeps other programs and websites out of your traffic.',
      down: 'Start the Capsight Live app again, or check that it is still running. This page reconnects on its own.',
      error: st && esc(st.error || '') + (/permission|not permitted|denied|privileg/i.test(st && st.error || '') ? '<br>Capturing needs administrator rights. Restart Capsight Live and enter your password when asked, or start it with sudo.' : ''),
      stopped: 'Nothing is being captured. Press <b>Resume</b> to start again.',
    }[state];
    a.innerHTML = msg ? `<div class="card cp-card lv-msg ${state === 'stopped' ? '' : 'bad'}">${msg}</div>` : '';
    $('#lv-ifn').textContent = n ? n + ' active' : '';
    const ifs = st ? st.interfaces.slice(0, 8) : [], mx = Math.max(1, ...ifs.map(i => i.bytes));
    $('#lv-ifs').innerHTML = ifs.length ? ifs.map(i => barRow({ name: i.name, segs: [{ v: i.bytes, c: 'var(--s1)' }], max: mx, value: fmtBytes(i.bytes), sub: fmtNum(i.packets) + ' pk', extra: { mono: 1 } })).join('') : '<div class="empty">No packets yet</div>';
    chart();
    if (state !== LV.wasState && LV.wasState === 'running' && state === 'error') toast('Live capture stopped: ' + (st.error || '').split('\n').pop());
    LV.wasState = state;
  }

  function chart() {
    const el = $('#lv-chart'); if (!el) return;
    const W = el.clientWidth || 700, H = 170, P = { l: 46, r: 10, t: 10, b: 22 }, now = Date.now(), span = 300000;
    const pts = LV.hist, max = Math.max(10, ...pts.map(p => p.pps)), step = niceStep(max, 4), top = Math.ceil(max / step) * step;
    const x = t => P.l + (W - P.l - P.r) * (1 - (now - t) / span), y = v => P.t + (H - P.t - P.b) * (1 - v / top);
    let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}">`;
    for (let v = 0; v <= top + 1e-9; v += step) s += `<line x1="${P.l}" x2="${W - P.r}" y1="${y(v)}" y2="${y(v)}" stroke="var(--grid)"/><text x="${P.l - 6}" y="${y(v) + 4}" text-anchor="end">${fmtNum(Math.round(v))}</text>`;
    for (let m = 0; m <= 5; m++) s += `<text x="${P.l + (W - P.l - P.r) * (1 - m / 5)}" y="${H - 6}" text-anchor="middle">${m ? '−' + m + ' min' : 'now'}</text>`;
    if (pts.length > 1) {
      const line = pts.map(p => x(p.t).toFixed(1) + ',' + y(p.pps).toFixed(1)).join(' ');
      s += `<polygon points="${x(pts[0].t).toFixed(1)},${y(0)} ${line} ${x(pts[pts.length - 1].t).toFixed(1)},${y(0)}" fill="var(--s1)" fill-opacity=".14"/><polyline points="${line}" fill="none" stroke="var(--s1)" stroke-width="2" stroke-linejoin="round"/>`;
      const l = pts[pts.length - 1]; s += `<circle cx="${x(l.t)}" cy="${y(l.pps)}" r="4" fill="var(--s1)" stroke="var(--panel)" stroke-width="2"/>`;
    }
    el.innerHTML = s + '</svg>';
  }

  function updateAnalysis() {
    const all = [...LV.dets.values()].sort((a, b) => SEV_RANK[b.d.sev] - SEV_RANK[a.d.sev] || b.last - a.last);
    const t = ms => new Date(ms).toLocaleTimeString();
    $('#lv-dmeta').textContent = all.length + ' detection' + (all.length === 1 ? '' : 's') + ' · last window ' + fmtNum(LV.pk) + ' packets';
    $('#lv-dets').innerHTML = all.length ? all.slice(0, 60).map((e, i) => `<button class="lv-det" data-i="${i}">${sevBadge(e.d.sev)}<span class="lv-dt"><b>${esc(e.d.title)}</b><span class="cp-muted mono">${esc(e.d.src)} → ${esc(e.d.dst)}</span></span><span class="tag">${esc((STAGES.find(x => x.k === e.d.stage) || {}).name || '')}</span><span class="cp-muted lv-when">first ${t(e.first)}${e.n > 1 ? ' · seen ' + e.n + '×' : ''}</span></button>`).join('') : '<div class="cp-muted">Nothing suspicious so far. Capsight checks the newest traffic every few seconds.</div>';
    $$('.lv-det').forEach(b => b.onclick = () => grab('open', () => go('threats')));
    const per = STAGES.map(st => { const ds = all.filter(e => e.d.stage === st.k); return { st, n: ds.length, worst: ds.reduce((m, e) => Math.max(m, SEV_RANK[e.d.sev]), 0) }; });
    const maxN = Math.max(1, ...per.map(p => p.n)), ring = Math.max(1, Math.ceil(maxN / 4)), sevOf = r => Object.keys(SEV_RANK).find(k => SEV_RANK[k] === r);
    const axes = per.map(p => ({ label: p.st.name, k: p.st.k, v: p.n / (ring * 4), val: p.n ? String(p.n) : '', dot: p.worst ? `var(${SEV_VAR[sevOf(p.worst)]})` : null, tip: `<div class="tt-r"><span>${esc(TACTIC_HELP[p.st.k])}</span></div><div class="tt-r"><span>Detections</span><b>${p.n}</b></div>` }));
    const r = $('#lv-rdr'); r.innerHTML = radarSvg(axes, { w: Math.max(320, Math.min(520, r.clientWidth || 460)), h: 300, color: all.length ? 'var(--crit)' : 'var(--s0)', label: 'Live detections per ATT&CK tactic', rings: [ring, ring * 2, ring * 3, ring * 4].map(String) });
    wireRadar(r, axes);
    $('#lv-wsub').textContent = 'last ' + SPANS.find(s => s[0] === LV.span)[1].replace(/^1 /, '');
    const bars = (rows, f, mono) => { const mx = Math.max(1, ...rows.map(r => r[1])); return rows.map(([k, v]) => barRow({ name: k, segs: [{ v, c: 'var(--s1)' }], max: mx, value: f(v), extra: mono ? { mono: 1 } : null })).join('') || '<div class="empty">No traffic yet</div>'; };
    $('#lv-pr').innerHTML = bars(LV.prot, fmtNum);
    $('#lv-tk').innerHTML = bars(LV.talk, fmtBytes, true);
  }

  // ---- labels: in the app, the capture page is the live page and the start page offers files as the option
  const cpH = $('#cp-title'); if (cpH) { cpH.textContent = 'Live traffic'; cpH.nextElementSibling && (cpH.nextElementSibling.textContent = 'Every interface on this computer, analysed as it happens. Opening a capture file is still on the start page.'); }
  $$('[data-capture]').forEach(b => { const tn = [...b.childNodes].find(n => n.nodeType === 3 && n.textContent.trim()); if (tn) tn.textContent = 'Live traffic'; const bl = b.querySelector('.bl'); if (bl) bl.textContent = 'Live'; b.title = 'Live traffic on this computer'; });
  window.addEventListener('resize', () => { if (CP.on) { chart(); if (LV.dets.size) updateAnalysis(); } });
  if (!location.hash || location.hash === '#capture') setTimeout(openCapturePage, 0);
})();
