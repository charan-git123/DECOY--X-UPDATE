'use strict';

const $ = (id) => document.getElementById(id);
const HEADERS = { 'Content-Type': 'application/json', 'X-Requested-With': 'decoyx' };
const SEV_COLOR = { Critical: 'var(--crit)', High: 'var(--high)', Medium: 'var(--med)', Low: 'var(--low)' };
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
const KIND_NAMES = { web: 'Web beacon', apikey: 'Fake API key', docx: 'Word document', pdf: 'PDF' };
const REDUCE_MOTION = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const POLL_MS = 5000;
const SAFETY_REFRESH_MS = 30000;

const state = { role: 'analyst', live: false, refreshTimer: null, replayTimer: null, errorTimer: null, stream: null };

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function pretty(type) {
  return String(type).replace(/_/g, ' ');
}

function shortTime(ts) {
  return ts ? ts.slice(0, 19).replace('T', ' ') : 'never';
}

function say(message) {
  const region = $('status');
  region.textContent = '';
  window.setTimeout(() => { region.textContent = message; }, 60);
}

function showError(message) {
  const banner = $('error');
  banner.textContent = message;
  banner.hidden = false;
  window.clearTimeout(state.errorTimer);
  state.errorTimer = window.setTimeout(() => { banner.hidden = true; }, 8000);
}

async function api(url, options = {}) {
  let res;
  try {
    res = await fetch(url, { ...options, credentials: 'same-origin', headers: { ...HEADERS, ...(options.headers || {}) } });
  } catch (err) {
    showError('Cannot reach the DECOY-X server. Retrying automatically.');
    return null;
  }
  if (res.status === 401) {
    window.location.assign('/login');
    return null;
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    showError(body.error || `Request failed (${res.status})`);
    return null;
  }
  return body;
}

const post = (url, body) => api(url, { method: 'POST', body: JSON.stringify(body || {}) });
const remove = (url) => api(url, { method: 'DELETE' });

function button(text, onClick, cls = 'ghost', label) {
  const b = el('button', cls, text);
  b.type = 'button';
  if (label) b.setAttribute('aria-label', label);
  b.addEventListener('click', onClick);
  return b;
}

function fillTable(tbody, rows, emptyText) {
  tbody.replaceChildren();
  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', 'empty', emptyText);
    td.colSpan = tbody.closest('table').querySelectorAll('thead th').length;
    tr.append(td);
    tbody.append(tr);
    return;
  }
  rows.forEach((cells) => {
    const tr = el('tr');
    cells.forEach((cell) => {
      const td = el('td');
      if (cell instanceof Node) td.append(cell); else td.textContent = cell;
      tr.append(td);
    });
    tbody.append(tr);
  });
}

const tabs = Array.from(document.querySelectorAll('[role="tab"]'));

function activeTabId() {
  const tab = tabs.find((t) => t.getAttribute('aria-selected') === 'true');
  return tab ? tab.id : 'tab-monitor';
}

function selectTab(tab, moveFocus) {
  tabs.forEach((t) => {
    const on = t === tab;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !on;
  });
  if (moveFocus) tab.focus();
  rememberTab(tab.id);
  loadActive();
}

function rememberTab(id) {
  try {
    window.sessionStorage.setItem('decoyx-tab', id);
  } catch (err) {
    return false;
  }
  return true;
}

tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => selectTab(tab, false));
  tab.addEventListener('keydown', (e) => {
    const keys = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 };
    if (e.key in keys) {
      e.preventDefault();
      selectTab(tabs[keys[e.key]], true);
    }
  });
});

function loadActive() {
  const id = activeTabId();
  if (id === 'tab-tokens') return loadTokens();
  if (id === 'tab-identity') return loadHoney();
  if (id === 'tab-fleet') return loadFleet();
  return refreshMonitor();
}

function scheduleRefresh() {
  window.clearTimeout(state.refreshTimer);
  state.refreshTimer = window.setTimeout(loadActive, 250);
}

async function refreshMonitor() {
  const [events, stats, recs] = await Promise.all([api('/api/events?limit=60'), api('/api/stats'), api('/api/recommendations')]);
  if (events) renderFeed(events);
  if (stats) { renderKpis(stats); renderSide(stats); }
  if (recs) renderRecs(recs);
}

function renderKpis(s) {
  const list = $('kpis');
  list.replaceChildren();
  [['Events', s.total], ['Critical', s.severity.Critical], ['High', s.severity.High], ['Canary and honey hits', s.canary_hits]]
    .forEach(([label, value]) => {
      const li = el('li', 'kpi');
      li.append(el('b', '', value), el('span', '', label));
      list.append(li);
    });
}

function renderFeed(list) {
  const body = $('feed');
  const focusedId = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.eventId : undefined;
  body.replaceChildren();
  $('feedEmpty').hidden = list.length > 0;
  list.forEach((ev) => {
    const tr = el('tr', 'row');
    [ev.ts.slice(11, 19), ev.source, ev.asset, pretty(ev.event_type), ev.score].forEach((t) => tr.append(el('td', '', t)));
    const sevCell = el('td');
    sevCell.append(el('span', `sev ${ev.severity}`, ev.severity));
    const actCell = el('td');
    const open = button('Details', () => openDetail(ev.id), 'ghost', `Open details for event ${ev.id}, ${ev.severity} from ${ev.source}`);
    open.dataset.eventId = String(ev.id);
    actCell.append(open);
    tr.append(sevCell, actCell);
    tr.addEventListener('click', (e) => { if (!e.target.closest('button')) openDetail(ev.id); });
    body.append(tr);
  });
  if (focusedId) {
    const again = body.querySelector(`button[data-event-id="${CSS.escape(focusedId)}"]`);
    if (again) again.focus();
  }
}

function renderSide(s) {
  const sev = $('sev');
  sev.replaceChildren();
  const maxSev = Math.max(1, ...Object.values(s.severity));
  SEVERITIES.forEach((name) => {
    const li = el('li', 'bar');
    const track = el('span', 'track');
    const fill = el('span', 'fill');
    fill.style.display = 'block';
    fill.style.width = `${(s.severity[name] / maxSev) * 100}%`;
    fill.style.background = SEV_COLOR[name];
    track.append(fill);
    track.setAttribute('aria-hidden', 'true');
    li.append(el('span', '', name), track, el('span', 'val', s.severity[name]));
    sev.append(li);
  });

  const tl = $('tl');
  tl.replaceChildren();
  const peak = Math.max(1, ...s.timeline.map((t) => t.n));
  s.timeline.forEach((t) => {
    const bar = el('div');
    bar.style.height = `${(t.n / peak) * 100}%`;
    bar.title = `${t.minute} UTC: ${t.n}`;
    tl.append(bar);
  });
  if (s.timeline.length) {
    const top = s.timeline.reduce((a, b) => (b.n > a.n ? b : a));
    tl.setAttribute('aria-label', `Events per minute over the last ${s.timeline.length} active minutes. Peak ${top.n} at ${top.minute} UTC.`);
  } else {
    tl.setAttribute('aria-label', 'No events yet');
  }

  const topList = $('top');
  topList.replaceChildren();
  if (!s.top_sources.length) topList.append(el('li', 'empty', 'No sources yet'));
  s.top_sources.forEach((x) => topList.append(el('li', '', `${x.source}: ${x.n} events, peak score ${x.max_score}`)));
}

async function reviewRec(rec, decision, controls) {
  controls.querySelectorAll('button').forEach((b) => { b.disabled = true; });
  const res = await post(`/api/recommendations/${rec.id}/review`, { decision });
  if (res) say(`Recommendation for ${rec.source} ${res.status}. No firewall was changed.`);
  scheduleRefresh();
}

function renderRecs(list) {
  const box = $('recs');
  box.replaceChildren();
  if (!list.length) {
    box.append(el('p', 'empty', 'Nothing to review. Sources scoring 65 or higher appear here.'));
    return;
  }
  list.forEach((r) => {
    const card = el('article', 'rec');
    card.append(el('h3', '', `${r.source} (${r.status})`), el('p', 'mut', r.reason), el('pre', '', `${r.ufw}\n${r.iptables}`));
    if (r.status === 'pending' && state.role === 'admin') {
      const acts = el('div', 'acts');
      acts.append(
        button('Approve rule', () => reviewRec(r, 'approve', acts), '', `Approve block rule for ${r.source}`),
        button('Reject', () => reviewRec(r, 'reject', acts), 'ghost', `Reject block rule for ${r.source}`),
        el('span', 'mut', 'Approving does not change any firewall.'),
      );
      card.append(acts);
    }
    box.append(card);
  });
}

function stopReplay() {
  window.clearInterval(state.replayTimer);
  state.replayTimer = null;
}

function section(parent, title) {
  parent.append(el('h3', '', title));
}

function renderProfile(profile) {
  const box = el('div', 'box');
  const conf = profile.confidence ? ` (${Math.round(profile.confidence * 100)}% confidence)` : '';
  box.append(el('h3', '', 'Attacker profile'), el('p', '', `${profile.label}${conf}`));
  const ul = el('ul', 'plain mut');
  profile.evidence.forEach((x) => ul.append(el('li', '', x)));
  box.append(ul);
  return box;
}

function renderIntel(intel) {
  const box = el('div', 'box');
  box.append(el('h3', '', 'Threat intel'));
  if (!intel) {
    box.append(el('p', 'mut', 'No enrichment (private address or no API keys set).'));
    return box;
  }
  const ul = el('ul', 'plain');
  [['Country', intel.country], ['ISP / org', intel.isp || intel.org], ['ASN', intel.asn],
    ['Reputation (AbuseIPDB)', intel.abuse_score != null ? `${intel.abuse_score}%` : null],
    ['VirusTotal malicious', intel.vt_malicious], ['Open ports', (intel.ports || []).join(', ')]]
    .forEach(([k, v]) => { if (v) ul.append(el('li', '', `${k}: ${v}`)); });
  box.append(ul);
  if (intel.demo) box.append(el('p', 'mut', 'Sample data for the demo address.'));
  return box;
}

function renderReplay(panel, sess) {
  section(panel, `Session replay (${sess.length} events from this source)`);
  const list = el('ol', 'replay');
  const draw = (n) => {
    list.replaceChildren();
    sess.slice(0, n).forEach((s, i) => {
      const li = el('li');
      if (i === n - 1) li.setAttribute('aria-current', 'step');
      li.append(el('b', '', `${s.ts.slice(11, 19)}  ${pretty(s.event_type)}  `), el('span', 'mut', Object.values(s.details).join(' | ')));
      list.append(li);
    });
  };
  draw(sess.length);
  const toggle = button('Replay session', () => {
    if (state.replayTimer) {
      stopReplay();
      draw(sess.length);
      toggle.textContent = 'Replay session';
      return;
    }
    let n = 0;
    toggle.textContent = 'Stop replay';
    state.replayTimer = window.setInterval(() => {
      n += 1;
      draw(n);
      if (n >= sess.length) {
        stopReplay();
        toggle.textContent = 'Replay session';
        say('Replay finished');
      }
    }, REDUCE_MOTION ? 1200 : 700);
  });
  panel.append(toggle, list);
}

async function openDetail(id) {
  const ev = await api(`/api/events/${id}`);
  if (!ev) return;
  const sess = (await api(`/api/sessions/${encodeURIComponent(ev.source)}`)) || [];
  stopReplay();
  const panel = $('detail');
  const heading = el('h2', '', `Incident detail: event ${ev.id}`);
  heading.id = 'h-detail';
  panel.replaceChildren(heading);

  const head = el('p');
  head.append(el('span', `sev ${ev.severity}`, `${ev.severity} ${ev.score}`), el('span', 'mut', `  ${ev.asset} from ${ev.source} at ${shortTime(ev.ts)} UTC`));
  panel.append(head);
  if (ev.canary_id) panel.append(el('p', '', `Canary ID: ${ev.canary_id}`));

  const grid = el('div', 'grid2');
  grid.append(renderProfile(ev.profile), renderIntel(ev.intel));
  panel.append(grid);

  section(panel, 'Why this score');
  const factors = el('ul', 'plain');
  ev.factors.forEach((f) => factors.append(el('li', '', `+${f.points}  ${f.label}`)));
  panel.append(factors);

  section(panel, 'Raw details');
  panel.append(el('pre', '', JSON.stringify(ev.details, null, 2)));

  section(panel, 'Investigation history');
  const hist = el('ul', 'plain mut');
  ev.history.forEach((h) => hist.append(el('li', '', `${h.ts.slice(11, 19)}  ${h.action}  ${h.note || ''}${h.actor && h.actor !== 'system' ? `  by ${h.actor}` : ''}`)));
  panel.append(hist);

  renderReplay(panel, sess);
  panel.focus({ preventScroll: true });
  panel.scrollIntoView({ behavior: REDUCE_MOTION ? 'auto' : 'smooth', block: 'start' });
}

async function copyValue(value, cell) {
  try {
    await navigator.clipboard.writeText(value);
    say('Copied to clipboard');
  } catch (err) {
    if (!cell.querySelector('.copy-fallback')) cell.append(el('code', 'copy-fallback', value));
    say('Clipboard not available. The value is shown next to the button.');
  }
}

async function loadTokens() {
  const tokens = await api('/api/tokens');
  if (!tokens) return;
  fillTable($('tokrows'), tokens.map((t) => {
    const acts = el('div', 'acts');
    if (t.kind === 'web' || t.kind === 'apikey') {
      acts.append(button('Copy value', () => copyValue(t.value, acts), 'ghost', `Copy value of token ${t.label}`));
    } else if (state.role === 'admin') {
      const link = el('a', '', 'Download');
      link.href = `/api/tokens/${t.id}/download`;
      link.setAttribute('aria-label', `Download ${KIND_NAMES[t.kind]} token ${t.label}`);
      acts.append(link);
    } else {
      acts.append(el('span', 'mut', 'Admins can download'));
    }
    if (state.role === 'admin') {
      acts.append(button('Delete', async () => {
        if (!window.confirm(`Delete token "${t.label}"?`)) return;
        if (await remove(`/api/tokens/${t.id}`)) { say('Token deleted'); loadTokens(); }
      }, 'ghost', `Delete token ${t.label}`));
    }
    return [t.label, KIND_NAMES[t.kind] || t.kind, t.hits, shortTime(t.last_hit), acts];
  }), 'No tokens yet.');
}

async function loadHoney() {
  const users = await api('/api/honeyusers');
  if (!users) return;
  fillTable($('hrows'), users.map((u) => [u.username, u.note || '', state.role === 'admin'
    ? button('Remove', async () => {
      if (await remove(`/api/honeyusers/${u.id}`)) { say(`Removed ${u.username}`); loadHoney(); }
    }, 'ghost', `Remove honey user ${u.username}`)
    : '']), 'No honey users yet.');
}

async function loadFleet() {
  const [decoys, integ] = await Promise.all([api('/api/decoys'), api('/api/integrations')]);
  if (integ) {
    const noop = integ.lifecycle_backend === 'noop';
    $('backend').textContent = `Backend: ${integ.lifecycle_backend}${noop ? ' (records the rebuild only; set LIFECYCLE_BACKEND=docker to act)' : ''}`;
    const box = $('integ');
    box.replaceChildren();
    Object.entries(integ).filter(([k]) => k !== 'lifecycle_backend').forEach(([k, v]) => {
      box.append(el('li', `chip${v ? ' yes' : ''}`, `${pretty(k)}: ${v ? 'on' : 'off'}`));
    });
  }
  if (decoys) {
    fillTable($('drows'), decoys.map((d) => [d.id, d.status, d.seed, d.ip || 'auto', shortTime(d.created_ts), d.reason || '']), 'No decoys recorded.');
  }
  if (state.role === 'admin') {
    const users = await api('/api/users');
    if (users) fillTable($('urows'), users.map((u) => [u.username, u.role, shortTime(u.created_ts)]), 'No accounts.');
  }
}

function onSubmit(id, handler) {
  $(id).addEventListener('submit', async (e) => {
    e.preventDefault();
    const submit = e.target.querySelector('button[type="submit"]');
    submit.disabled = true;
    try { await handler(e.target); } finally { submit.disabled = false; }
  });
}

onSubmit('tform', async (form) => {
  const res = await post('/api/tokens', { kind: $('tk').value, label: $('tlabel').value.trim() });
  if (res) { form.reset(); say('Token created'); loadTokens(); }
});

onSubmit('hform', async (form) => {
  const res = await post('/api/honeyusers', { username: $('hu').value.trim(), note: $('hn').value.trim() });
  if (res) { form.reset(); say('Honey user added'); loadHoney(); }
});

onSubmit('uform', async (form) => {
  const res = await post('/api/users', { username: $('uname').value.trim(), password: $('upw').value, role: $('urole').value });
  if (res) { form.reset(); say('Account created'); loadFleet(); }
});

$('rebuild').addEventListener('click', async () => {
  if (!window.confirm('Destroy the current decoy and start a clean one?')) return;
  if (await post('/api/decoys/rebuild')) { say('Decoy burned and rebuilt'); loadFleet(); }
});

$('sim').addEventListener('click', async () => {
  const sim = $('sim');
  sim.disabled = true;
  const res = await post('/api/simulate', { scenario: $('scn').value });
  if (!res) { sim.disabled = false; return; }
  say(`Demo started: ${res.steps} events over about ${res.seconds} seconds`);
  window.setTimeout(() => { sim.disabled = false; }, (res.seconds + 2) * 1000);
});

$('out').addEventListener('click', async () => {
  await post('/api/logout');
  window.location.assign('/login');
});

function setLive(on) {
  state.live = on;
  $('dot').className = `dot${on ? ' on' : ''}`;
  $('live').textContent = on ? 'Live' : 'Polling';
}

function connectStream() {
  if (!('EventSource' in window)) { setLive(false); return; }
  const es = new EventSource('/api/stream');
  state.stream = es;
  es.addEventListener('open', () => setLive(true));
  es.addEventListener('error', () => {
    setLive(false);
    if (es.readyState === EventSource.CLOSED) window.setTimeout(connectStream, 15000);
  });
  es.addEventListener('new_event', (msg) => {
    let data = {};
    try { data = JSON.parse(msg.data); } catch (err) { data = {}; }
    if (data.severity === 'Critical' || data.severity === 'High') {
      say(`${data.severity} event: ${pretty(data.event_type)} from ${data.source}`);
    }
    scheduleRefresh();
  });
  ['new_recommendation', 'intel', 'fleet'].forEach((name) => es.addEventListener(name, scheduleRefresh));
}

(async function init() {
  const me = await api('/api/me');
  if (!me) return;
  state.role = me.role;
  $('who').textContent = `${me.user} (${me.role})`;
  document.querySelectorAll('.admin-only').forEach((node) => { node.hidden = me.role !== 'admin'; });
  let saved = null;
  try { saved = window.sessionStorage.getItem('decoyx-tab'); } catch (err) { saved = null; }
  const start = tabs.find((t) => t.id === saved) || tabs[0];
  selectTab(start, false);
  connectStream();
  window.setInterval(() => { if (!state.live) loadActive(); }, POLL_MS);
  window.setInterval(loadActive, SAFETY_REFRESH_MS);
}());
