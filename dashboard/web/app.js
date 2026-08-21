/* ─── State ───────────────────────────────────────────────────────────────── */
const VIEWS = ['overview', 'traffic', 'requests', 'clients', 'suspicious', 'crowdsec'];
const VIEW_LABELS = { overview: 'Overview', traffic: 'Traffic', requests: 'Requests', clients: 'Clients', suspicious: 'Suspicious', crowdsec: 'CrowdSec' };

let charts        = {};
let currentView   = 'overview';
let currentRange  = '24h';
let lastStatus    = null;
let requestPage   = 1;
let requestFilters = {};
let selectedClientIP = null;
let allClients    = [];
let modalTrail    = [];
let refreshTimer  = null;

/* ─── DOM helpers ────────────────────────────────────────────────────────── */
const $ = id => document.getElementById(id);

function esc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

/* ─── Formatters ─────────────────────────────────────────────────────────── */
function fmtTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  } catch { return ts; }
}

function fmtNum(n) {
  if (n == null) return '—';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${(n / 1000).toFixed(1)}k`;
  return n.toLocaleString();
}

function statusPill(code) {
  const n = parseInt(code, 10);
  const cls = n >= 500 ? 's5xx' : n >= 400 ? 's4xx' : n >= 300 ? 's3xx' : 's2xx';
  return `<span class="status-pill ${cls}">${esc(code)}</span>`;
}

function riskTone(risk) {
  const r = (risk ?? '').toLowerCase();
  if (r.includes('crowdsec')) return 'critical';
  if (r === 'suspicious') return 'suspicious';
  if (r === 'elevated') return 'elevated';
  return '';
}

function riskBadge(c, clickable = true) {
  const tone = riskTone(c.risk);
  const attrs = clickable
    ? `data-risk='${esc(JSON.stringify(c.risk_reasons || []))}' data-risk-label="${esc(c.risk)}"`
    : '';
  return `<button type="button" class="risk-badge ${tone}" ${attrs}><span class="rdot"></span>${esc(c.risk)}</button>`;
}

function linkIP(ip) {
  return `<button type="button" class="link-cell" data-ip="${esc(ip)}">${esc(ip)}<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg></button>`;
}
function linkHost(host) {
  return `<button type="button" class="link-cell" data-host="${esc(host)}">${esc(host)}<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg></button>`;
}
function linkPath(path) {
  return `<button type="button" class="link-cell" data-path="${esc(path)}">${esc(path)}<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg></button>`;
}

const CHEVRON = `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>`;

/* ─── Table helper ───────────────────────────────────────────────────────── */
function tableHTML(headers, rows, { onRowClick = false } = {}) {
  if (!rows.length) return `<p class="no-data">No data in selected range.</p>`;
  const head = headers.map(h => `<th>${h}</th>`).join('');
  const body = rows.map((r, i) =>
    `<tr${onRowClick ? ` class="clickable" data-row="${i}"` : ''}>${r.map(c => `<td>${c}</td>`).join('')}</tr>`
  ).join('');
  return `<div class="table-wrap"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/* ─── Bind table links ───────────────────────────────────────────────────── */
function bindTableLinks(root) {
  root.querySelectorAll('[data-ip]').forEach(el =>
    el.addEventListener('click', () => showClientModal(el.dataset.ip)));
  root.querySelectorAll('[data-host]').forEach(el =>
    el.addEventListener('click', () => showHostModal(el.dataset.host)));
  root.querySelectorAll('[data-path]').forEach(el =>
    el.addEventListener('click', () => showPathModal(el.dataset.path)));
  root.querySelectorAll('[data-risk]').forEach(el =>
    el.addEventListener('click', () => {
      let reasons = [];
      try { reasons = JSON.parse(el.dataset.risk); } catch (_) {}
      openModal(`Risk · ${el.dataset.riskLabel}`, riskDetailHTML(reasons));
    }));
  root.querySelectorAll('[data-req]').forEach(el =>
    el.addEventListener('click', () => {
      try { showRequestModal(JSON.parse(el.dataset.req)); } catch (_) {}
    }));
}

/* ─── API ────────────────────────────────────────────────────────────────── */
async function api(path, skipRange = false) {
  const sep = path.includes('?') ? '&' : '?';
  const url = skipRange ? path : `${path}${sep}range=${encodeURIComponent(currentRange)}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

/* ─── Navigation ─────────────────────────────────────────────────────────── */
function goToView(view, opts = {}) {
  if (!VIEWS.includes(view)) return;
  currentView = view;
  if (opts.filters) { requestFilters = opts.filters; requestPage = 1; }
  if (opts.ip)      { selectedClientIP = opts.ip; }
  updateNav();
  updateHash();
  refresh();
}

function navigateToRequests(filters = {}) {
  requestFilters = { ...requestFilters, ...filters };
  requestPage = 1;
  closeModal();
  goToView('requests');
}

function updateNav() {
  document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === currentView));
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const el = $('view-' + currentView);
  if (el) el.classList.add('active');
  const label = VIEW_LABELS[currentView] || currentView;
  const crumb = $('topbar-crumb');
  const title = $('topbar-title');
  if (crumb) crumb.textContent = label;
  if (title) title.textContent = label;
}

/* ─── Hash state ─────────────────────────────────────────────────────────── */
function parseHashState() {
  const hash = location.hash.replace(/^#/, '');
  if (!hash) return {};
  const [viewPart, queryPart] = hash.split('?');
  const state = { view: viewPart || 'overview' };
  if (queryPart) {
    for (const [k, v] of new URLSearchParams(queryPart)) state[k] = v;
  }
  return state;
}

function updateHash() {
  const params = new URLSearchParams();
  if (currentView === 'requests') {
    Object.entries(requestFilters).forEach(([k, v]) => { if (v) params.set(k, v); });
    if (requestPage > 1) params.set('page', String(requestPage));
  }
  if (selectedClientIP && currentView === 'clients') params.set('ip', selectedClientIP);
  if (currentRange !== '24h') params.set('range', currentRange);
  const qs = params.toString();
  const next = `#${currentView}${qs ? '?' + qs : ''}`;
  if (location.hash !== next) history.pushState(null, '', next);
}

function applyHashState() {
  const state = parseHashState();
  if (state.view && VIEWS.includes(state.view)) currentView = state.view;
  if (state.range) setRange(state.range, false);
  if (state.page) requestPage = parseInt(state.page, 10) || 1;
  if (state.ip && currentView === 'clients') selectedClientIP = state.ip;
  requestFilters = {};
  ['ip','host','method','path','status','status_class','search','suspicious'].forEach(k => {
    if (state[k]) requestFilters[k] = state[k];
  });
  updateNav();
  syncFilterForm();
}

function syncFilterForm() {
  const form = $('view-requests');
  if (!form) return;
  ['ip','host','method','path','status','status_class','search'].forEach(name => {
    const input = form.querySelector(`[name="${name}"]`);
    if (input) input.value = requestFilters[name] || '';
  });
  const susp = form.querySelector('[name="suspicious"]');
  if (susp) susp.checked = requestFilters.suspicious === 'true';
}

/* ─── Range ──────────────────────────────────────────────────────────────── */
function setRange(r, andRefresh = true) {
  currentRange = r;
  document.querySelectorAll('.range-tab').forEach(btn => btn.classList.toggle('active', btn.dataset.range === r));
  if (andRefresh) { updateHash(); refresh(); }
}

/* ─── Status / health pills ──────────────────────────────────────────────── */
async function loadStatus() {
  const s = await fetch('/api/status').then(r => r.json());
  lastStatus = s;
  setHealthPill('hp-logs',     s.logs_healthy,              'Logs');
  setHealthPill('hp-lapi',     s.crowdsec_lapi_healthy,     'LAPI');
  setHealthPill('hp-metrics',  s.crowdsec_metrics_healthy,  'Metrics');
  const t = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  const ri = $('refresh-time'); if (ri) ri.textContent = t;
  const ft = $('footer-time');  if (ft) ft.textContent = t;
  const sl = $('stream-label'); if (sl) sl.textContent = s.demo === false ? 'live stream' : 'demo stream';
  return s;
}

function setHealthPill(id, ok, label) {
  const el = $(id);
  if (!el) return;
  el.classList.toggle('err', !ok);
  el.querySelector('span:last-child').textContent = label;
}

/* ─── Modal ──────────────────────────────────────────────────────────────── */
function openModal(title, html) {
  modalTrail = [{ title, html }];
  renderModal();
}

function pushModal(title, html) {
  modalTrail.push({ title, html });
  renderModal();
}

function closeModal() {
  modalTrail = [];
  const el = $('modal');
  if (el) el.classList.remove('open');
}

function renderModal() {
  if (!modalTrail.length) { closeModal(); return; }
  const current = modalTrail[modalTrail.length - 1];

  const trailEl = $('modal-trail');
  if (trailEl) {
    trailEl.innerHTML = modalTrail.map((e, i) => {
      const isCurrent = i === modalTrail.length - 1;
      return (i > 0 ? `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>` : '')
        + `<button class="${isCurrent ? 'trail-current' : ''}" data-trail-idx="${i}">${esc(e.title)}</button>`;
    }).join('');
    trailEl.querySelectorAll('[data-trail-idx]').forEach(btn =>
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.dataset.trailIdx, 10);
        modalTrail = modalTrail.slice(0, idx + 1);
        renderModal();
      }));
  }

  const titleEl = $('modal-title'); if (titleEl) titleEl.textContent = current.title;
  const backBtn = $('modal-back');  if (backBtn) backBtn.style.display = modalTrail.length > 1 ? '' : 'none';
  const bodyEl  = $('modal-body');  if (bodyEl) { bodyEl.innerHTML = current.html; bindModalBody(bodyEl); }

  const modal = $('modal');
  if (modal) modal.classList.add('open');
}

function bindModalBody(root) {
  bindTableLinks(root);
  root.querySelectorAll('[data-nav-requests]').forEach(el =>
    el.addEventListener('click', () => navigateToRequests(JSON.parse(el.dataset.navRequests))));
  root.querySelectorAll('[data-push-modal]').forEach(el =>
    el.addEventListener('click', () => {
      const type = el.dataset.pushModal;
      if (type === 'risk') {
        const reasons = JSON.parse(el.dataset.riskReasons || '[]');
        pushModal(`Risk · ${el.dataset.riskLabel || ''}`, riskDetailHTML(reasons));
      }
      if (type === 'client') {
        const ip = el.dataset.clientIp;
        const c = allClients.find(x => x.ip === ip);
        if (c) pushModal(`Client · ${ip}`, clientDetailHTML(c));
      }
    }));
}

/* ─── Modal content builders ─────────────────────────────────────────────── */
function riskDetailHTML(reasons) {
  if (!reasons.length) return `<p>No detailed reasons available.</p>`;
  return `<ul style="display:flex;flex-direction:column;gap:0.5rem;list-style:none">`
    + reasons.map(r => `
      <li style="border-radius:2px;border:1px solid #374151;background:#111827;padding:0.75rem">
        <p style="font-weight:500;color:#f1f5f9;margin-bottom:0.25rem">${esc(r.label)}</p>
        <p style="font-family:var(--font-mono);font-size:0.75rem;color:#9ca3af">${r.value != null ? `value ${r.value}` : ''}${r.threshold != null ? ` · threshold ${r.threshold}` : ''}</p>
        ${r.paths ? `<p style="margin-top:0.25rem;font-family:var(--font-mono);font-size:0.7rem;color:#fbbf24">${r.paths.map(p => esc(p)).join(' · ')}</p>` : ''}
      </li>`).join('')
    + `</ul>`;
}

function clientDetailHTML(c) {
  const riskReasons = JSON.stringify(c.risk_reasons || []);
  return `
    <div class="drill-actions">
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ ip: c.ip }))}'>All requests ${CHEVRON}</button>
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ ip: c.ip, suspicious: 'true' }))}'>Suspicious ${CHEVRON}</button>
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ ip: c.ip, status_class: '4xx' }))}'>4xx only ${CHEVRON}</button>
      <button class="drill-action" data-push-modal="risk" data-risk-reasons='${esc(riskReasons)}' data-risk-label="${esc(c.risk)}">Risk factors ${CHEVRON}</button>
    </div>
    <div class="mini-stat-grid mini-stat-grid-4">
      <div class="mini-stat"><div class="mini-stat-label">Requests</div><div class="mini-stat-value">${fmtNum(c.requests)}</div></div>
      <div class="mini-stat"><div class="mini-stat-label">404s</div><div class="mini-stat-value">${c.count_404}</div></div>
      <div class="mini-stat"><div class="mini-stat-label">Peak rpm</div><div class="mini-stat-value">${(c.peak_rpm ?? 0).toFixed(1)}</div></div>
      <div class="mini-stat"><div class="mini-stat-label">Risk score</div><div class="mini-stat-value">${c.risk_score ?? '—'}</div></div>
    </div>
    <div class="section-label">Top paths</div>
    ${tableHTML(['Path','Requests',''],
      (c.top_paths || []).slice(0, 8).map(p => [
        `<span class="text-mono">${esc(p.path)}</span>`,
        p.requests,
        `<button class="link-cell" data-nav-requests='${esc(JSON.stringify({ ip: c.ip, path: p.path }))}'>inspect ${CHEVRON}</button>`
      ]))}
    <div class="pair-grid">
      <div>
        <div class="section-label mt-1">Methods</div>
        <span class="text-mono">${Object.entries(c.methods || {}).map(([m,n]) => `${m}:${n}`).join(' · ') || '—'}</span>
      </div>
      <div>
        <div class="section-label mt-1">Status breakdown</div>
        <span class="text-mono">${Object.entries(c.status_breakdown || {}).map(([k,v]) => `${k}:${v}`).join(' · ') || '—'}</span>
      </div>
    </div>
    <p style="margin-top:1rem" class="text-mono-muted">CrowdSec: ${esc(c.crowdsec_status || '—')}</p>`;
}

async function showClientModal(ip) {
  const c = allClients.find(x => x.ip === ip);
  if (c) { openModal(`Client · ${ip}`, clientDetailHTML(c)); return; }
  try {
    const d = await api(`/api/clients/${encodeURIComponent(ip)}`);
    openModal(`Client · ${ip}`, clientDetailHTML({ ip, ...d }));
  } catch(e) {
    openModal(`Client · ${ip}`, `<p class="text-err">Failed to load: ${esc(e.message)}</p>`);
  }
}

async function showHostModal(host) {
  try {
    const d = await api(`/api/hosts/${encodeURIComponent(host)}`);
    openModal(`Host · ${host}`, `
      <div class="drill-actions">
        <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ host }))}'>All requests ${CHEVRON}</button>
        <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ host, status_class: '5xx' }))}'>5xx only ${CHEVRON}</button>
        <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ host, suspicious: 'true' }))}'>Suspicious ${CHEVRON}</button>
      </div>
      <div class="mini-stat-grid mini-stat-grid-4">
        <div class="mini-stat"><div class="mini-stat-label">Requests</div><div class="mini-stat-value">${fmtNum(d.total_requests ?? d.requests)}</div></div>
        <div class="mini-stat"><div class="mini-stat-label">Unique IPs</div><div class="mini-stat-value">${d.unique_ips ?? '—'}</div></div>
        <div class="mini-stat"><div class="mini-stat-label">4xx</div><div class="mini-stat-value">${fmtNum(d.count_4xx)}</div></div>
        <div class="mini-stat"><div class="mini-stat-label">5xx</div><div class="mini-stat-value">${fmtNum(d.count_5xx)}</div></div>
      </div>
      <div class="section-label">Top paths</div>
      ${tableHTML(['Path','Requests',''],
        (d.top_paths || []).slice(0,8).map(p => [
          `<span class="text-mono">${esc(p.path)}</span>`,
          p.requests,
          `<button class="link-cell" data-nav-requests='${esc(JSON.stringify({ host, path: p.path }))}'>inspect ${CHEVRON}</button>`
        ]))}
      <div class="section-label mt-4">Suspicious paths</div>
      ${tableHTML(['Path','Requests',''],
        (d.suspicious_paths || []).map(p => [
          `<span class="text-err">${esc(p.path)}</span>`,
          p.requests,
          `<button class="link-cell" data-nav-requests='${esc(JSON.stringify({ host, path: p.path }))}'>inspect ${CHEVRON}</button>`
        ]), {})}
    `);
  } catch(e) {
    openModal(`Host · ${host}`, `<p class="text-err">Failed to load: ${esc(e.message)}</p>`);
  }
}

async function showPathModal(path) {
  try {
    const d = await api(`/api/paths/${encodeURIComponent(path)}`);
    openModal(`Path · ${path}`, `
      <div class="drill-actions">
        <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ path }))}'>All requests ${CHEVRON}</button>
        <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ path, suspicious: 'true' }))}'>Suspicious ${CHEVRON}</button>
      </div>
      <div class="mini-stat-grid mini-stat-grid-3">
        <div class="mini-stat"><div class="mini-stat-label">Requests</div><div class="mini-stat-value">${fmtNum(d.total_requests)}</div></div>
        <div class="mini-stat"><div class="mini-stat-label">Unique IPs</div><div class="mini-stat-value">${d.unique_ips ?? '—'}</div></div>
        <div class="mini-stat"><div class="mini-stat-label">Suspicious</div><div class="mini-stat-value">${d.suspicious ? 'yes' : 'no'}</div></div>
      </div>
      <div class="section-label">Source IPs</div>
      ${tableHTML(['IP','Requests'],
        (d.source_ips || []).slice(0,12).map(x => [linkIP(x.ip), x.requests]))}
    `);
  } catch(e) {
    openModal(`Path · ${path}`, `<p class="text-err">Failed to load: ${esc(e.message)}</p>`);
  }
}

function showRequestModal(req) {
  const c = allClients.find(x => x.ip === req.client_ip);
  openModal(`Request · ${req.method} ${req.path}`, `
    <div class="drill-actions">
      ${c ? `<button class="drill-action" data-push-modal="client" data-client-ip="${esc(req.client_ip)}">Client profile ${CHEVRON}</button>` : ''}
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ ip: req.client_ip }))}'>Requests from IP ${CHEVRON}</button>
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ path: req.path }))}'>Same path ${CHEVRON}</button>
      <button class="drill-action" data-nav-requests='${esc(JSON.stringify({ host: req.host }))}'>Same host ${CHEVRON}</button>
    </div>
    <dl class="detail-dl">
      <dt>Time</dt><dd>${fmtTime(req.ts)}</dd>
      <dt>Client IP</dt><dd>${esc(req.client_ip)}</dd>
      <dt>Method</dt><dd>${esc(req.method)}</dd>
      <dt>Host</dt><dd>${esc(req.host)}</dd>
      <dt>Path</dt><dd><code style="color:var(--fg)">${esc(req.path)}</code></dd>
      <dt>Status</dt><dd>${statusPill(req.status)}</dd>
      <dt>Duration</dt><dd>${req.duration_ms != null ? req.duration_ms + ' ms' : '—'}</dd>
      <dt>Suspicious</dt><dd>${req.suspicious ? '<span class="text-err">yes</span>' : 'no'}</dd>
    </dl>`);
}

/* ─── Chart colors (Canvas API needs real values, not CSS vars / oklch) ───── */
const CC = {
  primary:    '#34d399',  // emerald
  warning:    '#fbbf24',  // amber
  danger:     '#f87171',  // red
  success:    '#4ade80',  // green
  info:       '#60a5fa',  // blue
  border:     '#374151',  // gray-700
  mutedFg:    '#9ca3af',  // gray-400
  bg:         '#111827',  // near-black
};

function hexRgba(hex, alpha) {
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  return `rgba(${r},${g},${b},${alpha})`;
}

function makeGradient(ctx, canvas, hex, alpha = 0.3) {
  const g = ctx.createLinearGradient(0, 0, 0, canvas.offsetHeight || 200);
  g.addColorStop(0, hexRgba(hex, alpha));
  g.addColorStop(1, hexRgba(hex, 0));
  return g;
}

const LEGEND_OPTS = { color: CC.mutedFg, font: { family: 'JetBrains Mono, monospace', size: 11 } };

function upsertChart(id, type, labels, datasets, extraOpts = {}) {
  const canvas = $(id);
  if (!canvas) return;
  if (charts[id]) { charts[id].destroy(); }
  charts[id] = new Chart(canvas.getContext('2d'), {
    type,
    data: { labels, datasets },
    options: { responsive: true, ...extraOpts },
  });
}

function lineChartOptions(detailed = false) {
  return {
    scales: {
      x: { ticks: { color: CC.mutedFg, font: { size: 11 } }, grid: { color: CC.border } },
      y: { ticks: { color: CC.mutedFg, font: { size: 11 } }, grid: { color: CC.border } },
    },
    plugins: { legend: { display: detailed, labels: LEGEND_OPTS } },
    elements: { point: { radius: 0 } },
  };
}

/* ─── Rendering helpers ──────────────────────────────────────────────────── */
function setInner(id, html) {
  const el = $(id);
  if (el) { el.innerHTML = html; bindTableLinks(el); }
}

/* ─── Status code distribution ───────────────────────────────────────────── */
function renderStatusCodes(codes) {
  const entries = Object.entries(codes || {}).sort((a, b) => parseInt(a[0]) - parseInt(b[0]));
  if (!entries.length) { setInner('status-code-bars', '<p class="no-data">No status codes in range.</p>'); return; }
  const max = Math.max(1, ...entries.map(([, n]) => n));
  const el = $('status-code-bars');
  if (!el) return;
  el.innerHTML = entries.map(([code, count]) => {
    const pct = Math.max(2, Math.round((count / max) * 100));
    return `<div class="code-bar-row" data-code="${esc(code)}">
      ${statusPill(code)}
      <div class="code-bar-track"><span class="code-bar-fill" style="width:${pct}%"></span></div>
      <span class="code-bar-count">${fmtNum(count)}</span>
    </div>`;
  }).join('');
  el.querySelectorAll('[data-code]').forEach(row =>
    row.addEventListener('click', () => navigateToRequests({ status: row.dataset.code })));
}

/* ─── KPI cards ──────────────────────────────────────────────────────────── */
function renderKPIs(data) {
  const cards = [
    { label: 'Requests',        value: fmtNum(data.total_requests),         accent: 'accent-primary', tone: 'val-primary',  filter: {},                           nav: 'requests' },
    { label: 'Unique IPs',      value: fmtNum(data.unique_ips),             accent: '',               tone: '',             filter: {},                           nav: 'clients'  },
    { label: 'Suspicious',      value: fmtNum(data.suspicious_requests),    accent: 'accent-warning', tone: 'val-warning',  filter: { suspicious: 'true' },       nav: 'requests' },
    { label: 'Blocked',         value: fmtNum(data.blocked ?? data.active_decisions), accent: 'accent-danger', tone: 'val-danger', filter: {},               nav: 'crowdsec' },
    { label: '4xx / 5xx',       value: `${fmtNum(data.count_4xx)} / ${fmtNum(data.count_5xx)}`, accent: 'accent-info', tone: 'val-info', filter: { status_class: '4xx' }, nav: 'requests' },
    { label: 'Avg latency',     value: `${data.avg_duration_ms ?? '—'} ms`, accent: '',               tone: '',             filter: null,                         nav: null       },
  ];
  const el = $('kpi-cards');
  if (!el) return;
  el.innerHTML = cards.map(c => `
    <button type="button" class="stat-card${c.nav ? '' : ''}" data-kpi-nav="${c.nav || ''}" data-kpi-filter='${esc(JSON.stringify(c.filter || {}))}'>
      <span class="stat-accent ${c.accent}"></span>
      <div class="stat-header">
        <span class="stat-label">${c.label}</span>
        ${c.nav ? `<svg class="stat-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>` : ''}
      </div>
      <div class="stat-value ${c.tone}">${c.value}</div>
      <div class="stat-hint">${c.nav ? 'Drill down' : ''}</div>
    </button>`).join('');
  el.querySelectorAll('[data-kpi-nav]').forEach(btn => {
    if (!btn.dataset.kpiNav) return;
    btn.addEventListener('click', () => {
      const nav = btn.dataset.kpiNav;
      const filter = JSON.parse(btn.dataset.kpiFilter || '{}');
      if (nav === 'requests' && Object.keys(filter).length) { navigateToRequests(filter); }
      else goToView(nav);
    });
  });
}

/* ─── Load functions ─────────────────────────────────────────────────────── */
async function loadOverview() {
  const [overview, series, clients, paths, decisions, statusCodes] = await Promise.all([
    api('/api/overview'),
    api('/api/traffic/timeseries'),
    api('/api/clients'),
    api('/api/suspicious'),
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()).catch(() => ({})),
    api('/api/status-codes'),
  ]);

  allClients = clients;
  renderKPIs(overview);
  renderStatusCodes(statusCodes.codes);

  const labels = series.map(p => {
    const d = new Date(p.timestamp);
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  });

  const canvas = $('chart-requests');
  if (canvas) {
    const ctx = canvas.getContext('2d');
    upsertChart('chart-requests', 'line', labels, [{
      label: 'Requests',
      data: series.map(p => p.requests),
      borderColor: CC.primary,
      backgroundColor: makeGradient(ctx, canvas, CC.primary, 0.35),
      fill: true,
      borderWidth: 2,
      tension: 0.3,
    }], lineChartOptions());
  }

  upsertChart('chart-status', 'doughnut', ['2xx','3xx','4xx','5xx'], [{
    data: [overview.count_2xx, overview.count_3xx, overview.count_4xx, overview.count_5xx],
    backgroundColor: [CC.success, CC.info, CC.warning, CC.danger],
    borderColor: CC.bg,
    borderWidth: 2,
  }], { plugins: { legend: { labels: LEGEND_OPTS } } });

  const suspicious = clients.filter(c => ['suspicious','elevated','CrowdSec decision'].includes(c.risk)).slice(0, 10);
  setInner('top-suspicious-clients', suspicious.length
    ? tableHTML(['IP','Requests','404','Risk'], suspicious.map(c => [linkIP(c.ip), fmtNum(c.requests), c.count_404, riskBadge(c)]))
    : `<p class="no-data" style="text-align:left">No elevated-risk clients in selected range — all IPs within normal thresholds.</p>`);

  const pathRows = (paths.suspicious_paths || []).slice(0, 10);
  setInner('recent-suspicious-paths', tableHTML(
    ['Path','Requests','IPs','Last seen'],
    pathRows.map(p => [linkPath(p.path), fmtNum(p.requests), p.unique_ips, `<span class="text-mono-muted">${fmtTime(p.last_seen)}</span>`])
  ));

  const dec = (decisions.decisions || []).slice(0, 10);
  setInner('recent-decisions', tableHTML(
    ['IP / Scope','Action','Reason','Origin','Expires'],
    dec.map(d => [
      `<span class="text-mono">${esc(d.value)}</span>`,
      `<span class="text-err">${esc(d.action)}</span>`,
      `<span class="text-mono-muted">${esc(d.reason)}</span>`,
      `<span class="text-mono-muted">${esc(d.origin)}</span>`,
      `<span class="text-mono-muted">${fmtTime(d.expiration)}</span>`,
    ])
  ));
}

async function loadTraffic() {
  const [series, hosts, overview] = await Promise.all([
    api('/api/traffic/timeseries'),
    api('/api/hosts'),
    api('/api/overview'),
  ]);
  const labels = series.map(p => {
    const d = new Date(p.timestamp);
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  });

  const canvas = $('chart-traffic-detail');
  if (canvas) {
    const ctx = canvas.getContext('2d');
    upsertChart('chart-traffic-detail', 'line', labels, [
      { label: 'Requests', data: series.map(p => p.requests), borderColor: CC.primary, backgroundColor: makeGradient(ctx, canvas, CC.primary, 0.25), fill: true, borderWidth: 2, tension: 0.3 },
      { label: '4xx',      data: series.map(p => p.count_4xx), borderColor: CC.warning, backgroundColor: 'transparent', borderWidth: 1.6, tension: 0.3 },
      { label: '5xx',      data: series.map(p => p.count_5xx), borderColor: CC.danger,  backgroundColor: 'transparent', borderWidth: 1.6, tension: 0.3 },
    ], lineChartOptions(true));
  }

  setInner('hosts-table', tableHTML(
    ['Host','Requests','Unique IPs','4xx','5xx'],
    hosts.map(h => [
      linkHost(h.host),
      fmtNum(h.requests),
      h.unique_ips,
      `<span class="text-warn">${fmtNum(h.count_4xx)}</span>`,
      `<span class="text-err">${fmtNum(h.count_5xx)}</span>`,
    ])
  ));

  const codes = Object.entries(overview.top_error_codes || {}).sort((a, b) => b[1] - a[1]);
  const el = $('error-codes');
  if (el) {
    el.innerHTML = tableHTML(
      ['Code','Count'],
      codes.map(([c, n]) => [statusPill(c), fmtNum(n)]),
      { onRowClick: true }
    );
    el.querySelectorAll('tr.clickable').forEach(tr =>
      tr.addEventListener('click', () => navigateToRequests({ status: codes[+tr.dataset.row]?.[0] })));
  }
}

function buildRequestQuery() {
  const params = new URLSearchParams();
  params.set('range', currentRange);
  params.set('page', String(requestPage));
  params.set('limit', '100');
  Object.entries(requestFilters).forEach(([k, v]) => { if (v) params.set(k, v); });
  return '/api/requests?' + params.toString();
}

async function loadRequests() {
  const data = await fetch(buildRequestQuery()).then(r => r.json());
  const summary = $('request-summary');
  if (summary) summary.textContent = `${fmtNum(data.total)} requests · page ${data.page} · ${data.limit} per page`;

  const rows = (data.requests || []).map(r => [
    `<button type="button" class="link-cell" data-req='${esc(JSON.stringify(r))}'>${fmtTime(r.ts)}</button>`,
    `<span class="text-mono">${esc(r.client_ip)}</span>`,
    `<span class="text-mono-muted">${esc(r.method)}</span>`,
    `<span class="text-mono-muted">${esc(r.host)}</span>`,
    `<span class="text-mono" style="max-width:18rem;display:inline-block;overflow:hidden;text-overflow:ellipsis">${esc(r.path)}</span>`,
    statusPill(r.status),
    `<span class="text-mono-muted">${r.duration_ms != null ? r.duration_ms + ' ms' : '—'}</span>`,
    r.suspicious ? `<span class="text-err" style="font-size:0.65rem;text-transform:uppercase">suspicious</span>` : `<span class="text-mono-muted">—</span>`,
  ]);

  setInner('requests-table', tableHTML(
    ['Time','IP','Method','Host','Path','Status','Duration','Risk'],
    rows
  ));

  const prev = $('request-prev'); if (prev) prev.disabled = requestPage <= 1;
  const next = $('request-next'); if (next) next.disabled = data.page * data.limit >= data.total;
}

async function loadClients() {
  const clients = await api('/api/clients');
  allClients = clients;

  const sub = $('clients-subtitle');
  if (sub) sub.textContent = `${clients.length} unique sources in range`;

  setInner('clients-table', tableHTML(
    ['IP','Requests','2xx','4xx','404','5xx','Paths','Peak rpm','Risk','CrowdSec'],
    clients.map(c => [
      linkIP(c.ip),
      fmtNum(c.requests),
      `<span class="text-ok">${c.success_2xx}</span>`,
      `<span class="text-warn">${c.count_4xx}</span>`,
      c.count_404,
      `<span class="text-err">${c.count_5xx}</span>`,
      c.unique_paths,
      (c.peak_rpm ?? 0).toFixed(1),
      riskBadge(c),
      `<span class="text-mono-muted">${esc(c.crowdsec_status || '—')}</span>`,
    ])
  ));

  if (selectedClientIP) {
    const c = clients.find(x => x.ip === selectedClientIP);
    if (c) renderClientPanel(c);
  }
}

function renderClientPanel(c) {
  const ipEl = $('client-detail-ip');
  if (ipEl) ipEl.textContent = c.ip;
  const panel = $('client-detail-panel');
  if (!panel) return;
  panel.innerHTML = `
    ${clientDetailHTML(c)}
    <button class="btn-full" id="client-all-requests-btn">Show all requests from this IP</button>`;
  $('client-all-requests-btn')?.addEventListener('click', () => navigateToRequests({ ip: c.ip }));
  bindTableLinks(panel);
  panel.querySelectorAll('[data-nav-requests]').forEach(el =>
    el.addEventListener('click', () => navigateToRequests(JSON.parse(el.dataset.navRequests))));
  panel.querySelectorAll('[data-push-modal]').forEach(el =>
    el.addEventListener('click', () => {
      if (el.dataset.pushModal === 'risk') {
        const reasons = JSON.parse(el.dataset.riskReasons || '[]');
        openModal(`Risk · ${el.dataset.riskLabel || ''}`, riskDetailHTML(reasons));
      }
    }));
}

async function loadSuspicious() {
  const data = await api('/api/suspicious');
  setInner('high-rate-ips', tableHTML(
    ['IP','Requests','Peak rpm','Risk'],
    (data.high_rate_ips || []).slice(0, 20).map(c => [
      linkIP(c.ip), fmtNum(c.requests),
      `<span class="text-warn">${(c.peak_rpm ?? 0).toFixed(1)}</span>`,
      riskBadge(c),
    ])
  ));
  setInner('high-404-ips', tableHTML(
    ['IP','404s','Requests'],
    (data.high_404_ips || []).slice(0, 20).map(c => [
      linkIP(c.ip),
      `<span class="text-err">${fmtNum(c.count_404)}</span>`,
      fmtNum(c.requests),
    ])
  ));
  setInner('suspicious-paths', tableHTML(
    ['Path','Requests','Unique IPs','Top IP','Last seen'],
    (data.suspicious_paths || []).map(p => [
      linkPath(p.path),
      fmtNum(p.requests),
      p.unique_ips,
      `<span class="text-mono">${esc(p.top_ip)}</span>`,
      `<span class="text-mono-muted">${fmtTime(p.last_seen)}</span>`,
    ])
  ));
  setInner('flood-labels', tableHTML(
    ['IP','Labels','Peak rpm'],
    (data.flood_labels || []).map(f => [
      `<span class="text-mono">${esc(f.ip)}</span>`,
      `<span style="display:flex;gap:0.375rem;flex-wrap:wrap">${(f.labels || []).map(l => `<span class="label-tag">${esc(l)}</span>`).join('')}</span>`,
      (f.peak_rpm ?? 0).toFixed(1),
    ])
  ));
}

async function loadCrowdSec() {
  const [active, all, status] = await Promise.all([
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()).catch(() => ({})),
    fetch('/api/crowdsec/decisions?active=false').then(r => r.json()).catch(() => ({})),
    fetch('/api/status').then(r => r.json()).catch(() => ({})),
  ]);

  const metrics = await fetch('/api/crowdsec/metrics').then(r => r.ok ? r.json() : {}).catch(() => ({}));

  const parsed    = status.crowdsec_parsed_lines   ?? metrics.parsed_lines;
  const unparsed  = status.crowdsec_unparsed_lines ?? metrics.unparsed_lines;
  const acq       = status.crowdsec_acquisition_lines ?? metrics.acquisition_lines;
  const parsePct  = parsed != null && acq ? Math.round((parsed / acq) * 100) : null;

  // KPIs
  const csKpis = $('cs-kpis');
  if (csKpis) {
    const kpis = [
      { label: 'Enforcement', value: active.enforcement || status.enforcement || '—', accent: 'accent-primary', tone: 'val-primary' },
      { label: 'Version',     value: status.crowdsec_version || metrics.version || '—', accent: '', tone: '' },
      { label: 'Active decisions', value: fmtNum(status.crowdsec_active_decisions ?? (active.decisions || []).length), accent: 'accent-danger', tone: 'val-danger' },
      { label: 'Active alerts', value: status.crowdsec_active_alerts ?? '—', accent: 'accent-warning', tone: 'val-warning' },
    ];
    csKpis.innerHTML = kpis.map(k => `
      <div class="stat-card">
        <span class="stat-accent ${k.accent}"></span>
        <div class="stat-label">${k.label}</div>
        <div class="stat-value ${k.tone}">${k.value}</div>
      </div>`).join('');
  }

  // Acquisition
  const csAcq = $('cs-acquisition');
  if (csAcq) {
    csAcq.innerHTML = `
      <div class="acq-grid">
        <div class="acq-card"><div class="alabel">Lines read</div><div class="avalue">${fmtNum(acq)}</div></div>
        <div class="acq-card"><div class="alabel">Parsed</div><div class="avalue">${fmtNum(parsed)}</div></div>
        <div class="acq-card"><div class="alabel">Unparsed</div><div class="avalue">${fmtNum(unparsed)}</div></div>
      </div>
      ${parsePct != null ? `
        <div class="parse-pct-row"><span>Parse success</span><span class="pct">${parsePct}%</span></div>
        <div class="parse-pct-track"><div class="parse-pct-fill" style="width:${parsePct}%"></div></div>
      ` : ''}
      ${!status.crowdsec_metrics_healthy ? `<p class="text-err" style="margin-top:0.75rem">Metrics error: ${esc(status.crowdsec_metrics_error || metrics.error || 'unavailable')}</p>` : ''}`;
  }

  // Bouncers
  const bouncers = status.crowdsec_bouncers || metrics.bouncers || [];
  setInner('cs-bouncers', bouncers.length
    ? tableHTML(['Name','Type','Last pull'],
        bouncers.map(b => [
          `<span class="text-mono">${esc(b.name || '—')}</span>`,
          `<span class="text-mono-muted">${esc(b.type || '—')}</span>`,
          `<span class="text-mono-muted">${fmtTime(b.last_pull)}</span>`,
        ]))
    : `<p class="no-data">No bouncer data (metrics/LAPI may be unavailable).</p>`);

  // Enforcement note
  const noteEl = $('enforcement-note');
  const note = (active.enforcement || status.enforcement || '') + ' — ' + (active.note || status.enforcement_note || '');
  if (noteEl && note.trim() !== ' — ') {
    noteEl.textContent = note;
    noteEl.style.display = '';
  }

  // Active decisions
  const decRow = d => [
    `<span class="text-mono">${esc(d.value)}</span>`,
    `<span class="text-mono-muted">${esc(d.scope)}</span>`,
    `<span class="text-err">${esc(d.action)}</span>`,
    `<span class="text-mono-muted">${esc(d.reason)}</span>`,
    `<span class="text-mono-muted">${esc(d.origin)}</span>`,
    `<span class="text-mono-muted">${fmtTime(d.first_seen)}</span>`,
    `<span class="text-warn">${fmtTime(d.expiration)}</span>`,
  ];
  setInner('active-decisions', tableHTML(
    ['Value','Scope','Action','Reason','Origin','First seen','Expires'],
    (active.decisions || []).map(decRow)
  ));

  // All decisions
  setInner('all-decisions', tableHTML(
    ['Value','Action','Reason','Active','Last seen'],
    (all.decisions || []).slice(0, 50).map(d => [
      `<span class="text-mono">${esc(d.value)}</span>`,
      `<span class="text-mono-muted">${esc(d.action)}</span>`,
      `<span class="text-mono-muted">${esc(d.reason)}</span>`,
      d.active ? `<span class="text-ok">yes</span>` : `<span class="text-muted">no</span>`,
      `<span class="text-mono-muted">${fmtTime(d.last_seen)}</span>`,
    ])
  ));
}

/* ─── Refresh ────────────────────────────────────────────────────────────── */
async function refresh() {
  const ri = $('refresh-indicator');
  if (ri) ri.classList.add('spinning');
  $('error-banner').style.display = 'none';
  try {
    await loadStatus();
    if (currentView === 'overview')   await loadOverview();
    if (currentView === 'traffic')    await loadTraffic();
    if (currentView === 'requests')   await loadRequests();
    if (currentView === 'clients')    await loadClients();
    if (currentView === 'suspicious') await loadSuspicious();
    if (currentView === 'crowdsec')   await loadCrowdSec();
  } catch (e) {
    const banner = $('error-banner');
    if (banner) { banner.textContent = 'Failed to load dashboard data: ' + e.message; banner.style.display = ''; }
  } finally {
    if (ri) ri.classList.remove('spinning');
  }
}

/* ─── Init ───────────────────────────────────────────────────────────────── */
// Sidebar nav
document.querySelectorAll('.nav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    if (btn.dataset.view !== 'clients') selectedClientIP = null;
    // Close mobile sidebar
    $('sidebar').classList.remove('mobile-open');
    $('sidebar-backdrop').classList.remove('visible');
    goToView(btn.dataset.view);
  });
});

// Range tabs
document.querySelectorAll('.range-tab').forEach(btn =>
  btn.addEventListener('click', () => setRange(btn.dataset.range)));

// Health pills
document.querySelectorAll('[data-status-key]').forEach(el =>
  el.addEventListener('click', () => {
    const key = el.dataset.statusKey;
    if (!lastStatus) return;
    if (key === 'logs') openModal('Traefik Logs', `
      <dl class="detail-dl">
        <dt>Healthy</dt><dd>${lastStatus.logs_healthy ? '<span class="text-ok">yes</span>' : '<span class="text-err">no</span>'}</dd>
        <dt>Last event</dt><dd>${fmtTime(lastStatus.last_log_event)}</dd>
      </dl>`);
    if (key === 'lapi') openModal('CrowdSec LAPI', `
      <dl class="detail-dl">
        <dt>Healthy</dt><dd>${lastStatus.crowdsec_lapi_healthy ? '<span class="text-ok">yes</span>' : '<span class="text-err">no</span>'}</dd>
        <dt>Version</dt><dd>${esc(lastStatus.crowdsec_version || '—')}</dd>
        <dt>Active decisions</dt><dd>${lastStatus.crowdsec_active_decisions ?? '—'}</dd>
        <dt>Error</dt><dd>${esc(lastStatus.crowdsec_lapi_error || 'none')}</dd>
        <dt>Last OK</dt><dd>${fmtTime(lastStatus.crowdsec_lapi_last_ok)}</dd>
        <dt>Last sync</dt><dd>${fmtTime(lastStatus.last_decision_sync)}</dd>
      </dl>`);
    if (key === 'metrics') openModal('CrowdSec Metrics', `
      <dl class="detail-dl">
        <dt>Healthy</dt><dd>${lastStatus.crowdsec_metrics_healthy ? '<span class="text-ok">yes</span>' : '<span class="text-err">no</span>'}</dd>
        <dt>Lines read</dt><dd>${lastStatus.crowdsec_acquisition_lines ?? '—'}</dd>
        <dt>Parsed</dt><dd>${lastStatus.crowdsec_parsed_lines ?? '—'}</dd>
        <dt>Unparsed</dt><dd>${lastStatus.crowdsec_unparsed_lines ?? '—'}</dd>
        <dt>Error</dt><dd>${esc(lastStatus.crowdsec_metrics_error || 'none')}</dd>
        <dt>Last OK</dt><dd>${fmtTime(lastStatus.crowdsec_metrics_last_ok)}</dd>
      </dl>`);
  }));

// Modal controls
$('modal-close')?.addEventListener('click', closeModal);
$('modal-dim')?.addEventListener('click', closeModal);
$('modal-back')?.addEventListener('click', () => {
  if (modalTrail.length > 1) { modalTrail.pop(); renderModal(); }
});

// Clients table row click
document.addEventListener('click', e => {
  const tr = e.target.closest('#clients-table tr.clickable');
  if (tr) {
    const ip = tr.querySelector('[data-ip]')?.dataset.ip;
    if (ip) {
      selectedClientIP = ip;
      const c = allClients.find(x => x.ip === ip);
      if (c) { renderClientPanel(c); updateHash(); }
    }
  }
});

// Request explorer form
$('request-search-btn')?.addEventListener('click', () => {
  const form = $('view-requests');
  requestFilters = {};
  ['ip','host','method','path','status','status_class','search'].forEach(name => {
    const v = form.querySelector(`[name="${name}"]`)?.value.trim();
    if (v) requestFilters[name] = v;
  });
  if (form.querySelector('[name="suspicious"]')?.checked) requestFilters.suspicious = 'true';
  requestPage = 1;
  updateHash();
  refresh();
});

$('request-clear-btn')?.addEventListener('click', () => {
  requestFilters = {};
  requestPage = 1;
  ['ip','host','method','path','status','search'].forEach(name => {
    const el = $('view-requests')?.querySelector(`[name="${name}"]`);
    if (el) el.value = '';
  });
  const sc = $('view-requests')?.querySelector('[name="status_class"]');
  if (sc) sc.value = '';
  const susp = $('view-requests')?.querySelector('[name="suspicious"]');
  if (susp) susp.checked = false;
  updateHash();
  refresh();
});

$('request-prev')?.addEventListener('click', () => {
  if (requestPage > 1) { requestPage--; updateHash(); refresh(); }
});
$('request-next')?.addEventListener('click', () => {
  requestPage++; updateHash(); refresh();
});

// Mobile menu
$('mobile-menu-btn')?.addEventListener('click', () => {
  $('sidebar').classList.toggle('mobile-open');
  $('sidebar-backdrop').classList.toggle('visible');
});
$('sidebar-backdrop')?.addEventListener('click', () => {
  $('sidebar').classList.remove('mobile-open');
  $('sidebar-backdrop').classList.remove('visible');
});

// Browser back/forward
window.addEventListener('popstate', () => { applyHashState(); refresh(); });

// Keyboard: Escape closes modal
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeModal();
});

// Boot
applyHashState();
refresh();
refreshTimer = setInterval(refresh, 30000);
