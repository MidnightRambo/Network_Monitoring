const views = ['overview', 'traffic', 'requests', 'clients', 'suspicious', 'crowdsec'];
let charts = {};
let currentView = 'overview';
let lastStatus = null;
let requestPage = 1;
let requestFilters = {};
let selectedClientIP = null;

function $(id) { return document.getElementById(id); }

function setLoading(on) {
  $('loading').classList.toggle('hidden', !on);
}

function riskClass(risk) {
  if (!risk) return 'risk-normal';
  const r = risk.toLowerCase();
  if (r.includes('crowdsec')) return 'risk-crowdsec';
  if (r === 'suspicious') return 'risk-suspicious';
  if (r === 'elevated') return 'risk-elevated';
  return 'risk-normal';
}

function fmtTime(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString();
}

function esc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function tableHTML(headers, rows, rowClass = '') {
  if (!rows.length) return '<p class="text-slate-500 text-sm py-4">No data in selected range.</p>';
  const head = headers.map(h => `<th>${h}</th>`).join('');
  const body = rows.map(r => `<tr class="${rowClass}">${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('');
  return `<table class="data"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function currentRange() {
  return $('range-select').value || '24h';
}

async function api(path, opts = {}) {
  const range = opts.range ?? currentRange();
  const sep = path.includes('?') ? '&' : '?';
  const url = opts.skipRange ? path : `${path}${sep}range=${encodeURIComponent(range)}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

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
    Object.entries(requestFilters).forEach(([k, v]) => {
      if (v !== '' && v != null) params.set(k, v);
    });
    if (requestPage > 1) params.set('page', String(requestPage));
  }
  if (selectedClientIP && currentView === 'clients') {
    params.set('ip', selectedClientIP);
  }
  const qs = params.toString();
  const next = `#${currentView}${qs ? '?' + qs : ''}`;
  if (location.hash !== next) history.pushState(null, '', next);
}

function applyHashState() {
  const state = parseHashState();
  if (state.view && views.includes(state.view)) currentView = state.view;
  if (state.page) requestPage = parseInt(state.page, 10) || 1;
  if (state.ip && currentView === 'clients') selectedClientIP = state.ip;
  requestFilters = {};
  ['ip','host','method','path','status','status_class','search','suspicious'].forEach(k => {
    if (state[k]) requestFilters[k] = state[k];
  });
  syncNav();
  syncFilterForm();
}

function syncNav() {
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.view === currentView));
  document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
  const el = $('view-' + currentView);
  if (el) el.classList.remove('hidden');
}

function syncFilterForm() {
  const form = $('request-filters');
  if (!form) return;
  ['ip','host','method','path','status','status_class','search'].forEach(name => {
    const input = form.elements[name];
    if (input) input.value = requestFilters[name] || '';
  });
  form.elements.suspicious.checked = requestFilters.suspicious === 'true';
}

function showModal(title, html) {
  $('modal-title').textContent = title;
  $('modal-body').innerHTML = html;
  $('modal-backdrop').classList.remove('hidden');
}

function hideModal() {
  $('modal-backdrop').classList.add('hidden');
}

function statusDiagnostic(key) {
  if (!lastStatus) return;
  if (key === 'logs') {
    showModal('Traefik Logs', `<p>Healthy: <strong>${lastStatus.logs_healthy}</strong></p><p>Last log event: ${fmtTime(lastStatus.last_log_event)}</p>`);
    return;
  }
  if (key === 'lapi') {
    showModal('CrowdSec LAPI', `
      <p>Healthy: <strong>${lastStatus.crowdsec_lapi_healthy}</strong></p>
      <p>Endpoint: <code>${esc(lastStatus.crowdsec_lapi_url || 'http://crowdsec:8080')}</code></p>
      <p>Error: ${esc(lastStatus.crowdsec_lapi_error || 'none')}</p>
      <p>Last OK: ${fmtTime(lastStatus.crowdsec_lapi_last_ok)}</p>
      <p>Last decision sync: ${fmtTime(lastStatus.last_decision_sync)}</p>`);
    return;
  }
  if (key === 'metrics') {
    showModal('CrowdSec Metrics', `
      <p>Healthy: <strong>${lastStatus.crowdsec_metrics_healthy}</strong></p>
      <p>Endpoint: <code>${esc(lastStatus.crowdsec_metrics_url || 'http://crowdsec:6060/metrics')}</code></p>
      <p>Error: ${esc(lastStatus.crowdsec_metrics_error || 'none')}</p>
      <p>Last OK: ${fmtTime(lastStatus.crowdsec_metrics_last_ok)}</p>
      <p>Version: ${esc(lastStatus.crowdsec_version || '—')}</p>`);
  }
}

async function loadStatus() {
  const s = await fetch('/api/status').then(r => r.json());
  lastStatus = s;
  const pill = (el, ok, label) => {
    el.textContent = label;
    el.className = 'pill ' + (ok ? 'ok' : 'err');
  };
  pill($('status-logs'), s.logs_healthy, `Traefik Logs: ${s.logs_healthy ? 'Healthy' : 'Error'}`);
  pill($('status-cs'), s.crowdsec_lapi_healthy, `CrowdSec LAPI: ${s.crowdsec_lapi_healthy ? 'Healthy' : 'Error'}`);
  pill($('status-metrics'), s.crowdsec_metrics_healthy, `CrowdSec Metrics: ${s.crowdsec_metrics_healthy ? 'Healthy' : 'Error'}`);
  $('status-updated').textContent = `Updated: ${new Date().toLocaleTimeString()}`;
  return s;
}

function navigateToRequests(filters = {}) {
  requestFilters = { ...requestFilters, ...filters };
  requestPage = 1;
  goToView('requests');
}

function goToView(view) {
  currentView = view;
  syncNav();
  updateHash();
  refresh();
}

function goToClient(ip) {
  selectedClientIP = ip;
  goToView('clients');
}

function renderKPIs(data) {
  const cards = [
    ['Requests', data.total_requests, {}],
    ['Unique IPs', data.unique_ips, {}],
    ['4xx', data.count_4xx, { status_class: '4xx' }],
    ['5xx', data.count_5xx, { status_class: '5xx' }],
    ['Suspicious', data.suspicious_requests, { suspicious: 'true' }],
    ['Active Decisions', data.active_decisions, {}],
  ];
  $('kpi-cards').innerHTML = cards.map(([k,v,f]) =>
    `<button type="button" class="card kpi-card text-left" data-kpi-filter='${JSON.stringify(f)}'>
      <div class="text-xs text-slate-400">${k}</div>
      <div class="text-2xl font-semibold mt-1">${v ?? 0}</div>
    </button>`
  ).join('');
  document.querySelectorAll('.kpi-card').forEach(btn => {
    btn.addEventListener('click', () => {
      const f = JSON.parse(btn.dataset.kpiFilter || '{}');
      if (Object.keys(f).length) navigateToRequests(f);
    });
  });
}

function upsertChart(id, type, labels, datasets) {
  const ctx = $(id).getContext('2d');
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(ctx, {
    type,
    data: { labels, datasets },
    options: {
      responsive: true,
      plugins: { legend: { labels: { color: '#cbd5e1' } } },
      scales: type === 'line' ? {
        x: { ticks: { color: '#94a3b8' }, grid: { color: '#1e293b' } },
        y: { ticks: { color: '#94a3b8' }, grid: { color: '#1e293b' } },
      } : {},
    },
  });
}

function renderStatusCodes(codes) {
  const entries = Object.entries(codes || {}).sort((a,b) => parseInt(a[0],10) - parseInt(b[0],10));
  if (!entries.length) {
    $('status-code-table').innerHTML = '<p class="text-slate-500 text-sm">No status codes in range.</p>';
    return;
  }
  const max = Math.max(...entries.map(([,n]) => n));
  $('status-code-table').innerHTML = entries.map(([code, count]) => {
    const pct = max ? Math.round(count / max * 100) : 0;
    return `<div class="code-row">
      <button type="button" class="code-link" data-status="${esc(code)}">${esc(code)}</button>
      <div class="code-bar"><span style="width:${pct}%"></span></div>
      <span class="code-count">${count}</span>
    </div>`;
  }).join('');
  document.querySelectorAll('.code-link').forEach(btn => {
    btn.addEventListener('click', () => navigateToRequests({ status: btn.dataset.status }));
  });
}

function linkIP(ip) {
  return `<button type="button" class="link-btn" data-ip="${esc(ip)}">${esc(ip)}</button>`;
}

function linkHost(host) {
  return `<button type="button" class="link-btn" data-host="${esc(host)}">${esc(host)}</button>`;
}

function linkPath(path) {
  return `<button type="button" class="link-btn" data-path="${esc(path)}">${esc(path)}</button>`;
}

function riskBadge(c) {
  return `<button type="button" class="link-btn risk-badge ${riskClass(c.risk)}" data-risk='${esc(JSON.stringify(c.risk_reasons || []))}' data-risk-label="${esc(c.risk)}">${esc(c.risk)}</button>`;
}

function bindTableLinks(root) {
  root.querySelectorAll('[data-ip]').forEach(el => el.addEventListener('click', () => goToClient(el.dataset.ip)));
  root.querySelectorAll('[data-host]').forEach(el => el.addEventListener('click', () => showHostDetail(el.dataset.host)));
  root.querySelectorAll('[data-path]').forEach(el => el.addEventListener('click', () => showPathDetail(el.dataset.path)));
  root.querySelectorAll('[data-risk]').forEach(el => el.addEventListener('click', () => {
    let reasons = [];
    try { reasons = JSON.parse(el.dataset.risk); } catch (_) {}
    const body = reasons.length
      ? '<ul class="list-disc pl-5">' + reasons.map(r => `<li><strong>${esc(r.label)}</strong>${r.value != null ? `: ${r.value}` : ''}${r.threshold != null ? ` (threshold ${r.threshold})` : ''}${r.paths ? `<br>${r.paths.map(p => esc(p)).join(', ')}` : ''}</li>`).join('') + '</ul>'
      : '<p>No detailed reasons available.</p>';
    showModal('Risk: ' + el.dataset.riskLabel, body);
  }));
  root.querySelectorAll('[data-request-id]').forEach(el => el.addEventListener('click', () => showRequestDetail(JSON.parse(el.dataset.request))));
}

async function showHostDetail(host) {
  const d = await api(`/api/hosts/${encodeURIComponent(host)}`);
  showModal(`Host: ${host}`, `
    <p>Requests: ${d.total_requests} · Unique IPs: ${d.unique_ips}</p>
    <p>Status: ${Object.entries(d.status_breakdown || {}).map(([k,v]) => `${k}: ${v}`).join(', ') || '—'}</p>
    <p class="mt-2"><button type="button" class="btn" id="host-explorer-btn">Show all requests for this host</button></p>
    <h4 class="mt-3 font-medium">Top paths</h4>
    ${tableHTML(['Path','Count'], (d.top_paths || []).slice(0,10).map(p => [esc(p.path), p.requests]))}
    <h4 class="mt-3 font-medium">Suspicious paths</h4>
    ${tableHTML(['Path','Count'], (d.suspicious_paths || []).map(p => [esc(p.path), p.requests]))}
  `);
  $('host-explorer-btn')?.addEventListener('click', () => { hideModal(); navigateToRequests({ host }); });
}

async function showPathDetail(path) {
  const d = await api(`/api/paths/${encodeURIComponent(path)}`);
  showModal(`Path: ${path}`, `
    <p>Requests: ${d.total_requests} · Unique IPs: ${d.unique_ips} · Suspicious: ${d.suspicious ? 'yes' : 'no'}</p>
    <p class="mt-2"><button type="button" class="btn" id="path-explorer-btn">Show all requests for this path</button></p>
    <h4 class="mt-3 font-medium">Source IPs</h4>
    ${tableHTML(['IP','Requests'], (d.source_ips || []).slice(0,15).map(x => [linkIP(x.ip), x.requests]))}
  `);
  bindTableLinks($('modal-body'));
  $('path-explorer-btn')?.addEventListener('click', () => { hideModal(); navigateToRequests({ path }); });
}

function showRequestDetail(req) {
  showModal('Request detail', `
    <dl class="detail-dl">
      <dt>Time</dt><dd>${fmtTime(req.ts)}</dd>
      <dt>IP</dt><dd>${esc(req.client_ip)}</dd>
      <dt>Method</dt><dd>${esc(req.method)}</dd>
      <dt>Host</dt><dd>${esc(req.host)}</dd>
      <dt>Path</dt><dd><code>${esc(req.path)}</code></dd>
      <dt>Status</dt><dd>${req.status} (${esc(req.status_class)})</dd>
      <dt>Duration</dt><dd>${req.duration_ms != null ? req.duration_ms + ' ms' : '—'}</dd>
      <dt>Suspicious</dt><dd>${req.suspicious ? 'yes' : 'no'}</dd>
    </dl>`);
}

async function loadOverview() {
  const [overview, series, clients, paths, decisions, statusCodes] = await Promise.all([
    api('/api/overview'),
    api('/api/traffic/timeseries'),
    api('/api/clients'),
    api('/api/suspicious'),
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()),
    api('/api/status-codes'),
  ]);

  $('empty-state').classList.toggle('hidden', !!overview.total_requests);
  renderKPIs(overview);
  renderStatusCodes(statusCodes.codes);

  const labels = series.map(p => new Date(p.timestamp).toLocaleString());
  upsertChart('chart-requests', 'line', labels, [{
    label: 'Requests', data: series.map(p => p.requests), borderColor: '#34d399', tension: 0.2,
  }]);
  upsertChart('chart-status', 'doughnut', ['2xx','3xx','4xx','5xx'], [{
    data: [overview.count_2xx, overview.count_3xx, overview.count_4xx, overview.count_5xx],
    backgroundColor: ['#10b981','#3b82f6','#f59e0b','#ef4444'],
  }]);

  const suspicious = clients.filter(c => ['suspicious','elevated','CrowdSec decision'].includes(c.risk)).slice(0, 10);
  $('top-suspicious-clients').innerHTML = tableHTML(
    ['IP','Requests','404','Risk'],
    suspicious.map(c => [linkIP(c.ip), c.requests, c.count_404, riskBadge(c)])
  );

  const pathRows = (paths.suspicious_paths || []).slice(0, 10);
  $('recent-suspicious-paths').innerHTML = tableHTML(
    ['Path','Requests','Unique IPs','Last Seen'],
    pathRows.map(p => [linkPath(p.path), p.requests, p.unique_ips, fmtTime(p.last_seen)])
  );

  const dec = (decisions.decisions || []).slice(0, 10);
  $('recent-decisions').innerHTML = tableHTML(
    ['IP/Scope','Action','Reason','Origin','Remaining'],
    dec.map(d => [d.value, d.action, d.reason, d.origin, fmtTime(d.expiration)])
  );
  bindTableLinks($('view-overview'));
}

async function loadTraffic() {
  const [series, hosts, overview] = await Promise.all([
    api('/api/traffic/timeseries'),
    api('/api/hosts'),
    api('/api/overview'),
  ]);
  const labels = series.map(p => new Date(p.timestamp).toLocaleString());
  upsertChart('chart-traffic-detail', 'line', labels, [
    { label: 'Requests', data: series.map(p => p.requests), borderColor: '#34d399', tension: 0.2 },
    { label: '4xx', data: series.map(p => p.count_4xx), borderColor: '#f59e0b', tension: 0.2 },
    { label: '5xx', data: series.map(p => p.count_5xx), borderColor: '#ef4444', tension: 0.2 },
  ]);
  $('hosts-table').innerHTML = tableHTML(
    ['Host','Requests','Unique IPs','4xx','5xx'],
    hosts.map(h => [linkHost(h.host), h.requests, h.unique_ips, h.count_4xx, h.count_5xx])
  );
  const codes = Object.entries(overview.top_error_codes || {}).sort((a,b)=>b[1]-a[1]);
  $('error-codes').innerHTML = tableHTML(['Code','Count'], codes.map(([c,n]) => [`<button type="button" class="link-btn" data-status="${c}">${c}</button>`, n]));
  bindTableLinks($('view-traffic'));
  $('view-traffic').querySelectorAll('[data-status]').forEach(el => {
    el.addEventListener('click', () => navigateToRequests({ status: el.dataset.status }));
  });
}

function buildRequestQuery() {
  const params = new URLSearchParams();
  params.set('range', currentRange());
  params.set('page', String(requestPage));
  params.set('limit', '100');
  Object.entries(requestFilters).forEach(([k,v]) => { if (v) params.set(k, v); });
  return '/api/requests?' + params.toString();
}

async function loadRequests() {
  const data = await fetch(buildRequestQuery()).then(r => r.json());
  $('request-summary').textContent = `${data.total} requests · page ${data.page} · ${data.limit} per page`;
  const rows = (data.requests || []).map(r => [
    `<button type="button" class="link-btn" data-request='${esc(JSON.stringify(r))}'>${fmtTime(r.ts)}</button>`,
    linkIP(r.client_ip),
    esc(r.method),
    linkHost(r.host),
    linkPath(r.path),
    `<button type="button" class="link-btn" data-status="${r.status}">${r.status}</button>`,
    r.duration_ms != null ? r.duration_ms + ' ms' : '—',
    r.suspicious ? '<span class="risk-suspicious">yes</span>' : '—',
  ]);
  $('requests-table').innerHTML = tableHTML(
    ['Time','IP','Method','Host','Path','Status','Duration','Risk'],
    rows,
    'request-row'
  );
  bindTableLinks($('requests-table'));
  $('requests-table').querySelectorAll('[data-status]').forEach(el => {
    el.addEventListener('click', () => navigateToRequests({ status: el.dataset.status }));
  });
  $('request-prev').disabled = requestPage <= 1;
  $('request-next').disabled = data.page * data.limit >= data.total;
}

async function loadClientDetail(ip) {
  const d = await api(`/api/clients/${encodeURIComponent(ip)}`);
  $('client-detail-panel').classList.remove('hidden');
  const reasons = (d.risk_reasons || []).map(r => `<li>${esc(r.label)}${r.value != null ? `: ${r.value}` : ''}</li>`).join('');
  $('client-detail').innerHTML = `
    <p class="mb-2"><strong>${esc(ip)}</strong> · ${d.total_requests} requests</p>
    <p>Risk: <span class="${riskClass(d.risk)}">${esc(d.risk)}</span> (score ${d.risk_score ?? '—'})</p>
    ${reasons ? `<ul class="list-disc pl-5 text-xs mt-2">${reasons}</ul>` : ''}
    <p class="mt-3"><button type="button" class="btn" id="client-explorer-btn">Show all requests from this IP</button></p>
    <h4 class="mt-3 font-medium text-sm">Top paths</h4>
    ${tableHTML(['Path','Count'], (d.top_paths || []).slice(0,10).map(p => [esc(p.path), p.requests]))}
    <h4 class="mt-3 font-medium text-sm">Methods</h4>
    <p class="text-xs">${Object.entries(d.methods || {}).map(([m,n]) => `${m}: ${n}`).join(' · ') || '—'}</p>
    <h4 class="mt-3 font-medium text-sm">Status breakdown</h4>
    <p class="text-xs">${Object.entries(d.status_breakdown || {}).map(([k,v]) => `${k}: ${v}`).join(' · ') || '—'}</p>
  `;
  $('client-explorer-btn')?.addEventListener('click', () => navigateToRequests({ ip }));
}

async function loadClients() {
  const clients = await api('/api/clients');
  $('clients-table').innerHTML = tableHTML(
    ['IP','Requests','2xx','4xx','404','5xx','Paths','Peak RPM','Risk','CrowdSec'],
    clients.map(c => [
      linkIP(c.ip), c.requests, c.success_2xx, c.count_4xx, c.count_404, c.count_5xx,
      c.unique_paths, c.peak_rpm?.toFixed(1) ?? '0', riskBadge(c), c.crowdsec_status
    ])
  );
  bindTableLinks($('clients-table'));
  if (selectedClientIP) await loadClientDetail(selectedClientIP);
}

async function loadSuspicious() {
  const data = await api('/api/suspicious');
  $('high-rate-ips').innerHTML = tableHTML(['IP','Requests','Peak RPM','Risk'],
    (data.high_rate_ips || []).slice(0,20).map(c => [linkIP(c.ip), c.requests, c.peak_rpm?.toFixed(1), riskBadge(c)]));
  $('high-404-ips').innerHTML = tableHTML(['IP','404s','Requests'],
    (data.high_404_ips || []).slice(0,20).map(c => [linkIP(c.ip), c.count_404, c.requests]));
  $('suspicious-paths').innerHTML = tableHTML(['Path','Requests','Unique IPs','Top IP','Last Seen'],
    (data.suspicious_paths || []).map(p => [linkPath(p.path), p.requests, p.unique_ips, linkIP(p.top_ip), fmtTime(p.last_seen)]));
  $('flood-labels').innerHTML = tableHTML(['IP','Labels','Peak RPM'],
    (data.flood_labels || []).map(f => [linkIP(f.ip), f.labels.join(', '), f.peak_rpm?.toFixed(1)]));
  bindTableLinks($('view-suspicious'));
}

async function loadCrowdSec() {
  const [active, all, metrics, status] = await Promise.all([
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()),
    fetch('/api/crowdsec/decisions?active=false').then(r => r.json()),
    fetch('/api/crowdsec/metrics').then(r => r.ok ? r.json() : {}).catch(() => ({})),
    fetch('/api/status').then(r => r.json()),
  ]);
  $('enforcement-note').textContent = (active.enforcement || status.enforcement) + ' — ' + (active.note || status.enforcement_note || '');

  const parsed = status.crowdsec_parsed_lines ?? metrics.parsed_lines;
  const unparsed = status.crowdsec_unparsed_lines ?? metrics.unparsed_lines;
  const acq = status.crowdsec_acquisition_lines ?? metrics.acquisition_lines;
  const parsePct = parsed != null && acq ? Math.round((parsed / acq) * 100) : null;

  $('cs-kpis').innerHTML = [
    ['Enforcement', active.enforcement || status.enforcement],
    ['Version', status.crowdsec_version || metrics.version || '—'],
    ['Active decisions', status.crowdsec_active_decisions ?? (active.decisions || []).length],
    ['Active alerts', status.crowdsec_active_alerts ?? '—'],
  ].map(([k,v]) => `<div class="card"><div class="text-xs text-slate-400">${k}</div><div class="text-xl mt-1">${v ?? '—'}</div></div>`).join('');

  $('cs-acquisition').innerHTML = `
    <p>Lines read: <strong>${acq ?? '—'}</strong></p>
    <p>Parsed: <strong>${parsed ?? '—'}</strong> · Unparsed: <strong>${unparsed ?? '—'}</strong>${parsePct != null ? ` · Parse success: <strong>${parsePct}%</strong>` : ''}</p>
    ${!status.crowdsec_metrics_healthy ? `<p class="text-red-300 mt-2">Metrics error: ${esc(status.crowdsec_metrics_error || metrics.error || 'unavailable')}</p>` : ''}
  `;

  const bouncers = status.crowdsec_bouncers || metrics.bouncers || [];
  $('cs-bouncers').innerHTML = bouncers.length
    ? tableHTML(['Name','Type','Last pull'], bouncers.map(b => [b.name || b.Name || '—', b.type || b.Type || '—', b.last_pull || b.LastPull || '—']))
    : '<p class="text-slate-500 text-sm">No bouncer data (metrics/LAPI may be unavailable).</p>';

  const decRow = d => [d.value, d.scope, d.action, d.reason, d.origin, fmtTime(d.first_seen), fmtTime(d.expiration)];
  $('active-decisions').innerHTML = tableHTML(
    ['Value','Scope','Action','Reason','Origin','First Seen','Expires'],
    (active.decisions || []).map(decRow)
  );
  $('all-decisions').innerHTML = tableHTML(
    ['Value','Action','Reason','Active','Last Seen'],
    (all.decisions || []).slice(0,50).map(d => [d.value, d.action, d.reason, d.active ? 'yes' : 'no', fmtTime(d.last_seen)])
  );
}

async function refresh() {
  setLoading(true);
  $('error-state').classList.add('hidden');
  try {
    await loadStatus();
    if (currentView === 'overview') await loadOverview();
    if (currentView === 'traffic') await loadTraffic();
    if (currentView === 'requests') await loadRequests();
    if (currentView === 'clients') await loadClients();
    if (currentView === 'suspicious') await loadSuspicious();
    if (currentView === 'crowdsec') await loadCrowdSec();
  } catch (e) {
    $('error-state').textContent = 'Failed to load dashboard data: ' + e.message;
    $('error-state').classList.remove('hidden');
  } finally {
    setLoading(false);
  }
}

function initNav() {
  $('nav').innerHTML = views.map(v =>
    `<button class="nav-btn" data-view="${v}">${v[0].toUpperCase()+v.slice(1)}</button>`
  ).join('');
  $('nav').addEventListener('click', e => {
    const btn = e.target.closest('[data-view]');
    if (!btn) return;
    if (btn.dataset.view !== 'clients') selectedClientIP = null;
    goToView(btn.dataset.view);
  });
}

$('range-select').addEventListener('change', () => { updateHash(); refresh(); });
$('modal-close').addEventListener('click', hideModal);
$('modal-backdrop').addEventListener('click', e => { if (e.target === $('modal-backdrop')) hideModal(); });

document.querySelectorAll('[data-status-key]').forEach(el => {
  el.addEventListener('click', () => statusDiagnostic(el.dataset.statusKey));
});

$('request-search-btn').addEventListener('click', () => {
  const form = $('request-filters');
  requestFilters = {};
  ['ip','host','method','path','status','status_class','search'].forEach(name => {
    const v = form.elements[name].value.trim();
    if (v) requestFilters[name] = v;
  });
  if (form.elements.suspicious.checked) requestFilters.suspicious = 'true';
  requestPage = 1;
  updateHash();
  refresh();
});

$('request-clear-btn').addEventListener('click', () => {
  requestFilters = {};
  requestPage = 1;
  $('request-filters').reset();
  updateHash();
  refresh();
});

$('request-prev').addEventListener('click', () => { if (requestPage > 1) { requestPage--; updateHash(); refresh(); } });
$('request-next').addEventListener('click', () => { requestPage++; updateHash(); refresh(); });

window.addEventListener('popstate', () => { applyHashState(); refresh(); });

initNav();
applyHashState();
refresh();
setInterval(refresh, 30000);
