const views = ['overview', 'traffic', 'clients', 'suspicious', 'crowdsec'];
let charts = {};
let currentView = 'overview';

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

function tableHTML(headers, rows) {
  if (!rows.length) return '<p class="text-slate-500 text-sm py-4">No data in selected range.</p>';
  const head = headers.map(h => `<th>${h}</th>`).join('');
  const body = rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('');
  return `<table class="data"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

async function api(path) {
  const range = $('range-select').value;
  const sep = path.includes('?') ? '&' : '?';
  const res = await fetch(`${path}${sep}range=${encodeURIComponent(range)}`);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

async function loadStatus() {
  const s = await fetch('/api/status').then(r => r.json());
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

function renderKPIs(data) {
  const cards = [
    ['Requests', data.total_requests],
    ['Unique IPs', data.unique_ips],
    ['4xx', data.count_4xx],
    ['5xx', data.count_5xx],
    ['Suspicious', data.suspicious_requests],
    ['Active Decisions', data.active_decisions],
  ];
  $('kpi-cards').innerHTML = cards.map(([k,v]) =>
    `<div class="card"><div class="text-xs text-slate-400">${k}</div><div class="text-2xl font-semibold mt-1">${v ?? 0}</div></div>`
  ).join('');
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

async function loadOverview() {
  const [overview, series, clients, paths, decisions] = await Promise.all([
    api('/api/overview'),
    api('/api/traffic/timeseries'),
    api('/api/clients'),
    api('/api/suspicious'),
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()),
  ]);

  if (!overview.total_requests) {
    $('empty-state').classList.remove('hidden');
  } else {
    $('empty-state').classList.add('hidden');
  }

  renderKPIs(overview);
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
    suspicious.map(c => [c.ip, c.requests, c.count_404, `<span class="${riskClass(c.risk)}">${c.risk}</span>`])
  );

  const pathRows = (paths.suspicious_paths || []).slice(0, 10);
  $('recent-suspicious-paths').innerHTML = tableHTML(
    ['Path','Requests','Unique IPs','Last Seen'],
    pathRows.map(p => [p.path, p.requests, p.unique_ips, fmtTime(p.last_seen)])
  );

  const dec = (decisions.decisions || []).slice(0, 10);
  $('recent-decisions').innerHTML = tableHTML(
    ['IP/Scope','Action','Reason','Origin','Remaining'],
    dec.map(d => [d.value, d.action, d.reason, d.origin, fmtTime(d.expiration)])
  );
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
    hosts.map(h => [h.host, h.requests, h.unique_ips, h.count_4xx, h.count_5xx])
  );
  const codes = Object.entries(overview.top_error_codes || {}).sort((a,b)=>b[1]-a[1]);
  $('error-codes').innerHTML = tableHTML(['Code','Count'], codes.map(([c,n]) => [c,n]));
}

async function loadClients() {
  const clients = await api('/api/clients');
  $('clients-table').innerHTML = tableHTML(
    ['IP','Requests','2xx','4xx','404','5xx','Paths','Peak RPM','Risk','CrowdSec'],
    clients.map(c => [
      c.ip, c.requests, c.success_2xx, c.count_4xx, c.count_404, c.count_5xx,
      c.unique_paths, c.peak_rpm?.toFixed(1) ?? '0', `<span class="${riskClass(c.risk)}">${c.risk}</span>`, c.crowdsec_status
    ])
  );
}

async function loadSuspicious() {
  const data = await api('/api/suspicious');
  $('high-rate-ips').innerHTML = tableHTML(['IP','Requests','Peak RPM','Risk'],
    (data.high_rate_ips || []).slice(0,20).map(c => [c.ip, c.requests, c.peak_rpm?.toFixed(1), c.risk]));
  $('high-404-ips').innerHTML = tableHTML(['IP','404s','Requests'],
    (data.high_404_ips || []).slice(0,20).map(c => [c.ip, c.count_404, c.requests]));
  $('suspicious-paths').innerHTML = tableHTML(['Path','Requests','Unique IPs','Top IP','Last Seen'],
    (data.suspicious_paths || []).map(p => [p.path, p.requests, p.unique_ips, p.top_ip, fmtTime(p.last_seen)]));
  $('flood-labels').innerHTML = tableHTML(['IP','Labels','Peak RPM'],
    (data.flood_labels || []).map(f => [f.ip, f.labels.join(', '), f.peak_rpm?.toFixed(1)]));
}

async function loadCrowdSec() {
  const [active, all, metrics, status] = await Promise.all([
    fetch('/api/crowdsec/decisions?active=true').then(r => r.json()),
    fetch('/api/crowdsec/decisions?active=false').then(r => r.json()),
    fetch('/api/crowdsec/metrics').then(r => r.ok ? r.json() : {}).catch(() => ({})),
    fetch('/api/status').then(r => r.json()),
  ]);
  $('enforcement-note').textContent = active.enforcement + ' — ' + (active.note || '');
  $('cs-kpis').innerHTML = [
    ['Enforcement', active.enforcement],
    ['Active decisions', (active.decisions || []).length],
    ['Parsed lines', metrics.parsed_lines ?? '—'],
  ].map(([k,v]) => `<div class="card"><div class="text-xs text-slate-400">${k}</div><div class="text-xl mt-1">${v}</div></div>`).join('');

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
    `<button class="nav-btn ${v==='overview'?'active':''}" data-view="${v}">${v[0].toUpperCase()+v.slice(1)}</button>`
  ).join('');
  $('nav').addEventListener('click', e => {
    const btn = e.target.closest('[data-view]');
    if (!btn) return;
    currentView = btn.dataset.view;
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.view === currentView));
    document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
    $('view-' + currentView).classList.remove('hidden');
    refresh();
  });
}

$('range-select').addEventListener('change', refresh);
initNav();
refresh();
setInterval(refresh, 30000);
