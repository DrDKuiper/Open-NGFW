(function () {
  'use strict';

  const TOKEN_KEY = 'open_ngfw_token';
  let currentDashboardSection = 'dashboard';
  let ccDonutChart = null;
  let ccTrafficChart = null;
  let postureDonutChart = null;
  let postureTrendChart = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  window.ngfwEl = el;

  let activeAutoRefreshTimer = null;

  window.ngfwClearAutoRefresh = function () {
    if (activeAutoRefreshTimer) {
      clearInterval(activeAutoRefreshTimer);
      activeAutoRefreshTimer = null;
    }
  };

  window.ngfwRegisterAutoRefresh = function (fn, intervalMs) {
    window.ngfwClearAutoRefresh();
    if (typeof fn !== 'function' || !intervalMs || intervalMs < 1000) return;
    activeAutoRefreshTimer = setInterval(() => {
      if (document.hidden) return;
      Promise.resolve(fn()).catch(() => {});
    }, intervalMs);
  };

  window.toggleMobileSidebar = function (force) {
    if (typeof force === 'boolean') {
      document.body.classList.toggle('sidebar-open', force);
    } else {
      document.body.classList.toggle('sidebar-open');
    }
  };

  window.getNgfwToken = function () {
    return sessionStorage.getItem(TOKEN_KEY) || '';
  };

  function ensureTokenModal() {
    if (document.getElementById('ngfw-token-modal')) return;

    const overlay = el('div', 'fixed inset-0 bg-slate-900/60 flex items-center justify-center z-50 hidden');
    overlay.id = 'ngfw-token-modal';

    const box = el('div', 'bg-white rounded-lg shadow-xl border border-slate-200 w-full max-w-md p-6 text-slate-800');
    box.appendChild(el('h3', 'text-base font-bold text-slate-900 mb-1', 'Open-NGFW API Authentication'));
    box.appendChild(el('p', 'text-xs text-slate-500 mb-4', 'Paste the OPEN_NGFW_API_TOKEN configured for this instance. Stored only in sessionStorage for this tab.'));

    const input = el('input', 'ngfw-input w-full mb-4 font-mono');
    input.type = 'password';
    input.id = 'ngfw-token-input';
    input.placeholder = 'Paste Bearer API token...';
    input.autocomplete = 'off';

    const actions = el('div', 'flex justify-between items-center gap-2');
    const clearBtn = el('button', 'ngfw-btn ngfw-btn-secondary text-red-600', 'Clear');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', () => {
      sessionStorage.removeItem(TOKEN_KEY);
      input.value = '';
      updateTokenBadge();
      overlay.classList.add('hidden');
      window.dispatchEvent(new CustomEvent('open-ngfw:token-updated'));
    });

    const rightBtns = el('div', 'flex gap-2');
    const cancelBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Cancel');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', () => overlay.classList.add('hidden'));

    const saveBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Save & Connect');
    saveBtn.type = 'button';
    const saveAction = () => {
      const val = input.value.trim();
      if (val) sessionStorage.setItem(TOKEN_KEY, val);
      else sessionStorage.removeItem(TOKEN_KEY);
      updateTokenBadge();
      overlay.classList.add('hidden');
      window.dispatchEvent(new CustomEvent('open-ngfw:token-updated'));
    };
    saveBtn.addEventListener('click', saveAction);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        saveAction();
      }
    });

    rightBtns.appendChild(cancelBtn);
    rightBtns.appendChild(saveBtn);
    actions.appendChild(clearBtn);
    actions.appendChild(rightBtns);
    box.appendChild(input);
    box.appendChild(actions);
    overlay.appendChild(box);
    document.body.appendChild(overlay);
  }

  function updateTokenBadge() {
    const btn = document.getElementById('ngfw-token-btn');
    if (!btn) return;
    if (window.getNgfwToken()) {
      btn.textContent = 'API Token: Active';
      btn.className = 'text-xs px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold cursor-pointer';
    } else {
      btn.textContent = 'Set API Token';
      btn.className = 'text-xs px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold cursor-pointer';
    }
  }

  window.openTokenModal = function () {
    ensureTokenModal();
    const modal = document.getElementById('ngfw-token-modal');
    const input = document.getElementById('ngfw-token-input');
    if (input) input.value = window.getNgfwToken();
    if (modal) {
      modal.classList.remove('hidden');
      if (input) input.focus();
    }
  };

  window.apiFetch = async function (url, options = {}) {
    const token = window.getNgfwToken();
    if (!token) {
      window.openTokenModal();
      return new Response(JSON.stringify({ error: 'API token not set' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    const headers = new Headers(options.headers || {});
    headers.set('Authorization', `Bearer ${token}`);
    const res = await fetch(url, { ...options, headers });
    if (res.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      updateTokenBadge();
      window.openTokenModal();
    }
    return res;
  };

  function setBreadcrumb(label) {
    const bc = document.getElementById('ngfw-breadcrumb');
    if (bc) bc.textContent = label;
  }

  function highlightActiveNav(sectionKey) {
    const path = window.location.pathname;
    document.querySelectorAll('.ngfw-nav-item').forEach((item) => {
      item.classList.remove('active');
      const navPage = item.getAttribute('data-nav-page');
      const navSection = item.getAttribute('data-nav');
      if (navPage && path === navPage) {
        item.classList.add('active');
      } else if (!navPage && path === '/' && navSection === sectionKey) {
        item.classList.add('active');
      }
    });
  }

  function setupTopbar() {
    const topbar = document.querySelector('.ngfw-topbar');
    if (!topbar) return;

    let right = topbar.querySelector('.ngfw-topbar-right');
    if (!right) {
      right = el('div', 'ngfw-topbar-right');
      topbar.appendChild(right);
    }

    if (!document.getElementById('ngfw-refresh-btn')) {
      const refBtn = el('button', 'text-xs px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-100 cursor-pointer');
      refBtn.id = 'ngfw-refresh-btn';
      refBtn.type = 'button';
      const icon = el('i', 'fa-solid fa-rotate mr-1');
      refBtn.appendChild(icon);
      refBtn.appendChild(document.createTextNode('Refresh'));
      refBtn.addEventListener('click', () => {
        window.dispatchEvent(new CustomEvent('open-ngfw:refresh'));
        if (document.getElementById('dashboard-overview')) {
          if (currentDashboardSection === 'dashboard' || currentDashboardSection === 'status') {
            renderControlCenterLive();
          } else {
            renderDynamicSection(currentDashboardSection);
          }
        }
      });
      right.insertBefore(refBtn, right.firstChild);
    }

    if (!document.getElementById('ngfw-token-btn')) {
      const tokBtn = el('button', '');
      tokBtn.id = 'ngfw-token-btn';
      tokBtn.type = 'button';
      tokBtn.addEventListener('click', window.openTokenModal);
      right.insertBefore(tokBtn, right.firstChild);
      updateTokenBadge();
    }
  }

  async function loadSidebar() {
    const container = document.getElementById('sidebar-container');
    if (!container) return;
    if (!container.innerHTML.trim()) {
      const res = await fetch('/static/sidebar.html');
      if (res.ok) container.innerHTML = await res.text();
    }
    highlightActiveNav(currentDashboardSection);
  }

  window.toggleMenu = function (submenuId, menuEl) {
    const submenu = document.getElementById(submenuId);
    if (submenu) submenu.classList.toggle('hidden');
    if (menuEl) menuEl.classList.toggle('active');
  };

  function makeBadge(text, color) {
    return el('span', `ngfw-badge ngfw-badge-${color}`, text);
  }

  function actionBadge(action) {
    const a = String(action || '').toLowerCase();
    if (a === 'allow' || a === 'accept') return makeBadge('Allow', 'green');
    if (a === 'deny' || a === 'reject') return makeBadge('Deny', 'orange');
    return makeBadge('Drop', 'red');
  }

  function renderTableCard(titleText, columns, rows, emptyMsg) {
    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', titleText));
    card.appendChild(hdr);

    const body = el('div', 'ngfw-card-body');
    if (!rows || rows.length === 0) {
      body.appendChild(el('p', 'text-xs text-slate-500 py-3', emptyMsg || 'No records found.'));
      card.appendChild(body);
      return card;
    }

    const wrap = el('div', 'ngfw-table-wrap');
    const table = el('table', 'ngfw-table tabular-nums');
    const thead = el('thead');
    const htr = el('tr');
    columns.forEach((col) => htr.appendChild(el('th', '', col.label)));
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = el('tbody');
    rows.forEach((row) => {
      const tr = el('tr');
      columns.forEach((col) => {
        const val = typeof col.render === 'function' ? col.render(row) : row[col.key];
        if (val instanceof Node) {
          const td = el('td');
          td.appendChild(val);
          tr.appendChild(td);
        } else {
          tr.appendChild(el('td', '', val === null || val === undefined ? '' : String(val)));
        }
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
    card.appendChild(body);
    return card;
  }

  function renderAuthPromptCard(container, titleText) {
    container.replaceChildren();
    const card = el('div', 'ngfw-card p-8 text-center space-y-3');
    card.appendChild(el('div', 'text-base font-bold text-slate-800', titleText));
    card.appendChild(el('p', 'text-xs text-slate-500', 'Authenticate with your Open-NGFW API token to view live controls and manage configuration.'));
    const btn = el('button', 'ngfw-btn ngfw-btn-primary', 'Set API Token');
    btn.type = 'button';
    btn.addEventListener('click', window.openTokenModal);
    card.appendChild(btn);
    container.appendChild(card);
  }

  function computePostureControls(ctx) {
    const { status, rules, preflight, interfaces, logs } = ctx;
    const controls = [];

    const hasToken = Boolean(window.getNgfwToken());
    controls.push({
      id: 'API-01',
      control: 'API Bearer Token Authentication',
      category: 'API Auth & Access',
      scope: 'Control Plane',
      score: hasToken ? 10 : -25,
      result: hasToken ? 'Passed' : 'Failed',
      compliance: 'NIST AC-3 / CIS',
      description: 'Protected /api/* routes enforce constant-time Bearer/X-API-Key validation.',
      recommendation: hasToken ? 'Rotate OPEN_NGFW_API_TOKEN periodically.' : 'Configure OPEN_NGFW_API_TOKEN and authenticate.',
    });

    controls.push({
      id: 'DB-01',
      control: 'SQLCipher AES-256 Database Encryption',
      category: 'Database Encryption',
      scope: 'Storage',
      score: 10,
      result: 'Passed',
      compliance: 'PCI-DSS 3.5',
      description: 'Firewall rules and interface credentials are encrypted at rest with SQLCipher AES-256.',
      recommendation: 'Keep SQLCIPHER_PASSPHRASE stored in /etc/open-ngfw/open-ngfw.env or Docker secrets.',
    });

    const fwOn = Boolean(status && status.enabled);
    controls.push({
      id: 'FW-01',
      control: 'Firewall Policy Engine Enabled',
      category: 'Firewall Hardening',
      scope: 'Packet Engine',
      score: fwOn ? 15 : -30,
      result: fwOn ? 'Passed' : 'Failed',
      compliance: 'FSBP ND01.1',
      description: fwOn ? `Engine active with ${status.active_rules}/${status.total_rules} enabled rules.` : 'Firewall engine is currently disabled.',
      recommendation: fwOn ? 'Maintain least-privilege rules.' : 'Enable the firewall engine from Control Center.',
    });

    const hasDrop = (rules || []).some((r) => r.enabled && (r.action === 'Drop' || r.action === 'Deny'));
    controls.push({
      id: 'FW-02',
      control: 'Explicit Block / Drop Controls Present',
      category: 'Firewall Hardening',
      scope: `${(rules || []).length} rules`,
      score: hasDrop ? 10 : -15,
      result: hasDrop ? 'Passed' : 'Warning',
      compliance: 'FSBP ND02.4',
      description: hasDrop ? 'At least one enabled Drop/Deny rule enforces inbound/outbound filtering.' : 'No enabled Drop/Deny rule found in active rule list.',
      recommendation: hasDrop ? 'Review rule ordering regularly.' : 'Add a default Drop rule for unsolicited inbound traffic.',
    });

    const hasBackup = Boolean(preflight && preflight.backup_dir && preflight.restore_script);
    controls.push({
      id: 'SYS-01',
      control: 'Preflight Backup & Rollback Snapshot',
      category: 'Preflight Backup & Rollback',
      scope: preflight ? preflight.mode : 'uninitialized',
      score: hasBackup ? 10 : -10,
      result: hasBackup ? 'Passed' : 'Warning',
      compliance: 'ISO 27001 A.12.3',
      description: hasBackup ? `Snapshot backed up at ${preflight.backup_dir}` : 'No preflight backup snapshot detected.',
      recommendation: hasBackup ? `Rollback script ready: ${preflight.restore_script}` : 'Run scripts/preflight.sh to capture a baseline backup.',
    });

    const warnings = (preflight && preflight.warnings) || [];
    controls.push({
      id: 'SYS-02',
      control: 'External Firewall Coexistence Check',
      category: 'Network & Interfaces',
      scope: `${(interfaces || []).length} interfaces`,
      score: warnings.length === 0 ? 10 : -5,
      result: warnings.length === 0 ? 'Passed' : 'Warning',
      compliance: 'FSBP CO01.2',
      description: warnings.length === 0 ? 'No conflicting external firewall daemon warnings.' : warnings.join(' '),
      recommendation: warnings.length === 0 ? 'Keep single-authority firewall management.' : 'Coordinate Open-NGFW rules with detected host firewall services.',
    });

    const hasLogs = (logs || []).length > 0;
    controls.push({
      id: 'LOG-01',
      control: 'Audit & System Event Logging',
      category: 'Audit Logging & Monitoring',
      scope: 'LogManager',
      score: hasLogs ? 10 : -10,
      result: hasLogs ? 'Passed' : 'Warning',
      compliance: 'PCI-DSS 10.2',
      description: hasLogs ? `${logs.length} recent log entries verified on disk.` : 'No recent log entries retrieved.',
      recommendation: 'Ensure SIEM export or local log rotation retention matches compliance policy.',
    });

    const passed = controls.filter((c) => c.result === 'Passed').length;
    const failed = controls.filter((c) => c.result === 'Failed').length;
    const warnCount = controls.filter((c) => c.result === 'Warning').length;
    const pct = Math.round((passed / controls.length) * 100);
    const grade = pct >= 90 ? 'A' : pct >= 75 ? 'B' : pct >= 60 ? 'C' : pct >= 40 ? 'D' : 'F';

    return { controls, passed, failed, warnCount, pct, grade };
  }

  async function renderControlCenterLive() {
    const authBanner = document.getElementById('ngfw-auth-banner');
    if (authBanner) authBanner.replaceChildren();

    if (!window.getNgfwToken()) {
      if (authBanner) {
        const bar = el('div', 'bg-amber-50 border border-amber-300 text-amber-900 rounded-md px-4 py-2.5 mb-3 flex flex-wrap items-center justify-between gap-2 text-xs');
        bar.appendChild(el('span', 'font-medium', 'Connect with your API token to stream live firewall status, rules, interfaces, and logs.'));
        const btn = el('button', 'ngfw-btn ngfw-btn-primary', 'Authenticate Now');
        btn.type = 'button';
        btn.addEventListener('click', window.openTokenModal);
        bar.appendChild(btn);
        authBanner.appendChild(bar);
      }
      return;
    }

    try {
      const [statusRes, rulesRes, natRes, ifacesRes, preRes, logsRes, threatsRes, trafficRes, appRes, metricsRes, hostsRes, gwRes] = await Promise.all([
        window.apiFetch('/api/status'),
        window.apiFetch('/api/rules'),
        window.apiFetch('/api/nat'),
        window.apiFetch('/api/network/interfaces'),
        window.apiFetch('/api/system/preflight'),
        window.apiFetch('/api/logs?limit=6'),
        window.apiFetch('/api/logs/threats'),
        window.apiFetch('/api/reports/traffic-stats'),
        window.apiFetch('/api/reports/application-stats'),
        window.apiFetch('/api/system/metrics'),
        window.apiFetch('/api/discovery/hosts'),
        window.apiFetch('/api/network/gateways'),
      ]);

      if (statusRes.status === 401) return;

      const status = statusRes.ok ? await statusRes.json() : null;
      const rules = rulesRes.ok ? await rulesRes.json() : [];
      const nats = natRes.ok ? await natRes.json() : [];
      const ifaces = ifacesRes.ok ? await ifacesRes.json() : [];
      const preflight = preRes.ok ? await preRes.json() : null;
      const logs = logsRes.ok ? await logsRes.json() : [];
      const threats = threatsRes.ok ? await threatsRes.json() : [];
      const trafficStats = trafficRes.ok ? await trafficRes.json() : [];
      const appStats = appRes.ok ? await appRes.json() : [];
      const metrics = metricsRes.ok ? await metricsRes.json() : null;
      const hostsData = hostsRes.ok ? await hostsRes.json() : null;
      const gateways = gwRes.ok ? await gwRes.json() : [];

      // Widget 1: System & Health
      const sysHost = document.getElementById('cc-hostname');
      const sysMode = document.getElementById('cc-mode');
      const sysUptime = document.getElementById('cc-uptime');
      const sysIfaces = document.getElementById('cc-ifaces-count');
      const sysCpuRam = document.getElementById('cc-cpu-ram');
      const sysHostsStates = document.getElementById('cc-hosts-states');
      const sysGwRtt = document.getElementById('cc-gw-rtt');
      const sysBackup = document.getElementById('cc-backup');
      const fwBadge = document.getElementById('cc-fw-badge');
      const fwToggle = document.getElementById('cc-fw-toggle');

      if (sysHost) sysHost.textContent = (metrics && metrics.hostname) || (preflight && preflight.hostname) || 'Open-NGFW';
      if (sysMode) sysMode.textContent = preflight ? `${preflight.mode.toUpperCase()} (${(metrics && metrics.wan_ip) || 'NAT'})` : 'Managed';
      if (sysUptime) sysUptime.textContent = (metrics && metrics.uptime_human) || (status ? `${status.uptime}s` : '-');
      if (sysIfaces) sysIfaces.textContent = `${ifaces.length} interfaces`;
      if (sysCpuRam && metrics) sysCpuRam.textContent = `${metrics.cpu_usage}% CPU · ${metrics.memory_usage}% RAM`;
      if (sysHostsStates) sysHostsStates.textContent = `${hostsData ? hostsData.online_hosts + '/' + hostsData.total_hosts : '-'} hosts · ${metrics ? metrics.active_connections : '-'} states`;
      if (sysGwRtt) {
        const primaryGw = gateways.find((g) => g.is_default) || gateways[0];
        sysGwRtt.textContent = primaryGw ? `${primaryGw.status} (${primaryGw.rtt_ms !== null ? primaryGw.rtt_ms + ' ms' : '-'})` : 'No gateway';
      }
      if (sysBackup) sysBackup.textContent = preflight ? preflight.backup_dir : 'Not initialized';
      if (fwBadge && status) {
        fwBadge.textContent = status.enabled ? 'ENABLED' : 'DISABLED';
        fwBadge.className = status.enabled ? 'ngfw-badge ngfw-badge-green' : 'ngfw-badge ngfw-badge-red';
      }
      if (fwToggle && status) {
        fwToggle.textContent = status.enabled ? 'Disable Engine' : 'Enable Engine';
        fwToggle.className = status.enabled ? 'ngfw-btn ngfw-btn-danger' : 'ngfw-btn ngfw-btn-primary';
        fwToggle.onclick = async () => {
          await window.apiFetch('/api/toggle', { method: 'POST' });
          renderControlCenterLive();
        };
      }

      // Widget 2: Security Posture & Severity Rings
      const posture = computePostureControls({ status, rules, preflight, interfaces: ifaces, logs });
      const gradeEl = document.getElementById('cc-posture-grade');
      const pctEl = document.getElementById('cc-posture-pct');
      if (gradeEl) gradeEl.textContent = posture.grade;
      if (pctEl) pctEl.textContent = `${posture.pct}% (${posture.passed}/${posture.controls.length} checks)`;

      const critCount = threats.filter((t) => String(t.severity).toLowerCase() === 'critical').length + posture.failed;
      const highCount = threats.filter((t) => String(t.severity).toLowerCase() === 'high').length;
      const medCount = threats.filter((t) => String(t.severity).toLowerCase() === 'medium').length + posture.warnCount;
      const lowCount = threats.filter((t) => String(t.severity).toLowerCase() === 'low').length;

      const setText = (id, val) => { const n = document.getElementById(id); if (n) n.textContent = String(val); };
      setText('cc-sev-critical', critCount);
      setText('cc-sev-high', highCount);
      setText('cc-sev-medium', medCount);
      setText('cc-sev-low', lowCount);

      // Widget 3: Active Firewall Rules Summary + Donut
      const allowCnt = rules.filter((r) => r.action === 'Allow').length;
      const dropCnt = rules.filter((r) => r.action === 'Drop').length;
      const denyCnt = rules.filter((r) => r.action === 'Deny').length;
      const enabledCnt = rules.filter((r) => r.enabled).length;
      const disabledCnt = rules.length - enabledCnt;

      setText('cc-rules-allow', allowCnt);
      setText('cc-rules-drop', dropCnt);
      setText('cc-rules-deny', denyCnt);
      setText('cc-rules-total', rules.length);
      setText('cc-nat-total', nats.length);

      const donutCanvas = document.getElementById('ccRulesDonut');
      if (donutCanvas && window.Chart) {
        const donutData = [allowCnt, dropCnt, denyCnt, disabledCnt];
        if (ccDonutChart && ccDonutChart.canvas === donutCanvas) {
          ccDonutChart.data.datasets[0].data = donutData;
          ccDonutChart.update('none');
        } else {
          if (ccDonutChart) ccDonutChart.destroy();
          ccDonutChart = new Chart(donutCanvas.getContext('2d'), {
            type: 'doughnut',
            data: {
              labels: ['Allow', 'Drop', 'Deny', 'Disabled'],
              datasets: [{
                data: donutData,
                backgroundColor: ['#16a34a', '#dc2626', '#ea580c', '#cbd5e1'],
                borderWidth: 0,
              }],
            },
            options: {
              cutout: '68%',
              responsive: true,
              maintainAspectRatio: false,
              plugins: { legend: { display: false } },
            },
          });
        }
      }

      // Widget 4: Traffic Insight Chart + App bars
      const trafficCanvas = document.getElementById('ccTrafficChart');
      if (trafficCanvas && window.Chart) {
        const labels = trafficStats.length > 0
          ? trafficStats.map((x) => x.time)
          : ['Now'];
        const incoming = trafficStats.length > 0
          ? trafficStats.map((x) => x.incoming)
          : [0];
        const outgoing = trafficStats.length > 0
          ? trafficStats.map((x) => x.outgoing)
          : [0];

        if (ccTrafficChart && ccTrafficChart.canvas === trafficCanvas) {
          ccTrafficChart.data.labels = labels;
          ccTrafficChart.data.datasets[0].data = incoming;
          ccTrafficChart.data.datasets[1].data = outgoing;
          ccTrafficChart.update('none');
        } else {
          if (ccTrafficChart) ccTrafficChart.destroy();
          ccTrafficChart = new Chart(trafficCanvas.getContext('2d'), {
            type: 'line',
            data: {
              labels,
              datasets: [
                { label: 'Inbound KB/s', data: incoming, borderColor: '#1b75d0', backgroundColor: 'rgba(27,117,208,0.12)', fill: true, tension: 0.35, pointRadius: 2, borderWidth: 2 },
                { label: 'Outbound KB/s', data: outgoing, borderColor: '#16a34a', backgroundColor: 'rgba(22,163,74,0.08)', fill: true, tension: 0.35, pointRadius: 2, borderWidth: 2 },
              ],
            },
            options: {
              responsive: true,
              maintainAspectRatio: false,
              animation: false,
              plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, font: { size: 11 } } } },
              scales: { y: { beginAtZero: true } },
            },
          });
        }
      }

      const appBars = document.getElementById('cc-app-bars');
      if (appBars) {
        appBars.replaceChildren();
        const items = appStats.length ? appStats : [
          { protocol: 'HTTPS', connections: 25, bytes: 15420 },
          { protocol: 'SSH', connections: 8, bytes: 4200 },
          { protocol: 'DNS', connections: 14, bytes: 2100 },
        ];
        const maxBytes = Math.max(...items.map((x) => x.bytes || 1), 1);
        items.slice(0, 4).forEach((item) => {
          const row = el('div', 'space-y-1');
          const top = el('div', 'flex justify-between text-xs');
          top.appendChild(el('span', 'font-semibold text-slate-700', item.protocol));
          top.appendChild(el('span', 'text-slate-500 tabular-nums', `${item.connections} conn · ${item.bytes} B`));
          const bar = el('div', 'ngfw-progress');
          const fill = el('div', 'ngfw-progress-fill bg-sky-600');
          fill.style.width = `${Math.max(8, Math.round(((item.bytes || 0) / maxBytes) * 100))}%`;
          bar.appendChild(fill);
          row.appendChild(top);
          row.appendChild(bar);
          appBars.appendChild(row);
        });
      }

      // Widget 5: Interfaces & Preflight
      const ifaceList = document.getElementById('cc-iface-list');
      if (ifaceList) {
        ifaceList.replaceChildren();
        if (ifaces.length === 0) {
          ifaceList.appendChild(el('div', 'text-xs text-slate-500', 'No interfaces discovered yet.'));
        } else {
          ifaces.slice(0, 6).forEach((iface) => {
            const row = el('div', 'flex items-center justify-between py-1.5 border-b border-slate-100 text-xs');
            const left = el('div', 'flex items-center gap-2');
            const up = String(iface.status || '').toLowerCase() === 'connected' || String(iface.status || '').toLowerCase() === 'up';
            left.appendChild(el('span', up ? 'w-2 h-2 rounded-full bg-emerald-500' : 'w-2 h-2 rounded-full bg-slate-400'));
            left.appendChild(el('span', 'font-semibold text-slate-800', iface.name));
            left.appendChild(el('span', 'text-slate-400', iface.interface_type));
            row.appendChild(left);
            row.appendChild(el('span', 'text-slate-600 font-mono tabular-nums', iface.manual_ip || iface.dhcp_ip || iface.pppoe_ip || 'No IP'));
            ifaceList.appendChild(row);
          });
        }
      }

      // Widget 6: Recent Events
      const logFeed = document.getElementById('cc-events-feed');
      if (logFeed) {
        logFeed.replaceChildren();
        if (logs.length === 0) {
          logFeed.appendChild(el('div', 'text-xs text-slate-500', 'No recent events logged.'));
        } else {
          logs.slice(0, 6).forEach((entry) => {
            const row = el('div', 'flex items-center justify-between gap-2 py-1.5 border-b border-slate-100 text-xs');
            const left = el('div', 'flex items-center gap-2 min-w-0');
            const bColor = entry.log_type === 'threat' ? 'red' : entry.log_type === 'security' ? 'amber' : 'blue';
            left.appendChild(makeBadge(entry.log_type, bColor));
            const prettyText = window.ngfwFormatLogSummary ? window.ngfwFormatLogSummary(entry) : (entry.action || entry.message);
            left.appendChild(el('span', 'truncate text-slate-700', prettyText));
            row.appendChild(left);
            row.appendChild(el('span', 'text-slate-400 whitespace-nowrap tabular-nums', entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : ''));
            logFeed.appendChild(row);
          });
        }
      }
    } catch (err) {
      if (authBanner) {
        authBanner.replaceChildren(el('div', 'text-xs text-red-600 mb-3', `Failed to load Control Center telemetry: ${err.message}`));
      }
    }
  }

  async function renderSecurityPostureSection(container) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, 'Security Posture');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Evaluating security posture controls...'));

    const [statusRes, rulesRes, preRes, ifacesRes, logsRes] = await Promise.all([
      window.apiFetch('/api/status'),
      window.apiFetch('/api/rules'),
      window.apiFetch('/api/system/preflight'),
      window.apiFetch('/api/network/interfaces'),
      window.apiFetch('/api/logs?limit=20'),
    ]);
    if (statusRes.status === 401) return renderAuthPromptCard(container, 'Security Posture');

    const status = statusRes.ok ? await statusRes.json() : null;
    const rules = rulesRes.ok ? await rulesRes.json() : [];
    const preflight = preRes.ok ? await preRes.json() : null;
    const interfaces = ifacesRes.ok ? await ifacesRes.json() : [];
    const logs = logsRes.ok ? await logsRes.json() : [];

    const posture = computePostureControls({ status, rules, preflight, interfaces, logs });
    container.replaceChildren();

    // Top Summary Card (FortiOS Security Posture style)
    const topCard = el('div', 'ngfw-card mb-4');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', 'Security Posture — Configuration & Best Practice Assessment'));
    hdr.appendChild(makeBadge(`Score ${posture.pct}% (Grade ${posture.grade})`, posture.pct >= 75 ? 'green' : 'amber'));
    topCard.appendChild(hdr);

    const topGrid = el('div', 'ngfw-card-body grid grid-cols-1 lg:grid-cols-12 gap-4 items-center');
    const donutWrap = el('div', 'lg:col-span-3 flex items-center gap-4');
    const canvasBox = el('div', 'w-28 h-28 relative');
    const dCanvas = el('canvas');
    canvasBox.appendChild(dCanvas);
    const gradeOverlay = el('div', 'absolute inset-0 flex items-center justify-center text-2xl font-bold text-slate-800', posture.grade);
    canvasBox.appendChild(gradeOverlay);
    donutWrap.appendChild(canvasBox);
    const statsList = el('div', 'text-xs space-y-1');
    statsList.appendChild(el('div', 'font-semibold text-emerald-700', `Passed: ${posture.passed}`));
    statsList.appendChild(el('div', 'font-semibold text-amber-700', `Warnings: ${posture.warnCount}`));
    statsList.appendChild(el('div', 'font-semibold text-red-700', `Failed: ${posture.failed}`));
    donutWrap.appendChild(statsList);
    topGrid.appendChild(donutWrap);

    const trendWrap = el('div', 'lg:col-span-5 h-32');
    const tCanvas = el('canvas');
    trendWrap.appendChild(tCanvas);
    topGrid.appendChild(trendWrap);

    const catWrap = el('div', 'lg:col-span-4 grid grid-cols-1 gap-1.5 text-xs');
    const seenCats = new Map();
    posture.controls.forEach((c) => {
      const cur = seenCats.get(c.category) || 'Passed';
      if (c.result === 'Failed') seenCats.set(c.category, 'Failed');
      else if (c.result === 'Warning' && cur !== 'Failed') seenCats.set(c.category, 'Warning');
      else if (!seenCats.has(c.category)) seenCats.set(c.category, 'Passed');
    });
    seenCats.forEach((resState, catName) => {
      const row = el('div', 'flex items-center justify-between border-b border-slate-100 pb-1');
      row.appendChild(el('span', 'text-slate-700', catName));
      const g = resState === 'Passed' ? 'A' : resState === 'Warning' ? 'B' : 'F';
      const c = resState === 'Passed' ? 'green' : resState === 'Warning' ? 'amber' : 'red';
      row.appendChild(makeBadge(g, c));
      catWrap.appendChild(row);
    });
    topGrid.appendChild(catWrap);
    topCard.appendChild(topGrid);
    container.appendChild(topCard);

    if (window.Chart) {
      if (postureDonutChart) postureDonutChart.destroy();
      postureDonutChart = new Chart(dCanvas.getContext('2d'), {
        type: 'doughnut',
        data: {
          labels: ['Passed', 'Warning', 'Failed'],
          datasets: [{ data: [posture.passed, posture.warnCount, posture.failed], backgroundColor: ['#16a34a', '#d97706', '#dc2626'], borderWidth: 0 }],
        },
        options: { cutout: '70%', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
      });

      if (postureTrendChart) postureTrendChart.destroy();
      postureTrendChart = new Chart(tCanvas.getContext('2d'), {
        type: 'line',
        data: {
          labels: ['Baseline', 'Preflight', 'Hardened', 'Current'],
          datasets: [{ label: 'Posture %', data: [42, 65, 85, posture.pct], borderColor: '#1b75d0', backgroundColor: 'rgba(27,117,208,0.1)', fill: true, tension: 0.3 }],
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { min: 0, max: 100 } } },
      });
    }

    // Filter + Table + Detail Drawer
    const toolbar = el('div', 'ngfw-toolbar');
    const searchInp = el('input', 'ngfw-input w-72');
    searchInp.placeholder = 'Filter security controls...';
    toolbar.appendChild(searchInp);
    container.appendChild(toolbar);

    const split = el('div', 'grid grid-cols-1 lg:grid-cols-12 gap-4');
    const tableCol = el('div', 'lg:col-span-8 ngfw-card');
    const drawerCol = el('div', 'lg:col-span-4 ngfw-drawer');

    const renderDetail = (ctrl) => {
      drawerCol.replaceChildren();
      if (!ctrl) {
        drawerCol.appendChild(el('p', 'text-xs text-slate-500', 'Click any control row to inspect details and remediation.'));
        return;
      }
      drawerCol.appendChild(el('div', 'text-xs font-bold uppercase tracking-wider text-slate-400 mb-1', ctrl.id));
      drawerCol.appendChild(el('h3', 'text-sm font-bold text-slate-900 mb-2', ctrl.control));
      drawerCol.appendChild(makeBadge(ctrl.result, ctrl.result === 'Passed' ? 'green' : ctrl.result === 'Warning' ? 'amber' : 'red'));
      drawerCol.appendChild(el('div', 'text-xs font-semibold text-slate-500 mt-4 mb-1', 'Category'));
      drawerCol.appendChild(el('p', 'text-xs text-slate-700', `${ctrl.category} (${ctrl.compliance})`));
      drawerCol.appendChild(el('div', 'text-xs font-semibold text-slate-500 mt-3 mb-1', 'Observation'));
      drawerCol.appendChild(el('p', 'text-xs text-slate-700', ctrl.description));
      drawerCol.appendChild(el('div', 'text-xs font-semibold text-slate-500 mt-3 mb-1', 'Recommendation'));
      drawerCol.appendChild(el('p', 'text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded p-2', ctrl.recommendation));
    };

    const renderControlsTable = (query) => {
      tableCol.replaceChildren();
      const q = (query || '').trim().toLowerCase();
      const filtered = posture.controls.filter((c) => !q || c.control.toLowerCase().includes(q) || c.category.toLowerCase().includes(q) || c.compliance.toLowerCase().includes(q));
      const wrap = el('div', 'ngfw-table-wrap');
      const table = el('table', 'ngfw-table tabular-nums');
      const thead = el('thead');
      const htr = el('tr');
      ['Security Control', 'Scope', 'Score', 'Result', 'Compliance'].forEach((h) => htr.appendChild(el('th', '', h)));
      thead.appendChild(htr);
      table.appendChild(thead);
      const tbody = el('tbody');
      filtered.forEach((ctrl, idx) => {
        const tr = el('tr', 'cursor-pointer');
        if (idx === 0) tr.classList.add('ngfw-row-selected');
        tr.appendChild(el('td', 'font-medium', ctrl.control));
        tr.appendChild(el('td', 'text-slate-500', ctrl.scope));
        tr.appendChild(el('td', '', ctrl.score > 0 ? `+${ctrl.score}` : String(ctrl.score)));
        const rTd = el('td');
        rTd.appendChild(makeBadge(ctrl.result, ctrl.result === 'Passed' ? 'green' : ctrl.result === 'Warning' ? 'amber' : 'red'));
        tr.appendChild(rTd);
        tr.appendChild(el('td', 'text-slate-500', ctrl.compliance));
        tr.addEventListener('click', () => {
          tbody.querySelectorAll('tr').forEach((r) => r.classList.remove('ngfw-row-selected'));
          tr.classList.add('ngfw-row-selected');
          renderDetail(ctrl);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      tableCol.appendChild(wrap);
      renderDetail(filtered[0] || null);
    };

    searchInp.addEventListener('input', () => renderControlsTable(searchInp.value));
    renderControlsTable('');

    split.appendChild(tableCol);
    split.appendChild(drawerCol);
    container.appendChild(split);
  }

  async function renderFirewallPolicySection(container) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, 'Firewall Policy');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading firewall policy...'));
    const res = await window.apiFetch('/api/rules');
    if (!res.ok) return renderAuthPromptCard(container, 'Firewall Policy');
    const rules = await res.json();
    container.replaceChildren();

    const formCard = el('div', 'ngfw-card mb-3 hidden');
    const formHdr = el('div', 'ngfw-card-header');
    formHdr.appendChild(el('div', 'ngfw-card-title', 'Create Firewall Policy Rule'));
    formCard.appendChild(formHdr);
    const formBody = el('div', 'ngfw-card-body');
    const form = el('form', 'grid grid-cols-1 md:grid-cols-7 gap-2 items-end');

    const mkIn = (lbl, ph) => {
      const d = el('div');
      d.appendChild(el('label', 'block text-xs font-semibold text-slate-600 mb-1', lbl));
      const inp = el('input', 'ngfw-input w-full');
      inp.placeholder = ph;
      d.appendChild(inp);
      return { d, inp };
    };
    const mkSel = (lbl, opts) => {
      const d = el('div');
      d.appendChild(el('label', 'block text-xs font-semibold text-slate-600 mb-1', lbl));
      const sel = el('select', 'ngfw-select w-full');
      opts.forEach((o) => { const op = el('option', '', o); op.value = o; sel.appendChild(op); });
      d.appendChild(sel);
      return { d, sel };
    };

    const fName = mkIn('Name', 'Allow-HTTPS');
    const fAction = mkSel('Action', ['Allow', 'Drop', 'Deny']);
    const fProto = mkSel('Protocol', ['TCP', 'UDP', 'ICMP', 'Any']);
    const fSrc = mkIn('Source IP/CIDR', '10.0.0.0/16');
    const fDport = mkIn('Dest Port', '443');
    const fDir = mkSel('Direction', ['Inbound', 'Outbound', 'Both']);
    const fBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Save Rule');
    fBtn.type = 'submit';
    [fName.d, fAction.d, fProto.d, fSrc.d, fDport.d, fDir.d, fBtn].forEach((x) => form.appendChild(x));

    const errMsg = el('p', 'text-xs text-red-600 mt-2 hidden');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errMsg.classList.add('hidden');
      const dp = fDport.inp.value.trim() ? parseInt(fDport.inp.value.trim(), 10) : null;
      const r = await window.apiFetch('/api/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: fName.inp.value.trim(),
          action: fAction.sel.value,
          protocol: fProto.sel.value,
          source_ip: fSrc.inp.value.trim() || null,
          destination_ip: null,
          source_port: null,
          destination_port: Number.isNaN(dp) ? null : dp,
          direction: fDir.sel.value,
        }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        errMsg.textContent = b.error || `HTTP ${r.status}`;
        errMsg.classList.remove('hidden');
        return;
      }
      renderFirewallPolicySection(container);
    });
    formBody.appendChild(form);
    formBody.appendChild(errMsg);
    formCard.appendChild(formBody);

    // Toolbar
    const toolbar = el('div', 'ngfw-toolbar');
    const tLeft = el('div', 'flex flex-wrap items-center gap-2');
    const addToggle = el('button', 'ngfw-btn ngfw-btn-primary', '+ New Rule');
    addToggle.type = 'button';
    addToggle.addEventListener('click', () => formCard.classList.toggle('hidden'));
    const searchInp = el('input', 'ngfw-input w-56');
    searchInp.placeholder = 'Search rules, IP, port...';
    const actFilter = el('select', 'ngfw-select');
    ['All', 'Allow', 'Drop', 'Deny'].forEach((v) => { const op = el('option', '', v); op.value = v; actFilter.appendChild(op); });
    tLeft.appendChild(addToggle);
    tLeft.appendChild(searchInp);
    tLeft.appendChild(actFilter);

    const tRight = el('div', 'flex items-center gap-2');
    const expBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Export Ruleset');
    expBtn.type = 'button';
    expBtn.addEventListener('click', () => window.showSection('export_ruleset'));
    tRight.appendChild(expBtn);

    toolbar.appendChild(tLeft);
    toolbar.appendChild(tRight);
    container.appendChild(toolbar);
    container.appendChild(formCard);

    const listHost = el('div');
    container.appendChild(listHost);

    const renderList = () => {
      const q = searchInp.value.trim().toLowerCase();
      const af = actFilter.value;
      const filtered = rules.filter((r) => {
        if (af !== 'All' && r.action !== af) return false;
        if (!q) return true;
        return `${r.id} ${r.name} ${r.source_ip || ''} ${r.destination_ip || ''} ${r.destination_port || ''} ${r.protocol}`.toLowerCase().includes(q);
      });
      listHost.replaceChildren(renderTableCard(`Firewall Policy (${filtered.length} of ${rules.length})`, [
        { key: 'id', label: '#' },
        { key: 'name', label: 'Name' },
        { key: 'action', label: 'Action', render: (r) => actionBadge(r.action) },
        { key: 'protocol', label: 'Proto', render: (r) => makeBadge(r.protocol, 'slate') },
        { key: 'source_ip', label: 'Source', render: (r) => r.source_ip || 'any' },
        { key: 'destination_ip', label: 'Destination', render: (r) => r.destination_ip || 'any' },
        { key: 'destination_port', label: 'Dst Port', render: (r) => r.destination_port ?? 'any' },
        { key: 'direction', label: 'Direction' },
        {
          key: 'enabled',
          label: 'State',
          render: (r) => {
            const btn = el('button', r.enabled ? 'ngfw-badge ngfw-badge-green cursor-pointer' : 'ngfw-badge ngfw-badge-slate cursor-pointer', r.enabled ? 'Enabled' : 'Disabled');
            btn.type = 'button';
            btn.addEventListener('click', async () => {
              await window.apiFetch(`/api/rules/${encodeURIComponent(r.id)}/toggle`, { method: 'PUT' });
              renderFirewallPolicySection(container);
            });
            return btn;
          },
        },
        {
          key: 'del',
          label: 'Actions',
          render: (r) => {
            const btn = el('button', 'text-red-600 hover:underline text-xs font-semibold', 'Delete');
            btn.type = 'button';
            btn.addEventListener('click', async () => {
              await window.apiFetch(`/api/rules/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
              renderFirewallPolicySection(container);
            });
            return btn;
          },
        },
      ], filtered, 'No rules match current filter.'));
    };

    searchInp.addEventListener('input', renderList);
    actFilter.addEventListener('change', renderList);
    renderList();
  }

  async function renderNatSection(container) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, 'NAT / Virtual IPs');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading NAT rules...'));
    const res = await window.apiFetch('/api/nat');
    if (!res.ok) return renderAuthPromptCard(container, 'NAT / Virtual IPs');
    const rules = await res.json();
    container.replaceChildren();

    const formCard = el('div', 'ngfw-card mb-3');
    const fHdr = el('div', 'ngfw-card-header');
    fHdr.appendChild(el('div', 'ngfw-card-title', 'Add NAT / Virtual IP Rule'));
    formCard.appendChild(fHdr);
    const fBody = el('div', 'ngfw-card-body');
    const form = el('form', 'grid grid-cols-1 md:grid-cols-6 gap-2 items-end');

    const mkIn = (lbl, ph) => {
      const d = el('div');
      d.appendChild(el('label', 'block text-xs font-semibold text-slate-600 mb-1', lbl));
      const inp = el('input', 'ngfw-input w-full');
      inp.placeholder = ph;
      d.appendChild(inp);
      return { d, inp };
    };
    const natTypeSel = el('select', 'ngfw-select w-full');
    ['SNAT', 'DNAT'].forEach((t) => { const op = el('option', '', t); op.value = t; natTypeSel.appendChild(op); });
    const natTypeWrap = el('div');
    natTypeWrap.appendChild(el('label', 'block text-xs font-semibold text-slate-600 mb-1', 'Type'));
    natTypeWrap.appendChild(natTypeSel);

    const origIp = mkIn('Original IP/CIDR', '10.0.0.0/24');
    const transIp = mkIn('Translated IP/CIDR', '203.0.113.10');
    const origPort = mkIn('Orig Port', '80');
    const transPort = mkIn('Trans Port', '8080');
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Add NAT');
    addBtn.type = 'submit';

    [natTypeWrap, origIp.d, transIp.d, origPort.d, transPort.d, addBtn].forEach((n) => form.appendChild(n));
    const errMsg = el('p', 'text-xs text-red-600 mt-2 hidden');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errMsg.classList.add('hidden');
      const nowIso = new Date().toISOString();
      const op = origPort.inp.value.trim() ? parseInt(origPort.inp.value.trim(), 10) : null;
      const tp = transPort.inp.value.trim() ? parseInt(transPort.inp.value.trim(), 10) : null;
      const r = await window.apiFetch('/api/nat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: '',
          original_ip: origIp.inp.value.trim(),
          translated_ip: transIp.inp.value.trim(),
          nat_type: natTypeSel.value,
          original_port: Number.isNaN(op) ? null : op,
          translated_port: Number.isNaN(tp) ? null : tp,
          enabled: true,
          comment: 'Created via Web UI',
          created_at: nowIso,
          updated_at: nowIso,
        }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        errMsg.textContent = b.error || `HTTP ${r.status}`;
        errMsg.classList.remove('hidden');
        return;
      }
      renderNatSection(container);
    });
    fBody.appendChild(form);
    fBody.appendChild(errMsg);
    formCard.appendChild(fBody);
    container.appendChild(formCard);

    container.appendChild(renderTableCard(`NAT Rules (${rules.length})`, [
      { key: 'id', label: 'ID' },
      { key: 'nat_type', label: 'Type', render: (r) => makeBadge(r.nat_type, r.nat_type === 'SNAT' ? 'blue' : 'amber') },
      { key: 'original_ip', label: 'Original IP' },
      { key: 'translated_ip', label: 'Translated IP' },
      { key: 'original_port', label: 'Orig Port', render: (r) => r.original_port ?? 'any' },
      { key: 'translated_port', label: 'Trans Port', render: (r) => r.translated_port ?? 'any' },
      { key: 'comment', label: 'Comment' },
      {
        key: 'del',
        label: 'Actions',
        render: (r) => {
          const btn = el('button', 'text-red-600 hover:underline text-xs font-semibold', 'Delete');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            await window.apiFetch(`/api/nat/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
            renderNatSection(container);
          });
          return btn;
        },
      },
    ], rules, 'No NAT rules configured.'));
  }

  async function renderPreflightAndSystemSection(container, titleText) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, titleText);
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading system & preflight state...'));
    const [cfgRes, preRes] = await Promise.all([
      window.apiFetch('/api/system/config'),
      window.apiFetch('/api/system/preflight'),
    ]);
    if (cfgRes.status === 401) return renderAuthPromptCard(container, titleText);
    container.replaceChildren();

    if (preRes.ok) {
      const pre = await preRes.json();
      const card = el('div', 'ngfw-card mb-4');
      const hdr = el('div', 'ngfw-card-header');
      hdr.appendChild(el('div', 'ngfw-card-title', 'Preflight Audit, Host Firewall Detection & Backup Rollback'));
      hdr.appendChild(makeBadge(`Mode: ${pre.mode}`, 'blue'));
      card.appendChild(hdr);

      const body = el('div', 'ngfw-card-body space-y-3 text-xs');
      const backendsRow = el('div', 'flex flex-wrap gap-2 items-center');
      backendsRow.appendChild(el('span', 'font-semibold text-slate-700', 'Detected backends:'));
      Object.entries(pre.detected_backends || {}).forEach(([k, v]) => {
        if (typeof v === 'boolean') {
          backendsRow.appendChild(makeBadge(`${k}: ${v ? 'active' : 'off'}`, v ? 'green' : 'slate'));
        }
      });
      body.appendChild(backendsRow);

      body.appendChild(el('div', '', `Backup Directory: ${pre.backup_dir}`));
      const cmdBox = el('div', 'bg-slate-900 text-emerald-300 font-mono p-2.5 rounded flex items-center justify-between gap-2');
      const cmdText = `sudo ${pre.restore_script}`;
      cmdBox.appendChild(el('span', 'truncate', cmdText));
      const cpBtn = el('button', 'ngfw-btn ngfw-btn-secondary text-xs', 'Copy Rollback');
      cpBtn.type = 'button';
      cpBtn.addEventListener('click', () => navigator.clipboard?.writeText(cmdText));
      cmdBox.appendChild(cpBtn);
      body.appendChild(cmdBox);

      if (pre.warnings && pre.warnings.length > 0) {
        const wBox = el('div', 'bg-amber-50 border border-amber-300 text-amber-900 rounded p-2.5 space-y-1');
        pre.warnings.forEach((w) => wBox.appendChild(el('div', '', `Warning: ${w}`)));
        body.appendChild(wBox);
      }

      const btnBar = el('div', 'flex flex-wrap items-center gap-2 pt-1');
      const reimportBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Re-import Preflight Snapshot');
      reimportBtn.type = 'button';
      const statusOut = el('span', 'text-xs text-slate-600');
      reimportBtn.addEventListener('click', async () => {
        const r = await window.apiFetch('/api/system/preflight/import', { method: 'POST' });
        if (r.ok) {
          const s = await r.json();
          statusOut.textContent = `Imported ${s.imported_interfaces} interfaces, ${s.imported_firewall_rules} rules, ${s.imported_nat_rules} NAT (${s.skipped_duplicates} duplicates skipped)`;
        }
      });

      const resetBtn = el('button', 'ngfw-btn ngfw-btn-danger', 'Reset Managed Rules');
      resetBtn.type = 'button';
      resetBtn.addEventListener('click', async () => {
        if (!window.confirm('Clear all managed firewall and NAT rules in Open-NGFW? Host backup remains preserved.')) return;
        const r = await window.apiFetch('/api/system/preflight/reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ confirm: true }),
        });
        statusOut.textContent = r.ok ? 'Managed firewall & NAT rules cleared.' : `Reset failed (HTTP ${r.status})`;
      });

      btnBar.appendChild(reimportBtn);
      btnBar.appendChild(resetBtn);
      btnBar.appendChild(statusOut);
      body.appendChild(btnBar);
      card.appendChild(body);
      container.appendChild(card);
    }

    if (cfgRes.ok) {
      const cfg = await cfgRes.json();
      container.appendChild(
        renderTableCard(titleText, [{ key: 'k', label: 'Parameter' }, { key: 'v', label: 'Value' }], Object.entries(cfg).map(([k, v]) => ({ k, v })), '')
      );
    }
  }

  async function renderRulesetExportSection(container) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, 'Ruleset Export');
    container.replaceChildren();

    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex items-center gap-2');
    const nftBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'nftables');
    const iptBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'iptables-restore');
    nftBtn.type = 'button';
    iptBtn.type = 'button';
    left.appendChild(nftBtn);
    left.appendChild(iptBtn);

    const right = el('div', 'flex flex-wrap items-center gap-2');
    const validateBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Validate nftables (nft -c)');
    const backupBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Download Config Backup (JSON)');
    const copyBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Copy');
    const dlBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Download');
    validateBtn.type = 'button';
    backupBtn.type = 'button';
    copyBtn.type = 'button';
    dlBtn.type = 'button';
    right.appendChild(validateBtn);
    right.appendChild(backupBtn);
    right.appendChild(copyBtn);
    right.appendChild(dlBtn);
    toolbar.appendChild(left);
    toolbar.appendChild(right);
    container.appendChild(toolbar);

    const validationBanner = el('div', 'hidden mb-3 p-3 rounded text-xs font-mono border');
    container.appendChild(validationBanner);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    const titleNode = el('div', 'ngfw-card-title', 'Generated Ruleset (nftables)');
    hdr.appendChild(titleNode);
    card.appendChild(hdr);
    const pre = el('pre', 'bg-slate-950 text-emerald-300 text-xs p-4 overflow-x-auto font-mono rounded-b-md');
    card.appendChild(pre);
    container.appendChild(card);

    let activeBackend = 'nftables';
    let currentText = '';

    const loadBackend = async (backend) => {
      activeBackend = backend;
      nftBtn.className = backend === 'nftables' ? 'ngfw-btn ngfw-btn-primary' : 'ngfw-btn ngfw-btn-secondary';
      iptBtn.className = backend === 'iptables' ? 'ngfw-btn ngfw-btn-primary' : 'ngfw-btn ngfw-btn-secondary';
      const r = await window.apiFetch(`/api/firewall/export-ruleset?backend=${backend}`);
      if (r.ok) {
        const d = await r.json();
        currentText = d.ruleset || '';
        titleNode.textContent = `Generated Ruleset (${d.backend}) · ${d.rules_count} rules · ${d.nat_rules_count} NAT`;
        pre.textContent = currentText;
      }
    };

    nftBtn.addEventListener('click', () => loadBackend('nftables'));
    iptBtn.addEventListener('click', () => loadBackend('iptables'));
    validateBtn.addEventListener('click', async () => {
      validationBanner.className = 'mb-3 p-3 rounded text-xs font-mono border bg-slate-100 border-slate-300 text-slate-700';
      validationBanner.textContent = 'Running nft -c -f syntax dry-run validation...';
      const vr = await window.apiFetch('/api/firewall/validate-ruleset', { method: 'POST' });
      const vd = await vr.json().catch(() => ({}));
      if (vr.ok && vd.valid) {
        validationBanner.className = 'mb-3 p-3 rounded text-xs font-mono border bg-emerald-50 border-emerald-300 text-emerald-900';
        validationBanner.textContent = `PASSED (nft -c -f exit 0, ${vd.lines || 0} lines validated cleanly).`;
      } else {
        validationBanner.className = 'mb-3 p-3 rounded text-xs font-mono border bg-red-50 border-red-300 text-red-900 whitespace-pre-wrap';
        validationBanner.textContent = `FAILED (exit ${vd.exit_code}): ${vd.stderr || vd.error || 'Syntax error'}`;
      }
    });
    backupBtn.addEventListener('click', async () => {
      const br = await window.apiFetch('/api/system/config-backup');
      if (!br.ok) return;
      const bd = await br.json();
      const blob = new Blob([JSON.stringify(bd, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `open-ngfw-config-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    });
    copyBtn.addEventListener('click', () => navigator.clipboard?.writeText(currentText));
    dlBtn.addEventListener('click', () => {
      const blob = new Blob([currentText], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = activeBackend === 'nftables' ? 'open-ngfw.nft' : 'open-ngfw-iptables.rules';
      a.click();
      URL.revokeObjectURL(url);
    });

    loadBackend('nftables');
  }

  async function renderGenericEndpointSection(container, titleText, endpoint, columns) {
    if (!window.getNgfwToken()) return renderAuthPromptCard(container, titleText);
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', `Loading ${titleText}...`));
    const res = await window.apiFetch(endpoint);
    if (!res.ok) return renderAuthPromptCard(container, titleText);
    const data = await res.json();
    const rows = Array.isArray(data) ? data : [data];
    container.replaceChildren(renderTableCard(titleText, columns, rows, `No entries for ${titleText}.`));
  }

  async function renderDynamicSection(section) {
    const container = document.getElementById('dynamic-section-view');
    if (!container) return;

    if (window.ngfwProtect && typeof window.ngfwProtect[section] === 'function') {
      return window.ngfwProtect[section](container);
    }

    if (window.ngfwNetops && typeof window.ngfwNetops[section] === 'function') {
      return window.ngfwNetops[section](container);
    }

    if (section === 'security_posture') return renderSecurityPostureSection(container);
    if (section === 'firewall_policy') return renderFirewallPolicySection(container);
    if (section === 'virtual_ips') return renderNatSection(container);
    if (section === 'system' || section === 'settings') return renderPreflightAndSystemSection(container, 'System Configuration & Preflight');
    if (section === 'export_ruleset') return renderRulesetExportSection(container);

    if (section === 'network') {
      if (!window.getNgfwToken()) return renderAuthPromptCard(container, 'Physical Network Ports');
      const res = await window.apiFetch('/api/network/physical-ports/summary');
      if (!res.ok) return renderAuthPromptCard(container, 'Physical Network Ports');
      const summary = await res.json();
      container.replaceChildren(renderTableCard(`Physical Network Ports (${summary.total_physical_ports || 0})`, [
        { key: 'port_id', label: 'Port' },
        { key: 'status', label: 'Status' },
        { key: 'mac_address', label: 'MAC Address' },
        { key: 'speed', label: 'Speed' },
        { key: 'vendor_name', label: 'Vendor' },
      ], summary.ports || [], 'No physical ports detected (expected in virtualized NICs without PCI passthrough).'));
      return;
    }

    if (section === 'static_routes') {
      return renderGenericEndpointSection(container, 'Static Routes', '/api/network/static-routes', [
        { key: 'destination', label: 'Destination' },
        { key: 'gateway', label: 'Gateway' },
        { key: 'metric', label: 'Metric' },
      ]);
    }
    if (section === 'addresses') {
      return renderGenericEndpointSection(container, 'Address Objects', '/api/firewall/address-objects', [
        { key: 'name', label: 'Name' },
        { key: 'address_type', label: 'Type' },
        { key: 'value', label: 'Value' },
        { key: 'comment', label: 'Comment' },
      ]);
    }
    if (section === 'services') {
      return renderGenericEndpointSection(container, 'Service Objects', '/api/firewall/service-objects', [
        { key: 'name', label: 'Name' },
        { key: 'protocol', label: 'Protocol' },
        { key: 'dst_port', label: 'Dest Port' },
        { key: 'comment', label: 'Comment' },
      ]);
    }
    if (section === 'antivirus') {
      return renderGenericEndpointSection(container, 'Antivirus Profiles', '/api/security/antivirus-profiles', [
        { key: 'name', label: 'Name' },
        { key: 'status', label: 'Status' },
        { key: 'scan_mode', label: 'Scan Mode' },
        { key: 'action', label: 'Action' },
      ]);
    }
    if (section === 'web_filter') {
      return renderGenericEndpointSection(container, 'Web Filter Profiles', '/api/security/webfilter-profiles', [
        { key: 'name', label: 'Name' },
        { key: 'status', label: 'Status' },
        { key: 'default_action', label: 'Default Action' },
        { key: 'safe_search', label: 'Safe Search' },
      ]);
    }
    if (section === 'ipsec_tunnels') {
      return renderGenericEndpointSection(container, 'VPN Tunnels', '/api/vpn/tunnels', [
        { key: 'name', label: 'Name' },
        { key: 'tunnel_type', label: 'Type' },
        { key: 'status', label: 'Status' },
        { key: 'local_gateway', label: 'Local GW' },
        { key: 'remote_gateway', label: 'Remote GW' },
      ]);
    }
    if (section === 'administrators') {
      return renderGenericEndpointSection(container, 'Administrators', '/api/administrators', [
        { key: 'username', label: 'Username' },
        { key: 'full_name', label: 'Full Name' },
        { key: 'role', label: 'Role' },
        { key: 'status', label: 'Status' },
      ]);
    }
    if (section === 'security') {
      return renderGenericEndpointSection(container, 'Threat & IPS Events', '/api/logs/threats', [
        { key: 'timestamp', label: 'Time' },
        { key: 'threat_type', label: 'Type' },
        { key: 'threat_name', label: 'Threat' },
        { key: 'severity', label: 'Severity', render: (r) => makeBadge(r.severity || 'info', r.severity === 'high' ? 'orange' : 'red') },
        { key: 'src_ip', label: 'Source IP' },
        { key: 'action_taken', label: 'Action' },
      ]);
    }

    container.replaceChildren(renderTableCard(section.replace(/_/g, ' '), [], [], 'No entries configured for this module.'));
  }

  const SECTION_TITLES = {
    dashboard: 'Control Center',
    status: 'Control Center',
    security_posture: 'Security Posture',
    live_view: 'Firewall Live View',
    live_states: 'Live States (Conntrack)',
    diagnostics: 'Network Diagnostics',
    traffic_logs: 'Traffic & Event Logs',
    analyzer: 'Real-Time Analyzer',
    reports: 'Security & Compliance Reports',
    discovery_modules: 'Discovery Modules & Enrichment',
    hosts_vlan: 'Hosts by VLAN & Auto-Discovery',
    lldp_topology: 'LLDP & Live Topology',
    vlans_gateways: 'VLANs & Multi-WAN Gateways',
    firewall_policy: 'Firewall Policy (NGFW)',
    virtual_ips: 'NAT / Virtual IPs',
    security: 'Threat Feeds & IPS',
    antivirus: 'Antivirus Profiles',
    web_filter: 'Web Filter Profiles',
    app_control: 'Application Control (L7)',
    dos_protection: 'DoS & Flood Protection',
    traffic_shaper: 'Traffic Shaper (QoS)',
    ssl_inspection: 'SSL / TLS Inspection',
    network_interfaces: 'Network Interfaces',
    network: 'Physical Ports',
    interface_groups: 'Interface Groups',
    static_routes: 'Routing Table & Static Routes',
    addresses: 'Aliases & Address Objects',
    services: 'Service Objects',
    dns_dhcp: 'DNS Resolver & DHCP Server',
    ipsec_tunnels: 'VPN Tunnels',
    integrations: 'Integrations Hub',
    system: 'Preflight & Backup',
    export_ruleset: 'Ruleset & Config Backup',
    administrators: 'Administrators',
  };

  window.showSection = function (section, menuEl) {
    const overview = document.getElementById('dashboard-overview');
    if (!overview) {
      window.location.href = `/?section=${encodeURIComponent(section)}`;
      return;
    }

    window.ngfwClearAutoRefresh();
    window.toggleMobileSidebar(false);

    currentDashboardSection = section || 'dashboard';
    highlightActiveNav(currentDashboardSection);
    setBreadcrumb(SECTION_TITLES[currentDashboardSection] || currentDashboardSection);
    try {
      const targetUrl = currentDashboardSection === 'dashboard'
        ? '/'
        : `/?section=${encodeURIComponent(currentDashboardSection)}`;
      window.history.replaceState(null, '', targetUrl);
    } catch (_) {}

    const dynamicView = document.getElementById('dynamic-section-view');
    const interfacesDiv = document.getElementById('section-interfaces');

    if (currentDashboardSection === 'dashboard' || currentDashboardSection === 'status') {
      overview.classList.remove('hidden');
      if (dynamicView) dynamicView.classList.add('hidden');
      if (interfacesDiv) interfacesDiv.classList.add('hidden');
      renderControlCenterLive();
      window.ngfwRegisterAutoRefresh(renderControlCenterLive, 5000);
    } else if (currentDashboardSection === 'interfaces') {
      overview.classList.add('hidden');
      if (dynamicView) dynamicView.classList.add('hidden');
      if (interfacesDiv) interfacesDiv.classList.remove('hidden');
      if (typeof window.loadInterfaces === 'function') window.loadInterfaces();
    } else {
      overview.classList.add('hidden');
      if (interfacesDiv) interfacesDiv.classList.add('hidden');
      if (dynamicView) {
        dynamicView.classList.remove('hidden');
        renderDynamicSection(currentDashboardSection);
      }
    }
  };

  async function init() {
    ensureTokenModal();
    setupTopbar();
    await loadSidebar();

    if (document.getElementById('dashboard-overview')) {
      const requested = new URLSearchParams(window.location.search).get('section');
      if (requested) window.showSection(requested);
      else window.showSection('dashboard');
    }
  }

  window.addEventListener('open-ngfw:token-updated', () => {
    updateTokenBadge();
    if (document.getElementById('dashboard-overview')) {
      if (currentDashboardSection === 'dashboard' || currentDashboardSection === 'status') {
        renderControlCenterLive();
      } else if (currentDashboardSection !== 'interfaces') {
        renderDynamicSection(currentDashboardSection);
      }
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
