/* Open-NGFW Enterprise Protect, Live Analytics, Traffic Log Cards, Reports & Interfaces SPA */
(function () {
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  const badge = (text, color) => {
    const map = {
      green: 'ngfw-badge-green',
      red: 'ngfw-badge-red',
      orange: 'ngfw-badge-orange',
      amber: 'ngfw-badge-amber',
      blue: 'ngfw-badge-blue',
      slate: 'ngfw-badge-slate',
    };
    return el('span', `ngfw-badge ${map[color] || 'ngfw-badge-slate'}`, text);
  };

  const authNotice = (container, title) => {
    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', title));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3');
    body.appendChild(el('div', 'text-xs text-amber-800', 'Autentique-se via token/login para carregar este modulo.'));
    const btn = el('button', 'ngfw-btn ngfw-btn-primary', 'Configurar Token / Login');
    btn.type = 'button';
    btn.addEventListener('click', () => window.openTokenModal && window.openTokenModal());
    body.appendChild(btn);
    card.appendChild(body);
    container.replaceChildren(card);
  };

  function openModal(title, buildBodyFn) {
    const existing = document.getElementById('ngfw-protect-modal');
    if (existing) existing.remove();

    const backdrop = el('div', 'ngfw-modal-backdrop');
    backdrop.id = 'ngfw-protect-modal';
    const modal = el('div', 'ngfw-modal');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', title));
    const closeBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Fechar');
    closeBtn.type = 'button';
    const close = () => backdrop.remove();
    closeBtn.addEventListener('click', close);
    hdr.appendChild(closeBtn);
    modal.appendChild(hdr);

    const body = el('div', 'ngfw-modal-body');
    buildBodyFn(body, close);
    modal.appendChild(body);
    backdrop.appendChild(modal);
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) close();
    });
    document.body.appendChild(backdrop);
    return close;
  }

  // --------------------------------------------------------------------------
  // Log Payload Parser (Human-readable summary + Metadata Cards)
  // --------------------------------------------------------------------------
  function parseLogPayload(entry) {
    const rawStr = entry && entry.message !== undefined ? String(entry.message) : '';
    let obj = null;
    if (rawStr.trim().startsWith('{') || rawStr.trim().startsWith('[')) {
      try {
        const parsed = JSON.parse(rawStr);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          obj = parsed;
        }
      } catch (_) {}
    }

    let summary = '';
    const kv = [];
    if (obj) {
      const ev = obj.event || obj.type || obj.action || entry.action || '';
      const msg = obj.message || obj.msg || obj.reason || obj.description || '';
      const target = obj.rule_name || obj.interface || obj.target || obj.host || obj.feed || '';
      const cat = obj.category || entry.log_type || '';
      const parts = [];
      if (ev) parts.push(String(ev));
      if (target) parts.push(String(target));
      if (msg && String(msg) !== String(ev)) parts.push(String(msg));
      if (parts.length === 0 && cat) parts.push(String(cat));
      summary = parts.join(' · ') || 'Structured Event';

      Object.keys(obj).forEach((k) => {
        const val = obj[k];
        if (val === null || val === undefined || val === '') return;
        const formatted = typeof val === 'object' ? JSON.stringify(val) : String(val);
        kv.push({ key: k, value: formatted });
      });
    } else {
      summary = rawStr || entry.action || '-';
    }

    return { summary, kv, obj, rawStr };
  }

  window.ngfwFormatLogSummary = function (entry) {
    const p = parseLogPayload(entry || {});
    return p.summary;
  };

  window.ngfwParseLogPayload = parseLogPayload;

  function renderLogDetailCards(box, log) {
    box.replaceChildren();
    if (!log) {
      box.appendChild(el('div', 'text-xs text-slate-400 py-8 text-center', 'Selecione uma linha na tabela para inspecionar os cards de metadados.'));
      return;
    }
    const parsed = parseLogPayload(log);

    const hero = el('div', 'ngfw-log-card mb-3');
    const heroTop = el('div', 'flex flex-wrap items-center justify-between gap-2 mb-2');
    const badges = el('div', 'flex flex-wrap items-center gap-1.5');
    const lt = String(log.log_type || 'system').toLowerCase();
    badges.appendChild(badge(lt.toUpperCase(), lt === 'threat' ? 'red' : lt === 'security' ? 'amber' : 'blue'));
    const sev = String(log.severity || 'info').toLowerCase();
    badges.appendChild(badge(sev.toUpperCase(), sev === 'critical' || sev === 'error' ? 'red' : sev === 'warning' ? 'amber' : 'slate'));
    if (log.action) badges.appendChild(badge(log.action, String(log.action).toLowerCase().includes('drop') || String(log.action).toLowerCase().includes('block') ? 'red' : 'green'));
    heroTop.appendChild(badges);
    heroTop.appendChild(el('span', 'text-[11px] text-slate-400 font-mono', log.timestamp ? new Date(log.timestamp).toLocaleString() : '-'));
    hero.appendChild(heroTop);
    hero.appendChild(el('div', 'text-sm font-bold text-slate-900', parsed.summary));
    box.appendChild(hero);

    const coreGrid = el('div', 'ngfw-log-kv-grid mb-3');
    [
      ['Origem (Source)', log.source_ip || '-'],
      ['Destino (Dest)', log.dest_ip || '-'],
      ['Usuario / Ator', log.user || '-'],
      ['Acao', log.action || '-'],
    ].forEach(([lbl, val]) => {
      const card = el('div', 'ngfw-log-kv');
      card.appendChild(el('div', 'ngfw-log-kv-label', lbl));
      card.appendChild(el('div', 'ngfw-log-kv-val font-mono', val));
      coreGrid.appendChild(card);
    });
    box.appendChild(coreGrid);

    if (parsed.kv.length > 0) {
      box.appendChild(el('div', 'text-[11px] font-bold uppercase text-slate-500 mt-3 mb-1', 'Atributos Extraidos do Payload'));
      const metaGrid = el('div', 'ngfw-log-kv-grid mb-3');
      parsed.kv.forEach(({ key, value }) => {
        const card = el('div', 'ngfw-log-kv');
        card.appendChild(el('div', 'ngfw-log-kv-label', key));
        card.appendChild(el('div', 'ngfw-log-kv-val', value));
        metaGrid.appendChild(card);
      });
      box.appendChild(metaGrid);
    }

    const details = document.createElement('details');
    details.className = 'mt-2 border border-slate-200 rounded bg-slate-50 p-2';
    const sum = document.createElement('summary');
    sum.className = 'text-xs font-semibold text-slate-600 cursor-pointer';
    sum.textContent = 'Payload JSON Bruto (Raw)';
    details.appendChild(sum);
    const pre = el('pre', 'bg-slate-900 text-emerald-300 p-2.5 rounded text-[11px] mt-2 overflow-x-auto font-mono');
    pre.textContent = parsed.obj ? JSON.stringify(parsed.obj, null, 2) : parsed.rawStr;
    details.appendChild(pre);
    box.appendChild(details);
  }

  // --------------------------------------------------------------------------
  // 1. Traffic & Event Logs (SPA View with Pretty Cards + Auto-Refresh)
  // --------------------------------------------------------------------------
  async function renderTrafficLogsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Traffic & Event Logs');
    container.replaceChildren();

    let paused = false;
    let selectedLog = null;
    let allLogs = [];

    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex flex-wrap items-center gap-2');
    const searchInp = el('input', 'ngfw-input w-56');
    searchInp.placeholder = 'Filtrar IP, evento, regra, texto...';
    const typeSel = el('select', 'ngfw-select');
    [['', 'Todos os Tipos'], ['traffic', 'Traffic'], ['threat', 'Threat'], ['security', 'Security'], ['system', 'System'], ['rule', 'Rule']].forEach(([v, l]) => {
      const o = el('option', '', l);
      o.value = v;
      typeSel.appendChild(o);
    });
    const sevSel = el('select', 'ngfw-select');
    [['', 'Todas Severidades'], ['critical', 'Critical'], ['high', 'High'], ['warning', 'Warning'], ['info', 'Info']].forEach(([v, l]) => {
      const o = el('option', '', l);
      o.value = v;
      sevSel.appendChild(o);
    });
    const refreshBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Atualizar');
    refreshBtn.type = 'button';
    const pauseBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Pausar (5s)');
    pauseBtn.type = 'button';
    const livePill = el('span', 'text-xs font-semibold text-emerald-700 flex items-center gap-1.5');
    livePill.appendChild(el('span', 'ngfw-live-dot'));
    livePill.appendChild(el('span', '', 'AUTO 5s'));

    left.appendChild(searchInp);
    left.appendChild(typeSel);
    left.appendChild(sevSel);
    left.appendChild(refreshBtn);
    left.appendChild(pauseBtn);
    left.appendChild(livePill);
    toolbar.appendChild(left);
    const countBadge = badge('0 eventos', 'blue');
    toolbar.appendChild(countBadge);
    container.appendChild(toolbar);

    const split = el('div', 'grid grid-cols-1 lg:grid-cols-12 gap-4');
    const leftCard = el('div', 'ngfw-card lg:col-span-7');
    const lHdr = el('div', 'ngfw-card-header');
    lHdr.appendChild(el('div', 'ngfw-card-title', 'Event Stream (Formatado)'));
    leftCard.appendChild(lHdr);
    const tblWrap = el('div', 'ngfw-table-wrap max-h-[65dvh] overflow-y-auto');
    const tbl = el('table', 'ngfw-table');
    const thead = el('thead');
    const thr = el('tr');
    ['Hora', 'Tipo', 'Sev', 'Origem -> Destino', 'Acao', 'Resumo do Evento'].forEach((h) => thr.appendChild(el('th', '', h)));
    thead.appendChild(thr);
    tbl.appendChild(thead);
    const tbody = el('tbody');
    tbl.appendChild(tbody);
    tblWrap.appendChild(tbl);
    leftCard.appendChild(tblWrap);
    split.appendChild(leftCard);

    const rightCard = el('div', 'ngfw-card lg:col-span-5');
    const rHdr = el('div', 'ngfw-card-header');
    rHdr.appendChild(el('div', 'ngfw-card-title', 'Detalhes & Cards do Evento'));
    rightCard.appendChild(rHdr);
    const detailBody = el('div', 'ngfw-card-body max-h-[65dvh] overflow-y-auto');
    renderLogDetailCards(detailBody, null);
    rightCard.appendChild(detailBody);
    split.appendChild(rightCard);
    container.appendChild(split);

    const renderRows = () => {
      const q = searchInp.value.trim().toLowerCase();
      const filtered = allLogs.filter((l) => {
        if (!q) return true;
        const p = parseLogPayload(l);
        return `${l.log_type} ${l.severity} ${l.source_ip || ''} ${l.dest_ip || ''} ${l.action || ''} ${p.summary} ${l.message || ''}`.toLowerCase().includes(q);
      });
      countBadge.textContent = `${filtered.length} eventos`;
      tbody.replaceChildren();
      if (filtered.length === 0) {
        const tr = el('tr');
        const td = el('td', 'text-center py-6 text-slate-400', 'Nenhum log encontrado para o filtro atual.');
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      filtered.forEach((log, idx) => {
        const parsed = parseLogPayload(log);
        const tr = el('tr', 'cursor-pointer');
        if (selectedLog && selectedLog.timestamp === log.timestamp && selectedLog.message === log.message) {
          tr.classList.add('ngfw-row-selected');
        }
        tr.appendChild(el('td', 'whitespace-nowrap text-xs text-slate-600 tabular-nums', log.timestamp ? new Date(log.timestamp).toLocaleTimeString() : '-'));
        const tTd = el('td');
        const lt = String(log.log_type || 'system').toLowerCase();
        tTd.appendChild(badge(lt, lt === 'threat' ? 'red' : lt === 'security' ? 'amber' : 'blue'));
        tr.appendChild(tTd);

        const sTd = el('td');
        const sev = String(log.severity || 'info').toLowerCase();
        sTd.appendChild(badge(sev, sev === 'critical' || sev === 'error' ? 'red' : sev === 'warning' ? 'amber' : 'slate'));
        tr.appendChild(sTd);

        tr.appendChild(el('td', 'font-mono text-xs whitespace-nowrap', `${log.source_ip || '-'} -> ${log.dest_ip || '-'}`));
        const aTd = el('td');
        aTd.appendChild(badge(log.action || '-', String(log.action || '').toLowerCase().includes('drop') ? 'red' : 'slate'));
        tr.appendChild(aTd);

        const mTd = el('td', 'max-w-xs truncate text-slate-800 font-medium', parsed.summary);
        mTd.title = parsed.summary;
        tr.appendChild(mTd);

        tr.addEventListener('click', () => {
          selectedLog = log;
          tbody.querySelectorAll('tr').forEach((r) => r.classList.remove('ngfw-row-selected'));
          tr.classList.add('ngfw-row-selected');
          renderLogDetailCards(detailBody, log);
        });
        tbody.appendChild(tr);

        if (idx === 0 && !selectedLog) {
          selectedLog = log;
          tr.classList.add('ngfw-row-selected');
          renderLogDetailCards(detailBody, log);
        }
      });
    };

    const load = async () => {
      if (!document.body.contains(tbody)) return;
      const p = new URLSearchParams({ limit: '120' });
      if (typeSel.value) p.set('log_type', typeSel.value);
      if (sevSel.value) p.set('severity', sevSel.value);
      const res = await window.apiFetch(`/api/logs?${p.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      allLogs = Array.isArray(data) ? data : [];
      renderRows();
    };

    pauseBtn.addEventListener('click', () => {
      paused = !paused;
      pauseBtn.textContent = paused ? 'Retomar (5s)' : 'Pausar (5s)';
      livePill.classList.toggle('opacity-40', paused);
    });
    refreshBtn.addEventListener('click', load);
    searchInp.addEventListener('input', renderRows);
    typeSel.addEventListener('change', load);
    sevSel.addEventListener('change', load);

    await load();
    window.ngfwRegisterAutoRefresh(() => {
      if (!paused) return load();
    }, 5000);
  }

  // --------------------------------------------------------------------------
  // 2. Real-Time Auto-Updating Analyzer (Live 5s Chart.js Updates)
  // --------------------------------------------------------------------------
  async function renderAnalyzerSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Real-Time Analyzer');
    container.replaceChildren();

    let paused = false;
    const charts = {};

    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex items-center gap-2');
    const livePill = el('span', 'text-xs font-semibold text-emerald-700 flex items-center gap-1.5');
    livePill.appendChild(el('span', 'ngfw-live-dot'));
    const statusText = el('span', '', 'Telemetria em tempo real (5s)');
    livePill.appendChild(statusText);
    left.appendChild(livePill);
    toolbar.appendChild(left);

    const right = el('div', 'flex items-center gap-2');
    const pauseBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Pausar Live');
    pauseBtn.type = 'button';
    const refBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Atualizar Agora');
    refBtn.type = 'button';
    right.appendChild(pauseBtn);
    right.appendChild(refBtn);
    toolbar.appendChild(right);
    container.appendChild(toolbar);

    const grid = el('div', 'grid grid-cols-1 lg:grid-cols-12 gap-4');
    const makeChartCard = (title, spanCls, hCls) => {
      const card = el('div', `ngfw-card ${spanCls}`);
      const hdr = el('div', 'ngfw-card-header');
      hdr.appendChild(el('div', 'ngfw-card-title', title));
      card.appendChild(hdr);
      const body = el('div', 'ngfw-card-body');
      const wrap = el('div', hCls || 'h-56');
      const canvas = el('canvas');
      wrap.appendChild(canvas);
      body.appendChild(wrap);
      card.appendChild(body);
      grid.appendChild(card);
      return canvas;
    };

    const cTraffic = makeChartCard('Traffic Throughput (Live Kernel KB/s)', 'lg:col-span-8', 'h-60');
    const cApps = makeChartCard('Application & Protocol Breakdown', 'lg:col-span-4', 'h-60');
    const cSec = makeChartCard('Security & Enforcement Counters', 'lg:col-span-4', 'h-56');
    const cUsers = makeChartCard('Top Active Hosts (Conntrack Sessions)', 'lg:col-span-4', 'h-56');
    const cAnom = makeChartCard('Anomaly & Load Trend Score', 'lg:col-span-4', 'h-56');
    container.appendChild(grid);

    const upsertChart = (key, canvas, type, labels, datasets, options) => {
      if (!window.Chart || !canvas) return;
      if (charts[key] && charts[key].canvas === canvas) {
        charts[key].data.labels = labels;
        datasets.forEach((ds, i) => {
          if (charts[key].data.datasets[i]) {
            charts[key].data.datasets[i].data = ds.data;
            if (ds.label) charts[key].data.datasets[i].label = ds.label;
          }
        });
        charts[key].update('none');
      } else {
        charts[key] = new Chart(canvas.getContext('2d'), {
          type,
          data: { labels, datasets },
          options: Object.assign({ responsive: true, maintainAspectRatio: false, animation: false }, options || {}),
        });
      }
    };

    const refreshAll = async () => {
      if (!document.body.contains(cTraffic)) return;
      const [tRes, aRes, sRes, uRes, anRes] = await Promise.all([
        window.apiFetch('/api/reports/traffic-stats'),
        window.apiFetch('/api/reports/application-stats'),
        window.apiFetch('/api/reports/security-stats'),
        window.apiFetch('/api/reports/user-stats'),
        window.apiFetch('/api/reports/anomaly-stats'),
      ]);
      const [tData, aData, sData, uData, anData] = await Promise.all([
        tRes.ok ? tRes.json() : [],
        aRes.ok ? aRes.json() : [],
        sRes.ok ? sRes.json() : [],
        uRes.ok ? uRes.json() : [],
        anRes.ok ? anRes.json() : [],
      ]);

      upsertChart(
        'traffic',
        cTraffic,
        'line',
        tData.map((x) => x.time),
        [
          { label: 'Inbound KB/s', data: tData.map((x) => x.incoming), borderColor: '#1b75d0', backgroundColor: 'rgba(27,117,208,0.14)', fill: true, tension: 0.3, pointRadius: 2 },
          { label: 'Outbound KB/s', data: tData.map((x) => x.outgoing), borderColor: '#16a34a', backgroundColor: 'rgba(22,163,74,0.10)', fill: true, tension: 0.3, pointRadius: 2 },
        ],
        { scales: { y: { beginAtZero: true } } }
      );

      upsertChart(
        'apps',
        cApps,
        'doughnut',
        aData.slice(0, 7).map((x) => x.protocol),
        [{
          label: 'Connections',
          data: aData.slice(0, 7).map((x) => x.connections),
          backgroundColor: ['#1b75d0', '#16a34a', '#d97706', '#dc2626', '#7c3aed', '#0891b2', '#64748b'],
        }],
        { plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, font: { size: 11 } } } } }
      );

      upsertChart(
        'sec',
        cSec,
        'bar',
        sData.map((x) => x.name),
        [{
          label: 'Count',
          data: sData.map((x) => x.value),
          backgroundColor: ['#dc2626', '#ea580c', '#1b75d0', '#7c3aed'],
        }],
        { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } }
      );

      upsertChart(
        'users',
        cUsers,
        'bar',
        uData.slice(0, 8).map((x) => x.user),
        [{
          label: 'Sessoes',
          data: uData.slice(0, 8).map((x) => x.sessions),
          backgroundColor: '#0284c7',
        }],
        { indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true } } }
      );

      upsertChart(
        'anom',
        cAnom,
        'line',
        anData.map((x) => x.time),
        [{
          label: 'Anomaly Score',
          data: anData.map((x) => x.value),
          borderColor: '#dc2626',
          backgroundColor: 'rgba(220,38,38,0.12)',
          fill: true,
          tension: 0.3,
          pointRadius: 1.5,
        }],
        { scales: { y: { beginAtZero: true } } }
      );

      statusText.textContent = `Telemetria em tempo real · Atualizado ${new Date().toLocaleTimeString()}`;
    };

    pauseBtn.addEventListener('click', () => {
      paused = !paused;
      pauseBtn.textContent = paused ? 'Retomar Live' : 'Pausar Live';
      livePill.classList.toggle('opacity-40', paused);
    });
    refBtn.addEventListener('click', refreshAll);

    await refreshAll();
    window.ngfwRegisterAutoRefresh(() => {
      if (!paused) return refreshAll();
    }, 5000);
  }

  // --------------------------------------------------------------------------
  // 3. Enterprise NGFW Firewall Policy (Priority, Interfaces, Aliases, UTM, NAT)
  // --------------------------------------------------------------------------
  async function renderFirewallPolicySection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Firewall Policy (NGFW)');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Carregando politicas NGFW, objetos e perfis de protecao...'));

    const [rulesRes, addrRes, svcRes, ifacesRes, grpRes, avRes, wfRes, appRes, sslRes, gwRes] = await Promise.all([
      window.apiFetch('/api/rules'),
      window.apiFetch('/api/firewall/address-objects'),
      window.apiFetch('/api/firewall/service-objects'),
      window.apiFetch('/api/network/interfaces'),
      window.apiFetch('/api/network/interface-groups'),
      window.apiFetch('/api/security/antivirus-profiles'),
      window.apiFetch('/api/security/webfilter-profiles'),
      window.apiFetch('/api/security/appcontrol-profiles'),
      window.apiFetch('/api/security/ssl-inspection'),
      window.apiFetch('/api/network/gateways-config'),
    ]);
    if (rulesRes.status === 401) return authNotice(container, 'Firewall Policy (NGFW)');

    const rules = rulesRes.ok ? await rulesRes.json() : [];
    const addrs = addrRes.ok ? await addrRes.json() : [];
    const svcs = svcRes.ok ? await svcRes.json() : [];
    const ifaces = ifacesRes.ok ? await ifacesRes.json() : [];
    const groups = grpRes.ok ? await grpRes.json() : [];
    const avList = avRes.ok ? await avRes.json() : [];
    const wfList = wfRes.ok ? await wfRes.json() : [];
    const appList = appRes.ok ? await appRes.json() : [];
    const sslList = sslRes.ok ? await sslRes.json() : [];
    const gwList = gwRes.ok ? await gwRes.json() : [];

    container.replaceChildren();

    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex flex-wrap items-center gap-2');
    const searchInp = el('input', 'ngfw-input w-56');
    searchInp.placeholder = 'Buscar regra, IP, alias, UTM...';
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary', '+ Nova Regra NGFW');
    addBtn.type = 'button';
    const valBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Validar Ruleset (nft -c)');
    valBtn.type = 'button';
    const msgSpan = el('span', 'text-xs font-medium text-slate-600');
    left.appendChild(searchInp);
    left.appendChild(addBtn);
    left.appendChild(valBtn);
    left.appendChild(msgSpan);
    toolbar.appendChild(left);
    toolbar.appendChild(badge(`${rules.length} politicas`, 'blue'));
    container.appendChild(toolbar);

    const openRuleModal = (existingRule, isClone) => {
      const editing = existingRule && !isClone;
      const modalTitle = editing ? `Editar Regra #${existingRule.id}: ${existingRule.name}` : 'Nova Politica de Firewall NGFW';
      openModal(modalTitle, (body, close) => {
        const form = el('form', 'space-y-3 text-xs');
        const grid = el('div', 'grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3');

        const mkField = (lbl, node, spanCls) => {
          const d = el('div', spanCls || '');
          d.appendChild(el('label', 'block text-[11px] font-bold text-slate-600 mb-1', lbl));
          d.appendChild(node);
          grid.appendChild(d);
          return node;
        };

        const nameInp = mkField('Nome da Regra *', el('input', 'ngfw-input w-full'), 'sm:col-span-2');
        nameInp.required = true;
        nameInp.value = existingRule ? (isClone ? `${existingRule.name}-copy` : existingRule.name) : '';

        const prioInp = mkField('Prioridade (menor = topo)', el('input', 'ngfw-input w-full font-mono'));
        prioInp.type = 'number';
        prioInp.value = existingRule ? (existingRule.priority ?? 100) : (rules.length + 1) * 10;

        const actionSel = mkField('Acao', el('select', 'ngfw-select w-full'));
        [['Allow', 'Allow (ACCEPT)'], ['Drop', 'Drop (Silencioso)'], ['Deny', 'Deny (Reject)']].forEach(([v, l]) => {
          const o = el('option', '', l);
          o.value = v;
          actionSel.appendChild(o);
        });
        actionSel.value = existingRule ? existingRule.action : 'Allow';

        const dirSel = mkField('Direcao / Chain', el('select', 'ngfw-select w-full'));
        [['Both', 'Forward (LAN <-> WAN)'], ['Inbound', 'Inbound (Input Host)'], ['Outbound', 'Outbound (Saida)']].forEach(([v, l]) => {
          const o = el('option', '', l);
          o.value = v;
          dirSel.appendChild(o);
        });
        dirSel.value = existingRule ? existingRule.direction : 'Both';

        const protoSel = mkField('Protocolo', el('select', 'ngfw-select w-full'));
        ['TCP', 'UDP', 'ICMP', 'Any'].forEach((p) => {
          const o = el('option', '', p);
          o.value = p;
          protoSel.appendChild(o);
        });
        protoSel.value = existingRule ? existingRule.protocol : 'TCP';

        const ifaceOpts = ['any', ...ifaces.map((i) => i.name), ...groups.map((g) => g.name)];
        const inSel = mkField('Interface Entrada (In)', el('select', 'ngfw-select w-full'));
        const outSel = mkField('Interface Saida (Out)', el('select', 'ngfw-select w-full'));
        ifaceOpts.forEach((n) => {
          const o1 = el('option', '', n === 'any' ? 'Qualquer (any)' : n);
          o1.value = n;
          inSel.appendChild(o1);
          const o2 = el('option', '', n === 'any' ? 'Qualquer (any)' : n);
          o2.value = n;
          outSel.appendChild(o2);
        });
        inSel.value = (existingRule && existingRule.in_interface) || 'any';
        outSel.value = (existingRule && existingRule.out_interface) || 'any';

        const catInp = mkField('Categoria / Zona', el('input', 'ngfw-input w-full'));
        catInp.placeholder = 'LAN-to-WAN, DMZ, Management';
        catInp.value = (existingRule && existingRule.category) || '';

        const addrListId = 'ngfw-addr-datalist';
        let addrDl = document.getElementById(addrListId);
        if (!addrDl) {
          addrDl = document.createElement('datalist');
          addrDl.id = addrListId;
          document.body.appendChild(addrDl);
        }
        addrDl.replaceChildren();
        ['any', ...addrs.map((a) => a.name)].forEach((v) => {
          const o = document.createElement('option');
          o.value = v;
          addrDl.appendChild(o);
        });

        const srcInp = mkField('Origem (IP/CIDR ou Alias)', el('input', 'ngfw-input w-full font-mono'));
        srcInp.setAttribute('list', addrListId);
        srcInp.placeholder = 'any ou Alias ou 192.168.1.0/24';
        srcInp.value = (existingRule && existingRule.source_ip) || 'any';

        const dstInp = mkField('Destino (IP/CIDR ou Alias)', el('input', 'ngfw-input w-full font-mono'));
        dstInp.setAttribute('list', addrListId);
        dstInp.placeholder = 'any ou Alias ou 10.0.0.5';
        dstInp.value = (existingRule && existingRule.destination_ip) || 'any';

        const portListId = 'ngfw-port-datalist';
        let portDl = document.getElementById(portListId);
        if (!portDl) {
          portDl = document.createElement('datalist');
          portDl.id = portListId;
          document.body.appendChild(portDl);
        }
        portDl.replaceChildren();
        ['any', '80,443', '22', '53', ...svcs.map((s) => s.name)].forEach((v) => {
          const o = document.createElement('option');
          o.value = v;
          portDl.appendChild(o);
        });

        const dpInp = mkField('Porta Destino / Service Alias', el('input', 'ngfw-input w-full font-mono'));
        dpInp.setAttribute('list', portListId);
        dpInp.placeholder = 'any, 443, 80,443 ou Alias';
        dpInp.value = (existingRule && (existingRule.dst_port_spec || existingRule.destination_port)) || '';

        const spInp = mkField('Porta Origem / Alias (Opcional)', el('input', 'ngfw-input w-full font-mono'));
        spInp.setAttribute('list', portListId);
        spInp.value = (existingRule && (existingRule.src_port_spec || existingRule.source_port)) || '';

        const rlInp = mkField('Rate Limit (ex: 100/second)', el('input', 'ngfw-input w-full font-mono'));
        rlInp.placeholder = '100/second';
        rlInp.value = (existingRule && existingRule.rate_limit) || '';

        const geoInp = mkField('GeoIP Paises (ex: RU,CN,KP)', el('input', 'ngfw-input w-full font-mono'));
        geoInp.placeholder = 'Opcional';
        geoInp.value = (existingRule && existingRule.geoip_countries) || '';

        const avSel = mkField('Perfil Antivirus', el('select', 'ngfw-select w-full'));
        const wfSel = mkField('Perfil Web Filter', el('select', 'ngfw-select w-full'));
        const appSel = mkField('Perfil App Control (L7)', el('select', 'ngfw-select w-full'));
        const sslSel = mkField('Inspecao SSL/TLS', el('select', 'ngfw-select w-full'));
        const ipsInp = mkField('Perfil IPS / Suricata', el('input', 'ngfw-input w-full'));
        ipsInp.placeholder = 'Default-IPS ou vazio';
        ipsInp.value = (existingRule && existingRule.ips_profile) || '';

        const fillProfileSel = (sel, items, cur) => {
          const none = el('option', '', '(Nenhum)');
          none.value = '';
          sel.appendChild(none);
          items.forEach((it) => {
            const o = el('option', '', it.name);
            o.value = it.name;
            sel.appendChild(o);
          });
          sel.value = cur || '';
        };
        fillProfileSel(avSel, avList, existingRule && existingRule.av_profile);
        fillProfileSel(wfSel, wfList, existingRule && existingRule.webfilter_profile);
        fillProfileSel(appSel, appList, existingRule && existingRule.appcontrol_profile);
        fillProfileSel(sslSel, sslList, existingRule && existingRule.ssl_inspection);

        const schedInp = mkField('Schedule / Horario', el('input', 'ngfw-input w-full'));
        schedInp.placeholder = 'Always / Business-Hours';
        schedInp.value = (existingRule && existingRule.schedule) || 'Always';

        const gwSel = mkField('Gateway (Policy Routing / PBR)', el('select', 'ngfw-select w-full'));
        const gwDefOpt = el('option', '', 'Rota Padrao (Default)');
        gwDefOpt.value = '';
        gwSel.appendChild(gwDefOpt);
        gwList.forEach((g) => {
          const o = el('option', '', `${g.name} (${g.interface_name} · ${g.gateway_ip})`);
          o.value = g.name;
          gwSel.appendChild(o);
        });
        gwSel.value = (existingRule && existingRule.gateway) || '';

        const commentInp = mkField('Comentario / Ticket', el('input', 'ngfw-input w-full'), 'sm:col-span-2 lg:col-span-2');
        commentInp.value = (existingRule && existingRule.comment) || '';

        form.appendChild(grid);

        const checks = el('div', 'flex flex-wrap items-center gap-4 pt-2 border-t border-slate-100');
        const mkChk = (lbl, checked) => {
          const wrap = el('label', 'flex items-center gap-1.5 font-semibold text-slate-700 cursor-pointer');
          const inp = document.createElement('input');
          inp.type = 'checkbox';
          inp.checked = !!checked;
          wrap.appendChild(inp);
          wrap.appendChild(document.createTextNode(lbl));
          checks.appendChild(wrap);
          return inp;
        };
        const natChk = mkChk('Habilitar NAT (Masquerade na saida)', existingRule ? existingRule.nat_enabled : false);
        const srcInvChk = mkChk('Inverter Origem (!=)', existingRule ? existingRule.source_invert : false);
        const dstInvChk = mkChk('Inverter Destino (!=)', existingRule ? existingRule.destination_invert : false);
        const logChk = mkChk('Logar Trafego (nftables log)', existingRule ? existingRule.log_traffic !== false : true);
        const enaChk = mkChk('Regra Habilitada', existingRule ? existingRule.enabled !== false : true);
        form.appendChild(checks);

        const errBox = el('div', 'text-xs text-red-600 font-semibold hidden');
        form.appendChild(errBox);

        const footer = el('div', 'flex justify-end gap-2 pt-3 border-t border-slate-100');
        const cancelBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Cancelar');
        cancelBtn.type = 'button';
        cancelBtn.addEventListener('click', close);
        const saveBtn = el('button', 'ngfw-btn ngfw-btn-primary', editing ? 'Salvar Alteracoes' : 'Criar Regra NGFW');
        saveBtn.type = 'submit';
        footer.appendChild(cancelBtn);
        footer.appendChild(saveBtn);
        form.appendChild(footer);

        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.classList.add('hidden');
          const dpVal = dpInp.value.trim();
          const spVal = spInp.value.trim();
          const singleNum = (v) => (/^\d+$/.test(v) ? Number(v) : null);

          const payload = {
            name: nameInp.value.trim(),
            action: actionSel.value,
            protocol: protoSel.value,
            direction: dirSel.value,
            priority: Number(prioInp.value) || 100,
            enabled: enaChk.checked,
            in_interface: inSel.value === 'any' ? null : inSel.value,
            out_interface: outSel.value === 'any' ? null : outSel.value,
            source_ip: srcInp.value.trim() || 'any',
            destination_ip: dstInp.value.trim() || 'any',
            source_port: singleNum(spVal),
            destination_port: singleNum(dpVal),
            src_port_spec: spVal || null,
            dst_port_spec: dpVal || null,
            nat_enabled: natChk.checked,
            log_traffic: logChk.checked,
            rate_limit: rlInp.value.trim() || null,
            geoip_countries: geoInp.value.trim() || null,
            ips_profile: ipsInp.value.trim() || null,
            av_profile: avSel.value || null,
            webfilter_profile: wfSel.value || null,
            appcontrol_profile: appSel.value || null,
            ssl_inspection: sslSel.value || null,
            schedule: schedInp.value.trim() || null,
            category: catInp.value.trim() || null,
            comment: commentInp.value.trim() || null,
            gateway: gwSel.value || null,
            source_invert: srcInvChk.checked,
            destination_invert: dstInvChk.checked,
          };

          saveBtn.disabled = true;
          const url = editing ? `/api/rules/${encodeURIComponent(existingRule.id)}` : '/api/rules';
          const res = await window.apiFetch(url, {
            method: editing ? 'PUT' : 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          saveBtn.disabled = false;
          if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            errBox.textContent = err.error || `Erro HTTP ${res.status}`;
            errBox.classList.remove('hidden');
            return;
          }
          close();
          renderFirewallPolicySection(container);
        });

        body.appendChild(form);
      });
    };

    addBtn.addEventListener('click', () => openRuleModal(null, false));
    valBtn.addEventListener('click', async () => {
      valBtn.disabled = true;
      msgSpan.textContent = 'Validando ruleset via nft -c -f...';
      const r = await window.apiFetch('/api/firewall/validate-ruleset', { method: 'POST' });
      valBtn.disabled = false;
      const d = await r.json().catch(() => ({}));
      msgSpan.textContent = d.valid ? 'nftables Dry-Run: VALID (0 erros)' : `Erro nft -c: ${d.stderr || d.error || r.status}`;
    });

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', 'Firewall Policy Table (Avaliacao Top-Down por Prioridade)'));
    card.appendChild(hdr);
    const wrap = el('div', 'ngfw-table-wrap');
    const tbl = el('table', 'ngfw-table');
    const thead = el('thead');
    const thr = el('tr');
    ['Ordem', 'Status', 'Nome / Categoria', 'Interfaces', 'Origem -> Destino', 'Servico / Porta', 'Acao / NAT', 'Perfis UTM / Protect', 'Acoes'].forEach((h) => thr.appendChild(el('th', '', h)));
    thead.appendChild(thr);
    tbl.appendChild(thead);
    const tbody = el('tbody');
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
    container.appendChild(card);

    const renderTable = () => {
      const q = searchInp.value.trim().toLowerCase();
      tbody.replaceChildren();
      const filtered = rules.filter((r) => {
        if (!q) return true;
        return `${r.name} ${r.category || ''} ${r.source_ip || ''} ${r.destination_ip || ''} ${r.in_interface || ''} ${r.out_interface || ''} ${r.ips_profile || ''} ${r.av_profile || ''} ${r.webfilter_profile || ''} ${r.appcontrol_profile || ''}`.toLowerCase().includes(q);
      });
      if (filtered.length === 0) {
        const tr = el('tr');
        const td = el('td', 'text-center py-8 text-slate-400', 'Nenhuma regra encontrada.');
        td.colSpan = 9;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      filtered.forEach((r) => {
        const tr = el('tr', r.enabled ? '' : 'opacity-55');
        const ordTd = el('td', 'whitespace-nowrap');
        const ordBox = el('div', 'flex items-center gap-1');
        ordBox.appendChild(el('span', 'font-mono font-bold text-slate-700 w-7', r.priority ?? 100));
        const upBtn = el('button', 'ngfw-btn ngfw-btn-secondary px-1.5 py-0.5', '▲');
        upBtn.type = 'button';
        upBtn.title = 'Mover acima';
        upBtn.addEventListener('click', async () => {
          await window.apiFetch(`/api/rules/${r.id}/reorder`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ direction: 'up' }) });
          renderFirewallPolicySection(container);
        });
        const dnBtn = el('button', 'ngfw-btn ngfw-btn-secondary px-1.5 py-0.5', '▼');
        dnBtn.type = 'button';
        dnBtn.title = 'Mover abaixo';
        dnBtn.addEventListener('click', async () => {
          await window.apiFetch(`/api/rules/${r.id}/reorder`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ direction: 'down' }) });
          renderFirewallPolicySection(container);
        });
        ordBox.appendChild(upBtn);
        ordBox.appendChild(dnBtn);
        ordTd.appendChild(ordBox);
        tr.appendChild(ordTd);

        const stTd = el('td');
        const stBtn = el('button', 'cursor-pointer border-0 bg-transparent p-0');
        stBtn.type = 'button';
        stBtn.appendChild(badge(r.enabled ? 'ATIVO' : 'OFF', r.enabled ? 'green' : 'slate'));
        stBtn.addEventListener('click', async () => {
          await window.apiFetch(`/api/rules/${r.id}/toggle`, { method: 'PUT' });
          renderFirewallPolicySection(container);
        });
        stTd.appendChild(stBtn);
        tr.appendChild(stTd);

        const nmTd = el('td');
        nmTd.appendChild(el('div', 'font-semibold text-slate-900', r.name));
        if (r.category || r.comment) {
          nmTd.appendChild(el('div', 'text-[11px] text-slate-500 truncate max-w-[180px]', [r.category, r.comment].filter(Boolean).join(' · ')));
        }
        tr.appendChild(nmTd);

        const ifTd = el('td', 'font-mono text-xs whitespace-nowrap');
        ifTd.textContent = `${r.in_interface || 'any'} -> ${r.out_interface || 'any'}`;
        tr.appendChild(ifTd);

        const addrTd = el('td', 'text-xs font-mono');
        const srcTxt = `${r.source_invert ? '!' : ''}${r.source_ip || 'any'}`;
        const dstTxt = `${r.destination_invert ? '!' : ''}${r.destination_ip || 'any'}`;
        addrTd.textContent = `${srcTxt} -> ${dstTxt}`;
        tr.appendChild(addrTd);

        const svcTd = el('td', 'font-mono text-xs whitespace-nowrap');
        const pSpec = r.dst_port_spec || r.destination_port || 'any';
        svcTd.textContent = `${r.protocol} : ${pSpec}`;
        tr.appendChild(svcTd);

        const actTd = el('td', 'whitespace-nowrap');
        const actBox = el('div', 'flex items-center gap-1');
        actBox.appendChild(badge(r.action, r.action === 'Allow' ? 'green' : r.action === 'Drop' ? 'red' : 'orange'));
        if (r.nat_enabled) actBox.appendChild(badge('NAT', 'amber'));
        if (r.log_traffic) actBox.appendChild(badge('LOG', 'blue'));
        actTd.appendChild(actBox);
        tr.appendChild(actTd);

        const utmTd = el('td');
        const utmBox = el('div', 'flex flex-wrap gap-1 max-w-[200px]');
        if (r.ips_profile) utmBox.appendChild(el('span', 'ngfw-utm-pill', `IPS:${r.ips_profile}`));
        if (r.av_profile) utmBox.appendChild(el('span', 'ngfw-utm-pill', `AV:${r.av_profile}`));
        if (r.webfilter_profile) utmBox.appendChild(el('span', 'ngfw-utm-pill', `WF:${r.webfilter_profile}`));
        if (r.appcontrol_profile) utmBox.appendChild(el('span', 'ngfw-utm-pill', `L7:${r.appcontrol_profile}`));
        if (r.ssl_inspection) utmBox.appendChild(el('span', 'ngfw-utm-pill', `SSL:${r.ssl_inspection}`));
        if (r.gateway) utmBox.appendChild(el('span', 'ngfw-utm-pill', `PBR:${r.gateway}`));
        if (r.geoip_countries) utmBox.appendChild(el('span', 'ngfw-utm-pill', `Geo:${r.geoip_countries}`));
        if (r.rate_limit) utmBox.appendChild(el('span', 'ngfw-utm-pill', `RL:${r.rate_limit}`));
        if (utmBox.childNodes.length === 0) utmBox.appendChild(el('span', 'text-xs text-slate-400', '-'));
        utmTd.appendChild(utmBox);
        tr.appendChild(utmTd);

        const opsTd = el('td', 'whitespace-nowrap');
        const opsBox = el('div', 'flex items-center gap-1');
        const editBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Editar');
        editBtn.type = 'button';
        editBtn.addEventListener('click', () => openRuleModal(r, false));
        const cloneBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Clonar');
        cloneBtn.type = 'button';
        cloneBtn.addEventListener('click', () => openRuleModal(r, true));
        const delBtn = el('button', 'ngfw-btn ngfw-btn-danger', 'Excluir');
        delBtn.type = 'button';
        delBtn.addEventListener('click', async () => {
          if (!window.confirm(`Excluir regra "${r.name}"?`)) return;
          await window.apiFetch(`/api/rules/${r.id}`, { method: 'DELETE' });
          renderFirewallPolicySection(container);
        });
        opsBox.appendChild(editBtn);
        opsBox.appendChild(cloneBtn);
        opsBox.appendChild(delBtn);
        opsTd.appendChild(opsBox);
        tr.appendChild(opsTd);

        tbody.appendChild(tr);
      });
    };

    searchInp.addEventListener('input', renderTable);
    renderTable();
  }

  // --------------------------------------------------------------------------
  // 4. Protect Layer Profiles: AV, WebFilter, AppControl, DoS, SSL Inspection
  // --------------------------------------------------------------------------
  async function renderProtectCrud({ container, title, subtitle, endpoint, columns, fields, buildPayload }) {
    if (!window.getNgfwToken()) return authNotice(container, title);
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', `Carregando ${title}...`));
    const res = await window.apiFetch(endpoint);
    if (res.status === 401) return authNotice(container, title);
    const rows = res.ok ? await res.json() : [];

    container.replaceChildren();
    const formCard = el('div', 'ngfw-card mb-4');
    const fHdr = el('div', 'ngfw-card-header');
    fHdr.appendChild(el('div', 'ngfw-card-title', `${title} — ${subtitle}`));
    fHdr.appendChild(badge(`${rows.length} perfis`, 'blue'));
    formCard.appendChild(fHdr);

    const form = el('form', 'ngfw-card-body space-y-3 text-xs');
    const grid = el('div', 'grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3');
    const refs = {};
    fields.forEach((f) => {
      const box = el('div');
      box.appendChild(el('label', 'block text-[11px] font-bold text-slate-600 mb-1', f.label));
      let inp;
      if (f.type === 'select') {
        inp = el('select', 'ngfw-select w-full');
        f.options.forEach(([v, l]) => {
          const o = el('option', '', l);
          o.value = v;
          inp.appendChild(o);
        });
      } else {
        inp = el('input', 'ngfw-input w-full');
        inp.type = f.type || 'text';
        if (f.placeholder) inp.placeholder = f.placeholder;
        if (f.defaultVal !== undefined) inp.value = f.defaultVal;
      }
      if (f.required) inp.required = true;
      refs[f.key] = inp;
      box.appendChild(inp);
      grid.appendChild(box);
    });
    form.appendChild(grid);
    const errDiv = el('div', 'text-xs text-red-600 font-semibold hidden');
    form.appendChild(errDiv);
    const btnRow = el('div', 'flex justify-end');
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary', `+ Adicionar ${title}`);
    addBtn.type = 'submit';
    btnRow.appendChild(addBtn);
    form.appendChild(btnRow);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errDiv.classList.add('hidden');
      addBtn.disabled = true;
      const r = await window.apiFetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(buildPayload(refs)),
      });
      addBtn.disabled = false;
      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        errDiv.textContent = err.error || `Erro HTTP ${r.status}`;
        errDiv.classList.remove('hidden');
        return;
      }
      renderProtectCrud({ container, title, subtitle, endpoint, columns, fields, buildPayload });
    });

    formCard.appendChild(form);
    container.appendChild(formCard);

    const listCard = el('div', 'ngfw-card');
    const lHdr = el('div', 'ngfw-card-header');
    lHdr.appendChild(el('div', 'ngfw-card-title', `Perfis Ativos (${rows.length})`));
    listCard.appendChild(lHdr);
    const wrap = el('div', 'ngfw-table-wrap');
    const tbl = el('table', 'ngfw-table');
    const thead = el('thead');
    const thr = el('tr');
    columns.forEach((c) => thr.appendChild(el('th', '', c.label)));
    thr.appendChild(el('th', '', 'Acoes'));
    thead.appendChild(thr);
    tbl.appendChild(thead);
    const tbody = el('tbody');
    rows.forEach((row) => {
      const tr = el('tr');
      columns.forEach((c) => {
        const td = el('td');
        const val = c.render ? c.render(row) : row[c.key];
        if (val instanceof Node) td.appendChild(val);
        else td.textContent = val === null || val === undefined || val === '' ? '-' : String(val);
        tr.appendChild(td);
      });
      const opTd = el('td', 'whitespace-nowrap');
      const box = el('div', 'flex gap-1.5');
      const isEnabled = row.enabled !== undefined ? !!row.enabled : row.status === 'enabled';
      const togBtn = el('button', 'ngfw-btn ngfw-btn-secondary', isEnabled ? 'Desabilitar' : 'Habilitar');
      togBtn.type = 'button';
      togBtn.addEventListener('click', async () => {
        await window.apiFetch(`${endpoint}/${row.id}/toggle`, { method: 'PUT' });
        renderProtectCrud({ container, title, subtitle, endpoint, columns, fields, buildPayload });
      });
      const delBtn = el('button', 'ngfw-btn ngfw-btn-danger', 'Excluir');
      delBtn.type = 'button';
      delBtn.addEventListener('click', async () => {
        await window.apiFetch(`${endpoint}/${row.id}`, { method: 'DELETE' });
        renderProtectCrud({ container, title, subtitle, endpoint, columns, fields, buildPayload });
      });
      box.appendChild(togBtn);
      box.appendChild(delBtn);
      opTd.appendChild(box);
      tr.appendChild(opTd);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    listCard.appendChild(wrap);
    container.appendChild(listCard);
  }

  const csvToList = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);

  function renderAntivirusSection(container) {
    return renderProtectCrud({
      container,
      title: 'Antivirus',
      subtitle: 'Inspecao de fluxos HTTP/HTTPS/SMTP/FTP/SMB',
      endpoint: '/api/security/antivirus-profiles',
      fields: [
        { key: 'name', label: 'Nome do Perfil', placeholder: 'AV-DMZ-Strict', required: true },
        { key: 'scan_mode', label: 'Modo Scan', type: 'select', options: [['proxy', 'Proxy'], ['quick', 'Quick'], ['full', 'Full']] },
        { key: 'action', label: 'Acao', type: 'select', options: [['quarantine', 'Quarantine'], ['block', 'Block'], ['pass', 'Pass']] },
        { key: 'max_file_size_mb', label: 'Max Tamanho (MB)', type: 'number', defaultVal: 25 },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        scan_mode: r.scan_mode.value,
        action: r.action.value,
        max_file_size_mb: Number(r.max_file_size_mb.value) || 25,
        quarantine: r.action.value === 'quarantine',
      }),
      columns: [
        { key: 'name', label: 'Perfil' },
        { key: 'status', label: 'Status', render: (r) => badge(r.status.toUpperCase(), r.status === 'enabled' ? 'green' : 'slate') },
        { key: 'scan_mode', label: 'Modo' },
        { key: 'action', label: 'Acao', render: (r) => badge(r.action.toUpperCase(), r.action === 'pass' ? 'amber' : 'red') },
        { key: 'protocols', label: 'Protocolos' },
        { key: 'max_file_size_mb', label: 'Max MB' },
        { key: 'engine', label: 'Engine' },
      ],
    });
  }

  function renderWebFilterSection(container) {
    return renderProtectCrud({
      container,
      title: 'Web Filter',
      subtitle: 'Filtragem URL, SafeSearch e Categorias',
      endpoint: '/api/security/webfilter-profiles',
      fields: [
        { key: 'name', label: 'Nome do Perfil', placeholder: 'WF-Staff', required: true },
        { key: 'default_action', label: 'Acao Padrao', type: 'select', options: [['allow', 'Allow'], ['block', 'Block'], ['monitor', 'Monitor']] },
        { key: 'blocked_categories', label: 'Categorias Bloqueadas (CSV)', defaultVal: 'Malware,Phishing,Adult' },
        { key: 'blocked_domains', label: 'Dominios Bloqueados (CSV)', placeholder: 'bad.example,tracker.net' },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        default_action: r.default_action.value,
        safe_search: true,
        youtube_restrict: r.default_action.value !== 'monitor',
        blocked_categories: csvToList(r.blocked_categories.value),
        blocked_domains: csvToList(r.blocked_domains.value),
      }),
      columns: [
        { key: 'name', label: 'Perfil' },
        { key: 'status', label: 'Status', render: (r) => badge(r.status.toUpperCase(), r.status === 'enabled' ? 'green' : 'slate') },
        { key: 'default_action', label: 'Acao Padrao', render: (r) => badge(r.default_action.toUpperCase(), r.default_action === 'block' ? 'red' : 'blue') },
        { key: 'safe_search', label: 'SafeSearch', render: (r) => (r.safe_search ? 'Ativo' : 'Off') },
        { key: 'blocked_categories', label: 'Categorias Bloqueadas', render: (r) => (r.blocked_categories || []).join(', ') || '-' },
        { key: 'blocked_domains', label: 'Dominios', render: (r) => (r.blocked_domains || []).join(', ') || '-' },
      ],
    });
  }

  function renderAppControlSection(container) {
    return renderProtectCrud({
      container,
      title: 'Application Control (L7)',
      subtitle: 'Bloqueio e auditoria de assinaturas Layer-7 (P2P, Proxy, Streaming)',
      endpoint: '/api/security/appcontrol-profiles',
      fields: [
        { key: 'name', label: 'Nome do Perfil', placeholder: 'AppCtrl-Corp', required: true },
        { key: 'default_action', label: 'Acao Padrao', type: 'select', options: [['allow', 'Allow'], ['monitor', 'Monitor'], ['block', 'Block']] },
        { key: 'blocked_apps', label: 'Apps Bloqueados (CSV)', defaultVal: 'BitTorrent,Tor,AnyDesk' },
        { key: 'monitored_apps', label: 'Apps Monitorados (CSV)', defaultVal: 'RDP,SSH,YouTube' },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        default_action: r.default_action.value,
        blocked_apps: csvToList(r.blocked_apps.value),
        monitored_apps: csvToList(r.monitored_apps.value),
      }),
      columns: [
        { key: 'name', label: 'Perfil' },
        { key: 'status', label: 'Status', render: (r) => badge(r.status.toUpperCase(), r.status === 'enabled' ? 'green' : 'slate') },
        { key: 'default_action', label: 'Acao Padrao' },
        { key: 'blocked_apps', label: 'Apps Bloqueados', render: (r) => (r.blocked_apps || []).join(', ') || '-' },
        { key: 'monitored_apps', label: 'Monitorados', render: (r) => (r.monitored_apps || []).join(', ') || '-' },
      ],
    });
  }

  function renderDosProtectionSection(container) {
    return renderProtectCrud({
      container,
      title: 'DoS & Flood Protection',
      subtitle: 'Mitigacao em kernel nftables (SYN Flood, UDP Flood, ICMP Flood, Port Scan)',
      endpoint: '/api/security/dos-policies',
      fields: [
        { key: 'name', label: 'Nome da Politica', placeholder: 'WAN_UDP_Limit', required: true },
        { key: 'interface_name', label: 'Interface (ou any)', defaultVal: 'any' },
        { key: 'attack_type', label: 'Tipo de Ataque', type: 'select', options: [['syn_flood', 'SYN Flood'], ['udp_flood', 'UDP Flood'], ['icmp_flood', 'ICMP Flood'], ['port_scan', 'Port Scan']] },
        { key: 'threshold_pps', label: 'Threshold (pkt/s)', type: 'number', defaultVal: 150 },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        interface_name: r.interface_name.value.trim() || 'any',
        attack_type: r.attack_type.value,
        threshold_pps: Number(r.threshold_pps.value) || 150,
        burst_packets: (Number(r.threshold_pps.value) || 150) * 2,
        action: 'drop',
      }),
      columns: [
        { key: 'name', label: 'Politica' },
        { key: 'enabled', label: 'Status', render: (r) => badge(r.enabled ? 'ATIVO' : 'OFF', r.enabled ? 'green' : 'slate') },
        { key: 'interface_name', label: 'Interface' },
        { key: 'attack_type', label: 'Sensor / Ataque', render: (r) => badge(r.attack_type.toUpperCase(), 'orange') },
        { key: 'threshold_pps', label: 'Limite pkt/s' },
        { key: 'burst_packets', label: 'Burst' },
        { key: 'action', label: 'Acao', render: (r) => badge(r.action.toUpperCase(), 'red') },
      ],
    });
  }

  function renderSslInspectionSection(container) {
    return renderProtectCrud({
      container,
      title: 'SSL / TLS Inspection',
      subtitle: 'Inspecao de certificados SNI, DPI TLS e bypass para Financeiro/Saude',
      endpoint: '/api/security/ssl-inspection',
      fields: [
        { key: 'name', label: 'Nome do Perfil', placeholder: 'SSL-Branch-Cert', required: true },
        { key: 'mode', label: 'Modo SSL', type: 'select', options: [['certificate-inspection', 'Certificate Inspection'], ['deep-inspection', 'Deep Inspection'], ['no-inspection', 'No Inspection']] },
        { key: 'inspect_ports', label: 'Portas Inspecionadas', defaultVal: '443,8443' },
        { key: 'bypass_categories', label: 'Categorias Bypass (CSV)', defaultVal: 'Finance,Healthcare,Government' },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        mode: r.mode.value,
        inspect_ports: r.inspect_ports.value.trim() || '443,8443',
        bypass_categories: csvToList(r.bypass_categories.value),
        block_invalid_certs: true,
      }),
      columns: [
        { key: 'name', label: 'Perfil' },
        { key: 'enabled', label: 'Status', render: (r) => badge(r.enabled ? 'ATIVO' : 'OFF', r.enabled ? 'green' : 'slate') },
        { key: 'mode', label: 'Modo', render: (r) => badge(r.mode, r.mode === 'deep-inspection' ? 'amber' : 'blue') },
        { key: 'inspect_ports', label: 'Portas' },
        { key: 'bypass_categories', label: 'Bypass', render: (r) => (r.bypass_categories || []).join(', ') || '-' },
      ],
    });
  }

  // --------------------------------------------------------------------------
  // 5. Native SPA Reports & Network Interfaces Views (Zero Page Reload)
  // --------------------------------------------------------------------------
  async function renderReportsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Security & Compliance Reports');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Carregando relatorios de compliance, agendamentos e auditoria...'));

    const [compRes, schedRes, auditRes] = await Promise.all([
      window.apiFetch('/api/reports/compliance?type=PCI-DSS'),
      window.apiFetch('/api/reports/schedules'),
      window.apiFetch('/api/reports/auditlog'),
    ]);
    if (compRes.status === 401) return authNotice(container, 'Security & Compliance Reports');

    const comp = compRes.ok ? await compRes.json() : [];
    const scheds = schedRes.ok ? await schedRes.json() : [];
    const audits = auditRes.ok ? await auditRes.json() : [];

    container.replaceChildren();

    const card = el('div', 'ngfw-card mb-4');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', 'Compliance Mapping (PCI-DSS / ISO 27001 / LGPD)'));
    const expBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Exportar Relatorio JSON');
    expBtn.type = 'button';
    expBtn.addEventListener('click', async () => {
      const r = await window.apiFetch('/api/reports/export-compliance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'PCI-DSS', format: 'json' }),
      });
      if (!r.ok) return;
      const blob = await r.blob();
      const u = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = u;
      a.download = 'open-ngfw-compliance-pci-dss.json';
      a.click();
      URL.revokeObjectURL(u);
    });
    hdr.appendChild(expBtn);
    card.appendChild(hdr);
    const wrap = el('div', 'ngfw-table-wrap');
    const tbl = el('table', 'ngfw-table');
    const th = el('thead');
    const thr = el('tr');
    ['Controle', 'Requisito', 'Status', 'Evidencia'].forEach((h) => thr.appendChild(el('th', '', h)));
    th.appendChild(thr);
    tbl.appendChild(th);
    const tb = el('tbody');
    (Array.isArray(comp) ? comp : []).forEach((c) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'font-mono font-semibold', c.control || c.id || '-'));
      tr.appendChild(el('td', '', c.requirement || c.title || '-'));
      const st = el('td');
      const passed = String(c.status || '').toLowerCase().includes('pass') || String(c.status || '').toLowerCase().includes('compliant');
      st.appendChild(badge(c.status || 'CHECK', passed ? 'green' : 'amber'));
      tr.appendChild(st);
      tr.appendChild(el('td', 'text-xs text-slate-600', c.evidence || c.description || '-'));
      tb.appendChild(tr);
    });
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
    container.appendChild(card);

    const grid = el('div', 'grid grid-cols-1 lg:grid-cols-2 gap-4');
    const sCard = el('div', 'ngfw-card');
    sCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `Relatorios Agendados (${scheds.length})`));
    const sBody = el('div', 'ngfw-card-body text-xs space-y-2');
    (Array.isArray(scheds) ? scheds : []).forEach((s) => {
      const row = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      row.appendChild(el('span', 'font-semibold', `${s.name || s.report_type} (${s.frequency || s.schedule})`));
      row.appendChild(badge(s.format || 'PDF', 'blue'));
      sBody.appendChild(row);
    });
    if (!scheds.length) sBody.appendChild(el('div', 'text-slate-400', 'Nenhum agendamento configurado.'));
    sCard.appendChild(sBody);
    grid.appendChild(sCard);

    const aCard = el('div', 'ngfw-card');
    aCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `Trilha de Auditoria (${audits.length})`));
    const aBody = el('div', 'ngfw-card-body text-xs space-y-2 max-h-72 overflow-y-auto');
    (Array.isArray(audits) ? audits : []).slice(0, 15).forEach((a) => {
      const row = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100 gap-2');
      row.appendChild(el('span', 'truncate', `${a.user || 'admin'} · ${a.action || a.event || '-'}`));
      row.appendChild(el('span', 'text-slate-400 whitespace-nowrap', a.timestamp || ''));
      aBody.appendChild(row);
    });
    if (!audits.length) aBody.appendChild(el('div', 'text-slate-400', 'Sem eventos de auditoria.'));
    aCard.appendChild(aBody);
    grid.appendChild(aCard);
    container.appendChild(grid);
  }

  async function renderNetworkInterfacesSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Network Interfaces');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Carregando interfaces de rede...'));
    const res = await window.apiFetch('/api/network/interfaces');
    if (res.status === 401) return authNotice(container, 'Network Interfaces');
    const ifaces = res.ok ? await res.json() : [];

    container.replaceChildren();
    const toolbar = el('div', 'ngfw-toolbar');
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary', '+ Adicionar Interface');
    addBtn.type = 'button';
    toolbar.appendChild(addBtn);
    toolbar.appendChild(badge(`${ifaces.length} interfaces`, 'blue'));
    container.appendChild(toolbar);

    const openIfaceModal = (iface) => {
      const editing = !!iface;
      openModal(editing ? `Editar Interface: ${iface.name}` : 'Nova Interface de Rede', (body, close) => {
        const form = el('form', 'space-y-3 text-xs');
        const grid = el('div', 'grid grid-cols-1 sm:grid-cols-2 gap-3');
        const mk = (lbl, node) => {
          const d = el('div');
          d.appendChild(el('label', 'block text-[11px] font-bold text-slate-600 mb-1', lbl));
          d.appendChild(node);
          grid.appendChild(d);
          return node;
        };
        const nameInp = mk('Nome (ex: eth0, wan0, vlan10)', el('input', 'ngfw-input w-full font-mono'));
        nameInp.required = true;
        nameInp.value = iface ? iface.name : '';
        const typeSel = mk('Tipo', el('select', 'ngfw-select w-full'));
        ['physical', 'vlan', 'bridge', 'loopback', 'tunnel'].forEach((t) => {
          const o = el('option', '', t);
          o.value = t;
          typeSel.appendChild(o);
        });
        typeSel.value = iface ? (iface.interface_type || 'physical') : 'physical';

        const roleSel = mk('Role / Zona', el('select', 'ngfw-select w-full'));
        ['WAN', 'LAN', 'DMZ', 'MGMT', 'Other'].forEach((r) => {
          const o = el('option', '', r);
          o.value = r;
          roleSel.appendChild(o);
        });
        roleSel.value = iface ? (iface.role || 'LAN') : 'LAN';

        const modeSel = mk('Enderecamento', el('select', 'ngfw-select w-full'));
        ['Manual', 'DHCP', 'PPPoE'].forEach((m) => {
          const o = el('option', '', m);
          o.value = m;
          modeSel.appendChild(o);
        });
        modeSel.value = iface ? (iface.addressing_mode || 'Manual') : 'Manual';

        const ipInp = mk('IP Manual', el('input', 'ngfw-input w-full font-mono'));
        ipInp.value = iface ? (iface.manual_ip || iface.dhcp_ip || '') : '';
        const maskInp = mk('Mascara / Netmask', el('input', 'ngfw-input w-full font-mono'));
        maskInp.value = iface ? (iface.manual_netmask || '255.255.255.0') : '255.255.255.0';
        const gwInp = mk('Gateway', el('input', 'ngfw-input w-full font-mono'));
        gwInp.value = iface ? (iface.manual_gateway || '') : '';
        const stSel = mk('Status', el('select', 'ngfw-select w-full'));
        ['Connected', 'Disconnected'].forEach((s) => {
          const o = el('option', '', s);
          o.value = s;
          stSel.appendChild(o);
        });
        stSel.value = iface ? (iface.status || 'Connected') : 'Connected';

        form.appendChild(grid);
        const err = el('div', 'text-xs text-red-600 hidden');
        form.appendChild(err);
        const ft = el('div', 'flex justify-end gap-2 pt-2 border-t border-slate-100');
        const cBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Cancelar');
        cBtn.type = 'button';
        cBtn.addEventListener('click', close);
        const sBtn = el('button', 'ngfw-btn ngfw-btn-primary', editing ? 'Salvar' : 'Criar');
        sBtn.type = 'submit';
        ft.appendChild(cBtn);
        ft.appendChild(sBtn);
        form.appendChild(ft);

        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const payload = {
            name: nameInp.value.trim(),
            interface_type: typeSel.value,
            role: roleSel.value,
            addressing_mode: modeSel.value,
            status: stSel.value,
            manual_ip: ipInp.value.trim() || null,
            manual_netmask: maskInp.value.trim() || null,
            manual_gateway: gwInp.value.trim() || null,
          };
          const url = editing ? `/api/network/interfaces/${encodeURIComponent(iface.id)}` : '/api/network/interfaces';
          const r = await window.apiFetch(url, {
            method: editing ? 'PUT' : 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          if (!r.ok) {
            const d = await r.json().catch(() => ({}));
            err.textContent = d.error || `Erro HTTP ${r.status}`;
            err.classList.remove('hidden');
            return;
          }
          close();
          renderNetworkInterfacesSection(container);
        });
        body.appendChild(form);
      });
    };

    addBtn.addEventListener('click', () => openIfaceModal(null));

    const card = el('div', 'ngfw-card');
    card.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', 'Interfaces Configuradas & Kernel'));
    const wrap = el('div', 'ngfw-table-wrap');
    const tbl = el('table', 'ngfw-table');
    const thead = el('thead');
    const thr = el('tr');
    ['Nome', 'Tipo', 'Zona / Role', 'Modo', 'Status', 'IP', 'Netmask', 'Acoes'].forEach((h) => thr.appendChild(el('th', '', h)));
    thead.appendChild(thr);
    tbl.appendChild(thead);
    const tbody = el('tbody');
    ifaces.forEach((it) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'font-mono font-bold text-slate-900', it.name));
      tr.appendChild(el('td', '', it.interface_type || 'physical'));
      tr.appendChild(el('td', '', it.role || '-'));
      tr.appendChild(el('td', '', it.addressing_mode || 'Manual'));
      const up = ['connected', 'up', 'enabled'].includes(String(it.status || '').toLowerCase());
      const stTd = el('td');
      stTd.appendChild(badge(it.status || 'Unknown', up ? 'green' : 'slate'));
      tr.appendChild(stTd);
      tr.appendChild(el('td', 'font-mono', it.manual_ip || it.dhcp_ip || it.pppoe_ip || '-'));
      tr.appendChild(el('td', 'font-mono text-slate-500', it.manual_netmask || it.dhcp_netmask || '-'));
      const opTd = el('td', 'whitespace-nowrap');
      const box = el('div', 'flex gap-1.5');
      const edBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Editar');
      edBtn.type = 'button';
      edBtn.addEventListener('click', () => openIfaceModal(it));
      const dlBtn = el('button', 'ngfw-btn ngfw-btn-danger', 'Excluir');
      dlBtn.type = 'button';
      dlBtn.addEventListener('click', async () => {
        if (!window.confirm(`Remover interface ${it.name}?`)) return;
        await window.apiFetch(`/api/network/interfaces/${encodeURIComponent(it.id)}`, { method: 'DELETE' });
        renderNetworkInterfacesSection(container);
      });
      box.appendChild(edBtn);
      box.appendChild(dlBtn);
      opTd.appendChild(box);
      tr.appendChild(opTd);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
    container.appendChild(card);
  }

  // --------------------------------------------------------------------------
  // 6. OPNsense Parity: Traffic Shaper (QoS), DNS & DHCP, VPN Tunnels
  // --------------------------------------------------------------------------
  function renderTrafficShaperSection(container) {
    return renderProtectCrud({
      container,
      title: 'Traffic Shaper (QoS)',
      subtitle: 'Limitadores e filas de banda por interface, sub-rede CIDR, protocolo e DSCP',
      endpoint: '/api/protect/shaper',
      fields: [
        { key: 'name', label: 'Nome da Politica', placeholder: 'Limit-Guest-50M', required: true },
        { key: 'interface_name', label: 'Interface (ou any)', defaultVal: 'any' },
        { key: 'bandwidth_mbps', label: 'Banda Max (MB/s)', type: 'number', defaultVal: 50 },
        { key: 'target_cidr', label: 'CIDR Alvo (Opcional)', placeholder: '10.0.4.0/24' },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        interface_name: r.interface_name.value.trim() || 'any',
        bandwidth_mbps: Number(r.bandwidth_mbps.value) || 50,
        target_cidr: r.target_cidr.value.trim() || null,
        priority: 3,
      }),
      columns: [
        { key: 'name', label: 'Politica' },
        { key: 'enabled', label: 'Status', render: (r) => badge(r.enabled ? 'ATIVO' : 'OFF', r.enabled ? 'green' : 'slate') },
        { key: 'interface_name', label: 'Interface' },
        { key: 'bandwidth_mbps', label: 'Limite (MB/s)' },
        { key: 'burst_kb', label: 'Burst (KB)' },
        { key: 'target_cidr', label: 'Sub-rede Alvo' },
        { key: 'protocol', label: 'Protocolo' },
      ],
    });
  }

  async function renderDnsDhcpSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'DNS Resolver & DHCP Server');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Carregando DNS Overrides, DHCP Scopes e Leases Estaticos...'));
    const [dnsRes, scopeRes, leaseRes] = await Promise.all([
      window.apiFetch('/api/services/dns-overrides'),
      window.apiFetch('/api/services/dhcp-scopes'),
      window.apiFetch('/api/services/dhcp-leases'),
    ]);
    if (dnsRes.status === 401) return authNotice(container, 'DNS Resolver & DHCP Server');

    const dnsList = dnsRes.ok ? await dnsRes.json() : [];
    const scopes = scopeRes.ok ? await scopeRes.json() : [];
    const leases = leaseRes.ok ? await leaseRes.json() : [];
    container.replaceChildren();

    // 1. DNS Overrides Card
    const dnsCard = el('div', 'ngfw-card mb-4');
    dnsCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `DNS Host Overrides (${dnsList.length})`));
    const dBody = el('div', 'ngfw-card-body space-y-3 text-xs');
    const dForm = el('form', 'grid grid-cols-1 sm:grid-cols-5 gap-2 items-end');
    const mkIn = (ph, req) => { const i = el('input', 'ngfw-input w-full'); i.placeholder = ph; if (req) i.required = true; return i; };
    const dh = mkIn('Host (ex: portal)', true);
    const dd = mkIn('Dominio (ex: empresa.local)', true);
    const dip = mkIn('IP (ex: 10.0.3.215)', true); dip.classList.add('font-mono');
    const dc = mkIn('Comentario', false);
    const db = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Override'); db.type = 'submit';
    [dh, dd, dip, dc, db].forEach((n) => dForm.appendChild(n));
    dForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/services/dns-overrides', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname: dh.value.trim(), domain: dd.value.trim(), ip_address: dip.value.trim(), comment: dc.value.trim() || null }),
      });
      renderDnsDhcpSection(container);
    });
    dBody.appendChild(dForm);
    dnsList.forEach((d) => {
      const row = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      row.appendChild(el('span', 'font-mono', `${d.hostname}.${d.domain} -> ${d.ip_address} (${d.record_type})`));
      const rm = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover'); rm.type = 'button';
      rm.addEventListener('click', async () => { await window.apiFetch(`/api/services/dns-overrides/${d.id}`, { method: 'DELETE' }); renderDnsDhcpSection(container); });
      row.appendChild(rm);
      dBody.appendChild(row);
    });
    dnsCard.appendChild(dBody);
    container.appendChild(dnsCard);

    // 2. DHCP Scopes & Static Leases
    const grid = el('div', 'grid grid-cols-1 lg:grid-cols-2 gap-4');
    const sCard = el('div', 'ngfw-card');
    sCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `DHCP Scopes por Interface (${scopes.length})`));
    const sBody = el('div', 'ngfw-card-body space-y-3 text-xs');
    const sForm = el('form', 'grid grid-cols-2 sm:grid-cols-3 gap-2');
    const si = mkIn('Interface (enX0)', true);
    const sc = mkIn('Sub-rede (10.0.3.0/24)', true); sc.classList.add('font-mono');
    const ss = mkIn('Inicio (10.0.3.100)', true); ss.classList.add('font-mono');
    const se = mkIn('Fim (10.0.3.200)', true); se.classList.add('font-mono');
    const sg = mkIn('Gateway', false); sg.classList.add('font-mono');
    const sb = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Scope DHCP'); sb.type = 'submit';
    [si, sc, ss, se, sg, sb].forEach((n) => sForm.appendChild(n));
    sForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/services/dhcp-scopes', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface_name: si.value.trim(), subnet_cidr: sc.value.trim(), range_start: ss.value.trim(), range_end: se.value.trim(), gateway: sg.value.trim() || null }),
      });
      renderDnsDhcpSection(container);
    });
    sBody.appendChild(sForm);
    scopes.forEach((scRow) => {
      const r = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      r.appendChild(el('span', 'font-mono', `${scRow.interface_name}: ${scRow.range_start}-${scRow.range_end} (${scRow.subnet_cidr})`));
      const rm = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover'); rm.type = 'button';
      rm.addEventListener('click', async () => { await window.apiFetch(`/api/services/dhcp-scopes/${scRow.id}`, { method: 'DELETE' }); renderDnsDhcpSection(container); });
      r.appendChild(rm);
      sBody.appendChild(r);
    });
    sCard.appendChild(sBody);
    grid.appendChild(sCard);

    const lCard = el('div', 'ngfw-card');
    lCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `DHCP Static Leases / ARP Reservations (${leases.length})`));
    const lBody = el('div', 'ngfw-card-body space-y-3 text-xs');
    const lForm = el('form', 'grid grid-cols-2 sm:grid-cols-4 gap-2');
    const lm = mkIn('MAC (AA:BB:CC:DD:EE:FF)', true); lm.classList.add('font-mono');
    const li = mkIn('IP (10.0.3.50)', true); li.classList.add('font-mono');
    const lh = mkIn('Hostname', false);
    const lb = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Lease'); lb.type = 'submit';
    [lm, li, lh, lb].forEach((n) => lForm.appendChild(n));
    lForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/services/dhcp-leases', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mac_address: lm.value.trim(), ip_address: li.value.trim(), hostname: lh.value.trim() || null }),
      });
      renderDnsDhcpSection(container);
    });
    lBody.appendChild(lForm);
    leases.forEach((l) => {
      const r = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      r.appendChild(el('span', 'font-mono', `${l.mac_address} -> ${l.ip_address} (${l.hostname || '-'})`));
      const rm = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover'); rm.type = 'button';
      rm.addEventListener('click', async () => { await window.apiFetch(`/api/services/dhcp-leases/${l.id}`, { method: 'DELETE' }); renderDnsDhcpSection(container); });
      r.appendChild(rm);
      lBody.appendChild(r);
    });
    lCard.appendChild(lBody);
    grid.appendChild(lCard);
    container.appendChild(grid);
  }

  function renderVpnTunnelsSection(container) {
    return renderProtectCrud({
      container,
      title: 'VPN Tunnels (WireGuard / IPsec / OpenVPN)',
      subtitle: 'Tuneis Site-to-Site e Roadwarrior persistidos em SQLCipher',
      endpoint: '/api/vpn/tunnels',
      fields: [
        { key: 'name', label: 'Nome do Tunel', placeholder: 'WG-Filial-SAAE', required: true },
        { key: 'tunnel_type', label: 'Protocolo VPN', type: 'select', options: [['wireguard', 'WireGuard'], ['ipsec', 'IPsec (IKEv2)'], ['openvpn', 'OpenVPN / SSL']] },
        { key: 'remote_gateway', label: 'Endpoint Remoto (IP/Host)', placeholder: '203.0.113.10' },
        { key: 'remote_subnet', label: 'Sub-rede Remota (CIDR)', placeholder: '10.20.0.0/24' },
      ],
      buildPayload: (r) => ({
        name: r.name.value.trim(),
        tunnel_type: r.tunnel_type.value,
        remote_gateway: r.remote_gateway.value.trim() || null,
        remote_subnet: r.remote_subnet.value.trim() || null,
      }),
      columns: [
        { key: 'name', label: 'Tunel' },
        { key: 'enabled', label: 'Status', render: (r) => badge(r.enabled ? 'ATIVO' : 'OFF', r.enabled ? 'green' : 'slate') },
        { key: 'tunnel_type', label: 'Tipo', render: (r) => badge(String(r.tunnel_type).toUpperCase(), 'blue') },
        { key: 'local_gateway', label: 'Endpoint Local' },
        { key: 'remote_gateway', label: 'Endpoint Remoto' },
        { key: 'remote_subnet', label: 'Sub-rede Remota' },
      ],
    });
  }

  window.ngfwProtect = {
    traffic_logs: renderTrafficLogsSection,
    analyzer: renderAnalyzerSection,
    firewall_policy: renderFirewallPolicySection,
    antivirus: renderAntivirusSection,
    web_filter: renderWebFilterSection,
    app_control: renderAppControlSection,
    dos_protection: renderDosProtectionSection,
    traffic_shaper: renderTrafficShaperSection,
    ssl_inspection: renderSslInspectionSection,
    dns_dhcp: renderDnsDhcpSection,
    ipsec_tunnels: renderVpnTunnelsSection,
    reports: renderReportsSection,
    network_interfaces: renderNetworkInterfacesSection,
  };
})();
