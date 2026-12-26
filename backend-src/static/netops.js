(function () {
  'use strict';

  function el(tag, className, text) {
    if (window.ngfwEl) return window.ngfwEl(tag, className, text);
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function badge(text, color) {
    return el('span', `ngfw-badge ngfw-badge-${color}`, text);
  }

  function kpiCard(label, value, sub, accentClass) {
    const c = el('div', 'ngfw-card p-3.5');
    c.appendChild(el('div', 'text-[11px] font-semibold uppercase tracking-wide text-slate-500', label));
    c.appendChild(el('div', `text-2xl font-bold mt-1 tabular-nums ${accentClass || 'text-slate-900'}`, value));
    if (sub) c.appendChild(el('div', 'text-[11px] text-slate-400 mt-0.5 truncate', sub));
    return c;
  }

  function authNotice(container, titleText) {
    container.replaceChildren();
    const card = el('div', 'ngfw-card p-8 text-center space-y-3');
    card.appendChild(el('div', 'text-base font-bold text-slate-800', titleText));
    card.appendChild(el('p', 'text-xs text-slate-500', 'Authenticate with your Open-NGFW API token to access live network engineer telemetry and controls.'));
    const btn = el('button', 'ngfw-btn ngfw-btn-primary', 'Set API Token');
    btn.type = 'button';
    btn.addEventListener('click', window.openTokenModal);
    card.appendChild(btn);
    container.appendChild(card);
  }

  function simpleTable(columns, rows, emptyMsg) {
    if (!rows || rows.length === 0) {
      return el('p', 'text-xs text-slate-500 py-4 px-2', emptyMsg || 'No records found.');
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
        const td = el('td');
        if (val instanceof Node) td.appendChild(val);
        else td.textContent = val === null || val === undefined ? '-' : String(val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  // --------------------------------------------------------------------------
  // 1. Hosts by VLAN & Auto-Discovery
  // --------------------------------------------------------------------------
  let activeVlanFilterState = 'ALL';
  let activeHostSearchState = '';
  let activeHostRoleFilterState = 'ALL';
  let activeHostPageState = 1;
  let activeHostPageSizeState = 100;

  async function renderHostsByVlanSection(container, preserveState) {
    if (!window.getNgfwToken()) return authNotice(container, 'Hosts by VLAN & Auto-Discovery');
    if (!preserveState) {
      container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Discovering network neighbors across VLANs...'));
    }

    const res = await window.apiFetch('/api/discovery/hosts');
    if (res.status === 401) return authNotice(container, 'Hosts by VLAN & Auto-Discovery');
    const data = res.ok ? await res.json() : { total_hosts: 0, online_hosts: 0, total_vlans: 0, unique_vendors: 0, local_subnets: [], vlan_groups: [] };

    let activeVlanKey = preserveState ? activeVlanFilterState : 'ALL';
    let searchTerm = preserveState ? activeHostSearchState : '';
    let roleFilter = preserveState ? activeHostRoleFilterState : 'ALL';

    container.replaceChildren();

    const kpiRow = el('div', 'grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4');
    kpiRow.appendChild(kpiCard('Total Hosts Seen', data.total_hosts || 0, 'ARP / NDP + historical', 'text-slate-900'));
    kpiRow.appendChild(kpiCard('Online / Reachable', data.online_hosts || 0, 'Active L2 neighbor entries', 'text-emerald-700'));
    kpiRow.appendChild(kpiCard('VLANs / Segments', data.total_vlans || 0, '802.1Q & native interfaces', 'text-sky-700'));
    kpiRow.appendChild(kpiCard('OUI Vendors', data.unique_vendors || 0, 'Detected hardware vendors', 'text-indigo-700'));
    container.appendChild(kpiRow);

    // Discovery Scanner Toolbar
    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex flex-wrap items-center gap-2');
    const searchInput = el('input', 'ngfw-input w-52');
    searchInput.placeholder = 'Search IP, MAC, Switch, VLAN...';
    searchInput.value = searchTerm;
    left.appendChild(searchInput);

    const subnetSel = el('select', 'ngfw-select');
    const subnets = data.local_subnets || [];
    if (subnets.length === 0) {
      const opt = el('option', '', 'Auto-detect local subnet');
      opt.value = '';
      subnetSel.appendChild(opt);
    } else {
      subnets.forEach((s) => {
        const opt = el('option', '', s);
        opt.value = s;
        subnetSel.appendChild(opt);
      });
    }
    const customCidr = el('input', 'ngfw-input w-40 font-mono');
    customCidr.placeholder = 'Optional CIDR (/24)';
    customCidr.value = subnets[0] || '';
    subnetSel.addEventListener('change', () => {
      customCidr.value = subnetSel.value;
    });

    const scanBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Auto-Discover Subnet');
    scanBtn.type = 'button';
    const scanIcon = el('i', 'fa-solid fa-radar');
    scanBtn.prepend(scanIcon);

    const csvBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Export CSV');
    csvBtn.type = 'button';

    const vlanModalBtn = el('button', 'ngfw-btn ngfw-btn-secondary', '+ Nova VLAN (CIDR)');
    vlanModalBtn.type = 'button';
    vlanModalBtn.addEventListener('click', () => {
      const backdrop = el('div', 'ngfw-modal-backdrop');
      const modal = el('div', 'ngfw-modal max-w-md');
      const mHdr = el('div', 'ngfw-card-header');
      mHdr.appendChild(el('div', 'ngfw-card-title', 'Criar VLAN Manual (Auto-Correlacionar Hosts)'));
      const cls = el('button', 'ngfw-btn ngfw-btn-secondary', 'Fechar');
      cls.type = 'button';
      cls.addEventListener('click', () => backdrop.remove());
      mHdr.appendChild(cls);
      modal.appendChild(mHdr);
      const mBody = el('form', 'ngfw-modal-body space-y-3 text-xs');
      const mkF = (lbl, ph, req, val) => {
        const d = el('div');
        d.appendChild(el('label', 'block text-[11px] font-bold text-slate-600 mb-1', lbl));
        const i = el('input', 'ngfw-input w-full');
        i.placeholder = ph || '';
        if (val) i.value = val;
        if (req) i.required = true;
        d.appendChild(i);
        mBody.appendChild(d);
        return i;
      };
      const vId = mkF('VLAN ID (1-4094) *', '10', true, '');
      vId.type = 'number';
      const vName = mkF('Nome da VLAN *', 'Corp-Workstations', true, '');
      const vCidr = mkF('Sub-rede CIDR para Auto-Correlacao *', '10.0.3.0/24', true, '');
      vCidr.classList.add('font-mono');
      const vParent = mkF('Interface Pai (ex: eth0)', 'eth0', true, 'eth0');
      const vDesc = mkF('Descricao', 'Opcional', false, '');
      const errMsg = el('div', 'text-red-600 font-semibold hidden');
      mBody.appendChild(errMsg);
      const submitBtn = el('button', 'ngfw-btn ngfw-btn-primary w-full justify-center', 'Criar & Correlacionar Hosts');
      submitBtn.type = 'submit';
      mBody.appendChild(submitBtn);
      mBody.addEventListener('submit', async (e) => {
        e.preventDefault();
        const r = await window.apiFetch('/api/network/vlans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            vlan_id: Number(vId.value),
            name: vName.value.trim(),
            parent_interface: vParent.value.trim() || 'eth0',
            subnet_cidr: vCidr.value.trim() || null,
            description: vDesc.value.trim() || null,
          }),
        });
        if (!r.ok) {
          const er = await r.json().catch(() => ({}));
          errMsg.textContent = er.error || `Erro HTTP ${r.status}`;
          errMsg.classList.remove('hidden');
          return;
        }
        backdrop.remove();
        renderHostsByVlanSection(container, true);
      });
      modal.appendChild(mBody);
      backdrop.appendChild(modal);
      document.body.appendChild(backdrop);
    });

    const swModalBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Netdisco Engine / Switches');
    swModalBtn.type = 'button';
    swModalBtn.addEventListener('click', async () => {
      const backdrop = el('div', 'ngfw-modal-backdrop');
      const modal = el('div', 'ngfw-modal');
      const mHdr = el('div', 'ngfw-card-header');
      mHdr.appendChild(el('div', 'ngfw-card-title', 'Netdisco L2/L3 Engine — Switches SNMP, LLDP/CDP, Macsuck & Arpnip'));
      const cls = el('button', 'ngfw-btn ngfw-btn-secondary', 'Fechar');
      cls.type = 'button';
      cls.addEventListener('click', () => backdrop.remove());
      mHdr.appendChild(cls);
      modal.appendChild(mHdr);
      const mBody = el('div', 'ngfw-modal-body space-y-4 text-xs');

      // Netdisco Server REST API (/16) Config & Sync Box
      const ndApiBox = el('form', 'grid grid-cols-1 sm:grid-cols-6 gap-2 items-end bg-indigo-50 p-3 rounded border border-indigo-200');
      const ndApiUrl = el('input', 'ngfw-input w-full font-mono sm:col-span-2'); ndApiUrl.placeholder = 'http://10.0.3.154:5001'; ndApiUrl.required = true;
      const ndApiSubnet = el('input', 'ngfw-input w-full font-mono'); ndApiSubnet.placeholder = '10.0.0.0/16'; ndApiSubnet.required = true;
      const ndApiUser = el('input', 'ngfw-input w-full'); ndApiUser.placeholder = 'User (opcional)';
      const ndApiPass = el('input', 'ngfw-input w-full'); ndApiPass.type = 'password'; ndApiPass.placeholder = 'Password (opcional)';
      const ndApiSyncBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Save & Sync /16'); ndApiSyncBtn.type = 'submit';
      [ndApiUrl, ndApiSubnet, ndApiUser, ndApiPass, ndApiSyncBtn].forEach((n) => ndApiBox.appendChild(n));
      const ndApiMsg = el('div', 'col-span-full text-[11px] font-medium text-indigo-900');
      ndApiBox.appendChild(ndApiMsg);
      mBody.appendChild(ndApiBox);

      window.apiFetch('/api/integrations/netdisco').then(async (r) => {
        if (!r.ok) return;
        const nc = await r.json().catch(() => ({}));
        ndApiUrl.value = nc.url || 'http://10.0.3.154:5001';
        ndApiSubnet.value = nc.default_subnet || '10.0.0.0/16';
        ndApiUser.value = nc.username || '';
        ndApiPass.value = nc.password || '';
        if (nc.last_summary) ndApiMsg.textContent = `Último sync Netdisco API: ${nc.last_summary} (${nc.last_synced || ''})`;
      });

      ndApiBox.addEventListener('submit', async (e) => {
        e.preventDefault();
        ndApiSyncBtn.disabled = true;
        ndApiMsg.textContent = `Salvando e sincronizando ${ndApiSubnet.value.trim()} via Netdisco REST API...`;
        const saveR = await window.apiFetch('/api/integrations/netdisco', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: ndApiUrl.value.trim(),
            default_subnet: ndApiSubnet.value.trim(),
            username: ndApiUser.value.trim(),
            password: ndApiPass.value,
            enabled: true,
          }),
        });
        if (!saveR.ok) {
          const er = await saveR.json().catch(() => ({}));
          ndApiMsg.textContent = er.error || `Erro HTTP ${saveR.status}`;
          ndApiSyncBtn.disabled = false;
          return;
        }
        const sr = await window.apiFetch('/api/integrations/netdisco/sync', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ subnet: ndApiSubnet.value.trim() }),
        });
        ndApiSyncBtn.disabled = false;
        const sd = await sr.json().catch(() => ({}));
        ndApiMsg.textContent = sr.ok ? (sd.summary || sd.result?.summary || 'Sincronizado via Netdisco API.') : (sd.error || `Erro HTTP ${sr.status}`);
        await loadSwitches();
        renderHostsByVlanSection(container, true);
      });

      // Netdisco Recursive Seed Discovery Box
      const ndForm = el('form', 'grid grid-cols-1 sm:grid-cols-5 gap-2 items-end bg-sky-50 p-3 rounded border border-sky-200');
      const ndSeed = el('input', 'ngfw-input w-full font-mono'); ndSeed.placeholder = 'Seed IP (ex: 10.0.0.1)'; ndSeed.required = true;
      const ndComm = el('input', 'ngfw-input w-full font-mono'); ndComm.value = 'public,nms'; ndComm.placeholder = 'public,nms';
      const ndDepth = el('input', 'ngfw-input w-full font-mono'); ndDepth.type = 'number'; ndDepth.min = '1'; ndDepth.max = '3'; ndDepth.value = '2';
      const ndRecWrap = el('label', 'flex items-center gap-1.5 font-semibold text-slate-700 cursor-pointer pb-1.5');
      const ndRec = document.createElement('input'); ndRec.type = 'checkbox'; ndRec.checked = true;
      ndRecWrap.appendChild(ndRec);
      ndRecWrap.appendChild(document.createTextNode('Recursivo LLDP/CDP'));
      const ndBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Discover Fabric'); ndBtn.type = 'submit';
      [ndSeed, ndComm, ndDepth, ndRecWrap, ndBtn].forEach((n) => ndForm.appendChild(n));
      const ndStatus = el('div', 'col-span-full text-[11px] font-medium text-sky-900 hidden');
      ndForm.appendChild(ndStatus);
      mBody.appendChild(ndForm);

      const swForm = el('form', 'grid grid-cols-1 sm:grid-cols-4 gap-2 items-end bg-slate-50 p-3 rounded border border-slate-200');
      const sName = el('input', 'ngfw-input w-full'); sName.placeholder = 'Core-Switch-01'; sName.required = true;
      const sIp = el('input', 'ngfw-input w-full font-mono'); sIp.placeholder = '10.0.0.22'; sIp.required = true;
      const sComm = el('input', 'ngfw-input w-full font-mono'); sComm.placeholder = 'public or nms'; sComm.value = 'public';
      const sAdd = el('button', 'ngfw-btn ngfw-btn-secondary justify-center', '+ Cadastrar Switch'); sAdd.type = 'submit';
      [sName, sIp, sComm, sAdd].forEach((n) => swForm.appendChild(n));
      mBody.appendChild(swForm);

      const swListDiv = el('div', 'space-y-2');
      mBody.appendChild(swListDiv);

      const loadSwitches = async () => {
        const sr = await window.apiFetch('/api/discovery/switches');
        const list = sr.ok ? await sr.json() : [];
        swListDiv.replaceChildren();
        if (!list.length) {
          swListDiv.appendChild(el('div', 'text-slate-400 text-center py-4', 'Nenhum switch SNMP cadastrado ainda. Use Seed IP acima (ex: 10.0.0.1 com public,nms).'));
          return;
        }
        list.forEach((sw) => {
          const row = el('div', 'flex flex-wrap items-center justify-between gap-2 p-2.5 border border-slate-200 rounded bg-white');
          const info = el('div');
          const hw = [sw.vendor, sw.model].filter(Boolean).join(' ');
          info.appendChild(el('div', 'font-bold text-slate-900', `${sw.name} (${sw.ip_address})${hw ? ' · ' + hw : ''}`));
          info.appendChild(el('div', 'text-[11px] text-slate-500', `Community: ${sw.community} · VLANs: ${sw.vlan_count} · MACs: ${sw.mac_count} · LLDP/CDP: ${sw.lldp_count || 0} · ARPs: ${sw.arp_count || 0} · ${sw.last_status || '-'}`));
          row.appendChild(info);
          const acts = el('div', 'flex gap-1.5');
          const pollB = el('button', 'ngfw-btn ngfw-btn-secondary', 'Poll Agora');
          pollB.type = 'button';
          pollB.addEventListener('click', async () => {
            pollB.disabled = true;
            await window.apiFetch(`/api/discovery/switches/${sw.id}/poll`, { method: 'POST' });
            pollB.disabled = false;
            await loadSwitches();
            renderHostsByVlanSection(container, true);
          });
          const delB = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover');
          delB.type = 'button';
          delB.addEventListener('click', async () => {
            await window.apiFetch(`/api/discovery/switches/${sw.id}`, { method: 'DELETE' });
            await loadSwitches();
          });
          acts.appendChild(pollB);
          acts.appendChild(delB);
          row.appendChild(acts);
          swListDiv.appendChild(row);
        });
      };

      ndForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        ndBtn.disabled = true;
        ndStatus.classList.remove('hidden');
        ndStatus.textContent = `Executando Netdisco Discover/Macsuck/Neighbors/Arpnip a partir de ${ndSeed.value.trim()}...`;
        const r = await window.apiFetch('/api/discovery/netdisco-discover', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            seed_ip: ndSeed.value.trim(),
            communities: ndComm.value.trim() || 'public,nms',
            recursive: ndRec.checked,
            max_depth: Number(ndDepth.value) || 2,
          }),
        });
        ndBtn.disabled = false;
        const d = await r.json().catch(() => ({}));
        ndStatus.textContent = r.ok ? `Concluido: ${d.devices_polled || 0} equipamento(s) analisado(s).` : (d.error || `Erro HTTP ${r.status}`);
        await loadSwitches();
        renderHostsByVlanSection(container, true);
      });

      swForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        await window.apiFetch('/api/discovery/switches', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: sName.value.trim(), ip_address: sIp.value.trim(), community: sComm.value.trim() || 'public' }),
        });
        sName.value = '';
        sIp.value = '';
        await loadSwitches();
      });

      await loadSwitches();
      modal.appendChild(mBody);
      backdrop.appendChild(modal);
      document.body.appendChild(backdrop);
    });

    const msgSpan = el('span', 'text-xs text-slate-600');

    const ndQuickBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Sync Netdisco (/16)');
    ndQuickBtn.type = 'button';
    ndQuickBtn.addEventListener('click', async () => {
      ndQuickBtn.disabled = true;
      msgSpan.textContent = 'Sincronizando inventário /16, switches, MACs e LLDP com Netdisco API...';
      const sr = await window.apiFetch('/api/integrations/netdisco/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      ndQuickBtn.disabled = false;
      const sd = await sr.json().catch(() => ({}));
      if (sr.ok) {
        msgSpan.textContent = sd.summary || sd.result?.summary || 'Netdisco /16 sincronizado.';
        renderHostsByVlanSection(container, true);
      } else {
        msgSpan.textContent = sd.error || `Netdisco sync failed (HTTP ${sr.status})`;
      }
    });

    left.appendChild(subnetSel);
    left.appendChild(customCidr);
    left.appendChild(scanBtn);
    left.appendChild(vlanModalBtn);
    left.appendChild(swModalBtn);
    left.appendChild(ndQuickBtn);
    left.appendChild(csvBtn);
    toolbar.appendChild(left);
    toolbar.appendChild(msgSpan);
    container.appendChild(toolbar);

    // VLAN Filter Pills + Role Quick Chips
    const pillsBar = el('div', 'flex flex-wrap gap-2 mb-2');
    container.appendChild(pillsBar);
    const roleBar = el('div', 'flex flex-wrap items-center gap-1.5 mb-3 text-xs');
    container.appendChild(roleBar);

    const tableCard = el('div', 'ngfw-card');
    const cardHdr = el('div', 'ngfw-card-header');
    const cardTitle = el('div', 'ngfw-card-title', 'Discovered Hosts by VLAN');
    cardHdr.appendChild(cardTitle);
    const cardBody = el('div', 'ngfw-card-body');
    tableCard.appendChild(cardHdr);
    tableCard.appendChild(cardBody);
    container.appendChild(tableCard);

    const renderFiltered = () => {
      pillsBar.replaceChildren();
      const makePill = (key, label, count) => {
        const active = activeVlanKey === key;
        const b = el('button', `ngfw-vlan-pill ${active ? 'active' : ''}`);
        b.type = 'button';
        b.textContent = `${label} (${count})`;
        b.addEventListener('click', () => {
          activeVlanKey = key;
          activeVlanFilterState = key;
          activeHostPageState = 1;
          renderFiltered();
        });
        return b;
      };
      pillsBar.appendChild(makePill('ALL', 'All VLANs', data.total_hosts || 0));
      (data.vlan_groups || []).forEach((g) => {
        const k = `${g.vlan_id}:${g.interface_name}`;
        const lbl = g.vlan_id === 0 ? `Native (${g.interface_name})` : `VLAN ${g.vlan_id} (${g.vlan_name || g.interface_name})`;
        pillsBar.appendChild(makePill(k, lbl, g.total_hosts));
      });

      roleBar.replaceChildren();
      roleBar.appendChild(el('span', 'text-[11px] font-semibold text-slate-500 mr-1', 'Filtro Rápido:'));
      [
        ['ALL', 'Todos'],
        ['ONLINE', 'Online / Netdisco'],
        ['GATEWAYS', 'Gateways'],
        ['SWITCHES', 'Switches'],
        ['HOSTS', 'Estações / Servidores'],
      ].forEach(([rk, rlbl]) => {
        const b = el('button', `ngfw-vlan-pill ${roleFilter === rk ? 'active' : ''}`);
        b.type = 'button';
        b.textContent = rlbl;
        b.addEventListener('click', () => {
          roleFilter = rk;
          activeHostRoleFilterState = rk;
          activeHostPageState = 1;
          renderFiltered();
        });
        roleBar.appendChild(b);
      });

      const q = searchTerm.trim().toLowerCase();
      const flatHosts = [];
      (data.vlan_groups || []).forEach((g) => {
        const k = `${g.vlan_id}:${g.interface_name}`;
        if (activeVlanKey !== 'ALL' && activeVlanKey !== k) return;
        (g.hosts || []).forEach((h) => {
          if (roleFilter === 'ONLINE' && String(h.state || '').toUpperCase() === 'OFFLINE') return;
          if (roleFilter === 'GATEWAYS' && !h.is_gateway && !String(h.device_type || '').toLowerCase().includes('gateway')) return;
          if (roleFilter === 'SWITCHES' && !String(h.device_type || '').toLowerCase().includes('switch')) return;
          if (roleFilter === 'HOSTS' && (h.is_gateway || String(h.device_type || '').toLowerCase().includes('switch'))) return;
          if (q) {
            const hay = `${h.ip_address} ${h.hostname || ''} ${h.snmp_sysname || ''} ${h.mac_address} ${h.vendor} ${h.device_type} ${h.vlan_name} ${h.subnet || ''} ${h.interface_name} ${h.state} ${h.switch_name || ''} ${h.switch_port || ''}`.toLowerCase();
            if (!hay.includes(q)) return;
          }
          flatHosts.push(h);
        });
      });

      const totalFiltered = flatHosts.length;
      const pageSize = activeHostPageSizeState;
      const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
      if (activeHostPageState > totalPages) activeHostPageState = totalPages;
      const startIdx = (activeHostPageState - 1) * pageSize;
      const pageHosts = flatHosts.slice(startIdx, startIdx + pageSize);

      cardTitle.textContent = `Discovered Hosts (${totalFiltered})`;
      cardBody.replaceChildren(
        simpleTable(
          [
            {
              key: 'state',
              label: 'State',
              render: (r) => {
                const st = String(r.state || '').toUpperCase();
                if (st.includes('REACHABLE') || st.includes('PERMANENT')) return badge(st, 'green');
                if (st.includes('STALE') || st.includes('DELAY')) return badge(st, 'amber');
                if (st === 'OFFLINE') return badge('OFFLINE', 'slate');
                return badge(st, 'blue');
              },
            },
            {
              key: 'ip_address',
              label: 'IP / Hostname',
              render: (r) => {
                const wrap = el('div', 'space-y-0.5');
                const top = el('div', 'flex items-center gap-1.5 font-mono font-semibold text-slate-800');
                top.appendChild(document.createTextNode(r.ip_address));
                if (r.is_gateway) top.appendChild(badge('GW', 'blue'));
                wrap.appendChild(top);
                const sub = r.snmp_sysname || r.hostname || '';
                if (sub) wrap.appendChild(el('div', 'text-[11px] text-slate-500 font-sans truncate max-w-[180px]', sub));
                return wrap;
              },
            },
            {
              key: 'mac_address',
              label: 'MAC Address',
              render: (r) => {
                const wrap = el('div', 'space-y-0.5');
                wrap.appendChild(el('span', 'font-mono text-xs', r.mac_address));
                if (r.mac_changed && r.previous_mac) {
                  wrap.appendChild(el('div', '', badge(`MAC Changed (${r.previous_mac})`, 'amber')));
                }
                return wrap;
              },
            },
            { key: 'vendor', label: 'OUI Vendor' },
            { key: 'device_type', label: 'Role / Type' },
            {
              key: 'open_ports',
              label: 'Open Ports',
              render: (r) => {
                const ports = r.open_ports || [];
                if (ports.length === 0) return el('span', 'text-xs text-slate-400', '-');
                const box = el('div', 'flex flex-wrap gap-1 max-w-[200px]');
                ports.slice(0, 6).forEach((p) => {
                  const pill = el('span', 'ngfw-port-pill', `${p.port}/${p.service || 'tcp'}`);
                  if (p.banner) pill.title = p.banner;
                  box.appendChild(pill);
                });
                if (ports.length > 6) box.appendChild(el('span', 'text-[10px] text-slate-500', `+${ports.length - 6}`));
                return box;
              },
            },
            {
              key: 'vlan_id',
              label: 'VLAN / Switch & Origem',
              render: (r) => {
                const box = el('div', 'space-y-1');
                const vLbl = r.vlan_id === 0 ? `Native (${r.interface_name})` : `VLAN ${r.vlan_id} (${r.vlan_name || r.interface_name})`;
                const srcMap = {
                  snmp_switch: ['SNMP Switch', 'green'],
                  netdisco: ['Netdisco /16', 'blue'],
                  kernel_8021q: ['802.1Q Kernel', 'blue'],
                  manual_subnet: ['Manual CIDR', 'amber'],
                  native: ['Native L2', 'slate'],
                };
                const srcInfo = srcMap[r.vlan_source] || ['L2', 'slate'];
                const row = el('div', 'flex flex-wrap items-center gap-1');
                row.appendChild(badge(vLbl, r.vlan_id > 0 ? 'blue' : 'slate'));
                row.appendChild(badge(srcInfo[0], srcInfo[1]));
                box.appendChild(row);
                if (r.switch_name || r.switch_port) {
                  box.appendChild(el('div', 'text-[10.5px] font-mono text-indigo-700', `Switch: ${r.switch_name || '-'} · Port ${r.switch_port || '-'}`));
                }
                return box;
              },
            },
            { key: 'active_sessions', label: 'Sessions' },
            { key: 'last_seen', label: 'Last Seen', render: (r) => el('span', 'text-xs text-slate-500', r.last_seen) },
            {
              key: 'actions',
              label: 'Quick Actions',
              render: (r) => {
                const box = el('div', 'flex flex-wrap items-center gap-1');
                const portsBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Ports');
                portsBtn.type = 'button';
                portsBtn.addEventListener('click', async () => {
                  portsBtn.disabled = true;
                  msgSpan.textContent = `Scanning open TCP ports on ${r.ip_address}...`;
                  const pr = await window.apiFetch('/api/discovery/port-scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: r.ip_address }),
                  });
                  portsBtn.disabled = false;
                  if (pr.ok) {
                    const pd = await pr.json();
                    msgSpan.textContent = `${r.ip_address}: ${pd.open_count} open port(s) found in ${pd.duration_ms}ms.`;
                    renderHostsByVlanSection(container);
                  } else {
                    const e = await pr.json().catch(() => ({}));
                    msgSpan.textContent = e.error || 'Port scan failed';
                  }
                });

                const snmpBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'SNMP');
                snmpBtn.type = 'button';
                snmpBtn.addEventListener('click', async () => {
                  snmpBtn.disabled = true;
                  msgSpan.textContent = `Querying SNMPv2c on ${r.ip_address}...`;
                  const sr = await window.apiFetch('/api/discovery/snmp-query', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: r.ip_address, community: 'public' }),
                  });
                  snmpBtn.disabled = false;
                  const sd = await sr.json().catch(() => ({}));
                  if (sr.ok && sd.reachable) {
                    msgSpan.textContent = `SNMP ${r.ip_address}: ${sd.sys_name || 'OK'} (${sd.sys_descr || ''})`;
                    renderHostsByVlanSection(container);
                  } else {
                    msgSpan.textContent = `SNMP ${r.ip_address}: ${sd.message || 'Unreachable'}`;
                  }
                });

                const aliasBtn = el('button', 'ngfw-btn ngfw-btn-secondary', '+ Alias');
                aliasBtn.type = 'button';
                aliasBtn.addEventListener('click', async () => {
                  const name = `Host_${r.ip_address.replace(/[^a-zA-Z0-9]/g, '_')}`;
                  const ar = await window.apiFetch('/api/firewall/address-objects', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      name,
                      address_type: 'host',
                      value: r.ip_address,
                      comment: `${r.vendor} (${r.mac_address}) on VLAN ${r.vlan_id}`,
                    }),
                  });
                  msgSpan.textContent = ar.ok ? `Alias '${name}' created.` : 'Alias already exists or invalid.';
                });

                const blockBtn = el('button', 'ngfw-btn ngfw-btn-danger', 'Block');
                blockBtn.type = 'button';
                blockBtn.addEventListener('click', async () => {
                  if (!window.confirm(`Create DROP rule blocking source ${r.ip_address}?`)) return;
                  const rr = await window.apiFetch('/api/rules', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      name: `Block_${r.ip_address}`,
                      action: 'Drop',
                      protocol: 'Any',
                      source_ip: r.ip_address,
                      destination_ip: null,
                      source_port: null,
                      destination_port: null,
                      direction: 'Inbound',
                    }),
                  });
                  msgSpan.textContent = rr.ok ? `Drop rule added for ${r.ip_address}.` : 'Failed to create rule.';
                });

                box.appendChild(portsBtn);
                box.appendChild(snmpBtn);
                box.appendChild(aliasBtn);
                box.appendChild(blockBtn);
                return box;
              },
            },
          ],
          pageHosts,
          'No hosts discovered in this VLAN yet. Run Auto-Discover Subnet or Sync Netdisco (/16).'
        )
      );

      if (totalFiltered > 0) {
        const pgBar = el('div', 'flex flex-wrap items-center justify-between gap-2 pt-3 mt-3 border-t border-slate-200 text-xs text-slate-600');
        pgBar.appendChild(el('span', 'tabular-nums', `Exibindo ${startIdx + 1}–${Math.min(startIdx + pageSize, totalFiltered)} de ${totalFiltered} hosts`));
        const pgCtrls = el('div', 'flex items-center gap-2');
        const sizeSel = el('select', 'ngfw-select');
        [50, 100, 250].forEach((sz) => {
          const opt = el('option', '', `${sz} / pág`);
          opt.value = String(sz);
          if (sz === pageSize) opt.selected = true;
          sizeSel.appendChild(opt);
        });
        sizeSel.addEventListener('change', () => {
          activeHostPageSizeState = Number(sizeSel.value) || 100;
          activeHostPageState = 1;
          renderFiltered();
        });
        const prevBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Anterior');
        prevBtn.type = 'button';
        prevBtn.disabled = activeHostPageState <= 1;
        prevBtn.addEventListener('click', () => {
          activeHostPageState = Math.max(1, activeHostPageState - 1);
          renderFiltered();
        });
        const pageInfo = el('span', 'font-mono px-2', `${activeHostPageState} / ${totalPages}`);
        const nextBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Próxima');
        nextBtn.type = 'button';
        nextBtn.disabled = activeHostPageState >= totalPages;
        nextBtn.addEventListener('click', () => {
          activeHostPageState = Math.min(totalPages, activeHostPageState + 1);
          renderFiltered();
        });
        pgCtrls.appendChild(sizeSel);
        pgCtrls.appendChild(prevBtn);
        pgCtrls.appendChild(pageInfo);
        pgCtrls.appendChild(nextBtn);
        pgBar.appendChild(pgCtrls);
        cardBody.appendChild(pgBar);
      }
    };

    scanBtn.addEventListener('click', async () => {
      scanBtn.disabled = true;
      msgSpan.textContent = 'Scanning local subnet (ARP/TCP probe)...';
      const sr = await window.apiFetch('/api/discovery/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cidr: customCidr.value.trim() || null }),
      });
      scanBtn.disabled = false;
      if (sr.ok) {
        const d = await sr.json();
        msgSpan.textContent = `Scanned ${d.scanned_cidr} (${d.probed_hosts} probes) — refreshed live hosts.`;
        renderHostsByVlanSection(container);
      } else {
        const err = await sr.json().catch(() => ({}));
        msgSpan.textContent = err.error || `Scan failed (HTTP ${sr.status})`;
      }
    });

    searchInput.addEventListener('input', () => {
      searchTerm = searchInput.value;
      activeHostSearchState = searchTerm;
      activeHostPageState = 1;
      renderFiltered();
    });

    csvBtn.addEventListener('click', () => {
      const rows = [['IP', 'MAC', 'Vendor', 'Type', 'VLAN', 'Source', 'Switch', 'SwitchPort', 'Interface', 'Subnet', 'State', 'LastSeen']];
      (data.vlan_groups || []).forEach((g) => {
        (g.hosts || []).forEach((h) => {
          const esc = (v) => `"${String(v ?? '').replace(/^[=+\-@]/, "'$&").replace(/"/g, '""')}"`;
          rows.push([h.ip_address, h.mac_address, h.vendor, h.device_type, h.vlan_id, h.vlan_source, h.switch_name, h.switch_port, h.interface_name, h.subnet, h.state, h.last_seen].map(esc));
        });
      });
      const blob = new Blob([rows.map((r) => r.join(',')).join('\n')], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'open-ngfw-hosts-by-vlan.csv';
      a.click();
      URL.revokeObjectURL(url);
    });

    renderFiltered();
    if (!preserveState && window.ngfwRegisterAutoRefresh) {
      window.ngfwRegisterAutoRefresh(() => {
        if (document.body.contains(cardBody)) return renderHostsByVlanSection(container, true);
      }, 10000);
    }
  }

  // --------------------------------------------------------------------------
  // 2. LLDP & Interactive SVG Auto-Topology
  // --------------------------------------------------------------------------
  function buildSvgTopology(nodes, links, onSelectNode) {
    const svgNs = 'http://www.w3.org/2000/svg';
    const safeNodes = Array.isArray(nodes) ? nodes : [];
    const safeLinks = Array.isArray(links) ? links : [];
    const wrap = el('div', 'space-y-2');

    if (!safeNodes.length) {
      wrap.appendChild(el('div', 'text-xs text-slate-500 p-4', 'No topology nodes discovered yet. Run Sync LLDP & Auto-Topology.'));
      return wrap;
    }

    const nodeW = 210;
    const nodeH = 46;
    const rowGap = 14;
    const colGap = 18;
    const padX = 20;
    const headerH = 36;
    const rowsPerCol = 10;

    const validIds = new Set(safeNodes.map((n) => n.id));
    const validLinks = safeLinks.filter((l) => l && validIds.has(l.source) && validIds.has(l.target));
    const degree = {};
    validLinks.forEach((l) => {
      degree[l.source] = (degree[l.source] || 0) + 1;
      degree[l.target] = (degree[l.target] || 0) + 1;
    });

    const colColors = {
      gateway: { stroke: '#0284c7', fill: '#e0f2fe', text: '#0369a1' },
      firewall: { stroke: '#16a34a', fill: '#dcfce7', text: '#166534' },
      interface: { stroke: '#4f46e5', fill: '#eef2ff', text: '#3730a3' },
      vlan: { stroke: '#4f46e5', fill: '#eef2ff', text: '#3730a3' },
      lldp_neighbor: { stroke: '#d97706', fill: '#fef3c7', text: '#92400e' },
      host_group: { stroke: '#0f766e', fill: '#ccfbf1', text: '#115e59' },
    };
    const tierDefs = [
      { key: 'gateway', title: 'Gateways', match: (n) => n.node_type === 'gateway' },
      { key: 'firewall', title: 'NGFW Core', match: (n) => n.node_type === 'firewall' },
      { key: 'interface', title: 'Interfaces / VLANs', match: (n) => n.node_type === 'interface' || n.node_type === 'vlan' },
      { key: 'host_group', title: 'Host Groups', match: (n) => n.node_type === 'host_group' },
      { key: 'lldp_neighbor', title: 'LLDP / Switches', match: (n) => n.node_type === 'lldp_neighbor' },
    ];

    const columns = [];
    const claimed = new Set();
    const addTierColumns = (key, title, items) => {
      if (!items.length) return;
      const parts = Math.ceil(items.length / rowsPerCol);
      for (let p = 0; p < parts; p += 1) {
        columns.push({
          key,
          color: colColors[key] || colColors.interface,
          title: parts > 1 ? `${title} (${p + 1}/${parts})` : title,
          items: items.slice(p * rowsPerCol, (p + 1) * rowsPerCol),
        });
      }
    };

    tierDefs.forEach((td) => {
      const items = safeNodes.filter((n) => !claimed.has(n.id) && td.match(n));
      items.forEach((n) => claimed.add(n.id));
      if (td.key === 'lldp_neighbor') {
        items.sort((a, b) => (degree[b.id] || 0) - (degree[a.id] || 0) || String(a.label || '').localeCompare(String(b.label || '')));
      }
      addTierColumns(td.key, td.title, items);
    });
    const leftovers = safeNodes.filter((n) => !claimed.has(n.id));
    leftovers.forEach((n) => claimed.add(n.id));
    addTierColumns('interface', 'Other Nodes', leftovers);

    const maxRows = Math.max(1, ...columns.map((c) => c.items.length));
    const bandCols = Math.min(Math.max(1, columns.length), 12);
    const bands = Math.max(1, Math.ceil(columns.length / bandCols));
    const blockH = headerH + maxRows * (nodeH + rowGap);
    const bandGap = 22;
    const width = padX * 2 + bandCols * nodeW + Math.max(0, bandCols - 1) * colGap;
    const height = 10 + bands * blockH + Math.max(0, bands - 1) * bandGap + 10;

    // Toolbar: zoom / fit controls + summary
    const toolbar = el('div', 'flex flex-wrap items-center justify-between gap-2 text-xs');
    const summary = el('div', 'flex flex-wrap items-center gap-2');
    summary.appendChild(badge(`${safeNodes.length} nodes`, 'blue'));
    summary.appendChild(badge(`${validLinks.length} links`, 'slate'));
    summary.appendChild(el('span', 'text-slate-500', 'Scroll to explore · click a node to inspect'));
    toolbar.appendChild(summary);

    const zoomBox = el('div', 'flex items-center gap-1');
    const zoomOutBtn = el('button', 'ngfw-btn ngfw-btn-secondary', '−');
    const zoomLabel = el('span', 'text-[11px] font-semibold text-slate-600 tabular-nums px-1', '100%');
    const zoomInBtn = el('button', 'ngfw-btn ngfw-btn-secondary', '+');
    const fitBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Fit');
    [zoomOutBtn, zoomLabel, zoomInBtn, fitBtn].forEach((n) => zoomBox.appendChild(n));
    toolbar.appendChild(zoomBox);

    const viewport = el('div', 'bg-slate-50 rounded border border-slate-200');
    viewport.style.overflow = 'auto';
    viewport.style.maxHeight = '70vh';
    viewport.style.position = 'relative';

    const svg = document.createElementNS(svgNs, 'svg');
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.style.display = 'block';
    svg.style.background = '#f8fafc';
    svg.style.cursor = 'grab';
    svg.style.userSelect = 'none';

    let scale = 1;
    const setScale = (next, minScale) => {
      const floor = minScale === undefined ? 0.3 : minScale;
      scale = Math.max(floor, Math.min(1.8, next));
      svg.style.width = `${Math.round(width * scale)}px`;
      svg.style.height = `${Math.round(height * scale)}px`;
      zoomLabel.textContent = `${Math.round(scale * 100)}%`;
    };

    const pos = {};
    const colX = (ci) => padX + ci * (nodeW + colGap);

    columns.forEach((col, ci) => {
      const band = Math.floor(ci / bandCols);
      const colInBand = ci % bandCols;
      const x = colX(colInBand);
      const bandTop = 10 + band * (blockH + bandGap);
      if (colInBand > 0 && columns[ci - 1].key !== col.key) {
        const sep = document.createElementNS(svgNs, 'line');
        sep.setAttribute('x1', String(x - colGap / 2));
        sep.setAttribute('y1', String(bandTop + 4));
        sep.setAttribute('x2', String(x - colGap / 2));
        sep.setAttribute('y2', String(bandTop + blockH - 4));
        sep.setAttribute('stroke', '#e2e8f0');
        sep.setAttribute('stroke-width', '1');
        svg.appendChild(sep);
      }
      const hdr = document.createElementNS(svgNs, 'text');
      hdr.setAttribute('x', String(x + nodeW / 2));
      hdr.setAttribute('y', String(bandTop + 22));
      hdr.setAttribute('text-anchor', 'middle');
      hdr.setAttribute('font-size', '11');
      hdr.setAttribute('font-weight', '700');
      hdr.setAttribute('fill', '#64748b');
      hdr.textContent = col.title;
      svg.appendChild(hdr);

      col.items.forEach((n, idx) => {
        const y = bandTop + headerH + idx * (nodeH + rowGap);
        pos[n.id] = { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, right: x + nodeW, left: x };
      });
    });

    // Draw edges first
    validLinks.forEach((lnk) => {
      const a = pos[lnk.source];
      const b = pos[lnk.target];
      if (!a || !b || lnk.source === lnk.target) return;
      const path = document.createElementNS(svgNs, 'path');
      if (Math.abs(a.x - b.x) < 1) {
        const bend = 22 + Math.min(48, Math.abs(b.cy - a.cy) * 0.08);
        path.setAttribute('d', `M ${a.right} ${a.cy} C ${a.right + bend} ${a.cy}, ${b.right + bend} ${b.cy}, ${b.right} ${b.cy}`);
      } else if (a.cx <= b.cx) {
        const midX = a.right + (b.left - a.right) * 0.5;
        path.setAttribute('d', `M ${a.right} ${a.cy} C ${midX} ${a.cy}, ${midX} ${b.cy}, ${b.left} ${b.cy}`);
      } else {
        const midX = a.left + (b.right - a.left) * 0.5;
        path.setAttribute('d', `M ${a.left} ${a.cy} C ${midX} ${a.cy}, ${midX} ${b.cy}, ${b.right} ${b.cy}`);
      }
      path.setAttribute('fill', 'none');
      path.setAttribute('stroke', lnk.label && String(lnk.label).startsWith('LLDP') ? '#f59e0b' : '#94a3b8');
      path.setAttribute('stroke-width', '1.2');
      path.setAttribute('stroke-opacity', lnk.label && String(lnk.label).startsWith('LLDP') ? '0.45' : '0.75');
      if (lnk.label) {
        const title = document.createElementNS(svgNs, 'title');
        title.textContent = String(lnk.label);
        path.appendChild(title);
      }
      svg.appendChild(path);
    });

    // Draw nodes
    safeNodes.forEach((n) => {
      const p = pos[n.id];
      if (!p) return;
      const c = colColors[n.node_type] || colColors.interface;
      const g = document.createElementNS(svgNs, 'g');
      g.style.cursor = 'pointer';

      const rect = document.createElementNS(svgNs, 'rect');
      rect.setAttribute('x', String(p.x));
      rect.setAttribute('y', String(p.y));
      rect.setAttribute('width', String(nodeW));
      rect.setAttribute('height', String(nodeH));
      rect.setAttribute('rx', '6');
      rect.setAttribute('fill', c.fill);
      rect.setAttribute('stroke', c.stroke);
      rect.setAttribute('stroke-width', '1.5');
      g.appendChild(rect);

      const labelText = String(n.label || '');
      const metaText = String(n.meta || n.node_type || '');
      const t1 = document.createElementNS(svgNs, 'text');
      t1.setAttribute('x', String(p.x + 10));
      t1.setAttribute('y', String(p.y + 19));
      t1.setAttribute('font-size', '11.5');
      t1.setAttribute('font-weight', '700');
      t1.setAttribute('fill', c.text);
      t1.textContent = labelText.length > 30 ? `${labelText.slice(0, 29)}…` : labelText;
      g.appendChild(t1);

      const t2 = document.createElementNS(svgNs, 'text');
      t2.setAttribute('x', String(p.x + 10));
      t2.setAttribute('y', String(p.y + 35));
      t2.setAttribute('font-size', '10');
      t2.setAttribute('fill', '#475569');
      t2.textContent = metaText.length > 33 ? `${metaText.slice(0, 32)}…` : metaText;
      g.appendChild(t2);

      const title = document.createElementNS(svgNs, 'title');
      title.textContent = `${labelText}${metaText ? ` · ${metaText}` : ''}`;
      g.appendChild(title);

      g.addEventListener('mouseenter', () => rect.setAttribute('stroke-width', '2.5'));
      g.addEventListener('mouseleave', () => rect.setAttribute('stroke-width', '1.5'));
      g.addEventListener('click', () => onSelectNode(n));
      svg.appendChild(g);
    });

    // Drag-to-pan on the canvas background
    let pan = null;
    svg.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target && e.target.closest && e.target.closest('g')) return;
      pan = { x: e.clientX, y: e.clientY, left: viewport.scrollLeft, top: viewport.scrollTop };
      svg.style.cursor = 'grabbing';
      if (svg.setPointerCapture) svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener('pointermove', (e) => {
      if (!pan) return;
      viewport.scrollLeft = pan.left - (e.clientX - pan.x);
      viewport.scrollTop = pan.top - (e.clientY - pan.y);
    });
    const stopPan = () => {
      pan = null;
      svg.style.cursor = 'grab';
    };
    svg.addEventListener('pointerup', stopPan);
    svg.addEventListener('pointercancel', stopPan);

    zoomOutBtn.type = 'button';
    zoomInBtn.type = 'button';
    fitBtn.type = 'button';
    zoomOutBtn.addEventListener('click', () => setScale(scale - 0.15));
    zoomInBtn.addEventListener('click', () => setScale(scale + 0.15));
    fitBtn.addEventListener('click', () => {
      const availableW = Math.max(320, viewport.clientWidth - 8);
      const availableH = Math.max(240, viewport.clientHeight - 8);
      setScale(Math.min(1, availableW / width, availableH / height), 0.05);
    });

    setScale(1);
    viewport.appendChild(svg);
    wrap.appendChild(toolbar);
    wrap.appendChild(viewport);
    return wrap;
  }

  async function renderLldpTopologySection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'LLDP Neighbors & Topology');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Collecting LLDP/CDP frames & auto-topology graph...'));

    const topoRes = await window.apiFetch('/api/security/topology');
    if (topoRes.status === 401) return authNotice(container, 'LLDP Neighbors & Topology');
    const topo = topoRes.ok ? await topoRes.json() : { rich_nodes: [], rich_links: [], lldp: { daemon_running: false, neighbors: [] } };
    const lldp = topo.lldp || { daemon_running: false, neighbors: [], socket_path: '/run/lldpd/lldpd.socket' };

    container.replaceChildren();

    // Status Banner + Sync Button
    const banner = el('div', `ngfw-toolbar ${lldp.daemon_running ? '' : 'border-amber-300 bg-amber-50'}`);
    const infoLeft = el('div', 'flex flex-wrap items-center gap-2 text-xs');
    infoLeft.appendChild(badge(lldp.daemon_running ? 'LLDPD ACTIVE' : 'LLDPD INACTIVE', lldp.daemon_running ? 'green' : 'amber'));
    infoLeft.appendChild(el('span', 'text-slate-700', lldp.message || `Socket ${lldp.socket_path} · ${lldp.neighbor_count || 0} neighbor(s)`));
    const syncLldpBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Sync LLDP & Auto-Topology');
    syncLldpBtn.type = 'button';
    syncLldpBtn.addEventListener('click', async () => {
      syncLldpBtn.disabled = true;
      await Promise.all([
        window.apiFetch('/api/discovery/modules/lldp/sync', { method: 'POST' }),
        window.apiFetch('/api/discovery/modules/auto_topology/sync', { method: 'POST' }),
      ]);
      renderLldpTopologySection(container);
    });
    banner.appendChild(infoLeft);
    banner.appendChild(syncLldpBtn);
    container.appendChild(banner);

    // Local Chassis Card (when lldpd is active)
    if (lldp.local_chassis && lldp.local_chassis['local-chassis']) {
      const chCard = el('div', 'ngfw-card mb-4');
      const chHdr = el('div', 'ngfw-card-header');
      chHdr.appendChild(el('div', 'ngfw-card-title', 'Local LLDP Chassis Advertisement'));
      chCard.appendChild(chHdr);
      const chBody = el('div', 'ngfw-card-body grid grid-cols-1 md:grid-cols-4 gap-3 text-xs');
      const chObj = lldp.local_chassis['local-chassis'].chassis || {};
      const sysName = Object.keys(chObj)[0] || '-';
      const detail = chObj[sysName] || {};
      chBody.appendChild(kpiCard('Advertised SysName', sysName, 'IEEE 802.1AB Local Chassis', 'text-emerald-700 text-base'));
      chBody.appendChild(kpiCard('Chassis ID', (detail.id && detail.id.value) || '-', (detail.id && detail.id.type) || 'mac', 'text-slate-800 text-base font-mono'));
      const mgmt = Array.isArray(detail['mgmt-ip']) ? detail['mgmt-ip'].join(', ') : (detail['mgmt-ip'] || '-');
      chBody.appendChild(kpiCard('Management IP', mgmt, 'LLDP Mgmt TLV', 'text-sky-700 text-base font-mono'));
      chBody.appendChild(kpiCard('System Descr', (detail.descr || 'Open-NGFW').slice(0, 42), 'Advertised Platform', 'text-slate-700 text-sm'));
      chCard.appendChild(chBody);
      container.appendChild(chCard);
    }

    // Interactive SVG Auto-Topology + Node Inspector
    const topoCard = el('div', 'ngfw-card mb-4');
    const topoHdr = el('div', 'ngfw-card-header');
    topoHdr.appendChild(el('div', 'ngfw-card-title', 'Interactive L2/L3 Auto-Topology Map (click any node to inspect)'));
    topoCard.appendChild(topoHdr);

    const topoBody = el('div', 'ngfw-card-body grid grid-cols-1 lg:grid-cols-12 gap-3');
    const svgWrap = el('div', 'lg:col-span-9 min-w-0');
    const inspector = el('div', 'lg:col-span-3 border border-slate-200 rounded p-3 bg-slate-50 text-xs space-y-2');
    inspector.appendChild(el('div', 'font-bold text-slate-800', 'Node Inspector'));
    inspector.appendChild(el('p', 'text-slate-500', 'Click any Gateway, NGFW, Interface/VLAN, LLDP or Host Group node in the topology diagram.'));

    const showNodeDetails = (node) => {
      inspector.replaceChildren();
      inspector.appendChild(el('div', 'font-bold text-slate-900', node.label));
      inspector.appendChild(badge(node.node_type, 'blue'));
      if (node.meta) inspector.appendChild(el('div', 'text-slate-600 font-mono break-all pt-1', node.meta));
      if (Array.isArray(node.hosts_detail) && node.hosts_detail.length > 0) {
        inspector.appendChild(el('div', 'font-semibold text-slate-700 pt-2 border-t border-slate-200', `Sample Hosts (${node.hosts_detail.length})`));
        const list = el('div', 'space-y-1 max-h-56 overflow-y-auto');
        node.hosts_detail.forEach((h) => {
          const item = el('div', 'p-1.5 bg-white rounded border border-slate-200 font-mono text-[11px]');
          item.appendChild(el('div', 'font-semibold text-slate-800', `${h.ip}${h.is_gateway ? ' (GW)' : ''}`));
          item.appendChild(el('div', 'text-slate-500 font-sans truncate', `${h.vendor} · ${h.state}`));
          list.appendChild(item);
        });
        inspector.appendChild(list);
      }
    };

    svgWrap.appendChild(buildSvgTopology(topo.rich_nodes || [], topo.rich_links || [], showNodeDetails));
    topoBody.appendChild(svgWrap);
    topoBody.appendChild(inspector);
    topoCard.appendChild(topoBody);
    container.appendChild(topoCard);

    // LLDP Neighbors Table
    const lldpCard = el('div', 'ngfw-card');
    const lldpHdr = el('div', 'ngfw-card-header');
    lldpHdr.appendChild(el('div', 'ngfw-card-title', `LLDP / CDP Neighbors (${(lldp.neighbors || []).length})`));
    lldpCard.appendChild(lldpHdr);
    const lldpBody = el('div', 'ngfw-card-body');
    lldpBody.appendChild(
      simpleTable(
        [
          { key: 'local_interface', label: 'Local Port', render: (r) => badge(r.local_interface, 'blue') },
          { key: 'via', label: 'Proto' },
          { key: 'sys_name', label: 'System Name', render: (r) => el('span', 'font-semibold', r.sys_name) },
          { key: 'chassis_id', label: 'Chassis ID', render: (r) => el('span', 'font-mono text-xs', r.chassis_id) },
          { key: 'port_id', label: 'Remote Port' },
          { key: 'mgmt_ips', label: 'Mgmt IP', render: (r) => (r.mgmt_ips || []).join(', ') || '-' },
          { key: 'vlans', label: 'Advertised VLANs', render: (r) => (r.vlans || []).join(', ') || '-' },
          { key: 'capabilities', label: 'Capabilities', render: (r) => (r.capabilities || []).join(', ') || '-' },
          { key: 'age', label: 'Age' },
        ],
        lldp.neighbors || [],
        'lldpd daemon is active and transmitting LLDP/CDP frames; waiting for upstream switch/router LLDP advertisements.'
      )
    );
    lldpCard.appendChild(lldpBody);
    container.appendChild(lldpCard);
  }

  // --------------------------------------------------------------------------
  // 3. VLANs & Multi-WAN Gateways
  // --------------------------------------------------------------------------
  async function renderVlansGatewaysSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'VLANs & Gateways');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Probing gateways and 802.1Q VLAN interfaces...'));

    const [gwRes, vlanRes] = await Promise.all([
      window.apiFetch('/api/network/gateways'),
      window.apiFetch('/api/network/vlans'),
    ]);
    if (gwRes.status === 401 || vlanRes.status === 401) return authNotice(container, 'VLANs & Gateways');

    const gateways = gwRes.ok ? await gwRes.json() : [];
    const vlans = vlanRes.ok ? await vlanRes.json() : [];

    container.replaceChildren();

    // Gateways Card Grid
    const gwCard = el('div', 'ngfw-card mb-4');
    const gwHdr = el('div', 'ngfw-card-header');
    gwHdr.appendChild(el('div', 'ngfw-card-title', 'Gateway & Multi-WAN Health Monitor'));
    gwCard.appendChild(gwHdr);
    const gwBody = el('div', 'ngfw-card-body');
    if (gateways.length === 0) {
      gwBody.appendChild(el('div', 'text-xs text-slate-500', 'No upstream gateways detected in routing table.'));
    } else {
      const grid = el('div', 'grid grid-cols-1 md:grid-cols-3 gap-3');
      gateways.forEach((g) => {
        const box = el('div', 'border border-slate-200 rounded p-3 bg-slate-50 flex flex-col gap-1.5 text-xs');
        const top = el('div', 'flex items-center justify-between');
        top.appendChild(el('span', 'font-mono font-bold text-slate-900', g.gateway));
        const stColor = g.status === 'Online' ? 'green' : g.status === 'Degraded' ? 'amber' : 'red';
        top.appendChild(badge(g.status, stColor));
        box.appendChild(top);
        box.appendChild(el('div', 'text-slate-600', `Interface: ${g.interface}${g.is_default ? ' · DEFAULT GW' : ''}`));
        box.appendChild(el('div', 'text-slate-600 tabular-nums', `RTT: ${g.rtt_ms !== null ? g.rtt_ms + ' ms' : '-'} · Loss: ${g.loss_pct}% · Metric: ${g.metric}`));
        grid.appendChild(box);
      });
      gwBody.appendChild(grid);
    }
    gwCard.appendChild(gwBody);
    container.appendChild(gwCard);

    // Add VLAN Form
    const formCard = el('div', 'ngfw-card mb-4');
    const fHdr = el('div', 'ngfw-card-header');
    fHdr.appendChild(el('div', 'ngfw-card-title', 'Add 802.1Q VLAN Definition'));
    formCard.appendChild(fHdr);
    const fBody = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-6 gap-2.5 items-end text-xs');

    const mkField = (label, placeholder, type) => {
      const wrap = el('div');
      wrap.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', label));
      const inp = el('input', 'ngfw-input w-full');
      if (type) inp.type = type;
      inp.placeholder = placeholder;
      wrap.appendChild(inp);
      return { wrap, inp };
    };

    const fVid = mkField('VLAN ID (1-4094)', '1', 'number');
    const fName = mkField('Name', 'LAN');
    const fParent = mkField('Parent Interface', 'enX0');
    const fIp = mkField('Gateway IP', '10.0.3.30');
    const fCidr = mkField('Subnet CIDR (Auto-Discover)', '10.0.0.0/16 ou 10.0.3.0/24');
    const fDesc = mkField('Description', 'Rede interna');

    fBody.appendChild(fVid.wrap);
    fBody.appendChild(fName.wrap);
    fBody.appendChild(fParent.wrap);
    fBody.appendChild(fIp.wrap);
    fBody.appendChild(fCidr.wrap);
    fBody.appendChild(fDesc.wrap);

    const submitBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Create & Auto-Discover VLAN');
    submitBtn.type = 'submit';
    fBody.appendChild(submitBtn);

    const msg = el('div', 'col-span-full text-xs text-slate-600');
    fBody.appendChild(msg);

    fBody.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await window.apiFetch('/api/network/vlans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vlan_id: Number(fVid.inp.value),
          name: fName.inp.value.trim(),
          parent_interface: fParent.inp.value.trim(),
          ip_address: fIp.inp.value.trim() || null,
          netmask: null,
          subnet_cidr: fCidr.inp.value.trim() || null,
          description: fDesc.inp.value.trim() || null,
        }),
      });
      if (r.ok) {
        renderVlansGatewaysSection(container);
      } else {
        const err = await r.json().catch(() => ({}));
        msg.textContent = err.error || `Error HTTP ${r.status}`;
      }
    });

    formCard.appendChild(fBody);
    container.appendChild(formCard);

    // VLAN Table
    const vCard = el('div', 'ngfw-card mb-4');
    const vHdr = el('div', 'ngfw-card-header');
    vHdr.appendChild(el('div', 'ngfw-card-title', `802.1Q VLAN Interfaces (${vlans.length})`));
    vCard.appendChild(vHdr);
    const vBody = el('div', 'ngfw-card-body');
    vBody.appendChild(
      simpleTable(
        [
          { key: 'vlan_id', label: 'VLAN Tag', render: (r) => badge(`VLAN ${r.vlan_id}`, 'blue') },
          { key: 'name', label: 'Name', render: (r) => el('span', 'font-semibold', r.name) },
          { key: 'parent_interface', label: 'Parent NIC', render: (r) => el('span', 'font-mono', r.parent_interface) },
          { key: 'operstate', label: 'State' },
          { key: 'ip_address', label: 'IP / Subnet CIDR', render: (r) => (r.subnet_cidr ? `${r.ip_address || '-'} (${r.subnet_cidr})` : r.ip_address || '-') },
          { key: 'host_count', label: 'Hosts' },
          { key: 'source', label: 'Source', render: (r) => badge(r.source, 'slate') },
          {
            key: 'id',
            label: 'Action',
            render: (r) => {
              if (!r.id) return el('span', 'text-xs text-slate-400', 'Kernel');
              const box = el('div', 'flex gap-1.5');
              const editB = el('button', 'ngfw-btn ngfw-btn-secondary', 'Editar');
              editB.type = 'button';
              editB.addEventListener('click', () => {
                const backdrop = el('div', 'ngfw-modal-backdrop');
                const modal = el('div', 'ngfw-modal max-w-md');
                const mHdr = el('div', 'ngfw-card-header');
                mHdr.appendChild(el('div', 'ngfw-card-title', `Editar VLAN ${r.vlan_id} (${r.name})`));
                const cls = el('button', 'ngfw-btn ngfw-btn-secondary', 'Fechar');
                cls.type = 'button';
                cls.addEventListener('click', () => backdrop.remove());
                mHdr.appendChild(cls);
                modal.appendChild(mHdr);
                const mBody = el('form', 'ngfw-modal-body space-y-3 text-xs');
                const mkE = (lbl, val, ph, mono) => {
                  const d = el('div');
                  d.appendChild(el('label', 'block text-[11px] font-bold text-slate-600 mb-1', lbl));
                  const i = el('input', `ngfw-input w-full ${mono ? 'font-mono' : ''}`);
                  i.value = val || '';
                  i.placeholder = ph || '';
                  d.appendChild(i);
                  mBody.appendChild(d);
                  return i;
                };
                const eVid = mkE('VLAN ID *', String(r.vlan_id), '1', true); eVid.type = 'number'; eVid.required = true;
                const eName = mkE('Nome da VLAN *', r.name, 'LAN', false); eName.required = true;
                const eParent = mkE('Interface Pai *', r.parent_interface, 'enX0', true); eParent.required = true;
                const eIp = mkE('Gateway IP', r.ip_address || '', '10.0.3.30', true);
                const eCidr = mkE('Subnet CIDR (/16 .. /30)', r.subnet_cidr || '', '10.0.0.0/16', true);
                const eDesc = mkE('Descrição', r.description || '', 'Rede interna', false);
                const eErr = el('div', 'text-red-600 font-semibold hidden');
                mBody.appendChild(eErr);
                const saveBtn = el('button', 'ngfw-btn ngfw-btn-primary w-full justify-center', 'Salvar Alterações');
                saveBtn.type = 'submit';
                mBody.appendChild(saveBtn);
                mBody.addEventListener('submit', async (ev) => {
                  ev.preventDefault();
                  const ur = await window.apiFetch(`/api/network/vlans/${r.id}`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      vlan_id: Number(eVid.value),
                      name: eName.value.trim(),
                      parent_interface: eParent.value.trim(),
                      ip_address: eIp.value.trim() || null,
                      netmask: null,
                      subnet_cidr: eCidr.value.trim() || null,
                      description: eDesc.value.trim() || null,
                    }),
                  });
                  if (!ur.ok) {
                    const err = await ur.json().catch(() => ({}));
                    eErr.textContent = err.error || `Erro HTTP ${ur.status}`;
                    eErr.classList.remove('hidden');
                    return;
                  }
                  backdrop.remove();
                  renderVlansGatewaysSection(container);
                });
                modal.appendChild(mBody);
                backdrop.appendChild(modal);
                document.body.appendChild(backdrop);
              });
              const disc = el('button', 'ngfw-btn ngfw-btn-secondary', 'Discover Now');
              disc.type = 'button';
              disc.addEventListener('click', async () => {
                disc.disabled = true;
                msg.textContent = `Descobrindo hosts da VLAN ${r.vlan_id} (${r.subnet_cidr || r.ip_address || 'subnet'})...`;
                const dr = await window.apiFetch(`/api/network/vlans/${r.id}/discover`, { method: 'POST' });
                disc.disabled = false;
                if (dr.ok) renderVlansGatewaysSection(container);
                else msg.textContent = ((await dr.json().catch(() => ({}))).error || 'Erro ao descobrir VLAN');
              });
              const del = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              del.type = 'button';
              del.addEventListener('click', async () => {
                await window.apiFetch(`/api/network/vlans/${r.id}`, { method: 'DELETE' });
                renderVlansGatewaysSection(container);
              });
              box.appendChild(editB);
              box.appendChild(disc);
              box.appendChild(del);
              return box;
            },
          },
        ],
        vlans,
        'No 802.1Q VLANs configured or active on host.'
      )
    );
    vCard.appendChild(vBody);
    container.appendChild(vCard);

    // OPNsense Multi-WAN Gateways & Failover Groups CRUD
    const [gwCfgRes, gwGrpRes] = await Promise.all([
      window.apiFetch('/api/network/gateways-config'),
      window.apiFetch('/api/network/gateway-groups'),
    ]);
    const gwCfgs = gwCfgRes.ok ? await gwCfgRes.json() : [];
    const gwGrps = gwGrpRes.ok ? await gwGrpRes.json() : [];
    const gwGrid = el('div', 'grid grid-cols-1 lg:grid-cols-2 gap-4');

    const cGwCard = el('div', 'ngfw-card');
    cGwCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `Gateways Multi-WAN / PBR (${gwCfgs.length})`));
    const cGwBody = el('div', 'ngfw-card-body space-y-3 text-xs');
    const cGwForm = el('form', 'grid grid-cols-2 sm:grid-cols-3 gap-2');
    const gN = el('input', 'ngfw-input w-full'); gN.placeholder = 'GW_WAN_VIVO'; gN.required = true;
    const gI = el('input', 'ngfw-input w-full font-mono'); gI.placeholder = 'Interface (opt2/enX0)'; gI.required = true;
    const gIp = el('input', 'ngfw-input w-full font-mono'); gIp.placeholder = 'Gateway IP (201.63.20.33)'; gIp.required = true;
    const gMon = el('input', 'ngfw-input w-full font-mono'); gMon.placeholder = 'Monitor IP (8.8.8.8)';
    const gMark = el('input', 'ngfw-input w-full font-mono'); gMark.type = 'number'; gMark.placeholder = 'fwmark (10)'; gMark.value = '10';
    const gBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Gateway PBR'); gBtn.type = 'submit';
    [gN, gI, gIp, gMon, gMark, gBtn].forEach((n) => cGwForm.appendChild(n));
    cGwForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/network/gateways-config', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: gN.value.trim(), interface_name: gI.value.trim(), gateway_ip: gIp.value.trim(), monitor_ip: gMon.value.trim() || null, fwmark: Number(gMark.value) || 10 }),
      });
      renderVlansGatewaysSection(container);
    });
    cGwBody.appendChild(cGwForm);
    gwCfgs.forEach((g) => {
      const r = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      r.appendChild(el('span', 'font-mono', `${g.name}: ${g.gateway_ip} via ${g.interface_name} (mark=${g.fwmark})`));
      const rm = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover'); rm.type = 'button';
      rm.addEventListener('click', async () => { await window.apiFetch(`/api/network/gateways-config/${g.id}`, { method: 'DELETE' }); renderVlansGatewaysSection(container); });
      r.appendChild(rm);
      cGwBody.appendChild(r);
    });
    cGwCard.appendChild(cGwBody);
    gwGrid.appendChild(cGwCard);

    const ggCard = el('div', 'ngfw-card');
    ggCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', `Gateway Failover Groups (${gwGrps.length})`));
    const ggBody = el('div', 'ngfw-card-body space-y-3 text-xs');
    const ggForm = el('form', 'grid grid-cols-1 sm:grid-cols-3 gap-2');
    const ggN = el('input', 'ngfw-input w-full'); ggN.placeholder = 'FAILOVER_WAN'; ggN.required = true;
    const ggT1 = el('input', 'ngfw-input w-full'); ggT1.placeholder = 'Tier 1 GWs (CSV)'; ggT1.required = true;
    const ggB = el('button', 'ngfw-btn ngfw-btn-primary justify-center', '+ Grupo'); ggB.type = 'submit';
    [ggN, ggT1, ggB].forEach((n) => ggForm.appendChild(n));
    ggForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/network/gateway-groups', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: ggN.value.trim(), tier1_gateways: ggT1.value.split(',').map((s) => s.trim()).filter(Boolean) }),
      });
      renderVlansGatewaysSection(container);
    });
    ggBody.appendChild(ggForm);
    gwGrps.forEach((gg) => {
      const r = el('div', 'flex justify-between items-center py-1.5 border-b border-slate-100');
      r.appendChild(el('span', 'font-mono', `${gg.name} · Tier1: [${(gg.tier1_gateways || []).join(', ')}]`));
      const rm = el('button', 'ngfw-btn ngfw-btn-danger', 'Remover'); rm.type = 'button';
      rm.addEventListener('click', async () => { await window.apiFetch(`/api/network/gateway-groups/${gg.id}`, { method: 'DELETE' }); renderVlansGatewaysSection(container); });
      r.appendChild(rm);
      ggBody.appendChild(r);
    });
    ggCard.appendChild(ggBody);
    gwGrid.appendChild(ggCard);
    container.appendChild(gwGrid);
  }

  // --------------------------------------------------------------------------
  // 4. Live Conntrack States
  // --------------------------------------------------------------------------
  async function renderLiveStatesSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Live Firewall States');
    container.replaceChildren();

    const toolbar = el('div', 'ngfw-toolbar');
    const left = el('div', 'flex flex-wrap items-center gap-2');
    const searchInp = el('input', 'ngfw-input w-64');
    searchInp.placeholder = 'Filter IP, port, or TCP state...';
    const protoSel = el('select', 'ngfw-select');
    ['ALL', 'TCP', 'UDP', 'ICMP'].forEach((p) => {
      const o = el('option', '', p);
      o.value = p;
      protoSel.appendChild(o);
    });
    const loadBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Refresh States');
    loadBtn.type = 'button';
    const geoSyncBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Enrich GeoIP / ASN');
    geoSyncBtn.type = 'button';
    left.appendChild(searchInp);
    left.appendChild(protoSel);
    left.appendChild(loadBtn);
    left.appendChild(geoSyncBtn);
    const metaSpan = el('span', 'text-xs text-slate-600 font-semibold');
    toolbar.appendChild(left);
    toolbar.appendChild(metaSpan);
    container.appendChild(toolbar);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', 'Kernel Conntrack Active Sessions (with GeoIP / ASN)'));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body');
    card.appendChild(body);
    container.appendChild(card);

    const fetchStates = async () => {
      const qs = new URLSearchParams();
      if (searchInp.value.trim()) qs.set('search', searchInp.value.trim());
      if (protoSel.value !== 'ALL') qs.set('proto', protoSel.value);
      qs.set('limit', '200');
      const r = await window.apiFetch(`/api/firewall/states?${qs.toString()}`);
      if (!r.ok) return;
      const d = await r.json();
      metaSpan.textContent = `Total Kernel States: ${d.total_count || 0} (showing ${d.returned_count || 0})`;
      if (!d.available && d.note) {
        body.replaceChildren(el('div', 'text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded p-3', d.note));
        return;
      }
      body.replaceChildren(
        simpleTable(
          [
            { key: 'protocol', label: 'Proto', render: (x) => badge(x.protocol, 'blue') },
            { key: 'state', label: 'State', render: (x) => badge(x.state, x.state === 'ESTABLISHED' || x.state === 'ASSURED' ? 'green' : 'slate') },
            { key: 'src', label: 'Source', render: (x) => el('span', 'font-mono', `${x.src_ip}${x.src_port ? ':' + x.src_port : ''}`) },
            { key: 'dst', label: 'Destination', render: (x) => el('span', 'font-mono', `${x.dst_ip}${x.dst_port ? ':' + x.dst_port : ''}`) },
            {
              key: 'geoip',
              label: 'GeoIP / ASN',
              render: (x) => {
                if (!x.geoip) return el('span', 'text-xs text-slate-400', '-');
                const g = x.geoip;
                return badge(`${g.country_code || '??'} · ${g.country || ''} ${g.asn || ''}`.trim(), 'slate');
              },
            },
            { key: 'packets', label: 'Packets' },
            { key: 'bytes', label: 'Bytes' },
            { key: 'timeout', label: 'TTL (s)' },
          ],
          d.entries || [],
          'No active states matching filter.'
        )
      );
    };

    geoSyncBtn.addEventListener('click', async () => {
      geoSyncBtn.disabled = true;
      metaSpan.textContent = 'Enriching public IPs with GeoIP & ASN...';
      await window.apiFetch('/api/discovery/modules/geoip/sync', { method: 'POST' });
      geoSyncBtn.disabled = false;
      fetchStates();
    });
    loadBtn.addEventListener('click', fetchStates);
    protoSel.addEventListener('change', fetchStates);
    fetchStates();
    if (window.ngfwRegisterAutoRefresh) {
      window.ngfwRegisterAutoRefresh(fetchStates, 5000);
    }
  }

  // --------------------------------------------------------------------------
  // 5. Network Diagnostics (Ping / Traceroute / DNS / Port Probe)
  // --------------------------------------------------------------------------
  async function renderDiagnosticsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Network Diagnostics');
    container.replaceChildren();

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', 'Network Diagnostics Console'));
    card.appendChild(hdr);

    const body = el('div', 'ngfw-card-body space-y-3');
    const form = el('div', 'grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');

    const toolSel = el('select', 'ngfw-select w-full');
    [
      ['ping', 'ICMP Ping'],
      ['traceroute', 'Traceroute'],
      ['dns', 'DNS Lookup (dig)'],
      ['portprobe', 'TCP Port Probe'],
    ].forEach(([v, lbl]) => {
      const o = el('option', '', lbl);
      o.value = v;
      toolSel.appendChild(o);
    });

    const targetInp = el('input', 'ngfw-input w-full font-mono');
    targetInp.value = '1.1.1.1';
    targetInp.placeholder = 'IP or hostname';

    const extraInp = el('input', 'ngfw-input w-full font-mono');
    extraInp.value = '4';
    extraInp.placeholder = 'Count / Hops / Type / Port';

    const runBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Run Diagnostic');
    runBtn.type = 'button';

    const statusBadge = el('span', 'text-xs text-slate-500');

    const wrapField = (lbl, node) => {
      const d = el('div');
      d.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      d.appendChild(node);
      return d;
    };

    const extraLabel = el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', 'Packet Count (1-5)');
    const extraWrap = el('div');
    extraWrap.appendChild(extraLabel);
    extraWrap.appendChild(extraInp);

    toolSel.addEventListener('change', () => {
      if (toolSel.value === 'ping') { extraLabel.textContent = 'Packet Count (1-5)'; extraInp.value = '4'; }
      else if (toolSel.value === 'traceroute') { extraLabel.textContent = 'Max Hops (1-20)'; extraInp.value = '15'; }
      else if (toolSel.value === 'dns') { extraLabel.textContent = 'Record Type (A/AAAA/MX/TXT)'; extraInp.value = 'A'; if (targetInp.value === '1.1.1.1') targetInp.value = 'cloudflare.com'; }
      else { extraLabel.textContent = 'TCP Port (1-65535)'; extraInp.value = '443'; }
    });

    form.appendChild(wrapField('Tool', toolSel));
    form.appendChild(wrapField('Target Host / IP', targetInp));
    form.appendChild(extraWrap);
    form.appendChild(runBtn);
    form.appendChild(statusBadge);
    body.appendChild(form);

    const terminal = el('pre', 'ngfw-terminal');
    terminal.textContent = 'Ready. Select a diagnostic tool and target above.';
    body.appendChild(terminal);
    card.appendChild(body);
    container.appendChild(card);

    runBtn.addEventListener('click', async () => {
      runBtn.disabled = true;
      terminal.textContent = 'Executing diagnostic probe...';
      statusBadge.textContent = '';

      const tool = toolSel.value;
      const target = targetInp.value.trim();
      let endpoint = '/api/diagnostics/ping';
      let payload = { target, count: Number(extraInp.value) || 4 };

      if (tool === 'traceroute') {
        endpoint = '/api/diagnostics/traceroute';
        payload = { target, max_hops: Number(extraInp.value) || 15 };
      } else if (tool === 'dns') {
        endpoint = '/api/diagnostics/dns';
        payload = { target, record_type: extraInp.value.trim() || 'A' };
      } else if (tool === 'portprobe') {
        endpoint = '/api/diagnostics/portprobe';
        payload = { target, port: Number(extraInp.value) || 443, timeout_ms: 2000 };
      }

      const r = await window.apiFetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      runBtn.disabled = false;
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        statusBadge.textContent = `${d.success ? 'SUCCESS' : 'FAILED'} · ${d.duration_ms || 0} ms`;
        terminal.textContent = d.output || JSON.stringify(d, null, 2);
      } else {
        statusBadge.textContent = `ERROR HTTP ${r.status}`;
        terminal.textContent = d.error || 'Request rejected';
      }
    });
  }

  // --------------------------------------------------------------------------
  // 6. Threat Feeds & IDS Alerts
  // --------------------------------------------------------------------------
  async function renderThreatFeedsAndIpsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Threat Feeds & IPS');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading Threat Intelligence Feeds & IDS events...'));

    const [feedsRes, alertsRes, idsRes] = await Promise.all([
      window.apiFetch('/api/ngfw/threat-feeds'),
      window.apiFetch('/api/ngfw/ids-alerts'),
      window.apiFetch('/api/security/ids-settings'),
    ]);
    if (feedsRes.status === 401) return authNotice(container, 'Threat Feeds & IPS');

    const feeds = feedsRes.ok ? await feedsRes.json() : [];
    const alerts = alertsRes.ok ? await alertsRes.json() : [];
    const idsCfg = idsRes.ok ? await idsRes.json() : {};

    container.replaceChildren();

    // OPNsense-style Suricata IDS/IPS Engine & EVE Syslog Forwarding
    const idsCard = el('div', 'ngfw-card mb-4');
    idsCard.appendChild(el('div', 'ngfw-card-header')).appendChild(el('div', 'ngfw-card-title', 'IDS / IPS Engine (Suricata Inline & EVE Syslog)'));
    const idsBody = el('form', 'ngfw-card-body grid grid-cols-1 sm:grid-cols-4 gap-3 items-end text-xs');
    const iIfaces = el('input', 'ngfw-input w-full font-mono');
    iIfaces.value = Array.isArray(idsCfg.monitored_interfaces) ? idsCfg.monitored_interfaces.join(', ') : 'enX0';
    const iSyslog = el('input', 'ngfw-input w-full font-mono');
    iSyslog.placeholder = '10.0.0.20:514';
    iSyslog.value = idsCfg.eve_syslog_target || '';
    const iMode = el('select', 'ngfw-select w-full');
    [['ids', 'IDS (Alert Only)'], ['ips', 'IPS (Inline Drop Mode)']].forEach(([v, l]) => { const o = el('option', '', l); o.value = v; iMode.appendChild(o); });
    iMode.value = idsCfg.ips_inline ? 'ips' : 'ids';
    const iSave = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Salvar Config IDS/IPS'); iSave.type = 'submit';
    const wrapI = (lbl, n) => { const d = el('div'); d.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl)); d.appendChild(n); return d; };
    idsBody.appendChild(wrapI('Interfaces Monitoradas (CSV)', iIfaces));
    idsBody.appendChild(wrapI('Destino Syslog/EVE (SIEM)', iSyslog));
    idsBody.appendChild(wrapI('Modo de Operacao', iMode));
    idsBody.appendChild(iSave);
    idsBody.addEventListener('submit', async (e) => {
      e.preventDefault();
      await window.apiFetch('/api/security/ids-settings', {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: true,
          ips_inline: iMode.value === 'ips',
          monitored_interfaces: iIfaces.value.split(',').map((s) => s.trim()).filter(Boolean),
          eve_syslog_target: iSyslog.value.trim(),
          eve_log_path: idsCfg.eve_log_path || '/var/log/suricata/eve.json',
          ruleset_et_open: true,
        }),
      });
      renderThreatFeedsAndIpsSection(container);
    });
    idsCard.appendChild(idsBody);
    container.appendChild(idsCard);

    // Add custom Threat Feed form
    const formCard = el('div', 'ngfw-card mb-4');
    const fh = el('div', 'ngfw-card-header');
    fh.appendChild(el('div', 'ngfw-card-title', 'Add Threat Intelligence Blocklist Feed (HTTPS)'));
    formCard.appendChild(fh);
    const form = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');

    const mk = (lbl, ph) => {
      const w = el('div');
      w.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      const i = el('input', 'ngfw-input w-full');
      i.placeholder = ph;
      w.appendChild(i);
      return { w, i };
    };
    const fName = mk('Feed Name', 'EmergingThreats');
    const fUrl = mk('HTTPS List URL', 'https://...');
    const actSel = el('select', 'ngfw-select w-full');
    ['drop', 'reject'].forEach((a) => { const o = el('option', '', a.toUpperCase()); o.value = a; actSel.appendChild(o); });
    const actW = el('div');
    actW.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', 'Action'));
    actW.appendChild(actSel);

    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Add Feed');
    addBtn.type = 'submit';
    const msg = el('span', 'text-xs text-slate-600');

    form.appendChild(fName.w);
    form.appendChild(fUrl.w);
    form.appendChild(actW);
    form.appendChild(addBtn);
    form.appendChild(msg);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await window.apiFetch('/api/ngfw/threat-feeds', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: fName.i.value.trim(), url: fUrl.i.value.trim(), action: actSel.value, enabled: true }),
      });
      if (r.ok) renderThreatFeedsAndIpsSection(container);
      else {
        const err = await r.json().catch(() => ({}));
        msg.textContent = err.error || `Error HTTP ${r.status}`;
      }
    });
    formCard.appendChild(form);
    container.appendChild(formCard);

    // Feeds Table
    const feedsCard = el('div', 'ngfw-card mb-4');
    const fHdr = el('div', 'ngfw-card-header');
    fHdr.appendChild(el('div', 'ngfw-card-title', `Threat Feeds (${feeds.length}) — Exported automatically as nftables sets when enabled`));
    feedsCard.appendChild(fHdr);
    const fBody = el('div', 'ngfw-card-body');
    const statusMsg = el('div', 'text-xs text-slate-600 mb-2');
    fBody.appendChild(statusMsg);
    fBody.appendChild(
      simpleTable(
        [
          { key: 'name', label: 'Feed Name', render: (r) => el('span', 'font-semibold', r.name) },
          { key: 'url', label: 'URL', render: (r) => el('span', 'font-mono text-[11px]', r.url) },
          { key: 'action', label: 'Action', render: (r) => badge(String(r.action).toUpperCase(), 'red') },
          { key: 'entry_count', label: 'Blocked IPs/CIDRs' },
          { key: 'last_synced', label: 'Last Synced', render: (r) => r.last_synced || 'Never' },
          { key: 'enabled', label: 'Status', render: (r) => badge(r.enabled ? 'Enabled' : 'Disabled', r.enabled ? 'green' : 'slate') },
          {
            key: 'id',
            label: 'Actions',
            render: (r) => {
              const box = el('div', 'flex gap-1.5');
              const syncB = el('button', 'ngfw-btn ngfw-btn-primary', 'Sync');
              syncB.type = 'button';
              syncB.addEventListener('click', async () => {
                syncB.disabled = true;
                statusMsg.textContent = `Syncing ${r.name}...`;
                const sr = await window.apiFetch(`/api/ngfw/threat-feeds/${r.id}/sync`, { method: 'POST' });
                syncB.disabled = false;
                if (sr.ok) renderThreatFeedsAndIpsSection(container);
                else {
                  const e = await sr.json().catch(() => ({}));
                  statusMsg.textContent = e.error || 'Sync failed';
                }
              });

              const togB = el('button', 'ngfw-btn ngfw-btn-secondary', r.enabled ? 'Disable' : 'Enable');
              togB.type = 'button';
              togB.addEventListener('click', async () => {
                await window.apiFetch(`/api/ngfw/threat-feeds/${r.id}/toggle`, { method: 'PUT' });
                renderThreatFeedsAndIpsSection(container);
              });

              const delB = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              delB.type = 'button';
              delB.addEventListener('click', async () => {
                await window.apiFetch(`/api/ngfw/threat-feeds/${r.id}`, { method: 'DELETE' });
                renderThreatFeedsAndIpsSection(container);
              });

              box.appendChild(syncB);
              box.appendChild(togB);
              box.appendChild(delB);
              return box;
            },
          },
        ],
        feeds,
        'No threat feeds configured.'
      )
    );
    feedsCard.appendChild(fBody);
    container.appendChild(feedsCard);

    // Live IDS / Security Events
    const alertCard = el('div', 'ngfw-card');
    const aHdr = el('div', 'ngfw-card-header');
    aHdr.appendChild(el('div', 'ngfw-card-title', `IDS & Firewall Security Events (${alerts.length})`));
    alertCard.appendChild(aHdr);
    const aBody = el('div', 'ngfw-card-body');
    aBody.appendChild(
      simpleTable(
        [
          { key: 'timestamp', label: 'Timestamp', render: (r) => el('span', 'text-xs', r.timestamp) },
          { key: 'source', label: 'Engine', render: (r) => badge(r.source || 'open-ngfw', 'blue') },
          { key: 'threat_type', label: 'Category' },
          { key: 'threat_name', label: 'Signature / Message' },
          { key: 'severity', label: 'Severity', render: (r) => badge(r.severity || 'info', r.severity === 'critical' || r.severity === 'high' ? 'red' : 'amber') },
          { key: 'src_ip', label: 'Source IP', render: (r) => el('span', 'font-mono', r.src_ip) },
          { key: 'action_taken', label: 'Action' },
        ],
        alerts,
        'No security/IDS events logged yet. Configure Suricata EVE or trigger firewall rule events.'
      )
    );
    alertCard.appendChild(aBody);
    container.appendChild(alertCard);
  }

  // --------------------------------------------------------------------------
  // 7. Integrations Hub (SIEM, SOAR, CrowdSec, Suricata, Wazuh, Prometheus)
  // --------------------------------------------------------------------------
  async function renderIntegrationsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Integrations Hub');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading SIEM & NGFW Integrations...'));

    const [res, ndRes] = await Promise.all([
      window.apiFetch('/api/integrations'),
      window.apiFetch('/api/integrations/netdisco'),
    ]);
    if (res.status === 401) return authNotice(container, 'Integrations Hub');
    const cfg = res.ok ? await res.json() : {};
    const ndCfg = ndRes.ok ? await ndRes.json() : {
      url: 'http://10.0.3.154:5001',
      username: '',
      password: '',
      default_subnet: '10.0.0.0/16',
      enabled: true,
      sync_vlan_nodes: true,
      sync_lldp_ports: true,
    };

    container.replaceChildren();
    const topMsg = el('div', 'ngfw-toolbar text-xs');
    const saveAllBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Save All Integrations');
    saveAllBtn.type = 'button';
    const topStatus = el('span', 'text-slate-600', 'Configure Netdisco Server (/16), external SIEM, SOAR webhooks, CrowdSec LAPI, Suricata EVE, Wazuh, and Prometheus metrics.');
    topMsg.appendChild(topStatus);
    topMsg.appendChild(saveAllBtn);
    container.appendChild(topMsg);

    const grid = el('div', 'grid grid-cols-1 lg:grid-cols-2 gap-4');

    // Dedicated Netdisco Server REST API (/16) Card
    let readNetdiscoCfg = null;
    {
      const ndCard = el('div', 'ngfw-card');
      const ndHdr = el('div', 'ngfw-card-header');
      ndHdr.appendChild(el('div', 'ngfw-card-title', 'Netdisco Server REST API (/16 Inventory & FDB)'));
      const ndEnLbl = el('label', 'flex items-center gap-1.5 text-xs font-semibold text-slate-700 cursor-pointer');
      const ndEnChk = el('input'); ndEnChk.type = 'checkbox'; ndEnChk.checked = Boolean(ndCfg.enabled);
      ndEnLbl.appendChild(ndEnChk);
      ndEnLbl.appendChild(document.createTextNode('Enabled'));
      ndHdr.appendChild(ndEnLbl);
      ndCard.appendChild(ndHdr);

      const ndBody = el('div', 'ngfw-card-body space-y-2.5 text-xs');
      const mkNd = (lbl, val, ph, secret) => {
        const r = el('div');
        r.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
        const i = el('input', 'ngfw-input w-full font-mono');
        if (secret) i.type = 'password';
        i.value = val || '';
        i.placeholder = ph || '';
        r.appendChild(i);
        ndBody.appendChild(r);
        return i;
      };
      const ndUrlI = mkNd('Netdisco Base URL', ndCfg.url, 'http://10.0.3.154:5001', false);
      const ndSubI = mkNd('Default /16 Subnet CIDR', ndCfg.default_subnet, '10.0.0.0/16', false);
      const ndUsrI = mkNd('Username (Optional — empty uses guest login)', ndCfg.username, 'admin', false);
      const ndPwdI = mkNd('Password (Optional)', ndCfg.password, '********', true);

      const optsRow = el('div', 'flex flex-wrap gap-4 pt-1');
      const mkOpt = (lbl, chkVal) => {
        const l = el('label', 'flex items-center gap-1.5 text-[11px] font-semibold text-slate-700 cursor-pointer');
        const c = el('input'); c.type = 'checkbox'; c.checked = Boolean(chkVal);
        l.appendChild(c); l.appendChild(document.createTextNode(lbl));
        optsRow.appendChild(l);
        return c;
      };
      const ndVlanNodesC = mkOpt('Sync VLAN MAC Tables', ndCfg.sync_vlan_nodes !== false);
      const ndLldpC = mkOpt('Sync Core LLDP/CDP Ports', ndCfg.sync_lldp_ports !== false);
      ndBody.appendChild(optsRow);

      const ndFoot = el('div', 'flex flex-wrap items-center justify-between gap-2 pt-1');
      const ndSyncBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Save & Sync Netdisco (/16)');
      ndSyncBtn.type = 'button';
      const ndOut = el('span', 'text-[11px] text-slate-600 truncate', ndCfg.last_summary ? `Last sync: ${ndCfg.last_summary}` : 'Ready to sync Netdisco inventory');
      ndFoot.appendChild(ndSyncBtn);
      ndFoot.appendChild(ndOut);
      ndBody.appendChild(ndFoot);

      readNetdiscoCfg = () => ({
        url: ndUrlI.value.trim(),
        default_subnet: ndSubI.value.trim() || '10.0.0.0/16',
        username: ndUsrI.value.trim(),
        password: ndPwdI.value,
        enabled: ndEnChk.checked,
        sync_vlan_nodes: ndVlanNodesC.checked,
        sync_lldp_ports: ndLldpC.checked,
      });

      ndSyncBtn.addEventListener('click', async () => {
        ndSyncBtn.disabled = true;
        ndOut.textContent = 'Saving config & syncing Netdisco /16 inventory...';
        const payload = readNetdiscoCfg();
        const sv = await window.apiFetch('/api/integrations/netdisco', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (!sv.ok) {
          const er = await sv.json().catch(() => ({}));
          ndOut.textContent = er.error || `HTTP ${sv.status}`;
          ndOut.className = 'text-[11px] font-semibold text-red-600 truncate';
          ndSyncBtn.disabled = false;
          return;
        }
        const sr = await window.apiFetch('/api/integrations/netdisco/sync', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ subnet: payload.default_subnet }),
        });
        ndSyncBtn.disabled = false;
        const sd = await sr.json().catch(() => ({}));
        ndOut.textContent = sr.ok ? (sd.summary || sd.result?.summary || 'Synced') : (sd.error || `HTTP ${sr.status}`);
        ndOut.className = `text-[11px] font-semibold truncate ${sr.ok ? 'text-emerald-700' : 'text-red-600'}`;
      });

      ndCard.appendChild(ndBody);
      grid.appendChild(ndCard);
    }

    const bindings = [];
    const buildCard = (key, title, fields) => {
      const section = cfg[key] || {};
      const card = el('div', 'ngfw-card');
      const hdr = el('div', 'ngfw-card-header');
      const titleWrap = el('div', 'ngfw-card-title', title);
      const toggleLabel = el('label', 'flex items-center gap-1.5 text-xs font-semibold text-slate-700 cursor-pointer');
      const chk = el('input');
      chk.type = 'checkbox';
      chk.checked = Boolean(section.enabled);
      toggleLabel.appendChild(chk);
      toggleLabel.appendChild(document.createTextNode('Enabled'));
      hdr.appendChild(titleWrap);
      hdr.appendChild(toggleLabel);
      card.appendChild(hdr);

      const body = el('div', 'ngfw-card-body space-y-2.5 text-xs');
      const fieldRefs = {};
      fields.forEach((f) => {
        const row = el('div');
        row.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', f.label));
        const inp = el('input', 'ngfw-input w-full font-mono');
        if (f.secret) inp.type = 'password';
        if (f.number) inp.type = 'number';
        inp.value = section[f.prop] !== undefined && section[f.prop] !== null ? String(section[f.prop]) : '';
        inp.placeholder = f.placeholder || '';
        row.appendChild(inp);
        body.appendChild(row);
        fieldRefs[f.prop] = { inp, isNumber: Boolean(f.number), isArray: Boolean(f.isArray) };
      });

      const footer = el('div', 'flex items-center justify-between gap-2 pt-1');
      const testBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Test Connection');
      testBtn.type = 'button';
      const out = el('span', 'text-[11px] text-slate-500 truncate');
      footer.appendChild(testBtn);
      footer.appendChild(out);
      body.appendChild(footer);

      const readSection = () => {
        const next = { ...section, enabled: chk.checked };
        Object.entries(fieldRefs).forEach(([prop, meta]) => {
          const val = meta.inp.value.trim();
          if (meta.isNumber) next[prop] = Number(val) || 0;
          else if (meta.isArray) next[prop] = val.split(',').map((s) => s.trim()).filter(Boolean);
          else next[prop] = val;
        });
        return next;
      };

      bindings.push(() => {
        cfg[key] = readSection();
      });

      testBtn.addEventListener('click', async () => {
        bindings.forEach((fn) => fn());
        await window.apiFetch('/api/integrations', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(cfg),
        });
        out.textContent = 'Testing...';
        const tr = await window.apiFetch(`/api/integrations/${key}/test`, { method: 'POST' });
        const td = await tr.json().catch(() => ({}));
        out.textContent = td.message || td.error || `HTTP ${tr.status}`;
        out.className = `text-[11px] font-semibold truncate ${tr.ok && td.ok ? 'text-emerald-700' : 'text-red-600'}`;
      });

      card.appendChild(body);
      grid.appendChild(card);
    };

    buildCard('syslog', 'Syslog / SIEM Stream (RFC5424)', [
      { prop: 'protocol', label: 'Transport (udp / tcp)', placeholder: 'udp' },
      { prop: 'host', label: 'Syslog Server IP / Host', placeholder: '10.0.3.50' },
      { prop: 'port', label: 'Port', number: true, placeholder: '514' },
    ]);
    buildCard('crowdsec', 'CrowdSec LAPI Integration', [
      { prop: 'lapi_url', label: 'LAPI URL', placeholder: 'http://127.0.0.1:8080' },
      { prop: 'api_key', label: 'Bouncer API Key', secret: true },
    ]);
    buildCard('suricata', 'Suricata IDS / EVE JSON', [
      { prop: 'eve_json_path', label: 'EVE JSON Log Path', placeholder: '/var/log/suricata/eve.json' },
    ]);
    buildCard('wazuh', 'Wazuh SIEM / Manager', [
      { prop: 'manager_host', label: 'Manager Host / IP', placeholder: '10.0.3.20' },
      { prop: 'manager_port', label: 'Manager Port', number: true, placeholder: '1514' },
      { prop: 'agent_name', label: 'Agent Name', placeholder: 'open-ngfw' },
    ]);
    buildCard('elasticsearch', 'Elasticsearch / OpenSearch', [
      { prop: 'url', label: 'Cluster URL', placeholder: 'https://es.internal:9200' },
      { prop: 'index', label: 'Target Index', placeholder: 'open-ngfw-logs' },
      { prop: 'api_key', label: 'API Key', secret: true },
    ]);
    buildCard('splunk', 'Splunk HTTP Event Collector (HEC)', [
      { prop: 'url', label: 'HEC URL', placeholder: 'https://splunk.internal:8088' },
      { prop: 'index', label: 'Index', placeholder: 'main' },
      { prop: 'hec_token', label: 'HEC Token', secret: true },
    ]);
    buildCard('webhook', 'SOAR / Alert Webhook', [
      { prop: 'url', label: 'Webhook URL', placeholder: 'https://hooks.internal/ngfw' },
      { prop: 'secret_header', label: 'Secret Header', secret: true },
    ]);
    buildCard('prometheus', 'Prometheus / Grafana Metrics', [
      { prop: 'endpoint', label: 'Protected Scrape Path', placeholder: '/api/metrics' },
    ]);

    container.appendChild(grid);

    saveAllBtn.addEventListener('click', async () => {
      bindings.forEach((fn) => fn());
      const [r, nr] = await Promise.all([
        window.apiFetch('/api/integrations', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(cfg),
        }),
        readNetdiscoCfg
          ? window.apiFetch('/api/integrations/netdisco', {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(readNetdiscoCfg()),
            })
          : Promise.resolve({ ok: true }),
      ]);
      topStatus.textContent = r.ok && nr.ok ? 'Integrations & Netdisco saved securely.' : `Save failed (HTTP ${r.status})`;
    });
  }

  // --------------------------------------------------------------------------
  // 8. CRUD Views: Routing Table, Address Aliases, Service Objects
  // --------------------------------------------------------------------------
  async function renderRoutesCrudSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Routing Table & Static Routes');
    const res = await window.apiFetch('/api/network/routes');
    if (res.status === 401) return authNotice(container, 'Routing Table & Static Routes');
    const routes = res.ok ? await res.json() : [];

    container.replaceChildren();
    const formCard = el('div', 'ngfw-card mb-4');
    const fh = el('div', 'ngfw-card-header');
    fh.appendChild(el('div', 'ngfw-card-title', 'Add Persisted Static Route'));
    formCard.appendChild(fh);
    const form = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');

    const mk = (lbl, ph) => {
      const w = el('div');
      w.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      const i = el('input', 'ngfw-input w-full');
      i.placeholder = ph;
      w.appendChild(i);
      return { w, i };
    };
    const fDst = mk('Destination CIDR', '10.20.0.0/16');
    const fGw = mk('Gateway IP', '10.0.3.1');
    const fIf = mk('Interface (opt)', 'eth0');
    const fMet = mk('Metric', '100');
    fMet.i.value = '100';
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Add Route');
    addBtn.type = 'submit';
    const msg = el('div', 'col-span-full text-xs text-red-600');

    form.appendChild(fDst.w);
    form.appendChild(fGw.w);
    form.appendChild(fIf.w);
    form.appendChild(fMet.w);
    form.appendChild(addBtn);
    form.appendChild(msg);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await window.apiFetch('/api/network/static-routes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          destination: fDst.i.value.trim(),
          gateway: fGw.i.value.trim(),
          interface_name: fIf.i.value.trim() || null,
          metric: Number(fMet.i.value) || 100,
        }),
      });
      if (r.ok) renderRoutesCrudSection(container);
      else msg.textContent = (await r.json().catch(() => ({}))).error || 'Failed to add route';
    });
    formCard.appendChild(form);
    container.appendChild(formCard);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', `Kernel & Static Routes (${routes.length})`));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body');
    body.appendChild(
      simpleTable(
        [
          { key: 'family', label: 'Family', render: (r) => badge(String(r.family).toUpperCase(), 'slate') },
          { key: 'destination', label: 'Destination', render: (r) => el('span', 'font-mono font-semibold', r.destination) },
          { key: 'gateway', label: 'Gateway', render: (r) => el('span', 'font-mono', r.gateway) },
          { key: 'interface', label: 'Interface' },
          { key: 'metric', label: 'Metric' },
          { key: 'source', label: 'Source', render: (r) => badge(r.source, r.source === 'kernel' ? 'blue' : 'green') },
          {
            key: 'id',
            label: 'Action',
            render: (r) => {
              if (!r.id) return el('span', 'text-xs text-slate-400', 'Kernel');
              const b = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              b.type = 'button';
              b.addEventListener('click', async () => {
                await window.apiFetch(`/api/network/static-routes/${r.id}`, { method: 'DELETE' });
                renderRoutesCrudSection(container);
              });
              return b;
            },
          },
        ],
        routes,
        'No routes found.'
      )
    );
    card.appendChild(body);
    container.appendChild(card);
  }

  async function renderAddressesCrudSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Aliases & Address Objects');
    const res = await window.apiFetch('/api/firewall/address-objects');
    if (res.status === 401) return authNotice(container, 'Aliases & Address Objects');
    const items = res.ok ? await res.json() : [];

    container.replaceChildren();
    const formCard = el('div', 'ngfw-card mb-4');
    const fh = el('div', 'ngfw-card-header');
    fh.appendChild(el('div', 'ngfw-card-title', 'Create Firewall Alias / Address Object'));
    const presetBtn = el('button', 'ngfw-btn ngfw-btn-secondary', '+ Presets OPNsense (RFC1918 & ESET)');
    presetBtn.type = 'button';
    presetBtn.addEventListener('click', async () => {
      presetBtn.disabled = true;
      const presets = [
        { name: 'RFC1918_10', address_type: 'subnet', value: '10.0.0.0/8', comment: 'OPNsense Redes Internas 10/8' },
        { name: 'RFC1918_172', address_type: 'subnet', value: '172.16.0.0/12', comment: 'OPNsense Redes Internas 172.16/12' },
        { name: 'RFC1918_192', address_type: 'subnet', value: '192.168.0.0/16', comment: 'OPNsense Redes Internas 192.168/16' },
        { name: 'LAN_CORP', address_type: 'subnet', value: '10.0.0.0/16', comment: 'Rede Rede interna' },
        { name: 'ESET_Cloud_Protect', address_type: 'host', value: '159.60.151.106', comment: 'ESET PROTECT Cloud KB332' },
      ];
      for (const p of presets) {
        await window.apiFetch('/api/firewall/address-objects', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p),
        });
      }
      renderAddressesCrudSection(container);
    });
    fh.appendChild(presetBtn);
    formCard.appendChild(fh);
    const form = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');

    const mk = (lbl, ph) => {
      const w = el('div');
      w.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      const i = el('input', 'ngfw-input w-full');
      i.placeholder = ph;
      w.appendChild(i);
      return { w, i };
    };
    const fName = mk('Alias Name', 'Portas_Sistema');
    const typeSel = el('select', 'ngfw-select w-full');
    ['subnet', 'host', 'port', 'range', 'fqdn', 'mac'].forEach((t) => { const o = el('option', '', t); o.value = t; typeSel.appendChild(o); });
    const typeW = el('div');
    typeW.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', 'Type'));
    typeW.appendChild(typeSel);
    const fVal = mk('Value (IP/CIDR/Ports/Range/FQDN)', '10.0.6.0/24 or 80,443,8601-8605');
    const fCmt = mk('Comment', 'DMZ subnet');
    const btn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Create Alias');
    btn.type = 'submit';
    const msg = el('div', 'col-span-full text-xs text-red-600');

    form.appendChild(fName.w);
    form.appendChild(typeW);
    form.appendChild(fVal.w);
    form.appendChild(fCmt.w);
    form.appendChild(btn);
    form.appendChild(msg);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await window.apiFetch('/api/firewall/address-objects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: fName.i.value.trim(),
          address_type: typeSel.value,
          value: fVal.i.value.trim(),
          comment: fCmt.i.value.trim() || null,
        }),
      });
      if (r.ok) renderAddressesCrudSection(container);
      else msg.textContent = (await r.json().catch(() => ({}))).error || 'Failed to create alias';
    });
    formCard.appendChild(form);
    container.appendChild(formCard);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', `Address Objects / Aliases (${items.length})`));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body');
    body.appendChild(
      simpleTable(
        [
          { key: 'name', label: 'Name', render: (r) => el('span', 'font-semibold', r.name) },
          { key: 'address_type', label: 'Type', render: (r) => badge(r.address_type, 'blue') },
          { key: 'value', label: 'Value', render: (r) => el('span', 'font-mono', r.value) },
          { key: 'comment', label: 'Comment' },
          {
            key: 'id',
            label: 'Action',
            render: (r) => {
              const b = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              b.type = 'button';
              b.addEventListener('click', async () => {
                await window.apiFetch(`/api/firewall/address-objects/${r.id}`, { method: 'DELETE' });
                renderAddressesCrudSection(container);
              });
              return b;
            },
          },
        ],
        items,
        'No address objects defined.'
      )
    );
    card.appendChild(body);
    container.appendChild(card);
  }

  async function renderServicesCrudSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Service Objects');
    const res = await window.apiFetch('/api/firewall/service-objects');
    if (res.status === 401) return authNotice(container, 'Service Objects');
    const items = res.ok ? await res.json() : [];

    container.replaceChildren();
    const formCard = el('div', 'ngfw-card mb-4');
    const fh = el('div', 'ngfw-card-header');
    fh.appendChild(el('div', 'ngfw-card-title', 'Create Service Object'));
    formCard.appendChild(fh);
    const form = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');

    const mk = (lbl, ph) => {
      const w = el('div');
      w.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      const i = el('input', 'ngfw-input w-full');
      i.placeholder = ph;
      w.appendChild(i);
      return { w, i };
    };
    const fName = mk('Service Name', 'NGINX_8080');
    const pSel = el('select', 'ngfw-select w-full');
    ['tcp', 'udp', 'icmp', 'any'].forEach((t) => { const o = el('option', '', t.toUpperCase()); o.value = t; pSel.appendChild(o); });
    const pW = el('div');
    pW.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', 'Protocol'));
    pW.appendChild(pSel);
    const fDst = mk('Dest Port / Range', '8080 or 8000-8100');
    const fCmt = mk('Comment', 'App proxy');
    const btn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Create Service');
    btn.type = 'submit';
    const msg = el('div', 'col-span-full text-xs text-red-600');

    form.appendChild(fName.w);
    form.appendChild(pW);
    form.appendChild(fDst.w);
    form.appendChild(fCmt.w);
    form.appendChild(btn);
    form.appendChild(msg);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await window.apiFetch('/api/firewall/service-objects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: fName.i.value.trim(),
          protocol: pSel.value,
          src_port: null,
          dst_port: fDst.i.value.trim() || null,
          comment: fCmt.i.value.trim() || null,
        }),
      });
      if (r.ok) renderServicesCrudSection(container);
      else msg.textContent = (await r.json().catch(() => ({}))).error || 'Failed to create service';
    });
    formCard.appendChild(form);
    container.appendChild(formCard);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', `Service Objects (${items.length})`));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body');
    body.appendChild(
      simpleTable(
        [
          { key: 'name', label: 'Name', render: (r) => el('span', 'font-semibold', r.name) },
          { key: 'protocol', label: 'Protocol', render: (r) => badge(String(r.protocol).toUpperCase(), 'blue') },
          { key: 'dst_port', label: 'Dest Port', render: (r) => el('span', 'font-mono', r.dst_port || '-') },
          { key: 'comment', label: 'Comment' },
          {
            key: 'id',
            label: 'Action',
            render: (r) => {
              const b = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              b.type = 'button';
              b.addEventListener('click', async () => {
                await window.apiFetch(`/api/firewall/service-objects/${r.id}`, { method: 'DELETE' });
                renderServicesCrudSection(container);
              });
              return b;
            },
          },
        ],
        items,
        'No service objects defined.'
      )
    );
    card.appendChild(body);
    container.appendChild(card);
  }

  // --------------------------------------------------------------------------
  // 9. Discovery Modules Manager & Quick Enrichment Workbench
  // --------------------------------------------------------------------------
  async function renderDiscoveryModulesSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Discovery Modules & Enrichment');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading Discovery & Enrichment Modules...'));

    const [modsRes, geoSumRes] = await Promise.all([
      window.apiFetch('/api/discovery/modules'),
      window.apiFetch('/api/discovery/geoip/summary'),
    ]);
    if (modsRes.status === 401) return authNotice(container, 'Discovery Modules & Enrichment');
    const modules = modsRes.ok ? await modsRes.json() : [];
    const geoSum = geoSumRes.ok ? await geoSumRes.json() : { total_cached: 0, countries: [] };

    container.replaceChildren();

    const toolbar = el('div', 'ngfw-toolbar text-xs');
    const statusBanner = el('span', 'text-slate-600', 'Enabling any module immediately triggers an automated synchronization against live network state.');
    const syncAllBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Sync All Enabled Modules');
    syncAllBtn.type = 'button';
    syncAllBtn.addEventListener('click', async () => {
      syncAllBtn.disabled = true;
      statusBanner.textContent = 'Running full synchronization across all enabled modules...';
      for (const m of modules.filter((x) => x.enabled)) {
        statusBanner.textContent = `Syncing ${m.name}...`;
        await window.apiFetch(`/api/discovery/modules/${m.id}/sync`, { method: 'POST' });
      }
      renderDiscoveryModulesSection(container);
    });
    toolbar.appendChild(statusBanner);
    toolbar.appendChild(syncAllBtn);
    container.appendChild(toolbar);

    const grid = el('div', 'grid grid-cols-1 lg:grid-cols-2 gap-3 mb-4');
    modules.forEach((m) => {
      const card = el('div', 'ngfw-card');
      const hdr = el('div', 'ngfw-card-header');
      const leftH = el('div', 'flex items-center gap-2');
      leftH.appendChild(el('span', 'ngfw-card-title', m.name));
      leftH.appendChild(badge(m.enabled ? (m.status === 'error' ? 'ERROR' : 'ENABLED') : 'DISABLED', m.enabled ? (m.status === 'error' ? 'red' : 'green') : 'slate'));
      hdr.appendChild(leftH);

      const rightH = el('div', 'flex items-center gap-1.5');
      const syncBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Sync Now');
      syncBtn.type = 'button';
      const togBtn = el('button', `ngfw-btn ${m.enabled ? 'ngfw-btn-danger' : 'ngfw-btn-primary'}`, m.enabled ? 'Disable' : 'Enable & Sync');
      togBtn.type = 'button';
      rightH.appendChild(syncBtn);
      rightH.appendChild(togBtn);
      hdr.appendChild(rightH);
      card.appendChild(hdr);

      const body = el('div', 'ngfw-card-body text-xs space-y-2');
      body.appendChild(el('p', 'text-slate-600', m.description));

      let extraInput = null;
      if (m.id === 'snmp') {
        const row = el('div', 'flex items-center gap-2');
        row.appendChild(el('span', 'text-slate-500 font-semibold', 'Community:'));
        extraInput = el('input', 'ngfw-input w-44 font-mono');
        extraInput.value = (m.config && m.config.community) || 'public';
        row.appendChild(extraInput);
        body.appendChild(row);
      } else if (m.id === 'port_scan') {
        const row = el('div', 'flex items-center gap-2');
        row.appendChild(el('span', 'text-slate-500 font-semibold', 'Ports:'));
        extraInput = el('input', 'ngfw-input flex-1 font-mono');
        extraInput.value = ((m.config && m.config.ports) || []).join(',');
        row.appendChild(extraInput);
        body.appendChild(row);
      }

      const meta = el('div', 'flex flex-wrap justify-between items-center text-[11px] pt-1 border-t border-slate-100');
      const sumTxt = el('span', 'text-slate-700 font-medium', m.last_error ? `Error: ${m.last_error}` : (m.last_summary || 'Not synced yet'));
      const timeTxt = el('span', 'text-slate-400', m.last_synced ? m.last_synced.slice(0, 19).replace('T', ' ') : '');
      meta.appendChild(sumTxt);
      meta.appendChild(timeTxt);
      body.appendChild(meta);

      const buildPayload = (nextEnabled, triggerSync) => {
        const payload = { enabled: nextEnabled, trigger_sync: triggerSync };
        if (m.id === 'snmp' && extraInput) {
          payload.config = { community: extraInput.value.trim() || 'public' };
        } else if (m.id === 'port_scan' && extraInput) {
          const pts = extraInput.value.split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
          if (pts.length > 0) payload.config = { ports: pts };
        }
        return payload;
      };

      togBtn.addEventListener('click', async () => {
        togBtn.disabled = true;
        sumTxt.textContent = m.enabled ? 'Disabling...' : 'Enabling & auto-syncing...';
        await window.apiFetch(`/api/discovery/modules/${m.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildPayload(!m.enabled, !m.enabled)),
        });
        renderDiscoveryModulesSection(container);
      });

      syncBtn.addEventListener('click', async () => {
        syncBtn.disabled = true;
        sumTxt.textContent = 'Syncing module...';
        await window.apiFetch(`/api/discovery/modules/${m.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildPayload(m.enabled, true)),
        });
        renderDiscoveryModulesSection(container);
      });

      card.appendChild(body);
      grid.appendChild(card);
    });
    container.appendChild(grid);

    // Quick Network Lookup Workbench (MAC OUI + GeoIP + SNMP)
    const wbGrid = el('div', 'grid grid-cols-1 lg:grid-cols-3 gap-3');

    const makeLookupCard = (title, placeholder, defaultVal, btnText, handler) => {
      const c = el('div', 'ngfw-card');
      const h = el('div', 'ngfw-card-header');
      h.appendChild(el('div', 'ngfw-card-title', title));
      c.appendChild(h);
      const b = el('div', 'ngfw-card-body space-y-2 text-xs');
      const row = el('div', 'flex gap-2');
      const inp = el('input', 'ngfw-input flex-1 font-mono');
      inp.placeholder = placeholder;
      inp.value = defaultVal;
      const btn = el('button', 'ngfw-btn ngfw-btn-primary', btnText);
      btn.type = 'button';
      const out = el('pre', 'bg-slate-950 text-emerald-300 text-[11px] p-2.5 rounded font-mono overflow-x-auto min-h-[90px] whitespace-pre-wrap');
      out.textContent = 'Ready.';
      btn.addEventListener('click', () => handler(inp.value.trim(), out, btn));
      row.appendChild(inp);
      row.appendChild(btn);
      b.appendChild(row);
      b.appendChild(out);
      c.appendChild(b);
      return c;
    };

    wbGrid.appendChild(
      makeLookupCard('IEEE MAC OUI Lookup', 'e.g. F4:1E:57:5F:66:80', 'F4:1E:57:5F:66:80', 'Lookup MAC', async (val, out, btn) => {
        btn.disabled = true;
        const r = await window.apiFetch(`/api/discovery/mac-lookup?mac=${encodeURIComponent(val)}`);
        btn.disabled = false;
        const d = await r.json().catch(() => ({}));
        out.textContent = JSON.stringify(d, null, 2);
      })
    );

    wbGrid.appendChild(
      makeLookupCard(`GeoIP & ASN Lookup (${geoSum.total_cached || 0} cached)`, 'e.g. 1.1.1.1', '1.1.1.1', 'Lookup IP', async (val, out, btn) => {
        btn.disabled = true;
        const r = await window.apiFetch(`/api/discovery/geoip?ip=${encodeURIComponent(val)}`);
        btn.disabled = false;
        const d = await r.json().catch(() => ({}));
        out.textContent = JSON.stringify(d, null, 2);
      })
    );

    wbGrid.appendChild(
      makeLookupCard('SNMPv2c Infrastructure Query', 'Private IP (e.g. 10.0.0.254)', '10.0.0.254', 'Query SNMP', async (val, out, btn) => {
        btn.disabled = true;
        const r = await window.apiFetch('/api/discovery/snmp-query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target: val, community: 'public' }),
        });
        btn.disabled = false;
        const d = await r.json().catch(() => ({}));
        out.textContent = JSON.stringify(d, null, 2);
      })
    );

    container.appendChild(wbGrid);
    if (window.ngfwRegisterAutoRefresh) {
      window.ngfwRegisterAutoRefresh(() => {
        if (document.body.contains(wbGrid)) return renderDiscoveryModulesSection(container);
      }, 15000);
    }
  }

  // --------------------------------------------------------------------------
  // 10. OPNsense-Style Firewall Live View
  // --------------------------------------------------------------------------
  let liveViewTimer = null;

  async function renderFirewallLiveViewSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Firewall Live View');
    if (liveViewTimer) {
      clearInterval(liveViewTimer);
      liveViewTimer = null;
    }
    container.replaceChildren();

    const activeFilters = [];
    let autoRefresh = true;
    let lookupHostnames = false;
    let matchAny = false;
    let tableSize = 50;

    // Top OPNsense-style Filter Toolbar
    const filterBox = el('div', 'ngfw-card mb-3 p-3 space-y-2.5 text-xs');
    const row1 = el('div', 'flex flex-wrap items-center justify-between gap-2');

    const leftGrp = el('div', 'flex flex-wrap items-center gap-2');
    const quickInp = el('input', 'ngfw-input w-64');
    quickInp.placeholder = 'Quick search (all fields)...';

    const fieldSel = el('select', 'ngfw-select');
    [
      ['action', 'ação'],
      ['interface', 'interface'],
      ['direction', 'direção'],
      ['protocol', 'protocolo'],
      ['src_ip', 'origem'],
      ['dst_ip', 'destino'],
      ['rule_label', 'rótulo'],
    ].forEach(([v, l]) => { const o = el('option', '', l); o.value = v; fieldSel.appendChild(o); });

    const opSel = el('select', 'ngfw-select');
    [
      ['contains', 'contains'],
      ['equals', 'equals'],
      ['not_contains', 'not contains'],
    ].forEach(([v, l]) => { const o = el('option', '', l); o.value = v; opSel.appendChild(o); });

    const valInp = el('input', 'ngfw-input w-40');
    valInp.placeholder = 'Search value (e.g. block)';

    const applyFilterBtn = el('button', 'ngfw-btn ngfw-btn-primary', 'Aplicar');
    applyFilterBtn.type = 'button';

    const refreshBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Refresh');
    refreshBtn.type = 'button';

    leftGrp.appendChild(quickInp);
    leftGrp.appendChild(fieldSel);
    leftGrp.appendChild(opSel);
    leftGrp.appendChild(valInp);
    leftGrp.appendChild(applyFilterBtn);
    leftGrp.appendChild(refreshBtn);

    const rightGrp = el('div', 'flex flex-wrap items-center gap-3');
    const mkChk = (lbl, checked, onChange) => {
      const w = el('label', 'flex items-center gap-1.5 cursor-pointer font-medium text-slate-700');
      const c = el('input');
      c.type = 'checkbox';
      c.checked = checked;
      c.addEventListener('change', () => onChange(c.checked));
      w.appendChild(c);
      w.appendChild(document.createTextNode(lbl));
      return w;
    };

    rightGrp.appendChild(mkChk('Auto-refresh', true, (v) => { autoRefresh = v; }));
    rightGrp.appendChild(mkChk('Lookup hostnames', false, (v) => { lookupHostnames = v; fetchAndRender(); }));
    rightGrp.appendChild(mkChk('Match any (OR)', false, (v) => { matchAny = v; renderRows(); }));

    const sizeSel = el('select', 'ngfw-select');
    [25, 50, 100, 250].forEach((n) => {
      const o = el('option', '', `Table: ${n}`);
      o.value = String(n);
      if (n === 50) o.selected = true;
      sizeSel.appendChild(o);
    });
    sizeSel.addEventListener('change', () => {
      tableSize = Number(sizeSel.value) || 50;
      fetchAndRender();
    });
    rightGrp.appendChild(sizeSel);

    row1.appendChild(leftGrp);
    row1.appendChild(rightGrp);
    filterBox.appendChild(row1);

    const chipsRow = el('div', 'flex flex-wrap items-center gap-1.5');
    const sourceBadge = el('span', 'text-[11px] text-slate-500 ml-auto');
    filterBox.appendChild(chipsRow);
    container.appendChild(filterBox);

    // Table Card
    const card = el('div', 'ngfw-card overflow-hidden');
    const wrap = el('div', 'ngfw-table-wrap');
    const table = el('table', 'ngfw-live-table tabular-nums');
    const thead = el('thead');
    const htr = el('tr');
    ['Interface', 'Direção', 'Tempo', 'Protocolo', 'Origem', 'Destino', 'GeoIP', 'Ação', 'Rótulo', ''].forEach((h) => htr.appendChild(el('th', '', h)));
    thead.appendChild(htr);
    const tbody = el('tbody');
    table.appendChild(thead);
    table.appendChild(tbody);
    wrap.appendChild(table);
    card.appendChild(wrap);
    container.appendChild(card);

    // Packet Inspector Drawer
    const drawer = el('div', 'ngfw-drawer mt-3 hidden text-xs space-y-2');
    container.appendChild(drawer);

    let lastEvents = [];

    const renderChips = () => {
      chipsRow.replaceChildren();
      activeFilters.forEach((f, idx) => {
        const chip = el('span', 'ngfw-badge ngfw-badge-blue flex items-center gap-1.5');
        chip.textContent = `${f.field} ${f.op} "${f.value}" `;
        const x = el('button', 'font-bold hover:text-red-700 cursor-pointer', '×');
        x.type = 'button';
        x.addEventListener('click', () => {
          activeFilters.splice(idx, 1);
          renderChips();
          renderRows();
        });
        chip.appendChild(x);
        chipsRow.appendChild(chip);
      });
      chipsRow.appendChild(sourceBadge);
    };

    const showPacketDrawer = (ev) => {
      drawer.classList.remove('hidden');
      drawer.replaceChildren();
      const hdr = el('div', 'flex items-center justify-between border-b border-slate-200 pb-2');
      hdr.appendChild(el('div', 'font-bold text-slate-900', `Packet / Flow Inspector · ${ev.protocol} · ${ev.action.toUpperCase()}`));
      const closeBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Close');
      closeBtn.type = 'button';
      closeBtn.addEventListener('click', () => drawer.classList.add('hidden'));
      hdr.appendChild(closeBtn);
      drawer.appendChild(hdr);

      const grid = el('div', 'grid grid-cols-2 md:grid-cols-4 gap-2 font-mono text-[11px]');
      [
        ['Timestamp', ev.timestamp],
        ['Interface / Dir', `${ev.interface} (${ev.direction})`],
        ['Source', `${ev.src_ip}${ev.src_port ? ':' + ev.src_port : ''}${ev.src_hostname ? ' (' + ev.src_hostname + ')' : ''}`],
        ['Destination', `${ev.dst_ip}${ev.dst_port ? ':' + ev.dst_port : ''}${ev.dst_hostname ? ' (' + ev.dst_hostname + ')' : ''}`],
        ['Rule Label', ev.rule_label],
        ['MAC / TTL / Len', `${ev.mac || '-'} | TTL ${ev.ttl || '-'} | ${ev.len || '-'}`],
        ['Traffic', ev.bytes ? `${ev.packets || 0} pkts / ${ev.bytes} B` : '-'],
        ['GeoIP', ev.geoip ? `${ev.geoip.country_code} ${ev.geoip.country} ${ev.geoip.asn || ''}` : '-'],
      ].forEach(([k, v]) => {
        const b = el('div', 'bg-slate-50 border border-slate-200 rounded p-2');
        b.appendChild(el('div', 'text-[10px] font-sans font-bold text-slate-500 uppercase', k));
        b.appendChild(el('div', 'text-slate-900 truncate', String(v || '-')));
        grid.appendChild(b);
      });
      drawer.appendChild(grid);

      if (ev.raw) {
        const pre = el('pre', 'ngfw-terminal min-h-[50px]');
        pre.textContent = ev.raw;
        drawer.appendChild(pre);
      }

      const actions = el('div', 'flex gap-2 pt-1');
      const blkBtn = el('button', 'ngfw-btn ngfw-btn-danger', `Block Source ${ev.src_ip}`);
      blkBtn.type = 'button';
      blkBtn.addEventListener('click', async () => {
        await window.apiFetch('/api/rules', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: `LiveView_Block_${ev.src_ip}`,
            action: 'Drop',
            protocol: 'Any',
            source_ip: ev.src_ip,
            destination_ip: null,
            source_port: null,
            destination_port: null,
            direction: 'Inbound',
          }),
        });
        drawer.appendChild(el('span', 'text-emerald-700 font-semibold', `Created DROP rule for ${ev.src_ip}.`));
      });
      actions.appendChild(blkBtn);
      drawer.appendChild(actions);
    };

    const matchesFilter = (ev, f) => {
      const raw = String(ev[f.field] || '').toLowerCase();
      const needle = f.value.toLowerCase();
      if (f.op === 'equals') return raw === needle;
      if (f.op === 'not_contains') return !raw.includes(needle);
      return raw.includes(needle);
    };

    const renderRows = () => {
      const q = quickInp.value.trim().toLowerCase();
      const filtered = lastEvents.filter((ev) => {
        if (q) {
          const hay = `${ev.interface} ${ev.direction} ${ev.protocol} ${ev.src_ip} ${ev.src_port || ''} ${ev.src_hostname || ''} ${ev.dst_ip} ${ev.dst_port || ''} ${ev.dst_hostname || ''} ${ev.action} ${ev.rule_label}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        if (activeFilters.length > 0) {
          return matchAny
            ? activeFilters.some((f) => matchesFilter(ev, f))
            : activeFilters.every((f) => matchesFilter(ev, f));
        }
        return true;
      });

      tbody.replaceChildren();
      if (filtered.length === 0) {
        const tr = el('tr');
        const td = el('td', 'text-center text-slate-400 py-6', 'No firewall live events match current filter.');
        td.colSpan = 10;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      filtered.slice(0, tableSize).forEach((ev) => {
        const act = String(ev.action || '').toLowerCase();
        const rowCls = act === 'block' || act === 'drop' ? 'ngfw-lv-block' : act === 'nat' ? 'ngfw-lv-nat' : 'ngfw-lv-pass';
        const tr = el('tr', rowCls);
        const dirPt = ev.direction === 'Inbound' ? 'Entrada' : ev.direction === 'Outbound' ? 'Saída' : ev.direction;
        const srcText = `${ev.src_ip}${ev.src_port ? ':' + ev.src_port : ''}${ev.src_hostname ? ' (' + ev.src_hostname + ')' : ''}`;
        const dstText = `${ev.dst_ip}${ev.dst_port ? ':' + ev.dst_port : ''}${ev.dst_hostname ? ' (' + ev.dst_hostname + ')' : ''}`;
        const geoText = ev.geoip ? `${ev.geoip.country_code || ''} ${ev.geoip.asn || ''}`.trim() : '-';
        const tsShort = String(ev.timestamp || '').slice(0, 23).replace('T', ' ');

        [ev.interface || '-', dirPt, tsShort, ev.protocol || '-', srcText, dstText, geoText, act, ev.rule_label || '-'].forEach((val) => {
          tr.appendChild(el('td', 'font-mono', val));
        });
        const infoTd = el('td');
        const infoBtn = el('button', 'px-1.5 py-0.5 rounded bg-white/15 hover:bg-white/30 text-white text-[11px] font-bold cursor-pointer', 'i');
        infoBtn.type = 'button';
        infoBtn.addEventListener('click', () => showPacketDrawer(ev));
        infoTd.appendChild(infoBtn);
        tr.appendChild(infoTd);
        tbody.appendChild(tr);
      });
    };

    const fetchAndRender = async () => {
      if (!document.body.contains(container) || container.closest('.hidden')) {
        if (liveViewTimer) {
          clearInterval(liveViewTimer);
          liveViewTimer = null;
        }
        return;
      }
      const r = await window.apiFetch(`/api/firewall/live-view?limit=${tableSize}&lookup_hostnames=${lookupHostnames}`);
      if (!r.ok) return;
      const d = await r.json();
      lastEvents = d.events || [];
      sourceBadge.textContent = `Sources: ${(d.sources || []).join(', ') || 'none'} · Events: ${lastEvents.length}`;
      renderRows();
    };

    applyFilterBtn.addEventListener('click', () => {
      const val = valInp.value.trim();
      if (!val) return;
      activeFilters.push({ field: fieldSel.value, op: opSel.value, value: val });
      valInp.value = '';
      renderChips();
      renderRows();
    });
    quickInp.addEventListener('input', renderRows);
    refreshBtn.addEventListener('click', fetchAndRender);

    renderChips();
    await fetchAndRender();
    liveViewTimer = setInterval(() => {
      if (autoRefresh) fetchAndRender();
    }, 2500);
  }

  // --------------------------------------------------------------------------
  // 11. OPNsense-Style NAT (DNAT / SNAT / OneToOne) with Address & Port Aliases
  // --------------------------------------------------------------------------
  async function renderNatWithAliasesSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'NAT / Virtual IPs (with Aliases)');
    container.replaceChildren(el('div', 'text-xs text-slate-500 p-4', 'Loading NAT rules & Aliases...'));

    const [natRes, addrRes, svcRes, ifRes, grpRes, modeRes] = await Promise.all([
      window.apiFetch('/api/nat'),
      window.apiFetch('/api/firewall/address-objects'),
      window.apiFetch('/api/firewall/service-objects'),
      window.apiFetch('/api/network/interfaces'),
      window.apiFetch('/api/network/interface-groups'),
      window.apiFetch('/api/nat/outbound-mode'),
    ]);
    if (natRes.status === 401) return authNotice(container, 'NAT / Virtual IPs (with Aliases)');

    const rules = natRes.ok ? await natRes.json() : [];
    const addrAliases = addrRes.ok ? await addrRes.json() : [];
    const svcObjects = svcRes.ok ? await svcRes.json() : [];
    const ifaces = ifRes.ok ? await ifRes.json() : [];
    const groups = grpRes.ok ? await grpRes.json() : [];
    const curMode = modeRes.ok ? ((await modeRes.json()).mode || 'hybrid') : 'hybrid';

    const ipAliases = addrAliases.filter((a) => a.address_type !== 'port');
    const portAliases = [
      ...addrAliases.filter((a) => a.address_type === 'port').map((a) => ({ name: a.name, value: a.value })),
      ...svcObjects.filter((s) => s.dst_port).map((s) => ({ name: s.name, value: s.dst_port })),
    ];

    const ipMap = Object.fromEntries(ipAliases.map((a) => [a.name, a.value]));
    const portMap = Object.fromEntries(portAliases.map((p) => [p.name, p.value]));

    let activeTab = 'DNAT';
    let searchTerm = '';
    let catFilter = 'ALL';

    container.replaceChildren();

    // Tabs + Toolbar
    const tabBar = el('div', 'flex flex-wrap items-center gap-2 mb-3');
    [
      ['DNAT', 'Destination NAT (DNAT)'],
      ['SNAT', 'Source NAT (SNAT)'],
      ['OneToOne', 'One-to-One NAT (1:1)'],
      ['ALL', 'All NAT Rules'],
    ].forEach(([key, lbl]) => {
      const b = el('button', `ngfw-vlan-pill ${activeTab === key ? 'active' : ''}`, lbl);
      b.type = 'button';
      b.addEventListener('click', () => {
        activeTab = key;
        tabBar.querySelectorAll('.ngfw-vlan-pill').forEach((n) => n.classList.remove('active'));
        b.classList.add('active');
        renderTable();
      });
      tabBar.appendChild(b);
    });
    container.appendChild(tabBar);

    const toolbar = el('div', 'ngfw-toolbar text-xs');
    const tLeft = el('div', 'flex flex-wrap items-center gap-2');
    const searchInp = el('input', 'ngfw-input w-56');
    searchInp.placeholder = 'Search IP, alias, port, description...';
    const catSel = el('select', 'ngfw-select');
    const cats = ['ALL', ...new Set(rules.map((r) => r.category).filter(Boolean))];
    cats.forEach((c) => { const o = el('option', '', c === 'ALL' ? 'Categorias: Todas' : c); o.value = c; catSel.appendChild(o); });
    tLeft.appendChild(searchInp);
    tLeft.appendChild(catSel);

    const tRight = el('div', 'flex flex-wrap items-center gap-2');
    const modeSel = el('select', 'ngfw-select');
    [['hybrid', 'Outbound NAT: Hybrid'], ['automatic', 'Outbound NAT: Automatic'], ['manual', 'Outbound NAT: Manual'], ['disabled', 'Outbound NAT: Disabled']].forEach(([v, l]) => {
      const o = el('option', '', l);
      o.value = v;
      modeSel.appendChild(o);
    });
    modeSel.value = curMode;
    modeSel.addEventListener('change', async () => {
      await window.apiFetch('/api/nat/outbound-mode', {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: modeSel.value }),
      });
    });
    tRight.appendChild(modeSel);
    const valBtn = el('button', 'ngfw-btn ngfw-btn-secondary', 'Aplicar / Validar nft -c');
    valBtn.type = 'button';
    const addBtn = el('button', 'ngfw-btn ngfw-btn-primary', '+ Nova Regra NAT');
    addBtn.type = 'button';
    tRight.appendChild(valBtn);
    tRight.appendChild(addBtn);
    toolbar.appendChild(tLeft);
    toolbar.appendChild(tRight);
    container.appendChild(toolbar);

    const valBanner = el('div', 'hidden mb-3 p-2.5 rounded border text-xs font-mono');
    container.appendChild(valBanner);

    valBtn.addEventListener('click', async () => {
      valBanner.className = 'mb-3 p-2.5 rounded border text-xs font-mono bg-slate-100 border-slate-300 text-slate-700';
      valBanner.textContent = 'Validating NAT ruleset + aliases via nft -c -f...';
      const vr = await window.apiFetch('/api/firewall/validate-ruleset', { method: 'POST' });
      const vd = await vr.json().catch(() => ({}));
      if (vr.ok && vd.valid) {
        valBanner.className = 'mb-3 p-2.5 rounded border text-xs font-mono bg-emerald-50 border-emerald-300 text-emerald-900';
        valBanner.textContent = `APPLIED / VALIDATED CLEANLY (nft -c -f exit 0, ${vd.lines || 0} lines).`;
      } else {
        valBanner.className = 'mb-3 p-2.5 rounded border text-xs font-mono bg-red-50 border-red-300 text-red-900 whitespace-pre-wrap';
        valBanner.textContent = `VALIDATION ERROR (exit ${vd.exit_code}): ${vd.stderr || vd.error || ''}`;
      }
    });

    const card = el('div', 'ngfw-card');
    const cHdr = el('div', 'ngfw-card-header');
    const cTitle = el('div', 'ngfw-card-title', 'NAT Rules');
    cHdr.appendChild(cTitle);
    const cBody = el('div', 'ngfw-card-body');
    card.appendChild(cHdr);
    card.appendChild(cBody);
    container.appendChild(card);

    const renderAliasOrVal = (raw, aliasLookup) => {
      const val = String(raw || '').trim();
      if (!val || val === 'any' || val === '*') return el('span', 'text-slate-400', '*');
      if (aliasLookup[val]) {
        const chip = el('span', 'ngfw-alias-chip cursor-help', val);
        chip.title = `Alias -> ${aliasLookup[val]}`;
        const ic = el('i', 'fa-solid fa-list text-[10px]');
        chip.appendChild(ic);
        return chip;
      }
      return el('span', 'font-mono text-xs', val);
    };

    // Modal Builder (OPNsense "Editar Regra")
    const openNatModal = (existingRule, isClone) => {
      const r = existingRule
        ? JSON.parse(JSON.stringify(existingRule))
        : {
            id: '',
            nat_type: activeTab === 'ALL' ? 'DNAT' : activeTab,
            enabled: true,
            interface: '',
            ip_version: 'IPv4',
            protocol: 'TCP/UDP',
            source_invert: false,
            source_ip: 'any',
            source_port: '',
            destination_invert: false,
            original_ip: '',
            original_port_spec: '',
            translated_ip: '',
            translated_port_spec: '',
            category: '',
            comment: '',
            log_enabled: false,
            firewall_rule_mode: 'Associated',
          };
      if (isClone) r.id = '';

      const overlay = el('div', 'fixed inset-0 bg-slate-900/65 flex items-center justify-center z-50 p-4');
      const modal = el('div', 'bg-white rounded-lg shadow-2xl border border-slate-200 w-full max-w-3xl max-h-[90vh] flex flex-col text-xs');

      const mHdr = el('div', 'px-4 py-3 bg-slate-900 text-white rounded-t-lg flex items-center justify-between');
      mHdr.appendChild(el('div', 'font-bold text-sm', isClone ? 'Clonar Regra NAT' : (r.id ? 'Editar Regra NAT' : 'Nova Regra NAT (OPNsense Style)')));
      const xBtn = el('button', 'text-slate-300 hover:text-white font-bold text-base cursor-pointer', '×');
      xBtn.type = 'button';
      xBtn.addEventListener('click', () => overlay.remove());
      mHdr.appendChild(xBtn);
      modal.appendChild(mHdr);

      const mBody = el('div', 'p-4 overflow-y-auto space-y-4');

      const mkSection = (title) => {
        const sec = el('div', 'border border-slate-200 rounded p-3 space-y-2.5 bg-slate-50/70');
        sec.appendChild(el('div', 'font-bold text-slate-800 border-b border-slate-200 pb-1', title));
        return sec;
      };

      const mkRow = (label, ctrl) => {
        const row = el('div', 'grid grid-cols-1 md:grid-cols-12 gap-2 items-center');
        row.appendChild(el('label', 'md:col-span-4 font-semibold text-slate-700', label));
        const right = el('div', 'md:col-span-8 flex flex-wrap items-center gap-2');
        right.appendChild(ctrl);
        row.appendChild(right);
        return { row, right };
      };

      const mkComboWithAliases = (initialVal, aliases, placeholder, allowAny) => {
        const wrap = el('div', 'flex flex-wrap items-center gap-2 w-full');
        const sel = el('select', 'ngfw-select');
        const optCustom = el('option', '', 'Host único / rede / custom');
        optCustom.value = '__custom__';
        sel.appendChild(optCustom);
        if (allowAny) {
          const optAny = el('option', '', 'qualquer um (any)');
          optAny.value = 'any';
          sel.appendChild(optAny);
        }
        aliases.forEach((a) => {
          const o = el('option', '', `Alias: ${a.name} (${a.value})`);
          o.value = a.name;
          sel.appendChild(o);
        });

        const inp = el('input', 'ngfw-input flex-1 font-mono');
        inp.placeholder = placeholder;
        inp.value = initialVal || '';

        if (allowAny && (!initialVal || initialVal === 'any' || initialVal === '*')) {
          sel.value = 'any';
        } else if (aliases.some((a) => a.name === initialVal)) {
          sel.value = initialVal;
        } else {
          sel.value = '__custom__';
        }

        sel.addEventListener('change', () => {
          if (sel.value === 'any') inp.value = 'any';
          else if (sel.value !== '__custom__') inp.value = sel.value;
        });

        wrap.appendChild(sel);
        wrap.appendChild(inp);
        return { wrap, inp };
      };

      // 1. Organização
      const secOrg = mkSection('Organização');
      const chkDis = el('input'); chkDis.type = 'checkbox'; chkDis.checked = !r.enabled;
      const inpCat = el('input', 'ngfw-input w-full'); inpCat.placeholder = 'Ex: Monitoramento, Web, DMZ'; inpCat.value = r.category || '';
      const inpDesc = el('input', 'ngfw-input w-full'); inpDesc.placeholder = 'Ex: Sistema'; inpDesc.value = r.comment || '';
      secOrg.appendChild(mkRow('Desabilitado', chkDis).row);
      secOrg.appendChild(mkRow('Categoria', inpCat).row);
      secOrg.appendChild(mkRow('Descrição', inpDesc).row);
      mBody.appendChild(secOrg);

      // 2. Interface & Protocolo
      const secIf = mkSection('Interface & Protocolo');
      const selType = el('select', 'ngfw-select w-full');
      [['DNAT', 'Destination NAT (DNAT / Port Forward)'], ['SNAT', 'Source NAT (SNAT / Outbound)'], ['OneToOne', 'One-to-One NAT (1:1)']].forEach(([v, l]) => {
        const o = el('option', '', l); o.value = v; selType.appendChild(o);
      });
      selType.value = r.nat_type || 'DNAT';

      const selIf = el('select', 'ngfw-select w-full');
      const optAnyIf = el('option', '', 'qualquer um (any)'); optAnyIf.value = ''; selIf.appendChild(optAnyIf);
      ifaces.forEach((i) => { const o = el('option', '', `${i.name}${i.alias ? ' (' + i.alias + ')' : ''}`); o.value = i.name; selIf.appendChild(o); });
      groups.forEach((g) => { const o = el('option', '', `Group: ${g.name}`); o.value = g.name; selIf.appendChild(o); });
      selIf.value = r.interface || '';

      const selVer = el('select', 'ngfw-select w-full');
      ['IPv4', 'IPv6', 'IPv4+IPv6'].forEach((v) => { const o = el('option', '', v); o.value = v; selVer.appendChild(o); });
      selVer.value = r.ip_version || 'IPv4';

      const selProto = el('select', 'ngfw-select w-full');
      ['TCP/UDP', 'TCP', 'UDP', 'ICMP', 'Any'].forEach((v) => { const o = el('option', '', v); o.value = v; selProto.appendChild(o); });
      selProto.value = r.protocol || 'TCP/UDP';

      secIf.appendChild(mkRow('Tipo NAT', selType).row);
      secIf.appendChild(mkRow('Interface / Grupo', selIf).row);
      secIf.appendChild(mkRow('Versão IP', selVer).row);
      secIf.appendChild(mkRow('Protocolo', selProto).row);
      mBody.appendChild(secIf);

      // 3. Origem
      const secSrc = mkSection('Origem');
      const chkSrcInv = el('input'); chkSrcInv.type = 'checkbox'; chkSrcInv.checked = Boolean(r.source_invert);
      const srcIpCombo = mkComboWithAliases(r.source_ip || 'any', ipAliases, 'IP, CIDR ou Alias', true);
      const srcPortCombo = mkComboWithAliases(r.source_port || '', portAliases, 'Porta ou Port Alias', true);
      secSrc.appendChild(mkRow('Invert Source', chkSrcInv).row);
      secSrc.appendChild(mkRow('Endereço de Origem', srcIpCombo.wrap).row);
      secSrc.appendChild(mkRow('Porta de Origem', srcPortCombo.wrap).row);
      mBody.appendChild(secSrc);

      // 4. Destino (Original IP / Port)
      const secDst = mkSection('Destino (Original)');
      const chkDstInv = el('input'); chkDstInv.type = 'checkbox'; chkDstInv.checked = Boolean(r.destination_invert);
      const dstIpCombo = mkComboWithAliases(r.original_ip || '', ipAliases, 'WAN IP, CIDR, any ou Alias', true);
      const dstPortInit = r.original_port_spec || (r.original_port ? String(r.original_port) : '');
      const dstPortCombo = mkComboWithAliases(dstPortInit, portAliases, '80, 8601-8605 ou Port Alias', true);
      secDst.appendChild(mkRow('Invert Destination', chkDstInv).row);
      secDst.appendChild(mkRow('Destination Address', dstIpCombo.wrap).row);
      secDst.appendChild(mkRow('Porta de Destino', dstPortCombo.wrap).row);
      mBody.appendChild(secDst);

      // 5. Tradução (Redirect Target IP / Port)
      const secTr = mkSection('Tradução (Redirect Target)');
      const trIpCombo = mkComboWithAliases(r.translated_ip || '', ipAliases, 'Target IP, CIDR ou Host Alias (e.g. Sistema)', false);
      const trPortInit = r.translated_port_spec || (r.translated_port ? String(r.translated_port) : '');
      const trPortCombo = mkComboWithAliases(trPortInit, portAliases, '80, 8601 ou Port Alias', true);
      secTr.appendChild(mkRow('Redirect Target IP', trIpCombo.wrap).row);
      secTr.appendChild(mkRow('Redirect Target Port', trPortCombo.wrap).row);
      mBody.appendChild(secTr);

      // 6. Opções
      const secOpt = mkSection('Opções');
      const chkLog = el('input'); chkLog.type = 'checkbox'; chkLog.checked = Boolean(r.log_enabled);
      const selFw = el('select', 'ngfw-select w-full');
      ['Associated', 'Pass', 'Manual'].forEach((v) => { const o = el('option', '', v); o.value = v; selFw.appendChild(o); });
      selFw.value = r.firewall_rule_mode || 'Associated';
      secOpt.appendChild(mkRow('Registro de eventos', chkLog).row);
      secOpt.appendChild(mkRow('Firewall rule', selFw).row);
      mBody.appendChild(secOpt);

      const errBox = el('div', 'text-red-600 font-semibold hidden');
      mBody.appendChild(errBox);
      modal.appendChild(mBody);

      const mFtr = el('div', 'px-4 py-3 bg-slate-100 border-t border-slate-200 rounded-b-lg flex justify-end gap-2');
      const cancelB = el('button', 'ngfw-btn ngfw-btn-secondary', 'Cancelar');
      cancelB.type = 'button';
      cancelB.addEventListener('click', () => overlay.remove());
      const saveB = el('button', 'ngfw-btn ngfw-btn-primary', 'Salvar');
      saveB.type = 'button';
      saveB.addEventListener('click', async () => {
        const opRaw = dstPortCombo.inp.value.trim();
        const tpRaw = trPortCombo.inp.value.trim();
        const opNum = /^\d+$/.test(opRaw) ? Number(opRaw) : null;
        const tpNum = /^\d+$/.test(tpRaw) ? Number(tpRaw) : null;
        const payload = {
          id: r.id || '',
          nat_type: selType.value,
          enabled: !chkDis.checked,
          interface: selIf.value || null,
          ip_version: selVer.value,
          protocol: selProto.value,
          source_invert: chkSrcInv.checked,
          source_ip: srcIpCombo.inp.value.trim() || null,
          source_port: srcPortCombo.inp.value.trim() || null,
          destination_invert: chkDstInv.checked,
          original_ip: dstIpCombo.inp.value.trim() || 'any',
          original_port: opNum,
          original_port_spec: opRaw || null,
          translated_ip: trIpCombo.inp.value.trim(),
          translated_port: tpNum,
          translated_port_spec: tpRaw || null,
          category: inpCat.value.trim() || null,
          comment: inpDesc.value.trim() || null,
          log_enabled: chkLog.checked,
          firewall_rule_mode: selFw.value,
        };

        const url = r.id ? `/api/nat/${encodeURIComponent(r.id)}` : '/api/nat';
        const method = r.id ? 'PUT' : 'POST';
        const resp = await window.apiFetch(url, {
          method,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (resp.ok) {
          overlay.remove();
          renderNatWithAliasesSection(container);
        } else {
          const e = await resp.json().catch(() => ({}));
          errBox.textContent = e.error || `Failed (HTTP ${resp.status})`;
          errBox.classList.remove('hidden');
        }
      });
      mFtr.appendChild(cancelB);
      mFtr.appendChild(saveB);
      modal.appendChild(mFtr);

      overlay.appendChild(modal);
      document.body.appendChild(overlay);
    };

    addBtn.addEventListener('click', () => openNatModal(null, false));

    const renderTable = () => {
      const q = searchTerm.trim().toLowerCase();
      const filtered = rules.filter((r) => {
        if (activeTab !== 'ALL' && r.nat_type !== activeTab) return false;
        if (catFilter !== 'ALL' && (r.category || '') !== catFilter) return false;
        if (q) {
          const hay = `${r.interface || ''} ${r.protocol || ''} ${r.source_ip || ''} ${r.original_ip} ${r.original_port_spec || r.original_port || ''} ${r.translated_ip} ${r.translated_port_spec || r.translated_port || ''} ${r.comment || ''} ${r.category || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      cTitle.textContent = `NAT Rules (${filtered.length} shown / ${rules.length} total)`;
      cBody.replaceChildren(
        simpleTable(
          [
            {
              key: 'enabled',
              label: 'On',
              render: (r) => {
                const chk = el('input');
                chk.type = 'checkbox';
                chk.checked = Boolean(r.enabled);
                chk.addEventListener('change', async () => {
                  const next = { ...r, enabled: chk.checked };
                  await window.apiFetch(`/api/nat/${encodeURIComponent(r.id)}`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(next),
                  });
                  renderNatWithAliasesSection(container);
                });
                return chk;
              },
            },
            { key: 'nat_type', label: 'Tipo', render: (r) => badge(r.nat_type, r.nat_type === 'DNAT' ? 'blue' : r.nat_type === 'SNAT' ? 'green' : 'amber') },
            { key: 'interface', label: 'Interface', render: (r) => r.interface || '*' },
            { key: 'protocol', label: 'Proto', render: (r) => r.protocol || 'TCP/UDP' },
            { key: 'source_ip', label: 'Origem', render: (r) => renderAliasOrVal(r.source_ip || 'any', ipMap) },
            { key: 'original_ip', label: 'Destino', render: (r) => renderAliasOrVal(r.original_ip, ipMap) },
            { key: 'original_port', label: 'Porta Dst', render: (r) => renderAliasOrVal(r.original_port_spec || r.original_port || '*', portMap) },
            { key: 'translated_ip', label: 'Redirect IP', render: (r) => renderAliasOrVal(r.translated_ip, ipMap) },
            { key: 'translated_port', label: 'Redirect Port', render: (r) => renderAliasOrVal(r.translated_port_spec || r.translated_port || '*', portMap) },
            { key: 'comment', label: 'Descrição', render: (r) => el('span', 'text-xs text-slate-600', r.comment || '-') },
            {
              key: 'actions',
              label: 'Comandos',
              render: (r) => {
                const box = el('div', 'flex items-center gap-1');
                const editB = el('button', 'ngfw-btn ngfw-btn-secondary', 'Editar');
                editB.type = 'button';
                editB.addEventListener('click', () => openNatModal(r, false));
                const cloneB = el('button', 'ngfw-btn ngfw-btn-secondary', 'Clonar');
                cloneB.type = 'button';
                cloneB.addEventListener('click', () => openNatModal(r, true));
                const delB = el('button', 'ngfw-btn ngfw-btn-danger', 'Del');
                delB.type = 'button';
                delB.addEventListener('click', async () => {
                  await window.apiFetch(`/api/nat/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
                  renderNatWithAliasesSection(container);
                });
                box.appendChild(editB);
                box.appendChild(cloneB);
                box.appendChild(delB);
                return box;
              },
            },
          ],
          filtered,
          'No NAT rules configured in this category.'
        )
      );
    };

    searchInp.addEventListener('input', () => {
      searchTerm = searchInp.value;
      renderTable();
    });
    catSel.addEventListener('change', () => {
      catFilter = catSel.value;
      renderTable();
    });

    renderTable();
  }

  // --------------------------------------------------------------------------
  // 12. OPNsense-Style Interface Groups
  // --------------------------------------------------------------------------
  async function renderInterfaceGroupsSection(container) {
    if (!window.getNgfwToken()) return authNotice(container, 'Interface Groups');
    const [grpRes, ifRes] = await Promise.all([
      window.apiFetch('/api/network/interface-groups'),
      window.apiFetch('/api/network/interfaces'),
    ]);
    if (grpRes.status === 401) return authNotice(container, 'Interface Groups');

    const groups = grpRes.ok ? await grpRes.json() : [];
    const ifaces = ifRes.ok ? await ifRes.json() : [];

    container.replaceChildren();
    const formCard = el('div', 'ngfw-card mb-4');
    const fh = el('div', 'ngfw-card-header');
    fh.appendChild(el('div', 'ngfw-card-title', 'Create Interface Group'));
    formCard.appendChild(fh);

    const form = el('form', 'ngfw-card-body grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end text-xs');
    const mk = (lbl, ph) => {
      const w = el('div');
      w.appendChild(el('label', 'block text-[11px] font-semibold text-slate-600 mb-1', lbl));
      const i = el('input', 'ngfw-input w-full');
      i.placeholder = ph;
      w.appendChild(i);
      return { w, i };
    };
    const fName = mk('Group Name', 'WAN_TRANSITO');
    const fMembers = mk('Member Interfaces (comma)', ifaces.map((i) => i.name).join(',') || 'enX0');
    const fSeq = mk('Sequence', '10');
    fSeq.i.value = '10';
    const fDesc = mk('Description', 'Transit WAN interfaces');
    const btn = el('button', 'ngfw-btn ngfw-btn-primary justify-center', 'Create Group');
    btn.type = 'submit';
    const msg = el('div', 'col-span-full text-xs text-red-600');

    form.appendChild(fName.w);
    form.appendChild(fMembers.w);
    form.appendChild(fSeq.w);
    form.appendChild(fDesc.w);
    form.appendChild(btn);
    form.appendChild(msg);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const members = fMembers.i.value.split(',').map((s) => s.trim()).filter(Boolean);
      const r = await window.apiFetch('/api/network/interface-groups', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: fName.i.value.trim(),
          members,
          sequence: Number(fSeq.i.value) || 10,
          description: fDesc.i.value.trim() || null,
        }),
      });
      if (r.ok) renderInterfaceGroupsSection(container);
      else msg.textContent = (await r.json().catch(() => ({}))).error || 'Failed to create group';
    });
    formCard.appendChild(form);
    container.appendChild(formCard);

    const card = el('div', 'ngfw-card');
    const hdr = el('div', 'ngfw-card-header');
    hdr.appendChild(el('div', 'ngfw-card-title', `Interface Groups (${groups.length})`));
    card.appendChild(hdr);
    const body = el('div', 'ngfw-card-body');
    body.appendChild(
      simpleTable(
        [
          { key: 'name', label: 'Nome', render: (r) => badge(r.name, 'blue') },
          { key: 'members', label: 'Membros', render: (r) => (r.members || []).join(', ') || '-' },
          { key: 'sequence', label: 'Sequence' },
          { key: 'description', label: 'Descrição' },
          {
            key: 'id',
            label: 'Comandos',
            render: (r) => {
              const b = el('button', 'ngfw-btn ngfw-btn-danger', 'Delete');
              b.type = 'button';
              b.addEventListener('click', async () => {
                await window.apiFetch(`/api/network/interface-groups/${r.id}`, { method: 'DELETE' });
                renderInterfaceGroupsSection(container);
              });
              return b;
            },
          },
        ],
        groups,
        'No interface groups configured.'
      )
    );
    card.appendChild(body);
    container.appendChild(card);
  }

  window.ngfwNetops = {
    discovery_modules: renderDiscoveryModulesSection,
    hosts_vlan: renderHostsByVlanSection,
    lldp_topology: renderLldpTopologySection,
    vlans_gateways: renderVlansGatewaysSection,
    live_view: renderFirewallLiveViewSection,
    live_states: renderLiveStatesSection,
    virtual_ips: renderNatWithAliasesSection,
    interface_groups: renderInterfaceGroupsSection,
    diagnostics: renderDiagnosticsSection,
    security: renderThreatFeedsAndIpsSection,
    integrations: renderIntegrationsSection,
    static_routes: renderRoutesCrudSection,
    addresses: renderAddressesCrudSection,
    services: renderServicesCrudSection,
  };
})();
