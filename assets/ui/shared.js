(function() {
  const PREFS_KEY = 'koi.ui.prefs.v1';
  const DISMISSED_KEY = 'koi.ui.dismissed.v1';

  const defaultPrefs = {
    density: 'comfortable',
    text: 'standard',
    motion: 'system',
    suggestions: 'on',
    group: 'category',
  };

  function loadPrefs() {
    try {
      return Object.assign({}, defaultPrefs, JSON.parse(localStorage.getItem(PREFS_KEY) || '{}'));
    } catch (_) {
      return Object.assign({}, defaultPrefs);
    }
  }
  function savePrefs(p) {
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(p)); } catch (_) {}
  }
  function loadDismissed() {
    try { return new Set(JSON.parse(localStorage.getItem(DISMISSED_KEY) || '[]')); } catch (_) { return new Set(); }
  }
  function saveDismissed(set) {
    try { localStorage.setItem(DISMISSED_KEY, JSON.stringify(Array.from(set))); } catch (_) {}
  }

  const state = {
    view: 'services',
    netSection: 'routes',
    settingsSection: 'screen',
    prefs: loadPrefs(),
    dismissedSuggestions: loadDismissed(),
    svcFilter: 'all',
    svcSearch: '',
    mdnsSearch: '',
    machinesSearch: '',
    selectedMachineKey: null,
    expandedRowId: null,
    explainCache: {},
    status: null,
    httpsInfo: null,
    governance: null,
    onboardingQr: null,
    services: [],
    endpoints: [],
    evidence: [],
    mdns_records: [],
    dns_records: [],
    machines: [],
    links: [],
    knocks: [],
    offers: [],
    udp_bindings: [],
    attention: [],
    activity: [],
    eligible: [],
    incomingInvites: [],
    uncheckedEligible: new Set(),
    selectedKnocks: new Set(),
    recoveryWords: [],
    spotChecks: [],
    qrCardGenerated: false,
    pendingRemoveKey: null,
    connected: false,
  };
  window.__koiState = state;

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function showToast(msg, tone) {
    const box = document.getElementById('notices');
    if (!box) return;
    const el = document.createElement('div');
    el.className = 'toast' + (tone === 'amber' ? ' amber' : '');
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }
  window.__koiToast = showToast;

  function applyPrefs() {
    const b = document.body;
    b.classList.toggle('density-compact', state.prefs.density === 'compact');
    b.classList.toggle('text-large', state.prefs.text === 'large');
    b.classList.toggle('motion-reduced', state.prefs.motion === 'reduced');

    document.querySelectorAll('#svc-group-choices button[data-group]').forEach(btn => {
      btn.classList.toggle('chosen', btn.dataset.group === state.prefs.group);
    });
    document.querySelectorAll('button[data-pref]').forEach(btn => {
      btn.classList.toggle('chosen', state.prefs[btn.dataset.pref] === btn.dataset.val);
    });
    const railScreen = document.getElementById('set-rail-screen');
    if (railScreen) {
      railScreen.textContent = `${cap(state.prefs.density)}, ${state.prefs.text} text`;
    }
  }

  function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : ''; }

  function formatUptime(ms) {
    const secs = Math.floor((ms || 0) / 1000);
    if (secs < 60) return secs + 's';
    const mins = Math.floor(secs / 60);
    if (mins < 60) return mins + 'm ' + (secs % 60) + 's';
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return hrs + 'h ' + (mins % 60) + 'm';
    const days = Math.floor(hrs / 24);
    return days + 'd ' + (hrs % 24) + 'h';
  }

  function sanitizeLabel(name) {
    return (name || '').trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
  }

  function switchView(name, subTarget) {
    if (!document.getElementById('view-' + name)) return;
    state.view = name;
    document.querySelectorAll('.tabs .tab').forEach(btn => {
      const active = btn.dataset.view === name;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    });
    document.querySelectorAll('main > .view').forEach(sec => {
      sec.classList.toggle('active', sec.id === 'view-' + name);
    });
    if (name === 'network' && subTarget) switchNetSection(subTarget);
    if (name === 'settings' && subTarget) switchSettingsSection(subTarget);
    if (name === 'machines' && subTarget) {
      state.selectedMachineKey = subTarget;
      if (window.__koiRenderMachines) window.__koiRenderMachines();
    }
    if (name === 'status') renderStatusView();
    if (name === 'about') renderAbout();
  }
  window.__koiSwitchView = switchView;

  function switchNetSection(sec) {
    state.netSection = sec;
    document.querySelectorAll('#network-rail .rail-entry').forEach(btn => {
      const active = btn.dataset.netSection === sec;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'true');
      else btn.removeAttribute('aria-current');
    });
    document.querySelectorAll('[data-net-panel]').forEach(p => {
      p.hidden = p.dataset.netPanel !== sec;
    });
  }

  function switchSettingsSection(sec) {
    state.settingsSection = sec;
    document.querySelectorAll('#settings-rail .rail-entry').forEach(btn => {
      const active = btn.dataset.settingsSection === sec;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'true');
      else btn.removeAttribute('aria-current');
    });
    document.querySelectorAll('[data-settings-panel]').forEach(p => {
      p.hidden = p.dataset.settingsPanel !== sec;
    });
  }

  /* ============================ LAMPBAND & SUGGESTIONS ============================ */
  function renderLampband() {
    const word = document.getElementById('state-word');
    const facts = document.getElementById('state-facts');
    const chip = document.getElementById('context-chip');
    const machTab = document.getElementById('machines-tab');

    const info = state.httpsInfo || {};
    const posture = info.network_posture || { is_home_safe: true };
    const attnCount = state.attention.length;
    const isWorking = state.knocks.length > 0 || state.incomingInvites.length > 0;

    document.body.classList.remove('runtime-quiet', 'runtime-working', 'runtime-held', 'runtime-attention', 'runtime-offline');
    if (!state.connected) {
      document.body.classList.add('runtime-offline');
      if (word) word.textContent = 'Connecting';
    } else if (!posture.is_home_safe) {
      document.body.classList.add('runtime-held');
      if (word) word.textContent = 'Away';
    } else if (attnCount > 0 && state.attention.some(a => a.severity === 'danger')) {
      document.body.classList.add('runtime-attention');
      if (word) word.textContent = 'Attention';
    } else if (isWorking) {
      document.body.classList.add('runtime-working');
      if (word) word.textContent = 'Waiting';
    } else {
      document.body.classList.add('runtime-quiet');
      if (word) word.textContent = 'Ready';
    }

    const totalRoutes = ((info.routes || []).length) + ((info.mesh_routes || []).length);
    const items = [];
    if (state.machines.length > 0) items.push(`${state.machines.length} machine${state.machines.length === 1 ? '' : 's'}`);
    items.push(`${state.services.length} service${state.services.length === 1 ? '' : 's'}`);
    if (totalRoutes > 0) items.push(`${totalRoutes} route${totalRoutes === 1 ? '' : 's'}`);
    if (info.space_name && info.suffix) items.push(`${info.space_name}.${info.suffix}`);

    if (facts) {
      facts.innerHTML = items.map((t, i) => `<span class="fact">${i > 0 ? ' · ' : ''}${esc(t)}</span>`).join('');
    }
    if (chip && !IS_POND) {
      const gov = state.governance;
      if (state.machines.length > 0 && gov) {
        chip.hidden = false;
        chip.textContent = gov.has_operator_key ? 'Operator' : (gov.is_keeper ? 'Keeper' : 'Member');
      } else {
        chip.hidden = true;
      }
    }
    if (machTab) {
      if (state.machines.length === 0) machTab.dataset.tone = 'neutral';
      else if (state.knocks.length > 0 || state.eligible.length > 0 || state.attention.some(a => a.severity === 'warn')) machTab.dataset.tone = 'amber';
      else if (state.attention.some(a => a.severity === 'danger')) machTab.dataset.tone = 'danger';
      else machTab.dataset.tone = 'ok';
    }

    renderSuggestion();
  }
  window.__koiRenderLampband = renderLampband;

  function computeSuggestion() {
    if (IS_POND || state.prefs.suggestions === 'off' || !state.connected) return null;
    const info = state.httpsInfo || {};
    const posture = info.network_posture || { is_home_safe: true };
    const st = info.system_trust || {};

    const candidates = [];
    if (!posture.is_home_safe) {
      candidates.push({ id: 'away-net', tone: 'amber', text: 'Public network · Review', view: 'settings', sub: 'onboarding' });
    }
    if (state.incomingInvites.length > 0) {
      candidates.push({ id: 'incoming-' + state.incomingInvites.length, tone: 'blue', text: `LAN invite waiting · Review`, view: 'machines', sub: null });
    }
    if (state.machines.length > 0 && state.eligible.length > 0) {
      const n = state.eligible.length;
      candidates.push({ id: 'eligible-' + n, tone: 'blue', text: `${n} eligible machine${n === 1 ? '' : 's'} · Add`, view: 'machines', sub: '__eligible__' });
    }
    if (state.knocks.length > 0) {
      const n = state.knocks.length;
      candidates.push({ id: 'knocks-' + n, tone: 'blue', text: `${n} knock${n === 1 ? '' : 's'} waiting · Review`, view: 'machines', sub: '__knocks__' });
    }
    if (state.machines.length === 0) {
      candidates.push({ id: 'found-space', tone: 'blue', text: 'Create private space', view: 'machines', sub: null });
    }
    if (state.attention.some(a => a.subject === 'single_keeper') && state.machines.length > 1) {
      candidates.push({ id: 'single-keeper', tone: 'amber', text: 'Single keeper · Promote backup', view: 'machines', sub: null });
    }
    if (info.web_root_available && (!st.web_root_installed || !st.split_dns_configured)) {
      candidates.push({ id: 'enable-trust', tone: 'amber', text: 'Enable local HTTPS trust', view: 'settings', sub: 'trust' });
    }

    for (const c of candidates) {
      if (!state.dismissedSuggestions.has(c.id)) return c;
    }
    return null;
  }

  function renderSuggestion() {
    const wrap = document.getElementById('suggestion-wrap');
    const text = document.getElementById('suggestion-text');
    if (!wrap || !text) return;
    const s = computeSuggestion();
    state.activeSuggestion = s;
    if (!s) {
      wrap.hidden = true;
      return;
    }
    wrap.hidden = false;
    wrap.dataset.tone = s.tone || 'blue';
    text.textContent = s.text;
  }

  /* ============================ UNIFIED SERVICES CATALOG (4-LENS) ============================ */
  function buildUnifiedCatalog() {
    const info = state.httpsInfo || {};
    const dnsOk = !!(info.system_trust && info.system_trust.split_dns_configured);
    const localMachine = info.machine_name || (state.machines.find(m => m.is_local)?.name) || 'this-machine';
    const items = [];
    const seenKeys = new Set();

    // 1. Local HTTPS routes — correlate strictly by authoritative endpoint_id / service_id
    //    projected by Koi's router (never guess from display names).
    const endpointsById = new Map();
    for (const ep of state.endpoints) endpointsById.set(ep.endpoint_id, ep);

    for (const r of (info.routes || [])) {
      const id = 'route:local:' + r.fqdn;
      seenKeys.add(id);
      const matchedEp = r.endpoint_id ? (endpointsById.get(r.endpoint_id) || null) : null;
      // Route and endpoint snapshots can arrive separately. A healthy sibling
      // says nothing about this upstream while its own row is missing.
      const attributedCond = matchedEp?.condition || (matchedEp ? 'found' : null);

      let edge = 'edge-neutral';
      let stateLabel = 'NEEDS SPLIT-DNS';
      let upstreamHealthFact = 'No upstream probe attributed';
      if (!info.active) {
        edge = 'edge-amber';
        stateLabel = 'TLS INACTIVE';
        upstreamHealthFact = 'TLS front-door is not listening yet';
      } else if (r.source === 'builtin') {
        edge = dnsOk ? 'edge-blue' : 'edge-neutral';
        stateLabel = dnsOk ? 'TLS FRONT-DOOR' : 'NEEDS SPLIT-DNS';
        upstreamHealthFact = 'Built-in Koi daemon';
      } else if (attributedCond === 'not_responding') {
        edge = 'edge-danger';
        stateLabel = 'UPSTREAM DOWN';
        upstreamHealthFact = `Probe failed on ${r.upstream} (not_responding)`;
      } else if (attributedCond === 'stale') {
        edge = 'edge-amber';
        stateLabel = 'UPSTREAM STALE';
        upstreamHealthFact = `Provider coverage unavailable for ${r.upstream} (stale)`;
      } else if (matchedEp?.ready) {
        edge = dnsOk ? 'edge-ok' : 'edge-neutral';
        stateLabel = dnsOk ? 'TLS + UPSTREAM OK' : 'UPSTREAM OK · NEEDS DNS';
        upstreamHealthFact = `Readiness confirmed for ${r.upstream}`;
      } else if (attributedCond) {
        edge = dnsOk ? 'edge-blue' : 'edge-neutral';
        stateLabel = dnsOk ? 'TLS LISTENING · UNPROBED' : 'NEEDS SPLIT-DNS';
        upstreamHealthFact = `Awaiting probe on ${r.upstream} (${attributedCond})`;
      } else {
        edge = dnsOk ? 'edge-blue' : 'edge-neutral';
        stateLabel = dnsOk ? 'TLS CONFIGURED' : 'NEEDS SPLIT-DNS';
        upstreamHealthFact = 'Route configured; no upstream health evidence attributed';
      }

      const routeFacts = {
        Route: `Configured (${r.source})`,
        FQDN: r.fqdn,
        DNS: dnsOk ? `Configured via ${info.system_trust?.split_dns_method || 'split-dns'}` : 'Split-DNS not configured',
        TLS: info.active ? `Front-door listening on ${info.listen_addr || '443'}` : 'Front-door inactive',
        Upstream: r.upstream,
        UpstreamHealth: upstreamHealthFact,
        ClientReachability: 'Not independently verified from another device',
        LoopbackOnly: String(!!r.loopback_only)
      };
      if (r.service_id) routeFacts.ServiceID = r.service_id;
      if (r.endpoint_id) routeFacts.EndpointID = r.endpoint_id;

      items.push({
        id,
        category: 'HTTPS Apps & Routes',
        catRank: 1,
        scopeTag: 'https',
        name: r.source === 'builtin' ? `Koi (${localMachine})` : r.prefix,
        displayUrl: r.url,
        href: dnsOk ? r.url : null,
        machine: localMachine,
        protocol: 'https',
        subtitle: r.upstream ? `${r.fqdn} → ${r.upstream}` : r.fqdn,
        edge,
        stateLabel,
        source: r.source,
        unmapPrefix: (!IS_POND && r.source === 'operator') ? r.prefix : null,
        explainTarget: r.endpoint_id || r.service_id || null,
        facts: routeFacts
      });
    }

    // 2. Verified Mesh HTTPS routes via mDNS
    for (const mr of (info.mesh_routes || [])) {
      const id = 'route:mesh:' + mr.fqdn;
      seenKeys.add(id);
      const meshFacts = {
        FQDN: mr.fqdn,
        Machine: mr.machine,
        Address: `${mr.address}:${mr.port}`,
        Verification: 'Signed Certmesh roster + mDNS',
        UpstreamHealth: 'Not locally probed (remote peer announcement)',
        ClientReachability: 'Not independently verified from this host'
      };
      if (mr.service_id) meshFacts.ServiceID = mr.service_id;
      if (mr.endpoint_id) meshFacts.EndpointID = mr.endpoint_id;

      items.push({
        id,
        category: 'HTTPS Apps & Routes',
        catRank: 1,
        scopeTag: 'https',
        name: mr.prefix === 'koi' ? `Koi (${mr.machine})` : mr.prefix,
        displayUrl: mr.url,
        href: dnsOk ? mr.url : null,
        machine: mr.machine,
        protocol: '_koi-route._tcp',
        subtitle: `${mr.fqdn} · ${mr.address}:${mr.port}`,
        edge: dnsOk ? 'edge-blue' : 'edge-neutral',
        stateLabel: dnsOk ? 'MESH ANNOUNCED' : 'MESH ROUTE',
        source: 'mdns-verified',
        explainTarget: mr.endpoint_id || mr.service_id || null,
        facts: meshFacts
      });
    }

    // 3. Kernel services (MCP, Containers, LAN mDNS)
    const epsBySvc = new Map();
    for (const ep of state.endpoints) {
      if (!epsBySvc.has(ep.service_id)) epsBySvc.set(ep.service_id, []);
      epsBySvc.get(ep.service_id).push(ep);
    }

    for (const svc of state.services) {
      const kindLower = (svc.kind || '').toLowerCase();
      // Hide raw internal door/route offers and operator-route mirrors already displayed under HTTPS Apps & Routes.
      if (
        kindLower === '_koi-door._tcp' ||
        kindLower === '_koi-route._tcp' ||
        svc.owner === 'operator-route'
      ) continue;

      const eps = epsBySvc.get(svc.service_id) || [];
      const firstEp = eps[0];
      const rawHost = svc.host || (firstEp && firstEp.host) || '';
      const host = rawHost.replace(/\.local$/i, '') || 'lan';
      const addrPort = svc.primary_url || (firstEp ? `${firstEp.address}:${firstEp.port}` : 'no endpoint');
      const isMcp = kindLower === '_mcp._tcp' || kindLower.includes('ollama') || (svc.name || '').toLowerCase().includes('mcp');
      const isWorkload = svc.origin === 'docker' || svc.origin === 'podman' || svc.origin === 'kubernetes';

      const category = isMcp
        ? 'AI & MCP Endpoints'
        : (isWorkload ? 'Containers & Workloads' : 'Discovered on LAN (mDNS)');
      const catRank = isMcp ? 2 : (isWorkload ? 3 : 4);
      const scopeTag = isMcp ? 'mcp' : (isWorkload ? 'workloads' : 'lan');

      let mcpCopyUrl = null;
      if (isMcp && info.suffix) {
        const cleanHost = sanitizeLabel(host);
        if ((svc.name || '').toLowerCase().startsWith('koi-mcp-') && cleanHost) {
          mcpCopyUrl = `https://koi.${cleanHost}.${info.suffix}/v1/mcp`;
        } else if (firstEp) {
          mcpCopyUrl = `http://${firstEp.address}:${firstEp.port}`;
        } else if (svc.primary_url) {
          mcpCopyUrl = svc.primary_url.startsWith('http') ? svc.primary_url : `http://${svc.primary_url}`;
        }
      }

      const cond = (svc.condition || (svc.ready ? 'ready' : 'found')).toLowerCase();
      const ready = !!svc.ready || cond === 'ready' || cond === 'responding';
      const failed = cond === 'not_responding' || cond === 'failing' || cond === 'unhealthy';
      const degraded = cond === 'degraded' || cond === 'stale';
      const edge = ready
        ? 'edge-ok'
        : (failed ? 'edge-danger' : (degraded ? 'edge-amber' : (isMcp ? 'edge-blue' : 'edge-neutral')));

      items.push({
        id: 'svc:' + svc.service_id,
        category,
        catRank,
        scopeTag,
        name: svc.name,
        machine: host,
        protocol: svc.kind || 'unknown',
        subtitle: `${addrPort} · ${svc.origin || 'mdns'}`,
        edge,
        stateLabel: cond.toUpperCase(),
        mcpCopyUrl,
        explainTarget: svc.service_id,
        facts: {
          ServiceID: svc.service_id,
          Type: svc.kind,
          Host: host,
          Endpoint: addrPort,
          Origin: svc.origin,
          Condition: cond
        }
      });
    }

    return items;
  }

  function renderServices() {
    const container = document.getElementById('services-catalog');
    if (!container) return;

    let items = buildUnifiedCatalog();
    if (state.svcFilter !== 'all') {
      items = items.filter(it => it.scopeTag === state.svcFilter);
    }
    const q = state.svcSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(it =>
        it.name.toLowerCase().includes(q) ||
        it.machine.toLowerCase().includes(q) ||
        it.protocol.toLowerCase().includes(q) ||
        it.subtitle.toLowerCase().includes(q)
      );
    }

    if (items.length === 0) {
      container.innerHTML = `<div class="pane-card"><p class="muted" style="margin:0">No services match this view. Try switching scope to <strong>All</strong> or mapping a local app.</p></div>`;
      return;
    }

    const groupMode = state.prefs.group || 'category';
    const groups = new Map();

    if (groupMode === 'name') {
      items.sort((a, b) => a.name.localeCompare(b.name));
      groups.set('All services (A–Z)', items);
    } else if (groupMode === 'machine') {
      items.sort((a, b) => a.machine.localeCompare(b.machine) || a.name.localeCompare(b.name));
      for (const it of items) {
        const key = it.machine || 'Other LAN';
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(it);
      }
    } else if (groupMode === 'protocol') {
      items.sort((a, b) => a.protocol.localeCompare(b.protocol) || a.name.localeCompare(b.name));
      for (const it of items) {
        const key = it.protocol || 'other';
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(it);
      }
    } else {
      items.sort((a, b) => a.catRank - b.catRank || a.name.localeCompare(b.name));
      for (const it of items) {
        if (!groups.has(it.category)) groups.set(it.category, []);
        groups.get(it.category).push(it);
      }
    }

    let html = '';
    for (const [groupName, rows] of groups.entries()) {
      const collapsibleLan = groupMode === 'category' && groupName === 'Discovered on LAN (mDNS)' && groups.size > 1 && !q;
      const rowsHtml = rows.map(renderServiceRow).join('');
      if (collapsibleLan) {
        html += `
          <details class="catalog-group">
            <summary class="group-header-row" style="cursor:pointer;list-style:none">
              <span class="group-head">${esc(groupName)}</span>
              <span class="group-count">${rows.length} discovered · click to expand</span>
            </summary>
            <div class="row-list">${rowsHtml}</div>
          </details>`;
      } else {
        html += `
          <div class="catalog-group">
            <div class="group-header-row">
              <span class="group-head">${esc(groupName)}</span>
              <span class="group-count">${rows.length}</span>
            </div>
            <div class="row-list">${rowsHtml}</div>
          </div>`;
      }
    }
    container.innerHTML = html;
  }

  function renderServiceRow(it) {
    const expanded = state.expandedRowId === it.id;
    const openBtn = it.href
      ? `<a class="ghost-button" href="${esc(it.href)}" target="_blank" rel="noopener">Open</a>`
      : '';
    const copyMcpBtn = it.mcpCopyUrl
      ? `<button class="ghost-button" type="button" data-copy-val="${esc(it.mcpCopyUrl)}">Copy MCP URL</button>`
      : '';
    const unmapBtn = it.unmapPrefix
      ? `<button class="ghost-button" type="button" data-unmap-prefix="${esc(it.unmapPrefix)}">Unmap</button>`
      : '';
    const explainBtn = it.explainTarget
      ? `<button class="ghost-button" type="button" data-explain-target="${esc(it.explainTarget)}" data-explain-row="${esc(it.id)}">Explain</button>`
      : '';

    let detailsHtml = '';
    if (expanded) {
      const kv = Object.entries(it.facts || {}).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
      const exp = state.explainCache[it.id];
      const expHtml = exp
        ? `<div style="margin-top:12px;padding-top:10px;border-top:1px solid var(--line)">
             <div class="kicker" style="margin-bottom:6px">CAUSAL EXPLANATION</div>
             <div style="color:var(--ink-2);font-size:12.5px;margin-bottom:6px">${esc(exp.verdict || exp.summary || '')}</div>
             <pre class="code-block">${esc((exp.steps || []).map(s => `[${s.status}] ${s.layer || s.stage || 'step'} (${s.observer || 'koi'}): ${s.detail}`).join('\n') || JSON.stringify(exp, null, 2))}</pre>
             ${exp.next_action ? `<div class="muted" style="font-size:12px;margin-top:6px">Next: ${esc(exp.next_action)}</div>` : ''}
           </div>`
        : '';
      detailsHtml = `<div class="row-details"><dl class="detail-kv">${kv}</dl>${expHtml}</div>`;
    }

    return `
      <div>
        <div class="row ${it.edge}">
          <div class="row-main">
            <button class="row-name-btn" type="button" data-toggle-row="${esc(it.id)}" aria-expanded="${expanded}">
              <span class="row-title-text">${esc(it.name)}</span>
            </button>
            <div class="row-sub">${esc(it.subtitle)}</div>
          </div>
          <div class="row-col-mid tag">${esc(it.stateLabel)}</div>
          <div class="row-col-mid mono muted" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(it.machine)}</div>
          <div class="row-actions">${openBtn}${copyMcpBtn}${unmapBtn}${explainBtn}</div>
        </div>
        ${detailsHtml}
      </div>`;
  }

  /* ============================ NETWORK VIEW ============================ */
  function renderNetwork() {
    const info = state.httpsInfo || {};
    const localRoutes = info.routes || [];
    const meshRoutes = info.mesh_routes || [];
    const totalRoutes = localRoutes.length + meshRoutes.length;

    const rRoutes = document.getElementById('net-rail-routes');
    const rDns = document.getElementById('net-rail-dns');
    const rMdns = document.getElementById('net-rail-mdns');
    const rUdp = document.getElementById('net-rail-udp');
    const rAct = document.getElementById('net-rail-activity');
    if (rRoutes) rRoutes.textContent = `${totalRoutes} active`;
    if (rDns) rDns.textContent = `${state.dns_records.length} records`;
    if (rMdns) rMdns.textContent = `${state.mdns_records.length} records`;
    if (rUdp) rUdp.textContent = `${state.udp_bindings.length} bindings`;
    if (rAct) rAct.textContent = `${state.activity.length} recent`;

    // 1. HTTPS Routes panel
    const routesBody = document.getElementById('net-routes-body');
    const routesActions = document.getElementById('net-routes-actions');
    if (routesActions) {
      routesActions.innerHTML = (!IS_POND && info.web_root_available)
        ? `<button class="ghost-button" type="button" id="net-phone-btn">Connect Phone / Router</button>
           <a class="ghost-button" href="/v1/certmesh/web-root" download>Download Web Root (.crt)</a>`
        : (info.web_root_available ? `<a class="ghost-button" href="/v1/certmesh/web-root" download>Download Web Root (.crt)</a>` : '');
    }
    if (routesBody) {
      const dnsOk = !!(info.system_trust && info.system_trust.split_dns_configured);
      const localHtml = localRoutes.map(r => `
        <div class="row ${dnsOk ? 'edge-blue' : 'edge-neutral'}">
          <div class="row-main">
            <div class="row-title-text mono" style="color:var(--ink)">${esc(r.url)}</div>
            <div class="row-sub">${r.upstream ? '→ ' + esc(r.upstream) + ' · ' : ''}${esc(r.source)}</div>
          </div>
          <div class="row-col-mid tag">${r.loopback_only ? 'LOOPBACK' : 'LOCAL'}</div>
          <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(info.machine_name || 'local')}</div>
          <div class="row-actions">
            ${dnsOk ? `<a class="ghost-button" href="${esc(r.url)}" target="_blank" rel="noopener">Open</a>` : ''}
            ${(!IS_POND && r.source === 'operator') ? `<button class="ghost-button" type="button" data-unmap-prefix="${esc(r.prefix)}">Unmap</button>` : ''}
          </div>
        </div>`).join('');
      const meshHtml = meshRoutes.map(mr => `
        <div class="row ${dnsOk ? 'edge-ok' : 'edge-neutral'}">
          <div class="row-main">
            <div class="row-title-text mono" style="color:var(--ink)">${esc(mr.url)}</div>
            <div class="row-sub">${esc(mr.address)}:${esc(mr.port)} · roster-verified mDNS</div>
          </div>
          <div class="row-col-mid tag">MESH</div>
          <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(mr.machine)}</div>
          <div class="row-actions">
            ${dnsOk ? `<a class="ghost-button" href="${esc(mr.url)}" target="_blank" rel="noopener">Open</a>` : ''}
          </div>
        </div>`).join('');
      const mapForm = IS_POND ? '' : `
        <form id="net-route-form" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
          <input class="input mono" id="net-route-prefix" type="text" placeholder="prefix (e.g. grafana)" style="width:200px" required>
          <input class="input mono" id="net-route-upstream" type="text" placeholder="port or addr (e.g. 3000)" style="width:200px" required>
          <button class="primary-button" type="submit">Map route</button>
        </form>`;
      routesBody.innerHTML = (localHtml + meshHtml || '<p class="muted" style="margin:0">No active HTTPS routes yet. Create or join a space to activate local TLS 1.3.</p>') + mapForm;
    }

    // 2. DNS records
    const dnsLabel = document.getElementById('dns-count-label');
    if (dnsLabel) dnsLabel.textContent = `${state.dns_records.length} records`;
    const dnsFormSlot = document.getElementById('net-dns-form-slot');
    if (dnsFormSlot && !IS_POND && !dnsFormSlot.dataset.bound) {
      dnsFormSlot.dataset.bound = '1';
      dnsFormSlot.innerHTML = `
        <form id="dns-add-form" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
          <input class="input mono" id="dns-name" type="text" placeholder="nas.internal" style="flex:1;min-width:180px" required>
          <input class="input mono" id="dns-rtype" type="text" value="A" style="width:72px" required>
          <input class="input mono" id="dns-value" type="text" placeholder="192.168.1.50" style="flex:1;min-width:160px" required>
          <button class="primary-button" type="submit">Put record</button>
        </form>`;
    }
    const dnsList = document.getElementById('dns-records-list');
    if (dnsList) {
      dnsList.innerHTML = state.dns_records.length
        ? state.dns_records.map(r => `
            <div class="row ${r.owner === 'operator' ? 'edge-blue' : 'edge-ok'}">
              <div class="row-main"><div class="mono" style="color:var(--ink)">${esc(r.fqdn)}</div></div>
              <div class="row-col-mid tag">${esc(r.rtype)}</div>
              <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(r.value)}</div>
              <div class="tag">${esc(r.owner)}</div>
            </div>`).join('')
        : '<p class="muted" style="margin:0">No DNS records in local zone.</p>';
    }

    // 3. Raw mDNS records
    const mdnsList = document.getElementById('mdns-records-list');
    if (mdnsList) {
      const mq = state.mdnsSearch.trim().toLowerCase();
      const filtered = mq
        ? state.mdns_records.filter(r =>
            (r.instance || '').toLowerCase().includes(mq) ||
            (r.service_type || '').toLowerCase().includes(mq) ||
            (r.host || '').toLowerCase().includes(mq) ||
            (r.address || '').toLowerCase().includes(mq))
        : state.mdns_records;
      mdnsList.innerHTML = filtered.length
        ? filtered.map(r => `
            <div class="row edge-neutral">
              <div class="row-main">
                <div class="row-title-text" style="color:var(--ink)">${esc(r.instance)}</div>
                <div class="row-sub">${esc(r.service_type)} · ${esc(r.host)}</div>
              </div>
              <div class="row-col-mid tag">${esc(r.interface)}</div>
              <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(r.address)}:${esc(r.port)}</div>
              <div class="mono muted" style="font-size:11px">TTL ${esc(r.ttl_secs)}s</div>
            </div>`).join('')
        : '<p class="muted" style="margin:0">No raw mDNS records observed.</p>';
    }

    // 4. UDP bindings
    const udpLabel = document.getElementById('udp-count-label');
    if (udpLabel) udpLabel.textContent = `${state.udp_bindings.length} bindings`;
    const udpList = document.getElementById('udp-bindings-list');
    if (udpList) {
      udpList.innerHTML = state.udp_bindings.length
        ? state.udp_bindings.map(u => {
            const addr = u.bind_addr || `${u.address}:${u.port}`;
            const subs = u.subscriber_count != null ? u.subscriber_count : (u.subscribers || 0);
            return `
            <div class="row edge-blue">
              <div class="row-main"><div class="mono" style="color:var(--ink)">${esc(addr)}</div></div>
              <div class="row-col-mid tag">${esc(u.state || 'bound')}</div>
              <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(subs)} subscriber${subs === 1 ? '' : 's'}</div>
              <div class="mono muted" style="font-size:11px">${esc(u.network_scope || u.binding_key)}</div>
            </div>`;
          }).join('')
        : '<p class="muted" style="margin:0">No active host UDP bindings. Sockets open only on subscriber demand.</p>';
    }

    // 5. Activity
    const actLabel = document.getElementById('activity-count-label');
    if (actLabel) actLabel.textContent = `${state.activity.length} events`;
    const actList = document.getElementById('activity-list');
    if (actList) {
      actList.innerHTML = state.activity.length
        ? state.activity.slice().reverse().slice(0, 60).map(ev => `
            <div class="row edge-neutral">
              <div class="row-main">
                <div class="row-title-text" style="color:var(--ink-2)">${esc(ev.summary)}</div>
                <div class="row-sub">${esc(ev.kind)} · ${esc(ev.subject)}</div>
              </div>
              <div class="row-col-mid tag">EVENT</div>
              <div class="row-col-mid mono muted" style="font-size:11px">#${esc(ev.seq)}</div>
              <div></div>
            </div>`).join('')
        : '<p class="muted" style="margin:0">No operational transitions recorded yet.</p>';
    }
  }

  /* ============================ STATUS (4-CARD GRID) ============================ */
  function buildRevision(build, short = false) {
    const sha = build?.git_revision;
    if (!sha) return 'unknown';
    return (short ? sha.slice(0, 12) : sha) + (build.modified ? ' (modified)' : '');
  }

  function renderStatusView() {
    const line = document.getElementById('status-summary-line');
    const grid = document.getElementById('status-diagnostic-grid');
    const attnList = document.getElementById('status-attention-list');
    const colophon = document.getElementById('status-colophon');
    const st = state.status;
    const info = state.httpsInfo || {};
    const trust = info.system_trust || {};
    const posture = info.network_posture || { is_home_safe: true };

    if (line) {
      if (!st) {
        line.textContent = 'Waiting for daemon status…';
      } else {
        const spacePart = info.space_name ? `in space ${info.space_name} (${state.machines.length} machines)` : 'outside a private space';
        line.textContent = `Koi is running ${spacePart}; ${state.services.length} services and ${(info.routes || []).length + (info.mesh_routes || []).length} HTTPS routes active.`;
      }
    }

    const joinedLinks = state.links.filter(l => l.state === 'joined').length;
    const cards = [
      {
        sev: state.connected ? 'passing' : 'failing',
        label: state.connected ? 'Passing' : 'Failing',
        title: 'Koi Daemon',
        desc: state.connected
          ? `Running and streaming live updates (${state.mdns_records.length} mDNS records, ${state.offers.length} offers).`
          : 'Unable to reach local Koi daemon SSE stream.'
      },
      {
        sev: state.machines.length > 0 ? (state.attention.some(a => a.category === 'certmesh' && a.severity === 'danger') ? 'failing' : (state.attention.some(a => a.subject === 'single_keeper') ? 'warning' : 'passing')) : 'warning',
        label: state.machines.length > 0 ? (state.attention.some(a => a.subject === 'single_keeper') ? 'Warning' : 'Passing') : 'Outside',
        title: 'Certmesh Space',
        desc: state.machines.length > 0
          ? `${info.space_name || 'Active space'}: ${state.machines.length} members, ${joinedLinks} live peer link${joinedLinks === 1 ? '' : 's'}.`
          : 'Not yet in a private space. Create or join one under Machines.'
      },
      {
        sev: (info.active && trust.web_root_installed) ? 'passing' : 'warning',
        label: (info.active && trust.web_root_installed) ? 'Locally trusted' : 'Pending',
        title: 'HTTPS & Web Root',
        desc: (info.active && trust.web_root_installed)
          ? `TLS 1.3 on ${info.listen_addr || ':443'}. This machine trusts the Web Root (${trust.web_root_scope}).` +
            (info.web_revocation_available === false
              ? ' Koi certificates have no revocation service. Clients requiring that check, including Windows curl with Schannel, can reject them.'
              : '')
          : (trust.detail || 'Activates automatically once a space is active.')
      },
      {
        sev: (!posture.is_home_safe) ? 'warning' : (trust.split_dns_configured ? 'passing' : 'warning'),
        label: (!posture.is_home_safe) ? 'Away' : (trust.split_dns_configured ? 'Passing' : 'Pending'),
        title: 'Split-DNS & Network',
        desc: !posture.is_home_safe
          ? (posture.reason || 'Public network detected — LAN onboarding paused.')
          : (trust.split_dns_configured
              ? `*.${info.suffix || 'internal'} resolving via ${trust.split_dns_method}. ${posture.reason || ''}`
              : 'Install whole-machine service for automatic OS split-DNS.')
      }
    ];

    if (grid) {
      grid.innerHTML = cards.map(c => `
        <div class="card">
          <div class="severity ${c.sev}"><span class="dot"></span>${esc(c.label)}</div>
          <h2>${esc(c.title)}</h2>
          <p>${esc(c.desc)}</p>
        </div>`).join('');
    }

    if (attnList) {
      if (state.attention.length === 0) {
        attnList.innerHTML = '<p class="muted" style="margin:0;font-size:12.5px">No attention items. Everything looks calm.</p>';
      } else {
        attnList.innerHTML = state.attention.map(a => `
          <div class="strip ${a.severity === 'warn' || a.severity === 'danger' ? 'amber' : ''}">
            <div style="min-width:0;flex:1">
              <div class="tag" style="color:${a.severity === 'danger' ? 'var(--danger)' : 'var(--amber)'}">${esc(a.category)} · ${esc(a.subject)}</div>
              <div style="color:var(--ink);font-size:13px;margin-top:4px">${esc(a.summary)}</div>
              <div class="muted" style="font-size:12px;margin-top:2px">${esc(a.next_action)}</div>
            </div>
          </div>`).join('');
      }
    }

    if (colophon && st) {
      const build = st.build ? ` · Git ${buildRevision(st.build, true)} · ${st.build.target}` : '';
      const instance = st.instance_id ? ` · Instance ${st.instance_id}` : '';
      colophon.textContent = `Koi ${st.version}${build}${instance} · State revision #${st.revision} · Uptime ${formatUptime(st.uptime_ms)}`;
    }
  }

  /* ============================ ABOUT (HOLOGRAPHIC TCG CARD) ============================ */
  function armHolographicCard() {
    const card = document.getElementById('about-card');
    if (!card || card.dataset.armed) return;
    card.dataset.armed = '1';
    card.addEventListener('pointermove', (ev) => {
      const box = card.getBoundingClientRect();
      const x = ((ev.clientX - box.left) / box.width) * 100;
      const y = ((ev.clientY - box.top) / box.height) * 100;
      card.style.setProperty('--mx', x.toFixed(1) + '%');
      card.style.setProperty('--my', y.toFixed(1) + '%');
      card.style.setProperty('--gx', ((50 - x) / 6).toFixed(1) + 'px');
      card.style.setProperty('--gy', ((50 - y) / 6).toFixed(1) + 'px');
      card.style.setProperty('--holo', '1');
    });
    card.addEventListener('pointerleave', () => {
      card.style.setProperty('--holo', '0');
    });
  }

  function renderAbout() {
    armHolographicCard();
    const facts = document.getElementById('about-facts');
    const verBadge = document.getElementById('about-card-ver');
    const st = state.status;
    const info = state.httpsInfo || {};
    const ver = st?.version || 'Unknown';
    if (verBadge) {
      const shortVer = ver.split('.').slice(0, 2).join('.');
      verBadge.textContent = shortVer || '0.1';
    }
    if (facts) {
      const spaceText = info.space_name ? `${info.space_name} (*.${info.suffix || 'internal'})` : 'Not in a space yet';
      const trustText = info.system_trust && info.system_trust.web_root_installed
        ? `Trusted (${info.system_trust.web_root_scope}) · ${info.system_trust.split_dns_method}`
        : 'Per-user / unprivileged';
      const rows = [
        ['Version', ver],
        ['Git commit', buildRevision(st?.build)],
        ['Build target', st?.build?.target || 'Unknown'],
        ['Architecture', st?.build?.arch || 'Unknown'],
        ['Instance', st?.instance_id || 'Unknown'],
        ['Space', spaceText],
        ['Machines', `${state.machines.length} in roster`],
        ['Services', `${state.services.length} observed on this network`],
        ['HTTPS Trust', trustText],
        ['License', 'Apache-2.0 OR MIT'],
      ];
      facts.innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
    }
  }

  /* ============================ COMMAND PALETTE (Ctrl K) ============================ */
  function openPalette() {
    const pal = document.getElementById('palette');
    const inp = document.getElementById('palette-query');
    if (!pal || !inp) return;
    pal.hidden = false;
    inp.value = '';
    renderPaletteResults('');
    setTimeout(() => inp.focus(), 10);
  }
  function closePalette() {
    const pal = document.getElementById('palette');
    if (pal) pal.hidden = true;
  }

  function renderPaletteResults(query) {
    const box = document.getElementById('palette-results');
    if (!box) return;
    const q = query.trim().toLowerCase();
    const hits = [];

    for (const it of buildUnifiedCatalog()) {
      if (!q || it.name.toLowerCase().includes(q) || it.subtitle.toLowerCase().includes(q) || it.machine.toLowerCase().includes(q)) {
        hits.push({
          kind: it.href ? 'HTTPS' : 'SVC',
          title: it.name,
          sub: it.subtitle,
          href: it.href,
          action: () => { switchView('services'); state.expandedRowId = it.id; renderServices(); }
        });
      }
    }
    if (!IS_POND) {
      for (const m of state.machines) {
        if (!q || m.name.toLowerCase().includes(q) || (m.duties || '').toLowerCase().includes(q)) {
          hits.push({
            kind: 'HOST',
            title: m.name,
            sub: `${m.duties || 'member'} · epoch ${m.adopted_epoch} #${m.adopted_number}`,
            action: () => switchView('machines', m.machine_key_id)
          });
        }
      }
    }
    for (const r of state.dns_records) {
      if (!q || r.fqdn.toLowerCase().includes(q) || r.value.toLowerCase().includes(q)) {
        hits.push({
          kind: 'DNS',
          title: r.fqdn,
          sub: `${r.rtype} ${r.value} (${r.owner})`,
          action: () => switchView('network', 'dns')
        });
      }
    }

    const sliced = hits.slice(0, 24);
    if (sliced.length === 0) {
      box.innerHTML = `<div style="padding:20px;text-align:center;color:var(--ink-4);font-size:12.5px">No matches for "${esc(query)}".</div>`;
      return;
    }
    state.paletteHits = sliced;
    box.innerHTML = sliced.map((h, i) => `
      <button class="hit" type="button" data-hit-idx="${i}">
        <span class="hit-kind">${esc(h.kind)}</span>
        <span><strong>${esc(h.title)}</strong><small>${esc(h.sub)}</small></span>
        <span class="muted" style="font-size:11px">${h.href ? 'Open ↗' : 'Jump →'}</span>
      </button>`).join('');
  }

  /* ============================ LIVE DATA & MULTIPLEXED SSE ============================ */
  async function refreshStatus() {
    try {
      const res = await window.koiHttp.request('/v1/status');
      if (res.ok) {
        state.status = await res.json();
        renderStatusView();
        renderAbout();
      }
    } catch (_) {}
  }

  async function refreshHttpsInfo() {
    try {
      const res = await window.koiHttp.request('/v1/certmesh/https-info');
      if (res.ok) {
        state.httpsInfo = await res.json();
        renderAll();
      }
    } catch (_) {}
    if (!IS_POND && window.__koiRefreshOperatorExtras) {
      window.__koiRefreshOperatorExtras();
    }
  }
  window.__koiRefreshHttpsInfo = refreshHttpsInfo;

  function renderAll() {
    renderLampband();
    renderServices();
    renderNetwork();
    renderStatusView();
    renderAbout();
    if (!IS_POND && window.__koiRenderOperator) window.__koiRenderOperator();
  }
  window.__koiRenderAll = renderAll;

  function applyTable(name, rows) {
    if (Object.prototype.hasOwnProperty.call(state, name)) {
      state[name] = Array.isArray(rows) ? rows : [];
    }
  }

  function startUiStream() {
    const es = window.koiHttp.events('/v1/watch/ui');
    es.onopen = () => {
      state.connected = true;
      renderLampband();
    };
    es.onerror = () => {
      state.connected = false;
      renderLampband();
    };
    es.addEventListener('snapshot', (ev) => {
      try {
        const snap = JSON.parse(ev.data);
        state.connected = true;
        if (snap.tables) {
          for (const [k, v] of Object.entries(snap.tables)) applyTable(k, v);
        }
        if (snap.activity) state.activity = snap.activity;
        if (snap.https_info) state.httpsInfo = snap.https_info;
        renderAll();
      } catch (_) {}
    });
    es.addEventListener('table', (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        const tbl = msg.source || msg.table;
        const rows = (msg.answer && Array.isArray(msg.answer.value))
          ? msg.answer.value
          : (Array.isArray(msg.rows) ? msg.rows : []);
        if (tbl) applyTable(tbl, rows);
        renderAll();
      } catch (err) {
        console.error('koi sse table error:', err);
      }
    });
    es.addEventListener('https_info', (ev) => {
      try {
        state.httpsInfo = JSON.parse(ev.data);
        renderAll();
      } catch (err) {
        console.error('koi sse https_info error:', err);
      }
    });
    es.addEventListener('activity', (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (Array.isArray(msg.events)) {
          state.activity = msg.events;
        } else if (msg && msg.event === 'item' && msg.data) {
          state.activity.push(msg.data);
          if (state.activity.length > 200) state.activity.shift();
        } else if (msg && msg.seq != null) {
          state.activity.push(msg);
          if (state.activity.length > 200) state.activity.shift();
        }
        renderNetwork();
      } catch (err) {
        console.error('koi sse activity error:', err);
      }
    });
  }

  /* ============================ EVENT WIRING ============================ */
  function bootShared() {
    applyPrefs();
    armHolographicCard();

    document.querySelectorAll('.tabs .tab').forEach(btn => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('#network-rail .rail-entry').forEach(btn => {
      btn.addEventListener('click', () => switchNetSection(btn.dataset.netSection));
    });
    document.querySelectorAll('#settings-rail .rail-entry').forEach(btn => {
      btn.addEventListener('click', () => switchSettingsSection(btn.dataset.settingsSection));
    });

    document.getElementById('svc-group-choices')?.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-group]');
      if (!btn) return;
      state.prefs.group = btn.dataset.group;
      savePrefs(state.prefs);
      applyPrefs();
      renderServices();
    });
    document.getElementById('svc-filter-chips')?.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-filter]');
      if (!btn) return;
      state.svcFilter = btn.dataset.filter;
      document.querySelectorAll('#svc-filter-chips .filter-chip').forEach(c => c.classList.toggle('active', c === btn));
      renderServices();
    });
    document.getElementById('svc-search')?.addEventListener('input', (ev) => {
      state.svcSearch = ev.target.value;
      renderServices();
    });
    document.getElementById('mdns-filter')?.addEventListener('input', (ev) => {
      state.mdnsSearch = ev.target.value;
      renderNetwork();
    });

    document.getElementById('services-catalog')?.addEventListener('click', async (ev) => {
      const tog = ev.target.closest('button[data-toggle-row]');
      if (tog) {
        const id = tog.dataset.toggleRow;
        state.expandedRowId = (state.expandedRowId === id) ? null : id;
        renderServices();
        return;
      }
      const copyBtn = ev.target.closest('button[data-copy-val]');
      if (copyBtn) {
        try {
          await navigator.clipboard.writeText(copyBtn.dataset.copyVal || '');
          showToast('Copied to clipboard');
        } catch (_) {
          showToast('Copy failed', 'amber');
        }
        return;
      }
      const expBtn = ev.target.closest('button[data-explain-target]');
      if (expBtn) {
        const target = expBtn.dataset.explainTarget;
        const rowId = expBtn.dataset.explainRow;
        state.expandedRowId = rowId;
        try {
          const res = await window.koiHttp.request('/v1/explain/' + encodeURIComponent(target));
          if (res.ok) state.explainCache[rowId] = await res.json();
        } catch (_) {}
        renderServices();
      }
    });

    document.getElementById('open-palette-btn')?.addEventListener('click', openPalette);
    document.getElementById('palette')?.addEventListener('click', (ev) => {
      if (ev.target.id === 'palette') closePalette();
      const hitBtn = ev.target.closest('button[data-hit-idx]');
      if (hitBtn) {
        const hit = (state.paletteHits || [])[Number(hitBtn.dataset.hitIdx)];
        closePalette();
        if (hit) {
          if (hit.href) window.open(hit.href, '_blank', 'noopener');
          else if (hit.action) hit.action();
        }
      }
    });
    document.getElementById('palette-query')?.addEventListener('input', (ev) => {
      renderPaletteResults(ev.target.value);
    });

    document.getElementById('refresh-status-btn')?.addEventListener('click', () => {
      refreshStatus();
      refreshHttpsInfo();
      showToast('Status refreshed');
    });

    document.addEventListener('keydown', (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
        ev.preventDefault();
        openPalette();
      } else if (ev.key === 'Escape') {
        closePalette();
        document.querySelectorAll('.dialog-backdrop').forEach(d => { d.hidden = true; });
      } else if (ev.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
        ev.preventDefault();
        if (state.view === 'services') document.getElementById('svc-search')?.focus();
        else if (state.view === 'machines') document.getElementById('machines-find')?.focus();
        else if (state.view === 'network') document.getElementById('mdns-filter')?.focus();
      }
    });

    if (!IS_POND && window.__koiBootOperator) window.__koiBootOperator();
    refreshStatus();
    refreshHttpsInfo();
    setInterval(refreshStatus, 15000);
    if (document.readyState === 'complete') {
      setTimeout(startUiStream, 20);
    } else {
      window.addEventListener('load', () => setTimeout(startUiStream, 20));
    }
  }

  window.__koiStart = bootShared;
})();
