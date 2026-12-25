import { IS_POND, state } from './state.js';
import { esc, sanitizeLabel, webUrl } from './dom.js';

/* ============================ UNIFIED SERVICES CATALOG (4-LENS) ============================ */
export function buildUnifiedCatalog() {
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
      href: dnsOk ? webUrl(r.url) : null,
      machine: localMachine,
      protocol: 'https',
      subtitle: r.upstream ? `${r.fqdn} → ${r.upstream}` : r.fqdn,
      edge,
      stateLabel,
      source: r.source,
      unmapPrefix: (!IS_POND && r.source === 'operator') ? r.prefix : null,
      explainTarget: r.endpoint_id || r.service_id || (!IS_POND && r.fqdn),
      routeName: !IS_POND && r.fqdn,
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
      href: dnsOk ? webUrl(mr.url) : null,
      machine: mr.machine,
      protocol: '_koi-route._tcp',
      subtitle: `${mr.fqdn} · ${mr.address}:${mr.port}`,
      edge: dnsOk ? 'edge-blue' : 'edge-neutral',
      stateLabel: dnsOk ? 'MESH ANNOUNCED' : 'MESH ROUTE',
      source: 'mdns-verified',
      explainTarget: mr.endpoint_id || mr.service_id || (!IS_POND && mr.fqdn),
      routeName: !IS_POND && mr.fqdn,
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

export function renderServices() {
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
    container.innerHTML = `<div class="pane-card"><p class="ui-flush muted">No services match this view. Try switching scope to <strong>All</strong> or mapping a local app.</p></div>`;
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
          <summary class="ui-disclosure group-header-row">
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
  const routeAttr = it.routeName ? ` data-explain-route="${esc(it.routeName)}"` : '';
  const checkBtn = it.routeName
    ? `<button class="ghost-button" type="button" data-explain-target="${esc(it.routeName)}" data-explain-row="${esc(it.id)}" data-active-check="true" title="Test DNS, TLS and HTTP HEAD from this daemon">Check route</button>`
    : '';
  const explainBtn = it.explainTarget
    ? `<button class="ghost-button" type="button" data-explain-target="${esc(it.explainTarget)}" data-explain-row="${esc(it.id)}"${routeAttr}>Explain</button>`
    : '';

  let detailsHtml = '';
  if (expanded) {
    const kv = Object.entries(it.facts || {}).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
    const exp = state.explainCache[it.id];
    const describe = s => {
      const evidence = s.observation ? ` · ${s.observation}` : '';
      const when = s.last_observed_ms != null ? ` · ${s.last_observed_ms} ms (${s.age_ms} ms old at check)` : '';
      return `[${s.status}${evidence}] ${s.layer || s.stage || 'step'} (${s.observer || 'koi'}${when}): ${s.detail}`;
    };
    const expHtml = exp
      ? `<div class="ui-detail-section">
           <div class="ui-mb-sm kicker">CAUSAL EXPLANATION</div>
           <div class="ui-detail-label">${esc(exp.verdict || exp.summary || '')}</div>
           <pre class="code-block">${esc((exp.steps || []).map(describe).join('\n') || JSON.stringify(exp, null, 2))}</pre>
           ${exp.next_action ? `<div class="ui-detail-note muted">Next: ${esc(exp.next_action)}</div>` : ''}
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
        <div class="ui-ellipsis row-col-mid mono muted">${esc(it.machine)}</div>
        <div class="row-actions">${openBtn}${copyMcpBtn}${unmapBtn}${explainBtn}${checkBtn}</div>
      </div>
      ${detailsHtml}
    </div>`;
}
