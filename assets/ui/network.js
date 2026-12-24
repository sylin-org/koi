import { IS_POND, state } from './state.js';
import { esc, webLink } from './dom.js';

/* ============================ NETWORK VIEW ============================ */
export function renderNetwork(changed) {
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
  if (routesActions && (!changed || changed === 'httpsInfo')) {
    routesActions.innerHTML = (!IS_POND && info.web_root_available)
      ? `<button class="ghost-button" type="button" id="net-phone-btn">Connect Phone / Router</button>
         <a class="ghost-button" href="/v1/certmesh/web-root" download>Download Web Root (.crt)</a>`
      : (info.web_root_available ? `<a class="ghost-button" href="/v1/certmesh/web-root" download>Download Web Root (.crt)</a>` : '');
  }
  if (routesBody && (!changed || changed === 'httpsInfo')) {
    const dnsOk = !!(info.system_trust && info.system_trust.split_dns_configured);
    const localHtml = localRoutes.map(r => `
      <div class="row ${dnsOk ? 'edge-blue' : 'edge-neutral'}">
        <div class="row-main">
          <div class="ui-ink row-title-text mono">${esc(r.url)}</div>
          <div class="row-sub">${r.upstream ? '→ ' + esc(r.upstream) + ' · ' : ''}${esc(r.source)}</div>
        </div>
        <div class="row-col-mid tag">${r.loopback_only ? 'LOOPBACK' : 'LOCAL'}</div>
        <div class="ui-tiny row-col-mid mono muted">${esc(info.machine_name || 'local')}</div>
        <div class="row-actions">
          ${dnsOk ? `<a class="ghost-button" ${webLink(r.url)} target="_blank" rel="noopener">Open</a>` : ''}
          ${(!IS_POND && r.source === 'operator') ? `<button class="ghost-button" type="button" data-unmap-prefix="${esc(r.prefix)}">Unmap</button>` : ''}
        </div>
      </div>`).join('');
    const meshHtml = meshRoutes.map(mr => `
      <div class="row ${dnsOk ? 'edge-ok' : 'edge-neutral'}">
        <div class="row-main">
          <div class="ui-ink row-title-text mono">${esc(mr.url)}</div>
          <div class="row-sub">${esc(mr.address)}:${esc(mr.port)} · roster-verified mDNS</div>
        </div>
        <div class="row-col-mid tag">MESH</div>
        <div class="ui-tiny row-col-mid mono muted">${esc(mr.machine)}</div>
        <div class="row-actions">
          ${dnsOk ? `<a class="ghost-button" ${webLink(mr.url)} target="_blank" rel="noopener">Open</a>` : ''}
        </div>
      </div>`).join('');

routesBody.innerHTML = (localHtml + meshHtml || '<p class="ui-flush muted">No active HTTPS routes yet. Create or join a space to activate local TLS 1.3.</p>');
}

// 2. DNS records
const dnsLabel = document.getElementById('dns-count-label');
if (dnsLabel) dnsLabel.textContent = `${state.dns_records.length} records`;

const dnsList = document.getElementById('dns-records-list');
  if (dnsList && (!changed || changed === 'dns_records')) {
    dnsList.innerHTML = state.dns_records.length
      ? state.dns_records.map(r => `
          <div class="row ${r.owner === 'operator' ? 'edge-blue' : 'edge-ok'}">
            <div class="row-main"><div class="ui-ink mono">${esc(r.fqdn)}</div></div>
            <div class="row-col-mid tag">${esc(r.rtype)}</div>
            <div class="ui-tiny row-col-mid mono muted">${esc(r.value)}</div>
            <div class="tag">${esc(r.owner)}</div>
          </div>`).join('')
      : '<p class="ui-flush muted">No DNS records in local zone.</p>';
  }

  // 3. Raw mDNS records
  const mdnsList = document.getElementById('mdns-records-list');
  if (mdnsList && (!changed || changed === 'mdns_records')) {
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
              <div class="ui-ink row-title-text">${esc(r.instance)}</div>
              <div class="row-sub">${esc(r.service_type)} · ${esc(r.host)}</div>
            </div>
            <div class="row-col-mid tag">${esc(r.interface)}</div>
            <div class="ui-tiny row-col-mid mono muted">${esc(r.address)}:${esc(r.port)}</div>
            <div class="ui-micro mono muted">TTL ${esc(r.ttl_secs)}s</div>
          </div>`).join('')
      : '<p class="ui-flush muted">No raw mDNS records observed.</p>';
  }

  // 4. UDP bindings
  const udpLabel = document.getElementById('udp-count-label');
  if (udpLabel) udpLabel.textContent = `${state.udp_bindings.length} bindings`;
  const udpList = document.getElementById('udp-bindings-list');
  if (udpList && (!changed || changed === 'udp_bindings')) {
    udpList.innerHTML = state.udp_bindings.length
      ? state.udp_bindings.map(u => {
          const addr = u.bind_addr || `${u.address}:${u.port}`;
          const subs = u.subscriber_count != null ? u.subscriber_count : (u.subscribers || 0);
          return `
          <div class="row edge-blue">
            <div class="row-main"><div class="ui-ink mono">${esc(addr)}</div></div>
            <div class="row-col-mid tag">${esc(u.state || 'bound')}</div>
            <div class="ui-tiny row-col-mid mono muted">${esc(subs)} subscriber${subs === 1 ? '' : 's'}</div>
            <div class="ui-micro mono muted">${esc(u.network_scope || u.binding_key)}</div>
          </div>`;
        }).join('')
      : '<p class="ui-flush muted">No active host UDP bindings. Sockets open only on subscriber demand.</p>';
  }

  // 5. Activity
  const actLabel = document.getElementById('activity-count-label');
  if (actLabel) actLabel.textContent = `${state.activity.length} events`;
  const actList = document.getElementById('activity-list');
  if (actList && (!changed || changed === 'activity')) {
    actList.innerHTML = state.activity.length
      ? state.activity.slice().reverse().slice(0, 60).map(ev => `
          <div class="row edge-neutral">
            <div class="row-main">
              <div class="ui-ink-secondary row-title-text">${esc(ev.summary)}</div>
              <div class="row-sub">${esc(ev.kind)} · ${esc(ev.subject)}</div>
            </div>
            <div class="row-col-mid tag">EVENT</div>
            <div class="ui-micro row-col-mid mono muted">#${esc(ev.seq)}</div>
            <div></div>
          </div>`).join('')
      : '<p class="ui-flush muted">No operational transitions recorded yet.</p>';
  }
}
