import { state } from './state.js';
import { esc, sanitizeLabel, webLink } from './dom.js';

/* ============================ MACHINES (LEFT-RAIL SPLIT) ============================ */
export function renderMachines() {
  const outsideEl = document.getElementById('certmesh-outside');
  const memberEl = document.getElementById('certmesh-member');
  const heading = document.getElementById('machines-heading');
  const inviteBtn = document.getElementById('cm-open-invite');
  const phoneBtn = document.getElementById('cm-phone-router-btn');
  const recBtn = document.getElementById('cm-open-recover-btn');
  if (!outsideEl || !memberEl) return;

  const info = state.httpsInfo || {};
  const gov = state.governance || { has_operator_key: false, is_keeper: false, delegated_to: null };
  const isMember = state.machines.length > 0;
  outsideEl.hidden = isMember;
  memberEl.hidden = !isMember;

  if (inviteBtn) inviteBtn.hidden = !(isMember && gov.has_operator_key);
  if (phoneBtn) phoneBtn.hidden = !info.web_root_available;
  if (recBtn) recBtn.hidden = !isMember;
  if (heading) {
    heading.textContent = isMember
      ? `Your space ${info.space_name || ''} has ${state.machines.length} machine${state.machines.length === 1 ? '' : 's'}.`
      : 'Machines';
  }

  // Network posture banner
  const npStrip = document.getElementById('cm-network-posture-strip');
  const np = info.network_posture;
  if (npStrip) {
    if (np && !np.is_home_safe) {
      npStrip.hidden = false;
      const fpBtn = np.fingerprint
        ? `<button class="primary-button" type="button" data-trust-fp="${esc(np.fingerprint)}">Trust this network</button>`
        : '';
      npStrip.innerHTML = `
        <div class="ui-grow">
          <div class="kicker">AWAY / PUBLIC NETWORK GUARD</div>
          <div class="ui-invite-title">${esc(np.reason || 'Public network detected — LAN onboarding paused')}</div>
          <div class="ui-caption mono muted">profile=${esc(np.profile)} · gateway=${esc(np.gateway_ip || '—')} · mac=${esc(np.gateway_mac || '—')}</div>
        </div>${fpBtn}`;
    } else {
      npStrip.hidden = true;
    }
  }

  // Delegation banner
  const delStrip = document.getElementById('cm-delegation-strip');
  if (delStrip) {
    if (isMember && !gov.has_operator_key && gov.delegated_to) {
      delStrip.hidden = false;
      delStrip.innerHTML = `
        <div class="ui-grow">
          <div class="kicker">OPERATOR AUTHORITY DELEGATED</div>
          <div class="ui-invite-title">Currently delegated to <strong class="mono">${esc(gov.delegated_to.name)}</strong> (${esc(gov.delegated_to.address)}).</div>
        </div>
        <button class="primary-button" type="button" id="cm-reclaim-op-btn">Reclaim Operator</button>`;
    } else {
      delStrip.hidden = true;
    }
  }

  // Incoming LAN invites (ask mode)
  const incBox = document.getElementById('cm-incoming-invites');
  if (incBox) {
    if (state.incomingInvites.length === 0) {
      incBox.hidden = true;
      incBox.innerHTML = '';
    } else {
      incBox.hidden = false;
      incBox.innerHTML = state.incomingInvites.map(inv => `
        <div class="strip blue">
          <div class="ui-grow">
            <div class="kicker">INCOMING LAN INVITE</div>
            <div class="ui-invite-title"><strong>${esc(inv.keeper_name)}</strong> invited this machine to join <strong>${esc(inv.space_name)}</strong> (<span class="mono">*.${esc(inv.suffix)}</span>)</div>
            <div class="ui-caption mono muted">phrase: ${esc(inv.phrase)}</div>
          </div>
          <div class="ui-flex-actions">
            <button class="ghost-button" type="button" data-ignore-offer="${esc(inv.offer_id)}">Ignore</button>
            <button class="primary-button" type="button" data-accept-offer="${esc(inv.offer_id)}">Accept &amp; Join</button>
          </div>
        </div>`).join('');
    }
  }

  if (!isMember) return;

  // Build Left Rail
  const rail = document.getElementById('machines-rail-list');
  const linkByKey = new Map(state.links.map(l => [l.peer_key_id, l]));
  const q = state.machinesSearch.trim().toLowerCase();
  const localMachine = state.machines.find(m => m.is_local);
  const peers = state.machines.filter(m => !m.is_local);

  if (!state.selectedMachineKey ||
      (state.selectedMachineKey !== '__eligible__' && state.selectedMachineKey !== '__knocks__' &&
       !state.machines.some(m => m.machine_key_id === state.selectedMachineKey))) {
    state.selectedMachineKey = localMachine ? localMachine.machine_key_id : (state.machines[0]?.machine_key_id || null);
  }

  let railHtml = '';
  if (localMachine && (!q || localMachine.name.toLowerCase().includes(q))) {
    const act = state.selectedMachineKey === localMachine.machine_key_id;
    railHtml += `<div class="rail-group-head"><span>This machine</span></div>`;
    railHtml += `
      <button class="rail-entry ${act ? 'active' : ''}" type="button" data-select-machine="${esc(localMachine.machine_key_id)}">
        <span class="rail-top"><span class="state-dot blue"></span><span class="rail-label">${esc(localMachine.name)}</span></span>
        <small class="rail-state">${esc(gov.has_operator_key ? 'operator · keeper' : (localMachine.duties || 'member'))}</small>
      </button>`;
  }

  const filteredPeers = peers.filter(m => !q || m.name.toLowerCase().includes(q) || (m.duties || '').toLowerCase().includes(q));
  if (filteredPeers.length > 0) {
    railHtml += `<div class="rail-group-head"><span>Joined</span><span>${filteredPeers.length}</span></div>`;
    for (const m of filteredPeers) {
      const link = linkByKey.get(m.machine_key_id);
      const st = link ? link.state : 'no_address';
      const dot = st === 'joined' ? 'ok' : (st === 'calling' ? 'amber' : (st === 'refused' ? 'danger' : 'offer'));
      const act = state.selectedMachineKey === m.machine_key_id;
      const dutyLabel = (m.duties || '').toLowerCase().includes('keeper') ? 'keeper' : (st === 'joined' ? 'joined' : st);
      railHtml += `
        <button class="rail-entry ${act ? 'active' : ''}" type="button" data-select-machine="${esc(m.machine_key_id)}">
          <span class="rail-top"><span class="state-dot ${dot}"></span><span class="rail-label">${esc(m.name)}</span></span>
          <small class="rail-state">${esc(dutyLabel)}</small>
        </button>`;
    }
  }

  if (state.eligible.length > 0) {
    const act = state.selectedMachineKey === '__eligible__';
    railHtml += `<div class="rail-group-head"><span>Eligible on LAN</span><span>${state.eligible.length}</span></div>`;
    railHtml += `
      <button class="rail-entry ${act ? 'active' : ''}" type="button" data-select-machine="__eligible__">
        <span class="rail-top"><span class="state-dot offer"></span><span class="rail-label">Add ${state.eligible.length} machine${state.eligible.length === 1 ? '' : 's'}</span></span>
        <small class="rail-state">_koi-door._tcp</small>
      </button>`;
  }

  if (state.knocks.length > 0) {
    const act = state.selectedMachineKey === '__knocks__';
    railHtml += `<div class="rail-group-head"><span>Knock &amp; Admit</span><span>${state.knocks.length}</span></div>`;
    railHtml += `
      <button class="rail-entry ${act ? 'active' : ''}" type="button" data-select-machine="__knocks__">
        <span class="rail-top"><span class="state-dot amber"></span><span class="rail-label">Pending knocks</span></span>
        <small class="rail-state">${state.knocks.length} awaiting approval</small>
      </button>`;
  }

  if (rail) rail.innerHTML = railHtml;
  renderMachineDetailPane(linkByKey, gov, info);
}

function renderMachineDetailPane(linkByKey, gov, info) {
  const pane = document.getElementById('machine-detail-pane');
  if (!pane) return;

  if (state.selectedMachineKey === '__eligible__') {
    const unchecked = state.uncheckedEligible;
    const checkedCount = state.eligible.filter(e => !unchecked.has(e.peer_addr)).length;
    pane.innerHTML = `
      <div class="pane-head">
        <div>
          <span class="kicker">LAN discovery · _koi-door._tcp</span>
          <h2 class="ui-mt-xs">Detected ${state.eligible.length} eligible machine${state.eligible.length === 1 ? '' : 's'}</h2>
          <p class="pane-sub">Machines running Koi outside a space on your trusted LAN. Relaxed homelab boxes join in one click; workstations prompt locally.</p>
        </div>
        <button class="primary-button" type="button" id="cm-invite-fleet-btn" ${checkedCount === 0 ? 'disabled' : ''}>Add all (${checkedCount})</button>
      </div>
      <div class="row-list" id="cm-eligible-list">
        ${state.eligible.map(e => `
          <label class="ui-clickable row edge-ok">
            <div class="ui-flex-label row-main">
              <input type="checkbox" class="eligible-select" data-peer-addr="${esc(e.peer_addr)}" ${!unchecked.has(e.peer_addr) ? 'checked' : ''}>
              <div>
                <div class="ui-ink">${esc(e.name)}</div>
                <div class="row-sub">${esc(e.host)}</div>
              </div>
            </div>
            <div class="row-col-mid tag">ELIGIBLE</div>
            <div class="ui-tiny row-col-mid mono muted">${esc(e.peer_addr)}</div>
            <div></div>
          </label>`).join('')}
      </div>`;
    return;
  }

  if (state.selectedMachineKey === '__knocks__') {
    pane.innerHTML = `
      <div class="pane-head">
        <div>
          <span class="kicker">Join window</span>
          <h2 class="ui-mt-xs">Knock &amp; Admit</h2>
          <p class="pane-sub">Verify the 4-word phrase or invite evidence, then admit selected machines in one signed roster.</p>
        </div>
        <button class="primary-button" type="button" id="cm-admit-batch" ${state.selectedKnocks.size === 0 ? 'disabled' : ''}>Admit selected (${state.selectedKnocks.size})</button>
      </div>
      <div class="row-list" id="knocks-list">
        ${state.knocks.map(k => `
          <label class="ui-clickable row edge-amber">
            <div class="ui-flex-label row-main">
              <input type="checkbox" class="knock-select" data-request-id="${esc(k.request_id)}" ${state.selectedKnocks.has(k.request_id) ? 'checked' : ''}>
              <div>
                <div class="ui-ink">${esc(k.requested_name)}</div>
                <div class="row-sub">${esc(k.evidence_summary)}</div>
              </div>
            </div>
            <div class="row-col-mid tag">${esc(k.evidence_kind)}</div>
            <div class="ui-tiny row-col-mid mono muted">${esc(k.address || '—')}</div>
            <div></div>
          </label>`).join('')}
      </div>`;
    return;
  }

  const m = state.machines.find(x => x.machine_key_id === state.selectedMachineKey);
  if (!m) {
    pane.innerHTML = '<p class="ui-flush muted">Select a machine from the rail to inspect it.</p>';
    return;
  }

  const link = linkByKey.get(m.machine_key_id);
  const linkState = m.is_local ? 'local' : (link ? link.state : 'no_address');
  const dotClass = m.is_local ? 'blue' : (linkState === 'joined' ? 'ok' : (linkState === 'calling' ? 'amber' : 'offer'));
  const suffix = info.suffix || '';
  const dnsOk = !!(info.system_trust && info.system_trust.split_dns_configured);
  const label = sanitizeLabel(m.name);
  const koiUrl = (suffix && label && dnsOk) ? `https://koi.${label}.${suffix}` : '';
  const isOperator = !!gov.has_operator_key;
  const isMemberKeeper = (m.duties || '').toLowerCase().includes('keeper');
  const keeperCount = state.machines.filter(x => (x.duties || '').toLowerCase().includes('keeper')).length;

  const hostedRoutes = m.is_local
    ? (info.routes || []).map(r => ({ url: r.url, sub: `→ ${r.upstream} (${r.source})` }))
    : (info.mesh_routes || []).filter(mr => mr.machine === label).map(mr => ({ url: mr.url, sub: `${mr.address}:${mr.port} · verified via mDNS` }));

  const pendingRename = (gov.pending_renames || []).find(r => r.machine_key_id === m.machine_key_id);
  let actionsHtml = '';
  if (isOperator && pendingRename) {
    actionsHtml += `
      <div class="act-row">
        <div class="ui-wrap-actions">
          <button class="primary-button" type="button" data-approve-rename="${esc(m.machine_key_id)}" data-rename-target="${esc(pendingRename.requested_name)}">Approve → ${esc(pendingRename.requested_name)}</button>
          <button class="ghost-button" type="button" data-dismiss-rename="${esc(m.machine_key_id)}">Dismiss</button>
        </div>
        <span class="act-why">${esc(m.name)} reported an OS hostname change to <span class="mono">${esc(pendingRename.requested_name)}</span>. Approving re-mints its name-constrained TLS authority in place.</span>
      </div>`;
  }
  if (koiUrl) {
    actionsHtml += `
      <div class="act-row">
        <a class="primary-button" ${webLink(koiUrl)} target="_blank" rel="noopener">Open HTTPS</a>
        <span class="act-why">Opens <span class="mono">${esc(koiUrl)}</span> over browser-trusted TLS 1.3${m.is_local ? ' (full local Operator console).' : ' (strictly read-only LAN Pond view).'}</span>
      </div>`;
  }
  if (isOperator) {
    actionsHtml += `
      <div class="act-row">
        <button class="ghost-button" type="button" data-rename-key="${esc(m.machine_key_id)}" data-rename-current="${esc(m.name)}">Rename machine</button>
        <span class="act-why">Renames ${esc(m.name)} in-place without rotating keys — automatically re-issues its name-constrained <span class="mono">*.&lt;name&gt;.${esc(suffix || 'internal')}</span> TLS authority and updates DNS across the mesh.</span>
      </div>`;
  }
  if (isOperator && !m.is_local) {
    if (!isMemberKeeper) {
      actionsHtml += `
        <div class="act-row">
          <button class="ghost-button" type="button" data-keeper-key="${esc(m.machine_key_id)}" data-keeper-val="true">Make Keeper</button>
          <span class="act-why">Grants Keeper duty and streams the Web Root bundle over ML-DSA-65 so this machine keeps certificates &amp; stamps alive when your desktop sleeps.</span>
        </div>`;
    } else if (keeperCount > 1) {
      actionsHtml += `
        <div class="act-row">
          <button class="ghost-button" type="button" data-keeper-key="${esc(m.machine_key_id)}" data-keeper-val="false">Step down Keeper</button>
          <span class="act-why">Removes Keeper duty from this machine while keeping it as an ordinary space member.</span>
        </div>`;
    }
    if (linkState === 'joined') {
      actionsHtml += `
        <div class="act-row">
          <button class="ghost-button" type="button" data-delegate-key="${esc(m.machine_key_id)}" data-delegate-name="${esc(m.name)}">Delegate Operator</button>
          <span class="act-why">Hands active roster-signing authority to ${esc(m.name)}. You can gracefully reclaim it anytime while ${esc(m.name)} is online, or via Calm Recovery.</span>
        </div>`;
    }
  }

  const routesBlock = hostedRoutes.length > 0
    ? `<div class="fact-row">
         <div class="fact-label">Hosted HTTPS routes<small>Announced under *.${esc(suffix)}</small></div>
         <div class="stack-tight">
           ${hostedRoutes.map(hr => `
             <div class="ui-route-item">
               <div><a class="ui-route-link mono" ${webLink(hr.url)} target="_blank" rel="noopener">${esc(hr.url)}</a><div class="ui-micro muted mono">${esc(hr.sub)}</div></div>
               <a class="ui-button-small ghost-button" ${webLink(hr.url)} target="_blank" rel="noopener">Open</a>
             </div>`).join('')}
         </div>
         <div></div>
       </div>`
    : '';

  const removeFooter = (isOperator && !m.is_local)
    ? `<div class="quiet-danger-footer">
         <p>Removes ${esc(m.name)} from the signed roster and immediately closes its live ML-DSA-65 link. Previews impact first.</p>
         <button class="link-button danger" type="button" data-remove-key="${esc(m.machine_key_id)}">Remove ${esc(m.name)}</button>
       </div>`
    : '';

  pane.innerHTML = `
    <div class="entity-hero">
      <div class="entity-icon">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>
      </div>
      <div>
        <h2>${esc(m.name)}</h2>
        <div class="entity-state-line">
          <span class="state-dot ${dotClass}"></span>
          <span class="tone-${dotClass === 'ok' ? 'good' : dotClass === 'blue' ? 'blue' : 'neutral'} tag">${esc(m.is_local ? 'THIS MACHINE' : linkState.toUpperCase())}</span>
          <span class="ui-tiny mono muted">${esc(m.duties || 'member')}</span>
        </div>
      </div>
    </div>

    <p class="entity-lead">${m.is_local
      ? `This computer is participating in <strong>${esc(info.space_name || 'your space')}</strong>${gov.has_operator_key ? ' as the active Operator and Keeper.' : '.'}`
      : `${esc(m.name)} is a verified member of <strong>${esc(info.space_name || 'your space')}</strong> holding its own name-constrained TLS authority for <span class="mono">*.${esc(label)}.${esc(suffix)}</span>.`}</p>

    ${actionsHtml ? `<div class="act-stack">${actionsHtml}</div>` : ''}

    <div class="facts-section">
      ${routesBlock}
      <div class="fact-row">
        <div class="fact-label">Peer address<small>Last proven TCP link</small></div>
        <div class="fact-val">${esc(m.is_local ? (info.lan_ip ? info.lan_ip + ':5642' : 'local') : (link && link.address ? link.address + (link.address_proven ? ' (proven)' : '') : '—'))}</div>
        <div></div>
      </div>
      <div class="fact-row">
        <div class="fact-label">ML-DSA-65 Key ID<small>Post-quantum machine identity</small></div>
        <div class="fact-val">${esc(m.machine_key_id)}</div>
        <button class="ui-button-mini ghost-button" type="button" data-copy-val="${esc(m.machine_key_id)}">Copy</button>
      </div>
      <div class="fact-row">
        <div class="fact-label">Roster state<small>Adopted epoch &amp; sequence</small></div>
        <div class="fact-val">epoch ${esc(m.adopted_epoch)} #${esc(m.adopted_number)} · web-root ${esc(m.web_root_status || 'ready')}</div>
        <div></div>
      </div>
    </div>

    ${removeFooter}`;
}
