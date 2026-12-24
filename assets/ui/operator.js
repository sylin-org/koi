(function() {
  const state = window.__koiState;
  const showToast = window.__koiToast;
  const switchView = window.__koiSwitchView;

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function sanitizeLabel(name) {
    return (name || '').trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
  }

  async function postAction(path, body, okMsg) {
    try {
      const res = await window.koiHttp.request(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data.error || ('HTTP ' + res.status), 'amber');
        return false;
      }
      if (okMsg) showToast(okMsg);
      return true;
    } catch (err) {
      showToast(err.message, 'amber');
      return false;
    }
  }

  async function refreshOperatorExtras() {
    try {
      const [govRes, eligRes] = await Promise.all([
        window.koiHttp.request('/v1/certmesh/governance'),
        window.koiHttp.request('/v1/certmesh/eligible')
      ]);
      if (govRes.ok) state.governance = await govRes.json();
      if (eligRes.ok) {
        const d = await eligRes.json();
        state.eligible = Array.isArray(d.eligible) ? d.eligible : [];
        state.incomingInvites = Array.isArray(d.incoming_invites) ? d.incoming_invites : [];
      }
      renderOperator();
      if (window.__koiRenderLampband) window.__koiRenderLampband();
    } catch (_) {}
  }
  window.__koiRefreshOperatorExtras = refreshOperatorExtras;

  function renderOperator() {
    renderMachines();
    renderSettingsDynamic();
  }
  window.__koiRenderOperator = renderOperator;
  window.__koiRenderMachines = renderMachines;

  /* ============================ MACHINES (LEFT-RAIL SPLIT) ============================ */
  function renderMachines() {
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
          <div style="min-width:0;flex:1">
            <div class="kicker">AWAY / PUBLIC NETWORK GUARD</div>
            <div style="font-size:13px;margin-top:3px;color:var(--ink)">${esc(np.reason || 'Public network detected — LAN onboarding paused')}</div>
            <div class="mono muted" style="font-size:11.5px;margin-top:2px">profile=${esc(np.profile)} · gateway=${esc(np.gateway_ip || '—')} · mac=${esc(np.gateway_mac || '—')}</div>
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
          <div style="min-width:0;flex:1">
            <div class="kicker">OPERATOR AUTHORITY DELEGATED</div>
            <div style="font-size:13px;margin-top:3px;color:var(--ink)">Currently delegated to <strong class="mono">${esc(gov.delegated_to.name)}</strong> (${esc(gov.delegated_to.address)}).</div>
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
            <div style="min-width:0;flex:1">
              <div class="kicker">INCOMING LAN INVITE</div>
              <div style="font-size:13px;margin-top:3px;color:var(--ink)"><strong>${esc(inv.keeper_name)}</strong> invited this machine to join <strong>${esc(inv.space_name)}</strong> (<span class="mono">*.${esc(inv.suffix)}</span>)</div>
              <div class="mono muted" style="font-size:11.5px;margin-top:2px">phrase: ${esc(inv.phrase)}</div>
            </div>
            <div style="display:flex;gap:8px">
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
            <h2 style="margin-top:4px">Detected ${state.eligible.length} eligible machine${state.eligible.length === 1 ? '' : 's'}</h2>
            <p class="pane-sub">Machines running Koi outside a space on your trusted LAN. Relaxed homelab boxes join in one click; workstations prompt locally.</p>
          </div>
          <button class="primary-button" type="button" id="cm-invite-fleet-btn" ${checkedCount === 0 ? 'disabled' : ''}>Add all (${checkedCount})</button>
        </div>
        <div class="row-list" id="cm-eligible-list">
          ${state.eligible.map(e => `
            <label class="row edge-ok" style="cursor:pointer">
              <div class="row-main" style="display:flex;align-items:center;gap:10px">
                <input type="checkbox" class="eligible-select" data-peer-addr="${esc(e.peer_addr)}" ${!unchecked.has(e.peer_addr) ? 'checked' : ''}>
                <div>
                  <div style="color:var(--ink)">${esc(e.name)}</div>
                  <div class="row-sub">${esc(e.host)}</div>
                </div>
              </div>
              <div class="row-col-mid tag">ELIGIBLE</div>
              <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(e.peer_addr)}</div>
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
            <h2 style="margin-top:4px">Knock &amp; Admit</h2>
            <p class="pane-sub">Verify the 4-word phrase or invite evidence, then admit selected machines in one signed roster.</p>
          </div>
          <button class="primary-button" type="button" id="cm-admit-batch" ${state.selectedKnocks.size === 0 ? 'disabled' : ''}>Admit selected (${state.selectedKnocks.size})</button>
        </div>
        <div class="row-list" id="knocks-list">
          ${state.knocks.map(k => `
            <label class="row edge-amber" style="cursor:pointer">
              <div class="row-main" style="display:flex;align-items:center;gap:10px">
                <input type="checkbox" class="knock-select" data-request-id="${esc(k.request_id)}" ${state.selectedKnocks.has(k.request_id) ? 'checked' : ''}>
                <div>
                  <div style="color:var(--ink)">${esc(k.requested_name)}</div>
                  <div class="row-sub">${esc(k.evidence_summary)}</div>
                </div>
              </div>
              <div class="row-col-mid tag">${esc(k.evidence_kind)}</div>
              <div class="row-col-mid mono muted" style="font-size:11.5px">${esc(k.address || '—')}</div>
              <div></div>
            </label>`).join('')}
        </div>`;
      return;
    }

    const m = state.machines.find(x => x.machine_key_id === state.selectedMachineKey);
    if (!m) {
      pane.innerHTML = '<p class="muted" style="margin:0">Select a machine from the rail to inspect it.</p>';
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
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="primary-button" type="button" data-approve-rename="${esc(m.machine_key_id)}" data-rename-target="${esc(pendingRename.requested_name)}">Approve → ${esc(pendingRename.requested_name)}</button>
            <button class="ghost-button" type="button" data-dismiss-rename="${esc(m.machine_key_id)}">Dismiss</button>
          </div>
          <span class="act-why">${esc(m.name)} reported an OS hostname change to <span class="mono">${esc(pendingRename.requested_name)}</span>. Approving re-mints its name-constrained TLS authority in place.</span>
        </div>`;
    }
    if (koiUrl) {
      actionsHtml += `
        <div class="act-row">
          <a class="primary-button" href="${esc(koiUrl)}" target="_blank" rel="noopener">Open HTTPS</a>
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
               <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:6px 10px;border:1px solid var(--line);border-radius:7px;background:rgba(0,0,0,.18)">
                 <div><a class="mono" href="${esc(hr.url)}" target="_blank" rel="noopener" style="color:var(--al);text-decoration:none;font-size:12px">${esc(hr.url)}</a><div class="muted mono" style="font-size:11px">${esc(hr.sub)}</div></div>
                 <a class="ghost-button" href="${esc(hr.url)}" target="_blank" rel="noopener" style="height:24px;padding:0 9px;font-size:11px">Open</a>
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
            <span class="tag" style="color:${dotClass === 'ok' ? 'var(--ok)' : (dotClass === 'blue' ? 'var(--al)' : 'var(--ink-3)')}">${esc(m.is_local ? 'THIS MACHINE' : linkState.toUpperCase())}</span>
            <span class="mono muted" style="font-size:11.5px">${esc(m.duties || 'member')}</span>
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
          <button class="ghost-button" type="button" data-copy-val="${esc(m.machine_key_id)}" style="height:26px;padding:0 10px;font-size:11.5px">Copy</button>
        </div>
        <div class="fact-row">
          <div class="fact-label">Roster state<small>Adopted epoch &amp; sequence</small></div>
          <div class="fact-val">epoch ${esc(m.adopted_epoch)} #${esc(m.adopted_number)} · web-root ${esc(m.web_root_status || 'ready')}</div>
          <div></div>
        </div>
      </div>

      ${removeFooter}`;
  }

  /* ============================ SETTINGS DYNAMIC PANELS ============================ */
  function renderSettingsDynamic() {
    const info = state.httpsInfo || {};
    const np = info.network_posture || { profile: 'unknown', is_home_safe: true, reason: 'Local network' };
    const st = info.system_trust || {};
    const lanIp = info.lan_ip || '127.0.0.1';
    const pondPort = info.pond_port || 5643;
    const suffix = info.suffix || 'internal';
    const hostLabel = sanitizeLabel(info.machine_name || 'local-host');

    const rOnb = document.getElementById('set-rail-onboarding');
    const rTrust = document.getElementById('set-rail-trust');
    if (rOnb) rOnb.textContent = `${np.is_home_safe ? 'Home LAN' : 'Away / paused'} · ${info.onboarding_mode || 'ask'}`;
    if (rTrust) rTrust.textContent = st.web_root_installed ? `Trusted (${st.web_root_scope}) · ${st.split_dns_method}` : 'Unprivileged / pending';

    const onbBody = document.getElementById('settings-onboarding-body');
    if (onbBody) {
      const trustBtn = (!np.is_home_safe && np.fingerprint)
        ? `<button class="primary-button" type="button" data-trust-fp="${esc(np.fingerprint)}">Trust this network</button>`
        : '';
      onbBody.innerHTML = `
        <div class="settings-row">
          <span class="settings-label">Network posture</span>
          <span class="settings-state"><b>${esc(np.is_home_safe ? 'Trusted home LAN' : 'Public / away network')}</b><small>${esc(np.reason || '')} (${esc(np.gateway_ip || '—')} · ${esc(np.gateway_mac || '—')})</small></span>
          <span class="settings-acts">${trustBtn}</span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Onboarding mode</span>
          <span class="settings-state"><b class="mono">${esc(info.onboarding_mode || 'ask')}</b><small>Controls how this machine answers incoming LAN invites while outside a space (configured via --onboarding or --relaxed).</small></span>
          <span class="settings-acts"></span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Read-only Pond URL</span>
          <span class="settings-state"><b class="mono">http://${esc(lanIp)}:${esc(pondPort)}/ui</b><small>Safe read-only LAN view for browsers or phones before HTTPS trust is installed.</small></span>
          <span class="settings-acts"><button class="ghost-button" type="button" data-copy-val="http://${esc(lanIp)}:${esc(pondPort)}/ui">Copy address</button></span>
        </div>`;
    }

    const trustBody = document.getElementById('settings-trust-body');
    if (trustBody) {
      const installCmd = (navigator.userAgent || '').toLowerCase().includes('win')
        ? 'koi install --machine --apply'
        : 'sudo koi install --machine --apply';
      trustBody.innerHTML = `
        <div class="settings-row">
          <span class="settings-label">OS Web Root CA</span>
          <span class="settings-state"><b>${st.web_root_installed ? 'Installed (' + esc(st.web_root_scope) + ')' : 'Not installed in OS store'}</b><small>${esc(st.detail || '')}</small></span>
          <span class="settings-acts">${info.web_root_available ? '<a class="ghost-button" href="/v1/certmesh/web-root" download>Download .crt</a>' : ''}</span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Scoped split-DNS</span>
          <span class="settings-state"><b>${st.split_dns_configured ? 'Active via ' + esc(st.split_dns_method) : 'Inactive'}</b><small>Resolves only *.${esc(suffix)} locally without touching public DNS.</small></span>
          <span class="settings-acts"></span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Phone &amp; router</span>
          <span class="settings-state"><b>iOS .mobileconfig, Android .crt &amp; router DNS</b><small>Scan a QR code from your phone or copy conditional forwarding rules for Pi-hole / AdGuard.</small></span>
          <span class="settings-acts"><button class="ghost-button" type="button" id="set-open-phone-btn" ${info.web_root_available ? '' : 'disabled'}>Connect Phone / Router</button></span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Calm Recovery</span>
          <span class="settings-state"><b>Emergency epoch reclaim</b><small>Use your Encrypted Recovery QR Card or 24 words to rotate Operator authority onto this machine.</small></span>
          <span class="settings-acts"><button class="ghost-button" type="button" id="set-open-recover-btn" ${state.machines.length > 0 ? '' : 'disabled'}>Open Calm Recovery</button></span>
        </div>
        <div class="settings-row">
          <span class="settings-label">Whole-machine CLI</span>
          <span class="settings-state"><b class="mono">${esc(installCmd)}</b><small>Installs boot service, firewall rules, TLS :443, split-DNS, and Web Root CA.</small></span>
          <span class="settings-acts"><button class="ghost-button" type="button" data-copy-val="${esc(installCmd)}">Copy command</button></span>
        </div>`;
    }

    const mcpBody = document.getElementById('settings-mcp-body');
    if (mcpBody) {
      const mcpHttpsUrl = info.web_root_available ? `https://koi.${hostLabel}.${suffix}/v1/mcp` : 'http://127.0.0.1:5641/v1/mcp';
      const mcpSnippet = JSON.stringify({
        mcpServers: {
          koi: { command: 'koi', args: ['mcp-serve'] }
        }
      }, null, 2);
      mcpBody.innerHTML = `
        <div class="fact-row" style="border-top:0">
          <div class="fact-label">Streamable HTTP<small>Read-only JSON-RPC 2.0</small></div>
          <div class="fact-val">${esc(mcpHttpsUrl)}</div>
          <button class="ghost-button" type="button" data-copy-val="${esc(mcpHttpsUrl)}">Copy URL</button>
        </div>
        <div class="fact-row">
          <div class="fact-label">MCP client config<small>For Claude, Codex, Antigravity</small></div>
          <pre class="code-block">${esc(mcpSnippet)}</pre>
          <button class="ghost-button" type="button" data-copy-val="${esc(mcpSnippet)}">Copy JSON</button>
        </div>`;
    }
  }

  /* ============================ RECOVERY SHEET & QR CARD ============================ */
  async function generateRecoverySheet() {
    let picked = [];
    try {
      const res = await window.koiHttp.request('/v1/certmesh/recovery-card', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.words) && data.words.length === 24) picked = data.words;
      }
    } catch (_) {}
    state.recoveryWords = picked;
    state.qrCardGenerated = false;

    const prev = document.getElementById('cm-qr-card-preview');
    const savedWrap = document.getElementById('cm-qr-saved-wrap');
    const savedCheck = document.getElementById('cm-qr-saved-check');
    if (prev) { prev.hidden = true; prev.innerHTML = ''; }
    if (savedWrap) savedWrap.hidden = true;
    if (savedCheck) savedCheck.checked = false;

    const indices = new Set();
    let seed = (picked[0] ? picked[0].charCodeAt(0) : 7) + 31;
    while (indices.size < 3) {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      indices.add(seed % 24);
    }
    state.spotChecks = Array.from(indices).sort((a, b) => a - b);

    const grid = document.getElementById('cm-word-grid');
    if (grid) {
      grid.innerHTML = picked.map((w, i) => `<div class="word-cell"><span class="muted">${i + 1}.</span> ${esc(w)}</div>`).join('');
    }
    const spot = document.getElementById('cm-spot-inputs');
    if (spot) {
      spot.innerHTML = state.spotChecks.map(idx => `
        <label class="field">
          <span>Word #${idx + 1}</span>
          <input class="input mono spot-input" type="text" data-word-index="${idx}" autocomplete="off" placeholder="word #${idx + 1}">
        </label>`).join('');
    }
    validateSpotCheck();
  }

  function validateSpotCheck() {
    const btn = document.getElementById('cm-create-submit');
    if (!btn) return;
    const qrConfirmed = !!state.qrCardGenerated && !!document.getElementById('cm-qr-saved-check')?.checked;
    const inputs = Array.from(document.querySelectorAll('.spot-input'));
    const spotOk = inputs.length === 3 && inputs.every(inp => {
      const idx = Number(inp.dataset.wordIndex);
      return inp.value.trim().toLowerCase() === (state.recoveryWords[idx] || '').toLowerCase();
    });
    const verified = state.recoveryWords.length === 24 && (qrConfirmed || spotOk);
    btn.disabled = !verified;
    return verified;
  }

  /* ============================ PHONE / ROUTER QR MODAL ============================ */
  async function openPhoneRouterModal() {
    const dlg = document.getElementById('cm-phone-dialog');
    if (dlg) dlg.hidden = false;
    try {
      const res = await window.koiHttp.request('/v1/certmesh/onboarding-qr');
      if (res.ok) {
        state.onboardingQr = await res.json();
        renderPhoneRouterTab('ios');
      } else {
        const d = await res.json().catch(() => ({}));
        const body = document.getElementById('cm-phone-body');
        if (body) body.innerHTML = `<div class="muted">${esc(d.error || ('HTTP ' + res.status))}</div>`;
      }
    } catch (err) {
      showToast(err.message, 'amber');
    }
  }

  function renderPhoneRouterTab(tab) {
    const body = document.getElementById('cm-phone-body');
    const data = state.onboardingQr;
    if (!body || !data) return;
    document.querySelectorAll('#cm-phone-tabs button[data-phone-tab]').forEach(btn => {
      btn.className = btn.dataset.phoneTab === tab ? 'primary-button' : 'ghost-button';
    });
    if (tab === 'ios') {
      body.innerHTML = `
        <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:10px;border-radius:10px;width:190px;height:190px;display:flex;align-items:center;justify-content:center">${data.ios_qr_svg}</div>
          <div style="flex:1;min-width:220px">
            <div class="kicker">APPLE CONFIGURATION PROFILE (.MOBILECONFIG)</div>
            <ol style="margin:8px 0 12px 18px;padding:0;line-height:1.55;font-size:12.5px;color:var(--ink-2)">
              <li>Scan QR with your iPhone/iPad on the same Wi-Fi and tap <strong>Allow</strong>.</li>
              <li>Open <strong>Settings → General → VPN &amp; Device Management</strong> and install <em>Koi Local HTTPS</em>.</li>
              <li>Open <strong>Settings → General → About → Certificate Trust Settings</strong> and enable full trust.</li>
            </ol>
            <a class="ghost-button" href="/v1/certmesh/apple-profile" download>Download .mobileconfig</a>
          </div>
        </div>`;
    } else if (tab === 'android') {
      body.innerHTML = `
        <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:10px;border-radius:10px;width:190px;height:190px;display:flex;align-items:center;justify-content:center">${data.android_qr_svg}</div>
          <div style="flex:1;min-width:220px">
            <div class="kicker">ANDROID CA CERTIFICATE (.CRT)</div>
            <ol style="margin:8px 0 12px 18px;padding:0;line-height:1.55;font-size:12.5px;color:var(--ink-2)">
              <li>Scan QR on your phone to download <span class="mono">koi-${esc(data.suffix)}.crt</span>.</li>
              <li>Open <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>
              <li>Select the downloaded file (strictly name-constrained to <span class="mono">*.${esc(data.suffix)}</span>).</li>
            </ol>
            <a class="ghost-button" href="/v1/certmesh/web-root" download>Download .crt</a>
          </div>
        </div>`;
    } else {
      body.innerHTML = `
        <p class="muted" style="margin:0;font-size:12.5px">Forward <strong>only</strong> <span class="mono">*.${esc(data.suffix)}</span> queries to Koi on your LAN:</p>
        <div class="strip"><div style="min-width:0;flex:1"><div class="kicker">PI-HOLE / DNSMASQ</div><pre class="code-block" style="margin-top:6px">${esc(data.pihole_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.pihole_snippet)}">Copy</button></div>
        <div class="strip"><div style="min-width:0;flex:1"><div class="kicker">ADGUARD HOME</div><pre class="code-block" style="margin-top:6px">${esc(data.adguard_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.adguard_snippet)}">Copy</button></div>
        <div class="strip"><div style="min-width:0;flex:1"><div class="kicker">UNBOUND / OPNSENSE / PFSENSE</div><pre class="code-block" style="margin-top:6px">${esc(data.unbound_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.unbound_snippet)}">Copy</button></div>`;
    }
  }

  /* ============================ REMOVE MACHINE PREVIEW -> CONFIRM ============================ */
  async function openRemoveModal(keyId) {
    state.pendingRemoveKey = keyId;
    const dlg = document.getElementById('cm-remove-dialog');
    const impact = document.getElementById('cm-remove-impact');
    const details = document.getElementById('cm-remove-details');
    try {
      const res = await window.koiHttp.request('/v1/certmesh/remove-preview/' + encodeURIComponent(keyId));
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Preview failed', 'amber');
        return;
      }
      if (impact) impact.textContent = data.summary || `Removing ${data.target_name}`;
      if (details) details.textContent = JSON.stringify(data, null, 2);
      if (dlg) dlg.hidden = false;
    } catch (err) {
      showToast(err.message, 'amber');
    }
  }

  /* ============================ BOOT OPERATOR ============================ */
  window.__koiBootOperator = function bootOperator() {
    generateRecoverySheet();

    // Suggestion slot navigation + dismiss
    document.getElementById('suggestion-btn')?.addEventListener('click', () => {
      const s = state.activeSuggestion;
      if (s) switchView(s.view, s.sub);
    });
    document.getElementById('suggestion-dismiss')?.addEventListener('click', () => {
      const s = state.activeSuggestion;
      if (!s) return;
      state.dismissedSuggestions.add(s.id);
      try { localStorage.setItem('koi.ui.dismissed.v1', JSON.stringify(Array.from(state.dismissedSuggestions))); } catch (_) {}
      window.__koiRenderAll();
    });

    // Personal preferences
    document.querySelectorAll('button[data-pref]').forEach(btn => {
      btn.addEventListener('click', () => {
        state.prefs[btn.dataset.pref] = btn.dataset.val;
        try { localStorage.setItem('koi.ui.prefs.v1', JSON.stringify(state.prefs)); } catch (_) {}
        document.body.classList.toggle('density-compact', state.prefs.density === 'compact');
        document.body.classList.toggle('text-large', state.prefs.text === 'large');
        document.body.classList.toggle('motion-reduced', state.prefs.motion === 'reduced');
        document.querySelectorAll('button[data-pref]').forEach(b => b.classList.toggle('chosen', state.prefs[b.dataset.pref] === b.dataset.val));
        document.querySelectorAll('#svc-group-choices button[data-group]').forEach(b => b.classList.toggle('chosen', b.dataset.group === state.prefs.group));
        window.__koiRenderAll();
      });
    });
    document.getElementById('reset-dismissed-btn')?.addEventListener('click', () => {
      state.dismissedSuggestions.clear();
      try { localStorage.setItem('koi.ui.dismissed.v1', '[]'); } catch (_) {}
      window.__koiRenderAll();
      showToast('Dismissed suggestions restored');
    });

    // Quick route mapper on Services
    document.getElementById('svc-open-map')?.addEventListener('click', () => {
      const f = document.getElementById('svc-quick-map');
      if (f) { f.hidden = !f.hidden; if (!f.hidden) document.getElementById('svc-map-prefix')?.focus(); }
    });
    document.getElementById('svc-close-map')?.addEventListener('click', () => {
      const f = document.getElementById('svc-quick-map');
      if (f) f.hidden = true;
    });
    document.getElementById('svc-quick-map')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const prefix = document.getElementById('svc-map-prefix')?.value.trim();
      const upstream = document.getElementById('svc-map-upstream')?.value.trim();
      if (!prefix || !upstream) return;
      const res = await window.koiHttp.request('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
      else {
        showToast('Mapped ' + (data.url || prefix));
        document.getElementById('svc-quick-map').hidden = true;
        ev.target.reset();
        setTimeout(window.__koiRefreshHttpsInfo, 150);
      }
    });

    // Global delegated clicks (copy, unmap, trust-network, phone modal, recover modal, machine actions)
    document.addEventListener('click', async (ev) => {
      const copyBtn = ev.target.closest('button[data-copy-val]');
      if (copyBtn && !copyBtn.closest('#services-catalog')) {
        try { await navigator.clipboard.writeText(copyBtn.dataset.copyVal || ''); showToast('Copied to clipboard'); }
        catch (_) { showToast('Copy failed', 'amber'); }
        return;
      }
      const unmapBtn = ev.target.closest('button[data-unmap-prefix]');
      if (unmapBtn) {
        const prefix = unmapBtn.dataset.unmapPrefix;
        const res = await window.koiHttp.request('/v1/routes/' + encodeURIComponent(prefix), { method: 'DELETE' });
        if (res.ok) { showToast('Unmapped ' + prefix); setTimeout(window.__koiRefreshHttpsInfo, 150); }
        else showToast('Failed to unmap ' + prefix, 'amber');
        return;
      }
      const trustBtn = ev.target.closest('button[data-trust-fp]');
      if (trustBtn) {
        await postAction('/v1/certmesh/trust-network', { fingerprint: trustBtn.dataset.trustFp }, 'Trusted this network as home LAN');
        setTimeout(window.__koiRefreshHttpsInfo, 250);
        return;
      }
      if (ev.target.closest('#cm-phone-router-btn, #net-phone-btn, #set-open-phone-btn')) {
        openPhoneRouterModal();
        return;
      }
      if (ev.target.closest('#cm-open-recover-btn, #set-open-recover-btn')) {
        document.getElementById('cm-recover-dialog').hidden = false;
        return;
      }
      const selMach = ev.target.closest('button[data-select-machine]');
      if (selMach) {
        state.selectedMachineKey = selMach.dataset.selectMachine;
        renderMachines();
        return;
      }
      const rmBtn = ev.target.closest('button[data-remove-key]');
      if (rmBtn) { openRemoveModal(rmBtn.dataset.removeKey); return; }
      const kpBtn = ev.target.closest('button[data-keeper-key]');
      if (kpBtn) {
        const keeper = kpBtn.dataset.keeperVal === 'true';
        const ok = await postAction('/v1/certmesh/duties', { machine_key_id: kpBtn.dataset.keeperKey, keeper }, keeper ? 'Promoted co-keeper & shared Web Root' : 'Stepped down Keeper duty');
        if (ok) setTimeout(refreshOperatorExtras, 200);
        return;
      }
      const delBtn = ev.target.closest('button[data-delegate-key]');
      if (delBtn) {
        const name = delBtn.dataset.delegateName || 'peer';
        if (!confirm(`Delegate Operator authority to ${name}? You can gracefully reclaim it anytime while ${name} is online.`)) return;
        const ok = await postAction('/v1/certmesh/delegate-operator', { machine_key_id: delBtn.dataset.delegateKey }, 'Delegated Operator authority to ' + name);
        if (ok) setTimeout(refreshOperatorExtras, 250);
        return;
      }
      const renBtn = ev.target.closest('button[data-rename-key]');
      if (renBtn) {
        const cur = renBtn.dataset.renameCurrent || '';
        const next = prompt(`Rename ${cur} in the Certmesh roster (re-mints its TLS authority automatically):`, cur);
        if (!next || next.trim() === '' || next.trim() === cur) return;
        const ok = await postAction('/v1/certmesh/rename', { machine_key_id: renBtn.dataset.renameKey, new_name: next.trim() }, `Renamed ${cur} → ${next.trim()}`);
        if (ok) setTimeout(() => { refreshOperatorExtras(); window.__koiRefreshHttpsInfo(); }, 250);
        return;
      }
      const appRenBtn = ev.target.closest('button[data-approve-rename]');
      if (appRenBtn) {
        const target = appRenBtn.dataset.renameTarget || '';
        const ok = await postAction('/v1/certmesh/renames/approve', { machine_key_id: appRenBtn.dataset.approveRename }, `Approved rename → ${target}`);
        if (ok) setTimeout(() => { refreshOperatorExtras(); window.__koiRefreshHttpsInfo(); }, 250);
        return;
      }
      const disRenBtn = ev.target.closest('button[data-dismiss-rename]');
      if (disRenBtn) {
        const ok = await postAction('/v1/certmesh/renames/dismiss', { machine_key_id: disRenBtn.dataset.dismissRename }, 'Dismissed rename request');
        if (ok) setTimeout(refreshOperatorExtras, 200);
        return;
      }
      if (ev.target.closest('#cm-reclaim-op-btn')) {
        const ok = await postAction('/v1/certmesh/reclaim-operator', {}, 'Reclaimed Operator authority');
        if (ok) setTimeout(refreshOperatorExtras, 250);
        return;
      }
      const accBtn = ev.target.closest('button[data-accept-offer]');
      if (accBtn) {
        await postAction('/v1/certmesh/incoming-invites/accept', { offer_id: accBtn.dataset.acceptOffer }, 'Accepted invite — joining space');
        setTimeout(refreshOperatorExtras, 250);
        return;
      }
      const ignBtn = ev.target.closest('button[data-ignore-offer]');
      if (ignBtn) {
        await postAction('/v1/certmesh/incoming-invites/ignore', { offer_id: ignBtn.dataset.ignoreOffer }, 'Ignored LAN invite');
        setTimeout(refreshOperatorExtras, 250);
        return;
      }
      if (ev.target.closest('#cm-invite-fleet-btn')) {
        const targets = state.eligible.filter(e => !state.uncheckedEligible.has(e.peer_addr)).map(e => e.peer_addr);
        if (!targets.length) return;
        const btn = document.getElementById('cm-invite-fleet-btn');
        if (btn) { btn.disabled = true; btn.textContent = 'Adding…'; }
        const res = await window.koiHttp.request('/v1/certmesh/invite-fleet', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targets, keeper_hints: [] }) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
        else {
          const parts = [];
          if (data.admitted?.length) parts.push('Admitted ' + data.admitted.length);
          if (data.awaiting_confirmation?.length) parts.push(data.awaiting_confirmation.length + ' awaiting confirmation');
          if (data.declined?.length) parts.push(data.declined.length + ' declined');
          showToast(parts.join(' · ') || 'Invite sent');
          setTimeout(refreshOperatorExtras, 300);
        }
        return;
      }
      if (ev.target.closest('#cm-admit-batch')) {
        const request_ids = Array.from(state.selectedKnocks);
        const ok = await postAction('/v1/certmesh/admit', { request_ids }, 'Admitted ' + request_ids.length + ' machine(s)');
        if (ok) { state.selectedKnocks.clear(); setTimeout(refreshOperatorExtras, 200); }
      }
    });

    // Dynamic form submissions (Network routes & DNS)
    document.addEventListener('submit', async (ev) => {
      if (ev.target.id === 'net-route-form') {
        ev.preventDefault();
        const prefix = document.getElementById('net-route-prefix')?.value.trim();
        const upstream = document.getElementById('net-route-upstream')?.value.trim();
        const res = await window.koiHttp.request('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream }) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
        else { showToast('Mapped ' + (data.url || prefix)); ev.target.reset(); setTimeout(window.__koiRefreshHttpsInfo, 150); }
      } else if (ev.target.id === 'dns-add-form') {
        ev.preventDefault();
        const name = document.getElementById('dns-name')?.value.trim();
        const rtype = document.getElementById('dns-rtype')?.value.trim();
        const value = document.getElementById('dns-value')?.value.trim();
        const res = await window.koiHttp.request('/v1/dns/records', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, rtype, value, ttl: 60 }) });
        if (!res.ok) showToast('Failed to save DNS record', 'amber');
        else { showToast('Saved DNS record ' + name); ev.target.reset(); }
      }
    });

    // Dynamic checkboxes for eligible & knocks
    document.addEventListener('change', (ev) => {
      if (ev.target.classList.contains('eligible-select')) {
        if (ev.target.checked) state.uncheckedEligible.delete(ev.target.dataset.peerAddr);
        else state.uncheckedEligible.add(ev.target.dataset.peerAddr);
        renderMachines();
      } else if (ev.target.classList.contains('knock-select')) {
        if (ev.target.checked) state.selectedKnocks.add(ev.target.dataset.requestId);
        else state.selectedKnocks.delete(ev.target.dataset.requestId);
        renderMachines();
      }
    });

    // Machines search
    document.getElementById('machines-find')?.addEventListener('input', (ev) => {
      state.machinesSearch = ev.target.value;
      renderMachines();
    });

    // Founding & QR Card
    document.getElementById('cm-regen-words')?.addEventListener('click', generateRecoverySheet);
    document.getElementById('cm-spot-inputs')?.addEventListener('input', validateSpotCheck);
    document.getElementById('cm-qr-saved-check')?.addEventListener('change', validateSpotCheck);
    document.getElementById('cm-gen-qr-card')?.addEventListener('click', async () => {
      const pass = document.getElementById('cm-qr-passphrase')?.value || '';
      if (Array.from(pass.trim()).length < 8) { showToast('Passphrase must be at least 8 characters', 'amber'); return; }
      const spaceName = document.getElementById('cm-space-name')?.value.trim() || 'home';
      const suffix = document.getElementById('cm-space-suffix')?.value.trim() || 'internal';
      const res = await window.koiHttp.request('/v1/certmesh/recovery-card', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ words: state.recoveryWords?.length ? state.recoveryWords : undefined, passphrase: pass, space_name: spaceName, suffix })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { showToast(data.error || ('HTTP ' + res.status), 'amber'); return; }
      state.recoveryWords = data.words || state.recoveryWords;
      state.qrCardGenerated = true;
      const prev = document.getElementById('cm-qr-card-preview');
      const savedWrap = document.getElementById('cm-qr-saved-wrap');
      if (prev) {
        const blobUrl = URL.createObjectURL(new Blob([data.card_svg], { type: 'image/svg+xml' }));
        prev.hidden = false;
        prev.innerHTML = `
          <div style="display:flex;flex-direction:column;align-items:center;gap:10px">
            <div style="max-width:320px;width:100%">${data.card_svg}</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <a class="primary-button" href="${blobUrl}" download="koi-recovery-${esc(spaceName)}.svg">Download Card (.svg)</a>
              <button class="ghost-button" type="button" data-copy-val="${esc(data.token)}">Copy Encrypted Token</button>
            </div>
          </div>`;
      }
      if (savedWrap) savedWrap.hidden = false;
      validateSpotCheck();
      showToast('Encrypted Recovery QR Card ready — screenshot or download it now');
    });

    document.getElementById('certmesh-create-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const mode = document.querySelector('input[name="cm-mode"]:checked')?.value || 'automatic';
      if (!validateSpotCheck()) return;
      await postAction('/v1/certmesh/create', {
        name: document.getElementById('cm-space-name').value.trim(),
        suffix: document.getElementById('cm-space-suffix').value.trim(),
        mode,
        recovery_words: state.recoveryWords,
        recovery_sheet_verified: true
      }, 'Private space created');
      setTimeout(window.__koiRefreshHttpsInfo, 250);
    });
    document.getElementById('certmesh-join-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      await postAction('/v1/certmesh/join', {
        join_string: document.getElementById('cm-join-string').value.trim(),
        machine_name: document.getElementById('cm-join-name').value.trim() || null
      }, 'Join request submitted');
    });

    // Open Invite & Copy
    document.getElementById('cm-open-invite')?.addEventListener('click', async () => {
      const res = await window.koiHttp.request('/v1/certmesh/invite', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ keeper_hints: [] }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { showToast(data.error || ('HTTP ' + res.status), 'amber'); return; }
      const val = document.getElementById('cm-invite-value');
      const strip = document.getElementById('cm-invite-strip');
      if (val) val.textContent = data.join_string || '';
      if (strip) strip.hidden = false;
      showToast('Join window opened');
    });
    document.getElementById('cm-copy-invite')?.addEventListener('click', async () => {
      const t = document.getElementById('cm-invite-value')?.textContent || '';
      if (t) { try { await navigator.clipboard.writeText(t); showToast('Copied join string'); } catch (_) {} }
    });

    // Phone/Router, Calm Recovery & Remove modal close/submit
    document.getElementById('cm-phone-close')?.addEventListener('click', () => { document.getElementById('cm-phone-dialog').hidden = true; });
    document.getElementById('cm-phone-tabs')?.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-phone-tab]');
      if (btn) renderPhoneRouterTab(btn.dataset.phoneTab);
    });
    document.getElementById('cm-recover-cancel')?.addEventListener('click', () => { document.getElementById('cm-recover-dialog').hidden = true; });
    document.getElementById('cm-recover-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const recovery_input = document.getElementById('cm-recover-input')?.value.trim() || '';
      const passphrase = document.getElementById('cm-recover-passphrase')?.value || null;
      const ok = await postAction('/v1/certmesh/recover', {
        recovery_input,
        passphrase: passphrase && passphrase.length ? passphrase : null
      }, 'Calm Recovery complete — new epoch started');
      if (ok) {
        document.getElementById('cm-recover-dialog').hidden = true;
        setTimeout(refreshOperatorExtras, 250);
      }
    });
    document.getElementById('cm-remove-cancel')?.addEventListener('click', () => { document.getElementById('cm-remove-dialog').hidden = true; });
    document.getElementById('cm-remove-confirm')?.addEventListener('click', async () => {
      if (!state.pendingRemoveKey) return;
      const ok = await postAction('/v1/certmesh/remove', { machine_key_id: state.pendingRemoveKey }, 'Machine removed from space');
      if (ok) {
        document.getElementById('cm-remove-dialog').hidden = true;
        state.pendingRemoveKey = null;
        state.selectedMachineKey = null;
        setTimeout(refreshOperatorExtras, 200);
      }
    });

    setInterval(refreshOperatorExtras, 8000);
  };
})();
