import { boot, state, savePrefs, saveDismissed } from './state.js';
import { esc, showToast, sanitizeLabel, applyPrefs, askOperator, releaseImage, svgImage } from './dom.js';
import { api } from './transport.js';
import { renderMachines } from './machines.js';

let renderLampband;

const approvedActions = new Set(['admit', 'remove', 'rename', 'duties', 'delegate-operator']);

async function post(path, body) {
  const res = await api.request(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

async function askCode(title, message, svg) {
  const code = await askOperator(title, message + '\nEnter a fresh six-digit code.', '', { otp: true, svg });
  if (code !== null && !/^[0-9]{6}$/.test(code)) throw new Error('Enter exactly six digits.');
  return code;
}

async function manageApproval() {
  try {
    const enabled = state.governance?.totp_enabled;
    const enrollment = enabled ? null : await post('/v1/certmesh/totp/begin', {});
    const otp = enabled
      ? await askCode('Disable authenticator approval?', 'Roster changes on this machine will no longer need a code.')
      : await askCode('Set up authenticator', 'Keep the recovery sheet safe. Scan this private QR code or enter the key within five minutes.\n' + enrollment.secret, enrollment.qr_svg);
    if (!otp) return;
    await post('/v1/certmesh/totp/' + (enabled ? 'disable' : 'confirm'), { otp });
    await refreshOperatorExtras();
    showToast(enabled ? 'Approval disabled' : 'Use the next code for your first change');
  } catch (err) { showToast(err.message, 'amber'); }
}

export async function postAction(path, body, okMsg, pendingName) {
  try {
    const pending = path === '/v1/certmesh/renames/approve';
    const action = pending ? 'rename' : path.slice('/v1/certmesh/'.length);
    if (state.governance?.totp_enabled && approvedActions.has(action)) {
      const proposal = pending ? { ...body, new_name: pendingName } : body;
      const { review, roster_hash, proposal_hash } = await post('/v1/certmesh/totp/preview', { action, ...proposal });
      if (!review || !roster_hash || !proposal_hash) throw new Error('Incomplete approval preview');
      const otp = await askCode('Review roster change', JSON.stringify(review, null, 2) + '\nRoster ' + roster_hash);
      if (!otp) return false;
      body = { ...body, otp, roster_hash, proposal_hash };
    }
    await post(path, body);
    if (okMsg) showToast(okMsg);
    return true;
  } catch (err) {
    showToast(err.message, 'amber');
    return false;
  }
}

export async function refreshOperatorExtras() {
  if (document.hidden || boot.certmesh === false) return;
  try {
    const [govRes, eligRes] = await Promise.all([
      api.request('/v1/certmesh/governance'),
      api.request('/v1/certmesh/eligible')
    ]);
    if (govRes.ok) state.governance = await govRes.json();
    if (eligRes.ok) {
      const d = await eligRes.json();
      state.eligible = Array.isArray(d.eligible) ? d.eligible : [];
      state.incomingInvites = Array.isArray(d.incoming_invites) ? d.incoming_invites : [];
    }
    renderOperator();
    renderLampband?.();
  } catch (_) {}
}


export function renderOperator() {
  if (document.hidden) return;
  for (const id of ['cm-totp-btn', 'set-totp-btn']) {
    const button = document.getElementById(id);
    if (!button) continue;
    const gov = state.governance;
    button.hidden = !(gov?.has_operator_key || gov?.totp_enabled);
    button.textContent = gov?.totp_enabled ? 'Disable authenticator approval' : 'Set up authenticator';
  }
  if (state.view === 'machines') renderMachines();
  if (state.view === 'settings') renderSettingsDynamic();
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
      <div class="ui-borderless fact-row">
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
export function randomPositions(rng = crypto) {
  const indices = new Set();
  const bytes = new Uint8Array(8);
  while (indices.size < 3) {
    rng.getRandomValues(bytes);
    for (const value of bytes) {
      if (value < 240) indices.add(value % 24);
      if (indices.size === 3) break;
    }
  }
  return [...indices].sort((a, b) => a - b);
}

export async function generateRecoverySheet() {
  let picked = [];
  try {
    const res = await api.request('/v1/certmesh/recovery-card', {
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
  if (prev) { releaseImage(prev); prev.hidden = true; prev.replaceChildren(); }
  if (savedWrap) savedWrap.hidden = true;
  if (savedCheck) savedCheck.checked = false;

  state.spotChecks = picked.length === 24 ? randomPositions() : [];
  if (!picked.length) showToast('Could not generate a recovery sheet. Try again.', 'amber');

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

export function validateSpotCheck() {
  const btn = document.getElementById('cm-create-submit');
  if (!btn) return;
  const qrConfirmed = !!state.qrCardGenerated && !!document.getElementById('cm-qr-saved-check')?.checked;
  const inputs = Array.from(document.querySelectorAll('.spot-input'));
  const spotOk = inputs.length === 3 && inputs.every((inp, position) => {
    const idx = Number(inp.dataset.wordIndex);
    return idx === state.spotChecks[position] && inp.value.trim().toLowerCase() === (state.recoveryWords[idx] || '').toLowerCase();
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
    const res = await api.request('/v1/certmesh/onboarding-qr');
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

export function renderPhoneRouterTab(tab) {
  const body = document.getElementById('cm-phone-body');
  const data = state.onboardingQr;
  if (!body || !data) return;
  document.querySelectorAll('#cm-phone-tabs button[data-phone-tab]').forEach(btn => {
    btn.className = btn.dataset.phoneTab === tab ? 'primary-button' : 'ghost-button';
  });
  releaseImage(body);
  if (tab === 'ios') {
    body.innerHTML = `
      <div class="ui-phone-setup">
        <div class="ui-qr-box"></div>
        <div class="ui-phone-info">
          <div class="kicker">APPLE CONFIGURATION PROFILE (.MOBILECONFIG)</div>
          <ol class="ui-steps">
            <li>Scan QR with your iPhone/iPad on the same Wi-Fi and tap <strong>Allow</strong>.</li>
            <li>Open <strong>Settings → General → VPN &amp; Device Management</strong> and install <em>Koi Local HTTPS</em>.</li>
            <li>Open <strong>Settings → General → About → Certificate Trust Settings</strong> and enable full trust.</li>
          </ol>
          <a class="ghost-button" href="/v1/certmesh/apple-profile" download>Download .mobileconfig</a>
        </div>
      </div>`;
  } else if (tab === 'android') {
    body.innerHTML = `
      <div class="ui-phone-setup">
        <div class="ui-qr-box"></div>
        <div class="ui-phone-info">
          <div class="kicker">ANDROID CA CERTIFICATE (.CRT)</div>
          <ol class="ui-steps">
            <li>Scan QR on your phone to download <span class="mono">koi-${esc(data.suffix)}.crt</span>.</li>
            <li>Open <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>
            <li>Select the downloaded file (strictly name-constrained to <span class="mono">*.${esc(data.suffix)}</span>).</li>
          </ol>
          <a class="ghost-button" href="/v1/certmesh/web-root" download>Download .crt</a>
        </div>
      </div>`;
  } else {
    body.innerHTML = `
      <p class="ui-compact-note muted">Forward <strong>only</strong> <span class="mono">*.${esc(data.suffix)}</span> queries to Koi on your LAN:</p>
      <div class="strip"><div class="ui-grow"><div class="kicker">PI-HOLE / DNSMASQ</div><pre class="ui-mt-sm code-block">${esc(data.pihole_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.pihole_snippet)}">Copy</button></div>
      <div class="strip"><div class="ui-grow"><div class="kicker">ADGUARD HOME</div><pre class="ui-mt-sm code-block">${esc(data.adguard_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.adguard_snippet)}">Copy</button></div>
      <div class="strip"><div class="ui-grow"><div class="kicker">UNBOUND / OPNSENSE / PFSENSE</div><pre class="ui-mt-sm code-block">${esc(data.unbound_snippet)}</pre></div><button class="ghost-button" type="button" data-copy-val="${esc(data.unbound_snippet)}">Copy</button></div>`;
  }
  const box = body.querySelector('.ui-qr-box');
  if (box) box.replaceChildren(svgImage(body, tab === 'ios' ? data.ios_qr_svg : data.android_qr_svg, 'Onboarding QR code'));
}

/* ============================ REMOVE MACHINE PREVIEW -> CONFIRM ============================ */
export async function openRemoveModal(keyId) {
  state.pendingRemoveKey = keyId;
  const dlg = document.getElementById('cm-remove-dialog');
  const impact = document.getElementById('cm-remove-impact');
  const details = document.getElementById('cm-remove-details');
  try {
    const res = await api.request('/v1/certmesh/remove-preview/' + encodeURIComponent(keyId));
    const data = await res.json();
    if (state.pendingRemoveKey !== keyId) return;
    if (!res.ok) {
      state.pendingRemoveKey = null;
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

export function bootOperator({ switchView, renderAll, renderLampband: lamp, refreshHttpsInfo }) {
  renderLampband = lamp;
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
    saveDismissed(state.dismissedSuggestions);
    renderAll();
  });

  // Personal preferences
  document.querySelectorAll('button[data-pref]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.prefs[btn.dataset.pref] = btn.dataset.val;
      savePrefs(state.prefs);
      applyPrefs();
      renderAll();
    });
  });
  document.getElementById('reset-dismissed-btn')?.addEventListener('click', () => {
    state.dismissedSuggestions.clear();
    saveDismissed(state.dismissedSuggestions);
    renderAll();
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
    const res = await api.request('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream }) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
    else {
      showToast(data.pending || data.http_status || ('Mapped ' + (data.url || prefix)));
      document.getElementById('svc-quick-map').hidden = true;
      ev.target.reset();
      setTimeout(refreshHttpsInfo, 150);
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
      const res = await api.request('/v1/routes/' + encodeURIComponent(prefix), { method: 'DELETE' });
      if (res.ok) { showToast('Unmapped ' + prefix); setTimeout(refreshHttpsInfo, 150); }
      else showToast('Failed to unmap ' + prefix, 'amber');
      return;
    }
    const trustBtn = ev.target.closest('button[data-trust-fp]');
    if (trustBtn) {
      await postAction('/v1/certmesh/trust-network', { fingerprint: trustBtn.dataset.trustFp }, 'Trusted this network as home LAN');
      setTimeout(refreshHttpsInfo, 250);
      return;
    }
    if (ev.target.closest('#cm-phone-router-btn, #net-phone-btn, #set-open-phone-btn')) {
      openPhoneRouterModal();
      return;
    }
    if (ev.target.closest('#cm-totp-btn, #set-totp-btn')) return manageApproval();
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
      if (!await askOperator('Delegate authority', `Delegate Operator authority to ${name}? Authenticator enrollment stays on this machine. If the recipient enables approval, delegate back from there.`)) return;
      const ok = await postAction('/v1/certmesh/delegate-operator', { machine_key_id: delBtn.dataset.delegateKey }, 'Delegated Operator authority to ' + name);
      if (ok) setTimeout(refreshOperatorExtras, 250);
      return;
    }
    const renBtn = ev.target.closest('button[data-rename-key]');
    if (renBtn) {
      const cur = renBtn.dataset.renameCurrent || '';
      const next = await askOperator('Rename machine', `Rename ${cur} in the Certmesh roster (re-mints its TLS authority automatically):`, cur);
      if (!next || next.trim() === '' || next.trim() === cur) return;
      const ok = await postAction('/v1/certmesh/rename', { machine_key_id: renBtn.dataset.renameKey, new_name: next.trim() }, `Renamed ${cur} → ${next.trim()}`);
      if (ok) setTimeout(() => { refreshOperatorExtras(); refreshHttpsInfo(); }, 250);
      return;
    }
    const appRenBtn = ev.target.closest('button[data-approve-rename]');
    if (appRenBtn) {
      const target = appRenBtn.dataset.renameTarget || '';
      const ok = await postAction('/v1/certmesh/renames/approve', { machine_key_id: appRenBtn.dataset.approveRename }, `Approved rename → ${target}`, target);
      if (ok) setTimeout(() => { refreshOperatorExtras(); refreshHttpsInfo(); }, 250);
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
      const res = await api.request('/v1/certmesh/invite-fleet', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targets, keeper_hints: [] }) });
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
      const mode = document.getElementById('net-route-mode').value;
      const res = await api.request('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream, mode }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
      else { showToast(data.pending || data.http_status || ('Mapped ' + (data.url || prefix))); ev.target.reset(); setTimeout(refreshHttpsInfo, 150); }
    } else if (ev.target.id === 'dns-add-form') {
      ev.preventDefault();
      const name = document.getElementById('dns-name')?.value.trim();
      const rtype = document.getElementById('dns-rtype')?.value.trim();
      const value = document.getElementById('dns-value')?.value.trim();
      const res = await api.request('/v1/dns/records', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, rtype, value, ttl_secs: 60 }) });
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
    const res = await api.request('/v1/certmesh/recovery-card', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ words: state.recoveryWords?.length ? state.recoveryWords : undefined, passphrase: pass, space_name: spaceName, suffix })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { showToast(data.error || ('HTTP ' + res.status), 'amber'); return; }
    state.recoveryWords = data.words || state.recoveryWords;
    if (!data.card_svg) return;
    const savedCheck = document.getElementById('cm-qr-saved-check');
    if (savedCheck) savedCheck.checked = false;
    state.qrCardGenerated = true;
    const prev = document.getElementById('cm-qr-card-preview');
    const savedWrap = document.getElementById('cm-qr-saved-wrap');
    if (prev) {
      const img = svgImage(prev, data.card_svg, 'Encrypted recovery card');
      prev.hidden = false;
      prev.innerHTML = `
        <div class="ui-card-preview">
          <div class="ui-recovery-width"></div>
          <div class="ui-wrap-actions">
            <a class="primary-button">Download Card (.svg)</a>
            <button class="ghost-button" type="button">Copy Encrypted Token</button>
          </div>
        </div>`;
      prev.querySelector('.ui-recovery-width').replaceChildren(img);
      const link = prev.querySelector('a');
      link.href = img.src;
      link.download = 'koi-recovery-' + sanitizeLabel(spaceName) + '.svg';
      prev.querySelector('button').dataset.copyVal = data.token;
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
    setTimeout(refreshHttpsInfo, 250);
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
    const res = await api.request('/v1/certmesh/invite', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ keeper_hints: [] }) });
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
  document.getElementById('cm-phone-close')?.addEventListener('click', () => { releaseImage(document.getElementById('cm-phone-body')); document.getElementById('cm-phone-dialog').hidden = true; });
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
  document.getElementById('cm-remove-cancel')?.addEventListener('click', () => { state.pendingRemoveKey = null; document.getElementById('cm-remove-dialog').hidden = true; });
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
}
