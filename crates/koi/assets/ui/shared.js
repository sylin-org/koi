import { state, IS_POND, savePrefs } from './state.js';
import { esc, showToast, webUrl, formatUptime, applyPrefs, releaseImages } from './dom.js';
import { buildUnifiedCatalog, renderServices } from './services.js';
import { renderNetwork } from './network.js';
import { startUiStream } from './sse.js';
import { api } from './transport.js';

let operator;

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

  }
  renderAll();
}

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
      desc: ((info.active && trust.web_root_installed)
        ? `TLS 1.3 on ${info.listen_addr || ':443'}. This machine trusts the Web Root (${trust.web_root_scope}).` +
          ' Machine authorities renew automatically and expire within 48 hours. Browser trust can persist after roster removal.'
        : (trust.detail || 'Activates automatically once a space is active.')) +
        (state.cryptoPosture?.quantum_ready
          ? (() => {
              const wf = state.cryptoPosture.web_front_door || {};
              const total = (wf.handshakes_pq || 0) + (wf.handshakes_classical || 0);
              return total > 0
                ? ` Post-quantum protected (ML-DSA-65 + X25519MLKEM768 · ${wf.pq_ratio_pct}% PQ handshakes).`
                : ' Post-quantum protected (ML-DSA-65 + X25519MLKEM768).';
            })()
          : '')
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
      attnList.innerHTML = '<p class="ui-compact-note muted">No attention items. Everything looks calm.</p>';
    } else {
      attnList.innerHTML = state.attention.map(a => `
        <div class="strip ${a.severity === 'warn' || a.severity === 'danger' ? 'amber' : ''}">
          <div class="ui-grow">
            <div class="tone-${a.severity === 'danger' ? 'danger' : 'warn'} tag">${esc(a.category)} · ${esc(a.subject)}</div>
            <div class="ui-alert-title">${esc(a.summary)}</div>
            <div class="ui-alert-detail muted">${esc(a.next_action)}</div>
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
      ? `Trusted (${info.system_trust.web_root_scope || 'local'}) · ${info.system_trust.split_dns_method || 'DNS method unknown'}`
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
let palettePreviousFocus = null;
function openPalette() {
  const pal = document.getElementById('palette');
  const inp = document.getElementById('palette-query');
  if (!pal || !inp) return;
  palettePreviousFocus = document.activeElement;
  pal.hidden = false;
  inp.value = '';
  renderPaletteResults('');
  inp.focus();
}
function closePalette() {
  const pal = document.getElementById('palette');
  if (!pal || pal.hidden) return;
  pal.hidden = true;
  if (palettePreviousFocus && typeof palettePreviousFocus.focus === 'function') {
    palettePreviousFocus.focus();
  }
  palettePreviousFocus = null;
}

export function renderPaletteResults(query) {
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
  state.paletteHits = sliced;
  if (sliced.length === 0) {
    box.innerHTML = `<div class="ui-empty-hits">No matches for "${esc(query)}".</div>`;
    return;
  }
  box.innerHTML = sliced.map((h, i) => `
    <button class="hit" type="button" data-hit-idx="${i}">
      <span class="hit-kind">${esc(h.kind)}</span>
      <span><strong>${esc(h.title)}</strong><small>${esc(h.sub)}</small></span>
      <span class="ui-micro muted">${h.href ? 'Open ↗' : 'Jump →'}</span>
    </button>`).join('');
}

/* ============================ LIVE DATA & MULTIPLEXED SSE ============================ */
async function refreshStatus() {
  if (document.hidden) return;
  try {
    const res = await api.request('/v1/status');
    if (res.ok) {
      state.status = await res.json();
      renderAll('status');
    }
  } catch (_) {}
}

let publicationRequest = 0;
async function refreshPublications() {
  if (IS_POND || document.hidden) return;
  const id = ++publicationRequest;
  try {
    const res = await api.request('/v1/routes');
    if (!res.ok) return;
    const { routes } = await res.json();
    if (id === publicationRequest) {
      state.publications = routes;
      renderAll('httpsInfo');
    }
  } catch (_) {}
}

async function refreshHttpsInfo() {
  refreshPublications();
  if (document.hidden) return;
  try {
    const res = await api.request('/v1/certmesh/https-info');
    if (res.ok) {
      state.httpsInfo = await res.json();
      renderAll();
    }
  } catch (_) {}
  operator?.refreshOperatorExtras();
}

async function refreshCryptoPosture() {
  if (document.hidden) return;
  try {
    const res = await api.request('/v1/crypto/posture');
    if (res.ok) {
      state.cryptoPosture = await res.json();
      renderAll('cryptoPosture');
    }
  } catch (_) {}
}


const dependencies = {
  services: ['services', 'endpoints', 'offers', 'evidence', 'mdns_records', 'machines', 'links', 'httpsInfo'],
  machines: ['machines', 'links', 'knocks', 'httpsInfo', 'services', 'endpoints'],
  network: ['httpsInfo', 'cryptoPosture', 'dns_records', 'mdns_records', 'udp_bindings', 'activity'],
  settings: ['httpsInfo', 'machines', 'links'],
  status: ['status', 'httpsInfo', 'cryptoPosture', 'machines', 'links', 'attention', 'services', 'endpoints'],
  about: ['status', 'httpsInfo'],
};

export function renderAll(changed) {
  if (document.hidden) return;
  if (changed !== 'activity') renderLampband();
  if (changed && !dependencies[state.view]?.includes(changed)) return;
  switch (state.view) {
    case 'services': renderServices(); break;
    case 'network': renderNetwork(changed); break;
    case 'status': renderStatusView(); break;
    case 'about': renderAbout(); break;
    case 'machines':
    case 'settings': operator?.renderOperator(); break;
  }
}

/* ============================ EVENT WIRING ============================ */
export function bootShared(controls) {
  operator = controls;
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
      const target = expBtn.dataset.explainRoute || expBtn.dataset.explainTarget;
      const active = expBtn.dataset.activeCheck === 'true';
      const rowId = expBtn.dataset.explainRow;
      state.expandedRowId = rowId;
      try {
        const options = active ? { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ active_check: true }) } : {};
        const res = await api.request('/v1/explain/' + encodeURIComponent(target), options);
        const data = await res.json();
        state.explainCache[rowId] = res.ok ? data : { verdict: data.error || 'Explanation unavailable.' };
      } catch (_) {
        state.explainCache[rowId] = { verdict: 'Unable to contact the daemon.' };
      }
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
        if (webUrl(hit.href)) window.open(webUrl(hit.href), '_blank', 'noopener');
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
    refreshCryptoPosture();
    showToast('Status refreshed');
  });

  document.addEventListener('keydown', (ev) => {
    if (document.querySelector('dialog[open]')) return;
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


  operator?.bootOperator({ switchView, renderAll, renderLampband, refreshHttpsInfo });
  let stream, statusTimer, extrasTimer;
  function resume() {
    if (document.hidden || stream) return;
    renderAll();
    refreshStatus();
    refreshHttpsInfo();
    refreshCryptoPosture();
    stream = startUiStream(api, changed => {
      renderAll(changed);
      if (changed === 'httpsInfo' || changed === 'endpoints') refreshPublications();
    });
    statusTimer = setInterval(() => { refreshStatus(); refreshCryptoPosture(); }, 15000);
    if (operator) extrasTimer = setInterval(operator.refreshOperatorExtras, 8000);
  }
  function pause() {
    clearInterval(statusTimer);
    clearInterval(extrasTimer);
    stream?.close();
    stream = null;
    state.connected = false;
  }
  document.addEventListener('visibilitychange', () => document.hidden ? pause() : resume());
  window.addEventListener('pagehide', () => { pause(); releaseImages(); });
  window.addEventListener('pageshow', resume);
  resume();
}
