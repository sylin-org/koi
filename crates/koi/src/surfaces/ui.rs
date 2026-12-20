//! Built-in Night-Garden Web UI and Pond presentation renderer.

/// Raw PNG bytes for the 100x100 Sylin Koi mascot sprite.
pub const KOI_MASCOT_PNG: &[u8] = include_bytes!("../../../../assets/koi.png");

/// Restrictive Content-Security-Policy header for the built-in single-page UI.
pub fn ui_csp_header() -> &'static str {
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'"
}

/// Renders the self-contained, zero-build Night-Garden SPA HTML document.
///
/// When `is_pond` is `true`, operator-only destinations (`Certmesh`, `Settings`)
/// and mutation controls are omitted from the rendered document and replaced
/// with an explicit `"Read-only LAN view"` indicator.
pub fn render_app_html(is_pond: bool) -> String {
    let title = if is_pond {
        "Koi — Read-only LAN view"
    } else {
        "Koi"
    };

    let nav_tabs = if is_pond {
        r#"<button class="tab active" type="button" data-view="services" aria-selected="true">Services</button>
        <button class="tab" type="button" data-view="mdns" aria-selected="false">mDNS</button>
        <button class="tab" type="button" data-view="about" aria-selected="false">About</button>"#
    } else {
        r#"<button class="tab active" type="button" data-view="services" aria-selected="true">Services</button>
        <button class="tab" type="button" data-view="mdns" aria-selected="false">mDNS</button>
        <button class="tab" type="button" data-view="certmesh" aria-selected="false">Certmesh</button>
        <button class="tab" type="button" data-view="settings" aria-selected="false">Settings</button>
        <button class="tab" type="button" data-view="about" aria-selected="false">About</button>"#
    };

    let status_pill = if is_pond {
        r#"<span class="pill pill-pond" id="pond-pill">Read-only LAN view</span>"#
    } else {
        r#"<button class="pill pill-calm" type="button" id="attention-pill" title="Open Settings attention list">Attention: <span id="attention-count">0</span></button>"#
    };

    let operator_views = if is_pond {
        String::new()
    } else {
        OPERATOR_VIEWS_HTML.to_owned()
    };

    let operator_script = if is_pond {
        "const IS_POND = true;\n"
    } else {
        "const IS_POND = false;\n"
    };

    let operator_handlers = if is_pond {
        ""
    } else {
        OPERATOR_SCRIPT
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
{CSS}
</style>
</head>
<body>
  <header class="lampband">
    <div class="brand-group">
      <div class="lamp is-live" id="lamp" aria-hidden="true">
        <span class="lamp-core"></span>
      </div>
      <div class="brand-meta">
        <span class="brand-name">Koi</span>
        <span class="conn-label" id="conn-status">Connected</span>
      </div>
    </div>
    <nav class="tabs" role="tablist" aria-label="Koi destinations">
      {nav_tabs}
    </nav>
    <div class="band-right">
      {status_pill}
    </div>
  </header>

  <main class="view">
    <section id="view-services" class="panel-view active">
      <div class="page-heading">
        <div>
          <div class="kicker">CATALOG</div>
          <h1>Services</h1>
          <p class="sub">Services discovered and offered on this host and network, backed by attributed readiness evidence.</p>
        </div>
        <div class="mono muted" id="services-summary">0 services</div>
      </div>

      <div class="toolbar">
        <input class="input" id="svc-search" type="search" placeholder="Filter by name, kind, host, scope, or origin...">
        <div class="filter-pills" id="svc-filters">
          <button class="chip active" type="button" data-filter="all">All</button>
          <button class="chip" type="button" data-filter="ready">Responding</button>
          <button class="chip" type="button" data-filter="found">Found</button>
          <button class="chip" type="button" data-filter="issue">Attention</button>
        </div>
      </div>

      <div id="services-coverage" class="strip hidden"></div>
      <div id="services-list" class="row-list" aria-live="polite"></div>
    </section>

    <section id="view-mdns" class="panel-view">
      <div class="page-heading">
        <div>
          <div class="kicker">DISCOVERY</div>
          <h1>mDNS</h1>
          <p class="sub">Live DNS-SD observations grouped by service type, host, or network interface.</p>
        </div>
        <div class="mono muted" id="mdns-summary">0 records</div>
      </div>

      <div class="toolbar">
        <input class="input" id="mdns-search" type="search" placeholder="Search type, instance, host, interface, or address...">
        <select class="select" id="mdns-group" aria-label="Group mDNS records by">
          <option value="service_type">Group by service type</option>
          <option value="host">Group by host</option>
          <option value="interface">Group by interface</option>
          <option value="flat">Flat list</option>
        </select>
      </div>

      <div id="mdns-list" aria-live="polite"></div>
    </section>

    {operator_views}

    <section id="view-about" class="panel-view">
      <div class="page-heading">
        <div>
          <div class="kicker">SYLIN</div>
          <h1>About</h1>
          <p class="sub">Local-network daemon for discovery, naming, readiness, UDP bridging, and private-space trust.</p>
        </div>
      </div>

      <div class="about">
        <div class="tcg" id="koi-tcg">
          <div class="tcg-foil" aria-hidden="true"></div>
          <div class="tcg-head">
            <span class="kicker">SYLIN // KOI</span>
            <span class="mono tcg-badge" id="tcg-api-ver">v1</span>
          </div>
          <div class="tcg-art">
            <img src="/assets/koi.png" alt="Koi mascot" width="200" height="200">
          </div>
          <div class="tcg-footer">
            <div class="tcg-title">Koi</div>
            <div class="tcg-copy">Honest catalog, cooperative naming, and night-garden quietness.</div>
            <div class="tcg-stats mono">
              <span>rev <strong id="tcg-rev">0</strong></span>
              <span id="tcg-ver">v0.0.0</span>
            </div>
          </div>
        </div>

        <div class="about-facts">
          <div class="card">
            <div class="kicker">RUNTIME FACTS</div>
            <div class="kv-grid" id="about-runtime">
              <div class="kv"><span class="muted">Version</span><span class="mono" id="about-version">—</span></div>
              <div class="kv"><span class="muted">API</span><span class="mono" id="about-api">—</span></div>
              <div class="kv"><span class="muted">Revision</span><span class="mono" id="about-revision">—</span></div>
              <div class="kv"><span class="muted">Uptime</span><span class="mono" id="about-uptime">—</span></div>
            </div>
          </div>
          <div class="card">
            <div class="kicker">SNAPSHOT COUNTS</div>
            <div class="count-grid" id="about-counts"></div>
          </div>
        </div>
      </div>
    </section>
  </main>

  <div class="toast hidden" id="toast" role="status" aria-live="polite"></div>

<script>
(() => {{
  {operator_script}
  const state = {{
    view: 'services',
    services: [],
    servicesCoverage: {{ state: 'available' }},
    mdns: [],
    machines: [],
    links: [],
    knocks: [],
    attention: [],
    dnsRecords: [],
    udpBindings: [],
    status: null,
    svcSearch: '',
    svcFilter: 'all',
    mdnsSearch: '',
    mdnsGroup: 'service_type',
    expandedExplain: new Set(),
    explanations: new Map(),
    selectedKnocks: new Set(),
    recoveryWords: [],
    spotChecks: [],
    pendingRemoveKey: null,
    streamsOpen: 0,
  }};

  const WORD_BANK = [
    'amber','anchor','anise','apricot','aspen','atlas','aurora','bamboo',
    'basalt','beacon','birch','breeze','brook','canyon','cedar','chalice',
    'cinder','clover','cobalt','comet','coral','creek','crescent','cypress',
    'dawn','delta','dew','drift','dune','echo','elder','ember',
    'fable','fern','fjord','flint','flora','forest','frost','garden',
    'glade','glimmer','granite','grove','harbor','haven','hazel','heather',
    'heron','hollow','horizon','indigo','iris','island','ivory','jade',
    'jasper','juniper','kelp','kestrel','koi','lagoon','lantern','larch',
    'laurel','lichen','lilac','linen','lotus','lunar','maple','meadow',
    'mist','moss','nebula','nectar','night','north','oak','obsidian',
    'ochre','olive','opal','orbit','orchid','osprey','otter','pebble',
    'petal','pine','plover','pond','poplar','prism','quartz','rain',
    'reed','reef','ridge','ripple','river','robin','rose','saffron',
    'sage','sand','sapphire','sequoia','shadow','shell','shore','sierra',
    'silver','sky','slate','snow','solstice','sparrow','spruce','star',
    'stone','stream','summit','sun','fernleaf','thistle','tide','timber',
    'topaz','trail','trillium','tundra','umber','valley','velvet','verbena',
    'violet','water','wave','willow','wind','wisteria','wren','zenith'
  ];

  function esc(val) {{
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }}

  function isSafeHttpUrl(url) {{
    return typeof url === 'string' && /^https?:\/\//i.test(url);
  }}

  function showToast(msg, tone = 'info') {{
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.className = 'toast toast-' + tone;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add('hidden'), 3200);
  }}

  function setConnStatus(connected) {{
    const label = document.getElementById('conn-status');
    const lamp = document.getElementById('lamp');
    if (label) label.textContent = connected ? 'Connected' : 'Reconnecting...';
    if (lamp) lamp.classList.toggle('is-live', connected);
  }}

  function switchView(viewName) {{
    const target = document.getElementById('view-' + viewName);
    if (!target) return;
    state.view = viewName;
    document.querySelectorAll('.panel-view').forEach(el => {{
      el.classList.toggle('active', el.id === 'view-' + viewName);
    }});
    document.querySelectorAll('.tab').forEach(btn => {{
      const active = btn.dataset.view === viewName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    }});
  }}

  document.querySelectorAll('.tab').forEach(btn => {{
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  }});

  function serviceEdgeClass(row) {{
    if (row.ready === true) return 'edge-ok';
    if (row.condition === 'stale') return 'edge-amber';
    if (row.condition === 'not_responding') return 'edge-danger';
    return 'edge-neutral';
  }}

  function serviceConditionLabel(row) {{
    if (row.ready === true) return {{ text: 'Responding', cls: 'tone-ok' }};
    if (row.condition === 'stale') return {{ text: 'Stale', cls: 'tone-amber' }};
    if (row.condition === 'not_responding') return {{ text: 'Not responding', cls: 'tone-danger' }};
    return {{ text: 'Found on the network', cls: 'tone-muted' }};
  }}

  function renderServices() {{
    const listEl = document.getElementById('services-list');
    const summaryEl = document.getElementById('services-summary');
    const covEl = document.getElementById('services-coverage');
    if (!listEl) return;

    if (state.servicesCoverage && state.servicesCoverage.state !== 'available') {{
      covEl.className = 'strip strip-amber';
      covEl.textContent = 'Coverage ' + state.servicesCoverage.state + ': ' + (state.servicesCoverage.reason || 'degraded');
    }} else {{
      covEl.className = 'strip hidden';
      covEl.textContent = '';
    }}

    const q = state.svcSearch.trim().toLowerCase();
    const filtered = state.services.filter(r => {{
      if (state.svcFilter === 'ready' && r.ready !== true) return false;
      if (state.svcFilter === 'found' && (r.ready === true || r.condition === 'stale' || r.condition === 'not_responding')) return false;
      if (state.svcFilter === 'issue' && r.condition !== 'stale' && r.condition !== 'not_responding') return false;
      if (!q) return true;
      return [r.name, r.kind, r.host, r.origin, r.network_scope, r.project, r.primary_url, r.condition]
        .some(v => String(v || '').toLowerCase().includes(q));
    }});

    summaryEl.textContent = filtered.length + ' of ' + state.services.length + ' services';

    if (filtered.length === 0) {{
      listEl.innerHTML = '<div class="card muted">No services match the current view.</div>';
      return;
    }}

    listEl.innerHTML = filtered.map(r => {{
      const cond = serviceConditionLabel(r);
      const key = r.service_id || r.name;
      const openBtn = isSafeHttpUrl(r.primary_url)
        ? `<a class="ghost-button" href="${{esc(r.primary_url)}}" target="_blank" rel="noopener noreferrer">Open</a>`
        : '';
      const copyBtn = r.primary_url
        ? `<button class="ghost-button" type="button" data-action="copy" data-url="${{esc(r.primary_url)}}">Copy</button>`
        : '';
      const isExpanded = state.expandedExplain.has(key);
      const exp = state.explanations.get(key);
      const explainBody = isExpanded ? renderExplainBlock(key, exp) : '';

      return `
        <div class="row-wrap">
          <div class="row ${{serviceEdgeClass(r)}}">
            <div class="row-main">
              <div class="row-title">
                <span class="svc-name">${{esc(r.name)}}</span>
                <span class="mono badge">${{esc(r.kind)}}</span>
                <span class="mono muted">${{esc(r.host)}}</span>
              </div>
              <div class="row-meta">
                <span class="${{cond.cls}}">${{esc(cond.text)}}</span>
                <span class="mono muted">${{esc(r.origin)}} · ${{esc(r.network_scope)}}</span>
                <span class="mono muted">${{esc(r.primary_url)}}</span>
              </div>
            </div>
            <div class="row-actions">
              ${{openBtn}}
              ${{copyBtn}}
              <button class="ghost-button" type="button" data-action="explain" data-target="${{esc(key)}}">${{isExpanded ? 'Hide' : 'Explain'}}</button>
            </div>
          </div>
          ${{explainBody}}
        </div>`;
    }}).join('');
  }}

  function stepStatusClass(st) {{
    if (st === 'ok') return 'tone-ok';
    if (st === 'waiting' || st === 'warn') return 'tone-amber';
    if (st === 'failed') return 'tone-danger';
    return 'tone-muted';
  }}

  function renderExplainBlock(key, exp) {{
    if (!exp) {{
      return `<div class="explain-panel"><span class="muted">Resolving causal chain for ${{esc(key)}}...</span></div>`;
    }}
    if (exp.error) {{
      return `<div class="explain-panel"><span class="tone-danger">${{esc(exp.error)}}</span></div>`;
    }}
    const stepsHtml = (exp.steps || []).map(s => `
      <div class="explain-step">
        <span class="mono ${{stepStatusClass(s.status)}}">[${{esc(s.status)}}]</span>
        <span class="mono step-layer">${{esc(s.layer)}}</span>
        <span class="step-detail">${{esc(s.detail)}}</span>
        <span class="mono muted">by ${{esc(s.observer)}}</span>
      </div>`).join('');
    const nextHtml = exp.next_action
      ? `<div class="explain-next"><span class="kicker">NEXT</span> <span>${{esc(exp.next_action)}}</span></div>`
      : '';
    return `
      <div class="explain-panel">
        <div class="explain-verdict"><strong>${{esc(exp.verdict)}}</strong></div>
        <div class="explain-steps">${{stepsHtml}}</div>
        ${{nextHtml}}
      </div>`;
  }}

  async function toggleExplain(target) {{
    if (state.expandedExplain.has(target)) {{
      state.expandedExplain.delete(target);
      renderServices();
      return;
    }}
    state.expandedExplain.add(target);
    renderServices();
    try {{
      const res = await fetch('/v1/explain/' + encodeURIComponent(target));
      const data = await res.json();
      state.explanations.set(target, data);
    }} catch (err) {{
      state.explanations.set(target, {{ error: 'Explain request failed: ' + err.message }});
    }}
    renderServices();
  }}

  document.getElementById('services-list')?.addEventListener('click', async (ev) => {{
    const btn = ev.target.closest('button[data-action]');
    if (!btn) return;
    if (btn.dataset.action === 'copy') {{
      try {{
        await navigator.clipboard.writeText(btn.dataset.url || '');
        showToast('Copied ' + (btn.dataset.url || ''));
      }} catch (_) {{
        showToast('Clipboard copy unavailable', 'amber');
      }}
    }} else if (btn.dataset.action === 'explain') {{
      await toggleExplain(btn.dataset.target);
    }}
  }});

  document.getElementById('svc-search')?.addEventListener('input', (ev) => {{
    state.svcSearch = ev.target.value;
    renderServices();
  }});

  document.getElementById('svc-filters')?.addEventListener('click', (ev) => {{
    const chip = ev.target.closest('button[data-filter]');
    if (!chip) return;
    state.svcFilter = chip.dataset.filter;
    document.querySelectorAll('#svc-filters .chip').forEach(c => {{
      c.classList.toggle('active', c === chip);
    }});
    renderServices();
  }});

  function renderMdns() {{
    const listEl = document.getElementById('mdns-list');
    const summaryEl = document.getElementById('mdns-summary');
    if (!listEl) return;

    const q = state.mdnsSearch.trim().toLowerCase();
    const filtered = state.mdns.filter(r => {{
      if (!q) return true;
      return [r.service_type, r.instance, r.host, r.interface, r.address, String(r.port), String(r.ttl_secs)]
        .some(v => String(v || '').toLowerCase().includes(q));
    }});

    summaryEl.textContent = filtered.length + ' of ' + state.mdns.length + ' records';
    if (filtered.length === 0) {{
      listEl.innerHTML = '<div class="card muted">No mDNS records match the current filter.</div>';
      return;
    }}

    const groupKey = state.mdnsGroup;
    if (groupKey === 'flat') {{
      listEl.innerHTML = '<div class="row-list">' + filtered.map(renderMdnsRow).join('') + '</div>';
      return;
    }}

    const groups = new Map();
    for (const r of filtered) {{
      const k = r[groupKey] || 'unknown';
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(r);
    }}

    listEl.innerHTML = Array.from(groups.entries()).map(([group, rows]) => `
      <div class="card group-card">
        <div class="group-head">
          <span class="mono">${{esc(group)}}</span>
          <span class="mono muted">${{rows.length}}</span>
        </div>
        <div class="row-list">
          ${{rows.map(renderMdnsRow).join('')}}
        </div>
      </div>`).join('');
  }}

  function renderMdnsRow(r) {{
    return `
      <div class="row edge-neutral">
        <div class="row-main">
          <div class="row-title">
            <span class="svc-name">${{esc(r.instance)}}</span>
            <span class="mono badge">${{esc(r.service_type)}}</span>
          </div>
          <div class="row-meta mono muted">
            <span>host ${{esc(r.host)}}</span>
            <span>if ${{esc(r.interface)}}</span>
            <span>${{esc(r.address)}}:${{esc(r.port)}}</span>
            <span>TTL ${{esc(r.ttl_secs)}}s</span>
          </div>
        </div>
      </div>`;
  }}

  document.getElementById('mdns-search')?.addEventListener('input', (ev) => {{
    state.mdnsSearch = ev.target.value;
    renderMdns();
  }});

  document.getElementById('mdns-group')?.addEventListener('change', (ev) => {{
    state.mdnsGroup = ev.target.value;
    renderMdns();
  }});

  function formatUptime(ms) {{
    const secs = Math.floor((ms || 0) / 1000);
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    return h > 0 ? `${{h}}h ${{m}}m ${{s}}s` : m > 0 ? `${{m}}m ${{s}}s` : `${{s}}s`;
  }}

  function renderStatusViews() {{
    const st = state.status;
    if (!st) return;
    const setText = (id, val) => {{
      const el = document.getElementById(id);
      if (el) el.textContent = String(val ?? '—');
    }};
    setText('about-version', st.version);
    setText('about-api', st.api_version);
    setText('about-revision', st.revision);
    setText('about-uptime', formatUptime(st.uptime_ms));
    setText('tcg-rev', st.revision);
    setText('tcg-ver', 'v' + st.version);
    setText('tcg-api-ver', st.api_version);

    const countsEl = document.getElementById('about-counts');
    if (countsEl && st.counts) {{
      countsEl.innerHTML = Object.entries(st.counts).map(([k, v]) => `
        <div class="count-tile">
          <span class="muted">${{esc(k)}}</span>
          <strong class="mono">${{esc(v)}}</strong>
        </div>`).join('');
    }}

    if (!IS_POND) {{
      setText('settings-version', st.version);
      setText('settings-api', st.api_version);
      setText('settings-revision', st.revision);
      setText('settings-uptime', formatUptime(st.uptime_ms));
      const scEl = document.getElementById('settings-counts');
      if (scEl && st.counts) {{
        scEl.innerHTML = Object.entries(st.counts).map(([k, v]) => `
          <div class="count-tile">
            <span class="muted">${{esc(k)}}</span>
            <strong class="mono">${{esc(v)}}</strong>
          </div>`).join('');
      }}
    }}
  }}

  {operator_handlers}

  async function refreshStatus() {{
    try {{
      const res = await fetch('/v1/status');
      if (!res.ok) return;
      state.status = await res.json();
      renderStatusViews();
    }} catch (_) {{}}
  }}

  const sourceHandlers = Object.create(null);

  function watchSource(source, onAnswer) {{
    sourceHandlers[source] = onAnswer;
  }}

  function connectUiStream() {{
    const es = new EventSource('/v1/watch/ui');
    es.onopen = () => {{
      setConnStatus(true);
    }};
    es.onerror = () => {{
      setConnStatus(false);
    }};
    es.addEventListener('table', (ev) => {{
      setConnStatus(true);
      try {{
        const msg = JSON.parse(ev.data);
        const handler = sourceHandlers[msg.source];
        if (handler) handler(msg.answer);
      }} catch (_) {{}}
    }});
    es.addEventListener('https_info', (ev) => {{
      setConnStatus(true);
      try {{
        state.httpsInfo = JSON.parse(ev.data);
        if (typeof renderHttpsInfo === 'function') renderHttpsInfo();
        if (typeof renderNetworkPosture === 'function') renderNetworkPosture();
      }} catch (_) {{}}
    }});
  }}

  function boot() {{
    refreshStatus();
    setInterval(refreshStatus, 10000);

    watchSource('services', (ans) => {{
      state.services = Array.isArray(ans.value) ? ans.value : [];
      state.servicesCoverage = ans.coverage || {{ state: 'available' }};
      renderServices();
      refreshStatus();
    }});

    watchSource('mdns_records', (ans) => {{
      state.mdns = Array.isArray(ans.value) ? ans.value : [];
      renderMdns();
      if (typeof refreshEligible === 'function') refreshEligible();
    }});

    if (!IS_POND && typeof bootOperator === 'function') {{
      bootOperator();
    }}

    // Start the single multiplexed SSE stream after initial page resources finish loading
    // so the browser never blocks /assets/koi.png or initial fetches on HTTP/1.1.
    if (document.readyState === 'complete') {{
      connectUiStream();
    }} else {{
      window.addEventListener('load', connectUiStream, {{ once: true }});
    }}
  }}

  boot();
}})();
</script>
</body>
</html>
"#,
        title = title,
        CSS = CSS,
        nav_tabs = nav_tabs,
        status_pill = status_pill,
        operator_views = operator_views,
        operator_script = operator_script,
        operator_handlers = operator_handlers,
    )
}

const OPERATOR_VIEWS_HTML: &str = r#"
    <section id="view-certmesh" class="panel-view">
      <div class="page-heading">
        <div>
          <div class="kicker">TRUST // ADR-048</div>
          <h1>Certmesh</h1>
          <p class="sub">Private-space membership, peer link states, live knocks, and safe member management.</p>
        </div>
        <div class="mono muted" id="certmesh-posture">Outside</div>
      </div>

      <div id="cm-network-posture-strip" class="strip hidden" style="margin-bottom:14px"></div>
      <div id="cm-incoming-invites" class="stack hidden" style="margin-bottom:14px"></div>

      <div id="certmesh-outside" class="grid-two">
        <div class="card">
          <div class="kicker">NEW PRIVATE SPACE</div>
          <h2>Create a private space</h2>
          <p class="sub">Establish a signed roster and recovery sheet for your own trusted machines.</p>
          <form id="certmesh-create-form" class="form-stack">
            <label class="field">
              <span>Space name</span>
              <input class="input" id="cm-space-name" type="text" placeholder="home" required>
            </label>
            <label class="field">
              <span>DNS suffix</span>
              <input class="input" id="cm-space-suffix" type="text" value="internal" required>
            </label>
            <div class="field">
              <span>Admission mode</span>
              <div class="tile-row">
                <label class="tile mode-tile">
                  <input type="radio" name="cm-mode" value="automatic" checked>
                  <div>
                    <strong>Automatic</strong>
                    <div class="muted">Admit verified knocks during open join windows</div>
                  </div>
                </label>
                <label class="tile mode-tile">
                  <input type="radio" name="cm-mode" value="manual">
                  <div>
                    <strong>Manual</strong>
                    <div class="muted">Require explicit operator approval for every knock</div>
                  </div>
                </label>
              </div>
            </div>
            <div class="recovery-box">
              <div class="recovery-head">
                <span class="kicker">24-WORD RECOVERY SHEET · OR PHONE QR CARD</span>
                <button class="ghost-button" type="button" id="cm-regen-words">Regenerate</button>
              </div>
              <div style="margin:8px 0 12px;padding:10px;border:1px solid var(--line-2);border-radius:10px;background:var(--panel)">
                <div class="kicker">PHONE-FRIENDLY SCREENSHOT-SAFE QR CARD</div>
                <div class="muted" style="font-size:12px;margin:4px 0 8px">Wrap your 256-bit recovery seed with a passphrase (PBKDF2 210k + AES-256-GCM) so you can safely screenshot the card to your phone.</div>
                <div style="display:flex;gap:8px;flex-wrap:wrap">
                  <input class="input" id="cm-qr-passphrase" type="password" placeholder="Passphrase (min 6 chars)" style="flex:1;min-width:170px">
                  <button class="ghost-button" type="button" id="cm-gen-qr-card">Generate Encrypted QR Card</button>
                </div>
                <div id="cm-qr-card-preview" class="hidden" style="margin-top:12px"></div>
                <label id="cm-qr-saved-wrap" class="hidden" style="display:flex;gap:8px;align-items:center;margin-top:10px;font-size:13px;cursor:pointer">
                  <input type="checkbox" id="cm-qr-saved-check">
                  <span>I screenshotted or downloaded my Encrypted Recovery QR Card</span>
                </label>
              </div>
              <div class="word-grid mono" id="cm-word-grid"></div>
              <div class="spot-check">
                <div class="kicker">OR 3-WORD SPOT-CHECK CONFIRMATION</div>
                <div class="spot-inputs" id="cm-spot-inputs"></div>
              </div>
            </div>
            <div class="form-actions">
              <button class="primary-button" type="submit" id="cm-create-submit" disabled>Create private space</button>
            </div>
          </form>
        </div>

        <div class="card">
          <div class="kicker">EXISTING SPACE</div>
          <h2>Join a space</h2>
          <p class="sub">Paste a join string issued by a trusted operator machine to knock on the space.</p>
          <form id="certmesh-join-form" class="form-stack">
            <label class="field">
              <span>Join string</span>
              <textarea class="input textarea mono" id="cm-join-string" rows="4" placeholder="koi-join:..." required></textarea>
            </label>
            <label class="field">
              <span>This machine name (optional)</span>
              <input class="input" id="cm-join-name" type="text" placeholder="workstation">
            </label>
            <div class="form-actions">
              <button class="primary-button" type="submit">Join a space</button>
            </div>
          </form>
        </div>
      </div>

      <div id="certmesh-member" class="stack hidden">
        <div class="card">
          <div class="card-head">
            <div>
              <div class="kicker">ROSTER</div>
              <h2>Machines</h2>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              <button class="ghost-button" type="button" id="cm-open-recover-btn">Calm Recovery</button>
              <span class="mono muted" id="machines-summary">0 machines</span>
            </div>
          </div>
          <div id="cm-delegation-strip" class="strip hidden" style="margin-bottom:10px"></div>
          <div id="machines-list" class="row-list"></div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <div class="kicker">JOIN WINDOW</div>
              <h2>Knock &amp; Admit</h2>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              <button class="ghost-button" type="button" id="cm-open-invite">Open invite</button>
              <button class="primary-button" type="button" id="cm-admit-batch" disabled>Admit selected</button>
            </div>
          </div>
          <div id="cm-invite-strip" class="strip hidden" style="margin-bottom:12px">
            <div style="min-width:0;flex:1">
              <div class="kicker">ACTIVE JOIN STRING</div>
              <div class="mono" id="cm-invite-value" style="word-break:break-all;font-size:11.5px;margin-top:4px"></div>
            </div>
            <button class="ghost-button" type="button" id="cm-copy-invite">Copy</button>
          </div>
          <div id="cm-eligible-box" class="hidden" style="margin-bottom:14px;padding:12px;border:1px solid var(--line-2);border-radius:10px;background:var(--panel)">
            <div class="card-head" style="margin-bottom:8px">
              <div>
                <div class="kicker">LAN DISCOVERY · _KOI-DOOR._TCP</div>
                <div id="cm-eligible-title" style="font-weight:500">Detected eligible machines</div>
              </div>
              <button class="primary-button" type="button" id="cm-invite-fleet-btn">Add all</button>
            </div>
            <div id="cm-eligible-list" class="row-list"></div>
          </div>
          <div id="knocks-list" class="row-list"></div>
        </div>

        <div class="card" id="cm-https-card">
          <div class="card-head">
            <div>
              <div class="kicker">WEB TRUST · NAME-CONSTRAINED TLS 1.3</div>
              <h2>Local HTTPS &amp; Web Root</h2>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <button class="ghost-button hidden" type="button" id="cm-phone-router-btn">Connect Phone / Router</button>
              <a class="ghost-button hidden" id="cm-web-root-download" href="/v1/certmesh/web-root" download="koi-web-root.crt" style="text-decoration:none">Download Web Root (.crt)</a>
              <button class="ghost-button hidden" type="button" id="cm-copy-trust-cmd">Copy trust command</button>
            </div>
          </div>
          <div id="cm-https-body" class="row-list">
            <div class="muted">Checking HTTPS Pond &amp; Web Root status…</div>
          </div>
        </div>
      </div>

      <div class="dialog-backdrop hidden" id="cm-recover-dialog" role="dialog" aria-modal="true" aria-labelledby="cm-recover-title">
        <div class="dialog" style="max-width:520px">
          <div class="kicker">ADR-048 · CALM RECOVERY / EMERGENCY RECLAIM</div>
          <h2 id="cm-recover-title">Reclaim space authority</h2>
          <p class="sub">Paste the scanned Recovery QR token (<span class="mono">koi-recovery:v1-enc:...</span>) or your 24 recovery words to start a fresh epoch and make this machine the active Keeper &amp; Operator.</p>
          <form id="cm-recover-form" class="form-stack">
            <label class="field">
              <span>Recovery QR token or 24 words</span>
              <textarea class="input textarea mono" id="cm-recover-input" rows="3" placeholder="koi-recovery:v1-enc:... or 24 words" required></textarea>
            </label>
            <label class="field">
              <span>Card passphrase (required for encrypted QR cards)</span>
              <input class="input" id="cm-recover-passphrase" type="password" placeholder="Leave blank for plain 24 words">
            </label>
            <div class="dialog-actions">
              <button class="ghost-button" type="button" id="cm-recover-cancel">Cancel</button>
              <button class="primary-button" type="submit">Reclaim Space (New Epoch)</button>
            </div>
          </form>
        </div>
      </div>

      <div class="dialog-backdrop hidden" id="cm-phone-dialog" role="dialog" aria-modal="true" aria-labelledby="cm-phone-title">
        <div class="dialog" style="max-width:560px">
          <div class="kicker">MOBILE &amp; LAN SPLIT-DNS</div>
          <h2 id="cm-phone-title">Connect Phone, Tablet or Router</h2>
          <p class="sub">Install the name-constrained local Web Root CA on iOS/Android, or forward only your private suffix from Pi-hole / AdGuard / Unbound.</p>
          <div style="display:flex;gap:6px;margin-bottom:12px" id="cm-phone-tabs">
            <button class="primary-button" type="button" data-phone-tab="ios">iOS / macOS</button>
            <button class="ghost-button" type="button" data-phone-tab="android">Android</button>
            <button class="ghost-button" type="button" data-phone-tab="router">Router / Pi-hole</button>
          </div>
          <div id="cm-phone-body" class="stack">
            <div class="muted">Loading QR codes…</div>
          </div>
          <div class="dialog-actions" style="margin-top:14px">
            <button class="ghost-button" type="button" id="cm-phone-close">Close</button>
          </div>
        </div>
      </div>

      <div class="dialog-backdrop hidden" id="cm-remove-dialog" role="dialog" aria-modal="true" aria-labelledby="cm-remove-title">
        <div class="dialog">
          <div class="kicker">PREVIEW → CONFIRM</div>
          <h2 id="cm-remove-title">Remove machine from space</h2>
          <p class="sub" id="cm-remove-impact"></p>
          <div class="card mono" id="cm-remove-details"></div>
          <div class="dialog-actions">
            <button class="ghost-button" type="button" id="cm-remove-cancel">Cancel</button>
            <button class="danger-button" type="button" id="cm-remove-confirm">Confirm removal</button>
          </div>
        </div>
      </div>
    </section>

    <section id="view-settings" class="panel-view">
      <div class="page-heading">
        <div>
          <div class="kicker">OPERATOR</div>
          <h1>Settings</h1>
          <p class="sub">Daemon runtime facts, local DNS zone management, UDP bindings, and human attention items.</p>
        </div>
      </div>

      <div class="grid-two">
        <div class="card">
          <div class="kicker">DAEMON STATUS</div>
          <div class="kv-grid">
            <div class="kv"><span class="muted">Version</span><span class="mono" id="settings-version">—</span></div>
            <div class="kv"><span class="muted">API</span><span class="mono" id="settings-api">—</span></div>
            <div class="kv"><span class="muted">Revision</span><span class="mono" id="settings-revision">—</span></div>
            <div class="kv"><span class="muted">Uptime</span><span class="mono" id="settings-uptime">—</span></div>
          </div>
        </div>
        <div class="card">
          <div class="kicker">FACT COUNTS</div>
          <div class="count-grid" id="settings-counts"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <div class="kicker">ATTENTION</div>
            <h2>Actionable items</h2>
          </div>
          <span class="mono muted" id="attention-summary">0 items</span>
        </div>
        <div id="attention-list" class="row-list"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <div class="kicker">COOPERATIVE NAMING</div>
            <h2>Local DNS zone records</h2>
          </div>
        </div>
        <form id="dns-put-form" class="inline-form">
          <input class="input" id="dns-name" type="text" placeholder="printer or printer.internal" required>
          <select class="select" id="dns-rtype">
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="TXT">TXT</option>
          </select>
          <input class="input" id="dns-value" type="text" placeholder="192.168.1.40" required>
          <input class="input input-sm mono" id="dns-ttl" type="number" min="1" value="60" aria-label="TTL seconds">
          <button class="primary-button" type="submit">Save record</button>
        </form>
        <div id="dns-list" class="row-list"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <div class="kicker">SHARED SOCKETS</div>
            <h2>Active UDP bindings</h2>
          </div>
          <span class="mono muted" id="udp-summary">0 bindings</span>
        </div>
        <div id="udp-list" class="row-list"></div>
      </div>
    </section>
"#;

const OPERATOR_SCRIPT: &str = r#"
  async function generateRecoverySheet() {
    let picked = [];
    try {
      const res = await fetch('/v1/certmesh/recovery-card', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ words: [] })
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.words) && data.words.length === 24) {
          picked = data.words;
        }
      }
    } catch (_) {}
    if (picked.length !== 24) {
      const buf = new Uint32Array(24);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(buf);
      } else {
        for (let i = 0; i < 24; i++) buf[i] = Math.floor(Math.random() * 1e9);
      }
      for (let i = 0; i < 24; i++) picked.push(WORD_BANK[buf[i] % WORD_BANK.length]);
    }
    state.recoveryWords = picked;
    state.qrCardGenerated = false;
    const prev = document.getElementById('cm-qr-card-preview');
    const savedWrap = document.getElementById('cm-qr-saved-wrap');
    const savedCheck = document.getElementById('cm-qr-saved-check');
    if (prev) { prev.classList.add('hidden'); prev.innerHTML = ''; }
    if (savedWrap) savedWrap.classList.add('hidden');
    if (savedCheck) savedCheck.checked = false;

    const indices = new Set();
    let seed = (picked[0] ? picked[0].charCodeAt(0) : 7) + picked.length * 13;
    while (indices.size < 3) {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      indices.add(seed % 24);
    }
    state.spotChecks = Array.from(indices).sort((a, b) => a - b);

    const grid = document.getElementById('cm-word-grid');
    if (grid) {
      grid.innerHTML = picked.map((w, i) => `
        <div class="word-cell"><span class="muted">${i + 1}.</span> <span>${esc(w)}</span></div>`).join('');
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
    btn.disabled = !(qrConfirmed || spotOk);
  }

  function renderAttention() {
    const pill = document.getElementById('attention-pill');
    const cnt = document.getElementById('attention-count');
    const summary = document.getElementById('attention-summary');
    const list = document.getElementById('attention-list');
    const n = state.attention.length;
    if (cnt) cnt.textContent = String(n);
    if (pill) {
      pill.className = n > 0 ? 'pill pill-amber' : 'pill pill-calm';
    }
    if (summary) summary.textContent = n + ' items';
    if (!list) return;
    if (n === 0) {
      list.innerHTML = '<div class="muted">No attention items. All observers healthy.</div>';
      return;
    }
    list.innerHTML = state.attention.map(a => `
      <div class="row edge-amber">
        <div class="row-main">
          <div class="row-title">
            <span class="svc-name">${esc(a.subject)}</span>
            <span class="mono badge">${esc(a.category)}</span>
            <span class="tone-amber">${esc(a.severity)}</span>
          </div>
          <div class="row-meta">
            <span>${esc(a.summary)}</span>
            <span class="muted">Next: ${esc(a.next_action)}</span>
          </div>
        </div>
      </div>`).join('');
  }

  function linkEdgeClass(linkState) {
    if (linkState === 'joined') return 'edge-ok';
    if (linkState === 'calling') return 'edge-amber';
    if (linkState === 'refused') return 'edge-danger';
    return 'edge-neutral';
  }

  function linkDisplayLabel(linkState) {
    if (linkState === 'joined') return 'Joined';
    if (linkState === 'calling') return 'Calling';
    if (linkState === 'refused') return 'Refused';
    if (linkState === 'no_address') return 'No address';
    return 'Local';
  }

  async function refreshGovernance() {
    try {
      const res = await fetch('/v1/certmesh/governance');
      if (!res.ok) return;
      state.governance = await res.json();
      renderCertmesh();
    } catch (_) {}
  }

  async function refreshHttpsInfo() {
    try {
      const res = await fetch('/v1/certmesh/https-info');
      if (!res.ok) return;
      state.httpsInfo = await res.json();
      renderHttpsInfo();
      renderNetworkPosture();
      refreshGovernance();
    } catch (_) {}
  }

  async function refreshEligible() {
    try {
      const res = await fetch('/v1/certmesh/eligible');
      if (!res.ok) return;
      const data = await res.json();
      state.eligible = Array.isArray(data.eligible) ? data.eligible : [];
      state.incomingInvites = Array.isArray(data.incoming_invites) ? data.incoming_invites : [];
      if (!state.uncheckedEligible) state.uncheckedEligible = new Set();
      renderEligible();
      renderIncomingInvites();
    } catch (_) {}
  }

  function renderNetworkPosture() {
    const strip = document.getElementById('cm-network-posture-strip');
    if (!strip || !state.httpsInfo || !state.httpsInfo.network_posture) return;
    const np = state.httpsInfo.network_posture;
    const mode = state.httpsInfo.onboarding_mode || 'ask';
    if (np.is_home_safe) {
      strip.classList.add('hidden');
      return;
    }
    strip.classList.remove('hidden');
    const trustBtn = np.fingerprint
      ? `<button class="ghost-button" type="button" id="cm-trust-net-btn">Trust this network</button>`
      : '';
    strip.innerHTML = `
      <div style="min-width:0;flex:1">
        <div class="kicker tone-amber">AWAY / PUBLIC NETWORK · ONBOARDING PAUSED (${esc(mode)})</div>
        <div class="muted" style="margin-top:3px">${esc(np.reason || 'Automatic LAN discovery and invites are paused on this network.')}</div>
      </div>
      ${trustBtn}`;
  }

  function renderIncomingInvites() {
    const box = document.getElementById('cm-incoming-invites');
    if (!box) return;
    const list = state.incomingInvites || [];
    if (list.length === 0) {
      box.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    box.classList.remove('hidden');
    box.innerHTML = list.map(inv => `
      <div class="card" style="border-color:rgba(var(--argb),0.45)">
        <div class="card-head">
          <div>
            <div class="kicker">INCOMING LAN INVITE</div>
            <h2>${esc(inv.keeper_name)} invites this machine to ${esc(inv.space_name)} (.${esc(inv.suffix)})</h2>
          </div>
          <div style="display:flex;gap:8px">
            <button class="ghost-button" type="button" data-ignore-offer="${esc(inv.offer_id)}">Ignore</button>
            <button class="primary-button" type="button" data-accept-offer="${esc(inv.offer_id)}">Accept &amp; Join</button>
          </div>
        </div>
        <div class="mono muted" style="margin-top:6px">Verification phrase: <strong style="color:var(--ink)">${esc(inv.phrase)}</strong></div>
      </div>`).join('');
  }

  function updateEligibleButton() {
    const btn = document.getElementById('cm-invite-fleet-btn');
    if (!btn) return;
    const list = state.eligible || [];
    const unchecked = state.uncheckedEligible || new Set();
    const selectedCount = list.filter(e => !unchecked.has(e.peer_addr)).length;
    btn.disabled = selectedCount === 0;
    btn.textContent = selectedCount === list.length
      ? `Add all (${selectedCount})`
      : `Add selected (${selectedCount})`;
  }

  function renderEligible() {
    const box = document.getElementById('cm-eligible-box');
    const title = document.getElementById('cm-eligible-title');
    const listEl = document.getElementById('cm-eligible-list');
    if (!box || !listEl) return;
    const list = state.eligible || [];
    if (list.length === 0) {
      box.classList.add('hidden');
      listEl.innerHTML = '';
      return;
    }
    box.classList.remove('hidden');
    if (title) {
      title.textContent = `Detected ${list.length} eligible machine${list.length === 1 ? '' : 's'} on this LAN`;
    }
    const unchecked = state.uncheckedEligible || new Set();
    listEl.innerHTML = list.map(e => {
      const isChecked = !unchecked.has(e.peer_addr);
      return `
        <label class="row edge-ok" style="cursor:pointer">
          <div class="row-main">
            <div class="row-title">
              <input type="checkbox" class="eligible-select" data-peer-addr="${esc(e.peer_addr)}" ${isChecked ? 'checked' : ''}>
              <span class="svc-name">${esc(e.name)}</span>
              <span class="mono badge">eligible</span>
            </div>
            <div class="row-meta mono muted">
              <span>${esc(e.peer_addr)}</span>
              <span>${esc(e.host)}</span>
            </div>
          </div>
        </label>`;
    }).join('');
    updateEligibleButton();
  }

  function installMachineCommandForPlatform() {
    const ua = (navigator.userAgent || '').toLowerCase();
    if (ua.includes('win')) {
      return 'koi install --machine --apply   (run in an Administrator PowerShell)';
    }
    return 'sudo koi install --machine --apply';
  }

  function renderHttpsInfo() {
    const body = document.getElementById('cm-https-body');
    const dl = document.getElementById('cm-web-root-download');
    const copyBtn = document.getElementById('cm-copy-trust-cmd');
    const phoneBtn = document.getElementById('cm-phone-router-btn');
    if (!body) return;
    const info = state.httpsInfo;
    if (!info || !info.web_root_available) {
      if (dl) dl.classList.add('hidden');
      if (copyBtn) copyBtn.classList.add('hidden');
      if (phoneBtn) phoneBtn.classList.add('hidden');
      body.innerHTML = '<div class="muted">Web Root CA is issued by the founding keeper. Joined members inherit space naming over DNS.</div>';
      return;
    }
    if (dl) dl.classList.remove('hidden');
    if (phoneBtn) phoneBtn.classList.remove('hidden');

    const st = info.system_trust || {};
    const rootOk = !!st.web_root_installed;
    const dnsOk = !!st.split_dns_configured;
    const fullAuto = rootOk && dnsOk;

    if (copyBtn) copyBtn.classList.toggle('hidden', fullAuto);

    const trustBadge = rootOk
      ? `<span class="mono badge tone-ok">Web Root trusted (${esc(st.web_root_scope || 'machine')})</span>`
      : `<span class="mono badge">Web Root not yet in OS store</span>`;
    const dnsBadge = dnsOk
      ? `<span class="mono badge tone-ok">Split-DNS active (${esc(st.split_dns_method || 'dns')})</span>`
      : `<span class="mono badge">Split-DNS inactive (unprivileged)</span>`;

    const postureRow = `
      <div class="row ${fullAuto ? 'edge-ok' : 'edge-amber'}">
        <div class="row-main">
          <div class="row-title">
            <span class="svc-name">OS Trust &amp; Naming</span>
            ${trustBadge}
            ${dnsBadge}
          </div>
          <div class="row-meta muted">${esc(st.detail || '')}</div>
        </div>
      </div>`;

    const routes = Array.isArray(info.routes) ? info.routes : [];
    const routesHtml = routes.length > 0
      ? routes.map((r) => `
          <div class="row ${dnsOk ? 'edge-ok' : 'edge-neutral'}">
            <div class="row-main">
              <div class="row-title">
                ${dnsOk
                  ? `<a class="svc-name mono" href="${esc(r.url)}" target="_blank" rel="noopener" style="color:var(--al);text-decoration:none">${esc(r.url)}</a>`
                  : `<span class="svc-name mono muted">${esc(r.url)}</span>`}
                <span class="mono badge">${esc(r.source)}</span>
                ${r.loopback_only ? '<span class="mono badge">loopback</span>' : ''}
                ${dnsOk ? '' : '<span class="mono badge">needs OS split-DNS</span>'}
              </div>
              <div class="row-meta mono muted">→ ${esc(r.upstream)} · TLS 1.3 *.${esc(info.suffix || 'internal')}</div>
            </div>
            <div class="row-actions">
              ${r.source === 'operator' ? `<button class="ghost-button" type="button" data-unmap-prefix="${esc(r.prefix)}">Unmap</button>` : ''}
            </div>
          </div>`).join('')
      : `<div class="muted">Web Root ready for <span class="mono">*.${esc(info.suffix || 'internal')}</span>. Start Koi with <span class="mono">--tls-bind 0.0.0.0:443</span> (or <span class="mono">5644</span>) to serve TLS 1.3 SNI routes.</div>`;

    const mapFormHtml = `
      <form id="cm-route-form" class="inline-form" style="margin-top:10px">
        <input class="input mono" id="cm-route-prefix" type="text" placeholder="prefix (e.g. grafana)" required>
        <input class="input mono" id="cm-route-upstream" type="text" placeholder="port or addr (e.g. 3000)" required>
        <button class="primary-button" type="submit">Map route</button>
      </form>`;

    const cmd = installMachineCommandForPlatform();
    const setupStrip = fullAuto
      ? ''
      : `
      <div class="strip" style="margin-top:8px">
        <div style="min-width:0;flex:1">
          <div class="kicker">ONE-STEP MACHINE-WIDE SETUP (AUTO-TRUSTS *.${esc((info.suffix || 'internal').toUpperCase())} + SPLIT-DNS + TLS :443)</div>
          <div class="mono" id="cm-trust-cmd-text" style="word-break:break-all;font-size:11.5px;margin-top:4px">${esc(cmd)}</div>
        </div>
      </div>`;

    const meshRoutes = Array.isArray(info.mesh_routes) ? info.mesh_routes : [];
    const meshRoutesHtml = meshRoutes.length > 0
      ? `
        <div class="kicker" style="margin-top:12px">MESH ROUTES · VERIFIED VIA MDNS (${meshRoutes.length})</div>
        ${meshRoutes.map((mr) => `
          <div class="row ${dnsOk ? 'edge-ok' : 'edge-neutral'}">
            <div class="row-main">
              <div class="row-title">
                ${dnsOk
                  ? `<a class="svc-name mono" href="${esc(mr.url)}" target="_blank" rel="noopener" style="color:var(--al);text-decoration:none">${esc(mr.url)}</a>`
                  : `<span class="svc-name mono muted">${esc(mr.url)}</span>`}
                <span class="mono badge">${esc(mr.machine)}</span>
              </div>
              <div class="row-meta mono muted">${esc(mr.address)}:${esc(mr.port)} · roster-verified mDNS route</div>
            </div>
            <div class="row-actions">
              ${dnsOk ? `<a class="ghost-button" href="${esc(mr.url)}" target="_blank" rel="noopener" style="text-decoration:none">Open</a>` : ''}
            </div>
          </div>`).join('')}`
      : '';

    body.innerHTML = postureRow + routesHtml + mapFormHtml + meshRoutesHtml + setupStrip;
  }

  function renderPhoneRouterTab(tab) {
    const body = document.getElementById('cm-phone-body');
    const data = state.onboardingQr;
    if (!body) return;
    if (!data) {
      body.innerHTML = '<div class="muted">No active space Web Root available yet.</div>';
      return;
    }
    document.querySelectorAll('#cm-phone-tabs button[data-phone-tab]').forEach(btn => {
      const active = btn.dataset.phoneTab === tab;
      btn.className = active ? 'primary-button' : 'ghost-button';
    });
    if (tab === 'ios') {
      body.innerHTML = `
        <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:10px;border-radius:10px;width:190px;height:190px;display:flex;align-items:center;justify-content:center">${data.ios_qr_svg}</div>
          <div style="flex:1;min-width:220px">
            <div class="kicker">APPLE CONFIGURATION PROFILE (.MOBILECONFIG)</div>
            <ol style="margin:8px 0 10px 18px;padding:0;line-height:1.5;font-size:13px">
              <li>Scan QR with your iPhone/iPad camera (on the same Wi-Fi) and tap <strong>Allow</strong>.</li>
              <li>Open <strong>Settings → General → VPN &amp; Device Management</strong> and install <em>Koi Local HTTPS</em>.</li>
              <li>Open <strong>Settings → General → About → Certificate Trust Settings</strong> and enable full trust.</li>
            </ol>
            <a class="ghost-button" href="/v1/certmesh/apple-profile" download style="text-decoration:none">Download .mobileconfig</a>
            <div class="mono muted" style="font-size:11px;margin-top:6px;word-break:break-all">${esc(data.ios_url)}</div>
          </div>
        </div>`;
    } else if (tab === 'android') {
      body.innerHTML = `
        <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:10px;border-radius:10px;width:190px;height:190px;display:flex;align-items:center;justify-content:center">${data.android_qr_svg}</div>
          <div style="flex:1;min-width:220px">
            <div class="kicker">ANDROID CA CERTIFICATE (.CRT)</div>
            <ol style="margin:8px 0 10px 18px;padding:0;line-height:1.5;font-size:13px">
              <li>Scan QR with your phone on the same Wi-Fi to download <span class="mono">koi-${esc(data.suffix)}.crt</span>.</li>
              <li>Open <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>
              <li>Select the downloaded file (strictly name-constrained to <span class="mono">*.${esc(data.suffix)}</span>).</li>
            </ol>
            <a class="ghost-button" href="/v1/certmesh/web-root" download style="text-decoration:none">Download .crt</a>
            <div class="mono muted" style="font-size:11px;margin-top:6px;word-break:break-all">${esc(data.android_url)}</div>
          </div>
        </div>`;
    } else {
      body.innerHTML = `
        <div class="muted" style="font-size:13px">Forward <strong>only</strong> <span class="mono">*.${esc(data.suffix)}</span> queries to Koi on your LAN so phones and tablets resolve local names without touching public DNS:</div>
        <div class="strip">
          <div style="min-width:0;flex:1">
            <div class="kicker">PI-HOLE / DNSMASQ</div>
            <pre class="mono" style="margin:4px 0 0;white-space:pre-wrap;font-size:11.5px">${esc(data.pihole_snippet)}</pre>
          </div>
          <button class="ghost-button" type="button" data-copy-text="${esc(data.pihole_snippet)}">Copy</button>
        </div>
        <div class="strip">
          <div style="min-width:0;flex:1">
            <div class="kicker">ADGUARD HOME (UPSTREAM DNS SERVERS)</div>
            <pre class="mono" style="margin:4px 0 0;white-space:pre-wrap;font-size:11.5px">${esc(data.adguard_snippet)}</pre>
          </div>
          <button class="ghost-button" type="button" data-copy-text="${esc(data.adguard_snippet)}">Copy</button>
        </div>
        <div class="strip">
          <div style="min-width:0;flex:1">
            <div class="kicker">UNBOUND / OPNSENSE / PFSENSE</div>
            <pre class="mono" style="margin:4px 0 0;white-space:pre-wrap;font-size:11.5px">${esc(data.unbound_snippet)}</pre>
          </div>
          <button class="ghost-button" type="button" data-copy-text="${esc(data.unbound_snippet)}">Copy</button>
        </div>`;
    }
  }

  function renderCertmesh() {
    const outsideEl = document.getElementById('certmesh-outside');
    const memberEl = document.getElementById('certmesh-member');
    const postureEl = document.getElementById('certmesh-posture');
    const machinesList = document.getElementById('machines-list');
    const machinesSummary = document.getElementById('machines-summary');
    const knocksList = document.getElementById('knocks-list');
    if (!outsideEl || !memberEl) return;

    const isMember = state.machines.length > 0;
    outsideEl.classList.toggle('hidden', isMember);
    memberEl.classList.toggle('hidden', !isMember);
    if (postureEl) {
      const local = state.machines.find(m => m.is_local);
      postureEl.textContent = !isMember
        ? 'Outside'
        : (local && local.duties.toLowerCase().includes('operator') ? 'Operator' : 'Member');
    }
    if (!isMember) return;

    const linkByKey = new Map(state.links.map(l => [l.peer_key_id, l]));
    const suffix = state.httpsInfo && state.httpsInfo.suffix ? state.httpsInfo.suffix : '';
    const dnsOk = !!(state.httpsInfo && state.httpsInfo.system_trust && state.httpsInfo.system_trust.split_dns_configured);
    const gov = state.governance || { has_operator_key: false, is_keeper: false, delegated_to: null };
    const isOperator = !!gov.has_operator_key;
    const keeperCount = state.machines.filter(x => (x.duties || '').toLowerCase().includes('keeper')).length;
    if (postureEl) {
      postureEl.textContent = isOperator ? 'Operator' : (gov.is_keeper ? 'Keeper' : 'Member');
    }
    const delStrip = document.getElementById('cm-delegation-strip');
    if (delStrip) {
      if (!isOperator && gov.delegated_to) {
        delStrip.classList.remove('hidden');
        delStrip.innerHTML = `
          <div style="min-width:0;flex:1">
            <div class="kicker">OPERATOR AUTHORITY DELEGATED</div>
            <div style="font-size:13px;margin-top:2px">Currently delegated to <strong class="mono">${esc(gov.delegated_to.name)}</strong> (${esc(gov.delegated_to.address)}).</div>
          </div>
          <button class="primary-button" type="button" id="cm-reclaim-op-btn">Reclaim Operator</button>`;
      } else {
        delStrip.classList.add('hidden');
        delStrip.innerHTML = '';
      }
    }
    if (machinesSummary) machinesSummary.textContent = state.machines.length + ' machines';
    if (machinesList) {
      machinesList.innerHTML = state.machines.map(m => {
        const link = linkByKey.get(m.machine_key_id);
        const linkState = m.is_local ? 'local' : (link ? link.state : 'no_address');
        const linkLabel = m.is_local ? 'Local node' : linkDisplayLabel(linkState);
        const addrInfo = link && link.address ? `${link.address}${link.address_proven ? ' (proven)' : ''}` : '—';
        const label = (m.name || '').trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
        const peerUrl = (suffix && label && dnsOk && (m.is_local || linkState === 'joined'))
          ? `https://koi.${label}.${suffix}`
          : '';
        const openBtn = peerUrl
          ? `<a class="ghost-button" href="${esc(peerUrl)}" target="_blank" rel="noopener" style="text-decoration:none">Open HTTPS</a>`
          : '';
        const isMemberKeeper = (m.duties || '').toLowerCase().includes('keeper');
        const keeperBtn = (isOperator && !m.is_local)
          ? (isMemberKeeper
              ? (keeperCount > 1 ? `<button class="ghost-button" type="button" data-keeper-key="${esc(m.machine_key_id)}" data-keeper-val="false">Step down Keeper</button>` : '')
              : `<button class="ghost-button" type="button" data-keeper-key="${esc(m.machine_key_id)}" data-keeper-val="true">Make Keeper</button>`)
          : '';
        const delegateBtn = (isOperator && !m.is_local && linkState === 'joined')
          ? `<button class="ghost-button" type="button" data-delegate-key="${esc(m.machine_key_id)}" data-delegate-name="${esc(m.name)}">Delegate Operator</button>`
          : '';
        const removeBtn = (isOperator && !m.is_local)
          ? `<button class="danger-button" type="button" data-remove-key="${esc(m.machine_key_id)}">Remove</button>`
          : '';
        return `
          <div class="row ${m.is_local ? 'edge-ok' : linkEdgeClass(linkState)}">
            <div class="row-main">
              <div class="row-title">
                <span class="svc-name">${esc(m.name)}</span>
                <span class="mono badge">${esc(linkLabel)}</span>
                <span class="mono muted">${esc(m.duties || 'member')}</span>
              </div>
              <div class="row-meta mono muted">
                <span>state ${esc(m.state)}</span>
                <span>web-root ${esc(m.web_root_status || 'none')}</span>
                <span>addr ${esc(addrInfo)}</span>
                <span>epoch ${esc(m.adopted_epoch)} #${esc(m.adopted_number)}</span>
              </div>
            </div>
            <div class="row-actions">${openBtn}${keeperBtn}${delegateBtn}${removeBtn}</div>
          </div>`;
      }).join('');
    }

    if (knocksList) {
      if (state.knocks.length === 0) {
        knocksList.innerHTML = '<div class="muted">No pending knocks in the current window.</div>';
      } else {
        knocksList.innerHTML = state.knocks.map(k => {
          const checked = state.selectedKnocks.has(k.request_id) ? 'checked' : '';
          const verified = k.evidence_kind && !k.collision_warning;
          const badgeCls = verified ? 'tone-ok' : 'tone-amber';
          return `
            <div class="row ${verified ? 'edge-ok' : 'edge-amber'}">
              <label class="knock-check">
                <input type="checkbox" class="knock-select" data-request-id="${esc(k.request_id)}" ${checked}>
                <div class="row-main">
                  <div class="row-title">
                    <span class="svc-name">${esc(k.requested_name)}</span>
                    <span class="mono badge ${badgeCls}">${esc(k.evidence_kind || 'unverified')}</span>
                    ${k.collision_warning ? `<span class="tone-danger">${esc(k.collision_warning)}</span>` : ''}
                  </div>
                  <div class="row-meta mono muted">
                    <span>${esc(k.address)}</span>
                    <span>key ${esc(k.machine_key_id)}</span>
                    <span>${esc(k.evidence_summary)}</span>
                  </div>
                </div>
              </label>
            </div>`;
        }).join('');
      }
      updateAdmitButton();
    }
  }

  function updateAdmitButton() {
    const btn = document.getElementById('cm-admit-batch');
    if (btn) btn.disabled = state.selectedKnocks.size === 0;
  }

  function openRemoveModal(keyId) {
    const m = state.machines.find(x => x.machine_key_id === keyId);
    if (!m) return;
    const link = state.links.find(l => l.peer_key_id === keyId);
    state.pendingRemoveKey = keyId;
    document.getElementById('cm-remove-impact').textContent =
      `Removing ${m.name} will revoke its roster trust, close any active peer link, and publish a new signed roster epoch.`;
    document.getElementById('cm-remove-details').textContent =
      `machine: ${m.name} | key: ${m.machine_key_id} | duties: ${m.duties} | link: ${link ? link.state : 'none'}`;
    document.getElementById('cm-remove-dialog').classList.remove('hidden');
  }

  function closeRemoveModal() {
    state.pendingRemoveKey = null;
    document.getElementById('cm-remove-dialog')?.classList.add('hidden');
  }

  function renderDnsRecords() {
    const list = document.getElementById('dns-list');
    if (!list) return;
    if (state.dnsRecords.length === 0) {
      list.innerHTML = '<div class="muted">No local DNS records configured.</div>';
      return;
    }
    list.innerHTML = state.dnsRecords.map(r => `
      <div class="row edge-neutral">
        <div class="row-main">
          <div class="row-title">
            <span class="svc-name mono">${esc(r.fqdn)}</span>
            <span class="mono badge">${esc(r.rtype)}</span>
            <span class="mono">${esc(r.value)}</span>
          </div>
          <div class="row-meta mono muted">
            <span>zone ${esc(r.zone)}</span>
            <span>owner ${esc(r.owner)}</span>
            <span>precedence ${esc(r.precedence)}</span>
            <span>TTL ${esc(r.ttl_secs)}s</span>
          </div>
        </div>
      </div>`).join('');
  }

  function renderUdpBindings() {
    const list = document.getElementById('udp-list');
    const summary = document.getElementById('udp-summary');
    if (summary) summary.textContent = state.udpBindings.length + ' bindings';
    if (!list) return;
    if (state.udpBindings.length === 0) {
      list.innerHTML = '<div class="muted">No active UDP socket bindings.</div>';
      return;
    }
    list.innerHTML = state.udpBindings.map(u => `
      <div class="row edge-ok">
        <div class="row-main">
          <div class="row-title">
            <span class="svc-name mono">${esc(u.address)}:${esc(u.port)}</span>
            <span class="mono badge">${esc(u.state)}</span>
          </div>
          <div class="row-meta mono muted">
            <span>scope ${esc(u.network_scope)}</span>
            <span>subscribers ${esc(u.subscriber_count)}</span>
            <span>leases ${esc(u.lease_count)}</span>
          </div>
        </div>
      </div>`).join('');
  }

  async function postAction(path, body, okMsg) {
    try {
      const res = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data.error || ('Request failed: HTTP ' + res.status), 'amber');
        return false;
      }
      showToast(okMsg);
      return true;
    } catch (err) {
      showToast(err.message, 'amber');
      return false;
    }
  }

  function bootOperator() {
    generateRecoverySheet();

    document.getElementById('attention-pill')?.addEventListener('click', () => {
      switchView('settings');
    });
    document.getElementById('cm-regen-words')?.addEventListener('click', generateRecoverySheet);
    document.getElementById('cm-spot-inputs')?.addEventListener('input', validateSpotCheck);
    document.getElementById('cm-qr-saved-check')?.addEventListener('change', validateSpotCheck);

    document.getElementById('cm-gen-qr-card')?.addEventListener('click', async () => {
      const pass = document.getElementById('cm-qr-passphrase')?.value || '';
      if (pass.trim().length < 6) {
        showToast('Passphrase must be at least 6 characters', 'amber');
        return;
      }
      const spaceName = document.getElementById('cm-space-name')?.value.trim() || 'home';
      const suffix = document.getElementById('cm-space-suffix')?.value.trim() || 'internal';
      try {
        const res = await fetch('/v1/certmesh/recovery-card', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            words: state.recoveryWords || [],
            passphrase: pass,
            space_name: spaceName,
            suffix
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showToast(data.error || ('HTTP ' + res.status), 'amber');
          return;
        }
        state.recoveryWords = data.words || state.recoveryWords;
        state.qrCardGenerated = true;
        state.lastRecoveryCard = data;
        const prev = document.getElementById('cm-qr-card-preview');
        const savedWrap = document.getElementById('cm-qr-saved-wrap');
        if (prev) {
          const blobUrl = URL.createObjectURL(new Blob([data.card_svg], { type: 'image/svg+xml' }));
          prev.classList.remove('hidden');
          prev.innerHTML = `
            <div style="display:flex;flex-direction:column;align-items:center;gap:10px">
              <div style="max-width:340px;width:100%">${data.card_svg}</div>
              <div style="display:flex;gap:8px;flex-wrap:wrap">
                <a class="primary-button" href="${blobUrl}" download="koi-recovery-${esc(spaceName)}.svg" style="text-decoration:none">Download Card (.svg)</a>
                <button class="ghost-button" type="button" id="cm-copy-qr-token">Copy Encrypted Token</button>
              </div>
            </div>`;
          document.getElementById('cm-copy-qr-token')?.addEventListener('click', async () => {
            try {
              await navigator.clipboard.writeText(data.token || '');
              showToast('Copied encrypted recovery token');
            } catch (_) {
              showToast('Copy failed', 'amber');
            }
          });
        }
        if (savedWrap) savedWrap.classList.remove('hidden');
        validateSpotCheck();
        showToast('Encrypted Recovery QR Card ready — screenshot or download it now');
      } catch (err) {
        showToast(err.message, 'amber');
      }
    });

    document.getElementById('cm-open-recover-btn')?.addEventListener('click', () => {
      document.getElementById('cm-recover-dialog')?.classList.remove('hidden');
    });

    document.getElementById('cm-recover-cancel')?.addEventListener('click', () => {
      document.getElementById('cm-recover-dialog')?.classList.add('hidden');
    });

    document.getElementById('cm-recover-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const recovery_input = document.getElementById('cm-recover-input')?.value.trim() || '';
      const passphrase = document.getElementById('cm-recover-passphrase')?.value || null;
      const ok = await postAction(
        '/v1/certmesh/recover',
        { recovery_input, passphrase: passphrase && passphrase.length ? passphrase : null },
        'Calm Recovery complete — new epoch started on this machine'
      );
      if (ok) {
        document.getElementById('cm-recover-dialog')?.classList.add('hidden');
        setTimeout(refreshGovernance, 200);
      }
    });

    document.getElementById('certmesh-create-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const mode = document.querySelector('input[name="cm-mode"]:checked')?.value || 'automatic';
      await postAction('/v1/certmesh/create', {
        name: document.getElementById('cm-space-name').value.trim(),
        suffix: document.getElementById('cm-space-suffix').value.trim(),
        mode,
        recovery_words: state.recoveryWords
      }, 'Private space creation requested');
    });

    document.getElementById('certmesh-join-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      await postAction('/v1/certmesh/join', {
        join_string: document.getElementById('cm-join-string').value.trim(),
        machine_name: document.getElementById('cm-join-name').value.trim() || null
      }, 'Join request submitted');
    });

    document.getElementById('machines-list')?.addEventListener('click', async (ev) => {
      const rmBtn = ev.target.closest('button[data-remove-key]');
      if (rmBtn) {
        openRemoveModal(rmBtn.dataset.removeKey);
        return;
      }
      const kpBtn = ev.target.closest('button[data-keeper-key]');
      if (kpBtn) {
        const keeper = kpBtn.dataset.keeperVal === 'true';
        const ok = await postAction(
          '/v1/certmesh/duties',
          { machine_key_id: kpBtn.dataset.keeperKey, keeper },
          keeper ? 'Promoted co-keeper & shared Web Root' : 'Stepped down Keeper duty'
        );
        if (ok) setTimeout(refreshGovernance, 200);
        return;
      }
      const delBtn = ev.target.closest('button[data-delegate-key]');
      if (delBtn) {
        const name = delBtn.dataset.delegateName || 'peer';
        if (!confirm(`Delegate Operator authority to ${name}? You can reclaim it anytime while ${name} is online.`)) return;
        const ok = await postAction(
          '/v1/certmesh/delegate-operator',
          { machine_key_id: delBtn.dataset.delegateKey },
          'Delegated Operator authority to ' + name
        );
        if (ok) setTimeout(refreshGovernance, 200);
      }
    });

    document.getElementById('cm-delegation-strip')?.addEventListener('click', async (ev) => {
      const btn = ev.target.closest('#cm-reclaim-op-btn');
      if (!btn) return;
      const ok = await postAction('/v1/certmesh/reclaim-operator', {}, 'Reclaimed Operator authority');
      if (ok) setTimeout(refreshGovernance, 200);
    });

    document.getElementById('knocks-list')?.addEventListener('change', (ev) => {
      const cb = ev.target.closest('input.knock-select');
      if (!cb) return;
      if (cb.checked) state.selectedKnocks.add(cb.dataset.requestId);
      else state.selectedKnocks.delete(cb.dataset.requestId);
      updateAdmitButton();
    });

    document.getElementById('cm-open-invite')?.addEventListener('click', async () => {
      try {
        const res = await fetch('/v1/certmesh/invite', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ keeper_hints: [] })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showToast(data.error || ('HTTP ' + res.status), 'amber');
          return;
        }
        const strip = document.getElementById('cm-invite-strip');
        const val = document.getElementById('cm-invite-value');
        if (val) val.textContent = data.join_string || '';
        if (strip) strip.classList.remove('hidden');
        showToast('Join window opened');
      } catch (err) {
        showToast(err.message, 'amber');
      }
    });

    document.getElementById('cm-copy-invite')?.addEventListener('click', async () => {
      const text = document.getElementById('cm-invite-value')?.textContent || '';
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast('Copied join string');
      } catch (_) {
        showToast('Copy manually from the box', 'amber');
      }
    });

    document.getElementById('cm-copy-trust-cmd')?.addEventListener('click', async () => {
      const text = document.getElementById('cm-trust-cmd-text')?.textContent || installMachineCommandForPlatform();
      try {
        await navigator.clipboard.writeText(text);
        showToast('Copied whole-machine install command');
      } catch (_) {
        showToast('Copy manually from the box', 'amber');
      }
    });

    document.getElementById('cm-https-body')?.addEventListener('submit', async (ev) => {
      if (ev.target && ev.target.id === 'cm-route-form') {
        ev.preventDefault();
        const prefix = document.getElementById('cm-route-prefix')?.value.trim() || '';
        const upstream = document.getElementById('cm-route-upstream')?.value.trim() || '';
        if (!prefix || !upstream) return;
        try {
          const res = await fetch('/v1/routes', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ prefix, upstream })
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showToast(data.error || ('HTTP ' + res.status), 'amber');
          } else {
            showToast('Mapped ' + (data.url || prefix));
            setTimeout(refreshHttpsInfo, 150);
          }
        } catch (err) {
          showToast(err.message, 'amber');
        }
      }
    });

    document.getElementById('cm-https-body')?.addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button[data-unmap-prefix]');
      if (!btn) return;
      const prefix = btn.dataset.unmapPrefix;
      try {
        const res = await fetch('/v1/routes/' + encodeURIComponent(prefix), { method: 'DELETE' });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          showToast(data.error || ('HTTP ' + res.status), 'amber');
        } else {
          showToast('Unmapped ' + prefix);
          setTimeout(refreshHttpsInfo, 150);
        }
      } catch (err) {
        showToast(err.message, 'amber');
      }
    });

    document.getElementById('cm-phone-router-btn')?.addEventListener('click', async () => {
      const dlg = document.getElementById('cm-phone-dialog');
      if (dlg) dlg.classList.remove('hidden');
      try {
        const res = await fetch('/v1/certmesh/onboarding-qr');
        if (res.ok) {
          state.onboardingQr = await res.json();
          renderPhoneRouterTab('ios');
        } else {
          const data = await res.json().catch(() => ({}));
          const body = document.getElementById('cm-phone-body');
          if (body) body.innerHTML = `<div class="muted">${esc(data.error || ('HTTP ' + res.status))}</div>`;
        }
      } catch (err) {
        showToast(err.message, 'amber');
      }
    });

    document.getElementById('cm-phone-close')?.addEventListener('click', () => {
      document.getElementById('cm-phone-dialog')?.classList.add('hidden');
    });

    document.getElementById('cm-phone-tabs')?.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-phone-tab]');
      if (btn) renderPhoneRouterTab(btn.dataset.phoneTab);
    });

    document.getElementById('cm-phone-body')?.addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button[data-copy-text]');
      if (!btn) return;
      try {
        await navigator.clipboard.writeText(btn.dataset.copyText || '');
        showToast('Copied split-DNS snippet');
      } catch (_) {
        showToast('Copy manually from the box', 'amber');
      }
    });

    document.getElementById('cm-admit-batch')?.addEventListener('click', async () => {
      const request_ids = Array.from(state.selectedKnocks);
      const ok = await postAction('/v1/certmesh/admit', { request_ids }, 'Admitted ' + request_ids.length + ' machine(s)');
      if (ok) {
        state.selectedKnocks.clear();
        updateAdmitButton();
      }
    });

    document.getElementById('cm-eligible-list')?.addEventListener('change', (ev) => {
      const cb = ev.target.closest('input.eligible-select');
      if (!cb) return;
      if (!state.uncheckedEligible) state.uncheckedEligible = new Set();
      if (cb.checked) state.uncheckedEligible.delete(cb.dataset.peerAddr);
      else state.uncheckedEligible.add(cb.dataset.peerAddr);
      updateEligibleButton();
    });

    document.getElementById('cm-invite-fleet-btn')?.addEventListener('click', async () => {
      const btn = document.getElementById('cm-invite-fleet-btn');
      const unchecked = state.uncheckedEligible || new Set();
      const targets = (state.eligible || [])
        .filter(e => !unchecked.has(e.peer_addr))
        .map(e => e.peer_addr);
      if (targets.length === 0) return;
      if (btn) { btn.disabled = true; btn.textContent = 'Adding…'; }
      try {
        const res = await fetch('/v1/certmesh/invite-fleet', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targets, keeper_hints: [] })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showToast(data.error || ('HTTP ' + res.status), 'amber');
        } else {
          const parts = [];
          if (data.admitted && data.admitted.length) parts.push('Admitted ' + data.admitted.length);
          if (data.awaiting_confirmation && data.awaiting_confirmation.length) parts.push(data.awaiting_confirmation.length + ' awaiting confirmation');
          if (data.declined && data.declined.length) parts.push(data.declined.length + ' declined');
          showToast(parts.join(' · ') || 'Invite sent');
          refreshEligible();
        }
      } catch (err) {
        showToast(err.message, 'amber');
      } finally {
        updateEligibleButton();
      }
    });

    document.getElementById('cm-incoming-invites')?.addEventListener('click', async (ev) => {
      const acceptBtn = ev.target.closest('button[data-accept-offer]');
      if (acceptBtn) {
        await postAction('/v1/certmesh/incoming-invites/accept', { offer_id: acceptBtn.dataset.acceptOffer }, 'Accepted invite — joining space');
        refreshEligible();
        return;
      }
      const ignoreBtn = ev.target.closest('button[data-ignore-offer]');
      if (ignoreBtn) {
        await postAction('/v1/certmesh/incoming-invites/ignore', { offer_id: ignoreBtn.dataset.ignoreOffer }, 'Ignored LAN invite');
        refreshEligible();
      }
    });

    document.getElementById('cm-network-posture-strip')?.addEventListener('click', async (ev) => {
      if (ev.target && ev.target.id === 'cm-trust-net-btn') {
        await postAction('/v1/certmesh/trust-network', {}, 'Trusted current network as home LAN');
        refreshHttpsInfo();
      }
    });

    document.getElementById('cm-remove-cancel')?.addEventListener('click', closeRemoveModal);
    document.getElementById('cm-remove-confirm')?.addEventListener('click', async () => {
      if (!state.pendingRemoveKey) return;
      await postAction('/v1/certmesh/remove', { machine_key_id: state.pendingRemoveKey }, 'Machine removed from roster');
      closeRemoveModal();
    });

    document.getElementById('dns-put-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const payload = {
        name: document.getElementById('dns-name').value.trim(),
        rtype: document.getElementById('dns-rtype').value,
        value: document.getElementById('dns-value').value.trim(),
        ttl_secs: Number(document.getElementById('dns-ttl').value) || 60
      };
      try {
        const res = await fetch('/v1/dns/records', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showToast(data.error || ('HTTP ' + res.status), 'amber');
        } else {
          showToast('Saved DNS record (rev ' + data.revision + ')');
          ev.target.reset();
        }
      } catch (err) {
        showToast(err.message, 'amber');
      }
    });

    refreshHttpsInfo();
    refreshEligible();
    setInterval(refreshEligible, 8000);
    watchSource('machines', (ans) => {
      state.machines = Array.isArray(ans.value) ? ans.value : [];
      renderCertmesh();
      refreshHttpsInfo();
      refreshEligible();
    });
    watchSource('links', (ans) => {
      state.links = Array.isArray(ans.value) ? ans.value : [];
      renderCertmesh();
    });
    watchSource('knocks', (ans) => {
      state.knocks = Array.isArray(ans.value) ? ans.value : [];
      renderCertmesh();
    });
    watchSource('attention', (ans) => {
      state.attention = Array.isArray(ans.value) ? ans.value : [];
      renderAttention();
    });
    watchSource('dns_records', (ans) => {
      state.dnsRecords = Array.isArray(ans.value) ? ans.value : [];
      renderDnsRecords();
    });
    watchSource('udp_bindings', (ans) => {
      state.udpBindings = Array.isArray(ans.value) ? ans.value : [];
      renderUdpBindings();
    });
  }
"#;

const CSS: &str = r#"
:root {
  --bg: #0f0e12;
  --bg-2: #0d0c10;
  --ink: #f4f4f5;
  --ink-2: #c9c9d1;
  --ink-3: #a1a1aa;
  --muted: #71717a;
  --faint: #52525b;
  --line: rgba(255, 255, 255, 0.06);
  --line-2: rgba(255, 255, 255, 0.10);
  --panel: rgba(255, 255, 255, 0.022);
  --panel-2: rgba(255, 255, 255, 0.012);
  --a: #60a5fa;
  --al: #93c5fd;
  --argb: 96, 165, 250;
  --ok: #4ade80;
  --amber: #fbbf24;
  --held: #fbbf24;
  --danger: #f87171;
  --mono: "Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
  --beat-glance: 150ms;
  --beat-arrive: 320ms;
  --beat-settle: 420ms;
  --beat-wait: 1050ms;
  --beat-breathe: 4000ms;
  --spring: cubic-bezier(.22, 1, .36, 1);
  --calm: cubic-bezier(.4, 0, .2, 1);
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: radial-gradient(circle at 18% 0%, rgba(var(--argb), 0.06), transparent 46%), var(--bg);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.45;
  min-height: 100vh;
}

.mono { font-family: var(--mono); }
.muted { color: var(--muted); }
.hidden { display: none !important; }
.tone-ok { color: var(--ok); }
.tone-amber { color: var(--amber); }
.tone-danger { color: var(--danger); }
.tone-muted { color: var(--ink-3); }

.lampband {
  height: 58px;
  padding: 0 16px;
  display: flex;
  align-items: center;
  gap: 18px;
  background: var(--bg-2);
  border-bottom: 1px solid var(--line);
  position: sticky;
  top: 0;
  z-index: 20;
}

.brand-group { display: flex; align-items: center; gap: 10px; }
.lamp {
  width: 38px;
  height: 38px;
  border-radius: 999px;
  display: grid;
  place-items: center;
  background: rgba(var(--argb), 0.08);
  border: 1px solid rgba(var(--argb), 0.18);
}
.lamp-core {
  width: 11px;
  height: 11px;
  border-radius: 999px;
  background: var(--muted);
}
.lamp.is-live .lamp-core {
  background: var(--a);
  box-shadow: 0 0 14px rgba(var(--argb), 0.85);
  animation: breathe var(--beat-breathe) var(--calm) infinite;
}
@keyframes breathe {
  0%, 100% { opacity: 0.72; transform: scale(0.95); }
  50% { opacity: 1; transform: scale(1.08); }
}

.brand-meta { display: flex; flex-direction: column; }
.brand-name { font-weight: 600; font-size: 14px; letter-spacing: 0.01em; }
.conn-label { font-size: 11.5px; color: var(--ink-3); }

.tabs { display: flex; align-items: center; gap: 6px; margin-left: 8px; }
.tab {
  height: 30px;
  padding: 0 13px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-3);
  font-family: var(--sans);
  font-size: 13px;
  cursor: pointer;
  transition: background var(--beat-glance) var(--calm), color var(--beat-glance) var(--calm);
}
.tab:hover { background: var(--panel); color: var(--ink); }
.tab.active {
  background: var(--panel);
  border-color: var(--line-2);
  color: var(--ink);
}

.band-right { margin-left: auto; display: flex; align-items: center; gap: 10px; }
.pill {
  height: 28px;
  padding: 0 12px;
  border-radius: 999px;
  font-size: 12px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border: 1px solid var(--line-2);
  background: var(--panel-2);
  color: var(--ink-2);
  cursor: pointer;
}
.pill-amber {
  border-color: rgba(251, 191, 36, 0.45);
  background: rgba(251, 191, 36, 0.12);
  color: var(--amber);
}
.pill-pond {
  border-color: rgba(var(--argb), 0.35);
  background: rgba(var(--argb), 0.10);
  color: var(--al);
  cursor: default;
}

.view {
  max-width: 1180px;
  margin: 0 auto;
  padding: 26px 20px 64px;
}
.panel-view { display: none; animation: arrive var(--beat-arrive) var(--spring); }
.panel-view.active { display: block; }
@keyframes arrive {
  from { opacity: 0; transform: translateY(4px); }
  to { opacity: 1; transform: translateY(0); }
}

.kicker {
  font-family: var(--mono);
  font-size: 9px;
  letter-spacing: 0.18em;
  text-transform: uppercase;
  color: var(--ink-3);
}
.page-heading {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
}
.page-heading h1 {
  margin: 4px 0;
  font-size: 25px;
  font-weight: 300;
  letter-spacing: -0.01em;
}
h2 { margin: 4px 0 6px; font-size: 17px; font-weight: 500; }
.sub { margin: 0; font-size: 12.5px; color: var(--muted); }

.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  margin-bottom: 16px;
}
.input, .select {
  height: 34px;
  padding: 0 12px;
  border-radius: 7px;
  border: 1px solid var(--line-2);
  background: var(--bg-2);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 13px;
}
.input { flex: 1; min-width: 220px; }
.input-sm { flex: 0 0 90px; min-width: 72px; }
.textarea { height: auto; padding: 10px 12px; width: 100%; resize: vertical; }
.input:focus, .select:focus { outline: 1px solid var(--a); border-color: var(--a); }

.filter-pills { display: flex; gap: 6px; }
.chip {
  height: 30px;
  padding: 0 11px;
  border-radius: 7px;
  border: 1px solid var(--line-2);
  background: var(--panel-2);
  color: var(--ink-3);
  cursor: pointer;
  font-size: 12px;
}
.chip.active {
  border-color: rgba(var(--argb), 0.45);
  background: rgba(var(--argb), 0.12);
  color: var(--al);
}

.row-list { display: flex; flex-direction: column; }
.row-wrap { border-bottom: 1px solid var(--line); }
.row {
  min-height: 42px;
  padding: 8px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  border-left: 3px solid var(--line-2);
  background: var(--panel-2);
  transition: background var(--beat-glance) var(--calm);
}
.row:hover { background: var(--panel); }
.edge-ok { border-left-color: var(--ok); }
.edge-neutral { border-left-color: rgba(255, 255, 255, 0.16); }
.edge-amber { border-left-color: var(--amber); }
.edge-danger { border-left-color: var(--danger); }

.row-main { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.row-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.svc-name { font-weight: 500; color: var(--ink); }
.badge {
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 5px;
  border: 1px solid var(--line-2);
  background: var(--panel);
  color: var(--ink-2);
}
.row-meta { display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; }
.row-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }

.explain-panel {
  padding: 12px 16px 14px 18px;
  background: var(--bg-2);
  border-left: 3px solid rgba(var(--argb), 0.45);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.explain-steps { display: flex; flex-direction: column; gap: 4px; }
.explain-step { display: flex; flex-wrap: wrap; gap: 10px; font-size: 12.5px; }
.step-layer { min-width: 82px; color: var(--al); }
.explain-next { font-size: 12.5px; color: var(--ink-2); padding-top: 4px; }

.card {
  padding: 16px;
  border-radius: 11px;
  border: 1px solid var(--line);
  background: var(--panel-2);
  margin-bottom: 16px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.group-head {
  display: flex;
  justify-content: space-between;
  margin-bottom: 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--line);
}
.strip {
  padding: 16px;
  border-radius: 11px;
  border: 1px solid rgba(var(--argb), 0.3);
  border-left: 3px solid var(--a);
  background: rgba(var(--argb), 0.06);
  margin-bottom: 22px;
}
.strip-amber {
  border-color: rgba(251, 191, 36, 0.35);
  border-left-color: var(--amber);
  background: rgba(251, 191, 36, 0.08);
  color: var(--amber);
}

.tile {
  padding: 15px;
  border-radius: 11px;
  border: 1px solid var(--line-2);
  background: var(--panel-2);
}
.tile-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.mode-tile { display: flex; gap: 10px; align-items: flex-start; cursor: pointer; }

.ghost-button, .primary-button, .danger-button {
  height: 30px;
  padding: 0 12px;
  border-radius: 7px;
  font-family: var(--sans);
  font-size: 12.5px;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.ghost-button {
  border: 1px solid var(--line-2);
  background: transparent;
  color: var(--ink-2);
}
.ghost-button:hover { background: var(--panel); color: var(--ink); }
.primary-button {
  border: 1px solid rgba(var(--argb), 0.5);
  background: rgba(var(--argb), 0.16);
  color: var(--al);
}
.primary-button:disabled { opacity: 0.45; cursor: not-allowed; }
.danger-button {
  border: 1px solid rgba(248, 113, 113, 0.45);
  background: rgba(248, 113, 113, 0.12);
  color: var(--danger);
}

.grid-two { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
.stack { display: flex; flex-direction: column; gap: 16px; }
.form-stack { display: flex; flex-direction: column; gap: 12px; margin-top: 12px; }
.inline-form { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.field { display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; color: var(--ink-2); }
.form-actions { display: flex; justify-content: flex-end; }

.recovery-box {
  padding: 12px;
  border-radius: 9px;
  border: 1px solid var(--line-2);
  background: var(--bg-2);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.recovery-head { display: flex; align-items: center; justify-content: space-between; }
.word-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(112px, 1fr));
  gap: 6px;
  font-size: 12px;
}
.word-cell {
  padding: 4px 7px;
  border-radius: 5px;
  background: var(--panel-2);
  border: 1px solid var(--line);
}
.spot-inputs { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 6px; }
.knock-check { display: flex; align-items: center; gap: 12px; width: 100%; cursor: pointer; }

.kv-grid, .count-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 10px;
  margin-top: 10px;
}
.kv, .count-tile {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--bg-2);
}

.about {
  display: flex;
  flex-wrap: wrap;
  gap: 42px;
  align-items: flex-start;
}
.about-facts { flex: 1; min-width: 280px; }
.tcg {
  width: 300px;
  height: 478px;
  border-radius: 18px;
  border: 1px solid rgba(var(--argb), 0.35);
  background: linear-gradient(155deg, rgba(var(--argb), 0.14), rgba(15, 14, 18, 0.96) 52%, rgba(96, 165, 250, 0.08));
  padding: 18px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  position: relative;
  overflow: hidden;
  box-shadow: 0 22px 48px rgba(0, 0, 0, 0.55);
}
.tcg-foil {
  position: absolute;
  inset: -40%;
  background: radial-gradient(circle at 30% 20%, rgba(var(--argb), 0.18), transparent 55%);
  pointer-events: none;
}
.tcg-head, .tcg-footer { position: relative; z-index: 1; }
.tcg-head { display: flex; justify-content: space-between; align-items: center; }
.tcg-badge {
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid rgba(var(--argb), 0.35);
  color: var(--al);
}
.tcg-art {
  position: relative;
  z-index: 1;
  display: grid;
  place-items: center;
  flex: 1;
}
.tcg-art img {
  image-rendering: pixelated;
  image-rendering: crisp-edges;
  width: 200px;
  height: 200px;
}
.tcg-title { font-size: 22px; font-weight: 500; }
.tcg-copy { font-size: 12.5px; color: var(--ink-3); margin: 4px 0 12px; }
.tcg-stats {
  display: flex;
  justify-content: space-between;
  font-size: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--line-2);
}

.toast {
  position: fixed;
  right: 18px;
  bottom: 18px;
  padding: 10px 14px;
  border-radius: 9px;
  border: 1px solid var(--line-2);
  background: #17161c;
  color: var(--ink);
  z-index: 50;
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.55);
}
.toast-amber { border-color: rgba(251, 191, 36, 0.45); color: var(--amber); }

.dialog-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(9, 9, 12, 0.72);
  backdrop-filter: blur(6px);
  display: grid;
  place-items: center;
  z-index: 40;
  padding: 16px;
}
.dialog {
  width: 100%;
  max-width: 480px;
  padding: 20px;
  border-radius: 13px;
  border: 1px solid var(--line-2);
  background: var(--bg-2);
}
.dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }

@media (prefers-reduced-motion: reduce) {
  .lamp.is-live .lamp-core, .panel-view { animation: none !important; }
  .row, .tab { transition: none !important; }
  .tcg-foil { display: none; }
}
"#;
