//! Built-in Sylin-family Night-Garden Web UI and Read-Only Pond presentation renderer.
//!
//! Follows the Sylin visual dictionary (shared with Ghostlight) using Koi's blue accent
//! (`--a: #60a5fa`, `--al: #93c5fd`), 58px persistent top `lampband` ribbon, dismissible
//! contextual suggestion slot, 4-lens Services ergonomics, left-rail split views for
//! Machines, Network, and Settings, 4-card Status grid, Ctrl+K quick palette, and Koi's
//! interactive holographic TCG About card.

/// Raw PNG bytes for the 100x100 Sylin Koi mascot sprite.
pub const KOI_MASCOT_PNG: &[u8] = include_bytes!("../../../../assets/koi.png");

/// Restrictive Content-Security-Policy header for the built-in single-page UI.
pub fn ui_csp_header() -> &'static str {
    "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'"
}

/// Renders the self-contained, zero-build Sylin Night-Garden SPA HTML document.
///
/// When `is_pond` is `true`, operator-only destinations (`Machines` controls, `Settings`)
/// and mutation controls are omitted from the rendered document and replaced with an
/// explicit `"Read-only LAN view"` chip in the top ribbon.
pub fn render_app_html(is_pond: bool) -> String {
    let title = if is_pond {
        "Koi — Read-only LAN view"
    } else {
        "Koi"
    };

    let nav_tabs = if is_pond {
        r#"<button class="tab active" type="button" data-view="services" aria-current="page">Services</button>
        <button class="tab" type="button" data-view="network">Network</button>
        <button class="tab" type="button" data-view="status">Status</button>
        <button class="tab" type="button" data-view="about">About</button>"#
    } else {
        r#"<button class="tab active" type="button" data-view="services" aria-current="page">Services</button>
        <button class="tab shield-tab" id="machines-tab" type="button" data-view="machines" data-tone="neutral">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5c0 4.4-3 7.6-7 9-4-1.4-7-4.6-7-9V6z"/><path d="M9.4 12l1.9 1.9L15 10"/></svg>
          Machines
        </button>
        <button class="tab" type="button" data-view="network">Network</button>
        <button class="tab" type="button" data-view="status">Status</button>
        <button class="tab" type="button" data-view="settings">Settings</button>
        <button class="tab" type="button" data-view="about">About</button>"#
    };

    let context_chip = if is_pond {
        r#"<span class="chip context-chip" id="pond-chip">Read-only LAN view</span>"#
    } else {
        r#"<span class="chip context-chip" id="context-chip" hidden></span>"#
    };

    let suggestion_slot = if is_pond {
        ""
    } else {
        r#"<div class="suggestion-wrap" id="suggestion-wrap" hidden>
          <button class="suggestion-btn" type="button" id="suggestion-btn">
            <span class="dot" id="suggestion-dot" aria-hidden="true"></span>
            <span id="suggestion-text"></span>
          </button>
          <button class="suggestion-dismiss" type="button" id="suggestion-dismiss" title="Dismiss this suggestion" aria-label="Dismiss suggestion">&times;</button>
        </div>"#
    };

    let services_map_btn = if is_pond {
        ""
    } else {
        r#"<button class="primary-button" type="button" id="svc-open-map">Map route</button>"#
    };

    let services_quick_map = if is_pond {
        ""
    } else {
        r#"<form id="svc-quick-map" class="quick-map-bar" hidden>
          <span class="kicker">MAP LOCAL APP TO HTTPS</span>
          <input class="input mono" id="svc-map-prefix" type="text" placeholder="prefix (e.g. grafana)" required>
          <input class="input mono" id="svc-map-upstream" type="text" placeholder="port or addr (e.g. 3000)" required>
          <button class="primary-button" type="submit">Map</button>
          <button class="ghost-button" type="button" id="svc-close-map">Cancel</button>
        </form>"#
    };

    let operator_views = if is_pond {
        ""
    } else {
        OPERATOR_VIEWS_HTML
    };

    let operator_script = if is_pond {
        "const IS_POND = true;\n"
    } else {
        "const IS_POND = false;\n"
    };

    let operator_handlers = if is_pond { "" } else { OPERATOR_SCRIPT };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
{SHARED_CSS}
</style>
</head>
<body class="runtime-quiet">
  <div class="app-shell" id="app-shell">
    <header class="lampband">
      <div class="lamp" id="lamp">
        <span class="lamp-halo" aria-hidden="true"></span>
        <span class="lamp-core" aria-hidden="true"></span>
      </div>

      <div class="state">
        <span class="state-word" id="state-word">Connecting</span>
        <span class="state-facts" id="state-facts"></span>
        {context_chip}
      </div>

      {suggestion_slot}

      <nav class="tabs" aria-label="Koi">
        {nav_tabs}
      </nav>
    </header>

    <main id="main-content" tabindex="-1">
      <!-- ========================= SERVICES ========================= -->
      <section class="view active" id="view-services" data-page="services" aria-labelledby="services-heading">
        <div class="page-heading">
          <div>
            <span class="kicker">Local &amp; mesh services</span>
            <h1 id="services-heading">Services</h1>
            <p>Reachable HTTPS routes, AI/MCP endpoints, containers, and services discovered across your local network.</p>
          </div>
          <div class="page-heading-actions">
            <button class="ghost-button search-trigger" type="button" id="open-palette-btn" aria-keyshortcuts="Control+K">
              <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/></svg>
              Search <kbd aria-hidden="true">Ctrl K</kbd>
            </button>
            {services_map_btn}
          </div>
        </div>

        {services_quick_map}

        <div class="toolbar">
          <div class="toolbar-group">
            <span class="toolbar-label">Group by</span>
            <div class="settings-choices" role="group" aria-label="Group services by" id="svc-group-choices">
              <button class="choice chosen" type="button" data-group="category">Category</button>
              <button class="choice" type="button" data-group="machine">Machine</button>
              <button class="choice" type="button" data-group="protocol">Protocol</button>
              <button class="choice" type="button" data-group="name">Name</button>
            </div>
          </div>

          <div class="toolbar-group">
            <div class="filter-chips" id="svc-filter-chips" role="group" aria-label="Filter scope">
              <button class="filter-chip active" type="button" data-filter="all">All</button>
              <button class="filter-chip" type="button" data-filter="https">HTTPS</button>
              <button class="filter-chip" type="button" data-filter="mcp">MCP &amp; AI</button>
              <button class="filter-chip" type="button" data-filter="workloads">Containers</button>
              <button class="filter-chip" type="button" data-filter="lan">LAN mDNS</button>
            </div>
          </div>

          <div class="inline-search">
            <label class="sr-only" for="svc-search">Filter services</label>
            <input id="svc-search" type="search" placeholder="Filter services" autocomplete="off" spellcheck="false">
            <kbd aria-hidden="true">/</kbd>
          </div>
        </div>

        <div id="services-catalog" class="catalog-stack"></div>
      </section>

      {operator_views}

      <!-- ========================= NETWORK ========================= -->
      <section class="view" id="view-network" data-page="network" aria-labelledby="network-heading">
        <div class="page-heading">
          <div>
            <span class="kicker">Wire truth &amp; local naming</span>
            <h1 id="network-heading">Network</h1>
            <p>Inspect active HTTPS routes, local DNS records, raw mDNS multicast observations, shared UDP sockets, and recent transitions.</p>
          </div>
        </div>

        <div class="split-layout">
          <nav class="split-rail" id="network-rail" aria-label="Network tools">
            <button class="rail-entry active" type="button" data-net-section="routes" aria-current="true">
              <span class="rail-label">HTTPS Routes</span>
              <small class="rail-state" id="net-rail-routes">0 active</small>
            </button>
            <button class="rail-entry" type="button" data-net-section="dns">
              <span class="rail-label">Local DNS</span>
              <small class="rail-state" id="net-rail-dns">0 records</small>
            </button>
            <button class="rail-entry" type="button" data-net-section="mdns">
              <span class="rail-label">Raw mDNS</span>
              <small class="rail-state" id="net-rail-mdns">0 records</small>
            </button>
            <button class="rail-entry" type="button" data-net-section="udp">
              <span class="rail-label">UDP Sockets</span>
              <small class="rail-state" id="net-rail-udp">0 bindings</small>
            </button>
            <button class="rail-entry" type="button" data-net-section="activity">
              <span class="rail-label">Activity</span>
              <small class="rail-state" id="net-rail-activity">0 recent</small>
            </button>
          </nav>

          <div class="split-pane-col">
            <section class="pane-card" id="net-sec-routes" data-net-panel="routes">
              <div class="pane-head">
                <div>
                  <h2>HTTPS Routes</h2>
                  <p class="pane-sub">Name-constrained TLS 1.3 SNI routes served locally and verified across your space via mDNS.</p>
                </div>
                <div class="pane-head-actions" id="net-routes-actions"></div>
              </div>
              <div id="net-routes-body" class="stack-tight"></div>
            </section>

            <section class="pane-card" id="net-sec-dns" data-net-panel="dns" hidden>
              <div class="pane-head">
                <div>
                  <h2>Local DNS Zone</h2>
                  <p class="pane-sub">Effective local records in priority order. Operator records always win collisions.</p>
                </div>
                <span class="mono muted" id="dns-count-label">0 records</span>
              </div>
              <div id="net-dns-form-slot"></div>
              <div id="dns-records-list" class="row-list"></div>
            </section>

            <section class="pane-card" id="net-sec-mdns" data-net-panel="mdns" hidden>
              <div class="pane-head">
                <div>
                  <h2>Raw mDNS Observations</h2>
                  <p class="pane-sub">Live DNS-SD records observed per interface on multicast 224.0.0.251:5353.</p>
                </div>
                <div class="inline-search" style="width:220px">
                  <input id="mdns-filter" type="search" placeholder="Filter mDNS" autocomplete="off" spellcheck="false">
                </div>
              </div>
              <div id="mdns-records-list" class="row-list"></div>
            </section>

            <section class="pane-card" id="net-sec-udp" data-net-panel="udp" hidden>
              <div class="pane-head">
                <div>
                  <h2>Shared UDP Sockets</h2>
                  <p class="pane-sub">Host UDP sockets held only while at least one subscriber is listening.</p>
                </div>
                <span class="mono muted" id="udp-count-label">0 bindings</span>
              </div>
              <div id="udp-bindings-list" class="row-list"></div>
            </section>

            <section class="pane-card" id="net-sec-activity" data-net-panel="activity" hidden>
              <div class="pane-head">
                <div>
                  <h2>Recent Activity</h2>
                  <p class="pane-sub">Bounded operational transitions recorded locally by Koi's kernel.</p>
                </div>
                <span class="mono muted" id="activity-count-label">0 events</span>
              </div>
              <div id="activity-list" class="row-list"></div>
            </section>
          </div>
        </div>
      </section>

      <!-- ========================= STATUS ========================= -->
      <section class="view" id="view-status" data-page="status" aria-labelledby="status-heading">
        <div class="page-heading">
          <div>
            <span class="kicker">Is Koi working</span>
            <h1 id="status-heading">Status</h1>
            <p>Whether Koi is running, your machines are linked, certificates are trusted, and local names resolve.</p>
          </div>
          <button class="ghost-button" type="button" id="refresh-status-btn">Refresh</button>
        </div>

        <p class="service-line" id="status-summary-line">Checking Koi daemon…</p>
        <div class="card-grid" id="status-diagnostic-grid"></div>

        <h2 class="subhead" id="status-attention-head">Attention</h2>
        <div id="status-attention-list" class="stack-tight"></div>

        <p class="colophon" id="status-colophon"></p>
      </section>

      <!-- ========================= ABOUT ========================= -->
      <section class="view" id="view-about" data-page="about" aria-label="About">
        <div class="about">
          <a class="tcg" id="about-card" href="https://github.com/sylin-org/koi" target="_blank" rel="noopener">
            <span class="sr-only">Open Koi on GitHub.</span>
            <span class="card-art">
              <span class="mascot-halo" aria-hidden="true"></span>
              <img class="mascot-echo" src="/assets/koi.png" alt="" aria-hidden="true" width="300" height="300">
              <img class="px mascot" src="/assets/koi.png" alt="Koi mascot" width="200" height="200">
            </span>
            <span class="card-divider"></span>
            <span class="card-disc"><span class="ver" id="about-card-ver">0.1</span></span>
            <span class="card-notch"></span>
            <span class="card-pane">
              <span class="card-title"><span class="name">Koi</span><span class="role">&middot; the local substrate</span></span>
              <span class="card-body">
                <span class="orbs">
                  <span class="orb orb-net" title="Local network discovery &amp; naming"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg></span>
                  <span class="orb orb-trust" title="Operator-signed post-quantum trust"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.4-3 7.6-7 9-4-1.4-7-4.6-7-9V6z"/><path d="M9.4 12l1.9 1.9L15 10"/></svg></span>
                </span>
                <span class="card-rules">Let containers, applications and devices find, trust and talk across your private network.</span>
              </span>
              <span class="card-foot"><span class="flavor">"It knows every stone in the pond by name."</span></span>
            </span>
            <span class="holo" aria-hidden="true"></span>
            <span class="holo2" aria-hidden="true"></span>
          </a>

          <div class="about-copy">
            <h1>Koi</h1>
            <p class="about-lede">Open-source local networking for containers, hosts, applications, and devices. It finds what is on your network, gives it trusted local HTTPS names, establishes post-quantum peer trust, and stays quiet while it works.</p>
            <dl class="about-facts" id="about-facts"></dl>
            <p class="about-note">Koi never phones home. No cloud account, no telemetry, no activation check, no hosted control plane. Everything on this page was assembled locally from what this machine observed on your network.</p>

            <div class="about-links">
              <div class="about-group">
                <h2>Koi</h2>
                <div>
                  <a class="about-link" href="https://sylin.org" target="_blank" rel="noopener">
                    <span class="about-link-title">Project page</span>
                    <span class="about-link-blurb">What it is, who it is for, and how it fits the Sylin family.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/ARCHITECTURE.md" target="_blank" rel="noopener">
                    <span class="about-link-title">Architecture blueprint</span>
                    <span class="about-link-blurb">Bounded contexts, LinqR fact spine, and sans-I/O protocol cores.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi" target="_blank" rel="noopener">
                    <span class="about-link-title">Source</span>
                    <span class="about-link-blurb">Zero unsafe Rust across every crate in the workspace.</span>
                  </a>
                </div>
              </div>

              <div class="about-group">
                <h2>Get it working</h2>
                <div>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/GUIDE.md" target="_blank" rel="noopener">
                    <span class="about-link-title">Operator &amp; CLI guide</span>
                    <span class="about-link-blurb">Progressive install, koi map, koi launch, and HTTP/SSE APIs.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/GUIDE.md#5-workload-labels--annotations" target="_blank" rel="noopener">
                    <span class="about-link-title">Containers &amp; Kubernetes</span>
                    <span class="about-link-blurb">Docker/Podman koi.announce labels and the koi-k8s bridge.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/GUIDE.md#3-certmesh-onboarding--network-posture" target="_blank" rel="noopener">
                    <span class="about-link-title">Home/away &amp; fleet onboarding</span>
                    <span class="about-link-blurb">Ask, timed, and relaxed modes plus one-click fleet admission.</span>
                  </a>
                </div>
              </div>

              <div class="about-group">
                <h2>Read the reasoning</h2>
                <div>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/adr/048-certmesh-signed-roster.md" target="_blank" rel="noopener">
                    <span class="about-link-title">ADR-048: Signed Certmesh</span>
                    <span class="about-link-blurb">Offline recovery authority, ML-DSA-65 links, and name-constrained HTTPS.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/docs/adr/049-koi-runs-only-as-a-service.md" target="_blank" rel="noopener">
                    <span class="about-link-title">ADR-049: Progressive privilege</span>
                    <span class="about-link-blurb">Zero-admin per-user installs or explicit whole-machine trust.</span>
                  </a>
                  <a class="about-link" href="https://github.com/sylin-org/koi/blob/dev/SECURITY.md" target="_blank" rel="noopener">
                    <span class="about-link-title">Security boundaries</span>
                    <span class="about-link-blurb">Grant sealing, Pond isolation, and read-only MCP enforcement.</span>
                  </a>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </main>
  </div>

  <!-- ========================= COMMAND PALETTE (Ctrl K) ========================= -->
  <div class="palette-backdrop" id="palette" hidden>
    <div class="palette-box" role="dialog" aria-modal="true" aria-label="Search Koi">
      <div class="palette-input">
        <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/></svg>
        <label class="sr-only" for="palette-query">Search services, routes, machines, and DNS</label>
        <input id="palette-query" type="search" maxlength="120" autocomplete="off" placeholder="Search services, routes, machines, and DNS…">
        <kbd>Esc</kbd>
      </div>
      <div class="palette-results" id="palette-results"></div>
    </div>
  </div>

  <!-- ========================= NOTICES ========================= -->
  <div class="notices" id="notices"></div>

<script>
{operator_script}
{SHARED_SCRIPT}
{operator_handlers}
window.__koiStart();
</script>
</body>
</html>
"#
    )
}

const SHARED_CSS: &str = r#"
:root {
  color-scheme: dark;

  /* Koi's published Sylin accent (sylin.org portfolio: accent 'blue'). */
  --a: #60a5fa;
  --al: #93c5fd;
  --argb: 96, 165, 250;

  /* Sylin Night-Garden ground & 5-step ink ramp. */
  --bg: #0f0e12;
  --bg-2: #0d0c10;
  --raised: #17161b;
  --ink: #f4f4f5;
  --ink-2: #c9c9d1;
  --ink-3: #a1a1aa;
  --ink-4: #8a8a93;
  --muted: #71717a;
  --faint: #52525b;
  --line: rgba(255, 255, 255, .06);
  --line-2: rgba(255, 255, 255, .10);
  --panel: rgba(255, 255, 255, .022);
  --panel-2: rgba(255, 255, 255, .012);

  /* Semantic channels (meaning only, never decoration). */
  --ok: #4ade80;
  --ok-rgb: 74, 222, 128;
  --amber: #fbbf24;
  --held: #fbbf24;
  --held-rgb: 251, 191, 36;
  --danger: #f87171;
  --danger-soft: #fca5a5;
  --danger-rgb: 248, 113, 113;
  --danger-ink: #fecaca;
  --danger-ground: #241419;
  --purple: #a78bfa;

  --mono: 'Cascadia Code', 'JetBrains Mono', ui-monospace, Consolas, monospace;
  --sans: 'Segoe UI', system-ui, -apple-system, Arial, sans-serif;

  --spring: cubic-bezier(.22, 1, .36, 1);
  --calm: cubic-bezier(.4, 0, .2, 1);
  --beat-glance: 150ms;
  --beat-arrive: 320ms;
  --beat-settle: 420ms;
  --beat-breathe: 4000ms;
  --band: 58px;
}

* { box-sizing: border-box; }
html, body { width: 100%; min-width: 600px; height: 100%; margin: 0; overflow: hidden; }
body {
  color: var(--ink-2);
  background: var(--bg);
  font: 400 13px/1.65 var(--sans);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
button, input, textarea, select { color: inherit; font: inherit; }
button { border: 0; background: none; cursor: pointer; }
button:disabled { cursor: default; opacity: .45; }
a { color: inherit; }
svg { display: block; }
[hidden] { display: none !important; }
h1, h2, h3 { margin: 0; font-weight: 400; }
.mono { font-family: var(--mono); }
.muted { color: var(--ink-4); }
.sr-only { position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }

.app-shell {
  display: grid; width: 100%; height: 100%; min-height: 0; overflow: hidden;
  grid-template-rows: auto minmax(0, 1fr);
  container: shell / inline-size;
}

/* ============================ LAMPBAND TOP RIBBON ============================ */
.lampband {
  display: grid; grid-template-columns: auto minmax(0, 1fr) auto auto;
  align-items: center; gap: 18px;
  min-height: var(--band); padding: 0 16px;
  border-bottom: 1px solid var(--line);
  background: linear-gradient(180deg, rgba(255, 255, 255, .014), transparent);
}

.lamp { position: relative; display: grid; width: 38px; height: 38px; place-items: center; }
.lamp-halo {
  position: absolute; inset: -9px; border-radius: 50%; opacity: 0;
  transition: opacity .9s var(--calm), background .9s var(--calm);
}
.lamp-core {
  position: relative; width: 11px; height: 11px; border: 1.5px solid transparent; border-radius: 50%;
  background: var(--ink-3);
  transition: background .9s var(--calm), box-shadow .9s var(--calm), border-color .9s var(--calm);
}
body.runtime-working .lamp-halo {
  opacity: 1; background: radial-gradient(circle, rgba(var(--argb), .32), transparent 66%);
  animation: halo-breathe var(--beat-breathe) ease-in-out infinite;
}
body.runtime-working .lamp-core { background: rgb(var(--argb)); box-shadow: 0 0 16px rgba(var(--argb), .85); }
@keyframes halo-breathe { 0%, 100% { opacity: .55; transform: scale(.9); } 50% { opacity: 1; transform: scale(1.1); } }
body.runtime-held .lamp-halo { opacity: .9; background: radial-gradient(circle, rgba(var(--held-rgb), .32), transparent 66%); }
body.runtime-held .lamp-core { background: var(--held); box-shadow: 0 0 12px rgba(var(--held-rgb), .55); }
body.runtime-attention .lamp-halo { opacity: 1; background: radial-gradient(circle, rgba(var(--danger-rgb), .38), transparent 66%); }
body.runtime-attention .lamp-core { background: var(--danger); box-shadow: 0 0 12px rgba(var(--danger-rgb), .6); }
body.runtime-offline .lamp-core { border-color: var(--ink-4); background: transparent; box-shadow: none; }

.state { display: flex; min-width: 0; align-items: baseline; gap: 12px; overflow: hidden; }
.state-word { flex: none; color: var(--ink); font-size: 14.5px; font-weight: 300; letter-spacing: -.01em; }
body.runtime-working .state-word { color: var(--al); }
body.runtime-held .state-word { color: var(--held); }
body.runtime-attention .state-word { color: var(--danger); }
body.runtime-offline .state-word { color: var(--ink-4); }

.state-facts {
  display: flex; flex-wrap: wrap; min-width: 0; height: 1.4em; overflow: hidden;
  color: var(--ink-4); font: 400 11.5px/1.4 var(--mono); letter-spacing: .02em;
}
.fact { white-space: pre; }

.chip {
  display: inline-flex; align-items: center; gap: 6px; flex: none;
  height: 22px; padding: 0 9px;
  border: 1px solid var(--line-2); border-radius: 999px;
  color: var(--ink-3); background: var(--panel-2); font-size: 11px;
}

/* Suggested / candidate action slot (quietly distinct, dismissible). */
.suggestion-wrap {
  display: inline-flex; align-items: center;
  border: 1px solid rgba(var(--argb), .32); border-radius: 7px;
  background: rgba(var(--argb), .07); overflow: hidden;
  transition: border-color .2s var(--calm), background .2s var(--calm);
}
.suggestion-wrap[data-tone="amber"] {
  border-color: rgba(var(--held-rgb), .38); background: rgba(var(--held-rgb), .08);
}
.suggestion-wrap:hover { border-color: rgba(var(--argb), .58); background: rgba(var(--argb), .12); }
.suggestion-wrap[data-tone="amber"]:hover { border-color: rgba(var(--held-rgb), .65); background: rgba(var(--held-rgb), .14); }
.suggestion-btn {
  display: inline-flex; align-items: center; gap: 7px;
  height: 30px; padding: 0 10px 0 11px;
  color: var(--al); font-size: 12px; font-weight: 500;
}
.suggestion-wrap[data-tone="amber"] .suggestion-btn { color: var(--amber); }
.suggestion-btn .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex: none; }
.suggestion-dismiss {
  display: inline-grid; place-items: center; width: 26px; height: 30px;
  border-left: 1px solid var(--line); color: var(--ink-4); font-size: 14px; line-height: 1;
}
.suggestion-dismiss:hover { color: var(--ink); background: rgba(255, 255, 255, .05); }

.tabs { display: flex; flex: none; gap: 2px; }
.tab {
  display: inline-flex; align-items: center; gap: 6px;
  height: 30px; padding: 0 13px; border-radius: 6px;
  color: var(--ink-4); font-size: 12.5px;
  transition: color .25s var(--calm), background .25s var(--calm);
}
.tab:hover { color: var(--ink-2); background: rgba(255, 255, 255, .035); }
.tab.active { color: var(--ink); background: rgba(255, 255, 255, .065); }
.shield-tab svg {
  width: 13px; height: 13px; fill: none; stroke: currentColor;
  stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round;
}
.shield-tab[data-tone="ok"] svg { color: var(--ok); }
.shield-tab[data-tone="amber"] svg { color: var(--amber); }
.shield-tab[data-tone="danger"] svg { color: var(--danger); }

/* ============================ BUTTONS & INPUTS ============================ */
.ghost-button, .primary-button, .danger-button {
  display: inline-flex; flex: none; align-items: center; justify-content: center; gap: 7px;
  height: 32px; padding: 0 14px;
  border: 1px solid rgba(255, 255, 255, .18); border-radius: 6px;
  color: var(--ink); font-size: 12.5px; font-weight: 500; text-decoration: none;
  transition: border-color .25s var(--calm), color .25s var(--calm), background .25s var(--calm);
}
.ghost-button:hover:not(:disabled) { border-color: rgba(255, 255, 255, .4); background: rgba(255, 255, 255, .035); }
.primary-button:not(:disabled) { border-color: rgba(var(--argb), .45); background: rgba(var(--argb), .10); color: var(--al); }
.primary-button:hover:not(:disabled) { border-color: rgba(var(--argb), .72); background: rgba(var(--argb), .16); }
.danger-button { border-color: rgba(var(--danger-rgb), .32); color: var(--danger-ink); }
.danger-button:hover:not(:disabled) { border-color: rgba(var(--danger-rgb), .58); background: rgba(var(--danger-rgb), .08); }
.link-button {
  padding: 0; color: var(--ink-4); font-size: 12px;
  text-decoration: underline; text-decoration-color: rgba(255, 255, 255, .2); text-underline-offset: 3px;
}
.link-button:hover:not(:disabled) { color: var(--ink); text-decoration-color: rgba(255, 255, 255, .45); }
.link-button.danger:hover:not(:disabled) { color: var(--danger-soft); text-decoration-color: rgba(var(--danger-rgb), .55); }

.input, .textarea {
  width: 100%; padding: 7px 10px;
  border: 1px solid var(--line-2); border-radius: 6px;
  background: rgba(0, 0, 0, .24); color: var(--ink); font-size: 12.5px;
}
.input:focus, .textarea:focus { outline: none; border-color: rgba(var(--argb), .6); }
.textarea { resize: vertical; line-height: 1.5; }

kbd {
  padding: 2px 6px; border: 1px solid var(--line-2); border-radius: 4px;
  color: var(--ink-4); background: rgba(255, 255, 255, .03); font: 11px/1.3 var(--mono);
}

/* ============================ MAIN CONTENT ============================ */
#main-content { min-width: 0; min-height: 0; overflow-y: auto; padding: 16px 20px 32px; outline: 0; scrollbar-width: thin; }
#main-content::-webkit-scrollbar { width: 10px; }
#main-content::-webkit-scrollbar-thumb { border: 3px solid var(--bg); border-radius: 10px; background: #2a2830; }
.view { display: none; width: min(1180px, 100%); margin: 0 auto; }
.view.active { display: block; animation: view-in var(--beat-arrive) var(--spring) both; }
@keyframes view-in { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }

/* Two label voices only: sans uppercase eyebrows, mono uppercase tags. */
.kicker, .about-group h2, .about-facts dt, .group-head {
  color: var(--ink-4); font: 500 11px/1.4 var(--sans); letter-spacing: .18em; text-transform: uppercase;
}
.tag, .severity {
  color: var(--ink-4); font: 500 10px/1 var(--mono); letter-spacing: .14em; text-transform: uppercase;
}

.page-heading { display: flex; align-items: flex-end; justify-content: space-between; gap: 20px; margin: 6px 0 18px; }
.page-heading h1, .about-copy h1 { color: var(--ink); font: 300 25px/1.25 var(--sans); letter-spacing: -.025em; }
.page-heading h1 { margin: 6px 0 4px; }
.page-heading p { max-width: 68ch; margin: 0; color: var(--ink-4); font-size: 12.5px; }
.page-heading-actions { display: flex; flex: none; align-items: center; gap: 8px; flex-wrap: wrap; }
.subhead { margin: 24px 0 10px; color: var(--ink-2); font-size: 14.5px; font-weight: 400; }

.search-trigger svg { width: 13px; height: 13px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; }

/* ============================ TOOLBAR & SERVICES ============================ */
.toolbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px 16px;
  padding: 10px 0 14px; border-bottom: 1px solid var(--line); margin-bottom: 14px;
}
.toolbar-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.toolbar-label { color: var(--ink-4); font-size: 11.5px; }

.settings-choices { display: inline-flex; gap: 4px; }
.choice {
  height: 28px; padding: 0 11px;
  border: 1px solid var(--line-2); border-radius: 6px;
  color: var(--ink-3); font-size: 12px;
  transition: border-color .2s var(--calm), color .2s var(--calm), background .2s var(--calm);
}
.choice:hover { border-color: rgba(255, 255, 255, .24); color: var(--ink); }
.choice.chosen { border-color: rgba(255, 255, 255, .42); color: var(--ink); background: rgba(255, 255, 255, .12); }

.filter-chips { display: inline-flex; gap: 4px; flex-wrap: wrap; }
.filter-chip {
  height: 26px; padding: 0 10px; border: 1px solid var(--line); border-radius: 999px;
  color: var(--ink-4); background: var(--panel-2); font-size: 11.5px;
  transition: border-color .2s var(--calm), color .2s var(--calm), background .2s var(--calm);
}
.filter-chip:hover { color: var(--ink-2); border-color: var(--line-2); }
.filter-chip.active { color: var(--ink); border-color: rgba(255, 255, 255, .28); background: rgba(255, 255, 255, .08); }

.inline-search {
  position: relative; display: flex; align-items: center; width: 210px;
}
.inline-search input {
  width: 100%; height: 28px; padding: 0 30px 0 10px;
  border: 1px solid var(--line-2); border-radius: 6px;
  background: rgba(0, 0, 0, .2); color: var(--ink); font-size: 12px;
}
.inline-search input:focus { outline: none; border-color: rgba(var(--argb), .55); }
.inline-search kbd { position: absolute; right: 6px; pointer-events: none; padding: 0 5px; font-size: 10.5px; }

.quick-map-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
  padding: 12px 14px; margin-bottom: 14px;
  border: 1px solid rgba(var(--argb), .32); border-radius: 10px; background: rgba(var(--argb), .05);
}
.quick-map-bar .input { width: 210px; height: 32px; }

.catalog-stack { display: flex; flex-direction: column; gap: 18px; }
.catalog-group { display: flex; flex-direction: column; }
.group-header-row {
  display: flex; align-items: baseline; justify-content: space-between;
  padding: 0 2px 6px; border-bottom: 1px solid var(--line);
}
.group-count { color: var(--ink-4); font: 400 11px/1 var(--mono); }

.row-list { display: flex; flex-direction: column; }
.row {
  display: grid; grid-template-columns: minmax(180px, 1.3fr) 120px minmax(140px, 1fr) auto;
  align-items: center; gap: 14px;
  min-height: 42px; padding: 8px 12px 8px 11px;
  border-bottom: 1px solid var(--line); border-left: 3px solid var(--faint);
  color: var(--ink-3); transition: background .18s var(--calm);
}
.row:hover { background: var(--panel); }
.row.edge-ok { border-left-color: var(--ok); }
.row.edge-blue { border-left-color: var(--a); }
.row.edge-amber { border-left-color: var(--amber); }
.row.edge-danger { border-left-color: var(--danger); }
.row.edge-neutral { border-left-color: var(--faint); }

.row-main { min-width: 0; }
.row-name-btn {
  display: inline-flex; align-items: center; gap: 8px; min-width: 0; max-width: 100%;
  padding: 0; text-align: left; color: var(--ink); font-size: 13px;
}
.row-name-btn:hover .row-title-text { text-decoration: underline; text-underline-offset: 3px; }
.row-title-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.row-sub { color: var(--ink-4); font: 400 11.5px/1.4 var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.row-actions { display: flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
.row-actions .ghost-button, .row-actions .primary-button, .row-actions .danger-button { height: 26px; padding: 0 10px; font-size: 11.5px; }

.row-details {
  padding: 14px 16px; margin: 6px 0 8px 12px;
  border: 1px solid var(--line); border-radius: 8px; background: rgba(255, 255, 255, .022);
}
.detail-kv { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 6px 14px; font-size: 12px; }
.detail-kv dt { color: var(--ink-4); font: 500 10px/1.6 var(--mono); letter-spacing: .12em; text-transform: uppercase; }
.detail-kv dd { margin: 0; color: var(--ink-2); font-family: var(--mono); word-break: break-all; }

/* ============================ LEFT-RAIL SPLIT (Integrations / Settings / Network) ============================ */
.split-layout {
  display: grid; grid-template-columns: 262px minmax(0, 1fr); gap: 18px; align-items: start;
}
.split-rail { display: flex; flex-direction: column; gap: 2px; }
.rail-group-head {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 10px 4px; color: var(--ink-4);
  font: 500 10.5px/1.4 var(--sans); letter-spacing: .16em; text-transform: uppercase;
}
.rail-group-head:first-child { padding-top: 2px; }
.rail-entry {
  display: grid; width: 100%; gap: 2px; padding: 9px 11px; border-radius: 7px;
  color: var(--ink-3); text-align: left;
  transition: color .2s var(--calm), background .2s var(--calm);
}
.rail-entry:hover { color: var(--ink); background: rgba(255, 255, 255, .035); }
.rail-entry.active { color: var(--ink); background: rgba(255, 255, 255, .065); }
.rail-top { display: flex; align-items: center; gap: 9px; min-width: 0; }
.rail-label { font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; }
.rail-state {
  color: var(--ink-4); font: 400 11px/1.4 var(--mono);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.rail-entry.active .rail-state { color: var(--ink-3); }

.state-dot { display: inline-block; width: 7px; height: 7px; flex: none; border-radius: 50%; background: var(--faint); }
.state-dot.ok { background: var(--ok); }
.state-dot.blue { background: var(--a); box-shadow: 0 0 8px rgba(var(--argb), .75); }
.state-dot.amber { background: var(--amber); }
.state-dot.danger { background: var(--danger); }
.state-dot.offer { border: 1.5px solid var(--ink-3); background: transparent; }

.split-pane-col { min-width: 0; display: flex; flex-direction: column; gap: 14px; }
.pane-card {
  padding: 20px 22px 22px;
  border: 1px solid var(--line); border-radius: 12px; background: var(--panel-2);
}
.pane-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; margin-bottom: 14px; }
.pane-head h2 { color: var(--ink); font-size: 17px; font-weight: 400; }
.pane-sub { margin: 3px 0 0; color: var(--ink-4); font-size: 12px; }
.pane-head-actions { display: flex; gap: 8px; flex-wrap: wrap; }

/* Ghostlight-style machine detail hero & action/fact rows */
.entity-hero { display: flex; align-items: center; gap: 14px; }
.entity-icon {
  display: grid; width: 44px; height: 44px; place-items: center; flex: none;
  border: 1px solid var(--line-2); border-radius: 11px; background: var(--panel); color: var(--al);
}
.entity-hero h2 { font-size: 21px; font-weight: 300; letter-spacing: -.02em; color: var(--ink); }
.entity-state-line { display: flex; align-items: center; gap: 8px; margin-top: 4px; flex-wrap: wrap; }
.entity-lead { max-width: 64ch; margin: 14px 0 0; color: var(--ink-3); font-size: 13px; }

.act-stack { display: grid; gap: 10px; margin-top: 18px; }
.act-row { display: grid; grid-template-columns: 164px minmax(0, 1fr); align-items: center; gap: 8px 16px; }
.act-row > :first-child { justify-self: start; min-width: 140px; }
.act-why { color: var(--ink-4); font-size: 12px; line-height: 1.5; }

.facts-section { margin-top: 20px; border-top: 1px solid var(--line); }
.fact-row {
  display: grid; grid-template-columns: 152px minmax(0, 1fr) auto;
  align-items: start; gap: 8px 16px; padding: 13px 0;
  border-bottom: 1px solid var(--line);
}
.fact-row:last-child { border-bottom: 0; }
.fact-label { color: var(--ink-2); font-size: 12.5px; line-height: 1.4; }
.fact-label small { display: block; margin-top: 2px; color: var(--ink-4); font-size: 11.5px; }
.fact-val { color: var(--ink-2); font: 400 12px/1.5 var(--mono); word-break: break-all; user-select: text; }
.code-block {
  margin: 0; padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px;
  background: rgba(0, 0, 0, .24); color: var(--ink-3); font: 400 11.5px/1.55 var(--mono);
  white-space: pre-wrap; word-break: break-all; user-select: text;
}
.quiet-danger-footer {
  display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px 18px;
  margin-top: 20px; padding-top: 14px; border-top: 1px dashed var(--line-2);
}
.quiet-danger-footer p { margin: 0; color: var(--ink-4); font-size: 11.5px; }

/* ============================ SETTINGS KIT ROWS ============================ */
.settings-section { padding: 8px 20px 16px; border: 1px solid var(--line); border-radius: 12px; background: var(--panel-2); }
.settings-section h2 { margin: 10px 0 6px; color: var(--ink); font-size: 15px; font-weight: 400; }
.settings-note { margin: 0 0 10px; color: var(--ink-4); font-size: 12px; }
.settings-row {
  display: grid; grid-template-columns: 156px minmax(0, 1fr) auto;
  align-items: center; gap: 6px 14px; min-height: 46px; padding: 9px 0;
  border-bottom: 1px solid var(--line);
}
.settings-section .settings-row:last-of-type { border-bottom: 0; }
.settings-label { color: var(--ink-2); font-size: 12.5px; }
.settings-state { display: grid; min-width: 0; gap: 2px; }
.settings-state b { color: var(--ink); font-size: 12.5px; font-weight: 400; }
.settings-state small { color: var(--ink-4); font-size: 11.5px; }
.settings-acts { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }

/* ============================ STATUS 4-CARD GRID ============================ */
.card-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
.card { padding: 16px; border: 1px solid var(--line); border-radius: 12px; background: var(--panel-2); }
.card h2 { margin: 9px 0 5px; color: var(--ink); font-size: 14.5px; font-weight: 400; }
.card p { margin: 0; color: var(--ink-4); font-size: 12px; line-height: 1.55; }
.severity { display: inline-flex; align-items: center; gap: 7px; }
.severity .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--faint); }
.severity.passing { color: var(--ok); }
.severity.passing .dot { background: var(--ok); }
.severity.warning { color: var(--amber); }
.severity.warning .dot { background: var(--amber); }
.severity.failing { color: var(--danger); }
.severity.failing .dot { background: var(--danger); }
.service-line { margin: 0 0 14px; color: var(--ink-3); font-size: 12.5px; }
.colophon { margin: 24px 0 0; color: var(--ink-4); font: 400 11.5px/1.6 var(--mono); }

.strip {
  display: flex; align-items: center; justify-content: space-between; gap: 18px; flex-wrap: wrap;
  padding: 14px 16px; border: 1px solid var(--line-2); border-radius: 11px; background: var(--panel-2);
}
.strip.amber { border-color: rgba(var(--held-rgb), .35); background: rgba(var(--held-rgb), .05); }
.strip.blue { border-color: rgba(var(--argb), .35); background: rgba(var(--argb), .05); }

.stack-tight { display: flex; flex-direction: column; gap: 8px; }
.grid-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; align-items: start; }
.form-stack { display: flex; flex-direction: column; gap: 12px; margin-top: 12px; }
.field { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: var(--ink-3); }
.tile-row { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.tile {
  display: flex; gap: 10px; align-items: flex-start; padding: 12px;
  border: 1px solid var(--line-2); border-radius: 9px; background: var(--panel-2); cursor: pointer;
}
.recovery-box { padding: 14px; border: 1px solid var(--line-2); border-radius: 10px; background: var(--panel-2); }
.recovery-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
.word-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; margin-bottom: 12px; }
.word-cell { padding: 5px 8px; border: 1px solid var(--line); border-radius: 6px; background: rgba(0, 0, 0, .18); font-size: 11.5px; color: var(--ink-2); }
.spot-inputs { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 8px; }

/* ============================ ABOUT & HOLOGRAPHIC TCG CARD ============================ */
.about {
  display: flex; flex-wrap: wrap; gap: 42px; align-items: flex-start;
  padding: 26px 4px 40px 8px;
}
.about-copy { flex: 1 1 340px; min-width: 0; max-width: 560px; }
.about-copy h1 { margin: 0 0 10px; }
.about-lede { margin: 0 0 22px; font-size: 14.5px; line-height: 1.7; color: var(--ink-2); max-width: 48ch; }
.about-facts { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 7px 18px; margin: 0 0 22px; }
.about-facts dd { margin: 0; font: 400 12.5px/1.5 var(--mono); color: var(--ink-3); }
.about-note { margin: 0 0 24px; font-size: 12.5px; line-height: 1.7; color: var(--ink-4); max-width: 54ch; }

.about-links { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 22px 26px; }
.about-group h2 { margin: 0 0 9px; }
.about-group > div { display: flex; flex-direction: column; gap: 2px; }
.about-link {
  display: block; width: 100%; padding: 7px 9px; margin-left: -9px;
  border-radius: 8px; text-decoration: none;
  transition: background .18s var(--calm);
}
.about-link:hover { background: rgba(255, 255, 255, .04); }
.about-link-title { display: block; font-size: 13px; color: var(--ink-2); }
.about-link:hover .about-link-title { color: var(--al); }
.about-link-blurb { display: block; margin-top: 1px; font-size: 11.5px; line-height: 1.45; color: var(--ink-4); }

/* Signature Sylin 300x478 holographic TCG card (Koi blue accent). */
.tcg {
  position: relative; width: 300px; height: 478px; flex: none;
  border-radius: 18px; overflow: hidden;
  background: #0e0e11; border: 1px solid var(--line-2);
  box-shadow: 0 20px 46px -22px rgba(0, 0, 0, .9);
  display: block; color: inherit; text-decoration: none; cursor: pointer;
  transition: transform .25s ease, box-shadow .25s ease;
}
.tcg:hover {
  transform: translateY(-6px);
  box-shadow: 0 0 34px -10px rgba(var(--argb), .45), 0 26px 52px -22px rgba(0, 0, 0, .95);
}
.tcg .card-art {
  position: relative; height: 272px; overflow: hidden;
  display: flex; align-items: center; justify-content: center;
  background: radial-gradient(ellipse 90% 82% at 50% 32%, rgba(var(--argb), .24) 0%, rgba(var(--argb), .06) 58%, #0d0d11 100%);
}
.tcg .card-art .mascot-halo {
  position: absolute; width: 240px; height: 240px; border-radius: 50%;
  background: radial-gradient(circle, rgba(var(--argb), .32), transparent 64%);
  animation: card-halo var(--beat-breathe) ease-in-out infinite;
}
@keyframes card-halo { 0%, 100% { opacity: .7; transform: scale(.94); } 50% { opacity: 1; transform: scale(1.06); } }
/* Crisp 2x integer scale of the 100x100 Koi pixel sprite. */
.tcg .card-art .mascot { position: relative; z-index: 1; width: 200px; height: 200px; }
.tcg .card-art .mascot-echo {
  position: absolute; top: 50%; left: 50%; width: 300px; height: 300px;
  transform: translate(-50%, -50%) translate(var(--gx, 0), var(--gy, 0));
  filter: blur(7px) saturate(1.3); opacity: calc(var(--holo, 0) * .32);
  transition: opacity .4s ease, transform .2s ease-out; pointer-events: none; z-index: 0;
  image-rendering: pixelated;
}
.tcg img.px { image-rendering: pixelated; }
.tcg .card-divider { display: block; position: relative; height: 4px; background: var(--a); }
.tcg .card-disc {
  position: absolute; left: 20px; top: 274px; transform: translateY(-50%); z-index: 6;
  width: 44px; height: 44px; border-radius: 50%;
  background: #0e0e11; border: 2px solid var(--a);
  display: flex; align-items: center; justify-content: center;
  box-shadow: 0 0 14px rgba(var(--argb), .45);
}
.tcg .card-disc span { font: 600 14px var(--mono); color: var(--al); }
.tcg .card-notch {
  position: absolute; right: 18px; top: 274px; transform: translateY(-50%) rotate(45deg);
  z-index: 6; width: 11px; height: 11px; background: var(--a);
}
.tcg .card-pane {
  padding: 22px 18px 0; height: 202px; display: flex; flex-direction: column;
  position: relative; z-index: 5;
  background: linear-gradient(180deg, rgba(20, 20, 26, .6), rgba(9, 9, 13, .78));
  backdrop-filter: blur(13px) saturate(1.15);
}
.tcg .card-title { display: flex; align-items: baseline; gap: 9px; }
.tcg .card-title .name { font-size: 21px; font-weight: 700; color: var(--ink); }
.tcg .card-title .role { font-size: 9.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--ink-4); }
.tcg .card-body { display: flex; gap: 12px; margin-top: 11px; flex: 1; }
.tcg .orbs { flex: none; display: flex; flex-direction: column; gap: 7px; }
.tcg .orb {
  width: 28px; height: 28px; border-radius: 50%;
  display: inline-flex; align-items: center; justify-content: center;
  border: 1.5px solid currentColor;
}
.tcg .orb-net { color: var(--ok); }
.tcg .orb-trust { color: var(--a); }
.tcg .card-rules { margin: 0; font-size: 12px; line-height: 1.5; color: var(--ink-3); }
.tcg .card-foot { border-top: 1px solid var(--line-2); padding: 7px 0 9px; display: flex; align-items: center; }
.tcg .card-foot .flavor { font-size: 9.5px; font-style: italic; color: var(--ink-4); }
.tcg .holo, .tcg .holo2 {
  position: absolute; inset: 0; z-index: 4; border-radius: 18px;
  pointer-events: none; transition: opacity .3s;
}
.tcg .holo {
  background: radial-gradient(circle at var(--mx, 50%) var(--my, 50%), rgba(255, 255, 255, .3), rgba(255, 255, 255, 0) 44%);
  mix-blend-mode: soft-light; opacity: calc(var(--holo, 0) * .55);
}
.tcg .holo2 {
  background: linear-gradient(115deg, transparent 18%, rgba(255, 70, 150, .4), rgba(255, 214, 0, .4), rgba(0, 255, 170, .4), rgba(0, 170, 255, .4), rgba(170, 60, 255, .4), transparent 82%);
  background-size: 220% 220%; background-position: var(--mx, 50%) var(--my, 50%);
  mix-blend-mode: color-dodge; opacity: calc(var(--holo, 0) * .22);
}

/* ============================ PALETTE, DIALOGS, NOTICES ============================ */
.palette-backdrop, .dialog-backdrop {
  position: fixed; inset: 0; z-index: 40; display: grid;
  background: rgba(9, 8, 11, .70); backdrop-filter: blur(4px);
  animation: fade-in var(--beat-glance) ease-out both;
}
.palette-backdrop { padding: 14vh 20px 20px; justify-items: center; align-items: start; }
.dialog-backdrop { padding: 20px; place-items: center; z-index: 50; }
@keyframes fade-in { from { opacity: 0; } to { opacity: 1; } }

.palette-box {
  width: min(620px, 100%); overflow: hidden;
  border: 1px solid var(--line-2); border-radius: 12px;
  background: var(--raised); box-shadow: 0 28px 80px rgba(0, 0, 0, .55);
}
.palette-input {
  display: grid; grid-template-columns: 20px minmax(0, 1fr) auto; align-items: center; gap: 10px;
  padding: 0 14px; height: 46px; border-bottom: 1px solid var(--line);
}
.palette-input svg { width: 16px; height: 16px; fill: none; stroke: var(--muted); stroke-width: 1.8; }
.palette-input input { min-width: 0; border: 0; outline: 0; background: transparent; color: var(--ink); font-size: 13px; }
.palette-results { max-height: min(420px, 52vh); overflow-y: auto; padding: 6px; }
.hit {
  display: grid; width: 100%; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: 10px;
  padding: 9px 10px; border-radius: 6px; color: inherit; text-align: left; text-decoration: none;
}
.hit:hover, .hit:focus-visible { background: rgba(255, 255, 255, .055); }
.hit-kind {
  padding: 3px 6px; border: 1px solid var(--line-2); border-radius: 4px;
  color: var(--ink-4); font: 500 10px/1 var(--mono); letter-spacing: .12em; text-transform: uppercase;
}
.hit strong { display: block; color: var(--ink); font-size: 12.5px; font-weight: 400; }
.hit small { display: block; color: var(--ink-4); font: 400 11px/1.3 var(--mono); }

.dialog {
  width: min(520px, calc(100vw - 40px)); max-height: 88vh; overflow-y: auto;
  padding: 22px; border: 1px solid var(--line-2); border-radius: 12px;
  background: var(--raised); box-shadow: 0 24px 80px rgba(0, 0, 0, .55);
}
.dialog h2 { margin: 8px 0 6px; color: var(--ink); font-size: 18px; font-weight: 300; letter-spacing: -.02em; }
.dialog .sub { margin: 0 0 14px; color: var(--ink-4); font-size: 12.5px; }
.dialog-actions { display: flex; justify-content: flex-end; gap: 9px; margin-top: 18px; }

.notices {
  position: fixed; right: 18px; bottom: 18px; z-index: 60;
  display: flex; flex-direction: column; align-items: flex-end; gap: 8px;
  max-width: min(420px, calc(100vw - 36px));
}
.toast {
  padding: 11px 14px; border: 1px solid var(--line-2); border-radius: 8px;
  color: var(--ink-2); background: var(--raised); box-shadow: 0 18px 50px rgba(0, 0, 0, .45);
  font-size: 12px; animation: toast-in var(--beat-arrive) var(--spring) both;
}
.toast.amber { border-color: rgba(var(--held-rgb), .45); color: var(--amber); }
@keyframes toast-in { from { opacity: 0; transform: translateY(8px) scale(.98); } to { opacity: 1; transform: none; } }

:focus-visible { outline: 2px solid rgba(var(--argb), .7); outline-offset: 2px; border-radius: 4px; }

/* ============================ PERSONAL SETTINGS (kit.css) ============================ */
.density-compact #main-content { padding: 10px 14px 20px; }
.density-compact .row { min-height: 32px; padding: 4px 10px; }
.density-compact .settings-row { min-height: 36px; padding: 5px 0; }
.density-compact .pane-card { padding: 14px 16px; }
.text-large .app-shell, .text-large .palette-backdrop, .text-large .dialog-backdrop, .text-large .notices { zoom: 1.14; }
.motion-reduced *, .motion-reduced *::before, .motion-reduced *::after { animation: none !important; transition-duration: .001ms !important; }

/* ============================ RESPONSIVE SHELL QUERIES ============================ */
@container shell (max-width: 1020px) {
  .state-facts { display: none; }
  .card-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-two { grid-template-columns: 1fr; }
}
@container shell (max-width: 900px) {
  .lampband { grid-template-rows: 48px auto; row-gap: 0; padding-bottom: 8px; }
  .tabs { grid-column: 1 / -1; grid-row: 2; flex-wrap: wrap; }
  .split-layout { grid-template-columns: 1fr; }
  .split-rail { flex-direction: row; flex-wrap: wrap; }
  .rail-entry { flex: 1 1 150px; width: auto; }
}
@container shell (max-width: 720px) {
  .row { grid-template-columns: minmax(0, 1fr) auto; }
  .row-col-mid { display: none; }
  .act-row, .fact-row, .settings-row { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition-duration: .001ms !important; }
  .tcg:hover { transform: none; }
}
"#;

const OPERATOR_VIEWS_HTML: &str = r#"
      <!-- ========================= MACHINES (CERTMESH LEFT-RAIL SPLIT) ========================= -->
      <section class="view" id="view-machines" data-page="machines" aria-labelledby="machines-heading">
        <div class="page-heading">
          <div>
            <span class="kicker">Private space · ADR-048</span>
            <h1 id="machines-heading">Machines</h1>
            <p id="machines-subtitle">Your trusted machines, peer links, keeper duties, and one-click LAN onboarding.</p>
          </div>
          <div class="page-heading-actions" id="machines-head-actions">
            <button class="ghost-button" type="button" id="cm-open-invite" hidden>Open invite</button>
            <button class="ghost-button" type="button" id="cm-phone-router-btn" hidden>Connect Phone / Router</button>
            <button class="ghost-button" type="button" id="cm-open-recover-btn" hidden>Calm Recovery</button>
          </div>
        </div>

        <div id="cm-network-posture-strip" class="strip amber" style="margin-bottom:14px" hidden></div>
        <div id="cm-delegation-strip" class="strip blue" style="margin-bottom:14px" hidden></div>
        <div id="cm-incoming-invites" class="stack-tight" style="margin-bottom:14px" hidden></div>
        <div id="cm-invite-strip" class="strip" style="margin-bottom:14px" hidden>
          <div style="min-width:0;flex:1">
            <div class="kicker">ACTIVE JOIN STRING</div>
            <div class="mono" id="cm-invite-value" style="word-break:break-all;font-size:11.5px;margin-top:4px"></div>
          </div>
          <button class="ghost-button" type="button" id="cm-copy-invite">Copy</button>
        </div>

        <!-- Outside a space: calm Founding + Encrypted QR Card or Join -->
        <div id="certmesh-outside" class="grid-two">
          <div class="pane-card">
            <span class="kicker">New private space</span>
            <h2 style="margin:6px 0 4px;font-size:19px;font-weight:300;color:var(--ink)">Create a private space</h2>
            <p class="pane-sub">Establish an operator-signed ML-DSA-65 roster, name-constrained local HTTPS, and offline recovery authority.</p>
            <form id="certmesh-create-form" class="form-stack">
              <label class="field">
                <span>Space name</span>
                <input class="input" id="cm-space-name" type="text" placeholder="home" required>
              </label>
              <label class="field">
                <span>DNS suffix</span>
                <input class="input mono" id="cm-space-suffix" type="text" value="internal" required>
              </label>
              <div class="field">
                <span>Admission mode</span>
                <div class="tile-row">
                  <label class="tile">
                    <input type="radio" name="cm-mode" value="automatic" checked>
                    <div>
                      <strong>Automatic</strong>
                      <div class="muted" style="font-size:11.5px">Admit verified knocks during open join windows</div>
                    </div>
                  </label>
                  <label class="tile">
                    <input type="radio" name="cm-mode" value="manual">
                    <div>
                      <strong>Manual</strong>
                      <div class="muted" style="font-size:11.5px">Require explicit local approval for every knock</div>
                    </div>
                  </label>
                </div>
              </div>
              <div class="recovery-box">
                <div class="recovery-head">
                  <span class="kicker">24-WORD RECOVERY SHEET · OR PHONE QR CARD</span>
                  <button class="ghost-button" type="button" id="cm-regen-words">Regenerate</button>
                </div>
                <div style="margin:6px 0 12px;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:rgba(0,0,0,.18)">
                  <div class="kicker">SCREENSHOT-SAFE ENCRYPTED QR CARD</div>
                  <p class="muted" style="font-size:11.5px;margin:4px 0 8px">Wrap your 256-bit recovery seed with a passphrase (PBKDF2 210k + AES-256-GCM) so you can safely screenshot it to your phone.</p>
                  <div style="display:flex;gap:8px;flex-wrap:wrap">
                    <input class="input" id="cm-qr-passphrase" type="password" placeholder="Passphrase (min 6 chars)" style="flex:1;min-width:160px">
                    <button class="ghost-button" type="button" id="cm-gen-qr-card">Generate Encrypted QR Card</button>
                  </div>
                  <div id="cm-qr-card-preview" style="margin-top:12px" hidden></div>
                  <label id="cm-qr-saved-wrap" style="display:flex;gap:8px;align-items:center;margin-top:10px;font-size:12.5px;cursor:pointer" hidden>
                    <input type="checkbox" id="cm-qr-saved-check">
                    <span>I screenshotted or downloaded my Encrypted Recovery QR Card</span>
                  </label>
                </div>
                <div class="word-grid mono" id="cm-word-grid"></div>
                <div>
                  <div class="kicker">3-WORD SPOT-CHECK CONFIRMATION</div>
                  <div class="spot-inputs" id="cm-spot-inputs"></div>
                </div>
              </div>
              <div style="display:flex;justify-content:flex-end">
                <button class="primary-button" type="submit" id="cm-create-submit" disabled>Create private space</button>
              </div>
            </form>
          </div>

          <div class="pane-card">
            <span class="kicker">Existing space</span>
            <h2 style="margin:6px 0 4px;font-size:19px;font-weight:300;color:var(--ink)">Join a space</h2>
            <p class="pane-sub">Paste a join string issued by a trusted operator machine to knock on the space.</p>
            <form id="certmesh-join-form" class="form-stack">
              <label class="field">
                <span>Join string</span>
                <textarea class="textarea mono" id="cm-join-string" rows="4" placeholder="koi-join:v1:..." required></textarea>
              </label>
              <label class="field">
                <span>This machine name (optional)</span>
                <input class="input" id="cm-join-name" type="text" placeholder="workstation">
              </label>
              <div style="display:flex;justify-content:flex-end">
                <button class="primary-button" type="submit">Join a space</button>
              </div>
            </form>
          </div>
        </div>

        <!-- Member of a space: Ghostlight Integrations-style Left-Rail Split -->
        <div id="certmesh-member" class="split-layout" hidden>
          <nav class="split-rail" aria-label="Machines">
            <div class="inline-search" style="width:100%;margin-bottom:8px">
              <label class="sr-only" for="machines-find">Find a machine</label>
              <input id="machines-find" type="search" placeholder="Find a machine" autocomplete="off" spellcheck="false">
              <kbd aria-hidden="true">/</kbd>
            </div>
            <div id="machines-rail-list" class="split-rail"></div>
          </nav>

          <section class="pane-card" id="machine-detail-pane" aria-live="polite"></section>
        </div>
      </section>

      <!-- ========================= SETTINGS (kit.css LEFT-RAIL SPLIT) ========================= -->
      <section class="view" id="view-settings" data-page="settings" aria-labelledby="settings-heading">
        <div class="page-heading">
          <div>
            <span class="kicker">This screen, and Koi on this computer</span>
            <h1 id="settings-heading">Settings</h1>
            <p>How this screen looks, how LAN onboarding and trust behave, and how AI agents connect to Koi.</p>
          </div>
        </div>

        <div class="split-layout">
          <nav class="split-rail" id="settings-rail" aria-label="Settings sections">
            <button class="rail-entry active" type="button" data-settings-section="screen" aria-current="true">
              <span class="rail-label">This screen</span>
              <small class="rail-state" id="set-rail-screen">Comfortable, standard text</small>
            </button>
            <button class="rail-entry" type="button" data-settings-section="onboarding">
              <span class="rail-label">Network &amp; onboarding</span>
              <small class="rail-state" id="set-rail-onboarding">Checking posture…</small>
            </button>
            <button class="rail-entry" type="button" data-settings-section="trust">
              <span class="rail-label">Trust &amp; recovery</span>
              <small class="rail-state" id="set-rail-trust">Checking trust…</small>
            </button>
            <button class="rail-entry" type="button" data-settings-section="mcp">
              <span class="rail-label">AI Agents (MCP)</span>
              <small class="rail-state" id="set-rail-mcp">Read-only · stdio &amp; HTTP</small>
            </button>
          </nav>

          <div class="split-pane-col">
            <section class="settings-section" data-settings-panel="screen">
              <h2>This screen</h2>
              <p class="settings-note">Stored locally in this browser. Affects only how Koi displays on this screen.</p>
              <div class="settings-row">
                <span class="settings-label">Density</span>
                <span class="settings-state"><small>Tighter rows fit more services and machines at once.</small></span>
                <span class="settings-choices" role="group">
                  <button class="choice" type="button" data-pref="density" data-val="comfortable">Comfortable</button>
                  <button class="choice" type="button" data-pref="density" data-val="compact">Compact</button>
                </span>
              </div>
              <div class="settings-row">
                <span class="settings-label">Text size</span>
                <span class="settings-state"><small>Scales the whole interface proportionally.</small></span>
                <span class="settings-choices" role="group">
                  <button class="choice" type="button" data-pref="text" data-val="standard">Standard</button>
                  <button class="choice" type="button" data-pref="text" data-val="large">Large</button>
                </span>
              </div>
              <div class="settings-row">
                <span class="settings-label">Motion</span>
                <span class="settings-state"><small>Controls breathing halos, card foil, and view transitions.</small></span>
                <span class="settings-choices" role="group">
                  <button class="choice" type="button" data-pref="motion" data-val="system">Follow system</button>
                  <button class="choice" type="button" data-pref="motion" data-val="reduced">Reduced</button>
                </span>
              </div>
              <div class="settings-row">
                <span class="settings-label">Ribbon suggestions</span>
                <span class="settings-state"><small>Show one quiet suggested action in the top ribbon when relevant.</small></span>
                <span class="settings-acts">
                  <span class="settings-choices" role="group">
                    <button class="choice" type="button" data-pref="suggestions" data-val="on">On</button>
                    <button class="choice" type="button" data-pref="suggestions" data-val="off">Off</button>
                  </span>
                  <button class="link-button" type="button" id="reset-dismissed-btn">Reset dismissed</button>
                </span>
              </div>
              <div class="settings-row">
                <span class="settings-label">Default Services view</span>
                <span class="settings-state"><small>How Services groups rows when you open Koi.</small></span>
                <span class="settings-choices" role="group">
                  <button class="choice" type="button" data-pref="group" data-val="category">Category</button>
                  <button class="choice" type="button" data-pref="group" data-val="machine">Machine</button>
                  <button class="choice" type="button" data-pref="group" data-val="protocol">Protocol</button>
                  <button class="choice" type="button" data-pref="group" data-val="name">Name</button>
                </span>
              </div>
            </section>

            <section class="settings-section" data-settings-panel="onboarding" hidden>
              <h2>Network &amp; onboarding</h2>
              <p class="settings-note">How this machine decides whether it is on a trusted home LAN and responds to incoming invites.</p>
              <div id="settings-onboarding-body"></div>
            </section>

            <section class="settings-section" data-settings-panel="trust" hidden>
              <h2>Trust &amp; recovery</h2>
              <p class="settings-note">Machine-wide Web Root CA, split-DNS, mobile/router onboarding, and emergency epoch reclaim.</p>
              <div id="settings-trust-body"></div>
            </section>

            <section class="settings-section" data-settings-panel="mcp" hidden>
              <h2>AI Agents (MCP)</h2>
              <p class="settings-note">Koi exposes a strictly read-only Model Context Protocol server (`Role::AgentRead`) over stdio and Streamable HTTP. Agents can query services, discover `_mcp._tcp` endpoints, and run causal explanations — never mutate state or approve trust.</p>
              <div id="settings-mcp-body"></div>
            </section>
          </div>
        </div>
      </section>

      <!-- ========================= MODALS ========================= -->
      <div class="dialog-backdrop" id="cm-phone-dialog" hidden>
        <section class="dialog" style="max-width:560px" role="dialog" aria-modal="true" aria-labelledby="cm-phone-title">
          <span class="kicker">Mobile &amp; LAN split-DNS</span>
          <h2 id="cm-phone-title">Connect Phone, Tablet or Router</h2>
          <p class="sub">Install the name-constrained local Web Root CA on iOS/Android, or forward only your private suffix from Pi-hole, AdGuard, or Unbound.</p>
          <div style="display:flex;gap:6px;margin-bottom:14px" id="cm-phone-tabs">
            <button class="primary-button" type="button" data-phone-tab="ios">iOS / macOS</button>
            <button class="ghost-button" type="button" data-phone-tab="android">Android</button>
            <button class="ghost-button" type="button" data-phone-tab="router">Router / Pi-hole</button>
          </div>
          <div id="cm-phone-body" class="stack-tight">
            <div class="muted">Loading QR codes…</div>
          </div>
          <div class="dialog-actions">
            <button class="ghost-button" type="button" id="cm-phone-close">Close</button>
          </div>
        </section>
      </div>

      <div class="dialog-backdrop" id="cm-recover-dialog" hidden>
        <section class="dialog" role="dialog" aria-modal="true" aria-labelledby="cm-recover-title">
          <span class="kicker">ADR-048 · Calm Recovery</span>
          <h2 id="cm-recover-title">Reclaim space authority</h2>
          <p class="sub">Paste a scanned Recovery QR token (<span class="mono">koi-recovery:v1-enc:...</span>) or your 24 recovery words to start a new epoch and make this machine the active Keeper &amp; Operator.</p>
          <form id="cm-recover-form" class="form-stack">
            <label class="field">
              <span>Recovery QR token or 24 words</span>
              <textarea class="textarea mono" id="cm-recover-input" rows="3" placeholder="koi-recovery:v1-enc:... or 24 words" required></textarea>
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
        </section>
      </div>

      <div class="dialog-backdrop" id="cm-remove-dialog" hidden>
        <section class="dialog" role="dialog" aria-modal="true" aria-labelledby="cm-remove-title">
          <span class="kicker">PREVIEW → CONFIRM</span>
          <h2 id="cm-remove-title">Remove machine from space</h2>
          <p class="sub" id="cm-remove-impact"></p>
          <div class="code-block" id="cm-remove-details"></div>
          <div class="dialog-actions">
            <button class="ghost-button" type="button" id="cm-remove-cancel">Cancel</button>
            <button class="danger-button" type="button" id="cm-remove-confirm">Confirm removal</button>
          </div>
        </section>
      </div>
"#;

const SHARED_SCRIPT: &str = r#"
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

    // 1. Local HTTPS routes
    for (const r of (info.routes || [])) {
      const id = 'route:local:' + r.fqdn;
      seenKeys.add(id);
      items.push({
        id,
        category: 'HTTPS Apps & Routes',
        catRank: 1,
        scopeTag: 'https',
        name: r.prefix === 'koi' ? `Koi (${localMachine})` : r.prefix,
        displayUrl: r.url,
        href: dnsOk ? r.url : null,
        machine: localMachine,
        protocol: 'https',
        subtitle: `${r.fqdn} → ${r.upstream}`,
        edge: dnsOk ? 'edge-blue' : 'edge-neutral',
        stateLabel: dnsOk ? 'HTTPS READY' : 'NEEDS SPLIT-DNS',
        source: r.source,
        unmapPrefix: (!IS_POND && r.source === 'operator') ? r.prefix : null,
        explainTarget: r.prefix,
        facts: { FQDN: r.fqdn, Upstream: r.upstream, Source: r.source, LoopbackOnly: String(!!r.loopback_only) }
      });
    }

    // 2. Verified Mesh HTTPS routes via mDNS
    for (const mr of (info.mesh_routes || [])) {
      const id = 'route:mesh:' + mr.fqdn;
      seenKeys.add(id);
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
        edge: dnsOk ? 'edge-ok' : 'edge-neutral',
        stateLabel: dnsOk ? 'MESH HTTPS' : 'MESH ROUTE',
        source: 'mdns-verified',
        explainTarget: mr.prefix,
        facts: { FQDN: mr.fqdn, Machine: mr.machine, Address: `${mr.address}:${mr.port}`, Verification: 'Signed Certmesh roster + mDNS' }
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
      // Hide raw internal door/route offers from Services catalog since they appear as HTTPS routes / Eligible machines.
      if (kindLower === '_koi-door._tcp' || kindLower === '_koi-route._tcp') continue;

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
      const ready = !!svc.ready || cond === 'ready';
      const degraded = cond === 'degraded' || cond === 'unhealthy' || cond === 'failing';
      const edge = ready ? 'edge-ok' : (degraded ? 'edge-amber' : (isMcp ? 'edge-blue' : 'edge-neutral'));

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
        explainTarget: svc.name,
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
    const explainBtn = `<button class="ghost-button" type="button" data-explain-target="${esc(it.explainTarget)}" data-explain-row="${esc(it.id)}">Explain</button>`;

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
            <div class="row-sub">→ ${esc(r.upstream)} · ${esc(r.source)}</div>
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
        sev: (info.active && trust.web_root_installed) ? 'passing' : (info.web_root_available ? 'warning' : 'warning'),
        label: (info.active && trust.web_root_installed) ? 'Passing' : 'Pending',
        title: 'HTTPS & Web Root',
        desc: (info.active && trust.web_root_installed)
          ? `TLS 1.3 serving on ${info.listen_addr || ':443'}; Web Root trusted (${trust.web_root_scope}).`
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
      colophon.textContent = `Koi ${st.version} — revision #${st.revision} — uptime ${formatUptime(st.uptime_ms)} — everything on this page stays on this device.`;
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
    const ver = st ? st.version : '0.1.0';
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
      const res = await fetch('/v1/status');
      if (res.ok) {
        state.status = await res.json();
        renderStatusView();
        renderAbout();
      }
    } catch (_) {}
  }

  async function refreshHttpsInfo() {
    try {
      const res = await fetch('/v1/certmesh/https-info');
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
    const es = new EventSource('/v1/watch/ui');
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
          const res = await fetch('/v1/explain/' + encodeURIComponent(target));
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
"#;

const OPERATOR_SCRIPT: &str = r#"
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
      const res = await fetch(path, {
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
        fetch('/v1/certmesh/governance'),
        fetch('/v1/certmesh/eligible')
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

    let actionsHtml = '';
    if (koiUrl) {
      actionsHtml += `
        <div class="act-row">
          <a class="primary-button" href="${esc(koiUrl)}" target="_blank" rel="noopener">Open HTTPS</a>
          <span class="act-why">Opens <span class="mono">${esc(koiUrl)}</span> over browser-trusted TLS 1.3${m.is_local ? ' (full local Operator console).' : ' (strictly read-only LAN Pond view).'}</span>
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
      const res = await fetch('/v1/certmesh/recovery-card', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ words: [] })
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
    btn.disabled = !(qrConfirmed || spotOk);
  }

  /* ============================ PHONE / ROUTER QR MODAL ============================ */
  async function openPhoneRouterModal() {
    const dlg = document.getElementById('cm-phone-dialog');
    if (dlg) dlg.hidden = false;
    try {
      const res = await fetch('/v1/certmesh/onboarding-qr');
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
      const res = await fetch('/v1/certmesh/remove-preview/' + encodeURIComponent(keyId));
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
      const res = await fetch('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream }) });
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
        const res = await fetch('/v1/routes/' + encodeURIComponent(prefix), { method: 'DELETE' });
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
        const res = await fetch('/v1/certmesh/invite-fleet', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targets, keeper_hints: [] }) });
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
        const res = await fetch('/v1/routes', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefix, upstream }) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) showToast(data.error || ('HTTP ' + res.status), 'amber');
        else { showToast('Mapped ' + (data.url || prefix)); ev.target.reset(); setTimeout(window.__koiRefreshHttpsInfo, 150); }
      } else if (ev.target.id === 'dns-add-form') {
        ev.preventDefault();
        const name = document.getElementById('dns-name')?.value.trim();
        const rtype = document.getElementById('dns-rtype')?.value.trim();
        const value = document.getElementById('dns-value')?.value.trim();
        const res = await fetch('/v1/dns/records', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, rtype, value, ttl: 60 }) });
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
      if (pass.trim().length < 6) { showToast('Passphrase must be at least 6 characters', 'amber'); return; }
      const spaceName = document.getElementById('cm-space-name')?.value.trim() || 'home';
      const suffix = document.getElementById('cm-space-suffix')?.value.trim() || 'internal';
      const res = await fetch('/v1/certmesh/recovery-card', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ words: state.recoveryWords || [], passphrase: pass, space_name: spaceName, suffix })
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
      await postAction('/v1/certmesh/create', {
        name: document.getElementById('cm-space-name').value.trim(),
        suffix: document.getElementById('cm-space-suffix').value.trim(),
        mode,
        recovery_words: state.recoveryWords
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
      const res = await fetch('/v1/certmesh/invite', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ keeper_hints: [] }) });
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
"#;
