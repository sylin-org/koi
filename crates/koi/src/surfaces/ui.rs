//! Built-in Sylin-family Night-Garden Web UI and Read-Only Pond presentation renderer.
//!
//! Static HTML, CSS, and JavaScript assets live as real web files under `assets/ui/`
//! (lintable and syntax-checkable directly via `node --check`) and are compiled into
//! the single `koi` binary via `include_str!`.

/// Raw PNG bytes for the 100x100 Sylin Koi mascot sprite.
pub const KOI_MASCOT_PNG: &[u8] = include_bytes!("../../../../assets/koi.png");

const APP_HTML_TEMPLATE: &str = include_str!("../../../../assets/ui/app.html");
pub const SHARED_CSS: &str = include_str!("../../../../assets/ui/styles.css");
const OPERATOR_VIEWS_HTML: &str = include_str!("../../../../assets/ui/operator_views.html");
const ROUTE_FORM: &str = include_str!("../../../../assets/ui/route_form.html");
const DNS_FORM: &str = include_str!("../../../../assets/ui/dns_form.html");

/// Single allowlist shared by the router and presentation tests.
pub const MODULES: &[(&str, &str)] = &[
    ("dom.js", include_str!("../../../../assets/ui/dom.js")),
    (
        "machines.js",
        include_str!("../../../../assets/ui/machines.js"),
    ),
    ("main.js", include_str!("../../../../assets/ui/main.js")),
    (
        "network.js",
        include_str!("../../../../assets/ui/network.js"),
    ),
    (
        "operator.js",
        include_str!("../../../../assets/ui/operator.js"),
    ),
    (
        "services.js",
        include_str!("../../../../assets/ui/services.js"),
    ),
    ("shared.js", include_str!("../../../../assets/ui/shared.js")),
    ("sse.js", include_str!("../../../../assets/ui/sse.js")),
    ("state.js", include_str!("../../../../assets/ui/state.js")),
    (
        "transport.js",
        include_str!("../../../../assets/ui/transport.js"),
    ),
];

/// Restrictive Content-Security-Policy header for the built-in single-page UI.
pub fn ui_csp_header() -> &'static str {
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

/// Renders the self-contained, zero-build Sylin Night-Garden SPA HTML document.
///
/// When `is_pond` is `true`, operator-only destinations (`Machines` controls, `Settings`)
/// and mutation controls are omitted from the rendered document and replaced with an
/// explicit `"Read-only LAN view"` chip in the top ribbon.
pub fn render_app_html(is_pond: bool) -> String {
    render_with_auth(is_pond, false, false)
}

pub(super) fn render_with_auth(is_pond: bool, required: bool, certmesh: bool) -> String {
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

    let operator_views = if is_pond { "" } else { OPERATOR_VIEWS_HTML };
    APP_HTML_TEMPLATE
        .replace("{{TITLE}}", title)
        .replace(
            "{{TOKEN_REQUIRED}}",
            if required { "true" } else { "false" },
        )
        .replace("{{CERTMESH}}", if certmesh { "true" } else { "false" })
        .replace("{{POND}}", if is_pond { "true" } else { "false" })
        .replace("{{ROUTE_FORM}}", if is_pond { "" } else { ROUTE_FORM })
        .replace("{{DNS_FORM}}", if is_pond { "" } else { DNS_FORM })
        .replace("{{CONTEXT_CHIP}}", context_chip)
        .replace("{{SUGGESTION_SLOT}}", suggestion_slot)
        .replace("{{NAV_TABS}}", nav_tabs)
        .replace("{{SERVICES_MAP_BTN}}", services_map_btn)
        .replace("{{SERVICES_QUICK_MAP}}", services_quick_map)
        .replace("{{OPERATOR_VIEWS}}", operator_views)
}
