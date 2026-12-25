#![allow(clippy::unwrap_used)]

use koi::kernel::Kernel;
use koi::kernel::clock::ManualClock;
use koi::kernel::grant::CallerContext;
use koi::surfaces::mcp::{handle_jsonrpc, serve_io};
use koi::surfaces::ui::{KOI_MASCOT_PNG, render_app_html, ui_csp_header};
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate, ReadinessMode,
    ReadinessReport, ReplaceOffersRequest,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn make_offer(stable_id: &str, name: &str, port: u16, network_scope: &str) -> OfferSpec {
    OfferSpec {
        stable_id: stable_id.into(),
        generation: "gen-1".into(),
        service_name: name.into(),
        kind: "_http._tcp".into(),
        host: "studio".into(),
        address: "192.168.1.25".into(),
        port,
        locality: Locality::Lan,
        network_scope: network_scope.into(),
        scheme: "http".into(),
        project: "lab".into(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Http {
            path: "/healthz".into(),
        },
        origin: "docker".into(),
    }
}

#[test]
fn mascot_png_and_csp_are_valid() {
    assert!(KOI_MASCOT_PNG.len() > 8);
    assert_eq!(&KOI_MASCOT_PNG[..4], b"\x89PNG");

    let csp = ui_csp_header();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("base-uri 'none'"));
}

#[test]
fn operator_ui_contains_sylin_tokens_destinations_and_live_apis() {
    use koi::surfaces::ui::{MODULES, SHARED_CSS};
    let html = render_app_html(false);
    assert!(html.contains(r#"<script type="application/json" id="koi-boot">{"pond":false,"tokenRequired":false,"certmesh":false}</script>"#));
    assert!(html.contains(r#"<script type="module" src="/assets/ui/main.js">"#));
    assert!(html.contains(r#"href="/assets/styles.css""#));
    assert!(html.contains(r#"rel="icon" href="/assets/koi.png""#));
    assert!(!html.contains("{{") && !html.contains("<style") && !html.contains(" style="));
    assert!(html.contains(r#"id="net-routes-body" class="stack-tight"></div>"#));
    for id in ["net-route-form", "dns-add-form"] {
        assert_eq!(html.matches(id).count(), 1);
    }
    assert!(!ui_csp_header().contains("unsafe-inline"));
    let mut resources = String::from(SHARED_CSS);
    for (name, body) in MODULES {
        assert!(
            !body.contains("window.__koi") && !body.contains(" style="),
            "{name}"
        );
        resources.push_str(body);
    }

    // Visual dictionary tokens and components.
    for token in [
        "--bg: #0f0e12;",
        "--bg-2: #0d0c10;",
        "--ink: #f4f4f5;",
        "--a: #60a5fa;",
        "--al: #93c5fd;",
        "--ok: #4ade80;",
        "--amber: #fbbf24;",
        "--danger: #f87171;",
        "lampband",
        "lamp-core",
        "row",
        "card",
        "strip",
        "tcg",
        "image-rendering: pixelated;",
        "/assets/koi.png",
    ] {
        assert!(
            html.contains(token) || SHARED_CSS.contains(token),
            "missing Sylin token `{token}`"
        );
    }

    // Six canonical Sylin top-ribbon destinations in order (ending with About).
    let order = [
        r#"data-view="services""#,
        r#"data-view="machines""#,
        r#"data-view="network""#,
        r#"data-view="status""#,
        r#"data-view="settings""#,
        r#"data-view="about""#,
    ];
    let mut prev_pos = 0;
    for needle in order {
        let pos = html[prev_pos..]
            .find(needle)
            .unwrap_or_else(|| panic!("missing destination tab `{needle}` in order"));
        prev_pos += pos + needle.len();
    }

    // Sylin family components, 4-lens Services ergonomics, holographic About card, and Certmesh APIs.
    for feature in [
        "suggestion-wrap",
        "data-group=\"category\"",
        "It knows every stone in the pond by name.",
        "Create a private space",
        "Join a space",
        "24-WORD RECOVERY SHEET",
        "3-WORD SPOT-CHECK CONFIRMATION",
        "Knock &amp; Admit",
        "PREVIEW → CONFIRM",
        "/v1/watch/ui",
        "/v1/explain/",
        "/v1/dns/records",
    ] {
        assert!(
            html.contains(feature) || resources.contains(feature),
            "missing UI feature `{feature}`"
        );
    }

    assert!(!html.contains("Read-only LAN view"));
}

#[test]
fn pond_ui_hides_operator_controls_and_labels_readonly_view() {
    let html = render_app_html(true);

    assert!(html.contains("Read-only LAN view"));
    assert!(html.contains(r#"data-view="services""#));
    assert!(html.contains(r#"data-view="network""#));
    assert!(html.contains(r#"data-view="status""#));
    assert!(html.contains(r#"data-view="about""#));

    // Operator destinations and mutation UI must not appear in Pond HTML.
    assert!(!html.contains(r#"data-view="machines""#));
    assert!(!html.contains(r#"data-view="settings""#));
    assert!(!html.contains("Create a private space"));
    assert!(!html.contains("Admit selected"));
    assert!(!html.contains("/v1/dns/records"));
    assert!(html.contains(r#""pond":true"#));
    assert!(!html.contains("net-route-form") && !html.contains("dns-add-form"));
}

#[test]
fn mcp_initialize_list_and_tools_call_with_scope_isolation() {
    let clock = ManualClock::new(1_000);
    let kernel = Kernel::with_clock(clock);
    let op = CallerContext::local_operator();

    // Seed one service in `lan` (ready) and one in `guest-vlan` (ready).
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![
                    make_offer("lan-api", "LanApi", 8080, "lan"),
                    make_offer("guest-app", "GuestApp", 9090, "guest-vlan"),
                ],
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:lan-api:192.168.1.25:8080".into(),
                generation: "gen-1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:guest-app:192.168.1.25:9090".into(),
                generation: "gen-1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    kernel
        .set_owner_coverage(
            &op,
            OwnerCoverageUpdate {
                owner: "podman".into(),
                coverage: Coverage::Unavailable {
                    reason: "socket offline".into(),
                },
            },
        )
        .unwrap();

    let lan_mcp = CallerContext::scoped_reader("mcp-lan", "lan");

    // 1. initialize
    let init = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
    )
    .expect("initialize returns response");
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "koi");
    assert!(init["result"]["instructions"].as_str().is_some());
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    // 2. notifications/initialized returns None
    assert!(
        handle_jsonrpc(
            &kernel,
            &lan_mcp,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
        )
        .is_none()
    );

    // 3. tools/list exposes all 9 read-only/explain tools with MCP 2025-03-26 annotations
    let listed = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )
    .unwrap();
    let tools = listed["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        tool_names,
        vec![
            "koi_status",
            "koi_query",
            "koi_explain",
            "koi_attention",
            "koi_recent_activity",
            "koi_find",
            "koi_routes",
            "koi_doctor",
            "koi_crypto_posture",
        ]
    );
    for tool in tools {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["annotations"]["destructiveHint"], false);
        assert_eq!(tool["annotations"]["idempotentHint"], true);
    }

    // 3b. koi_find respects `lan` scope isolation and finds LanApi while hiding GuestApp
    let found = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": "koi_find", "arguments": { "query": "api" } }
        }),
    )
    .unwrap();
    assert_eq!(found["result"]["isError"], false);
    assert_eq!(found["result"]["structuredContent"]["returned"], 1);
    assert_eq!(
        found["result"]["structuredContent"]["items"][0]["name"],
        "LanApi"
    );
    let hidden = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": { "name": "koi_find", "arguments": { "query": "guest" } }
        }),
    )
    .unwrap();
    assert_eq!(hidden["result"]["structuredContent"]["returned"], 0);

    // 3c. koi_crypto_posture (with CBOM), resources/list + resources/read, prompts/list + prompts/get
    let posture = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": "koi_crypto_posture", "arguments": { "include_cbom": true } }
        }),
    )
    .unwrap();
    assert_eq!(
        posture["result"]["structuredContent"]["quantum_ready"],
        true
    );
    assert_eq!(
        posture["result"]["structuredContent"]["cbom"]["specVersion"],
        "1.6"
    );

    let res_list = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({ "jsonrpc": "2.0", "id": 23, "method": "resources/list" }),
    )
    .unwrap();
    assert!(res_list["result"]["resources"].as_array().unwrap().len() >= 5);

    let cbom_res = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "resources/read",
            "params": { "uri": "koi://crypto/cbom" }
        }),
    )
    .unwrap();
    assert_eq!(
        cbom_res["result"]["contents"][0]["mimeType"],
        "application/vnd.cyclonedx+json"
    );

    let prompt_list = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({ "jsonrpc": "2.0", "id": 25, "method": "prompts/list" }),
    )
    .unwrap();
    assert_eq!(
        prompt_list["result"]["prompts"].as_array().unwrap().len(),
        3
    );

    let prompt = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 26,
            "method": "prompts/get",
            "params": { "name": "diagnose-service", "arguments": { "service": "grafana" } }
        }),
    )
    .unwrap();
    assert!(
        prompt["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("koi_explain")
    );

    // 4. koi_status
    let status = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "koi_status", "arguments": {} }
        }),
    )
    .unwrap();
    assert_eq!(status["result"]["isError"], false);
    assert_eq!(status["result"]["structuredContent"]["attention_count"], 1);

    // 5. koi_query enforces `lan` scope isolation (`GuestApp` in `guest-vlan` is hidden!)
    let query_rows = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "koi_query",
                "arguments": { "source": "services", "output": "rows" }
            }
        }),
    )
    .unwrap();
    let rows = query_rows["result"]["structuredContent"]["value"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "LanApi");

    let query_count = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "koi_query",
                "arguments": { "source": "services", "output": "count" }
            }
        }),
    )
    .unwrap();
    assert_eq!(query_count["result"]["structuredContent"]["value"], 1);

    // 6. koi_explain succeeds for visible `LanApi` and denies visibility for `GuestApp`
    let explain_lan = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "koi_explain",
                "arguments": { "target": "LanApi" }
            }
        }),
    )
    .unwrap();
    assert_eq!(explain_lan["result"]["structuredContent"]["found"], true);

    let explain_guest = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "koi_explain",
                "arguments": { "target": "GuestApp" }
            }
        }),
    )
    .unwrap();
    assert_eq!(explain_guest["result"]["structuredContent"]["found"], false);

    // 7. koi_attention
    let attention = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "koi_attention", "arguments": {} }
        }),
    )
    .unwrap();
    let att_rows = attention["result"]["structuredContent"]["value"]
        .as_array()
        .unwrap();
    assert_eq!(att_rows.len(), 1);
    assert_eq!(att_rows[0]["subject"], "podman");

    // 8. koi_recent_activity
    let activity = handle_jsonrpc(
        &kernel,
        &lan_mcp,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "koi_recent_activity", "arguments": { "limit": 10 } }
        }),
    )
    .unwrap();
    assert!(
        !activity["result"]["structuredContent"]["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn mcp_serve_io_handles_newline_delimited_jsonrpc() {
    let kernel = Kernel::new();
    let caller = CallerContext::scoped_reader("stdio-agent", "lan");

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_task = tokio::spawn(serve_io(
        kernel,
        caller,
        BufReader::new(server_in),
        server_out,
    ));

    let mut writer = client_in;
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"initialize\",\"params\":{}}\n")
        .await
        .unwrap();
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    writer.shutdown().await.unwrap();

    let mut lines = BufReader::new(client_out).lines();
    let line1: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(line1["id"], 10);
    assert_eq!(line1["result"]["protocolVersion"], "2025-03-26");

    // Notification produced no response; next line is id 11.
    let line2: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(line2["id"], 11);
    assert_eq!(line2["result"]["tools"].as_array().unwrap().len(), 9);

    assert!(lines.next_line().await.unwrap().is_none());
    server_task.await.unwrap().unwrap();
}
