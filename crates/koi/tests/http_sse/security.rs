use super::*;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use koi::surfaces::http::HttpProviders;
use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec};
use std::sync::Arc;

fn addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}
async fn request(
    server: &http::BoundServer,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> Response<Incoming> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder()
        .uri(format!("http://{}{path}", server.addr))
        .method(method);
    for &(name, value) in headers {
        req = req.header(name, value);
    }
    client
        .request(req.body(Full::new(body.into())).unwrap())
        .await
        .unwrap()
}
async fn get(server: &http::BoundServer, path: &str) -> Response<Incoming> {
    request(server, "GET", path, &[], "").await
}

#[tokio::test]
async fn exact_listener_host_and_origin_guard_even_unavailable_handlers() {
    let server = http::bind_and_serve(addr(), Kernel::new(), CallerContext::local_operator())
        .await
        .unwrap();
    for host in [
        "attacker.example",
        "127.0.0.1.attacker.example",
        "localhost:1",
        "127.0.0.1:bad",
        "u@localhost",
    ] {
        assert_eq!(
            request(&server, "GET", "/v1/status", &[("host", host)], "")
                .await
                .status(),
            403
        );
    }
    let origin = format!("http://{}", server.addr);
    for (method, path) in [
        ("POST", "/v1/certmesh/trust-network"),
        ("PUT", "/v1/routes"),
        ("DELETE", "/v1/routes/app"),
    ] {
        for header in [
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-site", "same-site"),
            ("origin", "null"),
            ("origin", "http://127.0.0.1:1"),
        ] {
            assert_eq!(
                request(
                    &server,
                    method,
                    path,
                    &[header, ("content-type", "application/json")],
                    "{}"
                )
                .await
                .status(),
                403
            );
        }
    }
    assert_eq!(
        request(
            &server,
            "POST",
            "/v1/certmesh/trust-network",
            &[("origin", &origin), ("content-type", "application/json")],
            "{}"
        )
        .await
        .status(),
        503
    );
    server.shutdown().await;
}

#[tokio::test]
async fn trust_requires_json_and_recovery_rejects_short_sheets() {
    let server = http::bind_and_serve(addr(), Kernel::new(), CallerContext::local_operator())
        .await
        .unwrap();
    assert_eq!(
        request(&server, "POST", "/v1/certmesh/trust-network", &[], "")
            .await
            .status(),
        415
    );
    for n in [0, 23, 25] {
        let body = json!({"words":vec!["bad";n]}).to_string();
        assert_eq!(
            request(
                &server,
                "POST",
                "/v1/certmesh/recovery-card",
                &[("content-type", "application/json")],
                body
            )
            .await
            .status(),
            400
        );
    }
    assert_eq!(
        request(
            &server,
            "POST",
            "/v1/certmesh/recovery-card",
            &[("content-type", "application/json")],
            "{}"
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        request(
            &server,
            "POST",
            "/v1/certmesh/recovery-card",
            &[("content-type", "application/json")],
            vec![b' '; 2 * 1024 * 1024 + 1]
        )
        .await
        .status(),
        413
    );
    server.shutdown().await;
}

#[tokio::test]
async fn headers_cover_ui_success_denial_and_api_errors() {
    let server = http::bind_and_serve(addr(), Kernel::new(), CallerContext::local_operator())
        .await
        .unwrap();
    for path in ["/ui", "/v1/status", "/v1/missing"] {
        let res = get(&server, path).await;
        for (name, value) in [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
        ] {
            assert_eq!(res.headers().get(name).unwrap(), value);
        }
        if path == "/ui" {
            let csp = res.headers()["content-security-policy"].to_str().unwrap();
            for clause in [
                "frame-ancestors 'none'",
                "form-action 'self'",
                "base-uri 'none'",
                "object-src 'none'",
            ] {
                assert!(csp.contains(clause));
            }
        } else {
            assert_eq!(res.headers()["cache-control"], "no-store");
        }
    }
    server.shutdown().await;
}

#[tokio::test]
async fn workload_cannot_submit_knocks() {
    let server = http::bind_and_serve(
        addr(),
        Kernel::new(),
        CallerContext::container_bridge("fixture"),
    )
    .await
    .unwrap();
    let req = koi_roster::JoinRequest::create(
        &koi_roster::SpacePin("ab".repeat(32)),
        "node".into(),
        &koi_roster::KeyPair::generate().unwrap(),
        None,
        0,
        None,
    )
    .unwrap();
    assert_eq!(
        request(
            &server,
            "POST",
            "/v1/certmesh/knock",
            &[("content-type", "application/json")],
            serde_json::to_vec(&req).unwrap()
        )
        .await
        .status(),
        403
    );
    server.shutdown().await;
}

#[tokio::test]
async fn stream_capacity_tracks_body_lifetimes_per_listener() {
    let kernel = Kernel::new();
    let a = http::bind_and_serve(addr(), kernel.clone(), CallerContext::local_operator())
        .await
        .unwrap();
    let b = http::bind_and_serve(addr(), kernel, CallerContext::local_operator())
        .await
        .unwrap();
    let mut held = vec![];
    for _ in 0..64 {
        let stream = get(&a, "/v1/lifecycle").await;
        assert_eq!(stream.status(), 200);
        held.push(stream);
    }
    assert_eq!(get(&a, "/v1/activity").await.status(), 429);
    assert_eq!(get(&b, "/v1/lifecycle").await.status(), 200);
    assert_eq!(get(&a, "/v1/status").await.status(), 200);
    held.pop();
    tokio::time::timeout(Duration::from_secs(3), async {
        while get(&a, "/v1/lifecycle").await.status() != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(held);
    a.shutdown().await;
    b.shutdown().await;
}

async fn wait_info(handle: &HttpsPondHandle, name: &str) {
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut info = handle.subscribe_info();
        info.wait_for(|i| i.routes.iter().any(|r| r.prefix == name))
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

fn route(handle: &HttpsPondHandle, name: &str, private: bool) {
    handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: name.into(),
            upstream: if private {
                "127.0.0.1:15011"
            } else {
                "127.0.0.1:15012"
            }
            .into(),
            path: "/".into(),
            loopback_only: private,
        })
        .unwrap();
}

async fn fixture() -> (
    Arc<Kernel>,
    Arc<koi::certmesh::CertmeshNode>,
    Arc<HttpsPondHandle>,
) {
    use koi::certmesh::{CertmeshNode, FoundSpaceRequest};
    let kernel = Kernel::new();
    let node = CertmeshNode::start(addr(), "fixture", kernel.clone(), None).unwrap();
    node.found_space(FoundSpaceRequest {
        name: "lab".into(),
        suffix: "internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let handle = HttpsPondHandle::new();
    handle.arm(
        Some(addr()),
        Some(addr()),
        node.clone(),
        koi::network::dns::DnsZone::new("internal", kernel.clone()),
        kernel.clone(),
    );
    route(&handle, "privatefixture", true);
    route(&handle, "openfixture", false);
    wait_info(&handle, "openfixture").await;
    (kernel, node, handle)
}

fn assert_public(s: &str) {
    for denied in [
        "privatefixture",
        "127.0.0.1:1501",
        "gateway_mac",
        "fingerprint",
        "system_trust",
        "private-activity",
    ] {
        assert!(!s.contains(denied), "leaked {denied}");
    }
    assert!(s.contains("openfixture"));
}

#[tokio::test]
async fn pond_and_workload_project_only_public_routes() {
    let (kernel, node, handle) = fixture().await;
    for caller in [
        CallerContext::pond_read_only(),
        CallerContext::container_bridge("fixture"),
    ] {
        let server = http::bind_and_serve_with_providers(
            addr(),
            kernel.clone(),
            HttpProviders {
                https_pond: Some(handle.clone()),
                ..Default::default()
            },
            caller,
        )
        .await
        .unwrap();
        for path in ["/v1/routes", "/v1/certmesh/https-info"] {
            let res = get(&server, path).await;
            assert_eq!(res.status(), 200);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            assert_public(std::str::from_utf8(&bytes).unwrap());
        }
        server.shutdown().await;
    }
    handle.shutdown().await;
    node.shutdown().await;
}

#[tokio::test]
async fn pond_ui_stream_is_live_and_has_no_operator_activity() {
    let (kernel, node, handle) = fixture().await;
    let server = http::bind_and_serve_with_providers(
        addr(),
        kernel.clone(),
        HttpProviders {
            https_pond: Some(handle.clone()),
            ..Default::default()
        },
        CallerContext::pond_read_only(),
    )
    .await
    .unwrap();
    kernel.record_activity("private-activity", "fixture", "private-activity");
    assert_eq!(get(&server, "/v1/activity").await.status(), 403);
    let mut body = get(&server, "/v1/watch/ui").await.into_body();
    let mut text = String::new();
    for name in ["openfixture", "newfixture"] {
        if name == "newfixture" {
            route(&handle, name, false);
        }
        tokio::time::timeout(Duration::from_secs(4), async {
            while !text.contains(name) {
                let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
                text.push_str(&String::from_utf8_lossy(&data));
            }
        })
        .await
        .unwrap();
        assert!(text.contains("event: https_info"));
        assert!(!text.contains("event: activity"));
        assert_public(&text);
    }
    drop(body);
    server.shutdown().await;
    handle.shutdown().await;
    node.shutdown().await;
}

#[test]
fn hardened_daemon_requires_a_private_state_directory() {
    use clap::Parser;
    use koi::surfaces::cli::Cli;
    assert!(
        Cli::try_parse_from([
            "koi",
            "serve",
            "--require-token",
            "--data-dir",
            "test-state"
        ])
        .is_ok()
    );
    if std::env::var_os("KOI_DATA_DIR").is_none() {
        assert!(Cli::try_parse_from(["koi", "serve", "--require-token"]).is_err());
    }
}

#[tokio::test]
async fn operator_listener_cannot_bind_a_wildcard() {
    assert!(
        http::bind_and_serve(
            "0.0.0.0:0".parse().unwrap(),
            Kernel::new(),
            CallerContext::local_operator()
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn private_token_covers_api_cli_and_streams_rotates_and_never_enters_html() {
    use koi::kernel::persist::StateDir;
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(StateDir::open(tmp.path()).unwrap());
    let server = http::bind_operator(
        addr(),
        Kernel::new(),
        HttpProviders::default(),
        Some(state.clone()),
    )
    .await
    .unwrap();
    let url = format!("http://{}", server.addr);
    let file = tmp.path().join(format!(
        "operator-{}.token",
        server.addr.to_string().replace(':', "-")
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let secret = std::fs::read_to_string(&file).unwrap();
    assert_eq!(secret.len(), 43);
    for path in ["/v1/status", "/v1/lifecycle", "/v1/watch/ui"] {
        let res = get(&server, path).await;
        assert_eq!(res.status(), 401);
        assert_eq!(res.headers()["cache-control"], "no-store");
        assert_eq!(
            request(
                &server,
                "GET",
                path,
                &[("authorization", "Bearer incorrect")],
                ""
            )
            .await
            .status(),
            401
        );
        assert_eq!(
            request(
                &server,
                "GET",
                path,
                &[
                    ("x-koi-token", &secret),
                    ("authorization", "Bearer ambiguous")
                ],
                ""
            )
            .await
            .status(),
            401
        );
        assert_eq!(
            request(&server, "GET", path, &[("x-koi-token", &secret)], "")
                .await
                .status(),
            200
        );
    }
    let bytes = get(&server, "/ui")
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("data-token-required=\"true\""));
    assert!(!html.contains(&secret));
    koi_wire::client::KoiClient::new(&url)
        .with_token(&secret)
        .status()
        .await
        .unwrap();
    for subcommand in ["status", "routes"] {
        let dir = tmp.path().to_path_buf();
        let url = url.clone();
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_koi"))
                .env("KOI_DATA_DIR", dir)
                .args(["--url", &url, subcommand])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            out.status.success(),
            "CLI failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&secret));
    }
    let bound = server.addr;
    server.shutdown().await;
    let server = http::bind_operator(bound, Kernel::new(), HttpProviders::default(), Some(state))
        .await
        .unwrap();
    assert_ne!(secret, std::fs::read_to_string(file).unwrap());
    assert_eq!(
        request(
            &server,
            "GET",
            "/v1/status",
            &[("x-koi-token", &secret)],
            ""
        )
        .await
        .status(),
        401
    );
    server.shutdown().await;
}

#[tokio::test]
async fn https_origin_must_preserve_a_nondefault_port() {
    let (kernel, node, handle) = fixture().await;
    let server = http::bind_and_serve_with_providers(
        addr(),
        kernel,
        HttpProviders {
            https_pond: Some(handle.clone()),
            ..Default::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let info = handle.info();
    let url = info.https_urls[0].parse::<hyper::Uri>().unwrap();
    let raw = url.authority().unwrap().as_str();
    for (origin, status) in [
        (format!("https://{raw}"), 503),
        (format!("https://{}", url.host().unwrap()), 403),
    ] {
        assert_eq!(
            request(
                &server,
                "POST",
                "/v1/certmesh/trust-network",
                &[
                    ("host", raw),
                    ("origin", &origin),
                    ("content-type", "application/json")
                ],
                "{}"
            )
            .await
            .status(),
            status
        );
    }
    server.shutdown().await;
    handle.shutdown().await;
    node.shutdown().await;
}

include!("../support/authenticator.rs");

#[tokio::test]
async fn totp_http_enrollment_review_and_disable() {
    use koi::{
        certmesh::{CertmeshNode, FoundSpaceRequest},
        kernel::{
            clock::{Clock, ManualClock},
            persist::StateDir,
        },
    };
    use serde_json::{Value, json};
    let tmp = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(1_800_000_000_000);
    let kernel = Kernel::with_clock(clock.clone());
    let node = CertmeshNode::start(
        addr(),
        "keeper",
        kernel.clone(),
        Some(Arc::new(StateDir::open(tmp.path()).unwrap())),
    )
    .unwrap();
    node.found_space(FoundSpaceRequest {
        name: "test".into(),
        suffix: "internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let server = http::bind_and_serve_with_providers(
        addr(),
        kernel,
        HttpProviders {
            certmesh_node: Some(node.clone()),
            ..Default::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let post = async |path: &str, body: Value, status: u16| {
        let response = request(
            &server,
            "POST",
            &format!("/v1/certmesh/{path}"),
            &[("content-type", "application/json")],
            body.to_string(),
        )
        .await;
        assert_eq!(response.status(), status, "{path}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let enrollment = post("totp/begin", json!({}), 200).await;
    let secret = enrollment["secret"].as_str().unwrap();
    assert!(enrollment["uri"].as_str().unwrap().contains(secret));
    assert!(enrollment["qr_svg"].as_str().unwrap().contains("<svg"));
    post(
        "totp/confirm",
        json!({"otp":code(secret,clock.now_ms())}),
        200,
    )
    .await;
    let gov = get(&server, "/v1/certmesh/governance")
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(!String::from_utf8_lossy(&gov).contains(secret));
    let mut req = json!({"machine_key_id":node.local_key_id().0,"keeper":true});
    post("duties", req.clone(), 403).await;
    req["action"] = json!("duties");
    let review = post("totp/preview", req.clone(), 200).await;
    req.as_object_mut().unwrap().remove("action");
    clock.advance_ms(30_000);
    for k in ["roster_hash", "proposal_hash"] {
        req[k] = review[k].clone()
    }
    req["otp"] = json!(code(secret, clock.now_ms()));
    post("duties", req.clone(), 200).await;
    post("duties", req, 403).await;
    clock.advance_ms(30_000);
    assert_eq!(
        post(
            "totp/disable",
            json!({"otp":code(secret,clock.now_ms())}),
            200
        )
        .await["totp_enabled"],
        false
    );
    node.shutdown().await;
}
