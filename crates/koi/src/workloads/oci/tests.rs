use super::*;

fn sample_container(
    id: &str,
    names: Vec<&str>,
    state: &str,
    ports: Vec<OciPort>,
    labels: Vec<(&str, &str)>,
) -> OciContainer {
    OciContainer {
        id: id.into(),
        names: Some(names.into_iter().map(ToOwned::to_owned).collect()),
        state: state.into(),
        ports: Some(ports),
        labels: Some(
            labels
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        ),
    }
}

#[test]
fn mapped_ipv6_is_loopback() {
    assert!(is_loopback_ip("::ffff:127.0.0.1"));
}

#[tokio::test]
async fn successful_list_resets_retry_delay_even_if_stream_then_closes() {
    use axum::{Router, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = OciEndpoint::Tcp(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let app = Router::new()
            .route("/containers/json", get(|| async { "[]" }))
            .route("/events", get(|| async { "" }));
        axum::serve(listener, app).await.unwrap();
    });
    let config = OciConfig::default();
    let mut delay = config.max_backoff;
    let result = watch_cycle(
        "docker",
        &endpoint,
        "host",
        &Kernel::new(),
        &CallerContext::local_operator(),
        &config,
        &mut delay,
    )
    .await;
    assert!(matches!(result, Err(OciError::StreamEnded)));
    assert_eq!(delay, config.initial_backoff);
    server.abort();
}

#[test]
fn utf8_fallback_keeps_character_boundaries() {
    let container = sample_container("abcdefghijk界more", vec![], "running", vec![], vec![]);
    assert_eq!(resolve_container_name(&container), "abcdefghijk界");
}

#[test]
fn ndjson_limit_is_per_line_including_across_chunks() {
    let mut buf = Vec::new();
    let data = "{\"Action\":\"start\"}\n".repeat(20000);
    assert!(data.len() > MAX_LINE_BYTES);
    assert!(parse_events(&mut buf, data.as_bytes()).unwrap());
    assert!(buf.is_empty());
    assert!(!parse_events(&mut buf, b"{\"Action\":").unwrap());
    assert!(parse_events(&mut buf, b"\"die\"}\r\n").unwrap());
    assert!(!parse_events(&mut buf, &vec![b'x'; MAX_LINE_BYTES]).unwrap());
    assert!(matches!(
        parse_events(&mut buf, b"x\n"),
        Err(OciError::LineTooLong)
    ));
}

#[tokio::test]
async fn oversized_inventory_preserves_last_good_state() {
    use axum::{Router, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = OciEndpoint::Tcp(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/containers/json",
            get(|| async { format!("[]{}", " ".repeat(8 * 1024 * 1024)) }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let kernel = Kernel::new();
    let rev = kernel.store().revision();
    let result = reconcile_inventory(
        "docker",
        &endpoint,
        "host",
        &kernel,
        &CallerContext::local_operator(),
        &OciConfig::default(),
    )
    .await;
    assert!(result.is_err_and(|e| e.to_string().contains("8388608")));
    assert_eq!(kernel.store().revision(), rev);
    server.abort();
}

#[tokio::test]
async fn stop_interrupts_inflight_inventory() {
    use axum::{Router, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = OciEndpoint::Tcp(listener.local_addr().unwrap());
    let started = Arc::new(tokio::sync::Notify::new());
    let seen = started.clone();
    let server = tokio::spawn(async move {
        let app = Router::new()
            .route("/events", get(|| async { "\n" }))
            .route(
                "/containers/json",
                get(move || async move {
                    seen.notify_one();
                    std::future::pending::<String>().await
                }),
            );
        axum::serve(listener, app).await.unwrap();
    });
    let watcher = OciWatcher::spawn(
        "docker",
        endpoint,
        "host",
        Kernel::new(),
        OciConfig::default(),
    );
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(500), watcher.shutdown())
        .await
        .expect("shutdown blocked on inventory");
    server.abort();
}

#[test]
fn non_running_and_non_opted_in_containers_emit_nothing() {
    let exited = sample_container(
        "cid-1",
        vec!["/web"],
        "exited",
        vec![OciPort {
            ip: Some("0.0.0.0".into()),
            private_port: 80,
            public_port: Some(8080),
            port_type: "tcp".into(),
        }],
        vec![("koi.announce", "web")],
    );
    assert!(parse_container_offers(&exited, "host-a", "docker").is_empty());

    let no_label = sample_container(
        "cid-2",
        vec!["/db"],
        "running",
        vec![OciPort {
            ip: Some("0.0.0.0".into()),
            private_port: 5432,
            public_port: Some(5432),
            port_type: "tcp".into(),
        }],
        vec![],
    );
    assert!(parse_container_offers(&no_label, "host-a", "docker").is_empty());

    let opt_out = sample_container(
        "cid-3",
        vec!["/db"],
        "running",
        vec![OciPort {
            ip: Some("0.0.0.0".into()),
            private_port: 5432,
            public_port: Some(5432),
            port_type: "tcp".into(),
        }],
        vec![("koi.announce", "false")],
    );
    assert!(parse_container_offers(&opt_out, "host-a", "docker").is_empty());
}

#[test]
fn announce_true_falls_back_to_stripped_container_name_and_honors_loopback() {
    let c = sample_container(
        "cid-loop",
        vec!["/ollama-local"],
        "running",
        vec![OciPort {
            ip: Some("127.0.0.1".into()),
            private_port: 11434,
            public_port: Some(11434),
            port_type: "tcp".into(),
        }],
        vec![
            ("koi.announce", "true"),
            ("koi.type", "_inference._tcp"),
            ("koi.scheme", "http"),
            ("koi.health", "/api/tags"),
        ],
    );

    let offers = parse_container_offers(&c, "workstation", "podman");
    assert_eq!(offers.len(), 1);
    let offer = &offers[0];
    assert_eq!(offer.service_name, "ollama-local");
    assert_eq!(offer.stable_id, "ollama-local");
    assert_eq!(offer.generation, "cid-loop");
    assert_eq!(offer.kind, "_inference._tcp");
    assert_eq!(offer.address, "127.0.0.1");
    assert_eq!(offer.port, 11434);
    assert_eq!(offer.locality, Locality::Loopback);
    assert_eq!(offer.exposure, ExposurePolicy::LocalOnly);
    assert_eq!(offer.network_scope, "lan");
    assert_eq!(offer.scheme, "http");
    assert_eq!(offer.origin, "podman");
    assert_eq!(
        offer.readiness,
        ReadinessMode::Http {
            path: "/api/tags".into()
        }
    );
}

#[test]
fn compose_labels_port_selection_and_exposure_overrides() {
    let c = sample_container(
        "cid-compose-1",
        vec!["/demo-api-1"],
        "running",
        vec![
            OciPort {
                ip: Some("0.0.0.0".into()),
                private_port: 9090,
                public_port: Some(19090),
                port_type: "tcp".into(),
            },
            OciPort {
                ip: Some("0.0.0.0".into()),
                private_port: 8080,
                public_port: Some(8080),
                port_type: "tcp".into(),
            },
            OciPort {
                ip: Some("::".into()),
                private_port: 8080,
                public_port: Some(8080),
                port_type: "tcp".into(),
            },
        ],
        vec![
            ("koi.announce", "api"),
            ("koi.port", "8080"),
            ("koi.health", "tcp"),
            ("koi.scope", "mesh:home.internal"),
            ("koi.exposure", "mesh"),
            ("com.docker.compose.project", "demo"),
            ("com.docker.compose.service", "api"),
        ],
    );

    let offers = parse_container_offers(&c, "nas", "docker");
    assert_eq!(offers.len(), 1);
    let offer = &offers[0];
    assert_eq!(offer.stable_id, "compose:demo/api");
    assert_eq!(offer.project, "demo");
    assert_eq!(offer.port, 8080);
    assert_eq!(offer.address, "0.0.0.0");
    assert_eq!(offer.locality, Locality::Lan);
    assert_eq!(offer.exposure, ExposurePolicy::MeshHttps);
    assert_eq!(offer.network_scope, "mesh:home.internal");
    assert_eq!(offer.readiness, ReadinessMode::Tcp);
}

#[test]
fn ipv6_loopback_keeps_exact_address_and_explicit_lan_override_works() {
    let c = sample_container(
        "cid-v6",
        vec!["/v6svc"],
        "running",
        vec![OciPort {
            ip: Some("::1".into()),
            private_port: 80,
            public_port: Some(8081),
            port_type: "tcp".into(),
        }],
        vec![
            ("koi.announce", "v6svc"),
            ("koi.health", "docker"),
            ("koi.exposure", "lan"),
        ],
    );

    let offers = parse_container_offers(&c, "dev", "docker");
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].address, "::1");
    assert_eq!(offers[0].locality, Locality::Loopback);
    assert_eq!(offers[0].exposure, ExposurePolicy::LanDiscoverable);
    assert_eq!(offers[0].readiness, ReadinessMode::Reported);
}

#[test]
fn multi_port_container_gets_unique_stable_ids() {
    let c = sample_container(
        "cid-multi",
        vec!["/traefik"],
        "running",
        vec![
            OciPort {
                ip: Some("0.0.0.0".into()),
                private_port: 80,
                public_port: Some(80),
                port_type: "tcp".into(),
            },
            OciPort {
                ip: Some("127.0.0.1".into()),
                private_port: 8080,
                public_port: Some(8080),
                port_type: "tcp".into(),
            },
        ],
        vec![("koi.announce", "traefik")],
    );

    let offers = parse_container_offers(&c, "edge", "docker");
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[0].stable_id, "traefik:80");
    assert_eq!(offers[1].stable_id, "traefik:8080");
    assert_eq!(offers[0].locality, Locality::Lan);
    assert_eq!(offers[1].locality, Locality::Loopback);
}
