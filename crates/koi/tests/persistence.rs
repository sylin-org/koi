#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use koi::certmesh::{CertmeshService, FoundSpaceRequest};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::kernel::persist::{PersistError, StateDir};
use koi::network::dns::DnsZone;
use koi_roster::RosterMode;
use koi_wire::{DnsRecordSpec, QueryRequest, SavedViewRow, Source};
use serde_json::Value;
use std::sync::Arc;
use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn new_state_and_atomic_replacements_are_private_without_changing_existing_parents() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let parent = mode(tmp.path());
    let dir = StateDir::open(tmp.path().join("new")).unwrap();
    assert_eq!(mode(dir.root()) & 0o077, 0);
    assert_eq!(mode(tmp.path()), parent);
    let name = "certmesh.journal.json";
    let file = dir.path(name);
    dir.write_versioned(name, 1, &1).unwrap();
    assert_eq!(mode(&file) & 0o177, 0);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    dir.write_versioned(name, 1, &2).unwrap();
    assert_eq!(mode(&file) & 0o177, 0);
    assert_eq!(dir.read_versioned::<u32>(name, 1).unwrap(), Some((1, 2)));
}

fn sorted_dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read directory")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn missing_files_return_empty_or_none_and_open_creates_root() {
    let tmp = TempDir::new().expect("tempdir");
    let nested = tmp.path().join("state").join("node-a");
    let dir = StateDir::open(&nested).expect("open creates missing root");

    assert_eq!(dir.root(), nested.as_path());
    assert_eq!(
        dir.path("dns_records.json"),
        nested.join("dns_records.json")
    );
    assert_eq!(
        dir.read_versioned::<Vec<DnsRecordSpec>>("dns_records.json", 1)
            .expect("missing file returns Ok(None)"),
        None
    );
    assert!(dir.load_dns_records().expect("load empty dns").is_empty());
    assert!(dir.load_views().expect("load empty views").is_empty());
}

#[test]
fn dns_records_and_views_round_trip_across_overwrites_with_no_stray_temp_files() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = StateDir::open(tmp.path()).expect("open statedir");

    let dns_v1 = vec![DnsRecordSpec {
        name: "printer".to_owned(),
        rtype: "A".to_owned(),
        value: "10.0.0.10".to_owned(),
        ttl_secs: 60,
    }];
    let dns_v2 = vec![
        DnsRecordSpec {
            name: "printer".to_owned(),
            rtype: "A".to_owned(),
            value: "10.0.0.11".to_owned(),
            ttl_secs: 120,
        },
        DnsRecordSpec {
            name: "nas".to_owned(),
            rtype: "AAAA".to_owned(),
            value: "fd00::42".to_owned(),
            ttl_secs: 300,
        },
    ];
    let dns_v3: Vec<DnsRecordSpec> = Vec::new();

    for snapshot in [&dns_v1, &dns_v2, &dns_v3, &dns_v2] {
        dir.save_dns_records(snapshot).expect("save dns");
        assert_eq!(dir.load_dns_records().expect("load dns"), *snapshot);
    }

    let views_v1 = vec![SavedViewRow {
        view_id: "view-1".to_owned(),
        title: "Healthy services".to_owned(),
        source: "offers".to_owned(),
        spec_json: r#"{"where":{"status":"ready"}}"#.to_owned(),
    }];
    let views_v2 = vec![
        SavedViewRow {
            view_id: "view-1".to_owned(),
            title: "All HTTP services".to_owned(),
            source: "offers".to_owned(),
            spec_json: r#"{"where":{"proto":"tcp"}}"#.to_owned(),
        },
        SavedViewRow {
            view_id: "view-2".to_owned(),
            title: "Attention queue".to_owned(),
            source: "attention".to_owned(),
            spec_json: r#"{"limit":25}"#.to_owned(),
        },
    ];

    for snapshot in [&views_v1, &views_v2, &views_v1] {
        dir.save_views(snapshot).expect("save views");
        assert_eq!(dir.load_views().expect("load views"), *snapshot);
    }

    assert_eq!(
        sorted_dir_entries(dir.root()),
        vec!["dns_records.json".to_owned(), "views.json".to_owned()]
    );
}

#[test]
fn corrupt_json_truncated_file_checksum_mismatch_and_future_schema_fail_closed_untouched() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = StateDir::open(tmp.path()).expect("open statedir");

    // 1. Corrupt JSON -> Err(Corrupt), file untouched.
    let corrupt_bytes = b"{ not valid json !!!".to_vec();
    let dns_path = dir.path("dns_records.json");
    fs::write(&dns_path, &corrupt_bytes).expect("write corrupt file");
    let err = dir
        .load_dns_records()
        .expect_err("corrupt JSON must fail closed");
    assert!(matches!(err, PersistError::Corrupt(_)), "got {err:?}");
    assert_eq!(fs::read(&dns_path).expect("read back"), corrupt_bytes);

    // 2. Truncated / empty file -> Err(Corrupt), file untouched.
    fs::write(&dns_path, b"").expect("write empty file");
    let err = dir
        .load_dns_records()
        .expect_err("empty file must fail closed");
    assert!(matches!(err, PersistError::Corrupt(_)), "got {err:?}");
    assert_eq!(fs::read(&dns_path).expect("read back"), b"");

    // 3. Bit-flipped / tampered payload -> Err(ChecksumMismatch), file untouched.
    let records = vec![DnsRecordSpec {
        name: "printer".to_owned(),
        rtype: "A".to_owned(),
        value: "192.168.1.50".to_owned(),
        ttl_secs: 60,
    }];
    dir.save_dns_records(&records).expect("save valid dns");
    let valid_text = fs::read_to_string(&dns_path).expect("read valid envelope");
    let tampered_text = valid_text.replacen("192.168.1.50", "192.168.1.51", 1);
    assert_ne!(valid_text, tampered_text, "tamper must mutate payload");
    fs::write(&dns_path, tampered_text.as_bytes()).expect("write tampered payload");

    let err = dir
        .load_dns_records()
        .expect_err("checksum mismatch must fail closed");
    assert!(
        matches!(err, PersistError::ChecksumMismatch { .. }),
        "got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(&dns_path).expect("read back"),
        tampered_text
    );

    // 4. Unsupported future schema version (`schema_version = 99`) -> Err(UnsupportedSchema), untouched.
    let mut parsed: Value = serde_json::from_str(&valid_text).expect("parse valid envelope");
    parsed["schema_version"] = Value::from(99_u32);
    let future_bytes = serde_json::to_vec_pretty(&parsed).expect("serialize future envelope");
    fs::write(&dns_path, &future_bytes).expect("write future schema envelope");

    let err = dir
        .load_dns_records()
        .expect_err("future schema version must fail closed");
    assert!(
        matches!(
            err,
            PersistError::UnsupportedSchema {
                found: 99,
                max_supported: 1
            }
        ),
        "got {err:?}"
    );
    assert_eq!(fs::read(&dns_path).expect("read back"), future_bytes);
}

#[test]
fn two_distinct_state_dirs_remain_completely_isolated() {
    let tmp = TempDir::new().expect("tempdir");
    let dir_alpha = StateDir::open(tmp.path().join("alpha")).expect("open alpha");
    let dir_beta = StateDir::open(tmp.path().join("beta")).expect("open beta");

    let alpha_dns = vec![DnsRecordSpec {
        name: "alpha-db".to_owned(),
        rtype: "A".to_owned(),
        value: "10.1.0.1".to_owned(),
        ttl_secs: 60,
    }];
    let beta_dns = vec![DnsRecordSpec {
        name: "beta-db".to_owned(),
        rtype: "A".to_owned(),
        value: "10.2.0.1".to_owned(),
        ttl_secs: 120,
    }];

    let alpha_views = vec![SavedViewRow {
        view_id: "alpha-view".to_owned(),
        title: "Alpha".to_owned(),
        source: "offers".to_owned(),
        spec_json: "{}".to_owned(),
    }];

    dir_alpha
        .save_dns_records(&alpha_dns)
        .expect("save alpha dns");
    dir_alpha
        .save_views(&alpha_views)
        .expect("save alpha views");
    dir_beta.save_dns_records(&beta_dns).expect("save beta dns");

    assert_eq!(dir_alpha.load_dns_records().expect("alpha dns"), alpha_dns);
    assert_eq!(dir_alpha.load_views().expect("alpha views"), alpha_views);
    assert_eq!(dir_beta.load_dns_records().expect("beta dns"), beta_dns);
    assert!(dir_beta.load_views().expect("beta views").is_empty());

    assert_eq!(
        sorted_dir_entries(dir_alpha.root()),
        vec!["dns_records.json".to_owned(), "views.json".to_owned()]
    );
    assert_eq!(
        sorted_dir_entries(dir_beta.root()),
        vec!["dns_records.json".to_owned()]
    );
}

#[test]
fn daemon_restart_preserves_certmesh_dns_and_saved_views() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let op = CallerContext::local_operator();

    // --- Boot 1: Found space, add durable DNS record, save a LinqR view ---
    let (original_key_id, original_pin) = {
        let kernel = Kernel::new();
        kernel.attach_state_dir(Arc::clone(&dir)).unwrap();
        let dns = DnsZone::new("home.internal", Arc::clone(&kernel));
        dns.attach_state_dir(Arc::clone(&dir)).unwrap();
        let cm =
            CertmeshService::open_with_state_dir(Arc::clone(&kernel), "lab-box", Arc::clone(&dir))
                .unwrap();

        let founded = cm
            .found_space(FoundSpaceRequest {
                name: "Lab".into(),
                suffix: "home.internal".into(),
                mode: RosterMode::Automatic,
                recovery_words: None,
                machine_name: Some("lab-box".into()),
            })
            .unwrap();

        dns.put_operator_record(&DnsRecordSpec {
            name: "printer".into(),
            rtype: "A".into(),
            value: "192.168.1.250".into(),
            ttl_secs: 120,
        })
        .unwrap();

        kernel
            .put_saved_view(
                &op,
                SavedViewRow {
                    view_id: "ready-http".into(),
                    title: "Ready HTTP".into(),
                    source: "services".into(),
                    spec_json: r#"{"source":"services"}"#.into(),
                },
            )
            .unwrap();

        (founded.machine_key_id, founded.pin)
    };

    // --- Boot 2: Fresh Kernel, DnsZone, and CertmeshService reopen from same StateDir ---
    let dir2 = Arc::new(StateDir::open(tmp.path()).unwrap());
    let kernel2 = Kernel::new();
    kernel2.attach_state_dir(Arc::clone(&dir2)).unwrap();
    let dns2 = DnsZone::new("home.internal", Arc::clone(&kernel2));
    dns2.attach_state_dir(Arc::clone(&dir2)).unwrap();
    let cm2 = CertmeshService::open_with_state_dir(
        Arc::clone(&kernel2),
        "ignored-default",
        Arc::clone(&dir2),
    )
    .unwrap();

    // Machine ML-DSA-65 identity survived restart!
    assert_eq!(cm2.local_key_id().0, original_key_id);
    assert!(!original_pin.is_empty());

    // Machines table populated immediately from verified persisted proof chain.
    let machines = kernel2
        .ask(&op, &QueryRequest::rows(Source::Machines))
        .unwrap();
    let m_arr = machines.value.as_array().unwrap();
    assert_eq!(m_arr.len(), 1);
    assert_eq!(m_arr[0]["name"], "lab-box");

    // Durable DNS record survived restart.
    let dns_rows = kernel2
        .ask(&op, &QueryRequest::rows(Source::DnsRecords))
        .unwrap();
    let d_arr = dns_rows.value.as_array().unwrap();
    assert_eq!(d_arr.len(), 1);
    assert_eq!(d_arr[0]["fqdn"], "printer.home.internal");

    // Saved LinqR view survived restart.
    let views = kernel2
        .ask(&op, &QueryRequest::rows(Source::Views))
        .unwrap();
    let v_arr = views.value.as_array().unwrap();
    assert_eq!(v_arr.len(), 1);
    assert_eq!(v_arr[0]["view_id"], "ready-http");
}

#[test]
fn operator_mapped_routes_and_unmaps_survive_restart() {
    use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec};

    let tmp = TempDir::new().unwrap();
    let dir1 = Arc::new(StateDir::open(tmp.path()).unwrap());
    let h1 = HttpsPondHandle::new();
    h1.attach_state_dir(Arc::clone(&dir1)).unwrap();

    h1.put_route(IngressRouteSpec {
        mode: Default::default(),
        prefix: "grafana".into(),
        upstream: "3000".into(),
        path: String::new(),
        loopback_only: true,
    })
    .unwrap();
    h1.put_route(IngressRouteSpec {
        mode: Default::default(),
        prefix: "ollama".into(),
        upstream: "11434".into(),
        path: String::new(),
        loopback_only: false,
    })
    .unwrap();

    // Restart #1: both routes reload from routes.json.
    let dir2 = Arc::new(StateDir::open(tmp.path()).unwrap());
    let h2 = HttpsPondHandle::new();
    h2.attach_state_dir(Arc::clone(&dir2)).unwrap();
    assert!(h2.remove_route("ollama").unwrap());
    assert!(!h2.remove_route("ollama").unwrap());

    // Restart #2: grafana remains persisted and unmapped ollama stays gone!
    let dir3 = Arc::new(StateDir::open(tmp.path()).unwrap());
    let h3 = HttpsPondHandle::new();
    h3.attach_state_dir(Arc::clone(&dir3)).unwrap();
    assert!(h3.remove_route("grafana").unwrap());
    assert!(!h3.remove_route("ollama").unwrap());
}

/// Cross-platform failure injection: temporarily replacing `routes.json` with a
/// directory causes atomic persistence to fail deterministically on Linux, macOS,
/// FreeBSD, and Windows without relying on OS-specific file locks.
// Every durable writer must keep both its observable state and its
// revision stable while an attempted write is rejected.
fn unchanged_after_rejection<T: std::fmt::Debug + PartialEq>(read: impl Fn() -> T) -> impl Fn() {
    let before = read();
    move || assert_eq!(read(), before)
}

#[test]
fn failed_route_create_replace_and_delete_leave_authoritative_state_unchanged() {
    use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec, RouteError};

    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let handle = HttpsPondHandle::new();
    handle.attach_state_dir(Arc::clone(&dir)).unwrap();
    let mut rev_rx = handle.subscribe_route_revisions();

    // 1. Create an initial durable route.
    handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "grafana".into(),
            upstream: "127.0.0.1:3000".into(),
            path: "/dash".into(),
            loopback_only: true,
        })
        .unwrap();
    let rev_after_initial = *rev_rx.borrow_and_update();
    let verify_unchanged =
        unchanged_after_rejection(|| (*rev_rx.borrow(), handle.operator_route_entries()));
    assert_eq!(handle.operator_route_entries().len(), 1);

    // Obstruct `routes.json` by moving the file aside and placing a directory there.
    let routes_path = dir.path("routes.json");
    let saved_path = tmp.path().join("routes.json.saved");
    fs::rename(&routes_path, &saved_path).unwrap();
    fs::create_dir(&routes_path).unwrap();

    // 2. Failed create must return RouteError::Persist, not mutate memory, and not advance revision.
    let create_err = handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "ghost".into(),
            upstream: "127.0.0.1:9999".into(),
            path: String::new(),
            loopback_only: false,
        })
        .unwrap_err();
    assert!(
        matches!(create_err, RouteError::Persist(_)),
        "expected Persist error, got: {create_err}"
    );
    verify_unchanged();
    assert_eq!(
        handle.operator_route_entries(),
        vec![(
            "grafana".into(),
            "127.0.0.1:3000".into(),
            "/dash".into(),
            true
        )]
    );

    // 3. Failed replace must preserve the previous upstream and path.
    let replace_err = handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "grafana".into(),
            upstream: "127.0.0.1:4444".into(),
            path: "/broken".into(),
            loopback_only: false,
        })
        .unwrap_err();
    assert!(matches!(replace_err, RouteError::Persist(_)));
    assert_eq!(*rev_rx.borrow(), rev_after_initial);
    assert_eq!(
        handle.operator_route_entries(),
        vec![(
            "grafana".into(),
            "127.0.0.1:3000".into(),
            "/dash".into(),
            true
        )]
    );

    // 4. Failed delete must preserve the existing route.
    let delete_err = handle.remove_route("grafana").unwrap_err();
    assert!(matches!(delete_err, RouteError::Persist(_)));
    verify_unchanged();
    assert_eq!(
        handle.operator_route_entries(),
        vec![(
            "grafana".into(),
            "127.0.0.1:3000".into(),
            "/dash".into(),
            true
        )]
    );

    // Remove the obstruction and restore the prior valid `routes.json`.
    fs::remove_dir(&routes_path).unwrap();
    fs::rename(&saved_path, &routes_path).unwrap();

    // 5. Submit an unrelated valid route: previously rejected `ghost` and failed
    //    replacement/deletion MUST NOT sneak in.
    handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "ollama".into(),
            upstream: "127.0.0.1:11434".into(),
            path: String::new(),
            loopback_only: false,
        })
        .unwrap();
    assert!(*rev_rx.borrow() > rev_after_initial);
    assert_eq!(
        handle.operator_route_entries(),
        vec![
            (
                "grafana".into(),
                "127.0.0.1:3000".into(),
                "/dash".into(),
                true
            ),
            (
                "ollama".into(),
                "127.0.0.1:11434".into(),
                String::new(),
                false
            ),
        ]
    );

    // 6. Restart from the same StateDir: only grafana (original) and ollama exist.
    let restarted = HttpsPondHandle::new();
    restarted
        .attach_state_dir(Arc::new(StateDir::open(tmp.path()).unwrap()))
        .unwrap();
    assert_eq!(
        restarted.operator_route_entries(),
        vec![
            (
                "grafana".into(),
                "127.0.0.1:3000".into(),
                "/dash".into(),
                true
            ),
            (
                "ollama".into(),
                "127.0.0.1:11434".into(),
                String::new(),
                false
            ),
        ]
    );
}

#[test]
fn ephemeral_routes_without_state_dir_and_concurrent_durable_mutations() {
    use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec};

    // Ephemeral mode: no StateDir attached.
    let eph = HttpsPondHandle::new();
    eph.put_route(IngressRouteSpec {
        mode: Default::default(),
        prefix: "ephemeral".into(),
        upstream: "8080".into(),
        path: String::new(),
        loopback_only: true,
    })
    .unwrap();
    assert_eq!(eph.operator_route_entries().len(), 1);
    assert!(eph.remove_route("ephemeral").unwrap());
    assert!(eph.operator_route_entries().is_empty());

    // Concurrent durable mutations must serialize cleanly so memory == disk.
    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let durable = HttpsPondHandle::new();
    durable.attach_state_dir(Arc::clone(&dir)).unwrap();

    std::thread::scope(|s| {
        for idx in 0..8u16 {
            let h = Arc::clone(&durable);
            s.spawn(move || {
                h.put_route(IngressRouteSpec {
                    mode: Default::default(),
                    prefix: format!("app-{idx}"),
                    upstream: format!("127.0.0.1:{}", 18000 + idx),
                    path: String::new(),
                    loopback_only: true,
                })
                .unwrap();
            });
        }
    });

    let live = durable.operator_route_entries();
    assert_eq!(live.len(), 8);

    let reloaded = HttpsPondHandle::new();
    reloaded
        .attach_state_dir(Arc::new(StateDir::open(tmp.path()).unwrap()))
        .unwrap();
    assert_eq!(reloaded.operator_route_entries(), live);
}

#[tokio::test]
async fn http_routes_api_distinguishes_invalid_400_from_persist_failure_500() {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::{Method, Request, StatusCode, header};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use koi::surfaces::http::{HttpProviders, bind_and_serve_with_providers};
    use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec};

    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let https_pond = HttpsPondHandle::new();
    https_pond.attach_state_dir(Arc::clone(&dir)).unwrap();

    let kernel = Kernel::new();
    let server = bind_and_serve_with_providers(
        "127.0.0.1:0".parse().unwrap(),
        kernel,
        HttpProviders {
            https_pond: Some(Arc::clone(&https_pond)),
            ..HttpProviders::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", server.addr);
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    async fn send_json(
        client: &Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
        method: Method,
        url: String,
        body: Option<Vec<u8>>,
    ) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(url);
        let full = if let Some(bytes) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Full::new(Bytes::from(bytes))
        } else {
            Full::new(Bytes::new())
        };
        let req = builder.body(full).unwrap();
        let resp = client.request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    // Reject prospective protection requirements before any durable change.
    let (_, info) = send_json(
        &client,
        Method::GET,
        format!("{base}/v1/certmesh/https-info"),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&info).unwrap()["route_caller_verification"],
        "unsupported"
    );
    let protected = serde_json::json!({"prefix":"sensitive","upstream":"127.0.0.1:3000","caller_mode":"verified-v1"});
    for (path, expected) in [
        ("routes", StatusCode::UNPROCESSABLE_ENTITY),
        ("protected-routes", StatusCode::NOT_FOUND),
    ] {
        let (status, _) = send_json(
            &client,
            Method::PUT,
            format!("{base}/v1/{path}"),
            Some(serde_json::to_vec(&protected).unwrap()),
        )
        .await;
        assert_eq!(status, expected);
        assert!(https_pond.operator_route_entries().is_empty());
        assert!(!dir.path("routes.json").exists());
    }

    // Invalid prefix -> HTTP 400.
    let (bad_status, _) = send_json(
        &client,
        Method::PUT,
        format!("{base}/v1/routes"),
        Some(
            serde_json::to_vec(&IngressRouteSpec {
                mode: Default::default(),
                prefix: "koi".into(),
                upstream: "127.0.0.1:3000".into(),
                path: String::new(),
                loopback_only: true,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // Valid initial route -> HTTP 200.
    let (ok1_status, _) = send_json(
        &client,
        Method::PUT,
        format!("{base}/v1/routes"),
        Some(
            serde_json::to_vec(&IngressRouteSpec {
                mode: Default::default(),
                prefix: "alpha".into(),
                upstream: "127.0.0.1:3001".into(),
                path: String::new(),
                loopback_only: true,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ok1_status, StatusCode::OK);

    // Simulate a newer writer appending caller requirements to a v1 file.
    let incompatible = TempDir::new().unwrap();
    let next = Arc::new(StateDir::open(incompatible.path()).unwrap());
    let (_, mut entries) = dir
        .read_versioned::<Vec<Value>>("routes.json", 1)
        .unwrap()
        .unwrap();
    entries[0]["caller_mode"] = Value::from("verified-v1");
    next.write_versioned("routes.json", 1, &entries).unwrap();
    let restarted = HttpsPondHandle::new();
    assert!(restarted.attach_state_dir(next).is_err());
    assert!(restarted.operator_route_entries().is_empty());

    // Force persistence failure (cross-platform directory obstruction).
    let routes_path = dir.path("routes.json");
    let saved_path = tmp.path().join("routes.json.saved");
    fs::rename(&routes_path, &saved_path).unwrap();
    fs::create_dir(&routes_path).unwrap();

    let (fail_put_status, _) = send_json(
        &client,
        Method::PUT,
        format!("{base}/v1/routes"),
        Some(
            serde_json::to_vec(&IngressRouteSpec {
                mode: Default::default(),
                prefix: "rejected".into(),
                upstream: "127.0.0.1:3002".into(),
                path: String::new(),
                loopback_only: true,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(fail_put_status, StatusCode::INTERNAL_SERVER_ERROR);

    let (fail_del_status, _) = send_json(
        &client,
        Method::DELETE,
        format!("{base}/v1/routes/alpha"),
        None,
    )
    .await;
    assert_eq!(fail_del_status, StatusCode::INTERNAL_SERVER_ERROR);

    // Clear obstruction and submit an unrelated route.
    fs::remove_dir(&routes_path).unwrap();
    fs::rename(&saved_path, &routes_path).unwrap();

    let (ok2_status, _) = send_json(
        &client,
        Method::PUT,
        format!("{base}/v1/routes"),
        Some(
            serde_json::to_vec(&IngressRouteSpec {
                mode: Default::default(),
                prefix: "beta".into(),
                upstream: "127.0.0.1:3003".into(),
                path: String::new(),
                loopback_only: true,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ok2_status, StatusCode::OK);

    // Restart check: alpha & beta are durable, `rejected` never leaked.
    let reloaded = HttpsPondHandle::new();
    reloaded
        .attach_state_dir(Arc::new(StateDir::open(tmp.path()).unwrap()))
        .unwrap();
    let prefixes: Vec<String> = reloaded
        .operator_route_entries()
        .into_iter()
        .map(|(p, ..)| p)
        .collect();
    assert_eq!(prefixes, vec!["alpha".to_owned(), "beta".to_owned()]);

    server.shutdown().await;
}

#[cfg(windows)]
#[test]
fn windows_locked_routes_file_fails_atomically_without_leaking_rejected_route() {
    use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec, RouteError};
    use std::os::windows::fs::OpenOptionsExt;

    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let handle = HttpsPondHandle::new();
    handle.attach_state_dir(Arc::clone(&dir)).unwrap();

    handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "initial".into(),
            upstream: "127.0.0.1:3000".into(),
            path: String::new(),
            loopback_only: true,
        })
        .unwrap();

    // Hold routes.json open without FILE_SHARE_DELETE so rename/replace fails on Windows.
    let lock_handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dir.path("routes.json"))
        .unwrap();

    let err = handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "rejected".into(),
            upstream: "127.0.0.1:3001".into(),
            path: String::new(),
            loopback_only: true,
        })
        .unwrap_err();
    assert!(matches!(err, RouteError::Persist(_)));
    drop(lock_handle);

    handle
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "followup".into(),
            upstream: "127.0.0.1:3002".into(),
            path: String::new(),
            loopback_only: true,
        })
        .unwrap();

    let restarted = HttpsPondHandle::new();
    restarted
        .attach_state_dir(Arc::new(StateDir::open(tmp.path()).unwrap()))
        .unwrap();
    let prefixes: Vec<String> = restarted
        .operator_route_entries()
        .into_iter()
        .map(|(p, ..)| p)
        .collect();
    assert_eq!(prefixes, vec!["followup".to_owned(), "initial".to_owned()]);
}

#[test]
fn failed_dns_and_saved_view_mutations_leave_authoritative_state_unchanged() {
    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let op = CallerContext::local_operator();

    let kernel = Kernel::new();
    kernel.attach_state_dir(Arc::clone(&dir)).unwrap();
    let dns = DnsZone::new("internal", Arc::clone(&kernel));
    dns.attach_state_dir(Arc::clone(&dir)).unwrap();

    // 1. Seed initial valid DNS record and saved view.
    dns.put_operator_record(&DnsRecordSpec {
        name: "nas".into(),
        rtype: "A".into(),
        value: "192.168.1.50".into(),
        ttl_secs: 60,
    })
    .unwrap();
    kernel
        .put_saved_view(
            &op,
            SavedViewRow {
                view_id: "initial-view".into(),
                title: "Initial".into(),
                source: "services".into(),
                spec_json: r#"{"source":"services"}"#.into(),
            },
        )
        .unwrap();
    let verify_unchanged = unchanged_after_rejection(|| {
        (
            kernel.status().revision,
            kernel.store().dns_records.snapshot().rows.clone(),
            kernel.store().views.snapshot().rows.clone(),
        )
    });

    // 2. Obstruct both dns_records.json and views.json using directories (cross-platform).
    let dns_path = dir.path("dns_records.json");
    let dns_saved = tmp.path().join("dns_records.json.saved");
    fs::rename(&dns_path, &dns_saved).unwrap();
    fs::create_dir(&dns_path).unwrap();

    let views_path = dir.path("views.json");
    let views_saved = tmp.path().join("views.json.saved");
    fs::rename(&views_path, &views_saved).unwrap();
    fs::create_dir(&views_path).unwrap();

    // Failed DNS create, replace, and delete must leave state & revision untouched.
    assert!(
        dns.put_operator_record(&DnsRecordSpec {
            name: "ghost-dns".into(),
            rtype: "A".into(),
            value: "192.168.1.99".into(),
            ttl_secs: 60,
        })
        .is_err()
    );
    assert!(
        dns.put_operator_record(&DnsRecordSpec {
            name: "nas".into(),
            rtype: "A".into(),
            value: "192.168.1.250".into(),
            ttl_secs: 60,
        })
        .is_err()
    );
    assert!(dns.remove_operator_record("nas", "A").is_err());

    // Failed view create and delete must leave state & revision untouched.
    assert!(
        kernel
            .put_saved_view(
                &op,
                SavedViewRow {
                    view_id: "ghost-view".into(),
                    title: "Ghost".into(),
                    source: "services".into(),
                    spec_json: r#"{"source":"services"}"#.into(),
                },
            )
            .is_err()
    );
    assert!(kernel.delete_saved_view(&op, "initial-view").is_err());
    verify_unchanged();

    // 3. Remove obstructions and submit unrelated valid mutations.
    fs::remove_dir(&dns_path).unwrap();
    fs::rename(&dns_saved, &dns_path).unwrap();
    fs::remove_dir(&views_path).unwrap();
    fs::rename(&views_saved, &views_path).unwrap();

    dns.put_operator_record(&DnsRecordSpec {
        name: "printer".into(),
        rtype: "A".into(),
        value: "192.168.1.60".into(),
        ttl_secs: 60,
    })
    .unwrap();
    kernel
        .put_saved_view(
            &op,
            SavedViewRow {
                view_id: "followup-view".into(),
                title: "Followup".into(),
                source: "endpoints".into(),
                spec_json: r#"{"source":"endpoints"}"#.into(),
            },
        )
        .unwrap();

    // 4. Restart from same StateDir: original values & followup persist; rejected mutations never leaked!
    let kernel2 = Kernel::new();
    let dir2 = Arc::new(StateDir::open(tmp.path()).unwrap());
    kernel2.attach_state_dir(Arc::clone(&dir2)).unwrap();
    let dns2 = DnsZone::new("internal", Arc::clone(&kernel2));
    dns2.attach_state_dir(Arc::clone(&dir2)).unwrap();

    let dns_rows = kernel2.store().dns_records.snapshot().rows.clone();
    assert_eq!(dns_rows.len(), 2);
    assert!(
        dns_rows
            .iter()
            .any(|r| r.fqdn == "nas.internal" && r.value == "192.168.1.50")
    );
    assert!(
        dns_rows
            .iter()
            .any(|r| r.fqdn == "printer.internal" && r.value == "192.168.1.60")
    );
    assert!(!dns_rows.iter().any(|r| r.fqdn.contains("ghost")));

    let view_ids: Vec<String> = kernel2
        .store()
        .views
        .snapshot()
        .rows
        .iter()
        .map(|v| v.view_id.clone())
        .collect();
    assert_eq!(
        view_ids,
        vec!["followup-view".to_owned(), "initial-view".to_owned()]
    );
}

#[test]
fn zero_schema_and_oversized_envelopes_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.write_versioned("file", 1, &42u32).unwrap();
    let mut data: Value = serde_json::from_slice(&fs::read(dir.path("file")).unwrap()).unwrap();
    data["schema_version"] = 0.into();
    fs::write(dir.path("file"), data.to_string()).unwrap();
    assert!(matches!(
        dir.read_versioned::<Value>("file", 1),
        Err(PersistError::UnsupportedSchema { found: 0, .. })
    ));
    assert!(dir.write_versioned("file", 0, &42u32).is_err());
}

#[test]
fn oversized_valid_json_neither_loads_nor_replaces_a_snapshot() {
    let tmp = TempDir::new().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.write_versioned("file", 1, &42u32).unwrap();
    let saved = fs::read(dir.path("file")).unwrap();
    let mut data = saved.clone();
    data.resize(16 * 1024 * 1024 + 1, b' ');
    fs::write(dir.path("file"), data).unwrap();
    assert!(dir.read_versioned::<Value>("file", 1).is_err());
    fs::write(dir.path("file"), &saved).unwrap();
    assert!(
        dir.write_versioned("file", 1, &"a".repeat(16 * 1024 * 1024))
            .is_err()
    );
    assert_eq!(fs::read(dir.path("file")).unwrap(), saved);
}

#[test]
fn checksum_reports_stored_then_computed_and_overwrite_has_no_backup_window() {
    let tmp = TempDir::new().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.write_versioned("state", 1, &42u32).unwrap();
    dir.write_versioned("state", 1, &43u32).unwrap();
    assert_eq!(sorted_dir_entries(dir.root()), ["state"]);
    let mut data: Value = serde_json::from_slice(&fs::read(dir.path("state")).unwrap()).unwrap();
    let computed = data["sha256"].as_str().unwrap().to_owned();
    data["sha256"] = "stored".into();
    fs::write(dir.path("state"), data.to_string()).unwrap();
    let Err(PersistError::ChecksumMismatch { expected, found }) =
        dir.read_versioned::<Value>("state", 1)
    else {
        panic!("bad checksum accepted")
    };
    assert_eq!(expected, "stored");
    assert_eq!(found, computed);
}

#[test]
fn orphaned_legacy_backup_cannot_silently_start_empty() {
    let tmp = TempDir::new().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    let bak = ".views.json.0123456789abcdef0123456789abcdef.bak";
    fs::write(dir.path(bak), b"preserve").unwrap();
    assert!(matches!(dir.load_views(), Err(PersistError::Corrupt(_))));
    assert_eq!(fs::read(dir.path(bak)).unwrap(), b"preserve");
}

#[test]
fn golden_v1_state_corpus_loads_cleanly_and_negative_fixtures_fail_closed() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-v1");
    let tmp = TempDir::new().unwrap();
    for name in ["dns_records.json", "views.json", "routes.json"] {
        fs::copy(fixtures.join(name), tmp.path().join(name)).unwrap();
    }

    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let kernel = Kernel::new();
    kernel.attach_state_dir(Arc::clone(&dir)).unwrap();
    assert_eq!(kernel.store().views.snapshot().rows.len(), 1);
    assert_eq!(
        kernel.store().views.snapshot().rows[0].view_id,
        "golden-services"
    );

    let dns = DnsZone::new("internal", Arc::clone(&kernel));
    dns.attach_state_dir(Arc::clone(&dir)).unwrap();
    assert_eq!(kernel.store().dns_records.snapshot().rows.len(), 1);
    assert_eq!(
        kernel.store().dns_records.snapshot().rows[0].fqdn,
        "nas.internal"
    );

    let pond = koi::surfaces::https::HttpsPondHandle::new();
    pond.attach_state_dir(Arc::clone(&dir)).unwrap();
    let list = pond.operator_route_entries();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].0, "grafana");
    assert_eq!(list[0].1.to_string(), "127.0.0.1:3000");

    // Negative golden fixtures must fail closed with exact error variants.
    let neg_tmp = TempDir::new().unwrap();
    let neg_dir = StateDir::open(neg_tmp.path()).unwrap();
    for (file, check) in [
        (
            "corrupt-checksum.json",
            (|e: PersistError| matches!(e, PersistError::ChecksumMismatch { .. }))
                as fn(PersistError) -> bool,
        ),
        ("future-schema-v99.json", |e: PersistError| {
            matches!(e, PersistError::UnsupportedSchema { found: 99, .. })
        }),
        ("truncated.json", |e: PersistError| {
            matches!(e, PersistError::Corrupt(_))
        }),
    ] {
        fs::copy(fixtures.join(file), neg_dir.path(file)).unwrap();
        let err = neg_dir
            .read_versioned::<Value>(file, 1)
            .expect_err("negative golden fixture must fail closed");
        assert!(check(err), "unexpected error variant for {file}");
    }
}
