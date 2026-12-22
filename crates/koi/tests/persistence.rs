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
        prefix: "grafana".into(),
        upstream: "3000".into(),
        path: String::new(),
        loopback_only: true,
    })
    .unwrap();
    h1.put_route(IngressRouteSpec {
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
