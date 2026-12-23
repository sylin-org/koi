use super::*;
use crate::surfaces::cli::{Cli, Command};
use clap::Parser;
use serde_json::json;

#[test]
fn cli_accepts_large_collections_with_unique_manifests() {
    let root = std::env::temp_dir();
    let mut entries: Vec<_> = (0..512)
        .map(|i| (format!("v-{i}"), root.join(format!("viewer={i}.json"))))
        .collect();
    let mut args = vec!["koi".to_string(), "serve".to_owned()];
    for (id, path) in &entries {
        args.extend([
            "--protected-viewer".to_owned(),
            format!("{id}={}", path.display()),
        ]);
    }
    let Some(Command::Serve { protected, .. }) = Cli::try_parse_from(args.clone()).unwrap().command
    else {
        panic!()
    };
    assert_eq!(protected.protected_viewer, entries);
    assert!(validate_entries(&entries).is_ok());
    args.extend([
        "--protected-route".into(),
        root.join("single").display().to_string(),
    ]);
    assert!(Cli::try_parse_from(args).is_err());

    entries[0].1 = entries[1].1.clone();
    assert!(validate_entries(&entries).is_err());
    entries[0] = ("v-1".to_owned(), root.join("another"));
    assert!(validate_entries(&entries).is_err());
    for bad in ["", "Upper", "-id", "id-", "a.b", "a_b", &"v".repeat(64)] {
        assert!(validate_entries(&[(bad.into(), root.join("a"))]).is_err());
    }
    assert!(validate_entries(&[("a".into(), "relative".into())]).is_err());
    assert!(validate_entries(&[]).is_err());
}

#[test]
fn reject_every_collision_without_displacing_unchanged_viewers() {
    let make = |n: u8| {
        json!({"version":1,"prefix":"s2","listen":format!("127.0.0.1:844{n}"),
        "endpoint":{"role":"viewer","target":format!("garden-{n}"),"target_id":n.to_string().repeat(64),
        "address":"127.0.0.1:7443","access_sha256":format!("{n:02x}").repeat(32)}})
    };
    let a = make(1);
    let b = make(2);
    let parse =
        |value: &serde_json::Value| serde_json::from_value::<Config>(value.clone()).unwrap();
    let mut invalid = b.clone();
    invalid["endpoint"]["target_id"] = json!("A".repeat(64));
    assert!(!parse(&invalid).valid());
    let mut shared = b.clone();
    shared["listen"] = a["listen"].clone();
    assert_eq!(
        blocked(&[Some(parse(&a)), Some(parse(&shared))], &[false; 2]),
        [false; 2]
    );
    for field in [
        "/endpoint/target",
        "/endpoint/target_id",
        "/endpoint/access_sha256",
    ] {
        let mut collision = b.clone();
        *collision.pointer_mut(field).unwrap() = a.pointer(field).unwrap().clone();
        let configs = [
            Some(parse(&a)),
            Some(parse(&collision)),
            Some(parse(&make(3))),
        ];
        assert_eq!(blocked(&configs, &[false; 3]), [true, true, false]);
        assert_eq!(
            blocked(&configs, &[true, false, false]),
            [false, true, false]
        );
        assert_eq!(
            blocked(&configs, &[false, true, false]),
            [true, false, false]
        );
    }
}

#[tokio::test]
async fn slow_reads_keep_permits_across_scans_and_do_not_block_later_slots() {
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    let slots: Vec<_> = (0..READ_LIMIT * 4)
        .map(|i| Slot {
            path: PathBuf::from(i.to_string()),
            read: Arc::new(Semaphore::new(1)),
            accepted: None,
            worker: JoinSet::new(),
        })
        .collect();
    let budget = Arc::new(Semaphore::new(READ_LIMIT));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let count = Arc::new(AtomicUsize::new(0));
    let reader = |block_all: bool| {
        let gate = gate.clone();
        let count = count.clone();
        move |path: &Path| {
            if block_all || path == Path::new("0") {
                count.fetch_add(1, Ordering::SeqCst);
                let _guard = gate
                    .1
                    .wait_timeout_while(
                        gate.0.lock().unwrap(),
                        Duration::from_secs(10),
                        |released| !*released,
                    )
                    .unwrap();
            }
            Some(Config {
                version: 1,
                prefix: "s2".into(),
                listen: "127.0.0.1:8443".parse().unwrap(),
                endpoint: Endpoint::Viewer {
                    target: "node".into(),
                    target_id: "a".repeat(64),
                    address: "127.0.0.1:7443".parse().unwrap(),
                    access_sha256: "b".repeat(64),
                },
            })
        }
    };
    let first = scan(&slots, &budget, reader(false)).await;
    let second = scan(&slots, &budget, reader(true)).await;
    let third = scan(&slots, &budget, reader(true)).await;
    let started = count.load(Ordering::SeqCst);
    let remaining = budget.available_permits();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert!(first[0].is_none());
    assert!(first[1..].iter().all(Option::is_some));
    assert!(second.iter().chain(&third).all(Option::is_none));
    assert_eq!(started, READ_LIMIT);
    assert_eq!(remaining, 0);
    // Even successful reads that finished late must never reappear.
    let permits = timeout(
        Duration::from_secs(2),
        budget.acquire_many(READ_LIMIT as u32),
    )
    .await
    .unwrap()
    .unwrap();
    drop(permits);
    assert!(
        scan(&slots, &budget, |_| None)
            .await
            .iter()
            .all(Option::is_none)
    );
}
