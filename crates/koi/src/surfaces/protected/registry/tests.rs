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
