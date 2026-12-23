//! Architectural boundary guards for Koi's clean DDD monolith.
//!
//! Enforces:
//! 1. `network`, `certmesh`, and `workloads` never import one another.
//! 2. `koi-roster` remains pure sans-I/O with zero Tokio/Axum/network deps.
//! 3. `koi-wire` has zero server dependencies (`axum`).

use std::fs;
use std::path::Path;

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn bounded_contexts_have_no_sideways_imports() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let rules: &[(&str, &[&str])] = &[
        (
            "network",
            &["crate::certmesh", "crate::workloads", "crate::surfaces"],
        ),
        (
            "certmesh",
            &["crate::network", "crate::workloads", "crate::surfaces"],
        ),
        (
            "workloads",
            &["crate::network", "crate::certmesh", "crate::surfaces"],
        ),
        (
            "kernel",
            &[
                "crate::network",
                "crate::certmesh",
                "crate::workloads",
                "crate::surfaces",
            ],
        ),
    ];

    for (ctx, forbidden) in rules {
        let mut files = Vec::new();
        collect_rs_files(&src_root.join(ctx), &mut files);
        for file in files {
            let content = fs::read_to_string(&file).expect("read source file");
            for needle in *forbidden {
                assert!(
                    !content.contains(needle),
                    "Boundary violation in {}: `{ctx}` must not import `{needle}`",
                    file.display()
                );
            }
        }
    }
}

#[test]
fn pure_crates_remain_runtime_free() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let roster_toml =
        fs::read_to_string(workspace_root.join("crates/koi-roster/Cargo.toml")).unwrap();
    for forbidden in ["tokio", "axum", "hyper", "reqwest"] {
        assert!(
            !roster_toml.contains(forbidden),
            "koi-roster must stay pure sans-I/O (found `{forbidden}`)"
        );
    }

    let wire_toml = fs::read_to_string(workspace_root.join("crates/koi-wire/Cargo.toml")).unwrap();
    assert!(
        !wire_toml.contains("axum"),
        "koi-wire must not depend on server framework `axum`"
    );
}
