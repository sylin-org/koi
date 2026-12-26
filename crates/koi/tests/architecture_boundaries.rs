//! Structural imports (including grouped and relative paths) and resolved Cargo edges.
#![allow(clippy::unwrap_used)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use syn::{
    UseTree,
    visit::{self, Visit},
};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let start = out.len();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out)
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path)
        }
    }
    assert!(out.len() > start, "empty boundary scan: {}", dir.display());
}

#[derive(Default)]
struct References(Vec<String>);
impl References {
    fn check(&mut self, path: &[String]) {
        let mut parts = path.iter().map(String::as_str);
        if let Some("super" | "crate" | "koi") = parts.next()
            && let Some(ctx) = parts.find(|part| *part != "super")
        {
            self.0.push(ctx.to_owned());
        }
    }
    fn import(&mut self, mut prefix: Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.import(prefix, &p.tree);
            }
            UseTree::Group(g) => {
                for child in &g.items {
                    self.import(prefix.clone(), child);
                }
            }
            leaf => {
                match leaf {
                    UseTree::Name(n) => prefix.push(n.ident.to_string()),
                    UseTree::Rename(n) => prefix.push(n.ident.to_string()),
                    _ => {}
                }
                self.check(&prefix);
            }
        }
    }
}
impl<'ast> Visit<'ast> for References {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.import(Vec::new(), &item.tree)
    }
    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.check(
            &path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>(),
        );
        visit::visit_path(self, path);
    }
}

fn references(src: &str) -> Vec<String> {
    let mut scan = References::default();
    scan.visit_file(&syn::parse_file(src).unwrap());
    scan.0
}

#[test]
fn paths_are_checked_with_renames_groups_and_whitespace() {
    assert_eq!(
        references(
            "use super :: super ::network as n; use crate::{kernel,workloads::a}; fn f(){koi :: certmesh :: x()}"
        ),
        ["network", "kernel", "workloads", "certmesh"]
    );
}

#[test]
fn bounded_contexts_have_no_sideways_imports() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let contexts = ["kernel", "platform", "network", "certmesh", "workloads"];
    for ctx in contexts {
        let mut files = Vec::new();
        collect_rs_files(&root.join(ctx), &mut files);
        for path in files {
            for target in references(&fs::read_to_string(&path).unwrap()) {
                assert!(
                    target == ctx
                        || target == "kernel"
                        || (!contexts.contains(&target.as_str()) && target != "surfaces"),
                    "{} imports {target}",
                    path.display()
                );
            }
        }
    }
}

fn cargo(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO"))
        .args(args)
        .args(["--locked", "--offline"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn pure_crates_remain_runtime_free() {
    let meta: serde_json::Value =
        serde_json::from_str(&cargo(&["metadata", "--format-version", "1", "--no-deps"])).unwrap();
    for name in ["koi-roster", "koi-wire", "koi-k8s"] {
        let package = meta["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap();
        let deps = package["dependencies"].as_array().unwrap();
        assert!(deps.iter().all(|dep| dep["kind"] == "dev"
            || !["axum", "koi", "koi-daemon"].contains(&dep["name"].as_str().unwrap_or(""))));
        if name == "koi-k8s" {
            continue;
        }
        // Resolve each root independently. Workspace-wide resolution would unify
        // the daemon's client features into the DTO-only build.
        let graph = cargo(&[
            "tree",
            "-p",
            name,
            "--no-default-features",
            "--prefix",
            "none",
            "--edges",
            "normal,build",
        ]);
        assert!(graph.lines().count() > 1 && graph.starts_with(name));
        for line in graph.lines() {
            let dep = line.split_whitespace().next().unwrap();
            assert!(
                !["tokio", "axum", "hyper", "reqwest", "koi", "koi-daemon"].contains(&dep),
                "{name} transitively uses {dep}"
            );
        }
    }
}

#[test]
fn substrate_uses_neutral_vocabulary() {
    // Split the test patterns so this file is scanned like every other file.
    let names = [
        concat!("mo", "ss"),
        concat!("ra", "ke"),
        concat!("zen", "garden"),
        concat!("zen", "-garden"),
        concat!("ko", "an"),
        concat!("s2", ".peer"),
        concat!("s2", "-mcp.peer"),
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    for tree in ["crates"] {
        let mut dirs = vec![root.join(tree)];
        let mut scanned = 0;
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    dirs.push(path);
                    continue;
                }
                if !entry.file_type().unwrap().is_file() {
                    continue;
                }
                let mut text =
                    String::from_utf8_lossy(&fs::read(&path).unwrap()).to_ascii_lowercase();
                if path.ends_with("koi-roster/src/words.rs") {
                    for word in [names[0].to_owned(), format!("d{}", names[1])] {
                        text = text.replacen(&format!("\"{word}\""), "\"\"", 1);
                    }
                }
                for name in names {
                    assert!(
                        !text.contains(name),
                        "unexpected consumer name in {}",
                        path.display()
                    );
                }
                scanned += 1;
            }
        }
        assert!(scanned > 0);
    }
}

#[test]
fn lockfile_excludes_banned_native_or_unsafe_transitives() {
    let lock = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("Cargo.lock"),
    )
    .unwrap();
    for banned in [
        "unsafe-libyaml",
        "serde_yaml_ng",
        "serde_yaml",
        "openssl-sys",
    ] {
        assert!(
            !lock.contains(&format!("name = \"{banned}\"")),
            "Cargo.lock must not contain banned crate `{banned}`"
        );
    }
}
