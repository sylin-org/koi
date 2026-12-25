//! Embed source identity without requiring Git on the build or target machine.
use std::{env, path::Path, process::Command};

// Replaced by git archive via .gitattributes, including detached release builds.
const ARCHIVE_COMMIT: &str = "$Format:%H$";

fn revision(value: &str) -> Option<String> {
    (matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir("../..")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .ok()?;
    output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_owned()
    })
}

fn watch_git_path(name: &str) {
    if let Some(path) = git(&["rev-parse", "--path-format=absolute", "--git-path", name])
        && Path::new(&path).exists()
    {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=KOI_BUILD_REVISION");
    let target = env::var("TARGET").expect("Cargo sets TARGET for build scripts");
    println!("cargo:rustc-env=KOI_BUILD_TARGET={target}");

    let mut modified = None;
    let commit = if let Some(sha) = revision(ARCHIVE_COMMIT) {
        Some(sha)
    } else if Path::new("../../.git").exists()
        && let Some(sha) = git(&["rev-parse", "--verify", "HEAD"]).and_then(|v| revision(&v))
    {
        // A linked worktree has its own HEAD and index but shares branch refs.
        watch_git_path("HEAD");
        watch_git_path("index");
        watch_git_path("packed-refs");
        if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
            watch_git_path(&branch);
        }
        let inputs = ["Cargo.toml", "Cargo.lock", "crates", "assets"];
        for path in inputs {
            println!("cargo:rerun-if-changed=../../{path}");
        }
        let mut args = vec!["status", "--porcelain", "--untracked-files=normal", "--"];
        args.extend(inputs);
        modified = git(&args).map(|changes| !changes.is_empty());
        Some(sha)
    } else {
        // An unpacked source tree may live inside an unrelated Git repository.
        env::var("KOI_BUILD_REVISION").ok().map(|value| {
            revision(&value)
                .expect("KOI_BUILD_REVISION must be a full 40 or 64 digit hex commit ID")
        })
    };

    let revision = commit.as_deref().unwrap_or("unknown");
    let mut label = revision.to_owned();
    if modified == Some(true) {
        label.push_str(" (modified)");
    }
    if let Some(value) = modified {
        println!("cargo:rustc-env=KOI_BUILD_MODIFIED={value}");
    }
    if commit.is_some() {
        println!("cargo:rustc-env=KOI_GIT_REVISION={revision}");
    }
    println!("cargo:rustc-env=KOI_SOURCE_LABEL={label}");
}
