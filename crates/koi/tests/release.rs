//! Check automation structure on the same offline gate as runtime changes.
#![allow(clippy::unwrap_used)]

#[path = "support/yaml.rs"]
mod yaml;

use serde_json::Value;
use std::collections::BTreeSet;

fn assert_all_actions_pinned_by_40_char_sha(flow: &Value, label: &str) {
    let jobs = flow["jobs"].as_object().expect("workflow jobs");
    assert!(!jobs.is_empty(), "{label}: empty jobs");
    for (job_name, job) in jobs {
        let steps = if job["uses"].is_string() {
            // A reusable workflow is pinned at job level.
            std::slice::from_ref(job)
        } else {
            job["steps"].as_array().expect("job steps").as_slice()
        };
        for step in steps {
            if let Some(uses) = step.get("uses").and_then(Value::as_str) {
                let (_, rev) = uses
                    .split_once('@')
                    .unwrap_or_else(|| panic!("{label} ({job_name}): unpinned action `{uses}`"));
                assert!(
                    rev.len() == 40
                        && rev
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "{label} ({job_name}): action `{uses}` must be pinned to a 40-char lowercase commit SHA"
                );
            }
        }
    }
}

#[test]
fn release_matrix_matches_the_distributions_and_ci_tests_macos() {
    let ci: Value = yaml::parse(include_str!("../../../.github/workflows/ci.yml"));
    assert_eq!(ci["permissions"]["contents"], "read");
    assert_all_actions_pinned_by_40_char_sha(&ci, "ci.yml");

    let msrv_steps = ci["jobs"]["supply-chain-and-msrv"]["steps"]
        .as_array()
        .unwrap();
    assert!(
        msrv_steps
            .iter()
            .any(|s| s["with"]["toolchain"] == "1.92.0"),
        "CI must enforce MSRV 1.92.0"
    );
    assert!(
        msrv_steps.iter().any(|s| s["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("EmbarkStudios/cargo-deny-action@"))),
        "CI must run cargo-deny"
    );

    let systems = ci["jobs"]["check"]["strategy"]["matrix"]["os"]
        .as_array()
        .unwrap();
    assert!(systems.iter().any(|x| x == "macos-latest"));

    let flow: Value = yaml::parse(include_str!("../../../.github/workflows/release.yml"));
    assert_eq!(flow["on"]["push"]["branches"][0], "main");
    assert!(flow["on"]["push"]["tags"].is_null());
    assert_eq!(flow["permissions"]["contents"], "read");
    assert_all_actions_pinned_by_40_char_sha(&flow, "release.yml");

    let entries = flow["jobs"]["build"]["strategy"]["matrix"]["include"]
        .as_array()
        .unwrap();
    let actual: BTreeSet<_> = entries
        .iter()
        .map(|e| e["target"].as_str().unwrap())
        .collect();
    assert_eq!(entries.len(), 7);
    assert_eq!(
        actual,
        BTreeSet::from([
            "x86_64-unknown-freebsd",
            "x86_64-unknown-linux-musl",
            "i686-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
        ])
    );
    let winget: Value = yaml::parse(include_str!("../../../packaging/Sylin.Koi.yaml.in"));
    assert_eq!(
        winget["NestedInstallerFiles"][1]["RelativeFilePath"],
        "koi-k8s.exe"
    );
}

#[test]
fn dev_rehearsal_stays_unsigned_and_no_dispatch_can_publish() {
    let flow: Value = yaml::parse(include_str!("../../../.github/workflows/release.yml"));
    let dry = &flow["on"]["workflow_dispatch"]["inputs"]["dry_run"];
    assert_eq!(dry["type"], "boolean");
    assert_eq!(dry["default"], true);
    let verify = &flow["jobs"]["verify"];
    assert!(verify["if"].as_str().unwrap().contains("refs/heads/dev"));
    assert!(verify["if"].as_str().unwrap().contains("inputs.dry_run"));
    let steps = verify["steps"].as_array().unwrap();
    let plan = steps.iter().find(|s| s["id"] == "plan").unwrap();
    assert_eq!(plan["if"], "github.event_name == 'push'");
    assert!(plan["run"].as_str().unwrap().contains("publish.py plan"));
    let release = &flow["jobs"]["release"];
    assert_eq!(release["permissions"]["contents"], "write");
    let condition = release["if"].as_str().unwrap();
    assert!(condition.contains("github.event_name == 'push'"));
    assert!(condition.contains("needs.assemble.result == 'success'"));
    for registry in ["cargo", "npm"] {
        let job = &flow["jobs"][registry];
        assert_eq!(job["permissions"]["contents"], "read");
        assert_eq!(job["permissions"]["id-token"], "write");
        assert!(
            job["if"]
                .as_str()
                .unwrap()
                .contains("needs.release.result == 'success'")
        );
    }
    let build = flow["jobs"]["build"]["steps"].as_array().unwrap();
    let signed: Vec<_> = build
        .iter()
        .filter(|s| s.to_string().contains("secrets."))
        .collect();
    // Only macOS notarization uses signing secrets in the build matrix.
    assert_eq!(signed.len(), 1);
    assert!(
        signed[0]["if"]
            .as_str()
            .unwrap()
            .contains("runner.os == 'macOS'")
    );
    assert!(!flow.to_string().contains("KOI_WINDOWS_PFX"));
    assert!(flow["jobs"]["build"]["permissions"]["id-token"].is_null());
    let verify = flow["jobs"]["verify"]["if"].as_str().unwrap();
    assert!(
        verify
            .contains("github.ref == 'refs/heads/dev' && inputs.dry_run && !inputs.signing_proof")
    );
    assert!(verify.contains("github.ref == 'refs/heads/main' && inputs.signing_proof"));
    let sign = &flow["jobs"]["sign-windows"];
    assert!(
        sign["uses"]
            .as_str()
            .unwrap()
            .starts_with("sylin-org/.github/.github/workflows/sign-windows.yml@")
    );
    assert_eq!(sign["permissions"]["contents"], "read");
    assert_eq!(sign["permissions"]["id-token"], "write");
    assert!(sign["secrets"].is_null());
    assert_eq!(
        sign["with"]["artifact"],
        "${{ needs.build.outputs.windows }}"
    );
    assert_eq!(
        sign["with"]["proof"],
        "${{ inputs.signing_proof || false }}"
    );
    assert!(
        sign["with"]["enforce"] == false
            || sign["with"]["enforce"] == "${{ github.event_name == 'push' }}"
    );
    let package = flow["jobs"]["package-windows"]["steps"].as_array().unwrap();
    assert!(
        package.iter().any(
            |step| step["with"]["artifact-ids"] == "${{ needs.sign-windows.outputs.artifact }}"
        )
    );
    for s in signed {
        assert!(
            s["if"]
                .as_str()
                .unwrap()
                .contains("github.event_name == 'push'")
        );
    }
    let repro = build
        .iter()
        .find(|s| s["name"] == "Pin reproducible build epoch and path remap")
        .unwrap()["run"]
        .as_str()
        .unwrap();
    assert!(repro.contains("--no-dynamic-linker"));
    assert!(repro.contains("SOURCE_DATE_EPOCH") && repro.contains("--remap-path-prefix"));

    let assemble = flow["jobs"]["assemble"]["steps"].as_array().unwrap();
    let attest = assemble
        .iter()
        .find(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/attest-build-provenance@"))
        })
        .expect("SLSA provenance attestation step");
    assert_eq!(attest["if"], "github.event_name == 'push'");

    let musl = build.iter().find(|s| s["name"] == "Prepare musl").unwrap()["run"]
        .as_str()
        .unwrap();
    for flag in [
        "CMAKE_C_COMPILER",
        "musl-gcc",
        "pkg-config",
        "asm-generic",
        "linux/random.h",
    ] {
        assert!(musl.contains(flag), "{flag}");
    }
    let flake = include_str!("../../../flake.nix");
    for token in [
        "x86_64-linux",
        "aarch64-linux",
        "pkgs.cmake",
        "pkgs.perl",
        "pkgs.pkg-config",
        "pkgs.nasm",
    ] {
        assert!(flake.contains(token));
    }
}
