#![forbid(unsafe_code)]
use koi::{
    certmesh::{CertmeshNode, FoundSpaceRequest},
    kernel::{Kernel, grant::CallerContext, persist::StateDir},
    surfaces::http::{self, HttpProviders},
};
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate, ReadinessMode,
    ReplaceOffersRequest,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::Value;
use std::{fs, net::SocketAddr, process::Command, sync::Arc};

struct Fixture {
    _tmp: tempfile::TempDir,
    dir: std::path::PathBuf,
    kernel: Arc<Kernel>,
    node: Arc<CertmeshNode>,
    server: http::BoundServer,
}
impl Fixture {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("a 'quoted' $(value) path");
        let state = Arc::new(StateDir::open(&dir).expect("dir"));
        let kernel = Kernel::new();
        kernel.attach_state_dir(state.clone()).expect("state");
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let node =
            CertmeshNode::start(addr, "box", kernel.clone(), Some(state.clone())).expect("node");
        node.found_space(FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "internal".into(),
            machine_name: Some("box".into()),
            mode: koi_roster::RosterMode::Automatic,
            recovery_words: None,
        })
        .expect("found");
        let server = http::bind_operator(
            addr,
            kernel.clone(),
            HttpProviders {
                certmesh_node: Some(node.clone()),
                ..Default::default()
            },
            Some(state),
        )
        .await
        .expect("http");
        Self {
            _tmp: tmp,
            dir,
            kernel,
            node,
            server,
        }
    }
    async fn close(self) {
        self.server.shutdown().await;
        self.node.shutdown().await;
    }
    fn cli(&self, args: &[&str], success: bool) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_koi"))
            .env("KOI_DATA_DIR", &self.dir)
            .args(["--url", &format!("http://{}", self.server.addr)])
            .args(args)
            .output()
            .expect("CLI");
        assert_eq!(
            out.status.success(),
            success,
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(if success { out.stdout } else { out.stderr }).expect("text")
    }
    fn publish(&self, owner: &str) {
        let offer = OfferSpec {
            stable_id: "app".into(),
            generation: "one".into(),
            service_name: "api".into(),
            kind: "_http._tcp".into(),
            host: "box".into(),
            address: "127.0.0.1".into(),
            port: 8888,
            locality: Locality::Loopback,
            network_scope: "lan".into(),
            scheme: "http".into(),
            project: String::new(),
            exposure: ExposurePolicy::LocalOnly,
            lifetime: Lifetime::Session,
            lease_ttl_ms: None,
            readiness: ReadinessMode::Declared,
            origin: "app".into(),
        };
        self.kernel
            .replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: owner.into(),
                    offers: vec![offer],
                },
            )
            .expect("offers");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_is_escaped_and_resolves_only_unambiguous_available_services() {
    let f = Fixture::new().await;
    assert!(
        f.cli(&["env", "--resolve", "api=APP_URL"], false)
            .contains("not found")
    );
    f.publish("one");
    for (format, escaped) in [
        ("sh", r"'\''quoted'\''"),
        ("pwsh", "''quoted''"),
        ("dotenv", r"\$(value)"),
    ] {
        let text = f.cli(
            &["env", "--format", format, "--resolve", "api=APP_URL"],
            true,
        );
        assert!(text.contains(escaped) && text.contains("http://127.0.0.1:8888"));
    }
    let vars: Value = serde_json::from_str(&f.cli(
        &[
            "env",
            "--format",
            "json",
            "--svid",
            "api",
            "--resolve",
            "api=APP_URL",
        ],
        true,
    ))
    .expect("JSON");
    assert_eq!(vars["KOI_MACHINE"], "box");
    assert_eq!(vars["KOI_SUFFIX"], "internal");
    assert_eq!(vars["APP_URL"], "http://127.0.0.1:8888");
    assert!(
        vars["KOI_JWT_SVID"]
            .as_str()
            .is_some_and(|s| s.split('.').count() == 3)
    );
    for name in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"] {
        assert_eq!(vars[name], vars["KOI_CA_BUNDLE"]);
    }
    assert!(fs::read(vars["NODE_EXTRA_CA_CERTS"].as_str().expect("root")).is_ok());
    f.cli(&["env", "--resolve", "api=BAD;echo"], false);
    f.publish("two");
    assert!(
        f.cli(&["env", "--resolve", "api=APP_URL"], false)
            .contains("ambiguous")
    );
    f.kernel
        .set_owner_coverage(
            &CallerContext::local_operator(),
            OwnerCoverageUpdate {
                owner: "one".into(),
                coverage: Coverage::Unavailable {
                    reason: "offline".into(),
                },
            },
        )
        .expect("coverage");
    assert!(
        f.cli(&["env", "--resolve", "api=APP_URL"], false)
            .contains("coverage unavailable")
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combined_bundle_contains_native_and_space_roots() {
    let f = Fixture::new().await;
    let pem = f.cli(&["ca", "bundle"], true);
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("PEM");
    let root = CertificateDer::from_pem_slice(f.node.web_root_pem().expect("root").as_bytes())
        .expect("DER");
    assert_eq!(certs.last(), Some(&root));
    assert!(
        rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .any(|c| c != &root && certs.contains(c))
    );
    let out = f.dir.join("out.pem");
    f.cli(
        &["ca", "bundle", "--out", out.to_str().expect("path")],
        true,
    );
    assert_eq!(
        CertificateDer::pem_slice_iter(&fs::read(out).expect("bundle")).count(),
        certs.len()
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_acme_and_ssh_commands_use_authenticated_loopback() {
    let f = Fixture::new().await;
    let jwt: Value = serde_json::from_str(&f.cli(
        &["token", "mint", "worker", "--aud", "test", "--json"],
        true,
    ))
    .expect("token");
    assert_eq!(
        jwt["spiffe_id"],
        "spiffe://internal/machine/box/workload/worker"
    );
    let bearer = f.cli(
        &[
            "token",
            "create-workload",
            "--owner",
            "worker",
            "--ttl",
            "90",
        ],
        true,
    );
    assert!(bearer.starts_with("koi-wl-"));
    let out = f.dir.to_str().expect("dir");
    f.cli(
        &[
            "cert",
            "issue",
            "api.box.internal",
            "--out",
            out,
            "--short-lived",
        ],
        true,
    );
    let chain = fs::read(f.dir.join("api.box.internal.crt")).expect("cert");
    assert!(CertificateDer::pem_slice_iter(&chain).count() >= 2);
    let key = f.dir.join("api.box.internal.key");
    assert!(
        fs::read_to_string(&key)
            .expect("key")
            .contains("BEGIN PRIVATE KEY")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            key.metadata().expect("metadata").permissions().mode() & 0o777,
            0o600
        );
    }
    f.cli(
        &["cert", "issue", "api.foreign.internal", "--out", out],
        false,
    );
    let pk = f.dir.join("user.pub");
    fs::write(
        &pk,
        koi_roster::SshCaKeyPair::generate()
            .expect("key")
            .public_key_line("user"),
    )
    .expect("write");
    assert!(
        f.cli(
            &[
                "ssh",
                "cert",
                "--user",
                "worker",
                "--ttl",
                "8h",
                "--pubkey",
                pk.to_str().expect("pk")
            ],
            true
        )
        .starts_with("ssh-ed25519-cert-v01@openssh.com")
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cert_sync_reloads_only_on_rotation_and_obeys_persisted_ari() {
    let mut f = Fixture::new().await;
    let dir = f.dir.clone();
    let out = dir.to_str().expect("UTF-8 path");
    let check = |fixture: &Fixture| {
        fixture.cli(
            &[
                "cert",
                "sync",
                "api",
                "--short-lived",
                "--once",
                "--out",
                out,
                "--reload-cmd",
                if cfg!(windows) {
                    r#"echo rotated>>"%KOI_DATA_DIR%\reloads""#
                } else {
                    r#"echo rotated >> "$KOI_DATA_DIR/reloads""#
                },
            ],
            true,
        );
    };
    let count = || {
        fs::read_to_string(dir.join("reloads"))
            .expect("hook")
            .lines()
            .count()
    };
    let pair = || {
        (
            fs::read(dir.join("api.crt")).expect("cert"),
            fs::read(dir.join("api.key")).expect("key"),
        )
    };
    check(&f);
    let first = pair();
    assert_eq!(count(), 1);
    check(&f);
    assert_eq!(count(), 1);
    assert!(pair() == first);
    // Simulate a persisted identity change. Only a matching RFC certificate ID
    // receives the immediate window, and the certificate itself is still valid.
    f.server.shutdown().await;
    let state = Arc::new(StateDir::open(&dir).expect("state"));
    let (_, mut journal) = state
        .read_versioned::<Value>("acme_state.json", 1)
        .expect("read")
        .expect("journal");
    let orders = journal["orders"].as_object_mut().expect("orders");
    assert_eq!(orders.len(), 1);
    orders.values_mut().next().expect("order")["issued_roster_hash"] =
        Value::from("internal:previous");
    state
        .write_versioned("acme_state.json", 1, &journal)
        .expect("save");
    let kernel = Kernel::new();
    kernel.attach_state_dir(state.clone()).expect("state");
    f.server = http::bind_operator(
        ([127, 0, 0, 1], 0).into(),
        kernel,
        HttpProviders {
            certmesh_node: Some(f.node.clone()),
            ..Default::default()
        },
        Some(state),
    )
    .await
    .expect("restart");
    check(&f);
    let second = pair();
    assert!(second.0 != first.0 && second.1 != first.1);
    assert_eq!(count(), 2);
    fs::write(dir.join("api.key"), first.1).expect("mismatched key");
    check(&f);
    assert_eq!(count(), 3);
    fs::write(dir.join("api.crt"), b"broken").expect("corrupt leaf");
    check(&f);
    assert_eq!(count(), 4);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_fix_inactive_listener_makes_no_system_changes() {
    let f = Fixture::new().await;
    let report: Value =
        serde_json::from_str(&f.cli(&["doctor", "--fix", "--json"], true)).expect("report");
    assert!(
        report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|c| c["name"] == "https_trust"
                && c["detail"]
                    .as_str()
                    .is_some_and(|s| s.contains("active=false")))
    );
    f.close().await;
}
