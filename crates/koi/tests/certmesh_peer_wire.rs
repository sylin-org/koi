//! End-to-end two-node ML-DSA-65 TCP wire tests and ADR-049 install / root-step verification tests.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use koi::certmesh::transport::{DialOutcome, PeerRuntime};
use koi::kernel::Kernel;
use koi::platform::install::{
    InstallScope, RootStepError, RootStepStage, TargetOs, sha256_hex, verify_root_step_stage,
};
use koi::platform::{HostProbe, LinuxCaStore, LinuxFirewall, LinuxInitSystem, select_adapter};
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, Duty, InviteSecret, JoinRequest, KeyPair, LinkState, MemberEntry, MeshStore,
    PeerAddress, RecoverySheet, RosterBody, RosterMode, SignedRoster, SpacePin,
};

struct SpaceKeys {
    operator_key: KeyPair,
    founder_key: KeyPair,
    bundle: koi::certmesh::web::WebRootBundle,
    genesis: SignedRoster,
    pin: SpacePin,
}

fn found_test_space(now_ms: u64) -> SpaceKeys {
    test_space_with_root(now_ms, |root| Some(sha256_hex(root.as_bytes())))
}

fn test_space_with_root(now_ms: u64, pin: impl FnOnce(&str) -> Option<String>) -> SpaceKeys {
    let sheet = RecoverySheet::generate();
    let recovery_key = sheet.derive_recovery_key().expect("derive recovery key");
    let operator_key = KeyPair::generate().expect("generate operator key");
    let founder_key = KeyPair::generate().expect("generate founder key");

    let bundle = koi::certmesh::web::WebRootBundle::generate("homelab", "home.internal").unwrap();
    let body = RosterBody {
        space_name: "homelab".into(),
        suffix: "home.internal".into(),
        mode: RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: pin(&bundle.root_cert_pem),
        recovery_key_id: recovery_key.key_id(),
        recovery_public_key: recovery_key.public_key().clone(),
        operator_key_id: operator_key.key_id(),
        operator_public_key: operator_key.public_key().clone(),
        members: vec![MemberEntry {
            key_id: founder_key.key_id(),
            public_key: founder_key.public_key().clone(),
            name: "alpha".into(),
            duties: vec![Duty::Keeper, Duty::GuestIssuer, Duty::LanNames],
            tags: Vec::new(),
            evidence: AdmissionEvidence::Recovery,
            admitted_at_ms: now_ms,
        }],
        removed_keys: Vec::new(),
        restored_keys: Vec::new(),
        stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
        signed_at_ms: now_ms,
    };

    let genesis = SignedRoster::sign(body, &recovery_key, None).expect("sign genesis");
    let pin = SpacePin(genesis.hash.clone());

    SpaceKeys {
        bundle,
        operator_key,
        founder_key,
        genesis,
        pin,
    }
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[tokio::test]
async fn two_nodes_knock_admit_join_and_remove_over_real_tcp() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();
    let now_ms = kernel_a.now_ms();

    // 1. Found genesis roster with Founder A and start PeerRuntime A on 127.0.0.1:0 with an active invite.
    let space = found_test_space(now_ms);
    let a_key_id = space.founder_key.key_id();
    let store_a = MeshStore::from_genesis(a_key_id.clone(), space.genesis.clone(), true)
        .expect("founder store");
    let runtime_a = PeerRuntime::bind(
        loopback_ephemeral(),
        space.founder_key,
        store_a,
        kernel_a.clone(),
    )
    .expect("bind runtime A");

    let invite = InviteSecret::generate();
    runtime_a.set_active_invite(Some(invite.clone()));

    // 2. Create Joiner B and start PeerRuntime B on 127.0.0.1:0.
    let b_key = KeyPair::generate().expect("generate joiner key");
    let b_key_id = b_key.key_id();
    let b_pub = b_key.public_key().clone();
    let store_b = MeshStore::asking(b_key_id.clone(), space.pin.clone(), None);

    let join_req = JoinRequest::create(
        &space.pin,
        "bravo".into(),
        &b_key,
        Some(PeerAddress("127.0.0.1:0".into())),
        now_ms + 100,
        Some(&invite),
    )
    .expect("create join request");

    let runtime_b = PeerRuntime::bind(loopback_ephemeral(), b_key, store_b, kernel_b.clone())
        .expect("bind runtime B");

    // 3. B dials A over real TCP with its ML-DSA-65 JoinRequest + invite MAC.
    let knock_outcome = runtime_b
        .dial_peer(runtime_a.local_addr(), Some(join_req.clone()))
        .await
        .expect("knock dial");
    assert_eq!(knock_outcome, DialOutcome::KnockAccepted);

    let pending = runtime_a.pending_knocks();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, join_req.request_id);
    assert_eq!(pending[0].machine_key_id, b_key_id);

    let knocks_snapshot = kernel_a.store().knocks.snapshot();
    assert_eq!(knocks_snapshot.rows.len(), 1);
    assert_eq!(knocks_snapshot.rows[0].requested_name, "bravo");
    assert_eq!(knocks_snapshot.rows[0].evidence_kind, "invite");

    // 4. A signs roster #2 admitting B.
    let mut body2 = space.genesis.body.clone();
    body2.number = 2;
    body2.prev_hash = Some(space.genesis.hash.clone());
    body2.signed_at_ms = now_ms + 200;
    body2.members.push(MemberEntry {
        key_id: b_key_id.clone(),
        public_key: b_pub,
        name: "bravo".into(),
        duties: vec![Duty::Keeper],
        tags: Vec::new(),
        evidence: AdmissionEvidence::Invite,
        admitted_at_ms: now_ms + 200,
    });
    let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("sign roster 2");
    runtime_a
        .apply_local_roster(roster2.clone())
        .expect("apply roster 2 on A");

    // 5. B dials A again -> A sends signed ProofChain -> B adopts it -> BOTH promote to Joined (address_proven = true).
    let join_outcome = runtime_b
        .dial_peer(runtime_a.local_addr(), None)
        .await
        .expect("join dial");
    assert_eq!(join_outcome, DialOutcome::Joined);

    assert_eq!(runtime_a.link_state(&b_key_id), Some(LinkState::Joined));
    assert_eq!(runtime_b.link_state(&a_key_id), Some(LinkState::Joined));

    let members_b = runtime_b.store_snapshot_members();
    assert!(members_b.contains(&a_key_id));
    assert!(members_b.contains(&b_key_id));

    let links_a = kernel_a.store().links.snapshot();
    assert_eq!(links_a.rows.len(), 1);
    assert_eq!(links_a.rows[0].state, "joined");
    assert!(links_a.rows[0].address_proven);

    let links_b = kernel_b.store().links.snapshot();
    assert_eq!(links_b.rows.len(), 1);
    assert_eq!(links_b.rows[0].state, "joined");
    assert!(links_b.rows[0].address_proven);

    // These short-lived authenticated requests use the same peers and TCP
    // listener as the sync connection. None may replace its proven address.
    let addr = runtime_a.local_addr();
    let (rename, reclaim, transfer) = tokio::join!(
        runtime_b.send_rename_request(addr, "bravo-new".into()),
        runtime_b.request_operator_reclaim(addr, &a_key_id),
        runtime_b.send_operator_transfer(addr, &a_key_id, String::new().into(), None),
    );
    // This standalone runtime has no governance handlers. Every request must
    // receive a refusal rather than EOF, even when the requests overlap.
    assert!(!rename.expect("rename reply").accepted);
    assert!(!reclaim.expect("reclaim reply").accepted);
    assert!(!transfer.expect("transfer reply").accepted);
    assert_eq!(kernel_a.store().links.snapshot().rows, links_a.rows);
    assert_eq!(kernel_b.store().links.snapshot().rows, links_b.rows);

    // 6. A signs roster #3 removing B -> A immediately drops B's connection and deletes B's link -> B's dial is Refused.
    let mut body3 = roster2.body.clone();
    body3.number = 3;
    body3.prev_hash = Some(roster2.hash.clone());
    body3.signed_at_ms = now_ms + 300;
    body3.members.retain(|m| m.key_id != b_key_id);
    body3.removed_keys.push(b_key_id.clone());
    let roster3 = SignedRoster::sign(body3, &space.operator_key, None).expect("sign roster 3");
    runtime_a
        .apply_local_roster(roster3)
        .expect("apply roster 3 on A");

    assert_eq!(runtime_a.link_state(&b_key_id), None);
    assert!(kernel_a.store().links.snapshot().rows.is_empty());
    assert!(
        runtime_b
            .request_operator_reclaim(addr, &a_key_id)
            .await
            .is_err()
    );

    let refused_outcome = runtime_b
        .dial_peer(runtime_a.local_addr(), None)
        .await
        .expect("dial after removal");
    assert_eq!(refused_outcome, DialOutcome::Refused);
    assert_eq!(runtime_b.link_state(&a_key_id), Some(LinkState::Refused));

    runtime_b.shutdown().await;
    runtime_a.shutdown().await;
}

#[tokio::test]
async fn nineteen_member_proof_crosses_the_knock_and_live_link() {
    use koi::certmesh::transport::{MAX_FRAME_BYTES, WireFrame};
    use tokio::time::{Duration, sleep, timeout};

    let kernel = Kernel::new();
    let now = kernel.now_ms();
    let space = found_test_space(now);
    let founder =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true).unwrap();
    let keeper =
        PeerRuntime::bind(loopback_ephemeral(), space.founder_key, founder, kernel).unwrap();
    let joiner = KeyPair::generate().unwrap();
    let asking = MeshStore::asking(joiner.key_id(), space.pin, None);
    let mut body = space.genesis.body.clone();
    body.number = 2;
    body.prev_hash = Some(space.genesis.hash);
    body.signed_at_ms += 1;
    let mut add = |key: &KeyPair, name| {
        body.members.push(MemberEntry {
            key_id: key.key_id(),
            public_key: key.public_key().clone(),
            name,
            duties: vec![],
            tags: Vec::new(),
            evidence: AdmissionEvidence::Invite,
            admitted_at_ms: now,
        });
    };
    add(&joiner, "bravo".into());
    for i in 0..17 {
        add(&KeyPair::generate().unwrap(), format!("machine-{i}"));
    }
    let roster = SignedRoster::sign(body, &space.operator_key, None).unwrap();
    keeper.apply_local_roster(roster.clone()).unwrap();
    let proof = WireFrame::KnockRoster {
        chain: keeper.proof_chain(),
        stamp: None,
    };
    assert!(serde_json::to_vec(&proof).unwrap().len() > MAX_FRAME_BYTES);
    let peer = PeerRuntime::bind(loopback_ephemeral(), joiner, asking, Kernel::new()).unwrap();
    assert_eq!(
        peer.dial_peer(keeper.local_addr(), None).await.unwrap(),
        DialOutcome::Joined
    );
    assert_eq!(peer.store_snapshot_members().len(), 19);

    let mut next = roster.body;
    next.number += 1;
    next.signed_at_ms += 1;
    next.prev_hash = Some(roster.hash);
    next.members[2].name = "renamed".into();
    let update = SignedRoster::sign(next, &space.operator_key, None).unwrap();
    keeper.apply_local_roster(update.clone()).unwrap();
    timeout(Duration::from_secs(5), async {
        while peer.proof_chain().last().unwrap().hash != update.hash {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the joined peer received the updated proof");
    peer.shutdown().await;
    keeper.shutdown().await;
}

#[test]
fn root_step_proof_verifies_pinned_chain_and_rejects_forgery_and_over_bound() {
    let now_ms = 1_700_000_000_000;
    let space = found_test_space(now_ms);

    let member2 = KeyPair::generate().expect("member 2");
    let mut body2 = space.genesis.body.clone();
    body2.number = 2;
    body2.prev_hash = Some(space.genesis.hash.clone());
    body2.signed_at_ms = now_ms + 500;
    body2.members.push(MemberEntry {
        key_id: member2.key_id(),
        public_key: member2.public_key().clone(),
        name: "bravo".into(),
        duties: vec![],
        tags: Vec::new(),
        evidence: AdmissionEvidence::Invite,
        admitted_at_ms: now_ms + 500,
    });
    let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("sign roster 2");

    let web_root_pem = space.bundle.root_cert_pem.as_str();
    let web_root_sha256 = sha256_hex(web_root_pem.as_bytes());

    let valid_stage = RootStepStage {
        space_pin: space.pin.clone(),
        proof_chain: vec![space.genesis.clone(), roster2.clone()],
        web_root_pem: web_root_pem.into(),
        suffix_ca_pem: Some(space.bundle.suffix_ca_cert_pem.clone()),
        web_root_sha256: web_root_sha256.clone(),
        distrusted_certs_sha256: vec!["aa".repeat(32), "bb".repeat(32)],
    };

    let verified = verify_root_step_stage(&space.pin, &valid_stage, 4)
        .expect("valid pinned proof chain passes");
    assert_eq!(verified.space_name, "homelab");
    assert_eq!(verified.suffix, "home.internal");
    assert_eq!(verified.epoch, 0);
    assert_eq!(verified.number, 2);
    assert_eq!(verified.web_root_sha256, web_root_sha256);

    let mut wrong_intermediate = valid_stage.clone();
    wrong_intermediate.suffix_ca_pem = Some(
        koi::certmesh::web::WebRootBundle::generate("homelab", "else.internal")
            .unwrap()
            .suffix_ca_cert_pem
            .clone(),
    );
    assert_eq!(
        verify_root_step_stage(&space.pin, &wrong_intermediate, 4),
        Err(RootStepError::InvalidWebCa)
    );

    // Wrong admin-recorded pin must be rejected.
    let wrong_pin = SpacePin("ff".repeat(32));
    assert_eq!(
        verify_root_step_stage(&wrong_pin, &valid_stage, 4),
        Err(RootStepError::PinMismatch)
    );

    // Forged proof chain (different signer / tampered roster) must be rejected.
    let rogue_space = found_test_space(now_ms + 1);
    let forged_stage = RootStepStage {
        space_pin: space.pin.clone(),
        proof_chain: vec![rogue_space.genesis],
        web_root_pem: web_root_pem.into(),
        suffix_ca_pem: Some(space.bundle.suffix_ca_cert_pem.clone()),
        web_root_sha256: web_root_sha256.clone(),
        distrusted_certs_sha256: vec![],
    };
    assert!(matches!(
        verify_root_step_stage(&space.pin, &forged_stage, 4),
        Err(RootStepError::ProofInvalid(_))
    ));

    let replacement =
        koi::certmesh::web::WebRootBundle::generate("homelab", "home.internal").unwrap();
    let mut swapped = valid_stage.clone();
    swapped.web_root_pem = replacement.root_cert_pem.clone();
    swapped.web_root_sha256 = sha256_hex(swapped.web_root_pem.as_bytes());
    assert!(matches!(
        verify_root_step_stage(&space.pin, &swapped, 4),
        Err(RootStepError::WebRootHashMismatch { .. })
    ));

    // Tampered web_root_pem must be rejected.
    let mut tampered_pem_stage = valid_stage.clone();
    tampered_pem_stage.web_root_pem =
        "-----BEGIN CERTIFICATE-----\nTAMPERED\n-----END CERTIFICATE-----\n".into();
    assert!(matches!(
        verify_root_step_stage(&space.pin, &tampered_pem_stage, 4),
        Err(RootStepError::WebRootHashMismatch { .. })
    ));

    // Distrust list exceeding max_distrust must be refused rather than silently trimmed.
    assert_eq!(
        verify_root_step_stage(&space.pin, &valid_stage, 1),
        Err(RootStepError::DistrustBoundExceeded {
            actual: 2,
            max_distrust: 1,
        })
    );
}

#[test]
fn progressive_install_plan_enforces_adr049_rules() {
    let probes = [
        HostProbe {
            os: TargetOs::Linux,
            distro_id: "debian".into(),
            distro_id_like: String::new(),
            pretty_name: "Debian 13".into(),
            init_system: LinuxInitSystem::Systemd,
            is_ostree_booted: false,
            usr_is_readonly: false,
            usr_local_writable: true,
            opt_writable: true,
            selinux_enforcing: false,
            firewall: LinuxFirewall::None,
            ca_store: LinuxCaStore::Debian,
            has_systemd_resolved: true,
        },
        HostProbe {
            os: TargetOs::Linux,
            distro_id: "bluefin".into(),
            distro_id_like: "fedora".into(),
            pretty_name: "Bluefin 44".into(),
            init_system: LinuxInitSystem::Systemd,
            is_ostree_booted: true,
            usr_is_readonly: true,
            usr_local_writable: true,
            opt_writable: true,
            selinux_enforcing: true,
            firewall: LinuxFirewall::Firewalld,
            ca_store: LinuxCaStore::Rhel,
            has_systemd_resolved: true,
        },
        HostProbe {
            os: TargetOs::Linux,
            distro_id: "alpine".into(),
            distro_id_like: String::new(),
            pretty_name: "Alpine Linux v3.24".into(),
            init_system: LinuxInitSystem::OpenRc,
            is_ostree_booted: false,
            usr_is_readonly: false,
            usr_local_writable: true,
            opt_writable: true,
            selinux_enforcing: false,
            firewall: LinuxFirewall::None,
            ca_store: LinuxCaStore::Debian,
            has_systemd_resolved: false,
        },
        HostProbe {
            os: TargetOs::FreeBsd,
            distro_id: "freebsd".into(),
            distro_id_like: String::new(),
            pretty_name: "FreeBSD 15.2-RELEASE".into(),
            init_system: LinuxInitSystem::Other,
            is_ostree_booted: false,
            usr_is_readonly: false,
            usr_local_writable: true,
            opt_writable: false,
            selinux_enforcing: false,
            firewall: LinuxFirewall::None,
            ca_store: LinuxCaStore::None,
            has_systemd_resolved: false,
        },
        HostProbe {
            os: TargetOs::Windows,
            distro_id: "windows".into(),
            distro_id_like: String::new(),
            pretty_name: "Windows".into(),
            init_system: LinuxInitSystem::Other,
            is_ostree_booted: false,
            usr_is_readonly: false,
            usr_local_writable: false,
            opt_writable: false,
            selinux_enforcing: false,
            firewall: LinuxFirewall::None,
            ca_store: LinuxCaStore::None,
            has_systemd_resolved: false,
        },
    ];

    for probe in probes {
        let adapter = select_adapter(&probe);
        let user_plan = adapter.plan_install(InstallScope::User, false);
        assert!(!user_plan.certmesh_enabled);
        assert!(!user_plan.requires_elevation);
        assert!(user_plan.unit_or_task_preview.contains("serve "));
        assert!(
            user_plan.unit_or_task_preview.contains("--no-certmesh"),
            "ADR-049 user-mode plan for {} must explicitly disable Certmesh",
            adapter.id()
        );
        assert!(
            !user_plan.unit_or_task_preview.contains("--peer-bind"),
            "ADR-049 user-mode plan for {} must not configure a Certmesh peer listener",
            adapter.id()
        );

        let machine_plan = adapter.plan_install(InstallScope::Machine, true);
        assert!(machine_plan.certmesh_enabled);
        assert!(machine_plan.requires_elevation);
        assert!(machine_plan.unit_or_task_preview.contains("serve "));
        assert!(
            machine_plan
                .unit_or_task_preview
                .contains("--onboarding relaxed")
        );
        if probe.init_system == LinuxInitSystem::OpenRc {
            assert_eq!(adapter.id(), "linux-openrc");
            assert!(
                machine_plan
                    .unit_or_task_preview
                    .starts_with("#!/sbin/openrc-run")
            );
        }
    }
}

#[tokio::test]
async fn invite_first_flight_is_tls_with_peer_alpn_and_no_offer() {
    use koi::certmesh::transport::IncomingInviteOffer;
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind(loopback_ephemeral())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let sending = tokio::spawn(PeerRuntime::send_invite_offer(
        addr,
        IncomingInviteOffer {
            join_string: "private-fixture".to_owned().into(),
            space_name: "space".into(),
            suffix: "internal".into(),
            keeper_name: "keeper".into(),
        },
    ));
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut head = [0; 5];
    socket.read_exact(&mut head).await.unwrap();
    assert_eq!(&head[..2], &[22, 3], "expected a TLS handshake record");
    let mut first = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
    socket.read_exact(&mut first).await.unwrap();
    assert!(first.windows(10).any(|part| part == b"koi-peer/2"));
    assert!(!first.windows(15).any(|part| part == b"private-fixture"));
    drop(socket);
    assert!(sending.await.unwrap().is_err());
}

#[test]
fn root_step_rejects_unpinned_malformed_leaf_and_wrong_suffix_even_if_signed() {
    let leaf = rcgen::generate_simple_self_signed(vec!["host.home.internal".into()])
        .unwrap()
        .cert
        .pem();
    for pem in [None, Some("not a certificate"), Some(&leaf)] {
        let space = test_space_with_root(100, |_| pem.map(|s| sha256_hex(s.as_bytes())));
        let web_root_pem = pem.unwrap_or(&space.bundle.root_cert_pem).to_owned();
        let stage = RootStepStage {
            space_pin: space.pin.clone(),
            proof_chain: vec![space.genesis],
            web_root_sha256: sha256_hex(web_root_pem.as_bytes()),
            web_root_pem,
            suffix_ca_pem: None,
            distrusted_certs_sha256: vec![],
        };
        let result = verify_root_step_stage(&space.pin, &stage, 0);
        if pem.is_none() {
            assert!(matches!(
                result,
                Err(RootStepError::WebRootHashMismatch { .. })
            ))
        } else {
            assert_eq!(result, Err(RootStepError::InvalidWebCa))
        }
    }
}

#[test]
fn ordinary_operator_cannot_replace_the_signed_ca_digest() {
    let space = found_test_space(100);
    let mut next = space.genesis.body.clone();
    next.number += 1;
    next.prev_hash = Some(space.genesis.hash.clone());
    next.web_root_sha256 = Some("cd".repeat(32));
    let signed = SignedRoster::sign(next, &space.operator_key, None).unwrap();
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis, false).unwrap();
    assert!(store.apply_roster(signed).is_err());
}
