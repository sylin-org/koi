use super::*;

// Disable automatic redial to force exactly A <-> B <-> C.
async fn isolated(name: &str, dir: Option<Arc<StateDir>>) -> Arc<CertmeshNode> {
    let socket = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let node = CertmeshNode::prepare(
        socket.local_addr().unwrap(),
        name.to_owned(),
        Kernel::new(),
        dir,
    )
    .unwrap();
    node.runtime.listen(socket);
    node
}

#[tokio::test]
async fn adopted_proofs_are_durable_before_relay_without_an_api_read() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let keeper = isolated("keeper", None).await;
    let relay = isolated("relay", Some(dir.clone())).await;
    let client = isolated("client", None).await;
    keeper
        .found_space(FoundSpaceRequest {
            name: "test".into(),
            suffix: "test.internal".into(),
            machine_name: None,
            mode: RosterMode::Automatic,
            recovery_words: None,
        })
        .unwrap();
    let invite = keeper.open_invite(Vec::new()).unwrap();
    let mut request_ids = Vec::new();
    for node in [&relay, &client] {
        let join = node
            .join_and_knock(JoinSpaceRequest {
                join_string: invite.join_string.clone(),
                machine_name: None,
                address_hint: None,
            })
            .await
            .unwrap();
        request_ids.push(join.request.request_id);
    }
    let proof = keeper
        .admit_batch(AdmitBatchRequest { request_ids })
        .unwrap()
        .proof_chain;
    let saved = || {
        dir.read_versioned::<CertmeshNodeJournal>(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA)
            .unwrap()
            .unwrap()
            .1
            .proof_chain
            .last()
            .unwrap()
            .body
            .number
    };
    assert_eq!(
        relay.sync_with_peer(keeper.peer_addr()).await.unwrap(),
        DialOutcome::Joined
    );
    assert_eq!(saved(), 2);
    client.apply_proof_chain(&proof).unwrap();
    assert_eq!(
        client.sync_with_peer(relay.peer_addr()).await.unwrap(),
        DialOutcome::Joined
    );
    let rename = |name: &str| {
        keeper
            .rename_member(RenameMemberRequest {
                machine_key_id: client.local_key_id().0,
                new_name: name.to_owned(),
            })
            .unwrap()
    };
    rename("client-renamed");
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.local_name() != "client-renamed" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(saved(), 3);
    assert_ne!(
        client.link_state(&keeper.local_key_id()),
        Some(LinkState::Joined)
    );
    // A failed journal transaction cannot advance the live store or fan out.
    keeper.shutdown().await;
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::rename(&path, dir.path("previous")).unwrap();
    std::fs::create_dir(&path).unwrap();
    rename("another-name");
    let update = keeper.runtime.proof_chain();
    assert!(relay.apply_proof_chain(&update).is_err());
    assert_eq!(relay.runtime.proof_chain().last().unwrap().body.number, 3);
    assert_eq!(client.local_name(), "client-renamed");
    std::fs::remove_dir(&path).unwrap();
    assert!(relay.apply_proof_chain(&update).is_err());
    assert_eq!(relay.runtime.proof_chain().last().unwrap().body.number, 3);
    std::fs::rename(dir.path("previous"), &path).unwrap();
    relay.apply_proof_chain(&update).unwrap();
    assert_eq!(saved(), 4);
    client.shutdown().await;
    relay.shutdown().await;
}
