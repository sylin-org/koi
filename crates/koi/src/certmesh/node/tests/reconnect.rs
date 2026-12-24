use super::*;

#[tokio::test]
async fn one_door_and_one_pending_queue_across_ceremonies() {
    let keeper = start(Kernel::new(), "keeper", None);
    let member = start(Kernel::new(), "client", None);
    let door = keeper.current_runtime();
    let client = member.current_runtime();
    keeper.found_space(create()).unwrap();
    assert!(Arc::ptr_eq(&door, &keeper.current_runtime()));
    let invite = keeper.open_invite(Vec::new()).unwrap();
    let join = member
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&client, &member.current_runtime()));
    let id = join.request.request_id;
    assert!(
        keeper
            .state
            .lock()
            .unwrap()
            .pending_knocks
            .contains_key(&id)
    );
    assert_eq!(
        keeper.kernel.store().knocks.snapshot().rows[0].request_id,
        id
    );
    keeper
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![id],
        })
        .unwrap();
    assert!(door.pending_knocks().is_empty());
    assert!(keeper.kernel.store().knocks.snapshot().rows.is_empty());
    assert_eq!(door.store_snapshot_members().len(), 2);
    member.shutdown().await;
    keeper.shutdown().await;
}

#[tokio::test]
async fn refused_dial_is_retried_without_polling_and_obeys_backoff() {
    let node = start(Kernel::new(), "keeper", None);
    node.found_space(create()).unwrap();
    let (key, id) = knock(&node, "remote");
    let listener = TcpListener::bind(loopback_ephemeral()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let responder = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    node.state
        .lock()
        .unwrap()
        .peer_addrs
        .insert(key.0.clone(), addr.to_string());
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    tokio::time::pause();
    let wait = || node.state.lock().unwrap().links.get(&key).unwrap().wait;
    for expected in [2, 4] {
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        let until = std::time::Instant::now() + Duration::from_secs(3);
        while wait().as_secs() < expected && std::time::Instant::now() < until {
            tokio::task::yield_now().await;
        }
        assert_eq!(wait(), Duration::from_secs(expected));
        node.nudge_peer_sync();
        for _ in 0..12 {
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        assert_eq!(wait(), Duration::from_secs(expected));
    }
    responder.abort();
    node.shutdown().await;
}
