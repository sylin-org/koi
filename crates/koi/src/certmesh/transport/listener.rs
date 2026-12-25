use super::*;

impl PeerRuntime {
    /// Binds a TCP listener immediately and starts the bounded-door accept loop.
    pub fn bind(
        addr: SocketAddr,
        machine_key: KeyPair,
        store: MeshStore,
        kernel: Arc<Kernel>,
    ) -> std::io::Result<Arc<Self>> {
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;

        let mut links = LinkTable::new(machine_key.key_id(), WaitPolicy::default());
        links.sync_roster(&store.active_member_keys());
        let state = Arc::new(Mutex::new(PeerState::detached(machine_key, store, links)));
        let runtime = Self::prepare(local_addr, state, kernel);
        runtime.listen(listener);
        Ok(runtime)
    }
    pub(in crate::certmesh) fn listen(self: &Arc<Self>, listener: TcpListener) {
        self.publish_kernel_tables(&crate::kernel::sync::lock_authority(
            &self.state,
            "node state",
        ));
        self.start_stamping();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let weak_rt = Arc::downgrade(self);
        let accept_handle = tokio::spawn(accept_loop(listener, weak_rt, shutdown_rx));
        *self
            .listener_handle
            .lock()
            .expect("listener handle lock poisoned") = Some(accept_handle);
    }
    /// Hands an externally accepted TCP connection directly into the Door
    /// semaphore while preserving the true remote `peer_addr`.
    pub fn accept_stream(self: &Arc<Self>, stream: TcpStream, peer_addr: SocketAddr) {
        let Ok(permit) = Arc::clone(&self.door_semaphore).try_acquire_owned() else {
            self.kernel.metrics().inc_peer_handshake_rejected();
            tracing::debug!(%peer_addr, "certmesh door full; dropping incoming connection");
            return;
        };
        let rt = Arc::clone(self);
        let handle = tokio::spawn(async move {
            rt.handle_incoming(stream, peer_addr, permit).await;
        });
        let mut handles = self
            .link_handles
            .lock()
            .expect("link handles lock poisoned");
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }
    /// Signals listener and all live link tasks to exit cleanly.
    pub async fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        {
            let mut guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
            let peers: Vec<MachineKeyId> = guard.active_conns.keys().cloned().collect();
            for peer in peers {
                close_peer_conn_locked(&mut guard, &peer);
            }
        }

        let listener_handle = self
            .listener_handle
            .lock()
            .expect("listener handle lock poisoned")
            .take();
        if let Some(handle) = listener_handle {
            let _ = handle.await;
        }

        let handles = {
            let mut guard = self
                .link_handles
                .lock()
                .expect("link handles lock poisoned");
            std::mem::take(&mut *guard)
        };
        // A closing peer may no longer drain TLS, including a proof already
        // being flushed. Bound the whole drain, not each socket in sequence.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        for mut handle in handles {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}
async fn accept_loop(
    listener: TcpListener,
    weak_rt: Weak<PeerRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Some(rt) = weak_rt.upgrade() else {
            break;
        };

        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "certmesh tcp accept error");
                accept_backoff().await;
                continue;
            }
        };

        let _ = stream.set_nodelay(true);
        rt.accept_stream(stream, peer_addr);
    }
}
