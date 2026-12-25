use super::*;

pub(super) async fn lifecycle(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden(
            "lifecycle requires a local registration endpoint".into(),
        ));
    }
    let instance_id = state.kernel.instance_id().to_owned();
    let mut shutdown = state.shutdown;
    let ready = (!*shutdown.borrow()).then(|| DaemonLifecycle::Ready {
        instance_id: instance_id.clone(),
    });
    let stopping = futures_util::stream::once(async move {
        let _ = shutdown.wait_for(|v| *v).await;
        DaemonLifecycle::Stopping { instance_id }
    });
    let events = futures_util::stream::iter(ready)
        .chain(stopping)
        .map(|event| Event::default().event("lifecycle").json_data(event));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

pub(super) async fn watch(
    State(state): State<HttpState>,
    Json(req): Json<QueryRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let stream = state.kernel.watch(&state.default_caller, &req)?;
    let mut shutdown = state.shutdown.clone();
    let sse = stream
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|res| {
            let event = match res {
                Ok(answer) => {
                    let data = serde_json::to_string(&answer).unwrap_or_else(|_| "{}".into());
                    Event::default().event("answer").data(data)
                }
                Err(err) => {
                    let data =
                        json!({ "error": err.to_string(), "code": "internal_error" }).to_string();
                    Event::default().event("error").data(data)
                }
            };
            Ok(event)
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}

/// Single multiplexed SSE stream for the Night-Garden UI & Pond view.
///
/// Using one SSE connection per browser tab prevents HTTP/1.1's 6-connection-per-origin
/// browser cap from starving images, `/v1/status`, and interactive button requests.
pub(super) async fn watch_ui(
    State(state): State<HttpState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let sources: &[Source] = if state.default_caller.role == Role::PondReadOnly {
        &[Source::Services, Source::Endpoints, Source::MdnsRecords]
    } else {
        &[
            Source::Services,
            Source::Endpoints,
            Source::Offers,
            Source::MdnsRecords,
            Source::Machines,
            Source::Links,
            Source::Knocks,
            Source::Attention,
            Source::DnsRecords,
            Source::UdpBindings,
        ]
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(64);
    for &source in sources {
        let req = QueryRequest {
            source,
            output: QueryOutput::Rows,
            query: Default::default(),
        };
        let Ok(stream) = state.kernel.watch(&state.default_caller, &req) else {
            continue;
        };
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        tokio::spawn(async move {
            let mut stream = std::pin::pin!(stream);
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    item = stream.next() => {
                        let Some(res) = item else { break; };
                        let Ok(answer) = res else { continue; };
                        let payload = json!({
                            "source": source.as_str(),
                            "answer": answer,
                        })
                        .to_string();
                        if tx.send(Event::default().event("table").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Stream live `https_info` changes (TLS activation, machine-wide Web Root CA install,
    // split-DNS readiness, and network posture) directly to the Night-Garden UI.
    let role = state.default_caller.role;
    if let Some(https_pond) = state.providers.https_pond.clone() {
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        let mut info_rx = https_pond.subscribe_info();
        tokio::spawn(async move {
            let initial = project_info(role, &info_rx.borrow_and_update());
            if let Ok(payload) = serde_json::to_string(&initial)
                && tx
                    .send(Event::default().event("https_info").data(payload))
                    .await
                    .is_err()
            {
                return;
            }
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    changed = info_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let snap = project_info(role, &info_rx.borrow_and_update());
                        let Ok(payload) = serde_json::to_string(&snap) else { continue; };
                        if tx.send(Event::default().event("https_info").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Stream recent + live operational activity events on the same multiplexed connection.
    if role == Role::Operator {
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        let kernel = Arc::clone(&state.kernel);
        tokio::spawn(async move {
            let initial = kernel.recent_activity();
            let init_payload = json!({ "events": initial }).to_string();
            if tx
                .send(Event::default().event("activity").data(init_payload))
                .await
                .is_err()
            {
                return;
            }
            let mut stream = kernel.subscribe_activity();
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    item = stream.next() => {
                        let Some(ev) = item else { break; };
                        let Ok(payload) = serde_json::to_string(&ev) else { continue; };
                        if tx.send(Event::default().event("activity").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    drop(tx);

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let ev = rx.recv().await?;
        Some((Ok(ev), rx))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub(super) async fn activity(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let stream = state.kernel.subscribe_activity();
    let mut shutdown = state.shutdown.clone();
    let sse = stream
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok::<_, Infallible>(Event::default().event("activity").data(data))
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}

pub(super) async fn listen_udp(
    State(state): State<HttpState>,
    Json(req): Json<UdpListenRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden("caller lacks UDP receive grant".into()));
    }
    let hub =
        state.providers.udp.as_ref().ok_or_else(|| {
            ApiError::Unavailable("UDP hub is not enabled on this listener".into())
        })?;

    let ip: IpAddr = req
        .bind_addr
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid bind_addr `{}`", req.bind_addr)))?;
    let from_filter = match req.from.as_deref() {
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| ApiError::BadRequest(format!("invalid from IP `{raw}`")))?,
        ),
        None => None,
    };

    let sub = hub
        .listen(SocketAddr::new(ip, req.port), from_filter)
        .await?;
    let mut shutdown = state.shutdown.clone();
    let sse = sub
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok(Event::default().event("datagram").data(data))
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}
