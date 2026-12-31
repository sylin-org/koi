use super::*;

fn revoked(state: &HttpState) -> impl Future<Output = ()> + Send + 'static + use<> {
    let kernel = state.kernel.clone();
    let caller = state.default_caller.clone();
    async move { kernel.workload_tokens.revoked(&kernel, &caller).await }
}

pub(super) async fn lifecycle(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    if !matches!(state.default_caller.role(), Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden(
            "lifecycle requires a local registration endpoint".into(),
        ));
    }
    let cancel = revoked(&state);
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
        .take_until(cancel)
        .map(|event| Event::default().event("lifecycle").json_data(event));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

fn stream_error(error: impl std::fmt::Display) -> Event {
    Event::default()
        .event("error")
        .data(json!({"error":error.to_string(),"code":"internal_error"}).to_string())
}

fn keyed_event(answer: crate::kernel::query::KeyedAnswer) -> Event {
    use linqr::ir::{Delta, Scalar};
    use linqr_stream::KeyedChange;
    let item = |(key, row): linqr_wire::KeyedRow| {
        let [Scalar::Str(id)] = key.as_slice() else {
            unreachable!("all fact keys are strings")
        };
        json!({"key":id,"row":row})
    };
    let (event, value): (_, Vec<_>) = match answer.value {
        KeyedChange::Baseline(rows) => ("baseline", rows.into_iter().map(item).collect()),
        KeyedChange::Batch(batch) => (
            "delta",
            batch
                .into_iter()
                .map(|change| match change {
                    Delta::Entered(row) => json!({"entered":item(row)}),
                    Delta::Exited(row) => json!({"exited":item(row)}),
                    Delta::Modified { before, after } => {
                        json!({"modified":{"before":item(before),"after":item(after)}})
                    }
                })
                .collect(),
        ),
    };
    Event::default().event(event).data(
        json!({"revision":answer.revision,"coverage":answer.coverage,"value":value}).to_string(),
    )
}

pub(super) async fn watch(
    State(state): State<HttpState>,
    axum::extract::RawQuery(mode): axum::extract::RawQuery,
    Json(req): Json<QueryRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let cancel = revoked(&state);
    let stream = match mode.as_deref() {
        Some("delta=true") => {
            if req.output != QueryOutput::Rows {
                return Err(ApiError::BadRequest("delta watches require rows".into()));
            }
            state
                .kernel
                .watch_keyed(&state.default_caller, &req)?
                .map(|res| res.map(keyed_event).unwrap_or_else(stream_error))
                .boxed()
        }
        None | Some("" | "delta=false") => state
            .kernel
            .watch(&state.default_caller, &req)?
            .map(|res| match res {
                Ok(answer) => Event::default()
                    .event("answer")
                    .json_data(answer)
                    .unwrap_or_else(stream_error),
                Err(e) => stream_error(e),
            })
            .boxed(),
        _ => {
            return Err(ApiError::BadRequest(
                "expected delta=true or delta=false".into(),
            ));
        }
    };
    let mut shutdown = state.shutdown;
    Ok(Sse::new(
        stream
            .take_until(cancel)
            .take_until(async move {
                let _ = shutdown.wait_for(|v| *v).await;
            })
            .map(Ok),
    )
    .keep_alive(KeepAlive::default()))
}

/// Single multiplexed SSE stream for the Night-Garden UI & Pond view.
///
/// Using one SSE connection per browser tab prevents HTTP/1.1's 6-connection-per-origin
/// browser cap from starving images, `/v1/status`, and interactive button requests.
pub(super) async fn watch_ui(
    State(state): State<HttpState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let cancel = revoked(&state);
    let sources: &[Source] = if state.default_caller.role() == Role::PondReadOnly {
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

    // The HTTP response polls every input directly. Disconnect drops all subscriptions.
    let mut events = futures_util::stream::SelectAll::new();
    for &source in sources {
        if let Ok(stream) = state.kernel.watch_ui(&state.default_caller, source) {
            events.push(
                stream
                    .map(|answer| match answer {
                        Ok(data) => Event::default().event("table").data(data.as_ref()),
                        Err(e) => stream_error(e),
                    })
                    .boxed(),
            );
        }
    }
    let role = state.default_caller.role();
    if let Some(https) = state.providers.https_pond {
        let mut rx = https.subscribe_info();
        rx.mark_changed();
        events.push(
            futures_util::stream::unfold(rx, move |mut rx| async move {
                rx.changed().await.ok()?;
                let info = project_info(role, &rx.borrow_and_update());
                let event = Event::default()
                    .event("https_info")
                    .json_data(info)
                    .unwrap_or_else(stream_error);
                Some((event, rx))
            })
            .boxed(),
        );
    }
    if role == Role::Operator {
        let live = state.kernel.subscribe_activity();
        let initial = Event::default()
            .event("activity")
            .json_data(json!({"events":state.kernel.recent_activity()}))
            .unwrap_or_else(stream_error);
        events.push(
            futures_util::stream::iter([initial])
                .chain(live.map(|ev| {
                    Event::default()
                        .event("activity")
                        .json_data(ev)
                        .unwrap_or_else(stream_error)
                }))
                .boxed(),
        );
    }
    let mut shutdown = state.shutdown;
    let stream = events
        .take_until(cancel)
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(Ok);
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
    if !matches!(state.default_caller.role(), Role::Operator | Role::Workload) {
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
        .take_until(revoked(&state))
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok(Event::default().event("datagram").data(data))
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}
