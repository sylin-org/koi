//! Generation-bound HTTP/TCP readiness prober driven by `kernel.watch_probe_targets()`.
//!
//! Spawns exactly one cancellable task per active `(endpoint_id, generation)`
//! target. When an offer is withdrawn or replaced with a new generation, the old
//! task is immediately aborted so zero lingering probes run and stale results
//! cannot revive a superseded generation.

use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use futures_util::StreamExt;
use http_body_util::Empty;
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use koi_wire::{OfferRow, ReadinessReport};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;

pub const HEALTH_OBSERVER: &str = "koi.health";

#[derive(Clone, Copy, Debug)]
pub struct HealthConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub evidence_ttl: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            evidence_ttl: Duration::from_secs(15),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProbeKey {
    endpoint_id: String,
    generation: String,
    address: String,
    port: u16,
    mode: String,
    path: String,
}

impl From<&OfferRow> for ProbeKey {
    fn from(o: &OfferRow) -> Self {
        Self {
            endpoint_id: o.endpoint_id.clone(),
            generation: o.generation.clone(),
            address: o.address.clone(),
            port: o.port,
            mode: o.readiness_mode.clone(),
            path: o.readiness_path.clone(),
        }
    }
}

/// Handle to the running demand-driven readiness prober.
pub struct HealthProber {
    active_count: Arc<AtomicUsize>,
    shutdown: Option<watch::Sender<bool>>,
    join: tokio::task::JoinHandle<()>,
}

impl HealthProber {
    pub fn spawn(kernel: Arc<Kernel>, config: HealthConfig) -> Self {
        let active_count = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = watch::channel(false);
        let count_ref = Arc::clone(&active_count);

        let join = tokio::spawn(async move {
            let mut demand = kernel.watch_probe_targets();
            let mut tasks: BTreeMap<ProbeKey, tokio::task::JoinHandle<()>> = BTreeMap::new();

            loop {
                tokio::select! {
                    biased;
                    _ = rx.wait_for(|v| *v) => break,
                    maybe_targets = demand.next() => {
                        let Some(targets) = maybe_targets else { break; };
                        let desired: BTreeSet<ProbeKey> = targets.iter().map(ProbeKey::from).collect();

                        // Abort tasks for withdrawn or superseded targets.
                        let stale: Vec<ProbeKey> = tasks
                            .keys()
                            .filter(|k| !desired.contains(*k))
                            .cloned()
                            .collect();
                        for key in stale {
                            if let Some(handle) = tasks.remove(&key) {
                                handle.abort();
                            }
                        }

                        // Spawn tasks for newly demanded targets.
                        for key in desired {
                            if tasks.contains_key(&key) {
                                continue;
                            }
                            let k = Arc::clone(&kernel);
                            let task_key = key.clone();
                            let handle = tokio::spawn(async move {
                                run_probe_loop(k, task_key, config).await;
                            });
                            tasks.insert(key, handle);
                        }

                        count_ref.store(tasks.len(), Ordering::SeqCst);
                    }
                }
            }

            // Clean terminal teardown of every probe worker.
            for (_, handle) in tasks {
                handle.abort();
            }
            count_ref.store(0, Ordering::SeqCst);
        });

        Self {
            active_count,
            shutdown: Some(tx),
            join,
        }
    }

    pub fn active_probes(&self) -> usize {
        self.active_count.load(Ordering::SeqCst)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.join.await;
    }
}

async fn run_probe_loop(kernel: Arc<Kernel>, target: ProbeKey, config: HealthConfig) {
    let caller = CallerContext::local_operator();
    let mut ticker = tokio::time::interval(config.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        let (ok, detail) = execute_probe(&target, config.timeout).await;
        let _ = kernel.report_readiness(
            &caller,
            ReadinessReport {
                endpoint_id: target.endpoint_id.clone(),
                generation: target.generation.clone(),
                observer: HEALTH_OBSERVER.to_owned(),
                kind: target.mode.clone(),
                ok,
                detail,
                ttl_ms: config.evidence_ttl.as_millis() as u64,
            },
        );
    }
}

async fn execute_probe(target: &ProbeKey, timeout: Duration) -> (bool, String) {
    let addr = format!("{}:{}", target.address, target.port);
    match target.mode.as_str() {
        "tcp" => match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
            Ok(Ok(_)) => (true, format!("TCP connect to {addr} succeeded")),
            Ok(Err(e)) => (false, format!("TCP connect to {addr} failed: {e}")),
            Err(_) => (false, format!("TCP connect to {addr} timed out")),
        },
        "http" => {
            let path = if target.path.starts_with('/') {
                target.path.as_str()
            } else {
                "/"
            };
            match tokio::time::timeout(timeout, probe_http(&addr, path)).await {
                Ok(Ok(status)) => {
                    let ok = (200..400).contains(&status);
                    (ok, format!("HTTP GET {path} -> {status}"))
                }
                Ok(Err(e)) => (false, format!("HTTP GET {path} failed: {e}")),
                Err(_) => (false, format!("HTTP GET {path} timed out")),
            }
        }
        other => (false, format!("unsupported probe mode `{other}`")),
    }
}

async fn probe_http(addr: &str, path: &str) -> Result<u16, String> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", addr)
        .header("connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;

    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    conn_task.abort();
    Ok(status)
}
