//! Generation-bound HTTP/TCP readiness prober driven by `kernel.watch_probe_targets()`.
//!
//! A bounded set of one-shot probes serves the earliest deadlines first.
//! Withdrawal or generation change cancels the corresponding connection.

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
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

const MAX_PROBES: usize = 64;

pub use crate::kernel::grant::HEALTH_OBSERVER;

#[derive(Clone, Copy, Debug)]
pub struct HealthConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub evidence_ttl: Duration,
    /// A fresh failed observation must confirm the outage after this window.
    pub failure_grace: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            evidence_ttl: Duration::from_secs(15),
            failure_grace: Duration::from_secs(10),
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
        kernel.set_probe_grace(config.failure_grace);
        let active_count = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = watch::channel(false);
        let count_ref = Arc::clone(&active_count);

        let join = tokio::spawn(async move {
            let mut demand = kernel.watch_probe_targets();
            let mut tasks = JoinSet::new();
            let mut running: BTreeMap<ProbeKey, AbortHandle> = BTreeMap::new();
            let mut pending = BTreeSet::<(Instant, ProbeKey)>::new();
            loop {
                while tasks.len() < MAX_PROBES
                    && pending
                        .first()
                        .is_some_and(|(due, _)| *due <= Instant::now())
                {
                    let (_, key) = pending.pop_first().expect("due probe");
                    let task = tasks.spawn(run_probe(kernel.clone(), key.clone(), config));
                    running.insert(key, task);
                }
                count_ref.store(running.len(), Ordering::SeqCst);
                let next = pending.first().map(|(due, _)| *due);
                tokio::select! {
                    biased;
                    _ = rx.wait_for(|v| *v) => break,
                    done=tasks.join_next_with_id(), if !tasks.is_empty()=> {
                        match done {
                            Some(Ok((id,key))) if running.get(&key).is_some_and(|task|task.id()==id)=>{
                                running.remove(&key);
                                pending.insert((Instant::now()+config.interval,key));
                            }
                            Some(Err(err)) if err.is_panic()=>{
                                if let Some(key)=running.iter().find(|(_,handle)|handle.id()==err.id()).map(|(k,_)|k.clone()){
                                    running.remove(&key);
                                    pending.insert((Instant::now()+config.interval,key));
                                }
                                tracing::error!(error=%err,"health probe failed");
                            }
                            _=>{}
                        }
                    }
                    maybe_targets = demand.next() => {
                        let Some(targets) = maybe_targets else { break; };
                        let mut desired:BTreeSet<_>=targets.iter().map(ProbeKey::from).collect();
                        running.retain(|key,task|{
                            if desired.remove(key){true}else{task.abort();false}
                        });
                        pending.retain(|(_,key)|desired.remove(key));
                        let now=Instant::now();
                        pending.extend(desired.into_iter().map(|key|(now,key)));
                    }
                    _=tokio::time::sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() && tasks.len()<MAX_PROBES=>{}
                }
            }
            tasks.shutdown().await;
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

async fn run_probe(kernel: Arc<Kernel>, target: ProbeKey, config: HealthConfig) -> ProbeKey {
    let (ok, detail) = execute_probe(&target, config.timeout).await;
    let _ = kernel.report_readiness(
        &CallerContext::local_operator(),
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
    target
}

async fn execute_probe(target: &ProbeKey, timeout: Duration) -> (bool, String) {
    let addr = match target.address.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, target.port).to_string(),
        Err(_) => format!("{}:{}", target.address, target.port),
    };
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
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", addr)
        .header("connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;

    // Poll both halves in this task. Dropping the timeout or withdrawing the
    // target immediately drops the connection, including during header reads.
    let response = sender.send_request(req);
    tokio::pin!(response);
    let resp = tokio::select! {
        result=&mut response=>result,
        result=conn=>{result.map_err(|e|e.to_string())?;response.await}
    }
    .map_err(|e| e.to_string())?;
    Ok(resp.status().as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn ipv6_http_probe_brackets_the_host() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") {
                request.push(sock.read_u8().await.unwrap());
            }
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(request).unwrap().to_lowercase()
        });
        let key = ProbeKey {
            address: "::1".into(),
            port: addr.port(),
            endpoint_id: "a".into(),
            generation: "g".into(),
            mode: "http".into(),
            path: "/".into(),
        };
        let (ok, reason) = execute_probe(&key, Duration::from_secs(2)).await;
        assert!(ok, "{reason}");
        assert!(server.await.unwrap().contains(&format!("host: {addr}\r\n")));
    }

    #[tokio::test]
    async fn probe_budget_serves_waiting_targets_before_repeats() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let kernel = Kernel::new();
        let offers = (0..=64)
            .map(|j| OfferRow {
                offer_id: j.to_string(),
                endpoint_id: format!("ep:{j:03}"),
                owner: "fixture".into(),
                stable_id: j.to_string(),
                generation: "1".into(),
                service_name: "sample".into(),
                kind: "_http._tcp".into(),
                host: "host".into(),
                address: addr.ip().to_string(),
                port: addr.port(),
                locality: "loopback".into(),
                network_scope: "local".into(),
                scheme: "http".into(),
                exposure: "local".into(),
                lifetime: "session".into(),
                project: String::new(),
                readiness_mode: "http".into(),
                readiness_path: format!("/{j}"),
            })
            .collect();
        kernel.store().offers.publish_if_changed(
            offers,
            koi_wire::Coverage::Available,
            kernel.store().global_rev_counter(),
        );
        let prober = HealthProber::spawn(
            kernel,
            HealthConfig {
                timeout: Duration::from_secs(15),
                ..Default::default()
            },
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut held = vec![];
            for _ in 0..64 {
                held.push(listener.accept().await.unwrap().0);
            }
            assert_eq!(prober.active_probes(), 64);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
            held.pop();
            let (mut last, _) = listener.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n") {
                request.push(last.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /64 "));
        })
        .await
        .unwrap();
        prober.shutdown().await;
    }

    #[tokio::test]
    async fn cancelling_inflight_probe_closes_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move { probe_http(&addr, "/").await });
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0; 1024];
        assert!(sock.read(&mut buf).await.unwrap() > 0);
        task.abort();
        let _ = task.await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await
        .expect("detached HTTP task still holds connection");
    }
}
