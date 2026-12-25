//! Shared accept loop for DNS and TLS. Scope every worker to its listener.
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
};

pub(super) const ERROR_BACKOFF: Duration = Duration::from_millis(50);
const DRAIN_GRACE: Duration = Duration::from_secs(2);

pub(super) async fn serve<F, Fut>(
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
    cap: usize,
    handler: F,
) where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(cap));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=async {let _=stop.wait_for(|v|*v).await;}=>break,
            done=clients.join_next(), if !clients.is_empty()=>{
                if let Some(Err(error))=done{tracing::warn!(%error,"listener task failed");}
            }
            incoming=listener.accept()=>{
                let Ok((stream,addr))=incoming else{
                    tokio::time::sleep(ERROR_BACKOFF).await;
                    continue;
                };
                let Ok(permit)=permits.clone().try_acquire_owned() else{continue};
                let connection=handler(stream,addr);
                clients.spawn(async move{
                    let _permit=permit;
                    connection.await;
                });
            }
        }
    }
    // Give in-flight short requests a brief grace window to finish cleanly before
    // aborting lingering idle connections on daemon stop.
    let _ = tokio::time::timeout(DRAIN_GRACE, async {
        while let Some(done) = clients.join_next().await {
            if let Err(error) = done {
                tracing::warn!(%error, "listener task failed during drain");
            }
        }
    })
    .await;
    clients.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn rejects_overflow_and_releases_admitted_clients_on_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve(listener, rx, 1, |mut stream, _| async move {
            stream.write_u8(1).await.unwrap();
            let _ = stream.read_u8().await;
        }));
        let mut held = TcpStream::connect(addr).await.unwrap();
        assert_eq!(held.read_u8().await.unwrap(), 1);
        let mut next = TcpStream::connect(addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), next.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        tx.send(true).unwrap();
        server.await.unwrap();
        assert!(held.read_u8().await.is_err());
    }
}
