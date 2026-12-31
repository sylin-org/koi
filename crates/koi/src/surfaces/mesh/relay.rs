//! Full-duplex forwarding owns the lifetime of both streams and keeps checking
//! the roster, selected route and local registration while bytes flow.
use super::*;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) async fn guarded<
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
>(
    router: &Router,
    hash: &str,
    current: impl Fn() -> bool,
    lease: Option<ipc::Lease>,
    client: &mut S,
    upstream: &mut U,
) -> io::Result<()> {
    let relay = copy(client, upstream);
    let mut routes = router.info.clone();
    let revoked = router.node.route_revoked(hash);
    let withdrawn = async {
        #[cfg(unix)]
        if let Some(lease) = lease {
            let mut timer = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_millis(500),
                Duration::from_secs(1),
            );
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                if !lease.valid() {
                    return;
                }
            }
        }
        #[cfg(windows)]
        let _ = lease;
        std::future::pending::<()>().await
    };
    tokio::pin!(relay, revoked, withdrawn);
    loop {
        routes.borrow_and_update();
        if !current() {
            return Err(denied());
        }
        tokio::select! {
           biased;
           _=&mut revoked=>return Err(denied()),
           _=&mut withdrawn=>return Err(denied()),
           changed=routes.changed()=>if changed.is_err(){return Err(denied())},
           result=&mut relay=>return result,
        }
    }
}

// This is a full-duplex HTTP channel. Stop the response producer immediately
// on client EOF, including when the application has an idle event stream.
async fn copy<S: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut U,
) -> io::Result<()> {
    {
        let (mut client_read, mut client_write) = tokio::io::split(&mut *client);
        let (mut app_read, mut app_write) = tokio::io::split(&mut *upstream);
        tokio::select! {
            result=tokio::io::copy(&mut client_read,&mut app_write)=>{result?;}
            result=tokio::io::copy(&mut app_read,&mut client_write)=>{result?;}
        }
    }
    let _ = timeout(Duration::from_millis(100), client.shutdown()).await;
    Ok(())
}
