//! One session owns its current phase. A setup deadline covers all its
//! substeps, including proof and admission. No step resends application data.
use super::*;
use crate::certmesh::route::Binding;
use crate::network::route_tls::{self, MESH_PROTOCOL};
use crate::tcp;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

#[derive(Debug, PartialEq, Eq, Default)]
pub(super) enum Stage {
    #[default]
    Preface,
    Registration,
    Route,
    TlsConfig,
    Connect,
    TlsHandshake,
    Proof,
    PeerAdmission,
    LocalAdmission,
    Revalidate,
    Ready,
    Relay,
}

#[derive(Default)]
pub(super) struct Session {
    pub stage: Stage,
    nodelay_error: Option<io::Error>,
}

impl Session {
    // Reporting after the session avoids logging on the way to the first TLS write.
    // No peer, target, request or proof data is included.
    pub fn report(&self, direction: &'static str, result: &io::Result<()>) {
        if result.is_ok() && self.nodelay_error.is_none() {
            return;
        }
        let error = result.as_ref().err();
        tracing::debug!(
            direction,
            stage=?self.stage,
            success=result.is_ok(),
            kind=?error.map(io::Error::kind),
            os_error=error.and_then(io::Error::raw_os_error),
            nodelay_failed=self.nodelay_error.is_some(),
            nodelay_os=self.nodelay_error.as_ref().and_then(io::Error::raw_os_error),
            "member session outcome"
        );
    }

    pub async fn dial(
        &mut self,
        node: &Arc<CertmeshNode>,
        binding: Binding,
        name: &str,
        addr: SocketAddr,
    ) -> io::Result<TlsStream<TcpStream>> {
        timeout(DEADLINE, async {
            self.stage = Stage::TlsConfig;
            let root = node.web_root_pem().ok_or_else(denied)?;
            let connector = route_tls::connector_for(&root, MESH_PROTOCOL)?;
            let server = ServerName::try_from(name.to_owned()).map_err(|_| denied())?;
            let socket = self.connect(addr, tcp::low_latency).await?;
            self.stage = Stage::TlsHandshake;
            let mut tls = connector.connect(server, socket).await?;
            if tls.get_ref().1.alpn_protocol() != Some(MESH_PROTOCOL) {
                return Err(denied());
            }
            self.stage = Stage::Proof;
            proof::authenticate(&mut tls, node, binding).await?;
            self.stage = Stage::PeerAdmission;
            admission::peer(&mut tls).await?;
            Ok(tls)
        })
        .await?
    }

    async fn connect(
        &mut self,
        addr: SocketAddr,
        tune: impl FnOnce(TcpStream) -> tcp::Tuned,
    ) -> io::Result<TcpStream> {
        self.stage = Stage::Connect;
        let tuned = tune(TcpStream::connect(addr).await?);
        self.nodelay_error = tuned.nodelay_error;
        Ok(tuned.stream)
    }

    pub async fn accept(
        &mut self,
        router: &Router,
        tls: &mut ServerStream,
        name: &str,
        prefix: &str,
        current: impl Fn() -> bool,
    ) -> io::Result<(ipc::Client, ipc::Lease)> {
        timeout(DEADLINE, async {
            self.stage = Stage::Proof;
            let peer = proof::accept(tls, &router.node, name).await?;
            self.stage = Stage::Revalidate;
            if !current() {
                return Err(denied());
            }
            self.stage = Stage::LocalAdmission;
            let (mut app, lease) = router.local.open(prefix).await?;
            let line = Preface::Member {
                name,
                caller: &peer.0,
                target: &router.node.local_key_id().0,
            }
            .line();
            admission::local(&mut app, &line).await?;
            self.stage = Stage::Revalidate;
            if !current() || !lease.valid() {
                return Err(denied());
            }
            self.stage = Stage::Ready;
            tls.write_u8(1).await?;
            Ok((app, lease))
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tuning_failure_is_diagnostic_and_real_io_errors_still_propagate() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut session = Session::default();
        let mut client = session
            .connect(server.local_addr().unwrap(), |stream| tcp::Tuned {
                stream,
                nodelay_error: Some(io::Error::from_raw_os_error(10022)),
            })
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        assert_eq!(
            session.nodelay_error.as_ref().unwrap().raw_os_error(),
            Some(10022)
        );
        peer.write_u8(1).await.unwrap();
        admission::peer(&mut client).await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(
            admission::peer(&mut client).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    #[tokio::test]
    async fn connection_failure_does_not_invoke_tuning() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        drop(server);
        let mut session = Session::default();
        let result = session.connect(addr, |_| panic!("no socket to tune")).await;
        assert!(result.is_err());
        assert_eq!(session.stage, Stage::Connect);
        assert!(session.nodelay_error.is_none());
    }
}
