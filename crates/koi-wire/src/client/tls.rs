//! HTTPS with a caller-supplied private trust bundle. No fallback to plaintext.
use super::*;
use hyper_util::rt::TokioIo;
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

impl KoiClient {
    /// Configure the exclusive trust anchors for HTTPS requests.
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Result<Self, ClientError> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots.add(cert.map_err(invalid)?).map_err(invalid)?;
        }
        if roots.is_empty() {
            return Err(invalid("empty HTTPS trust bundle"));
        }
        let config = ClientConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(invalid)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        self.tls = Some(TlsConnector::from(std::sync::Arc::new(config)));
        Ok(self)
    }
    pub(super) async fn send_tls(
        &self,
        mut req: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, ClientError> {
        let tls = self
            .tls
            .as_ref()
            .ok_or_else(|| invalid("HTTPS requires with_ca_pem"))?;
        let authority = req
            .uri()
            .authority()
            .cloned()
            .ok_or_else(|| invalid("missing HTTPS host"))?;
        let host = authority.host().trim_matches(['[', ']']);
        let name = ServerName::try_from(host.to_owned()).map_err(invalid)?;
        let stream = timeout(self.timeouts.connect, async {
            let tcp =
                tokio::net::TcpStream::connect((host, authority.port_u16().unwrap_or(443))).await?;
            tls.connect(name, tcp).await
        })
        .await
        .map_err(|_| transport("HTTPS connect timeout"))?
        .map_err(transport)?;
        req.headers_mut()
            .insert(header::HOST, authority.as_str().parse().map_err(invalid)?);
        *req.uri_mut() = req
            .uri()
            .path_and_query()
            .ok_or_else(|| invalid("missing path"))?
            .as_str()
            .parse()
            .map_err(invalid)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(transport)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await.map_err(transport)
    }
}
