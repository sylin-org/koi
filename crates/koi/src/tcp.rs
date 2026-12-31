//! Socket tuning is a preference. Only transport and protocol errors can
//! fail establishment. Never retry a connect or delay a handshake for tuning.
use std::io;
use tokio::net::TcpStream;

pub(crate) struct Tuned {
    pub stream: TcpStream,
    pub nodelay_error: Option<io::Error>,
}

pub(crate) fn low_latency(stream: TcpStream) -> Tuned {
    tune(stream, |s| s.set_nodelay(true))
}

fn tune(stream: TcpStream, apply: impl FnOnce(&TcpStream) -> io::Result<()>) -> Tuned {
    let nodelay_error = apply(&stream).err();
    Tuned {
        stream,
        nodelay_error,
    }
}

impl Tuned {
    /// Control connections have no member session to report the outcome.
    pub(crate) fn into_stream(self) -> TcpStream {
        if let Some(error) = self.nodelay_error {
            tracing::debug!(%error, "TCP_NODELAY unavailable, continuing with socket defaults");
        }
        self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn rejected_option_preserves_the_original_connected_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let (mut peer, remote) = listener.accept().await.unwrap();
        assert_eq!(addr, remote);
        let tuned = tune(socket, |_| Err(io::Error::from_raw_os_error(10022)));
        assert_eq!(
            tuned.nodelay_error.as_ref().unwrap().raw_os_error(),
            Some(10022)
        );
        let mut stream = tuned.into_stream();
        assert_eq!(stream.local_addr().unwrap(), addr);
        stream.write_u8(42).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 42);
        peer.write_u8(7).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 7);
    }
}
