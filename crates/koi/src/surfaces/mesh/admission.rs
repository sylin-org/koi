//! The member's admission byte and both local READY exchanges are separate
//! protocol boundaries. No application bytes are relayed before admission.
use super::*;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) async fn peer(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    if stream.read_u8().await? != 1 {
        return Err(denied());
    }
    Ok(())
}

pub(super) async fn local(
    app: &mut (impl AsyncRead + AsyncWrite + Unpin),
    line: &str,
) -> io::Result<()> {
    app.write_all(line.as_bytes()).await?;
    if read_line(app).await? != format!("READY {line}") {
        return Err(denied());
    }
    Ok(())
}

pub(super) async fn ready(client: &mut (impl AsyncWrite + Unpin), line: &str) -> io::Result<()> {
    timeout(
        DEADLINE,
        client.write_all(format!("READY {line}").as_bytes()),
    )
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn wrong_admission_or_preface_is_fatal() {
        let (mut app, mut remote) = tokio::io::duplex(128);
        remote.write_u8(0).await.unwrap();
        assert_eq!(
            peer(&mut app).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        remote.write_all(b"READY other\n").await.unwrap();
        assert_eq!(
            local(&mut app, "demo\n").await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(read_line(&mut remote).await.unwrap(), "demo\n");
    }
    #[tokio::test(start_paused = true)]
    async fn blocked_ready_expires_without_replay() {
        let (mut client, mut remote) = tokio::io::duplex(1);
        let start = tokio::time::Instant::now();
        let error = ready(&mut client, "demo\n").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), DEADLINE);
        drop(client);
        let mut bytes = Vec::new();
        remote.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"R");
    }
}
