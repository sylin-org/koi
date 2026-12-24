//! Length-prefixed JSON decoder. Cancellation drops only a pending read.
//! Keep this object alive for the lifetime of the link.
use super::{TransportError, WireFrame, check_frame_size};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

pub(super) struct FrameReader {
    max: usize,
    prefix: [u8; 4],
    prefix_read: usize,
    payload: Zeroizing<Vec<u8>>,
    payload_read: usize,
}

impl FrameReader {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            prefix: [0; 4],
            prefix_read: 0,
            payload: Zeroizing::new(Vec::new()),
            payload_read: 0,
        }
    }

    pub(super) async fn next(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> Result<WireFrame, TransportError> {
        fill(stream, &mut self.prefix, &mut self.prefix_read).await?;
        let len = u32::from_be_bytes(self.prefix) as usize;
        if len == 0 {
            return Err(TransportError::InvalidFrame("empty wire frame".into()));
        }
        if len > self.max {
            return Err(TransportError::FrameTooLarge(len, self.max));
        }
        self.payload.resize(len, 0);
        fill(stream, &mut self.payload, &mut self.payload_read).await?;
        let payload = std::mem::take(&mut self.payload);
        self.prefix_read = 0;
        self.payload_read = 0;
        let frame = serde_json::from_slice(&payload)?;
        check_frame_size(&frame, len)?;
        Ok(frame)
    }
}

async fn fill(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
    offset: &mut usize,
) -> std::io::Result<()> {
    while *offset < buffer.len() {
        // read is cancellation-safe. Commit progress before the next await.
        let count = stream.read(&mut buffer[*offset..]).await?;
        if count == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        *offset += count;
    }
    Ok(())
}
