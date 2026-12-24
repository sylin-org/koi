//! Accumulate bytes across HTTP chunks, then decode each complete event.
use super::{ClientError, Duration, Incoming, Stream, parse_sse_data, timeout, transport};
use futures_util::{StreamExt, stream};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use std::collections::VecDeque;

const MAX_FRAME: usize = 4 * 1024 * 1024;
struct Decoder<R> {
    frame: Vec<u8>,
    pending: VecDeque<Result<R, ClientError>>,
    done: bool,
}
impl<R: DeserializeOwned> Decoder<R> {
    fn finish(&mut self) {
        match std::str::from_utf8(&self.frame) {
            Err(err) => self
                .pending
                .push_back(Err(ClientError::Decode(err.to_string()))),
            Ok(frame) => {
                if let Some(data) = parse_sse_data(frame) {
                    self.pending.push_back(
                        serde_json::from_str(&data).map_err(|e| ClientError::Decode(e.to_string())),
                    );
                }
            }
        }
        self.frame.clear();
    }
    fn stop(&mut self, err: ClientError) {
        self.done = true;
        self.pending.push_back(Err(err));
    }
    fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.frame.len() == MAX_FRAME {
                self.stop(transport("SSE frame limit exceeded"));
                return;
            }
            self.frame.push(byte);
            if byte == b'\n'
                && (self.frame.ends_with(b"\n\n")
                    || self.frame.ends_with(b"\n\r\n")
                    || self.frame == b"\n"
                    || self.frame == b"\r\n")
            {
                self.finish();
            }
        }
    }
}

pub(super) fn decode<R: DeserializeOwned + 'static>(
    body: Incoming,
    idle: Option<Duration>,
) -> impl Stream<Item = Result<R, ClientError>> + Unpin {
    let decoder = Decoder {
        frame: Vec::new(),
        pending: VecDeque::new(),
        done: false,
    };
    Box::pin(stream::unfold(
        (body.into_data_stream(), decoder),
        move |(mut body, mut decoder)| async move {
            loop {
                if let Some(item) = decoder.pending.pop_front() {
                    return Some((item, (body, decoder)));
                }
                if decoder.done {
                    return None;
                }
                let next = match idle {
                    Some(limit) => match timeout(limit, body.next()).await {
                        Ok(n) => n,
                        Err(_) => {
                            decoder.stop(transport("SSE idle timeout"));
                            continue;
                        }
                    },
                    None => body.next().await,
                };
                match next {
                    Some(Ok(chunk)) => decoder.feed(&chunk),
                    Some(Err(err)) => decoder.stop(transport(err)),
                    None => {
                        decoder.finish();
                        decoder.done = true;
                    }
                }
            }
        },
    ))
}
