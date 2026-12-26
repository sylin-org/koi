//! Structured logging initialization (`--log-format text|json`) with automatic
//! redaction of sensitive key/secret field names.

use crate::kernel::sync::MutexRecoverExt;
use futures_util::StreamExt;
use serde_json::{Map, Value, json};
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, OnceLock},
};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

/// Supported log output formats for `koi`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat {
    /// Human-readable single-line text logs (default).
    #[default]
    Text,
    /// Structured newline-delimited JSON logs with automatic secret redaction.
    Json,
}

/// Initializes the global `tracing` subscriber using `RUST_LOG` (default `info`)
/// and the selected [`LogFormat`].
pub fn init_tracing(format: LogFormat) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(FILE_LAYER.clone());
    match format {
        LogFormat::Text => subscriber.with(tracing_subscriber::fmt::layer()).init(),
        LogFormat::Json => subscriber
            .with(tracing_subscriber::fmt::layer().event_format(RedactingJsonFormatter))
            .init(),
    }
}

const LOG_FILE: &str = "koi.log";
const MAX_BYTES: u64 = 5 * 1024 * 1024;
static FILE_LAYER: LazyLock<FileLayer> = LazyLock::new(FileLayer::default);

#[derive(Clone, Default)]
struct FileLayer(Arc<OnceLock<Mutex<RotatingLog>>>);

pub(crate) fn enable_file(dir: &Path) -> io::Result<()> {
    FILE_LAYER
        .0
        .set(Mutex::new(RotatingLog::open(dir)?))
        .map_err(|_| io::Error::other("file logging already configured"))
}

impl<S: Subscriber> tracing_subscriber::Layer<S> for FileLayer {
    fn on_event(&self, event: &Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if let Some(sink) = self.0.get() {
            let mut line = redacted_json(event);
            line.push('\n');
            if let Err(error) = sink.lock_or_recover().append(line.as_bytes()) {
                eprintln!("koi: log write failed: {error}");
            }
        }
    }
}

struct RotatingLog {
    path: PathBuf,
    file: Option<File>,
}

fn regular_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        _ => Err(io::Error::other("expected a regular log file")),
    }
}

impl RotatingLog {
    fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join(LOG_FILE);
        let mut log = Self { path, file: None };
        log.active()?;
        Ok(log)
    }
    fn active(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            regular_file(&self.path)?;
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(&self.path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            self.file = Some(file);
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("log unavailable"))
    }
    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        let line = if line.len() as u64 > MAX_BYTES {
            b"{\"level\":\"WARN\",\"message\":\"oversize event omitted\"}\n".as_slice()
        } else {
            line
        };
        if self.active()?.metadata()?.len() > MAX_BYTES - line.len() as u64 {
            self.file = None;
            fs::rename(&self.path, self.path.with_file_name("koi.log.1"))?;
        }
        self.active()?.write_all(line)
    }
}

/// Retain a file identity across notifications, including replacement by a
/// larger file. Drain the old handle before opening the new generation at zero.
#[derive(Default)]
struct LogReader(Option<same_file::Handle>);
impl LogReader {
    fn read(&mut self, path: &Path, tail: Option<usize>, out: &mut impl Write) -> io::Result<()> {
        regular_file(path)?;
        let mut next = same_file::Handle::from_file(File::open(path)?)?;
        if let Some(previous) = &mut self.0 {
            if previous == &next {
                let file = previous.as_file_mut();
                if file.stream_position()? > file.metadata()?.len() {
                    file.rewind()?;
                }
                io::copy(file, out)?;
                return out.flush();
            }
            io::copy(previous.as_file_mut(), out)?;
        }
        let file = next.as_file_mut();
        if let Some(count) = tail {
            let len = file.metadata()?.len();
            file.seek(SeekFrom::Start(len.saturating_sub(MAX_BYTES)))?;
            let mut buffer = Vec::new();
            file.take(MAX_BYTES).read_to_end(&mut buffer)?;
            let offset = buffer
                .strip_suffix(b"\n")
                .unwrap_or(&buffer)
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, b)| **b == b'\n')
                .nth(count.saturating_sub(1))
                .map_or(0, |(i, _)| i + 1);
            if count > 0 {
                out.write_all(&buffer[offset..])?;
            }
        } else {
            io::copy(file, out)?;
        }
        self.0 = Some(next);
        out.flush()
    }
}

pub(crate) async fn logs(dir: &Path, tail: usize, follow: bool) -> io::Result<()> {
    let path = dir.join(LOG_FILE);
    let mut signals = if follow {
        Some(linqr_fs::fs.file_signals(&path).map_err(io::Error::other)?)
    } else {
        None
    };
    let mut reader = LogReader::default();
    let mut first = Some(tail);
    loop {
        match reader.read(&path, first, &mut io::stdout().lock()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && follow => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        }
        first = None;
        let Some(stream) = signals.as_mut() else {
            return Ok(());
        };
        tokio::select! {
            result=tokio::signal::ctrl_c()=>return result,
            event=stream.next()=>if event.is_none(){return Err(io::Error::other("log watcher stopped"));},
        }
    }
}

/// Returns `true` when a structured log field name may hold cryptographic or
/// authentication secrets and must be redacted.
pub fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "token",
        "otp",
        "totp",
        "passphrase",
        "password",
        "recovery",
        "private_key",
        "key_pem",
        "authorization",
        "credential",
        "bearer",
        "cookie",
        "pkcs8",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Default)]
struct RedactingVisitor {
    message: Option<String>,
    fields: Map<String, Value>,
}

impl RedactingVisitor {
    fn insert(&mut self, field: &Field, val: Value) {
        let name = field.name();
        let val = if val.as_str().is_some_and(|v| {
            let text = v.to_ascii_lowercase();
            [
                "koi-wl-",
                "bearer ",
                "private key-----",
                "token=",
                "secret=",
                "recovery_words=",
                "password=",
            ]
            .iter()
            .any(|tag| text.contains(tag))
        }) {
            Value::String("[REDACTED]".into())
        } else {
            val
        };
        if name == "message" {
            self.message = Some(match val {
                Value::String(s) => s,
                other => other.to_string(),
            });
            return;
        }
        let stored = if is_sensitive_field(name) {
            Value::String("[REDACTED]".into())
        } else {
            val
        };
        self.fields.insert(name.to_owned(), stored);
    }
}

impl Visit for RedactingVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, Value::String(value.to_owned()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, Value::from(value));
    }
}

struct RedactingJsonFormatter;

impl<S, N> FormatEvent<S, N> for RedactingJsonFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        writeln!(writer, "{}", redacted_json(event))
    }
}
fn redacted_json(event: &Event<'_>) -> String {
    let mut visitor = RedactingVisitor::default();
    event.record(&mut visitor);
    let meta = event.metadata();
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let line = json!({
        "timestamp_ms": timestamp_ms,
        "level": meta.level().as_str(),
        "target": meta.target(),
        "message": visitor.message.unwrap_or_default(),
        "fields": visitor.fields,
    });
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_formatter_emits_valid_ndjson_and_redacts_secrets() {
        let sink = BufWriter::default();
        let make_sink = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || make_sink.clone())
            .event_format(RedactingJsonFormatter)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                peer = "alpha",
                otp = "123456",
                bearer_token = "super-secret-bearer",
                recovery_words = "abandon ability able",
                key_pem = "-----BEGIN PRIVATE KEY-----",
                count = 42u64,
                "ceremony checked"
            );
        });

        let raw = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let parsed: Value = serde_json::from_str(raw.trim()).expect("valid JSON log line");
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["message"], "ceremony checked");
        assert_eq!(parsed["fields"]["peer"], "alpha");
        assert_eq!(parsed["fields"]["count"], 42);
        for secret_field in ["otp", "bearer_token", "recovery_words", "key_pem"] {
            assert_eq!(
                parsed["fields"][secret_field], "[REDACTED]",
                "{secret_field}"
            );
        }
        assert!(!raw.contains("123456"));
        assert!(!raw.contains("super-secret-bearer"));
        assert!(!raw.contains("abandon ability able"));
        assert!(!raw.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn file_layer_redacts_structured_secrets_and_bearers() {
        let tmp = tempfile::tempdir().expect("temp");
        let layer = FileLayer::default();
        assert!(
            layer
                .0
                .set(Mutex::new(RotatingLog::open(tmp.path()).expect("open")))
                .is_ok()
        );
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                token = "sensitive-1",
                secret = "sensitive-2",
                recovery_words = "sensitive-3",
                authorization = "sensitive-4",
                detail = "Bearer sensitive-5",
                peer = "app",
                "probe completed"
            );
            tracing::warn!("unexpected value koi-wl-sensitive-6");
        });
        let raw = fs::read_to_string(tmp.path().join(LOG_FILE)).expect("read");
        assert!(!raw.contains("sensitive-"));
        let rows: Vec<Value> = raw
            .lines()
            .map(|s| serde_json::from_str(s).expect("NDJSON"))
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["fields"]["peer"], "app");
        assert_eq!(rows[1]["message"], "[REDACTED]");
        for field in [
            "token",
            "secret",
            "recovery_words",
            "authorization",
            "detail",
        ] {
            assert_eq!(rows[0]["fields"][field], "[REDACTED]");
        }
    }

    #[test]
    fn rotation_retains_one_private_backup_and_tail_follows_replacement() {
        let tmp = tempfile::tempdir().expect("temp");
        let mut log = RotatingLog::open(tmp.path()).expect("open");
        let old = tmp.path().join("koi.log.1");
        let path = tmp.path().join(LOG_FILE);
        let mut reader = LogReader::default();
        let mut out = Vec::new();
        log.append(b"one\ntwo\nthree\n").expect("initial");
        reader.read(&path, Some(2), &mut out).expect("tail");
        assert_eq!(out, b"two\nthree\n");
        out.clear();
        log.append(b"four\n").expect("append");
        reader.read(&path, None, &mut out).expect("follow");
        assert_eq!(out, b"four\n");
        let mut full = vec![b'a'; MAX_BYTES as usize];
        full[MAX_BYTES as usize - 1] = b'\n';
        log.append(&full).expect("first rotation");
        assert_eq!(fs::metadata(&path).expect("active").len(), MAX_BYTES);
        assert_eq!(fs::read(&old).expect("prior"), b"one\ntwo\nthree\nfour\n");
        out.clear();
        reader
            .read(&path, None, &mut out)
            .expect("larger replacement");
        assert_eq!(out.len(), MAX_BYTES as usize);
        log.append(b"last\n").expect("rotate again");
        assert_eq!(fs::metadata(&old).expect("backup").len(), MAX_BYTES);
        assert_eq!(fs::read_dir(tmp.path()).expect("ls").count(), 2);
        out.clear();
        reader.read(&path, None, &mut out).expect("follow rotation");
        assert_eq!(out, b"last\n");
        out.clear();
        LogReader::default()
            .read(&path, Some(0), &mut out)
            .expect("empty tail");
        assert!(out.is_empty());
        #[cfg(unix)]
        for file in [&path, &old] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                file.metadata().expect("file").permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
