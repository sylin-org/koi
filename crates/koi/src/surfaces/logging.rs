//! Structured logging initialization (`--log-format text|json`) with automatic
//! redaction of sensitive key/secret field names.

use serde_json::{Map, Value, json};
use std::fmt;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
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
    match format {
        LogFormat::Text => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .event_format(RedactingJsonFormatter)
                .init();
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
        let encoded = serde_json::to_string(&line).map_err(|_| fmt::Error)?;
        writeln!(writer, "{encoded}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};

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
}
