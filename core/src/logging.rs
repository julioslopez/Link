//! Shared structured debug logging initialization for `agent-remote`, `agent-local`,
//! and `cli-ui`.
//!
//! Supports simultaneous console (`stderr`) and file (`--log-file`) output with
//! configurable verbosity (`trace`, `debug`, `info`, `warn`, `error`) or `RUST_LOG`
//! directives, while automatically redacting PEM private key blocks if ever logged.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::Level;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

use crate::LogLevel;

/// Options controlling debug logging on both client (`agent-local` / `cli-ui`)
/// and server (`agent-remote`) sides.
#[derive(Debug, Clone)]
pub struct DebugLogConfig {
    /// Component name displayed in startup banner (e.g. `"agent-remote"`, `"agent-local"`).
    pub component: String,
    /// Minimum verbosity level (overridden by `RUST_LOG` when set).
    pub level: LogLevel,
    /// Optional path to a debug log file written in append mode alongside stderr.
    pub log_file: Option<PathBuf>,
    /// Whether to mirror logs to stderr (default `true`).
    pub log_to_stderr: bool,
}

impl DebugLogConfig {
    pub fn new(component: impl Into<String>, level: LogLevel) -> Self {
        Self {
            component: component.into(),
            level,
            log_file: None,
            log_to_stderr: true,
        }
    }

    pub fn with_log_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.log_file = Some(path.into());
        self
    }

    pub fn with_stderr(mut self, enabled: bool) -> Self {
        self.log_to_stderr = enabled;
        self
    }
}

/// Parses a CLI/env log level string (`trace`, `debug`, `info`, `warn`, `error`).
pub fn parse_log_level(raw: &str) -> Result<LogLevel, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" | "warning" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(format!(
            "invalid log level '{other}' (expected trace, debug, info, warn, or error)"
        )),
    }
}

/// Maps [`LogLevel`] to [`tracing::Level`].
pub const fn to_tracing_level(level: LogLevel) -> Level {
    match level {
        LogLevel::Trace => Level::TRACE,
        LogLevel::Debug => Level::DEBUG,
        LogLevel::Info => Level::INFO,
        LogLevel::Warn => Level::WARN,
        LogLevel::Error => Level::ERROR,
    }
}

/// Writer that tees log output to `stderr` and/or a synchronized append-mode file,
/// scrubbing PEM private key blocks as defense-in-depth.
#[derive(Clone)]
pub struct DualLogWriter {
    file: Option<Arc<Mutex<File>>>,
    stderr: bool,
}

impl DualLogWriter {
    pub fn new(log_file: Option<&Path>, stderr: bool) -> io::Result<Self> {
        let file = match log_file {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let f = OpenOptions::new().create(true).append(true).open(path)?;
                Some(Arc::new(Mutex::new(f)))
            }
            None => None,
        };
        Ok(Self { file, stderr })
    }
}

pub struct DualLogWriteGuard {
    file: Option<Arc<Mutex<File>>>,
    stderr: bool,
}

impl Write for DualLogWriteGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let safe_bytes: std::borrow::Cow<'_, [u8]> = match std::str::from_utf8(buf) {
            Ok(text) if text.contains("PRIVATE KEY") => {
                std::borrow::Cow::Owned(redact_private_key_blocks(text).into_bytes())
            }
            _ => std::borrow::Cow::Borrowed(buf),
        };

        if self.stderr {
            let mut err = io::stderr().lock();
            let _ = err.write_all(&safe_bytes);
        }
        if let Some(ref file_arc) = self.file {
            if let Ok(mut f) = file_arc.lock() {
                f.write_all(&safe_bytes)?;
                f.flush()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.stderr {
            let _ = io::stderr().flush();
        }
        if let Some(ref file_arc) = self.file {
            if let Ok(mut f) = file_arc.lock() {
                f.flush()?;
            }
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for DualLogWriter {
    type Writer = DualLogWriteGuard;

    fn make_writer(&'a self) -> Self::Writer {
        DualLogWriteGuard {
            file: self.file.clone(),
            stderr: self.stderr,
        }
    }
}

/// Builds a scoped `tracing::Subscriber` suitable for either global installation
/// ([`init_debug_logging`]) or per-test scoped capture (`tracing::subscriber::set_default`).
pub fn build_debug_subscriber(
    config: &DebugLogConfig,
) -> io::Result<impl tracing::Subscriber + Send + Sync> {
    let writer = DualLogWriter::new(config.log_file.as_deref(), config.log_to_stderr)?;
    let default_directive = format!(
        "{},rustls=warn,tokio_tungstenite=info",
        to_tracing_level(config.level).as_str().to_ascii_lowercase()
    );
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_directive));

    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_thread_names(true)
        .with_ansi(false)
        .with_writer(writer)
        .finish();

    Ok(subscriber)
}

/// Installs the global debug logger once per process.
///
/// Safe to call multiple times: if a global subscriber is already installed, returns `Ok(())`.
pub fn init_debug_logging(config: &DebugLogConfig) -> io::Result<()> {
    let subscriber = build_debug_subscriber(config)?;
    let _ = tracing::subscriber::set_global_default(subscriber);
    tracing::info!(
        component = %config.component,
        level = ?config.level,
        log_file = ?config.log_file,
        "debug logging initialized"
    );
    Ok(())
}

/// Redacts PEM private key blocks so secret key bytes never appear in debug log files.
pub fn redact_private_key_blocks(input: &str) -> String {
    let mut out = input.to_string();
    while let Some(start) = out.find("-----BEGIN ") {
        let rest = &out[start..];
        let Some(end_dashes) = rest[11..].find("-----") else {
            break;
        };
        let label = &rest[11..11 + end_dashes];
        if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
            break;
        }
        let end_marker = format!("-----END {label}-----");
        let end = rest
            .find(&end_marker)
            .map(|rel| start + rel + end_marker.len())
            .unwrap_or(out.len());
        out.replace_range(start..end, "[REDACTED PRIVATE KEY]");
    }
    out
}
