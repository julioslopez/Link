//! File-backed structured JSONL audit logger implementing [`AuditLogger`] (Section 4.3).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::traits::AuditLogger;
use crate::{AuditEvent, CoreError};

/// Appends structured JSONL [`AuditEvent`] records to a configured file path.
#[derive(Debug)]
pub struct JsonlAuditLogger {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlAuditLogger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditLogger for JsonlAuditLogger {
    type Error = CoreError;

    fn record(&self, event: &AuditEvent) -> Result<(), Self::Error> {
        let line = event.to_jsonl_line()?;
        let _guard = self.write_lock.lock().map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "audit logger mutex poisoned",
            ))
        })?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()?;
        Ok(())
    }
}
