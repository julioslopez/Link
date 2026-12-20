use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{CoreError, StationProfile};

/// Multi-station worker lifecycle state machine (Section 4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "reason", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StationState {
    /// No active tunnel.
    Disconnected,
    /// Performing TLS 1.3 mTLS handshake + `CONTROL_AUTH`.
    Connecting,
    /// Tunnel open, `KEEP_ALIVE` active, NIC capture ready.
    ConnectedIdle,
    /// Actively forwarding L2/L3 frames.
    TrafficActive,
    /// Error state with reconnect backoff timer if `auto_connect` is true.
    Error(String),
}

impl Default for StationState {
    fn default() -> Self {
        Self::Disconnected
    }
}

/// Snapshot of a station's configuration identity and runtime state for IPC responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationStatus {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub enabled: bool,
    pub auto_connect: bool,
    pub remote_url: String,
    pub state: StationState,
}

/// Deterministic exponential reconnect backoff policy (`2s -> 4s -> 8s -> max 30s`, Section 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectBackoff {
    initial_secs: u64,
    max_secs: u64,
    attempt: u32,
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new(2, 30)
    }
}

impl ReconnectBackoff {
    pub const fn new(initial_secs: u64, max_secs: u64) -> Self {
        Self {
            initial_secs,
            max_secs,
            attempt: 0,
        }
    }

    /// Returns the next backoff delay and advances the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let factor = 1u64.checked_shl(self.attempt).unwrap_or(u64::MAX);
        let delay_secs = self
            .initial_secs
            .saturating_mul(factor)
            .min(self.max_secs);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_secs(delay_secs)
    }

    /// Resets the backoff counter after a successful tunnel handshake.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub const fn attempts(&self) -> u32 {
        self.attempt
    }
}

/// Event kinds recorded in the structured JSONL audit log (Section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventType {
    Connected,
    Disconnected,
    TcpOpen,
}

/// Structured JSONL audit log entry (Section 4.3):
/// `{"ts": "...", "station_id": "...", "event": "CONNECTED|DISCONNECTED|TCP_OPEN", "target": "..."}`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: DateTime<Utc>,
    pub station_id: String,
    pub event: AuditEventType,
    pub target: String,
}

impl AuditEvent {
    pub fn new(
        station_id: impl Into<String>,
        event: AuditEventType,
        target: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            station_id: station_id.into(),
            event,
            target: target.into(),
        }
    }

    /// Serializes the audit event as a single-line JSONL record (without trailing newline).
    pub fn to_jsonl_line(&self) -> Result<String, CoreError> {
        Ok(serde_json::to_string(self)?)
    }
}

/// IPC commands supported by `agent-local` over Named Pipe / Unix Socket (Roadmap Step 4 & Section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpcCommand {
    ListStations,
    Connect { id: String },
    Disconnect { id: String },
    DisconnectAll,
    AddStation { profile: StationProfile },
}

/// IPC responses returned by `agent-local`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpcResponse {
    Ok,
    Stations { stations: Vec<StationStatus> },
    Error { message: String },
}
