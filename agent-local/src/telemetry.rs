//! Lightweight atomic/snapshot telemetry tracked per running station worker
//! for real-time Phase 4 UI consumption (uptime, last heartbeat, L2/L3 counters,
//! reconnect attempts, and readable error reason).

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use plc_bridge_core::StationState;
use serde::{Deserialize, Serialize};

/// Serializable telemetry snapshot exposed to IPC / UI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationTelemetrySnapshot {
    pub connected_since: Option<DateTime<Utc>>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub l2_frames_tx: u64,
    pub l2_frames_rx: u64,
    pub l2_anti_loop_suppressed: u64,
    pub l3_tcp_sessions_opened: u64,
    pub l3_tcp_frames_tx: u64,
    pub l3_tcp_frames_rx: u64,
    pub reconnect_attempts: u32,
    pub last_error: Option<String>,
}

impl Default for StationTelemetrySnapshot {
    fn default() -> Self {
        Self {
            connected_since: None,
            last_heartbeat_at: None,
            l2_frames_tx: 0,
            l2_frames_rx: 0,
            l2_anti_loop_suppressed: 0,
            l3_tcp_sessions_opened: 0,
            l3_tcp_frames_tx: 0,
            l3_tcp_frames_rx: 0,
            reconnect_attempts: 0,
            last_error: None,
        }
    }
}

/// Complete per-station runtime view combining profile identity, state, and telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationDashboardSnapshot {
    pub id: String,
    pub name: String,
    pub group: Option<String>,
    pub enabled: bool,
    pub auto_connect: bool,
    pub remote_url: String,
    pub nic_name: String,
    pub allowed_tcp_ports: Vec<u16>,
    pub state: StationState,
    pub session_id: u32,
    pub telemetry: StationTelemetrySnapshot,
}

/// Thread-safe live counters updated by [`crate::worker::spawn_station_worker`].
#[derive(Debug, Default)]
pub struct StationTelemetry {
    connected_since: RwLock<Option<DateTime<Utc>>>,
    last_heartbeat_at: RwLock<Option<DateTime<Utc>>>,
    l2_frames_tx: AtomicU64,
    l2_frames_rx: AtomicU64,
    l2_anti_loop_suppressed: AtomicU64,
    l3_tcp_sessions_opened: AtomicU64,
    l3_tcp_frames_tx: AtomicU64,
    l3_tcp_frames_rx: AtomicU64,
    reconnect_attempts: AtomicU32,
    last_error: RwLock<Option<String>>,
}

impl StationTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_connected(&self) {
        if let Ok(mut guard) = self.connected_since.write() {
            *guard = Some(Utc::now());
        }
        if let Ok(mut guard) = self.last_error.write() {
            *guard = None;
        }
        self.reconnect_attempts.store(0, Ordering::Relaxed);
    }

    pub fn mark_disconnected(&self) {
        if let Ok(mut guard) = self.connected_since.write() {
            *guard = None;
        }
    }

    pub fn mark_error(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.connected_since.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.last_error.write() {
            *guard = Some(reason.into());
        }
    }

    pub fn record_heartbeat(&self) {
        if let Ok(mut guard) = self.last_heartbeat_at.write() {
            *guard = Some(Utc::now());
        }
    }

    pub fn set_reconnect_attempts(&self, attempts: u32) {
        self.reconnect_attempts.store(attempts, Ordering::Relaxed);
    }

    pub fn inc_l2_tx(&self) {
        self.l2_frames_tx.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l2_rx(&self) {
        self.l2_frames_rx.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_l2_anti_loop_suppressed(&self, count: u64) {
        self.l2_anti_loop_suppressed.store(count, Ordering::Relaxed);
    }

    pub fn inc_l3_tcp_open(&self) {
        self.l3_tcp_sessions_opened.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_tx(&self) {
        self.l3_tcp_frames_tx.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_rx(&self) {
        self.l3_tcp_frames_rx.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StationTelemetrySnapshot {
        StationTelemetrySnapshot {
            connected_since: self.connected_since.read().ok().and_then(|g| *g),
            last_heartbeat_at: self.last_heartbeat_at.read().ok().and_then(|g| *g),
            l2_frames_tx: self.l2_frames_tx.load(Ordering::Relaxed),
            l2_frames_rx: self.l2_frames_rx.load(Ordering::Relaxed),
            l2_anti_loop_suppressed: self.l2_anti_loop_suppressed.load(Ordering::Relaxed),
            l3_tcp_sessions_opened: self.l3_tcp_sessions_opened.load(Ordering::Relaxed),
            l3_tcp_frames_tx: self.l3_tcp_frames_tx.load(Ordering::Relaxed),
            l3_tcp_frames_rx: self.l3_tcp_frames_rx.load(Ordering::Relaxed),
            reconnect_attempts: self.reconnect_attempts.load(Ordering::Relaxed),
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }
}
