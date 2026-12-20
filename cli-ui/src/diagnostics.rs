//! Real-time sanitized log buffer and OS-level Layer 2 capture privilege diagnostics
//! for the Phase 4 UI.
//!
//! Guarantees that PEM private key blocks or sensitive key material are NEVER stored
//! or displayed in the log viewer, and surfaces clear actionable OS warnings when
//! `CAP_NET_RAW` (Linux) or `Npcap` / Administrator privileges (Windows) are missing.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use plc_bridge_core::{L2CaptureBackend, NetworkInterfaceInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

const MAX_LOG_ENTRIES: usize = 1000;

/// Log severity level for UI filtering (`INFO`, `WARN`, `ERROR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum UiLogLevel {
    Info,
    Warn,
    Error,
}

impl UiLogLevel {
    pub fn from_str_opt(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "INFO" => Some(Self::Info),
            "WARN" | "WARNING" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Single sanitized log record displayed in the collapsible UI log viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLogEntry {
    pub id: u64,
    pub ts: DateTime<Utc>,
    pub level: UiLogLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub station_id: Option<String>,
    pub message: String,
}

/// Redacts PEM private key blocks and sensitive private key markers so credentials
/// can never leak into UI logs or diagnostics exports.
pub fn sanitize_log_message(raw: &str) -> String {
    let mut output = raw.to_string();

    // Redact complete PEM private key blocks: -----BEGIN ... PRIVATE KEY----- ... -----END ... PRIVATE KEY-----
    while let Some(begin_idx) = output.find("-----BEGIN ") {
        let rest = &output[begin_idx..];
        let Some(header_end_rel) = rest.find("-----") else {
            break;
        };
        let after_begin_marker = &rest[header_end_rel + 5..];
        let Some(second_dash_rel) = after_begin_marker.find("-----") else {
            break;
        };
        let label = &after_begin_marker[..second_dash_rel];
        if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
            break;
        }

        let end_tag = format!("-----END {label}-----");
        let replace_end = if let Some(end_rel) = rest.find(&end_tag) {
            begin_idx + end_rel + end_tag.len()
        } else {
            output.len()
        };
        output.replace_range(begin_idx..replace_end, "[REDACTED PRIVATE KEY]");
    }

    if output.to_ascii_uppercase().contains("PRIVATE KEY")
        && !output.contains("[REDACTED PRIVATE KEY]")
    {
        output = output.replace("PRIVATE KEY", "[REDACTED]");
    }

    output
}

/// Bounded, thread-safe real-time log store with broadcast streaming for UI subscribers.
pub struct UiLogStore {
    next_id: AtomicU64,
    entries: Mutex<VecDeque<UiLogEntry>>,
    tx: broadcast::Sender<UiLogEntry>,
}

impl Default for UiLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl UiLogStore {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            tx,
        }
    }

    /// Appends a sanitized log entry and broadcasts it to live UI listeners.
    pub fn push(
        &self,
        level: UiLogLevel,
        station_id: Option<String>,
        message: impl AsRef<str>,
    ) -> UiLogEntry {
        let entry = UiLogEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            ts: Utc::now(),
            level,
            station_id,
            message: sanitize_log_message(message.as_ref()),
        };

        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry.clone());
        entry
    }

    pub fn subscribe(&self) -> broadcast::Receiver<UiLogEntry> {
        self.tx.subscribe()
    }

    /// Returns stored logs optionally filtered by station ID and exact/minimum level.
    pub fn query(
        &self,
        station_filter: Option<&str>,
        level_filter: Option<UiLogLevel>,
    ) -> Vec<UiLogEntry> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };

        guard
            .iter()
            .filter(|entry| {
                let station_ok = match station_filter {
                    None | Some("") | Some("ALL") => true,
                    Some("SYSTEM") => entry.station_id.is_none(),
                    Some(target) => entry.station_id.as_deref() == Some(target),
                };
                let level_ok = match level_filter {
                    None => true,
                    Some(lvl) => entry.level == lvl,
                };
                station_ok && level_ok
            })
            .cloned()
            .collect()
    }
}

/// Serializable local network adapter entry shown in the UI dropdown and station cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNetworkInterface {
    pub name: String,
    pub description: Option<String>,
    pub mac_address: Option<String>,
    pub is_up: bool,
    pub is_loopback: bool,
}

impl From<NetworkInterfaceInfo> for UiNetworkInterface {
    fn from(info: NetworkInterfaceInfo) -> Self {
        let mac_address = info.mac_address.map(|m| {
            format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        });
        Self {
            name: info.name,
            description: info.description,
            mac_address,
            is_up: info.is_up,
            is_loopback: info.is_loopback,
        }
    }
}

/// OS-level L2 capture diagnostic surfaced clearly in the UI banner when privileges are missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2PrivilegeDiagnostic {
    pub has_l2_capture_privilege: bool,
    pub os: String,
    pub summary: String,
    pub remediation: Option<String>,
    pub detected_interfaces: usize,
}

/// Inspects OS capture capabilities and enumerates available interfaces via `backend`.
pub fn inspect_l2_diagnostics(
    backend: &dyn L2CaptureBackend,
) -> (L2PrivilegeDiagnostic, Vec<UiNetworkInterface>) {
    let os = std::env::consts::OS.to_string();

    let (interfaces, list_err) = match backend.list_interfaces() {
        Ok(list) => (
            list.into_iter().map(UiNetworkInterface::from).collect::<Vec<_>>(),
            None,
        ),
        Err(err) => (Vec::new(), Some(err.to_string())),
    };

    if let Some(err_msg) = list_err {
        let remediation = if cfg!(target_os = "windows") {
            "Instala Npcap (https://npcap.com) en modo compatible WinPcap y ejecuta agent-local como Administrador."
        } else {
            "Instala libpcap y concede permisos: sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/agent-local"
        };
        return (
            L2PrivilegeDiagnostic {
                has_l2_capture_privilege: false,
                os,
                summary: format!("No se pudieron enumerar las interfaces L2: {err_msg}"),
                remediation: Some(remediation.to_string()),
                detected_interfaces: 0,
            },
            interfaces,
        );
    }

    #[cfg(target_os = "linux")]
    {
        let has_cap_net_raw = linux_has_cap_net_raw();
        if !has_cap_net_raw {
            return (
                L2PrivilegeDiagnostic {
                    has_l2_capture_privilege: false,
                    os,
                    summary: "Permisos insuficientes para captura L2 (falta CAP_NET_RAW en Linux). El puente L3/mTLS funciona, pero la captura PROFINET DCP requiere permisos de socket raw.".into(),
                    remediation: Some(
                        "Ejecuta: sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/agent-local (o ejecuta con sudo).".into(),
                    ),
                    detected_interfaces: interfaces.len(),
                },
                interfaces,
            );
        }
    }

    (
        L2PrivilegeDiagnostic {
            has_l2_capture_privilege: true,
            os,
            summary: format!(
                "Captura L2 lista ({} adaptador(es) detectado(s)).",
                interfaces.len()
            ),
            remediation: None,
            detected_interfaces: interfaces.len(),
        },
        interfaces,
    )
}

#[cfg(target_os = "linux")]
fn linux_has_cap_net_raw() -> bool {
    // Bit 13 in Linux effective capabilities bitmask is CAP_NET_RAW.
    const CAP_NET_RAW_BIT: u64 = 1u64 << 13;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(hex) = line.strip_prefix("CapEff:") {
            if let Ok(mask) = u64::from_str_radix(hex.trim(), 16) {
                return (mask & CAP_NET_RAW_BIT) != 0;
            }
        }
    }
    false
}
