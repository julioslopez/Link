use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// Capabilities negotiated during `CONTROL_AUTH` handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    L2Bridge,
    HybridTcpProxy,
    ProfinetDcp,
    Lldp,
    Arp,
    S7Comm,
}

/// Metadata describing the local station connecting to a remote VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationMetadata {
    pub station_id: String,
    pub station_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub nic_name: String,
    pub allowed_ethertypes: Vec<u16>,
    pub allowed_tcp_ports: Vec<u16>,
}

/// MessagePack payload for `MsgType::ControlAuth` (`0x02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControlAuthMessage {
    Handshake {
        station_id: String,
        agent_version: String,
        capabilities: Vec<Capability>,
        metadata: StationMetadata,
    },
    Ack {
        server_version: String,
        negotiated_capabilities: Vec<Capability>,
        assigned_session_id: u32,
    },
    Nack {
        code: u16,
        reason: String,
    },
}

impl ControlAuthMessage {
    /// Serializes this control message into named MessagePack bytes.
    pub fn to_msgpack(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rmp_serde::to_vec_named(self)?)
    }

    /// Deserializes a `ControlAuthMessage` from MessagePack bytes.
    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(rmp_serde::from_slice(bytes)?)
    }
}

/// MessagePack payload `{ip, port}` for `MsgType::TcpOpen` (`0x04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpOpenRequest {
    pub ip: String,
    pub port: u16,
}

impl TcpOpenRequest {
    pub fn new(ip: impl Into<String>, port: u16) -> Self {
        Self {
            ip: ip.into(),
            port,
        }
    }

    /// Serializes `{ip, port}` into named MessagePack bytes.
    pub fn to_msgpack(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rmp_serde::to_vec_named(self)?)
    }

    /// Deserializes `{ip, port}` from MessagePack bytes.
    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(rmp_serde::from_slice(bytes)?)
    }
}

/// Optional single-byte reason code carried by `MsgType::TcpClose` (`0x06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpCloseReason {
    Normal,
    RemoteReset,
    Timeout,
    PolicyDenied,
    ConnectFailed,
    ProtocolError,
    KillSwitch,
    Unknown(u8),
}

impl TcpCloseReason {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Normal => 0x00,
            Self::RemoteReset => 0x01,
            Self::Timeout => 0x02,
            Self::PolicyDenied => 0x03,
            Self::ConnectFailed => 0x04,
            Self::ProtocolError => 0x05,
            Self::KillSwitch => 0x06,
            Self::Unknown(code) => code,
        }
    }
}

impl From<u8> for TcpCloseReason {
    fn from(value: u8) -> Self {
        match value {
            0x00 => Self::Normal,
            0x01 => Self::RemoteReset,
            0x02 => Self::Timeout,
            0x03 => Self::PolicyDenied,
            0x04 => Self::ConnectFailed,
            0x05 => Self::ProtocolError,
            0x06 => Self::KillSwitch,
            other => Self::Unknown(other),
        }
    }
}
