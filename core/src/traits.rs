//! Clean, network-agnostic traits defining the contracts for Phases 2, 3, and 4.
//!
//! No concrete network implementations or fake network mocks live here; Phase 2+
//! crates (`agent-local`, `agent-remote`, `cli-ui`) will implement these traits
//! against `tokio`, `rustls`, `tokio-tungstenite`, `libpcap`/`Npcap`, and `TAP`.

use std::future::Future;
use std::net::SocketAddr;

use bytes::Bytes;
use plc_bridge_proto::TunnelFrame;

use crate::{AuditEvent, StationAuth, StationProfile, StationStatus};

/// Builds isolated TLS 1.3 / mTLS client configurations per station using each
/// station's dedicated `client_cert`, `client_key`, and `ca_cert` (Section 4.3).
pub trait TlsConfigProvider: Send + Sync {
    type ClientConfig: Send + Sync;
    type Error: std::error::Error + Send + Sync + 'static;

    fn build_station_client_config(
        &self,
        auth: &StationAuth,
    ) -> Result<Self::ClientConfig, Self::Error>;
}

/// Bidirectional binary tunnel transport carrying [`TunnelFrame`] messages over WSS.
///
/// Implementations MUST set `TCP_NODELAY = true` on the underlying TCP stream (Section 4.1).
pub trait TunnelTransport: Send {
    type Error: std::error::Error + Send + Sync + 'static;

    fn send_frame(
        &mut self,
        frame: TunnelFrame,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn recv_frame(
        &mut self,
    ) -> impl Future<Output = Result<Option<TunnelFrame>, Self::Error>> + Send;

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Establishes an mTLS WebSocket tunnel for a given [`StationProfile`].
pub trait TunnelConnector: Send + Sync {
    type Transport: TunnelTransport;
    type Error: std::error::Error + Send + Sync + 'static;

    fn connect(
        &self,
        profile: &StationProfile,
    ) -> impl Future<Output = Result<Self::Transport, Self::Error>> + Send;
}

/// Abstraction over Layer 2 packet capture/injection handles:
/// - Physical NIC (`Npcap` on Windows / `AF_PACKET`/`libpcap` on Linux) in `agent-local`.
/// - Virtual TAP adapter (`TAP-Windows6` / `/dev/net/tun` `IFF_TAP`) in `agent-remote`.
pub trait L2PacketDevice: Send {
    type Error: std::error::Error + Send + Sync + 'static;

    fn apply_bpf_filter(&mut self, expression: &str) -> Result<(), Self::Error>;

    fn read_frame(&mut self) -> impl Future<Output = Result<Bytes, Self::Error>> + Send;

    fn write_frame(&mut self, frame: &[u8]) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn flush_buffers(&mut self) -> Result<(), Self::Error>;
}

/// Opens native TCP connections (`TCP_NODELAY = true`) for Hybrid Mode (`TCP_OPEN`/`TCP_DATA`).
pub trait TcpProxyDialer: Send + Sync {
    type Stream: Send;
    type Error: std::error::Error + Send + Sync + 'static;

    fn dial(
        &self,
        target: SocketAddr,
    ) -> impl Future<Output = Result<Self::Stream, Self::Error>> + Send;
}

/// Sink for persisting structured JSONL [`AuditEvent`] records (Section 4.3).
pub trait AuditLogger: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    fn record(&self, event: &AuditEvent) -> Result<(), Self::Error>;
}

/// Control-plane contract exposed by `agent-local`'s multi-station manager to IPC clients.
pub trait StationManager: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    fn list_stations(&self) -> impl Future<Output = Result<Vec<StationStatus>, Self::Error>> + Send;

    fn connect_station(
        &self,
        station_id: &str,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn disconnect_station(
        &self,
        station_id: &str,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Kill Switch (Section 4.3): drops all active tunnels immediately and flushes capture buffers.
    fn disconnect_all(&self) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn add_station(
        &self,
        profile: StationProfile,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
