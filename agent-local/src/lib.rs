//! Library surface for `agent-local` exposing the per-station mTLS WSS transport,
//! independent `StationWorker`, `MultiStationManager`, real `libpcap`/`Npcap` L2 backend,
//! L2 anti-loop bridge, L3/L4 Hybrid TCP proxy, live telemetry, and local IPC server.

pub mod ipc;
pub mod l2_bridge;
pub mod l2_pcap;
pub mod manager;
pub mod tcp_proxy;
pub mod telemetry;
pub mod transport;
pub mod worker;

pub use ipc::{dispatch_ipc_command, spawn_ipc_server, IpcServerError, IpcServerHandle};
pub use l2_bridge::{L2BridgeMetrics, StationL2Bridge};
pub use l2_pcap::{PcapL2Backend, PcapL2Handle};
pub use manager::{ManagerError, MultiStationManager};
pub use tcp_proxy::{TcpProxyManager, DEFAULT_PLC_CONNECT_TIMEOUT};
pub use telemetry::{StationDashboardSnapshot, StationTelemetry, StationTelemetrySnapshot};
pub use transport::{MtlsWssConnector, TransportError, WssTlsTransport, DEFAULT_CONNECT_TIMEOUT};
pub use worker::{spawn_station_worker, StationWorkerHandle, WorkerConfig};
