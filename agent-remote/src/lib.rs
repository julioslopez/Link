//! Library surface for `agent-remote` exposing the TLS 1.3 mTLS WebSocket server,
//! TAP Layer 2 adapter helper, and cloud-side TCP forwarder.

pub mod server;
pub mod tap;
pub mod tcp_forwarder;

pub use server::{
    ConnectedStation, RemoteServerConfig, RemoteServerError, RemoteServerHandle,
    RemoteTunnelServer, DEFAULT_SERVER_SESSION_TIMEOUT,
};
pub use tap::open_system_tap;
pub use tcp_forwarder::{spawn_remote_tcp_forwarder, RemoteTcpForwarderHandle};
