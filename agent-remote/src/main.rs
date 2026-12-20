//! Remote agent daemon running inside the cloud engineering VM.
//!
//! Phase 2 implements the TLS 1.3 mTLS WebSocket tunnel server (`RemoteTunnelServer`),
//! binary framing, `CONTROL_AUTH`, and `KEEP_ALIVE` handling.
//! Layer 2 TAP adapter and TCP proxy integration will be wired in Phase 3.

use std::net::SocketAddr;
use std::path::PathBuf;

use agent_remote::{RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::build_mtls_server_config;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "Usage: agent-remote <bind_addr> <server_cert.pem> <server_key.pem> <client_ca.pem>\n\
             Example: agent-remote 0.0.0.0:443 ./certs/server.crt ./certs/server.key ./certs/ca.crt"
        );
        return Ok(());
    }

    let bind_addr: SocketAddr = args[1].parse()?;
    let server_cert = PathBuf::from(&args[2]);
    let server_key = PathBuf::from(&args[3]);
    let client_ca = PathBuf::from(&args[4]);

    let tls_config = build_mtls_server_config(&server_cert, &server_key, &client_ca, None)?;
    let server = RemoteTunnelServer::bind(RemoteServerConfig::new(bind_addr, tls_config)).await?;
    println!(
        "agent-remote v{} listening on {} (TLS 1.3 mTLS, protocol v{})",
        env!("CARGO_PKG_VERSION"),
        server.local_addr(),
        plc_bridge_proto::PROTOCOL_VERSION
    );

    let handle = server.spawn();
    tokio::signal::ctrl_c().await?;
    println!("Shutting down agent-remote...");
    handle.shutdown().await;
    Ok(())
}
