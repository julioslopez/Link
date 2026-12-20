//! Privileged local daemon running on the field engineer's workstation.
//!
//! Wires `stations.json` loading, isolated per-station TLS 1.3 mTLS tunnels,
//! `PcapL2Backend` (`libpcap` on Linux / `Npcap` on Windows) with BPF + anti-loop,
//! Hybrid L3/L4 TCP proxy (`TcpProxyManager`) for S7comm port 102, and the
//! local Unix Socket / Windows Named Pipe IPC server (`spawn_ipc_server`).

use std::path::PathBuf;
use std::sync::Arc;

use agent_local::{spawn_ipc_server, MultiStationManager, PcapL2Backend, WorkerConfig};
use plc_bridge_core::traits::StationManager;
use plc_bridge_core::StationsConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./config-examples/stations.json"));

    let config = StationsConfig::load_from_file(&config_path)?;
    let ipc_socket = config.global_settings.ipc_socket.clone();
    let base_dir = config_path.parent().map(|p| p.to_path_buf());
    let station_count = config.stations.len();

    let l2_backend = Arc::new(PcapL2Backend::new());
    let manager = Arc::new(MultiStationManager::from_config_with_l2(
        config,
        base_dir,
        WorkerConfig::default(),
        l2_backend,
    ));

    let ipc_handle = spawn_ipc_server(&ipc_socket, Arc::clone(&manager)).await?;

    println!(
        "agent-local v{} loaded {} station profile(s) from '{}' (protocol v{}, IPC: {})",
        env!("CARGO_PKG_VERSION"),
        station_count,
        config_path.display(),
        plc_bridge_proto::PROTOCOL_VERSION,
        ipc_handle.endpoint()
    );

    manager.start_auto_connect_stations().await?;
    tokio::signal::ctrl_c().await?;
    println!("Kill switch triggered: closing IPC, disconnecting all stations, and flushing capture buffers...");
    ipc_handle.shutdown().await;
    manager.disconnect_all().await?;
    Ok(())
}
