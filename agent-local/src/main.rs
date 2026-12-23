//! Privileged local daemon running on the field engineer's workstation.
//!
//! Wires `stations.json` loading, structured debug logging (`--log-level`, `--log-file`),
//! isolated per-station TLS 1.3 mTLS tunnels, `PcapL2Backend` (`libpcap` on Linux / `Npcap`
//! on Windows) with BPF + anti-loop, Hybrid L3/L4 TCP proxy (`TcpProxyManager`) for S7comm
//! port 102, and the local Unix Socket / Windows Named Pipe IPC server (`spawn_ipc_server`).

use std::path::PathBuf;
use std::sync::Arc;

use agent_local::{spawn_ipc_server, MultiStationManager, PcapL2Backend, WorkerConfig};
use plc_bridge_core::traits::StationManager;
use plc_bridge_core::{
    init_debug_logging, parse_log_level, DebugLogConfig, LogLevel, StationsConfig,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("--help" | "-h" | "help")
    ) {
        print_usage();
        return Ok(());
    }

    let mut config_path = PathBuf::from("./config-examples/stations.json");
    let mut cli_log_level: Option<LogLevel> = None;
    let mut log_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--log-level" if i + 1 < args.len() => {
                cli_log_level = Some(parse_log_level(&args[i + 1])?);
                i += 2;
            }
            "--log-file" if i + 1 < args.len() => {
                log_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if !other.starts_with("--") => {
                config_path = PathBuf::from(other);
                i += 1;
            }
            other => {
                eprintln!("Unknown option '{other}'");
                print_usage();
                return Ok(());
            }
        }
    }

    let config = StationsConfig::load_from_file(&config_path)?;
    let effective_level = cli_log_level.unwrap_or(config.global_settings.log_level);

    let mut log_cfg = DebugLogConfig::new("agent-local", effective_level);
    if let Some(ref path) = log_file {
        log_cfg = log_cfg.with_log_file(path);
    }
    init_debug_logging(&log_cfg)?;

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
        "agent-local v{} loaded {} station profile(s) from '{}' (protocol v{}, IPC: {}, log_level={:?}, log_file={:?})",
        env!("CARGO_PKG_VERSION"),
        station_count,
        config_path.display(),
        plc_bridge_proto::PROTOCOL_VERSION,
        ipc_handle.endpoint(),
        effective_level,
        log_file
    );

    manager.start_auto_connect_stations().await?;
    tokio::signal::ctrl_c().await?;
    tracing::info!("Kill switch triggered: closing IPC, disconnecting all stations, and flushing capture buffers");
    ipc_handle.shutdown().await;
    manager.disconnect_all().await?;
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: agent-local [stations.json] [OPTIONS]\n\n\
         OPTIONS:\n\
           --config <path>                          Path to stations.json\n\
           --log-level <trace|debug|info|warn|error>  Override global_settings.log_level (or RUST_LOG)\n\
           --log-file <path>                        Write connection debug logs to file\n\n\
         Example:\n\
           agent-local ./config-examples/stations.json --log-level debug --log-file ./local-debug.log"
    );
}
