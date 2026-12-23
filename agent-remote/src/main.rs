//! Remote agent daemon running inside the cloud engineering VM.
//!
//! Runs the TLS 1.3 mTLS WebSocket tunnel server (`RemoteTunnelServer`) with
//! structured debug logging (`--log-level`, `--log-file`), optional Linux/Windows
//! TAP virtual adapter (`--tap <name>`), binary framing, `CONTROL_AUTH`, `KEEP_ALIVE`,
//! and L3/L4 TCP forwarding.

use std::net::SocketAddr;
use std::path::PathBuf;

use agent_remote::{open_system_tap, RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::{
    build_mtls_server_config, init_debug_logging, parse_log_level, DebugLogConfig, LogLevel,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty()
        || matches!(
            args.first().map(String::as_str),
            Some("--help" | "-h" | "help")
        )
    {
        print_usage();
        return Ok(());
    }

    let mut positional: Vec<String> = Vec::new();
    let mut log_level = LogLevel::Info;
    let mut log_file: Option<PathBuf> = None;
    let mut tap_name: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--log-level" if i + 1 < args.len() => {
                log_level = parse_log_level(&args[i + 1])?;
                i += 2;
            }
            "--log-file" if i + 1 < args.len() => {
                log_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--tap" if i + 1 < args.len() => {
                tap_name = Some(args[i + 1].clone());
                i += 2;
            }
            other if other.starts_with("--") => {
                eprintln!("Unknown option '{other}'");
                print_usage();
                return Ok(());
            }
            val => {
                positional.push(val.to_string());
                i += 1;
            }
        }
    }

    if positional.len() < 4 {
        print_usage();
        return Ok(());
    }

    let mut log_cfg = DebugLogConfig::new("agent-remote", log_level);
    if let Some(ref path) = log_file {
        log_cfg = log_cfg.with_log_file(path);
    }
    init_debug_logging(&log_cfg)?;

    let bind_addr: SocketAddr = positional[0].parse()?;
    let server_cert = PathBuf::from(&positional[1]);
    let server_key = PathBuf::from(&positional[2]);
    let client_ca = PathBuf::from(&positional[3]);

    let tls_config = build_mtls_server_config(&server_cert, &server_key, &client_ca, None)?;
    let mut srv_cfg = RemoteServerConfig::new(bind_addr, tls_config);
    if let Some(ref tap_dev) = tap_name {
        let tap = open_system_tap(tap_dev)?;
        tracing::info!(tap = tap.interface_name(), "attached virtual L2 TAP device");
        srv_cfg = srv_cfg.with_tap_device(tap);
    }

    let server = RemoteTunnelServer::bind(srv_cfg).await?;
    println!(
        "agent-remote v{} listening on {} (TLS 1.3 mTLS, protocol v{}, log_level={:?}, log_file={:?})",
        env!("CARGO_PKG_VERSION"),
        server.local_addr(),
        plc_bridge_proto::PROTOCOL_VERSION,
        log_level,
        log_file
    );

    let handle = server.spawn();
    tokio::signal::ctrl_c().await?;
    tracing::info!("SIGINT received: shutting down agent-remote");
    handle.shutdown().await;
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: agent-remote <bind_addr> <server_cert.pem> <server_key.pem> <client_ca.pem> [OPTIONS]\n\n\
         OPTIONS:\n\
           --tap <name>                             Attach a system L2 TAP adapter (Linux IFF_TAP)\n\
           --log-level <trace|debug|info|warn|error>  Debug verbosity level (default: info, or RUST_LOG)\n\
           --log-file <path>                        Write connection debug logs to file\n\n\
         Example:\n\
           agent-remote 0.0.0.0:443 ./certs/server.crt ./certs/server.key ./certs/ca.crt --log-level debug --log-file ./remote-debug.log"
    );
}
