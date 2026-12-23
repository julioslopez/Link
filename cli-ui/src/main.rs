//! `cli-ui`: Multi-Station PLC Cloud Bridge local Graphical UI & IPC CLI.
//!
//! Modes:
//! - `cli-ui [gui] [--config ./config-examples/stations.json] [--bind 127.0.0.1:8787]`
//!   Starts the reactive local dashboard UI backed by `MultiStationManager` + `PcapL2Backend`
//!   and cleanly disconnects all active tunnels on Ctrl-C / shutdown.
//! - `cli-ui ipc --socket <path> <list|connect <id>|disconnect <id>|disconnect-all>`
//!   Controls a running privileged `agent-local` daemon over Unix Socket / Named Pipe.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use agent_local::{PcapL2Backend, WorkerConfig};
use cli_ui::{send_ipc_command, spawn_ui_server, UiController};
use plc_bridge_core::{
    init_debug_logging, parse_log_level, DebugLogConfig, IpcCommand, L2CaptureBackend, LogLevel,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if matches!(args.first().map(String::as_str), Some("--help" | "-h" | "help")) {
        print_usage();
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("ipc") {
        return run_ipc_cli(&args[1..]).await;
    }

    run_gui_mode(&args).await
}

async fn run_gui_mode(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut config_path = PathBuf::from("./config-examples/stations.json");
    let mut bind_addr: SocketAddr = "127.0.0.1:8787".parse()?;
    let mut l3_only = false;
    let mut log_level = LogLevel::Info;
    let mut log_file: Option<PathBuf> = None;

    let mut i = if args.first().map(String::as_str) == Some("gui") {
        1
    } else {
        0
    };
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].parse()?;
                i += 2;
            }
            "--log-level" if i + 1 < args.len() => {
                log_level = parse_log_level(&args[i + 1])?;
                i += 2;
            }
            "--log-file" if i + 1 < args.len() => {
                log_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--l3-only" => {
                l3_only = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown option '{other}'");
                print_usage();
                return Ok(());
            }
        }
    }

    let mut log_cfg = DebugLogConfig::new("cli-ui", log_level);
    if let Some(ref path) = log_file {
        log_cfg = log_cfg.with_log_file(path);
    }
    init_debug_logging(&log_cfg)?;

    let l2_backend: Arc<dyn L2CaptureBackend> = Arc::new(PcapL2Backend::new());
    let controller = UiController::from_file(
        &config_path,
        WorkerConfig::default(),
        l2_backend,
        !l3_only,
    )?;

    let server = spawn_ui_server(bind_addr, Arc::clone(&controller)).await?;
    println!(
        "PLC Cloud Bridge UI v{} running at {}\nConfig: {}\nLog: level={:?}, file={:?}\nPress Ctrl+C to cleanly disconnect all active tunnels and exit.",
        env!("CARGO_PKG_VERSION"),
        server.url(),
        config_path.display(),
        log_level,
        log_file
    );

    tokio::signal::ctrl_c().await?;
    println!("\nShutting down UI and closing all active station tunnels...");
    server.shutdown().await;
    controller.shutdown().await;
    println!("All tunnels closed cleanly.");
    Ok(())
}

async fn run_ipc_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let default_socket = if cfg!(windows) {
        r"\\.\pipe\plc-bridge".to_string()
    } else {
        "/var/run/plc-bridge.sock".to_string()
    };

    let mut socket = default_socket;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--socket" && i + 1 < args.len() {
            socket = args[i + 1].clone();
            i += 2;
        } else {
            positional.push(&args[i]);
            i += 1;
        }
    }

    let cmd = match positional.as_slice() {
        ["list"] => IpcCommand::ListStations,
        ["connect", id] => IpcCommand::Connect {
            id: (*id).to_string(),
        },
        ["disconnect", id] => IpcCommand::Disconnect {
            id: (*id).to_string(),
        },
        ["disconnect-all"] => IpcCommand::DisconnectAll,
        _ => {
            print_usage();
            return Ok(());
        }
    };

    let response = send_ipc_command(&socket, &cmd).await?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

fn print_usage() {
    println!(
        "PLC Cloud Bridge UI & IPC CLI v{}\n\n\
         USAGE:\n\
           cli-ui [gui] [--config <stations.json>] [--bind 127.0.0.1:8787] [--l3-only] [--log-level <trace|debug|info|warn|error>] [--log-file <path>]\n\
           cli-ui ipc [--socket <path>] <list | connect <id> | disconnect <id> | disconnect-all>",
        env!("CARGO_PKG_VERSION")
    );
}
