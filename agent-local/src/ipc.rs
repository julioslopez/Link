//! Local IPC server exposing [`IpcCommand`] over Unix Domain Socket (Linux/macOS)
//! or Windows Named Pipe (`\\.\pipe\plc-bridge`) per Section 1.1 & Roadmap Step 4.
//!
//! Uses newline-delimited JSON (`NDJSON`) request/response framing for unprivileged
//! CLI and UI clients.

use std::path::PathBuf;
use std::sync::Arc;

use plc_bridge_core::traits::{StationManager, TunnelConnector};
use plc_bridge_core::{IpcCommand, IpcResponse};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::manager::MultiStationManager;

/// Errors returned when starting or running the local IPC server.
#[derive(Debug, Error)]
pub enum IpcServerError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Handle to a running local IPC server task.
pub struct IpcServerHandle {
    endpoint: String,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl IpcServerHandle {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Processes a single [`IpcCommand`] against [`MultiStationManager`].
pub async fn dispatch_ipc_command<C>(
    manager: &MultiStationManager<C>,
    cmd: IpcCommand,
) -> IpcResponse
where
    C: TunnelConnector + 'static,
{
    match cmd {
        IpcCommand::ListStations => match manager.list_stations().await {
            Ok(stations) => IpcResponse::Stations { stations },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcCommand::Connect { id } => match manager.connect_station(&id).await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcCommand::Disconnect { id } => match manager.disconnect_station(&id).await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcCommand::DisconnectAll => match manager.disconnect_all().await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcCommand::AddStation { profile } => match manager.add_station(profile).await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
    }
}

/// Starts the local IPC server on a Unix Domain Socket (Linux/macOS) or Named Pipe (Windows).
#[cfg(unix)]
pub async fn spawn_ipc_server<C>(
    socket_path: impl Into<String>,
    manager: Arc<MultiStationManager<C>>,
) -> Result<IpcServerHandle, IpcServerError>
where
    C: TunnelConnector + 'static,
{
    use tokio::net::UnixListener;

    let endpoint = socket_path.into();
    let path = PathBuf::from(&endpoint);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }

    let listener = UnixListener::bind(&path)?;
    let shutdown = CancellationToken::new();
    let loop_shutdown = shutdown.clone();
    let cleanup_path = path.clone();

    info!(socket = %endpoint, "agent-local Unix IPC server listening");

    let task = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = loop_shutdown.cancelled() => break,
                res = listener.accept() => res,
            };

            match accept_res {
                Ok((stream, _addr)) => {
                    let conn_mgr = Arc::clone(&manager);
                    let conn_shutdown = loop_shutdown.child_token();
                    tokio::spawn(async move {
                        handle_ipc_stream(stream, conn_mgr, conn_shutdown).await;
                    });
                }
                Err(err) => {
                    warn!(%err, "IPC accept failed");
                }
            }
        }

        let _ = std::fs::remove_file(&cleanup_path);
    });

    Ok(IpcServerHandle {
        endpoint,
        shutdown,
        task,
    })
}

/// Starts the local IPC server on a Windows Named Pipe (`\\.\pipe\plc-bridge`).
#[cfg(windows)]
pub async fn spawn_ipc_server<C>(
    pipe_name: impl Into<String>,
    manager: Arc<MultiStationManager<C>>,
) -> Result<IpcServerHandle, IpcServerError>
where
    C: TunnelConnector + 'static,
{
    use tokio::net::windows::named_pipe::ServerOptions;

    let endpoint = pipe_name.into();
    let first_pipe = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&endpoint)?;

    let shutdown = CancellationToken::new();
    let loop_shutdown = shutdown.clone();
    let pipe_endpoint = endpoint.clone();

    info!(pipe = %endpoint, "agent-local Windows Named Pipe IPC server listening");

    let task = tokio::spawn(async move {
        let mut server = first_pipe;
        loop {
            let connected = tokio::select! {
                _ = loop_shutdown.cancelled() => break,
                res = server.connect() => res,
            };

            if let Err(err) = connected {
                warn!(%err, "Named Pipe connect failed");
                break;
            }

            let connected_pipe = server;
            let conn_mgr = Arc::clone(&manager);
            let conn_shutdown = loop_shutdown.child_token();
            tokio::spawn(async move {
                handle_ipc_stream(connected_pipe, conn_mgr, conn_shutdown).await;
            });

            match ServerOptions::new().create(&pipe_endpoint) {
                Ok(next) => server = next,
                Err(err) => {
                    warn!(%err, "failed to create next Named Pipe instance");
                    break;
                }
            }
        }
    });

    Ok(IpcServerHandle {
        endpoint,
        shutdown,
        task,
    })
}

async fn handle_ipc_stream<S, C>(
    stream: S,
    manager: Arc<MultiStationManager<C>>,
    shutdown: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: TunnelConnector + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let read_res = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = reader.read_line(&mut line) => res,
        };

        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                debug!(%err, "IPC client read error");
                break;
            }
        };

        if n == 0 || line.trim().is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<IpcCommand>(line.trim()) {
            Ok(cmd) => dispatch_ipc_command(&manager, cmd).await,
            Err(err) => IpcResponse::Error {
                message: format!("invalid IPC command JSON: {err}"),
            },
        };

        let mut encoded = match serde_json::to_string(&response) {
            Ok(s) => s,
            Err(_) => break,
        };
        encoded.push('\n');
        if write_half.write_all(encoded.as_bytes()).await.is_err() {
            break;
        }
        let _ = write_half.flush().await;
    }
}
