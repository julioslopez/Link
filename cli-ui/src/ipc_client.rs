//! Unprivileged IPC client communicating with `agent-local` over Unix Domain Socket
//! (Linux/macOS) or Windows Named Pipe (`\\.\pipe\plc-bridge`).

use plc_bridge_core::{IpcCommand, IpcResponse};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Errors produced by [`IpcClient`].
#[derive(Debug, Error)]
pub enum IpcClientError {
    #[error("failed to connect to agent-local IPC endpoint '{endpoint}': {source}")]
    Connect {
        endpoint: String,
        #[source]
        source: std::io::Error,
    },

    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC server closed connection before replying")]
    EmptyResponse,
}

/// Sends a single [`IpcCommand`] to a running `agent-local` daemon and returns its [`IpcResponse`].
#[cfg(unix)]
pub async fn send_ipc_command(
    socket_path: &str,
    command: &IpcCommand,
) -> Result<IpcResponse, IpcClientError> {
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|source| IpcClientError::Connect {
            endpoint: socket_path.to_string(),
            source,
        })?;
    exchange_ipc_line(stream, command).await
}

/// Sends a single [`IpcCommand`] over a Windows Named Pipe (`\\.\pipe\plc-bridge`).
#[cfg(windows)]
pub async fn send_ipc_command(
    pipe_name: &str,
    command: &IpcCommand,
) -> Result<IpcResponse, IpcClientError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let stream = ClientOptions::new()
        .open(pipe_name)
        .map_err(|source| IpcClientError::Connect {
            endpoint: pipe_name.to_string(),
            source,
        })?;
    exchange_ipc_line(stream, command).await
}

async fn exchange_ipc_line<S>(
    stream: S,
    command: &IpcCommand,
) -> Result<IpcResponse, IpcClientError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut payload = serde_json::to_string(command)?;
    payload.push('\n');

    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut response_line = String::new();
    let n = reader.read_line(&mut response_line).await?;
    if n == 0 || response_line.trim().is_empty() {
        return Err(IpcClientError::EmptyResponse);
    }

    Ok(serde_json::from_str(response_line.trim())?)
}
