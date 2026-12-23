//! Cloud-side TCP forwarder (`RemoteTcpForwarder`) exposing a local TCP port inside
//! the cloud VM (e.g. port 102 for TIA Portal / S7comm) and tunneling each accepted
//! client connection over `TCP_OPEN` / `TCP_DATA` / `TCP_CLOSE` to a connected station
//! using lossless per-session backpressure channels.

use std::net::SocketAddr;

use bytes::Bytes;
use plc_bridge_proto::{MsgType, TcpCloseReason, TcpOpenRequest, TunnelFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::server::{RemoteServerError, RemoteServerHandle};

const CLOUD_READ_CHUNK_BYTES: usize = 16 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 128;

/// Handle to a running [`RemoteTcpForwarder`] listener in `agent-remote`.
pub struct RemoteTcpForwarderHandle {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl RemoteTcpForwarderHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Binds a TCP listener inside the cloud VM that forwards every accepted client connection
/// through `server` to `station_id`'s local PLC endpoint (`target_plc_ip:target_plc_port`).
pub async fn spawn_remote_tcp_forwarder(
    bind_addr: SocketAddr,
    server: RemoteServerHandle,
    station_id: impl Into<String>,
    target_plc_ip: impl Into<String>,
    target_plc_port: u16,
) -> Result<RemoteTcpForwarderHandle, RemoteServerError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let shutdown = CancellationToken::new();

    let station_id = station_id.into();
    let target_plc_ip = target_plc_ip.into();
    info!(
        %local_addr,
        station = %station_id,
        target = %format!("{target_plc_ip}:{target_plc_port}"),
        "cloud TCP forwarder listening"
    );

    let accept_shutdown = shutdown.clone();
    let task = tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            let accept_res = tokio::select! {
                _ = accept_shutdown.cancelled() => break,
                res = listener.accept() => res,
            };

            match accept_res {
                Ok((stream, peer)) => {
                    // Allocate server-wide unique TCP SessionID to avoid collisions across forwarders.
                    let sid = server.allocate_tcp_session_id();
                    let conn_server = server.clone();
                    let conn_station = station_id.clone();
                    let conn_ip = target_plc_ip.clone();
                    let conn_shutdown = accept_shutdown.child_token();

                    conn_tasks.retain(|h| !h.is_finished());
                    conn_tasks.push(tokio::spawn(async move {
                        handle_cloud_tcp_client(
                            stream,
                            peer,
                            sid,
                            conn_server,
                            conn_station,
                            conn_ip,
                            target_plc_port,
                            conn_shutdown,
                        )
                        .await;
                    }));
                }
                Err(err) => {
                    warn!(%err, "remote TCP forwarder accept failed");
                }
            }
        }

        for h in conn_tasks {
            let _ = h.await;
        }
    });

    Ok(RemoteTcpForwarderHandle {
        local_addr,
        shutdown,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_cloud_tcp_client(
    stream: TcpStream,
    peer: SocketAddr,
    session_id: u32,
    server: RemoteServerHandle,
    station_id: String,
    target_plc_ip: String,
    target_plc_port: u16,
    shutdown: CancellationToken,
) {
    let _ = stream.set_nodelay(true);

    // Register lossless per-session channel directly on RemoteServerHandle BEFORE sending TCP_OPEN.
    let (frame_tx, mut frame_rx) = mpsc::channel::<TunnelFrame>(STREAM_CHANNEL_CAPACITY);
    server
        .register_tcp_stream(station_id.clone(), session_id, frame_tx)
        .await;

    let open_req = TcpOpenRequest::new(&target_plc_ip, target_plc_port);
    let Ok(open_frame) = TunnelFrame::tcp_open(session_id, &open_req) else {
        server.unregister_tcp_stream(&station_id, session_id).await;
        return;
    };

    debug!(
        %peer,
        station = %station_id,
        session_id,
        target = %format!("{target_plc_ip}:{target_plc_port}"),
        "sending TCP_OPEN through mTLS tunnel"
    );

    if !server.send_to_station(&station_id, open_frame).await {
        warn!(%peer, station = %station_id, session_id, "cannot open TCP proxy: station not connected");
        server.unregister_tcp_stream(&station_id, session_id).await;
        return;
    }

    let (mut reader, mut writer) = stream.into_split();
    let writer_cancel = shutdown.child_token();
    let reader_cancel = writer_cancel.clone();

    let writer_station = station_id.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                _ = writer_cancel.cancelled() => break,
                next = frame_rx.recv() => match next {
                    Some(f) => f,
                    None => break,
                }
            };

            match frame.header.msg_type {
                MsgType::TcpData => {
                    if let Err(err) = writer.write_all(&frame.payload).await {
                        debug!(station = %writer_station, session_id, %err, "cloud TCP write failed");
                        writer_cancel.cancel();
                        break;
                    }
                }
                MsgType::TcpClose => {
                    let reason = frame.parse_tcp_close_reason().ok().flatten();
                    debug!(station = %writer_station, session_id, ?reason, "received TCP_CLOSE from station");
                    match reason {
                        None | Some(TcpCloseReason::Normal) => {
                            let _ = writer.shutdown().await;
                        }
                        Some(_) => {
                            drop(writer);
                            writer_cancel.cancel();
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
    });

    let mut buf = vec![0u8; CLOUD_READ_CHUNK_BYTES];
    loop {
        let read_res = tokio::select! {
            _ = reader_cancel.cancelled() => break,
            res = reader.read(&mut buf) => res,
        };

        match read_res {
            Ok(0) => {
                debug!(station = %station_id, session_id, "cloud client closed write half (FIN)");
                let _ = server
                    .send_to_station(
                        &station_id,
                        TunnelFrame::tcp_close(session_id, Some(TcpCloseReason::Normal)),
                    )
                    .await;
                break;
            }
            Ok(n) => {
                if let Ok(frame) =
                    TunnelFrame::tcp_data(session_id, Bytes::copy_from_slice(&buf[..n]))
                {
                    if !server.send_to_station(&station_id, frame).await {
                        warn!(station = %station_id, session_id, "failed forwarding cloud TCP_DATA to station");
                        break;
                    }
                }
            }
            Err(err) => {
                debug!(station = %station_id, session_id, %err, "cloud client TCP read error");
                let _ = server
                    .send_to_station(
                        &station_id,
                        TunnelFrame::tcp_close(session_id, Some(TcpCloseReason::RemoteReset)),
                    )
                    .await;
                break;
            }
        }
    }

    let _ = writer_task.await;
    server.unregister_tcp_stream(&station_id, session_id).await;
}
