//! Cloud-side TCP forwarder (`RemoteTcpForwarder`) exposing a local TCP port inside
//! the cloud VM (e.g. port 102 for TIA Portal / S7comm) and tunneling each accepted
//! client connection over `TCP_OPEN` / `TCP_DATA` / `TCP_CLOSE` to a connected station.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use plc_bridge_proto::{MsgType, TcpCloseReason, TcpOpenRequest, TunnelFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::server::{RemoteServerError, RemoteServerHandle};

const CLOUD_READ_CHUNK_BYTES: usize = 16 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 64;

enum InboundStreamEvent {
    Data(Bytes),
    Close(Option<TcpCloseReason>),
}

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
    let next_tcp_session = Arc::new(AtomicU32::new(10_000));
    let active_streams: Arc<RwLock<HashMap<u32, mpsc::Sender<InboundStreamEvent>>>> =
        Arc::new(RwLock::new(HashMap::new()));

    // Demux inbound TCP_DATA / TCP_CLOSE frames from the station to active cloud TCP sockets.
    let mut inbound_rx = server.subscribe_inbound_frames();
    let demux_station = station_id.clone();
    let demux_streams = Arc::clone(&active_streams);
    let demux_shutdown = shutdown.clone();
    let demux_task = tokio::spawn(async move {
        loop {
            let item = tokio::select! {
                _ = demux_shutdown.cancelled() => break,
                res = inbound_rx.recv() => match res {
                    Ok(pair) => pair,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            };

            let (src_station, frame) = item;
            if src_station != demux_station {
                continue;
            }

            let sid = frame.header.session_id;
            match frame.header.msg_type {
                MsgType::TcpData => {
                    let tx_opt = { demux_streams.read().await.get(&sid).cloned() };
                    if let Some(tx) = tx_opt {
                        let _ = tx.send(InboundStreamEvent::Data(frame.payload)).await;
                    }
                }
                MsgType::TcpClose => {
                    let reason = frame.parse_tcp_close_reason().ok().flatten();
                    let tx_opt = { demux_streams.write().await.remove(&sid) };
                    if let Some(tx) = tx_opt {
                        let _ = tx.send(InboundStreamEvent::Close(reason)).await;
                    }
                }
                _ => {}
            }
        }
    });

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
                    let sid = next_tcp_session.fetch_add(1, Ordering::Relaxed);
                    let conn_server = server.clone();
                    let conn_station = station_id.clone();
                    let conn_ip = target_plc_ip.clone();
                    let conn_streams = Arc::clone(&active_streams);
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
                            conn_streams,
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
        demux_task.abort();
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
    active_streams: Arc<RwLock<HashMap<u32, mpsc::Sender<InboundStreamEvent>>>>,
    shutdown: CancellationToken,
) {
    let _ = stream.set_nodelay(true);

    let (ev_tx, mut ev_rx) = mpsc::channel::<InboundStreamEvent>(STREAM_CHANNEL_CAPACITY);
    active_streams.write().await.insert(session_id, ev_tx);

    // Send TCP_OPEN { ip, port } through the station's mTLS tunnel
    let open_req = TcpOpenRequest::new(&target_plc_ip, target_plc_port);
    let Ok(open_frame) = TunnelFrame::tcp_open(session_id, &open_req) else {
        active_streams.write().await.remove(&session_id);
        return;
    };
    if !server.send_to_station(&station_id, open_frame).await {
        debug!(%peer, %station_id, "cannot open TCP proxy: station not connected");
        active_streams.write().await.remove(&session_id);
        return;
    }

    let (mut reader, mut writer) = stream.into_split();
    let writer_cancel = shutdown.child_token();
    let reader_cancel = writer_cancel.clone();

    let writer_task = tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                _ = writer_cancel.cancelled() => break,
                next = ev_rx.recv() => match next {
                    Some(e) => e,
                    None => break,
                }
            };

            match ev {
                InboundStreamEvent::Data(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        writer_cancel.cancel();
                        break;
                    }
                }
                InboundStreamEvent::Close(reason) => {
                    match reason {
                        None | Some(TcpCloseReason::Normal) => {
                            let _ = writer.shutdown().await;
                        }
                        Some(_) => {
                            // Immediate teardown on ConnectFailed / PolicyDenied / Timeout / Reset
                            drop(writer);
                            writer_cancel.cancel();
                        }
                    }
                    break;
                }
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
                        break;
                    }
                }
            }
            Err(_) => {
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
    active_streams.write().await.remove(&session_id);
}
