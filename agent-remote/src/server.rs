//! TLS 1.3 mTLS WebSocket server for `agent-remote` (Roadmap Steps 2, 5 & 6).
//!
//! Handles multiple concurrent station connections with `TCP_NODELAY = true`,
//! validates binary frames using `TunnelCodec`, processes `CONTROL_AUTH` handshakes
//! and `KEEP_ALIVE` heartbeats, enforces session timeouts, bridges optional TAP
//! Layer 2 devices, and provides lossless per-session TCP stream routing with
//! true backpressure for [`crate::tcp_forwarder::spawn_remote_tcp_forwarder`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use plc_bridge_core::{AntiLoopTracker, L2CaptureHandle, TlsError, TunnelCodec};
use plc_bridge_proto::{
    Capability, ControlAuthMessage, MsgType, ProtoError, TcpCloseReason, TunnelFrame,
    KEEP_ALIVE_INTERVAL_MS,
};
use rustls::ServerConfig;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

/// Default server-side inactivity timeout (3x the 5000ms keep-alive interval).
pub const DEFAULT_SERVER_SESSION_TIMEOUT: Duration =
    Duration::from_millis(KEEP_ALIVE_INTERVAL_MS * 3);

/// Errors returned by [`RemoteTunnelServer`].
#[derive(Debug, Error)]
pub enum RemoteServerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS configuration error: {0}")]
    Tls(#[from] TlsError),

    #[error("protocol framing error: {0}")]
    Proto(#[from] ProtoError),

    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
}

/// Configuration for [`RemoteTunnelServer`].
#[derive(Clone)]
pub struct RemoteServerConfig {
    pub bind_addr: SocketAddr,
    pub tls_config: Arc<ServerConfig>,
    pub session_timeout: Duration,
    pub respond_to_keep_alive: bool,
    pub echo_data_frames: bool,
    pub server_version: String,
    /// Optional virtual TAP device bridged with `L2_FRAME` traffic (Phase 3).
    pub tap_device: Option<Arc<dyn L2CaptureHandle>>,
}

impl RemoteServerConfig {
    pub fn new(bind_addr: SocketAddr, tls_config: Arc<ServerConfig>) -> Self {
        Self {
            bind_addr,
            tls_config,
            session_timeout: DEFAULT_SERVER_SESSION_TIMEOUT,
            respond_to_keep_alive: true,
            echo_data_frames: true,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            tap_device: None,
        }
    }

    pub fn with_tap_device(mut self, tap: Arc<dyn L2CaptureHandle>) -> Self {
        self.tap_device = Some(tap);
        self.echo_data_frames = false;
        self
    }

    pub fn with_echo_data_frames(mut self, enabled: bool) -> Self {
        self.echo_data_frames = enabled;
        self
    }
}

/// Runtime metadata for an authenticated station connected to [`RemoteTunnelServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedStation {
    pub session_id: u32,
    pub station_id: String,
    pub station_name: String,
    pub peer_addr: SocketAddr,
    pub negotiated_capabilities: Vec<Capability>,
    pub keep_alives_received: u64,
    pub data_frames_received: u64,
}

struct ServerMetrics {
    clients: RwLock<HashMap<u32, ConnectedStation>>,
    /// Maps `station_id -> (tunnel_session_id, outbound_tx)` so rapid reconnects
    /// cannot have their sender evicted by a slower closing predecessor.
    station_senders: RwLock<HashMap<String, (u32, mpsc::Sender<TunnelFrame>)>>,
    /// Lossless per-session bounded channels for `TCP_DATA` and `TCP_CLOSE` delivery
    /// with true backpressure (prevents broadcast lag corruption under large downloads).
    tcp_stream_sinks: RwLock<HashMap<(String, u32), mpsc::Sender<TunnelFrame>>>,
    inbound_frames: broadcast::Sender<(String, TunnelFrame)>,
    next_session_id: AtomicU32,
    next_tcp_session_id: AtomicU32,
    rejected_tls_handshakes: AtomicU64,
    total_keep_alives: AtomicU64,
    total_data_frames: AtomicU64,
}

impl ServerMetrics {
    fn new() -> Self {
        let (inbound_frames, _) = broadcast::channel(1024);
        Self {
            clients: RwLock::new(HashMap::new()),
            station_senders: RwLock::new(HashMap::new()),
            tcp_stream_sinks: RwLock::new(HashMap::new()),
            inbound_frames,
            next_session_id: AtomicU32::new(1),
            next_tcp_session_id: AtomicU32::new(10_000),
            rejected_tls_handshakes: AtomicU64::new(0),
            total_keep_alives: AtomicU64::new(0),
            total_data_frames: AtomicU64::new(0),
        }
    }
}

/// Bound TLS 1.3 mTLS WebSocket server ready to run via [`RemoteTunnelServer::spawn`].
pub struct RemoteTunnelServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: RemoteServerConfig,
}

impl RemoteTunnelServer {
    /// Binds a TCP listener on `config.bind_addr` (supports ephemeral port `0`).
    pub async fn bind(config: RemoteServerConfig) -> Result<Self, RemoteServerError> {
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            config,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Starts accepting concurrent mTLS WebSocket station connections in a background task.
    pub fn spawn(self) -> RemoteServerHandle {
        let shutdown = CancellationToken::new();
        let metrics = Arc::new(ServerMetrics::new());
        let acceptor = TlsAcceptor::from(Arc::clone(&self.config.tls_config));
        let local_addr = self.local_addr;
        let tap_anti_loop = Arc::new(AntiLoopTracker::default());

        // Optional TAP reader loop broadcasting cloud VM L2 frames to connected stations.
        let tap_reader_task = self.config.tap_device.clone().map(|tap| {
            let tap_shutdown = shutdown.child_token();
            let tap_metrics = Arc::clone(&metrics);
            let tap_loop_guard = Arc::clone(&tap_anti_loop);
            tokio::spawn(async move {
                info!(tap = tap.interface_name(), "agent-remote TAP capture loop started");
                loop {
                    let frame = tokio::select! {
                        _ = tap_shutdown.cancelled() => break,
                        res = tap.read_frame() => match res {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                debug!(tap = tap.interface_name(), %err, "TAP read_frame stopped");
                                break;
                            }
                        }
                    };
                    if tap_loop_guard.should_suppress_captured(&frame) {
                        trace!(len = frame.len(), "TAP anti-loop suppressed echoed frame");
                        continue;
                    }
                    let ethertype = extract_ethertype(&frame);
                    let Ok(tunnel_frame) = TunnelFrame::l2_frame(0, frame) else {
                        continue;
                    };
                    let senders: Vec<(String, mpsc::Sender<TunnelFrame>)> = {
                        tap_metrics
                            .station_senders
                            .read()
                            .await
                            .iter()
                            .map(|(id, (_, tx))| (id.clone(), tx.clone()))
                            .collect()
                    };
                    for (station_id, tx) in senders {
                        trace!(
                            station = %station_id,
                            ethertype = format_args!("0x{:04X}", ethertype),
                            len = tunnel_frame.payload.len(),
                            "forwarding TAP L2 frame to station tunnel"
                        );
                        if tx.try_send(tunnel_frame.clone()).is_err() {
                            warn!(station = %station_id, "outbound station queue full; dropped TAP L2 frame");
                        }
                    }
                }
            })
        });

        let loop_shutdown = shutdown.clone();
        let loop_metrics = Arc::clone(&metrics);
        let loop_config = self.config.clone();

        let task = tokio::spawn(async move {
            let mut active_tasks: Vec<JoinHandle<()>> = Vec::new();
            info!(%local_addr, "agent-remote mTLS WSS server listening");

            loop {
                tokio::select! {
                    _ = loop_shutdown.cancelled() => {
                        debug!(%local_addr, "agent-remote accept loop cancelled");
                        break;
                    }
                    accept_res = self.listener.accept() => {
                        match accept_res {
                            Ok((tcp_stream, peer_addr)) => {
                                debug!(%peer_addr, "accepted inbound TCP connection");
                                let conn_acceptor = acceptor.clone();
                                let conn_shutdown = loop_shutdown.child_token();
                                let conn_metrics = Arc::clone(&loop_metrics);
                                let conn_config = loop_config.clone();
                                let conn_tap_guard = Arc::clone(&tap_anti_loop);

                                active_tasks.retain(|h| !h.is_finished());
                                active_tasks.push(tokio::spawn(async move {
                                    handle_connection(
                                        tcp_stream,
                                        peer_addr,
                                        conn_acceptor,
                                        conn_config,
                                        conn_metrics,
                                        conn_tap_guard,
                                        conn_shutdown,
                                    )
                                    .await;
                                }));
                            }
                            Err(err) => {
                                warn!(%err, "failed to accept TCP connection");
                            }
                        }
                    }
                }
            }

            if let Some(tap_task) = tap_reader_task {
                if let Some(ref tap) = loop_config.tap_device {
                    let _ = tap.close().await;
                }
                let _ = tap_task.await;
            }

            for handle in active_tasks {
                let _ = handle.await;
            }
        });

        RemoteServerHandle {
            local_addr,
            shutdown,
            metrics,
            task: Arc::new(Mutex::new(Some(task))),
        }
    }
}

/// Cloneable handle to a running [`RemoteTunnelServer`], providing runtime inspection,
/// station-scoped frame dispatch, lossless TCP stream registration, and clean shutdown.
#[derive(Clone)]
pub struct RemoteServerHandle {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl RemoteServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Formats a `wss://` endpoint URL for connecting to this server.
    pub fn wss_url(&self, host: &str) -> String {
        format!("wss://{}:{}/tunnel", host, self.local_addr.port())
    }

    /// Allocates a server-wide unique `SessionID` for multiplexed L3 TCP proxy streams
    /// so multiple [`crate::tcp_forwarder::spawn_remote_tcp_forwarder`] instances never collide.
    pub fn allocate_tcp_session_id(&self) -> u32 {
        self.metrics
            .next_tcp_session_id
            .fetch_add(1, Ordering::Relaxed)
    }

    /// Registers a lossless per-session channel receiving `TCP_DATA` / `TCP_CLOSE` frames
    /// for `(station_id, session_id)` with true backpressure.
    pub async fn register_tcp_stream(
        &self,
        station_id: String,
        session_id: u32,
        tx: mpsc::Sender<TunnelFrame>,
    ) {
        self.metrics
            .tcp_stream_sinks
            .write()
            .await
            .insert((station_id, session_id), tx);
    }

    /// Unregisters a previously registered per-session TCP stream channel.
    pub async fn unregister_tcp_stream(&self, station_id: &str, session_id: u32) {
        self.metrics
            .tcp_stream_sinks
            .write()
            .await
            .remove(&(station_id.to_string(), session_id));
    }

    /// Returns a snapshot of all currently authenticated stations.
    pub async fn connected_stations(&self) -> Vec<ConnectedStation> {
        self.metrics.clients.read().await.values().cloned().collect()
    }

    /// Sends a [`TunnelFrame`] directly to a connected station identified by `station_id`.
    /// Returns `false` if the station is not currently connected.
    pub async fn send_to_station(&self, station_id: &str, frame: TunnelFrame) -> bool {
        let tx_opt = {
            self.metrics
                .station_senders
                .read()
                .await
                .get(station_id)
                .map(|(_, tx)| tx.clone())
        };
        match tx_opt {
            Some(tx) => tx.send(frame).await.is_ok(),
            None => false,
        }
    }

    /// Subscribes to all non-control data frames received from connected stations:
    /// `(station_id, TunnelFrame)`.
    pub fn subscribe_inbound_frames(&self) -> broadcast::Receiver<(String, TunnelFrame)> {
        self.metrics.inbound_frames.subscribe()
    }

    pub fn rejected_tls_handshakes(&self) -> u64 {
        self.metrics.rejected_tls_handshakes.load(Ordering::Relaxed)
    }

    pub fn total_keep_alives(&self) -> u64 {
        self.metrics.total_keep_alives.load(Ordering::Relaxed)
    }

    pub fn total_data_frames(&self) -> u64 {
        self.metrics.total_data_frames.load(Ordering::Relaxed)
    }

    /// Signals graceful shutdown without awaiting completion.
    pub fn cancel(&self) {
        self.shutdown.cancel();
    }

    /// Signals shutdown and awaits teardown of the accept loop and all active connections.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let task_opt = self.task.lock().await.take();
        if let Some(task) = task_opt {
            let _ = task.await;
        }
    }
}

async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    config: RemoteServerConfig,
    metrics: Arc<ServerMetrics>,
    tap_anti_loop: Arc<AntiLoopTracker>,
    shutdown: CancellationToken,
) {
    // Section 4.1: Disable Nagle's Algorithm on all WebSocket sockets.
    if let Err(err) = tcp_stream.set_nodelay(true) {
        warn!(%peer_addr, %err, "failed to set TCP_NODELAY on accepted socket");
        return;
    }

    let tls_stream = match tokio::select! {
        _ = shutdown.cancelled() => return,
        res = acceptor.accept(tcp_stream) => res,
    } {
        Ok(stream) => {
            debug!(%peer_addr, "TLS 1.3 mTLS handshake succeeded");
            stream
        }
        Err(err) => {
            metrics
                .rejected_tls_handshakes
                .fetch_add(1, Ordering::Relaxed);
            warn!(%peer_addr, %err, "mTLS handshake rejected by server");
            return;
        }
    };

    let mut ws = match tokio::select! {
        _ = shutdown.cancelled() => return,
        res = tokio_tungstenite::accept_async(tls_stream) => res,
    } {
        Ok(ws) => {
            debug!(%peer_addr, "WebSocket upgrade succeeded");
            ws
        }
        Err(err) => {
            warn!(%peer_addr, %err, "WebSocket upgrade failed");
            return;
        }
    };

    let codec = TunnelCodec::default();
    let mut authenticated_session: Option<(u32, String)> = None;
    let (out_tx, mut out_rx) = mpsc::channel::<TunnelFrame>(512);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                debug!(%peer_addr, "closing station WebSocket due to server shutdown");
                let _ = ws.close(None).await;
                break;
            }
            maybe_out = out_rx.recv() => {
                let Some(frame) = maybe_out else {
                    break;
                };
                if let Ok(bytes) = codec.encode_message(&frame) {
                    if let Err(err) = ws.send(Message::Binary(bytes)).await {
                        debug!(%peer_addr, %err, "failed sending binary frame to station");
                        break;
                    }
                }
            }
            res = tokio::time::timeout(config.session_timeout, ws.next()) => {
                let next_msg = match res {
                    Ok(Some(Ok(msg))) => msg,
                    Ok(Some(Err(err))) => {
                        debug!(%peer_addr, %err, "WebSocket read error");
                        break;
                    }
                    Ok(None) => {
                        debug!(%peer_addr, "station WebSocket stream closed by peer");
                        break;
                    }
                    Err(_) => {
                        warn!(%peer_addr, timeout = ?config.session_timeout, "session timed out waiting for client frame");
                        let _ = ws.close(None).await;
                        break;
                    }
                };

                match next_msg {
                    Message::Binary(payload) => {
                        let frame = match codec.decode_message(&payload) {
                            Ok(f) => f,
                            Err(err) => {
                                warn!(%peer_addr, %err, "invalid binary tunnel frame received");
                                if authenticated_session.is_none() {
                                    let nack = ControlAuthMessage::Nack {
                                        code: 400,
                                        reason: err.to_string(),
                                    };
                                    if let Ok(nack_frame) = TunnelFrame::control_auth(0, &nack) {
                                        if let Ok(bytes) = codec.encode_message(&nack_frame) {
                                            let _ = ws.send(Message::Binary(bytes)).await;
                                        }
                                    }
                                }
                                break;
                            }
                        };

                        match frame.header.msg_type {
                            MsgType::ControlAuth => match frame.parse_control_auth() {
                                Ok(ControlAuthMessage::Handshake {
                                    station_id,
                                    capabilities,
                                    metadata,
                                    ..
                                }) => {
                                    let session_id =
                                        metrics.next_session_id.fetch_add(1, Ordering::Relaxed);
                                    authenticated_session = Some((session_id, station_id.clone()));

                                    let ack = ControlAuthMessage::Ack {
                                        server_version: config.server_version.clone(),
                                        negotiated_capabilities: capabilities.clone(),
                                        assigned_session_id: session_id,
                                    };
                                    let ack_frame = match TunnelFrame::control_auth(session_id, &ack) {
                                        Ok(f) => f,
                                        Err(_) => break,
                                    };
                                    let encoded = match codec.encode_message(&ack_frame) {
                                        Ok(b) => b,
                                        Err(_) => break,
                                    };
                                    if ws.send(Message::Binary(encoded)).await.is_err() {
                                        break;
                                    }

                                    info!(
                                        %peer_addr,
                                        station = %station_id,
                                        session_id,
                                        nic = %metadata.nic_name,
                                        "station authenticated via CONTROL_AUTH"
                                    );

                                    let info = ConnectedStation {
                                        session_id,
                                        station_id: station_id.clone(),
                                        station_name: metadata.station_name,
                                        peer_addr,
                                        negotiated_capabilities: capabilities,
                                        keep_alives_received: 0,
                                        data_frames_received: 0,
                                    };
                                    metrics.clients.write().await.insert(session_id, info);
                                    metrics
                                        .station_senders
                                        .write()
                                        .await
                                        .insert(station_id, (session_id, out_tx.clone()));
                                }
                                Ok(_) | Err(_) => {
                                    warn!(%peer_addr, "rejected invalid CONTROL_AUTH message");
                                    let nack = ControlAuthMessage::Nack {
                                        code: 401,
                                        reason: "expected CONTROL_AUTH handshake".into(),
                                    };
                                    if let Ok(nack_frame) = TunnelFrame::control_auth(0, &nack) {
                                        if let Ok(bytes) = codec.encode_message(&nack_frame) {
                                            let _ = ws.send(Message::Binary(bytes)).await;
                                        }
                                    }
                                    break;
                                }
                            },
                            MsgType::KeepAlive => {
                                let Some((session_id, ref station_id)) = authenticated_session else {
                                    break;
                                };
                                trace!(station = %station_id, session_id, "received KEEP_ALIVE");
                                metrics.total_keep_alives.fetch_add(1, Ordering::Relaxed);
                                if let Some(client) = metrics.clients.write().await.get_mut(&session_id) {
                                    client.keep_alives_received += 1;
                                }
                                if config.respond_to_keep_alive {
                                    let reply = TunnelFrame::keep_alive(session_id);
                                    if let Ok(bytes) = codec.encode_message(&reply) {
                                        if ws.send(Message::Binary(bytes)).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            MsgType::L2Frame | MsgType::TcpOpen | MsgType::TcpData | MsgType::TcpClose => {
                                let Some((session_id, ref station_id)) = authenticated_session else {
                                    break;
                                };
                                metrics.total_data_frames.fetch_add(1, Ordering::Relaxed);
                                if let Some(client) = metrics.clients.write().await.get_mut(&session_id) {
                                    client.data_frames_received += 1;
                                }

                                // Lossless per-session TCP routing with real backpressure.
                                if matches!(frame.header.msg_type, MsgType::TcpData | MsgType::TcpClose) {
                                    let stream_sid = frame.header.session_id;
                                    let sink_opt = if frame.header.msg_type == MsgType::TcpClose {
                                        metrics
                                            .tcp_stream_sinks
                                            .write()
                                            .await
                                            .remove(&(station_id.clone(), stream_sid))
                                    } else {
                                        metrics
                                            .tcp_stream_sinks
                                            .read()
                                            .await
                                            .get(&(station_id.clone(), stream_sid))
                                            .cloned()
                                    };

                                    if let Some(sink) = sink_opt {
                                        let _ = sink.send(frame.clone()).await;
                                    }
                                }

                                // Notify any cloud-side observers (e.g. tests or monitors).
                                let _ = metrics
                                    .inbound_frames
                                    .send((station_id.clone(), frame.clone()));

                                // Inject L2 frames onto optional TAP virtual NIC with anti-loop guard.
                                if frame.header.msg_type == MsgType::L2Frame {
                                    let et = extract_ethertype(&frame.payload);
                                    trace!(
                                        station = %station_id,
                                        ethertype = format_args!("0x{:04X}", et),
                                        len = frame.payload.len(),
                                        "received L2_FRAME from station"
                                    );
                                    if let Some(ref tap) = config.tap_device {
                                        tap_anti_loop.record_injected(&frame.payload);
                                        if let Err(err) = tap.inject_frame(&frame.payload).await {
                                            warn!(%peer_addr, station = %station_id, %err, "TAP inject_frame failed");
                                        }
                                    }
                                }

                                if config.echo_data_frames {
                                    if let Ok(bytes) = codec.encode_message(&frame) {
                                        if ws.send(Message::Binary(bytes)).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Message::Ping(data) => {
                        if ws.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => {
                        let _ = ws.close(None).await;
                        break;
                    }
                    Message::Text(_) | Message::Frame(_) => {
                        warn!(%peer_addr, "unexpected non-binary WebSocket message; closing session");
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }
        }
    }

    if let Some((session_id, station_id)) = authenticated_session {
        info!(%peer_addr, station = %station_id, session_id, "station disconnected from agent-remote");
        metrics.clients.write().await.remove(&session_id);

        // Guard against reconnect race: only evict sender if it still belongs to this session_id.
        let mut evicted_current = false;
        {
            let mut senders = metrics.station_senders.write().await;
            if let Some((current_sid, _)) = senders.get(&station_id) {
                if *current_sid == session_id {
                    senders.remove(&station_id);
                    evicted_current = true;
                }
            }
        }

        // Notify any active cloud-side TCP forwarder streams that this station dropped.
        if evicted_current {
            let orphaned: Vec<(u32, mpsc::Sender<TunnelFrame>)> = {
                let mut sinks = metrics.tcp_stream_sinks.write().await;
                let keys: Vec<(String, u32)> = sinks
                    .keys()
                    .filter(|(st, _)| st == &station_id)
                    .cloned()
                    .collect();
                keys.into_iter()
                    .filter_map(|k| sinks.remove(&k).map(|tx| (k.1, tx)))
                    .collect()
            };
            for (stream_sid, tx) in orphaned {
                let _ = tx
                    .send(TunnelFrame::tcp_close(
                        stream_sid,
                        Some(TcpCloseReason::RemoteReset),
                    ))
                    .await;
            }
        }
    }
}

fn extract_ethertype(frame: &[u8]) -> u16 {
    if frame.len() >= 14 {
        u16::from_be_bytes([frame[12], frame[13]])
    } else {
        0
    }
}
