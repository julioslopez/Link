//! Per-station Layer 3 / Layer 4 Hybrid TCP Proxy (`TcpProxyManager`) for S7comm / S7comm Plus
//! (TCP port `102` and configurable allowed ports in `LocalNetworkConfig`).
//!
//! Multiplexes multiple concurrent TCP streams keyed by `SessionID` over the station's
//! single mTLS WebSocket tunnel with:
//! - Strict allowlist enforcement (ports, subnets, and Windows noise rejection)
//! - `TCP_NODELAY = true` on all proxied PLC sockets (Section 4.1)
//! - Bounded per-stream backpressure channels
//! - Graceful half-close (`FIN` via `AsyncWriteExt::shutdown`) vs immediate abort (`RST`/`KillSwitch`)
//! - Configurable connect timeout and `AuditEventType::TcpOpen` JSONL audit logging.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use plc_bridge_core::traits::AuditLogger;
use plc_bridge_core::{
    AuditEvent, AuditEventType, JsonlAuditLogger, L2FilterRules, LocalNetworkConfig,
};
use plc_bridge_proto::{TcpCloseReason, TcpOpenRequest, TunnelFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Default timeout when dialing a local PLC TCP endpoint.
pub const DEFAULT_PLC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-stream bounded write queue capacity enforcing backpressure toward the tunnel.
const PER_STREAM_WRITE_QUEUE_CAPACITY: usize = 64;

/// Chunk size read from each local PLC TCP socket per `TCP_DATA` frame (16 KiB).
const PLC_READ_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug)]
enum StreamWriteCmd {
    Data(Bytes),
    GracefulClose,
}

struct ActiveTcpSession {
    write_tx: mpsc::Sender<StreamWriteCmd>,
    cancel: CancellationToken,
}

/// Multiplexes concurrent local PLC TCP streams for one station over its mTLS tunnel.
pub struct TcpProxyManager {
    station_id: String,
    filter_rules: L2FilterRules,
    connect_timeout: Duration,
    tunnel_outbound_tx: mpsc::Sender<TunnelFrame>,
    audit_logger: Option<Arc<JsonlAuditLogger>>,
    sessions: Arc<RwLock<HashMap<u32, ActiveTcpSession>>>,
    parent_cancel: CancellationToken,
}

impl TcpProxyManager {
    pub fn new(
        station_id: impl Into<String>,
        local_network: &LocalNetworkConfig,
        connect_timeout: Duration,
        tunnel_outbound_tx: mpsc::Sender<TunnelFrame>,
        audit_logger: Option<Arc<JsonlAuditLogger>>,
        parent_cancel: CancellationToken,
    ) -> Self {
        Self {
            station_id: station_id.into(),
            filter_rules: L2FilterRules::from_network_config(local_network),
            connect_timeout,
            tunnel_outbound_tx,
            audit_logger,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            parent_cancel,
        }
    }

    /// Returns the number of currently active multiplexed TCP streams.
    pub async fn active_session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Handles an inbound `MsgType::TcpOpen` (`{ip, port}`) request for `session_id`.
    ///
    /// Validates target against station policy, opens a native TCP socket (`TCP_NODELAY = true`),
    /// logs `TCP_OPEN` to the JSONL audit log, and spawns bidirectional reader/writer tasks.
    pub async fn handle_tcp_open(&self, session_id: u32, request: TcpOpenRequest) {
        let Ok(ip_addr) = request.ip.parse::<IpAddr>() else {
            warn!(
                station = %self.station_id,
                session_id,
                ip = %request.ip,
                "TCP_OPEN invalid IP address"
            );
            let _ = self
                .tunnel_outbound_tx
                .send(TunnelFrame::tcp_close(
                    session_id,
                    Some(TcpCloseReason::ProtocolError),
                ))
                .await;
            return;
        };

        // Enforce station allowlist (ports + subnets + Windows noise drop)
        let policy_allowed = match ip_addr {
            IpAddr::V4(v4) => self.filter_rules.is_tcp_target_allowed(v4, request.port),
            IpAddr::V6(_) => {
                // Only IPv4 industrial subnets are supported unless allowed_subnets is empty and port allowed.
                self.filter_rules.allowed_subnets.is_empty()
                    && self.filter_rules.allowed_tcp_ports.contains(&request.port)
                    && self
                        .filter_rules
                        .is_tcp_target_allowed(Ipv4Addr::LOCALHOST, request.port)
            }
        };

        if !policy_allowed {
            warn!(
                station = %self.station_id,
                session_id,
                target = %format!("{}:{}", request.ip, request.port),
                "TCP_OPEN denied by station local_network policy"
            );
            let _ = self
                .tunnel_outbound_tx
                .send(TunnelFrame::tcp_close(
                    session_id,
                    Some(TcpCloseReason::PolicyDenied),
                ))
                .await;
            return;
        }

        // If a stale session existed with the same ID, tear it down first.
        if let Some(prev) = self.sessions.write().await.remove(&session_id) {
            prev.cancel.cancel();
        }

        let target_addr = SocketAddr::new(ip_addr, request.port);
        let station_id = self.station_id.clone();
        let connect_timeout = self.connect_timeout;
        let outbound_tx = self.tunnel_outbound_tx.clone();
        let sessions = Arc::clone(&self.sessions);
        let audit_logger = self.audit_logger.clone();
        let session_cancel = self.parent_cancel.child_token();

        // Register session immediately with bounded write channel so rapid TCP_DATA frames
        // following TCP_OPEN are queued cleanly with backpressure while dialing finishes.
        let (write_tx, write_rx) = mpsc::channel::<StreamWriteCmd>(PER_STREAM_WRITE_QUEUE_CAPACITY);
        sessions.write().await.insert(
            session_id,
            ActiveTcpSession {
                write_tx,
                cancel: session_cancel.clone(),
            },
        );

        tokio::spawn(async move {
            let connect_res = tokio::select! {
                _ = session_cancel.cancelled() => {
                    sessions.write().await.remove(&session_id);
                    return;
                }
                res = tokio::time::timeout(connect_timeout, TcpStream::connect(target_addr)) => res,
            };

            let stream = match connect_res {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    debug!(station = %station_id, session_id, %target_addr, %err, "local PLC TCP connect failed");
                    sessions.write().await.remove(&session_id);
                    let _ = outbound_tx
                        .send(TunnelFrame::tcp_close(
                            session_id,
                            Some(TcpCloseReason::ConnectFailed),
                        ))
                        .await;
                    return;
                }
                Err(_) => {
                    debug!(station = %station_id, session_id, %target_addr, "local PLC TCP connect timed out");
                    sessions.write().await.remove(&session_id);
                    let _ = outbound_tx
                        .send(TunnelFrame::tcp_close(
                            session_id,
                            Some(TcpCloseReason::Timeout),
                        ))
                        .await;
                    return;
                }
            };

            // Section 4.1: Disable Nagle's Algorithm on all proxied TCP sockets.
            if let Err(err) = stream.set_nodelay(true) {
                warn!(station = %station_id, session_id, %err, "failed to set TCP_NODELAY on PLC socket");
            }

            // Section 4.3: Structured JSONL audit logging for TCP_OPEN.
            if let Some(ref logger) = audit_logger {
                let evt = AuditEvent::new(
                    &station_id,
                    AuditEventType::TcpOpen,
                    target_addr.to_string(),
                );
                if let Err(err) = logger.record(&evt) {
                    warn!(station = %station_id, %err, "failed to write TCP_OPEN audit event");
                }
            }

            debug!(station = %station_id, session_id, %target_addr, "opened local PLC TCP proxy stream");
            run_bidirectional_tcp_stream(
                station_id,
                session_id,
                stream,
                write_rx,
                outbound_tx,
                sessions,
                session_cancel,
            )
            .await;
        });
    }

    /// Forwards an inbound `MsgType::TcpData` payload to the target multiplexed TCP stream.
    pub async fn handle_tcp_data(&self, session_id: u32, payload: Bytes) {
        let tx_opt = {
            self.sessions
                .read()
                .await
                .get(&session_id)
                .map(|s| s.write_tx.clone())
        };

        if let Some(tx) = tx_opt {
            // Bounded send enforces backpressure when the local PLC cannot keep up.
            if tx.send(StreamWriteCmd::Data(payload)).await.is_err() {
                self.sessions.write().await.remove(&session_id);
            }
        } else {
            debug!(
                station = %self.station_id,
                session_id,
                "received TCP_DATA for unknown or closed session"
            );
        }
    }

    /// Handles an inbound `MsgType::TcpClose` frame:
    /// - `None` or `Some(TcpCloseReason::Normal)` -> graceful half-close (`FIN` via `shutdown`).
    /// - Any error / reset / kill-switch reason -> immediate abort of the local TCP stream.
    pub async fn handle_tcp_close(&self, session_id: u32, reason: Option<TcpCloseReason>) {
        match reason {
            None | Some(TcpCloseReason::Normal) => {
                let tx_opt = {
                    self.sessions
                        .read()
                        .await
                        .get(&session_id)
                        .map(|s| s.write_tx.clone())
                };
                if let Some(tx) = tx_opt {
                    let _ = tx.send(StreamWriteCmd::GracefulClose).await;
                }
            }
            Some(_) => {
                if let Some(session) = self.sessions.write().await.remove(&session_id) {
                    session.cancel.cancel();
                }
            }
        }
    }

    /// Immediately terminates all active proxied TCP streams (used on disconnect / Kill Switch).
    pub async fn close_all(&self) {
        let drained: Vec<ActiveTcpSession> = {
            let mut guard = self.sessions.write().await;
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in drained {
            session.cancel.cancel();
        }
    }
}

async fn run_bidirectional_tcp_stream(
    station_id: String,
    session_id: u32,
    stream: TcpStream,
    mut write_rx: mpsc::Receiver<StreamWriteCmd>,
    outbound_tx: mpsc::Sender<TunnelFrame>,
    sessions: Arc<RwLock<HashMap<u32, ActiveTcpSession>>>,
    cancel: CancellationToken,
) {
    let (mut reader, mut writer) = stream.into_split();

    let writer_cancel = cancel.clone();
    let writer_outbound = outbound_tx.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                _ = writer_cancel.cancelled() => break,
                next = write_rx.recv() => match next {
                    Some(c) => c,
                    None => break,
                }
            };

            match cmd {
                StreamWriteCmd::Data(bytes) => {
                    if let Err(err) = writer.write_all(&bytes).await {
                        debug!(session_id, %err, "local PLC TCP write error");
                        let _ = writer_outbound
                            .send(TunnelFrame::tcp_close(
                                session_id,
                                Some(TcpCloseReason::RemoteReset),
                            ))
                            .await;
                        writer_cancel.cancel();
                        break;
                    }
                }
                StreamWriteCmd::GracefulClose => {
                    // Half-close write direction (send TCP FIN) so the PLC can flush remaining data.
                    let _ = writer.shutdown().await;
                    break;
                }
            }
        }
    });

    let mut buf = vec![0u8; PLC_READ_CHUNK_BYTES];
    let close_reason = loop {
        let read_res = tokio::select! {
            _ = cancel.cancelled() => break None,
            res = reader.read(&mut buf) => res,
        };

        match read_res {
            Ok(0) => {
                // Local PLC closed its write side cleanly (TCP FIN).
                break Some(TcpCloseReason::Normal);
            }
            Ok(n) => {
                let chunk = Bytes::copy_from_slice(&buf[..n]);
                match TunnelFrame::tcp_data(session_id, chunk) {
                    Ok(frame) => {
                        if outbound_tx.send(frame).await.is_err() {
                            break None;
                        }
                    }
                    Err(err) => {
                        warn!(station = %station_id, session_id, %err, "failed to build TCP_DATA frame");
                        break Some(TcpCloseReason::ProtocolError);
                    }
                }
            }
            Err(err) => {
                debug!(station = %station_id, session_id, %err, "local PLC TCP read error (RST/IO)");
                break Some(TcpCloseReason::RemoteReset);
            }
        }
    };

    if let Some(reason) = close_reason {
        let _ = outbound_tx
            .send(TunnelFrame::tcp_close(session_id, Some(reason)))
            .await;
    }

    cancel.cancel();
    let _ = writer_task.await;
    sessions.write().await.remove(&session_id);
}
