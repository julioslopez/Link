//! TLS 1.3 mTLS WebSocket client transport (`WssTlsTransport` + `MtlsWssConnector`)
//! implementing Phase 1's [`TunnelTransport`] and [`TunnelConnector`] traits.
//!
//! Each station builds its own isolated `rustls::ClientConfig` via [`IsolatedTlsProvider`]
//! and enforces `TCP_NODELAY = true` (Section 4.1).

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use plc_bridge_core::traits::{TlsConfigProvider, TunnelConnector, TunnelTransport};
use plc_bridge_core::{
    classify_tls_io_error, parse_server_name, IsolatedTlsProvider, StationProfile, TlsError,
    TunnelCodec,
};
use plc_bridge_proto::{ProtoError, TunnelFrame};
use rustls::ClientConfig;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};
use url::Url;

/// Default timeout for establishing TCP + TLS 1.3 mTLS + WebSocket upgrade.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors emitted by the WSS/mTLS tunnel transport layer.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("TLS/mTLS error: {0}")]
    Tls(#[from] TlsError),

    #[error("invalid remote_url '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("TCP connection to '{target}' failed: {source}")]
    TcpConnect {
        target: String,
        #[source]
        source: std::io::Error,
    },

    #[error("connection to '{target}' timed out after {timeout:?}")]
    ConnectTimeout { target: String, timeout: Duration },

    #[error("WebSocket protocol error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    #[error("binary tunnel framing error: {0}")]
    Proto(#[from] ProtoError),

    #[error("unexpected non-binary WebSocket frame received on data plane")]
    NonBinaryMessage,
}

/// Active TLS 1.3 mTLS WebSocket tunnel transport carrying binary [`TunnelFrame`] packets.
pub struct WssTlsTransport {
    ws: WebSocketStream<TlsStream<TcpStream>>,
    codec: TunnelCodec,
    expected_host: String,
}

impl WssTlsTransport {
    fn new(ws: WebSocketStream<TlsStream<TcpStream>>, expected_host: String) -> Self {
        Self {
            ws,
            codec: TunnelCodec::default(),
            expected_host,
        }
    }
}

impl TunnelTransport for WssTlsTransport {
    type Error = TransportError;

    async fn send_frame(&mut self, frame: TunnelFrame) -> Result<(), Self::Error> {
        let wire = self.codec.encode_message(&frame)?;
        self.ws
            .send(Message::Binary(wire))
            .await
            .map_err(|err| map_ws_error(err, &self.expected_host))
    }

    async fn recv_frame(&mut self) -> Result<Option<TunnelFrame>, Self::Error> {
        loop {
            let Some(item) = self.ws.next().await else {
                return Ok(None);
            };
            let msg = item.map_err(|err| map_ws_error(err, &self.expected_host))?;
            match msg {
                Message::Binary(bytes) => {
                    let frame = self.codec.decode_message(&bytes)?;
                    return Ok(Some(frame));
                }
                Message::Ping(payload) => {
                    self.ws
                        .send(Message::Pong(payload))
                        .await
                        .map_err(|err| map_ws_error(err, &self.expected_host))?;
                }
                Message::Pong(_) => continue,
                Message::Close(_) => return Ok(None),
                Message::Text(_) | Message::Frame(_) => {
                    return Err(TransportError::NonBinaryMessage);
                }
            }
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        match self.ws.close(None).await {
            Ok(()) => Ok(()),
            Err(tokio_tungstenite::tungstenite::Error::AlreadyClosed)
            | Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed) => Ok(()),
            Err(err) => Err(map_ws_error(err, &self.expected_host)),
        }
    }
}

/// Per-station isolated mTLS WebSocket connector implementing [`TunnelConnector`].
#[derive(Debug, Clone)]
pub struct MtlsWssConnector<P = IsolatedTlsProvider> {
    tls_provider: P,
    connect_timeout: Duration,
}

impl Default for MtlsWssConnector<IsolatedTlsProvider> {
    fn default() -> Self {
        Self::new(IsolatedTlsProvider::new())
    }
}

impl<P> MtlsWssConnector<P> {
    pub fn new(tls_provider: P) -> Self {
        Self {
            tls_provider,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn tls_provider(&self) -> &P {
        &self.tls_provider
    }
}

impl<P> TunnelConnector for MtlsWssConnector<P>
where
    P: TlsConfigProvider<ClientConfig = Arc<ClientConfig>, Error = TlsError>,
{
    type Transport = WssTlsTransport;
    type Error = TransportError;

    async fn connect(&self, profile: &StationProfile) -> Result<Self::Transport, Self::Error> {
        let parsed = Url::parse(&profile.remote_url).map_err(|e| TransportError::InvalidUrl {
            url: profile.remote_url.clone(),
            reason: e.to_string(),
        })?;

        if parsed.scheme() != "wss" {
            return Err(TransportError::InvalidUrl {
                url: profile.remote_url.clone(),
                reason: format!("expected 'wss' scheme, got '{}'", parsed.scheme()),
            });
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| TransportError::InvalidUrl {
                url: profile.remote_url.clone(),
                reason: "remote_url missing host".into(),
            })?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let target = format!("{host}:{port}");

        debug!(
            station = %profile.id,
            remote_url = %profile.remote_url,
            target = %target,
            "initiating isolated mTLS WSS connection"
        );

        // Build an isolated TLS 1.3 mTLS ClientConfig strictly for this station.
        let client_config = self
            .tls_provider
            .build_station_client_config(&profile.auth)
            .inspect_err(|err| {
                warn!(station = %profile.id, %err, "isolated mTLS credential loading failed");
            })?;
        let server_name = parse_server_name(&host)?;

        let tcp_stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&target))
            .await
            .map_err(|_| TransportError::ConnectTimeout {
                target: target.clone(),
                timeout: self.connect_timeout,
            })?
            .map_err(|source| {
                warn!(station = %profile.id, %target, %source, "TCP connect failed");
                TransportError::TcpConnect {
                    target: target.clone(),
                    source,
                }
            })?;

        // Section 4.1: Disable Nagle's Algorithm on all WebSocket TCP sockets.
        tcp_stream
            .set_nodelay(true)
            .map_err(|source| TransportError::TcpConnect {
                target: target.clone(),
                source,
            })?;

        let tls_connector = TlsConnector::from(client_config);
        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            tls_connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| TransportError::ConnectTimeout {
            target: target.clone(),
            timeout: self.connect_timeout,
        })?
        .map_err(|io_err| {
            let classified = classify_tls_io_error(&io_err, &host);
            warn!(station = %profile.id, %host, %classified, "TLS 1.3 mTLS handshake failed");
            TransportError::Tls(classified)
        })?;

        debug!(station = %profile.id, %target, "TLS 1.3 mTLS handshake established; upgrading WebSocket");

        // Upgrade TLS 1.3 stream to WebSocket. In TLS 1.3, server-side client-cert alerts
        // (e.g. UnknownCA / BadCertificate) often surface on the first post-handshake read here.
        let (ws_stream, _response) = tokio::time::timeout(
            self.connect_timeout,
            tokio_tungstenite::client_async(profile.remote_url.as_str(), tls_stream),
        )
        .await
        .map_err(|_| TransportError::ConnectTimeout {
            target,
            timeout: self.connect_timeout,
        })?
        .map_err(|err| {
            let mapped = map_ws_error(err, &host);
            warn!(station = %profile.id, %host, %mapped, "WebSocket upgrade failed");
            mapped
        })?;

        debug!(station = %profile.id, "WSS tunnel transport ready");
        Ok(WssTlsTransport::new(ws_stream, host))
    }
}

fn map_ws_error(
    err: tokio_tungstenite::tungstenite::Error,
    expected_host: &str,
) -> TransportError {
    if let tokio_tungstenite::tungstenite::Error::Io(ref io_err) = err {
        let classified = classify_tls_io_error(io_err, expected_host);
        if !matches!(classified, TlsError::HandshakeFailed(_))
            || io_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some()
        {
            return TransportError::Tls(classified);
        }
    }
    TransportError::WebSocket(err)
}
