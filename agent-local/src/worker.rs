//! Independent per-station async worker (`StationWorker`) managing lifecycle state,
//! `CONTROL_AUTH` handshake, `KEEP_ALIVE` heartbeats, session timeout detection,
//! exponential backoff with jitter, clean cancellation, Layer 2 capture/injection
//! bridge (`StationL2Bridge`), and Layer 3/4 TCP proxy (`TcpProxyManager`).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use plc_bridge_core::traits::{AuditLogger, TunnelConnector, TunnelTransport};
use plc_bridge_core::{
    AuditEvent, AuditEventType, JsonlAuditLogger, L2CaptureBackend, ReconnectPolicy,
    StationProfile, StationState, StationStateEvent, StationStateMachine,
};
use plc_bridge_proto::{
    Capability, ControlAuthMessage, MsgType, TunnelFrame, KEEP_ALIVE_INTERVAL_MS,
};
use tokio::sync::{broadcast, mpsc, RwLock};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::l2_bridge::StationL2Bridge;
use crate::tcp_proxy::{TcpProxyManager, DEFAULT_PLC_CONNECT_TIMEOUT};
use crate::telemetry::{StationTelemetry, StationTelemetrySnapshot};

/// Runtime tuning for [`StationWorker`] timers, reconnection policy, and L3 proxy.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub keep_alive_interval: Duration,
    pub session_timeout: Duration,
    pub handshake_timeout: Duration,
    pub plc_connect_timeout: Duration,
    pub enable_tcp_proxy: bool,
    pub reconnect_policy: ReconnectPolicy,
    pub agent_version: String,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            keep_alive_interval: Duration::from_millis(KEEP_ALIVE_INTERVAL_MS),
            session_timeout: Duration::from_millis(KEEP_ALIVE_INTERVAL_MS * 3),
            handshake_timeout: Duration::from_secs(10),
            plc_connect_timeout: DEFAULT_PLC_CONNECT_TIMEOUT,
            enable_tcp_proxy: true,
            reconnect_policy: ReconnectPolicy::default(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Handle controlling a running [`StationWorker`] task.
pub struct StationWorkerHandle {
    station_id: String,
    state: Arc<RwLock<StationState>>,
    session_id: Arc<AtomicU32>,
    telemetry: Arc<StationTelemetry>,
    cancel_token: CancellationToken,
    outbound_tx: mpsc::Sender<TunnelFrame>,
    inbound_tx: broadcast::Sender<TunnelFrame>,
    task: JoinHandle<()>,
}

impl StationWorkerHandle {
    pub fn station_id(&self) -> &str {
        &self.station_id
    }

    pub async fn state(&self) -> StationState {
        self.state.read().await.clone()
    }

    /// Returns a snapshot of live per-station counters, uptime, and last heartbeat.
    pub fn telemetry(&self) -> StationTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    /// Returns the currently negotiated tunnel `SessionID` (0 if not connected).
    pub fn session_id(&self) -> u32 {
        self.session_id.load(Ordering::Relaxed)
    }

    /// Queues a binary frame for transmission on the active tunnel.
    pub async fn send_frame(
        &self,
        frame: TunnelFrame,
    ) -> Result<(), mpsc::error::SendError<TunnelFrame>> {
        self.outbound_tx.send(frame).await
    }

    /// Subscribes to inbound non-control data frames received on this station's tunnel.
    pub fn subscribe_inbound(&self) -> broadcast::Receiver<TunnelFrame> {
        self.inbound_tx.subscribe()
    }

    /// Signals immediate cancellation without awaiting task exit.
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Cancels the worker and awaits clean teardown.
    pub async fn stop_and_wait(self) {
        self.cancel_token.cancel();
        let _ = self.task.await;
    }
}

/// Spawns an independent [`StationWorker`] task for a single [`StationProfile`],
/// optionally attached to a Layer 2 capture/injection backend (`libpcap`/`Npcap` or `MockL2Backend`).
#[allow(clippy::too_many_arguments)]
pub fn spawn_station_worker<C>(
    profile: StationProfile,
    connector: Arc<C>,
    worker_config: WorkerConfig,
    state_events: broadcast::Sender<StationStateEvent>,
    cancel_token: CancellationToken,
    audit_logger: Option<Arc<JsonlAuditLogger>>,
    l2_backend: Option<Arc<dyn L2CaptureBackend>>,
) -> StationWorkerHandle
where
    C: TunnelConnector + 'static,
{
    let station_id = profile.id.clone();
    let shared_state = Arc::new(RwLock::new(StationState::Disconnected));
    let session_id = Arc::new(AtomicU32::new(0));
    let telemetry = Arc::new(StationTelemetry::new());
    let (outbound_tx, outbound_rx) = mpsc::channel::<TunnelFrame>(256);
    let (inbound_tx, _) = broadcast::channel::<TunnelFrame>(256);

    let task_state = Arc::clone(&shared_state);
    let task_session_id = Arc::clone(&session_id);
    let task_telemetry = Arc::clone(&telemetry);
    let task_cancel = cancel_token.clone();
    let task_inbound = inbound_tx.clone();

    let task = tokio::spawn(async move {
        run_station_loop(
            profile,
            connector,
            worker_config,
            state_events,
            task_state,
            task_session_id,
            task_telemetry,
            task_cancel,
            outbound_rx,
            task_inbound,
            audit_logger,
            l2_backend,
        )
        .await;
    });

    StationWorkerHandle {
        station_id,
        state: shared_state,
        session_id,
        telemetry,
        cancel_token,
        outbound_tx,
        inbound_tx,
        task,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_station_loop<C>(
    profile: StationProfile,
    connector: Arc<C>,
    config: WorkerConfig,
    state_events: broadcast::Sender<StationStateEvent>,
    shared_state: Arc<RwLock<StationState>>,
    shared_session_id: Arc<AtomicU32>,
    telemetry: Arc<StationTelemetry>,
    cancel_token: CancellationToken,
    mut outbound_rx: mpsc::Receiver<TunnelFrame>,
    inbound_tx: broadcast::Sender<TunnelFrame>,
    audit_logger: Option<Arc<JsonlAuditLogger>>,
    l2_backend: Option<Arc<dyn L2CaptureBackend>>,
) where
    C: TunnelConnector + 'static,
{
    let mut sm = StationStateMachine::with_sender(profile.id.clone(), state_events);
    let mut backoff = config.reconnect_policy.into_backoff();

    loop {
        if cancel_token.is_cancelled() {
            telemetry.mark_disconnected();
            transition_and_store(&mut sm, &shared_state, StationState::Disconnected).await;
            break;
        }

        // Transition: Disconnected | Error -> Connecting
        if let Err(err) = sm.transition(StationState::Connecting) {
            warn!(station = %profile.id, %err, "unexpected state machine error entering Connecting");
            break;
        }
        *shared_state.write().await = sm.state().clone();

        // 1. Establish isolated mTLS WebSocket transport
        let mut transport = tokio::select! {
            _ = cancel_token.cancelled() => {
                telemetry.mark_disconnected();
                transition_and_store(&mut sm, &shared_state, StationState::Disconnected).await;
                break;
            }
            conn_res = connector.connect(&profile) => {
                match conn_res {
                    Ok(t) => t,
                    Err(err) => {
                        let reason = err.to_string();
                        debug!(station = %profile.id, %reason, "tunnel connection failed");
                        telemetry.mark_error(&reason);
                        transition_and_store(&mut sm, &shared_state, StationState::Error(reason)).await;
                        telemetry.set_reconnect_attempts(backoff.attempts() + 1);
                        if !should_retry_after_backoff(&profile, &mut backoff, &cancel_token).await {
                            if cancel_token.is_cancelled() {
                                telemetry.mark_disconnected();
                                transition_and_store(&mut sm, &shared_state, StationState::Disconnected).await;
                            }
                            break;
                        }
                        continue;
                    }
                }
            }
        };

        // 2. Perform CONTROL_AUTH handshake (MessagePack over 12-byte binary header)
        let handshake_res = tokio::select! {
            _ = cancel_token.cancelled() => {
                let _ = transport.close().await;
                telemetry.mark_disconnected();
                transition_and_store(&mut sm, &shared_state, StationState::Disconnected).await;
                break;
            }
            res = perform_control_auth(&mut transport, &profile, &config) => res,
        };

        let assigned_session_id = match handshake_res {
            Ok(sid) => sid,
            Err(reason) => {
                let _ = transport.close().await;
                telemetry.mark_error(&reason);
                transition_and_store(&mut sm, &shared_state, StationState::Error(reason)).await;
                telemetry.set_reconnect_attempts(backoff.attempts() + 1);
                if !should_retry_after_backoff(&profile, &mut backoff, &cancel_token).await {
                    if cancel_token.is_cancelled() {
                        telemetry.mark_disconnected();
                        transition_and_store(&mut sm, &shared_state, StationState::Disconnected)
                            .await;
                    }
                    break;
                }
                continue;
            }
        };

        // Handshake succeeded: reset exponential backoff, emit Connected audit log, enter ConnectedIdle.
        backoff.reset();
        shared_session_id.store(assigned_session_id, Ordering::Relaxed);
        telemetry.mark_connected();
        record_audit(
            &audit_logger,
            &profile.id,
            AuditEventType::Connected,
            &profile.remote_url,
        );
        transition_and_store(&mut sm, &shared_state, StationState::ConnectedIdle).await;
        info!(
            station = %profile.id,
            session_id = assigned_session_id,
            "station connected and authenticated"
        );

        // 3. Active session loop: KEEP_ALIVE, session timeout, L2 bridge, and L3 TCP proxy
        let session_outcome = run_active_session(
            &profile,
            &mut transport,
            assigned_session_id,
            &config,
            &mut sm,
            &shared_state,
            &telemetry,
            &cancel_token,
            &mut outbound_rx,
            &inbound_tx,
            &audit_logger,
            &l2_backend,
        )
        .await;

        let _ = transport.close().await;
        shared_session_id.store(0, Ordering::Relaxed);
        record_audit(
            &audit_logger,
            &profile.id,
            AuditEventType::Disconnected,
            &profile.remote_url,
        );

        match session_outcome {
            SessionOutcome::Cancelled => {
                telemetry.mark_disconnected();
                transition_and_store(&mut sm, &shared_state, StationState::Disconnected).await;
                break;
            }
            SessionOutcome::Error(reason) => {
                telemetry.mark_error(&reason);
                transition_and_store(&mut sm, &shared_state, StationState::Error(reason)).await;
                telemetry.set_reconnect_attempts(backoff.attempts() + 1);
                if !should_retry_after_backoff(&profile, &mut backoff, &cancel_token).await {
                    if cancel_token.is_cancelled() {
                        telemetry.mark_disconnected();
                        transition_and_store(&mut sm, &shared_state, StationState::Disconnected)
                            .await;
                    }
                    break;
                }
            }
        }
    }
}

enum SessionOutcome {
    Cancelled,
    Error(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_active_session<T: TunnelTransport>(
    profile: &StationProfile,
    transport: &mut T,
    session_id: u32,
    config: &WorkerConfig,
    sm: &mut StationStateMachine,
    shared_state: &Arc<RwLock<StationState>>,
    telemetry: &Arc<StationTelemetry>,
    cancel_token: &CancellationToken,
    outbound_rx: &mut mpsc::Receiver<TunnelFrame>,
    inbound_tx: &broadcast::Sender<TunnelFrame>,
    audit_logger: &Option<Arc<JsonlAuditLogger>>,
    l2_backend: &Option<Arc<dyn L2CaptureBackend>>,
) -> SessionOutcome {
    let session_cancel = cancel_token.child_token();
    let (bridge_out_tx, mut bridge_out_rx) = mpsc::channel::<TunnelFrame>(512);

    // Attach optional station-scoped L2 capture/injection bridge (BPF + anti-loop).
    let l2_bridge = match l2_backend {
        Some(backend) => match StationL2Bridge::start(
            &profile.id,
            session_id,
            &profile.local_network,
            backend.as_ref(),
            bridge_out_tx.clone(),
            session_cancel.child_token(),
        ) {
            Ok(bridge) => Some(bridge),
            Err(err) => {
                return SessionOutcome::Error(format!(
                    "failed to open L2 interface '{}': {err}",
                    profile.local_network.nic_name
                ));
            }
        },
        None => None,
    };

    // Attach optional station-scoped L3/L4 Hybrid TCP proxy (S7comm port 102 + configured ports).
    let tcp_proxy = if config.enable_tcp_proxy {
        Some(TcpProxyManager::new(
            &profile.id,
            &profile.local_network,
            config.plc_connect_timeout,
            bridge_out_tx.clone(),
            audit_logger.clone(),
            session_cancel.child_token(),
        ))
    } else {
        None
    };

    let mut keep_alive_ticker = tokio::time::interval(config.keep_alive_interval);
    keep_alive_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keep_alive_ticker.tick().await;

    let mut last_activity = Instant::now();
    let timeout_sleep = tokio::time::sleep_until(last_activity + config.session_timeout);
    tokio::pin!(timeout_sleep);

    let outcome = loop {
        tokio::select! {
            _ = cancel_token.cancelled() => {
                break SessionOutcome::Cancelled;
            }
            _ = keep_alive_ticker.tick() => {
                if let Some(ref bridge) = l2_bridge {
                    telemetry.set_l2_anti_loop_suppressed(bridge.anti_loop_suppressed());
                }
                let heartbeat = TunnelFrame::keep_alive(session_id);
                if let Err(err) = transport.send_frame(heartbeat).await {
                    break SessionOutcome::Error(format!("heartbeat send failed: {err}"));
                }
            }
            _ = &mut timeout_sleep => {
                break SessionOutcome::Error(format!(
                    "session timed out after {:?} without remote response",
                    config.session_timeout
                ));
            }
            maybe_bridge_out = bridge_out_rx.recv() => {
                if let Some(frame) = maybe_bridge_out {
                    match frame.header.msg_type {
                        MsgType::L2Frame => telemetry.inc_l2_tx(),
                        MsgType::TcpData => telemetry.inc_l3_tx(),
                        _ => {}
                    }
                    if sm.state() == &StationState::ConnectedIdle {
                        transition_and_store(sm, shared_state, StationState::TrafficActive).await;
                    }
                    if let Err(err) = transport.send_frame(frame).await {
                        break SessionOutcome::Error(format!("bridge outbound send failed: {err}"));
                    }
                }
            }
            maybe_out = outbound_rx.recv() => {
                if let Some(frame) = maybe_out {
                    match frame.header.msg_type {
                        MsgType::L2Frame => telemetry.inc_l2_tx(),
                        MsgType::TcpData => telemetry.inc_l3_tx(),
                        _ => {}
                    }
                    if sm.state() == &StationState::ConnectedIdle {
                        transition_and_store(sm, shared_state, StationState::TrafficActive).await;
                    }
                    if let Err(err) = transport.send_frame(frame).await {
                        break SessionOutcome::Error(format!("outbound frame send failed: {err}"));
                    }
                }
            }
            recv_res = transport.recv_frame() => {
                match recv_res {
                    Ok(Some(frame)) => {
                        last_activity = Instant::now();
                        timeout_sleep.as_mut().reset(last_activity + config.session_timeout);

                        match frame.header.msg_type {
                            MsgType::KeepAlive => {
                                telemetry.record_heartbeat();
                            }
                            MsgType::L2Frame => {
                                telemetry.inc_l2_rx();
                                if sm.state() == &StationState::ConnectedIdle {
                                    transition_and_store(sm, shared_state, StationState::TrafficActive).await;
                                }
                                if let Some(ref bridge) = l2_bridge {
                                    if let Err(err) = bridge.inject_from_tunnel(&frame.payload).await {
                                        warn!(station = %profile.id, %err, "L2 frame injection failed");
                                    }
                                    telemetry.set_l2_anti_loop_suppressed(bridge.anti_loop_suppressed());
                                }
                                let _ = inbound_tx.send(frame);
                            }
                            MsgType::TcpOpen => {
                                telemetry.inc_l3_tcp_open();
                                if sm.state() == &StationState::ConnectedIdle {
                                    transition_and_store(sm, shared_state, StationState::TrafficActive).await;
                                }
                                if let Some(ref proxy) = tcp_proxy {
                                    match frame.parse_tcp_open() {
                                        Ok(req) => {
                                            proxy.handle_tcp_open(frame.header.session_id, req).await;
                                        }
                                        Err(err) => {
                                            warn!(station = %profile.id, %err, "invalid TCP_OPEN MessagePack payload");
                                        }
                                    }
                                }
                                let _ = inbound_tx.send(frame);
                            }
                            MsgType::TcpData => {
                                telemetry.inc_l3_rx();
                                if sm.state() == &StationState::ConnectedIdle {
                                    transition_and_store(sm, shared_state, StationState::TrafficActive).await;
                                }
                                if let Some(ref proxy) = tcp_proxy {
                                    proxy.handle_tcp_data(frame.header.session_id, frame.payload.clone()).await;
                                }
                                let _ = inbound_tx.send(frame);
                            }
                            MsgType::TcpClose => {
                                if let Some(ref proxy) = tcp_proxy {
                                    let reason = frame.parse_tcp_close_reason().ok().flatten();
                                    proxy.handle_tcp_close(frame.header.session_id, reason).await;
                                }
                                let _ = inbound_tx.send(frame);
                            }
                            MsgType::ControlAuth => {}
                        }
                    }
                    Ok(None) => {
                        break SessionOutcome::Error("remote closed tunnel connection".into());
                    }
                    Err(err) => {
                        break SessionOutcome::Error(format!("tunnel receive failed: {err}"));
                    }
                }
            }
        }
    };

    // Cleanly tear down L3 TCP proxy streams and flush/close L2 NIC capture handle.
    session_cancel.cancel();
    if let Some(proxy) = tcp_proxy {
        proxy.close_all().await;
    }
    if let Some(bridge) = l2_bridge {
        bridge.stop().await;
    }

    outcome
}

async fn perform_control_auth<T: TunnelTransport>(
    transport: &mut T,
    profile: &StationProfile,
    config: &WorkerConfig,
) -> Result<u32, String> {
    let handshake = ControlAuthMessage::Handshake {
        station_id: profile.id.clone(),
        agent_version: config.agent_version.clone(),
        capabilities: vec![
            Capability::L2Bridge,
            Capability::HybridTcpProxy,
            Capability::ProfinetDcp,
            Capability::Lldp,
            Capability::Arp,
            Capability::S7Comm,
        ],
        metadata: profile.to_station_metadata(),
    };

    let frame = TunnelFrame::control_auth(0, &handshake)
        .map_err(|e| format!("failed to build CONTROL_AUTH handshake: {e}"))?;

    tokio::time::timeout(config.handshake_timeout, transport.send_frame(frame))
        .await
        .map_err(|_| "CONTROL_AUTH send timed out".to_string())?
        .map_err(|e| format!("CONTROL_AUTH send failed: {e}"))?;

    let reply = tokio::time::timeout(config.handshake_timeout, transport.recv_frame())
        .await
        .map_err(|_| "CONTROL_AUTH response timed out".to_string())?
        .map_err(|e| format!("CONTROL_AUTH receive failed: {e}"))?
        .ok_or_else(|| "remote closed connection before CONTROL_AUTH ACK".to_string())?;

    let parsed = reply
        .parse_control_auth()
        .map_err(|e| format!("invalid CONTROL_AUTH response frame: {e}"))?;

    match parsed {
        ControlAuthMessage::Ack {
            assigned_session_id,
            ..
        } => Ok(assigned_session_id),
        ControlAuthMessage::Nack { code, reason } => {
            Err(format!("remote rejected CONTROL_AUTH (code {code}): {reason}"))
        }
        ControlAuthMessage::Handshake { .. } => {
            Err("unexpected CONTROL_AUTH handshake received from remote".into())
        }
    }
}

async fn should_retry_after_backoff(
    profile: &StationProfile,
    backoff: &mut plc_bridge_core::JitteredBackoff,
    cancel_token: &CancellationToken,
) -> bool {
    if !profile.auto_connect || cancel_token.is_cancelled() {
        return false;
    }

    let delay = backoff.next_delay();
    debug!(station = %profile.id, ?delay, attempt = backoff.attempts(), "waiting before reconnect");

    tokio::select! {
        _ = cancel_token.cancelled() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

async fn transition_and_store(
    sm: &mut StationStateMachine,
    shared_state: &Arc<RwLock<StationState>>,
    next: StationState,
) {
    if next == StationState::Disconnected {
        sm.force_disconnect();
    } else if let Err(err) = sm.transition(next) {
        warn!(%err, "skipped invalid state transition");
    }
    *shared_state.write().await = sm.state().clone();
}

fn record_audit(
    logger: &Option<Arc<JsonlAuditLogger>>,
    station_id: &str,
    event: AuditEventType,
    target: &str,
) {
    if let Some(logger) = logger {
        let entry = AuditEvent::new(station_id, event, target);
        if let Err(err) = logger.record(&entry) {
            warn!(station = station_id, %err, "failed to write audit log entry");
        }
    }
}
