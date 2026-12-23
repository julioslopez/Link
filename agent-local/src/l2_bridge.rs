//! Per-station Layer 2 bridge coupling an [`L2CaptureHandle`] with:
//! - The exact BPF filter expression from `LocalNetworkConfig` (Section 4.1)
//! - Defense-in-depth user-space filtering (`L2FilterRules`)
//! - Explicit anti-loop suppression (`AntiLoopTracker`) preventing recapture loops.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use plc_bridge_core::{
    AntiLoopTracker, CaptureOptions, L2CaptureBackend, L2CaptureHandle, L2Error, L2FilterDecision,
    L2FilterRules, LocalNetworkConfig,
};
use plc_bridge_proto::TunnelFrame;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Counters tracking Layer 2 bridge activity for a single station.
#[derive(Debug, Default)]
pub struct L2BridgeMetrics {
    pub captured_forwarded: AtomicU64,
    pub captured_dropped_filter: AtomicU64,
    pub captured_suppressed_loop: AtomicU64,
    pub injected_to_nic: AtomicU64,
    pub injected_dropped_filter: AtomicU64,
}

/// Active per-station Layer 2 capture/injection bridge.
pub struct StationL2Bridge {
    station_id: String,
    handle: Arc<dyn L2CaptureHandle>,
    filter_rules: Arc<L2FilterRules>,
    anti_loop: Arc<AntiLoopTracker>,
    metrics: Arc<L2BridgeMetrics>,
    cancel: CancellationToken,
    capture_task: JoinHandle<()>,
}

impl StationL2Bridge {
    /// Opens the station's configured physical/virtual NIC with the exact Section 4.1 BPF filter
    /// and starts forwarding allowed captured L2 frames (PROFINET DCP, LLDP, ARP, etc.) to
    /// `tunnel_outbound_tx`.
    pub fn start(
        station_id: impl Into<String>,
        session_id: u32,
        local_network: &LocalNetworkConfig,
        backend: &dyn L2CaptureBackend,
        tunnel_outbound_tx: mpsc::Sender<TunnelFrame>,
        cancel: CancellationToken,
    ) -> Result<Self, L2Error> {
        let station_id = station_id.into();
        let bpf_expr = L2FilterRules::bpf_filter_for_config(local_network);
        let options = CaptureOptions::default().with_bpf_filter(bpf_expr);
        let handle = backend.open_capture(&local_network.nic_name, &options)?;

        let filter_rules = Arc::new(L2FilterRules::from_network_config(local_network));
        let anti_loop = Arc::new(AntiLoopTracker::default());
        let metrics = Arc::new(L2BridgeMetrics::default());

        let task_station = station_id.clone();
        let task_handle = Arc::clone(&handle);
        let task_rules = Arc::clone(&filter_rules);
        let task_anti_loop = Arc::clone(&anti_loop);
        let task_metrics = Arc::clone(&metrics);
        let task_cancel = cancel.clone();

        let capture_task = tokio::spawn(async move {
            run_capture_to_tunnel_loop(
                task_station,
                session_id,
                task_handle,
                task_rules,
                task_anti_loop,
                task_metrics,
                tunnel_outbound_tx,
                task_cancel,
            )
            .await;
        });

        Ok(Self {
            station_id,
            handle,
            filter_rules,
            anti_loop,
            metrics,
            cancel,
            capture_task,
        })
    }

    /// Injects an Ethernet II frame received from the remote tunnel onto this station's local NIC.
    ///
    /// Applies policy filtering and registers the frame in [`AntiLoopTracker`] BEFORE injection
    /// so any immediate recapture by `libpcap`/`Npcap` is cleanly suppressed.
    pub async fn inject_from_tunnel(&self, raw_frame: &[u8]) -> Result<bool, L2Error> {
        match self.filter_rules.evaluate_frame(raw_frame) {
            L2FilterDecision::ForwardL2 => {}
            L2FilterDecision::InterceptTcpProxy { .. } | L2FilterDecision::Drop(_) => {
                self.metrics
                    .injected_dropped_filter
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    station = %self.station_id,
                    len = raw_frame.len(),
                    "dropped remote L2 frame disallowed by station filter policy"
                );
                return Ok(false);
            }
        }

        // Record fingerprint BEFORE injecting to eliminate race window with capture thread.
        self.anti_loop.record_injected(raw_frame);
        self.handle.inject_frame(raw_frame).await?;
        self.metrics
            .injected_to_nic
            .fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn metrics(&self) -> Arc<L2BridgeMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn anti_loop_suppressed(&self) -> u64 {
        self.anti_loop.suppressed_count()
    }

    /// Flushes capture buffers, closes the underlying NIC handle, and stops the capture task.
    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.handle.flush_buffers();
        self.anti_loop.clear();
        let _ = self.handle.close().await;
        let _ = self.capture_task.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_capture_to_tunnel_loop(
    station_id: String,
    session_id: u32,
    handle: Arc<dyn L2CaptureHandle>,
    filter_rules: Arc<L2FilterRules>,
    anti_loop: Arc<AntiLoopTracker>,
    metrics: Arc<L2BridgeMetrics>,
    tunnel_outbound_tx: mpsc::Sender<TunnelFrame>,
    cancel: CancellationToken,
) {
    debug!(
        station = %station_id,
        nic = handle.interface_name(),
        bpf = ?handle.applied_bpf_filter(),
        "L2 capture-to-tunnel loop started"
    );

    loop {
        let frame = tokio::select! {
            _ = cancel.cancelled() => break,
            res = handle.read_frame() => match res {
                Ok(bytes) => bytes,
                Err(L2Error::DeviceClosed) => break,
                Err(err) => {
                    warn!(station = %station_id, %err, "L2 capture read error");
                    break;
                }
            }
        };

        // 1. Explicit anti-loop check: drop frames recently injected by ourselves.
        if anti_loop.should_suppress_captured(&frame) {
            metrics
                .captured_suppressed_loop
                .fetch_add(1, Ordering::Relaxed);
            tracing::trace!(
                station = %station_id,
                len = frame.len(),
                "L2 anti-loop suppressed recaptured injected frame"
            );
            continue;
        }

        // 2. Defense-in-depth user-space L2/L3 filter (blocks Windows noise, disallowed EtherTypes,
        //    and routes S7comm TCP 102 via L3 Hybrid TCP proxy rather than raw L2).
        match filter_rules.evaluate_frame(&frame) {
            L2FilterDecision::ForwardL2 => {}
            L2FilterDecision::InterceptTcpProxy { dst_ip, dst_port } => {
                metrics
                    .captured_dropped_filter
                    .fetch_add(1, Ordering::Relaxed);
                tracing::trace!(
                    station = %station_id,
                    %dst_ip,
                    dst_port,
                    "L2 frame deferred to L3 Hybrid TCP proxy"
                );
                continue;
            }
            L2FilterDecision::Drop(reason) => {
                metrics
                    .captured_dropped_filter
                    .fetch_add(1, Ordering::Relaxed);
                tracing::trace!(
                    station = %station_id,
                    ?reason,
                    len = frame.len(),
                    "L2 frame dropped by station filter"
                );
                continue;
            }
        }

        let tunnel_frame = match TunnelFrame::l2_frame(session_id, frame) {
            Ok(f) => f,
            Err(_) => {
                metrics
                    .captured_dropped_filter
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        metrics
            .captured_forwarded
            .fetch_add(1, Ordering::Relaxed);

        if tunnel_outbound_tx.send(tunnel_frame).await.is_err() {
            break;
        }
    }

    debug!(station = %station_id, "L2 capture-to-tunnel loop exited");
}
