//! Layer 2 network interface abstraction (`L2CaptureBackend` / `L2CaptureHandle`),
//! explicit anti-loop prevention (`AntiLoopTracker`), and an in-memory mock backend
//! (`MockL2Backend`) for unprivileged unit and integration testing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

/// Dyn-compatible boxed future alias for async L2 device operations.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default TTL window for suppressing recently injected frames recaptured on the same NIC.
pub const DEFAULT_ANTI_LOOP_WINDOW: Duration = Duration::from_millis(500);

/// Default maximum number of tracked recently injected frames per interface.
pub const DEFAULT_ANTI_LOOP_CAPACITY: usize = 2048;

/// Metadata describing an available local or virtual Layer 2 network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub description: Option<String>,
    pub mac_address: Option<[u8; 6]>,
    pub is_up: bool,
    pub is_loopback: bool,
}

/// Configuration options passed when opening a Layer 2 capture/injection handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureOptions {
    pub snaplen: i32,
    pub promiscuous: bool,
    pub immediate_mode: bool,
    pub read_timeout_ms: i32,
    pub bpf_filter: Option<String>,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            snaplen: 65_535,
            promiscuous: true,
            immediate_mode: true,
            read_timeout_ms: 50,
            bpf_filter: None,
        }
    }
}

impl CaptureOptions {
    pub fn with_bpf_filter(mut self, expression: impl Into<String>) -> Self {
        self.bpf_filter = Some(expression.into());
        self
    }
}

/// Errors produced by Layer 2 capture/injection backends.
#[derive(Debug, Error)]
pub enum L2Error {
    #[error("network interface '{0}' not found")]
    InterfaceNotFound(String),

    #[error("insufficient privileges to open interface '{interface}': {reason}")]
    PermissionDenied { interface: String, reason: String },

    #[error("invalid BPF filter '{expression}': {reason}")]
    InvalidBpfFilter { expression: String, reason: String },

    #[error("Layer 2 capture handle is closed")]
    DeviceClosed,

    #[error("Layer 2 backend error: {0}")]
    Backend(String),

    #[error("Layer 2 I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Active Layer 2 packet capture & injection handle decoupled from native pcap/Npcap/TAP APIs.
pub trait L2CaptureHandle: Send + Sync {
    /// Interface name or identifier bound to this capture handle.
    fn interface_name(&self) -> &str;

    /// Returns the BPF filter expression applied to this handle, if any.
    fn applied_bpf_filter(&self) -> Option<&str>;

    /// Reads the next raw Ethernet II frame captured from the interface.
    fn read_frame(&self) -> BoxFuture<'_, Result<Bytes, L2Error>>;

    /// Injects a raw Ethernet II frame onto the interface.
    fn inject_frame(&self, frame: &[u8]) -> BoxFuture<'_, Result<(), L2Error>>;

    /// Flushes any queued capture/injection buffers (used by Kill Switch / disconnect).
    fn flush_buffers(&self) -> Result<(), L2Error>;

    /// Closes the capture handle and unblocks any pending `read_frame` call.
    fn close(&self) -> BoxFuture<'_, Result<(), L2Error>>;
}

/// Factory/enumeration abstraction over Layer 2 capture backends (`libpcap`, `Npcap`, `MockL2Backend`).
pub trait L2CaptureBackend: Send + Sync {
    /// Lists available network interfaces visible to this backend.
    fn list_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, L2Error>;

    /// Opens an interface for raw L2 frame capture and injection with the provided options.
    fn open_capture(
        &self,
        interface_name: &str,
        options: &CaptureOptions,
    ) -> Result<Arc<dyn L2CaptureHandle>, L2Error>;
}

/// Explicit L2 anti-loop guard preventing frames injected by the local client onto a NIC
/// from being recaptured by pcap/Npcap and forwarded back into the mTLS tunnel indefinitely.
///
/// Combines two mechanisms:
/// 1. Short-window multiset of `(fnv1a_64(frame), frame.len(), timestamp)` fingerprints recorded
///    immediately prior to injection; each matching recaptured frame consumes one entry.
/// 2. Optional source MAC exclusion list (`frame[6..12]`) for dedicated virtual bridge MACs.
#[derive(Debug)]
pub struct AntiLoopTracker {
    window: Duration,
    max_entries: usize,
    excluded_src_macs: HashSet<[u8; 6]>,
    recent: Mutex<VecDeque<TrackedFrame>>,
    suppressed: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
struct TrackedFrame {
    fingerprint: u64,
    len: usize,
    recorded_at: Instant,
}

impl Default for AntiLoopTracker {
    fn default() -> Self {
        Self::new(DEFAULT_ANTI_LOOP_WINDOW, DEFAULT_ANTI_LOOP_CAPACITY)
    }
}

impl AntiLoopTracker {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            excluded_src_macs: HashSet::new(),
            recent: Mutex::new(VecDeque::new()),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Registers a source MAC address whose frames should always be suppressed on capture.
    pub fn with_excluded_src_mac(mut self, mac: [u8; 6]) -> Self {
        self.excluded_src_macs.insert(mac);
        self
    }

    /// Records a frame immediately BEFORE injecting it onto the local NIC.
    pub fn record_injected(&self, frame: &[u8]) {
        self.record_injected_at(frame, Instant::now());
    }

    /// Deterministic testable variant recording an injection at an explicit timestamp.
    pub fn record_injected_at(&self, frame: &[u8], now: Instant) {
        let mut guard = self.recent.lock().expect("anti-loop mutex poisoned");
        self.evict_expired(&mut guard, now);

        if guard.len() >= self.max_entries {
            guard.pop_front();
        }
        guard.push_back(TrackedFrame {
            fingerprint: fnv1a_64(frame),
            len: frame.len(),
            recorded_at: now,
        });
    }

    /// Checks whether a newly captured frame is a loopback echo of a frame we injected
    /// (or originates from an excluded bridge MAC). Returns `true` if the frame MUST be dropped.
    pub fn should_suppress_captured(&self, frame: &[u8]) -> bool {
        self.should_suppress_captured_at(frame, Instant::now())
    }

    /// Deterministic testable variant checking suppression at an explicit timestamp.
    pub fn should_suppress_captured_at(&self, frame: &[u8], now: Instant) -> bool {
        if frame.len() >= 12 {
            let mut src_mac = [0u8; 6];
            src_mac.copy_from_slice(&frame[6..12]);
            if self.excluded_src_macs.contains(&src_mac) {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }

        let fp = fnv1a_64(frame);
        let len = frame.len();
        let mut guard = self.recent.lock().expect("anti-loop mutex poisoned");
        self.evict_expired(&mut guard, now);

        if let Some(pos) = guard
            .iter()
            .position(|entry| entry.fingerprint == fp && entry.len == len)
        {
            guard.remove(pos);
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        false
    }

    /// Clears all tracked entries (e.g. on flush / disconnect).
    pub fn clear(&self) {
        let mut guard = self.recent.lock().expect("anti-loop mutex poisoned");
        guard.clear();
    }

    /// Number of captured frames suppressed so far.
    pub fn suppressed_count(&self) -> u64 {
        self.suppressed.load(Ordering::Relaxed)
    }

    fn evict_expired(&self, queue: &mut VecDeque<TrackedFrame>, now: Instant) {
        while let Some(front) = queue.front() {
            if now.saturating_duration_since(front.recorded_at) > self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

// ---------------------------------------------------------------------------
// In-memory Mock L2 Backend (exclusively for unprivileged unit/integration tests)
// ---------------------------------------------------------------------------

struct MockNicState {
    info: NetworkInterfaceInfo,
    loopback_injected_to_capture: bool,
    last_bpf_filter: Mutex<Option<String>>,
    /// Frames arriving from the simulated physical wire into the local capture handle.
    wire_to_capture_tx: mpsc::Sender<Bytes>,
    wire_to_capture_rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    /// Frames injected by the local agent onto the simulated physical wire (observed by tests/PLCs).
    injected_to_wire_tx: mpsc::Sender<Bytes>,
    injected_to_wire_rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    flush_count: AtomicU64,
}

/// Test-side handle representing the "physical LAN / PLC" side of a virtual mock NIC.
#[derive(Clone)]
pub struct MockWireEndpoint {
    state: Arc<MockNicState>,
}

impl MockWireEndpoint {
    /// Simulates a PLC/HMI transmitting a raw Ethernet frame onto this NIC.
    pub async fn send_from_plc(&self, frame: impl Into<Bytes>) -> Result<(), L2Error> {
        self.state
            .wire_to_capture_tx
            .send(frame.into())
            .await
            .map_err(|_| L2Error::DeviceClosed)
    }

    /// Receives the next raw Ethernet frame injected onto this NIC by `agent-local`.
    pub async fn recv_injected_by_bridge(&self) -> Option<Bytes> {
        self.state.injected_to_wire_rx.lock().await.recv().await
    }

    /// Returns the most recent BPF filter string applied when opening this mock NIC.
    pub fn last_bpf_filter(&self) -> Option<String> {
        self.state
            .last_bpf_filter
            .lock()
            .expect("mock bpf mutex poisoned")
            .clone()
    }

    /// Returns how many times `flush_buffers()` was called on this mock NIC.
    pub fn flush_count(&self) -> u64 {
        self.state.flush_count.load(Ordering::Relaxed)
    }
}

/// Capture handle opened against a [`MockL2Backend`] virtual interface.
pub struct MockL2Handle {
    state: Arc<MockNicState>,
    bpf_filter: Option<String>,
    closed: AtomicBool,
}

impl L2CaptureHandle for MockL2Handle {
    fn interface_name(&self) -> &str {
        &self.state.info.name
    }

    fn applied_bpf_filter(&self) -> Option<&str> {
        self.bpf_filter.as_deref()
    }

    fn read_frame(&self) -> BoxFuture<'_, Result<Bytes, L2Error>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(L2Error::DeviceClosed);
            }
            let mut rx = self.state.wire_to_capture_rx.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(L2Error::DeviceClosed);
            }
            match rx.recv().await {
                Some(frame) => {
                    if self.closed.load(Ordering::Acquire) {
                        Err(L2Error::DeviceClosed)
                    } else {
                        Ok(frame)
                    }
                }
                None => Err(L2Error::DeviceClosed),
            }
        })
    }

    fn inject_frame(&self, frame: &[u8]) -> BoxFuture<'_, Result<(), L2Error>> {
        let bytes = Bytes::copy_from_slice(frame);
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(L2Error::DeviceClosed);
            }
            // Deliver to simulated physical wire (observed by PLC / test harness).
            self.state
                .injected_to_wire_tx
                .send(bytes.clone())
                .await
                .map_err(|_| L2Error::DeviceClosed)?;

            // Simulate real libpcap/Npcap NIC behavior where injected frames are recaptured
            // on the same promiscuous capture handle so anti-loop protection is exercised.
            if self.state.loopback_injected_to_capture {
                let _ = self.state.wire_to_capture_tx.try_send(bytes);
            }
            Ok(())
        })
    }

    fn flush_buffers(&self) -> Result<(), L2Error> {
        self.state.flush_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut rx) = self.state.wire_to_capture_rx.try_lock() {
            while rx.try_recv().is_ok() {}
        }
        Ok(())
    }

    fn close(&self) -> BoxFuture<'_, Result<(), L2Error>> {
        Box::pin(async move {
            self.closed.store(true, Ordering::Release);
            // Send an empty wake-up frame so any blocked `read_frame` exits promptly.
            let _ = self.state.wire_to_capture_tx.try_send(Bytes::new());
            Ok(())
        })
    }
}

/// In-memory L2 capture backend strictly for unprivileged unit and integration tests.
///
/// Supports registering multiple isolated virtual NICs (e.g., `"mock-nic-a"`, `"mock-nic-b"`).
#[derive(Default)]
pub struct MockL2Backend {
    nics: Mutex<HashMap<String, Arc<MockNicState>>>,
}

impl MockL2Backend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named virtual NIC and returns its PLC-side [`MockWireEndpoint`].
    ///
    /// When `loopback_injected_to_capture` is `true`, injected frames are also mirrored
    /// back into the capture queue to test anti-loop suppression realistically.
    pub fn add_virtual_nic(
        &self,
        name: impl Into<String>,
        mac_address: Option<[u8; 6]>,
        loopback_injected_to_capture: bool,
    ) -> MockWireEndpoint {
        let name = name.into();
        let (wire_to_capture_tx, wire_to_capture_rx) = mpsc::channel(256);
        let (injected_to_wire_tx, injected_to_wire_rx) = mpsc::channel(256);

        let state = Arc::new(MockNicState {
            info: NetworkInterfaceInfo {
                name: name.clone(),
                description: Some(format!("Virtual Mock NIC ({name})")),
                mac_address,
                is_up: true,
                is_loopback: false,
            },
            loopback_injected_to_capture,
            last_bpf_filter: Mutex::new(None),
            wire_to_capture_tx,
            wire_to_capture_rx: AsyncMutex::new(wire_to_capture_rx),
            injected_to_wire_tx,
            injected_to_wire_rx: AsyncMutex::new(injected_to_wire_rx),
            flush_count: AtomicU64::new(0),
        });

        self.nics
            .lock()
            .expect("mock backend mutex poisoned")
            .insert(name, Arc::clone(&state));

        MockWireEndpoint { state }
    }
}

impl L2CaptureBackend for MockL2Backend {
    fn list_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, L2Error> {
        let guard = self.nics.lock().expect("mock backend mutex poisoned");
        let mut list: Vec<NetworkInterfaceInfo> =
            guard.values().map(|nic| nic.info.clone()).collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    fn open_capture(
        &self,
        interface_name: &str,
        options: &CaptureOptions,
    ) -> Result<Arc<dyn L2CaptureHandle>, L2Error> {
        let state = {
            let guard = self.nics.lock().expect("mock backend mutex poisoned");
            guard
                .get(interface_name)
                .cloned()
                .ok_or_else(|| L2Error::InterfaceNotFound(interface_name.to_string()))?
        };

        if let Some(ref expr) = options.bpf_filter {
            if expr.trim().is_empty() {
                return Err(L2Error::InvalidBpfFilter {
                    expression: expr.clone(),
                    reason: "BPF filter expression cannot be empty".into(),
                });
            }
        }

        *state
            .last_bpf_filter
            .lock()
            .expect("mock bpf mutex poisoned") = options.bpf_filter.clone();

        Ok(Arc::new(MockL2Handle {
            state,
            bpf_filter: options.bpf_filter.clone(),
            closed: AtomicBool::new(false),
        }))
    }
}
