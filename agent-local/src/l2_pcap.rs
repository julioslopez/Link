//! Real Layer 2 capture/injection backend powered by `libpcap` (Linux/macOS)
//! and `Npcap` (Windows), implementing [`L2CaptureBackend`] and [`L2CaptureHandle`].
//!
//! Runtime OS requirements:
//! - Linux: `libpcap` installed + `CAP_NET_RAW` / `CAP_NET_ADMIN` (or root).
//! - Windows: `Npcap` installed in WinPcap-compatible API mode + Administrator privileges.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use bytes::Bytes;
use pcap::{Active, Capture, Device};
use plc_bridge_core::{
    BoxFuture, CaptureOptions, L2CaptureBackend, L2CaptureHandle, L2Error, NetworkInterfaceInfo,
};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{debug, warn};

/// Bounded capacity for frames captured by the blocking pcap thread before backpressure drops.
const PCAP_CAPTURE_QUEUE_CAPACITY: usize = 512;

/// Real `libpcap` / `Npcap` Layer 2 capture backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct PcapL2Backend;

impl PcapL2Backend {
    pub const fn new() -> Self {
        Self
    }
}

impl L2CaptureBackend for PcapL2Backend {
    fn list_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, L2Error> {
        let devices = Device::list().map_err(map_pcap_list_error)?;
        let interfaces = devices
            .into_iter()
            .map(|dev| NetworkInterfaceInfo {
                name: dev.name,
                description: dev.desc,
                mac_address: None,
                is_up: dev.flags.is_up(),
                is_loopback: dev.flags.is_loopback(),
            })
            .collect();
        Ok(interfaces)
    }

    fn open_capture(
        &self,
        interface_name: &str,
        options: &CaptureOptions,
    ) -> Result<Arc<dyn L2CaptureHandle>, L2Error> {
        let devices = Device::list().map_err(map_pcap_list_error)?;
        let device = devices
            .into_iter()
            .find(|d| {
                d.name == interface_name
                    || d.desc
                        .as_deref()
                        .map(|desc| desc.eq_ignore_ascii_case(interface_name))
                        .unwrap_or(false)
            })
            .ok_or_else(|| L2Error::InterfaceNotFound(interface_name.to_string()))?;

        let mut capture = Capture::from_device(device)
            .map_err(|err| map_pcap_open_error(interface_name, err))?
            .promisc(options.promiscuous)
            .snaplen(options.snaplen)
            .immediate_mode(options.immediate_mode)
            .timeout(options.read_timeout_ms)
            .open()
            .map_err(|err| map_pcap_open_error(interface_name, err))?;

        if let Some(ref bpf_expr) = options.bpf_filter {
            capture
                .filter(bpf_expr, true)
                .map_err(|err| L2Error::InvalidBpfFilter {
                    expression: bpf_expr.clone(),
                    reason: err.to_string(),
                })?;
        }

        let (frame_tx, frame_rx) = mpsc::channel::<Bytes>(PCAP_CAPTURE_QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let capture = Arc::new(Mutex::new(capture));

        let thread_capture = Arc::clone(&capture);
        let thread_closed = Arc::clone(&closed);
        let iface_label = interface_name.to_string();

        let reader_thread = std::thread::Builder::new()
            .name(format!("pcap-rx-{interface_name}"))
            .spawn(move || {
                run_pcap_reader_loop(iface_label, thread_capture, thread_closed, frame_tx);
            })
            .map_err(L2Error::Io)?;

        Ok(Arc::new(PcapL2Handle {
            interface_name: interface_name.to_string(),
            bpf_filter: options.bpf_filter.clone(),
            capture,
            frame_rx: AsyncMutex::new(frame_rx),
            closed,
            reader_thread: Mutex::new(Some(reader_thread)),
        }))
    }
}

/// Active `libpcap` / `Npcap` capture and injection handle.
pub struct PcapL2Handle {
    interface_name: String,
    bpf_filter: Option<String>,
    capture: Arc<Mutex<Capture<Active>>>,
    frame_rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    closed: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl L2CaptureHandle for PcapL2Handle {
    fn interface_name(&self) -> &str {
        &self.interface_name
    }

    fn applied_bpf_filter(&self) -> Option<&str> {
        self.bpf_filter.as_deref()
    }

    fn read_frame(&self) -> BoxFuture<'_, Result<Bytes, L2Error>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(L2Error::DeviceClosed);
            }
            let mut rx = self.frame_rx.lock().await;
            match rx.recv().await {
                Some(frame) if !self.closed.load(Ordering::Acquire) => Ok(frame),
                _ => Err(L2Error::DeviceClosed),
            }
        })
    }

    fn inject_frame(&self, frame: &[u8]) -> BoxFuture<'_, Result<(), L2Error>> {
        let payload = frame.to_vec();
        let capture = Arc::clone(&self.capture);
        let closed = Arc::clone(&self.closed);

        Box::pin(async move {
            if closed.load(Ordering::Acquire) {
                return Err(L2Error::DeviceClosed);
            }
            tokio::task::spawn_blocking(move || {
                if closed.load(Ordering::Acquire) {
                    return Err(L2Error::DeviceClosed);
                }
                let mut cap = capture
                    .lock()
                    .map_err(|_| L2Error::Backend("pcap handle mutex poisoned".into()))?;
                cap.sendpacket(payload.as_slice())
                    .map_err(|e| L2Error::Backend(format!("pcap sendpacket failed: {e}")))
            })
            .await
            .map_err(|e| L2Error::Backend(format!("pcap inject task panicked: {e}")))?
        })
    }

    fn flush_buffers(&self) -> Result<(), L2Error> {
        if let Ok(mut rx) = self.frame_rx.try_lock() {
            while rx.try_recv().is_ok() {}
        }
        Ok(())
    }

    fn close(&self) -> BoxFuture<'_, Result<(), L2Error>> {
        let closed = Arc::clone(&self.closed);
        let thread_opt = self
            .reader_thread
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());

        Box::pin(async move {
            closed.store(true, Ordering::Release);
            if let Some(handle) = thread_opt {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = handle.join();
                })
                .await;
            }
            Ok(())
        })
    }
}

fn run_pcap_reader_loop(
    interface_name: String,
    capture: Arc<Mutex<Capture<Active>>>,
    closed: Arc<AtomicBool>,
    frame_tx: mpsc::Sender<Bytes>,
) {
    debug!(interface = %interface_name, "pcap capture reader loop started");

    while !closed.load(Ordering::Acquire) {
        let next_res = {
            let Ok(mut cap) = capture.lock() else {
                break;
            };
            cap.next_packet().map(|pkt| Bytes::copy_from_slice(pkt.data))
        };

        match next_res {
            Ok(bytes) => {
                if frame_tx.try_send(bytes).is_err() {
                    // Backpressure: drop oldest/newest capture packet instead of stalling the NIC.
                    debug!(interface = %interface_name, "pcap capture queue full; dropping frame");
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Expected periodic wakeup so the thread observes `closed` promptly.
                continue;
            }
            Err(err) => {
                if !closed.load(Ordering::Acquire) {
                    warn!(interface = %interface_name, %err, "pcap capture error; terminating reader loop");
                }
                break;
            }
        }
    }

    debug!(interface = %interface_name, "pcap capture reader loop exited");
}

fn map_pcap_list_error(err: pcap::Error) -> L2Error {
    L2Error::Backend(format!("failed to enumerate pcap/Npcap interfaces: {err}"))
}

fn map_pcap_open_error(interface_name: &str, err: pcap::Error) -> L2Error {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("permission") || lower.contains("operation not permitted") || lower.contains("access") {
        L2Error::PermissionDenied {
            interface: interface_name.to_string(),
            reason: format!(
                "{msg} (Linux: grant CAP_NET_RAW/CAP_NET_ADMIN; Windows: install Npcap and run elevated)"
            ),
        }
    } else if lower.contains("no such device") {
        L2Error::InterfaceNotFound(interface_name.to_string())
    } else {
        L2Error::Backend(format!("failed to open interface '{interface_name}': {msg}"))
    }
}
