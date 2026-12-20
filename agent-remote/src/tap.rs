//! Virtual Layer 2 TAP adapter backend for `agent-remote` (Cloud VM side):
//! - Linux: `/dev/net/tun` opened in `IFF_TAP | IFF_NO_PI` mode using `AsyncFd`.
//! - Windows / other OS: compile-ready stub explaining `TAP-Windows6` driver requirement.

use std::sync::Arc;

use plc_bridge_core::{L2CaptureHandle, L2Error};

#[cfg(target_os = "linux")]
mod linux_tap {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use bytes::Bytes;
    use plc_bridge_core::{BoxFuture, L2CaptureHandle, L2Error};
    use tokio::io::unix::AsyncFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TAP: libc::c_short = 0x0002;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const MAX_ETH_FRAME_LEN: usize = 65_535;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// Linux `/dev/net/tun` virtual TAP adapter (`IFF_TAP | IFF_NO_PI`).
    pub struct LinuxTapHandle {
        name: String,
        fd: AsyncFd<File>,
        closed: AtomicBool,
    }

    impl LinuxTapHandle {
        /// Opens or creates a Linux TAP device (requires `CAP_NET_ADMIN` / root).
        pub fn open(device_name: &str) -> Result<Arc<dyn L2CaptureHandle>, L2Error> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        L2Error::PermissionDenied {
                            interface: device_name.to_string(),
                            reason: format!(
                                "{err} (opening /dev/net/tun requires CAP_NET_ADMIN or root)"
                            ),
                        }
                    } else {
                        L2Error::Io(err)
                    }
                })?;

            let mut req = IfReq {
                ifr_name: [0; libc::IFNAMSIZ],
                ifr_flags: IFF_TAP | IFF_NO_PI,
                _pad: [0; 22],
            };
            let name_bytes = device_name.as_bytes();
            let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
            for (i, &b) in name_bytes[..copy_len].iter().enumerate() {
                req.ifr_name[i] = b as libc::c_char;
            }

            // SAFETY: `file` is a valid `/dev/net/tun` fd and `req` matches Linux `struct ifreq`.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    return Err(L2Error::PermissionDenied {
                        interface: device_name.to_string(),
                        reason: format!(
                            "{err} (configuring IFF_TAP requires CAP_NET_ADMIN or root)"
                        ),
                    });
                }
                return Err(L2Error::Io(err));
            }

            // Switch fd into non-blocking mode for tokio `AsyncFd`.
            // SAFETY: valid file descriptor flags query/update via fcntl.
            unsafe {
                let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
                if flags < 0 || libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                    return Err(L2Error::Io(std::io::Error::last_os_error()));
                }
            }

            let actual_name_bytes: Vec<u8> = req
                .ifr_name
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8)
                .collect();
            let actual_name = String::from_utf8_lossy(&actual_name_bytes).to_string();

            // SAFETY: `file` is an owned, open non-blocking `/dev/net/tun` fd whose lifetime is
            // exclusively managed by `AsyncFd`.
            let fd = unsafe { AsyncFd::register(file) }
                .map_err(|err| L2Error::Backend(format!("AsyncFd::register failed: {err}")))?;
            Ok(Arc::new(Self {
                name: actual_name,
                fd,
                closed: AtomicBool::new(false),
            }))
        }
    }

    impl L2CaptureHandle for LinuxTapHandle {
        fn interface_name(&self) -> &str {
            &self.name
        }

        fn applied_bpf_filter(&self) -> Option<&str> {
            None
        }

        fn read_frame(&self) -> BoxFuture<'_, Result<Bytes, L2Error>> {
            Box::pin(async move {
                loop {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(L2Error::DeviceClosed);
                    }
                    let mut guard = self.fd.readable().await?;
                    let mut buf = vec![0u8; MAX_ETH_FRAME_LEN];
                    match guard.try_io(|inner| (&*inner.get_ref()).read(&mut buf)) {
                        Ok(Ok(n)) => {
                            buf.truncate(n);
                            return Ok(Bytes::from(buf));
                        }
                        Ok(Err(err)) => return Err(L2Error::Io(err)),
                        Err(_would_block) => continue,
                    }
                }
            })
        }

        fn inject_frame(&self, frame: &[u8]) -> BoxFuture<'_, Result<(), L2Error>> {
            let payload = frame.to_vec();
            Box::pin(async move {
                loop {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(L2Error::DeviceClosed);
                    }
                    let mut guard = self.fd.writable().await?;
                    match guard.try_io(|inner| (&*inner.get_ref()).write(&payload)) {
                        Ok(Ok(_)) => return Ok(()),
                        Ok(Err(err)) => return Err(L2Error::Io(err)),
                        Err(_would_block) => continue,
                    }
                }
            })
        }

        fn flush_buffers(&self) -> Result<(), L2Error> {
            Ok(())
        }

        fn close(&self) -> BoxFuture<'_, Result<(), L2Error>> {
            Box::pin(async move {
                self.closed.store(true, Ordering::Release);
                Ok(())
            })
        }
    }
}

/// Opens a platform-native Layer 2 TAP adapter (`IFF_TAP` on Linux, `TAP-Windows6` on Windows).
pub fn open_system_tap(device_name: &str) -> Result<Arc<dyn L2CaptureHandle>, L2Error> {
    #[cfg(target_os = "linux")]
    {
        linux_tap::LinuxTapHandle::open(device_name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(L2Error::Backend(format!(
            "TAP adapter '{device_name}' requires TAP-Windows6 driver integration on this OS"
        )))
    }
}
