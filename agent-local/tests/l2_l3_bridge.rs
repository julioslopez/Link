//! Phase 3 end-to-end integration tests for Layer 2 (PROFINET DCP + BPF + Anti-Loop)
//! and Layer 3/4 (S7comm multiplexed TCP proxy + graceful close + unreachable PLC +
//! multi-station NIC isolation), running entirely unprivileged without physical hardware.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_local::{MultiStationManager, WorkerConfig};
use agent_remote::{spawn_remote_tcp_forwarder, RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::traits::StationManager;
use plc_bridge_core::{
    build_mtls_server_config, EtherTypeHex, GlobalSettings, L2CaptureBackend, LocalNetworkConfig,
    LogLevel, MockL2Backend, ProxyConfig, ReconnectPolicy, StationAuth, StationProfile,
    StationState, StationStateEvent, StationsConfig, ETHERTYPE_ARP, ETHERTYPE_IPV4,
    ETHERTYPE_IPV6, ETHERTYPE_LLDP, ETHERTYPE_PROFINET, STATIONS_CONFIG_VERSION,
};
use plc_bridge_proto::{MsgType, TcpCloseReason, TcpOpenRequest, TunnelFrame};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

struct TestPki {
    ca_cert_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
}

fn generate_pki(dir: &Path, prefix: &str) -> TestPki {
    std::fs::create_dir_all(dir).unwrap();

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("Phase3 CA {prefix}"));
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "127.0.0.1");
    srv_params.distinguished_name = srv_dn;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec![format!("client-{prefix}")]).unwrap();
    let mut cli_dn = DistinguishedName::new();
    cli_dn.push(DnType::CommonName, format!("client-{prefix}"));
    cli_params.distinguished_name = cli_dn;
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let ca_cert_path = dir.join(format!("{prefix}-ca.crt"));
    let server_cert_path = dir.join(format!("{prefix}-srv.crt"));
    let server_key_path = dir.join(format!("{prefix}-srv.key"));
    let client_cert_path = dir.join(format!("{prefix}-cli.crt"));
    let client_key_path = dir.join(format!("{prefix}-cli.key"));

    std::fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
    std::fs::write(&server_cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();
    std::fs::write(&client_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&client_key_path, cli_key.serialize_pem()).unwrap();

    TestPki {
        ca_cert_path,
        server_cert_path,
        server_key_path,
        client_cert_path,
        client_key_path,
    }
}

fn fast_worker_config() -> WorkerConfig {
    WorkerConfig {
        keep_alive_interval: Duration::from_millis(80),
        session_timeout: Duration::from_secs(3),
        handshake_timeout: Duration::from_secs(3),
        plc_connect_timeout: Duration::from_millis(500),
        enable_tcp_proxy: true,
        reconnect_policy: ReconnectPolicy::new(
            Duration::from_millis(50),
            Duration::from_millis(200),
            0.1,
        ),
        agent_version: "0.1.0-phase3-test".to_string(),
    }
}

fn make_profile(
    id: &str,
    nic_name: &str,
    remote_url: String,
    allowed_tcp_ports: Vec<u16>,
    allowed_subnets: Vec<&str>,
    pki: &TestPki,
) -> StationProfile {
    StationProfile {
        id: id.to_string(),
        name: format!("Station {id}"),
        group: Some("Phase3".to_string()),
        enabled: true,
        auto_connect: false,
        remote_url,
        auth: StationAuth {
            client_cert_path: pki.client_cert_path.clone(),
            client_key_path: pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
        local_network: LocalNetworkConfig {
            nic_name: nic_name.to_string(),
            allowed_ethertypes: vec![
                EtherTypeHex::new(ETHERTYPE_PROFINET),
                EtherTypeHex::new(ETHERTYPE_LLDP),
                EtherTypeHex::new(ETHERTYPE_ARP),
                EtherTypeHex::new(ETHERTYPE_IPV4),
            ],
            allowed_tcp_ports,
            allowed_subnets: allowed_subnets
                .into_iter()
                .map(|s| s.parse().unwrap())
                .collect(),
        },
        proxy: ProxyConfig::default(),
    }
}

fn make_config(audit_path: PathBuf, stations: Vec<StationProfile>) -> StationsConfig {
    StationsConfig {
        version: STATIONS_CONFIG_VERSION.to_string(),
        global_settings: GlobalSettings {
            ipc_socket: "/tmp/plc-bridge-phase3.sock".to_string(),
            log_level: LogLevel::Debug,
            audit_log_path: audit_path,
        },
        stations,
    }
}

async fn wait_for_connected(
    rx: &mut broadcast::Receiver<StationStateEvent>,
    station_id: &str,
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rx.recv().await {
                Ok(ev)
                    if ev.station_id == station_id
                        && ev.to == StationState::ConnectedIdle =>
                {
                    return;
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(err) => panic!("event stream closed: {err}"),
            }
        }
    })
    .await
    .expect("timed out waiting for station ConnectedIdle");
}

fn build_eth_frame(dst_mac: [u8; 6], src_mac: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + body.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

fn build_ipv4_udp_frame(src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[14] = 0x45;
    frame[14 + 9] = 17; // UDP
    frame[14 + 12..14 + 16].copy_from_slice(&[192, 168, 0, 50]);
    frame[14 + 16..14 + 20].copy_from_slice(&[192, 168, 0, 255]);
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame
}

#[tokio::test]
async fn l2_bpf_filter_forwards_profinet_dcp_and_drops_irrelevant_noise() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "l2-filter");

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let srv_cfg = RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    )
    .with_echo_data_frames(false);
    let srv = RemoteTunnelServer::bind(srv_cfg).await.unwrap().spawn();

    let mock_l2 = Arc::new(MockL2Backend::new());
    let wire = mock_l2.add_virtual_nic("mock-eth0", Some([0x00, 0x1B, 0x1B, 0x01, 0x02, 0x03]), true);

    let profile = make_profile(
        "station-l2",
        "mock-eth0",
        srv.wss_url("127.0.0.1"),
        vec![102, 4840, 80, 443],
        vec!["192.168.0.0/24"],
        &pki,
    );
    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-l2.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
        Arc::clone(&mock_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    let mut remote_rx = srv.subscribe_inbound_frames();

    manager.connect_station("station-l2").await.unwrap();
    wait_for_connected(&mut state_rx, "station-l2").await;

    // Wait briefly for L2Bridge to bind the virtual NIC
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. Verify exact BPF filter from Section 4.1 was applied on capture handle
    assert_eq!(
        wire.last_bpf_filter().as_deref(),
        Some(
            "ether proto 0x8892 or ether proto 0x88cc or arp or (ip and (tcp port 102 or tcp port 4840 or tcp port 80 or tcp port 443))"
        )
    );

    // 2. Inject Windows noise & irrelevant frames from simulated LAN -> all MUST be dropped
    wire.send_from_plc(build_ipv4_udp_frame(137, 137)).await.unwrap(); // NetBIOS
    wire.send_from_plc(build_ipv4_udp_frame(1900, 1900)).await.unwrap(); // SSDP
    wire.send_from_plc(build_ipv4_udp_frame(5353, 5353)).await.unwrap(); // mDNS

    let mut ipv6_rs = vec![0u8; 14 + 48];
    ipv6_rs[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
    ipv6_rs[14] = 0x60;
    ipv6_rs[14 + 6] = 58;
    ipv6_rs[14 + 40] = 133;
    wire.send_from_plc(ipv6_rs).await.unwrap(); // IPv6 Router Solicitation

    wire.send_from_plc(build_eth_frame(
        [0xFF; 6],
        [0x11; 6],
        0x9999,
        b"irrelevant-ethertype",
    ))
    .await
    .unwrap();

    // 3. Inject valid PROFINET DCP (0x8892) and LLDP (0x88CC) frames -> MUST be forwarded
    let profinet_dcp = build_eth_frame(
        [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00],
        [0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC],
        ETHERTYPE_PROFINET,
        &[0xFE, 0xFE, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04],
    );
    let lldp_frame = build_eth_frame(
        [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E],
        [0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC],
        ETHERTYPE_LLDP,
        &[0x02, 0x07, 0x04, 0x00, 0x1B, 0x1B],
    );

    wire.send_from_plc(profinet_dcp.clone()).await.unwrap();
    wire.send_from_plc(lldp_frame.clone()).await.unwrap();

    let (st1, f1) = tokio::time::timeout(Duration::from_secs(2), remote_rx.recv())
        .await
        .expect("PROFINET DCP frame should arrive at cloud server")
        .unwrap();
    assert_eq!(st1, "station-l2");
    assert_eq!(f1.header.msg_type, MsgType::L2Frame);
    assert_eq!(f1.payload.as_ref(), profinet_dcp.as_slice());

    let (st2, f2) = tokio::time::timeout(Duration::from_secs(2), remote_rx.recv())
        .await
        .expect("LLDP frame should arrive at cloud server")
        .unwrap();
    assert_eq!(st2, "station-l2");
    assert_eq!(f2.header.msg_type, MsgType::L2Frame);
    assert_eq!(f2.payload.as_ref(), lldp_frame.as_slice());

    // Confirm NO noise frame slipped through
    assert!(
        tokio::time::timeout(Duration::from_millis(120), remote_rx.recv())
            .await
            .is_err(),
        "unexpected noise frame forwarded through tunnel"
    );

    manager.disconnect_all().await.unwrap();
    assert!(wire.flush_count() >= 1, "disconnect_all must flush NIC capture buffers");
    srv.shutdown().await;
}

#[tokio::test]
async fn l2_anti_loop_prevents_recaptured_injected_frame_from_echoing_to_tunnel() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "antiloop");

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let srv_cfg = RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    )
    .with_echo_data_frames(false);
    let srv = RemoteTunnelServer::bind(srv_cfg).await.unwrap().spawn();

    // `loopback_injected_to_capture = true` mirrors every injected frame straight back into
    // `read_frame()` just like real libpcap/Npcap promiscuous sockets do!
    let mock_l2 = Arc::new(MockL2Backend::new());
    let wire = mock_l2.add_virtual_nic("mock-antiloop", None, true);

    let profile = make_profile(
        "station-antiloop",
        "mock-antiloop",
        srv.wss_url("127.0.0.1"),
        vec![102],
        vec!["192.168.0.0/24"],
        &pki,
    );
    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-antiloop.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
        Arc::clone(&mock_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    let mut remote_rx = srv.subscribe_inbound_frames();

    manager.connect_station("station-antiloop").await.unwrap();
    wait_for_connected(&mut state_rx, "station-antiloop").await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Cloud VM sends a PROFINET DCP Identify Request down the mTLS tunnel
    let dcp_request = build_eth_frame(
        [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00],
        [0x02, 0x00, 0xAA, 0xBB, 0xCC, 0xDD],
        ETHERTYPE_PROFINET,
        &[0xFE, 0xFE, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF],
    );
    assert!(
        srv.send_to_station(
            "station-antiloop",
            TunnelFrame::l2_frame(1, dcp_request.clone()).unwrap()
        )
        .await
    );

    // 1. Verify frame WAS injected onto the physical/mock wire for the PLC to receive
    let on_wire = tokio::time::timeout(Duration::from_secs(2), wire.recv_injected_by_bridge())
        .await
        .expect("timed out waiting for injected DCP frame on mock wire")
        .unwrap();
    assert_eq!(on_wire.as_ref(), dcp_request.as_slice());

    // 2. Because `mock-antiloop` mirrored `dcp_request` back into `read_frame()`, anti-loop
    //    MUST suppress it so the cloud server receives ZERO echoed frames!
    assert!(
        tokio::time::timeout(Duration::from_millis(180), remote_rx.recv())
            .await
            .is_err(),
        "anti-loop failed: injected DCP frame looped back into the mTLS tunnel!"
    );

    // 3. Genuine PLC reply (distinct bytes) MUST still pass through to the cloud server!
    let dcp_reply = build_eth_frame(
        [0x02, 0x00, 0xAA, 0xBB, 0xCC, 0xDD],
        [0x00, 0x1B, 0x1B, 0x99, 0x88, 0x77],
        ETHERTYPE_PROFINET,
        &[0xFE, 0xFF, 0x05, 0x01, 0x10, 0x20, 0x30, 0x40],
    );
    wire.send_from_plc(dcp_reply.clone()).await.unwrap();

    let (st, got) = tokio::time::timeout(Duration::from_secs(2), remote_rx.recv())
        .await
        .expect("PLC DCP reply should reach cloud server")
        .unwrap();
    assert_eq!(st, "station-antiloop");
    assert_eq!(got.payload.as_ref(), dcp_reply.as_slice());

    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
}

#[tokio::test]
async fn l3_tcp_proxy_end_to_end_multiplexing_clean_close_and_unreachable_plc() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "l3-s7");

    // 1. Start a local TCP echo server on 127.0.0.1 simulating a Siemens S7 PLC
    let plc_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let plc_port = plc_listener.local_addr().unwrap().port();

    let plc_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = plc_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });

    // Reserve an unused port to simulate an unreachable PLC (immediate ECONNREFUSED)
    let dead_port = {
        let tmp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp_listener.local_addr().unwrap().port()
    };

    // 2. Start mTLS cloud server
    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let srv_cfg = RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    )
    .with_echo_data_frames(false);
    let srv = RemoteTunnelServer::bind(srv_cfg).await.unwrap().spawn();

    // 3. Configure local station allowing our simulated PLC ports (including standard 102) on 127.0.0.0/8
    let audit_path = tmp.path().join("audit-l3.jsonl");
    let profile = make_profile(
        "station-s7",
        "eth0",
        srv.wss_url("127.0.0.1"),
        vec![102, plc_port, dead_port],
        vec!["127.0.0.0/8"],
        &pki,
    );
    let manager = MultiStationManager::from_config(
        make_config(audit_path.clone(), vec![profile]),
        None,
        fast_worker_config(),
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-s7").await.unwrap();
    wait_for_connected(&mut state_rx, "station-s7").await;

    // 4. Start cloud-side RemoteTcpForwarder bridging cloud TCP clients -> mTLS -> local PLC
    let forwarder = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv.clone(),
        "station-s7",
        "127.0.0.1",
        plc_port,
    )
    .await
    .unwrap();
    let forwarder_addr = forwarder.local_addr();

    // 5. Multiplex 3 concurrent simulated TIA Portal TCP connections over the SAME mTLS tunnel
    let mut client_handles = Vec::new();
    for client_idx in 0u8..3 {
        client_handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(forwarder_addr).await.unwrap();
            stream.set_nodelay(true).unwrap();

            for round in 0u8..3 {
                // TPKT + COTP/S7-like binary payload
                let msg = vec![0x03, 0x00, 0x00, 0x10, client_idx, round, 0x32, 0x01];
                stream.write_all(&msg).await.unwrap();

                let mut resp = vec![0u8; msg.len()];
                tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resp))
                    .await
                    .expect("timed out reading proxied PLC echo")
                    .unwrap();
                assert_eq!(resp, msg);
            }

            // Graceful half-close (FIN) -> local echo PLC flushes and closes cleanly with EOF
            stream.shutdown().await.unwrap();
            let mut eof_buf = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut eof_buf))
                .await
                .expect("timed out waiting for clean FIN EOF")
                .unwrap();
            assert_eq!(n, 0, "expected clean EOF after half-close");
        }));
    }

    for h in client_handles {
        h.await.unwrap();
    }

    // 6. Verify unreachable PLC returns TCP_CLOSE(ConnectFailed) cleanly
    let mut remote_rx = srv.subscribe_inbound_frames();
    let unreachable_sid = 77_001;
    assert!(
        srv.send_to_station(
            "station-s7",
            TunnelFrame::tcp_open(unreachable_sid, &TcpOpenRequest::new("127.0.0.1", dead_port))
                .unwrap()
        )
        .await
    );

    let close_unreachable = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok((st, frame)) = remote_rx.recv().await {
                if st == "station-s7"
                    && frame.header.session_id == unreachable_sid
                    && frame.header.msg_type == MsgType::TcpClose
                {
                    return frame.parse_tcp_close_reason().unwrap();
                }
            }
        }
    })
    .await
    .expect("expected TCP_CLOSE for unreachable PLC");
    assert_eq!(close_unreachable, Some(TcpCloseReason::ConnectFailed));

    // 7. Verify policy-denied TCP port (port 23) returns TCP_CLOSE(PolicyDenied) immediately
    let denied_sid = 77_002;
    assert!(
        srv.send_to_station(
            "station-s7",
            TunnelFrame::tcp_open(denied_sid, &TcpOpenRequest::new("127.0.0.1", 23)).unwrap()
        )
        .await
    );
    let close_denied = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok((st, frame)) = remote_rx.recv().await {
                if st == "station-s7"
                    && frame.header.session_id == denied_sid
                    && frame.header.msg_type == MsgType::TcpClose
                {
                    return frame.parse_tcp_close_reason().unwrap();
                }
            }
        }
    })
    .await
    .expect("expected TCP_CLOSE for denied port");
    assert_eq!(close_denied, Some(TcpCloseReason::PolicyDenied));

    // 8. Verify JSONL audit log recorded TCP_OPEN events
    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    let expected_target = format!("127.0.0.1:{plc_port}");
    assert!(
        audit_raw.lines().any(|line| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            v["event"] == "TCP_OPEN"
                && v["station_id"] == "station-s7"
                && v["target"] == expected_target
        }),
        "expected TCP_OPEN entry in audit log"
    );

    forwarder.shutdown().await;
    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
    plc_task.abort();
}

#[tokio::test]
async fn two_stations_with_independent_virtual_nics_isolate_l2_traffic() {
    let tmp = tempfile::tempdir().unwrap();
    let pki_a = generate_pki(tmp.path(), "iso-l2-a");
    let pki_b = generate_pki(tmp.path(), "iso-l2-b");

    // Independent cloud servers with independent CAs
    let srv_a = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            build_mtls_server_config(
                &pki_a.server_cert_path,
                &pki_a.server_key_path,
                &pki_a.ca_cert_path,
                None,
            )
            .unwrap(),
        )
        .with_echo_data_frames(false),
    )
    .await
    .unwrap()
    .spawn();

    let srv_b = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            build_mtls_server_config(
                &pki_b.server_cert_path,
                &pki_b.server_key_path,
                &pki_b.ca_cert_path,
                None,
            )
            .unwrap(),
        )
        .with_echo_data_frames(false),
    )
    .await
    .unwrap()
    .spawn();

    // Two distinct local virtual NICs registered in MockL2Backend
    let mock_l2 = Arc::new(MockL2Backend::new());
    let wire_a = mock_l2.add_virtual_nic("nic-plant-a", None, true);
    let wire_b = mock_l2.add_virtual_nic("nic-plant-b", None, true);

    let profile_a = make_profile(
        "station-a",
        "nic-plant-a",
        srv_a.wss_url("127.0.0.1"),
        vec![102],
        vec!["192.168.1.0/24"],
        &pki_a,
    );
    let profile_b = make_profile(
        "station-b",
        "nic-plant-b",
        srv_b.wss_url("127.0.0.1"),
        vec![102],
        vec!["192.168.2.0/24"],
        &pki_b,
    );

    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-iso-l2.jsonl"), vec![profile_a, profile_b]),
        None,
        fast_worker_config(),
        Arc::clone(&mock_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    let mut rx_srv_a = srv_a.subscribe_inbound_frames();
    let mut rx_srv_b = srv_b.subscribe_inbound_frames();

    manager.connect_station("station-a").await.unwrap();
    manager.connect_station("station-b").await.unwrap();

    let mut a_ok = false;
    let mut b_ok = false;
    while !(a_ok && b_ok) {
        let ev = tokio::time::timeout(Duration::from_secs(3), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.station_id == "station-a" && ev.to == StationState::ConnectedIdle {
            a_ok = true;
        }
        if ev.station_id == "station-b" && ev.to == StationState::ConnectedIdle {
            b_ok = true;
        }
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. Upstream PLC -> Cloud: send distinct PROFINET frames on each virtual NIC
    let plc_frame_a = build_eth_frame(
        [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00],
        [0x00, 0x1B, 0x1B, 0x0A, 0x0A, 0x0A],
        ETHERTYPE_PROFINET,
        b"PLC-PLANT-A-DCP",
    );
    let plc_frame_b = build_eth_frame(
        [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00],
        [0x00, 0x1B, 0x1B, 0x0B, 0x0B, 0x0B],
        ETHERTYPE_PROFINET,
        b"PLC-PLANT-B-DCP",
    );

    wire_a.send_from_plc(plc_frame_a.clone()).await.unwrap();
    wire_b.send_from_plc(plc_frame_b.clone()).await.unwrap();

    let (got_st_a, got_f_a) = tokio::time::timeout(Duration::from_secs(2), rx_srv_a.recv())
        .await
        .unwrap()
        .unwrap();
    let (got_st_b, got_f_b) = tokio::time::timeout(Duration::from_secs(2), rx_srv_b.recv())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(got_st_a, "station-a");
    assert_eq!(got_f_a.payload.as_ref(), plc_frame_a.as_slice());
    assert_eq!(got_st_b, "station-b");
    assert_eq!(got_f_b.payload.as_ref(), plc_frame_b.as_slice());

    // 2. Downstream Cloud -> PLC: send distinct ARP frames from Server A and Server B
    let cloud_frame_a = build_eth_frame([0xFF; 6], [0x02, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA], ETHERTYPE_ARP, b"CLOUD-A-ARP");
    let cloud_frame_b = build_eth_frame([0xFF; 6], [0x02, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB], ETHERTYPE_ARP, b"CLOUD-B-ARP");

    assert!(
        srv_a
            .send_to_station("station-a", TunnelFrame::l2_frame(1, cloud_frame_a.clone()).unwrap())
            .await
    );
    assert!(
        srv_b
            .send_to_station("station-b", TunnelFrame::l2_frame(1, cloud_frame_b.clone()).unwrap())
            .await
    );

    let on_wire_a = tokio::time::timeout(Duration::from_secs(2), wire_a.recv_injected_by_bridge())
        .await
        .unwrap()
        .unwrap();
    let on_wire_b = tokio::time::timeout(Duration::from_secs(2), wire_b.recv_injected_by_bridge())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(on_wire_a.as_ref(), cloud_frame_a.as_slice());
    assert_eq!(on_wire_b.as_ref(), cloud_frame_b.as_slice());

    // Confirm zero cross-NIC leakage or anti-loop echo in either server
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx_srv_a.recv())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx_srv_b.recv())
            .await
            .is_err()
    );

    manager.disconnect_all().await.unwrap();
    assert!(wire_a.flush_count() >= 1);
    assert!(wire_b.flush_count() >= 1);

    srv_a.shutdown().await;
    srv_b.shutdown().await;
}
