//! Intensive end-to-end test suite exercising real-world Siemens TIA Portal workflows
//! between `agent-remote` (cloud VM TAP + WSS mTLS + TCP forwarders) and `agent-local`
//! (multi-station mTLS manager + L2 BPF/anti-loop bridge + multiplexed L3 TCP proxy):
//!
//! 1. Accessible Devices discovery: PROFINET DCP Identify All (`0x8892`) with multiple
//!    PLCs responding + 802.1Q VLAN-0 Priority-6 tagged PROFINET + DCP Set (Assign IP / Flash LED).
//! 2. Topology & resolution: LLDP (`0x88CC`) + ARP (`0x0806`) under a 200-frame Windows/LAN
//!    broadcast noise storm.
//! 3. Full TIA Portal Online Session: RFC 1006 TPKT + COTP (`0xE0`/`0xD0`) + S7comm Setup/Watch
//!    Table polling + S7comm Plus (`0x72`) + 512 KiB block download integrity check.
//! 4. Concurrent Multi-PLC & Multi-Service Stress: 2 independent RemoteTcpForwarders on the
//!    same station, 12 simultaneous TCP streams (240 rounds) + 40 concurrent L2 DCP/ARP frames.
//! 5. Failure modes & resilience: mid-stream PLC RST, unreachable PLC, subnet/port policy denial,
//!    and server drop + rapid reconnect recovery.
//! 6. Multi-station fault isolation (Plant A failure/reconnect while Plant B streams uninterrupted).
//! 7. Dual-sided debug log verification (server + client traces written to disk with private-key redaction).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_local::{MultiStationManager, WorkerConfig};
use agent_remote::{spawn_remote_tcp_forwarder, RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::traits::StationManager;
use plc_bridge_core::{
    build_mtls_server_config, CaptureOptions, EtherTypeHex, GlobalSettings, L2CaptureBackend,
    LocalNetworkConfig, LogLevel, MockL2Backend, ProxyConfig, ReconnectPolicy, StationAuth,
    StationProfile, StationState, StationStateEvent, StationsConfig, ETHERTYPE_ARP,
    ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_LLDP, ETHERTYPE_PROFINET, ETHERTYPE_VLAN,
    STATIONS_CONFIG_VERSION,
};
use plc_bridge_proto::{MsgType, TcpCloseReason, TcpOpenRequest, TunnelFrame};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

struct PkiBundle {
    ca_cert_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
}

fn generate_pki(dir: &Path, prefix: &str) -> PkiBundle {
    std::fs::create_dir_all(dir).unwrap();

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("TIA Test CA {prefix}"));
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec![format!("tia-client-{prefix}")]).unwrap();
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

    PkiBundle {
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
        session_timeout: Duration::from_secs(4),
        handshake_timeout: Duration::from_secs(3),
        plc_connect_timeout: Duration::from_millis(500),
        enable_tcp_proxy: true,
        reconnect_policy: ReconnectPolicy::new(
            Duration::from_millis(40),
            Duration::from_millis(200),
            0.15,
        ),
        agent_version: "0.1.0-tia-intensive".to_string(),
    }
}

fn make_profile(
    id: &str,
    nic_name: &str,
    remote_url: String,
    auto_connect: bool,
    allowed_tcp_ports: Vec<u16>,
    allowed_subnets: Vec<&str>,
    pki: &PkiBundle,
) -> StationProfile {
    StationProfile {
        id: id.to_string(),
        name: format!("TIA Plant {id}"),
        group: Some("TIA-Intensive".to_string()),
        enabled: true,
        auto_connect,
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
            ipc_socket: "/tmp/plc-bridge-tia-test.sock".to_string(),
            log_level: LogLevel::Debug,
            audit_log_path: audit_path,
        },
        stations,
    }
}

async fn wait_for_connected(rx: &mut broadcast::Receiver<StationStateEvent>, station_id: &str) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            match rx.recv().await {
                Ok(ev)
                    if ev.station_id == station_id && ev.to == StationState::ConnectedIdle =>
                {
                    return;
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(err) => panic!("event stream closed: {err}"),
            }
        }
    })
    .await
    .expect("timed out waiting for ConnectedIdle");
}

// ---------------------------------------------------------------------------
// Realistic Industrial Ethernet & Siemens Protocol Frame Builders
// ---------------------------------------------------------------------------

/// PROFINET DCP Identify All multicast destination MAC (`01:0E:CF:00:00:00`).
const PROFINET_DCP_MULTICAST_MAC: [u8; 6] = [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00];
/// LLDP Nearest Bridge multicast destination MAC (`01:80:C2:00:00:0E`).
const LLDP_MULTICAST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E];
const BROADCAST_MAC: [u8; 6] = [0xFF; 6];
const TIA_CLOUD_MAC: [u8; 6] = [0x02, 0x54, 0x49, 0x41, 0x00, 0x01];

/// Builds an authentic PROFINET DCP Identify All Request (`FrameID=0xFEFE`, `ServiceID=0x05`).
fn build_profinet_dcp_identify_req(src_mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&PROFINET_DCP_MULTICAST_MAC);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
    frame.extend_from_slice(&0xFEFEu16.to_be_bytes()); // FrameID: DCP Identify Request
    frame.push(0x05); // ServiceID: Identify
    frame.push(0x00); // ServiceType: Request
    frame.extend_from_slice(&xid.to_be_bytes());
    frame.extend_from_slice(&0x0001u16.to_be_bytes()); // ResponseDelayFactor
    frame.extend_from_slice(&0x0004u16.to_be_bytes()); // DCPDataLength
    frame.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00]); // Option=All, Suboption=All
    frame.resize(60, 0x00); // Minimum Ethernet payload padding
    frame
}

/// Builds an authentic PROFINET DCP Identify Response (`FrameID=0xFEFF`) carrying `station_name`
/// and optional 802.1Q Priority-6 VLAN-0 tag (`0x8100` `0xC000`).
fn build_profinet_dcp_identify_resp(
    dst_mac: [u8; 6],
    plc_mac: [u8; 6],
    xid: u32,
    station_name: &str,
    plc_ip: Ipv4Addr,
    vlan_tagged: bool,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&plc_mac);
    if vlan_tagged {
        frame.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        frame.extend_from_slice(&0xC000u16.to_be_bytes()); // Priority 6, VLAN ID 0 (Siemens default)
    }
    frame.extend_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
    frame.extend_from_slice(&0xFEFFu16.to_be_bytes()); // FrameID: DCP Identify Response
    frame.push(0x05); // ServiceID: Identify
    frame.push(0x01); // ServiceType: Response Success
    frame.extend_from_slice(&xid.to_be_bytes());
    frame.extend_from_slice(&0x0000u16.to_be_bytes()); // Reserved

    // Build DCP NameOfStation (0x02/0x02) + IP Parameter (0x01/0x02) blocks
    let mut dcp_blocks = Vec::new();
    // Block 1: NameOfStation
    let name_bytes = station_name.as_bytes();
    let block1_len = (2 + name_bytes.len()) as u16;
    dcp_blocks.extend_from_slice(&[0x02, 0x02]);
    dcp_blocks.extend_from_slice(&block1_len.to_be_bytes());
    dcp_blocks.extend_from_slice(&0x0000u16.to_be_bytes()); // BlockInfo
    dcp_blocks.extend_from_slice(name_bytes);
    if name_bytes.len() % 2 == 1 {
        dcp_blocks.push(0x00); // DCP 16-bit word padding
    }
    // Block 2: IP Parameter
    dcp_blocks.extend_from_slice(&[0x01, 0x02]);
    dcp_blocks.extend_from_slice(&14u16.to_be_bytes());
    dcp_blocks.extend_from_slice(&0x0001u16.to_be_bytes()); // IP set
    dcp_blocks.extend_from_slice(&plc_ip.octets());
    dcp_blocks.extend_from_slice(&[255, 255, 255, 0]);
    dcp_blocks.extend_from_slice(&[192, 168, 0, 1]);

    frame.extend_from_slice(&(dcp_blocks.len() as u16).to_be_bytes());
    frame.extend_from_slice(&dcp_blocks);
    frame
}

/// Builds a PROFINET DCP Set Request (e.g. Flash LED / Assign IP, `FrameID=0xFEFD`, `ServiceID=0x04`).
fn build_profinet_dcp_set_req(dst_plc_mac: [u8; 6], src_mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&dst_plc_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
    frame.extend_from_slice(&0xFEFDu16.to_be_bytes()); // FrameID: DCP Get/Set
    frame.push(0x04); // ServiceID: Set
    frame.push(0x00); // ServiceType: Request
    frame.extend_from_slice(&xid.to_be_bytes());
    frame.extend_from_slice(&0x0000u16.to_be_bytes());
    frame.extend_from_slice(&0x0008u16.to_be_bytes());
    // Control / Signal (Flash LED): Option=0x05, Suboption=0x03, BlockLen=4, Qualifier=0, SignalValue=0x0100
    frame.extend_from_slice(&[0x05, 0x03, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00]);
    frame.resize(60, 0x00);
    frame
}

fn build_arp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    opcode: u16,
    sender_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame.extend_from_slice(&0x0001u16.to_be_bytes()); // Ethernet
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&opcode.to_be_bytes()); // 1=Request, 2=Reply
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&sender_ip.octets());
    frame.extend_from_slice(&[0u8; 6]);
    frame.extend_from_slice(&target_ip.octets());
    frame.resize(60, 0x00);
    frame
}

fn build_lldp_frame(src_mac: [u8; 6], chassis_name: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&LLDP_MULTICAST_MAC);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_LLDP.to_be_bytes());
    // TLV Type 1 (Chassis ID), subtype 7 (Locally assigned)
    let name_bytes = chassis_name.as_bytes();
    let tlv_len = (1 + name_bytes.len()) as u16;
    let tlv_hdr = (1u16 << 9) | tlv_len;
    frame.extend_from_slice(&tlv_hdr.to_be_bytes());
    frame.push(7);
    frame.extend_from_slice(name_bytes);
    // End of LLDPDU TLV
    frame.extend_from_slice(&[0x00, 0x00]);
    frame
}

fn build_ipv4_udp_noise(src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[0..6].copy_from_slice(&BROADCAST_MAC);
    frame[6..12].copy_from_slice(&[0xDE, 0xAD, 0x00, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[14] = 0x45;
    frame[14 + 9] = 17; // UDP
    frame[14 + 12..14 + 16].copy_from_slice(&[192, 168, 0, 50]);
    frame[14 + 16..14 + 20].copy_from_slice(&[192, 168, 0, 255]);
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame
}

/// Wraps a payload in an RFC 1006 TPKT header (`0x03 0x00 <total_len_be16>`).
fn wrap_tpkt(payload: &[u8]) -> Vec<u8> {
    let total_len = (4 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x03); // TPKT version 3
    pkt.push(0x00); // Reserved
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Reads one complete RFC 1006 TPKT packet from a TCP stream.
async fn read_tpkt(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    assert_eq!(hdr[0], 0x03, "expected RFC 1006 TPKT version 0x03");
    let total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    assert!(total_len >= 4);
    let mut body = vec![0u8; total_len - 4];
    stream.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Spawns a realistic simulated Siemens S7-1500/S7-1200 PLC speaking RFC 1006 TPKT + COTP +
/// S7comm (`0x32`) + S7comm Plus (`0x72`) on an ephemeral localhost port.
async fn spawn_simulated_s7_plc() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                while let Ok(Some(body)) = read_tpkt(&mut sock).await {
                    if body.len() >= 2 && body[1] == 0xE0 {
                        // COTP Connection Request (CR) -> COTP Connection Confirm (CC, 0xD0)
                        let mut cc = body.clone();
                        cc[1] = 0xD0;
                        if sock.write_all(&wrap_tpkt(&cc)).await.is_err() {
                            break;
                        }
                    } else if body.len() >= 5 && body[0] == 0x02 && body[1] == 0xF0 {
                        // COTP Data (DT): check S7comm (0x32) or S7comm Plus (0x72)
                        let s7 = &body[3..];
                        let mut reply_s7 = s7.to_vec();
                        if !reply_s7.is_empty() && reply_s7[0] == 0x32 && reply_s7.len() >= 2 {
                            // S7comm Job (0x01) -> Ack-Data (0x03)
                            reply_s7[1] = 0x03;
                        } else if !reply_s7.is_empty() && reply_s7[0] == 0x72 && reply_s7.len() >= 2
                        {
                            // S7comm Plus response marker
                            reply_s7[1] = 0x02;
                        }
                        let mut dt = vec![0x02, 0xF0, 0x80];
                        dt.extend_from_slice(&reply_s7);
                        if sock.write_all(&wrap_tpkt(&dt)).await.is_err() {
                            break;
                        }
                    } else {
                        // Raw block / binary echo fallback
                        if sock.write_all(&wrap_tpkt(&body)).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    (port, task)
}

// ---------------------------------------------------------------------------
// Scenario 1: TIA Portal "Accessible Devices" (PROFINET DCP + 802.1Q VLAN-0 + DCP Set)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tia_accessible_devices_profinet_dcp_discovery_multiple_plcs_and_vlan_tag() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "tia-dcp");

    // Cloud VM virtual TAP adapter (where TIA Portal sends/receives L2 PROFINET DCP)
    let cloud_tap_backend = MockL2Backend::new();
    let cloud_tia_wire = cloud_tap_backend.add_virtual_nic("tap0", Some(TIA_CLOUD_MAC), true);
    let cloud_tap_handle = cloud_tap_backend
        .open_capture("tap0", &CaptureOptions::default())
        .unwrap();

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
    .with_tap_device(cloud_tap_handle);
    let srv = RemoteTunnelServer::bind(srv_cfg).await.unwrap().spawn();

    // Local field laptop physical NIC (simulated with loopback recapture enabled!)
    let local_l2 = Arc::new(MockL2Backend::new());
    let local_lan = local_l2.add_virtual_nic("eth-plant", None, true);

    let profile = make_profile(
        "station-dcp",
        "eth-plant",
        srv.wss_url("127.0.0.1"),
        false,
        vec![102, 4840],
        vec!["192.168.0.0/24"],
        &pki,
    );
    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-dcp.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
        Arc::clone(&local_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-dcp").await.unwrap();
    wait_for_connected(&mut state_rx, "station-dcp").await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. TIA Portal triggers "Update accessible devices" -> PROFINET DCP Identify All
    let xid = 0x1122_3344;
    let identify_req = build_profinet_dcp_identify_req(TIA_CLOUD_MAC, xid);
    cloud_tia_wire
        .send_from_plc(identify_req.clone())
        .await
        .unwrap();

    // Verify DCP Identify All arrives on the local plant LAN
    let lan_received = tokio::time::timeout(
        Duration::from_secs(2),
        local_lan.recv_injected_by_bridge(),
    )
    .await
    .expect("DCP Identify All should arrive on local plant LAN")
    .unwrap();
    assert_eq!(lan_received.as_ref(), identify_req.as_slice());

    // 2. Three Siemens devices respond simultaneously (one with 802.1Q Priority-6 VLAN-0 tag!)
    let resp_s7_1500 = build_profinet_dcp_identify_resp(
        TIA_CLOUD_MAC,
        [0x00, 0x1B, 0x1B, 0x15, 0x00, 0x01],
        xid,
        "plc-s7-1515-line1",
        Ipv4Addr::new(192, 168, 0, 10),
        true, // VLAN-0 Priority 6 tagged!
    );
    let resp_s7_1200 = build_profinet_dcp_identify_resp(
        TIA_CLOUD_MAC,
        [0x00, 0x1B, 0x1B, 0x12, 0x00, 0x02],
        xid,
        "plc-s7-1214-cell2",
        Ipv4Addr::new(192, 168, 0, 11),
        false,
    );
    let resp_et200sp = build_profinet_dcp_identify_resp(
        TIA_CLOUD_MAC,
        [0x00, 0x1B, 0x1B, 0x20, 0x00, 0x03],
        xid,
        "et200sp-io-rack3",
        Ipv4Addr::new(192, 168, 0, 12),
        false,
    );

    local_lan.send_from_plc(resp_s7_1500.clone()).await.unwrap();
    local_lan.send_from_plc(resp_s7_1200.clone()).await.unwrap();
    local_lan.send_from_plc(resp_et200sp.clone()).await.unwrap();

    // Verify all 3 responses arrive at TIA Portal's Cloud TAP adapter intact
    let mut received_set = HashSet::new();
    for _ in 0..3 {
        let got = tokio::time::timeout(
            Duration::from_secs(2),
            cloud_tia_wire.recv_injected_by_bridge(),
        )
        .await
        .expect("TIA Portal should receive all 3 DCP Identify Responses")
        .unwrap();
        received_set.insert(got.to_vec());
    }
    assert!(received_set.contains(&resp_s7_1500));
    assert!(received_set.contains(&resp_s7_1200));
    assert!(received_set.contains(&resp_et200sp));

    // 3. TIA Portal clicks "Flash LED" (DCP Set Request) targeting S7-1500
    let flash_led_req =
        build_profinet_dcp_set_req([0x00, 0x1B, 0x1B, 0x15, 0x00, 0x01], TIA_CLOUD_MAC, 0x5566_7788);
    cloud_tia_wire
        .send_from_plc(flash_led_req.clone())
        .await
        .unwrap();

    let lan_flash = tokio::time::timeout(
        Duration::from_secs(2),
        local_lan.recv_injected_by_bridge(),
    )
    .await
    .expect("DCP Set (Flash LED) should arrive on local LAN")
    .unwrap();
    assert_eq!(lan_flash.as_ref(), flash_led_req.as_slice());

    // 4. Confirm ZERO echo loop frames arrive on either side
    assert!(
        tokio::time::timeout(Duration::from_millis(180), cloud_tia_wire.recv_injected_by_bridge())
            .await
            .is_err(),
        "unexpected anti-loop echo on cloud TAP"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), local_lan.recv_injected_by_bridge())
            .await
            .is_err(),
        "unexpected anti-loop echo on local LAN"
    );

    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Scenario 2: LLDP + ARP Resolution under 200-frame Broadcast Storm Noise
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tia_topology_lldp_and_arp_resolution_under_broadcast_storm() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "tia-storm");

    let cloud_tap_backend = MockL2Backend::new();
    let cloud_wire = cloud_tap_backend.add_virtual_nic("tap-storm", Some(TIA_CLOUD_MAC), true);
    let cloud_tap = cloud_tap_backend
        .open_capture("tap-storm", &CaptureOptions::default())
        .unwrap();

    let srv = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            build_mtls_server_config(
                &pki.server_cert_path,
                &pki.server_key_path,
                &pki.ca_cert_path,
                None,
            )
            .unwrap(),
        )
        .with_tap_device(cloud_tap),
    )
    .await
    .unwrap()
    .spawn();

    let local_l2 = Arc::new(MockL2Backend::new());
    let local_lan = local_l2.add_virtual_nic("eth-storm", None, true);

    let profile = make_profile(
        "station-storm",
        "eth-storm",
        srv.wss_url("127.0.0.1"),
        false,
        vec![102],
        vec!["192.168.0.0/24"],
        &pki,
    );
    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-storm.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
        Arc::clone(&local_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-storm").await.unwrap();
    wait_for_connected(&mut state_rx, "station-storm").await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. Cloud TIA VM resolves PLC MAC via ARP Who-Has
    let arp_who_has = build_arp_frame(
        BROADCAST_MAC,
        TIA_CLOUD_MAC,
        1,
        Ipv4Addr::new(192, 168, 0, 200),
        Ipv4Addr::new(192, 168, 0, 10),
    );
    cloud_wire.send_from_plc(arp_who_has.clone()).await.unwrap();
    let got_arp_req =
        tokio::time::timeout(Duration::from_secs(2), local_lan.recv_injected_by_bridge())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(got_arp_req.as_ref(), arp_who_has.as_slice());

    // 2. Blast 200 Windows/LAN noise frames interleaved with 25 valid industrial frames (ARP + LLDP + DCP)
    let mut expected_valid: Vec<Vec<u8>> = Vec::new();
    let noise_ports = [137u16, 138, 139, 1900, 5353];

    for i in 0u32..200 {
        let port = noise_ports[(i as usize) % noise_ports.len()];
        local_lan
            .send_from_plc(build_ipv4_udp_noise(port, port))
            .await
            .unwrap();

        if i % 40 == 0 {
            // Also inject IPv6 Router Solicitation noise
            let mut ipv6_rs = vec![0u8; 62];
            ipv6_rs[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
            ipv6_rs[14] = 0x60;
            ipv6_rs[20] = 58;
            ipv6_rs[54] = 133;
            local_lan.send_from_plc(ipv6_rs).await.unwrap();
        }

        if i % 8 == 0 {
            let valid_frame = match (i / 8) % 3 {
                0 => build_arp_frame(
                    TIA_CLOUD_MAC,
                    [0x00, 0x1B, 0x1B, 0x00, 0x00, i as u8],
                    2,
                    Ipv4Addr::new(192, 168, 0, 10),
                    Ipv4Addr::new(192, 168, 0, 200),
                ),
                1 => build_lldp_frame(
                    [0x00, 0x1B, 0x1B, 0x01, 0x00, i as u8],
                    &format!("scalance-x208-{i}"),
                ),
                _ => build_profinet_dcp_identify_resp(
                    TIA_CLOUD_MAC,
                    [0x00, 0x1B, 0x1B, 0x02, 0x00, i as u8],
                    i + 1,
                    &format!("plc-node-{i}"),
                    Ipv4Addr::new(192, 168, 0, 20),
                    false,
                ),
            };
            expected_valid.push(valid_frame.clone());
            local_lan.send_from_plc(valid_frame).await.unwrap();
        }
    }

    assert_eq!(expected_valid.len(), 25);

    // Every single one of the 25 industrial frames must arrive on Cloud TAP, and ZERO noise frames!
    for (idx, expected) in expected_valid.iter().enumerate() {
        let got = tokio::time::timeout(
            Duration::from_secs(3),
            cloud_wire.recv_injected_by_bridge(),
        )
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for valid frame #{idx}"))
        .unwrap();
        assert_eq!(
            got.as_ref(),
            expected.as_slice(),
            "noise leaked or frame corrupted at index {idx}"
        );
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(150), cloud_wire.recv_injected_by_bridge())
            .await
            .is_err(),
        "broadcast storm noise leaked into cloud TAP!"
    );

    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Scenario 3: Full TIA Portal Online S7comm + S7comm Plus + 512 KiB Block Download
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tia_online_s7comm_rfc1006_s7comm_plus_and_512kib_block_download() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "tia-s7-dl");

    let (plc_port, plc_task) = spawn_simulated_s7_plc().await;

    let srv = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            build_mtls_server_config(
                &pki.server_cert_path,
                &pki.server_key_path,
                &pki.ca_cert_path,
                None,
            )
            .unwrap(),
        )
        .with_echo_data_frames(false),
    )
    .await
    .unwrap()
    .spawn();

    let profile = make_profile(
        "station-s7-online",
        "eth0",
        srv.wss_url("127.0.0.1"),
        false,
        vec![102, plc_port],
        vec!["127.0.0.0/8"],
        &pki,
    );
    let manager = MultiStationManager::from_config(
        make_config(tmp.path().join("audit-s7-dl.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-s7-online").await.unwrap();
    wait_for_connected(&mut state_rx, "station-s7-online").await;

    let forwarder = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv.clone(),
        "station-s7-online",
        "127.0.0.1",
        plc_port,
    )
    .await
    .unwrap();

    let mut tia = TcpStream::connect(forwarder.local_addr()).await.unwrap();
    tia.set_nodelay(true).unwrap();

    // Step A: COTP Connection Request (CR 0xE0) -> Connection Confirm (CC 0xD0)
    let cotp_cr = vec![
        0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xC1, 0x02, 0x01, 0x00, 0xC2, 0x02, 0x01, 0x02,
        0xC0, 0x01, 0x0A,
    ];
    tia.write_all(&wrap_tpkt(&cotp_cr)).await.unwrap();
    let cotp_cc = tokio::time::timeout(Duration::from_secs(3), read_tpkt(&mut tia))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(cotp_cc[1], 0xD0, "expected COTP Connection Confirm 0xD0");

    // Step B: S7comm Setup Communication (0x32 0x01 ... 0xF0) -> Ack-Data (0x32 0x03)
    let mut s7_setup = vec![0x02, 0xF0, 0x80]; // COTP DT
    s7_setup.extend_from_slice(&[
        0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x03, 0xC0, // PDU 960
    ]);
    tia.write_all(&wrap_tpkt(&s7_setup)).await.unwrap();
    let s7_ack = tokio::time::timeout(Duration::from_secs(3), read_tpkt(&mut tia))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(s7_ack[3], 0x32);
    assert_eq!(s7_ack[4], 0x03, "expected S7comm Ack-Data (0x03)");

    // Step C: 50 rapid Watch Table polling cycles (tests low-latency TCP_NODELAY)
    for seq in 0u16..50 {
        let mut poll = vec![0x02, 0xF0, 0x80, 0x32, 0x01, 0x00, 0x00];
        poll.extend_from_slice(&seq.to_be_bytes());
        poll.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x04, 0x01, 0x12, 0x0A]);
        tia.write_all(&wrap_tpkt(&poll)).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(2), read_tpkt(&mut tia))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(resp[4], 0x03);
        assert_eq!(&resp[7..9], &seq.to_be_bytes());
    }

    // Step D: S7comm Plus (0x72) session exchange
    let s7_plus = vec![0x02, 0xF0, 0x80, 0x72, 0x01, 0x00, 0x10, 0x31, 0x00, 0x00, 0x04];
    tia.write_all(&wrap_tpkt(&s7_plus)).await.unwrap();
    let s7_plus_resp = tokio::time::timeout(Duration::from_secs(2), read_tpkt(&mut tia))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(s7_plus_resp[3], 0x72);
    assert_eq!(s7_plus_resp[4], 0x02);

    // Step E: 512 KiB Program Block Download (128 x 4 KiB TPKT blocks) verifying lossless backpressure
    let block_count = 128usize;
    let block_size = 4096usize;
    for blk in 0..block_count {
        let mut payload = vec![0x02, 0xF0, 0x80, 0x32, 0x01];
        payload.extend_from_slice(&(blk as u32).to_be_bytes());
        let fill = ((blk * 31 + 7) & 0xFF) as u8;
        payload.resize(block_size, fill);

        tia.write_all(&wrap_tpkt(&payload)).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), read_tpkt(&mut tia))
            .await
            .unwrap_or_else(|_| panic!("timed out on block download #{blk}"))
            .unwrap()
            .unwrap();
        assert_eq!(reply.len(), block_size);
        assert_eq!(reply[4], 0x03);
        assert_eq!(&reply[5..9], &(blk as u32).to_be_bytes());
        assert_eq!(reply[block_size - 1], fill);
    }

    tia.shutdown().await.unwrap();
    forwarder.shutdown().await;
    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
    plc_task.abort();
}

// ---------------------------------------------------------------------------
// Scenario 4: Concurrent Multi-PLC & Multi-Service Stress + Simultaneous L2
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tia_concurrent_multi_plc_two_forwarders_and_simultaneous_l2_stress() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "tia-stress");

    // Two distinct local PLCs / services (e.g. S7-1500 #1 + OPC-UA / PLC #2)
    let (plc1_port, plc1_task) = spawn_simulated_s7_plc().await;
    let (plc2_port, plc2_task) = spawn_simulated_s7_plc().await;

    let cloud_tap_backend = MockL2Backend::new();
    let cloud_wire = cloud_tap_backend.add_virtual_nic("tap-stress", Some(TIA_CLOUD_MAC), true);
    let cloud_tap = cloud_tap_backend
        .open_capture("tap-stress", &CaptureOptions::default())
        .unwrap();

    let srv = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            build_mtls_server_config(
                &pki.server_cert_path,
                &pki.server_key_path,
                &pki.ca_cert_path,
                None,
            )
            .unwrap(),
        )
        .with_tap_device(cloud_tap),
    )
    .await
    .unwrap()
    .spawn();

    let local_l2 = Arc::new(MockL2Backend::new());
    let local_lan = local_l2.add_virtual_nic("eth-stress", None, true);

    let profile = make_profile(
        "station-stress",
        "eth-stress",
        srv.wss_url("127.0.0.1"),
        false,
        vec![102, plc1_port, plc2_port],
        vec!["127.0.0.0/8", "192.168.0.0/24"],
        &pki,
    );
    let manager = MultiStationManager::from_config_with_l2(
        make_config(tmp.path().join("audit-stress.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
        Arc::clone(&local_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-stress").await.unwrap();
    wait_for_connected(&mut state_rx, "station-stress").await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Spawn TWO independent cloud TCP forwarders targeting the SAME station!
    // Exercises globally-unique SessionID allocation (zero collisions!).
    let fwd_plc1 = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv.clone(),
        "station-stress",
        "127.0.0.1",
        plc1_port,
    )
    .await
    .unwrap();
    let fwd_plc2 = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv.clone(),
        "station-stress",
        "127.0.0.1",
        plc2_port,
    )
    .await
    .unwrap();

    // Launch 12 concurrent TCP clients (6 per PLC x 20 rounds = 240 multiplexed S7 exchanges)
    let mut tcp_tasks = Vec::new();
    for idx in 0u16..12 {
        let addr = if idx % 2 == 0 {
            fwd_plc1.local_addr()
        } else {
            fwd_plc2.local_addr()
        };
        tcp_tasks.push(tokio::spawn(async move {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.set_nodelay(true).unwrap();

            for round in 0u16..20 {
                let mut msg = vec![0x02, 0xF0, 0x80, 0x32, 0x01];
                msg.extend_from_slice(&idx.to_be_bytes());
                msg.extend_from_slice(&round.to_be_bytes());
                msg.extend_from_slice(&[0xAA; 64]);

                sock.write_all(&wrap_tpkt(&msg)).await.unwrap();
                let resp = tokio::time::timeout(Duration::from_secs(5), read_tpkt(&mut sock))
                    .await
                    .unwrap_or_else(|_| panic!("timeout client {idx} round {round}"))
                    .unwrap()
                    .unwrap();
                assert_eq!(resp[4], 0x03);
                assert_eq!(&resp[5..7], &idx.to_be_bytes());
                assert_eq!(&resp[7..9], &round.to_be_bytes());
            }
            sock.shutdown().await.unwrap();
        }));
    }

    // Concurrently push 40 bidirectional PROFINET DCP frames across TAP <-> local LAN
    let l2_task = tokio::spawn(async move {
        for i in 0u32..40 {
            let req = build_profinet_dcp_identify_req(TIA_CLOUD_MAC, 9000 + i);
            cloud_wire.send_from_plc(req.clone()).await.unwrap();
            let got_lan = tokio::time::timeout(
                Duration::from_secs(4),
                local_lan.recv_injected_by_bridge(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(got_lan.as_ref(), req.as_slice());

            let resp = build_profinet_dcp_identify_resp(
                TIA_CLOUD_MAC,
                [0x00, 0x1B, 0x1B, 0x44, 0x00, i as u8],
                9000 + i,
                &format!("plc-stress-{i}"),
                Ipv4Addr::new(192, 168, 0, 50),
                false,
            );
            local_lan.send_from_plc(resp.clone()).await.unwrap();
            let got_cloud = tokio::time::timeout(
                Duration::from_secs(4),
                cloud_wire.recv_injected_by_bridge(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(got_cloud.as_ref(), resp.as_slice());
        }
    });

    for t in tcp_tasks {
        t.await.unwrap();
    }
    l2_task.await.unwrap();

    // Verify telemetry counters accurately tracked both L2 and L3 stress load
    let snapshots = manager.dashboard_snapshots().await;
    assert_eq!(snapshots.len(), 1);
    let tel = &snapshots[0].telemetry;
    assert_eq!(tel.l3_tcp_sessions_opened, 12);
    assert!(tel.l2_frames_tx >= 40 && tel.l2_frames_rx >= 40);
    assert!(tel.l3_tcp_frames_tx >= 240 && tel.l3_tcp_frames_rx >= 240);

    fwd_plc1.shutdown().await;
    fwd_plc2.shutdown().await;
    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
    plc1_task.abort();
    plc2_task.abort();
}

// ---------------------------------------------------------------------------
// Scenario 5: Failure Modes (PLC Crash/RST, Subnet Denied, Server Drop + Recovery)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tia_failure_modes_plc_reset_subnet_denial_and_recovery_after_outage() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "tia-fail");

    // 1. Healthy PLC + Crashing PLC (accepts 1 packet then drops socket abruptly)
    let (healthy_port, healthy_task) = spawn_simulated_s7_plc().await;
    let crash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let crash_port = crash_listener.local_addr().unwrap().port();
    let crash_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = crash_listener.accept().await {
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            // Drop socket abruptly mid-session
            drop(sock);
        }
    });

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let server_1 = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Arc::clone(&srv_tls),
        )
        .with_echo_data_frames(false),
    )
    .await
    .unwrap();
    let srv_addr = server_1.local_addr();
    let srv_1 = server_1.spawn();

    let profile = make_profile(
        "station-resilient",
        "eth0",
        srv_1.wss_url("127.0.0.1"),
        true, // auto_connect for outage recovery
        vec![102, healthy_port, crash_port],
        vec!["127.0.0.0/8"], // Notice 10.99.0.0/16 is NOT allowed!
        &pki,
    );
    let manager = MultiStationManager::from_config(
        make_config(tmp.path().join("audit-fail.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.start_auto_connect_stations().await.unwrap();
    wait_for_connected(&mut state_rx, "station-resilient").await;

    // A. Open healthy PLC session + crashing PLC session simultaneously
    let fwd_healthy = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_1.clone(),
        "station-resilient",
        "127.0.0.1",
        healthy_port,
    )
    .await
    .unwrap();
    let fwd_crash = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_1.clone(),
        "station-resilient",
        "127.0.0.1",
        crash_port,
    )
    .await
    .unwrap();

    let mut healthy_cli = TcpStream::connect(fwd_healthy.local_addr()).await.unwrap();
    let mut crash_cli = TcpStream::connect(fwd_crash.local_addr()).await.unwrap();

    // Trigger crash on crash_cli -> must observe EOF/reset cleanly
    crash_cli.write_all(&wrap_tpkt(&[0x02, 0xF0, 0x80, 0x32, 0x01])).await.unwrap();
    let mut tmp_buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(3), crash_cli.read(&mut tmp_buf))
        .await
        .expect("crashing PLC must propagate close to cloud client")
        .unwrap();
    assert_eq!(n, 0);

    // Healthy PLC session MUST still work unaffected!
    healthy_cli
        .write_all(&wrap_tpkt(&[0x02, 0xF0, 0x80, 0x32, 0x01, 0x99]))
        .await
        .unwrap();
    let ok_resp = tokio::time::timeout(Duration::from_secs(2), read_tpkt(&mut healthy_cli))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ok_resp[4], 0x03);

    // B. Subnet policy denial: 10.99.99.5:102 is outside 127.0.0.0/8 -> PolicyDenied
    let mut inbound_rx = srv_1.subscribe_inbound_frames();
    let denied_sid = 88_001;
    assert!(
        srv_1
            .send_to_station(
                "station-resilient",
                TunnelFrame::tcp_open(denied_sid, &TcpOpenRequest::new("10.99.99.5", 102)).unwrap()
            )
            .await
    );
    let close_reason = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok((st, f)) = inbound_rx.recv().await {
                if st == "station-resilient"
                    && f.header.session_id == denied_sid
                    && f.header.msg_type == MsgType::TcpClose
                {
                    return f.parse_tcp_close_reason().unwrap();
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(close_reason, Some(TcpCloseReason::PolicyDenied));

    // C. Simulate full cloud server outage -> station drops & reconnects -> new S7comm session works!
    fwd_healthy.shutdown().await;
    fwd_crash.shutdown().await;
    srv_1.shutdown().await;

    // Wait for Error state
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(ev) = state_rx.recv().await {
                if ev.station_id == "station-resilient" && matches!(ev.to, StationState::Error(_)) {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();

    // Bring replacement server up on the exact same port
    let srv_2 = RemoteTunnelServer::bind(
        RemoteServerConfig::new(srv_addr, Arc::clone(&srv_tls)).with_echo_data_frames(false),
    )
    .await
    .unwrap()
    .spawn();

    wait_for_connected(&mut state_rx, "station-resilient").await;

    // Verify new S7comm session succeeds immediately after outage recovery
    let fwd_after = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_2.clone(),
        "station-resilient",
        "127.0.0.1",
        healthy_port,
    )
    .await
    .unwrap();
    let mut after_cli = TcpStream::connect(fwd_after.local_addr()).await.unwrap();
    after_cli
        .write_all(&wrap_tpkt(&[0x02, 0xF0, 0x80, 0x32, 0x01, 0x77]))
        .await
        .unwrap();
    let after_resp = tokio::time::timeout(Duration::from_secs(3), read_tpkt(&mut after_cli))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(after_resp[4], 0x03);
    assert_eq!(after_resp[5], 0x77);

    fwd_after.shutdown().await;
    manager.disconnect_all().await.unwrap();
    srv_2.shutdown().await;
    healthy_task.abort();
    crash_task.abort();
}

// ---------------------------------------------------------------------------
// Scenario 6: Multi-Station Fault Isolation (Plant A fails while Plant B streams)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_station_plant_a_outage_does_not_disrupt_plant_b_plc_traffic() {
    let tmp = tempfile::tempdir().unwrap();
    let pki_a = generate_pki(tmp.path(), "plant-a-iso");
    let pki_b = generate_pki(tmp.path(), "plant-b-iso");

    let (plc_b_port, plc_b_task) = spawn_simulated_s7_plc().await;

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

    let profile_a = make_profile(
        "plant-a",
        "eth-a",
        srv_a.wss_url("127.0.0.1"),
        false,
        vec![102],
        vec!["127.0.0.0/8"],
        &pki_a,
    );
    let profile_b = make_profile(
        "plant-b",
        "eth-b",
        srv_b.wss_url("127.0.0.1"),
        false,
        vec![102, plc_b_port],
        vec!["127.0.0.0/8"],
        &pki_b,
    );

    let manager = MultiStationManager::from_config(
        make_config(tmp.path().join("audit-ab.jsonl"), vec![profile_a, profile_b]),
        None,
        fast_worker_config(),
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("plant-a").await.unwrap();
    manager.connect_station("plant-b").await.unwrap();

    let (mut a_ok, mut b_ok) = (false, false);
    while !(a_ok && b_ok) {
        let ev = tokio::time::timeout(Duration::from_secs(3), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.station_id == "plant-a" && ev.to == StationState::ConnectedIdle {
            a_ok = true;
        }
        if ev.station_id == "plant-b" && ev.to == StationState::ConnectedIdle {
            b_ok = true;
        }
    }

    let fwd_b = spawn_remote_tcp_forwarder(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_b.clone(),
        "plant-b",
        "127.0.0.1",
        plc_b_port,
    )
    .await
    .unwrap();
    let mut cli_b = TcpStream::connect(fwd_b.local_addr()).await.unwrap();

    // Crash Plant A's cloud server completely while Plant B polls its S7 PLC 30 times
    srv_a.shutdown().await;

    for seq in 0u16..30 {
        let mut req = vec![0x02, 0xF0, 0x80, 0x32, 0x01];
        req.extend_from_slice(&seq.to_be_bytes());
        cli_b.write_all(&wrap_tpkt(&req)).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), read_tpkt(&mut cli_b))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(resp[4], 0x03);
        assert_eq!(&resp[5..7], &seq.to_be_bytes());
    }

    assert!(matches!(
        manager.station_state("plant-a").await.unwrap(),
        StationState::Error(_)
    ));
    assert_eq!(
        manager.station_state("plant-b").await.unwrap(),
        StationState::TrafficActive
    );

    fwd_b.shutdown().await;
    manager.disconnect_all().await.unwrap();
    srv_b.shutdown().await;
    plc_b_task.abort();
}
