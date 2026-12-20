//! End-to-end loopback mTLS integration tests for Phase 2.
//!
//! Generates ephemeral self-signed PKI hierarchies (CA + server + valid client +
//! unauthorized client + hostname-mismatched server) on the fly and exercises real
//! TLS 1.3 mTLS WebSocket connections on `127.0.0.1` ephemeral ports.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_local::{MtlsWssConnector, MultiStationManager, TransportError, WorkerConfig};
use agent_remote::{RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::traits::{StationManager, TunnelConnector};
use plc_bridge_core::{
    build_mtls_server_config, EtherTypeHex, GlobalSettings, IsolatedTlsProvider,
    LocalNetworkConfig, LogLevel, ProxyConfig, ReconnectPolicy, StationAuth, StationProfile,
    StationState, StationStateEvent, StationsConfig, TlsError, STATIONS_CONFIG_VERSION,
};
use plc_bridge_proto::{MsgType, TunnelFrame};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use tokio::sync::broadcast;

struct GeneratedPki {
    ca_cert_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
    ca_cert: Certificate,
    ca_key: KeyPair,
}

fn generate_pki_bundle(dir: &Path, prefix: &str, server_san: &str) -> GeneratedPki {
    std::fs::create_dir_all(dir).unwrap();

    // 1. Root CA
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("PLC Bridge Test CA {prefix}"));
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // 2. Server certificate signed by this CA
    let mut srv_params = CertificateParams::new(vec![server_san.to_string()]).unwrap();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, server_san);
    srv_params.distinguished_name = srv_dn;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // 3. Authorized client certificate signed by this CA
    let mut cli_params = CertificateParams::new(vec![format!("client-{prefix}")]).unwrap();
    let mut cli_dn = DistinguishedName::new();
    cli_dn.push(DnType::CommonName, format!("client-{prefix}"));
    cli_params.distinguished_name = cli_dn;
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let ca_cert_path = dir.join(format!("{prefix}-ca.crt"));
    let server_cert_path = dir.join(format!("{prefix}-server.crt"));
    let server_key_path = dir.join(format!("{prefix}-server.key"));
    let client_cert_path = dir.join(format!("{prefix}-client.crt"));
    let client_key_path = dir.join(format!("{prefix}-client.key"));

    std::fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
    std::fs::write(&server_cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();
    std::fs::write(&client_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&client_key_path, cli_key.serialize_pem()).unwrap();

    GeneratedPki {
        ca_cert_path,
        server_cert_path,
        server_key_path,
        client_cert_path,
        client_key_path,
        ca_cert,
        ca_key,
    }
}

fn build_station_profile(
    id: &str,
    name: &str,
    remote_url: String,
    auto_connect: bool,
    auth: StationAuth,
) -> StationProfile {
    StationProfile {
        id: id.to_string(),
        name: name.to_string(),
        group: Some("LoopbackTest".to_string()),
        enabled: true,
        auto_connect,
        remote_url,
        auth,
        local_network: LocalNetworkConfig {
            nic_name: "eth0".to_string(),
            allowed_ethertypes: vec![
                EtherTypeHex::new(0x8892),
                EtherTypeHex::new(0x88CC),
                EtherTypeHex::new(0x0806),
                EtherTypeHex::new(0x0800),
            ],
            allowed_tcp_ports: vec![102, 4840],
            allowed_subnets: vec!["192.168.0.0/24".parse().unwrap()],
        },
        proxy: ProxyConfig::default(),
    }
}

fn build_stations_config(audit_path: PathBuf, stations: Vec<StationProfile>) -> StationsConfig {
    StationsConfig {
        version: STATIONS_CONFIG_VERSION.to_string(),
        global_settings: GlobalSettings {
            ipc_socket: "/tmp/plc-bridge-test.sock".to_string(),
            log_level: LogLevel::Debug,
            audit_log_path: audit_path,
        },
        stations,
    }
}

fn fast_worker_config() -> WorkerConfig {
    WorkerConfig {
        keep_alive_interval: Duration::from_millis(60),
        session_timeout: Duration::from_millis(600),
        handshake_timeout: Duration::from_secs(3),
        reconnect_policy: ReconnectPolicy::new(
            Duration::from_millis(50),
            Duration::from_millis(250),
            0.2,
        ),
        agent_version: "0.1.0-test".to_string(),
        ..WorkerConfig::default()
    }
}

async fn wait_for_event<F>(
    rx: &mut broadcast::Receiver<StationStateEvent>,
    timeout: Duration,
    mut predicate: F,
) -> StationStateEvent
where
    F: FnMut(&StationStateEvent) -> bool,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Ok(ev) if predicate(&ev) => return ev,
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(err) => panic!("state event channel closed unexpectedly: {err}"),
            }
        }
    })
    .await
    .expect("timed out waiting for expected station state event")
}

#[tokio::test]
async fn successful_mtls_connection_binary_frame_exchange_and_heartbeat() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki_bundle(tmp.path(), "plant-a", "127.0.0.1");

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = RemoteTunnelServer::bind(RemoteServerConfig::new(bind_addr, srv_tls))
        .await
        .unwrap();
    let srv_handle = server.spawn();

    let audit_path = tmp.path().join("audit.jsonl");
    let profile = build_station_profile(
        "station-plant-a",
        "Siemens Cloud - Plant A",
        srv_handle.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: pki.client_cert_path.clone(),
            client_key_path: pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
    );
    let manager = MultiStationManager::from_config(
        build_stations_config(audit_path.clone(), vec![profile]),
        None,
        fast_worker_config(),
    );

    let mut events = manager.subscribe_state_events();
    manager.connect_station("station-plant-a").await.unwrap();

    // Verify Connecting -> ConnectedIdle transition
    wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-plant-a" && ev.to == StationState::ConnectedIdle
    })
    .await;

    let session_id = manager.station_session_id("station-plant-a").await.unwrap();
    assert!(session_id > 0, "remote server must assign a non-zero session_id");

    // Verify binary framing roundtrip (PROFINET DCP L2_FRAME with 12-byte BE header)
    let mut inbound = manager.subscribe_inbound("station-plant-a").await.unwrap();
    let profinet_payload = vec![
        0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00, // DST MAC
        0x00, 0x1B, 0x1B, 0x11, 0x22, 0x33, // SRC MAC
        0x88, 0x92, // EtherType PROFINET
        0xFE, 0xFE, 0x05, 0x01, 0xAA, 0xBB,
    ];
    let frame = TunnelFrame::l2_frame(session_id, profinet_payload.clone()).unwrap();
    manager.send_frame("station-plant-a", frame).await.unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
        .await
        .expect("timed out waiting for echoed binary L2_FRAME")
        .unwrap();
    assert_eq!(echoed.header.msg_type, MsgType::L2Frame);
    assert_eq!(echoed.header.session_id, session_id);
    assert_eq!(echoed.payload.as_ref(), profinet_payload.as_slice());

    // State must have transitioned to TrafficActive after data-plane exchange
    assert_eq!(
        manager.station_state("station-plant-a").await.unwrap(),
        StationState::TrafficActive
    );

    // Allow multiple KEEP_ALIVE heartbeat cycles to complete cleanly
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(
        srv_handle.total_keep_alives() >= 2,
        "expected >= 2 KEEP_ALIVE heartbeats, got {}",
        srv_handle.total_keep_alives()
    );
    assert_eq!(srv_handle.total_data_frames(), 1);

    // Clean disconnect
    manager.disconnect_station("station-plant-a").await.unwrap();
    assert_eq!(
        manager.station_state("station-plant-a").await.unwrap(),
        StationState::Disconnected
    );

    // Verify JSONL audit log recorded both CONNECTED and DISCONNECTED
    let audit_content = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<serde_json::Value> = audit_content
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.iter().any(|l| l["event"] == "CONNECTED" && l["station_id"] == "station-plant-a"));
    assert!(lines.iter().any(|l| l["event"] == "DISCONNECTED" && l["station_id"] == "station-plant-a"));

    srv_handle.shutdown().await;
}

#[tokio::test]
async fn rejects_unauthorized_client_cert_and_hostname_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let trusted_pki = generate_pki_bundle(tmp.path(), "trusted", "127.0.0.1");
    let rogue_pki = generate_pki_bundle(tmp.path(), "rogue", "127.0.0.1");

    // 1. Server trusting ONLY `trusted_pki` CA
    let srv_tls = build_mtls_server_config(
        &trusted_pki.server_cert_path,
        &trusted_pki.server_key_path,
        &trusted_pki.ca_cert_path,
        None,
    )
    .unwrap();
    let server = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    ))
    .await
    .unwrap();
    let srv_handle = server.spawn();

    // Client trusts `trusted_pki.ca`, but presents a client cert signed by `rogue_pki` CA.
    let rogue_profile = build_station_profile(
        "station-rogue",
        "Unauthorized Client",
        srv_handle.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: rogue_pki.client_cert_path.clone(),
            client_key_path: rogue_pki.client_key_path.clone(),
            ca_cert_path: trusted_pki.ca_cert_path.clone(),
        },
    );

    let connector = MtlsWssConnector::new(IsolatedTlsProvider::new());
    let connect_err = connector
        .connect(&rogue_profile)
        .await
        .err()
        .expect("unauthorized client cert MUST be rejected by mTLS server");
    assert!(
        matches!(
            connect_err,
            TransportError::Tls(TlsError::CaMismatch { .. })
                | TransportError::Tls(TlsError::HandshakeFailed(_))
        ),
        "expected TLS CA rejection error, got: {connect_err:?}"
    );

    // Wait briefly for server task to record rejected handshake
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        srv_handle.rejected_tls_handshakes() >= 1,
        "server should count rejected unauthorized client TLS handshake"
    );
    assert!(srv_handle.connected_stations().await.is_empty());
    srv_handle.shutdown().await;

    // 2. Hostname mismatch: server certificate issued for `vm-other.example.com`, accessed via `127.0.0.1`
    let wrong_host_pki = generate_pki_bundle(tmp.path(), "wronghost", "vm-other.example.com");
    let wrong_host_srv_tls = build_mtls_server_config(
        &wrong_host_pki.server_cert_path,
        &wrong_host_pki.server_key_path,
        &wrong_host_pki.ca_cert_path,
        None,
    )
    .unwrap();
    let wrong_host_srv = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        wrong_host_srv_tls,
    ))
    .await
    .unwrap();
    let wrong_host_handle = wrong_host_srv.spawn();

    let mismatch_profile = build_station_profile(
        "station-mismatch",
        "Hostname Mismatch Station",
        wrong_host_handle.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: wrong_host_pki.client_cert_path.clone(),
            client_key_path: wrong_host_pki.client_key_path.clone(),
            ca_cert_path: wrong_host_pki.ca_cert_path.clone(),
        },
    );

    let host_err = connector
        .connect(&mismatch_profile)
        .await
        .err()
        .expect("hostname mismatch MUST be rejected");
    assert!(
        matches!(host_err, TransportError::Tls(TlsError::HostnameMismatch { .. })),
        "expected HostnameMismatch, got: {host_err:?}"
    );

    wrong_host_handle.shutdown().await;
}

#[tokio::test]
async fn two_stations_connect_simultaneously_with_isolated_cas_and_no_interference() {
    let tmp = tempfile::tempdir().unwrap();
    let pki_a = generate_pki_bundle(tmp.path(), "iso-a", "127.0.0.1");
    let pki_b = generate_pki_bundle(tmp.path(), "iso-b", "127.0.0.1");

    // Server A trusts ONLY CA-A; Server B trusts ONLY CA-B.
    let srv_a = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        build_mtls_server_config(
            &pki_a.server_cert_path,
            &pki_a.server_key_path,
            &pki_a.ca_cert_path,
            None,
        )
        .unwrap(),
    ))
    .await
    .unwrap()
    .spawn();

    let srv_b = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        build_mtls_server_config(
            &pki_b.server_cert_path,
            &pki_b.server_key_path,
            &pki_b.ca_cert_path,
            None,
        )
        .unwrap(),
    ))
    .await
    .unwrap()
    .spawn();

    let profile_a = build_station_profile(
        "station-a",
        "Plant A",
        srv_a.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: pki_a.client_cert_path.clone(),
            client_key_path: pki_a.client_key_path.clone(),
            ca_cert_path: pki_a.ca_cert_path.clone(),
        },
    );
    let profile_b = build_station_profile(
        "station-b",
        "Plant B",
        srv_b.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: pki_b.client_cert_path.clone(),
            client_key_path: pki_b.client_key_path.clone(),
            ca_cert_path: pki_b.ca_cert_path.clone(),
        },
    );

    // Also add a cross-wired profile trying to use Station A's client cert against Server B
    // to prove credentials never leak across station configs.
    let cross_profile = build_station_profile(
        "station-cross-leak-check",
        "Cross Leak Check",
        srv_b.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: pki_a.client_cert_path.clone(),
            client_key_path: pki_a.client_key_path.clone(),
            ca_cert_path: pki_b.ca_cert_path.clone(),
        },
    );

    let manager = MultiStationManager::from_config(
        build_stations_config(
            tmp.path().join("audit-multi.jsonl"),
            vec![profile_a, profile_b, cross_profile],
        ),
        None,
        fast_worker_config(),
    );

    let mut events = manager.subscribe_state_events();
    manager.connect_station("station-a").await.unwrap();
    manager.connect_station("station-b").await.unwrap();

    // Wait for BOTH stations to reach ConnectedIdle simultaneously
    let mut a_ready = false;
    let mut b_ready = false;
    while !(a_ready && b_ready) {
        let ev = wait_for_event(&mut events, Duration::from_secs(3), |ev| {
            ev.to == StationState::ConnectedIdle
        })
        .await;
        if ev.station_id == "station-a" {
            a_ready = true;
        }
        if ev.station_id == "station-b" {
            b_ready = true;
        }
    }

    // Verify Server A only sees station-a and Server B only sees station-b
    let clients_a = srv_a.connected_stations().await;
    let clients_b = srv_b.connected_stations().await;
    assert_eq!(clients_a.len(), 1);
    assert_eq!(clients_a[0].station_id, "station-a");
    assert_eq!(clients_b.len(), 1);
    assert_eq!(clients_b[0].station_id, "station-b");

    // Exchange distinct L2 frames concurrently on both stations and verify strict isolation
    let mut rx_a = manager.subscribe_inbound("station-a").await.unwrap();
    let mut rx_b = manager.subscribe_inbound("station-b").await.unwrap();

    let payload_a = vec![0xAA; 20];
    let payload_b = vec![0xBB; 20];
    let sid_a = manager.station_session_id("station-a").await.unwrap();
    let sid_b = manager.station_session_id("station-b").await.unwrap();

    manager
        .send_frame("station-a", TunnelFrame::l2_frame(sid_a, payload_a.clone()).unwrap())
        .await
        .unwrap();
    manager
        .send_frame("station-b", TunnelFrame::l2_frame(sid_b, payload_b.clone()).unwrap())
        .await
        .unwrap();

    let got_a = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    let got_b = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_a.payload.as_ref(), payload_a.as_slice());
    assert_eq!(got_b.payload.as_ref(), payload_b.as_slice());

    // Confirm cross-CA station fails cleanly without affecting Station A or Station B
    manager
        .connect_station("station-cross-leak-check")
        .await
        .unwrap();
    wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-cross-leak-check" && matches!(ev.to, StationState::Error(_))
    })
    .await;

    // Disconnecting Station A must leave Station B active
    manager.disconnect_station("station-a").await.unwrap();
    assert_eq!(
        manager.station_state("station-a").await.unwrap(),
        StationState::Disconnected
    );
    assert_eq!(
        manager.station_state("station-b").await.unwrap(),
        StationState::TrafficActive
    );

    // Kill Switch disconnects everything cleanly
    manager.disconnect_all().await.unwrap();
    let statuses = manager.list_stations().await.unwrap();
    assert!(statuses.iter().all(|s| s.state == StationState::Disconnected));

    srv_a.shutdown().await;
    srv_b.shutdown().await;
}

#[tokio::test]
async fn automatic_reconnect_after_server_drop_and_clean_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki_bundle(tmp.path(), "reconnect", "127.0.0.1");

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();

    let server_1 = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&srv_tls),
    ))
    .await
    .unwrap();
    let server_addr = server_1.local_addr();
    let srv_handle_1 = server_1.spawn();

    let profile = build_station_profile(
        "station-auto",
        "Auto Reconnect Plant",
        srv_handle_1.wss_url("127.0.0.1"),
        true, // auto_connect enabled -> exponential backoff + jitter
        StationAuth {
            client_cert_path: pki.client_cert_path.clone(),
            client_key_path: pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
    );

    let manager = MultiStationManager::from_config(
        build_stations_config(tmp.path().join("audit-reconnect.jsonl"), vec![profile]),
        None,
        fast_worker_config(),
    );

    let mut events = manager.subscribe_state_events();
    manager.start_auto_connect_stations().await.unwrap();

    // 1. Initial connection succeeds
    wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-auto" && ev.to == StationState::ConnectedIdle
    })
    .await;

    // 2. Simulate server crash/drop
    srv_handle_1.shutdown().await;

    // Worker transitions ConnectedIdle -> Error(...)
    wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-auto" && matches!(ev.to, StationState::Error(_))
    })
    .await;

    // 3. Bring a replacement server back up on the exact same port
    let server_2 =
        RemoteTunnelServer::bind(RemoteServerConfig::new(server_addr, Arc::clone(&srv_tls)))
            .await
            .unwrap();
    let srv_handle_2 = server_2.spawn();

    // Worker automatically retries (Error -> Connecting -> ConnectedIdle)
    wait_for_event(&mut events, Duration::from_secs(5), |ev| {
        ev.station_id == "station-auto" && ev.to == StationState::ConnectedIdle
    })
    .await;

    assert_eq!(srv_handle_2.connected_stations().await.len(), 1);

    // 4. Clean cancellation aborts active session and prevents further reconnects
    manager.disconnect_station("station-auto").await.unwrap();
    assert_eq!(
        manager.station_state("station-auto").await.unwrap(),
        StationState::Disconnected
    );

    // Wait briefly to confirm no stray reconnect occurs after cancellation
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        manager.station_state("station-auto").await.unwrap(),
        StationState::Disconnected
    );
    assert!(srv_handle_2.connected_stations().await.is_empty());

    srv_handle_2.shutdown().await;
}

#[tokio::test]
async fn detects_session_timeout_when_remote_stops_answering_heartbeats() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki_bundle(tmp.path(), "timeout", "127.0.0.1");

    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let mut srv_cfg = RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    );
    // Simulate a blackholed remote that accepts handshake but never replies to KEEP_ALIVE.
    srv_cfg.respond_to_keep_alive = false;

    let srv_handle = RemoteTunnelServer::bind(srv_cfg).await.unwrap().spawn();

    let profile = build_station_profile(
        "station-timeout",
        "Silent Remote",
        srv_handle.wss_url("127.0.0.1"),
        false,
        StationAuth {
            client_cert_path: pki.client_cert_path.clone(),
            client_key_path: pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
    );

    let mut worker_cfg = fast_worker_config();
    worker_cfg.keep_alive_interval = Duration::from_millis(40);
    worker_cfg.session_timeout = Duration::from_millis(150);

    let manager = MultiStationManager::from_config(
        build_stations_config(tmp.path().join("audit-timeout.jsonl"), vec![profile]),
        None,
        worker_cfg,
    );

    let mut events = manager.subscribe_state_events();
    manager.connect_station("station-timeout").await.unwrap();

    wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-timeout" && ev.to == StationState::ConnectedIdle
    })
    .await;

    let err_event = wait_for_event(&mut events, Duration::from_secs(3), |ev| {
        ev.station_id == "station-timeout" && matches!(ev.to, StationState::Error(_))
    })
    .await;

    match err_event.to {
        StationState::Error(reason) => {
            assert!(
                reason.contains("timed out"),
                "expected timeout reason, got: {reason}"
            );
        }
        other => panic!("expected Error state, got {other:?}"),
    }

    // Keep unused helper fields read cleanly
    let _ = (&pki.ca_cert, &pki.ca_key);
    srv_handle.shutdown().await;
}
