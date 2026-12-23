//! Dedicated integration test verifying production `init_debug_logging` writes
//! structured connection traces from BOTH `agent-remote` (server) and `agent-local`
//! (client) to a debug log file on disk while redacting PEM private keys.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_local::{MultiStationManager, WorkerConfig};
use agent_remote::{RemoteServerConfig, RemoteTunnelServer};
use plc_bridge_core::traits::StationManager;
use plc_bridge_core::{
    build_mtls_server_config, init_debug_logging, DebugLogConfig, EtherTypeHex, GlobalSettings,
    L2CaptureBackend, LocalNetworkConfig, LogLevel, MockL2Backend, ProxyConfig, ReconnectPolicy,
    StationAuth, StationProfile, StationState, StationsConfig, ETHERTYPE_ARP, ETHERTYPE_IPV4,
    ETHERTYPE_LLDP, ETHERTYPE_PROFINET, STATIONS_CONFIG_VERSION,
};
use plc_bridge_proto::{TcpOpenRequest, TunnelFrame};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::net::TcpListener;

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
    ca_dn.push(DnType::CommonName, format!("DebugLog CA {prefix}"));
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec![format!("client-{prefix}")]).unwrap();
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

#[tokio::test]
async fn production_debug_logger_captures_both_server_and_client_traces_and_redacts_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = generate_pki(tmp.path(), "ok");
    let rogue_pki = generate_pki(tmp.path(), "rogue");

    let debug_log_path = tmp.path().join("dual-debug.log");
    let log_cfg = DebugLogConfig::new("dual-debug-test", LogLevel::Trace)
        .with_log_file(&debug_log_path)
        .with_stderr(false);
    init_debug_logging(&log_cfg).unwrap();

    // Test private key redaction with a real PEM private key
    let raw_key = std::fs::read_to_string(&pki.client_key_path).unwrap();
    tracing::error!(key_dump = %raw_key, "accidental key exposure test");

    // Start local TCP listener simulating a PLC
    let plc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plc_port = plc_listener.local_addr().unwrap().port();
    let plc_task = tokio::spawn(async move {
        let _ = plc_listener.accept().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    // Start real mTLS remote server
    let srv_tls = build_mtls_server_config(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_cert_path,
        None,
    )
    .unwrap();
    let srv = RemoteTunnelServer::bind(
        RemoteServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            srv_tls,
        )
        .with_echo_data_frames(false),
    )
    .await
    .unwrap()
    .spawn();

    let mock_l2 = Arc::new(MockL2Backend::new());
    let _wire = mock_l2.add_virtual_nic("dbg-nic", None, true);

    let rogue_profile = StationProfile {
        id: "station-rogue".into(),
        name: "Rogue Station".into(),
        group: None,
        enabled: true,
        auto_connect: false,
        remote_url: srv.wss_url("127.0.0.1"),
        auth: StationAuth {
            client_cert_path: rogue_pki.client_cert_path.clone(),
            client_key_path: rogue_pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
        local_network: LocalNetworkConfig {
            nic_name: "dbg-nic".into(),
            allowed_ethertypes: vec![EtherTypeHex::new(ETHERTYPE_PROFINET)],
            allowed_tcp_ports: vec![102],
            allowed_subnets: vec!["127.0.0.0/8".parse().unwrap()],
        },
        proxy: ProxyConfig::default(),
    };

    let valid_profile = StationProfile {
        id: "station-ok".into(),
        name: "Valid Station".into(),
        group: Some("Prod".into()),
        enabled: true,
        auto_connect: false,
        remote_url: srv.wss_url("127.0.0.1"),
        auth: StationAuth {
            client_cert_path: pki.client_cert_path.clone(),
            client_key_path: pki.client_key_path.clone(),
            ca_cert_path: pki.ca_cert_path.clone(),
        },
        local_network: LocalNetworkConfig {
            nic_name: "dbg-nic".into(),
            allowed_ethertypes: vec![
                EtherTypeHex::new(ETHERTYPE_PROFINET),
                EtherTypeHex::new(ETHERTYPE_LLDP),
                EtherTypeHex::new(ETHERTYPE_ARP),
                EtherTypeHex::new(ETHERTYPE_IPV4),
            ],
            allowed_tcp_ports: vec![102, plc_port],
            allowed_subnets: vec!["127.0.0.0/8".parse().unwrap()],
        },
        proxy: ProxyConfig::default(),
    };

    let cfg = StationsConfig {
        version: STATIONS_CONFIG_VERSION.into(),
        global_settings: GlobalSettings {
            ipc_socket: "/tmp/dbg-test.sock".into(),
            log_level: LogLevel::Trace,
            audit_log_path: tmp.path().join("audit-dbg.jsonl"),
        },
        stations: vec![rogue_profile, valid_profile],
    };

    let worker_cfg = WorkerConfig {
        keep_alive_interval: Duration::from_millis(60),
        session_timeout: Duration::from_secs(3),
        handshake_timeout: Duration::from_secs(3),
        reconnect_policy: ReconnectPolicy::new(Duration::from_millis(40), Duration::from_millis(120), 0.1),
        ..WorkerConfig::default()
    };

    let manager = MultiStationManager::from_config_with_l2(
        cfg,
        None,
        worker_cfg,
        Arc::clone(&mock_l2) as Arc<dyn L2CaptureBackend>,
    );

    let mut state_rx = manager.subscribe_state_events();
    manager.connect_station("station-rogue").await.unwrap();
    manager.connect_station("station-ok").await.unwrap();

    // Wait for valid station to connect
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(ev) = state_rx.recv().await {
                if ev.station_id == "station-ok" && ev.to == StationState::ConnectedIdle {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Trigger L2 injection (which mirrors back to capture -> exercises L2 anti-loop trace)
    let mut dcp_frame = vec![0u8; 24];
    dcp_frame[12..14].copy_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
    let _ = srv
        .send_to_station("station-ok", TunnelFrame::l2_frame(1, dcp_frame).unwrap())
        .await;

    // Trigger valid TCP_OPEN + policy-denied TCP_OPEN
    let _ = srv
        .send_to_station(
            "station-ok",
            TunnelFrame::tcp_open(60001, &TcpOpenRequest::new("127.0.0.1", plc_port)).unwrap(),
        )
        .await;
    let _ = srv
        .send_to_station(
            "station-ok",
            TunnelFrame::tcp_open(60002, &TcpOpenRequest::new("127.0.0.1", 23)).unwrap(),
        )
        .await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    manager.disconnect_all().await.unwrap();
    srv.shutdown().await;
    plc_task.abort();

    // Assert BOTH server-side and client-side traces were written cleanly to disk
    let log_content = std::fs::read_to_string(&debug_log_path).unwrap();

    // 1. Private key redaction
    assert!(log_content.contains("[REDACTED PRIVATE KEY]"));
    assert!(!log_content.contains("-----BEGIN PRIVATE KEY-----"));

    // 2. Server-side (`agent-remote`) debug traces
    assert!(
        log_content.contains("agent_remote::server"),
        "expected agent_remote::server target in debug log:\n{log_content}"
    );
    assert!(
        log_content.contains("mTLS handshake rejected by server"),
        "expected server mTLS rejection log:\n{log_content}"
    );
    assert!(
        log_content.contains("station authenticated via CONTROL_AUTH"),
        "expected server CONTROL_AUTH log:\n{log_content}"
    );

    // 3. Client-side (`agent-local`) debug traces
    assert!(
        log_content.contains("initiating isolated mTLS WSS connection"),
        "expected client connect start trace:\n{log_content}"
    );
    assert!(
        log_content.contains("TLS 1.3 mTLS handshake established"),
        "expected client TLS established trace:\n{log_content}"
    );
    assert!(
        log_content.contains("opened local PLC TCP proxy stream"),
        "expected client TCP_OPEN stream trace:\n{log_content}"
    );
    assert!(
        log_content.contains("TCP_OPEN denied by station local_network policy"),
        "expected client TCP_OPEN policy denial trace:\n{log_content}"
    );
    assert!(
        log_content.contains("L2 anti-loop suppressed recaptured injected frame"),
        "expected client L2 anti-loop trace:\n{log_content}"
    );
}
