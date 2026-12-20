//! Phase 4 unit and integration tests covering:
//! - Form validation (`StationFormInput::validate_and_build_profile`)
//! - Profile Manager CRUD & atomic `stations.json` persistence (`ProfileStore`)
//! - Pre-save mTLS verification (`verify_tls_credentials`)
//! - Log viewer private-key redaction & filtering (`UiLogStore`)
//! - Reactive UI HTTP/API + mTLS telemetry + local Unix Socket IPC roundtrip

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_local::{spawn_ipc_server, WorkerConfig};
use agent_remote::{RemoteServerConfig, RemoteTunnelServer};
use cli_ui::{
    inspect_l2_diagnostics, sanitize_log_message, send_ipc_command, spawn_ui_server,
    verify_tls_credentials, ProfileStore, ProfileStoreError, StationFormInput, TlsVerifyRequest,
    UiController, UiLogLevel, UiLogStore,
};
use plc_bridge_core::{
    build_mtls_server_config, GlobalSettings, IpcCommand, IpcResponse, L2CaptureBackend, LogLevel,
    MockL2Backend, ReconnectPolicy, StationState, StationsConfig, STATIONS_CONFIG_VERSION,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TestCerts {
    ca_path: PathBuf,
    srv_cert_path: PathBuf,
    srv_key_path: PathBuf,
    cli_key_path: PathBuf,
}

fn generate_test_certs(dir: &Path) -> TestCerts {
    std::fs::create_dir_all(dir).unwrap();

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Phase4 Test CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec!["phase4-client".to_string()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let wrong_key = KeyPair::generate().unwrap();

    let ca_path = dir.join("ca.crt");
    let srv_cert_path = dir.join("server.crt");
    let srv_key_path = dir.join("server.key");
    let cli_cert_path = dir.join("client.crt");
    let cli_key_path = dir.join("client.key");
    let wrong_key_path = dir.join("wrong.key");

    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();
    std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();
    std::fs::write(&wrong_key_path, wrong_key.serialize_pem()).unwrap();

    TestCerts {
        ca_path,
        srv_cert_path,
        srv_key_path,
        cli_key_path,
    }
}

fn valid_form(id: &str, name: &str, host: &str, port: u16, nic: &str) -> StationFormInput {
    StationFormInput {
        id: id.to_string(),
        name: name.to_string(),
        group: Some("Production".to_string()),
        enabled: true,
        auto_connect: false,
        remote_host: host.to_string(),
        remote_port: port,
        remote_path: "/tunnel".to_string(),
        nic_name: nic.to_string(),
        ca_cert_path: "./certs/ca.crt".to_string(),
        client_cert_path: "./certs/client.crt".to_string(),
        client_key_path: "./certs/client.key".to_string(),
        allowed_tcp_ports_csv: "102, 4840".to_string(),
        allowed_subnets_csv: "192.168.0.0/24, 10.10.0.0/16".to_string(),
        allowed_ethertypes: vec![
            "0x8892".into(),
            "0x88CC".into(),
            "0x0806".into(),
            "0x0800".into(),
        ],
        use_system_proxy: true,
        custom_proxy_url: None,
        heartbeat_interval_ms: 5000,
        reconnect_initial_secs: 2,
        reconnect_max_secs: 30,
        reconnect_jitter_ratio: 0.2,
    }
}

fn empty_stations_config(audit_path: PathBuf, ipc_socket: String) -> StationsConfig {
    StationsConfig {
        version: STATIONS_CONFIG_VERSION.to_string(),
        global_settings: GlobalSettings {
            ipc_socket,
            log_level: LogLevel::Info,
            audit_log_path: audit_path,
        },
        stations: Vec::new(),
    }
}

#[test]
fn form_validation_accepts_valid_input_and_reports_field_errors() {
    let ok_form = valid_form("station-a", "Planta A", "vm-a.example.com", 443, "eth0");
    let profile = ok_form
        .validate_and_build_profile()
        .expect("valid form should build a StationProfile");
    assert_eq!(profile.id, "station-a");
    assert_eq!(profile.remote_url, "wss://vm-a.example.com:443/tunnel");
    assert_eq!(profile.local_network.allowed_tcp_ports, vec![102, 4840]);
    assert_eq!(profile.local_network.allowed_subnets.len(), 2);

    // Roundtrip from_profile -> form -> profile preserves key attributes
    let roundtrip_form = StationFormInput::from_profile(&profile);
    assert_eq!(roundtrip_form.remote_host, "vm-a.example.com");
    assert_eq!(roundtrip_form.remote_port, 443);
    assert_eq!(roundtrip_form.allowed_tcp_ports_csv, "102, 4840");

    // Invalid form triggers multiple clear field-level errors
    let bad_form = StationFormInput {
        id: "invalid id!".into(),
        name: "   ".into(),
        remote_host: "wss://bad-scheme-included".into(),
        remote_port: 0,
        nic_name: "".into(),
        ca_cert_path: "".into(),
        client_cert_path: "".into(),
        client_key_path: "".into(),
        allowed_tcp_ports_csv: "abc, 0".into(),
        allowed_subnets_csv: "not-a-cidr".into(),
        heartbeat_interval_ms: 100,
        reconnect_initial_secs: 20,
        reconnect_max_secs: 10,
        reconnect_jitter_ratio: 1.5,
        ..ok_form
    };

    let errs = bad_form
        .validate_and_build_profile()
        .expect_err("invalid form must fail validation");
    let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
    for expected in [
        "id",
        "name",
        "remote_host",
        "remote_port",
        "nic_name",
        "ca_cert_path",
        "client_cert_path",
        "client_key_path",
        "allowed_tcp_ports_csv",
        "allowed_subnets_csv",
        "heartbeat_interval_ms",
        "reconnect_max_secs",
        "reconnect_jitter_ratio",
    ] {
        assert!(
            fields.contains(&expected),
            "expected validation error for field '{expected}', got: {fields:?}"
        );
    }
}

#[test]
fn profile_store_full_crud_persists_valid_stations_json() {
    let tmp = tempfile::tempdir().unwrap();
    let json_path = tmp.path().join("stations.json");
    let init_cfg = empty_stations_config(
        tmp.path().join("audit.log"),
        tmp.path().join("ipc.sock").display().to_string(),
    );

    let mut store = ProfileStore::from_config(&json_path, init_cfg).unwrap();

    // 1. CREATE
    let form_a = valid_form("station-a", "Planta A", "vm-a.example.com", 443, "eth0");
    let created = store.create(&form_a).unwrap();
    assert_eq!(created.id, "station-a");

    // Duplicate ID rejected
    assert!(matches!(
        store.create(&form_a),
        Err(ProfileStoreError::DuplicateId(id)) if id == "station-a"
    ));

    // Reload from disk using Phase 1's StationsConfig::load_from_file to verify schema compliance
    let reloaded = StationsConfig::load_from_file(&json_path).unwrap();
    assert_eq!(reloaded.stations.len(), 1);
    assert_eq!(reloaded.stations[0].id, "station-a");

    // 2. EDIT (including port update & ID rename)
    let mut edited_form = form_a.clone();
    edited_form.id = "station-a-prod".into();
    edited_form.name = "Planta A Producción".into();
    edited_form.allowed_tcp_ports_csv = "102, 4840, 443".into();
    let updated = store.update("station-a", &edited_form).unwrap();
    assert_eq!(updated.id, "station-a-prod");
    assert_eq!(updated.local_network.allowed_tcp_ports, vec![102, 4840, 443]);

    // 3. DUPLICATE
    let duplicated = store.duplicate("station-a-prod").unwrap();
    assert_eq!(duplicated.id, "station-a-prod-copy");
    assert_eq!(duplicated.name, "Planta A Producción (Copia)");
    assert!(!duplicated.auto_connect);
    assert_eq!(store.list().len(), 2);

    // 4. DELETE
    let deleted = store.delete("station-a-prod").unwrap();
    assert_eq!(deleted.id, "station-a-prod");
    assert_eq!(store.list().len(), 1);

    let final_disk = StationsConfig::load_from_file(&json_path).unwrap();
    assert_eq!(final_disk.stations.len(), 1);
    assert_eq!(final_disk.stations[0].id, "station-a-prod-copy");
}

#[test]
fn pre_save_tls_verification_and_log_sanitization_never_expose_private_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let certs = generate_test_certs(&tmp.path().join("certs"));

    // Valid relative paths resolved from base_dir
    let ok_res = verify_tls_credentials(
        &TlsVerifyRequest {
            ca_cert_path: "certs/ca.crt".into(),
            client_cert_path: "certs/client.crt".into(),
            client_key_path: "certs/client.key".into(),
        },
        Some(tmp.path()),
    );
    assert!(ok_res.valid, "expected valid TLS check: {:?}", ok_res);

    // Mismatched private key fails cleanly before saving
    let bad_res = verify_tls_credentials(
        &TlsVerifyRequest {
            ca_cert_path: "certs/ca.crt".into(),
            client_cert_path: "certs/client.crt".into(),
            client_key_path: "certs/wrong.key".into(),
        },
        Some(tmp.path()),
    );
    assert!(!bad_res.valid);
    assert!(bad_res.message.contains("does not match"));

    // Log sanitization must redact PEM private key blocks completely
    let raw_key_pem = std::fs::read_to_string(&certs.cli_key_path).unwrap();
    let dangerous_log = format!("Error loading key:\n{raw_key_pem}\nend");
    let sanitized = sanitize_log_message(&dangerous_log);
    assert!(sanitized.contains("[REDACTED PRIVATE KEY]"));
    assert!(!sanitized.contains("MIGH"));
    assert!(!sanitized.contains("-----BEGIN PRIVATE KEY-----"));

    // Log store filters by station and severity
    let log_store = UiLogStore::new();
    log_store.push(UiLogLevel::Info, None, "Sistema iniciado");
    log_store.push(UiLogLevel::Warn, Some("st-1".into()), "Backoff activo");
    log_store.push(UiLogLevel::Error, Some("st-2".into()), dangerous_log);

    assert_eq!(log_store.query(Some("ALL"), None).len(), 3);
    assert_eq!(log_store.query(Some("st-1"), None).len(), 1);
    assert_eq!(log_store.query(Some("ALL"), Some(UiLogLevel::Error)).len(), 1);
    let err_logs = log_store.query(Some("st-2"), Some(UiLogLevel::Error));
    assert!(err_logs[0].message.contains("[REDACTED PRIVATE KEY]"));
}

#[tokio::test]
async fn reactive_ui_http_server_connects_station_streams_state_and_serves_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let certs = generate_test_certs(&tmp.path().join("certs"));

    // Start real mTLS remote server
    let srv_tls = build_mtls_server_config(
        &certs.srv_cert_path,
        &certs.srv_key_path,
        &certs.ca_path,
        None,
    )
    .unwrap();
    let remote_srv = RemoteTunnelServer::bind(RemoteServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        srv_tls,
    ))
    .await
    .unwrap()
    .spawn();
    let remote_port = remote_srv.local_addr().port();

    // Virtual L2 backend feeding list_interfaces() without root privileges
    let mock_l2 = Arc::new(MockL2Backend::new());
    let _wire = mock_l2.add_virtual_nic("mock-eth0", Some([0x00, 0x1B, 0x1B, 0x01, 0x02, 0x03]), true);

    let (diag, ifaces) = inspect_l2_diagnostics(mock_l2.as_ref());
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0].name, "mock-eth0");
    assert_eq!(ifaces[0].mac_address.as_deref(), Some("00:1B:1B:01:02:03"));
    assert_eq!(diag.detected_interfaces, 1);

    let json_path = tmp.path().join("stations.json");
    let sock_path = tmp.path().join("plc-bridge.sock");
    let cfg = empty_stations_config(
        tmp.path().join("audit.jsonl"),
        sock_path.display().to_string(),
    );

    let worker_cfg = WorkerConfig {
        keep_alive_interval: Duration::from_millis(60),
        session_timeout: Duration::from_secs(3),
        handshake_timeout: Duration::from_secs(3),
        reconnect_policy: ReconnectPolicy::new(Duration::from_millis(50), Duration::from_millis(200), 0.1),
        ..WorkerConfig::default()
    };

    let controller = UiController::from_config(
        &json_path,
        cfg,
        worker_cfg,
        Arc::clone(&mock_l2) as Arc<dyn L2CaptureBackend>,
        true,
    )
    .unwrap();

    // 1. Start local GUI HTTP/SSE server on ephemeral loopback port
    let ui_server = spawn_ui_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&controller),
    )
    .await
    .unwrap();
    let ui_addr = ui_server.local_addr();

    // Verify GET / serves HTML dashboard
    let (status, html) = http_request(ui_addr, "GET", "/", None).await;
    assert_eq!(status, 200);
    assert!(html.contains("PLC Cloud Bridge"));

    // 2. Create station profile via HTTP POST /api/stations
    let form = valid_form("station-ui-1", "Planta UI", "127.0.0.1", remote_port, "mock-eth0");
    let (status, _) = http_request(
        ui_addr,
        "POST",
        "/api/stations",
        Some(serde_json::to_string(&form).unwrap()),
    )
    .await;
    assert_eq!(status, 201);

    // 3. Connect station via HTTP POST /api/stations/station-ui-1/connect
    let (status, _) =
        http_request(ui_addr, "POST", "/api/stations/station-ui-1/connect", None).await;
    assert_eq!(status, 200);

    // Wait for reactive state machine to reach ConnectedIdle and receive at least 1 heartbeat
    let mut connected_ok = false;
    for _ in 0..30 {
        let (_, state_json) = http_request(ui_addr, "GET", "/api/state", None).await;
        let state_val: serde_json::Value = serde_json::from_str(&state_json).unwrap();
        let st = &state_val["stations"][0];
        if st["state"]["state"] == "CONNECTED_IDLE"
            && st["telemetry"]["last_heartbeat_at"].is_string()
        {
            connected_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected_ok, "expected station to reach CONNECTED_IDLE with live heartbeat telemetry");

    // 4. Verify real Unix Socket IPC server + client (`ListStations` & `DisconnectAll`)
    let ipc_server = spawn_ipc_server(sock_path.display().to_string(), controller.manager())
        .await
        .unwrap();

    let ipc_list = send_ipc_command(ipc_server.endpoint(), &IpcCommand::ListStations)
        .await
        .unwrap();
    match ipc_list {
        IpcResponse::Stations { stations } => {
            assert_eq!(stations.len(), 1);
            assert_eq!(stations[0].id, "station-ui-1");
            assert_eq!(stations[0].state, StationState::ConnectedIdle);
        }
        other => panic!("expected Stations response, got {other:?}"),
    }

    let ipc_kill = send_ipc_command(ipc_server.endpoint(), &IpcCommand::DisconnectAll)
        .await
        .unwrap();
    assert_eq!(ipc_kill, IpcResponse::Ok);

    // Verify clean disconnect reflected in state
    let state_after = controller.dashboard_state().await;
    assert_eq!(state_after.stations[0].state, StationState::Disconnected);

    ipc_server.shutdown().await;
    ui_server.shutdown().await;
    controller.shutdown().await;
    remote_srv.shutdown().await;
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<String>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 500")
        .split_whitespace()
        .nth(1)
        .unwrap_or("500")
        .parse()
        .unwrap_or(500);
    (status, body_part.to_string())
}
