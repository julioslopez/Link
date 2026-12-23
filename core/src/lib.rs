//! Core models, multi-station JSON configuration schema, shared tunnel codec,
//! isolated mTLS loader, explicit station state machine, L2/BPF filtering policy,
//! audit logging, and network-agnostic traits.

pub mod audit;
pub mod codec;
pub mod config;
pub mod error;
pub mod filter;
pub mod l2;
pub mod logging;
pub mod state;
pub mod state_machine;
pub mod tls;
pub mod traits;

pub use audit::JsonlAuditLogger;
pub use codec::TunnelCodec;
pub use config::{
    EtherTypeHex, GlobalSettings, LocalNetworkConfig, LogLevel, ProxyConfig, StationAuth,
    StationProfile, StationsConfig, STATIONS_CONFIG_VERSION,
};
pub use error::CoreError;
pub use filter::{
    DropReason, L2FilterDecision, L2FilterRules, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6,
    ETHERTYPE_LLDP, ETHERTYPE_PROFINET, ETHERTYPE_VLAN, PORT_S7COMM,
};
pub use l2::{
    AntiLoopTracker, BoxFuture, CaptureOptions, L2CaptureBackend, L2CaptureHandle, L2Error,
    MockL2Backend, MockL2Handle, MockWireEndpoint, NetworkInterfaceInfo,
    DEFAULT_ANTI_LOOP_CAPACITY, DEFAULT_ANTI_LOOP_WINDOW,
};
pub use logging::{
    build_debug_subscriber, init_debug_logging, parse_log_level, redact_private_key_blocks,
    to_tracing_level, DebugLogConfig, DualLogWriter,
};
pub use state::{
    AuditEvent, AuditEventType, IpcCommand, IpcResponse, ReconnectBackoff, StationState,
    StationStatus,
};
pub use state_machine::{
    JitteredBackoff, ReconnectPolicy, StateTransitionError, StationStateEvent, StationStateMachine,
    DEFAULT_STATE_EVENT_CAPACITY,
};
pub use tls::{
    build_mtls_server_config, classify_rustls_error, classify_tls_io_error, load_pem_certs,
    load_private_key, parse_server_name, resolve_credential_path, CredentialKind,
    IsolatedTlsProvider, TlsError,
};

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use bytes::BytesMut;
    use plc_bridge_proto::{MsgType, TcpOpenRequest, TunnelFrame};
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };

    use super::*;
    use crate::traits::TlsConfigProvider;

    const SPEC_STATIONS_JSON: &str = r#"{
      "version": "1.0",
      "global_settings": {
        "ipc_socket": "\\\\.\\pipe\\plc-bridge",
        "log_level": "info",
        "audit_log_path": "./audit.log"
      },
      "stations": [
        {
          "id": "station-plant-a",
          "name": "Siemens Cloud - Plant A",
          "group": "Production",
          "enabled": true,
          "auto_connect": false,
          "remote_url": "wss://vm-plant-a.example.com:443/tunnel",
          "auth": {
            "client_cert_path": "./certs/plant-a-client.crt",
            "client_key_path": "./certs/plant-a-client.key",
            "ca_cert_path": "./certs/plant-a-ca.crt"
          },
          "local_network": {
            "nic_name": "Ethernet 2",
            "allowed_ethertypes": ["0x8892", "0x88CC", "0x0806", "0x0800"],
            "allowed_tcp_ports": [102, 4840, 80, 443],
            "allowed_subnets": ["192.168.0.0/24", "10.10.0.0/16"]
          },
          "proxy": {
            "use_system_proxy": true,
            "custom_proxy_url": null
          }
        }
      ]
    }"#;

    #[test]
    fn parses_exact_spec_stations_json_and_roundtrips() {
        let cfg = StationsConfig::from_json_str(SPEC_STATIONS_JSON)
            .expect("spec stations.json should parse and validate");

        assert_eq!(cfg.version, "1.0");
        assert_eq!(cfg.global_settings.ipc_socket, r"\\.\pipe\plc-bridge");
        assert_eq!(cfg.global_settings.log_level, LogLevel::Info);
        assert_eq!(cfg.stations.len(), 1);

        let st = &cfg.stations[0];
        assert_eq!(st.id, "station-plant-a");
        assert_eq!(st.name, "Siemens Cloud - Plant A");
        assert_eq!(st.group.as_deref(), Some("Production"));
        assert!(st.enabled);
        assert!(!st.auto_connect);
        assert_eq!(
            st.local_network.allowed_ethertypes,
            vec![
                EtherTypeHex::new(0x8892),
                EtherTypeHex::new(0x88CC),
                EtherTypeHex::new(0x0806),
                EtherTypeHex::new(0x0800),
            ]
        );
        assert_eq!(st.local_network.allowed_tcp_ports, vec![102, 4840, 80, 443]);

        let serialized = cfg
            .to_json_string_pretty()
            .expect("should serialize to JSON");
        let reparsed =
            StationsConfig::from_json_str(&serialized).expect("reparsed JSON should be valid");
        assert_eq!(reparsed, cfg);
    }

    #[test]
    fn loads_example_multi_station_config_from_repo() {
        let example_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../config-examples/stations.json");
        let cfg = StationsConfig::load_from_file(&example_path)
            .expect("config-examples/stations.json must parse and validate");

        assert!(cfg.stations.len() >= 2);
        assert!(cfg.find_station("station-plant-a").is_some());
        assert!(cfg.find_station("station-plant-b").is_some());
    }

    #[test]
    fn rejects_duplicate_station_ids_non_wss_urls_and_missing_mtls_certs() {
        let mut cfg = StationsConfig::from_json_str(SPEC_STATIONS_JSON).unwrap();
        let duplicate = cfg.stations[0].clone();
        assert!(matches!(
            cfg.add_station(duplicate),
            Err(CoreError::DuplicateStationId(id)) if id == "station-plant-a"
        ));

        let mut bad_url_station = cfg.stations[0].clone();
        bad_url_station.id = "station-insecure".into();
        bad_url_station.remote_url = "ws://vm-plant-a.example.com:80/tunnel".into();
        assert!(matches!(
            bad_url_station.validate(),
            Err(CoreError::InvalidRemoteUrl { .. })
        ));

        let mut bad_auth_station = cfg.stations[0].clone();
        bad_auth_station.id = "station-no-key".into();
        bad_auth_station.auth.client_key_path = std::path::PathBuf::new();
        assert!(matches!(
            bad_auth_station.validate(),
            Err(CoreError::Validation(_))
        ));

        let bad_ethertype = SPEC_STATIONS_JSON.replace("0x8892", "NOT_HEX");
        assert!(StationsConfig::from_json_str(&bad_ethertype).is_err());
    }

    #[test]
    fn builds_exact_bpf_filter_expression_from_spec() {
        let cfg = StationsConfig::from_json_str(SPEC_STATIONS_JSON).unwrap();
        let bpf = L2FilterRules::bpf_filter_for_config(&cfg.stations[0].local_network);
        assert_eq!(
            bpf,
            "ether proto 0x8892 or ether proto 0x88cc or arp or (ip and (tcp port 102 or tcp port 4840 or tcp port 80 or tcp port 443))"
        );
    }

    #[test]
    fn l2_filter_forwards_profinet_intercepts_s7comm_and_drops_windows_noise() {
        let cfg = StationsConfig::from_json_str(SPEC_STATIONS_JSON).unwrap();
        let rules = L2FilterRules::from_network_config(&cfg.stations[0].local_network);

        let mut profinet = vec![0u8; 24];
        profinet[12..14].copy_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
        assert_eq!(rules.evaluate_frame(&profinet), L2FilterDecision::ForwardL2);

        let s7_frame = build_ipv4_l4_eth_frame(
            6,
            Ipv4Addr::new(192, 168, 0, 100),
            Ipv4Addr::new(192, 168, 0, 10),
            51234,
            102,
        );
        assert_eq!(
            rules.evaluate_frame(&s7_frame),
            L2FilterDecision::InterceptTcpProxy {
                dst_ip: Ipv4Addr::new(192, 168, 0, 10),
                dst_port: 102,
            }
        );

        for noise_port in [137u16, 138, 139, 1900, 5353] {
            let noise_frame = build_ipv4_l4_eth_frame(
                17,
                Ipv4Addr::new(192, 168, 0, 50),
                Ipv4Addr::new(192, 168, 0, 255),
                noise_port,
                noise_port,
            );
            assert_eq!(
                rules.evaluate_frame(&noise_frame),
                L2FilterDecision::Drop(DropReason::WindowsNoisePort(noise_port))
            );
        }

        let mut ipv6_rs = vec![0u8; 14 + 48];
        ipv6_rs[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        ipv6_rs[14] = 0x60;
        ipv6_rs[14 + 6] = 58;
        ipv6_rs[14 + 40] = 133;
        assert_eq!(
            rules.evaluate_frame(&ipv6_rs),
            L2FilterDecision::Drop(DropReason::Ipv6RouterSolicitation)
        );
    }

    #[test]
    fn tunnel_codec_decodes_chunked_stream_frames() {
        let codec = TunnelCodec::default();
        let f1 = TunnelFrame::keep_alive(1);
        let f2 = TunnelFrame::tcp_open(99, &TcpOpenRequest::new("10.10.1.5", 102)).unwrap();

        let mut wire = BytesMut::new();
        codec.encode_into(&f1, &mut wire).unwrap();
        codec.encode_into(&f2, &mut wire).unwrap();

        let mut stream = BytesMut::new();
        stream.extend_from_slice(&wire[..5]);
        assert_eq!(codec.decode_from_buf(&mut stream).unwrap(), None);

        stream.extend_from_slice(&wire[5..16]);
        let decoded_1 = codec.decode_from_buf(&mut stream).unwrap().unwrap();
        assert_eq!(decoded_1, f1);
        assert_eq!(decoded_1.header.msg_type, MsgType::KeepAlive);

        assert_eq!(codec.decode_from_buf(&mut stream).unwrap(), None);

        stream.extend_from_slice(&wire[16..]);
        let decoded_2 = codec.decode_from_buf(&mut stream).unwrap().unwrap();
        assert_eq!(decoded_2, f2);
        assert!(stream.is_empty());
    }

    #[test]
    fn reconnect_backoff_matches_spec_schedule() {
        let mut backoff = ReconnectBackoff::default();
        assert_eq!(backoff.next_delay(), Duration::from_secs(2));
        assert_eq!(backoff.next_delay(), Duration::from_secs(4));
        assert_eq!(backoff.next_delay(), Duration::from_secs(8));
        assert_eq!(backoff.next_delay(), Duration::from_secs(16));
        assert_eq!(backoff.next_delay(), Duration::from_secs(30));
        assert_eq!(backoff.next_delay(), Duration::from_secs(30));

        backoff.reset();
        assert_eq!(backoff.attempts(), 0);
        assert_eq!(backoff.next_delay(), Duration::from_secs(2));
    }

    #[test]
    fn audit_event_serializes_as_spec_jsonl_schema() {
        let evt = AuditEvent::new(
            "station-plant-a",
            AuditEventType::TcpOpen,
            "192.168.0.10:102",
        );
        let line = evt.to_jsonl_line().expect("audit event should serialize");
        assert!(!line.contains('\n'));

        let val: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(val["station_id"], "station-plant-a");
        assert_eq!(val["event"], "TCP_OPEN");
        assert_eq!(val["target"], "192.168.0.10:102");
        assert!(val["ts"].as_str().is_some());
    }

    #[test]
    fn state_machine_enforces_valid_transitions_and_emits_events() {
        let mut sm = StationStateMachine::new("station-plant-a");
        let mut rx = sm.subscribe();

        assert_eq!(sm.state(), &StationState::Disconnected);

        // Invalid direct transitions from Disconnected must fail.
        assert!(sm.transition(StationState::ConnectedIdle).is_err());
        assert!(sm.transition(StationState::TrafficActive).is_err());
        assert!(sm.transition(StationState::Disconnected).is_err());

        // Valid lifecycle: Disconnected -> Connecting -> ConnectedIdle -> TrafficActive -> ConnectedIdle -> Error -> Connecting -> Disconnected
        sm.transition(StationState::Connecting).unwrap();
        // Invalid skip from Connecting -> TrafficActive
        assert!(sm.transition(StationState::TrafficActive).is_err());

        sm.transition(StationState::ConnectedIdle).unwrap();
        sm.transition(StationState::TrafficActive).unwrap();
        sm.transition(StationState::ConnectedIdle).unwrap();
        sm.transition(StationState::Error("peer reset".into()))
            .unwrap();

        // Error cannot jump straight to ConnectedIdle or TrafficActive.
        assert!(sm.transition(StationState::ConnectedIdle).is_err());
        assert!(sm.transition(StationState::TrafficActive).is_err());

        sm.transition(StationState::Connecting).unwrap();
        sm.transition(StationState::Disconnected).unwrap();

        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received.push((ev.from, ev.to));
        }
        assert_eq!(
            received,
            vec![
                (StationState::Disconnected, StationState::Connecting),
                (StationState::Connecting, StationState::ConnectedIdle),
                (StationState::ConnectedIdle, StationState::TrafficActive),
                (StationState::TrafficActive, StationState::ConnectedIdle),
                (
                    StationState::ConnectedIdle,
                    StationState::Error("peer reset".into())
                ),
                (
                    StationState::Error("peer reset".into()),
                    StationState::Connecting
                ),
                (StationState::Connecting, StationState::Disconnected),
            ]
        );
    }

    #[test]
    fn jittered_backoff_stays_within_configured_bounds() {
        let policy = ReconnectPolicy::new(Duration::from_secs(2), Duration::from_secs(30), 0.25);
        let mut backoff = policy.into_backoff();
        let mut rng = StdRng::seed_from_u64(42);

        let d1 = backoff.next_delay_with_rng(&mut rng);
        assert!(d1 >= Duration::from_millis(1500) && d1 <= Duration::from_millis(2500));

        let d2 = backoff.next_delay_with_rng(&mut rng);
        assert!(d2 >= Duration::from_millis(3000) && d2 <= Duration::from_millis(5000));

        let d3 = backoff.next_delay_with_rng(&mut rng);
        assert!(d3 >= Duration::from_millis(6000) && d3 <= Duration::from_millis(10000));

        // After several attempts, delay is capped at max_delay (30s).
        for _ in 0..5 {
            let d = backoff.next_delay_with_rng(&mut rng);
            assert!(d <= Duration::from_secs(30));
        }

        backoff.reset();
        assert_eq!(backoff.attempts(), 0);
    }

    #[test]
    fn tls_loader_validates_env_vars_missing_files_key_mismatch_and_expired_certs() {
        let tmp = tempfile::tempdir().unwrap();
        let certs_dir = tmp.path().join("certs");
        std::fs::create_dir_all(&certs_dir).unwrap();

        // Generate valid CA + valid client cert/key
        let (ca_pem, ca_cert, ca_key) = generate_ca("Test CA A");
        let (client_pem, client_key_pem) = generate_leaf_cert(&ca_cert, &ca_key, "client-a", false);
        let (_, unrelated_key_pem) = generate_leaf_cert(&ca_cert, &ca_key, "other-client", false);
        let (expired_pem, expired_key_pem) =
            generate_leaf_cert(&ca_cert, &ca_key, "expired-client", true);

        let ca_path = certs_dir.join("ca.crt");
        let client_path = certs_dir.join("client.crt");
        let key_path = certs_dir.join("client.key");
        let wrong_key_path = certs_dir.join("wrong.key");
        let expired_path = certs_dir.join("expired.crt");
        let expired_key_path = certs_dir.join("expired.key");

        std::fs::write(&ca_path, &ca_pem).unwrap();
        std::fs::write(&client_path, &client_pem).unwrap();
        std::fs::write(&key_path, &client_key_pem).unwrap();
        std::fs::write(&wrong_key_path, &unrelated_key_pem).unwrap();
        std::fs::write(&expired_path, &expired_pem).unwrap();
        std::fs::write(&expired_key_path, &expired_key_pem).unwrap();

        // 1. Valid relative paths resolved via base_dir
        let provider = IsolatedTlsProvider::with_base_dir(tmp.path());
        let valid_auth = StationAuth {
            client_cert_path: "certs/client.crt".into(),
            client_key_path: "certs/client.key".into(),
            ca_cert_path: "certs/ca.crt".into(),
        };
        provider
            .build_station_client_config(&valid_auth)
            .expect("valid isolated mTLS config should build");

        // 2. Environment variable expansion (${VAR})
        let env_key = "PLC_BRIDGE_TEST_CERT_DIR";
        std::env::set_var(env_key, certs_dir.to_string_lossy().as_ref());
        let env_auth = StationAuth {
            client_cert_path: format!("${{{env_key}}}/client.crt").into(),
            client_key_path: format!("${{{env_key}}}/client.key").into(),
            ca_cert_path: format!("${{{env_key}}}/ca.crt").into(),
        };
        IsolatedTlsProvider::new()
            .build_station_client_config(&env_auth)
            .expect("env-expanded paths should build mTLS config");
        std::env::remove_var(env_key);

        // 3. Missing file -> FileNotFound
        let missing_auth = StationAuth {
            client_cert_path: "certs/does-not-exist.crt".into(),
            client_key_path: "certs/client.key".into(),
            ca_cert_path: "certs/ca.crt".into(),
        };
        assert!(matches!(
            provider.build_station_client_config(&missing_auth),
            Err(TlsError::FileNotFound {
                kind: CredentialKind::ClientCert,
                ..
            })
        ));

        // 4. Mismatched private key -> KeyCertMismatch
        let mismatch_auth = StationAuth {
            client_cert_path: "certs/client.crt".into(),
            client_key_path: "certs/wrong.key".into(),
            ca_cert_path: "certs/ca.crt".into(),
        };
        assert!(matches!(
            provider.build_station_client_config(&mismatch_auth),
            Err(TlsError::KeyCertMismatch { .. })
        ));

        // 5. Expired certificate -> CertificateExpired
        let expired_auth = StationAuth {
            client_cert_path: "certs/expired.crt".into(),
            client_key_path: "certs/expired.key".into(),
            ca_cert_path: "certs/ca.crt".into(),
        };
        assert!(matches!(
            provider.build_station_client_config(&expired_auth),
            Err(TlsError::CertificateExpired {
                kind: CredentialKind::ClientCert,
                ..
            })
        ));
    }

    fn generate_ca(cn: &str) -> (String, rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), cert, key)
    }

    fn generate_leaf_cert(
        ca_cert: &rcgen::Certificate,
        ca_key: &KeyPair,
        cn: &str,
        expired: bool,
    ) -> (String, String) {
        let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, ca_cert, ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn build_ipv4_l4_eth_frame(
        ip_proto: u8,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame[14] = 0x45;
        frame[14 + 9] = ip_proto;
        frame[14 + 12..14 + 16].copy_from_slice(&src_ip.octets());
        frame[14 + 16..14 + 20].copy_from_slice(&dst_ip.octets());
        frame[34..36].copy_from_slice(&src_port.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame
    }

    #[test]
    fn anti_loop_tracker_suppresses_echo_expires_and_excludes_mac() {
        let excluded_mac = [0x02, 0x00, 0x5E, 0x10, 0x20, 0x30];
        let tracker =
            AntiLoopTracker::new(Duration::from_millis(200), 16).with_excluded_src_mac(excluded_mac);

        let now = std::time::Instant::now();
        let dcp_frame = vec![
            0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00, // PROFINET DCP multicast dst
            0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC, // src MAC
            0x88, 0x92, // PROFINET
            0xFE, 0xFE, 0x05, 0x00,
        ];

        // Unknown frame is not suppressed
        assert!(!tracker.should_suppress_captured_at(&dcp_frame, now));

        // Record injected frame -> first recapture is suppressed, second identical frame passes
        tracker.record_injected_at(&dcp_frame, now);
        assert!(tracker.should_suppress_captured_at(
            &dcp_frame,
            now + Duration::from_millis(50)
        ));
        assert!(!tracker.should_suppress_captured_at(
            &dcp_frame,
            now + Duration::from_millis(60)
        ));
        assert_eq!(tracker.suppressed_count(), 1);

        // After TTL window expires, identical frame is NOT suppressed
        tracker.record_injected_at(&dcp_frame, now);
        assert!(!tracker.should_suppress_captured_at(
            &dcp_frame,
            now + Duration::from_millis(250)
        ));

        // Frame originating from excluded bridge MAC is always suppressed
        let mut mac_frame = dcp_frame.clone();
        mac_frame[6..12].copy_from_slice(&excluded_mac);
        assert!(tracker.should_suppress_captured_at(&mac_frame, now));
        assert_eq!(tracker.suppressed_count(), 2);
    }

    #[tokio::test]
    async fn mock_l2_backend_lists_opens_captures_injects_and_closes() {
        let backend = MockL2Backend::new();
        let wire_a = backend.add_virtual_nic("mock-nic-a", Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]), true);
        let _wire_b = backend.add_virtual_nic("mock-nic-b", None, false);

        let ifaces = backend.list_interfaces().unwrap();
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "mock-nic-a");
        assert_eq!(ifaces[1].name, "mock-nic-b");

        let opts = CaptureOptions::default().with_bpf_filter("ether proto 0x8892");
        let handle = backend.open_capture("mock-nic-a", &opts).unwrap();
        assert_eq!(handle.interface_name(), "mock-nic-a");
        assert_eq!(handle.applied_bpf_filter(), Some("ether proto 0x8892"));
        assert_eq!(wire_a.last_bpf_filter().as_deref(), Some("ether proto 0x8892"));

        // Missing interface fails cleanly
        assert!(matches!(
            backend.open_capture("nonexistent", &opts),
            Err(L2Error::InterfaceNotFound(_))
        ));

        // Inject -> delivered to wire AND mirrored to capture queue
        let frame = vec![0xAA; 18];
        handle.inject_frame(&frame).await.unwrap();
        assert_eq!(wire_a.recv_injected_by_bridge().await.unwrap().as_ref(), frame.as_slice());
        assert_eq!(handle.read_frame().await.unwrap().as_ref(), frame.as_slice());

        // Close -> subsequent reads/injections return DeviceClosed
        handle.close().await.unwrap();
        assert!(matches!(handle.read_frame().await, Err(L2Error::DeviceClosed)));
    }
}
