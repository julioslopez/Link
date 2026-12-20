//! Binary tunnel framing protocol and MessagePack control definitions for
//! Multi-Station Industrial PLC Cloud Bridge (Section 3 of the specification).

pub mod control;
pub mod error;
pub mod frame;

pub use control::{Capability, ControlAuthMessage, StationMetadata, TcpCloseReason, TcpOpenRequest};
pub use error::ProtoError;
pub use frame::{FrameHeader, MsgType, TunnelFrame};

/// Protocol magic number (`0x5443` = `"TC"`).
pub const FRAME_MAGIC: u16 = 0x5443;

/// Binary tunnel protocol version (`0x01`).
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Fixed size of the binary tunnel frame header in bytes.
pub const FRAME_HEADER_LEN: usize = 12;

/// Heartbeat interval in milliseconds for `KEEP_ALIVE` frames.
pub const KEEP_ALIVE_INTERVAL_MS: u64 = 5_000;

/// Minimum raw Ethernet II header size (6-byte DST MAC + 6-byte SRC MAC + 2-byte EtherType).
pub const MIN_ETHERNET_HEADER_LEN: usize = 14;

/// Default upper bound for a single tunnel frame payload (64 KiB).
pub const DEFAULT_MAX_PAYLOAD_LEN: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_big_endian_wire_layout_matches_spec() {
        let header = FrameHeader::new(MsgType::L2Frame, 0x0102_0304, 0x0000_0040);
        let raw = header.encode();

        assert_eq!(raw.len(), FRAME_HEADER_LEN);
        // Magic: 0x5443
        assert_eq!(&raw[0..2], &[0x54, 0x43]);
        // Version: 0x01
        assert_eq!(raw[2], 0x01);
        // MsgType: L2_FRAME (0x03)
        assert_eq!(raw[3], 0x03);
        // SessionID: 0x01020304 (Big-Endian)
        assert_eq!(&raw[4..8], &[0x01, 0x02, 0x03, 0x04]);
        // PayloadLen: 64 (Big-Endian)
        assert_eq!(&raw[8..12], &[0x00, 0x00, 0x00, 0x40]);

        let decoded = FrameHeader::decode(&raw).expect("header should decode");
        assert_eq!(decoded, header);
    }

    #[test]
    fn keep_alive_roundtrip_and_non_empty_rejection() {
        let frame = TunnelFrame::keep_alive(42);
        let wire = frame.encode().expect("keep_alive should encode");
        assert_eq!(wire.len(), FRAME_HEADER_LEN);

        let decoded = TunnelFrame::decode(&wire).expect("keep_alive should decode");
        assert_eq!(decoded, frame);
        assert_eq!(decoded.header.msg_type, MsgType::KeepAlive);
        assert_eq!(decoded.header.session_id, 42);
        assert!(decoded.payload.is_empty());

        // Corrupt payload_len to 1 and append 1 byte: KEEP_ALIVE must be 0 bytes.
        let mut invalid = wire.to_vec();
        invalid[11] = 1;
        invalid.push(0xFF);
        let err = TunnelFrame::decode(&invalid).unwrap_err();
        assert!(matches!(err, ProtoError::InvalidKeepAlivePayload { actual: 1 }));
    }

    #[test]
    fn control_auth_messagepack_roundtrip() {
        let handshake = ControlAuthMessage::Handshake {
            station_id: "station-plant-a".into(),
            agent_version: "0.1.0".into(),
            capabilities: vec![
                Capability::L2Bridge,
                Capability::HybridTcpProxy,
                Capability::ProfinetDcp,
                Capability::S7Comm,
            ],
            metadata: StationMetadata {
                station_id: "station-plant-a".into(),
                station_name: "Siemens Cloud - Plant A".into(),
                group: Some("Production".into()),
                nic_name: "Ethernet 2".into(),
                allowed_ethertypes: vec![0x8892, 0x88CC, 0x0806, 0x0800],
                allowed_tcp_ports: vec![102, 4840, 80, 443],
            },
        };

        let frame = TunnelFrame::control_auth(0, &handshake).expect("control_auth frame");
        let wire = frame.encode().expect("encode control_auth");
        let decoded = TunnelFrame::decode(&wire).expect("decode control_auth");

        assert_eq!(decoded.header.msg_type, MsgType::ControlAuth);
        assert_eq!(decoded.header.payload_len as usize, decoded.payload.len());
        let parsed = decoded.parse_control_auth().expect("parse msgpack");
        assert_eq!(parsed, handshake);

        let ack = ControlAuthMessage::Ack {
            server_version: "0.1.0".into(),
            negotiated_capabilities: vec![Capability::L2Bridge, Capability::HybridTcpProxy],
            assigned_session_id: 77,
        };
        let ack_frame = TunnelFrame::control_auth(77, &ack).expect("ack frame");
        let ack_wire = ack_frame.encode().expect("encode ack");
        let ack_decoded = TunnelFrame::decode(&ack_wire)
            .expect("decode ack")
            .parse_control_auth()
            .expect("parse ack");
        assert_eq!(ack_decoded, ack);
    }

    #[test]
    fn l2_frame_roundtrip_and_minimum_header_validation() {
        // Minimal 14-byte Ethernet header with PROFINET EtherType 0x8892 + 4 payload bytes.
        let raw_eth = vec![
            0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00, // PROFINET DCP multicast dst MAC
            0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC, // src MAC
            0x88, 0x92, // EtherType: PROFINET
            0xFE, 0xFE, 0x05, 0x00, // DCP body snippet
        ];

        let frame = TunnelFrame::l2_frame(7, raw_eth.clone()).expect("valid L2 frame");
        let wire = frame.encode().expect("encode L2 frame");
        let decoded = TunnelFrame::decode(&wire).expect("decode L2 frame");

        assert_eq!(decoded.header.msg_type, MsgType::L2Frame);
        assert_eq!(decoded.header.session_id, 7);
        assert_eq!(decoded.payload.as_ref(), raw_eth.as_slice());

        // Frames shorter than 14 bytes must be rejected.
        let too_short = TunnelFrame::l2_frame(7, vec![0u8; 13]);
        assert!(matches!(
            too_short,
            Err(ProtoError::InvalidL2Frame { actual: 13 })
        ));
    }

    #[test]
    fn tcp_open_data_and_close_roundtrip() {
        let open_req = TcpOpenRequest::new("192.168.0.10", 102);
        let open_frame = TunnelFrame::tcp_open(1001, &open_req).expect("tcp_open frame");
        let open_wire = open_frame.encode().expect("encode tcp_open");
        let open_decoded = TunnelFrame::decode(&open_wire).expect("decode tcp_open");
        assert_eq!(open_decoded.header.msg_type, MsgType::TcpOpen);
        assert_eq!(open_decoded.header.session_id, 1001);
        assert_eq!(open_decoded.parse_tcp_open().expect("parse tcp_open"), open_req);

        // Verify MessagePack payload is NOT JSON (first byte is a msgpack fixmap 0x82, not '{' = 0x7b).
        assert_ne!(open_decoded.payload[0], b'{');

        let data_frame = TunnelFrame::tcp_data(1001, b"\x03\x00\x00\x16".as_slice())
            .expect("tcp_data frame");
        let data_wire = data_frame.encode().expect("encode tcp_data");
        let data_decoded = TunnelFrame::decode(&data_wire).expect("decode tcp_data");
        assert_eq!(data_decoded.payload.as_ref(), b"\x03\x00\x00\x16");

        let close_with_reason = TunnelFrame::tcp_close(1001, Some(TcpCloseReason::KillSwitch));
        let close_wire = close_with_reason.encode().expect("encode tcp_close");
        let close_decoded = TunnelFrame::decode(&close_wire).expect("decode tcp_close");
        assert_eq!(
            close_decoded
                .parse_tcp_close_reason()
                .expect("parse tcp_close reason"),
            Some(TcpCloseReason::KillSwitch)
        );

        let close_empty = TunnelFrame::tcp_close(1001, None);
        let close_empty_wire = close_empty.encode().expect("encode empty tcp_close");
        let close_empty_decoded =
            TunnelFrame::decode(&close_empty_wire).expect("decode empty tcp_close");
        assert_eq!(
            close_empty_decoded
                .parse_tcp_close_reason()
                .expect("parse empty tcp_close reason"),
            None
        );
    }

    #[test]
    fn decode_rejects_invalid_magic_version_type_and_lengths() {
        // Truncated header
        assert!(matches!(
            TunnelFrame::decode(&[0x54, 0x43, 0x01]),
            Err(ProtoError::TruncatedHeader {
                expected: 12,
                actual: 3
            })
        ));

        // Bad magic
        let mut bad_magic = FrameHeader::new(MsgType::KeepAlive, 0, 0).encode();
        bad_magic[0] = 0x00;
        assert!(matches!(
            TunnelFrame::decode(&bad_magic),
            Err(ProtoError::InvalidMagic {
                expected: 0x5443,
                actual: 0x0043
            })
        ));

        // Unsupported version
        let mut bad_version = FrameHeader::new(MsgType::KeepAlive, 0, 0).encode();
        bad_version[2] = 0x02;
        assert!(matches!(
            TunnelFrame::decode(&bad_version),
            Err(ProtoError::UnsupportedVersion {
                expected: 0x01,
                actual: 0x02
            })
        ));

        // Unknown MsgType
        let mut bad_type = FrameHeader::new(MsgType::KeepAlive, 0, 0).encode();
        bad_type[3] = 0x99;
        assert!(matches!(
            TunnelFrame::decode(&bad_type),
            Err(ProtoError::UnknownMsgType(0x99))
        ));

        // Incomplete payload
        let header = FrameHeader::new(MsgType::TcpData, 5, 10).encode();
        let mut short_payload = header.to_vec();
        short_payload.extend_from_slice(&[1, 2, 3, 4]);
        assert!(matches!(
            TunnelFrame::decode(&short_payload),
            Err(ProtoError::IncompletePayload {
                expected: 10,
                actual: 4
            })
        ));

        // Trailing bytes
        let mut trailing = FrameHeader::new(MsgType::KeepAlive, 5, 0).encode().to_vec();
        trailing.push(0xAA);
        assert!(matches!(
            TunnelFrame::decode(&trailing),
            Err(ProtoError::TrailingBytes { extra: 1 })
        ));

        // Payload exceeds configured max
        let too_big = FrameHeader::new(MsgType::TcpData, 5, 1024).encode();
        assert!(matches!(
            TunnelFrame::decode_with_max_payload(&too_big, 512),
            Err(ProtoError::PayloadTooLarge {
                actual: 1024,
                max: 512
            })
        ));
    }
}
