use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{
    ControlAuthMessage, ProtoError, TcpCloseReason, TcpOpenRequest, DEFAULT_MAX_PAYLOAD_LEN,
    FRAME_HEADER_LEN, FRAME_MAGIC, MIN_ETHERNET_HEADER_LEN, PROTOCOL_VERSION,
};

/// Tunnel protocol message types as specified in Section 3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    /// Heartbeat sent every 5000ms (0-byte payload).
    KeepAlive = 0x01,
    /// MessagePack handshake, capabilities, station metadata, ACK/NACK.
    ControlAuth = 0x02,
    /// Complete raw Layer 2 Ethernet frame (including 14-byte MAC header).
    L2Frame = 0x03,
    /// MessagePack `{ip, port}` request to open a native TCP socket.
    TcpOpen = 0x04,
    /// Raw TCP stream payload for an active `SessionID`.
    TcpData = 0x05,
    /// Tear down TCP stream for `SessionID` (empty or 1 reason byte).
    TcpClose = 0x06,
}

impl MsgType {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for MsgType {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::KeepAlive),
            0x02 => Ok(Self::ControlAuth),
            0x03 => Ok(Self::L2Frame),
            0x04 => Ok(Self::TcpOpen),
            0x05 => Ok(Self::TcpData),
            0x06 => Ok(Self::TcpClose),
            other => Err(ProtoError::UnknownMsgType(other)),
        }
    }
}

/// Fixed 12-byte Big-Endian binary tunnel frame header (Section 3.1).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |         Magic (0x5443)        |  Version (01) |    MsgType    |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                           SessionID                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                          PayloadLen                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub msg_type: MsgType,
    pub session_id: u32,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Creates a new header initialized with the protocol magic (`0x5443`) and version (`0x01`).
    pub const fn new(msg_type: MsgType, session_id: u32, payload_len: u32) -> Self {
        Self {
            magic: FRAME_MAGIC,
            version: PROTOCOL_VERSION,
            msg_type,
            session_id,
            payload_len,
        }
    }

    /// Validates header invariants (`magic`, `version`, and payload length bounds).
    pub fn validate(&self, max_payload_len: usize) -> Result<(), ProtoError> {
        if self.magic != FRAME_MAGIC {
            return Err(ProtoError::InvalidMagic {
                expected: FRAME_MAGIC,
                actual: self.magic,
            });
        }
        if self.version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: self.version,
            });
        }

        let payload_len = self.payload_len as usize;
        if payload_len > max_payload_len {
            return Err(ProtoError::PayloadTooLarge {
                actual: payload_len,
                max: max_payload_len,
            });
        }

        match self.msg_type {
            MsgType::KeepAlive if payload_len != 0 => {
                return Err(ProtoError::InvalidKeepAlivePayload {
                    actual: payload_len,
                });
            }
            MsgType::L2Frame if payload_len < MIN_ETHERNET_HEADER_LEN => {
                return Err(ProtoError::InvalidL2Frame {
                    actual: payload_len,
                });
            }
            MsgType::TcpClose if payload_len > 1 => {
                return Err(ProtoError::InvalidTcpClosePayload {
                    actual: payload_len,
                });
            }
            _ => {}
        }

        Ok(())
    }

    /// Encodes the 12-byte header into a Big-Endian fixed-size array.
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        buf[0..2].copy_from_slice(&self.magic.to_be_bytes());
        buf[2] = self.version;
        buf[3] = self.msg_type.as_u8();
        buf[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        buf[8..12].copy_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    /// Appends the encoded 12-byte Big-Endian header into `dst`.
    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.reserve(FRAME_HEADER_LEN);
        dst.put_u16(self.magic);
        dst.put_u8(self.version);
        dst.put_u8(self.msg_type.as_u8());
        dst.put_u32(self.session_id);
        dst.put_u32(self.payload_len);
    }

    /// Decodes a 12-byte Big-Endian header from the beginning of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        Self::decode_with_max_payload(bytes, DEFAULT_MAX_PAYLOAD_LEN)
    }

    /// Decodes and validates a 12-byte Big-Endian header with a custom max payload limit.
    pub fn decode_with_max_payload(
        bytes: &[u8],
        max_payload_len: usize,
    ) -> Result<Self, ProtoError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(ProtoError::TruncatedHeader {
                expected: FRAME_HEADER_LEN,
                actual: bytes.len(),
            });
        }

        let mut cursor = &bytes[..FRAME_HEADER_LEN];
        let magic = cursor.get_u16();
        if magic != FRAME_MAGIC {
            return Err(ProtoError::InvalidMagic {
                expected: FRAME_MAGIC,
                actual: magic,
            });
        }

        let version = cursor.get_u8();
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: version,
            });
        }

        let msg_type = MsgType::try_from(cursor.get_u8())?;
        let session_id = cursor.get_u32();
        let payload_len = cursor.get_u32();

        let header = Self {
            magic,
            version,
            msg_type,
            session_id,
            payload_len,
        };
        header.validate(max_payload_len)?;
        Ok(header)
    }
}

/// Complete binary WebSocket tunnel frame (`12-byte header + variable payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelFrame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

impl TunnelFrame {
    /// Constructs a validated `TunnelFrame` with a custom maximum payload size.
    pub fn new(
        msg_type: MsgType,
        session_id: u32,
        payload: impl Into<Bytes>,
    ) -> Result<Self, ProtoError> {
        Self::new_with_max_payload(msg_type, session_id, payload, DEFAULT_MAX_PAYLOAD_LEN)
    }

    /// Constructs a validated `TunnelFrame` with an explicit maximum payload size.
    pub fn new_with_max_payload(
        msg_type: MsgType,
        session_id: u32,
        payload: impl Into<Bytes>,
        max_payload_len: usize,
    ) -> Result<Self, ProtoError> {
        let payload = payload.into();
        let payload_len = u32::try_from(payload.len()).map_err(|_| ProtoError::PayloadTooLarge {
            actual: payload.len(),
            max: max_payload_len,
        })?;
        let header = FrameHeader::new(msg_type, session_id, payload_len);
        header.validate(max_payload_len)?;
        Ok(Self { header, payload })
    }

    /// Creates a `KEEP_ALIVE` (`0x01`) frame with an empty payload.
    pub fn keep_alive(session_id: u32) -> Self {
        Self {
            header: FrameHeader::new(MsgType::KeepAlive, session_id, 0),
            payload: Bytes::new(),
        }
    }

    /// Creates a `CONTROL_AUTH` (`0x02`) frame with a MessagePack-encoded control payload.
    pub fn control_auth(session_id: u32, message: &ControlAuthMessage) -> Result<Self, ProtoError> {
        let encoded = message.to_msgpack()?;
        Self::new(MsgType::ControlAuth, session_id, encoded)
    }

    /// Creates an `L2_FRAME` (`0x03`) frame containing a raw Ethernet frame (>= 14 bytes).
    pub fn l2_frame(session_id: u32, raw_ethernet: impl Into<Bytes>) -> Result<Self, ProtoError> {
        Self::new(MsgType::L2Frame, session_id, raw_ethernet)
    }

    /// Creates a `TCP_OPEN` (`0x04`) frame with a MessagePack-encoded `{ip, port}` payload.
    pub fn tcp_open(session_id: u32, request: &TcpOpenRequest) -> Result<Self, ProtoError> {
        let encoded = request.to_msgpack()?;
        Self::new(MsgType::TcpOpen, session_id, encoded)
    }

    /// Creates a `TCP_DATA` (`0x05`) frame with raw TCP stream bytes.
    pub fn tcp_data(session_id: u32, data: impl Into<Bytes>) -> Result<Self, ProtoError> {
        Self::new(MsgType::TcpData, session_id, data)
    }

    /// Creates a `TCP_CLOSE` (`0x06`) frame with an optional single-byte reason code.
    pub fn tcp_close(session_id: u32, reason: Option<TcpCloseReason>) -> Self {
        let payload = match reason {
            Some(code) => Bytes::copy_from_slice(&[code.as_u8()]),
            None => Bytes::new(),
        };
        Self {
            header: FrameHeader::new(MsgType::TcpClose, session_id, payload.len() as u32),
            payload,
        }
    }

    /// Decodes the payload as a `ControlAuthMessage`.
    pub fn parse_control_auth(&self) -> Result<ControlAuthMessage, ProtoError> {
        if self.header.msg_type != MsgType::ControlAuth {
            return Err(ProtoError::UnexpectedMsgType {
                expected: MsgType::ControlAuth,
                actual: self.header.msg_type,
            });
        }
        ControlAuthMessage::from_msgpack(&self.payload)
    }

    /// Decodes the payload as a `TcpOpenRequest` (`{ip, port}`).
    pub fn parse_tcp_open(&self) -> Result<TcpOpenRequest, ProtoError> {
        if self.header.msg_type != MsgType::TcpOpen {
            return Err(ProtoError::UnexpectedMsgType {
                expected: MsgType::TcpOpen,
                actual: self.header.msg_type,
            });
        }
        TcpOpenRequest::from_msgpack(&self.payload)
    }

    /// Decodes the optional single-byte reason code from a `TCP_CLOSE` frame.
    pub fn parse_tcp_close_reason(&self) -> Result<Option<TcpCloseReason>, ProtoError> {
        if self.header.msg_type != MsgType::TcpClose {
            return Err(ProtoError::UnexpectedMsgType {
                expected: MsgType::TcpClose,
                actual: self.header.msg_type,
            });
        }
        match self.payload.len() {
            0 => Ok(None),
            1 => Ok(Some(TcpCloseReason::from(self.payload[0]))),
            actual => Err(ProtoError::InvalidTcpClosePayload { actual }),
        }
    }

    /// Encodes the complete frame into Big-Endian wire bytes.
    pub fn encode(&self) -> Result<Bytes, ProtoError> {
        self.encode_with_max_payload(DEFAULT_MAX_PAYLOAD_LEN)
    }

    /// Encodes the complete frame with a custom max payload bound.
    pub fn encode_with_max_payload(&self, max_payload_len: usize) -> Result<Bytes, ProtoError> {
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        self.encode_into_with_max_payload(&mut buf, max_payload_len)?;
        Ok(buf.freeze())
    }

    /// Appends the complete encoded frame into `dst`.
    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        self.encode_into_with_max_payload(dst, DEFAULT_MAX_PAYLOAD_LEN)
    }

    /// Appends the complete encoded frame into `dst` with a custom max payload bound.
    pub fn encode_into_with_max_payload(
        &self,
        dst: &mut BytesMut,
        max_payload_len: usize,
    ) -> Result<(), ProtoError> {
        let payload_len = u32::try_from(self.payload.len()).map_err(|_| {
            ProtoError::PayloadTooLarge {
                actual: self.payload.len(),
                max: max_payload_len,
            }
        })?;
        let mut header = self.header;
        header.payload_len = payload_len;
        header.validate(max_payload_len)?;

        dst.reserve(FRAME_HEADER_LEN + self.payload.len());
        header.encode_into(dst);
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Decodes a complete binary WebSocket message into a `TunnelFrame`.
    ///
    /// Rejects truncated headers, incomplete payloads, and trailing garbage bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        Self::decode_with_max_payload(bytes, DEFAULT_MAX_PAYLOAD_LEN)
    }

    /// Decodes a complete binary WebSocket message with a custom max payload limit.
    pub fn decode_with_max_payload(
        bytes: &[u8],
        max_payload_len: usize,
    ) -> Result<Self, ProtoError> {
        let header = FrameHeader::decode_with_max_payload(bytes, max_payload_len)?;
        let expected_payload_len = header.payload_len as usize;
        let payload_slice = &bytes[FRAME_HEADER_LEN..];

        if payload_slice.len() < expected_payload_len {
            return Err(ProtoError::IncompletePayload {
                expected: expected_payload_len,
                actual: payload_slice.len(),
            });
        }
        if payload_slice.len() > expected_payload_len {
            return Err(ProtoError::TrailingBytes {
                extra: payload_slice.len() - expected_payload_len,
            });
        }

        Ok(Self {
            header,
            payload: Bytes::copy_from_slice(payload_slice),
        })
    }
}
