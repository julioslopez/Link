use thiserror::Error;

/// Errors produced while encoding, decoding, or validating binary tunnel frames
/// and MessagePack control payloads.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("truncated frame header: expected {expected} bytes, got {actual}")]
    TruncatedHeader { expected: usize, actual: usize },

    #[error("invalid frame magic: expected 0x{expected:04X}, got 0x{actual:04X}")]
    InvalidMagic { expected: u16, actual: u16 },

    #[error("unsupported protocol version: expected 0x{expected:02X}, got 0x{actual:02X}")]
    UnsupportedVersion { expected: u8, actual: u8 },

    #[error("unknown message type: 0x{0:02X}")]
    UnknownMsgType(u8),

    #[error("payload length {actual} exceeds maximum allowed {max}")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("incomplete payload: declared {expected} bytes, got {actual}")]
    IncompletePayload { expected: usize, actual: usize },

    #[error("unexpected trailing bytes after frame payload: {extra} byte(s)")]
    TrailingBytes { extra: usize },

    #[error("KEEP_ALIVE frame must have an empty payload, got {actual} byte(s)")]
    InvalidKeepAlivePayload { actual: usize },

    #[error("L2_FRAME payload must contain at least a 14-byte Ethernet header, got {actual} byte(s)")]
    InvalidL2Frame { actual: usize },

    #[error("TCP_CLOSE payload must be empty or a single reason byte, got {actual} byte(s)")]
    InvalidTcpClosePayload { actual: usize },

    #[error("unexpected message type: expected {expected:?}, got {actual:?}")]
    UnexpectedMsgType {
        expected: crate::MsgType,
        actual: crate::MsgType,
    },

    #[error("MessagePack serialization error: {0}")]
    MsgPackEncode(#[from] rmp_serde::encode::Error),

    #[error("MessagePack deserialization error: {0}")]
    MsgPackDecode(#[from] rmp_serde::decode::Error),
}
