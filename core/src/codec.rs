use bytes::{Buf, Bytes, BytesMut};
use plc_bridge_proto::{
    FrameHeader, ProtoError, TunnelFrame, DEFAULT_MAX_PAYLOAD_LEN, FRAME_HEADER_LEN,
};

/// Shared binary tunnel codec wrapping [`TunnelFrame`] for both discrete WebSocket
/// binary frames and buffered byte streams.
#[derive(Debug, Clone, Copy)]
pub struct TunnelCodec {
    max_payload_len: usize,
}

impl Default for TunnelCodec {
    fn default() -> Self {
        Self {
            max_payload_len: DEFAULT_MAX_PAYLOAD_LEN,
        }
    }
}

impl TunnelCodec {
    /// Creates a codec enforcing a custom maximum payload size per frame.
    pub const fn with_max_payload_len(max_payload_len: usize) -> Self {
        Self { max_payload_len }
    }

    pub const fn max_payload_len(&self) -> usize {
        self.max_payload_len
    }

    /// Encodes a single `TunnelFrame` into a binary WebSocket message payload.
    pub fn encode_message(&self, frame: &TunnelFrame) -> Result<Bytes, ProtoError> {
        frame.encode_with_max_payload(self.max_payload_len)
    }

    /// Appends an encoded `TunnelFrame` into an existing mutable buffer.
    pub fn encode_into(&self, frame: &TunnelFrame, dst: &mut BytesMut) -> Result<(), ProtoError> {
        frame.encode_into_with_max_payload(dst, self.max_payload_len)
    }

    /// Decodes a complete binary WebSocket message into a `TunnelFrame`.
    pub fn decode_message(&self, bytes: &[u8]) -> Result<TunnelFrame, ProtoError> {
        TunnelFrame::decode_with_max_payload(bytes, self.max_payload_len)
    }

    /// Incrementally decodes the next complete frame from a byte stream buffer.
    ///
    /// Returns `Ok(None)` when more bytes are required without consuming incomplete data.
    pub fn decode_from_buf(&self, src: &mut BytesMut) -> Result<Option<TunnelFrame>, ProtoError> {
        if src.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }

        let header = FrameHeader::decode_with_max_payload(src, self.max_payload_len)?;
        let total_len = FRAME_HEADER_LEN + header.payload_len as usize;
        if src.len() < total_len {
            return Ok(None);
        }

        src.advance(FRAME_HEADER_LEN);
        let payload = src.split_to(header.payload_len as usize).freeze();
        Ok(Some(TunnelFrame { header, payload }))
    }
}
