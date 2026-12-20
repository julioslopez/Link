use thiserror::Error;

use plc_bridge_proto::ProtoError;

/// Core domain, configuration validation, codec, and filter errors.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("protocol framing error: {0}")]
    Proto(#[from] ProtoError),

    #[error("configuration validation error: {0}")]
    Validation(String),

    #[error("duplicate station id: {0}")]
    DuplicateStationId(String),

    #[error("station not found: {0}")]
    StationNotFound(String),

    #[error("invalid EtherType hex value '{0}' (expected format like '0x8892')")]
    InvalidEtherType(String),

    #[error("invalid remote_url '{url}': {reason}")]
    InvalidRemoteUrl { url: String, reason: String },

    #[error("invalid proxy URL '{url}': {reason}")]
    InvalidProxyUrl { url: String, reason: String },
}
