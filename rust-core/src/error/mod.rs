//! Structured error types for `xiaomi-tv-remote-core`.
//!
//! Security invariant: error messages MUST NEVER include private key bytes,
//! pairing secrets, or raw credentials.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical error enum shared across discovery, pairing, adapters, and connection management.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid IP address or endpoint: {0}")]
    InvalidAddress(String),

    #[error("connection timed out after {0} ms")]
    Timeout(u64),

    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS handshake or transport error: {0}")]
    Tls(String),

    #[error("server certificate mismatch (expected pinned certificate)")]
    CertificateMismatch,

    #[error("pairing required before control session can start")]
    PairingRequired,

    #[error("invalid pairing code: {0}")]
    InvalidPairingCode(String),

    #[error("pairing rejected by TV (status code {0})")]
    PairingRejected(i32),

    #[error("device does not support MiLink (6091) or Android TV Remote v2 (6466/6467)")]
    UnsupportedDevice,

    #[error("protocol framing or decode error: {0}")]
    Protocol(String),

    #[error("command not supported by active protocol: {0}")]
    UnsupportedCommand(String),

    #[error("text input contains unsupported characters: {0}")]
    UnsupportedCharacters(String),

    #[error("not connected to any TV")]
    NotConnected,

    #[error("reconnect limit reached after {0} attempts")]
    ReconnectExhausted(u32),

    #[error("cryptographic identity error: {0}")]
    Crypto(String),

    #[error("storage serialization error: {0}")]
    Storage(String),

    #[error("command queue full or runtime shut down")]
    QueueClosed,
}

/// Serializable error payload sent across FFI to Android UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorInfo {
    pub code: String,
    pub message: String,
}

impl From<&CoreError> for ErrorInfo {
    fn from(err: &CoreError) -> Self {
        let code = match err {
            CoreError::InvalidAddress(_) => "INVALID_ADDRESS",
            CoreError::Timeout(_) => "TIMEOUT",
            CoreError::Io(_) => "NETWORK_IO",
            CoreError::Tls(_) => "TLS_ERROR",
            CoreError::CertificateMismatch => "CERTIFICATE_MISMATCH",
            CoreError::PairingRequired => "PAIRING_REQUIRED",
            CoreError::InvalidPairingCode(_) => "INVALID_PAIRING_CODE",
            CoreError::PairingRejected(_) => "PAIRING_REJECTED",
            CoreError::UnsupportedDevice => "UNSUPPORTED_DEVICE",
            CoreError::Protocol(_) => "PROTOCOL_ERROR",
            CoreError::UnsupportedCommand(_) => "UNSUPPORTED_COMMAND",
            CoreError::UnsupportedCharacters(_) => "UNSUPPORTED_CHARACTERS",
            CoreError::NotConnected => "NOT_CONNECTED",
            CoreError::ReconnectExhausted(_) => "RECONNECT_EXHAUSTED",
            CoreError::Crypto(_) => "CRYPTO_ERROR",
            CoreError::Storage(_) => "STORAGE_ERROR",
            CoreError::QueueClosed => "QUEUE_CLOSED",
        };
        Self {
            code: code.to_string(),
            message: err.to_string(),
        }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
