//! Android TV Remote Protocol v2 Pairing (Google Polo v2 over TLS 1.2, TCP port 6467).
//!
//! Wire schema verified against `polo.proto` (Apache-2.0, Google / `tronikos/androidtvremote2`).

use std::net::SocketAddr;
use std::time::Duration;

use prost::Message;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{CoreError, CoreResult};
use crate::security::{
    build_tls12_client_config, cert_sha256_hex, extract_cert_common_name,
    extract_rsa_pub_components, ClientIdentity, PairingCertCaptureVerifier,
};

pub const PAIRING_PORT: u16 = 6467;
pub const PAIRING_PROTOCOL_VERSION: u32 = 2;
pub const PAIRING_SERVICE_NAME: &str = "atvremote";
pub const MAX_PROTO_FRAME_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Polo v2 Protobuf Messages (`polo.proto` — Apache-2.0)
// ---------------------------------------------------------------------------

pub const STATUS_OK: i32 = 200;
pub const STATUS_ERROR: i32 = 400;
pub const STATUS_BAD_CONFIGURATION: i32 = 401;
pub const STATUS_BAD_SECRET: i32 = 402;

pub const ENCODING_TYPE_HEXADECIMAL: i32 = 3;
pub const ROLE_TYPE_INPUT: i32 = 1;

#[derive(Clone, PartialEq, Message)]
pub struct OuterMessage {
    #[prost(uint32, required, tag = "1")]
    pub protocol_version: u32,
    #[prost(int32, required, tag = "2")]
    pub status: i32,
    #[prost(message, optional, tag = "10")]
    pub pairing_request: Option<PairingRequest>,
    #[prost(message, optional, tag = "11")]
    pub pairing_request_ack: Option<PairingRequestAck>,
    #[prost(message, optional, tag = "20")]
    pub options: Option<Options>,
    #[prost(message, optional, tag = "30")]
    pub configuration: Option<Configuration>,
    #[prost(message, optional, tag = "31")]
    pub configuration_ack: Option<ConfigurationAck>,
    #[prost(message, optional, tag = "40")]
    pub secret: Option<Secret>,
    #[prost(message, optional, tag = "41")]
    pub secret_ack: Option<SecretAck>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PairingRequest {
    #[prost(string, required, tag = "1")]
    pub service_name: String,
    #[prost(string, optional, tag = "2")]
    pub client_name: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PairingRequestAck {
    #[prost(string, optional, tag = "1")]
    pub server_name: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Encoding {
    #[prost(int32, required, tag = "1")]
    pub r#type: i32,
    #[prost(uint32, required, tag = "2")]
    pub symbol_length: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Options {
    #[prost(message, repeated, tag = "1")]
    pub input_encodings: Vec<Encoding>,
    #[prost(message, repeated, tag = "2")]
    pub output_encodings: Vec<Encoding>,
    #[prost(int32, optional, tag = "3")]
    pub preferred_role: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Configuration {
    #[prost(message, required, tag = "1")]
    pub encoding: Encoding,
    #[prost(int32, required, tag = "2")]
    pub client_role: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConfigurationAck {}

#[derive(Clone, PartialEq, Message)]
pub struct Secret {
    #[prost(bytes = "vec", required, tag = "1")]
    pub secret: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SecretAck {
    #[prost(bytes = "vec", required, tag = "1")]
    pub secret: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Varint-Length-Prefixed Protobuf Framing (shared by Pairing & Remote v2)
// ---------------------------------------------------------------------------

/// Writes a protobuf message prefixed by its unsigned base-128 varint length.
pub async fn write_varint_framed<W, M>(writer: &mut W, msg: &M) -> CoreResult<()>
where
    W: AsyncWrite + Unpin,
    M: Message,
{
    let mut buf = Vec::with_capacity(msg.encoded_len() + 5);
    msg.encode_length_delimited(&mut buf)
        .map_err(|e| CoreError::Protocol(format!("protobuf encode error: {e}")))?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single varint-length-delimited protobuf message from `reader`.
pub async fn read_varint_framed<R, M>(reader: &mut R) -> CoreResult<M>
where
    R: AsyncRead + Unpin,
    M: Message + Default,
{
    let mut len: usize = 0;
    let mut shift: u32 = 0;
    loop {
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).await?;
        let b = byte[0];
        len |= ((b & 0x7F) as usize)
            .checked_shl(shift)
            .ok_or_else(|| CoreError::Protocol("varint overflow".into()))?;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            return Err(CoreError::Protocol("varint length too long".into()));
        }
    }
    if len > MAX_PROTO_FRAME_BYTES {
        return Err(CoreError::Protocol(format!(
            "frame length {len} exceeds limit {MAX_PROTO_FRAME_BYTES}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    M::decode(payload.as_slice())
        .map_err(|e| CoreError::Protocol(format!("protobuf decode error: {e}")))
}

// ---------------------------------------------------------------------------
// Cryptographic Secret Derivation & Local Checksum Verification
// ---------------------------------------------------------------------------

/// Computes and locally verifies the 32-byte Polo v2 pairing secret from the 6-char hex PIN.
///
/// Formula (Google Polo v2):
/// `SHA-256(client_mod_be || client_exp_be || server_mod_be || server_exp_be || hex_decode(code[2..6]))`
///
/// The first byte of the digest MUST match `hex_decode(code[0..2])[0]`.
pub fn compute_and_verify_secret(
    client_cert_der: &[u8],
    server_cert_der: &[u8],
    pairing_code: &str,
) -> CoreResult<[u8; 32]> {
    let trimmed = pairing_code.trim();
    if trimmed.len() != 6 {
        return Err(CoreError::InvalidPairingCode(
            "pairing code must be exactly 6 hexadecimal characters".into(),
        ));
    }
    let code_bytes = decode_hex_3bytes(trimmed)?;
    let (client_mod, client_exp) = extract_rsa_pub_components(client_cert_der)?;
    let (server_mod, server_exp) = extract_rsa_pub_components(server_cert_der)?;

    let mut hasher = Sha256::new();
    hasher.update(&client_mod);
    hasher.update(&client_exp);
    hasher.update(&server_mod);
    hasher.update(&server_exp);
    hasher.update(&code_bytes[1..3]);
    let digest: [u8; 32] = hasher.finalize().into();

    if digest[0] != code_bytes[0] {
        return Err(CoreError::InvalidPairingCode(
            "pairing code checksum mismatch (check for typos on TV screen)".into(),
        ));
    }
    Ok(digest)
}

fn decode_hex_3bytes(hex: &str) -> CoreResult<[u8; 3]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 6 {
        return Err(CoreError::InvalidPairingCode(
            "expected 6 hex characters".into(),
        ));
    }
    let mut out = [0u8; 3];
    for i in 0..3 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> CoreResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::InvalidPairingCode(
            "pairing code must contain only hexadecimal characters (0-9, A-F)".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Active Pairing Session (Port 6467)
// ---------------------------------------------------------------------------

/// Result produced upon successful `SecretAck` from the TV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingOutcome {
    pub server_cert_sha256: String,
    pub server_name: Option<String>,
    pub cert_common_name: Option<String>,
}

/// Live TLS 1.2 pairing session waiting for the user to enter the 6-char hex code shown on TV.
pub struct PairingSession {
    stream: TlsStream<TcpStream>,
    client_cert_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_name: Option<String>,
}

impl PairingSession {
    /// Connects to the TV pairing port (default 6467), completes PairingRequest -> Options ->
    /// Configuration, and stops once the TV displays the 6-character hex verification code.
    pub async fn start(
        addr: SocketAddr,
        client_name: &str,
        identity: &ClientIdentity,
        op_timeout: Duration,
    ) -> CoreResult<Self> {
        let timeout_ms = op_timeout.as_millis() as u64;

        // Plain TCP connect first to distinguish unreachable port from TLS errors.
        let tcp = timeout(op_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        let _ = tcp.set_nodelay(true);

        let (verifier, captured_cert_slot) = PairingCertCaptureVerifier::new();
        let tls_cfg = build_tls12_client_config(identity, std::sync::Arc::new(verifier))?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::IpAddress(addr.ip().into());

        let mut stream = timeout(op_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))?
            .map_err(|e| CoreError::Tls(format!("pairing TLS 1.2 handshake failed: {e}")))?;

        let server_cert_der = captured_cert_slot
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| CoreError::Tls("TV did not present a server certificate".into()))?;

        // Step 1: PairingRequest
        let req = OuterMessage {
            protocol_version: PAIRING_PROTOCOL_VERSION,
            status: STATUS_OK,
            pairing_request: Some(PairingRequest {
                service_name: PAIRING_SERVICE_NAME.to_string(),
                client_name: Some(client_name.to_string()),
            }),
            pairing_request_ack: None,
            options: None,
            configuration: None,
            configuration_ack: None,
            secret: None,
            secret_ack: None,
        };
        timeout(op_timeout, write_varint_framed(&mut stream, &req))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;

        let ack: OuterMessage = timeout(op_timeout, read_varint_framed(&mut stream))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        ensure_status_ok(&ack)?;
        let tv_server_name = ack
            .pairing_request_ack
            .ok_or_else(|| CoreError::Protocol("expected PairingRequestAck".into()))?
            .server_name;

        // Step 2: Options (6-character hexadecimal code, client = INPUT)
        let opts = OuterMessage {
            protocol_version: PAIRING_PROTOCOL_VERSION,
            status: STATUS_OK,
            pairing_request: None,
            pairing_request_ack: None,
            options: Some(Options {
                input_encodings: vec![Encoding {
                    r#type: ENCODING_TYPE_HEXADECIMAL,
                    symbol_length: 6,
                }],
                output_encodings: Vec::new(),
                preferred_role: Some(ROLE_TYPE_INPUT),
            }),
            configuration: None,
            configuration_ack: None,
            secret: None,
            secret_ack: None,
        };
        timeout(op_timeout, write_varint_framed(&mut stream, &opts))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;

        let tv_opts: OuterMessage = timeout(op_timeout, read_varint_framed(&mut stream))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        ensure_status_ok(&tv_opts)?;
        if tv_opts.options.is_none() {
            return Err(CoreError::Protocol("expected server Options".into()));
        }

        // Step 3: Configuration
        let cfg = OuterMessage {
            protocol_version: PAIRING_PROTOCOL_VERSION,
            status: STATUS_OK,
            pairing_request: None,
            pairing_request_ack: None,
            options: None,
            configuration: Some(Configuration {
                encoding: Encoding {
                    r#type: ENCODING_TYPE_HEXADECIMAL,
                    symbol_length: 6,
                },
                client_role: ROLE_TYPE_INPUT,
            }),
            configuration_ack: None,
            secret: None,
            secret_ack: None,
        };
        timeout(op_timeout, write_varint_framed(&mut stream, &cfg))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;

        let cfg_ack: OuterMessage = timeout(op_timeout, read_varint_framed(&mut stream))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        ensure_status_ok(&cfg_ack)?;
        if cfg_ack.configuration_ack.is_none() {
            return Err(CoreError::Protocol("expected ConfigurationAck".into()));
        }

        Ok(Self {
            stream,
            client_cert_der: identity.cert_der().to_vec(),
            server_cert_der,
            server_name: tv_server_name,
        })
    }

    /// Submits the 6-character hex PIN entered by the user.
    ///
    /// Performs local checksum verification before touching the wire so typos can be retried
    /// without killing the pairing session.
    pub async fn submit_code(
        &mut self,
        pairing_code: &str,
        op_timeout: Duration,
    ) -> CoreResult<PairingOutcome> {
        let timeout_ms = op_timeout.as_millis() as u64;
        let secret_hash =
            compute_and_verify_secret(&self.client_cert_der, &self.server_cert_der, pairing_code)?;

        let secret_msg = OuterMessage {
            protocol_version: PAIRING_PROTOCOL_VERSION,
            status: STATUS_OK,
            pairing_request: None,
            pairing_request_ack: None,
            options: None,
            configuration: None,
            configuration_ack: None,
            secret: Some(Secret {
                secret: secret_hash.to_vec(),
            }),
            secret_ack: None,
        };

        timeout(op_timeout, write_varint_framed(&mut self.stream, &secret_msg))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;

        let ack: OuterMessage = timeout(op_timeout, read_varint_framed(&mut self.stream))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        ensure_status_ok(&ack)?;
        if ack.secret_ack.is_none() {
            return Err(CoreError::Protocol("expected SecretAck".into()));
        }

        let _ = self.stream.shutdown().await;

        Ok(PairingOutcome {
            server_cert_sha256: cert_sha256_hex(&self.server_cert_der),
            server_name: self.server_name.clone(),
            cert_common_name: extract_cert_common_name(&self.server_cert_der),
        })
    }
}

fn ensure_status_ok(msg: &OuterMessage) -> CoreResult<()> {
    if msg.status != STATUS_OK {
        return Err(CoreError::PairingRejected(msg.status));
    }
    Ok(())
}
