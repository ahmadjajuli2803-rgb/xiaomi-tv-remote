//! Cryptographic identity, minimal pure-Rust X.509 DER builder, TLS 1.2 client config,
//! and TOFU server certificate pinning for Android TV Remote Protocol v2.

use std::fmt;
use std::sync::{Arc, Mutex};

use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::error::{CoreError, CoreResult};

/// Persistent RSA-2048 client identity used for Android TV Remote v2 mTLS.
///
/// `Debug` redacts the private key bytes so credentials can never leak into logs.
#[derive(Clone)]
pub struct ClientIdentity {
    private_key_pkcs8_der: Vec<u8>,
    cert_der: Vec<u8>,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("private_key_pkcs8_der", &"[REDACTED]")
            .field("cert_sha256", &cert_sha256_hex(&self.cert_der))
            .finish()
    }
}

impl ClientIdentity {
    /// Generates a new RSA-2048 keypair and self-signed X.509 v3 certificate in pure Rust.
    pub fn generate(common_name: &str) -> CoreResult<Self> {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| CoreError::Crypto(format!("RSA keygen failed: {e}")))?;

        let pkcs8_doc = private_key
            .to_pkcs8_der()
            .map_err(|e| CoreError::Crypto(format!("PKCS#8 encode failed: {e}")))?;
        let spki_doc = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| CoreError::Crypto(format!("SPKI encode failed: {e}")))?;

        let cert_der = build_self_signed_x509_v3(&private_key, spki_doc.as_bytes(), common_name)?;

        Ok(Self {
            private_key_pkcs8_der: pkcs8_doc.as_bytes().to_vec(),
            cert_der,
        })
    }

    /// Reconstructs an existing identity from persisted PKCS#8 private key DER and X.509 cert DER.
    pub fn from_der(private_key_pkcs8_der: Vec<u8>, cert_der: Vec<u8>) -> CoreResult<Self> {
        // Validate key and certificate structure eagerly without logging key material.
        let _ = RsaPrivateKey::from_pkcs8_der(&private_key_pkcs8_der)
            .map_err(|e| CoreError::Crypto(format!("invalid PKCS#8 key: {e}")))?;
        let _ = extract_rsa_pub_components(&cert_der)?;
        Ok(Self {
            private_key_pkcs8_der,
            cert_der,
        })
    }

    pub fn private_key_pkcs8_der(&self) -> &[u8] {
        &self.private_key_pkcs8_der
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn cert_sha256(&self) -> String {
        cert_sha256_hex(&self.cert_der)
    }
}

/// Computes lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Extracts big-endian RSA `(modulus, exponent)` bytes without leading zero padding,
/// matching Google Polo / Android TV Remote v2 (`_int_to_bytes`) specification.
pub fn extract_rsa_pub_components(cert_der: &[u8]) -> CoreResult<(Vec<u8>, Vec<u8>)> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| CoreError::Crypto(format!("invalid X.509 DER certificate: {e}")))?;
    let parsed_key = cert
        .public_key()
        .parsed()
        .map_err(|e| CoreError::Crypto(format!("failed to parse public key: {e}")))?;

    match parsed_key {
        PublicKey::RSA(rsa_pub) => {
            let modulus = strip_leading_zeros(rsa_pub.modulus);
            let exponent = strip_leading_zeros(rsa_pub.exponent);
            if modulus.is_empty() || exponent.is_empty() {
                return Err(CoreError::Crypto("empty RSA public key components".into()));
            }
            Ok((modulus.to_vec(), exponent.to_vec()))
        }
        _ => Err(CoreError::Crypto(
            "expected RSA public key in X.509 certificate".into(),
        )),
    }
}

/// Extracts Subject Common Name (CN) from a TV's X.509 certificate if present.
/// Android TV Remote Service uses `CN=atvremote/<board>/<device>/<model>/<MAC>`.
pub fn extract_cert_common_name(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(|s| s.to_string());
    cn
}

#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> Arc<CryptoProvider> {
    // Android TV Remote Service uses TLS 1.2 (classical RSA/ECDHE), not PQ TLS 1.3;
    // `ring` avoids CMake/aws-lc-rs overhead and keeps the Android `.so` minimal.
    Arc::new(rustls::crypto::ring::default_provider())
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

/// Builds a `rustls::ClientConfig` pinned strictly to TLS 1.2 (required by Android TV
/// Remote Service's Netty TLS 1.2 server) with client certificate authentication.
pub fn build_tls12_client_config(
    identity: &ClientIdentity,
    verifier: Arc<dyn ServerCertVerifier>,
) -> CoreResult<Arc<ClientConfig>> {
    let provider = ring_crypto_provider();
    let cert_chain = vec![CertificateDer::from(identity.cert_der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        identity.private_key_pkcs8_der().to_vec(),
    ));

    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|e| CoreError::Tls(format!("TLS 1.2 config error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert_chain, key_der)
        .map_err(|e| CoreError::Tls(format!("client cert setup failed: {e}")))?;

    Ok(Arc::new(config))
}

/// Verifier used ONLY during pairing (port 6467) to capture the TV's self-signed X.509 DER
/// so the Polo SHA-256 secret challenge binds both certificates cryptographically.
#[derive(Debug)]
pub struct PairingCertCaptureVerifier {
    provider: Arc<CryptoProvider>,
    captured_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl PairingCertCaptureVerifier {
    pub fn new() -> (Self, Arc<Mutex<Option<Vec<u8>>>>) {
        let slot = Arc::new(Mutex::new(None));
        let verifier = Self {
            provider: ring_crypto_provider(),
            captured_der: Arc::clone(&slot),
        };
        (verifier, slot)
    }
}

impl ServerCertVerifier for PairingCertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Ensure certificate is well-formed X.509 with RSA public key.
        extract_rsa_pub_components(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if let Ok(mut guard) = self.captured_der.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifier used for Control sessions (port 6466). Enforces strict TOFU certificate pinning:
/// rejects any server whose certificate SHA-256 differs from the pinned TV fingerprint.
#[derive(Debug)]
pub struct PinnedCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_sha256_hex: String,
    mismatch_flag: Arc<Mutex<bool>>,
}

impl PinnedCertVerifier {
    pub fn new(expected_sha256_hex: String) -> (Self, Arc<Mutex<bool>>) {
        let flag = Arc::new(Mutex::new(false));
        let verifier = Self {
            provider: ring_crypto_provider(),
            expected_sha256_hex: expected_sha256_hex.to_ascii_lowercase(),
            mismatch_flag: Arc::clone(&flag),
        };
        (verifier, flag)
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_sha256_hex(end_entity.as_ref());
        if actual != self.expected_sha256_hex {
            if let Ok(mut guard) = self.mismatch_flag.lock() {
                *guard = true;
            }
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust ASN.1 DER X.509 v3 Self-Signed Certificate Builder
// ---------------------------------------------------------------------------

fn build_self_signed_x509_v3(
    private_key: &RsaPrivateKey,
    spki_der: &[u8],
    common_name: &str,
) -> CoreResult<Vec<u8>> {
    // Version [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_explicit(0, &der_integer_u8(2));

    // Random 8-byte positive serial number
    let mut serial = [0u8; 8];
    rand::RngCore::fill_bytes(&mut OsRng, &mut serial);
    serial[0] &= 0x7F;
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let serial_number = der_tlv(0x02, &serial);

    // AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
    let sig_alg_oid = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    let sig_alg = der_sequence(&[der_tlv(0x06, &sig_alg_oid), vec![0x05, 0x00]]);

    // Name: CN = common_name (OID 2.5.4.3 = 55 04 03)
    let cn_atv = der_sequence(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0C, common_name.as_bytes()), // UTF8String
    ]);
    let name = der_sequence(&[der_tlv(0x31, &cn_atv)]); // SET

    // Validity: 2020-01-01T00:00:00Z to 2049-12-31T23:59:59Z (UTCTime)
    let validity = der_sequence(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"491231235959Z"),
    ]);

    // TBSCertificate
    let tbs = der_sequence(&[
        version,
        serial_number,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki_der.to_vec(),
    ]);

    // Sign TBSCertificate with RSASSA-PKCS1-v1_5 + SHA-256
    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    let signature = signing_key.sign(&tbs);
    let sig_bytes = signature.to_bytes();

    // BIT STRING (0 unused bits prefix + signature bytes)
    let mut bit_string_val = Vec::with_capacity(1 + sig_bytes.len());
    bit_string_val.push(0x00);
    bit_string_val.extend_from_slice(&sig_bytes);
    let sig_bit_string = der_tlv(0x03, &bit_string_val);

    Ok(der_sequence(&[tbs, sig_alg, sig_bit_string]))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, inner)
}

fn der_integer_u8(val: u8) -> Vec<u8> {
    der_tlv(0x02, &[val])
}
