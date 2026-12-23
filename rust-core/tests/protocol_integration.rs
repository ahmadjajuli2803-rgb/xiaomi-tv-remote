//! Automated unit & mock-TV integration tests for `xiaomi-tv-remote-core`.
//!
//! IMPORTANT: Mock TV tests verify protocol framing, TLS 1.2 mTLS, certificate pinning,
//! Polo v2 cryptography, timeout handling, and controlled reconnection logic.
//! Per PRD §10, mock tests MUST NEVER be presented as proof of compatibility with
//! untested physical Xiaomi TV hardware.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use xiaomi_tv_remote_core::commands::{ascii_char_to_android_key, KeyAction, RemoteKey};
use xiaomi_tv_remote_core::connection::{
    compute_backoff_delay, spawn_connection_manager, ConnectionState, CoreCommand, CoreEvent,
    ManagerConfig,
};
use xiaomi_tv_remote_core::discovery::mdns::{
    build_ptr_query, MdnsCollector, SERVICE_ANDROID_TV_REMOTE_V2, SERVICE_GOOGLE_CAST,
};
use xiaomi_tv_remote_core::discovery::{correlate_mdns_services, manual_ip_device};
use xiaomi_tv_remote_core::error::CoreError;
use xiaomi_tv_remote_core::pairing::{
    compute_and_verify_secret, read_varint_framed, write_varint_framed, ConfigurationAck,
    OuterMessage, PairingRequestAck, PairingSession, SecretAck, PAIRING_PROTOCOL_VERSION,
    STATUS_BAD_SECRET, STATUS_OK,
};
use xiaomi_tv_remote_core::protocols::android_tv_remote::{
    build_ime_batch_edit_message, build_key_inject_message, AndroidTvRemoteV2Adapter,
    RemoteConfigure, RemoteDeviceInfo, RemoteMessage, RemotePingRequest, RemoteSetActive,
    RemoteSetVolumeLevel, RemoteStart, DIRECTION_END_LONG, DIRECTION_SHORT, DIRECTION_START_LONG,
    FEATURE_KEY, FEATURE_PING, FEATURE_VOLUME,
};
use xiaomi_tv_remote_core::protocols::milink::{
    decode_frame, encode_heartbeat_frame, encode_send_key_frame, MiLinkAdapter, MiLinkInboundFrame,
    MiLinkKeyEvent, FRAME_TYPE_HEARTBEAT, FRAME_TYPE_SEND_KEY, KEY_ACTION_DOWN, KEY_ACTION_UP,
    SEND_KEY_CODE_REQUEST, SEND_KEY_CODE_RESPONSE,
};
use xiaomi_tv_remote_core::protocols::{
    probe_and_select_protocol, AdapterEvent, DeviceEndpoint, ProtocolKind, TvProtocolAdapter,
};
use xiaomi_tv_remote_core::security::{
    cert_sha256_hex, extract_rsa_pub_components, ClientIdentity,
};
use xiaomi_tv_remote_core::storage::DeviceStore;

// ---------------------------------------------------------------------------
// Test Helpers: Mock TLS 1.2 Server Config (Accepts Self-Signed Client Certs)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct AcceptAnyClientCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for AcceptAnyClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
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
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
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

#[allow(deprecated)]
fn build_mock_tv_tls12_acceptor(tv_identity: &ClientIdentity) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = Arc::new(AcceptAnyClientCertVerifier {
        provider: Arc::clone(&provider),
    });
    let cert_chain = vec![CertificateDer::from(tv_identity.cert_der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        tv_identity.private_key_pkcs8_der().to_vec(),
    ));
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key_der)
        .unwrap();
    TlsAcceptor::from(Arc::new(server_cfg))
}

/// Computes the exact 6-char hex PIN a real TV would display for `(client_cert, tv_cert, nonce_2bytes)`.
fn derive_tv_pairing_code(
    client_cert_der: &[u8],
    tv_cert_der: &[u8],
    nonce: [u8; 2],
) -> (String, [u8; 32]) {
    let (cm, ce) = extract_rsa_pub_components(client_cert_der).unwrap();
    let (sm, se) = extract_rsa_pub_components(tv_cert_der).unwrap();
    let mut h = Sha256::new();
    h.update(&cm);
    h.update(&ce);
    h.update(&sm);
    h.update(&se);
    h.update(&nonce);
    let digest: [u8; 32] = h.finalize().into();
    let code = format!("{:02X}{:02X}{:02X}", digest[0], nonce[0], nonce[1]);
    (code, digest)
}

// ---------------------------------------------------------------------------
// 1. Device Discovery Tests (mDNS + Xiaomi Fingerprinting + Manual IP)
// ---------------------------------------------------------------------------

fn encode_dns_labels(out: &mut Vec<u8>, name: &str) {
    for part in name.split('.') {
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.push(0);
}

fn push_dns_rr(out: &mut Vec<u8>, name: &str, rr_type: u16, rdata: &[u8]) {
    encode_dns_labels(out, name);
    out.extend_from_slice(&rr_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&120u32.to_be_bytes()); // TTL
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

#[test]
fn test_mdns_query_and_response_correlation() {
    let query = build_ptr_query(&[SERVICE_ANDROID_TV_REMOTE_V2, SERVICE_GOOGLE_CAST]);
    assert_eq!(u16::from_be_bytes([query[4], query[5]]), 2); // QDCOUNT = 2

    // Build synthetic mDNS response with both _androidtvremote2._tcp and _googlecast._tcp for one TV
    let mut resp = Vec::new();
    resp.extend_from_slice(&0u16.to_be_bytes()); // ID
    resp.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // QD
    resp.extend_from_slice(&7u16.to_be_bytes()); // AN = 7 records
    resp.extend_from_slice(&0u16.to_be_bytes()); // NS
    resp.extend_from_slice(&0u16.to_be_bytes()); // AR

    let atv_inst = "LivingRoomTV._androidtvremote2._tcp.local";
    let cast_inst = "MiTV-Cast._googlecast._tcp.local";
    let host = "mitv-living.local";

    // PTR for _androidtvremote2._tcp.local
    let mut ptr_atv = Vec::new();
    encode_dns_labels(&mut ptr_atv, atv_inst);
    push_dns_rr(&mut resp, SERVICE_ANDROID_TV_REMOTE_V2, 12, &ptr_atv);

    // SRV for ATV instance (port 6466)
    let mut srv_atv = vec![0, 0, 0, 0, (6466u16 >> 8) as u8, (6466u16 & 0xFF) as u8];
    encode_dns_labels(&mut srv_atv, host);
    push_dns_rr(&mut resp, atv_inst, 33, &srv_atv);

    // TXT for ATV instance: bt=AA:BB:CC:DD:EE:FF
    let txt_bt = b"bt=AA:BB:CC:DD:EE:FF";
    let mut txt_atv = vec![txt_bt.len() as u8];
    txt_atv.extend_from_slice(txt_bt);
    push_dns_rr(&mut resp, atv_inst, 16, &txt_atv);

    // PTR for _googlecast._tcp.local
    let mut ptr_cast = Vec::new();
    encode_dns_labels(&mut ptr_cast, cast_inst);
    push_dns_rr(&mut resp, SERVICE_GOOGLE_CAST, 12, &ptr_cast);

    // SRV for Cast instance (port 8009)
    let mut srv_cast = vec![0, 0, 0, 0, (8009u16 >> 8) as u8, (8009u16 & 0xFF) as u8];
    encode_dns_labels(&mut srv_cast, host);
    push_dns_rr(&mut resp, cast_inst, 33, &srv_cast);

    // TXT for Cast instance: md=MiTV-AXSO0, fn=Xiaomi Living Room
    let mut txt_cast = Vec::new();
    for entry in [b"md=MiTV-AXSO0".as_slice(), b"fn=Xiaomi Living Room".as_slice()] {
        txt_cast.push(entry.len() as u8);
        txt_cast.extend_from_slice(entry);
    }
    push_dns_rr(&mut resp, cast_inst, 16, &txt_cast);

    // A record for mitv-living.local -> 192.168.1.42
    push_dns_rr(&mut resp, host, 1, &[192, 168, 1, 42]);

    let mut collector = MdnsCollector::default();
    collector.ingest_packet(&resp);
    let services = collector.resolve_services();
    assert_eq!(services.len(), 2);

    let devices = correlate_mdns_services(&services);
    assert_eq!(devices.len(), 1);
    let tv = &devices[0];
    assert_eq!(tv.ip, "192.168.1.42");
    assert_eq!(tv.name, "Xiaomi Living Room");
    assert_eq!(tv.model.as_deref(), Some("MiTV-AXSO0"));
    assert_eq!(tv.bluetooth_mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    assert!(tv.has_atv_remote_v2_mdns);
    assert!(tv.has_googlecast_mdns);
    assert!(tv.is_xiaomi_hint);
}

#[test]
fn test_manual_ip_validation() {
    let ok = manual_ip_device("192.168.1.50", Some("Bedroom TV")).unwrap();
    assert_eq!(ok.ip, "192.168.1.50");
    assert_eq!(ok.name, "Bedroom TV");

    let err = manual_ip_device("not-an-ip", None).unwrap_err();
    assert!(matches!(err, CoreError::InvalidAddress(_)));
}

// ---------------------------------------------------------------------------
// 2. Command Encoding Tests (MiLink TLV & Android TV Remote v2 Protobuf)
// ---------------------------------------------------------------------------

#[test]
fn test_milink_send_key_wire_encoding_golden() {
    assert_eq!(encode_heartbeat_frame(), [2, 0, 0]);

    let frame = encode_send_key_frame(
        0x0000_0007,
        MiLinkKeyEvent::new(RemoteKey::Up.to_android_keycode(), KEY_ACTION_DOWN, 0, 3),
    );
    // Header: type=4, payload_len = 1 + 4 + 2 + 58 = 65 (0x0041)
    assert_eq!(frame[0], FRAME_TYPE_SEND_KEY);
    assert_eq!(u16::from_be_bytes([frame[1], frame[2]]), 65);
    assert_eq!(frame[3], SEND_KEY_CODE_REQUEST);
    assert_eq!(u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]), 7);
    assert_eq!(u16::from_be_bytes([frame[8], frame[9]]), 58);

    // Verify critical TLV invariants: tag 3 = keyCode(19), tag 5 = repeatCount(3), tag 7 & 8 = 0i64
    let tlv = &frame[10..];
    assert_eq!(tlv.len(), 58);
    // Tag 2 (action=0) at offset 5..10
    assert_eq!(tlv[5], 2);
    assert_eq!(i32::from_be_bytes([tlv[6], tlv[7], tlv[8], tlv[9]]), KEY_ACTION_DOWN);
    // Tag 3 (keyCode=19) at offset 10..15
    assert_eq!(tlv[10], 3);
    assert_eq!(i32::from_be_bytes([tlv[11], tlv[12], tlv[13], tlv[14]]), 19);
    // Tag 5 (repeatCount=3) at offset 20..25
    assert_eq!(tlv[20], 5);
    assert_eq!(i32::from_be_bytes([tlv[21], tlv[22], tlv[23], tlv[24]]), 3);
    // Tag 7 (downTime=0i64) at offset 30..39
    assert_eq!(tlv[30], 7);
    assert_eq!(&tlv[31..39], &[0u8; 8]);
    // Tag 8 (eventTime=0i64) at offset 39..48
    assert_eq!(tlv[39], 8);
    assert_eq!(&tlv[40..48], &[0u8; 8]);
    // Tag 10 (deviceId=-1) at offset 48..53
    assert_eq!(tlv[48], 10);
    assert_eq!(i32::from_be_bytes([tlv[49], tlv[50], tlv[51], tlv[52]]), -1);
    // Tag 11 (source=0x101) at offset 53..58
    assert_eq!(tlv[53], 11);
    assert_eq!(i32::from_be_bytes([tlv[54], tlv[55], tlv[56], tlv[57]]), 0x0101);

    // Verify ACK decode
    let ack_payload = vec![SEND_KEY_CODE_RESPONSE, 0, 0, 0, 7];
    assert_eq!(
        decode_frame(FRAME_TYPE_SEND_KEY, ack_payload).unwrap(),
        MiLinkInboundFrame::KeyAck { id: 7 }
    );

    // Unsupported non-ASCII char on MiLink is rejected cleanly
    assert!(matches!(
        ascii_char_to_android_key('é'),
        Err(CoreError::UnsupportedCharacters(_))
    ));
}

#[tokio::test]
async fn test_atv_v2_protobuf_command_encoding_roundtrip() {
    let msg = build_key_inject_message(RemoteKey::VolumeUp, KeyAction::HoldStart);
    let mut wire = Vec::new();
    write_varint_framed(&mut wire, &msg).await.unwrap();

    let mut cursor = std::io::Cursor::new(wire);
    let decoded: RemoteMessage = read_varint_framed(&mut cursor).await.unwrap();
    let inj = decoded.remote_key_inject.unwrap();
    assert_eq!(inj.key_code, 24);
    assert_eq!(inj.direction, DIRECTION_START_LONG);

    let ime_msg = build_ime_batch_edit_message(2, 5, "xiaomi");
    let mut ime_wire = Vec::new();
    write_varint_framed(&mut ime_wire, &ime_msg).await.unwrap();
    let mut ime_cursor = std::io::Cursor::new(ime_wire);
    let ime_dec: RemoteMessage = read_varint_framed(&mut ime_cursor).await.unwrap();
    let batch = ime_dec.remote_ime_batch_edit.unwrap();
    assert_eq!(batch.ime_counter, 2);
    assert_eq!(batch.field_counter, 5);
    assert_eq!(
        batch.edit_info[0].text_field_status.as_ref().unwrap().value,
        "xiaomi"
    );
}

// ---------------------------------------------------------------------------
// 3. Protocol Selection & Unsupported Device Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_protocol_selection_and_unsupported_devices() {
    // Allocate unused closed ports by binding then dropping
    let closed_a = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let closed_b = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let closed_c = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();

    // Case A: Neither MiLink nor ATV2 open -> UnsupportedDevice
    let unsupported_ep = DeviceEndpoint {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        milink_port: closed_a,
        atv_control_port: closed_b,
        atv_pairing_port: closed_c,
    };
    let res = probe_and_select_protocol(unsupported_ep, None, true, Duration::from_millis(200)).await;
    assert!(matches!(res, Err(CoreError::UnsupportedDevice)));

    // Case B: Non-MiLink HTTP banner on 6091 + ATV2 port open -> rejects MiLink, selects AndroidTvRemoteV2
    let fake_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_http_port = fake_http.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = fake_http.accept().await {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });

    let atv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let atv_port = atv_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = atv_listener.accept().await;
    });

    let ep_fallback = DeviceEndpoint {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        milink_port: fake_http_port,
        atv_control_port: atv_port,
        atv_pairing_port: closed_c,
    };
    let report = probe_and_select_protocol(ep_fallback, None, true, Duration::from_millis(300))
        .await
        .unwrap();
    assert!(!report.milink_available);
    assert!(report.atv_v2_available);
    assert_eq!(report.selected, Some(ProtocolKind::AndroidTvRemoteV2));

    // Case C: Real MiLink heartbeat responder on milink_port -> selects MiLink
    let milink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let milink_port = milink_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = milink_listener.accept().await {
            let mut hdr = [0u8; 3];
            if s.read_exact(&mut hdr).await.is_ok() && hdr[0] == FRAME_TYPE_HEARTBEAT {
                let _ = s.write_all(&encode_heartbeat_frame()).await;
            }
        }
    });

    let ep_milink = DeviceEndpoint {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        milink_port,
        atv_control_port: closed_b,
        atv_pairing_port: closed_c,
    };
    let report_ml = probe_and_select_protocol(ep_milink, None, true, Duration::from_millis(300))
        .await
        .unwrap();
    assert!(report_ml.milink_available);
    assert_eq!(report_ml.selected, Some(ProtocolKind::MiLink));
}

// ---------------------------------------------------------------------------
// 4. Full TLS 1.2 Polo v2 Pairing Tests (Valid, Local Typo Retry, Bad Secret)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_atv_v2_tls12_pairing_handshake_and_typo_check() {
    let client_id = ClientIdentity::generate("TestPhone").unwrap();
    let tv_id = ClientIdentity::generate("atvremote/mi/ax/MiTV/AA:BB:CC:DD:EE:FF").unwrap();
    let tv_fp = cert_sha256_hex(tv_id.cert_der());

    let nonce = [0xAB, 0xCD];
    let (valid_code, expected_secret) =
        derive_tv_pairing_code(client_id.cert_der(), tv_id.cert_der(), nonce);

    // Sanity check standalone secret helper
    assert_eq!(
        compute_and_verify_secret(client_id.cert_der(), tv_id.cert_der(), &valid_code).unwrap(),
        expected_secret
    );

    let acceptor = build_mock_tv_tls12_acceptor(&tv_id);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Spawn mock Android TV pairing server
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();

        let m1: OuterMessage = read_varint_framed(&mut tls).await.unwrap();
        assert!(m1.pairing_request.is_some());
        write_varint_framed(
            &mut tls,
            &OuterMessage {
                protocol_version: PAIRING_PROTOCOL_VERSION,
                status: STATUS_OK,
                pairing_request_ack: Some(PairingRequestAck {
                    server_name: Some("Mock Xiaomi TV".into()),
                }),
                pairing_request: None,
                options: None,
                configuration: None,
                configuration_ack: None,
                secret: None,
                secret_ack: None,
            },
        )
        .await
        .unwrap();

        let m2: OuterMessage = read_varint_framed(&mut tls).await.unwrap();
        assert!(m2.options.is_some());
        write_varint_framed(&mut tls, &m2).await.unwrap();

        let m3: OuterMessage = read_varint_framed(&mut tls).await.unwrap();
        assert!(m3.configuration.is_some());
        write_varint_framed(
            &mut tls,
            &OuterMessage {
                protocol_version: PAIRING_PROTOCOL_VERSION,
                status: STATUS_OK,
                configuration_ack: Some(ConfigurationAck {}),
                pairing_request: None,
                pairing_request_ack: None,
                options: None,
                configuration: None,
                secret: None,
                secret_ack: None,
            },
        )
        .await
        .unwrap();

        let m4: OuterMessage = read_varint_framed(&mut tls).await.unwrap();
        let got_secret = m4.secret.unwrap().secret;
        let status = if got_secret == expected_secret {
            STATUS_OK
        } else {
            STATUS_BAD_SECRET
        };
        write_varint_framed(
            &mut tls,
            &OuterMessage {
                protocol_version: PAIRING_PROTOCOL_VERSION,
                status,
                secret_ack: Some(SecretAck { secret: got_secret }),
                pairing_request: None,
                pairing_request_ack: None,
                options: None,
                configuration: None,
                configuration_ack: None,
                secret: None,
            },
        )
        .await
        .unwrap();
    });

    let mut session = PairingSession::start(addr, "PixelTest", &client_id, Duration::from_secs(3))
        .await
        .unwrap();

    // First submit a typo (flip first hex char): MUST fail locally WITHOUT closing the session!
    let bad_first = if valid_code.starts_with('0') { '1' } else { '0' };
    let typo_code = format!("{bad_first}{}", &valid_code[1..]);
    let typo_err = session
        .submit_code(&typo_code, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(typo_err, CoreError::InvalidPairingCode(_)));

    // Now submit the real code on the same live pairing session -> succeeds and pins TV cert!
    let outcome = session
        .submit_code(&valid_code, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(outcome.server_cert_sha256, tv_fp);
    assert_eq!(outcome.server_name.as_deref(), Some("Mock Xiaomi TV"));
    assert_eq!(
        outcome.cert_common_name.as_deref(),
        Some("atvremote/mi/ax/MiTV/AA:BB:CC:DD:EE:FF")
    );
}

// ---------------------------------------------------------------------------
// 5. TLS 1.2 Control Session, Cert Pinning, Ping Echo, Key Hold & Capability Gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_atv_v2_tls12_control_pinning_ping_and_capabilities() {
    let client_id = ClientIdentity::generate("TestPhone").unwrap();
    let tv_id = ClientIdentity::generate("MockXiaomiATV2").unwrap();
    let tv_fp = cert_sha256_hex(tv_id.cert_der());
    let acceptor = build_mock_tv_tls12_acceptor(&tv_id);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server advertises PING + KEY + VOLUME, deliberately omitting POWER and IME
    let tv_features = FEATURE_PING | FEATURE_KEY | FEATURE_VOLUME;
    let (rx_keys_tx, mut rx_keys_rx) = mpsc::channel::<(i32, i32)>(16);
    let (pong_tx, mut pong_rx) = mpsc::channel::<i32>(4);

    let acceptor_clone = acceptor.clone();
    tokio::spawn(async move {
        // First connection will fail client-side cert pinning check; accept twice!
        for conn_idx in 0..2 {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor_clone.accept(tcp).await else {
                continue;
            };
            if conn_idx == 0 {
                // First attempt intentionally has wrong pinned cert on client -> TLS aborts.
                continue;
            }
            // Send RemoteConfigure
            write_varint_framed(
                &mut tls,
                &RemoteMessage {
                    remote_configure: Some(RemoteConfigure {
                        code1: tv_features,
                        device_info: Some(RemoteDeviceInfo {
                            model: "MiTV-MOOR2".into(),
                            vendor: "Xiaomi".into(),
                            unknown1: 1,
                            unknown2: "1".into(),
                            package_name: "com.google.android.tv.remote.service".into(),
                            app_version: "5.2".into(),
                        }),
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let cfg_reply: RemoteMessage = read_varint_framed(&mut tls).await.unwrap();
            assert_eq!(cfg_reply.remote_configure.unwrap().code1, tv_features);

            // Send RemoteSetActive
            write_varint_framed(
                &mut tls,
                &RemoteMessage {
                    remote_set_active: Some(RemoteSetActive { active: tv_features }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let _active_reply: RemoteMessage = read_varint_framed(&mut tls).await.unwrap();

            // Send initial volume + RemoteStart
            write_varint_framed(
                &mut tls,
                &RemoteMessage {
                    remote_set_volume_level: Some(RemoteSetVolumeLevel {
                        volume_max: 100,
                        volume_level: 35,
                        volume_muted: false,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            write_varint_framed(
                &mut tls,
                &RemoteMessage {
                    remote_start: Some(RemoteStart { started: true }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

            // Send a PingRequest to verify automatic PingResponse echo
            write_varint_framed(
                &mut tls,
                &RemoteMessage {
                    remote_ping_request: Some(RemotePingRequest { val1: 42, val2: 0 }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

            // Read pong + key events
            for _ in 0..4 {
                let Ok(m) = read_varint_framed::<_, RemoteMessage>(&mut tls).await else {
                    break;
                };
                if let Some(p) = m.remote_ping_response {
                    let _ = pong_tx.send(p.val1).await;
                }
                if let Some(k) = m.remote_key_inject {
                    let _ = rx_keys_tx.send((k.key_code, k.direction)).await;
                }
            }
        }
    });

    // Attempt 1: Wrong pinned certificate fingerprint MUST be rejected with CertificateMismatch
    let (ev_tx1, _ev_rx1) = mpsc::channel(16);
    let wrong_fp = "0".repeat(64);
    let mismatch = AndroidTvRemoteV2Adapter::connect(
        addr,
        &client_id,
        &wrong_fp,
        Duration::from_secs(3),
        ev_tx1,
    )
    .await;
    assert!(matches!(mismatch, Err(CoreError::CertificateMismatch)));

    // Attempt 2: Correct pinned certificate succeeds
    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let adapter = AndroidTvRemoteV2Adapter::connect(
        addr,
        &client_id,
        &tv_fp,
        Duration::from_secs(3),
        ev_tx,
    )
    .await
    .unwrap();

    // Verify capability matrix matches negotiated TV features (POWER=false, IME=false!)
    let caps = adapter.capabilities();
    assert!(caps.dpad && caps.ok && caps.volume && caps.mute);
    assert!(!caps.power);
    assert!(!caps.text_input);

    // Unsupported commands are rejected cleanly
    assert!(matches!(
        adapter.send_key(RemoteKey::Power, KeyAction::Tap).await,
        Err(CoreError::UnsupportedCommand(_))
    ));
    assert!(matches!(
        adapter.send_text("hello").await,
        Err(CoreError::UnsupportedCommand(_))
    ));

    // Verify automatic PingResponse(42)
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), pong_rx.recv())
            .await
            .unwrap(),
        Some(42)
    );

    // Send Tap, HoldStart, HoldEnd and verify exact wire keycodes & directions
    adapter.send_key(RemoteKey::Ok, KeyAction::Tap).await.unwrap();
    adapter
        .send_key(RemoteKey::VolumeUp, KeyAction::HoldStart)
        .await
        .unwrap();
    adapter
        .send_key(RemoteKey::VolumeUp, KeyAction::HoldEnd)
        .await
        .unwrap();

    assert_eq!(rx_keys_rx.recv().await, Some((23, DIRECTION_SHORT)));
    assert_eq!(rx_keys_rx.recv().await, Some((24, DIRECTION_START_LONG)));
    assert_eq!(rx_keys_rx.recv().await, Some((24, DIRECTION_END_LONG)));

    // Verify volume event propagated
    let mut saw_volume = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if matches!(
            ev,
            AdapterEvent::VolumeChanged {
                level: 35,
                max: 100,
                muted: false
            }
        ) {
            saw_volume = true;
        }
    }
    assert!(saw_volume);
    adapter.disconnect().await;
}

// ---------------------------------------------------------------------------
// 6. Experimental MiLink Mock TV: Hold Repeat + ACK Latency Measurement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_milink_adapter_hold_repeat_and_ack_latency() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = mpsc::channel::<(i32, i32, i32)>(32);

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 3];
        loop {
            if sock.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let ftype = hdr[0];
            let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            let mut payload = vec![0u8; len];
            if len > 0 && sock.read_exact(&mut payload).await.is_err() {
                break;
            }
            if ftype == FRAME_TYPE_SEND_KEY && payload.len() >= 12 && payload[0] == SEND_KEY_CODE_REQUEST {
                let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                let tlv = &payload[7..];
                let action = i32::from_be_bytes([tlv[6], tlv[7], tlv[8], tlv[9]]);
                let key_code = i32::from_be_bytes([tlv[11], tlv[12], tlv[13], tlv[14]]);
                let repeat = i32::from_be_bytes([tlv[21], tlv[22], tlv[23], tlv[24]]);
                let _ = seen_tx.send((key_code, action, repeat)).await;

                // Send Type 4 Code 2 ACK
                let mut ack = vec![FRAME_TYPE_SEND_KEY, 0, 5, SEND_KEY_CODE_RESPONSE];
                ack.extend_from_slice(&id.to_be_bytes());
                let _ = sock.write_all(&ack).await;
            }
        }
    });

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let adapter = MiLinkAdapter::connect(addr, Duration::from_secs(2), ev_tx)
        .await
        .unwrap();

    adapter
        .send_key(RemoteKey::Down, KeyAction::HoldStart)
        .await
        .unwrap();
    // Hold for 260ms so at least 1 repeated DOWN (repeatCount >= 1) fires at 100ms intervals
    tokio::time::sleep(Duration::from_millis(260)).await;
    adapter
        .send_key(RemoteKey::Down, KeyAction::HoldEnd)
        .await
        .unwrap();

    let mut saw_initial_down = false;
    let mut saw_repeat_down = false;
    let mut saw_up = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < deadline && !saw_up {
        if let Ok(Some((kc, act, rep))) =
            tokio::time::timeout(Duration::from_millis(200), seen_rx.recv()).await
        {
            assert_eq!(kc, RemoteKey::Down.to_android_keycode());
            if act == KEY_ACTION_DOWN && rep == 0 {
                saw_initial_down = true;
            } else if act == KEY_ACTION_DOWN && rep >= 1 {
                saw_repeat_down = true;
            } else if act == KEY_ACTION_UP {
                saw_up = true;
            }
        }
    }
    assert!(saw_initial_down && saw_repeat_down && saw_up);

    // Verify RTT latency event was produced from ACK
    let mut saw_latency = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if matches!(ev, AdapterEvent::LatencyMeasured { .. }) {
            saw_latency = true;
        }
    }
    assert!(saw_latency);
    adapter.disconnect().await;
}

// ---------------------------------------------------------------------------
// 7. Connection Timeout & Controlled Reconnection (Anti-Loop) Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_connection_timeout_on_stalled_tls_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // Accept TCP and intentionally never reply to TLS ClientHello
        let (_sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let client_id = ClientIdentity::generate("TimeoutPhone").unwrap();
    let (ev_tx, _ev_rx) = mpsc::channel(8);
    let err = AndroidTvRemoteV2Adapter::connect(
        addr,
        &client_id,
        &"a".repeat(64),
        Duration::from_millis(150),
        ev_tx,
    )
    .await
    .err()
    .expect("expected timeout error");
    assert!(matches!(err, CoreError::Timeout(_)));
}

#[tokio::test]
async fn test_controlled_reconnection_stops_without_infinite_loop() {
    // Verify exponential backoff curve
    assert_eq!(compute_backoff_delay(Duration::from_millis(100), 1), Duration::from_millis(100));
    assert_eq!(compute_backoff_delay(Duration::from_millis(100), 2), Duration::from_millis(200));
    assert_eq!(compute_backoff_delay(Duration::from_millis(100), 3), Duration::from_millis(400));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let closed_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();

    // Accept probe + initial connect, then immediately drop socket and stop listening!
    tokio::spawn(async move {
        // 1. Probe connection
        if let Ok((mut s, _)) = listener.accept().await {
            let mut hdr = [0u8; 3];
            let _ = s.read_exact(&mut hdr).await;
            let _ = s.write_all(&encode_heartbeat_frame()).await;
        }
        // 2. Active MiLink session -> drop after 50ms to simulate TV disconnect
        if let Ok((mut s, _)) = listener.accept().await {
            let mut hdr = [0u8; 3];
            let _ = s.read_exact(&mut hdr).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(s);
        }
        // Drop listener so subsequent reconnects fail and exhaust cleanly
        drop(listener);
    });

    let id = Arc::new(ClientIdentity::generate("ReconnectPhone").unwrap());
    let cfg = ManagerConfig {
        probe_timeout: Duration::from_millis(200),
        connect_timeout: Duration::from_millis(200),
        reconnect_base_delay: Duration::from_millis(40),
        max_reconnect_attempts: 2,
        ..Default::default()
    };

    let (handle, mut events) = spawn_connection_manager(id, DeviceStore::default(), cfg);
    handle
        .send(CoreCommand::ConnectDevice {
            device_id: Some("mock-milink-1".into()),
            name: Some("Mock MiLink TV".into()),
            ip: "127.0.0.1".into(),
            custom_ports: Some((port, closed_port, closed_port)),
        })
        .await
        .unwrap();

    let mut saw_connected = false;
    let mut saw_reconnecting = false;
    let mut saw_exhausted = false;
    let mut final_disconnected = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(300), events.recv()).await else {
            break;
        };
        match ev {
            CoreEvent::ConnectionStateChanged { state: ConnectionState::Connected, .. } => {
                saw_connected = true;
            }
            CoreEvent::ConnectionStateChanged { state: ConnectionState::Reconnecting, .. } => {
                saw_reconnecting = true;
            }
            CoreEvent::Error { error } if error.code == "RECONNECT_EXHAUSTED" => {
                saw_exhausted = true;
            }
            CoreEvent::ConnectionStateChanged { state: ConnectionState::Disconnected, .. }
                if saw_exhausted =>
            {
                final_disconnected = true;
                break;
            }
            _ => {}
        }
    }

    assert!(saw_connected, "expected initial Connected state");
    assert!(saw_reconnecting, "expected Reconnecting state after drop");
    assert!(saw_exhausted, "expected RECONNECT_EXHAUSTED error after max attempts");
    assert!(final_disconnected, "expected clean Disconnected state (no infinite loop)");

    handle.send(CoreCommand::Shutdown).await.unwrap();
}

#[test]
fn test_identity_debug_never_exposes_private_key() {
    let id = ClientIdentity::generate("SecretCheck").unwrap();
    let dbg = format!("{id:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&format!("{:?}", &id.private_key_pkcs8_der()[..16])));
}
