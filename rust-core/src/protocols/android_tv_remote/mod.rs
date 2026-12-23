//! Primary Android TV Remote Protocol v2 Adapter (mTLS over TLS 1.2, TCP port 6466).
//!
//! Wire schema verified against `remotemessage.proto` (Apache-2.0, `tronikos/androidtvremote2`,
//! derived from `louis49/androidtv-remote` MIT).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::commands::{validate_ime_text, Capabilities, KeyAction, RemoteKey};
use crate::error::{CoreError, CoreResult};
use crate::pairing::{read_varint_framed, write_varint_framed};
use crate::protocols::{AdapterEvent, BoxFuture, ProtocolKind, TvProtocolAdapter};
use crate::security::{build_tls12_client_config, ClientIdentity, PinnedCertVerifier};

pub const CONTROL_PORT: u16 = 6466;
pub const IDLE_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(16);

// Feature bitflags verified from `tronikos/androidtvremote2/remote.py` (Apache-2.0)
pub const FEATURE_PING: i32 = 1 << 0;
pub const FEATURE_KEY: i32 = 1 << 1;
pub const FEATURE_IME: i32 = 1 << 2;
pub const FEATURE_VOICE: i32 = 1 << 3;
pub const FEATURE_POWER: i32 = 1 << 5;
pub const FEATURE_VOLUME: i32 = 1 << 6;
pub const FEATURE_APP_LINK: i32 = 1 << 9;

pub const DEFAULT_REQUESTED_FEATURES: i32 =
    FEATURE_PING | FEATURE_KEY | FEATURE_IME | FEATURE_POWER | FEATURE_VOLUME | FEATURE_APP_LINK;

// RemoteDirection enum (`remotemessage.proto`)
pub const DIRECTION_START_LONG: i32 = 1;
pub const DIRECTION_END_LONG: i32 = 2;
pub const DIRECTION_SHORT: i32 = 3;

// ---------------------------------------------------------------------------
// Android TV Remote v2 Protobuf Messages (`remotemessage.proto` — Apache-2.0)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct RemoteAppLinkLaunchRequest {
    #[prost(string, tag = "1")]
    pub app_link: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteSetVolumeLevel {
    #[prost(uint32, tag = "1")]
    pub unknown1: u32,
    #[prost(uint32, tag = "2")]
    pub unknown2: u32,
    #[prost(string, tag = "3")]
    pub player_model: String,
    #[prost(uint32, tag = "4")]
    pub unknown4: u32,
    #[prost(uint32, tag = "5")]
    pub unknown5: u32,
    #[prost(uint32, tag = "6")]
    pub volume_max: u32,
    #[prost(uint32, tag = "7")]
    pub volume_level: u32,
    #[prost(bool, tag = "8")]
    pub volume_muted: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteStart {
    #[prost(bool, tag = "1")]
    pub started: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteTextFieldStatus {
    #[prost(int32, tag = "1")]
    pub counter_field: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(int32, tag = "3")]
    pub start: i32,
    #[prost(int32, tag = "4")]
    pub end: i32,
    #[prost(int32, tag = "5")]
    pub int5: i32,
    #[prost(string, tag = "6")]
    pub label: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteImeShowRequest {
    #[prost(message, optional, tag = "2")]
    pub remote_text_field_status: Option<RemoteTextFieldStatus>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteImeObject {
    #[prost(int32, tag = "1")]
    pub start: i32,
    #[prost(int32, tag = "2")]
    pub end: i32,
    #[prost(string, tag = "3")]
    pub value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteEditInfo {
    #[prost(int32, tag = "1")]
    pub insert: i32,
    #[prost(message, optional, tag = "2")]
    pub text_field_status: Option<RemoteImeObject>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteImeBatchEdit {
    #[prost(int32, tag = "1")]
    pub ime_counter: i32,
    #[prost(int32, tag = "2")]
    pub field_counter: i32,
    #[prost(message, repeated, tag = "3")]
    pub edit_info: Vec<RemoteEditInfo>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteAppInfo {
    #[prost(int32, tag = "1")]
    pub counter: i32,
    #[prost(int32, tag = "2")]
    pub int2: i32,
    #[prost(int32, tag = "3")]
    pub int3: i32,
    #[prost(string, tag = "4")]
    pub int4: String,
    #[prost(int32, tag = "7")]
    pub int7: i32,
    #[prost(int32, tag = "8")]
    pub int8: i32,
    #[prost(string, tag = "10")]
    pub label: String,
    #[prost(string, tag = "12")]
    pub app_package: String,
    #[prost(int32, tag = "13")]
    pub int13: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteImeKeyInject {
    #[prost(message, optional, tag = "1")]
    pub app_info: Option<RemoteAppInfo>,
    #[prost(message, optional, tag = "2")]
    pub text_field_status: Option<RemoteTextFieldStatus>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteKeyInject {
    #[prost(int32, tag = "1")]
    pub key_code: i32,
    #[prost(int32, tag = "2")]
    pub direction: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemotePingRequest {
    #[prost(int32, tag = "1")]
    pub val1: i32,
    #[prost(int32, tag = "2")]
    pub val2: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemotePingResponse {
    #[prost(int32, tag = "1")]
    pub val1: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteSetActive {
    #[prost(int32, tag = "1")]
    pub active: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteDeviceInfo {
    #[prost(string, tag = "1")]
    pub model: String,
    #[prost(string, tag = "2")]
    pub vendor: String,
    #[prost(int32, tag = "3")]
    pub unknown1: i32,
    #[prost(string, tag = "4")]
    pub unknown2: String,
    #[prost(string, tag = "5")]
    pub package_name: String,
    #[prost(string, tag = "6")]
    pub app_version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteConfigure {
    #[prost(int32, tag = "1")]
    pub code1: i32,
    #[prost(message, optional, tag = "2")]
    pub device_info: Option<RemoteDeviceInfo>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteError {
    #[prost(bool, tag = "1")]
    pub value: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteMessage {
    #[prost(message, optional, tag = "1")]
    pub remote_configure: Option<RemoteConfigure>,
    #[prost(message, optional, tag = "2")]
    pub remote_set_active: Option<RemoteSetActive>,
    #[prost(message, optional, tag = "3")]
    pub remote_error: Option<RemoteError>,
    #[prost(message, optional, tag = "8")]
    pub remote_ping_request: Option<RemotePingRequest>,
    #[prost(message, optional, tag = "9")]
    pub remote_ping_response: Option<RemotePingResponse>,
    #[prost(message, optional, tag = "10")]
    pub remote_key_inject: Option<RemoteKeyInject>,
    #[prost(message, optional, tag = "20")]
    pub remote_ime_key_inject: Option<RemoteImeKeyInject>,
    #[prost(message, optional, tag = "21")]
    pub remote_ime_batch_edit: Option<RemoteImeBatchEdit>,
    #[prost(message, optional, tag = "22")]
    pub remote_ime_show_request: Option<RemoteImeShowRequest>,
    #[prost(message, optional, tag = "40")]
    pub remote_start: Option<RemoteStart>,
    #[prost(message, optional, tag = "50")]
    pub remote_set_volume_level: Option<RemoteSetVolumeLevel>,
    #[prost(message, optional, tag = "90")]
    pub remote_app_link_launch_request: Option<RemoteAppLinkLaunchRequest>,
}

/// Computes UI capabilities strictly from the TV-negotiated feature bitmask.
pub fn capabilities_from_features(active_features: i32) -> Capabilities {
    let has_key = (active_features & FEATURE_KEY) != 0;
    let has_volume = (active_features & FEATURE_VOLUME) != 0 || has_key;
    let has_power = (active_features & FEATURE_POWER) != 0;
    let has_ime = (active_features & FEATURE_IME) != 0;

    Capabilities {
        dpad: has_key,
        ok: has_key,
        back: has_key,
        home: has_key,
        menu: has_key,
        volume: has_volume,
        mute: has_volume,
        power: has_power,
        play_pause: has_key,
        text_input: has_ime,
        hold_repeat: has_key,
    }
}

/// Builds a `RemoteKeyInject` protobuf message for the given canonical key and action.
pub fn build_key_inject_message(key: RemoteKey, action: KeyAction) -> RemoteMessage {
    let direction = match action {
        KeyAction::Tap => DIRECTION_SHORT,
        KeyAction::HoldStart => DIRECTION_START_LONG,
        KeyAction::HoldEnd => DIRECTION_END_LONG,
    };
    RemoteMessage {
        remote_key_inject: Some(RemoteKeyInject {
            key_code: key.to_android_keycode(),
            direction,
        }),
        ..Default::default()
    }
}

/// Builds a `RemoteImeBatchEdit` protobuf message for live text entry into a focused TV field.
pub fn build_ime_batch_edit_message(
    ime_counter: i32,
    field_counter: i32,
    text: &str,
) -> RemoteMessage {
    let char_len = text.chars().count() as i32;
    RemoteMessage {
        remote_ime_batch_edit: Some(RemoteImeBatchEdit {
            ime_counter,
            field_counter,
            edit_info: vec![RemoteEditInfo {
                insert: 1,
                text_field_status: Some(RemoteImeObject {
                    start: char_len,
                    end: char_len,
                    value: text.to_string(),
                }),
            }],
        }),
        ..Default::default()
    }
}

enum AtvCmd {
    SendKey { key: RemoteKey, action: KeyAction },
    SendText { text: String },
    Shutdown,
}

/// Active Android TV Remote v2 control session.
pub struct AndroidTvRemoteV2Adapter {
    cmd_tx: mpsc::Sender<AtvCmd>,
    caps: Capabilities,
}

impl AndroidTvRemoteV2Adapter {
    /// Connects to port 6466 with TLS 1.2 mTLS + pinned TV certificate verification,
    /// completes `RemoteConfigure -> RemoteSetActive -> RemoteStart`, and starts the
    /// ping-echo & command I/O loop.
    pub async fn connect(
        addr: SocketAddr,
        identity: &ClientIdentity,
        pinned_cert_sha256: &str,
        connect_timeout: Duration,
        event_tx: mpsc::Sender<AdapterEvent>,
    ) -> CoreResult<Self> {
        let timeout_ms = connect_timeout.as_millis() as u64;

        // Plain TCP connect first so closed ports are not confused with rejected client certs.
        let tcp = timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        let _ = tcp.set_nodelay(true);

        let (verifier, mismatch_flag) = PinnedCertVerifier::new(pinned_cert_sha256.to_string());
        let tls_cfg = build_tls12_client_config(identity, Arc::new(verifier))?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::IpAddress(addr.ip().into());

        let mut stream = match timeout(connect_timeout, connector.connect(server_name, tcp)).await {
            Err(_) => return Err(CoreError::Timeout(timeout_ms)),
            Ok(Err(e)) => {
                if mismatch_flag.lock().map(|g| *g).unwrap_or(false) {
                    return Err(CoreError::CertificateMismatch);
                }
                // Netty Android TV Remote Service drops/resets TLS handshake when client cert is unpaired.
                let msg = e.to_string();
                if msg.contains("unexpected eof")
                    || msg.contains("Connection reset")
                    || msg.contains("CertificateUnknown")
                    || msg.contains("BadCertificate")
                {
                    return Err(CoreError::PairingRequired);
                }
                return Err(CoreError::Tls(format!("control TLS 1.2 failed: {e}")));
            }
            Ok(Ok(s)) => s,
        };

        // Handshake loop until TV sends `RemoteStart`.
        let mut active_features = DEFAULT_REQUESTED_FEATURES;
        let mut got_configure = false;
        let mut ime_counter = 0i32;
        let mut ime_field_counter = 0i32;

        let handshake_deadline = Instant::now() + connect_timeout;
        loop {
            let remaining = handshake_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::Timeout(timeout_ms));
            }

            let msg: RemoteMessage = match timeout(remaining, read_varint_framed(&mut stream)).await
            {
                Err(_) => return Err(CoreError::Timeout(timeout_ms)),
                Ok(Err(CoreError::Io(_))) if !got_configure => {
                    // TV closed connection immediately after TLS before configuring => cert not trusted/paired.
                    return Err(CoreError::PairingRequired);
                }
                Ok(Err(e)) => return Err(e),
                Ok(Ok(m)) => m,
            };

            if let Some(cfg) = msg.remote_configure {
                got_configure = true;
                active_features = DEFAULT_REQUESTED_FEATURES & cfg.code1;
                if let Some(info) = cfg.device_info {
                    let _ = event_tx.try_send(AdapterEvent::DeviceInfoUpdated {
                        manufacturer: info.vendor,
                        model: info.model,
                        sw_version: info.app_version,
                    });
                }
                let reply = RemoteMessage {
                    remote_configure: Some(RemoteConfigure {
                        code1: active_features,
                        device_info: Some(RemoteDeviceInfo {
                            model: "Android".into(),
                            vendor: "XiaomiTvRemote".into(),
                            unknown1: 1,
                            unknown2: "1".into(),
                            package_name: "atvremote".into(),
                            app_version: "2.0.0".into(),
                        }),
                    }),
                    ..Default::default()
                };
                timeout(remaining, write_varint_framed(&mut stream, &reply))
                    .await
                    .map_err(|_| CoreError::Timeout(timeout_ms))??;
            } else if msg.remote_set_active.is_some() {
                let reply = RemoteMessage {
                    remote_set_active: Some(RemoteSetActive {
                        active: active_features,
                    }),
                    ..Default::default()
                };
                timeout(remaining, write_varint_framed(&mut stream, &reply))
                    .await
                    .map_err(|_| CoreError::Timeout(timeout_ms))??;
            } else if let Some(ping) = msg.remote_ping_request {
                let pong = RemoteMessage {
                    remote_ping_response: Some(RemotePingResponse { val1: ping.val1 }),
                    ..Default::default()
                };
                timeout(remaining, write_varint_framed(&mut stream, &pong))
                    .await
                    .map_err(|_| CoreError::Timeout(timeout_ms))??;
            } else if let Some(vol) = msg.remote_set_volume_level {
                let _ = event_tx.try_send(AdapterEvent::VolumeChanged {
                    level: vol.volume_level,
                    max: vol.volume_max,
                    muted: vol.volume_muted,
                });
            } else if let Some(ime) = msg.remote_ime_key_inject {
                if let Some(app) = ime.app_info {
                    ime_counter = app.counter;
                    let _ = event_tx.try_send(AdapterEvent::CurrentAppChanged {
                        package_name: app.app_package,
                    });
                }
                if let Some(tf) = ime.text_field_status {
                    ime_field_counter = tf.counter_field;
                }
            } else if let Some(start) = msg.remote_start {
                let _ = event_tx.try_send(AdapterEvent::PowerChanged {
                    is_on: start.started,
                });
                break;
            }
        }

        let caps = capabilities_from_features(active_features);
        let (reader, writer) = tokio::io::split(stream);
        let (cmd_tx, cmd_rx) = mpsc::channel::<AtvCmd>(64);

        tokio::spawn(run_atv_loop(
            reader,
            writer,
            cmd_rx,
            event_tx,
            ime_counter,
            ime_field_counter,
        ));

        Ok(Self { cmd_tx, caps })
    }
}

impl TvProtocolAdapter for AndroidTvRemoteV2Adapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::AndroidTvRemoteV2
    }

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn send_key(&self, key: RemoteKey, action: KeyAction) -> BoxFuture<'_, CoreResult<()>> {
        Box::pin(async move {
            if !self.caps.supports_key(key) {
                return Err(CoreError::UnsupportedCommand(format!("{key:?}")));
            }
            self.cmd_tx
                .send(AtvCmd::SendKey { key, action })
                .await
                .map_err(|_| CoreError::NotConnected)
        })
    }

    fn send_text(&self, text: &str) -> BoxFuture<'_, CoreResult<()>> {
        let validation = validate_ime_text(text);
        let text_owned = text.to_string();
        Box::pin(async move {
            if !self.caps.text_input {
                return Err(CoreError::UnsupportedCommand("text_input".into()));
            }
            validation?;
            self.cmd_tx
                .send(AtvCmd::SendText { text: text_owned })
                .await
                .map_err(|_| CoreError::NotConnected)
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.cmd_tx.send(AtvCmd::Shutdown).await;
        })
    }
}

async fn run_atv_loop(
    mut reader: ReadHalf<TlsStream<TcpStream>>,
    mut writer: WriteHalf<TlsStream<TcpStream>>,
    mut cmd_rx: mpsc::Receiver<AtvCmd>,
    event_tx: mpsc::Sender<AdapterEvent>,
    mut ime_counter: i32,
    mut ime_field_counter: i32,
) {
    let mut idle_deadline = Instant::now() + IDLE_DISCONNECT_TIMEOUT;
    let disconnect_reason: String;

    loop {
        let idle_sleep = sleep(idle_deadline.saturating_duration_since(Instant::now()));
        tokio::pin!(idle_sleep);

        tokio::select! {
            _ = &mut idle_sleep => {
                disconnect_reason = "Android TV Remote v2 idle timeout (missed server pings)".into();
                break;
            }
            read_res = read_varint_framed::<_, RemoteMessage>(&mut reader) => {
                idle_deadline = Instant::now() + IDLE_DISCONNECT_TIMEOUT;
                match read_res {
                    Ok(msg) => {
                        if let Some(ping) = msg.remote_ping_request {
                            let pong = RemoteMessage {
                                remote_ping_response: Some(RemotePingResponse { val1: ping.val1 }),
                                ..Default::default()
                            };
                            if let Err(e) = write_varint_framed(&mut writer, &pong).await {
                                disconnect_reason = format!("ping reply failed: {e}");
                                break;
                            }
                        } else if let Some(start) = msg.remote_start {
                            let _ = event_tx.try_send(AdapterEvent::PowerChanged { is_on: start.started });
                        } else if let Some(vol) = msg.remote_set_volume_level {
                            let _ = event_tx.try_send(AdapterEvent::VolumeChanged {
                                level: vol.volume_level,
                                max: vol.volume_max,
                                muted: vol.volume_muted,
                            });
                        } else if let Some(ime) = msg.remote_ime_key_inject {
                            if let Some(app) = ime.app_info {
                                ime_counter = app.counter;
                                let _ = event_tx.try_send(AdapterEvent::CurrentAppChanged {
                                    package_name: app.app_package,
                                });
                            }
                            if let Some(tf) = ime.text_field_status {
                                ime_field_counter = tf.counter_field;
                            }
                        } else if let Some(show) = msg.remote_ime_show_request {
                            if let Some(tf) = show.remote_text_field_status {
                                ime_field_counter = tf.counter_field;
                            }
                            let _ = event_tx.try_send(AdapterEvent::ImeActiveChanged { active: true });
                        } else if let Some(batch) = msg.remote_ime_batch_edit {
                            if ime_counter == 0 {
                                ime_counter = batch.ime_counter;
                            }
                            if ime_field_counter == 0 {
                                ime_field_counter = batch.field_counter;
                            }
                        }
                    }
                    Err(e) => {
                        disconnect_reason = format!("Android TV Remote v2 connection lost: {e}");
                        break;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    disconnect_reason = "Android TV Remote v2 adapter dropped".into();
                    break;
                };
                idle_deadline = Instant::now() + IDLE_DISCONNECT_TIMEOUT;
                match cmd {
                    AtvCmd::Shutdown => {
                        let _ = writer.shutdown().await;
                        return;
                    }
                    AtvCmd::SendKey { key, action } => {
                        let msg = build_key_inject_message(key, action);
                        if let Err(e) = write_varint_framed(&mut writer, &msg).await {
                            disconnect_reason = format!("key send failed: {e}");
                            break;
                        }
                    }
                    AtvCmd::SendText { text } => {
                        let msg = build_ime_batch_edit_message(ime_counter, ime_field_counter, &text);
                        if let Err(e) = write_varint_framed(&mut writer, &msg).await {
                            disconnect_reason = format!("text send failed: {e}");
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = writer.shutdown().await;
    let _ = event_tx
        .send(AdapterEvent::Disconnected {
            reason: disconnect_reason,
            pairing_required: false,
        })
        .await;
}
