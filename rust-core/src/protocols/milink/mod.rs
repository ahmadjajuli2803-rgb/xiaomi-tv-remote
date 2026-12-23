//! Experimental Xiaomi MiLink Protocol Adapter (`com.mitv.milinkservice`, TCP port 6091).
//!
//! Clean-room Rust implementation based strictly on documented community interoperability
//! wire-format specifications:
//! - Big-endian frame: `type:u8 | length:u16 | payload[length]`
//! - `type = 2`: heartbeat (empty payload, every 5 s)
//! - `type = 4`: key event (`code:u8 [1=send, 2=ack] | id:u32 | len:u16 | TLVs`)
//! - Critical firmware invariants:
//!   - `downTime` (tag 7) and `eventTime` (tag 8) MUST be 0 so TV stamps its own uptime clock.
//!   - Held keys auto-release on TV ~175 ms after last DOWN, so held keys resend DOWN every
//!     100 ms with incrementing `repeatCount` until release (`ACTION_UP`).
//!
//! Limitations:
//! - Undocumented proprietary local TCP service without TLS or pairing.
//! - Not present on newer global Xiaomi Android TV / Google TV firmware (use Android TV Remote v2).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

use crate::commands::{ascii_char_to_android_key, Capabilities, KeyAction, RemoteKey};
use crate::error::{CoreError, CoreResult};
use crate::protocols::{AdapterEvent, BoxFuture, ProtocolKind, TvProtocolAdapter};

pub const MILINK_DEFAULT_PORT: u16 = 6091;
pub const FRAME_TYPE_HEARTBEAT: u8 = 2;
pub const FRAME_TYPE_SEND_KEY: u8 = 4;
pub const SEND_KEY_CODE_REQUEST: u8 = 1;
pub const SEND_KEY_CODE_RESPONSE: u8 = 2;

pub const KEY_ACTION_DOWN: i32 = 0;
pub const KEY_ACTION_UP: i32 = 1;
pub const VIRTUAL_KEYBOARD_DEVICE_ID: i32 = -1;
pub const SOURCE_KEYBOARD: i32 = 0x0101;

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const HOLD_REPEAT_INTERVAL: Duration = Duration::from_millis(100);
const MAX_MILINK_PAYLOAD: usize = 4096;

/// Encoded MiLink Android KeyEvent parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiLinkKeyEvent {
    pub key_code: i32,
    pub action: i32,
    pub meta_state: i32,
    pub scan_code: i32,
    pub repeat_count: i32,
    pub flags: i32,
}

impl MiLinkKeyEvent {
    pub const fn new(key_code: i32, action: i32, meta_state: i32, repeat_count: i32) -> Self {
        Self {
            key_code,
            action,
            meta_state,
            scan_code: 0,
            repeat_count,
            flags: 0,
        }
    }
}

/// Builds a MiLink heartbeat frame (`type = 2`, `length = 0`).
pub const fn encode_heartbeat_frame() -> [u8; 3] {
    [FRAME_TYPE_HEARTBEAT, 0x00, 0x00]
}

/// Encodes a MiLink `SendKey` frame (`type = 4, code = 1`) with all required big-endian TLVs.
///
/// `downTime` (tag 7) and `eventTime` (tag 8) are hardcoded to `0i64` to prevent TV
/// `InputDispatcher` clock skew stalls.
pub fn encode_send_key_frame(id: u32, ev: MiLinkKeyEvent) -> Vec<u8> {
    // 10 TLV fields: 8 x (1+4 = 5 bytes) + 2 x (1+8 = 9 bytes) = 58 bytes of TLV data.
    let mut tlv = Vec::with_capacity(58);
    push_tlv_i32(&mut tlv, 1, ev.meta_state);
    push_tlv_i32(&mut tlv, 2, ev.action);
    push_tlv_i32(&mut tlv, 3, ev.key_code);
    push_tlv_i32(&mut tlv, 4, ev.scan_code);
    push_tlv_i32(&mut tlv, 5, ev.repeat_count);
    push_tlv_i32(&mut tlv, 6, ev.flags);
    push_tlv_i64(&mut tlv, 7, 0); // downTime MUST be 0
    push_tlv_i64(&mut tlv, 8, 0); // eventTime MUST be 0
    push_tlv_i32(&mut tlv, 10, VIRTUAL_KEYBOARD_DEVICE_ID);
    push_tlv_i32(&mut tlv, 11, SOURCE_KEYBOARD);

    let payload_len = 1 + 4 + 2 + tlv.len();
    let mut frame = Vec::with_capacity(3 + payload_len);
    frame.push(FRAME_TYPE_SEND_KEY);
    frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
    frame.push(SEND_KEY_CODE_REQUEST);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&(tlv.len() as u16).to_be_bytes());
    frame.extend_from_slice(&tlv);
    frame
}

/// Parsed inbound MiLink frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiLinkInboundFrame {
    Heartbeat,
    KeyAck { id: u32 },
    Other { frame_type: u8, payload: Vec<u8> },
}

/// Decodes a MiLink frame from its `(frame_type, payload)` pair.
pub fn decode_frame(frame_type: u8, payload: Vec<u8>) -> CoreResult<MiLinkInboundFrame> {
    match frame_type {
        FRAME_TYPE_HEARTBEAT => Ok(MiLinkInboundFrame::Heartbeat),
        FRAME_TYPE_SEND_KEY => {
            if payload.len() >= 5 && payload[0] == SEND_KEY_CODE_RESPONSE {
                let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                Ok(MiLinkInboundFrame::KeyAck { id })
            } else {
                Ok(MiLinkInboundFrame::Other {
                    frame_type,
                    payload,
                })
            }
        }
        _ => Ok(MiLinkInboundFrame::Other {
            frame_type,
            payload,
        }),
    }
}

fn push_tlv_i32(buf: &mut Vec<u8>, tag: u8, val: i32) {
    buf.push(tag);
    buf.extend_from_slice(&val.to_be_bytes());
}

fn push_tlv_i64(buf: &mut Vec<u8>, tag: u8, val: i64) {
    buf.push(tag);
    buf.extend_from_slice(&val.to_be_bytes());
}

/// Targeted MiLink verification probe:
/// Connects TCP, sends a single heartbeat frame, and verifies the peer does not
/// immediately reject the socket or reply with a non-MiLink protocol banner (e.g. HTTP/SSH).
pub async fn probe_milink(addr: SocketAddr, probe_timeout: Duration) -> bool {
    let Ok(Ok(mut stream)) = timeout(probe_timeout, TcpStream::connect(addr)).await else {
        return false;
    };
    let _ = stream.set_nodelay(true);

    if timeout(probe_timeout, stream.write_all(&encode_heartbeat_frame()))
        .await
        .map(|r| r.is_err())
        .unwrap_or(true)
    {
        return false;
    }

    // Brief read window: MiLink either replies with a valid heartbeat/ack frame OR stays silently
    // open awaiting SendKey packets. Immediate EOF or ASCII banner (e.g. "HTTP/", "SSH-") means
    // the port is NOT a MiLink service.
    let mut header = [0u8; 3];
    let verify_window = probe_timeout.min(Duration::from_millis(250));
    match timeout(verify_window, stream.read_exact(&mut header)).await {
        Err(_) => {
            // Still open and silent after heartbeat — valid MiLink behavior.
            true
        }
        Ok(Err(_)) => {
            // Peer closed or reset immediately upon receiving MiLink heartbeat.
            false
        }
        Ok(Ok(_)) => {
            let frame_type = header[0];
            let len = u16::from_be_bytes([header[1], header[2]]) as usize;
            matches!(frame_type, FRAME_TYPE_HEARTBEAT | FRAME_TYPE_SEND_KEY)
                && len <= MAX_MILINK_PAYLOAD
        }
    }
}

enum MiLinkCmd {
    SendKey { key_code: i32, meta_state: i32, action: KeyAction },
    SendText { pairs: Vec<(i32, i32)> },
    Shutdown,
}

/// Connected experimental MiLink adapter.
pub struct MiLinkAdapter {
    cmd_tx: mpsc::Sender<MiLinkCmd>,
    caps: Capabilities,
}

impl MiLinkAdapter {
    pub fn default_capabilities() -> Capabilities {
        Capabilities {
            dpad: true,
            ok: true,
            back: true,
            home: true,
            menu: true,
            volume: true,
            mute: true,
            power: true,
            play_pause: true,
            text_input: true, // ASCII keystroke mapping (non-ASCII rejected explicitly)
            hold_repeat: true,
        }
    }

    pub async fn connect(
        addr: SocketAddr,
        connect_timeout: Duration,
        event_tx: mpsc::Sender<AdapterEvent>,
    ) -> CoreResult<Self> {
        let timeout_ms = connect_timeout.as_millis() as u64;
        let mut stream = timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;
        let _ = stream.set_nodelay(true);

        // Send initial heartbeat to verify socket writability immediately.
        timeout(connect_timeout, stream.write_all(&encode_heartbeat_frame()))
            .await
            .map_err(|_| CoreError::Timeout(timeout_ms))??;

        let (cmd_tx, cmd_rx) = mpsc::channel::<MiLinkCmd>(64);
        tokio::spawn(run_milink_loop(stream, cmd_rx, event_tx));

        Ok(Self {
            cmd_tx,
            caps: Self::default_capabilities(),
        })
    }
}

impl TvProtocolAdapter for MiLinkAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::MiLink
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
                .send(MiLinkCmd::SendKey {
                    key_code: key.to_android_keycode(),
                    meta_state: 0,
                    action,
                })
                .await
                .map_err(|_| CoreError::NotConnected)
        })
    }

    fn send_text(&self, text: &str) -> BoxFuture<'_, CoreResult<()>> {
        let pairs_res: CoreResult<Vec<(i32, i32)>> = if text.is_empty() {
            Err(CoreError::UnsupportedCommand("empty text input".into()))
        } else {
            text.chars().map(ascii_char_to_android_key).collect()
        };
        Box::pin(async move {
            let pairs = pairs_res?;
            self.cmd_tx
                .send(MiLinkCmd::SendText { pairs })
                .await
                .map_err(|_| CoreError::NotConnected)
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.cmd_tx.send(MiLinkCmd::Shutdown).await;
        })
    }
}

struct ActiveHold {
    key_code: i32,
    meta_state: i32,
    repeat_count: i32,
}

async fn run_milink_loop(
    stream: TcpStream,
    mut cmd_rx: mpsc::Receiver<MiLinkCmd>,
    event_tx: mpsc::Sender<AdapterEvent>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let seq = AtomicU32::new(1);
    let mut pending_acks: HashMap<u32, Instant> = HashMap::new();
    let mut active_hold: Option<ActiveHold> = None;

    let mut hb_tick = interval(HEARTBEAT_INTERVAL);
    hb_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    hb_tick.tick().await; // consume immediate tick

    let mut hold_tick = interval(HOLD_REPEAT_INTERVAL);
    hold_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut header = [0u8; 3];
    let disconnect_reason: String;

    loop {
        tokio::select! {
            read_res = reader.read_exact(&mut header) => {
                match read_res {
                    Ok(_) => {
                        let frame_type = header[0];
                        let len = u16::from_be_bytes([header[1], header[2]]) as usize;
                        if len > MAX_MILINK_PAYLOAD {
                            disconnect_reason = format!("MiLink payload length {len} exceeds limit");
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if len > 0 {
                            if let Err(e) = reader.read_exact(&mut payload).await {
                                disconnect_reason = format!("MiLink read error: {e}");
                                break;
                            }
                        }
                        if let Ok(MiLinkInboundFrame::KeyAck { id }) = decode_frame(frame_type, payload) {
                            if let Some(sent_at) = pending_acks.remove(&id) {
                                let rtt_ms = sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                let _ = event_tx.try_send(AdapterEvent::LatencyMeasured { rtt_ms });
                            }
                        }
                    }
                    Err(e) => {
                        disconnect_reason = format!("MiLink connection closed: {e}");
                        break;
                    }
                }
            }
            _ = hb_tick.tick() => {
                // Prune stale unacked entries to keep RAM strictly bounded.
                pending_acks.retain(|_, ts| ts.elapsed() < Duration::from_secs(10));
                if let Err(e) = writer.write_all(&encode_heartbeat_frame()).await {
                    disconnect_reason = format!("MiLink heartbeat failed: {e}");
                    break;
                }
            }
            _ = hold_tick.tick(), if active_hold.is_some() => {
                if let Some(hold) = active_hold.as_mut() {
                    hold.repeat_count = hold.repeat_count.saturating_add(1);
                    let id = seq.fetch_add(1, Ordering::Relaxed);
                    let frame = encode_send_key_frame(
                        id,
                        MiLinkKeyEvent::new(hold.key_code, KEY_ACTION_DOWN, hold.meta_state, hold.repeat_count),
                    );
                    if let Err(e) = writer.write_all(&frame).await {
                        disconnect_reason = format!("MiLink hold repeat write failed: {e}");
                        break;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    disconnect_reason = "MiLink adapter dropped".into();
                    break;
                };
                match cmd {
                    MiLinkCmd::Shutdown => {
                        let _ = writer.shutdown().await;
                        return;
                    }
                    MiLinkCmd::SendKey { key_code, meta_state, action } => {
                        let res = match action {
                            KeyAction::Tap => {
                                active_hold = None;
                                let id_down = seq.fetch_add(1, Ordering::Relaxed);
                                pending_acks.insert(id_down, Instant::now());
                                let down = encode_send_key_frame(
                                    id_down,
                                    MiLinkKeyEvent::new(key_code, KEY_ACTION_DOWN, meta_state, 0),
                                );
                                let id_up = seq.fetch_add(1, Ordering::Relaxed);
                                let up = encode_send_key_frame(
                                    id_up,
                                    MiLinkKeyEvent::new(key_code, KEY_ACTION_UP, meta_state, 0),
                                );
                                match writer.write_all(&down).await {
                                    Ok(()) => writer.write_all(&up).await,
                                    Err(e) => Err(e),
                                }
                            }
                            KeyAction::HoldStart => {
                                active_hold = Some(ActiveHold {
                                    key_code,
                                    meta_state,
                                    repeat_count: 0,
                                });
                                let id_down = seq.fetch_add(1, Ordering::Relaxed);
                                pending_acks.insert(id_down, Instant::now());
                                let down = encode_send_key_frame(
                                    id_down,
                                    MiLinkKeyEvent::new(key_code, KEY_ACTION_DOWN, meta_state, 0),
                                );
                                writer.write_all(&down).await
                            }
                            KeyAction::HoldEnd => {
                                let repeat = active_hold.take().map(|h| h.repeat_count).unwrap_or(0);
                                let id_up = seq.fetch_add(1, Ordering::Relaxed);
                                let up = encode_send_key_frame(
                                    id_up,
                                    MiLinkKeyEvent::new(key_code, KEY_ACTION_UP, meta_state, repeat),
                                );
                                writer.write_all(&up).await
                            }
                        };
                        if let Err(e) = res {
                            disconnect_reason = format!("MiLink key write failed: {e}");
                            break;
                        }
                    }
                    MiLinkCmd::SendText { pairs } => {
                        active_hold = None;
                        let mut failed = None;
                        for (key_code, meta_state) in pairs {
                            let id_down = seq.fetch_add(1, Ordering::Relaxed);
                            let down = encode_send_key_frame(
                                id_down,
                                MiLinkKeyEvent::new(key_code, KEY_ACTION_DOWN, meta_state, 0),
                            );
                            let id_up = seq.fetch_add(1, Ordering::Relaxed);
                            let up = encode_send_key_frame(
                                id_up,
                                MiLinkKeyEvent::new(key_code, KEY_ACTION_UP, meta_state, 0),
                            );
                            if let Err(e) = writer.write_all(&down).await {
                                failed = Some(e);
                                break;
                            }
                            if let Err(e) = writer.write_all(&up).await {
                                failed = Some(e);
                                break;
                            }
                        }
                        if let Some(e) = failed {
                            disconnect_reason = format!("MiLink text write failed: {e}");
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
