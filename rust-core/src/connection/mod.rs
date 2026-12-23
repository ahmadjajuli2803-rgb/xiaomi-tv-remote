//! Connection manager, bounded command queue, controlled exponential-backoff reconnection,
//! and foreground/background lifecycle controller.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;

use crate::commands::{Capabilities, KeyAction, RemoteKey};
use crate::discovery::{discover_devices, manual_ip_device, DiscoveredDevice};
use crate::error::{CoreError, CoreResult, ErrorInfo};
use crate::pairing::{PairingOutcome, PairingSession};
use crate::protocols::android_tv_remote::AndroidTvRemoteV2Adapter;
use crate::protocols::milink::MiLinkAdapter;
use crate::protocols::{
    probe_and_select_protocol, AdapterEvent, DeviceEndpoint, ProtocolKind, TvProtocolAdapter,
};
use crate::security::ClientIdentity;
use crate::storage::{DeviceStore, SavedDevice, UserPreferences};

pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(1800);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_PAIRING_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SCAN_WINDOW: Duration = Duration::from_secs(4);
pub const BACKGROUND_GRACE_PERIOD: Duration = Duration::from_secs(10);
pub const MAX_RECONNECT_ATTEMPTS: u32 = 4;

/// High-level connection state reported to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectionState {
    Disconnected,
    Probing,
    PairingRequired,
    PairingInProgress,
    Connecting,
    Connected,
    Reconnecting,
    Unsupported,
}

/// Structured events emitted from the Rust core to Android UI (or test subscribers).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoreEvent {
    DiscoveryStarted,
    DiscoveryFinished {
        devices: Vec<DiscoveredDevice>,
    },
    ConnectionStateChanged {
        state: ConnectionState,
        device_id: Option<String>,
        device_name: Option<String>,
        ip: Option<String>,
        protocol: Option<ProtocolKind>,
        attempt: Option<u32>,
    },
    CapabilitiesUpdated {
        capabilities: Capabilities,
    },
    PairingPrompt {
        device_id: String,
        device_name: String,
        ip: String,
        protocol: ProtocolKind,
    },
    PairingSucceeded {
        device_id: String,
        pinned_cert_sha256: String,
    },
    VolumeUpdated {
        level: u32,
        max: u32,
        muted: bool,
    },
    PowerUpdated {
        is_on: bool,
    },
    CurrentAppUpdated {
        package_name: String,
    },
    ImeActiveUpdated {
        active: bool,
    },
    LatencyUpdated {
        rtt_ms: u32,
    },
    SavedDevicesUpdated {
        devices: Vec<SavedDevice>,
        preferences: UserPreferences,
        store_json: String,
    },
    Error {
        error: ErrorInfo,
    },
}

/// Bounded commands sent from Kotlin/UI into the Rust core event loop.
#[derive(Debug)]
pub enum CoreCommand {
    StartDiscovery {
        window_ms: Option<u64>,
    },
    StopDiscovery,
    ConnectDevice {
        device_id: Option<String>,
        name: Option<String>,
        ip: String,
        custom_ports: Option<(u16, u16, u16)>,
    },
    StartPairing {
        device_id: Option<String>,
        name: Option<String>,
        ip: String,
        pairing_port: Option<u16>,
    },
    SubmitPairingCode {
        code: String,
    },
    CancelPairing,
    SendKey {
        key: RemoteKey,
        action: KeyAction,
    },
    SendText {
        text: String,
    },
    Disconnect,
    RemoveSavedDevice {
        device_id: String,
    },
    UpdatePreferences {
        auto_reconnect_on_launch: bool,
        prefer_experimental_milink: bool,
    },
    OnAppBackground,
    OnAppForeground,
    Shutdown,
}

/// Configuration for the `ConnectionManager` (customizable for fast deterministic tests).
#[derive(Debug, Clone)]
pub struct ManagerConfig {
    pub client_name: String,
    pub probe_timeout: Duration,
    pub connect_timeout: Duration,
    pub pairing_timeout: Duration,
    pub scan_window: Duration,
    pub reconnect_base_delay: Duration,
    pub max_reconnect_attempts: u32,
    pub background_grace: Duration,
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            client_name: "Xiaomi TV Remote".to_string(),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            pairing_timeout: DEFAULT_PAIRING_TIMEOUT,
            scan_window: DEFAULT_SCAN_WINDOW,
            reconnect_base_delay: Duration::from_secs(1),
            max_reconnect_attempts: MAX_RECONNECT_ATTEMPTS,
            background_grace: BACKGROUND_GRACE_PERIOD,
        }
    }
}

/// Computes controlled exponential backoff delay with cap (never infinite loop).
pub fn compute_backoff_delay(base: Duration, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(4);
    let factor = 1u32 << shift;
    base.saturating_mul(factor).min(Duration::from_secs(15))
}

struct ActiveTarget {
    device_id: String,
    device_name: String,
    endpoint: DeviceEndpoint,
    protocol: ProtocolKind,
    pinned_cert_sha256: Option<String>,
}

struct PendingPairing {
    device_id: String,
    device_name: String,
    endpoint: DeviceEndpoint,
    session: PairingSession,
}

/// Non-blocking handle used by Kotlin JNI or Rust callers to submit bounded commands.
#[derive(Clone)]
pub struct RemoteCoreHandle {
    cmd_tx: mpsc::Sender<CoreCommand>,
}

impl RemoteCoreHandle {
    pub fn try_send(&self, cmd: CoreCommand) -> CoreResult<()> {
        self.cmd_tx.try_send(cmd).map_err(|_| CoreError::QueueClosed)
    }

    pub async fn send(&self, cmd: CoreCommand) -> CoreResult<()> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| CoreError::QueueClosed)
    }
}

/// Spawns the `ConnectionManager` task inside the current Tokio runtime and returns a
/// bounded `RemoteCoreHandle` + event receiver.
pub fn spawn_connection_manager(
    identity: Arc<ClientIdentity>,
    initial_store: DeviceStore,
    config: ManagerConfig,
) -> (RemoteCoreHandle, mpsc::Receiver<CoreEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<CoreCommand>(64);
    let (event_tx, event_rx) = mpsc::channel::<CoreEvent>(128);

    tokio::spawn(run_manager_loop(
        identity,
        initial_store,
        config,
        cmd_rx,
        event_tx,
    ));

    (RemoteCoreHandle { cmd_tx }, event_rx)
}

async fn run_manager_loop(
    identity: Arc<ClientIdentity>,
    mut store: DeviceStore,
    config: ManagerConfig,
    mut cmd_rx: mpsc::Receiver<CoreCommand>,
    event_tx: mpsc::Sender<CoreEvent>,
) {
    let mut active_adapter: Option<Box<dyn TvProtocolAdapter>> = None;
    let mut active_target: Option<ActiveTarget> = None;
    let mut pending_pairing: Option<PendingPairing> = None;
    let mut discovery_cancel: Option<oneshot::Sender<()>> = None;
    let mut reconnect_cancel: Option<oneshot::Sender<()>> = None;
    let mut bg_disconnect_cancel: Option<oneshot::Sender<()>> = None;
    let mut user_disconnected = false;
    let mut suspended_for_background = false;

    let (adapter_ev_tx, mut adapter_ev_rx) = mpsc::channel::<AdapterEvent>(64);
    let (internal_tx, mut internal_rx) = mpsc::channel::<InternalAction>(16);

    // Emit initial saved devices snapshot so UI hydrates immediately.
    emit_store_snapshot(&event_tx, &store).await;

    loop {
        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    CoreCommand::Shutdown => {
                        cancel_opt(&mut discovery_cancel);
                        cancel_opt(&mut reconnect_cancel);
                        cancel_opt(&mut bg_disconnect_cancel);
                        if let Some(adapter) = active_adapter.take() {
                            adapter.disconnect().await;
                        }
                        break;
                    }
                    CoreCommand::StartDiscovery { window_ms } => {
                        cancel_opt(&mut discovery_cancel);
                        let (tx, rx) = oneshot::channel();
                        discovery_cancel = Some(tx);
                        let window = window_ms.map(Duration::from_millis).unwrap_or(config.scan_window);
                        let ev_clone = event_tx.clone();
                        let _ = ev_clone.send(CoreEvent::DiscoveryStarted).await;
                        tokio::spawn(async move {
                            match discover_devices(window, rx).await {
                                Ok(devices) => {
                                    let _ = ev_clone.send(CoreEvent::DiscoveryFinished { devices }).await;
                                }
                                Err(err) => {
                                    let _ = ev_clone.send(CoreEvent::Error { error: ErrorInfo::from(&err) }).await;
                                    let _ = ev_clone.send(CoreEvent::DiscoveryFinished { devices: Vec::new() }).await;
                                }
                            }
                        });
                    }
                    CoreCommand::StopDiscovery => {
                        cancel_opt(&mut discovery_cancel);
                    }
                    CoreCommand::ConnectDevice { device_id, name, ip, custom_ports } => {
                        user_disconnected = false;
                        suspended_for_background = false;
                        cancel_opt(&mut reconnect_cancel);
                        cancel_opt(&mut bg_disconnect_cancel);
                        pending_pairing = None;
                        if let Some(adapter) = active_adapter.take() {
                            adapter.disconnect().await;
                        }

                        let parsed_ip: IpAddr = match ip.trim().parse() {
                            Ok(v) => v,
                            Err(_) => {
                                emit_error(&event_tx, &CoreError::InvalidAddress(ip)).await;
                                continue;
                            }
                        };
                        let endpoint = match custom_ports {
                            Some((m, c, p)) => DeviceEndpoint {
                                ip: parsed_ip,
                                milink_port: m,
                                atv_control_port: c,
                                atv_pairing_port: p,
                            },
                            None => DeviceEndpoint::with_default_ports(parsed_ip),
                        };

                        let saved_match = device_id
                            .as_deref()
                            .and_then(|id| store.get(id))
                            .or_else(|| store.find_by_ip(&parsed_ip.to_string()))
                            .cloned();

                        let resolved_id = device_id
                            .or_else(|| saved_match.as_ref().map(|s| s.id.clone()))
                            .unwrap_or_else(|| manual_ip_device(&parsed_ip.to_string(), name.as_deref()).map(|d| d.id).unwrap_or_else(|_| parsed_ip.to_string()));
                        let resolved_name = name
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| saved_match.as_ref().map(|s| s.name.clone()))
                            .unwrap_or_else(|| format!("Xiaomi TV ({parsed_ip})"));

                        emit_state(
                            &event_tx,
                            ConnectionState::Probing,
                            Some(&resolved_id),
                            Some(&resolved_name),
                            Some(&parsed_ip.to_string()),
                            None,
                            None,
                        ).await;

                        let remembered_proto = saved_match.as_ref().map(|s| s.protocol);
                        let probe_res = probe_and_select_protocol(
                            endpoint,
                            remembered_proto,
                            store.preferences.prefer_experimental_milink,
                            config.probe_timeout,
                        ).await;

                        let selected_proto = match probe_res {
                            Ok(report) => match report.selected {
                                Some(p) => p,
                                None => {
                                    emit_state(
                                        &event_tx,
                                        ConnectionState::Unsupported,
                                        Some(&resolved_id),
                                        Some(&resolved_name),
                                        Some(&parsed_ip.to_string()),
                                        None,
                                        None,
                                    ).await;
                                    emit_error(&event_tx, &CoreError::UnsupportedDevice).await;
                                    continue;
                                }
                            },
                            Err(err) => {
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Unsupported,
                                    Some(&resolved_id),
                                    Some(&resolved_name),
                                    Some(&parsed_ip.to_string()),
                                    None,
                                    None,
                                ).await;
                                emit_error(&event_tx, &err).await;
                                continue;
                            }
                        };

                        let pinned_fp = saved_match.as_ref().and_then(|s| s.pinned_cert_sha256.clone());

                        // Android TV Remote v2 without a pinned cert MUST enter pairing (never fake pairing for MiLink).
                        if selected_proto == ProtocolKind::AndroidTvRemoteV2 && pinned_fp.is_none() {
                            emit_state(
                                &event_tx,
                                ConnectionState::PairingRequired,
                                Some(&resolved_id),
                                Some(&resolved_name),
                                Some(&parsed_ip.to_string()),
                                Some(selected_proto),
                                None,
                            ).await;
                            continue;
                        }

                        let target = ActiveTarget {
                            device_id: resolved_id,
                            device_name: resolved_name,
                            endpoint,
                            protocol: selected_proto,
                            pinned_cert_sha256: pinned_fp,
                        };

                        match connect_target(&target, &identity, config.connect_timeout, &adapter_ev_tx, &event_tx).await {
                            Ok(adapter) => {
                                let caps = adapter.capabilities();
                                upsert_connected_device(&mut store, &target);
                                emit_store_snapshot(&event_tx, &store).await;
                                let _ = event_tx.send(CoreEvent::CapabilitiesUpdated { capabilities: caps }).await;
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Connected,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                                active_adapter = Some(adapter);
                                active_target = Some(target);
                            }
                            Err(CoreError::PairingRequired) | Err(CoreError::CertificateMismatch) => {
                                emit_state(
                                    &event_tx,
                                    ConnectionState::PairingRequired,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                            }
                            Err(err) => {
                                emit_error(&event_tx, &err).await;
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Disconnected,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                            }
                        }
                    }
                    CoreCommand::StartPairing { device_id, name, ip, pairing_port } => {
                        cancel_opt(&mut reconnect_cancel);
                        pending_pairing = None;
                        if let Some(adapter) = active_adapter.take() {
                            adapter.disconnect().await;
                        }

                        let parsed_ip: IpAddr = match ip.trim().parse() {
                            Ok(v) => v,
                            Err(_) => {
                                emit_error(&event_tx, &CoreError::InvalidAddress(ip)).await;
                                continue;
                            }
                        };
                        let mut endpoint = DeviceEndpoint::with_default_ports(parsed_ip);
                        if let Some(pp) = pairing_port {
                            endpoint.atv_pairing_port = pp;
                        }
                        let resolved_id = device_id.unwrap_or_else(|| format!("tv-{}", parsed_ip.to_string().replace(['.', ':'], "-")));
                        let resolved_name = name
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("Xiaomi TV ({parsed_ip})"));

                        emit_state(
                            &event_tx,
                            ConnectionState::PairingInProgress,
                            Some(&resolved_id),
                            Some(&resolved_name),
                            Some(&parsed_ip.to_string()),
                            Some(ProtocolKind::AndroidTvRemoteV2),
                            None,
                        ).await;

                        match PairingSession::start(
                            endpoint.atv_pairing_addr(),
                            &config.client_name,
                            &identity,
                            config.pairing_timeout,
                        ).await {
                            Ok(session) => {
                                let _ = event_tx.send(CoreEvent::PairingPrompt {
                                    device_id: resolved_id.clone(),
                                    device_name: resolved_name.clone(),
                                    ip: parsed_ip.to_string(),
                                    protocol: ProtocolKind::AndroidTvRemoteV2,
                                }).await;
                                pending_pairing = Some(PendingPairing {
                                    device_id: resolved_id,
                                    device_name: resolved_name,
                                    endpoint,
                                    session,
                                });
                            }
                            Err(err) => {
                                emit_error(&event_tx, &err).await;
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Disconnected,
                                    Some(&resolved_id),
                                    Some(&resolved_name),
                                    Some(&parsed_ip.to_string()),
                                    Some(ProtocolKind::AndroidTvRemoteV2),
                                    None,
                                ).await;
                            }
                        }
                    }
                    CoreCommand::SubmitPairingCode { code } => {
                        let Some(mut pairing) = pending_pairing.take() else {
                            emit_error(&event_tx, &CoreError::Protocol("no active pairing session".into())).await;
                            continue;
                        };
                        match pairing.session.submit_code(&code, config.pairing_timeout).await {
                            Ok(PairingOutcome { server_cert_sha256, server_name, .. }) => {
                                let final_name = server_name
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or(pairing.device_name);
                                let target = ActiveTarget {
                                    device_id: pairing.device_id.clone(),
                                    device_name: final_name,
                                    endpoint: pairing.endpoint,
                                    protocol: ProtocolKind::AndroidTvRemoteV2,
                                    pinned_cert_sha256: Some(server_cert_sha256.clone()),
                                };
                                upsert_connected_device(&mut store, &target);
                                emit_store_snapshot(&event_tx, &store).await;
                                let _ = event_tx.send(CoreEvent::PairingSucceeded {
                                    device_id: target.device_id.clone(),
                                    pinned_cert_sha256: server_cert_sha256,
                                }).await;

                                // Immediately establish control session on port 6466.
                                match connect_target(&target, &identity, config.connect_timeout, &adapter_ev_tx, &event_tx).await {
                                    Ok(adapter) => {
                                        let caps = adapter.capabilities();
                                        let _ = event_tx.send(CoreEvent::CapabilitiesUpdated { capabilities: caps }).await;
                                        emit_state(
                                            &event_tx,
                                            ConnectionState::Connected,
                                            Some(&target.device_id),
                                            Some(&target.device_name),
                                            Some(&target.endpoint.ip.to_string()),
                                            Some(target.protocol),
                                            None,
                                        ).await;
                                        active_adapter = Some(adapter);
                                        active_target = Some(target);
                                    }
                                    Err(err) => {
                                        emit_error(&event_tx, &err).await;
                                        emit_state(
                                            &event_tx,
                                            ConnectionState::Disconnected,
                                            Some(&target.device_id),
                                            Some(&target.device_name),
                                            Some(&target.endpoint.ip.to_string()),
                                            Some(target.protocol),
                                            None,
                                        ).await;
                                    }
                                }
                            }
                            Err(err @ CoreError::InvalidPairingCode(_)) => {
                                // Local checksum typo: keep session alive so user can retry immediately.
                                emit_error(&event_tx, &err).await;
                                pending_pairing = Some(pairing);
                            }
                            Err(err) => {
                                emit_error(&event_tx, &err).await;
                                emit_state(
                                    &event_tx,
                                    ConnectionState::PairingRequired,
                                    Some(&pairing.device_id),
                                    Some(&pairing.device_name),
                                    Some(&pairing.endpoint.ip.to_string()),
                                    Some(ProtocolKind::AndroidTvRemoteV2),
                                    None,
                                ).await;
                            }
                        }
                    }
                    CoreCommand::CancelPairing => {
                        pending_pairing = None;
                        emit_state(&event_tx, ConnectionState::Disconnected, None, None, None, None, None).await;
                    }
                    CoreCommand::SendKey { key, action } => {
                        if let Some(adapter) = active_adapter.as_ref() {
                            if let Err(err) = adapter.send_key(key, action).await {
                                emit_error(&event_tx, &err).await;
                            }
                        } else {
                            emit_error(&event_tx, &CoreError::NotConnected).await;
                        }
                    }
                    CoreCommand::SendText { text } => {
                        if let Some(adapter) = active_adapter.as_ref() {
                            if let Err(err) = adapter.send_text(&text).await {
                                emit_error(&event_tx, &err).await;
                            }
                        } else {
                            emit_error(&event_tx, &CoreError::NotConnected).await;
                        }
                    }
                    CoreCommand::Disconnect => {
                        user_disconnected = true;
                        suspended_for_background = false;
                        cancel_opt(&mut reconnect_cancel);
                        cancel_opt(&mut bg_disconnect_cancel);
                        pending_pairing = None;
                        if let Some(adapter) = active_adapter.take() {
                            adapter.disconnect().await;
                        }
                        active_target = None;
                        emit_state(&event_tx, ConnectionState::Disconnected, None, None, None, None, None).await;
                    }
                    CoreCommand::RemoveSavedDevice { device_id } => {
                        store.remove(&device_id);
                        if active_target.as_ref().map(|t| t.device_id == device_id).unwrap_or(false) {
                            user_disconnected = true;
                            if let Some(adapter) = active_adapter.take() {
                                adapter.disconnect().await;
                            }
                            active_target = None;
                            emit_state(&event_tx, ConnectionState::Disconnected, None, None, None, None, None).await;
                        }
                        emit_store_snapshot(&event_tx, &store).await;
                    }
                    CoreCommand::UpdatePreferences { auto_reconnect_on_launch, prefer_experimental_milink } => {
                        store.preferences.auto_reconnect_on_launch = auto_reconnect_on_launch;
                        store.preferences.prefer_experimental_milink = prefer_experimental_milink;
                        emit_store_snapshot(&event_tx, &store).await;
                    }
                    CoreCommand::OnAppBackground => {
                        if active_adapter.is_some() && bg_disconnect_cancel.is_none() {
                            let (tx, mut rx) = oneshot::channel();
                            bg_disconnect_cancel = Some(tx);
                            let grace = config.background_grace;
                            let itx = internal_tx.clone();
                            tokio::spawn(async move {
                                tokio::select! {
                                    _ = &mut rx => {}
                                    _ = sleep(grace) => {
                                        let _ = itx.send(InternalAction::SuspendForBackground).await;
                                    }
                                }
                            });
                        }
                    }
                    CoreCommand::OnAppForeground => {
                        cancel_opt(&mut bg_disconnect_cancel);
                        if suspended_for_background && !user_disconnected {
                            suspended_for_background = false;
                            let _ = internal_tx.send(InternalAction::AttemptReconnect(1)).await;
                        }
                    }
                }
            }

            Some(aev) = adapter_ev_rx.recv() => {
                match aev {
                    AdapterEvent::PowerChanged { is_on } => {
                        let _ = event_tx.send(CoreEvent::PowerUpdated { is_on }).await;
                    }
                    AdapterEvent::VolumeChanged { level, max, muted } => {
                        let _ = event_tx.send(CoreEvent::VolumeUpdated { level, max, muted }).await;
                    }
                    AdapterEvent::CurrentAppChanged { package_name } => {
                        let _ = event_tx.send(CoreEvent::CurrentAppUpdated { package_name }).await;
                    }
                    AdapterEvent::ImeActiveChanged { active } => {
                        let _ = event_tx.send(CoreEvent::ImeActiveUpdated { active }).await;
                    }
                    AdapterEvent::LatencyMeasured { rtt_ms } => {
                        let _ = event_tx.send(CoreEvent::LatencyUpdated { rtt_ms }).await;
                    }
                    AdapterEvent::DeviceInfoUpdated { model, .. } => {
                        if let Some(target) = active_target.as_ref() {
                            if let Some(saved) = store.devices.get_mut(&target.device_id) {
                                if !model.is_empty() {
                                    saved.model = Some(model);
                                    emit_store_snapshot(&event_tx, &store).await;
                                }
                            }
                        }
                    }
                    AdapterEvent::Disconnected { pairing_required, .. } => {
                        active_adapter = None;
                        if user_disconnected || suspended_for_background {
                            continue;
                        }
                        if let Some(target) = active_target.as_ref() {
                            if pairing_required {
                                emit_state(
                                    &event_tx,
                                    ConnectionState::PairingRequired,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                            } else {
                                schedule_reconnect(
                                    1,
                                    config.reconnect_base_delay,
                                    &mut reconnect_cancel,
                                    &internal_tx,
                                    &event_tx,
                                    target,
                                ).await;
                            }
                        }
                    }
                }
            }

            Some(action) = internal_rx.recv() => {
                match action {
                    InternalAction::SuspendForBackground => {
                        bg_disconnect_cancel = None;
                        if let Some(adapter) = active_adapter.take() {
                            suspended_for_background = true;
                            adapter.disconnect().await;
                            if let Some(target) = active_target.as_ref() {
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Disconnected,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                            }
                        }
                    }
                    InternalAction::AttemptReconnect(attempt) => {
                        reconnect_cancel = None;
                        if user_disconnected || suspended_for_background || active_adapter.is_some() {
                            continue;
                        }
                        let Some(target) = active_target.as_ref() else {
                            continue;
                        };
                        if attempt > config.max_reconnect_attempts {
                            emit_error(&event_tx, &CoreError::ReconnectExhausted(config.max_reconnect_attempts)).await;
                            emit_state(
                                &event_tx,
                                ConnectionState::Disconnected,
                                Some(&target.device_id),
                                Some(&target.device_name),
                                Some(&target.endpoint.ip.to_string()),
                                Some(target.protocol),
                                None,
                            ).await;
                            continue;
                        }

                        // Re-verify that the remembered service is still reachable before reconnecting.
                        match connect_target(target, &identity, config.connect_timeout, &adapter_ev_tx, &event_tx).await {
                            Ok(adapter) => {
                                let caps = adapter.capabilities();
                                let _ = event_tx.send(CoreEvent::CapabilitiesUpdated { capabilities: caps }).await;
                                emit_state(
                                    &event_tx,
                                    ConnectionState::Connected,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                                active_adapter = Some(adapter);
                            }
                            Err(CoreError::PairingRequired) | Err(CoreError::CertificateMismatch) => {
                                emit_state(
                                    &event_tx,
                                    ConnectionState::PairingRequired,
                                    Some(&target.device_id),
                                    Some(&target.device_name),
                                    Some(&target.endpoint.ip.to_string()),
                                    Some(target.protocol),
                                    None,
                                ).await;
                            }
                            Err(_) => {
                                let next = attempt + 1;
                                if next > config.max_reconnect_attempts {
                                    emit_error(&event_tx, &CoreError::ReconnectExhausted(config.max_reconnect_attempts)).await;
                                    emit_state(
                                        &event_tx,
                                        ConnectionState::Disconnected,
                                        Some(&target.device_id),
                                        Some(&target.device_name),
                                        Some(&target.endpoint.ip.to_string()),
                                        Some(target.protocol),
                                        None,
                                    ).await;
                                } else {
                                    schedule_reconnect(
                                        next,
                                        config.reconnect_base_delay,
                                        &mut reconnect_cancel,
                                        &internal_tx,
                                        &event_tx,
                                        target,
                                    ).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

enum InternalAction {
    SuspendForBackground,
    AttemptReconnect(u32),
}

async fn schedule_reconnect(
    attempt: u32,
    base_delay: Duration,
    cancel_slot: &mut Option<oneshot::Sender<()>>,
    internal_tx: &mpsc::Sender<InternalAction>,
    event_tx: &mpsc::Sender<CoreEvent>,
    target: &ActiveTarget,
) {
    cancel_opt(cancel_slot);
    emit_state(
        event_tx,
        ConnectionState::Reconnecting,
        Some(&target.device_id),
        Some(&target.device_name),
        Some(&target.endpoint.ip.to_string()),
        Some(target.protocol),
        Some(attempt),
    )
    .await;

    let delay = compute_backoff_delay(base_delay, attempt);
    let (tx, mut rx) = oneshot::channel();
    *cancel_slot = Some(tx);
    let itx = internal_tx.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = &mut rx => {}
            _ = sleep(delay) => {
                let _ = itx.send(InternalAction::AttemptReconnect(attempt)).await;
            }
        }
    });
}

async fn connect_target(
    target: &ActiveTarget,
    identity: &ClientIdentity,
    connect_timeout: Duration,
    adapter_ev_tx: &mpsc::Sender<AdapterEvent>,
    event_tx: &mpsc::Sender<CoreEvent>,
) -> CoreResult<Box<dyn TvProtocolAdapter>> {
    emit_state(
        event_tx,
        ConnectionState::Connecting,
        Some(&target.device_id),
        Some(&target.device_name),
        Some(&target.endpoint.ip.to_string()),
        Some(target.protocol),
        None,
    )
    .await;

    match target.protocol {
        ProtocolKind::MiLink => {
            let adapter = MiLinkAdapter::connect(
                target.endpoint.milink_addr(),
                connect_timeout,
                adapter_ev_tx.clone(),
            )
            .await?;
            Ok(Box::new(adapter))
        }
        ProtocolKind::AndroidTvRemoteV2 => {
            let pinned = target
                .pinned_cert_sha256
                .as_deref()
                .ok_or(CoreError::PairingRequired)?;
            let adapter = AndroidTvRemoteV2Adapter::connect(
                target.endpoint.atv_control_addr(),
                identity,
                pinned,
                connect_timeout,
                adapter_ev_tx.clone(),
            )
            .await?;
            Ok(Box::new(adapter))
        }
    }
}

fn upsert_connected_device(store: &mut DeviceStore, target: &ActiveTarget) {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let existing = store.get(&target.device_id).cloned();
    store.upsert(SavedDevice {
        id: target.device_id.clone(),
        name: target.device_name.clone(),
        ip: target.endpoint.ip.to_string(),
        model: existing.as_ref().and_then(|d| d.model.clone()),
        protocol: target.protocol,
        pinned_cert_sha256: target
            .pinned_cert_sha256
            .clone()
            .or_else(|| existing.as_ref().and_then(|d| d.pinned_cert_sha256.clone())),
        auto_reconnect: existing.map(|d| d.auto_reconnect).unwrap_or(true),
        last_connected_epoch_s: now_s,
    });
}

async fn emit_store_snapshot(event_tx: &mpsc::Sender<CoreEvent>, store: &DeviceStore) {
    if let Ok(store_json) = store.to_json() {
        let _ = event_tx
            .send(CoreEvent::SavedDevicesUpdated {
                devices: store.list(),
                preferences: store.preferences.clone(),
                store_json,
            })
            .await;
    }
}

async fn emit_state(
    event_tx: &mpsc::Sender<CoreEvent>,
    state: ConnectionState,
    device_id: Option<&str>,
    device_name: Option<&str>,
    ip: Option<&str>,
    protocol: Option<ProtocolKind>,
    attempt: Option<u32>,
) {
    let _ = event_tx
        .send(CoreEvent::ConnectionStateChanged {
            state,
            device_id: device_id.map(str::to_string),
            device_name: device_name.map(str::to_string),
            ip: ip.map(str::to_string),
            protocol,
            attempt,
        })
        .await;
}

async fn emit_error(event_tx: &mpsc::Sender<CoreEvent>, err: &CoreError) {
    let _ = event_tx
        .send(CoreEvent::Error {
            error: ErrorInfo::from(err),
        })
        .await;
}

fn cancel_opt(slot: &mut Option<oneshot::Sender<()>>) {
    if let Some(tx) = slot.take() {
        let _ = tx.send(());
    }
}
