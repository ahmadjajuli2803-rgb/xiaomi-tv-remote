//! Common protocol adapter abstraction and deterministic protocol selector.

pub mod android_tv_remote;
pub mod milink;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::commands::{Capabilities, KeyAction, RemoteKey};
use crate::error::{CoreError, CoreResult};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Supported local TV remote control protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolKind {
    /// Experimental Xiaomi MiLink (`com.mitv.milinkservice`, TCP 6091, no pairing).
    MiLink,
    /// Primary Android TV Remote Protocol v2 (TLS 1.2 mTLS, TCP 6466 control / 6467 pairing).
    AndroidTvRemoteV2,
}

impl ProtocolKind {
    pub const fn display_name(self) -> &'static str {
        match self {
            ProtocolKind::MiLink => "Xiaomi MiLink (Experimental)",
            ProtocolKind::AndroidTvRemoteV2 => "Android TV Remote v2",
        }
    }

    pub const fn requires_pairing(self) -> bool {
        match self {
            ProtocolKind::MiLink => false,
            ProtocolKind::AndroidTvRemoteV2 => true,
        }
    }
}

/// Target network endpoint for a Xiaomi TV (ports are configurable for mock-TV testing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEndpoint {
    pub ip: IpAddr,
    pub milink_port: u16,
    pub atv_control_port: u16,
    pub atv_pairing_port: u16,
}

impl DeviceEndpoint {
    pub fn with_default_ports(ip: IpAddr) -> Self {
        Self {
            ip,
            milink_port: milink::MILINK_DEFAULT_PORT,
            atv_control_port: android_tv_remote::CONTROL_PORT,
            atv_pairing_port: crate::pairing::PAIRING_PORT,
        }
    }

    pub fn milink_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip, self.milink_port)
    }

    pub fn atv_control_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip, self.atv_control_port)
    }

    pub fn atv_pairing_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip, self.atv_pairing_port)
    }
}

/// Asynchronous events emitted by an active protocol adapter back to `ConnectionManager`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterEvent {
    PowerChanged {
        is_on: bool,
    },
    VolumeChanged {
        level: u32,
        max: u32,
        muted: bool,
    },
    CurrentAppChanged {
        package_name: String,
    },
    ImeActiveChanged {
        active: bool,
    },
    LatencyMeasured {
        rtt_ms: u32,
    },
    DeviceInfoUpdated {
        manufacturer: String,
        model: String,
        sw_version: String,
    },
    Disconnected {
        reason: String,
        pairing_required: bool,
    },
}

/// Common trait implemented by every TV protocol adapter so the connection manager and
/// Android layer remain completely protocol-agnostic.
pub trait TvProtocolAdapter: Send + Sync {
    fn protocol(&self) -> ProtocolKind;
    fn capabilities(&self) -> Capabilities;
    fn send_key(&self, key: RemoteKey, action: KeyAction) -> BoxFuture<'_, CoreResult<()>>;
    fn send_text(&self, text: &str) -> BoxFuture<'_, CoreResult<()>>;
    fn disconnect(&self) -> BoxFuture<'_, ()>;
}

/// Diagnostic probe summary returned when selecting a protocol for a TV endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub milink_available: bool,
    pub atv_v2_available: bool,
    pub selected: Option<ProtocolKind>,
}

/// Implements the PRD §4.3 protocol selection workflow:
/// 1. If a remembered protocol is provided, verify it is still live first.
/// 2. Otherwise check MiLink (if enabled) with targeted TCP + heartbeat verification.
/// 3. Otherwise check Android TV Remote Service v2 (TCP 6466 / 6467).
/// 4. If neither is available, return `CoreError::UnsupportedDevice`.
pub async fn probe_and_select_protocol(
    endpoint: DeviceEndpoint,
    remembered: Option<ProtocolKind>,
    prefer_experimental_milink: bool,
    probe_timeout: Duration,
) -> CoreResult<ProbeReport> {
    if let Some(prev) = remembered {
        let still_alive = match prev {
            ProtocolKind::MiLink => milink::probe_milink(endpoint.milink_addr(), probe_timeout).await,
            ProtocolKind::AndroidTvRemoteV2 => probe_atv_v2(endpoint, probe_timeout).await,
        };
        if still_alive {
            return Ok(ProbeReport {
                milink_available: prev == ProtocolKind::MiLink,
                atv_v2_available: prev == ProtocolKind::AndroidTvRemoteV2,
                selected: Some(prev),
            });
        }
    }

    let milink_available = if prefer_experimental_milink {
        milink::probe_milink(endpoint.milink_addr(), probe_timeout).await
    } else {
        false
    };

    if milink_available {
        return Ok(ProbeReport {
            milink_available: true,
            atv_v2_available: false,
            selected: Some(ProtocolKind::MiLink),
        });
    }

    let atv_v2_available = probe_atv_v2(endpoint, probe_timeout).await;
    if atv_v2_available {
        return Ok(ProbeReport {
            milink_available: false,
            atv_v2_available: true,
            selected: Some(ProtocolKind::AndroidTvRemoteV2),
        });
    }

    Err(CoreError::UnsupportedDevice)
}

/// Checks whether Android TV Remote v2 control (6466) or pairing (6467) TCP port is reachable.
pub async fn probe_atv_v2(endpoint: DeviceEndpoint, probe_timeout: Duration) -> bool {
    if timeout(probe_timeout, TcpStream::connect(endpoint.atv_control_addr()))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return true;
    }
    timeout(probe_timeout, TcpStream::connect(endpoint.atv_pairing_addr()))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}
