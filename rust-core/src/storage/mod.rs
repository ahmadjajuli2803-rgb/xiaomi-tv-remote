//! Persistent non-secret device metadata storage.
//!
//! Security note: RSA client private keys are NOT stored in this JSON registry;
//! they are encrypted via Android Keystore (AES-256-GCM) in `KeystoreVault.kt`
//! and passed into Rust memory at initialization.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::protocols::ProtocolKind;

/// Metadata persisted for a previously connected or paired Xiaomi TV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDevice {
    /// Stable identifier (IP or MAC/service-derived ID).
    pub id: String,
    /// Human-friendly TV name.
    pub name: String,
    /// Last known IPv4 address.
    pub ip: String,
    /// Model string if discovered via mDNS or RemoteConfigure.
    pub model: Option<String>,
    /// Last verified working protocol (re-verified before reconnecting).
    pub protocol: ProtocolKind,
    /// SHA-256 hex fingerprint of the TV's X.509 certificate (Android TV Remote v2 TOFU pinning).
    pub pinned_cert_sha256: Option<String>,
    /// Whether this device should auto-reconnect on app launch.
    pub auto_reconnect: bool,
    /// Unix epoch seconds of last successful connection.
    pub last_connected_epoch_s: u64,
}

/// App-level user preferences persisted alongside saved devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPreferences {
    pub auto_reconnect_on_launch: bool,
    pub prefer_experimental_milink: bool,
    pub last_device_id: Option<String>,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            auto_reconnect_on_launch: true,
            prefer_experimental_milink: true,
            last_device_id: None,
        }
    }
}

/// Complete serializable store payload (non-secret).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceStore {
    pub devices: BTreeMap<String, SavedDevice>,
    pub preferences: UserPreferences,
}

impl DeviceStore {
    pub fn from_json(json: &str) -> CoreResult<Self> {
        if json.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(json).map_err(|e| CoreError::Storage(e.to_string()))
    }

    pub fn to_json(&self) -> CoreResult<String> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Storage(e.to_string()))
    }

    pub fn upsert(&mut self, device: SavedDevice) {
        self.preferences.last_device_id = Some(device.id.clone());
        self.devices.insert(device.id.clone(), device);
    }

    pub fn remove(&mut self, device_id: &str) -> Option<SavedDevice> {
        let removed = self.devices.remove(device_id);
        if self.preferences.last_device_id.as_deref() == Some(device_id) {
            self.preferences.last_device_id = self.devices.keys().next().cloned();
        }
        removed
    }

    pub fn get(&self, device_id: &str) -> Option<&SavedDevice> {
        self.devices.get(device_id)
    }

    pub fn find_by_ip(&self, ip: &str) -> Option<&SavedDevice> {
        self.devices.values().find(|d| d.ip == ip)
    }

    pub fn list(&self) -> Vec<SavedDevice> {
        let mut items: Vec<SavedDevice> = self.devices.values().cloned().collect();
        items.sort_by(|a, b| b.last_connected_epoch_s.cmp(&a.last_connected_epoch_s));
        items
    }
}
