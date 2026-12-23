//! Device discovery orchestrator combining bounded mDNS and manual IP entry.
//!
//! Compatibility is determined by live protocol service availability rather than
//! brand name alone, while Xiaomi mDNS fingerprints (`MiTV`, `MIBOX`, `Xiaomi`)
//! are surfaced as helpful hints.

pub mod mdns;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::discovery::mdns::{
    browse_mdns_bounded, ResolvedMdnsService, SERVICE_ANDROID_TV_REMOTE_V2, SERVICE_GOOGLE_CAST,
};
use crate::error::{CoreError, CoreResult};

/// A TV discovered on the local Wi-Fi network or entered manually by IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub model: Option<String>,
    pub bluetooth_mac: Option<String>,
    pub has_atv_remote_v2_mdns: bool,
    pub has_googlecast_mdns: bool,
    pub is_xiaomi_hint: bool,
}

/// Correlates raw mDNS service entries by IP address into unified `DiscoveredDevice` records.
pub fn correlate_mdns_services(services: &[ResolvedMdnsService]) -> Vec<DiscoveredDevice> {
    let mut by_ip: BTreeMap<String, DiscoveredDevice> = BTreeMap::new();

    for svc in services {
        let ip_str = svc.ip.to_string();
        let entry = by_ip.entry(ip_str.clone()).or_insert_with(|| DiscoveredDevice {
            id: format!("tv-{}", ip_str.replace('.', "-")),
            name: svc.instance_name.clone(),
            ip: ip_str.clone(),
            hostname: Some(svc.hostname.clone()),
            model: None,
            bluetooth_mac: None,
            has_atv_remote_v2_mdns: false,
            has_googlecast_mdns: false,
            is_xiaomi_hint: false,
        });

        if svc.service_type.eq_ignore_ascii_case(SERVICE_ANDROID_TV_REMOTE_V2) {
            entry.has_atv_remote_v2_mdns = true;
            if let Some(bt) = svc.txt.get("bt") {
                entry.bluetooth_mac = Some(bt.clone());
                entry.id = format!("tv-{}", bt.to_ascii_lowercase().replace(':', ""));
            }
            if !svc.instance_name.is_empty() {
                entry.name = svc.instance_name.clone();
            }
        }

        if svc.service_type.eq_ignore_ascii_case(SERVICE_GOOGLE_CAST) {
            entry.has_googlecast_mdns = true;
            if let Some(fn_name) = svc.txt.get("fn") {
                if !fn_name.is_empty() {
                    entry.name = fn_name.clone();
                }
            }
            if let Some(md) = svc.txt.get("md") {
                if !md.is_empty() {
                    entry.model = Some(md.clone());
                }
            }
        }

        entry.is_xiaomi_hint = detect_xiaomi_hint(&entry.name, entry.model.as_deref());
    }

    // Keep devices that advertise Android TV Remote v2 OR have Xiaomi Cast model hints.
    let mut devices: Vec<DiscoveredDevice> = by_ip
        .into_values()
        .filter(|d| d.has_atv_remote_v2_mdns || d.is_xiaomi_hint)
        .collect();

    // Sort Xiaomi hints first, then alphabetically by name.
    devices.sort_by(|a, b| {
        b.is_xiaomi_hint
            .cmp(&a.is_xiaomi_hint)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    devices
}

/// Checks common Xiaomi TV / Mi Box mDNS identifiers (`MiTV-...`, `MIBOX...`, `Xiaomi`).
pub fn detect_xiaomi_hint(name: &str, model: Option<&str>) -> bool {
    let check = |s: &str| {
        let lc = s.to_ascii_lowercase();
        lc.contains("mitv")
            || lc.contains("mi tv")
            || lc.contains("mibox")
            || lc.contains("mi box")
            || lc.contains("xiaomi")
            || lc.contains("redmi tv")
    };
    check(name) || model.map(check).unwrap_or(false)
}

/// Constructs a `DiscoveredDevice` entry for manual IP entry.
pub fn manual_ip_device(ip_str: &str, optional_name: Option<&str>) -> CoreResult<DiscoveredDevice> {
    let parsed: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| CoreError::InvalidAddress(ip_str.to_string()))?;
    let canonical_ip = parsed.to_string();
    let display_name = optional_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Xiaomi TV ({canonical_ip})"));

    Ok(DiscoveredDevice {
        id: format!("tv-{}", canonical_ip.replace(['.', ':'], "-")),
        name: display_name,
        ip: canonical_ip,
        hostname: None,
        model: None,
        bluetooth_mac: None,
        has_atv_remote_v2_mdns: false,
        has_googlecast_mdns: false,
        is_xiaomi_hint: false,
    })
}

/// Performs a bounded local-network mDNS discovery scan.
pub async fn discover_devices(
    scan_window: Duration,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> CoreResult<Vec<DiscoveredDevice>> {
    let services = browse_mdns_bounded(scan_window, cancel_rx).await?;
    Ok(correlate_mdns_services(&services))
}
