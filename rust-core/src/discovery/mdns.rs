//! Lightweight bounded RFC 6762 / RFC 6763 mDNS query & response parser.
//!
//! Designed specifically for zero background polling: opens an ephemeral UDP multicast
//! socket for a bounded discovery window, sends PTR queries for `_androidtvremote2._tcp.local.`
//! and `_googlecast._tcp.local.`, correlates PTR/SRV/TXT/A records, and closes immediately.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::{sleep_until, Instant};

use crate::error::{CoreError, CoreResult};

pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const SERVICE_ANDROID_TV_REMOTE_V2: &str = "_androidtvremote2._tcp.local";
pub const SERVICE_GOOGLE_CAST: &str = "_googlecast._tcp.local";

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Aggregated raw mDNS records collected during a discovery window.
#[derive(Debug, Default)]
pub struct MdnsCollector {
    /// service_type -> Vec<instance_full_name>
    pub ptrs: HashMap<String, Vec<String>>,
    /// instance_full_name -> (hostname, port)
    pub srvs: HashMap<String, (String, u16)>,
    /// instance_full_name -> key/value TXT attributes
    pub txts: HashMap<String, HashMap<String, String>>,
    /// hostname -> IPv4 address
    pub addrs: HashMap<String, Ipv4Addr>,
}

/// Resolved mDNS service instance ready for device correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMdnsService {
    pub service_type: String,
    pub instance_name: String,
    pub hostname: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub txt: HashMap<String, String>,
}

/// Builds a standard RFC 6762 mDNS PTR query packet for the given service names.
pub fn build_ptr_query(service_names: &[&str]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0 (standard query), QDCOUNT=len, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(service_names.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for name in service_names {
        encode_dns_name(&mut pkt, name);
        pkt.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        // Class IN with QU (unicast response preferred = 0x8000) unset -> multicast 0x0001
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    }
    pkt
}

fn encode_dns_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

impl MdnsCollector {
    /// Parses a single DNS/mDNS UDP packet and merges PTR, SRV, TXT, and A records.
    pub fn ingest_packet(&mut self, pkt: &[u8]) {
        if pkt.len() < 12 {
            return;
        }
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        // Only process DNS response packets (QR bit = 1)
        if (flags & 0x8000) == 0 {
            return;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
        let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
        let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

        let mut offset = 12usize;
        for _ in 0..qdcount {
            let Some((_, next)) = decode_dns_name(pkt, offset) else {
                return;
            };
            if next + 4 > pkt.len() {
                return;
            }
            offset = next + 4;
        }

        let total_rr = ancount.saturating_add(nscount).saturating_add(arcount);
        for _ in 0..total_rr {
            let Some((rr_name, next)) = decode_dns_name(pkt, offset) else {
                return;
            };
            if next + 10 > pkt.len() {
                return;
            }
            let rr_type = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > pkt.len() {
                return;
            }
            let rdata = &pkt[rdata_start..rdata_end];
            let name_lc = rr_name.to_ascii_lowercase();

            match rr_type {
                DNS_TYPE_PTR => {
                    if let Some((target, _)) = decode_dns_name(pkt, rdata_start) {
                        let entry = self.ptrs.entry(name_lc).or_default();
                        if !entry.iter().any(|x| x.eq_ignore_ascii_case(&target)) {
                            entry.push(target);
                        }
                    }
                }
                DNS_TYPE_SRV => {
                    if rdlen >= 6 {
                        let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                        if let Some((target, _)) = decode_dns_name(pkt, rdata_start + 6) {
                            self.srvs
                                .insert(name_lc, (target.to_ascii_lowercase(), port));
                        }
                    }
                }
                DNS_TYPE_TXT => {
                    let parsed = parse_txt_rdata(rdata);
                    if !parsed.is_empty() {
                        self.txts.entry(name_lc).or_default().extend(parsed);
                    }
                }
                DNS_TYPE_A => {
                    if rdlen == 4 {
                        let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                        self.addrs.insert(name_lc, ip);
                    }
                }
                _ => {}
            }

            offset = rdata_end;
        }
    }

    /// Resolves all complete PTR -> SRV -> A (+ optional TXT) services seen so far.
    pub fn resolve_services(&self) -> Vec<ResolvedMdnsService> {
        let mut results = Vec::new();
        for (svc_type, instances) in &self.ptrs {
            for instance_raw in instances {
                let inst_lc = instance_raw.to_ascii_lowercase();
                let Some((host, port)) = self.srvs.get(&inst_lc) else {
                    continue;
                };
                let Some(&ip) = self.addrs.get(host) else {
                    continue;
                };
                let txt = self.txts.get(&inst_lc).cloned().unwrap_or_default();
                let short_instance = instance_raw
                    .strip_suffix(&format!(".{svc_type}"))
                    .or_else(|| {
                        let suffix_len = svc_type.len() + 1;
                        if instance_raw.len() > suffix_len {
                            Some(&instance_raw[..instance_raw.len() - suffix_len])
                        } else {
                            None
                        }
                    })
                    .unwrap_or(instance_raw)
                    .to_string();

                results.push(ResolvedMdnsService {
                    service_type: svc_type.clone(),
                    instance_name: short_instance,
                    hostname: host.clone(),
                    ip,
                    port: *port,
                    txt,
                });
            }
        }
        results
    }
}

fn parse_txt_rdata(rdata: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        if len == 0 || i + len > rdata.len() {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[i..i + len]) {
            if let Some((k, v)) = entry.split_once('=') {
                map.insert(k.to_ascii_lowercase(), v.to_string());
            }
        }
        i += len;
    }
    map
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&pkt[pos..pos + label_len]).into_owned();
        labels.push(label);
        pos += label_len;
    }

    Some((labels.join("."), end_pos))
}

/// Runs a bounded one-shot mDNS browse window for Xiaomi/Android TV services.
/// Automatically drops the socket when `window` expires (zero background scanning).
pub async fn browse_mdns_bounded(
    window: Duration,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> CoreResult<Vec<ResolvedMdnsService>> {
    let socket = create_mdns_socket()?;
    let multicast_dest = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
    let query = build_ptr_query(&[SERVICE_ANDROID_TV_REMOTE_V2, SERVICE_GOOGLE_CAST]);

    let _ = socket.send_to(&query, multicast_dest).await;

    let deadline = Instant::now() + window;
    let retry_at = Instant::now() + Duration::from_millis(1200);
    let mut retried = false;
    let mut collector = MdnsCollector::default();
    let mut buf = [0u8; 2048];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let next_timer = if !retried && retry_at < deadline {
            retry_at
        } else {
            deadline
        };

        tokio::select! {
            _ = &mut cancel_rx => {
                break;
            }
            _ = sleep_until(next_timer) => {
                if !retried && Instant::now() >= retry_at && Instant::now() < deadline {
                    retried = true;
                    let _ = socket.send_to(&query, multicast_dest).await;
                } else {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                if let Ok((n, _)) = recv_res {
                    collector.ingest_packet(&buf[..n]);
                }
            }
        }
    }

    Ok(collector.resolve_services())
}

fn create_mdns_socket() -> CoreResult<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| CoreError::Io(e))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;

    // Bind to port 5353 if available; fall back to ephemeral port (receives unicast/multicast replies).
    let bind_5353 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
    if sock.bind(&bind_5353.into()).is_err() {
        let bind_any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        sock.bind(&bind_any.into())?;
    }
    let _ = sock.join_multicast_v4(&MDNS_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_multicast_ttl_v4(255);

    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp).map_err(CoreError::Io)
}
