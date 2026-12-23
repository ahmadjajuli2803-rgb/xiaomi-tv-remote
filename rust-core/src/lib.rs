//! Xiaomi TV Remote — Modular Rust Core
//!
//! Supports:
//! - Primary MVP protocol: Android TV Remote Protocol v2 (TLS 1.2 mTLS + Protobuf v2, ports 6466/6467)
//! - Experimental optional protocol: Xiaomi MiLink (`com.mitv.milinkservice`, TCP port 6091)
//! - Bounded local-network mDNS discovery (`_androidtvremote2._tcp` & `_googlecast._tcp`)
//! - Controlled exponential-backoff reconnection and strict TOFU certificate pinning

pub mod commands;
pub mod connection;
pub mod discovery;
pub mod error;
pub mod pairing;
pub mod protocols;
pub mod security;
pub mod storage;

#[cfg(target_os = "android")]
pub mod ffi;
