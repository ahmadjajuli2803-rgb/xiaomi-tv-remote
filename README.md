# Xiaomi TV Remote (Rust Core + Android Jetpack Compose)

A lightweight, LAN-only Android remote control for Xiaomi Android TV, Google TV, and compatible MiLink TVs. Built with a modular **Rust core** (`rust-core`) connected via **Direct JNI** to a minimal dark-theme **Kotlin + Jetpack Compose** UI (`android-app`).

- **No Cloud · No IR Blaster · No ADB · No Root · No Telemetry**
- **Primary Protocol:** Android TV Remote Protocol v2 (TLS 1.2 mTLS + TOFU TV cert pinning, TCP `6466`/`6467`, mDNS `_androidtvremote2._tcp`)
- **Experimental Optional Protocol:** Xiaomi MiLink (`com.mitv.milinkservice`, TCP `6091`, clean-room Rust implementation)
- **Minimal Footprint:** Single-threaded Tokio runtime, stripped LTO `opt-level = "z"` `.so` with 16 KB ELF page alignment, R8 full-mode shrinking, per-ABI APK splits (`arm64-v8a`, `armeabi-v7a`).

## Documentation

- [PRD.md](PRD.md) — Product Requirements Document v2.0
- [ARCHITECTURE.md](ARCHITECTURE.md) — Rust Core, Direct JNI, Security & Optimization Architecture
- [BUILD.md](BUILD.md) — Rust Cross-Compilation & Android Release APK Build Guide
- [TESTING.md](TESTING.md) — Automated Mock-TV Tests & Physical Xiaomi TV Verification Procedure
- [COMPATIBILITY.md](COMPATIBILITY.md) — Service Compatibility Matrix & Hardware Test Log
