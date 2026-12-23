# Architecture — Xiaomi TV Remote (Rust + Android)

## 1. High-Level Layering

The application strictly separates **protocol/network systems logic (Rust)** from **UI and Android platform APIs (Kotlin + Jetpack Compose)**.

- **Rust Core (`rust-core/`):** Compiled as `libxiaomi_tv_remote_core.so` (`cdylib`) for `arm64-v8a` and `armeabi-v7a`, running a single `tokio` `current_thread` runtime on one dedicated worker thread (`xiaomi-remote-core`).
- **Direct JNI Bridge (`rust-core/src/ffi/mod.rs` ↔ `NativeBridge.kt`):** Uses the lightweight `jni` crate directly (~63 KB `.text`) instead of UniFFI/JNA, avoiding an extra `libjnidispatch.so` and reflection overhead. All JNI calls are non-blocking and enqueue bounded commands (`mpsc::channel(64)`).
- **Android Layer (`android-app/`):** Single `ComponentActivity` hosting 4 dark-theme Jetpack Compose screens (`HomeScreen`, `PairingScreen`, `RemoteScreen`, `SettingsScreen`), `KeystoreVault` (Android Keystore AES-256-GCM encryption for the client RSA-2048 identity), and `WifiMulticastHelper` (bounded `MulticastLock` held only during mDNS scans).

## 2. Rust Core Module Layout

```text
rust-core/src/
├── lib.rs                      # Crate exports & feature-gated Android JNI module
├── error/mod.rs                # Typed CoreError & FFI-safe ErrorInfo (zero credential logging)
├── commands/mod.rs             # RemoteKey, KeyAction (Tap/HoldStart/HoldEnd), Capabilities, KeyEvent mappings
├── security/mod.rs             # Pure-Rust RSA-2048 keygen, minimal ASN.1 DER X.509 v3 builder, TLS 1.2 config, TOFU cert pinning
├── pairing/mod.rs              # Android TV Remote v2 / Polo v2 handshake (port 6467) & SHA-256 secret verification
├── protocols/
│   ├── mod.rs                  # TvProtocolAdapter trait, DeviceEndpoint, AdapterEvent, deterministic ProtocolSelector
│   ├── android_tv_remote/      # Primary v2 adapter: Protobuf v2 (prost), varint framing, TLS 1.2 control (port 6466), ping echo, IME
│   └── milink/                 # Experimental clean-room MiLink adapter: TCP 6091 big-endian TLVs, 5 s heartbeat, 100 ms hold repeat
├── discovery/
│   ├── mod.rs                  # Correlator, Xiaomi hints, manual IP builder
│   └── mdns.rs                 # Zero-daemon bounded RFC 6762/6763 mDNS UDP query/parser
├── storage/mod.rs              # Non-secret SavedDevice & UserPreferences JSON registry
├── connection/mod.rs           # ConnectionManager: probing, pairing orchestration, capped exponential backoff, lifecycle suspend/resume
└── ffi/mod.rs                  # Direct JNI exports (`target_os = "android"`)
```

## 3. Security Architecture

1. **100% Local LAN:** Zero external servers, zero analytics, zero telemetry, `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`.
2. **Identity Protection at Rest:** On first launch, Rust generates an RSA-2048 keypair and self-signed X.509 v3 certificate in memory. `KeystoreVault.kt` encrypts the identity blob using an **Android Keystore AES-256-GCM** master key before storing it in `filesDir/client_identity.enc`.
3. **Mutual TLS 1.2 & Certificate Pinning (TOFU):**
   - Pairing (`6467`) captures the TV's X.509 DER certificate, binds client and server RSA `(modulus, exponent)` into the SHA-256 challenge (`SHA-256(c_mod || c_exp || s_mod || s_exp || code[2..6])`), validates `hash[0] == code[0..2]` locally before sending, and saves the TV certificate SHA-256 fingerprint on `SecretAck`.
   - Control (`6466`) uses `PinnedCertVerifier` to strictly verify the TV's certificate SHA-256 fingerprint on every connection — never trusting arbitrary certificates.
4. **No Secret Logging:** `ClientIdentity::fmt` prints `[REDACTED]`; `proguard-rules.pro` strips `Log.v/d/i` in release builds.

## 4. Battery, Memory & Size Engineering

- **Single Tokio `current_thread` runtime** on 1 worker thread (no multi-thread runtime pool).
- **Bounded Discovery:** mDNS UDP socket and `WifiManager.MulticastLock` live only for the 4-second scan window.
- **Lifecycle Suspend:** Going to background (`ON_STOP`) triggers a 10-second grace timer before closing the TV socket; returning to foreground (`ON_START`) automatically reconnects.
- **Capped Reconnection:** Exponential backoff (`1s → 2s → 4s → 8s`, max 4 attempts) prevents infinite reconnect loops when the TV is powered off.
- **Binary & APK Optimization:** Rust release profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`), NDK `llvm-strip`, 16 KB ELF page alignment (`-Wl,-z,max-page-size=16384`), Android R8 full-mode shrinking + `isShrinkResources = true`, zero `material-icons-extended`, and per-ABI APK splits (`arm64-v8a` & `armeabi-v7a`).
