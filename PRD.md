# PRODUCT REQUIREMENTS DOCUMENT — XIAOMI TV REMOTE

- **Version:** 2.0
- **Platform:** Android (`minSdk 24`, `targetSdk 35`)
- **Core Language:** Rust (`rust-core`, Direct JNI `cdylib`)
- **UI Language:** Kotlin + Jetpack Compose (`android-app`)
- **Target:** Xiaomi Android TV / Google TV / Xiaomi TVs with compatible MiLink (`com.mitv.milinkservice`) or Android TV Remote Service (`com.google.android.tv.remote.service`)

---

## 1. Product Overview

Xiaomi TV Remote is a lightweight, LAN-only Android application that turns a smartphone into a remote control for Xiaomi TVs over local Wi-Fi. It requires **no IR blaster**, **no cloud server**, **no ADB**, **no root access**, and **no internet connection** after devices are on the same local Wi-Fi network.

Core priorities:
- Minimal APK footprint and RAM consumption.
- Low-latency button response and press-and-hold repeat support.
- Battery-efficient operation (no permanent background service or continuous network scanning).
- Modular Rust core designed as a foundation for future TV adapters.

## 2. Communication Protocols

### 2.1 Adapter A — Xiaomi MiLink (Experimental Optional Module)
- Service: `com.mitv.milinkservice`, TCP port `6091`.
- Big-endian binary framing (`type:u8`, `length:u16`, payload): heartbeat (`type = 2`) every 5 s and Android `KeyEvent` TLVs (`type = 4`, `downTime = 0`, `eventTime = 0`).
- No pairing required on firmware exposing MiLink; never presents fake pairing UI.
- Undocumented community reverse-engineered wire format — kept strictly experimental and optional.

### 2.2 Adapter B — Android TV Remote Protocol v2 (Primary MVP Protocol)
- Service: `com.google.android.tv.remote.service` (`_androidtvremote2._tcp`).
- Mutual TLS 1.2 with persistent RSA-2048 client certificate and TOFU TV certificate pinning.
- Pairing port `TCP 6467` (Google Polo v2, 6-char hex verification code with local SHA-256 first-byte typo verification).
- Control port `TCP 6466` (varint-delimited Protobuf v2: `RemoteConfigure`, `RemoteSetActive`, `RemoteStart`, `RemotePingRequest`/`Response`, `RemoteKeyInject`, `RemoteImeBatchEdit`).

### 2.3 Deterministic Protocol Selection
1. Discover devices via bounded mDNS (`_androidtvremote2._tcp` & `_googlecast._tcp`) or manual IPv4 entry.
2. Re-verify previously saved protocol if reconnecting to a known TV.
3. Probe MiLink (TCP `6091` + heartbeat verification) if experimental MiLink preference is enabled.
4. Fall back to Android TV Remote Service v2 (TCP `6466`/`6467`) and initiate secure pairing if not yet paired.
5. Report device as `UNSUPPORTED` with clear diagnostics if neither service is available.

## 3. Functional Scope (MVP v2.0)

- **Discovery:** Bounded 4-second mDNS scan (`WifiManager.MulticastLock` acquired only while scanning) + manual IP input.
- **Pairing:** Real TLS 1.2 Polo v2 6-character hex pairing with Android Keystore AES-256-GCM key protection and TV cert pinning.
- **Remote Controls:** Capability-gated D-pad (`UP`, `DOWN`, `LEFT`, `RIGHT`) with hold-to-repeat, `OK`, `BACK`, `HOME`, conditional `MENU`, `VOLUME_UP`, `VOLUME_DOWN`, `MUTE`, conditional `POWER`, conditional `PLAY_PAUSE`, and conditional native Android keyboard text input + `BACKSPACE`.
- **Device & Connection Management:** Save/delete TVs, optional auto-reconnect on launch, controlled exponential backoff (capped at 4 attempts — no reconnect loops), and foreground/background grace disconnect (10 s) to conserve battery.

## 4. Acceptance Criteria & Hardware Verification

Automated mock-TV tests verify protocol framing, TLS 1.2 mTLS, certificate pinning, Polo v2 cryptography, timeout handling, and controlled reconnection. Real-device acceptance requires physical Xiaomi TV testing logged in [COMPATIBILITY.md](COMPATIBILITY.md) and [TESTING.md](TESTING.md).
