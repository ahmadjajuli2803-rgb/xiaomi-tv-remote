# Compatibility Matrix & Protocol Limitations

> [!NOTE]
> Compatibility is determined by the **services running on the TV** (`com.mitv.milinkservice` on TCP `6091` or `com.google.android.tv.remote.service` on TLS `6466`/`6467`), **not** by brand name alone.

## 1. Service-Level Compatibility Overview

| TV Service / Platform | Ports | Pairing Required | MVP v2.0 Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Android TV Remote Service v2** (`com.google.android.tv.remote.service`) | TCP `6466` (Control), `6467` (Pairing), mDNS `_androidtvremote2._tcp` | Yes (one-time 6-char hex code, TLS 1.2 mTLS + cert pinning) | **Primary Supported Protocol** | Present on most global Xiaomi Android TV & Google TV models (e.g., Mi TV P1/Q1/Q2, Xiaomi TV A/A Pro, MiTV-MOOR2). Exact keys depend on TV's `virtual-remote.kl` and negotiated feature flags. |
| **Xiaomi MiLink** (`com.mitv.milinkservice`) | TCP `6091` (plain TCP, big-endian TLV) | No | **Experimental Optional Adapter** | Present on select Xiaomi Android TV / PatchWall & Mi Box S firmware (e.g., MiTV-AXSO0, MIBOX4). Undocumented proprietary protocol; may vary or disappear across firmware updates. |
| **Legacy Xiaomi MIUI TV HTTP API** | TCP `6095` (`/request?action=isalive`) | No | **Unsupported in v2.0** | Found on older China/India MIUI TV / PatchWall models without `6091` or `6466`. App reports `UNSUPPORTED_DEVICE` cleanly without crashing. |
| **Deep Standby Wake** | — | — | **Not Supported over Wi-Fi** | When a Xiaomi TV powers down its Wi-Fi chip in deep standby, neither MiLink nor Android TV Remote v2 can wake it (the physical remote uses Bluetooth/IR). |

## 2. Physical Hardware Test Log

> [!IMPORTANT]
> The builds in this repository were verified with **11 automated unit & mock-TV integration tests** (`rust-core/tests/protocol_integration.rs`). **No physical Xiaomi TV was attached to the cloud build VM**, so physical hardware entries below remain `Pending real-device test` until tested on actual hardware per [TESTING.md](TESTING.md).

| TV Model | Region | Android TV / Google TV Version | Firmware Version | Open Ports (`6091`/`6466`/`6467`) | Active Protocol | Pairing Result | Supported Controls Verified | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| *(Record your Xiaomi TV model here)* | *(e.g. ID / Global)* | *(e.g. Android TV 11 / Google TV 12)* | *(from TV Settings → About)* | *(e.g. 6466, 6467)* | *(ATV v2 / MiLink)* | *(Pass / Fail)* | *(D-pad, OK, Back, Home, Vol, Mute, Power, Text)* | **Pending real-device test** |
