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

| TV Model | Region | Android TV / Google TV Version | Firmware Version | Open Ports / Service | Active Protocol | Pairing Result | Verified Behavior | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Xiaomi TV A2 Series** | Indonesia | Android TV (A2 Series stock) | *(not recorded yet)* | TCP `6091` (`com.mitv.milinkservice`) | **Xiaomi MiLink (Experimental · TCP 6091)** | Not required (direct connect, no pairing prompt) | Connected cleanly (`CONNECTED`), Type 4 Code 2 ACK RTT verified (`168 ms`), remote controls reported working smoothly on real hardware | **Verified (MiLink)** |
| *(Additional models)* | *(e.g. Global)* | *(Android TV / Google TV)* | *(from TV Settings → About)* | *(e.g. 6466, 6467)* | *(Android TV Remote v2)* | *(Pass / Fail)* | *(D-pad, OK, Back, Home, Vol, Mute, Power, Text)* | Pending community test |
