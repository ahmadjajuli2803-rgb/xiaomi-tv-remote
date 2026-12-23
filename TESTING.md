# Testing Guide & Hardware Verification Protocol

> [!IMPORTANT]
> Automated mock-TV integration tests validate wire framing, TLS 1.2 mTLS, certificate pinning, Polo v2 cryptography, timeouts, and reconnection logic. **Mock tests NEVER constitute proof of compatibility with untested physical Xiaomi TV hardware.**

## 1. Automated Test Suite (`rust-core/tests/protocol_integration.rs`)

Run all automated tests on Linux/macOS/Windows:
```bash
cd rust-core
cargo test -- --nocapture
```

Covered automated test scenarios:
1. **Device Discovery (`test_mdns_query_and_response_correlation`, `test_manual_ip_validation`):** mDNS PTR query generation, RFC 6762 PTR/SRV/TXT/A correlation, Xiaomi `md=MiTV-*` / `fn=` / `bt=` extraction, and manual IPv4 validation.
2. **Command Encoding (`test_milink_send_key_wire_encoding_golden`, `test_atv_v2_protobuf_command_encoding_roundtrip`):** Byte-exact MiLink TLV encoding (`downTime = 0`, `eventTime = 0`, `deviceId = -1`, `source = 0x101`), ACK decoding, unsupported character rejection, Android TV Remote v2 varint-framed `RemoteKeyInject` (`SHORT` / `START_LONG` / `END_LONG`) and `RemoteImeBatchEdit` roundtrip.
3. **Protocol Selection & Unsupported Devices (`test_protocol_selection_and_unsupported_devices`):** Closed ports → `UnsupportedDevice`; non-MiLink HTTP server on MiLink port → safely rejected and falls back to Android TV Remote v2; valid MiLink heartbeat server → selects MiLink.
4. **TLS 1.2 Polo v2 Pairing (`test_atv_v2_tls12_pairing_handshake_and_typo_check`):** Real TLS 1.2 mock TV pairing server, full 4-step Polo v2 handshake, local first-byte checksum typo rejection without tearing down the session, retry with valid 6-char hex PIN, and server cert SHA-256 pinning.
5. **TLS 1.2 Control, Cert Pinning, Ping & Capability Gate (`test_atv_v2_tls12_control_pinning_ping_and_capabilities`):** Rejects mismatched server cert (`CertificateMismatch`), completes `RemoteConfigure`/`RemoteSetActive`/`RemoteStart`, auto-echoes `RemotePingRequest` → `RemotePingResponse`, verifies capability gating (`Power` & `text_input` rejected when TV omits flags), and validates live volume updates.
6. **MiLink Hold Repeat & Latency (`test_milink_adapter_hold_repeat_and_ack_latency`):** Verifies 100 ms `ACTION_DOWN` repeat with incrementing `repeatCount`, `ACTION_UP` on release, and RTT measurement from Type 4 Code 2 ACKs.
7. **Connection Timeout (`test_connection_timeout_on_stalled_tls_handshake`):** Enforces connect timeout against stalled TCP/TLS listener.
8. **Controlled Reconnection (`test_controlled_reconnection_stops_without_infinite_loop`):** Exponential backoff (`1x, 2x, 4x`) stops cleanly at `max_reconnect_attempts` with `RECONNECT_EXHAUSTED` and returns to `Disconnected`.
9. **Credential Redaction (`test_identity_debug_never_exposes_private_key`):** Confirms `Debug` output never leaks PKCS#8 private key bytes.

## 2. Physical Xiaomi TV Hardware Verification Procedure (Phase 4)

Before claiming compatibility with any physical Xiaomi TV model, execute the following checklist on a real Android phone + real Xiaomi TV on the same Wi-Fi LAN:

1. **Pre-check TV Ports (from a laptop on the same Wi-Fi):**
   ```bash
   TV=<TV_IP>
   for p in 6091 6095 6466 6467; do nc -z -w 3 "$TV" "$p" && echo "port $p OPEN" || echo "port $p closed"; done
   ```
2. **Discovery Test:** Tap **Scan TV** in the app and verify whether the TV appears automatically; also test **Manual IP**.
3. **Protocol & Pairing Test:**
   - If port `6091` is open and MiLink is enabled: verify connection succeeds **without** showing any pairing prompt.
   - If using Android TV Remote v2 (`6466`/`6467`): verify the TV displays a 6-character hex code, test entering an intentional typo (verify inline error without crash), then enter the real code and confirm automatic transition to Remote screen.
4. **Remote Controls Test:** Test D-pad tap & hold-repeat, OK, Back, Home, Volume Up/Down (including phone hardware volume buttons), Mute, and conditional Power / Menu / Play-Pause / Keyboard input.
5. **Reconnect & Lifecycle Test:** Put the app in background for >15 seconds, reopen it, and confirm clean automatic reconnect; toggle TV Wi-Fi off/on and verify bounded reconnect without infinite loop or crash.
6. **Record Results:** Log TV model, region, Android TV / Google TV version, firmware build, open ports, active protocol, and per-button pass/fail in [COMPATIBILITY.md](COMPATIBILITY.md).
