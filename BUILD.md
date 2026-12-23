# Build & Installation Guide

## Prerequisites

- **Rust toolchain** (`rustc` / `cargo` + `rustup`) with Android targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi
  ```
- **JDK 17 or 21** (`JAVA_HOME` configured)
- **Android SDK** (`compileSdk 35`, `build-tools 35.0.0`) and **Android NDK r28** (`ndk;28.2.13676358`)
- **Gradle 8.8+**

## 1. Run Rust Core Unit & Mock-TV Integration Tests

```bash
cd rust-core
cargo test
```

## 2. Cross-Compile & Strip Rust Native Libraries (`.so`)

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
./scripts/build_rust_android.sh
```

This builds release libraries with LTO, `opt-level = "z"`, `panic = "abort"`, 16 KB page alignment (`-Wl,-z,max-page-size=16384`), and strips unneeded symbols with `llvm-strip` into:
- `android-app/app/src/main/jniLibs/arm64-v8a/libxiaomi_tv_remote_core.so`
- `android-app/app/src/main/jniLibs/armeabi-v7a/libxiaomi_tv_remote_core.so`

## 3. Build Signed Release APKs

Generate a release keystore once (or supply your own via `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD`):

```bash
cd android-app
keytool -genkeypair -v -keystore app/release.keystore -alias release \
  -keyalg RSA -keysize 2048 -validity 10000
gradle assembleRelease --no-daemon
```

Output APKs in `android-app/app/build/outputs/apk/release/`:
- `app-arm64-v8a-release.apk` — **3.0 MB** (recommended smallest APK for modern 64-bit Android phones; 12 files total, stripped `.so` 2.03 MB, R8 `classes.dex` 1.82 MB, `resources.arsc` 86 KB).
- `app-armeabi-v7a-release.apk` — **2.1 MB** (slim APK for 32-bit Android phones; stripped `.so` 1.1 MB).
- `app-universal-release.apk` — **4.1 MB** (combined APK containing both ABIs).

### Verified Release Audit Checks
- **Symbol Stripping:** Confirmed `ELF 64-bit LSB shared object, ARM aarch64 ... stripped`.
- **Android 15+ 16 KB Page Size Alignment:** Confirmed all `PT_LOAD` segments aligned to `0x4000` (16384 bytes) via `llvm-readelf -l` with `useLegacyPackaging = false`.
- **APK Signature:** Verified via `apksigner verify` (APK Signature Scheme v2).

## 4. Install on an Android Smartphone

Via ADB:
```bash
adb install -r android-app/app/build/outputs/apk/release/app-arm64-v8a-release.apk
```

Or copy `app-arm64-v8a-release.apk` directly to the phone, open it from the Files app, allow installing from that source when prompted, and install.
