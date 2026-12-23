#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT_DIR/rust-core"
JNILIBS_DIR="$ROOT_DIR/android-app/app/src/main/jniLibs"
NDK_BIN="${ANDROID_NDK_HOME:-/opt/android-sdk/ndk/28.2.13676358}/toolchains/llvm/prebuilt/linux-x86_64/bin"

export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android24-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

export CC_armv7_linux_androideabi="$NDK_BIN/armv7a-linux-androideabi24-clang"
export AR_armv7_linux_androideabi="$NDK_BIN/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$NDK_BIN/armv7a-linux-androideabi24-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_AR="$NDK_BIN/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

mkdir -p "$JNILIBS_DIR/arm64-v8a" "$JNILIBS_DIR/armeabi-v7a"

echo "[1/2] Building Rust Core (release) for arm64-v8a..."
cargo build --manifest-path "$RUST_DIR/Cargo.toml" --release --target aarch64-linux-android
cp "$RUST_DIR/target/aarch64-linux-android/release/libxiaomi_tv_remote_core.so" \
   "$JNILIBS_DIR/arm64-v8a/libxiaomi_tv_remote_core.so"
"$NDK_BIN/llvm-strip" --strip-unneeded "$JNILIBS_DIR/arm64-v8a/libxiaomi_tv_remote_core.so"

echo "[2/2] Building Rust Core (release) for armeabi-v7a..."
cargo build --manifest-path "$RUST_DIR/Cargo.toml" --release --target armv7-linux-androideabi
cp "$RUST_DIR/target/armv7-linux-androideabi/release/libxiaomi_tv_remote_core.so" \
   "$JNILIBS_DIR/armeabi-v7a/libxiaomi_tv_remote_core.so"
"$NDK_BIN/llvm-strip" --strip-unneeded "$JNILIBS_DIR/armeabi-v7a/libxiaomi_tv_remote_core.so"

echo "Built and stripped native libraries:"
ls -lh "$JNILIBS_DIR/arm64-v8a/libxiaomi_tv_remote_core.so" \
       "$JNILIBS_DIR/armeabi-v7a/libxiaomi_tv_remote_core.so"
