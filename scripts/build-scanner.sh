#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Author: TheTechGuy69
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCANNER_DIR="$ROOT/scanner"
JNILIBS_DIR="$ROOT/app/app/src/main/jniLibs/arm64-v8a"
ANDROID_PLATFORM="${ANDROID_PLATFORM:-26}"

command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found in PATH" >&2; exit 1; }
cargo ndk --version >/dev/null 2>&1 || { echo "error: cargo-ndk not installed (cargo install cargo-ndk)" >&2; exit 1; }

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -z "${ANDROID_NDK_ROOT:-}" ]; then
    echo "error: set ANDROID_NDK_HOME or ANDROID_NDK_ROOT before building" >&2
    exit 1
fi

mkdir -p "$JNILIBS_DIR"

(
    cd "$SCANNER_DIR"
    cargo ndk -t arm64-v8a --platform "$ANDROID_PLATFORM" build --release
)

BIN_SRC="$SCANNER_DIR/target/aarch64-linux-android/release/unixnu-scanner"
BIN_DST="$JNILIBS_DIR/libunixnu_scanner.so"
cp -f "$BIN_SRC" "$BIN_DST"
chmod 0755 "$BIN_DST"

echo "Built and staged scanner binary: $BIN_DST"
