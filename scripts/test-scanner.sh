#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Author: TheTechGuy69
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/3] Running Rust unit & integration tests..."
(cd "$ROOT/scanner" && cargo test)

echo "[2/3] Generating PC APFS + SHNGROOT + SHLOG001 test image..."
IMG="$TMP_DIR/unixnu-test.img"
python3 "$ROOT/scripts/make_test_apfs.py" --out "$IMG" --with-shngroot --with-log-window

echo "[3/3] Running CLI JSON smoke tests against $IMG..."
SCANNER="$ROOT/scanner/target/debug/unixnu-scanner"
(cd "$ROOT/scanner" && cargo build)

"$SCANNER" --image "$IMG" scan --json | python3 -m json.tool
"$SCANNER" --image "$IMG" --window OS ls / --json
"$SCANNER" --image "$IMG" --window OS stat /latest.log --json
"$SCANNER" --image "$IMG" --window OS cat /etc/fstab --json
"$SCANNER" --image "$IMG" --window OS export /etc "$TMP_DIR/exported_etc" --json
"$SCANNER" --image "$IMG" logs "$TMP_DIR/test-logs.tar.gz" --json

tar -ztvf "$TMP_DIR/test-logs.tar.gz"
echo "All host APFS image tests passed."
