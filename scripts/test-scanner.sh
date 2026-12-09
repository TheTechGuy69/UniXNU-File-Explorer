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

echo "[extra] OS window holding a GPT disk image (device layout)..."
GPT_IMG="$TMP_DIR/unixnu-test-gpt.img"
python3 "$ROOT/scripts/make_test_apfs.py" --out "$GPT_IMG" --with-shngroot --with-log-window --gpt-os
"$SCANNER" --image "$GPT_IMG" --window OS scan --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("container") and not d.get("container_error"), d.get("container_error")
print("GPT OS window container:", d["container"]["uuid"])'
"$SCANNER" --image "$GPT_IMG" --window OS ls / --json
"$SCANNER" --image "$GPT_IMG" --window OS cat /etc/fstab --json
"$SCANNER" --image "$GPT_IMG" --window SystemOS ls / --json
"$SCANNER" --image "$GPT_IMG" --window OS scan | grep -q '^Window: OS (GPT partition #1 Container)$'
"$SCANNER" --image "$GPT_IMG" --window SystemOS scan | grep -q '^Window: SystemOS (bare APFS container)$'
printf '%s\n' '{"id":1,"cmd":"ls","window":"OS","path":"/"}' '{"id":2,"cmd":"stats"}' \
    | "$SCANNER" --image "$GPT_IMG" serve --cache-blocks 128 | python3 -c '
import json, sys
r = [json.loads(l) for l in sys.stdin]
assert r[0]["ok"] and r[0]["id"] == 1 and r[1]["caches"][0]["stats"]["capacity"] == 128, r
print("serve OK")'
echo "All host APFS image tests passed."
