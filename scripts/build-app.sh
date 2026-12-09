#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Author: TheTechGuy69
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/app"
VARIANT="assembleDebug"
SKIP_SCANNER=0

for arg in "$@"; do
    case "$arg" in
        --release) VARIANT="assembleRelease" ;;
        --skip-scanner) SKIP_SCANNER=1 ;;
        *)
            echo "Usage: $0 [--release] [--skip-scanner]" >&2
            exit 1
            ;;
    esac
done

if [ "$SKIP_SCANNER" -eq 0 ]; then
    "$ROOT/scripts/build-scanner.sh"
fi

cd "$APP_DIR"
if [ -x "./gradlew" ]; then
    ./gradlew "$VARIANT"
elif command -v gradle >/dev/null 2>&1; then
    gradle "$VARIANT"
else
    echo "error: neither ./gradlew nor system gradle found" >&2
    exit 1
fi
