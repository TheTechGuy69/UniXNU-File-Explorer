# UniXNU File Explorer

A **read-only** explorer for the `unixnu` GPT partition on a rooted Android phone: it browses the APFS containers stored in that partition (the OS volume and the sealed, hash-verified Cryptex (SystemOS) volume; reading decmpfs-compressed files is not supported yet and is refused rather than shown as zeros), shows partition/container details, and pulls the diagnostic log window at the end of the partition.

- **Author:** TheTechGuy69
- **License:** GPL-3.0-or-later ([LICENSE](LICENSE))

## Read-only guarantee

- The Rust scanner opens the partition with `O_RDONLY | O_CLOEXEC` only. There is no code that writes to a block device.
- Every on-disk structure is verified before use: Fletcher-64 checksums, or on sealed volumes the SHA-2 hash recorded in the parent node. All offsets are bounds-checked, and B-tree walks are guarded against cycles and excessive depth. Nothing is skipped to "make it work".
- Exports and log archives are written only through `create_export_file` / `validate_export_dest`, and on the phone only under `/sdcard/UniXNU/`. Paths with `..`, symlinked destinations, and anything under `/dev`, `/sys` or `/proc` are refused.
- The Android app itself runs unprivileged and talks to one root scanner process.

## Requirements

- Rooted Android device (KernelSU or another `su` provider) with the UniXNU GPT partition (named `unixnu` by default; any other name can be chosen in **Settings → Partition**)
- Android 8.0 or newer (`minSdk 26`)
- `arm64-v8a` only: the APK ships a 64-bit scanner and no 32-bit build, so it does not install on 32-bit-only devices or ROMs

## Compatibility

| | Android 12 and newer (API 31+) | Android 8.0 to 11 (API 26 to 30), e.g. Galaxy S9+ |
|---|---|---|
| Installs and browses | Yes | Yes |
| Navigation bar | Blurred (RenderEffect) | Solid, like Performance mode (no RenderEffect before Android 12) |
| Colors | Dynamic (wallpaper) colors | Fixed app palette |
| Partition lookup | `by-name`, `bootdevice/by-name`, `platform/*/by-name`, `platform/*/*/by-name` | Same (Samsung keeps it under `platform/<ufs controller>/by-name`) |
| Partition picker | Yes | Yes |
| CPU | `arm64-v8a` | `arm64-v8a` |
| Tested on hardware | Redmi Note 14 Pro+ (`amethyst`) | Not yet; please report results through **Report bug** |

## Features

- **Files:** browse APFS directories, `stat` metadata, file previews, export files or folders to `/sdcard/UniXNU/`
- **Info:** partition layout, SHNGROOT windows (including GPT disk images inside a window), APFS container and volumes, a "last boot" card from the SHLOG001 log header (tag, uptime, panic), pull logs as `.tar.gz` and share them
- **Settings:** partition picker (lists every GPT partition, tagging ones that start with a UniXNU `SHNGROOT` manifest or an APFS container), default window, hidden files, preview size, optional custom scanner binary, **Performance mode** (no blur, no animations, smaller scanner cache)
- **Report bug:** opens a prefilled GitHub issue in your browser after showing you the text. It includes app, scanner and Android versions, the layout and the last error. No serial number, IMEI or device ID.

## How it works

`app/` (Kotlin, Jetpack Compose) starts the bundled scanner once as `su -c '<scanner> serve'` and sends newline-delimited JSON requests over stdin and stdout. The scanner keeps containers, object maps and a bounded LRU node cache open between requests. Directory listings are also cached in the app.

```text
unixnu-scanner [--json] [--device <path> | --partition <name>] [--window <OS|SystemOS>] [--volume <name|idx>] <command>
  partitions             List GPT partitions from the by-name folders (size, SHNGROOT/APFS tag)
  scan                   Partition, layout, window (GPT partition), APFS container/volumes, log window
  ls [path]              List directory entries (default: /)
  stat <path>            Inode, timestamps, mode, extents, xattrs, symlink target
  cat <path>             File contents (--max-bytes, default 1 MiB)
  export <path> <dest>   Copy a file or directory out (phone: under /sdcard/UniXNU/ only)
  logs [dest]            Pack the tail log window into a .tar.gz
  serve                  Long-lived JSON mode used by the app (--cache-blocks N)
```

## Building

Prerequisites: Rust with the `aarch64-linux-android` target, `cargo-ndk`, the Android SDK and NDK, and JDK 17.

```bash
export JAVA_HOME=/path/to/jdk-17 ANDROID_HOME=~/Android/Sdk ANDROID_NDK_HOME=~/Android/Sdk/ndk/<version>
./scripts/test-scanner.sh          # host tests on synthetic APFS images (never on the phone)
./scripts/build-app.sh             # scanner + debug APK
./scripts/build-app.sh --release   # scanner + R8-shrunk release APK
```

Release signing reads `~/Android/keys/keystore.properties`, which lives outside the repo (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`). Override the location with `-Punixnu.keystoreProperties=/path`. Without that file the release APK is left unsigned. Keystores and properties files are git-ignored.

The launcher icon is an original design (`art/icon/`). `scripts/render-icon.py` regenerates the fallback PNGs.
