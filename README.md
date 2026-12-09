# UniXNU File Manager

Read-only APFS and diagnostic log-window explorer for the `unixnu` GPT partition on a rooted **Xiaomi Redmi Note 14 Pro+ 5G (`amethyst`)** running Android with **KernelSU**.

- **Author:** TheTechGuy69
- **License:** GPL-3.0-or-later ([LICENSE](LICENSE))

## Safety & Architecture

1. **Strictly Read-Only Scanner (`scanner/`, Rust `aarch64-linux-android`)**
   - Discovers the `unixnu` partition dynamically by GPT name under `/dev/block/by-name/unixnu` (never hardcodes `sda34`).
   - Opens the block device strictly with `O_RDONLY | O_CLOEXEC`. There is no partition-write code anywhere in `scanner/`.
   - Validates APFS Fletcher-64 block checksums, bounds-checks all reads and offsets, rejects corrupt structures, and guards B-tree traversals against cycles (`CycleDetected`) and excessive depth (`DepthExceeded`).
   - Supports both direct APFS containers (`NXSB`) and UniXNU `SHNGROOT` multi-window manifests (`OS`, `SystemOS`), plus the tail `SHLOG001` diagnostic log window.
   - Emits versioned JSON (`"schema": 1`).

2. **Normal Android UI (`app/`, Kotlin, Jetpack Compose, `minSdk 31`)**
   - Runs as a normal unprivileged Android application.
   - Invokes the bundled scanner binary (`jniLibs/arm64-v8a/libunixnu_scanner.so`) via `su -c ... --json`.
   - Displays a dedicated root-required screen if `su` access is unavailable.
   - Material 3 UI with a real-time blurred bottom navigation bar powered by the **Haze** library (`dev.chrisbanes.haze:haze`) across 4 tabs:
     - **Files**: Browse APFS directories, inspect `stat` metadata and file previews (`cat`), and export files/directories to `/sdcard/UniXNU/`.
     - **Info**: Inspect partition geometry, `SHNGROOT` windows, APFS container/volumes, and tail `SHLOG001` log status; pack & export logs to `/sdcard/UniXNU/*.tar.gz`.
     - **Settings**: Configure default `SHNGROOT` window, hidden files visibility, preview byte limit, and optional custom scanner path.
     - **About**: Version, author, license, and read-only guarantees.

## Repository Layout

```text
unixnu-file-manager/
├── LICENSE                         # GPL-3.0-or-later
├── README.md
├── scanner/                        # Rust read-only APFS + log-window CLI
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs
│   │   ├── lib.rs
│   │   ├── cli.rs
│   │   ├── device.rs               # O_RDONLY block reader & by-name lookup
│   │   ├── error.rs
│   │   ├── json_out.rs             # "schema": 1 JSON models
│   │   ├── log_window.rs           # Tail SHLOG001 reader & .tar.gz packer
│   │   ├── shngroot.rs             # SHNGROOT manifest parser
│   │   └── apfs/
│   │       ├── mod.rs
│   │       ├── checksum.rs         # Fletcher-64 verification
│   │       ├── types.rs            # NXSB, OMAP, APSB, inode/drec/extent types
│   │       ├── btree.rs            # Bounds-checked B-tree node parser
│   │       ├── omap.rs             # Object map virtual -> physical lookup
│   │       └── fs.rs               # ls, stat, cat, export, symlink & sparse support
│   └── tests/
│       └── integration_tests.rs    # Host-side APFS dump tests
├── app/                            # Jetpack Compose Android app (minSdk 31)
│   ├── build.gradle.kts
│   ├── settings.gradle.kts
│   ├── gradle/libs.versions.toml
│   └── app/...
└── scripts/
    ├── make_test_apfs.py           # Generate small test APFS/SHNGROOT/SHLOG001 images
    ├── test-scanner.sh             # Run host Rust tests & CLI smoke tests
    ├── build-scanner.sh            # Build aarch64-linux-android scanner via cargo-ndk
    └── build-app.sh                # Build scanner + Android APK via Gradle
```

## Scanner CLI Commands

```text
unixnu-scanner [--json] [--device <path>] [--window <OS|SystemOS>] [--volume <name|idx>] <command>
  scan                   Inspect partition, layout, APFS container/volumes, and log window
  ls [path]              List directory entries (default: /)
  stat <path>            Show inode, timestamps, mode, extents, xattrs, symlink target
  cat <path>             Read file contents (--max-bytes default 1048576)
  export <path> <dest>   Copy file or directory read-only to <dest>
  logs [dest]            Pack tail raw log window into a .tar.gz archive
```

## Testing on PC (Never on the Phone)

All automated tests run on synthetic APFS image dumps on the host PC:

```bash
# Generate a standalone test image manually:
python3 scripts/make_test_apfs.py --out /tmp/test_apfs.img --with-shngroot --with-log-window

# Or run full Rust tests + CLI smoke tests:
./scripts/test-scanner.sh
```

## Building

### Prerequisites
- Rust toolchain with `aarch64-linux-android` target (`rustup target add aarch64-linux-android`)
- `cargo-ndk` (`cargo install cargo-ndk`)
- Android SDK & Android NDK (`ANDROID_NDK_HOME` set)
- JDK 17+ and Gradle (or initialized Gradle wrapper)

### Build Scanner & APK

```bash
# 1. Cross-compile scanner and stage into app/app/src/main/jniLibs/arm64-v8a/libunixnu_scanner.so
./scripts/build-scanner.sh

# 2. Build debug APK (runs build-scanner.sh automatically)
./scripts/build-app.sh
```
