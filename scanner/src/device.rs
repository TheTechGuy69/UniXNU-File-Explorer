// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::error::ScannerError;

/// Maximum bytes allowed for a single bounded allocation read.
pub const MAX_SINGLE_READ: usize = 64 * 1024 * 1024;

/// Linux BLKGETSIZE64 ioctl number (_IOR(0x12, 114, size_t)).
const BLKGETSIZE64: u32 = 0x8008_1272;

/// Read-only random-access byte source.
pub trait ReadAt {
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError>;

    fn read_exact_alloc(&self, offset: u64, len: usize) -> Result<Vec<u8>, ScannerError> {
        if len > MAX_SINGLE_READ {
            return Err(ScannerError::OutOfBounds {
                offset,
                len: len as u64,
                limit: MAX_SINGLE_READ as u64,
            });
        }
        let mut buf = vec![0u8; len];
        self.read_at(offset, &mut buf)?;
        Ok(buf)
    }
}

/// Strictly O_RDONLY file or block device reader.
/// Never opens with write, create, or append flags.
pub struct ReadOnlyBlockSource {
    file: File,
    size: u64,
    pub path: PathBuf,
}

impl ReadOnlyBlockSource {
    pub fn open(path: &Path) -> Result<Self, ScannerError> {
        // Strictly O_RDONLY | O_CLOEXEC: kernel forbids any write on this fd.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_RDONLY | libc::O_CLOEXEC)
            .open(path)?;

        let size = query_source_size(&file, path)?;
        Ok(Self {
            file,
            size,
            path: path.to_path_buf(),
        })
    }
}

impl ReadAt for ReadOnlyBlockSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError> {
        let len = buf.len() as u64;
        let end = offset.checked_add(len).ok_or(ScannerError::OutOfBounds {
            offset,
            len,
            limit: self.size,
        })?;
        if end > self.size {
            return Err(ScannerError::OutOfBounds {
                offset,
                len,
                limit: self.size,
            });
        }
        self.file.read_exact_at(buf, offset)?;
        Ok(())
    }
}

/// Bounded sub-window over a `ReadAt` source (e.g. an SHNGROOT window).
pub struct WindowSource<'a> {
    inner: &'a dyn ReadAt,
    base: u64,
    len: u64,
}

impl<'a> WindowSource<'a> {
    pub fn new(inner: &'a dyn ReadAt, base: u64, len: u64) -> Result<Self, ScannerError> {
        let end = base.checked_add(len).ok_or(ScannerError::OutOfBounds {
            offset: base,
            len,
            limit: inner.size(),
        })?;
        if end > inner.size() {
            return Err(ScannerError::OutOfBounds {
                offset: base,
                len,
                limit: inner.size(),
            });
        }
        Ok(Self { inner, base, len })
    }
}

impl<'a> ReadAt for WindowSource<'a> {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError> {
        let read_len = buf.len() as u64;
        let end = offset.checked_add(read_len).ok_or(ScannerError::OutOfBounds {
            offset,
            len: read_len,
            limit: self.len,
        })?;
        if end > self.len {
            return Err(ScannerError::OutOfBounds {
                offset,
                len: read_len,
                limit: self.len,
            });
        }
        let phys = self.base.checked_add(offset).ok_or(ScannerError::OutOfBounds {
            offset,
            len: read_len,
            limit: self.len,
        })?;
        self.inner.read_at(phys, buf)
    }
}

fn query_source_size(file: &File, path: &Path) -> Result<u64, ScannerError> {
    let meta = file.metadata()?;
    let file_type = meta.file_type();
    if file_type.is_block_device() {
        let mut size_bytes: u64 = 0;
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                BLKGETSIZE64 as libc::Ioctl,
                &mut size_bytes as *mut u64,
            )
        };
        if rc != 0 {
            return Err(ScannerError::Io(io::Error::last_os_error()));
        }
        if size_bytes == 0 {
            return Err(ScannerError::CorruptStructure(format!(
                "block device {} reported zero size",
                path.display()
            )));
        }
        Ok(size_bytes)
    } else if file_type.is_file() {
        Ok(meta.len())
    } else {
        Err(ScannerError::CorruptStructure(format!(
            "unsupported source type at {} (mode 0o{:o})",
            path.display(),
            meta.mode()
        )))
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredPartition {
    pub by_name_path: PathBuf,
    pub resolved_path: PathBuf,
}

/// Default GPT partition name.
pub const DEFAULT_PARTITION: &str = "unixnu";

/// Most partitions `list_partitions` reports.
const MAX_LISTED_PARTITIONS: usize = 512;

/// A GPT partition name as it appears in a by-name folder: 1-64 of [A-Za-z0-9_.-], not
/// "." or "..". Anything else (e.g. "../sda") is refused before it touches the filesystem.
pub fn validate_partition_name(name: &str) -> Result<(), ScannerError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(ScannerError::PartitionNotFound(format!("invalid partition name '{name}'")))
    }
}

/// by-name folders under `dev_block_root`, in search order: by-name, bootdevice/by-name,
/// platform/*/by-name, platform/*/*/by-name (Samsung Exynos and Qualcomm layouts).
pub fn by_name_dirs(dev_block_root: &Path) -> Vec<PathBuf> {
    let sorted_subdirs = |dir: &Path| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(dir)
            .map(|it| it.filter_map(|e| e.ok().map(|ent| ent.path())).collect())
            .unwrap_or_default();
        v.sort();
        v
    };
    let mut dirs = vec![
        dev_block_root.join("by-name"),
        dev_block_root.join("bootdevice").join("by-name"),
    ];
    for sub in sorted_subdirs(&dev_block_root.join("platform")) {
        dirs.push(sub.join("by-name"));
        for n in sorted_subdirs(&sub) {
            dirs.push(n.join("by-name"));
        }
    }
    dirs.retain(|d| d.is_dir());
    dirs
}

/// Find the "unixnu" GPT partition under /dev/block/by-name (never hardcoding sda34).
pub fn discover_unixnu_partition() -> Result<DiscoveredPartition, ScannerError> {
    discover_partition_in(Path::new("/dev/block"), DEFAULT_PARTITION)
}

/// Testable helper that resolves `<dev_block_root>/by-name/<name>` or platform subpaths.
pub fn discover_partition_in(
    dev_block_root: &Path,
    name: &str,
) -> Result<DiscoveredPartition, ScannerError> {
    validate_partition_name(name)?;
    for dir in by_name_dirs(dev_block_root) {
        let cand = dir.join(name);
        if cand.exists() {
            let resolved = fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
            return Ok(DiscoveredPartition {
                by_name_path: cand,
                resolved_path: resolved,
            });
        }
    }
    Err(ScannerError::PartitionNotFound(format!(
        "could not locate GPT partition '{}' under {}/by-name",
        name,
        dev_block_root.display()
    )))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PartitionInfo {
    pub name: String,
    pub by_name_path: String,
    pub resolved_path: String,
    /// From sysfs (`/sys/class/block/<node>/size` x 512); None if unknown.
    pub size_bytes: Option<u64>,
    /// "shngroot" or "apfs" if block 0 says so; None otherwise or if unreadable.
    pub layout: Option<String>,
}

/// List the partitions in every by-name folder (first occurrence of each block node wins).
/// Only the first 4 KiB of each is read, O_RDONLY, to tag SHNGROOT/APFS candidates.
pub fn list_partitions(dev_block_root: &Path, sys_class_block: &Path) -> Vec<PartitionInfo> {
    let mut out: Vec<PartitionInfo> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for dir in by_name_dirs(dev_block_root) {
        let mut names: Vec<String> = fs::read_dir(&dir)
            .map(|it| it.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
            .unwrap_or_default();
        names.sort();
        for name in names {
            if out.len() >= MAX_LISTED_PARTITIONS || validate_partition_name(&name).is_err() {
                continue;
            }
            let link = dir.join(&name);
            let resolved = fs::canonicalize(&link).unwrap_or_else(|_| link.clone());
            if !seen.insert(resolved.clone()) {
                continue;
            }
            let size_bytes = resolved
                .file_name()
                .and_then(|n| fs::read_to_string(sys_class_block.join(n).join("size")).ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .and_then(|sectors| sectors.checked_mul(512));
            out.push(PartitionInfo {
                name,
                by_name_path: link.to_string_lossy().into_owned(),
                resolved_path: resolved.to_string_lossy().into_owned(),
                size_bytes,
                layout: layout_hint(&resolved),
            });
        }
    }
    out
}

fn layout_hint(path: &Path) -> Option<String> {
    let src = ReadOnlyBlockSource::open(path).ok()?;
    if src.size() < 4096 {
        return None;
    }
    let mut b = [0u8; 4096];
    src.read_at(0, &mut b).ok()?;
    if &b[0..8] == crate::shngroot::SHNGROOT_MAGIC {
        Some("shngroot".into())
    } else if &b[32..36] == b"NXSB" {
        Some("apfs".into())
    } else {
        None
    }
}

/// Ensure an export/logs destination path is a regular user-space file path and
/// can never target a device node, procfs, or sysfs entry — even via `..` or symlinks.
pub fn validate_export_dest(dest: &Path) -> Result<(), ScannerError> {
    use std::path::Component;
    let bad = |why: &str| {
        Err(ScannerError::InvalidDestination(format!("{}: {}", dest.display(), why)))
    };
    if !dest.is_absolute() {
        return bad("destination must be an absolute path");
    }
    if dest.components().any(|c| matches!(c, Component::ParentDir)) {
        return bad("'..' is not allowed in the destination");
    }
    // Resolve the deepest existing ancestor through any symlinks.
    let mut probe = dest.to_path_buf();
    let real = loop {
        if let Ok(r) = fs::canonicalize(&probe) {
            break r;
        }
        if !probe.pop() {
            return bad("no existing ancestor");
        }
    };
    for forbidden in ["/dev", "/sys", "/proc"] {
        if real.starts_with(forbidden) || dest.starts_with(forbidden) {
            return bad("writing to device/proc/sys paths is forbidden");
        }
    }
    // On the phone, exports may only land under /sdcard/UniXNU/ (host builds: any safe path,
    // so tests can use temp dirs).
    #[cfg(target_os = "android")]
    if let Err(why) = check_android_export_root(dest, &real) {
        return bad(why);
    }
    if let Ok(meta) = fs::symlink_metadata(dest) {
        let ft = meta.file_type();
        if ft.is_symlink() {
            return bad("destination is a symlink");
        }
        if ft.is_block_device() || ft.is_char_device() || ft.is_fifo() || ft.is_socket() {
            return bad("destination is a special device/pipe");
        }
    }
    Ok(())
}

pub const ANDROID_EXPORT_ROOT: &str = "/sdcard/UniXNU";

/// `dest` must sit below /sdcard/UniXNU/ and its deepest existing ancestor (`real`, fully
/// resolved) must be inside shared storage, so no symlink can redirect the write elsewhere.
pub fn check_android_export_root(dest: &Path, real: &Path) -> Result<(), &'static str> {
    if !dest.starts_with(ANDROID_EXPORT_ROOT) || dest == Path::new(ANDROID_EXPORT_ROOT) {
        return Err("exports are only allowed under /sdcard/UniXNU/");
    }
    const STORAGE_ROOTS: [&str; 5] = [
        "/storage/emulated",
        "/data/media",
        "/mnt/user",
        "/mnt/pass_through",
        "/mnt/runtime",
    ];
    if !STORAGE_ROOTS.iter().any(|r| real.starts_with(r)) {
        return Err("/sdcard/UniXNU does not resolve into shared storage");
    }
    Ok(())
}

/// Create an export output file without following a symlink at the final component.
pub fn create_export_file(dest: &Path) -> Result<File, ScannerError> {
    validate_export_dest(dest)?;
    Ok(OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)?)
}

#[cfg(test)]
mod dest_tests {
    use super::*;
    #[test]
    fn rejects_traversal_symlink_and_devices() {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("evil");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        assert!(validate_export_dest(&link).is_err());
        let dirlink = d.path().join("devdir");
        std::os::unix::fs::symlink("/dev", &dirlink).unwrap();
        assert!(validate_export_dest(&dirlink.join("x")).is_err());
        assert!(validate_export_dest(&d.path().join("../../dev/sda")).is_err());
        assert!(validate_export_dest(Path::new("/dev/block/sda34")).is_err());
        assert!(validate_export_dest(Path::new("relative/x")).is_err());
        assert!(validate_export_dest(&d.path().join("ok/file.bin")).is_ok());
    }

    #[test]
    fn android_export_root_rule() {
        let ok = |d: &str, r: &str| check_android_export_root(Path::new(d), Path::new(r)).is_ok();
        assert!(ok("/sdcard/UniXNU/etc/hosts", "/storage/emulated/0/UniXNU"));
        assert!(ok("/sdcard/UniXNU/x.tar.gz", "/data/media/0"));
        assert!(!ok("/sdcard/UniXNU", "/storage/emulated/0/UniXNU"));
        assert!(!ok("/sdcard/Download/x", "/storage/emulated/0/Download"));
        assert!(!ok("/data/local/tmp/x", "/data/local/tmp"));
        assert!(!ok("/sdcard/UniXNUevil/x", "/storage/emulated/0"));
        // /sdcard/UniXNU symlinked to somewhere outside shared storage
        assert!(!ok("/sdcard/UniXNU/x", "/data/system"));
        assert!(!ok("/sdcard/UniXNU/x", "/"));
    }
}
