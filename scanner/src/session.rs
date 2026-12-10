// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

//! One read-only scanner session: opens the partition once, selects SHNGROOT windows
//! (unwrapping GPT disk images), and keeps each opened APFS container — with its LRU
//! node cache — for the lifetime of the process. Used by the one-shot CLI commands and
//! by `serve`, so both share exactly the same read and export code paths.

use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::Deserialize;

use crate::apfs::fs::{ApfsContainer, VolumeHandle};
use crate::apfs::types::format_uuid;
use crate::cache::{CacheStats, CachedSource};
use crate::device::{ReadAt, ReadOnlyBlockSource, WindowSource};
use crate::error::ScannerError;
use crate::gpt::{locate_apfs_partition, GptPartition};
use crate::json_out::{
    CatResponse, ContainerSummary, ErrorResponse, ExportResponse, GptSummary, LogsResponse,
    LsEntry, LsResponse, ScanResponse, StatResponse, VolumeSummary, SCHEMA_VERSION,
};
use crate::log_window::{inspect_log_window, pack_logs_tar_gz};
use crate::shngroot::{detect_layout, PartitionLayout, ShngWindow};

pub const DEFAULT_CACHE_BLOCKS: usize = 4096;
const MAX_REQUEST_LINE: u64 = 64 * 1024;

/// An opened window (or raw container). Leaked on purpose: at most one per window, and
/// it must live as long as the process because the container borrows its backing source.
pub struct Opened {
    pub layout: String,
    pub window: Option<String>,
    pub windows: Vec<ShngWindow>,
    pub gpt: Option<GptPartition>,
    pub cache: &'static CachedSource<'static>,
    pub container: ApfsContainer<'static>,
}

pub struct Session {
    pub source: &'static ReadOnlyBlockSource,
    pub by_name: Option<String>,
    cache_blocks: usize,
    layout: Option<PartitionLayout>,
    opened: HashMap<String, &'static Opened>,
}

fn leak<T>(v: T) -> &'static T {
    Box::leak(Box::new(v))
}

/// Errors caused by a window shorter than the container inside it get a clear message.
fn annotate(window: Option<&str>, err: ScannerError) -> ScannerError {
    let Some(name) = window else { return err };
    let short = matches!(err, ScannerError::OutOfBounds { .. })
        || err.to_string().contains("APFS container expects");
    if short {
        ScannerError::CorruptStructure(format!(
            "{name} window incomplete: the SHNGROOT window is smaller than the APFS \
             container inside it ({err})"
        ))
    } else {
        err
    }
}

impl Session {
    pub fn new(source: ReadOnlyBlockSource, by_name: Option<String>, cache_blocks: usize) -> Self {
        Self {
            source: leak(source),
            by_name,
            cache_blocks,
            layout: None,
            opened: HashMap::new(),
        }
    }

    fn layout(&mut self) -> Result<PartitionLayout, ScannerError> {
        if self.layout.is_none() {
            self.layout = Some(detect_layout(self.source)?);
        }
        Ok(self.layout.clone().unwrap())
    }

    /// Select and open the APFS container for `window` (default: "OS", else the first).
    pub fn open(&mut self, window: Option<&str>) -> Result<&'static Opened, ScannerError> {
        let src: &'static dyn ReadAt = self.source;
        let (key, layout, name, windows, base, len) = match self.layout()? {
            PartitionLayout::RawApfs => {
                if let Some(w) = window {
                    return Err(ScannerError::NotFound(format!(
                        "partition uses raw APFS layout; SHNGROOT window '{w}' does not exist"
                    )));
                }
                (String::new(), "raw_apfs", None, Vec::new(), 0, src.size())
            }
            PartitionLayout::ShngRoot(m) => {
                let chosen = match window {
                    Some(n) => m.windows.iter().find(|w| w.name.eq_ignore_ascii_case(n)).ok_or_else(
                        || ScannerError::NotFound(format!("SHNGROOT window '{n}' not found")),
                    )?,
                    None => m.windows.iter().find(|w| w.name == "OS").unwrap_or(&m.windows[0]),
                }
                .clone();
                (
                    chosen.name.clone(),
                    "shngroot",
                    Some(chosen.name.clone()),
                    m.windows.clone(),
                    chosen.offset,
                    chosen.size,
                )
            }
        };
        if let Some(o) = self.opened.get(&key) {
            return Ok(o);
        }
        let wname = name.as_deref();
        let window_src = WindowSource::new(src, base, len).map_err(|e| annotate(wname, e))?;
        let gpt = locate_apfs_partition(&window_src)?;
        let backing: &'static WindowSource<'static> = match &gpt {
            Some(p) => leak(WindowSource::new(src, base + p.offset, p.size).map_err(|e| annotate(wname, e))?),
            None => leak(window_src),
        };
        let cache: &'static CachedSource<'static> = leak(CachedSource::new(backing, self.cache_blocks));
        let container = ApfsContainer::open(cache).map_err(|e| annotate(wname, e))?;
        let opened = leak(Opened {
            layout: layout.to_string(),
            window: name,
            windows,
            gpt,
            cache,
            container,
        });
        self.opened.insert(key, opened);
        Ok(opened)
    }

    fn vol<'s>(o: &'s Opened, volume: Option<&str>) -> Result<&'s VolumeHandle, ScannerError> {
        o.container.select_volume(volume)
    }

    pub fn scan(&mut self, window: Option<&str>) -> ScanResponse {
        let (log_window, log_window_error) = match inspect_log_window(self.source) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let mut resp = ScanResponse {
            schema: SCHEMA_VERSION,
            ok: true,
            partition_by_name: self.by_name.clone(),
            device_path: self.source.path.to_string_lossy().into_owned(),
            partition_bytes: self.source.size(),
            layout: "unknown".to_string(),
            selected_window: window.map(str::to_string),
            windows: Vec::new(),
            gpt_partition: None,
            container: None,
            container_error: None,
            log_window,
            log_window_error,
        };
        if let Ok(PartitionLayout::ShngRoot(m)) = self.layout() {
            resp.layout = "shngroot".to_string();
            resp.windows = m.windows;
        } else if let Ok(PartitionLayout::RawApfs) = self.layout() {
            resp.layout = "raw_apfs".to_string();
        }
        match self.open(window) {
            Ok(o) => {
                let c = &o.container;
                resp.layout = o.layout.clone();
                resp.selected_window = o.window.clone();
                resp.gpt_partition = o.gpt.as_ref().map(|p| GptSummary {
                    number: p.index + 1,
                    name: p.name.clone(),
                    first_lba: p.first_lba,
                    last_lba: p.last_lba,
                });
                resp.container = Some(ContainerSummary {
                    uuid: format_uuid(&c.nx.uuid),
                    block_size: c.nx.block_size,
                    block_count: c.nx.block_count,
                    xid: c.nx.header.o_xid,
                    volumes: c
                        .volumes
                        .iter()
                        .map(|v| VolumeSummary {
                            index: v.index,
                            oid: v.oid,
                            name: v.sb.volname.clone(),
                            uuid: format_uuid(&v.sb.uuid),
                            unencrypted: v.sb.is_unencrypted(),
                            num_files: v.sb.num_files,
                            num_directories: v.sb.num_directories,
                            num_symlinks: v.sb.num_symlinks,
                            blocks_alloced: v.sb.total_blocks_alloced,
                            blocks_freed: v.sb.total_blocks_freed,
                            sealed: v.sb.is_sealed(),
                            seal_broken_xid: match &v.seal {
                                Some(Ok(si)) => Some(si.broken_xid),
                                _ => None,
                            },
                        })
                        .collect(),
                });
            }
            Err(e) => resp.container_error = Some(e.to_string()),
        }
        resp
    }

    pub fn ls(&mut self, window: Option<&str>, volume: Option<&str>, path: &str) -> Result<LsResponse, ScannerError> {
        let o = self.open(window)?;
        let vol = Self::vol(o, volume)?;
        let entries = o.container.list_dir(vol, path).map_err(|e| annotate(o.window.as_deref(), e))?;
        Ok(LsResponse {
            schema: SCHEMA_VERSION,
            ok: true,
            window: o.window.clone(),
            volume: vol.sb.volname.clone(),
            path: path.to_string(),
            entries: entries
                .into_iter()
                .map(|e| LsEntry {
                    name: e.name,
                    inode: e.inode,
                    kind: e.kind.as_str().to_string(),
                    size: e.size,
                    mode: e.mode,
                    mode_octal: format!("{:06o}", e.mode),
                    uid: e.uid,
                    gid: e.gid,
                    mtime_ns: e.mtime_ns,
                    ctime_ns: e.ctime_ns,
                    symlink_target: e.symlink_target,
                })
                .collect(),
        })
    }

    pub fn stat(&mut self, window: Option<&str>, volume: Option<&str>, path: &str) -> Result<StatResponse, ScannerError> {
        let o = self.open(window)?;
        let vol = Self::vol(o, volume)?;
        let st = o.container.stat_path(vol, path).map_err(|e| annotate(o.window.as_deref(), e))?;
        Ok(StatResponse {
            schema: SCHEMA_VERSION,
            ok: true,
            window: o.window.clone(),
            volume: vol.sb.volname.clone(),
            path: st.path,
            inode: st.inode,
            parent_id: st.parent_id,
            private_id: st.private_id,
            kind: st.kind.as_str().to_string(),
            size: st.size,
            mode: st.mode,
            mode_octal: format!("{:06o}", st.mode),
            uid: st.uid,
            gid: st.gid,
            nlink: st.nlink,
            bsd_flags: st.bsd_flags,
            create_time_ns: st.create_time_ns,
            mod_time_ns: st.mod_time_ns,
            change_time_ns: st.change_time_ns,
            access_time_ns: st.access_time_ns,
            extents_count: st.extents_count,
            symlink_target: st.symlink_target,
            xattrs: st.xattrs,
        })
    }

    /// Returns the response plus the raw bytes (for plain-text `cat`).
    pub fn cat(
        &mut self,
        window: Option<&str>,
        volume: Option<&str>,
        path: &str,
        max_bytes: usize,
    ) -> Result<(CatResponse, Vec<u8>), ScannerError> {
        let o = self.open(window)?;
        let vol = Self::vol(o, volume)?;
        let (resolved, size, data, truncated) = o
            .container
            .read_file_bounded(vol, path, max_bytes)
            .map_err(|e| annotate(o.window.as_deref(), e))?;
        let (encoding, encoded) = match std::str::from_utf8(&data) {
            Ok(s) => ("utf8".to_string(), s.to_string()),
            Err(_) => ("base64".to_string(), BASE64.encode(&data)),
        };
        Ok((
            CatResponse {
                schema: SCHEMA_VERSION,
                ok: true,
                window: o.window.clone(),
                volume: vol.sb.volname.clone(),
                path: resolved,
                size,
                returned_bytes: data.len(),
                truncated,
                encoding,
                data: encoded,
            },
            data,
        ))
    }

    /// Export goes through `ApfsContainer::export_path`, i.e. validate_export_dest +
    /// create_export_file, exactly like the one-shot CLI command.
    pub fn export(
        &mut self,
        window: Option<&str>,
        volume: Option<&str>,
        path: &str,
        dest: &Path,
    ) -> Result<ExportResponse, ScannerError> {
        let o = self.open(window)?;
        let vol = Self::vol(o, volume)?;
        let stats = o
            .container
            .export_path(vol, path, dest)
            .map_err(|e| annotate(o.window.as_deref(), e))?;
        Ok(ExportResponse {
            schema: SCHEMA_VERSION,
            ok: true,
            window: o.window.clone(),
            volume: vol.sb.volname.clone(),
            source_path: path.to_string(),
            dest_path: dest.to_string_lossy().into_owned(),
            files_exported: stats.files,
            bytes_exported: stats.bytes,
            skipped_compressed_count: stats.skipped_compressed_count,
            skipped_compressed: stats.skipped_compressed,
        })
    }

    pub fn seal_probe(
        &mut self,
        window: Option<&str>,
        volume: Option<&str>,
    ) -> Result<crate::apfs::probe::SealProbe, ScannerError> {
        let o = self.open(window)?;
        let vol = Self::vol(o, volume)?;
        crate::apfs::probe::seal_probe(&o.container, vol)
    }

    pub fn logs(&mut self, dest: &Path) -> Result<LogsResponse, ScannerError> {
        let (summary, archive_bytes, archived_files) = pack_logs_tar_gz(self.source, dest)?;
        Ok(LogsResponse {
            schema: SCHEMA_VERSION,
            ok: true,
            dest_path: dest.to_string_lossy().into_owned(),
            archive_bytes,
            archived_files,
            log_window: summary,
        })
    }

    pub fn cache_stats(&self) -> Vec<(Option<String>, CacheStats)> {
        let mut v: Vec<_> = self.opened.values().map(|o| (o.window.clone(), o.cache.stats())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

/// One `serve` request (one JSON object per line on stdin).
#[derive(Debug, Deserialize)]
pub struct Request {
    #[serde(default)]
    pub id: serde_json::Value,
    pub cmd: String,
    pub window: Option<String>,
    pub volume: Option<String>,
    pub path: Option<String>,
    pub dest: Option<PathBuf>,
    pub max_bytes: Option<usize>,
}

fn to_value<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

impl Session {
    pub fn handle(&mut self, req: &Request) -> serde_json::Value {
        let w = req.window.as_deref().filter(|s| !s.is_empty() && *s != "auto");
        let v = req.volume.as_deref().filter(|s| !s.is_empty());
        let path = req.path.as_deref().unwrap_or("/");
        let need_dest = || {
            req.dest
                .clone()
                .ok_or_else(|| ScannerError::InvalidDestination("missing dest".to_string()))
        };
        let result: Result<serde_json::Value, ScannerError> = match req.cmd.as_str() {
            "ping" => Ok(serde_json::json!({
                "schema": SCHEMA_VERSION, "ok": true, "version": env!("CARGO_PKG_VERSION")
            })),
            "scan" => Ok(to_value(&self.scan(w))),
            "ls" => self.ls(w, v, path).map(|r| to_value(&r)),
            "stat" => self.stat(w, v, path).map(|r| to_value(&r)),
            "cat" => self
                .cat(w, v, path, req.max_bytes.unwrap_or(1024 * 1024).min(16 * 1024 * 1024))
                .map(|(r, _)| to_value(&r)),
            "export" => need_dest().and_then(|d| self.export(w, v, path, &d)).map(|r| to_value(&r)),
            "logs" => need_dest().and_then(|d| self.logs(&d)).map(|r| to_value(&r)),
            "stats" => Ok(serde_json::json!({
                "schema": SCHEMA_VERSION, "ok": true,
                "caches": self.cache_stats().into_iter()
                    .map(|(w, s)| serde_json::json!({"window": w, "stats": s}))
                    .collect::<Vec<_>>()
            })),
            other => Err(ScannerError::NotFound(format!("unknown serve command '{other}'"))),
        };
        let mut out = result.unwrap_or_else(|e| {
            to_value(&ErrorResponse {
                schema: SCHEMA_VERSION,
                ok: false,
                command: req.cmd.clone(),
                error: e.to_string(),
            })
        });
        if let serde_json::Value::Object(m) = &mut out {
            m.insert("id".to_string(), req.id.clone());
        }
        out
    }

    /// Serve newline-delimited JSON requests until EOF. Requests can only ask for the same
    /// read-only operations as the CLI; nothing here writes to the partition.
    pub fn serve<R: BufRead, W: Write>(&mut self, mut input: R, mut output: W) -> std::io::Result<()> {
        loop {
            let mut line = String::new();
            let n = (&mut input).take(MAX_REQUEST_LINE).read_line(&mut line)?;
            if n == 0 {
                return Ok(());
            }
            let oversized = !line.ends_with('\n') && n as u64 == MAX_REQUEST_LINE;
            if oversized {
                // Drop the rest of the line without buffering it.
                let mut byte = [0u8; 1];
                while input.read(&mut byte)? == 1 && byte[0] != b'\n' {}
            }
            let trimmed = line.trim();
            if trimmed.is_empty() && !oversized {
                continue;
            }
            let bad = |msg: String| {
                to_value(&ErrorResponse {
                    schema: SCHEMA_VERSION,
                    ok: false,
                    command: "serve".to_string(),
                    error: msg,
                })
            };
            let resp = if oversized {
                bad(format!("request longer than {MAX_REQUEST_LINE} bytes"))
            } else {
                match serde_json::from_str::<Request>(trimmed) {
                    Ok(req) => self.handle(&req),
                    Err(e) => bad(format!("bad request: {e}")),
                }
            };
            serde_json::to_writer(&mut output, &resp)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
