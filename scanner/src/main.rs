// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::io::{self, Write};
use std::process;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clap::Parser;

use unixnu_scanner::apfs::fs::ApfsContainer;
use unixnu_scanner::apfs::types::format_uuid;
use unixnu_scanner::cli::{Cli, Command};
use unixnu_scanner::device::{
    discover_unixnu_partition, ReadAt, ReadOnlyBlockSource, WindowSource,
};
use unixnu_scanner::error::ScannerError;
use unixnu_scanner::json_out::{
    CatResponse, ContainerSummary, ErrorResponse, ExportResponse, LogsResponse, LsEntry,
    LsResponse, ScanResponse, StatResponse, VolumeSummary, SCHEMA_VERSION,
};
use unixnu_scanner::log_window::{inspect_log_window, pack_logs_tar_gz};
use unixnu_scanner::gpt::locate_apfs_partition;
use unixnu_scanner::shngroot::{detect_layout, PartitionLayout, ShngWindow};

fn main() {
    let cli = Cli::parse();
    let json = cli.json;
    let cmd_name = match &cli.command {
        Command::Scan => "scan",
        Command::Ls { .. } => "ls",
        Command::Stat { .. } => "stat",
        Command::Cat { .. } => "cat",
        Command::Export { .. } => "export",
        Command::Logs { .. } => "logs",
    };

    if let Err(err) = run(cli) {
        if json {
            let resp = ErrorResponse {
                schema: SCHEMA_VERSION,
                ok: false,
                command: cmd_name.to_string(),
                error: err.to_string(),
            };
            if let Ok(s) = serde_json::to_string(&resp) {
                println!("{s}");
            }
        } else {
            eprintln!("error: {err}");
        }
        process::exit(1);
    }
}

fn open_source(cli: &Cli) -> Result<(Option<String>, ReadOnlyBlockSource), ScannerError> {
    match &cli.device {
        Some(path) => {
            let src = ReadOnlyBlockSource::open(path)?;
            Ok((None, src))
        }
        None => {
            let found = discover_unixnu_partition()?;
            let src = ReadOnlyBlockSource::open(&found.resolved_path)?;
            Ok((
                Some(found.by_name_path.to_string_lossy().into_owned()),
                src,
            ))
        }
    }
}

enum ApfsBacking<'a> {
    Direct(&'a dyn ReadAt),
    Window(WindowSource<'a>),
}

impl<'a> ApfsBacking<'a> {
    fn as_read_at(&self) -> &dyn ReadAt {
        match self {
            ApfsBacking::Direct(r) => *r,
            ApfsBacking::Window(w) => w,
        }
    }
}

fn select_apfs_backing<'a>(
    source: &'a dyn ReadAt,
    window_opt: Option<&str>,
) -> Result<(String, Option<String>, Vec<ShngWindow>, ApfsBacking<'a>), ScannerError> {
    match detect_layout(source)? {
        PartitionLayout::RawApfs => {
            if let Some(w) = window_opt {
                return Err(ScannerError::NotFound(format!(
                    "partition uses raw APFS layout; SHNGROOT window '{w}' does not exist"
                )));
            }
            Ok((
                "raw_apfs".to_string(),
                None,
                Vec::new(),
                ApfsBacking::Direct(source),
            ))
        }
        PartitionLayout::ShngRoot(manifest) => {
            let chosen = match window_opt {
                Some(name) => manifest
                    .windows
                    .iter()
                    .find(|w| w.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| {
                        ScannerError::NotFound(format!("SHNGROOT window '{name}' not found"))
                    })?,
                None => manifest
                    .windows
                    .iter()
                    .find(|w| w.name == "OS")
                    .unwrap_or(&manifest.windows[0]),
            };
            let window = WindowSource::new(source, chosen.offset, chosen.size)?;
            // A window may hold a whole GPT disk image; if so, back APFS by its APFS partition.
            let ws = match locate_apfs_partition(&window)? {
                Some(part) => WindowSource::new(source, chosen.offset + part.offset, part.size)?,
                None => window,
            };
            Ok((
                "shngroot".to_string(),
                Some(chosen.name.clone()),
                manifest.windows.clone(),
                ApfsBacking::Window(ws),
            ))
        }
    }
}

fn run(cli: Cli) -> Result<(), ScannerError> {
    let (by_name, source) = open_source(&cli)?;

    match &cli.command {
        Command::Logs { dest } => {
            let (summary, archive_bytes, archived_files) = pack_logs_tar_gz(&source, dest)?;
            if cli.json {
                let resp = LogsResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    dest_path: dest.to_string_lossy().into_owned(),
                    archive_bytes,
                    archived_files,
                    log_window: summary,
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                println!(
                    "Packed {} bytes ({} files) to {}",
                    archive_bytes,
                    archived_files.len(),
                    dest.display()
                );
            }
            return Ok(());
        }
        Command::Scan => {
            let (log_window, log_window_error) = match inspect_log_window(&source) {
                Ok(s) => (Some(s), None),
                Err(e) => (None, Some(e.to_string())),
            };

            let selection = select_apfs_backing(&source, cli.window.as_deref());
            let (layout_str, selected_window, windows, container_res) = match &selection {
                Ok((l, sel, wins, backing)) => {
                    let c = ApfsContainer::open(backing.as_read_at());
                    (l.clone(), sel.clone(), wins.clone(), c)
                }
                Err(e) => (
                    "unknown".to_string(),
                    None,
                    Vec::new(),
                    Err(ScannerError::CorruptStructure(e.to_string())),
                ),
            };

            let (container, container_error) = match container_res {
                Ok(c) => {
                    let volumes = c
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
                        })
                        .collect();
                    (
                        Some(ContainerSummary {
                            uuid: format_uuid(&c.nx.uuid),
                            block_size: c.nx.block_size,
                            block_count: c.nx.block_count,
                            xid: c.nx.header.o_xid,
                            volumes,
                        }),
                        None,
                    )
                }
                Err(e) => (None, Some(e.to_string())),
            };

            if cli.json {
                let resp = ScanResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    partition_by_name: by_name,
                    device_path: source.path.to_string_lossy().into_owned(),
                    partition_bytes: source.size(),
                    layout: layout_str,
                    selected_window,
                    windows,
                    container,
                    container_error,
                    log_window,
                    log_window_error,
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                println!(
                    "Device: {} ({} bytes, layout={})",
                    source.path.display(),
                    source.size(),
                    layout_str
                );
                if let Some(c) = container {
                    println!(
                        "APFS Container {} (block_size={}, blocks={}, xid={})",
                        c.uuid, c.block_size, c.block_count, c.xid
                    );
                    for v in c.volumes {
                        println!(
                            "  Volume [{}]: {} (UUID {}, files={}, dirs={}, unencrypted={})",
                            v.index, v.name, v.uuid, v.num_files, v.num_directories, v.unencrypted
                        );
                    }
                } else if let Some(err) = container_error {
                    println!("Container warning: {err}");
                }
                if let Some(lw) = log_window {
                    println!(
                        "Log window: magic={}, offset={}, bytes={}, tag={}",
                        lw.magic_present,
                        lw.window_offset,
                        lw.window_bytes,
                        lw.tag.unwrap_or_else(|| "-".to_string())
                    );
                }
            }
            return Ok(());
        }
        _ => {}
    }

    let (_, selected_window, _, backing) =
        select_apfs_backing(&source, cli.window.as_deref())?;
    let container = ApfsContainer::open(backing.as_read_at())?;
    let vol = container.select_volume(cli.volume.as_deref())?;

    match &cli.command {
        Command::Ls { path } => {
            let entries = container.list_dir(vol, path)?;
            if cli.json {
                let json_entries = entries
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
                    .collect();
                let resp = LsResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    window: selected_window,
                    volume: vol.sb.volname.clone(),
                    path: path.clone(),
                    entries: json_entries,
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                for e in entries {
                    let suffix = if let Some(t) = e.symlink_target {
                        format!(" -> {t}")
                    } else {
                        String::new()
                    };
                    println!(
                        "{:<7} {:>10} {:06o} {}{}",
                        e.kind.as_str(),
                        e.size,
                        e.mode,
                        e.name,
                        suffix
                    );
                }
            }
        }
        Command::Stat { path } => {
            let st = container.stat_path(vol, path)?;
            if cli.json {
                let resp = StatResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    window: selected_window,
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
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                println!("Path: {}", st.path);
                println!("Inode: {} (parent={})", st.inode, st.parent_id);
                println!("Type: {}  Mode: {:06o}  Size: {}", st.kind.as_str(), st.mode, st.size);
                println!("UID/GID: {}:{}  Extents: {}", st.uid, st.gid, st.extents_count);
                if let Some(t) = st.symlink_target {
                    println!("Symlink -> {t}");
                }
            }
        }
        Command::Cat { path, max_bytes } => {
            let (resolved, size, data, truncated) =
                container.read_file_bounded(vol, path, *max_bytes)?;
            if cli.json {
                let (encoding, encoded) = match std::str::from_utf8(&data) {
                    Ok(s) => ("utf8".to_string(), s.to_string()),
                    Err(_) => ("base64".to_string(), BASE64.encode(&data)),
                };
                let resp = CatResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    window: selected_window,
                    volume: vol.sb.volname.clone(),
                    path: resolved,
                    size,
                    returned_bytes: data.len(),
                    truncated,
                    encoding,
                    data: encoded,
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                io::stdout().write_all(&data)?;
            }
        }
        Command::Export { path, dest } => {
            let (files, bytes) = container.export_path(vol, path, dest)?;
            if cli.json {
                let resp = ExportResponse {
                    schema: SCHEMA_VERSION,
                    ok: true,
                    window: selected_window,
                    volume: vol.sb.volname.clone(),
                    source_path: path.clone(),
                    dest_path: dest.to_string_lossy().into_owned(),
                    files_exported: files,
                    bytes_exported: bytes,
                };
                println!("{}", serde_json::to_string(&resp).unwrap());
            } else {
                println!(
                    "Exported {} file(s), {} bytes from {} to {}",
                    files,
                    bytes,
                    path,
                    dest.display()
                );
            }
        }
        Command::Scan | Command::Logs { .. } => unreachable!(),
    }

    Ok(())
}
