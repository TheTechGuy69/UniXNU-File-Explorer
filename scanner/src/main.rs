// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::io::{self, Write};
use std::process;

use clap::Parser;

use unixnu_scanner::cli::{Cli, Command};
use unixnu_scanner::device::{discover_partition_in, list_partitions, ReadOnlyBlockSource, DEFAULT_PARTITION};
use unixnu_scanner::error::ScannerError;
use unixnu_scanner::json_out::{ErrorResponse, SCHEMA_VERSION};
use unixnu_scanner::session::{Session, DEFAULT_CACHE_BLOCKS};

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
        Command::Partitions => "partitions",
        Command::Serve { .. } => "serve",
        Command::SealProbe => "seal-probe",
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
        Some(path) => Ok((None, ReadOnlyBlockSource::open(path)?)),
        None => {
            let name = cli.partition.as_deref().unwrap_or(DEFAULT_PARTITION);
            let found = discover_partition_in(std::path::Path::new("/dev/block"), name)?;
            let src = ReadOnlyBlockSource::open(&found.resolved_path)?;
            Ok((Some(found.by_name_path.to_string_lossy().into_owned()), src))
        }
    }
}

fn print_json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string(v).unwrap());
}

fn run(cli: Cli) -> Result<(), ScannerError> {
    if let Command::Partitions = cli.command {
        let parts = list_partitions(std::path::Path::new("/dev/block"), std::path::Path::new("/sys/class/block"));
        if cli.json {
            print_json(&serde_json::json!({
                "schema": SCHEMA_VERSION,
                "ok": true,
                "default": DEFAULT_PARTITION,
                "partitions": parts,
            }));
        } else {
            for p in &parts {
                let size = p.size_bytes.map_or("?".to_string(), |b| format!("{} MiB", b >> 20));
                println!("{:<24} {:>12} {:<9} {}", p.name, size, p.layout.as_deref().unwrap_or("-"), p.resolved_path);
            }
        }
        return Ok(());
    }
    let (by_name, source) = open_source(&cli)?;
    let cache_blocks = match &cli.command {
        Command::Serve { cache_blocks } => *cache_blocks,
        _ => DEFAULT_CACHE_BLOCKS,
    };
    let mut s = Session::new(source, by_name, cache_blocks);
    let w = cli.window.as_deref();
    let v = cli.volume.as_deref();

    match &cli.command {
        Command::Serve { .. } => {
            let stdin = io::stdin();
            s.serve(stdin.lock(), io::stdout().lock())?;
        }
        Command::Scan => {
            let r = s.scan(w);
            if cli.json {
                print_json(&r);
                return Ok(());
            }
            println!("Device: {} ({} bytes, layout={})", r.device_path, r.partition_bytes, r.layout);
            if let Some(win) = &r.selected_window {
                match &r.gpt_partition {
                    Some(p) => println!("Window: {win} (GPT partition #{} {})", p.number, p.name),
                    None => println!("Window: {win} (bare APFS container)"),
                }
            }
            if let Some(c) = &r.container {
                println!(
                    "APFS Container {} (block_size={}, blocks={}, xid={})",
                    c.uuid, c.block_size, c.block_count, c.xid
                );
                for v in &c.volumes {
                    println!(
                        "  Volume [{}]: {} (UUID {}, files={}, dirs={}, unencrypted={}{})",
                        v.index,
                        v.name,
                        v.uuid,
                        v.num_files,
                        v.num_directories,
                        v.unencrypted,
                        match (v.sealed, v.seal_broken_xid) {
                            (false, _) => String::new(),
                            (true, Some(0)) => ", sealed (intact)".to_string(),
                            (true, Some(x)) => format!(", sealed (seal broken at xid {x})"),
                            (true, None) => ", sealed (integrity metadata unreadable)".to_string(),
                        }
                    );
                }
            } else if let Some(err) = &r.container_error {
                println!("Container warning: {err}");
            }
            if let Some(lw) = &r.log_window {
                println!(
                    "Log window: magic={}, offset={}, bytes={}, tag={}",
                    lw.magic_present,
                    lw.window_offset,
                    lw.window_bytes,
                    lw.tag.clone().unwrap_or_else(|| "-".to_string())
                );
            }
        }
        Command::Ls { path } => {
            let r = s.ls(w, v, path)?;
            if cli.json {
                print_json(&r);
            } else {
                for e in r.entries {
                    let suffix = e.symlink_target.map(|t| format!(" -> {t}")).unwrap_or_default();
                    println!("{:<7} {:>10} {:06o} {}{}", e.kind, e.size, e.mode, e.name, suffix);
                }
            }
        }
        Command::Stat { path } => {
            let st = s.stat(w, v, path)?;
            if cli.json {
                print_json(&st);
            } else {
                println!("Path: {}", st.path);
                println!("Inode: {} (parent={})", st.inode, st.parent_id);
                println!("Type: {}  Mode: {:06o}  Size: {}", st.kind, st.mode, st.size);
                println!("UID/GID: {}:{}  Extents: {}", st.uid, st.gid, st.extents_count);
                if let Some(t) = st.symlink_target {
                    println!("Symlink -> {t}");
                }
            }
        }
        Command::Cat { path, max_bytes } => {
            let (r, data) = s.cat(w, v, path, *max_bytes)?;
            if cli.json {
                print_json(&r);
            } else {
                io::stdout().write_all(&data)?;
            }
        }
        Command::Export { path, dest } => {
            let r = s.export(w, v, path, dest)?;
            if cli.json {
                print_json(&r);
            } else {
                println!(
                    "Exported {} file(s), {} bytes from {} to {}",
                    r.files_exported, r.bytes_exported, path, r.dest_path
                );
                if r.skipped_compressed_count > 0 {
                    println!(
                        "{} compressed file(s) skipped (not supported yet):",
                        r.skipped_compressed_count
                    );
                    for p in &r.skipped_compressed {
                        println!("  {p}");
                    }
                    let unlisted = r.skipped_compressed_count - r.skipped_compressed.len() as u64;
                    if unlisted > 0 {
                        println!("  ... and {unlisted} more");
                    }
                }
            }
        }
        Command::Partitions => unreachable!("handled before a partition is opened"),
        Command::SealProbe => {
            let r = s.seal_probe(w, v)?;
            if cli.json {
                print_json(&r);
            } else {
                print_seal_probe(&r);
            }
        }
        Command::Logs { dest } => {
            let r = s.logs(dest)?;
            if cli.json {
                print_json(&r);
            } else {
                println!(
                    "Packed {} bytes ({} files) to {}",
                    r.archive_bytes,
                    r.archived_files.len(),
                    r.dest_path
                );
            }
        }
    }
    Ok(())
}

fn print_seal_probe(r: &unixnu_scanner::apfs::probe::SealProbe) {
    let a = &r.apsb;
    println!("seal-probe (read-only): volume [{}] {} container_xid={}", r.volume_index, r.volume_name, r.container_xid);
    println!(
        "APSB: o_xid={} incompat=0x{:x} root_tree oid={} type=0x{:08x} paddr={} omap={} \
         snap_meta oid={} type=0x{:08x} revert_to_xid={} im_oid={} fext oid={} type=0x{:08x}",
        a.o_xid, a.incompatible_features, a.root_tree_oid, a.root_tree_type, a.root_tree_paddr,
        a.omap_paddr, a.snap_meta_tree_oid, a.snap_meta_tree_type, a.revert_to_xid,
        a.integrity_meta_oid, a.fext_tree_oid, a.fext_tree_type
    );
    match (&r.omap, &r.omap_error) {
        (Some(o), _) => println!(
            "OMAP: flags=0x{:x} snap_count={} tree={} snapshot_tree={} most_recent_snap={}",
            o.flags, o.snap_count, o.tree_paddr, o.snapshot_tree_oid, o.most_recent_snap
        ),
        (None, e) => println!("OMAP: error {}", e.as_deref().unwrap_or("?")),
    }
    match (&r.integrity, &r.integrity_error) {
        (Some(i), _) => println!(
            "Integrity meta @{}: version={} im_flags=0x{:x} im_broken_xid={} hash_type={} root_hash={}",
            i.paddr, i.version, i.im_flags, i.broken_xid, i.hash_type, i.root_hash
        ),
        (None, e) => println!("Integrity meta: error {}", e.as_deref().unwrap_or("?")),
    }
    if let Some(e) = &r.snapshots_error {
        println!("Snapshots: error {e}");
    }
    println!("Snapshots: {}", r.snapshots.len());
    for s in &r.snapshots {
        println!("  {} xid={} sblock_oid={} flags=0x{:x}", s.name, s.xid, s.sblock_oid, s.flags);
        if let Some(sb) = &s.sb {
            println!(
                "    sb: o_xid={} root_tree oid={} type=0x{:08x} omap={} im_oid={}",
                sb.o_xid, sb.root_tree_oid, sb.root_tree_type, sb.omap_paddr, sb.integrity_meta_oid
            );
            match (&sb.integrity, &sb.integrity_error) {
                (Some(i), _) => println!(
                    "    im @{}: im_flags=0x{:x} broken_xid={} hash_type={} root_hash={}",
                    i.paddr, i.im_flags, i.broken_xid, i.hash_type, i.root_hash
                ),
                (None, e) => println!("    im: error {}", e.as_deref().unwrap_or("?")),
            }
        }
        if let Some(e) = &s.sb_error {
            println!("    sb: error {e}");
        }
    }
    for t in &r.trees {
        println!("Tree {}:", t.label);
        if let Some(p) = t.root_paddr {
            println!(
                "  root paddr={} hash={} matches=[{}] btn_flags=0x{:04x} level={} bt_flags=0x{:x} children={}",
                p,
                t.root_hash.as_deref().unwrap_or("-"),
                t.root_matches.join(","),
                t.root_btn_flags.unwrap_or(0),
                t.root_level.unwrap_or(0),
                t.root_bt_flags.unwrap_or(0),
                t.children_total
            );
        }
        if let Some(e) = &t.root_error {
            println!("  root: {e}");
        }
        for c in &t.children {
            println!(
                "  [{}] key=({},{}) val_len={} ptr={} expect={}",
                c.index, c.key_oid, c.key_type, c.val_len, c.ptr, c.expected_hash
            );
            for rt in &c.routes {
                match &rt.error {
                    Some(e) => println!("      {:<28} error: {e}", rt.route),
                    None => println!(
                        "      {:<28} paddr={} {} hash={}{} {}",
                        rt.route,
                        rt.paddr.unwrap_or(0),
                        if rt.matches { "MATCH" } else { "no   " },
                        rt.hash.as_deref().unwrap_or("-"),
                        rt.alt_hash_type.map(|t| format!(" (matches hash_type {t})")).unwrap_or_default(),
                        rt.node.as_deref().unwrap_or("")
                    ),
                }
            }
            if let Some(x) = &c.cross_match {
                println!("      cross-match: {x}");
            }
        }
    }
    println!("Verdict:");
    for v in &r.verdict {
        println!("  {v}");
    }
}
