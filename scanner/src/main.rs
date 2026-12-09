// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::io::{self, Write};
use std::process;

use clap::Parser;

use unixnu_scanner::cli::{Cli, Command};
use unixnu_scanner::device::{discover_unixnu_partition, ReadOnlyBlockSource};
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
        Command::Serve { .. } => "serve",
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
            let found = discover_unixnu_partition()?;
            let src = ReadOnlyBlockSource::open(&found.resolved_path)?;
            Ok((Some(found.by_name_path.to_string_lossy().into_owned()), src))
        }
    }
}

fn print_json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string(v).unwrap());
}

fn run(cli: Cli) -> Result<(), ScannerError> {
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
