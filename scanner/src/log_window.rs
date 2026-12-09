// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::fs::{self, File};
use std::path::Path;

use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use tar::{Builder, Header};

use crate::apfs::types::{le_u32, le_u64};
use crate::device::{validate_export_dest, ReadAt};
use crate::error::ScannerError;

pub const LOG_BLOCK_SIZE: usize = 4096;
pub const LOG_WINDOW_BLOCKS: u64 = 8192;
pub const LOG_WINDOW_BYTES: u64 = LOG_WINDOW_BLOCKS * (LOG_BLOCK_SIZE as u64); // 32 MiB
pub const SHLOG_MAGIC: &[u8; 8] = b"SHLOG001";
pub const SHLOG_PANIC_MAGIC: &[u8; 8] = b"SHLOGPN1";
const MAX_DIAG_EXPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct ShlogSummary {
    pub magic_present: bool,
    pub window_offset: u64,
    pub window_bytes: u64,
    pub version: Option<u32>,
    pub boot_id: Option<String>,
    pub tag: Option<String>,
    pub uptime_s: Option<u32>,
    pub rounds: Option<u32>,
    pub write_errors: Option<u32>,
    pub slots_written: Option<u32>,
    pub msg_bytes: Option<u32>,
    pub has_panic: bool,
    pub diag_bytes: Option<u32>,
}

#[derive(Debug, Clone)]
struct ParsedShlogHeader {
    version: u32,
    header_bytes: u32,
    boot_id: u64,
    first_lba: u64,
    window_blocks: u32,
    msg_first: u32,
    msg_blocks: u32,
    msg_bytes: u32,
    slot_first: u32,
    slot_blocks: u32,
    slot_count: u32,
    slots_written: u32,
    uptime_s: u32,
    rounds: u32,
    write_errors: u32,
    gpt_open: u32,
    gpt_last: u32,
    state: u32,
    tag: String,
    export_first: u32,
    export_blocks: u32,
    export_bytes: u32,
    export_generation: u32,
    export_below: u32,
    diag_first: u32,
    diag_bytes: u32,
}

fn parse_shlog_header(blob: &[u8]) -> Result<Option<ParsedShlogHeader>, ScannerError> {
    if blob.len() < LOG_BLOCK_SIZE {
        return Ok(None);
    }
    if &blob[0..8] != SHLOG_MAGIC {
        return Ok(None);
    }

    let version = le_u32(blob, 8)?;
    let tag_raw = &blob[88..120];
    let tag_nul = tag_raw.iter().position(|&b| b == 0).unwrap_or(tag_raw.len());
    let tag = String::from_utf8_lossy(&tag_raw[..tag_nul]).into_owned();

    let (export_first, export_blocks, export_bytes, export_generation) = if version >= 2 {
        (
            le_u32(blob, 120)?,
            le_u32(blob, 124)?,
            le_u32(blob, 128)?,
            le_u32(blob, 132)?,
        )
    } else {
        (0, 0, 0, 0)
    };
    let export_below = if version >= 3 { le_u32(blob, 136)? } else { 0 };
    let (diag_first, diag_bytes) = if version >= 4 {
        (le_u32(blob, 140)?, le_u32(blob, 144)?)
    } else {
        (0, 0)
    };

    Ok(Some(ParsedShlogHeader {
        version,
        header_bytes: le_u32(blob, 12)?,
        boot_id: le_u64(blob, 16)?,
        first_lba: le_u64(blob, 24)?,
        window_blocks: le_u32(blob, 32)?,
        msg_first: le_u32(blob, 36)?,
        msg_blocks: le_u32(blob, 40)?,
        msg_bytes: le_u32(blob, 44)?,
        slot_first: le_u32(blob, 48)?,
        slot_blocks: le_u32(blob, 52)?,
        slot_count: le_u32(blob, 56)?,
        slots_written: le_u32(blob, 60)?,
        uptime_s: le_u32(blob, 64)?,
        rounds: le_u32(blob, 68)?,
        write_errors: le_u32(blob, 72)?,
        gpt_open: le_u32(blob, 76)?,
        gpt_last: le_u32(blob, 80)?,
        state: le_u32(blob, 84)?,
        tag,
        export_first,
        export_blocks,
        export_bytes,
        export_generation,
        export_below,
        diag_first,
        diag_bytes,
    }))
}

/// Locate the log window offset and byte length at the end of the partition/image.
pub fn locate_log_window(source: &dyn ReadAt) -> Result<(u64, u64), ScannerError> {
    let total = source.size();
    if total < LOG_BLOCK_SIZE as u64 {
        return Err(ScannerError::CorruptStructure(format!(
            "source too small ({total} bytes) for log window"
        )));
    }
    if total >= LOG_WINDOW_BYTES {
        return Ok((total - LOG_WINDOW_BYTES, LOG_WINDOW_BYTES));
    }

    // Small test image fallback: scan last <= 8 MiB in 4K steps from the end for SHLOG001,
    // otherwise use the entire aligned tail.
    let aligned_total = (total / LOG_BLOCK_SIZE as u64) * LOG_BLOCK_SIZE as u64;
    let scan_blocks = (aligned_total / LOG_BLOCK_SIZE as u64).min(2048);
    let mut magic_buf = [0u8; 8];
    for rev in 1..=scan_blocks {
        let off = aligned_total - rev * (LOG_BLOCK_SIZE as u64);
        if source.read_at(off, &mut magic_buf).is_ok() && &magic_buf == SHLOG_MAGIC {
            return Ok((off, aligned_total - off));
        }
    }
    Ok((0, aligned_total))
}

/// Inspect just the log window header without copying all 32 MiB unless needed.
pub fn inspect_log_window(source: &dyn ReadAt) -> Result<ShlogSummary, ScannerError> {
    let (win_off, win_len) = locate_log_window(source)?;
    let head = source.read_exact_alloc(win_off, LOG_BLOCK_SIZE)?;
    let parsed = parse_shlog_header(&head)?;

    match parsed {
        None => Ok(ShlogSummary {
            magic_present: false,
            window_offset: win_off,
            window_bytes: win_len,
            version: None,
            boot_id: None,
            tag: None,
            uptime_s: None,
            rounds: None,
            write_errors: None,
            slots_written: None,
            msg_bytes: None,
            has_panic: false,
            diag_bytes: None,
        }),
        Some(h) => {
            let mut has_panic = false;
            if let Some(msg_off) = (h.msg_first as u64)
                .checked_mul(LOG_BLOCK_SIZE as u64)
                .and_then(|rel| win_off.checked_add(rel))
            {
                if msg_off + 8 <= win_off + win_len {
                    let mut pbuf = [0u8; 8];
                    if source.read_at(msg_off, &mut pbuf).is_ok() {
                        has_panic = &pbuf == SHLOG_PANIC_MAGIC;
                    }
                }
            }
            let tag_disp = if h.tag.is_empty() {
                "untagged".to_string()
            } else {
                h.tag.clone()
            };
            Ok(ShlogSummary {
                magic_present: true,
                window_offset: win_off,
                window_bytes: win_len,
                version: Some(h.version),
                boot_id: Some(format!("{:x}", h.boot_id)),
                tag: Some(tag_disp),
                uptime_s: Some(h.uptime_s),
                rounds: Some(h.rounds),
                write_errors: Some(h.write_errors),
                slots_written: Some(h.slots_written),
                msg_bytes: Some(h.msg_bytes),
                has_panic,
                diag_bytes: (h.diag_bytes > 0).then_some(h.diag_bytes),
            })
        }
    }
}

/// Read the raw log window (and decoded SHLOG001 artifacts if present) and pack into a `.tar.gz`.
pub fn pack_logs_tar_gz(
    source: &dyn ReadAt,
    dest: &Path,
) -> Result<(ShlogSummary, u64, Vec<String>), ScannerError> {
    validate_export_dest(dest)?;
    let (win_off, win_len) = locate_log_window(source)?;
    let window = source.read_exact_alloc(win_off, win_len as usize)?;
    let summary = inspect_log_window(source)?;
    let parsed = parse_shlog_header(&window)?;

    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_file = crate::device::create_export_file(dest)?;
    let encoder = GzEncoder::new(out_file, Compression::default());
    let mut tar = Builder::new(encoder);
    let mut archived_files = Vec::new();

    let dir_prefix = match &parsed {
        Some(h) => {
            let tag = if h.tag.is_empty() { "untagged" } else { &h.tag };
            let safe_tag: String = tag
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect();
            format!("{safe_tag}-{:x}", h.boot_id)
        }
        None => "raw-log".to_string(),
    };

    append_tar_bytes(&mut tar, &format!("{dir_prefix}/log.bin"), &window)?;
    archived_files.push(format!("{dir_prefix}/log.bin"));

    if let Some(h) = parsed {
        let header_txt = format!(
            "magic=SHLOG001\nversion={}\nheader_bytes={}\nboot_id={}\nfirst_lba={}\n\
             window_blocks={}\nmsg_first={}\nmsg_blocks={}\nmsg_bytes={}\n\
             slot_first={}\nslot_blocks={}\nslot_count={}\nslots_written={}\n\
             uptime_s={}\nrounds={}\nwrite_errors={}\ngpt_open={}\ngpt_last={}\n\
             state={}\ntag={}\nexport_first={}\nexport_blocks={}\nexport_bytes={}\n\
             export_generation={}\nexport_below={}\ndiag_first={}\ndiag_bytes={}\n",
            h.version,
            h.header_bytes,
            h.boot_id,
            h.first_lba,
            h.window_blocks,
            h.msg_first,
            h.msg_blocks,
            h.msg_bytes,
            h.slot_first,
            h.slot_blocks,
            h.slot_count,
            h.slots_written,
            h.uptime_s,
            h.rounds,
            h.write_errors,
            h.gpt_open,
            h.gpt_last,
            h.state,
            h.tag,
            h.export_first,
            h.export_blocks,
            h.export_bytes,
            h.export_generation,
            h.export_below,
            h.diag_first,
            h.diag_bytes,
        );
        append_tar_bytes(&mut tar, &format!("{dir_prefix}/header.txt"), header_txt.as_bytes())?;
        archived_files.push(format!("{dir_prefix}/header.txt"));

        // Bounded message buffer extraction
        if let (Some(msg_start), Some(msg_len)) = (
            (h.msg_first as usize).checked_mul(LOG_BLOCK_SIZE),
            (h.msg_blocks as usize).checked_mul(LOG_BLOCK_SIZE),
        ) {
            if let Some(msg_end) = msg_start.checked_add(msg_len) {
                if msg_end <= window.len() {
                    let region = &window[msg_start..msg_end];
                    if region.len() >= 36 && &region[0..8] == SHLOG_PANIC_MAGIC {
                        let p_hdr = le_u32(region, 12)? as usize;
                        let p_text = le_u32(region, 24)? as usize;
                        if let Some(p_end) = p_hdr.checked_add(p_text) {
                            if p_end <= region.len() {
                                append_tar_bytes(
                                    &mut tar,
                                    &format!("{dir_prefix}/panic.txt"),
                                    &region[p_hdr..p_end],
                                )?;
                                archived_files.push(format!("{dir_prefix}/panic.txt"));

                                let tail = &region[p_end..];
                                let trimmed = tail
                                    .iter()
                                    .rposition(|&b| b != 0)
                                    .map_or(&[][..], |idx| &tail[..=idx]);
                                append_tar_bytes(
                                    &mut tar,
                                    &format!("{dir_prefix}/msgbuf.txt"),
                                    trimmed,
                                )?;
                                archived_files.push(format!("{dir_prefix}/msgbuf.txt"));
                            }
                        }
                    } else {
                        let used = (h.msg_bytes as usize).min(region.len());
                        append_tar_bytes(
                            &mut tar,
                            &format!("{dir_prefix}/msgbuf.txt"),
                            &region[..used],
                        )?;
                        archived_files.push(format!("{dir_prefix}/msgbuf.txt"));
                    }
                }
            }
        }

        // Bounded ring-slot extraction
        if h.slot_count > 0 && h.slot_blocks > 0 && h.slots_written > 0 {
            let slot_bytes = (h.slot_blocks as usize).saturating_mul(LOG_BLOCK_SIZE);
            let count = h.slot_count.min(4096);
            let first = h.slots_written.saturating_sub(count);
            let mut slots = Vec::new();

            for n in first..h.slots_written {
                let idx = (n % count) as usize;
                let block_idx = (h.slot_first as usize)
                    .saturating_add(idx.saturating_mul(h.slot_blocks as usize));
                let byte_off = block_idx.saturating_mul(LOG_BLOCK_SIZE);
                if let Some(byte_end) = byte_off.checked_add(slot_bytes) {
                    if byte_end <= window.len() {
                        let raw_slot = &window[byte_off..byte_end];
                        let nul = raw_slot
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(raw_slot.len());
                        slots.push(String::from_utf8_lossy(&raw_slot[..nul]).into_owned());
                    }
                }
            }

            let slots_joined = slots.join("\n");
            append_tar_bytes(
                &mut tar,
                &format!("{dir_prefix}/slots.txt"),
                slots_joined.as_bytes(),
            )?;
            archived_files.push(format!("{dir_prefix}/slots.txt"));

            let latest = slots.last().map(String::as_str).unwrap_or("");
            append_tar_bytes(&mut tar, &format!("{dir_prefix}/latest.txt"), latest.as_bytes())?;
            archived_files.push(format!("{dir_prefix}/latest.txt"));
        }

        // Optional bounded diag export directly below the log window
        if h.diag_bytes > 0 && h.export_below > 0 && (h.diag_bytes as usize) <= MAX_DIAG_EXPORT_BYTES {
            let below_bytes = (h.export_below as u64) * (LOG_BLOCK_SIZE as u64);
            let diag_rel = (h.diag_first as u64) * (LOG_BLOCK_SIZE as u64);
            if let Some(region_start) = win_off.checked_sub(below_bytes) {
                if let Some(diag_off) = region_start.checked_add(diag_rel) {
                    if diag_rel + (h.diag_bytes as u64) <= below_bytes {
                        if let Ok(diag_data) = source.read_exact_alloc(diag_off, h.diag_bytes as usize) {
                            append_tar_bytes(&mut tar, &format!("{dir_prefix}/diag.bin"), &diag_data)?;
                            archived_files.push(format!("{dir_prefix}/diag.bin"));
                        }
                    }
                }
            }
        }
    } else {
        let note = format!(
            "No SHLOG001 header present at window offset {} ({} bytes).\nRaw log window stored in log.bin.\n",
            win_off, win_len
        );
        append_tar_bytes(&mut tar, &format!("{dir_prefix}/status.txt"), note.as_bytes())?;
        archived_files.push(format!("{dir_prefix}/status.txt"));
    }

    let encoder = tar.into_inner()?;
    encoder.finish()?;
    let archive_bytes = fs::metadata(dest)?.len();
    Ok((summary, archive_bytes, archived_files))
}

fn append_tar_bytes<W: std::io::Write>(
    tar: &mut Builder<W>,
    path: &str,
    data: &[u8],
) -> Result<(), ScannerError> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, path, data)?;
    Ok(())
}
