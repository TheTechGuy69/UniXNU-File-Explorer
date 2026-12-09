// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::device::ReadAt;
use crate::error::ScannerError;

pub const SHNGROOT_MAGIC: &[u8; 8] = b"SHNGROOT";

#[derive(Debug, Clone, Serialize)]
pub struct ShngWindow {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShngManifest {
    pub version: u32,
    pub image_bytes: u64,
    pub windows: Vec<ShngWindow>,
}

#[derive(Debug, Clone)]
pub enum PartitionLayout {
    ShngRoot(ShngManifest),
    RawApfs,
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Detect whether the source begins with a UniXNU `SHNGROOT` manifest or a raw APFS container (`NXSB`).
pub fn detect_layout(source: &dyn ReadAt) -> Result<PartitionLayout, ScannerError> {
    if source.size() < 4096 {
        return Err(ScannerError::CorruptStructure(format!(
            "source too small ({} bytes, need at least 4096)",
            source.size()
        )));
    }
    let mut block = [0u8; 4096];
    source.read_at(0, &mut block)?;

    if &block[0..8] == SHNGROOT_MAGIC {
        let manifest = parse_shngroot(&block, source.size())?;
        return Ok(PartitionLayout::ShngRoot(manifest));
    }

    if &block[32..36] == b"NXSB" {
        return Ok(PartitionLayout::RawApfs);
    }

    Err(ScannerError::CorruptStructure(
        "block 0 is neither a SHNGROOT manifest nor an APFS NXSB superblock".to_string(),
    ))
}

fn parse_shngroot(block: &[u8; 4096], source_size: u64) -> Result<ShngManifest, ScannerError> {
    let version = le_u32(block, 8);
    let count = le_u32(block, 12);
    let image_bytes = le_u64(block, 16);

    if version != 1 || count == 0 || count > 4 {
        return Err(ScannerError::CorruptStructure(format!(
            "invalid SHNGROOT version={version} count={count}"
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(&block[0..4064]);
    let digest = hasher.finalize();
    if digest.as_slice() != &block[4064..4096] {
        return Err(ScannerError::CorruptStructure(
            "SHNGROOT manifest SHA-256 mismatch".to_string(),
        ));
    }

    if image_bytes < 4096 || (image_bytes & 4095) != 0 || image_bytes > source_size {
        return Err(ScannerError::CorruptStructure(format!(
            "SHNGROOT image_bytes={image_bytes} out of bounds for source_size={source_size}"
        )));
    }

    let mut windows: Vec<ShngWindow> = Vec::with_capacity(count as usize);
    for idx in 0..(count as usize) {
        let base = 24 + 128 * idx;
        let entry = &block[base..base + 128];

        let mut name_len = 0usize;
        while name_len < 32 && (0x20..=0x7e).contains(&entry[name_len]) {
            name_len += 1;
        }
        if name_len == 0 || name_len == 32 || entry[name_len] != 0 {
            return Err(ScannerError::CorruptStructure(format!(
                "SHNGROOT window {idx} has invalid ASCII name"
            )));
        }
        let name = String::from_utf8_lossy(&entry[..name_len]).into_owned();
        let offset = le_u64(entry, 32);
        let size = le_u64(entry, 40);
        let blk_size = le_u32(entry, 48);
        let flags = le_u32(entry, 52);

        if blk_size != 512 || flags != 1 {
            return Err(ScannerError::CorruptStructure(format!(
                "SHNGROOT window '{name}' has unsupported block_size={blk_size} flags={flags}"
            )));
        }
        if (offset & 4095) != 0 || offset < 4096 || size == 0 || (size & 511) != 0 {
            return Err(ScannerError::CorruptStructure(format!(
                "SHNGROOT window '{name}' has unaligned offset={offset} or size={size}"
            )));
        }
        let padded_size = (size + 4095) & !4095u64;
        if offset >= image_bytes || padded_size > image_bytes - offset {
            return Err(ScannerError::CorruptStructure(format!(
                "SHNGROOT window '{name}' exceeds image_bytes"
            )));
        }

        for prev in &windows {
            if prev.name == name {
                return Err(ScannerError::CorruptStructure(format!(
                    "duplicate SHNGROOT window name '{name}'"
                )));
            }
            let prev_padded = (prev.size + 4095) & !4095u64;
            if offset < prev.offset + prev_padded && prev.offset < offset + padded_size {
                return Err(ScannerError::CorruptStructure(format!(
                    "SHNGROOT windows '{name}' and '{}' overlap",
                    prev.name
                )));
            }
        }

        let mut sha_hex = String::with_capacity(64);
        for b in &entry[56..88] {
            sha_hex.push_str(&format!("{b:02x}"));
        }

        windows.push(ShngWindow {
            name,
            offset,
            size,
            sha256: sha_hex,
        });
    }

    Ok(ShngManifest {
        version,
        image_bytes,
        windows,
    })
}
