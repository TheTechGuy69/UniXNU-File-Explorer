// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

//! Read-only GPT parsing, used to find an APFS container inside a SHNGROOT
//! window that holds a whole partitioned disk image (protective MBR + GPT)
//! rather than a bare `NXSB` container.

use crate::device::ReadAt;
use crate::error::ScannerError;

pub const GPT_SECTOR: u64 = 512;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// Apple APFS partition type 7C3457EF-0000-11AA-AA11-00306543ECAC, on-disk (mixed-endian) byte order.
pub const APFS_PART_TYPE: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
const MAX_ENTRY_ARRAY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartition {
    /// Zero-based index in the GPT entry array.
    pub index: u32,
    pub first_lba: u64,
    pub last_lba: u64,
    pub name: String,
    /// Byte offset of the partition relative to the start of the scanned source.
    pub offset: u64,
    pub size: u64,
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn corrupt(msg: String) -> ScannerError {
    ScannerError::CorruptStructure(msg)
}

/// Returns `Ok(None)` when the source has no GPT header at LBA 1. Otherwise validates the
/// primary GPT (header CRC, entry-array CRC, bounds) and returns every APFS-typed partition.
pub fn read_apfs_partitions(src: &dyn ReadAt) -> Result<Option<Vec<GptPartition>>, ScannerError> {
    let total_sectors = src.size() / GPT_SECTOR;
    if total_sectors < 3 {
        return Ok(None);
    }
    let hdr = src.read_exact_alloc(GPT_SECTOR, GPT_SECTOR as usize)?;
    if &hdr[0..8] != GPT_SIGNATURE {
        return Ok(None);
    }

    let header_size = le_u32(&hdr, 12) as usize;
    if !(92..=GPT_SECTOR as usize).contains(&header_size) {
        return Err(corrupt(format!("GPT header_size {header_size} out of range")));
    }
    let stored_crc = le_u32(&hdr, 16);
    let mut crc_buf = hdr[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    if crc32(&crc_buf) != stored_crc {
        return Err(corrupt("GPT header CRC32 mismatch".to_string()));
    }

    let my_lba = le_u64(&hdr, 24);
    let first_usable = le_u64(&hdr, 40);
    let last_usable = le_u64(&hdr, 48);
    let entries_lba = le_u64(&hdr, 72);
    let num_entries = le_u32(&hdr, 80) as u64;
    let entry_size = le_u32(&hdr, 84) as u64;
    let entries_crc = le_u32(&hdr, 88);

    if my_lba != 1 {
        return Err(corrupt(format!("GPT header my_lba={my_lba}, expected 1")));
    }
    if first_usable > last_usable || last_usable >= total_sectors {
        return Err(corrupt(format!(
            "GPT usable range {first_usable}..={last_usable} outside {total_sectors} sectors"
        )));
    }
    if entry_size < 128 || entry_size % 8 != 0 || num_entries == 0 {
        return Err(corrupt(format!(
            "GPT entry_size={entry_size} num_entries={num_entries} invalid"
        )));
    }
    let array_bytes = num_entries
        .checked_mul(entry_size)
        .filter(|&n| n <= MAX_ENTRY_ARRAY_BYTES)
        .ok_or_else(|| corrupt("GPT entry array too large".to_string()))?;
    if entries_lba < 2 {
        return Err(corrupt(format!("GPT entries_lba={entries_lba} invalid")));
    }
    let array_off = entries_lba
        .checked_mul(GPT_SECTOR)
        .ok_or_else(|| corrupt("GPT entries offset overflow".to_string()))?;
    let entries = src.read_exact_alloc(array_off, array_bytes as usize)?;
    if crc32(&entries) != entries_crc {
        return Err(corrupt("GPT entry array CRC32 mismatch".to_string()));
    }

    let mut parts = Vec::new();
    for idx in 0..num_entries as usize {
        let e = &entries[idx * entry_size as usize..][..128];
        if e[0..16] != APFS_PART_TYPE {
            continue;
        }
        let first_lba = le_u64(e, 32);
        let last_lba = le_u64(e, 40);
        if first_lba < first_usable || last_lba > last_usable || first_lba > last_lba {
            return Err(corrupt(format!(
                "GPT APFS partition {idx} LBA {first_lba}..={last_lba} outside usable range"
            )));
        }
        let units: Vec<u16> = e[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        parts.push(GptPartition {
            index: idx as u32,
            first_lba,
            last_lba,
            name: String::from_utf16_lossy(&units),
            offset: first_lba * GPT_SECTOR,
            size: (last_lba - first_lba + 1) * GPT_SECTOR,
        });
    }
    Ok(Some(parts))
}

/// For a SHNGROOT window: `Ok(None)` if it starts with a bare APFS container (`NXSB`) or has no
/// GPT; `Ok(Some(p))` with the first APFS partition if it holds a GPT disk image.
pub fn locate_apfs_partition(window: &dyn ReadAt) -> Result<Option<GptPartition>, ScannerError> {
    if window.size() >= 36 {
        let mut head = [0u8; 36];
        window.read_at(0, &mut head)?;
        if &head[32..36] == b"NXSB" {
            return Ok(None);
        }
    }
    match read_apfs_partitions(window)? {
        None => Ok(None),
        Some(parts) => parts.into_iter().next().map(Some).ok_or_else(|| {
            ScannerError::NotFound("GPT in window has no APFS-typed partition".to_string())
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl ReadAt for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError> {
            let o = offset as usize;
            let end = o.checked_add(buf.len()).filter(|&e| e <= self.0.len()).ok_or(
                ScannerError::OutOfBounds { offset, len: buf.len() as u64, limit: self.size() },
            )?;
            buf.copy_from_slice(&self.0[o..end]);
            Ok(())
        }
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn finds_apfs_partition_and_rejects_bad_crc() {
        let payload = b"APFS-PAYLOAD";
        let img = build_gpt_disk(payload, 40);
        let p = locate_apfs_partition(&Mem(img.clone())).unwrap().unwrap();
        assert_eq!((p.index, p.first_lba, p.offset), (1, 40, 40 * 512));
        assert_eq!(p.name, "Container");
        assert_eq!(&img[p.offset as usize..][..payload.len()], payload);

        let mut bad = img.clone();
        bad[512 + 48] ^= 1; // last_usable, header CRC no longer matches
        assert!(locate_apfs_partition(&Mem(bad)).is_err());

        let mut bad = img;
        bad[2 * 512 + 128 + 60] ^= 1; // partition name, entry-array CRC no longer matches
        assert!(locate_apfs_partition(&Mem(bad)).is_err());
    }

    #[test]
    fn bare_nxsb_and_non_gpt_return_none() {
        let mut nx = vec![0u8; 8192];
        nx[32..36].copy_from_slice(b"NXSB");
        assert_eq!(locate_apfs_partition(&Mem(nx)).unwrap(), None);
        assert_eq!(locate_apfs_partition(&Mem(vec![0u8; 8192])).unwrap(), None);
    }

    /// Protective MBR + primary GPT with an EFI partition (index 0) and an APFS partition (index 1).
    pub(crate) fn build_gpt_disk(payload: &[u8], apfs_first_lba: u64) -> Vec<u8> {
        let apfs_sectors = (payload.len() as u64).div_ceil(512).max(8);
        let total = apfs_first_lba + apfs_sectors + 34;
        let mut d = vec![0u8; (total * 512) as usize];
        d[0x1C2] = 0xEE;
        d[0x1FE] = 0x55;
        d[0x1FF] = 0xAA;
        let mut entries = vec![0u8; 128 * 128];
        entries[0..16].copy_from_slice(&[0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
        entries[32..40].copy_from_slice(&34u64.to_le_bytes());
        entries[40..48].copy_from_slice(&(apfs_first_lba - 1).to_le_bytes());
        let e = &mut entries[128..256];
        e[0..16].copy_from_slice(&APFS_PART_TYPE);
        e[32..40].copy_from_slice(&apfs_first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&(apfs_first_lba + apfs_sectors - 1).to_le_bytes());
        for (i, u) in "Container".encode_utf16().enumerate() {
            e[56 + 2 * i..58 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        let h = &mut d[512..1024];
        h[0..8].copy_from_slice(GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[32..40].copy_from_slice(&(total - 1).to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(total - 34).to_le_bytes());
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
        let hcrc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        d[1024..1024 + entries.len()].copy_from_slice(&entries);
        let off = (apfs_first_lba * 512) as usize;
        d[off..off + payload.len()].copy_from_slice(payload);
        d
    }
}
