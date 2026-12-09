// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use crate::error::ScannerError;

const FLETCHER64_MOD: u64 = 0xFFFF_FFFF;

/// Compute Apple APFS Fletcher-64 checksum over a block (excluding the first 8-byte o_cksum field).
pub fn compute_fletcher64(block: &[u8]) -> Result<u64, ScannerError> {
    if block.len() < 32 || (block.len() & 3) != 0 {
        return Err(ScannerError::CorruptStructure(format!(
            "invalid APFS block length {} for Fletcher-64",
            block.len()
        )));
    }

    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;

    for chunk in block[8..].chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        sum1 = (sum1 + word) % FLETCHER64_MOD;
        sum2 = (sum2 + sum1) % FLETCHER64_MOD;
    }

    let check1 = FLETCHER64_MOD - ((sum1 + sum2) % FLETCHER64_MOD);
    let check2 = FLETCHER64_MOD - ((sum1 + check1) % FLETCHER64_MOD);
    Ok((check2 << 32) | check1)
}

/// Verify the `o_cksum` header field of an APFS object block.
pub fn verify_fletcher64(block: &[u8], context: &str) -> Result<(), ScannerError> {
    if block.len() < 32 {
        return Err(ScannerError::CorruptStructure(format!(
            "APFS block too short ({} bytes) in {context}",
            block.len()
        )));
    }
    let stored = u64::from_le_bytes([
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
    ]);
    if stored == 0 {
        return Err(ScannerError::ChecksumMismatch {
            expected: compute_fletcher64(block)?,
            actual: 0,
            context: context.to_string(),
        });
    }
    let expected = compute_fletcher64(block)?;
    if stored != expected {
        return Err(ScannerError::ChecksumMismatch {
            expected,
            actual: stored,
            context: context.to_string(),
        });
    }
    Ok(())
}
