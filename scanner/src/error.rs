// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("partition not found: {0}")]
    PartitionNotFound(String),

    #[error("out-of-bounds read at offset {offset} (len {len}, limit {limit})")]
    OutOfBounds { offset: u64, len: u64, limit: u64 },

    #[error("corrupt on-disk structure: {0}")]
    CorruptStructure(String),

    #[error("checksum mismatch in {context}: expected 0x{expected:016x}, got 0x{actual:016x}")]
    ChecksumMismatch {
        expected: u64,
        actual: u64,
        context: String,
    },

    #[error("hash mismatch in {context}: parent records {expected}, node hashes to {actual}")]
    HashMismatch {
        context: String,
        expected: String,
        actual: String,
    },

    #[error("B-tree cycle detected at oid/paddr {oid} (depth {depth})")]
    CycleDetected { oid: u64, depth: usize },

    #[error("B-tree depth exceeded maximum ({max_depth})")]
    DepthExceeded { max_depth: usize },

    #[error("path not found: {0}")]
    NotFound(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("is a directory: {0}")]
    IsADirectory(String),

    #[error("unsupported filesystem feature: {0}")]
    Unsupported(String),

    #[error("refused unsafe destination path: {0}")]
    InvalidDestination(String),
}
