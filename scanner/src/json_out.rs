// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use serde::Serialize;

use crate::log_window::ShlogSummary;
use crate::shngroot::ShngWindow;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub schema: u32,
    pub ok: bool,
    pub command: String,
    pub error: String,
}

#[derive(Debug, Serialize)]
pub struct VolumeSummary {
    pub index: usize,
    pub oid: u64,
    pub name: String,
    pub uuid: String,
    pub unencrypted: bool,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub blocks_alloced: u64,
    pub blocks_freed: u64,
    /// Sealed (signed system) volume: FS-tree nodes verified by hash.
    pub sealed: bool,
    /// Sealed volumes: transaction that broke the seal (0 = intact), if readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_broken_xid: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ContainerSummary {
    pub uuid: String,
    pub block_size: u32,
    pub block_count: u64,
    pub xid: u64,
    pub volumes: Vec<VolumeSummary>,
}

#[derive(Debug, Serialize)]
pub struct ScanResponse {
    pub schema: u32,
    pub ok: bool,
    pub partition_by_name: Option<String>,
    pub device_path: String,
    pub partition_bytes: u64,
    pub layout: String,
    pub selected_window: Option<String>,
    pub windows: Vec<ShngWindow>,
    /// Set when the selected window holds a GPT disk image; 1-based partition number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpt_partition: Option<GptSummary>,
    pub container: Option<ContainerSummary>,
    pub container_error: Option<String>,
    pub log_window: Option<ShlogSummary>,
    pub log_window_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LsEntry {
    pub name: String,
    pub inode: u64,
    pub kind: String,
    pub size: u64,
    pub mode: u16,
    pub mode_octal: String,
    pub uid: u32,
    pub gid: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub symlink_target: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LsResponse {
    pub schema: u32,
    pub ok: bool,
    pub window: Option<String>,
    pub volume: String,
    pub path: String,
    pub entries: Vec<LsEntry>,
}

#[derive(Debug, Serialize)]
pub struct StatResponse {
    pub schema: u32,
    pub ok: bool,
    pub window: Option<String>,
    pub volume: String,
    pub path: String,
    pub inode: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub kind: String,
    pub size: u64,
    pub mode: u16,
    pub mode_octal: String,
    pub uid: u32,
    pub gid: u32,
    pub nlink: i32,
    pub bsd_flags: u32,
    pub create_time_ns: u64,
    pub mod_time_ns: u64,
    pub change_time_ns: u64,
    pub access_time_ns: u64,
    pub extents_count: usize,
    pub symlink_target: Option<String>,
    pub xattrs: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CatResponse {
    pub schema: u32,
    pub ok: bool,
    pub window: Option<String>,
    pub volume: String,
    pub path: String,
    pub size: u64,
    pub returned_bytes: usize,
    pub truncated: bool,
    pub encoding: String,
    pub data: String,
}

#[derive(Debug, Serialize)]
pub struct ExportResponse {
    pub schema: u32,
    pub ok: bool,
    pub window: Option<String>,
    pub volume: String,
    pub source_path: String,
    pub dest_path: String,
    pub files_exported: u64,
    pub bytes_exported: u64,
    /// Compressed (decmpfs) files skipped in a folder export: exact count, and up to
    /// MAX_SKIPPED_LISTED of their paths.
    pub skipped_compressed_count: u64,
    pub skipped_compressed: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LogsResponse {
    pub schema: u32,
    pub ok: bool,
    pub dest_path: String,
    pub archive_bytes: u64,
    pub archived_files: Vec<String>,
    pub log_window: ShlogSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct GptSummary {
    pub number: u32,
    pub name: String,
    pub first_lba: u64,
    pub last_lba: u64,
}
