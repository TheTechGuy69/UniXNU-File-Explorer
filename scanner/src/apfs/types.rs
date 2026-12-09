// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use crate::error::ScannerError;

pub const NX_MAGIC: u32 = 0x4253_584E; // "NXSB"
pub const APFS_MAGIC: u32 = 0x4253_5041; // "APSB"

pub const NX_MAX_FILE_SYSTEMS: usize = 100;

pub const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
pub const OBJ_STORAGETYPE_MASK: u32 = 0xC000_0000;
pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x01;
pub const OBJECT_TYPE_BTREE: u32 = 0x02;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x03;
pub const OBJECT_TYPE_OMAP: u32 = 0x0B;
pub const OBJECT_TYPE_FS: u32 = 0x0D;
pub const OBJECT_TYPE_INTEGRITY_META: u32 = 0x1E;

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub const BTNODE_HASHED: u16 = 0x0008;
/// Node is stored without an object header (sealed volumes); its hash lives in the parent.
pub const BTNODE_NOHEADER: u16 = 0x0010;

pub const BTOFF_INVALID: u16 = 0xFFFF;
/// btree_info_t.bt_flags: child pointers are physical block numbers.
pub const BTREE_PHYSICAL: u32 = 0x0000_0010;
pub const BTREE_NODE_HDR_SIZE: usize = 56;
pub const BTREE_INFO_SIZE: usize = 40;

pub const OMAP_VAL_DELETED: u32 = 0x0000_0001;

pub const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
pub const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;

pub const APFS_HASH_SHA256: u32 = 1;
pub const APFS_HASH_SHA512_256: u32 = 2;
pub const APFS_HASH_SHA384: u32 = 3;
pub const APFS_HASH_SHA512: u32 = 4;

pub const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
pub const OBJ_TYPE_SHIFT: u32 = 60;

pub const ROOT_DIR_INO_NUM: u64 = 2;

pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_XATTR: u8 = 4;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;

pub const DREC_TYPE_MASK: u16 = 0x000F;
pub const DT_DIR: u16 = 4;
pub const DT_REG: u16 = 8;
pub const DT_LNK: u16 = 10;

pub const S_IFMT: u16 = 0xF000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFLNK: u16 = 0xA000;

pub const INO_EXT_TYPE_NAME: u8 = 4;
pub const INO_EXT_TYPE_DSTREAM: u8 = 8;
pub const INO_EXT_TYPE_SPARSE_BYTES: u8 = 13;

pub const J_FILE_EXTENT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

pub const SYMLINK_XATTR_NAME: &str = "com.apple.fs.symlink";

#[inline]
pub fn le_u16(b: &[u8], off: usize) -> Result<u16, ScannerError> {
    let slice = b.get(off..off + 2).ok_or_else(|| {
        ScannerError::CorruptStructure(format!("truncated u16 at offset {off}"))
    })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub fn le_u32(b: &[u8], off: usize) -> Result<u32, ScannerError> {
    let slice = b.get(off..off + 4).ok_or_else(|| {
        ScannerError::CorruptStructure(format!("truncated u32 at offset {off}"))
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub fn le_i32(b: &[u8], off: usize) -> Result<i32, ScannerError> {
    Ok(le_u32(b, off)? as i32)
}

#[inline]
pub fn le_u64(b: &[u8], off: usize) -> Result<u64, ScannerError> {
    let slice = b.get(off..off + 8).ok_or_else(|| {
        ScannerError::CorruptStructure(format!("truncated u64 at offset {off}"))
    })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[derive(Debug, Clone)]
pub struct ObjPhys {
    pub o_cksum: u64,
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
}

impl ObjPhys {
    pub fn parse(b: &[u8]) -> Result<Self, ScannerError> {
        if b.len() < 32 {
            return Err(ScannerError::CorruptStructure(
                "object block shorter than 32-byte obj_phys_t".to_string(),
            ));
        }
        Ok(Self {
            o_cksum: le_u64(b, 0)?,
            o_oid: le_u64(b, 8)?,
            o_xid: le_u64(b, 16)?,
            o_type: le_u32(b, 24)?,
            o_subtype: le_u32(b, 28)?,
        })
    }

    pub fn obj_type(&self) -> u32 {
        self.o_type & OBJECT_TYPE_MASK
    }
}

#[derive(Debug, Clone)]
pub struct NxSuperblock {
    pub header: ObjPhys,
    pub block_size: u32,
    pub block_count: u64,
    pub features: u64,
    pub incompatible_features: u64,
    pub uuid: [u8; 16],
    pub next_oid: u64,
    pub next_xid: u64,
    pub xp_desc_blocks: u32,
    pub xp_data_blocks: u32,
    pub xp_desc_base: u64,
    pub xp_data_base: u64,
    pub omap_oid: u64,
    pub fs_oids: Vec<u64>,
}

impl NxSuperblock {
    pub fn parse(b: &[u8]) -> Result<Self, ScannerError> {
        if b.len() < 984 {
            return Err(ScannerError::CorruptStructure(
                "NXSB block smaller than 984 bytes".to_string(),
            ));
        }
        let header = ObjPhys::parse(b)?;
        if header.obj_type() != OBJECT_TYPE_NX_SUPERBLOCK {
            return Err(ScannerError::CorruptStructure(format!(
                "unexpected NXSB object type 0x{:x}",
                header.o_type
            )));
        }
        let magic = le_u32(b, 32)?;
        if magic != NX_MAGIC {
            return Err(ScannerError::CorruptStructure(format!(
                "invalid NXSB magic 0x{magic:08x}"
            )));
        }
        let block_size = le_u32(b, 36)?;
        if !block_size.is_power_of_two() || !(4096..=65536).contains(&block_size) {
            return Err(ScannerError::CorruptStructure(format!(
                "invalid APFS block_size {block_size}"
            )));
        }
        let block_count = le_u64(b, 40)?;
        if block_count == 0 {
            return Err(ScannerError::CorruptStructure(
                "NXSB block_count is zero".to_string(),
            ));
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[72..88]);

        let max_fs = (le_u32(b, 180)? as usize).min(NX_MAX_FILE_SYSTEMS);
        let mut fs_oids = Vec::new();
        for i in 0..max_fs {
            let oid = le_u64(b, 184 + i * 8)?;
            if oid != 0 {
                fs_oids.push(oid);
            }
        }

        Ok(Self {
            header,
            block_size,
            block_count,
            features: le_u64(b, 48)?,
            incompatible_features: le_u64(b, 64)?,
            uuid,
            next_oid: le_u64(b, 88)?,
            next_xid: le_u64(b, 96)?,
            xp_desc_blocks: le_u32(b, 104)?,
            xp_data_blocks: le_u32(b, 108)?,
            xp_desc_base: le_u64(b, 112)?,
            xp_data_base: le_u64(b, 120)?,
            omap_oid: le_u64(b, 160)?,
            fs_oids,
        })
    }
}

#[derive(Debug, Clone)]
pub struct OmapPhys {
    pub header: ObjPhys,
    pub flags: u32,
    pub snap_count: u32,
    pub tree_type: u32,
    pub tree_oid: u64,
}

impl OmapPhys {
    pub fn parse(b: &[u8]) -> Result<Self, ScannerError> {
        if b.len() < 88 {
            return Err(ScannerError::CorruptStructure(
                "OMAP block shorter than 88 bytes".to_string(),
            ));
        }
        let header = ObjPhys::parse(b)?;
        if header.obj_type() != OBJECT_TYPE_OMAP {
            return Err(ScannerError::CorruptStructure(format!(
                "unexpected OMAP object type 0x{:x}",
                header.o_type
            )));
        }
        Ok(Self {
            header,
            flags: le_u32(b, 32)?,
            snap_count: le_u32(b, 36)?,
            tree_type: le_u32(b, 40)?,
            tree_oid: le_u64(b, 48)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ApfsSuperblock {
    pub header: ObjPhys,
    pub fs_index: u32,
    pub features: u64,
    pub readonly_features: u64,
    pub incompatible_features: u64,
    pub root_tree_type: u32,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_type: u32,
    pub snap_meta_tree_oid: u64,
    pub revert_to_xid: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub uuid: [u8; 16],
    pub last_mod_time: u64,
    pub fs_flags: u64,
    pub volname: String,
    pub role: u16,
    /// Sealed volumes only (0 otherwise): virtual oid of integrity_meta_phys_t.
    pub integrity_meta_oid: u64,
    /// Sealed volumes only (0 otherwise): file-extent tree root and its storage type.
    pub fext_tree_oid: u64,
    pub fext_tree_type: u32,
}

impl ApfsSuperblock {
    pub fn parse(b: &[u8]) -> Result<Self, ScannerError> {
        if b.len() < 966 {
            return Err(ScannerError::CorruptStructure(
                "APSB block shorter than 966 bytes".to_string(),
            ));
        }
        let header = ObjPhys::parse(b)?;
        if header.obj_type() != OBJECT_TYPE_FS {
            return Err(ScannerError::CorruptStructure(format!(
                "unexpected APSB object type 0x{:x}",
                header.o_type
            )));
        }
        let magic = le_u32(b, 32)?;
        if magic != APFS_MAGIC {
            return Err(ScannerError::CorruptStructure(format!(
                "invalid APSB magic 0x{magic:08x}"
            )));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[240..256]);
        let name_bytes = &b[704..960];
        let nul = name_bytes
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_bytes.len());
        let volname = String::from_utf8_lossy(&name_bytes[..nul]).into_owned();

        Ok(Self {
            header,
            fs_index: le_u32(b, 36)?,
            features: le_u64(b, 40)?,
            readonly_features: le_u64(b, 48)?,
            incompatible_features: le_u64(b, 56)?,
            root_tree_type: le_u32(b, 116)?,
            omap_oid: le_u64(b, 128)?,
            root_tree_oid: le_u64(b, 136)?,
            extentref_tree_oid: le_u64(b, 144)?,
            snap_meta_tree_type: le_u32(b, 124)?,
            snap_meta_tree_oid: le_u64(b, 152)?,
            revert_to_xid: le_u64(b, 160)?,
            num_files: le_u64(b, 184)?,
            num_directories: le_u64(b, 192)?,
            num_symlinks: le_u64(b, 200)?,
            total_blocks_alloced: le_u64(b, 224)?,
            total_blocks_freed: le_u64(b, 232)?,
            uuid,
            last_mod_time: le_u64(b, 256)?,
            fs_flags: le_u64(b, 264)?,
            volname,
            role: le_u16(b, 964)?,
            integrity_meta_oid: le_u64(b, 1024).unwrap_or(0),
            fext_tree_oid: le_u64(b, 1032).unwrap_or(0),
            fext_tree_type: le_u32(b, 1040).unwrap_or(0),
        })
    }

    pub fn is_sealed(&self) -> bool {
        (self.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME) != 0
    }

    pub fn is_unencrypted(&self) -> bool {
        (self.fs_flags & APFS_FS_UNENCRYPTED) != 0
    }
}

#[derive(Debug, Clone)]
pub struct InodeRecord {
    pub inode_id: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub create_time: u64,
    pub mod_time: u64,
    pub change_time: u64,
    pub access_time: u64,
    pub internal_flags: u64,
    pub nchildren_or_nlink: i32,
    pub bsd_flags: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    pub size: u64,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DirRec {
    pub parent_id: u64,
    pub file_id: u64,
    pub date_added: u64,
    pub flags: u16,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct FileExtent {
    pub logical_addr: u64,
    pub length: u64,
    pub phys_block_num: u64,
}

/// Sealed-volume integrity metadata (integrity_meta_phys_t).
#[derive(Debug, Clone)]
pub struct IntegrityMeta {
    pub version: u32,
    pub flags: u32,
    pub hash_type: u32,
    pub root_hash: Vec<u8>,
    /// Non-zero: the transaction that broke the seal (volume modified after sealing).
    pub broken_xid: u64,
}

/// Digest length in bytes for an APFS hash type, or None if unsupported.
pub fn apfs_hash_len(hash_type: u32) -> Option<usize> {
    match hash_type {
        APFS_HASH_SHA256 | APFS_HASH_SHA512_256 => Some(32),
        APFS_HASH_SHA384 => Some(48),
        APFS_HASH_SHA512 => Some(64),
        _ => None,
    }
}

impl IntegrityMeta {
    pub fn parse(b: &[u8]) -> Result<Self, ScannerError> {
        let header = ObjPhys::parse(b)?;
        if header.obj_type() != OBJECT_TYPE_INTEGRITY_META {
            return Err(ScannerError::CorruptStructure(format!(
                "unexpected integrity meta object type 0x{:x}",
                header.o_type
            )));
        }
        let hash_type = le_u32(b, 40)?;
        let hash_len = apfs_hash_len(hash_type).ok_or_else(|| {
            ScannerError::Unsupported(format!("sealed volume hash type {hash_type}"))
        })?;
        let off = le_u32(b, 44)? as usize;
        let root_hash = b
            .get(off..off.saturating_add(hash_len))
            .filter(|_| off >= 56)
            .ok_or_else(|| {
                ScannerError::CorruptStructure(format!(
                    "integrity meta root hash offset {off} out of bounds"
                ))
            })?
            .to_vec();
        Ok(Self {
            version: le_u32(b, 32)?,
            flags: le_u32(b, 36)?,
            hash_type,
            root_hash,
            broken_xid: le_u64(b, 48)?,
        })
    }
}
