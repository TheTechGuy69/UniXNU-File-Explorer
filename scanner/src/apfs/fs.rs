// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use sha2::{Digest, Sha256, Sha384, Sha512, Sha512_256};

use crate::apfs::btree::{
    parse_btree_node, parse_hashed_btree_node, read_block, BtreeEntry, BtreeGuard, ParsedNode,
};
use crate::apfs::checksum::verify_fletcher64;
use crate::apfs::omap::lookup_omap;
use crate::apfs::types::{
    format_uuid, le_i32, le_u16, le_u32, le_u64, ApfsSuperblock, DirRec, FileExtent, InodeRecord,
    IntegrityMeta, BTNODE_HASHED, BTREE_PHYSICAL, APFS_HASH_SHA256, APFS_HASH_SHA384, APFS_HASH_SHA512, APFS_HASH_SHA512_256,
    NxSuperblock, OmapPhys, APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT, APFS_TYPE_INODE,
    APFS_TYPE_XATTR, DT_DIR, DT_LNK, DT_REG, INO_EXT_TYPE_DSTREAM, INO_EXT_TYPE_NAME,
    J_FILE_EXTENT_LEN_MASK, OBJ_ID_MASK, OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK, OBJ_TYPE_SHIFT,
    ROOT_DIR_INO_NUM, SYMLINK_XATTR_NAME, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};
use crate::device::{validate_export_dest, ReadAt};
use crate::error::ScannerError;

const MAX_XP_DESC_SCAN: u32 = 4096;
const MAX_DIR_ENTRIES: usize = 100_000;
const MAX_EXTENTS: usize = 262_144;
const MAX_SYMLINK_HOPS: usize = 16;
const EXPORT_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "dir",
            EntryKind::Symlink => "symlink",
            EntryKind::Other => "other",
        }
    }

    pub fn from_mode(mode: u16) -> Self {
        match mode & S_IFMT {
            S_IFDIR => EntryKind::Directory,
            S_IFREG => EntryKind::File,
            S_IFLNK => EntryKind::Symlink,
            _ => EntryKind::Other,
        }
    }

    pub fn from_drec_flags(flags: u16) -> Self {
        match flags & 0x000F {
            DT_DIR => EntryKind::Directory,
            DT_REG => EntryKind::File,
            DT_LNK => EntryKind::Symlink,
            _ => EntryKind::Other,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DirEntryInfo {
    pub name: String,
    pub inode: u64,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StatInfo {
    pub path: String,
    pub inode: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u16,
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

#[derive(Debug, Clone)]
pub struct VolumeHandle {
    pub index: usize,
    pub oid: u64,
    pub sb: ApfsSuperblock,
    pub omap_tree_oid: u64,
    pub root_tree_paddr: u64,
    pub root_tree_is_physical: bool,
    /// None: not sealed. Some(Ok): sealed, nodes verified by hash. Some(Err): sealed but the
    /// integrity metadata is unreadable, so FS-tree reads on this volume are refused.
    pub seal: Option<Result<SealInfo, String>>,
    /// Sealed volumes keep file extents in a separate physical fext tree.
    pub fext_tree_paddr: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SealInfo {
    pub hash_type: u32,
    pub root_hash: Vec<u8>,
    pub im_flags: u32,
    pub broken_xid: u64,
}

impl SealInfo {
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        apfs_digest(self.hash_type, data)
    }
}

/// Digest of `data` under an APFS hash type; empty for unknown types (which
/// IntegrityMeta::parse already rejects).
pub fn apfs_digest(hash_type: u32, data: &[u8]) -> Vec<u8> {
    match hash_type {
        APFS_HASH_SHA256 => Sha256::digest(data).to_vec(),
        APFS_HASH_SHA512_256 => Sha512_256::digest(data).to_vec(),
        APFS_HASH_SHA384 => Sha384::digest(data).to_vec(),
        APFS_HASH_SHA512 => Sha512::digest(data).to_vec(),
        _ => Vec::new(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// BSD flag of a decmpfs-compressed inode (`UF_COMPRESSED`).
const UF_COMPRESSED: u32 = 0x20;

/// At most this many skipped paths are listed in an export result (the count stays exact).
pub const MAX_SKIPPED_LISTED: usize = 1000;

fn is_compressed(inode: &InodeRecord) -> bool {
    (inode.bsd_flags & UF_COMPRESSED) != 0
}

fn compressed_error(inode: &InodeRecord) -> ScannerError {
    ScannerError::Unsupported(format!(
        "inode {} is compressed (decmpfs); compressed files are not supported yet",
        inode.inode_id
    ))
}

/// Result of an export. Compressed files inside an exported folder are skipped, not
/// written; their paths are listed (up to MAX_SKIPPED_LISTED) and counted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportStats {
    pub files: u64,
    pub bytes: u64,
    pub skipped_compressed_count: u64,
    pub skipped_compressed: Vec<String>,
}

/// Child oid stored in an FS-tree index entry. In a hashed (sealed) node the value is a
/// `btn_index_node_val_t` whose `binv_child_oid` is relative to the tree's root oid, as
/// stored in the volume superblock (virtual oid, or block address for a physical tree);
/// apfs-fuse `BTree::Lookup` resolves it the same way. Plain nodes hold the oid itself.
pub fn fs_child_oid(node_flags: u16, stored: u64, root_tree_oid: u64) -> Result<u64, ScannerError> {
    if (node_flags & BTNODE_HASHED) == 0 {
        return Ok(stored);
    }
    stored.checked_add(root_tree_oid).ok_or_else(|| {
        ScannerError::CorruptStructure(format!(
            "hashed FS B-tree child oid {stored} + root oid {root_tree_oid} overflows"
        ))
    })
}

/// Identify a B-tree node for error messages from its raw bytes (header may be zeroed).
fn node_diag(kind: &str, block: &[u8], paddr: u64, depth: usize) -> String {
    let u = |o: usize, n: usize| -> u64 {
        block.get(o..o + n).map_or(0, |s| {
            let mut b = [0u8; 8];
            b[..n].copy_from_slice(s);
            u64::from_le_bytes(b)
        })
    };
    format!(
        "{kind} (paddr={paddr} depth={depth} o_oid=0x{:x} o_xid={} o_type=0x{:08x} \
         o_subtype=0x{:x} btn_flags=0x{:04x} level={})",
        u(8, 8), u(16, 8), u(24, 4), u(28, 4), u(32, 2), u(34, 2)
    )
}

pub struct ApfsContainer<'a> {
    pub source: &'a dyn ReadAt,
    pub nx: NxSuperblock,
    pub omap: OmapPhys,
    pub volumes: Vec<VolumeHandle>,
}

impl<'a> ApfsContainer<'a> {
    pub fn open(source: &'a dyn ReadAt) -> Result<Self, ScannerError> {
        // Read initial block 0 to learn block_size and checkpoint descriptor range.
        let blk0 = source.read_exact_alloc(0, 4096)?;
        let initial_nx = NxSuperblock::parse(&blk0)?;
        let bsize = initial_nx.block_size;

        let full_blk0 = if bsize == 4096 {
            blk0
        } else {
            source.read_exact_alloc(0, bsize as usize)?
        };
        verify_fletcher64(&full_blk0, "NXSB block 0")?;
        let mut best_nx = NxSuperblock::parse(&full_blk0)?;

        // Scan bounded checkpoint descriptor ring for newer valid NXSB if contiguous.
        if best_nx.xp_desc_blocks > 0
            && (best_nx.xp_desc_blocks & 0x8000_0000) == 0
            && best_nx.xp_desc_base > 0
        {
            let count = best_nx.xp_desc_blocks.min(MAX_XP_DESC_SCAN) as u64;
            for i in 0..count {
                let paddr = match best_nx.xp_desc_base.checked_add(i) {
                    Some(p) => p,
                    None => break,
                };
                let offset = match paddr.checked_mul(bsize as u64) {
                    Some(o) => o,
                    None => break,
                };
                if offset + (bsize as u64) > source.size() {
                    break;
                }
                let cand = match source.read_exact_alloc(offset, bsize as usize) {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                if verify_fletcher64(&cand, "NXSB checkpoint").is_err() {
                    continue;
                }
                if let Ok(parsed) = NxSuperblock::parse(&cand) {
                    if parsed.header.o_xid > best_nx.header.o_xid && parsed.block_size == bsize {
                        best_nx = parsed;
                    }
                }
            }
        }

        let total_bytes_needed = best_nx
            .block_count
            .checked_mul(bsize as u64)
            .ok_or_else(|| ScannerError::CorruptStructure("NXSB size overflow".to_string()))?;
        if total_bytes_needed > source.size() {
            return Err(ScannerError::CorruptStructure(format!(
                "APFS container expects {total_bytes_needed} bytes, source has {}",
                source.size()
            )));
        }

        let omap_block = read_block(source, bsize, best_nx.omap_oid, "container OMAP")?;
        verify_fletcher64(&omap_block, "container OMAP")?;
        let omap = OmapPhys::parse(&omap_block)?;

        let mut volumes = Vec::new();
        for (idx, &fs_oid) in best_nx.fs_oids.iter().enumerate() {
            let apsb_paddr = match lookup_omap(
                source,
                bsize,
                omap.tree_oid,
                fs_oid,
                best_nx.header.o_xid,
            ) {
                Ok(p) => p,
                Err(_) => continue,
            };
            let apsb_block = read_block(source, bsize, apsb_paddr, "APSB volume superblock")?;
            verify_fletcher64(&apsb_block, "APSB volume superblock")?;
            let sb = ApfsSuperblock::parse(&apsb_block)?;

            let vol_omap_block = read_block(source, bsize, sb.omap_oid, "volume OMAP")?;
            verify_fletcher64(&vol_omap_block, "volume OMAP")?;
            let vol_omap = OmapPhys::parse(&vol_omap_block)?;

            let root_is_phys = (sb.root_tree_type_hint() & OBJ_STORAGETYPE_MASK) == OBJ_PHYSICAL;
            let root_tree_paddr = if root_is_phys {
                sb.root_tree_oid
            } else {
                lookup_omap(
                    source,
                    bsize,
                    vol_omap.tree_oid,
                    sb.root_tree_oid,
                    best_nx.header.o_xid,
                )?
            };

            let (seal, fext_tree_paddr) = if sb.is_sealed() {
                let seal = (|| -> Result<SealInfo, ScannerError> {
                    let im_paddr = lookup_omap(
                        source,
                        bsize,
                        vol_omap.tree_oid,
                        sb.integrity_meta_oid,
                        best_nx.header.o_xid,
                    )?;
                    let im_block = read_block(source, bsize, im_paddr, "integrity meta")?;
                    verify_fletcher64(&im_block, "integrity meta")?;
                    let im = IntegrityMeta::parse(&im_block)?;
                    Ok(SealInfo {
                        hash_type: im.hash_type,
                        root_hash: im.root_hash,
                        im_flags: im.flags,
                        broken_xid: im.broken_xid,
                    })
                })()
                .map_err(|e| e.to_string());
                let fext = if sb.fext_tree_oid == 0 {
                    None
                } else if (sb.fext_tree_type & OBJ_STORAGETYPE_MASK) == OBJ_PHYSICAL {
                    Some(sb.fext_tree_oid)
                } else {
                    lookup_omap(
                        source,
                        bsize,
                        vol_omap.tree_oid,
                        sb.fext_tree_oid,
                        best_nx.header.o_xid,
                    )
                    .ok()
                };
                (Some(seal), fext)
            } else {
                (None, None)
            };

            volumes.push(VolumeHandle {
                index: idx,
                oid: fs_oid,
                sb,
                omap_tree_oid: vol_omap.tree_oid,
                root_tree_paddr,
                root_tree_is_physical: root_is_phys,
                seal,
                fext_tree_paddr,
            });
        }

        Ok(Self {
            source,
            nx: best_nx,
            omap,
            volumes,
        })
    }

    pub fn select_volume(&self, selector: Option<&str>) -> Result<&VolumeHandle, ScannerError> {
        if self.volumes.is_empty() {
            return Err(ScannerError::NotFound(
                "no readable APFS volumes found in container".to_string(),
            ));
        }
        match selector {
            None => Ok(&self.volumes[0]),
            Some(sel) => {
                if let Ok(idx) = sel.parse::<usize>() {
                    if let Some(v) = self.volumes.iter().find(|v| v.index == idx) {
                        return Ok(v);
                    }
                }
                self.volumes
                    .iter()
                    .find(|v| {
                        v.sb.volname.eq_ignore_ascii_case(sel)
                            || format_uuid(&v.sb.uuid).eq_ignore_ascii_case(sel)
                    })
                    .ok_or_else(|| {
                        ScannerError::NotFound(format!("APFS volume '{sel}' not found"))
                    })
            }
        }
    }

    /// Child pointers are physical block numbers when the tree's btree_info has
    /// BTREE_PHYSICAL (sealed FS trees) or the whole tree is physical; otherwise virtual
    /// oids resolved through the volume OMAP.
    fn resolve_fs_child(&self, vol: &VolumeHandle, oid: u64, physical: bool) -> Result<u64, ScannerError> {
        if physical {
            Ok(oid)
        } else {
            lookup_omap(
                self.source,
                self.nx.block_size,
                vol.omap_tree_oid,
                oid,
                self.nx.header.o_xid,
            )
        }
    }

    fn fs_range_scan(
        &self,
        vol: &VolumeHandle,
        target_oid: u64,
        target_type: u8,
        limit: usize,
    ) -> Result<Vec<BtreeEntry>, ScannerError> {
        let mut results = Vec::new();
        let mut visited = HashSet::new();
        let root_hash = match &vol.seal {
            Some(Ok(seal)) => Some(seal.root_hash.clone()),
            _ => None,
        };
        self.fs_range_scan_rec(
            vol,
            vol.root_tree_paddr,
            root_hash,
            None,
            target_oid,
            target_type,
            0,
            limit,
            &mut visited,
            &mut results,
        )?;
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_range_scan_rec(
        &self,
        vol: &VolumeHandle,
        node_paddr: u64,
        expected_hash: Option<Vec<u8>>,
        // None at the root; for children: (child pointers physical?, expected node level)
        inherited: Option<(bool, u16)>,
        target_oid: u64,
        target_type: u8,
        depth: usize,
        limit: usize,
        visited: &mut HashSet<u64>,
        out: &mut Vec<BtreeEntry>,
    ) -> Result<(), ScannerError> {
        if out.len() >= limit {
            return Ok(());
        }
        if depth >= crate::apfs::btree::MAX_BTREE_DEPTH {
            return Err(ScannerError::DepthExceeded {
                max_depth: crate::apfs::btree::MAX_BTREE_DEPTH,
            });
        }
        if !visited.insert(node_paddr) {
            return Err(ScannerError::CycleDetected {
                oid: node_paddr,
                depth,
            });
        }

        let node = self.read_fs_node(vol, node_paddr, depth, expected_hash.as_deref())?;
        if let Some((_, want)) = inherited {
            if node.level != want {
                return Err(ScannerError::CorruptStructure(format!(
                    "FS B-tree node at paddr {node_paddr} (depth {depth}) has level {}, expected {want}",
                    node.level
                )));
            }
        }
        let children_physical = match inherited {
            Some((phys, _)) => phys,
            None => {
                vol.root_tree_is_physical
                    || node.info.is_some_and(|i| (i.bt_flags & BTREE_PHYSICAL) != 0)
            }
        };
        let child_hash_len = match &vol.seal {
            Some(Ok(seal)) => Some(seal.root_hash.len()),
            _ => None,
        };

        if node.is_leaf() {
            for entry in node.entries {
                if entry.key.len() < 8 {
                    return Err(ScannerError::CorruptStructure(
                        "FS B-tree leaf key shorter than 8 bytes".to_string(),
                    ));
                }
                let (oid, ktype) = split_j_key(&entry.key)?;
                if oid == target_oid && ktype == target_type {
                    out.push(entry);
                    if out.len() >= limit {
                        break;
                    }
                } else if (oid, ktype) > (target_oid, target_type) {
                    break;
                }
            }
            return Ok(());
        }

        let mut children_to_visit: Vec<(u64, Option<Vec<u8>>)> = Vec::new();
        let n = node.entries.len();
        for i in 0..n {
            let (oid_i, type_i) = split_j_key(&node.entries[i].key)?;
            if (oid_i, type_i) > (target_oid, target_type) {
                break;
            }
            let next_ge_target = if i + 1 < n {
                let (oid_next, type_next) = split_j_key(&node.entries[i + 1].key)?;
                (oid_next, type_next) >= (target_oid, target_type)
            } else {
                true
            };
            if next_ge_target {
                if node.entries[i].val.len() < 8 {
                    return Err(ScannerError::CorruptStructure(
                        "FS B-tree internal val shorter than 8 bytes".to_string(),
                    ));
                }
                let val = &node.entries[i].val;
                let child_oid = fs_child_oid(node.flags, le_u64(val, 0)?, vol.sb.root_tree_oid)?;
                let child_hash = match child_hash_len {
                    Some(len) => Some(
                        val.get(8..8 + len)
                            .ok_or_else(|| {
                                ScannerError::CorruptStructure(format!(
                                    "sealed FS B-tree index val is {} bytes, need {} \
                                     (oid + {len}-byte hash)",
                                    val.len(),
                                    8 + len
                                ))
                            })?
                            .to_vec(),
                    ),
                    None => None,
                };
                let child_paddr = self.resolve_fs_child(vol, child_oid, children_physical)?;
                children_to_visit.push((child_paddr, child_hash));
            }
        }

        let child_level = node.level.saturating_sub(1);
        for (child_paddr, child_hash) in children_to_visit {
            self.fs_range_scan_rec(
                vol,
                child_paddr,
                child_hash,
                Some((children_physical, child_level)),
                target_oid,
                target_type,
                depth + 1,
                limit,
                visited,
                out,
            )?;
            if out.len() >= limit {
                break;
            }
        }
        Ok(())
    }

    /// Read and verify one FS-tree node: Fletcher-64 on normal volumes; on sealed volumes the
    /// node's hash must equal the one recorded in its parent (or the integrity-meta root hash).
    fn read_fs_node(
        &self,
        vol: &VolumeHandle,
        paddr: u64,
        depth: usize,
        expected_hash: Option<&[u8]>,
    ) -> Result<ParsedNode, ScannerError> {
        let block = read_block(self.source, self.nx.block_size, paddr, "FS B-tree node")?;
        let ctx = node_diag("FS B-tree node", &block, paddr, depth);
        match &vol.seal {
            None => parse_btree_node(&block, None, None, &ctx),
            Some(Err(e)) => Err(ScannerError::CorruptStructure(format!(
                "sealed volume integrity metadata unreadable ({e}); refusing unverified {ctx}"
            ))),
            Some(Ok(seal)) if seal.broken_xid != 0 => Err(ScannerError::Unsupported(format!(
                "sealed volume's seal was broken at xid {}; its header-less nodes cannot be \
                 verified, refusing {ctx}",
                seal.broken_xid
            ))),
            Some(Ok(seal)) => {
                let expected = expected_hash.ok_or_else(|| {
                    ScannerError::CorruptStructure(format!("no expected hash for sealed {ctx}"))
                })?;
                let actual = seal.hash(&block);
                if actual != expected {
                    return Err(ScannerError::HashMismatch {
                        context: ctx,
                        expected: hex(expected),
                        actual: hex(&actual),
                    });
                }
                parse_hashed_btree_node(&block, None, None, &ctx)
            }
        }
    }

    /// Collect a sealed volume's file extents for `private_id` from its fext tree
    /// (fixed 16-byte keys {private_id, logical_addr} and values {len_and_flags, phys_block}).
    fn fext_extents(&self, root_paddr: u64, private_id: u64) -> Result<Vec<FileExtent>, ScannerError> {
        let mut out = Vec::new();
        let mut guard = BtreeGuard::new();
        self.fext_rec(root_paddr, private_id, 0, &mut guard, &mut out)?;
        Ok(out)
    }

    fn fext_rec(
        &self,
        paddr: u64,
        private_id: u64,
        depth: usize,
        guard: &mut BtreeGuard,
        out: &mut Vec<FileExtent>,
    ) -> Result<(), ScannerError> {
        guard.enter(paddr, depth)?;
        let block = read_block(self.source, self.nx.block_size, paddr, "fext B-tree node")?;
        let ctx = node_diag("fext B-tree node", &block, paddr, depth);
        let node = parse_btree_node(&block, Some(16), Some(16), &ctx)?;
        let id_of = |e: &BtreeEntry| le_u64(&e.key, 0);
        if node.is_leaf() {
            for e in &node.entries {
                if e.key.len() < 16 || e.val.len() < 16 {
                    return Err(ScannerError::CorruptStructure(format!("short entry in {ctx}")));
                }
                let id = id_of(e)?;
                if id > private_id {
                    break;
                }
                if id == private_id {
                    if out.len() >= MAX_EXTENTS {
                        return Err(ScannerError::CorruptStructure(format!(
                            "more than {MAX_EXTENTS} extents for id {private_id}"
                        )));
                    }
                    let length = le_u64(&e.val, 0)? & J_FILE_EXTENT_LEN_MASK;
                    if length > 0 {
                        out.push(FileExtent {
                            logical_addr: le_u64(&e.key, 8)?,
                            length,
                            phys_block_num: le_u64(&e.val, 8)?,
                        });
                    }
                }
            }
            return Ok(());
        }
        let n = node.entries.len();
        for i in 0..n {
            if id_of(&node.entries[i])? > private_id {
                break;
            }
            let next_ok = i + 1 == n || id_of(&node.entries[i + 1])? >= private_id;
            if next_ok {
                let child = le_u64(&node.entries[i].val, 0)?;
                self.fext_rec(child, private_id, depth + 1, guard, out)?;
            }
        }
        Ok(())
    }

    pub fn get_inode(&self, vol: &VolumeHandle, inode_id: u64) -> Result<InodeRecord, ScannerError> {
        let entries = self.fs_range_scan(vol, inode_id, APFS_TYPE_INODE, 2)?;
        let entry = entries
            .into_iter()
            .next()
            .ok_or_else(|| ScannerError::NotFound(format!("inode {inode_id} not found")))?;
        parse_inode(inode_id, &entry.val)
    }

    pub fn get_dir_records(
        &self,
        vol: &VolumeHandle,
        dir_inode: u64,
    ) -> Result<Vec<DirRec>, ScannerError> {
        let entries = self.fs_range_scan(vol, dir_inode, APFS_TYPE_DIR_REC, MAX_DIR_ENTRIES)?;
        let mut recs = Vec::with_capacity(entries.len());
        for entry in entries {
            recs.push(parse_drec(dir_inode, &entry.key, &entry.val)?);
        }
        Ok(recs)
    }

    pub fn get_xattrs(
        &self,
        vol: &VolumeHandle,
        inode_id: u64,
    ) -> Result<Vec<(String, Vec<u8>)>, ScannerError> {
        let entries = self.fs_range_scan(vol, inode_id, APFS_TYPE_XATTR, 1024)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            out.push(parse_xattr(&entry.key, &entry.val)?);
        }
        Ok(out)
    }

    pub fn get_symlink_target(
        &self,
        vol: &VolumeHandle,
        inode_id: u64,
    ) -> Result<Option<String>, ScannerError> {
        let xattrs = self.get_xattrs(vol, inode_id)?;
        for (name, data) in xattrs {
            if name == SYMLINK_XATTR_NAME {
                let nul = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                return Ok(Some(String::from_utf8_lossy(&data[..nul]).into_owned()));
            }
        }
        Ok(None)
    }

    pub fn get_extents(
        &self,
        vol: &VolumeHandle,
        dstream_id: u64,
    ) -> Result<Vec<FileExtent>, ScannerError> {
        if let Some(fext_root) = vol.fext_tree_paddr {
            let mut extents = self.fext_extents(fext_root, dstream_id)?;
            extents.sort_by_key(|e| e.logical_addr);
            return Ok(extents);
        }
        let entries = self.fs_range_scan(vol, dstream_id, APFS_TYPE_FILE_EXTENT, MAX_EXTENTS)?;
        let mut extents = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.key.len() < 16 || entry.val.len() < 24 {
                return Err(ScannerError::CorruptStructure(
                    "APFS file extent record malformed".to_string(),
                ));
            }
            let logical_addr = le_u64(&entry.key, 8)?;
            let len_and_flags = le_u64(&entry.val, 0)?;
            let length = len_and_flags & J_FILE_EXTENT_LEN_MASK;
            let phys_block_num = le_u64(&entry.val, 8)?;
            if length > 0 {
                extents.push(FileExtent {
                    logical_addr,
                    length,
                    phys_block_num,
                });
            }
        }
        extents.sort_by_key(|e| e.logical_addr);
        Ok(extents)
    }

    /// Resolve a path to its inode record.
    /// `follow_final_symlink`: if true, follows a symlink at the final path component.
    pub fn resolve_path(
        &self,
        vol: &VolumeHandle,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> Result<(String, InodeRecord), ScannerError> {
        let mut current_path = normalize_path(raw_path);
        let mut hops = 0usize;

        'restart: loop {
            if hops > MAX_SYMLINK_HOPS {
                return Err(ScannerError::CorruptStructure(format!(
                    "symlink loop resolving '{raw_path}'"
                )));
            }
            let parts: Vec<&str> = current_path
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();

            let mut cur_ino = ROOT_DIR_INO_NUM;
            if parts.is_empty() {
                let inode = self.get_inode(vol, cur_ino)?;
                return Ok(("/".to_string(), inode));
            }

            let mut walked = Vec::new();
            for (idx, part) in parts.iter().enumerate() {
                let is_last = idx + 1 == parts.len();
                let recs = self.get_dir_records(vol, cur_ino)?;
                let found = recs
                    .into_iter()
                    .find(|r| r.name == *part)
                    .ok_or_else(|| ScannerError::NotFound(format!("/{}/{part}", walked.join("/"))))?;

                let inode = self.get_inode(vol, found.file_id)?;
                let kind = EntryKind::from_mode(inode.mode);
                if kind == EntryKind::Symlink && (!is_last || follow_final_symlink) {
                    if let Some(target) = self.get_symlink_target(vol, inode.inode_id)? {
                        hops += 1;
                        let mut next_parts: Vec<String> = if target.starts_with('/') {
                            Vec::new()
                        } else {
                            walked.clone()
                        };
                        for seg in target.split('/').filter(|s| !s.is_empty()) {
                            next_parts.push(seg.to_string());
                        }
                        for rem in &parts[idx + 1..] {
                            next_parts.push((*rem).to_string());
                        }
                        current_path = normalize_path(&format!("/{}", next_parts.join("/")));
                        continue 'restart;
                    }
                }

                walked.push((*part).to_string());
                cur_ino = inode.inode_id;

                if is_last {
                    return Ok((format!("/{}", walked.join("/")), inode));
                }
                if kind != EntryKind::Directory {
                    return Err(ScannerError::NotADirectory(format!(
                        "/{}",
                        walked.join("/")
                    )));
                }
            }
        }
    }

    pub fn list_dir(&self, vol: &VolumeHandle, path: &str) -> Result<Vec<DirEntryInfo>, ScannerError> {
        let (resolved, dir_inode) = self.resolve_path(vol, path, true)?;
        if EntryKind::from_mode(dir_inode.mode) != EntryKind::Directory {
            return Err(ScannerError::NotADirectory(resolved));
        }

        let recs = self.get_dir_records(vol, dir_inode.inode_id)?;
        let mut items = Vec::with_capacity(recs.len());
        for rec in recs {
            let child_ino = self.get_inode(vol, rec.file_id).ok();
            let (kind, size, mode, uid, gid, mtime_ns, ctime_ns, sym) = match child_ino {
                Some(ino) => {
                    let k = EntryKind::from_mode(ino.mode);
                    let sym = if k == EntryKind::Symlink {
                        self.get_symlink_target(vol, ino.inode_id)
                            .ok()
                            .flatten()
                    } else {
                        None
                    };
                    (
                        k,
                        ino.size,
                        ino.mode,
                        ino.owner,
                        ino.group,
                        ino.mod_time,
                        ino.change_time,
                        sym,
                    )
                }
                None => (
                    EntryKind::from_drec_flags(rec.flags),
                    0,
                    0,
                    0,
                    0,
                    rec.date_added,
                    rec.date_added,
                    None,
                ),
            };

            items.push(DirEntryInfo {
                name: rec.name,
                inode: rec.file_id,
                kind,
                size,
                mode,
                uid,
                gid,
                mtime_ns,
                ctime_ns,
                symlink_target: sym,
            });
        }

        items.sort_by(|a, b| {
            let a_dir = a.kind == EntryKind::Directory;
            let b_dir = b.kind == EntryKind::Directory;
            b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
        });
        Ok(items)
    }

    pub fn stat_path(&self, vol: &VolumeHandle, path: &str) -> Result<StatInfo, ScannerError> {
        let (resolved, inode) = self.resolve_path(vol, path, false)?;
        let kind = EntryKind::from_mode(inode.mode);
        let xattrs_raw = self.get_xattrs(vol, inode.inode_id)?;
        let mut symlink_target = None;
        let mut xattrs = Vec::with_capacity(xattrs_raw.len());
        for (name, data) in xattrs_raw {
            if name == SYMLINK_XATTR_NAME && kind == EntryKind::Symlink {
                let nul = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                symlink_target = Some(String::from_utf8_lossy(&data[..nul]).into_owned());
            }
            xattrs.push(name);
        }
        let extents_count = if kind == EntryKind::File {
            self.get_extents(vol, inode.private_id)?.len()
        } else {
            0
        };

        Ok(StatInfo {
            path: resolved,
            inode: inode.inode_id,
            parent_id: inode.parent_id,
            private_id: inode.private_id,
            kind,
            size: inode.size,
            mode: inode.mode,
            uid: inode.owner,
            gid: inode.group,
            nlink: inode.nchildren_or_nlink,
            bsd_flags: inode.bsd_flags,
            create_time_ns: inode.create_time,
            mod_time_ns: inode.mod_time,
            change_time_ns: inode.change_time,
            access_time_ns: inode.access_time,
            extents_count,
            symlink_target,
            xattrs,
        })
    }

    pub fn read_file_bounded(
        &self,
        vol: &VolumeHandle,
        path: &str,
        max_bytes: usize,
    ) -> Result<(String, u64, Vec<u8>, bool), ScannerError> {
        let (resolved, inode) = self.resolve_path(vol, path, true)?;
        let kind = EntryKind::from_mode(inode.mode);
        if kind == EntryKind::Directory {
            return Err(ScannerError::IsADirectory(resolved));
        }
        if kind != EntryKind::File {
            return Err(ScannerError::Unsupported(format!(
                "{resolved} is a {} (not a regular file)",
                kind.as_str()
            )));
        }

        let target_len = (inode.size.min(max_bytes as u64)) as usize;
        let truncated = inode.size > max_bytes as u64;
        let mut buf = Vec::with_capacity(target_len);
        self.stream_inode_bytes(vol, &inode, target_len as u64, |chunk| {
            buf.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok((resolved, inode.size, buf, truncated))
    }

    pub fn export_path(
        &self,
        vol: &VolumeHandle,
        path: &str,
        dest: &Path,
    ) -> Result<ExportStats, ScannerError> {
        validate_export_dest(dest)?;
        let (resolved, inode) = self.resolve_path(vol, path, true)?;
        // Exporting one compressed file is refused outright (before any file is created).
        if EntryKind::from_mode(inode.mode) == EntryKind::File && is_compressed(&inode) {
            return Err(compressed_error(&inode));
        }
        let mut visited_dirs = HashSet::new();
        let mut stats = ExportStats::default();
        self.export_inode_recursive(vol, &resolved, &inode, dest, &mut visited_dirs, &mut stats)?;
        Ok(stats)
    }

    fn export_inode_recursive(
        &self,
        vol: &VolumeHandle,
        src_path: &str,
        inode: &InodeRecord,
        dest: &Path,
        visited_dirs: &mut HashSet<u64>,
        stats: &mut ExportStats,
    ) -> Result<(), ScannerError> {
        validate_export_dest(dest)?;
        let kind = EntryKind::from_mode(inode.mode);
        match kind {
            EntryKind::File => {
                if is_compressed(inode) {
                    // Checked before create_export_file: no empty placeholder is left behind.
                    stats.skipped_compressed_count += 1;
                    if stats.skipped_compressed.len() < MAX_SKIPPED_LISTED {
                        stats.skipped_compressed.push(src_path.to_string());
                    }
                    return Ok(());
                }
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let mut out = crate::device::create_export_file(dest)?;
                let mut written = 0u64;
                self.stream_inode_bytes(vol, inode, inode.size, |chunk| {
                    out.write_all(chunk)?;
                    written += chunk.len() as u64;
                    Ok(())
                })?;
                stats.files += 1;
                stats.bytes += written;
                Ok(())
            }
            EntryKind::Directory => {
                if !visited_dirs.insert(inode.inode_id) {
                    return Err(ScannerError::CycleDetected {
                        oid: inode.inode_id,
                        depth: visited_dirs.len(),
                    });
                }
                fs::create_dir_all(dest)?;
                let recs = self.get_dir_records(vol, inode.inode_id)?;
                for rec in recs {
                    if rec.name.is_empty()
                        || rec.name == "."
                        || rec.name == ".."
                        || rec.name.contains('/')
                        || rec.name.contains('\0')
                    {
                        continue;
                    }
                    let child_ino = self.get_inode(vol, rec.file_id)?;
                    let child_dest = dest.join(&rec.name);
                    let child_src = if src_path == "/" {
                        format!("/{}", rec.name)
                    } else {
                        format!("{src_path}/{}", rec.name)
                    };
                    self.export_inode_recursive(
                        vol,
                        &child_src,
                        &child_ino,
                        &child_dest,
                        visited_dirs,
                        stats,
                    )?;
                }
                Ok(())
            }
            EntryKind::Symlink | EntryKind::Other => Ok(()),
        }
    }

    fn stream_inode_bytes<F>(
        &self,
        vol: &VolumeHandle,
        inode: &InodeRecord,
        limit: u64,
        mut sink: F,
    ) -> Result<(), ScannerError>
    where
        F: FnMut(&[u8]) -> Result<(), ScannerError>,
    {
        if limit == 0 {
            return Ok(());
        }
        // decmpfs-compressed files keep their data in the com.apple.decmpfs xattr or the
        // resource fork, not in data-stream extents: reading extents would return zeros.
        if is_compressed(inode) {
            return Err(compressed_error(inode));
        }
        let extents = self.get_extents(vol, inode.private_id)?;
        let bsize = self.nx.block_size as u64;
        let mut cursor = 0u64;
        let zero_buf = vec![0u8; EXPORT_CHUNK_BYTES];

        for ext in extents {
            if cursor >= limit {
                break;
            }
            if ext.logical_addr > cursor {
                let mut gap = ext.logical_addr.min(limit) - cursor;
                while gap > 0 {
                    let step = (gap as usize).min(EXPORT_CHUNK_BYTES);
                    sink(&zero_buf[..step])?;
                    cursor += step as u64;
                    gap -= step as u64;
                }
            }
            let ext_end = ext
                .logical_addr
                .checked_add(ext.length)
                .ok_or_else(|| ScannerError::CorruptStructure("extent end overflow".to_string()))?;
            if ext_end <= cursor {
                continue;
            }

            let skip_in_ext = cursor - ext.logical_addr;
            let mut remaining = (ext_end.min(limit)) - cursor;

            if ext.phys_block_num == 0 {
                while remaining > 0 {
                    let step = (remaining as usize).min(EXPORT_CHUNK_BYTES);
                    sink(&zero_buf[..step])?;
                    cursor += step as u64;
                    remaining -= step as u64;
                }
            } else {
                let phys_base = ext
                    .phys_block_num
                    .checked_mul(bsize)
                    .and_then(|b| b.checked_add(skip_in_ext))
                    .ok_or_else(|| {
                        ScannerError::CorruptStructure("physical extent offset overflow".to_string())
                    })?;
                let mut phys_off = phys_base;
                while remaining > 0 {
                    let step = (remaining as usize).min(EXPORT_CHUNK_BYTES);
                    let chunk = self.source.read_exact_alloc(phys_off, step)?;
                    sink(&chunk)?;
                    phys_off += step as u64;
                    cursor += step as u64;
                    remaining -= step as u64;
                }
            }
        }

        while cursor < limit {
            let step = ((limit - cursor) as usize).min(EXPORT_CHUNK_BYTES);
            sink(&zero_buf[..step])?;
            cursor += step as u64;
        }
        Ok(())
    }
}

impl ApfsSuperblock {
    pub fn root_tree_type_hint(&self) -> u32 {
        self.root_tree_type
    }
}

fn split_j_key(key: &[u8]) -> Result<(u64, u8), ScannerError> {
    let raw = le_u64(key, 0)?;
    let obj_id = raw & OBJ_ID_MASK;
    let obj_type = (raw >> OBJ_TYPE_SHIFT) as u8;
    Ok((obj_id, obj_type))
}

fn parse_inode(inode_id: u64, val: &[u8]) -> Result<InodeRecord, ScannerError> {
    if val.len() < 92 {
        return Err(ScannerError::CorruptStructure(format!(
            "j_inode_val_t shorter than 92 bytes ({})",
            val.len()
        )));
    }
    let parent_id = le_u64(val, 0)?;
    let private_id = le_u64(val, 8)?;
    let create_time = le_u64(val, 16)?;
    let mod_time = le_u64(val, 24)?;
    let change_time = le_u64(val, 32)?;
    let access_time = le_u64(val, 40)?;
    let internal_flags = le_u64(val, 48)?;
    let nchildren_or_nlink = le_i32(val, 56)?;
    let bsd_flags = le_u32(val, 68)?;
    let owner = le_u32(val, 72)?;
    let group = le_u32(val, 76)?;
    let mode = le_u16(val, 80)?;
    let uncompressed_size = le_u64(val, 84)?;

    let mut size = uncompressed_size;
    let mut name: Option<String> = None;

    if val.len() >= 96 {
        let num_exts = le_u16(val, 92)? as usize;
        let meta_start = 96usize;
        let meta_len = num_exts
            .checked_mul(4)
            .ok_or_else(|| ScannerError::CorruptStructure("xf_blob overflow".to_string()))?;
        let data_start = meta_start.checked_add(meta_len).ok_or_else(|| {
            ScannerError::CorruptStructure("xf_blob data_start overflow".to_string())
        })?;

        if data_start <= val.len() {
            let mut cursor = data_start;
            for i in 0..num_exts {
                let x_off = meta_start + i * 4;
                let x_type = val[x_off];
                let x_size = le_u16(val, x_off + 2)? as usize;
                let aligned_end = cursor.checked_add(x_size).ok_or_else(|| {
                    ScannerError::CorruptStructure("xfield size overflow".to_string())
                })?;
                if aligned_end > val.len() {
                    break;
                }
                let xdata = &val[cursor..aligned_end];
                match x_type {
                    INO_EXT_TYPE_NAME => {
                        let nul = xdata.iter().position(|&b| b == 0).unwrap_or(xdata.len());
                        name = Some(String::from_utf8_lossy(&xdata[..nul]).into_owned());
                    }
                    INO_EXT_TYPE_DSTREAM if xdata.len() >= 8 => {
                        size = le_u64(xdata, 0)?;
                    }
                    _ => {}
                }
                let rel = (aligned_end - data_start + 7) & !7;
                cursor = data_start.saturating_add(rel);
            }
        }
    }

    Ok(InodeRecord {
        inode_id,
        parent_id,
        private_id,
        create_time,
        mod_time,
        change_time,
        access_time,
        internal_flags,
        nchildren_or_nlink,
        bsd_flags,
        owner,
        group,
        mode,
        size,
        name,
    })
}

fn parse_drec(parent_id: u64, key: &[u8], val: &[u8]) -> Result<DirRec, ScannerError> {
    if val.len() < 18 {
        return Err(ScannerError::CorruptStructure(format!(
            "j_drec_val_t shorter than 18 bytes ({})",
            val.len()
        )));
    }
    let name = if key.len() >= 12 {
        let len_hashed = (le_u32(key, 8)? & 0x03FF) as usize;
        if 12 + len_hashed == key.len() {
            let raw = &key[12..];
            let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..nul]).into_owned()
        } else {
            let len_plain = le_u16(key, 8)? as usize;
            if 10 + len_plain != key.len() {
                return Err(ScannerError::CorruptStructure(format!(
                    "malformed drec key length {}",
                    key.len()
                )));
            }
            let raw = &key[10..];
            let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..nul]).into_owned()
        }
    } else if key.len() >= 10 {
        let len_plain = le_u16(key, 8)? as usize;
        if 10 + len_plain != key.len() {
            return Err(ScannerError::CorruptStructure(format!(
                "malformed plain drec key length {}",
                key.len()
            )));
        }
        let raw = &key[10..];
        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..nul]).into_owned()
    } else {
        return Err(ScannerError::CorruptStructure(
            "drec key shorter than 10 bytes".to_string(),
        ));
    };

    Ok(DirRec {
        parent_id,
        file_id: le_u64(val, 0)?,
        date_added: le_u64(val, 8)?,
        flags: le_u16(val, 16)?,
        name,
    })
}

fn parse_xattr(key: &[u8], val: &[u8]) -> Result<(String, Vec<u8>), ScannerError> {
    if key.len() < 10 || val.len() < 4 {
        return Err(ScannerError::CorruptStructure(
            "xattr record malformed".to_string(),
        ));
    }
    let name_len = le_u16(key, 8)? as usize;
    if 10 + name_len > key.len() {
        return Err(ScannerError::CorruptStructure(
            "xattr key name out of bounds".to_string(),
        ));
    }
    let name_raw = &key[10..10 + name_len];
    let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
    let name = String::from_utf8_lossy(&name_raw[..nul]).into_owned();

    let xdata_len = le_u16(val, 2)? as usize;
    if 4 + xdata_len > val.len() {
        return Err(ScannerError::CorruptStructure(
            "xattr value data out of bounds".to_string(),
        ));
    }
    Ok((name, val[4..4 + xdata_len].to_vec()))
}

pub fn normalize_path(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}
