// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::collections::HashSet;

use crate::apfs::checksum::verify_fletcher64;
use crate::apfs::types::{
    le_u16, le_u32, ObjPhys, BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_NOHEADER, BTNODE_ROOT,
    BTOFF_INVALID, BTREE_INFO_SIZE, BTREE_NODE_HDR_SIZE, OBJECT_TYPE_BTREE,
    OBJECT_TYPE_BTREE_NODE,
};
use crate::device::ReadAt;
use crate::error::ScannerError;

pub const MAX_BTREE_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct BtreeInfo {
    pub bt_flags: u32,
    pub bt_node_size: u32,
    pub bt_key_size: u32,
    pub bt_val_size: u32,
}

#[derive(Debug, Clone)]
pub struct BtreeEntry {
    pub key: Vec<u8>,
    pub val: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedNode {
    pub header: ObjPhys,
    pub flags: u16,
    pub level: u16,
    pub info: Option<BtreeInfo>,
    pub entries: Vec<BtreeEntry>,
}

impl ParsedNode {
    pub fn is_leaf(&self) -> bool {
        (self.flags & BTNODE_LEAF) != 0 || self.level == 0
    }
}

/// Parse and bounds-check an APFS B-tree node block.
pub fn parse_btree_node(
    block: &[u8],
    fixed_key_len: Option<usize>,
    fixed_val_len: Option<usize>,
    context: &str,
) -> Result<ParsedNode, ScannerError> {
    verify_fletcher64(block, context)?;
    let header = ObjPhys::parse(block)?;
    let obj_type = header.obj_type();
    if obj_type != OBJECT_TYPE_BTREE && obj_type != OBJECT_TYPE_BTREE_NODE {
        return Err(ScannerError::CorruptStructure(format!(
            "unexpected B-tree node type 0x{:x} in {context}",
            header.o_type
        )));
    }
    parse_node_body(block, header, fixed_key_len, fixed_val_len, context)
}

/// Parse a node of a sealed (hashed) B-tree. The caller MUST already have verified the
/// node's hash against the value stored in its parent (or the volume's root hash).
/// A node that carries an object header is still Fletcher-64 and type checked; a node
/// without one is accepted only if its whole obj_phys_t is zero and BTNODE_NOHEADER is set.
pub fn parse_hashed_btree_node(
    block: &[u8],
    fixed_key_len: Option<usize>,
    fixed_val_len: Option<usize>,
    context: &str,
) -> Result<ParsedNode, ScannerError> {
    if block.len() < BTREE_NODE_HDR_SIZE {
        return Err(ScannerError::CorruptStructure(format!(
            "B-tree node shorter than 56 bytes in {context}"
        )));
    }
    if block[0..8] != [0u8; 8] {
        return parse_btree_node(block, fixed_key_len, fixed_val_len, context);
    }
    let flags = le_u16(block, 32)?;
    if block[0..32] != [0u8; 32] || (flags & BTNODE_NOHEADER) == 0 {
        return Err(ScannerError::CorruptStructure(format!(
            "B-tree node has zero checksum but is not a header-less sealed node \
             (btn_flags=0x{flags:04x}) in {context}"
        )));
    }
    let header = ObjPhys::parse(block)?;
    parse_node_body(block, header, fixed_key_len, fixed_val_len, context)
}

fn parse_node_body(
    block: &[u8],
    header: ObjPhys,
    fixed_key_len: Option<usize>,
    fixed_val_len: Option<usize>,
    context: &str,
) -> Result<ParsedNode, ScannerError> {
    if block.len() < BTREE_NODE_HDR_SIZE {
        return Err(ScannerError::CorruptStructure(format!(
            "B-tree node shorter than 56 bytes in {context}"
        )));
    }

    let flags = le_u16(block, 32)?;
    let level = le_u16(block, 34)?;
    let nkeys = le_u32(block, 36)? as usize;
    let table_off = le_u16(block, 40)? as usize;
    let table_len = le_u16(block, 42)? as usize;

    let is_root = (flags & BTNODE_ROOT) != 0;
    let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;
    let is_leaf = (flags & BTNODE_LEAF) != 0 || level == 0;

    let val_area_end = if is_root {
        if block.len() < BTREE_NODE_HDR_SIZE + BTREE_INFO_SIZE {
            return Err(ScannerError::CorruptStructure(format!(
                "root B-tree node too small for btree_info_t in {context}"
            )));
        }
        block.len() - BTREE_INFO_SIZE
    } else {
        block.len()
    };

    let info = if is_root {
        let ib = &block[val_area_end..];
        Some(BtreeInfo {
            bt_flags: le_u32(ib, 0)?,
            bt_node_size: le_u32(ib, 4)?,
            bt_key_size: le_u32(ib, 8)?,
            bt_val_size: le_u32(ib, 12)?,
        })
    } else {
        None
    };

    let toc_start = BTREE_NODE_HDR_SIZE
        .checked_add(table_off)
        .ok_or_else(|| ScannerError::CorruptStructure("B-tree TOC offset overflow".to_string()))?;
    let toc_end = toc_start
        .checked_add(table_len)
        .ok_or_else(|| ScannerError::CorruptStructure("B-tree TOC end overflow".to_string()))?;

    if toc_end > val_area_end {
        return Err(ScannerError::CorruptStructure(format!(
            "B-tree TOC exceeds node bounds in {context}"
        )));
    }

    let max_possible_keys = block.len() / 4;
    if nkeys > max_possible_keys {
        return Err(ScannerError::CorruptStructure(format!(
            "implausible B-tree nkeys={nkeys} in {context}"
        )));
    }

    let toc_entry_size = if is_fixed { 4 } else { 8 };
    let needed_toc = nkeys
        .checked_mul(toc_entry_size)
        .ok_or_else(|| ScannerError::CorruptStructure("B-tree TOC size overflow".to_string()))?;
    if needed_toc > table_len {
        return Err(ScannerError::CorruptStructure(format!(
            "B-tree TOC shorter than nkeys*entry_size ({needed_toc} > {table_len}) in {context}"
        )));
    }

    let key_area_start = toc_end;
    let eff_key_len = info
        .and_then(|i| (i.bt_key_size > 0).then_some(i.bt_key_size as usize))
        .or(fixed_key_len);
    let eff_val_len = if !is_leaf && is_fixed {
        Some(8usize)
    } else {
        info.and_then(|i| (i.bt_val_size > 0).then_some(i.bt_val_size as usize))
            .or(fixed_val_len)
    };

    let mut entries = Vec::with_capacity(nkeys);
    for idx in 0..nkeys {
        let entry_off = toc_start + idx * toc_entry_size;
        if is_fixed {
            let k_off = le_u16(block, entry_off)?;
            let v_off = le_u16(block, entry_off + 2)?;
            if k_off == BTOFF_INVALID {
                return Err(ScannerError::CorruptStructure(format!(
                    "invalid fixed key offset in {context}"
                )));
            }
            let k_len = eff_key_len.ok_or_else(|| {
                ScannerError::CorruptStructure(format!(
                    "missing fixed key length for BTNODE_FIXED_KV_SIZE node in {context}"
                ))
            })?;
            let k_start = key_area_start.checked_add(k_off as usize).ok_or_else(|| {
                ScannerError::CorruptStructure("key start overflow".to_string())
            })?;
            let k_end = k_start.checked_add(k_len).ok_or_else(|| {
                ScannerError::CorruptStructure("key end overflow".to_string())
            })?;
            if k_end > val_area_end {
                return Err(ScannerError::CorruptStructure(format!(
                    "fixed B-tree key out of bounds in {context}"
                )));
            }

            let val = if v_off == BTOFF_INVALID {
                Vec::new()
            } else {
                let v_len = eff_val_len.ok_or_else(|| {
                    ScannerError::CorruptStructure(format!(
                        "missing fixed val length in {context}"
                    ))
                })?;
                if (v_off as usize) > val_area_end - key_area_start {
                    return Err(ScannerError::CorruptStructure(format!(
                        "fixed B-tree val offset out of bounds in {context}"
                    )));
                }
                let v_start = val_area_end - (v_off as usize);
                let v_end = v_start.checked_add(v_len).ok_or_else(|| {
                    ScannerError::CorruptStructure("val end overflow".to_string())
                })?;
                if v_end > val_area_end || v_start < key_area_start {
                    return Err(ScannerError::CorruptStructure(format!(
                        "fixed B-tree val out of bounds in {context}"
                    )));
                }
                block[v_start..v_end].to_vec()
            };

            entries.push(BtreeEntry {
                key: block[k_start..k_end].to_vec(),
                val,
            });
        } else {
            let k_off = le_u16(block, entry_off)?;
            let k_len = le_u16(block, entry_off + 2)? as usize;
            let v_off = le_u16(block, entry_off + 4)?;
            let v_len = le_u16(block, entry_off + 6)? as usize;

            if k_off == BTOFF_INVALID {
                return Err(ScannerError::CorruptStructure(format!(
                    "invalid variable key offset in {context}"
                )));
            }
            let k_start = key_area_start.checked_add(k_off as usize).ok_or_else(|| {
                ScannerError::CorruptStructure("var key start overflow".to_string())
            })?;
            let k_end = k_start.checked_add(k_len).ok_or_else(|| {
                ScannerError::CorruptStructure("var key end overflow".to_string())
            })?;
            if k_end > val_area_end {
                return Err(ScannerError::CorruptStructure(format!(
                    "variable B-tree key out of bounds in {context}"
                )));
            }

            let val = if v_off == BTOFF_INVALID {
                Vec::new()
            } else {
                if (v_off as usize) > val_area_end - key_area_start {
                    return Err(ScannerError::CorruptStructure(format!(
                        "variable B-tree val offset out of bounds in {context}"
                    )));
                }
                let v_start = val_area_end - (v_off as usize);
                let v_end = v_start.checked_add(v_len).ok_or_else(|| {
                    ScannerError::CorruptStructure("var val end overflow".to_string())
                })?;
                if v_end > val_area_end || v_start < key_area_start {
                    return Err(ScannerError::CorruptStructure(format!(
                        "variable B-tree val out of bounds in {context}"
                    )));
                }
                block[v_start..v_end].to_vec()
            };

            entries.push(BtreeEntry {
                key: block[k_start..k_end].to_vec(),
                val,
            });
        }
    }

    Ok(ParsedNode {
        header,
        flags,
        level,
        info,
        entries,
    })
}

/// Read a physical block by block number with strict bounds checking.
pub fn read_block(
    source: &dyn ReadAt,
    block_size: u32,
    paddr: u64,
    context: &str,
) -> Result<Vec<u8>, ScannerError> {
    let offset = paddr
        .checked_mul(block_size as u64)
        .ok_or_else(|| ScannerError::CorruptStructure(format!("block offset overflow in {context}")))?;
    source.read_exact_alloc(offset, block_size as usize)
}

/// Helper to guard B-tree traversal against loops and excessive depth.
pub struct BtreeGuard {
    visited: HashSet<u64>,
}

impl BtreeGuard {
    pub fn new() -> Self {
        Self {
            visited: HashSet::new(),
        }
    }

    pub fn enter(&mut self, node_id: u64, depth: usize) -> Result<(), ScannerError> {
        if depth >= MAX_BTREE_DEPTH {
            return Err(ScannerError::DepthExceeded {
                max_depth: MAX_BTREE_DEPTH,
            });
        }
        if !self.visited.insert(node_id) {
            return Err(ScannerError::CycleDetected {
                oid: node_id,
                depth,
            });
        }
        Ok(())
    }
}
