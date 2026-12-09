// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::cmp::Ordering;

use crate::apfs::btree::{parse_btree_node, read_block, BtreeGuard};
use crate::apfs::types::{le_u32, le_u64, OMAP_VAL_DELETED};
use crate::device::ReadAt;
use crate::error::ScannerError;

/// Look up a virtual `target_oid` at `<= max_xid` in an APFS OMAP B-tree
/// whose root node resides at physical block `tree_root_paddr`.
pub fn lookup_omap(
    source: &dyn ReadAt,
    block_size: u32,
    tree_root_paddr: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<u64, ScannerError> {
    let mut guard = BtreeGuard::new();
    let mut cur_paddr = tree_root_paddr;
    let mut depth = 0usize;
    let mut fixed_k: Option<usize> = Some(16);
    let mut fixed_v: Option<usize> = Some(16);

    loop {
        guard.enter(cur_paddr, depth)?;
        let block = read_block(source, block_size, cur_paddr, "OMAP B-tree node")?;
        let node = parse_btree_node(&block, fixed_k, fixed_v, "OMAP B-tree node")?;
        if let Some(info) = node.info {
            if info.bt_key_size > 0 {
                fixed_k = Some(info.bt_key_size as usize);
            }
            if info.bt_val_size > 0 {
                fixed_v = Some(info.bt_val_size as usize);
            }
        }

        if node.entries.is_empty() {
            return Err(ScannerError::NotFound(format!(
                "OMAP oid {target_oid} not found (empty node)"
            )));
        }

        if node.is_leaf() {
            let mut best: Option<(u64, u32, u64)> = None;
            for entry in &node.entries {
                if entry.key.len() < 16 || entry.val.len() < 16 {
                    return Err(ScannerError::CorruptStructure(
                        "OMAP leaf entry shorter than 16 bytes".to_string(),
                    ));
                }
                let oid = le_u64(&entry.key, 0)?;
                let xid = le_u64(&entry.key, 8)?;
                if oid == target_oid && xid <= max_xid {
                    let flags = le_u32(&entry.val, 0)?;
                    let paddr = le_u64(&entry.val, 8)?;
                    best = Some((xid, flags, paddr));
                } else if oid > target_oid {
                    break;
                }
            }
            return match best {
                Some((_, flags, _)) if (flags & OMAP_VAL_DELETED) != 0 => Err(
                    ScannerError::NotFound(format!("OMAP oid {target_oid} marked deleted")),
                ),
                Some((_, _, paddr)) if paddr != 0 => Ok(paddr),
                _ => Err(ScannerError::NotFound(format!(
                    "OMAP oid {target_oid} (xid <= {max_xid}) not found"
                ))),
            };
        }

        // Internal node: descend into the last child whose separator key <= (target_oid, max_xid).
        let mut chosen_idx: Option<usize> = None;
        for (idx, entry) in node.entries.iter().enumerate() {
            if entry.key.len() < 16 || entry.val.len() < 8 {
                return Err(ScannerError::CorruptStructure(
                    "OMAP internal entry malformed".to_string(),
                ));
            }
            let oid = le_u64(&entry.key, 0)?;
            let xid = le_u64(&entry.key, 8)?;
            let ord = oid.cmp(&target_oid).then_with(|| xid.cmp(&max_xid));
            if ord != Ordering::Greater {
                chosen_idx = Some(idx);
            } else {
                break;
            }
        }

        let idx = chosen_idx.ok_or_else(|| {
            ScannerError::NotFound(format!(
                "OMAP oid {target_oid} precedes first internal separator"
            ))
        })?;
        cur_paddr = le_u64(&node.entries[idx].val, 0)?;
        depth += 1;
    }
}

