// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

//! `seal-probe`: a read-only diagnostic for sealed volumes whose FS-tree children fail
//! their parent hash. For each child of the root (of the live tree and of every
//! snapshot's tree) it hashes the block reached by each candidate route — pointer as a
//! physical block number, the volume OMAP at the latest xid, the OMAP at each snapshot's
//! xid, and each of those with the pointer taken relative to the tree's root oid (the
//! layout of hashed index nodes) — and reports which one matches the hash recorded in the parent. Nothing read
//! here is ever served as file data: it only feeds the report.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::apfs::btree::{parse_btree_node, parse_hashed_btree_node, read_block, BtreeGuard, ParsedNode};
use crate::apfs::checksum::verify_fletcher64;
use crate::apfs::fs::{apfs_digest, ApfsContainer, VolumeHandle};
use crate::apfs::omap::lookup_omap;
use crate::apfs::types::{
    apfs_hash_len, le_u16, le_u32, le_u64, ApfsSuperblock, IntegrityMeta, OmapPhys,
    APFS_HASH_SHA256, APFS_HASH_SHA384, APFS_HASH_SHA512, APFS_HASH_SHA512_256, OBJ_ID_MASK,
    OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK, OBJ_TYPE_SHIFT,
};
use crate::error::ScannerError;
use crate::json_out::SCHEMA_VERSION;

const MAX_SNAPSHOTS: usize = 64;
const MAX_CHILDREN: usize = 256;
const SNAP_META_MAX_NODES: usize = 4096;
const APFS_TYPE_SNAP_METADATA: u8 = 1;
const ALL_HASH_TYPES: [u32; 4] = [APFS_HASH_SHA256, APFS_HASH_SHA512_256, APFS_HASH_SHA384, APFS_HASH_SHA512];

#[derive(Debug, Serialize)]
pub struct SealProbe {
    pub schema: u32,
    pub ok: bool,
    pub command: &'static str,
    pub container_xid: u64,
    pub volume_index: usize,
    pub volume_name: String,
    pub apsb: ApsbInfo,
    pub omap: Option<OmapInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub omap_error: Option<String>,
    pub integrity: Option<ImInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_error: Option<String>,
    pub snapshots: Vec<SnapInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshots_error: Option<String>,
    pub trees: Vec<TreeProbe>,
    pub verdict: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ApsbInfo {
    pub o_xid: u64,
    pub incompatible_features: u64,
    pub root_tree_oid: u64,
    pub root_tree_type: u32,
    pub root_tree_paddr: u64,
    pub omap_paddr: u64,
    pub snap_meta_tree_oid: u64,
    pub snap_meta_tree_type: u32,
    pub revert_to_xid: u64,
    pub integrity_meta_oid: u64,
    pub fext_tree_oid: u64,
    pub fext_tree_type: u32,
}

#[derive(Debug, Serialize)]
pub struct OmapInfo {
    pub flags: u32,
    pub snap_count: u32,
    pub tree_paddr: u64,
    pub snapshot_tree_oid: u64,
    pub most_recent_snap: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImInfo {
    pub paddr: u64,
    pub version: u32,
    pub im_flags: u32,
    pub hash_type: u32,
    pub broken_xid: u64,
    pub root_hash: String,
}

#[derive(Debug, Serialize)]
pub struct SnapInfo {
    pub name: String,
    pub xid: u64,
    pub sblock_oid: u64,
    pub flags: u32,
    pub create_time: u64,
    pub sb: Option<SnapSb>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sb_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SnapSb {
    pub o_xid: u64,
    pub root_tree_oid: u64,
    pub root_tree_type: u32,
    pub omap_paddr: u64,
    pub integrity_meta_oid: u64,
    pub integrity: Option<ImInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TreeProbe {
    pub label: String,
    pub root_paddr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_error: Option<String>,
    pub root_hash: Option<String>,
    /// Which recorded root hashes this root node matches ("live-seal", "snapshot-seal").
    pub root_matches: Vec<String>,
    pub root_btn_flags: Option<u16>,
    pub root_level: Option<u16>,
    pub root_bt_flags: Option<u32>,
    pub children_total: usize,
    pub children: Vec<ChildProbe>,
    /// Route name -> number of probed children whose block hashed to the parent's record.
    pub route_matches: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct ChildProbe {
    pub index: usize,
    pub key_oid: u64,
    pub key_type: u8,
    pub val_len: usize,
    pub ptr: u64,
    pub expected_hash: String,
    pub routes: Vec<RouteProbe>,
    /// When no route matched: another child's candidate block that does hash to this
    /// child's record (detects entry/value misalignment).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cross_match: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RouteProbe {
    pub route: String,
    pub paddr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hash: Option<String>,
    pub matches: bool,
    /// Header-derived summary of the block (o_xid, btn_flags, level, nkeys).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Set when the block matches only under a different hash type than the seal's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_hash_type: Option<u32>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn node_summary(b: &[u8]) -> String {
    let g16 = |o| le_u16(b, o).unwrap_or(0);
    format!(
        "o_xid={} btn_flags=0x{:04x} level={} nkeys={}",
        le_u64(b, 16).unwrap_or(0),
        g16(32),
        g16(34),
        le_u32(b, 36).unwrap_or(0)
    )
}

struct Route {
    name: String,
    /// None: pointer is a physical block number. Some((omap tree paddr, xid)).
    omap: Option<(u64, u64)>,
    /// Added to the pointer first: 0 (absolute) or the tree's root oid (relative).
    base: u64,
}

/// A snapshot's tree to probe: root resolution, its own seal hash, xid, OMAP tree.
struct SnapTree {
    label: String,
    root: Result<u64, String>,
    seal: Option<String>,
    xid: u64,
    omap_tree: u64,
    root_oid: u64,
}

struct Snap {
    xid: u64,
    name: String,
    sblock_oid: u64,
    flags: u32,
    create_time: u64,
}

pub fn seal_probe(c: &ApfsContainer, vol: &VolumeHandle) -> Result<SealProbe, ScannerError> {
    if !vol.sb.is_sealed() {
        return Err(ScannerError::Unsupported(format!(
            "seal-probe: volume '{}' is not sealed",
            vol.sb.volname
        )));
    }
    let src = c.source;
    let bs = c.nx.block_size;
    let latest = c.nx.header.o_xid;

    let apsb_raw_snap_type = vol.sb.snap_meta_tree_type;
    let apsb = ApsbInfo {
        o_xid: vol.sb.header.o_xid,
        incompatible_features: vol.sb.incompatible_features,
        root_tree_oid: vol.sb.root_tree_oid,
        root_tree_type: vol.sb.root_tree_type,
        root_tree_paddr: vol.root_tree_paddr,
        omap_paddr: vol.sb.omap_oid,
        snap_meta_tree_oid: vol.sb.snap_meta_tree_oid,
        snap_meta_tree_type: apsb_raw_snap_type,
        revert_to_xid: vol.sb.revert_to_xid,
        integrity_meta_oid: vol.sb.integrity_meta_oid,
        fext_tree_oid: vol.sb.fext_tree_oid,
        fext_tree_type: vol.sb.fext_tree_type,
    };

    let (omap, omap_error) = match read_omap(c, vol.sb.omap_oid) {
        Ok((o, raw)) => (
            Some(OmapInfo {
                flags: o.flags,
                snap_count: o.snap_count,
                tree_paddr: o.tree_oid,
                snapshot_tree_oid: le_u64(&raw, 56).unwrap_or(0),
                most_recent_snap: le_u64(&raw, 64).unwrap_or(0),
            }),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };

    let (integrity, integrity_error) =
        match read_integrity(c, vol.omap_tree_oid, vol.sb.integrity_meta_oid, latest) {
            Ok(i) => (Some(i), None),
            Err(e) => (None, Some(e.to_string())),
        };
    let hash_type = integrity.as_ref().map_or(APFS_HASH_SHA256, |i| i.hash_type);

    let (snaps, snapshots_error) = match list_snapshots(c, vol) {
        Ok(s) => (s, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };

    let mut snapshots = Vec::new();
    let mut snap_trees: Vec<SnapTree> = Vec::new();
    for s in &snaps {
        let mut info = SnapInfo {
            name: s.name.clone(),
            xid: s.xid,
            sblock_oid: s.sblock_oid,
            flags: s.flags,
            create_time: s.create_time,
            sb: None,
            sb_error: None,
        };
        match read_apsb(c, s.sblock_oid) {
            Err(e) => info.sb_error = Some(e.to_string()),
            Ok(sb) => {
                let omap_tree = read_omap(c, sb.omap_oid).map_or(vol.omap_tree_oid, |(o, _)| o.tree_oid);
                let (im, im_err) = if sb.integrity_meta_oid == 0 {
                    (None, Some("no integrity meta oid".to_string()))
                } else {
                    match read_integrity(c, omap_tree, sb.integrity_meta_oid, s.xid) {
                        Ok(i) => (Some(i), None),
                        Err(e) => (None, Some(e.to_string())),
                    }
                };
                let root = if (sb.root_tree_type & OBJ_STORAGETYPE_MASK) == OBJ_PHYSICAL {
                    Ok(sb.root_tree_oid)
                } else {
                    lookup_omap(src, bs, omap_tree, sb.root_tree_oid, s.xid).map_err(|e| e.to_string())
                };
                snap_trees.push(SnapTree {
                    label: format!("snapshot {} (xid {})", s.name, s.xid),
                    root,
                    seal: im.as_ref().map(|i| i.root_hash.clone()),
                    xid: s.xid,
                    omap_tree,
                    root_oid: sb.root_tree_oid,
                });
                info.sb = Some(SnapSb {
                    o_xid: sb.header.o_xid,
                    root_tree_oid: sb.root_tree_oid,
                    root_tree_type: sb.root_tree_type,
                    omap_paddr: sb.omap_oid,
                    integrity_meta_oid: sb.integrity_meta_oid,
                    integrity: im,
                    integrity_error: im_err,
                });
            }
        }
        snapshots.push(info);
    }

    let live_seal = integrity.as_ref().map(|i| i.root_hash.clone());
    let live_base = vol.sb.root_tree_oid;
    let mut live_routes = vec![
        Route { name: "paddr".into(), omap: None, base: 0 },
        Route { name: format!("omap@latest({latest})"), omap: Some((vol.omap_tree_oid, latest)), base: 0 },
        Route { name: format!("paddr+root({live_base})"), omap: None, base: live_base },
        Route {
            name: format!("omap@latest({latest})+root({live_base})"),
            omap: Some((vol.omap_tree_oid, latest)),
            base: live_base,
        },
    ];
    for s in &snaps {
        live_routes.push(Route {
            name: format!("omap@snap:{}({})", s.name, s.xid),
            omap: Some((vol.omap_tree_oid, s.xid)),
            base: 0,
        });
    }

    let mut trees = vec![probe_tree(
        c,
        "live".into(),
        Ok(vol.root_tree_paddr),
        &[("live-seal", live_seal.clone())],
        hash_type,
        &live_routes,
    )];
    for SnapTree { label, root, seal: snap_seal, xid, omap_tree, root_oid } in snap_trees {
        let routes = vec![
            Route { name: "paddr".into(), omap: None, base: 0 },
            Route { name: format!("omap@snap({xid})"), omap: Some((omap_tree, xid)), base: 0 },
            Route { name: format!("omap@latest({latest})"), omap: Some((vol.omap_tree_oid, latest)), base: 0 },
            Route { name: format!("paddr+root({root_oid})"), omap: None, base: root_oid },
            Route {
                name: format!("omap@snap({xid})+root({root_oid})"),
                omap: Some((omap_tree, xid)),
                base: root_oid,
            },
        ];
        trees.push(probe_tree(
            c,
            label,
            root,
            &[("live-seal", live_seal.clone()), ("snapshot-seal", snap_seal)],
            hash_type,
            &routes,
        ));
    }

    let verdict = verdict(&trees);
    Ok(SealProbe {
        schema: SCHEMA_VERSION,
        ok: true,
        command: "seal-probe",
        container_xid: latest,
        volume_index: vol.index,
        volume_name: vol.sb.volname.clone(),
        apsb,
        omap,
        omap_error,
        integrity,
        integrity_error,
        snapshots,
        snapshots_error,
        trees,
        verdict,
    })
}

fn verdict(trees: &[TreeProbe]) -> Vec<String> {
    let mut out = Vec::new();
    let mut found = false;
    for t in trees {
        let n = t.children.len();
        let routes: Vec<String> = t.route_matches.iter().map(|(r, k)| format!("{r} {k}/{n}")).collect();
        let root = if t.root_matches.is_empty() {
            "root matches no recorded hash".to_string()
        } else {
            format!("root matches {}", t.root_matches.join("+"))
        };
        out.push(format!("{}: {root}; {}", t.label, routes.join(", ")));
        if !t.root_matches.is_empty() && n > 0 {
            for (r, k) in &t.route_matches {
                if *k == n {
                    found = true;
                    out.push(format!("MATCH: {} children all verify via route {r}", t.label));
                }
            }
        }
    }
    if !found {
        out.push("NO ROUTE MATCHED".to_string());
    }
    out
}

fn read_omap(c: &ApfsContainer, paddr: u64) -> Result<(OmapPhys, Vec<u8>), ScannerError> {
    let b = read_block(c.source, c.nx.block_size, paddr, "volume OMAP")?;
    verify_fletcher64(&b, "volume OMAP")?;
    Ok((OmapPhys::parse(&b)?, b))
}

fn read_apsb(c: &ApfsContainer, paddr: u64) -> Result<ApfsSuperblock, ScannerError> {
    let b = read_block(c.source, c.nx.block_size, paddr, "snapshot APSB")?;
    verify_fletcher64(&b, "snapshot APSB")?;
    ApfsSuperblock::parse(&b)
}

fn read_integrity(c: &ApfsContainer, omap_tree: u64, oid: u64, xid: u64) -> Result<ImInfo, ScannerError> {
    let paddr = lookup_omap(c.source, c.nx.block_size, omap_tree, oid, xid)?;
    let b = read_block(c.source, c.nx.block_size, paddr, "integrity meta")?;
    verify_fletcher64(&b, "integrity meta")?;
    let im = IntegrityMeta::parse(&b)?;
    Ok(ImInfo {
        paddr,
        version: im.version,
        im_flags: im.flags,
        hash_type: im.hash_type,
        broken_xid: im.broken_xid,
        root_hash: hex(&im.root_hash),
    })
}

/// Walk the snapshot metadata tree (physical, Fletcher-checked nodes) for
/// j_snap_metadata records: key obj_id = snapshot xid.
fn list_snapshots(c: &ApfsContainer, vol: &VolumeHandle) -> Result<Vec<Snap>, ScannerError> {
    let root = vol.sb.snap_meta_tree_oid;
    if root == 0 {
        return Ok(Vec::new());
    }
    let root = if (vol.sb.snap_meta_tree_type & OBJ_STORAGETYPE_MASK) == OBJ_PHYSICAL {
        root
    } else {
        lookup_omap(c.source, c.nx.block_size, vol.omap_tree_oid, root, c.nx.header.o_xid)?
    };
    let mut out = Vec::new();
    let mut guard = BtreeGuard::new();
    let mut stack = vec![(root, 0usize)];
    let mut nodes = 0usize;
    while let Some((paddr, depth)) = stack.pop() {
        nodes += 1;
        if nodes > SNAP_META_MAX_NODES {
            return Err(ScannerError::CorruptStructure("snapshot metadata tree too large".into()));
        }
        guard.enter(paddr, depth)?;
        let b = read_block(c.source, c.nx.block_size, paddr, "snap meta node")?;
        let node = parse_btree_node(&b, None, None, "snapshot metadata B-tree node")?;
        if node.is_leaf() {
            for e in &node.entries {
                let raw = le_u64(&e.key, 0)?;
                if (raw >> OBJ_TYPE_SHIFT) as u8 != APFS_TYPE_SNAP_METADATA {
                    continue;
                }
                let v = &e.val;
                let name_len = le_u16(v, 48)? as usize;
                let name = v
                    .get(50..50 + name_len)
                    .map(|n| String::from_utf8_lossy(n).trim_end_matches('\0').to_string())
                    .unwrap_or_default();
                out.push(Snap {
                    xid: raw & OBJ_ID_MASK,
                    name,
                    sblock_oid: le_u64(v, 8)?,
                    flags: le_u32(v, 44)?,
                    create_time: le_u64(v, 16)?,
                });
                if out.len() >= MAX_SNAPSHOTS {
                    return Ok(out);
                }
            }
        } else {
            for e in node.entries.iter().rev() {
                stack.push((le_u64(&e.val, 0)?, depth + 1));
            }
        }
    }
    Ok(out)
}

fn probe_tree(
    c: &ApfsContainer,
    label: String,
    root: Result<u64, String>,
    seals: &[(&str, Option<String>)],
    hash_type: u32,
    routes: &[Route],
) -> TreeProbe {
    let mut t = TreeProbe {
        label,
        root_paddr: None,
        root_error: None,
        root_hash: None,
        root_matches: Vec::new(),
        root_btn_flags: None,
        root_level: None,
        root_bt_flags: None,
        children_total: 0,
        children: Vec::new(),
        route_matches: routes.iter().map(|r| (r.name.clone(), 0)).collect(),
    };
    let paddr = match root {
        Ok(p) => p,
        Err(e) => {
            t.root_error = Some(e);
            return t;
        }
    };
    t.root_paddr = Some(paddr);
    let block = match read_block(c.source, c.nx.block_size, paddr, "probe root") {
        Ok(b) => b,
        Err(e) => {
            t.root_error = Some(e.to_string());
            return t;
        }
    };
    let rh = hex(&apfs_digest(hash_type, &block));
    for (name, h) in seals {
        if h.as_deref() == Some(rh.as_str()) {
            t.root_matches.push(name.to_string());
        }
    }
    t.root_hash = Some(rh);
    // Parsed only to enumerate child pointers for the report.
    let node: ParsedNode = match parse_hashed_btree_node(&block, None, None, "probe root") {
        Ok(n) => n,
        Err(e) => {
            t.root_error = Some(e.to_string());
            return t;
        }
    };
    t.root_btn_flags = Some(node.flags);
    t.root_level = Some(node.level);
    t.root_bt_flags = node.info.map(|i| i.bt_flags);
    if node.is_leaf() {
        t.root_error = Some("root is a leaf: no children to probe".into());
        return t;
    }
    let hlen = apfs_hash_len(hash_type).unwrap_or(32);
    t.children_total = node.entries.len();
    // hash hex -> "child i via route"
    let mut seen: HashMap<String, String> = HashMap::new();
    for (i, e) in node.entries.iter().take(MAX_CHILDREN).enumerate() {
        let raw = le_u64(&e.key, 0).unwrap_or(0);
        let ptr = le_u64(&e.val, 0).unwrap_or(0);
        let expected = e.val.get(8..8 + hlen).map(hex).unwrap_or_default();
        let mut cp = ChildProbe {
            index: i,
            key_oid: raw & OBJ_ID_MASK,
            key_type: (raw >> OBJ_TYPE_SHIFT) as u8,
            val_len: e.val.len(),
            ptr,
            expected_hash: expected.clone(),
            routes: Vec::new(),
            cross_match: None,
        };
        for r in routes {
            let resolved = ptr
                .checked_add(r.base)
                .ok_or_else(|| ScannerError::CorruptStructure(format!("pointer {ptr} + base {} overflows", r.base)))
                .and_then(|p| match r.omap {
                    None => Ok(p),
                    Some((tree, xid)) => lookup_omap(c.source, c.nx.block_size, tree, p, xid),
                });
            let mut rp = RouteProbe {
                route: r.name.clone(),
                paddr: None,
                error: None,
                hash: None,
                matches: false,
                node: None,
                alt_hash_type: None,
            };
            match resolved.and_then(|p| {
                read_block(c.source, c.nx.block_size, p, "probe child").map(|b| (p, b))
            }) {
                Err(err) => rp.error = Some(err.to_string()),
                Ok((p, b)) => {
                    let h = hex(&apfs_digest(hash_type, &b));
                    rp.paddr = Some(p);
                    rp.matches = !expected.is_empty() && h == expected;
                    if !rp.matches && !expected.is_empty() {
                        rp.alt_hash_type = ALL_HASH_TYPES
                            .into_iter()
                            .filter(|&ty| ty != hash_type)
                            .find(|&ty| hex(&apfs_digest(ty, &b)).starts_with(&expected));
                    }
                    rp.node = Some(node_summary(&b));
                    seen.entry(h.clone()).or_insert_with(|| format!("child {i} via {}", r.name));
                    rp.hash = Some(h);
                }
            }
            if rp.matches {
                *t.route_matches.entry(r.name.clone()).or_default() += 1;
            }
            cp.routes.push(rp);
        }
        t.children.push(cp);
    }
    for cp in &mut t.children {
        if !cp.routes.iter().any(|r| r.matches) {
            cp.cross_match = seen.get(&cp.expected_hash).cloned();
        }
    }
    t
}
