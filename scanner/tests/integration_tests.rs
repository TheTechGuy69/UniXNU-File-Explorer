// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::Path;

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::Archive;
use tempfile::TempDir;

use unixnu_scanner::apfs::checksum::compute_fletcher64;
use unixnu_scanner::apfs::fs::{ApfsContainer, EntryKind};
use unixnu_scanner::apfs::types::{
    APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT, APFS_TYPE_INODE, APFS_TYPE_XATTR, BTNODE_FIXED_KV_SIZE, BTNODE_HASHED,
    BTNODE_LEAF, BTNODE_NOHEADER, BTNODE_ROOT, INO_EXT_TYPE_DSTREAM, INO_EXT_TYPE_NAME, OBJECT_TYPE_BTREE,
    OBJECT_TYPE_BTREE_NODE, OBJECT_TYPE_FS, OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_OMAP,
    OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL,
};
use unixnu_scanner::device::{
    discover_partition_in, validate_export_dest, ReadOnlyBlockSource, WindowSource,
};
use unixnu_scanner::error::ScannerError;
use unixnu_scanner::log_window::{inspect_log_window, pack_logs_tar_gz};
use unixnu_scanner::shngroot::{detect_layout, PartitionLayout};

const BSIZE: usize = 4096;

fn sign_block(blk: &mut [u8]) {
    let ck = compute_fletcher64(blk).expect("valid block len");
    blk[0..8].copy_from_slice(&ck.to_le_bytes());
}

fn write_obj_hdr(blk: &mut [u8], oid: u64, xid: u64, o_type: u32, o_subtype: u32) {
    blk[0..8].copy_from_slice(&0u64.to_le_bytes());
    blk[8..16].copy_from_slice(&oid.to_le_bytes());
    blk[16..24].copy_from_slice(&xid.to_le_bytes());
    blk[24..28].copy_from_slice(&o_type.to_le_bytes());
    blk[28..32].copy_from_slice(&o_subtype.to_le_bytes());
}

fn j_key(oid: u64, rtype: u8) -> Vec<u8> {
    let v = (oid & 0x0FFF_FFFF_FFFF_FFFF) | ((rtype as u64) << 60);
    v.to_le_bytes().to_vec()
}

fn pack_btree(
    oid: u64,
    xid: u64,
    is_root: bool,
    is_leaf: bool,
    is_fixed: bool,
    level: u16,
    entries: &[(Vec<u8>, Vec<u8>)],
    fixed_k: u32,
    fixed_v: u32,
    subtype: u32,
) -> Vec<u8> {
    let mut blk = vec![0u8; BSIZE];
    let mut flags = 0u16;
    if is_root {
        flags |= BTNODE_ROOT;
    }
    if is_leaf {
        flags |= BTNODE_LEAF;
    }
    if is_fixed {
        flags |= BTNODE_FIXED_KV_SIZE;
    }
    let o_type = if is_root {
        OBJECT_TYPE_BTREE | OBJ_PHYSICAL
    } else if subtype == OBJECT_TYPE_FS {
        OBJECT_TYPE_BTREE_NODE | OBJ_VIRTUAL
    } else {
        OBJECT_TYPE_BTREE_NODE | OBJ_PHYSICAL
    };
    write_obj_hdr(&mut blk, oid, xid, o_type, subtype);

    let val_end = BSIZE - if is_root { 40 } else { 0 };
    let toc_esize = if is_fixed { 4 } else { 8 };
    let toc_len = entries.len() * toc_esize;
    let key_start = 56 + toc_len;

    let mut k_cur = 0usize;
    let mut v_cur = 0usize;
    for (idx, (k, v)) in entries.iter().enumerate() {
        let k_off = k_cur;
        blk[key_start + k_off..key_start + k_off + k.len()].copy_from_slice(k);
        k_cur += k.len();

        v_cur += v.len();
        let v_off = v_cur;
        let v_start = val_end - v_off;
        blk[v_start..v_start + v.len()].copy_from_slice(v);

        let toc_pos = 56 + idx * toc_esize;
        if is_fixed {
            blk[toc_pos..toc_pos + 2].copy_from_slice(&(k_off as u16).to_le_bytes());
            blk[toc_pos + 2..toc_pos + 4].copy_from_slice(&(v_off as u16).to_le_bytes());
        } else {
            blk[toc_pos..toc_pos + 2].copy_from_slice(&(k_off as u16).to_le_bytes());
            blk[toc_pos + 2..toc_pos + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
            blk[toc_pos + 4..toc_pos + 6].copy_from_slice(&(v_off as u16).to_le_bytes());
            blk[toc_pos + 6..toc_pos + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        }
    }

    blk[32..34].copy_from_slice(&flags.to_le_bytes());
    blk[34..36].copy_from_slice(&level.to_le_bytes());
    blk[36..40].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    blk[40..42].copy_from_slice(&0u16.to_le_bytes());
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
    blk[44..46].copy_from_slice(&(k_cur as u16).to_le_bytes());
    let free_len = (val_end - v_cur) - (key_start + k_cur);
    blk[46..48].copy_from_slice(&(free_len as u16).to_le_bytes());

    if is_root {
        let bt_flags: u32 = if is_fixed { 1 } else { 0 };
        blk[val_end..val_end + 4].copy_from_slice(&bt_flags.to_le_bytes());
        blk[val_end + 4..val_end + 8].copy_from_slice(&(BSIZE as u32).to_le_bytes());
        blk[val_end + 8..val_end + 12].copy_from_slice(&fixed_k.to_le_bytes());
        blk[val_end + 12..val_end + 16].copy_from_slice(&fixed_v.to_le_bytes());
        blk[val_end + 24..val_end + 32].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        blk[val_end + 32..val_end + 40].copy_from_slice(&1u64.to_le_bytes());
    }

    sign_block(&mut blk);
    blk
}

fn make_inode_kv(ino: u64, parent: u64, mode: u16, name: &str, size: u64) -> (Vec<u8>, Vec<u8>) {
    let key = j_key(ino, APFS_TYPE_INODE);
    let mut val = vec![0u8; 92];
    val[0..8].copy_from_slice(&parent.to_le_bytes());
    val[8..16].copy_from_slice(&ino.to_le_bytes()); // private_id
    val[56..60].copy_from_slice(&1i32.to_le_bytes());
    val[80..82].copy_from_slice(&mode.to_le_bytes());
    val[84..92].copy_from_slice(&size.to_le_bytes());

    let mut name_z = name.as_bytes().to_vec();
    name_z.push(0);
    let is_reg = (mode & 0xF000) == 0x8000;
    let num_exts: u16 = if is_reg { 2 } else { 1 };
    val.extend_from_slice(&num_exts.to_le_bytes());
    val.extend_from_slice(&0u16.to_le_bytes());
    val.push(INO_EXT_TYPE_NAME);
    val.push(0);
    val.extend_from_slice(&(name_z.len() as u16).to_le_bytes());
    if is_reg {
        val.push(INO_EXT_TYPE_DSTREAM);
        val.push(0);
        val.extend_from_slice(&40u16.to_le_bytes());
    }
    val.extend_from_slice(&name_z);
    while val.len() % 8 != 4 {
        // align data relative to data_start
        let data_start = 96 + (num_exts as usize) * 4;
        if (val.len() - data_start) % 8 == 0 {
            break;
        }
        val.push(0);
    }
    if is_reg {
        val.extend_from_slice(&size.to_le_bytes());
        val.extend_from_slice(&size.to_le_bytes());
        val.extend_from_slice(&0u64.to_le_bytes());
        val.extend_from_slice(&size.to_le_bytes());
        val.extend_from_slice(&0u64.to_le_bytes());
    }
    (key, val)
}

fn make_drec_kv(parent: u64, name: &str, file_id: u64, dtype: u16) -> (Vec<u8>, Vec<u8>) {
    let mut name_z = name.as_bytes().to_vec();
    name_z.push(0);
    let mut key = j_key(parent, APFS_TYPE_DIR_REC);
    let len_and_hash = ((name_z.len() as u32) & 0x3FF) | (0x555 << 10);
    key.extend_from_slice(&len_and_hash.to_le_bytes());
    key.extend_from_slice(&name_z);

    let mut val = Vec::with_capacity(18);
    val.extend_from_slice(&file_id.to_le_bytes());
    val.extend_from_slice(&1_733_700_000_000_000_000u64.to_le_bytes());
    val.extend_from_slice(&dtype.to_le_bytes());
    (key, val)
}

fn make_extent_kv(dstream_id: u64, logical: u64, len: u64, phys_blk: u64) -> (Vec<u8>, Vec<u8>) {
    let mut key = j_key(dstream_id, APFS_TYPE_FILE_EXTENT);
    key.extend_from_slice(&logical.to_le_bytes());
    let mut val = Vec::with_capacity(24);
    val.extend_from_slice(&len.to_le_bytes());
    val.extend_from_slice(&phys_blk.to_le_bytes());
    val.extend_from_slice(&0u64.to_le_bytes());
    (key, val)
}

fn make_xattr_kv(ino: u64, name: &str, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut name_z = name.as_bytes().to_vec();
    name_z.push(0);
    let mut key = j_key(ino, APFS_TYPE_XATTR);
    key.extend_from_slice(&(name_z.len() as u16).to_le_bytes());
    key.extend_from_slice(&name_z);

    let mut val = Vec::with_capacity(4 + data.len());
    val.extend_from_slice(&2u16.to_le_bytes());
    val.extend_from_slice(&(data.len() as u16).to_le_bytes());
    val.extend_from_slice(data);
    (key, val)
}

/// Real SystemOS (044-76034-038.dmg) values: FS-tree root virtual oid, and the first two
/// child values of the root and of the first index node (relative to the root oid).
const SEALED_ROOT_OID: u64 = 1216;
const SEALED_REL: (u64, u64) = (3720, 63);

fn build_synthetic_apfs_image() -> Vec<u8> {
    build_apfs_image(false)
}

/// Strip a signed node's object header the way sealed volumes store FS-tree nodes; like
/// the device, such nodes also carry BTNODE_HASHED (btn_flags 0x19 / 0x18 / 0x1a).
fn make_headerless(blk: &mut [u8]) {
    blk[0..32].fill(0);
    let flags = u16::from_le_bytes([blk[32], blk[33]]) | BTNODE_NOHEADER | BTNODE_HASHED;
    blk[32..34].copy_from_slice(&flags.to_le_bytes());
}

/// `sealed`: header-less, SHA-256-hashed FS tree laid out like the real SystemOS Cryptex
/// (21H461): virtual root oid 1216, bt_flags 0x1C2, index values holding child oids
/// relative to the root oid (3720 -> 4936, 63 -> 1279). The OMAP also maps the raw values
/// 3720 and 63 to the *other* leaf, as on the device, so an absolute lookup fails its hash.
/// Integrity meta (oid 300 -> block 12) carries the root hash; file extents live only in a
/// fext tree (block 11).
fn build_apfs_image(sealed: bool) -> Vec<u8> {
    let xid = 1u64;
    let total_blocks = 32usize;
    let mut img = vec![0u8; total_blocks * BSIZE];

    // Block 6: hello.txt content
    let hello = b"Hello from APFS test image!\n";
    img[6 * BSIZE..6 * BSIZE + hello.len()].copy_from_slice(hello);

    // Block 7: sparse second block
    let sparse_tail = b"SPARSE_BLOCK_2";
    img[7 * BSIZE..7 * BSIZE + sparse_tail.len()].copy_from_slice(sparse_tail);

    // FS records
    let mut recs: Vec<((u64, u8), Vec<u8>, Vec<u8>)> = Vec::new();
    let mut push = |o: u64, t: u8, kv: (Vec<u8>, Vec<u8>)| recs.push(((o, t), kv.0, kv.1));

    push(2, APFS_TYPE_INODE, make_inode_kv(2, 1, 0x41ED, "root", 0));
    push(2, APFS_TYPE_DIR_REC, make_drec_kv(2, "etc", 10, 4));
    push(2, APFS_TYPE_DIR_REC, make_drec_kv(2, "hello.txt", 11, 8));
    push(2, APFS_TYPE_DIR_REC, make_drec_kv(2, "sparse.bin", 12, 8));
    push(2, APFS_TYPE_DIR_REC, make_drec_kv(2, "link.txt", 13, 10));

    push(10, APFS_TYPE_INODE, make_inode_kv(10, 2, 0x41ED, "etc", 0));
    push(10, APFS_TYPE_DIR_REC, make_drec_kv(10, "motd", 14, 8));

    push(11, APFS_TYPE_INODE, make_inode_kv(11, 2, 0x81A4, "hello.txt", hello.len() as u64));
    push(11, APFS_TYPE_FILE_EXTENT, make_extent_kv(11, 0, BSIZE as u64, 6));

    push(12, APFS_TYPE_INODE, make_inode_kv(12, 2, 0x81A4, "sparse.bin", 8192));
    push(12, APFS_TYPE_FILE_EXTENT, make_extent_kv(12, 0, BSIZE as u64, 0)); // hole
    push(12, APFS_TYPE_FILE_EXTENT, make_extent_kv(12, BSIZE as u64, BSIZE as u64, 7));

    push(13, APFS_TYPE_INODE, make_inode_kv(13, 2, 0xA1FF, "link.txt", 9));
    push(13, APFS_TYPE_XATTR, make_xattr_kv(13, "com.apple.fs.symlink", b"hello.txt\0"));

    push(14, APFS_TYPE_INODE, make_inode_kv(14, 10, 0x81A4, "motd", hello.len() as u64));
    push(14, APFS_TYPE_FILE_EXTENT, make_extent_kv(14, 0, BSIZE as u64, 6));

    recs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut fext_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if sealed {
        for ((oid, t), k, v) in &recs {
            if *t == APFS_TYPE_FILE_EXTENT {
                let mut fk = oid.to_le_bytes().to_vec();
                fk.extend_from_slice(&k[8..16]);
                fext_entries.push((fk, v[0..16].to_vec()));
            }
        }
        recs.retain(|r| r.0 .1 != APFS_TYPE_FILE_EXTENT);
    }
    let kv_all: Vec<(Vec<u8>, Vec<u8>)> = recs.into_iter().map(|(_, k, v)| (k, v)).collect();

    // Multi-level FS B-tree: blocks 8 (leaf0), 9 (leaf1), 10 (root)
    let mid = kv_all.len() / 2;
    let mut leaf0 = pack_btree(201, xid, false, true, false, 0, &kv_all[..mid], 0, 0, OBJECT_TYPE_FS);
    let mut leaf1 = pack_btree(202, xid, false, true, false, 0, &kv_all[mid..], 0, 0, OBJECT_TYPE_FS);
    let child_val = |oid: u64, leaf: &[u8]| -> Vec<u8> {
        let mut v = oid.to_le_bytes().to_vec();
        if sealed {
            v.extend_from_slice(&Sha256::digest(leaf));
        }
        v
    };
    if sealed {
        make_headerless(&mut leaf0);
        make_headerless(&mut leaf1);
    }
    let (c0, c1) = if sealed { (SEALED_REL.0, SEALED_REL.1) } else { (201, 202) };
    let mut root = pack_btree(
        if sealed { SEALED_ROOT_OID } else { 200 },
        xid,
        true,
        false,
        false,
        1,
        &[
            (kv_all[0].0.clone(), child_val(c0, &leaf0)),
            (kv_all[mid].0.clone(), child_val(c1, &leaf1)),
        ],
        0,
        0,
        OBJECT_TYPE_FS,
    );
    if sealed {
        // Like the device: virtual tree, BTREE_NOHEADER | BTREE_HASHED | BTREE_KV_NONALIGNED |
        // BTREE_SEQUENTIAL_INSERT (no BTREE_PHYSICAL).
        let info = BSIZE - 40;
        root[info..info + 4].copy_from_slice(&0x1C2u32.to_le_bytes());
        make_headerless(&mut root);
        let fext = pack_btree(11, xid, true, true, true, 0, &fext_entries, 16, 16, 0);
        img[11 * BSIZE..12 * BSIZE].copy_from_slice(&fext);

        let mut im = vec![0u8; BSIZE];
        write_obj_hdr(&mut im, 300, xid, 0x1E | OBJ_VIRTUAL, 0);
        im[32..36].copy_from_slice(&1u32.to_le_bytes()); // im_version
        im[40..44].copy_from_slice(&1u32.to_le_bytes()); // APFS_HASH_SHA256
        im[44..48].copy_from_slice(&128u32.to_le_bytes()); // im_root_hash_offset
        im[128..160].copy_from_slice(&Sha256::digest(&root));
        sign_block(&mut im);
        img[12 * BSIZE..13 * BSIZE].copy_from_slice(&im);
    }
    img[8 * BSIZE..9 * BSIZE].copy_from_slice(&leaf0);
    img[9 * BSIZE..10 * BSIZE].copy_from_slice(&leaf1);
    img[10 * BSIZE..11 * BSIZE].copy_from_slice(&root);

    // Block 0: NXSB
    let mut nxsb = vec![0u8; BSIZE];
    write_obj_hdr(&mut nxsb, 1, xid, OBJECT_TYPE_NX_SUPERBLOCK | OBJ_EPHEMERAL, 0);
    nxsb[32..36].copy_from_slice(&0x4253_584Eu32.to_le_bytes());
    nxsb[36..40].copy_from_slice(&(BSIZE as u32).to_le_bytes());
    nxsb[40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    nxsb[160..168].copy_from_slice(&1u64.to_le_bytes()); // nx_omap_oid = 1
    nxsb[180..184].copy_from_slice(&100u32.to_le_bytes());
    nxsb[184..192].copy_from_slice(&100u64.to_le_bytes()); // nx_fs_oid[0] = 100
    sign_block(&mut nxsb);
    img[0..BSIZE].copy_from_slice(&nxsb);

    // Block 1: Container OMAP
    let mut c_omap = vec![0u8; BSIZE];
    write_obj_hdr(&mut c_omap, 1, xid, OBJECT_TYPE_OMAP | OBJ_PHYSICAL, 0);
    c_omap[40..44].copy_from_slice(&(OBJECT_TYPE_BTREE | OBJ_PHYSICAL).to_le_bytes());
    c_omap[48..56].copy_from_slice(&2u64.to_le_bytes());
    sign_block(&mut c_omap);
    img[BSIZE..2 * BSIZE].copy_from_slice(&c_omap);

    // Block 2: Container OMAP B-tree (oid 100 -> paddr 3)
    let mut ok = vec![0u8; 16];
    ok[0..8].copy_from_slice(&100u64.to_le_bytes());
    ok[8..16].copy_from_slice(&xid.to_le_bytes());
    let mut ov = vec![0u8; 16];
    ov[4..8].copy_from_slice(&(BSIZE as u32).to_le_bytes());
    ov[8..16].copy_from_slice(&3u64.to_le_bytes());
    let c_omap_tree = pack_btree(
        2,
        xid,
        true,
        true,
        true,
        0,
        &[(ok, ov)],
        16,
        16,
        OBJECT_TYPE_OMAP,
    );
    img[2 * BSIZE..3 * BSIZE].copy_from_slice(&c_omap_tree);

    // Block 3: Volume APSB (oid 100)
    let mut apsb = vec![0u8; BSIZE];
    write_obj_hdr(&mut apsb, 100, xid, OBJECT_TYPE_FS | OBJ_VIRTUAL, 0);
    apsb[32..36].copy_from_slice(&0x4253_5041u32.to_le_bytes());
    apsb[128..136].copy_from_slice(&4u64.to_le_bytes()); // apfs_omap_oid = 4
    let root_oid = if sealed { SEALED_ROOT_OID } else { 200 };
    apsb[136..144].copy_from_slice(&root_oid.to_le_bytes()); // apfs_root_tree_oid
    if sealed {
        let phys_tree = (OBJECT_TYPE_BTREE | OBJ_PHYSICAL).to_le_bytes();
        apsb[56..64].copy_from_slice(&0x20u64.to_le_bytes()); // APFS_INCOMPAT_SEALED_VOLUME
        // root tree stays virtual (oid 200 -> block 10 via the volume OMAP)
        apsb[1024..1032].copy_from_slice(&300u64.to_le_bytes()); // integrity meta oid
        apsb[1032..1040].copy_from_slice(&11u64.to_le_bytes()); // fext tree paddr
        apsb[1040..1044].copy_from_slice(&phys_tree);
    }
    apsb[264..272].copy_from_slice(&1u64.to_le_bytes()); // APFS_FS_UNENCRYPTED
    apsb[704..712].copy_from_slice(b"TestRoot");
    sign_block(&mut apsb);
    img[3 * BSIZE..4 * BSIZE].copy_from_slice(&apsb);

    // Block 4: Volume OMAP
    let mut v_omap = vec![0u8; BSIZE];
    write_obj_hdr(&mut v_omap, 4, xid, OBJECT_TYPE_OMAP | OBJ_PHYSICAL, 0);
    v_omap[40..44].copy_from_slice(&(OBJECT_TYPE_BTREE | OBJ_PHYSICAL).to_le_bytes());
    v_omap[48..56].copy_from_slice(&5u64.to_le_bytes());
    sign_block(&mut v_omap);
    img[4 * BSIZE..5 * BSIZE].copy_from_slice(&v_omap);

    // Block 5: Volume OMAP B-tree. Unsealed: 200 -> 10, 201 -> 8, 202 -> 9.
    let v_pairs: Vec<(u64, u64)> = if sealed {
        let (r0, r1) = SEALED_REL;
        vec![
            (SEALED_ROOT_OID, 10),
            (SEALED_ROOT_OID + r0, 8),
            (SEALED_ROOT_OID + r1, 9),
            // Decoys: the raw relative values are live oids of the other leaf.
            (r0, 9),
            (r1, 8),
            (300, 12),
        ]
    } else {
        vec![(200, 10), (201, 8), (202, 9), (300, 12)]
    };
    let v_entries: Vec<(Vec<u8>, Vec<u8>)> = v_pairs
        .into_iter()
        .collect::<std::collections::BTreeMap<u64, u64>>() // OMAP keys must be sorted
        .into_iter()
        .map(|(oid, paddr)| {
            let mut k = vec![0u8; 16];
            k[0..8].copy_from_slice(&oid.to_le_bytes());
            k[8..16].copy_from_slice(&xid.to_le_bytes());
            let mut v = vec![0u8; 16];
            v[4..8].copy_from_slice(&(BSIZE as u32).to_le_bytes());
            v[8..16].copy_from_slice(&paddr.to_le_bytes());
            (k, v)
        })
        .collect();
    let v_omap_tree = pack_btree(
        5,
        xid,
        true,
        true,
        true,
        0,
        &v_entries,
        16,
        16,
        OBJECT_TYPE_OMAP,
    );
    img[5 * BSIZE..6 * BSIZE].copy_from_slice(&v_omap_tree);

    img
}

#[test]
fn parses_apfs_ls_stat_cat_export_and_symlinks() {
    let dir = TempDir::new().unwrap();
    let img_path = dir.path().join("test.img");
    fs::write(&img_path, build_synthetic_apfs_image()).unwrap();

    let src = ReadOnlyBlockSource::open(&img_path).unwrap();
    assert!(matches!(detect_layout(&src).unwrap(), PartitionLayout::RawApfs));

    let container = ApfsContainer::open(&src).unwrap();
    assert_eq!(container.volumes.len(), 1);
    let vol = container.select_volume(None).unwrap();
    assert_eq!(vol.sb.volname, "TestRoot");

    let root_entries = container.list_dir(vol, "/").unwrap();
    let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["etc", "hello.txt", "link.txt", "sparse.bin"]);

    let link_stat = container.stat_path(vol, "/link.txt").unwrap();
    assert_eq!(link_stat.kind, EntryKind::Symlink);
    assert_eq!(link_stat.symlink_target.as_deref(), Some("hello.txt"));

    // Reading through symlink reaches hello.txt
    let (_, _, link_bytes, truncated) = container.read_file_bounded(vol, "/link.txt", 4096).unwrap();
    assert!(!truncated);
    assert_eq!(&link_bytes, b"Hello from APFS test image!\n");

    // Sparse file has zeroed first block and non-zero second block
    let (_, sz, sparse_bytes, _) = container.read_file_bounded(vol, "/sparse.bin", 8192).unwrap();
    assert_eq!(sz, 8192);
    assert!(sparse_bytes[..4096].iter().all(|&b| b == 0));
    assert!(sparse_bytes[4096..].starts_with(b"SPARSE_BLOCK_2"));

    // Export directory recursively
    let export_dir = dir.path().join("exported");
    let stats = container.export_path(vol, "/etc", &export_dir).unwrap();
    let (files, bytes) = (stats.files, stats.bytes);
    assert_eq!(stats.skipped_compressed_count, 0);
    assert_eq!(files, 1);
    assert!(bytes > 0);
    assert_eq!(
        fs::read(export_dir.join("motd")).unwrap(),
        b"Hello from APFS test image!\n"
    );
}

#[test]
fn rejects_corrupt_checksum_and_btree_cycle() {
    let dir = TempDir::new().unwrap();

    // 1. Corrupt Fletcher-64 checksum in NXSB
    let mut bad_ck = build_synthetic_apfs_image();
    bad_ck[100] ^= 0xFF;
    let bad_path = dir.path().join("bad_cksum.img");
    fs::write(&bad_path, &bad_ck).unwrap();
    let src = ReadOnlyBlockSource::open(&bad_path).unwrap();
    let err = ApfsContainer::open(&src).err().expect("must fail checksum");
    assert!(matches!(err, ScannerError::ChecksumMismatch { .. }));

    // 2. Self-referential B-tree cycle (root node points back to oid 200)
    let mut cycle_img = build_synthetic_apfs_image();
    let cyclic_root = pack_btree(
        200,
        1,
        true,
        false,
        false,
        1,
        &[(j_key(2, APFS_TYPE_INODE), 200u64.to_le_bytes().to_vec())],
        0,
        0,
        OBJECT_TYPE_FS,
    );
    cycle_img[10 * BSIZE..11 * BSIZE].copy_from_slice(&cyclic_root);
    let cyc_path = dir.path().join("cycle.img");
    fs::write(&cyc_path, &cycle_img).unwrap();
    let cyc_src = ReadOnlyBlockSource::open(&cyc_path).unwrap();
    let container = ApfsContainer::open(&cyc_src).unwrap();
    let vol = container.select_volume(None).unwrap();
    let err = container.list_dir(vol, "/").unwrap_err();
    assert!(matches!(err, ScannerError::CycleDetected { .. }));
}

#[test]
fn parses_shngroot_and_packs_log_window_tar_gz() {
    let dir = TempDir::new().unwrap();
    let apfs = build_synthetic_apfs_image();

    // Build SHLOG001 window (8 blocks)
    let mut log_win = vec![0u8; 8 * BSIZE];
    log_win[0..8].copy_from_slice(b"SHLOG001");
    log_win[8..12].copy_from_slice(&4u32.to_le_bytes()); // version
    log_win[12..16].copy_from_slice(&148u32.to_le_bytes());
    log_win[16..24].copy_from_slice(&0x1234_ABCDu64.to_le_bytes());
    log_win[32..36].copy_from_slice(&8u32.to_le_bytes());
    log_win[36..40].copy_from_slice(&1u32.to_le_bytes()); // msg_first
    log_win[40..44].copy_from_slice(&1u32.to_le_bytes()); // msg_blocks
    let msg = b"[0.1s] test kernel log\n";
    log_win[44..48].copy_from_slice(&(msg.len() as u32).to_le_bytes());
    log_win[48..52].copy_from_slice(&2u32.to_le_bytes()); // slot_first
    log_win[52..56].copy_from_slice(&1u32.to_le_bytes()); // slot_blocks
    log_win[56..60].copy_from_slice(&1u32.to_le_bytes()); // slot_count
    log_win[60..64].copy_from_slice(&1u32.to_le_bytes()); // slots_written
    log_win[88..97].copy_from_slice(b"unit-test");
    log_win[BSIZE..BSIZE + msg.len()].copy_from_slice(msg);
    log_win[2 * BSIZE..2 * BSIZE + 7].copy_from_slice(b"slot-0\n");

    // Wrap in SHNGROOT
    let os_off = 0x100000usize;
    let total_img = os_off + apfs.len();
    let mut full = vec![0u8; total_img + log_win.len()];
    full[0..8].copy_from_slice(b"SHNGROOT");
    full[8..12].copy_from_slice(&1u32.to_le_bytes());
    full[12..16].copy_from_slice(&1u32.to_le_bytes());
    full[16..24].copy_from_slice(&(total_img as u64).to_le_bytes());
    full[24..27].copy_from_slice(b"OS\0");
    full[24 + 32..24 + 40].copy_from_slice(&(os_off as u64).to_le_bytes());
    full[24 + 40..24 + 48].copy_from_slice(&(apfs.len() as u64).to_le_bytes());
    full[24 + 48..24 + 52].copy_from_slice(&512u32.to_le_bytes());
    full[24 + 52..24 + 56].copy_from_slice(&1u32.to_le_bytes());
    let os_sha = Sha256::digest(&apfs);
    full[24 + 56..24 + 88].copy_from_slice(&os_sha);
    let hdr_sha = Sha256::digest(&full[0..4064]);
    full[4064..4096].copy_from_slice(&hdr_sha);
    full[os_off..os_off + apfs.len()].copy_from_slice(&apfs);
    full[total_img..].copy_from_slice(&log_win);

    let full_path = dir.path().join("shngroot_with_log.img");
    fs::write(&full_path, &full).unwrap();

    let src = ReadOnlyBlockSource::open(&full_path).unwrap();
    let layout = detect_layout(&src).unwrap();
    let win = match layout {
        PartitionLayout::ShngRoot(m) => {
            assert_eq!(m.windows.len(), 1);
            assert_eq!(m.windows[0].name, "OS");
            m.windows[0].clone()
        }
        _ => panic!("expected SHNGROOT"),
    };

    let ws = WindowSource::new(&src, win.offset, win.size).unwrap();
    let container = ApfsContainer::open(&ws).unwrap();
    let vol = container.select_volume(None).unwrap();
    assert_eq!(container.list_dir(vol, "/").unwrap().len(), 4);

    let log_sum = inspect_log_window(&src).unwrap();
    assert!(log_sum.magic_present);
    assert_eq!(log_sum.tag.as_deref(), Some("unit-test"));

    let tgz = dir.path().join("packed.tar.gz");
    let (_, _, files) = pack_logs_tar_gz(&src, &tgz).unwrap();
    assert!(files.iter().any(|f| f.ends_with("/msgbuf.txt")));

    let gz = GzDecoder::new(File::open(&tgz).unwrap());
    let mut tar = Archive::new(gz);
    let mut found_msg = false;
    for entry in tar.entries().unwrap() {
        let mut e = entry.unwrap();
        if e.path().unwrap().to_string_lossy().ends_with("msgbuf.txt") {
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap();
            assert_eq!(s, "[0.1s] test kernel log\n");
            found_msg = true;
        }
    }
    assert!(found_msg);
}

#[test]
fn discovers_partition_by_name_and_blocks_dev_writes() {
    let dir = TempDir::new().unwrap();
    let by_name = dir.path().join("by-name");
    fs::create_dir_all(&by_name).unwrap();
    let real_node = dir.path().join("fake_block");
    fs::write(&real_node, b"data").unwrap();
    symlink(&real_node, by_name.join("unixnu")).unwrap();

    let found = discover_partition_in(dir.path(), "unixnu").unwrap();
    assert_eq!(found.by_name_path, by_name.join("unixnu"));
    assert_eq!(
        found.resolved_path,
        fs::canonicalize(&real_node).unwrap()
    );

    assert!(validate_export_dest(Path::new("/dev/block/sda34")).is_err());
    assert!(validate_export_dest(Path::new("/tmp/safe_export.bin")).is_ok());
}

#[test]
fn reads_sealed_volume_with_headerless_hashed_nodes_and_fext_tree() {
    let dir = TempDir::new().unwrap();
    let img = build_apfs_image(true);
    let img_path = dir.path().join("sealed.img");
    fs::write(&img_path, &img).unwrap();

    let src = ReadOnlyBlockSource::open(&img_path).unwrap();
    let container = ApfsContainer::open(&src).unwrap();
    let vol = container.select_volume(None).unwrap();
    assert!(vol.sb.is_sealed());
    assert!(matches!(vol.seal, Some(Ok(_))));
    assert_eq!(vol.fext_tree_paddr, Some(11));

    let names: Vec<String> = container
        .list_dir(vol, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["etc", "hello.txt", "link.txt", "sparse.bin"]);

    // File data comes from the fext tree (no FILE_EXTENT records in the FS tree).
    let (_, _, bytes, _) = container.read_file_bounded(vol, "/hello.txt", 4096).unwrap();
    assert_eq!(&bytes, b"Hello from APFS test image!\n");
    let (_, _, sparse, _) = container.read_file_bounded(vol, "/sparse.bin", 8192).unwrap();
    assert!(sparse[..4096].iter().all(|&b| b == 0));
    assert!(sparse[4096..].starts_with(b"SPARSE_BLOCK_2"));

    // One flipped byte in a header-less leaf must fail its parent hash, not be skipped.
    let mut bad = img.clone();
    bad[9 * BSIZE + 200] ^= 0xFF;
    let bad_path = dir.path().join("sealed_bad_leaf.img");
    fs::write(&bad_path, &bad).unwrap();
    let src = ReadOnlyBlockSource::open(&bad_path).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = (|| -> Result<(), ScannerError> {
        for p in ["/", "/etc", "/hello.txt", "/sparse.bin"] {
            c.stat_path(v, p)?;
        }
        Ok(())
    })()
    .unwrap_err();
    assert!(matches!(err, ScannerError::HashMismatch { .. }), "{err}");

    // Root node tampered: integrity-meta root hash no longer matches.
    let mut bad = img.clone();
    bad[10 * BSIZE + 100] ^= 0xFF;
    fs::write(&bad_path, &bad).unwrap();
    let src = ReadOnlyBlockSource::open(&bad_path).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = c.list_dir(v, "/").unwrap_err();
    assert!(err.to_string().contains("paddr=10 depth=0"), "{err}");
    assert!(matches!(err, ScannerError::HashMismatch { .. }), "{err}");
}

#[test]
fn unsealed_volume_still_rejects_zero_checksum_node() {
    // Header-less nodes are only legal in sealed volumes; elsewhere Fletcher-64 still applies.
    let mut img = build_apfs_image(false);
    make_headerless(&mut img[8 * BSIZE..9 * BSIZE]);
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("unsealed_headerless.img");
    fs::write(&p, &img).unwrap();
    let src = ReadOnlyBlockSource::open(&p).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = (|| -> Result<(), ScannerError> {
        for path in ["/", "/etc", "/hello.txt", "/sparse.bin", "/link.txt"] {
            c.stat_path(v, path)?;
        }
        Ok(())
    })()
    .unwrap_err();
    assert!(matches!(err, ScannerError::ChecksumMismatch { actual: 0, .. }), "{err}");
}

#[test]
fn serve_answers_ndjson_and_reuses_cache() {
    use unixnu_scanner::session::Session;
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("sealed.img");
    fs::write(&p, build_apfs_image(true)).unwrap();
    let mut session = Session::new(ReadOnlyBlockSource::open(&p).unwrap(), None, 64);

    let big = format!("{{\"cmd\":\"ls\",\"path\":\"{}\"}}\n", "a".repeat(70_000));
    let input = format!(
        "{}\n{}\n\n{}\n{}\nnot json\n{}\n{}{}\n",
        r#"{"id":1,"cmd":"ping"}"#,
        r#"{"id":2,"cmd":"ls","path":"/"}"#,
        r#"{"id":3,"cmd":"ls","path":"/"}"#,
        r#"{"id":4,"cmd":"cat","path":"/hello.txt"}"#,
        r#"{"id":5,"cmd":"rm","path":"/"}"#,
        big,
        r#"{"id":6,"cmd":"stats"}"#,
    );
    let mut out = Vec::new();
    session.serve(input.as_bytes(), &mut out).unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8, "{lines:#?}"); // blank line skipped, everything else answered
    assert_eq!(lines[0]["ok"], true);
    assert_eq!(lines[1]["entries"].as_array().unwrap().len(), 4);
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[3]["data"], "Hello from APFS test image!\n");
    assert!(lines[4]["error"].as_str().unwrap().contains("bad request"));
    assert!(lines[5]["error"].as_str().unwrap().contains("unknown serve command"));
    assert!(lines[6]["error"].as_str().unwrap().contains("longer than"));
    let stats = &lines[7]["caches"][0]["stats"];
    assert!(stats["hits"].as_u64().unwrap() > 0, "{stats}");
    assert!(stats["entries"].as_u64().unwrap() <= 64);
}

#[test]
fn truncated_window_reports_incomplete() {
    use unixnu_scanner::session::Session;
    // SHNGROOT window that claims only half of the APFS container it holds.
    let apfs = build_synthetic_apfs_image();
    let half = apfs.len() / 2;
    let os_off = 0x100000usize;
    let mut full = vec![0u8; os_off + apfs.len()];
    full[0..8].copy_from_slice(b"SHNGROOT");
    full[8..12].copy_from_slice(&1u32.to_le_bytes());
    full[12..16].copy_from_slice(&1u32.to_le_bytes());
    full[16..24].copy_from_slice(&((os_off + half) as u64).to_le_bytes());
    full[24..33].copy_from_slice(b"SystemOS\0");
    full[24 + 32..24 + 40].copy_from_slice(&(os_off as u64).to_le_bytes());
    full[24 + 40..24 + 48].copy_from_slice(&(half as u64).to_le_bytes());
    full[24 + 48..24 + 52].copy_from_slice(&512u32.to_le_bytes());
    full[24 + 52..24 + 56].copy_from_slice(&1u32.to_le_bytes());
    let hdr_sha = Sha256::digest(&full[0..4064]);
    full[4064..4096].copy_from_slice(&hdr_sha);
    full[os_off..].copy_from_slice(&apfs);
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("short_window.img");
    fs::write(&p, &full).unwrap();

    let mut s = Session::new(ReadOnlyBlockSource::open(&p).unwrap(), None, 16);
    let err = s.ls(Some("SystemOS"), None, "/").unwrap_err().to_string();
    assert!(err.contains("SystemOS window incomplete"), "{err}");
    let scan = s.scan(Some("SystemOS"));
    assert!(scan.container_error.unwrap().contains("SystemOS window incomplete"));
}

#[test]
fn rejects_child_whose_level_does_not_fit_parent() {
    // Root claims level 2 but its children are leaves (level 0): wrong pointer resolution
    // or a corrupt tree must be reported, not silently walked.
    let mut img = build_apfs_image(false);
    let root = &mut img[10 * BSIZE..11 * BSIZE];
    root[34..36].copy_from_slice(&2u16.to_le_bytes());
    sign_block(root);
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("bad_level.img");
    fs::write(&p, &img).unwrap();
    let src = ReadOnlyBlockSource::open(&p).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = c.list_dir(v, "/").unwrap_err().to_string();
    assert!(err.contains("has level 0, expected 1"), "{err}");
}

fn probe_image(img: &[u8]) -> unixnu_scanner::apfs::probe::SealProbe {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("probe.img");
    fs::write(&p, img).unwrap();
    let src = ReadOnlyBlockSource::open(&p).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    unixnu_scanner::apfs::probe::seal_probe(&c, v).unwrap()
}

#[test]
fn seal_probe_finds_root_relative_route_and_reports_no_route_on_tamper() {
    let img = build_apfs_image(true);
    let r = probe_image(&img);
    let im = r.integrity.as_ref().unwrap();
    assert_eq!((im.hash_type, im.broken_xid), (1, 0));
    assert!(r.snapshots.is_empty());
    let live = &r.trees[0];
    assert_eq!(live.root_matches, vec!["live-seal"]);
    assert_eq!(live.children.len(), 2);
    const REL: &str = "omap@latest(1)+root(1216)";
    assert_eq!(live.route_matches[REL], 2);
    assert_eq!(live.route_matches["paddr"], 0);
    assert_eq!(live.route_matches["paddr+root(1216)"], 0);
    // Absolute OMAP lookup of the raw value reaches the other leaf (the device failure).
    assert_eq!(live.route_matches["omap@latest(1)"], 0);
    assert_eq!(live.children[1].routes[1].paddr, Some(8));
    assert_eq!(live.children[1].routes[3].paddr, Some(9));
    assert!(
        r.verdict.iter().any(|v| v == &format!("MATCH: live children all verify via route {REL}")),
        "{:?}",
        r.verdict
    );

    let mut bad = img.clone();
    bad[9 * BSIZE + 200] ^= 0xFF;
    let r = probe_image(&bad);
    assert_eq!(r.trees[0].route_matches[REL], 1);
    assert_eq!(r.verdict.last().unwrap(), "NO ROUTE MATCHED");

    let dir = TempDir::new().unwrap();
    let p = dir.path().join("unsealed.img");
    fs::write(&p, build_apfs_image(false)).unwrap();
    let src = ReadOnlyBlockSource::open(&p).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = unixnu_scanner::apfs::probe::seal_probe(&c, v).unwrap_err();
    assert!(matches!(err, ScannerError::Unsupported(_)), "{err}");
}

#[test]
fn seal_probe_finds_seal_on_snapshot_tree_not_live_tree() {
    // Container advanced to xid 2: the live root oid 1216 now maps to a changed copy
    // (block 13) that no longer matches the seal; snapshot "os-snap" (xid 1, superblock
    // copy at block 14) still reaches the sealed root at block 10.
    let mut img = build_apfs_image(true);
    let blk = |_: &Vec<u8>, n: usize| -> std::ops::Range<usize> { n * BSIZE..(n + 1) * BSIZE };

    let nx = blk(&img, 0);
    img[nx.start + 16..nx.start + 24].copy_from_slice(&2u64.to_le_bytes());
    sign_block(&mut img[nx]);

    let mut live_root = img[blk(&img, 10)].to_vec();
    let info = BSIZE - 40;
    live_root[info + 16..info + 20].copy_from_slice(&99u32.to_le_bytes()); // bt_longest_key
    let r13 = blk(&img, 13);
    img[r13].copy_from_slice(&live_root);

    let mut snap_sb = img[blk(&img, 3)].to_vec();
    sign_block(&mut snap_sb);
    let r14 = blk(&img, 14);
    img[r14].copy_from_slice(&snap_sb);

    let mut sv = vec![0u8; 50 + 8];
    sv[8..16].copy_from_slice(&14u64.to_le_bytes()); // sblock_oid
    sv[48..50].copy_from_slice(&8u16.to_le_bytes());
    sv[50..58].copy_from_slice(b"os-snap\0");
    let snap_tree = pack_btree(15, 1, true, true, false, 0, &[(j_key(1, 1), sv)], 0, 0, 0x10);
    let r15 = blk(&img, 15);
    img[r15].copy_from_slice(&snap_tree);

    let apsb = blk(&img, 3);
    img[apsb.start + 124..apsb.start + 128].copy_from_slice(&(OBJECT_TYPE_BTREE | OBJ_PHYSICAL).to_le_bytes());
    img[apsb.start + 152..apsb.start + 160].copy_from_slice(&15u64.to_le_bytes());
    sign_block(&mut img[apsb]);

    let entry = |oid: u64, xid: u64, paddr: u64| {
        let mut k = vec![0u8; 16];
        k[0..8].copy_from_slice(&oid.to_le_bytes());
        k[8..16].copy_from_slice(&xid.to_le_bytes());
        let mut v = vec![0u8; 16];
        v[4..8].copy_from_slice(&(BSIZE as u32).to_le_bytes());
        v[8..16].copy_from_slice(&paddr.to_le_bytes());
        (k, v)
    };
    let omap_entries = vec![
        entry(63, 1, 8),
        entry(300, 1, 12),
        entry(1216, 1, 10),
        entry(1216, 2, 13),
        entry(1279, 1, 9),
        entry(3720, 1, 9),
        entry(4936, 1, 8),
    ];
    let omap_tree = pack_btree(5, 2, true, true, true, 0, &omap_entries, 16, 16, OBJECT_TYPE_OMAP);
    let r5 = blk(&img, 5);
    img[r5].copy_from_slice(&omap_tree);

    let r = probe_image(&img);
    assert_eq!(r.container_xid, 2);
    assert_eq!(r.snapshots.len(), 1);
    let s = &r.snapshots[0];
    assert_eq!((s.name.as_str(), s.xid, s.sblock_oid), ("os-snap", 1, 14));
    assert!(s.sb.as_ref().unwrap().integrity.is_some());

    let live = &r.trees[0];
    assert_eq!(live.root_paddr, Some(13));
    assert!(live.root_matches.is_empty());
    let snap = &r.trees[1];
    assert_eq!(snap.root_paddr, Some(10));
    assert_eq!(snap.root_matches, vec!["live-seal", "snapshot-seal"]);
    assert_eq!(snap.route_matches["omap@snap(1)+root(1216)"], 2);
    assert_eq!(snap.route_matches["paddr"], 0);
    assert!(
        r.verdict.iter().any(|v| v
            == "MATCH: snapshot os-snap (xid 1) children all verify via route omap@snap(1)+root(1216)"),
        "{:?}",
        r.verdict
    );
}

#[test]
fn hashed_index_child_oids_are_relative_to_root_oid() {
    use unixnu_scanner::apfs::fs::fs_child_oid;
    // Real SystemOS root (oid 1216, btn_flags 0x19): its first child value 3720 names oid
    // 4936 (paddr 782456, hash ef51e114...). The old absolute lookup of oid 3720 read an
    // unrelated leaf (paddr 781229) and failed the hash at depth 1.
    assert_eq!(fs_child_oid(0x19, 3720, 1216).unwrap(), 4936);
    assert_eq!(fs_child_oid(0x18, 63, 1216).unwrap(), 1279);
    // Plain (unhashed) index nodes store the child oid itself.
    assert_eq!(fs_child_oid(0x01, 3720, 1216).unwrap(), 3720);
    assert!(fs_child_oid(0x18, u64::MAX, 1216).is_err());
}

#[test]
fn refuses_compressed_file_instead_of_zeros() {
    // decmpfs files keep their data outside data-stream extents; serving the inode size as
    // zeros would be wrong data. Mark hello.txt (inode 11) UF_COMPRESSED.
    let mut img = build_apfs_image(false);
    set_bsd_flags(&mut img, 11, 0x20);
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("compressed.img");
    fs::write(&p, &img).unwrap();
    let src = ReadOnlyBlockSource::open(&p).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    let err = c.read_file_bounded(v, "/hello.txt", 4096).unwrap_err();
    assert!(matches!(err, ScannerError::Unsupported(_)), "{err}");
    assert!(err.to_string().contains("compressed"), "{err}");
    // A single compressed file is refused, and no empty file is left behind.
    let out = dir.path().join("out.txt");
    assert!(matches!(c.export_path(v, "/hello.txt", &out), Err(ScannerError::Unsupported(_))));
    assert!(!out.exists());
    // A folder export skips it, keeps going, and reports it.
    let tree = dir.path().join("tree");
    let stats = c.export_path(v, "/", &tree).unwrap();
    assert_eq!(stats.skipped_compressed_count, 1);
    assert_eq!(stats.skipped_compressed, vec!["/hello.txt".to_string()]);
    assert!(!tree.join("hello.txt").exists());
    assert_eq!(fs::read(tree.join("etc/motd")).unwrap(), b"Hello from APFS test image!\n");
    assert!(tree.join("sparse.bin").exists());
    assert_eq!(stats.files, 2); // etc/motd, sparse.bin (link.txt is a symlink)
    // stat still works, and uncompressed files still read.
    assert_eq!(c.stat_path(v, "/hello.txt").unwrap().bsd_flags, 0x20);
    assert!(c.read_file_bounded(v, "/etc/motd", 4096).is_ok());
}

/// Set an inode's bsd_flags (j_inode_val offset 68) in the unsealed image's FS leaves and
/// re-sign them.
fn set_bsd_flags(img: &mut [u8], ino: u64, flags: u32) {
    for blk in [8usize, 9] {
        let node = &mut img[blk * BSIZE..(blk + 1) * BSIZE];
        let nkeys = u32::from_le_bytes(node[36..40].try_into().unwrap()) as usize;
        let toc_off = u16::from_le_bytes(node[40..42].try_into().unwrap()) as usize;
        let toc_len = u16::from_le_bytes(node[42..44].try_into().unwrap()) as usize;
        let key_start = 56 + toc_off + toc_len;
        let val_end = BSIZE; // leaves carry no btree_info
        for i in 0..nkeys {
            let t = 56 + toc_off + i * 8;
            let k_off = u16::from_le_bytes(node[t..t + 2].try_into().unwrap()) as usize;
            let v_off = u16::from_le_bytes(node[t + 4..t + 6].try_into().unwrap()) as usize;
            let key = u64::from_le_bytes(node[key_start + k_off..key_start + k_off + 8].try_into().unwrap());
            if key == (ino | ((APFS_TYPE_INODE as u64) << 60)) {
                let v = val_end - v_off;
                node[v + 68..v + 72].copy_from_slice(&flags.to_le_bytes());
            }
        }
        sign_block(node);
    }
}

/// Opt-in check against the real SystemOS Cryptex image (044-76034-038.dmg, sha256
/// b4908cde...; the SystemOS window is byte-identical). Not in the repo: set
/// UNIXNU_SYSTEMOS_IMG to its path and run with `--ignored`.
#[test]
#[ignore]
fn real_systemos_image_lists_root_through_verified_children() {
    let Ok(path) = std::env::var("UNIXNU_SYSTEMOS_IMG") else {
        eprintln!("UNIXNU_SYSTEMOS_IMG not set; skipping");
        return;
    };
    let src = ReadOnlyBlockSource::open(Path::new(&path)).unwrap();
    let c = ApfsContainer::open(&src).unwrap();
    let v = c.select_volume(None).unwrap();
    assert!(matches!(v.seal, Some(Ok(_))));
    assert_eq!(v.sb.root_tree_oid, 1216);
    let names: Vec<String> = c.list_dir(v, "/").unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["System", "usr"]);
    // A deep path walks every level of the 4-level tree, each node hash-verified.
    let st = c.stat_path(v, "/System/Library/CoreServices/SystemVersion.plist").unwrap();
    assert_eq!(st.size, 574);
}

#[test]
fn lists_and_finds_partitions_in_samsung_platform_layout() {
    use unixnu_scanner::device::{list_partitions, validate_partition_name};
    // Exynos S9+-style: /dev/block/platform/11120000.ufs/by-name/<name> -> ../../../sdaN
    let dir = TempDir::new().unwrap();
    let dev = dir.path().join("dev_block");
    let by_name = dev.join("platform/11120000.ufs/by-name");
    fs::create_dir_all(&by_name).unwrap();
    let sys = dir.path().join("sys_class_block");
    let img = build_synthetic_apfs_image();
    for (node, data, sectors) in [("sda20", img.clone(), img.len() / 512), ("sda3", vec![0u8; 8192], 16)] {
        fs::write(dev.join(node), &data).unwrap();
        fs::create_dir_all(sys.join(node)).unwrap();
        fs::write(sys.join(node).join("size"), format!("{sectors}\n")).unwrap();
    }
    symlink(dev.join("sda20"), by_name.join("apfsroot")).unwrap();
    symlink(dev.join("sda3"), by_name.join("EFS")).unwrap();
    symlink(dev.join("sda3"), by_name.join("efs_alias")).unwrap(); // same node: listed once
    symlink(dev.join("missing"), by_name.join("bad name")).unwrap(); // invalid name: skipped

    let parts = list_partitions(&dev, &sys);
    let names: Vec<&str> = parts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["EFS", "apfsroot"]);
    assert_eq!(parts[1].layout.as_deref(), Some("apfs"));
    assert_eq!(parts[1].size_bytes, Some(img.len() as u64));
    assert_eq!((parts[0].layout.as_deref(), parts[0].size_bytes), (None, Some(8192)));

    let found = discover_partition_in(&dev, "apfsroot").unwrap();
    assert_eq!(found.by_name_path, by_name.join("apfsroot"));
    assert!(discover_partition_in(&dev, "unixnu").is_err());
    for bad in ["", ".", "..", "../sda20", "a/b", "x y", &"a".repeat(65)] {
        assert!(validate_partition_name(bad).is_err(), "{bad:?}");
        assert!(discover_partition_in(&dev, bad).is_err(), "{bad:?}");
    }
    assert!(validate_partition_name("unixnu").is_ok());
}
