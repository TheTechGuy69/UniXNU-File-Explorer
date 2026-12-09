#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Author: TheTechGuy69
"""Generate a small, valid, Fletcher-64 checksummed APFS test image on the PC.

Optionally wraps the APFS container in a UniXNU SHNGROOT manifest (--with-shngroot)
and/or appends a SHLOG001 v4 diagnostic log window (--with-log-window).
"""
import argparse
import hashlib
import struct
import zlib
import uuid
from pathlib import Path

BLOCK_SIZE = 4096

NX_MAGIC = b"NXSB"
APFS_MAGIC = b"APSB"

OBJECT_TYPE_NX_SUPERBLOCK = 0x01
OBJECT_TYPE_BTREE = 0x02
OBJECT_TYPE_BTREE_NODE = 0x03
OBJECT_TYPE_OMAP = 0x0B
OBJECT_TYPE_FS = 0x0D

OBJ_VIRTUAL = 0x0000_0000
OBJ_PHYSICAL = 0x4000_0000
OBJ_EPHEMERAL = 0x8000_0000

BTNODE_ROOT = 0x0001
BTNODE_LEAF = 0x0002
BTNODE_FIXED_KV_SIZE = 0x0004

APFS_TYPE_INODE = 3
APFS_TYPE_XATTR = 4
APFS_TYPE_FILE_EXTENT = 8
APFS_TYPE_DIR_REC = 9

S_IFDIR = 0x4000
S_IFREG = 0x8000
S_IFLNK = 0xA000

DT_DIR = 4
DT_REG = 8
DT_LNK = 10

INO_EXT_TYPE_NAME = 4
INO_EXT_TYPE_DSTREAM = 8


def fletcher64_sign(block: bytearray) -> bytes:
    """Compute and write APFS Fletcher-64 checksum into bytes 0..8 of a block."""
    assert len(block) >= 32 and len(block) % 4 == 0
    sum1 = 0
    sum2 = 0
    mod = 0xFFFF_FFFF
    for off in range(8, len(block), 4):
        (word,) = struct.unpack_from("<I", block, off)
        sum1 = (sum1 + word) % mod
        sum2 = (sum2 + sum1) % mod
    c1 = mod - ((sum1 + sum2) % mod)
    c2 = mod - ((sum1 + c1) % mod)
    struct.pack_into("<Q", block, 0, (c2 << 32) | c1)
    return bytes(block)


def make_obj_hdr(oid: int, xid: int, o_type: int, o_subtype: int = 0) -> bytes:
    return struct.pack("<QQQII", 0, oid, xid, o_type, o_subtype)


def pack_btree_node(
    oid: int,
    xid: int,
    is_root: bool,
    is_leaf: bool,
    is_fixed: bool,
    level: int,
    entries: list[tuple[bytes, bytes]],
    fixed_k_size: int = 0,
    fixed_v_size: int = 0,
    total_keys: int = 0,
    total_nodes: int = 1,
    subtype: int = 0,
) -> bytes:
    blk = bytearray(BLOCK_SIZE)
    flags = 0
    if is_root:
        flags |= BTNODE_ROOT
    if is_leaf:
        flags |= BTNODE_LEAF
    if is_fixed:
        flags |= BTNODE_FIXED_KV_SIZE

    o_type = (OBJECT_TYPE_BTREE if is_root else OBJECT_TYPE_BTREE_NODE) | OBJ_PHYSICAL
    if not is_root and subtype == OBJECT_TYPE_FS:
        o_type = OBJECT_TYPE_BTREE_NODE | OBJ_VIRTUAL
    blk[0:32] = make_obj_hdr(oid, xid, o_type, subtype)

    val_area_end = BLOCK_SIZE - (40 if is_root else 0)
    toc_entry_size = 4 if is_fixed else 8
    toc_len = len(entries) * toc_entry_size
    key_area_start = 56 + toc_len

    k_cursor = 0
    v_cursor = 0
    toc_bytes = bytearray()

    for k, v in entries:
        k_off = k_cursor
        assert key_area_start + k_off + len(k) <= val_area_end
        blk[key_area_start + k_off : key_area_start + k_off + len(k)] = k
        k_cursor += len(k)

        v_cursor += len(v)
        v_off = v_cursor
        v_start = val_area_end - v_off
        assert v_start >= key_area_start + k_cursor
        blk[v_start : v_start + len(v)] = v

        if is_fixed:
            toc_bytes += struct.pack("<HH", k_off, v_off)
        else:
            toc_bytes += struct.pack("<HHHH", k_off, len(k), v_off, len(v))

    blk[56 : 56 + toc_len] = toc_bytes

    free_off = k_cursor
    free_len = (val_area_end - v_cursor) - (key_area_start + k_cursor)
    assert free_len >= 0

    struct.pack_into(
        "<HHIHHHH",
        blk,
        32,
        flags,
        level,
        len(entries),
        0,
        toc_len,
        free_off,
        free_len,
    )

    if is_root:
        longest_k = max((len(k) for k, _ in entries), default=fixed_k_size)
        longest_v = max((len(v) for _, v in entries), default=fixed_v_size)
        struct.pack_into(
            "<IIIIIIQQ",
            blk,
            val_area_end,
            0x0001 if is_fixed else 0,
            BLOCK_SIZE,
            fixed_k_size,
            fixed_v_size,
            longest_k,
            longest_v,
            total_keys or len(entries),
            total_nodes,
        )

    return fletcher64_sign(blk)


def j_key(obj_id: int, obj_type: int) -> bytes:
    return struct.pack("<Q", (obj_id & 0x0FFF_FFFF_FFFF_FFFF) | ((obj_type & 0xF) << 60))


def make_inode_record(
    inode_id: int,
    parent_id: int,
    mode: int,
    name: str,
    size: int = 0,
    private_id: int | None = None,
    nlink: int = 1,
    ts_ns: int = 1_733_700_000_000_000_000,
) -> tuple[bytes, bytes]:
    if private_id is None:
        private_id = inode_id
    key = j_key(inode_id, APFS_TYPE_INODE)
    fixed = struct.pack(
        "<QQQQQQQiIIIIIHHQ",
        parent_id,
        private_id,
        ts_ns,
        ts_ns,
        ts_ns,
        ts_ns,
        0,
        nlink,
        0,
        0,
        0,
        0,
        0,
        mode,
        0,
        size,
    )
    name_bytes = name.encode("utf-8") + b"\x00"
    exts = [(INO_EXT_TYPE_NAME, name_bytes)]
    if (mode & 0xF000) == S_IFREG:
        dstream = struct.pack("<QQQQQ", size, ((size + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE, 0, size, 0)
        exts.append((INO_EXT_TYPE_DSTREAM, dstream))

    meta = struct.pack("<HH", len(exts), 0)
    data_blob = bytearray()
    for etype, edata in exts:
        meta += struct.pack("<BBH", etype, 0, len(edata))
        data_blob += edata
        pad = (8 - (len(edata) % 8)) % 8
        data_blob += b"\x00" * pad

    val = fixed + meta + bytes(data_blob)
    return key, val


def make_drec_record(parent_id: int, name: str, file_id: int, d_type: int, ts_ns: int = 1_733_700_000_000_000_000) -> tuple[bytes, bytes]:
    name_z = name.encode("utf-8") + b"\x00"
    name_len_and_hash = (len(name_z) & 0x3FF) | (0x12345 << 10)
    key = j_key(parent_id, APFS_TYPE_DIR_REC) + struct.pack("<I", name_len_and_hash) + name_z
    val = struct.pack("<QQH", file_id, ts_ns, d_type)
    return key, val


def make_extent_record(dstream_id: int, logical_addr: int, length: int, phys_block: int) -> tuple[bytes, bytes]:
    key = j_key(dstream_id, APFS_TYPE_FILE_EXTENT) + struct.pack("<Q", logical_addr)
    val = struct.pack("<QQQ", length, phys_block, 0)
    return key, val


def make_xattr_record(inode_id: int, xname: str, xdata: bytes) -> tuple[bytes, bytes]:
    xname_z = xname.encode("utf-8") + b"\x00"
    key = j_key(inode_id, APFS_TYPE_XATTR) + struct.pack("<H", len(xname_z)) + xname_z
    val = struct.pack("<HH", 0x0002, len(xdata)) + xdata
    return key, val


def build_apfs_container(volume_name: str = "iPadOS_Root", multi_level: bool = True) -> bytes:
    """Build a small valid APFS container image."""
    # Block layout:
    # 0: NXSB
    # 1: Container OMAP phys
    # 2: Container OMAP B-tree root
    # 3: Volume APSB (oid=100)
    # 4: Volume OMAP phys
    # 5: Volume OMAP B-tree root
    # 6..: FS B-tree root/leaves + file data blocks
    xid = 1
    c_omap_paddr = 1
    c_omap_tree_paddr = 2
    vol_oid = 100
    vol_apsb_paddr = 3
    vol_omap_paddr = 4
    vol_omap_tree_paddr = 5

    next_paddr = 6
    data_blocks: dict[int, bytes] = {}

    def alloc_data(raw: bytes) -> int:
        nonlocal next_paddr
        p = next_paddr
        padded = raw.ljust(((len(raw) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE, b"\x00")
        nblks = max(1, len(padded) // BLOCK_SIZE)
        for i in range(nblks):
            data_blocks[p + i] = padded[i * BLOCK_SIZE : (i + 1) * BLOCK_SIZE]
        next_paddr += nblks
        return p

    fstab_data = b"/dev/disk0s1s1 / apfs ro 0 1\n"
    hosts_data = b"127.0.0.1 localhost\n::1 localhost\n"
    boot_log_data = b"[UniXNU] booted amethyst test root\n[APFS] read-only test volume OK\n"
    plist_data = b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProductVersion</key><string>17.7</string></dict></plist>\n'
    sparse_chunk1 = b"UNIXNU_SPARSE_OK\n".ljust(BLOCK_SIZE, b"\x00")
    sparse_chunk3 = b"TAIL_OK\n".ljust(BLOCK_SIZE, b"\x00")

    b_fstab = alloc_data(fstab_data)
    b_hosts = alloc_data(hosts_data)
    b_boot = alloc_data(boot_log_data)
    b_plist = alloc_data(plist_data)
    b_sp1 = alloc_data(sparse_chunk1)
    b_sp3 = alloc_data(sparse_chunk3)

    # Inodes:
    # 2 = /
    # 10 = /etc
    # 11 = /etc/fstab
    # 12 = /etc/hosts
    # 13 = /var
    # 14 = /var/log
    # 15 = /var/log/boot.txt
    # 16 = /System
    # 17 = /System/version.plist
    # 18 = /sparse.bin
    # 19 = /latest.log (symlink -> var/log/boot.txt)
    fs_records: list[tuple[tuple[int, int], bytes, bytes]] = []

    def add_rec(oid: int, rtype: int, kv: tuple[bytes, bytes]):
        fs_records.append(((oid, rtype), kv[0], kv[1]))

    add_rec(2, APFS_TYPE_INODE, make_inode_record(2, 1, S_IFDIR | 0o755, "root", nlink=5))
    add_rec(2, APFS_TYPE_DIR_REC, make_drec_record(2, "etc", 10, DT_DIR))
    add_rec(2, APFS_TYPE_DIR_REC, make_drec_record(2, "var", 13, DT_DIR))
    add_rec(2, APFS_TYPE_DIR_REC, make_drec_record(2, "System", 16, DT_DIR))
    add_rec(2, APFS_TYPE_DIR_REC, make_drec_record(2, "sparse.bin", 18, DT_REG))
    add_rec(2, APFS_TYPE_DIR_REC, make_drec_record(2, "latest.log", 19, DT_LNK))

    add_rec(10, APFS_TYPE_INODE, make_inode_record(10, 2, S_IFDIR | 0o755, "etc", nlink=2))
    add_rec(10, APFS_TYPE_DIR_REC, make_drec_record(10, "fstab", 11, DT_REG))
    add_rec(10, APFS_TYPE_DIR_REC, make_drec_record(10, "hosts", 12, DT_REG))

    add_rec(11, APFS_TYPE_INODE, make_inode_record(11, 10, S_IFREG | 0o644, "fstab", len(fstab_data)))
    add_rec(11, APFS_TYPE_FILE_EXTENT, make_extent_record(11, 0, BLOCK_SIZE, b_fstab))

    add_rec(12, APFS_TYPE_INODE, make_inode_record(12, 10, S_IFREG | 0o644, "hosts", len(hosts_data)))
    add_rec(12, APFS_TYPE_FILE_EXTENT, make_extent_record(12, 0, BLOCK_SIZE, b_hosts))

    add_rec(13, APFS_TYPE_INODE, make_inode_record(13, 2, S_IFDIR | 0o755, "var", nlink=1))
    add_rec(13, APFS_TYPE_DIR_REC, make_drec_record(13, "log", 14, DT_DIR))

    add_rec(14, APFS_TYPE_INODE, make_inode_record(14, 13, S_IFDIR | 0o755, "log", nlink=1))
    add_rec(14, APFS_TYPE_DIR_REC, make_drec_record(14, "boot.txt", 15, DT_REG))

    add_rec(15, APFS_TYPE_INODE, make_inode_record(15, 14, S_IFREG | 0o644, "boot.txt", len(boot_log_data)))
    add_rec(15, APFS_TYPE_FILE_EXTENT, make_extent_record(15, 0, BLOCK_SIZE, b_boot))

    add_rec(16, APFS_TYPE_INODE, make_inode_record(16, 2, S_IFDIR | 0o755, "System", nlink=1))
    add_rec(16, APFS_TYPE_DIR_REC, make_drec_record(16, "version.plist", 17, DT_REG))

    add_rec(17, APFS_TYPE_INODE, make_inode_record(17, 16, S_IFREG | 0o644, "version.plist", len(plist_data)))
    add_rec(17, APFS_TYPE_FILE_EXTENT, make_extent_record(17, 0, BLOCK_SIZE, b_plist))

    add_rec(18, APFS_TYPE_INODE, make_inode_record(18, 2, S_IFREG | 0o644, "sparse.bin", 16384))
    add_rec(18, APFS_TYPE_FILE_EXTENT, make_extent_record(18, 0, BLOCK_SIZE, 0))
    add_rec(18, APFS_TYPE_FILE_EXTENT, make_extent_record(18, BLOCK_SIZE, BLOCK_SIZE, b_sp1))
    add_rec(18, APFS_TYPE_FILE_EXTENT, make_extent_record(18, 2 * BLOCK_SIZE, BLOCK_SIZE, 0))
    add_rec(18, APFS_TYPE_FILE_EXTENT, make_extent_record(18, 3 * BLOCK_SIZE, BLOCK_SIZE, b_sp3))

    add_rec(19, APFS_TYPE_INODE, make_inode_record(19, 2, S_IFLNK | 0o777, "latest.log", 16))
    add_rec(19, APFS_TYPE_XATTR, make_xattr_record(19, "com.apple.fs.symlink", b"var/log/boot.txt\x00"))

    # Sort strictly by (oid, rtype, key_bytes)
    fs_records.sort(key=lambda item: (item[0][0], item[0][1], item[1]))
    kv_list = [(k, v) for _, k, v in fs_records]

    vol_omap_entries: list[tuple[bytes, bytes]] = []
    if multi_level and len(kv_list) >= 6:
        mid = len(kv_list) // 2
        leaf0_oid, leaf1_oid = 201, 202
        root_oid = 200
        leaf0_p = next_paddr
        leaf1_p = next_paddr + 1
        root_p = next_paddr + 2
        next_paddr += 3

        data_blocks[leaf0_p] = pack_btree_node(
            leaf0_oid, xid, False, True, False, 0, kv_list[:mid], subtype=OBJECT_TYPE_FS
        )
        data_blocks[leaf1_p] = pack_btree_node(
            leaf1_oid, xid, False, True, False, 0, kv_list[mid:], subtype=OBJECT_TYPE_FS
        )
        internal_entries = [
            (kv_list[0][0], struct.pack("<Q", leaf0_oid)),
            (kv_list[mid][0], struct.pack("<Q", leaf1_oid)),
        ]
        data_blocks[root_p] = pack_btree_node(
            root_oid,
            xid,
            True,
            False,
            False,
            1,
            internal_entries,
            total_keys=len(kv_list),
            total_nodes=3,
            subtype=OBJECT_TYPE_FS,
        )
        fs_root_oid = root_oid
        vol_omap_entries.append((struct.pack("<QQ", root_oid, xid), struct.pack("<IIQ", 0, BLOCK_SIZE, root_p)))
        vol_omap_entries.append((struct.pack("<QQ", leaf0_oid, xid), struct.pack("<IIQ", 0, BLOCK_SIZE, leaf0_p)))
        vol_omap_entries.append((struct.pack("<QQ", leaf1_oid, xid), struct.pack("<IIQ", 0, BLOCK_SIZE, leaf1_p)))
    else:
        root_oid = 200
        root_p = next_paddr
        next_paddr += 1
        data_blocks[root_p] = pack_btree_node(
            root_oid, xid, True, True, False, 0, kv_list, subtype=OBJECT_TYPE_FS
        )
        fs_root_oid = root_oid
        vol_omap_entries.append((struct.pack("<QQ", root_oid, xid), struct.pack("<IIQ", 0, BLOCK_SIZE, root_p)))

    vol_omap_entries.sort(key=lambda e: e[0])
    total_blocks = max(next_paddr, 32)

    # Build NXSB
    nxsb = bytearray(BLOCK_SIZE)
    nxsb[0:32] = make_obj_hdr(1, xid, OBJECT_TYPE_NX_SUPERBLOCK | OBJ_EPHEMERAL)
    struct.pack_into("<IIQ", nxsb, 32, 0x4253_584E, BLOCK_SIZE, total_blocks)
    nxsb[72:88] = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes
    struct.pack_into("<QQ", nxsb, 88, 1000, xid + 1)
    struct.pack_into("<Q", nxsb, 160, c_omap_paddr)
    struct.pack_into("<I", nxsb, 180, 100)
    struct.pack_into("<Q", nxsb, 184, vol_oid)
    fletcher64_sign(nxsb)

    # Container OMAP + tree
    c_omap = bytearray(BLOCK_SIZE)
    c_omap[0:32] = make_obj_hdr(c_omap_paddr, xid, OBJECT_TYPE_OMAP | OBJ_PHYSICAL)
    struct.pack_into("<IIIIQ", c_omap, 32, 0, 0, OBJECT_TYPE_BTREE | OBJ_PHYSICAL, 0, c_omap_tree_paddr)
    fletcher64_sign(c_omap)

    c_omap_tree = pack_btree_node(
        c_omap_tree_paddr,
        xid,
        True,
        True,
        True,
        0,
        [(struct.pack("<QQ", vol_oid, xid), struct.pack("<IIQ", 0, BLOCK_SIZE, vol_apsb_paddr))],
        fixed_k_size=16,
        fixed_v_size=16,
        subtype=OBJECT_TYPE_OMAP,
    )

    # APSB
    apsb = bytearray(BLOCK_SIZE)
    apsb[0:32] = make_obj_hdr(vol_oid, xid, OBJECT_TYPE_FS | OBJ_VIRTUAL)
    struct.pack_into("<II", apsb, 32, 0x4253_5041, 0)
    struct.pack_into("<QQQ", apsb, 40, 0x18, 0, 0)  # case-insensitive + normalization-insensitive
    struct.pack_into("<I", apsb, 116, OBJECT_TYPE_BTREE | OBJ_VIRTUAL)
    struct.pack_into("<QQ", apsb, 128, vol_omap_paddr, fs_root_oid)
    struct.pack_into("<QQQ", apsb, 184, 5, 4, 1)
    apsb[240:256] = uuid.UUID("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE").bytes
    struct.pack_into("<Q", apsb, 264, 1)  # APFS_FS_UNENCRYPTED
    vname_bytes = volume_name.encode("utf-8")[:255]
    apsb[704 : 704 + len(vname_bytes)] = vname_bytes
    fletcher64_sign(apsb)

    # Volume OMAP + tree
    v_omap = bytearray(BLOCK_SIZE)
    v_omap[0:32] = make_obj_hdr(vol_omap_paddr, xid, OBJECT_TYPE_OMAP | OBJ_PHYSICAL)
    struct.pack_into("<IIIIQ", v_omap, 32, 0, 0, OBJECT_TYPE_BTREE | OBJ_PHYSICAL, 0, vol_omap_tree_paddr)
    fletcher64_sign(v_omap)

    v_omap_tree = pack_btree_node(
        vol_omap_tree_paddr,
        xid,
        True,
        True,
        True,
        0,
        vol_omap_entries,
        fixed_k_size=16,
        fixed_v_size=16,
        subtype=OBJECT_TYPE_OMAP,
    )

    out = bytearray(total_blocks * BLOCK_SIZE)
    out[0:BLOCK_SIZE] = nxsb
    out[c_omap_paddr * BLOCK_SIZE : (c_omap_paddr + 1) * BLOCK_SIZE] = c_omap
    out[c_omap_tree_paddr * BLOCK_SIZE : (c_omap_tree_paddr + 1) * BLOCK_SIZE] = c_omap_tree
    out[vol_apsb_paddr * BLOCK_SIZE : (vol_apsb_paddr + 1) * BLOCK_SIZE] = apsb
    out[vol_omap_paddr * BLOCK_SIZE : (vol_omap_paddr + 1) * BLOCK_SIZE] = v_omap
    out[vol_omap_tree_paddr * BLOCK_SIZE : (vol_omap_tree_paddr + 1) * BLOCK_SIZE] = v_omap_tree
    for paddr, blk in data_blocks.items():
        out[paddr * BLOCK_SIZE : (paddr + 1) * BLOCK_SIZE] = blk
    return bytes(out)


def build_shlog_window(blocks: int = 16) -> bytes:
    """Build a small SHLOG001 v4 diagnostic log window."""
    assert blocks >= 4
    win = bytearray(blocks * BLOCK_SIZE)
    msg_text = b"[0.001s] UniXNU kernel initialized\n[1.250s] BootLog writer active\n"
    slot0 = b"round=1 uptime=1s ok\n"
    slot1 = b"round=2 uptime=5s ok\n"

    msg_first, msg_blocks = 1, 1
    slot_first, slot_blocks, slot_count, slots_written = 2, 1, 2, 2

    struct.pack_into(
        "<8sIIQQ8I6I32s",
        win,
        0,
        b"SHLOG001",
        4,
        148,
        0xCAFEBABE_12345678,
        53608192,
        blocks,
        msg_first,
        msg_blocks,
        len(msg_text),
        slot_first,
        slot_blocks,
        slot_count,
        slots_written,
        5,
        2,
        0,
        1,
        1,
        1,
        b"test-run\x00".ljust(32, b"\x00"),
    )
    win[msg_first * BLOCK_SIZE : msg_first * BLOCK_SIZE + len(msg_text)] = msg_text
    win[slot_first * BLOCK_SIZE : slot_first * BLOCK_SIZE + len(slot0)] = slot0
    win[(slot_first + 1) * BLOCK_SIZE : (slot_first + 1) * BLOCK_SIZE + len(slot1)] = slot1
    return bytes(win)


APFS_PART_TYPE = bytes.fromhex("EF57347C0000AA11AA1100306543ECAC")


def wrap_gpt(container: bytes, first_lba: int = 40) -> bytes:
    """Wrap an APFS container in a protective MBR + GPT disk image (512-byte sectors)."""
    sectors = (len(container) + 511) // 512
    total = first_lba + sectors + 34
    disk = bytearray(total * 512)
    disk[0x1C2] = 0xEE
    disk[0x1FE:0x200] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    entries[0:16] = APFS_PART_TYPE
    struct.pack_into("<QQ", entries, 32, first_lba, first_lba + sectors - 1)
    name = "Container".encode("utf-16-le")
    entries[56 : 56 + len(name)] = name
    hdr = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x00010000, 92, 0, 0,
        1, total - 1, 34, total - 34, b"\x11" * 16, 2, 128, 128, zlib.crc32(entries),
    )
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr))
    disk[512 : 512 + 92] = hdr
    disk[1024 : 1024 + len(entries)] = entries
    disk[first_lba * 512 : first_lba * 512 + len(container)] = container
    return bytes(disk)


def wrap_shngroot(os_img: bytes, sys_img: bytes, tail: bytes = b"") -> bytes:
    """Wrap OS and SystemOS APFS containers in a SHA-256 verified SHNGROOT manifest."""
    os_off = 0x100000
    os_aligned = ((len(os_img) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
    sys_off = os_off + os_aligned
    sys_aligned = ((len(sys_img) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
    image_bytes = sys_off + sys_aligned

    manifest = bytearray(BLOCK_SIZE)
    struct.pack_into("<8sIIQ", manifest, 0, b"SHNGROOT", 1, 2, image_bytes)

    def write_win(idx: int, name: str, offset: int, blob: bytes):
        base = 24 + 128 * idx
        nbytes = name.encode("ascii")[:31] + b"\x00"
        manifest[base : base + len(nbytes)] = nbytes
        struct.pack_into("<QQII", manifest, base + 32, offset, len(blob), 512, 1)
        manifest[base + 56 : base + 88] = hashlib.sha256(blob).digest()

    write_win(0, "OS", os_off, os_img)
    write_win(1, "SystemOS", sys_off, sys_img)
    manifest[4064:4096] = hashlib.sha256(manifest[0:4064]).digest()

    full = bytearray(image_bytes + len(tail))
    full[0:BLOCK_SIZE] = manifest
    full[os_off : os_off + len(os_img)] = os_img
    full[sys_off : sys_off + len(sys_img)] = sys_img
    if tail:
        full[image_bytes : image_bytes + len(tail)] = tail
    return bytes(full)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True, help="output test image path")
    ap.add_argument("--with-log-window", action="store_true", help="append SHLOG001 log window at the tail")
    ap.add_argument("--with-shngroot", action="store_true", help="wrap OS + SystemOS APFS containers in SHNGROOT")
    ap.add_argument("--gpt-os", action="store_true", help="wrap the OS container in a GPT disk image inside its window")
    ap.add_argument("--single-level", action="store_true", help="use single-node FS B-tree instead of 2-level")
    args = ap.parse_args()

    os_img = build_apfs_container("iPadOS_Root", multi_level=not args.single_level)
    tail = build_shlog_window(16) if args.with_log_window else b""

    if args.with_shngroot:
        sys_img = build_apfs_container("SystemOS", multi_level=not args.single_level)
        if args.gpt_os:
            os_img = wrap_gpt(os_img)
        blob = wrap_shngroot(os_img, sys_img, tail=tail)
    else:
        blob = os_img + tail

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"Wrote {len(blob)} bytes to {args.out}")


if __name__ == "__main__":
    main()
