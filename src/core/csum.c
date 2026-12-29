/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Checksums of ext4's metadata, calculated as in Linux (fs/ext4/super.c, inode.c, extents.c,
 * namei.c, xattr.c, bitmap.c and mmp.c, from Darrick J. Wong's work on metadata_csum). These are
 * crc32c with the filesystem's seed, which is s_checksum_seed or crc32c(~0, uuid). For anything
 * belonging to an inode, the seed also includes the inode's number and generation. Without
 * metadata_csum, group descriptors use crc16 (gdt_csum). */

#include "e4_int.h"

static const uint8_t zero4[4];

uint32_t e4_csum_super(const struct e4_super *sb) {
    return e4_crc32c(~0u, sb, offsetof(struct e4_super, s_checksum));
}

uint16_t e4_csum_gd(struct e4_fs *fs, uint32_t group, const struct e4_group_desc *gd) {
    const unsigned off = offsetof(struct e4_group_desc, bg_checksum);
    uint32_t le_group = group;

    if (fs->csum) {
        uint32_t c = e4_crc32c(fs->csum_seed, &le_group, 4);
        c = e4_crc32c(c, gd, off);
        c = e4_crc32c(c, zero4, 2);
        if (off + 2 < fs->desc_size)
            c = e4_crc32c(c, (const uint8_t *)gd + off + 2, fs->desc_size - off - 2);
        return (uint16_t)c;
    }
    if (!fs->gdt_csum)
        return 0;
    uint16_t c = e4_crc16(0xFFFF, fs->sb.s_uuid, 16);
    c = e4_crc16(c, &le_group, 4);
    c = e4_crc16(c, gd, off);
    if ((fs->incompat & E4_INCOMPAT_64BIT) && off + 2 < fs->desc_size)
        c = e4_crc16(c, (const uint8_t *)gd + off + 2, fs->desc_size - off - 2);
    return c;
}

uint32_t e4_inode_seed(struct e4_fs *fs, uint32_t ino, uint32_t gen) {
    uint32_t c = e4_crc32c(fs->csum_seed, &ino, 4);
    return e4_crc32c(c, &gen, 4);
}

static bool inode_has_hi(struct e4_fs *fs, const uint8_t *raw) {
    if (fs->inode_size <= E4_GOOD_OLD_INODE_SIZE)
        return false;
    uint16_t extra = e4_le16(raw + offsetof(struct e4_inode_raw, i_extra_isize));
    return E4_FITS_IN_INODE(extra, i_checksum_hi);
}

uint32_t e4_csum_inode(struct e4_fs *fs, uint32_t seed, const uint8_t *raw) {
    unsigned off = offsetof(struct e4_inode_raw, i_checksum_lo);
    uint32_t c = e4_crc32c(seed, raw, off);
    c = e4_crc32c(c, zero4, 2);
    off += 2;
    c = e4_crc32c(c, raw + off, E4_GOOD_OLD_INODE_SIZE - off);
    if (fs->inode_size > E4_GOOD_OLD_INODE_SIZE) {
        off = offsetof(struct e4_inode_raw, i_checksum_hi);
        c = e4_crc32c(c, raw + E4_GOOD_OLD_INODE_SIZE, off - E4_GOOD_OLD_INODE_SIZE);
        if (inode_has_hi(fs, raw)) {
            c = e4_crc32c(c, zero4, 2);
            off += 2;
        }
        c = e4_crc32c(c, raw + off, fs->inode_size - off);
    }
    return c;
}

bool e4_csum_inode_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *raw) {
    if (!fs->csum || fs->sb.s_creator_os != 0 /* i.e. not Linux */)
        return true;
    const struct e4_inode_raw *r = (const struct e4_inode_raw *)raw;
    uint32_t want = r->i_checksum_lo;
    uint32_t got = e4_csum_inode(fs, seed, raw);
    if (inode_has_hi(fs, raw))
        want |= (uint32_t)r->i_checksum_hi << 16;
    else
        got &= 0xFFFF;
    return want == got;
}

void e4_csum_inode_set(struct e4_fs *fs, uint32_t seed, uint8_t *raw) {
    if (!fs->csum || fs->sb.s_creator_os != 0)
        return;
    struct e4_inode_raw *r = (struct e4_inode_raw *)raw;
    uint32_t c = e4_csum_inode(fs, seed, raw);
    r->i_checksum_lo = (uint16_t)c;
    if (inode_has_hi(fs, raw))
        r->i_checksum_hi = (uint16_t)(c >> 16);
}

/* in extent blocks, the tail comes after eh_max entries */
static int extent_tail_off(struct e4_fs *fs, const uint8_t *blk) {
    const struct e4_extent_header *eh = (const void *)blk;
    unsigned off = sizeof(*eh) + (unsigned)eh->eh_max * sizeof(struct e4_extent);
    if (off + sizeof(struct e4_extent_tail) > fs->block_size)
        return -1;
    return (int)off;
}

bool e4_csum_extent_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk) {
    if (!fs->csum)
        return true;
    int off = extent_tail_off(fs, blk);
    if (off < 0)
        return false;
    return e4_le32(blk + off) == e4_crc32c(seed, blk, (size_t)off);
}

void e4_csum_extent_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk) {
    if (!fs->csum)
        return;
    int off = extent_tail_off(fs, blk);
    if (off >= 0) {
        uint32_t c = e4_crc32c(seed, blk, (size_t)off);
        e4_memcpy(blk + off, &c, 4);
    }
}

/* In directory leaf blocks, the checksum is in a fake 12-byte entry at the end. */
bool e4_dirblock_has_tail(struct e4_fs *fs, const uint8_t *blk) {
    const struct e4_dirent_tail *t = (const void *)(blk + fs->block_size - sizeof(struct e4_dirent_tail));
    return t->det_reserved_zero1 == 0 && t->det_rec_len == sizeof(*t) && t->det_reserved_zero2 == 0 &&
           t->det_reserved_ft == E4_FT_DIR_CSUM;
}

bool e4_csum_dirblock_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk) {
    if (!fs->csum)
        return true;
    if (!e4_dirblock_has_tail(fs, blk))
        return false;
    unsigned size = fs->block_size - sizeof(struct e4_dirent_tail);
    const struct e4_dirent_tail *t = (const void *)(blk + size);
    return t->det_checksum == e4_crc32c(seed, blk, size);
}

void e4_csum_dirblock_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk) {
    if (!fs->csum)
        return;
    unsigned size = fs->block_size - sizeof(struct e4_dirent_tail);
    struct e4_dirent_tail *t = (void *)(blk + size);
    t->det_checksum = e4_crc32c(seed, blk, size);
}

/* For dx nodes, the checksum covers the entries in use, plus the tail that follows after limit
 * entries. */
int e4_csum_dx(struct e4_fs *fs, uint32_t seed, const uint8_t *blk, unsigned count_off, uint32_t *out) {
    const struct e4_dx_countlimit *cl = (const void *)(blk + count_off);
    unsigned limit = cl->limit, count = cl->count;
    if (count_off + (size_t)limit * sizeof(struct e4_dx_entry) + sizeof(struct e4_dx_tail) > fs->block_size ||
        count > limit)
        return E4_ERR_CORRUPT;
    const struct e4_dx_tail *t = (const void *)(blk + count_off + (size_t)limit * sizeof(struct e4_dx_entry));
    uint32_t c = e4_crc32c(seed, blk, count_off + (size_t)count * sizeof(struct e4_dx_entry));
    c = e4_crc32c(c, t, offsetof(struct e4_dx_tail, dt_checksum));
    c = e4_crc32c(c, zero4, 4);
    *out = c;
    return 0;
}

bool e4_csum_dx_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk, unsigned count_off) {
    if (!fs->csum)
        return true;
    uint32_t c;
    if (e4_csum_dx(fs, seed, blk, count_off, &c))
        return false;
    const struct e4_dx_countlimit *cl = (const void *)(blk + count_off);
    const struct e4_dx_tail *t = (const void *)(blk + count_off + (size_t)cl->limit * sizeof(struct e4_dx_entry));
    return t->dt_checksum == c;
}

void e4_csum_dx_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk, unsigned count_off) {
    if (!fs->csum)
        return;
    uint32_t c;
    if (e4_csum_dx(fs, seed, blk, count_off, &c))
        return;
    const struct e4_dx_countlimit *cl = (const void *)(blk + count_off);
    struct e4_dx_tail *t = (void *)(blk + count_off + (size_t)cl->limit * sizeof(struct e4_dx_entry));
    t->dt_checksum = c;
}

uint32_t e4_csum_xattr_block(struct e4_fs *fs, uint64_t blk, const uint8_t *data) {
    const unsigned off = offsetof(struct e4_xattr_header, h_checksum);
    uint32_t c = e4_crc32c(fs->csum_seed, &blk, 8);
    c = e4_crc32c(c, data, off);
    c = e4_crc32c(c, zero4, 4);
    return e4_crc32c(c, data + off + 4, fs->block_size - off - 4);
}

uint32_t e4_csum_bitmap(struct e4_fs *fs, const uint8_t *data, uint32_t bytes) {
    return e4_crc32c(fs->csum_seed, data, bytes);
}

uint32_t e4_csum_mmp(struct e4_fs *fs, const struct e4_mmp *mmp) {
    return e4_crc32c(fs->csum_seed, mmp, offsetof(struct e4_mmp, mmp_checksum));
}
