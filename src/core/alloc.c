/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Block (cluster) and inode allocation: bitmaps, group descriptor counters and
 * checksums, lazily initialized groups (uninit_bg / metadata_csum: Linux's
 * ext4_init_block_bitmap and ext4_init_inode_bitmap in fs/ext4/balloc.c, ialloc.c),
 * flex_bg and bigalloc. The placement policy is a simple relative of Linux's: data near
 * the file's last block or its inode's group, new directories spread over groups with
 * room (after the Orlov allocator), files in their directory's group.
 *
 * Everything here runs under fs->alloc_lock (exclusive), inside a handle. */

#include "e4_int.h"

/* ------------------------------------------------------------------------
 * Descriptor fields
 * ------------------------------------------------------------------------ */

static bool gd64(struct e4_fs *fs) { return fs->desc_size >= E4_DESC_SIZE_64; }

static void gd_set_free_blocks(struct e4_fs *fs, struct e4_group_desc *gd, uint32_t v) {
    gd->bg_free_blocks_count_lo = (uint16_t)v;
    if (gd64(fs))
        gd->bg_free_blocks_count_hi = (uint16_t)(v >> 16);
}
static void gd_set_free_inodes(struct e4_fs *fs, struct e4_group_desc *gd, uint32_t v) {
    gd->bg_free_inodes_count_lo = (uint16_t)v;
    if (gd64(fs))
        gd->bg_free_inodes_count_hi = (uint16_t)(v >> 16);
}
static void gd_set_used_dirs(struct e4_fs *fs, struct e4_group_desc *gd, uint32_t v) {
    gd->bg_used_dirs_count_lo = (uint16_t)v;
    if (gd64(fs))
        gd->bg_used_dirs_count_hi = (uint16_t)(v >> 16);
}
/* e4_inode_loc reads this one and the flags without the lock: it only falls, and the high half
 * goes first, so that what is read between the two is never too large */
static void gd_set_itable_unused(struct e4_fs *fs, struct e4_group_desc *gd, uint32_t v) {
    if (gd64(fs))
        __atomic_store_n((uint16_t *)(void *)&gd->bg_itable_unused_hi, (uint16_t)(v >> 16), __ATOMIC_RELEASE);
    __atomic_store_n((uint16_t *)(void *)&gd->bg_itable_unused_lo, (uint16_t)v, __ATOMIC_RELEASE);
}

static void gd_clear_flag(struct e4_group_desc *gd, uint16_t f) {
    __atomic_store_n((uint16_t *)(void *)&gd->bg_flags, (uint16_t)(gd->bg_flags & ~f), __ATOMIC_RELEASE);
}

static bool lazy_groups(struct e4_fs *fs) { return fs->csum || fs->gdt_csum; }

/* the descriptor changed: checksum and journal its block */
static int gd_dirty(struct e4_tx *h, uint32_t group) {
    struct e4_fs *fs = h->fs;
    struct e4_group_desc *gd = e4_gd(fs, group);
    if (lazy_groups(fs))
        gd->bg_checksum = e4_csum_gd(fs, group, gd);
    return e4_tx_dirty(h, fs->gdt[group / fs->desc_per_block]);
}

static void set_block_bitmap_csum(struct e4_fs *fs, struct e4_group_desc *gd, const uint8_t *bm) {
    if (!fs->csum)
        return;
    uint32_t c = e4_csum_bitmap(fs, bm, fs->clusters_per_group / 8);
    gd->bg_block_bitmap_csum_lo = (uint16_t)c;
    if (gd64(fs))
        gd->bg_block_bitmap_csum_hi = (uint16_t)(c >> 16);
}

static void set_inode_bitmap_csum(struct e4_fs *fs, struct e4_group_desc *gd, const uint8_t *bm) {
    if (!fs->csum)
        return;
    uint32_t c = e4_csum_bitmap(fs, bm, fs->inodes_per_group / 8);
    gd->bg_inode_bitmap_csum_lo = (uint16_t)c;
    if (gd64(fs))
        gd->bg_inode_bitmap_csum_hi = (uint16_t)(c >> 16);
}

static bool bm_test(const uint8_t *bm, uint32_t i) { return bm[i >> 3] & (1u << (i & 7)); }
static void bm_set(uint8_t *bm, uint32_t i) { bm[i >> 3] |= (uint8_t)(1u << (i & 7)); }
static void bm_clear(uint8_t *bm, uint32_t i) { bm[i >> 3] &= (uint8_t)~(1u << (i & 7)); }

/* ------------------------------------------------------------------------
 * Group geometry
 * ------------------------------------------------------------------------ */

uint32_t e4_group_clusters(struct e4_fs *fs, uint32_t group) {
    if (group + 1 < fs->groups)
        return fs->clusters_per_group;
    uint64_t blocks = fs->blocks - e4_group_first_block(fs, group);
    return (uint32_t)((blocks + (1u << fs->cluster_bits) - 1) >> fs->cluster_bits);
}

/* descriptor blocks of a meta_bg group (Linux: ext4_bg_num_gdb_meta) */
static uint32_t meta_bg_gdb(struct e4_fs *fs, uint32_t group) {
    uint32_t idx = group % fs->desc_per_block;
    return (idx == 0 || idx == 1 || idx == fs->desc_per_block - 1) ? 1 : 0;
}

/* the blocks at the start of a group that hold a superblock and descriptors (Linux:
 * ext4_num_base_meta_blocks) */
static uint32_t base_meta_blocks(struct e4_fs *fs, uint32_t group) {
    uint32_t n = e4_group_has_super(fs, group) ? 1 : 0;
    if (!(fs->incompat & E4_INCOMPAT_META_BG) || group / fs->desc_per_block < fs->sb.s_first_meta_bg) {
        if (n)
            n += fs->gdt_blocks + fs->sb.s_reserved_gdt_blocks;
    } else
        n += meta_bg_gdb(fs, group);
    if (group == 0 && fs->block_size == 1024 && fs->first_data_block == 0)
        n++; /* bigalloc with 1 KiB blocks: block 0 is in group 0 too */
    return n;
}

static void mark_blocks(struct e4_fs *fs, uint8_t *bm, uint32_t group, uint64_t blk, uint64_t count) {
    uint64_t start = e4_group_first_block(fs, group), end = start + ((uint64_t)fs->clusters_per_group << fs->cluster_bits);
    for (uint64_t b = blk; b < blk + count; b++)
        if (b >= start && b < end)
            bm_set(bm, (uint32_t)((b - start) >> fs->cluster_bits));
}

/* the block bitmap of a BLOCK_UNINIT group (Linux: ext4_init_block_bitmap) */
static void init_block_bitmap(struct e4_fs *fs, uint32_t group, uint8_t *bm) {
    struct e4_group_desc *gd = e4_gd(fs, group);
    e4_memset(bm, 0, fs->block_size);
    uint32_t base = base_meta_blocks(fs, group);
    mark_blocks(fs, bm, group, e4_group_first_block(fs, group), base);
    mark_blocks(fs, bm, group, e4_gd_block_bitmap(fs, gd), 1);
    mark_blocks(fs, bm, group, e4_gd_inode_bitmap(fs, gd), 1);
    mark_blocks(fs, bm, group, e4_gd_inode_table(fs, gd), fs->inode_blocks_per_group);
    for (uint32_t i = e4_group_clusters(fs, group); i < fs->block_size * 8; i++)
        bm_set(bm, i);
}

/* reads (or creates) a group's block bitmap; *fresh when it was just initialized */
static int block_bitmap(struct e4_tx *h, uint32_t group, struct e4_buf **out) {
    struct e4_fs *fs = h->fs;
    struct e4_group_desc *gd = e4_gd(fs, group);
    uint64_t blk = e4_gd_block_bitmap(fs, gd);
    int err;

    if (lazy_groups(fs) && (gd->bg_flags & E4_BG_BLOCK_UNINIT)) {
        err = e4_bnew(fs, blk, out);
        if (err)
            return err;
        init_block_bitmap(fs, group, (*out)->data);
        gd_clear_flag(gd, E4_BG_BLOCK_UNINIT);
        set_block_bitmap_csum(fs, gd, (*out)->data);
        err = e4_tx_dirty(h, *out);
        if (!err)
            err = gd_dirty(h, group);
        if (err) {
            e4_brelse(*out);
            *out = NULL;
        }
        return err;
    }
    err = e4_bread(fs, blk, out);
    if (err)
        return err;
    if (fs->csum && !(e4_buf_flags(*out) & E4_BUF_VERIFIED)) {
        uint32_t c = e4_csum_bitmap(fs, (*out)->data, fs->clusters_per_group / 8);
        uint32_t want = gd->bg_block_bitmap_csum_lo | (gd64(fs) ? (uint32_t)gd->bg_block_bitmap_csum_hi << 16 : 0);
        if (!gd64(fs))
            c &= 0xFFFF;
        if (c != want) {
            e4_brelse(*out);
            *out = NULL;
            return e4_corrupt(fs, "block bitmap checksum", group);
        }
        __atomic_or_fetch(&(*out)->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    }
    return 0;
}

static int inode_bitmap(struct e4_tx *h, uint32_t group, struct e4_buf **out) {
    struct e4_fs *fs = h->fs;
    struct e4_group_desc *gd = e4_gd(fs, group);
    uint64_t blk = e4_gd_inode_bitmap(fs, gd);
    int err;

    if (lazy_groups(fs) && (gd->bg_flags & E4_BG_INODE_UNINIT)) {
        err = e4_bnew(fs, blk, out);
        if (err)
            return err;
        uint8_t *bm = (*out)->data;
        e4_memset(bm, 0, fs->block_size);
        for (uint32_t i = fs->inodes_per_group; i < fs->block_size * 8; i++)
            bm_set(bm, i);
        gd_clear_flag(gd, E4_BG_INODE_UNINIT);
        set_inode_bitmap_csum(fs, gd, bm);
        err = e4_tx_dirty(h, *out);
        if (!err)
            err = gd_dirty(h, group);
        if (err) {
            e4_brelse(*out);
            *out = NULL;
        }
        return err;
    }
    err = e4_bread(fs, blk, out);
    if (err)
        return err;
    if (fs->csum && !(e4_buf_flags(*out) & E4_BUF_VERIFIED)) {
        uint32_t c = e4_csum_bitmap(fs, (*out)->data, fs->inodes_per_group / 8);
        uint32_t want = gd->bg_inode_bitmap_csum_lo | (gd64(fs) ? (uint32_t)gd->bg_inode_bitmap_csum_hi << 16 : 0);
        if (!gd64(fs))
            c &= 0xFFFF;
        if (c != want) {
            e4_brelse(*out);
            *out = NULL;
            return e4_corrupt(fs, "inode bitmap checksum", group);
        }
        __atomic_or_fetch(&(*out)->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    }
    return 0;
}

/* ------------------------------------------------------------------------
 * Counters
 * ------------------------------------------------------------------------ */

int e4_alloc_init(struct e4_fs *fs) {
    fs->alloc_lock = e4_os_lock_new();
    if (!fs->alloc_lock)
        return E4_ERR_NOMEM;
    fs->free_clusters = fs->free_inodes = fs->dirs = 0;
    /* (as many as Linux: 2%, not more than 4096) */
    fs->tree_clusters = e4_min((fs->blocks >> fs->cluster_bits) / 50, (uint64_t)4096);
    for (uint32_t g = 0; g < fs->groups; g++) {
        struct e4_group_desc *gd = e4_gd(fs, g);
        fs->free_clusters += e4_gd_free_blocks(fs, gd);
        fs->free_inodes += e4_gd_free_inodes(fs, gd);
        fs->dirs += e4_gd_used_dirs(fs, gd);
    }
    return 0;
}

void e4_alloc_free(struct e4_fs *fs) {
    if (fs->alloc_lock)
        e4_os_lock_free(fs->alloc_lock);
    fs->alloc_lock = NULL;
}

/* what isn't for everyone: the root reserve, and what is kept for the trees */
uint64_t e4_held_back(struct e4_fs *fs) {
    return (e4_sb_r_blocks(&fs->sb) >> fs->cluster_bits) + fs->tree_clusters;
}

/* clusters an allocation may still use: minus those held back and those promised to cached data,
 * unless it's for a tree; alloc_lock held. at_once: also minus those that wait for a commit, or the free ones that
 * are left for the trees would be just these, and be of no use to them */
static uint64_t usable_clusters(struct e4_fs *fs, bool tree, bool at_once) {
    uint64_t used = tree ? 0 : e4_held_back(fs) + fs->reserved_clusters + (at_once ? e4_frees_pending(fs) : 0);
    return fs->free_clusters > used ? fs->free_clusters - used : 0;
}

int e4_reserve_clusters(struct e4_fs *fs, uint64_t n) {
    int err = 0;
    if (fs->readonly || fs->write_error)
        return E4_ERR_ROFS;
    e4_os_lock_excl(fs->alloc_lock);
    if (usable_clusters(fs, false, false) < n)
        err = E4_ERR_NOSPC;
    else
        fs->reserved_clusters += n;
    e4_os_unlock(fs->alloc_lock);
    return err;
}

void e4_unreserve_clusters(struct e4_fs *fs, uint64_t n) {
    e4_os_lock_excl(fs->alloc_lock);
    fs->reserved_clusters = fs->reserved_clusters > n ? fs->reserved_clusters - n : 0;
    e4_os_unlock(fs->alloc_lock);
}

/* ------------------------------------------------------------------------
 * Blocks
 * ------------------------------------------------------------------------ */

/* i_blocks in 512-byte units (or blocks with HUGE_FILE_FL) */
uint64_t e4_inode_iblocks(struct e4_inode *in) {
    struct e4_inode_raw *r = e4_raw(in);
    uint64_t b = r->i_blocks_lo;
    if (e4_ro_compat(in->fs, E4_RO_COMPAT_HUGE_FILE)) {
        b |= (uint64_t)r->i_blocks_high << 32;
        if (in->flags & E4_HUGE_FILE_FL)
            b <<= in->fs->block_bits - 9;
    }
    return b;
}

void e4_inode_set_iblocks(struct e4_inode *in, uint64_t sectors) {
    struct e4_fs *fs = in->fs;
    struct e4_inode_raw *r = e4_raw(in);
    if (sectors <= 0xFFFFFFFFull) {
        r->i_blocks_lo = (uint32_t)sectors;
        r->i_blocks_high = 0;
        in->flags &= ~E4_HUGE_FILE_FL;
    } else if (sectors <= 0xFFFFFFFFFFFFull && e4_ro_compat(fs, E4_RO_COMPAT_HUGE_FILE)) {
        r->i_blocks_lo = (uint32_t)sectors;
        r->i_blocks_high = (uint16_t)(sectors >> 32);
        in->flags &= ~E4_HUGE_FILE_FL;
    } else {
        uint64_t b = sectors >> (fs->block_bits - 9);
        r->i_blocks_lo = (uint32_t)b;
        r->i_blocks_high = (uint16_t)(b >> 32);
        in->flags |= E4_HUGE_FILE_FL;
    }
    r->i_flags = in->flags;
}

static void charge(struct e4_inode *in, int64_t clusters) {
    if (!in)
        return;
    int64_t sectors = clusters * ((int64_t)1 << (in->fs->cluster_bits + in->fs->block_bits - 9));
    uint64_t cur = e4_inode_iblocks(in);
    e4_inode_set_iblocks(in, (int64_t)cur + sectors < 0 ? 0 : cur + sectors);
    e4_quota_charge(in, sectors * 512, 0);
}

/* finds a run of free clusters in a bitmap: the first free one at or after start (wrapping),
 * extended up to want; skips clusters freed by uncommitted transactions */
static bool find_run(struct e4_fs *fs, uint32_t group, const uint8_t *bm, uint32_t n, uint32_t start, uint32_t want,
                     uint32_t *first, uint32_t *len) {
    const uint8_t *p0 = NULL, *p1 = NULL, *p2 = NULL;
    bool has_pend = false;

    if (fs->pend[0]) {
        e4_os_lock_shared(fs->txlist_lock);
        uint8_t gbit = (uint8_t)(1u << (group & 7));
        if ((fs->pend_all[0][group >> 3] | fs->pend_all[1][group >> 3] | fs->pend_all[2][group >> 3]) & gbit) {
            /* every free cluster of the group waits (e4_tx_pending_free) */
            e4_os_unlock(fs->txlist_lock);
            return false;
        }
        p0 = fs->pend[0][group];
        p1 = fs->pend[1][group];
        p2 = fs->pend[2][group];
        has_pend = p0 || p1 || p2;
    }

    bool found = false;
    for (uint32_t pass = 0; pass < 2 && !found; pass++) {
        uint32_t lo = pass ? 0 : start, hi = pass ? start : n;
        for (uint32_t i = lo; i < hi; i++) {
            if (!(i & 7) && i + 8 <= hi) {
                uint8_t used = bm[i >> 3];
                if (has_pend) {
                    if (p0) used |= p0[i >> 3];
                    if (p1) used |= p1[i >> 3];
                    if (p2) used |= p2[i >> 3];
                }
                if (used == 0xFF) {
                    if (!(i & 63) && i + 64 <= hi) {
                        uint64_t u64;
                        e4_memcpy(&u64, bm + (i >> 3), 8);
                        if (has_pend) {
                            uint64_t t;
                            if (p0) { e4_memcpy(&t, p0 + (i >> 3), 8); u64 |= t; }
                            if (p1) { e4_memcpy(&t, p1 + (i >> 3), 8); u64 |= t; }
                            if (p2) { e4_memcpy(&t, p2 + (i >> 3), 8); u64 |= t; }
                        }
                        if (u64 == ~0ULL) {
                            i += 63;
                            continue;
                        }
                    }
                    i += 7;
                    continue;
                }
            }
            uint32_t byte = i >> 3;
            uint8_t mask = (uint8_t)(1u << (i & 7));
            if ((bm[byte] & mask) ||
                (has_pend && ((p0 && (p0[byte] & mask)) || (p1 && (p1[byte] & mask)) || (p2 && (p2[byte] & mask)))))
                continue;
            uint32_t k = 1;
            while (k < want && i + k < n) {
                uint32_t j = i + k;
                uint32_t jb = j >> 3;
                uint8_t jm = (uint8_t)(1u << (j & 7));
                if ((bm[jb] & jm) ||
                    (has_pend && ((p0 && (p0[jb] & jm)) || (p1 && (p1[jb] & jm)) || (p2 && (p2[jb] & jm)))))
                    break;
                k++;
            }
            *first = i;
            *len = k;
            found = true;
            break;
        }
    }

    if (fs->pend[0])
        e4_os_unlock(fs->txlist_lock);
    return found;
}

static uint32_t block_group(struct e4_fs *fs, uint64_t blk) {
    return (uint32_t)((blk - fs->first_data_block) / fs->blocks_per_group);
}

/* allocates up to want blocks (whole clusters with bigalloc: pblk is then cluster-aligned
 * plus the offset of goal in its cluster) near goal; *got >= 1 on success. tree: a block of the
 * file's extent tree or block map, which may use what is held back */
int e4_new_blocks(struct e4_tx *h, struct e4_inode *in, uint64_t goal, uint32_t want, bool tree, uint64_t *pblk,
                  uint32_t *got) {
    struct e4_fs *fs = h->fs;
    uint32_t cbits = fs->cluster_bits, cmask = (1u << cbits) - 1;
    int err = 0;

    if (want == 0)
        want = 1;
    uint32_t in_cluster = (uint32_t)((goal - fs->first_data_block) & cmask);
    /* (far behind the last block of a sparse file, the goal is out of the volume: the offset
     * in the cluster still counts) */
    if (goal < fs->first_data_block || goal >= fs->blocks)
        goal = fs->first_data_block + in_cluster;
    uint32_t want_c = (in_cluster + want + cmask) >> cbits;

    /* quota: the whole request, or else one cluster at a time up to the limit */
    if (in && fs->quota_on) {
        int64_t csize = (int64_t)1 << (cbits + fs->block_bits);
        if (e4_quota_check(in, want_c * csize, 0)) {
            err = e4_quota_check(in, csize, 0);
            if (err)
                return err;
            want_c = 1;
            want = e4_min(want, (1u << cbits) - in_cluster);
        }
    }
    e4_os_lock_excl(fs->alloc_lock);
    uint64_t usable = usable_clusters(fs, tree, true);
    if (usable == 0) {
        e4_os_unlock(fs->alloc_lock);
        return E4_ERR_NOSPC;
    }
    want_c = (uint32_t)e4_min((uint64_t)want_c, usable);
    uint32_t g0 = block_group(fs, goal);
    for (uint32_t k = 0; k < fs->groups; k++) {
        uint32_t g = (g0 + k) % fs->groups;
        struct e4_group_desc *gd = e4_gd(fs, g);
        if (e4_gd_free_blocks(fs, gd) == 0)
            continue;
        struct e4_buf *b;
        err = block_bitmap(h, g, &b);
        if (err == E4_ERR_CORRUPT) {
            err = 0;
            continue; /* skip a damaged group */
        }
        if (err)
            break;
        uint32_t n = e4_group_clusters(fs, g), start = 0, first, len;
        if (n && e4_group_first_block(fs, g) + ((uint64_t)n << cbits) > fs->blocks)
            n--; /* half a cluster at the end of the volume */
        if (k == 0)
            start = (uint32_t)((goal - e4_group_first_block(fs, g)) >> cbits);
        if (start >= n)
            start = 0;
        if (!find_run(fs, g, b->data, n, start, want_c, &first, &len)) {
            e4_brelse(b);
            continue;
        }
        for (uint32_t i = 0; i < len; i++)
            bm_set(b->data, first + i);
        set_block_bitmap_csum(fs, gd, b->data);
        gd_set_free_blocks(fs, gd, e4_gd_free_blocks(fs, gd) - len);
        if (lazy_groups(fs))
            gd_clear_flag(gd, E4_BG_BLOCK_UNINIT);
        fs->free_clusters -= len;
        err = e4_tx_dirty(h, b);
        e4_brelse(b);
        if (!err)
            err = gd_dirty(h, g);
        if (err)
            break;
        uint64_t cstart = e4_group_first_block(fs, g) + ((uint64_t)first << cbits);
        /* with bigalloc a block keeps its offset in the cluster (lblk and pblk agree modulo
         * the cluster size) */
        uint32_t off = (first == (uint32_t)((goal - e4_group_first_block(fs, g)) >> cbits) || cbits) ? in_cluster : 0;
        *pblk = cstart + off;
        uint64_t avail = ((uint64_t)len << cbits) - off;
        if (cstart + ((uint64_t)len << cbits) > fs->blocks)
            avail = fs->blocks - *pblk;
        *got = (uint32_t)e4_min(avail, (uint64_t)want);
        e4_os_unlock(fs->alloc_lock);
        charge(in, len);
        return 0;
    }
    e4_os_unlock(fs->alloc_lock);
    return err ? err : E4_ERR_NOSPC;
}

/* frees the clusters covering [pblk, pblk + count) (the caller decides about partially used
 * clusters with bigalloc) */
int e4_free_blocks(struct e4_tx *h, struct e4_inode *in, uint64_t pblk, uint64_t count) {
    struct e4_fs *fs = h->fs;
    uint32_t cbits = fs->cluster_bits;
    int err = 0;

    if (count == 0)
        return 0;
    if (pblk < fs->first_data_block || pblk >= fs->blocks || count > fs->blocks - pblk)
        return e4_corrupt(fs, "freeing blocks outside the file system", pblk);
    e4_os_lock_excl(fs->alloc_lock);
    uint64_t c0 = (pblk - fs->first_data_block) >> cbits;
    uint64_t c1 = (pblk + count - 1 - fs->first_data_block) >> cbits;
    int64_t freed = 0;
    while (c0 <= c1 && !err) {
        uint32_t g = (uint32_t)(c0 / fs->clusters_per_group);
        uint32_t i0 = (uint32_t)(c0 % fs->clusters_per_group);
        uint32_t n = (uint32_t)e4_min(c1 - c0 + 1, (uint64_t)fs->clusters_per_group - i0);
        struct e4_group_desc *gd = e4_gd(fs, g);
        struct e4_buf *b;
        err = block_bitmap(h, g, &b);
        if (err)
            break;
        uint32_t cleared = 0;
        /* first what can fail: a cluster free in the bitmap but not held back here could be
         * reused too early */
        err = e4_tx_pending_free(h, g, i0, n);
        if (err) {
            e4_brelse(b);
            break;
        }
        for (uint32_t i = i0; i < i0 + n; i++) {
            if (!bm_test(b->data, i)) {
                e4_corrupt(fs, "freeing a free block", e4_group_first_block(fs, g) + ((uint64_t)i << cbits));
                continue;
            }
            bm_clear(b->data, i);
            cleared++;
        }
        set_block_bitmap_csum(fs, gd, b->data);
        gd_set_free_blocks(fs, gd, e4_gd_free_blocks(fs, gd) + cleared);
        fs->free_clusters += cleared;
        freed += cleared;
        err = e4_tx_dirty(h, b);
        e4_brelse(b);
        if (!err)
            err = gd_dirty(h, g);
        c0 += n;
    }
    e4_os_unlock(fs->alloc_lock);
    /* forget cached copies: the blocks may become data of another file */
    e4_bforget(fs, pblk, count);
    charge(in, -freed);
    return err;
}

/* ------------------------------------------------------------------------
 * Inodes
 * ------------------------------------------------------------------------ */

/* the group for a new inode (after Linux's find_group_orlov / find_group_other) */
static uint32_t pick_group(struct e4_fs *fs, uint32_t parent_group, bool dir, bool top) {
    uint32_t ng = fs->groups;
    uint64_t avg_inodes = fs->free_inodes / ng, avg_clusters = fs->free_clusters / ng;
    uint64_t avg_dirs = fs->dirs / ng;

    if (dir && top) {
        /* spread top-level directories: the group with the fewest directories among those
         * with at least average free inodes and clusters, starting after the last pick */
        uint32_t best = UINT32_MAX;
        uint64_t best_dirs = UINT64_MAX;
        for (uint32_t k = 0; k < ng; k++) {
            uint32_t g = (fs->last_group + 1 + k) % ng;
            struct e4_group_desc *gd = e4_gd(fs, g);
            uint32_t fi = e4_gd_free_inodes(fs, gd);
            if (fi == 0 || fi < avg_inodes || e4_gd_free_blocks(fs, gd) < avg_clusters)
                continue;
            uint32_t d = e4_gd_used_dirs(fs, gd);
            if (d < best_dirs) {
                best = g;
                best_dirs = d;
            }
        }
        if (best != UINT32_MAX) {
            fs->last_group = best;
            return best;
        }
    } else if (dir) {
        /* near the parent, in a group not crowded with directories */
        for (uint32_t k = 0; k < ng; k++) {
            uint32_t g = (parent_group + k) % ng;
            struct e4_group_desc *gd = e4_gd(fs, g);
            uint32_t fi = e4_gd_free_inodes(fs, gd);
            if (fi && fi >= avg_inodes / 4 && e4_gd_free_blocks(fs, gd) >= avg_clusters / 4 &&
                e4_gd_used_dirs(fs, gd) <= avg_dirs + 16)
                return g;
        }
    } else {
        struct e4_group_desc *gd = e4_gd(fs, parent_group);
        if (e4_gd_free_inodes(fs, gd) && e4_gd_free_blocks(fs, gd))
            return parent_group;
        /* Linux's quadratic hash over the groups, then a linear scan */
        uint32_t g = parent_group;
        for (uint32_t i = 1; i < ng; i <<= 1) {
            g = (g + i) % ng;
            gd = e4_gd(fs, g);
            if (e4_gd_free_inodes(fs, gd) && e4_gd_free_blocks(fs, gd))
                return g;
        }
    }
    for (uint32_t k = 0; k < ng; k++) {
        uint32_t g = (parent_group + k) % ng;
        if (e4_gd_free_inodes(fs, e4_gd(fs, g)))
            return g;
    }
    return UINT32_MAX;
}

int e4_new_inode_nr(struct e4_tx *h, struct e4_inode *dir, bool is_dir, uint32_t *out) {
    struct e4_fs *fs = h->fs;
    int err = 0;

    e4_os_lock_excl(fs->alloc_lock);
    if (fs->free_inodes == 0) {
        e4_os_unlock(fs->alloc_lock);
        return E4_ERR_NOSPC;
    }
    uint32_t pg = dir ? (dir->ino - 1) / fs->inodes_per_group : 0;
    uint32_t g0 = pick_group(fs, pg, is_dir, !dir || dir->ino == E4_ROOT_INO);
    if (g0 == UINT32_MAX) {
        e4_os_unlock(fs->alloc_lock);
        return E4_ERR_NOSPC;
    }
    for (uint32_t k = 0; k < fs->groups; k++) {
        uint32_t g = (g0 + k) % fs->groups;
        struct e4_group_desc *gd = e4_gd(fs, g);
        if (e4_gd_free_inodes(fs, gd) == 0)
            continue;
        struct e4_buf *b;
        err = inode_bitmap(h, g, &b);
        if (err == E4_ERR_CORRUPT) {
            err = 0;
            continue;
        }
        if (err)
            break;
        uint32_t i = (g == 0 && fs->first_ino > 1) ? fs->first_ino - 1 : 0, found = UINT32_MAX;
        for (; i < fs->inodes_per_group; i++) {
            if (!(i & 7) && b->data[i >> 3] == 0xFF) {
                i += 7;
                continue;
            }
            if (!bm_test(b->data, i)) {
                found = i;
                break;
            }
        }
        if (found == UINT32_MAX) {
            e4_brelse(b);
            continue;
        }
        /* a group gets its block bitmap before its first inode (Linux does the same so its
         * free block count is right) */
        if (lazy_groups(fs) && (gd->bg_flags & E4_BG_BLOCK_UNINIT)) {
            struct e4_buf *bb = NULL;
            err = block_bitmap(h, g, &bb);
            e4_brelse(bb);
            if (err) {
                e4_brelse(b);
                break;
            }
        }
        bm_set(b->data, found);
        set_inode_bitmap_csum(fs, gd, b->data);
        gd_set_free_inodes(fs, gd, e4_gd_free_inodes(fs, gd) - 1);
        if (is_dir) {
            gd_set_used_dirs(fs, gd, e4_gd_used_dirs(fs, gd) + 1);
            fs->dirs++;
        }
        if (lazy_groups(fs)) {
            uint32_t unused = e4_gd_itable_unused(fs, gd);
            if (found >= fs->inodes_per_group - unused)
                gd_set_itable_unused(fs, gd, fs->inodes_per_group - found - 1);
        }
        fs->free_inodes--;
        err = e4_tx_dirty(h, b);
        e4_brelse(b);
        if (!err)
            err = gd_dirty(h, g);
        if (!err)
            *out = g * fs->inodes_per_group + found + 1;
        e4_os_unlock(fs->alloc_lock);
        return err;
    }
    e4_os_unlock(fs->alloc_lock);
    return err ? err : E4_ERR_NOSPC;
}

int e4_free_inode_nr(struct e4_tx *h, uint32_t ino, bool is_dir) {
    struct e4_fs *fs = h->fs;
    uint32_t g = (ino - 1) / fs->inodes_per_group, i = (ino - 1) % fs->inodes_per_group;
    struct e4_group_desc *gd = e4_gd(fs, g);
    struct e4_buf *b;
    int err;

    e4_os_lock_excl(fs->alloc_lock);
    err = inode_bitmap(h, g, &b);
    if (err)
        goto out;
    if (!bm_test(b->data, i)) {
        e4_brelse(b);
        err = e4_corrupt(fs, "freeing a free inode", ino);
        goto out;
    }
    bm_clear(b->data, i);
    set_inode_bitmap_csum(fs, gd, b->data);
    gd_set_free_inodes(fs, gd, e4_gd_free_inodes(fs, gd) + 1);
    if (is_dir && e4_gd_used_dirs(fs, gd)) {
        gd_set_used_dirs(fs, gd, e4_gd_used_dirs(fs, gd) - 1);
        fs->dirs--;
    }
    fs->free_inodes++;
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    if (!err)
        err = gd_dirty(h, g);
out:
    e4_os_unlock(fs->alloc_lock);
    return err;
}

/* Decrements bg_used_dirs_count when an empty directory is converted into a symlink. */
int e4_dir_count_dec(struct e4_tx *h, uint32_t ino) {
    struct e4_fs *fs = h->fs;
    uint32_t g = (ino - 1) / fs->inodes_per_group;
    struct e4_group_desc *gd = e4_gd(fs, g);
    int err = 0;

    e4_os_lock_excl(fs->alloc_lock);
    if (e4_gd_used_dirs(fs, gd)) {
        gd_set_used_dirs(fs, gd, e4_gd_used_dirs(fs, gd) - 1);
        fs->dirs--;
        err = gd_dirty(h, g);
    }
    e4_os_unlock(fs->alloc_lock);
    return err;
}

/* the first block for a new file's data: after its group's inode table (flex_bg puts the
 * tables of several groups together; data then starts after the flex group's tables) */
uint64_t e4_data_goal(struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    uint32_t g = (in->ino - 1) / fs->inodes_per_group;
    if ((fs->incompat & E4_INCOMPAT_FLEX_BG) && fs->sb.s_log_groups_per_flex < 31) {
        uint32_t per = 1u << fs->sb.s_log_groups_per_flex;
        /* directories at the flex group's start, files spread a bit further */
        g = g / per * per + (e4_is_dir(in) ? 0 : (in->ino % per));
        if (g >= fs->groups)
            g = fs->groups - 1;
    }
    return e4_group_first_block(fs, g);
}
