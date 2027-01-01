/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Allocation of blocks (clusters) and inodes. This covers bitmaps, the group descriptors'
 * counters and checksums, flex_bg, bigalloc, and groups that get initialized lazily (uninit_bg
 * or metadata_csum). The last is based on Linux's ext4_init_block_bitmap and
 * ext4_init_inode_bitmap in fs/ext4/balloc.c and ialloc.c.
 *
 * The placement policy is a simplified version of the one in Linux. Data goes near the file's
 * last block or its inode's group. New directories are spread over groups with enough room, as
 * in the Orlov allocator, and files go into the group of their directory.
 *
 * Everything here runs inside a handle, with fs->alloc_lock held exclusively. */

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
/* e4_inode_loc reads this and the flags without a lock. The value only ever decreases, and
 * changing the high half first means that anybody reading in between never gets one that's too
 * large. */
static void gd_set_itable_unused(struct e4_fs *fs, struct e4_group_desc *gd, uint32_t v) {
    if (gd64(fs))
        __atomic_store_n((uint16_t *)(void *)&gd->bg_itable_unused_hi, (uint16_t)(v >> 16), __ATOMIC_RELEASE);
    __atomic_store_n((uint16_t *)(void *)&gd->bg_itable_unused_lo, (uint16_t)v, __ATOMIC_RELEASE);
}

static void gd_clear_flag(struct e4_group_desc *gd, uint16_t f) {
    __atomic_store_n((uint16_t *)(void *)&gd->bg_flags, (uint16_t)(gd->bg_flags & ~f), __ATOMIC_RELEASE);
}

static bool lazy_groups(struct e4_fs *fs) { return fs->csum || fs->gdt_csum; }

/* Called when a descriptor has changed. Updates its checksum and adds its block to the journal. */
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

/* Returns the number of descriptor blocks in a meta_bg group, like ext4_bg_num_gdb_meta in
 * Linux. */
static uint32_t meta_bg_gdb(struct e4_fs *fs, uint32_t group) {
    uint32_t idx = group % fs->desc_per_block;
    return (idx == 0 || idx == 1 || idx == fs->desc_per_block - 1) ? 1 : 0;
}

/* Returns the number of blocks used by the superblock and descriptors at the start of a group,
 * like ext4_num_base_meta_blocks in Linux. */
static uint32_t base_meta_blocks(struct e4_fs *fs, uint32_t group) {
    uint32_t n = e4_group_has_super(fs, group) ? 1 : 0;
    if (!(fs->incompat & E4_INCOMPAT_META_BG) || group / fs->desc_per_block < fs->sb.s_first_meta_bg) {
        if (n)
            n += fs->gdt_blocks + fs->sb.s_reserved_gdt_blocks;
    } else
        n += meta_bg_gdb(fs, group);
    if (group == 0 && fs->block_size == 1024 && fs->first_data_block == 0)
        n++; /* with bigalloc and 1 KiB blocks, block 0 is also part of group 0 */
    return n;
}

static bool range_before(const struct e4_range *a, const struct e4_range *b) { return a->start < b->start; }

static void range_sift(struct e4_range *a, uint32_t n, uint32_t i) {
    for (;;) {
        uint32_t c = 2 * i + 1;
        if (c >= n)
            return;
        if (c + 1 < n && range_before(&a[c], &a[c + 1]))
            c++;
        if (!range_before(&a[i], &a[c]))
            return;
        struct e4_range t = a[i];
        a[i] = a[c];
        a[c] = t;
        i = c;
    }
}

/* Lists the metadata that has a fixed place, for e4_blocks_ok. The bitmaps of neighbouring groups
 * usually follow each other, and so do their inode tables, so the list stays short. If two of them
 * are in the same place, *overlap is set to the block. */
int e4_meta_ranges(struct e4_fs *fs, uint64_t *overlap) {
    struct e4_range *a = NULL;
    uint32_t n = 0;

    /* the first pass only counts */
    for (int pass = 0; pass < 2; pass++) {
        struct e4_range last[4] = {{0, 0}, {0, 0}, {0, 0}, {0, 0}};
        n = 0;
        for (uint32_t g = 0; g < fs->groups; g++) {
            struct e4_group_desc *gd = e4_gd(fs, g);
            const struct e4_range r[4] = {
                {e4_group_first_block(fs, g), base_meta_blocks(fs, g)},
                {e4_gd_block_bitmap(fs, gd), 1},
                {e4_gd_inode_bitmap(fs, gd), 1},
                {e4_gd_inode_table(fs, gd), fs->inode_blocks_per_group},
            };
            for (int k = 0; k < 4; k++) {
                if (!r[k].count)
                    continue;
                if (last[k].count && last[k].start + last[k].count == r[k].start) {
                    last[k].count += r[k].count;
                    continue;
                }
                if (last[k].count) {
                    if (a)
                        a[n] = last[k];
                    n++;
                }
                last[k] = r[k];
            }
        }
        for (int k = 0; k < 4; k++)
            if (last[k].count) {
                if (a)
                    a[n] = last[k];
                n++;
            }
        if (!a && !(a = e4_os_alloc(e4_max(n, 1u) * sizeof(*a))))
            return E4_ERR_NOMEM;
    }

    for (uint32_t i = n / 2; i-- > 0;)
        range_sift(a, n, i);
    for (uint32_t end = n; end > 1; end--) {
        struct e4_range t = a[0];
        a[0] = a[end - 1];
        a[end - 1] = t;
        range_sift(a, end - 1, 0);
    }
    uint32_t used = 0;
    for (uint32_t i = 0; i < n; i++) {
        struct e4_range *l = used ? &a[used - 1] : NULL;
        if (l && a[i].start < l->start + l->count)
            *overlap = a[i].start;
        if (l && a[i].start <= l->start + l->count)
            l->count = e4_max(l->start + l->count, a[i].start + a[i].count) - l->start;
        else
            a[used++] = a[i];
    }
    fs->meta = a;
    fs->meta_count = used;
    return 0;
}

/* Whether a file can have these blocks, as Linux's block_validity does it. Damaged block maps
 * could otherwise make us write a file's data over the inode tables. */
bool e4_blocks_ok(struct e4_inode *in, uint64_t blk, uint64_t count) {
    struct e4_fs *fs = in->fs;
    uint32_t lo = 0, hi = fs->meta_count;

    if (blk < fs->first_data_block || blk >= fs->blocks || count > fs->blocks - blk)
        return false;
    if (in->ino == E4_BAD_INO || in->ino == E4_RESIZE_INO) /* these do have metadata */
        return true;
    /* find the first range ending after blk */
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (fs->meta[mid].start + fs->meta[mid].count <= blk)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo == fs->meta_count || fs->meta[lo].start >= blk + count;
}

static void mark_blocks(struct e4_fs *fs, uint8_t *bm, uint32_t group, uint64_t blk, uint64_t count) {
    uint64_t start = e4_group_first_block(fs, group), end = start + ((uint64_t)fs->clusters_per_group << fs->cluster_bits);
    for (uint64_t b = blk; b < blk + count; b++)
        if (b >= start && b < end)
            bm_set(bm, (uint32_t)((b - start) >> fs->cluster_bits));
}

/* Creates the block bitmap of a BLOCK_UNINIT group, like ext4_init_block_bitmap in Linux. */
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

static bool all_used(struct e4_fs *fs, const uint8_t *bm, uint32_t group, uint64_t blk, uint64_t count) {
    uint64_t start = e4_group_first_block(fs, group), end = start + ((uint64_t)fs->clusters_per_group << fs->cluster_bits);
    for (uint64_t b = e4_max(blk, start); b < e4_min(blk + count, end); b++)
        if (!bm_test(bm, (uint32_t)((b - start) >> fs->cluster_bits)))
            return false;
    return true;
}

/* Whether a bitmap has all of the metadata in its group marked as used. On volumes without
 * checksums this is all that tells us that it's damaged, and files would then get written over the
 * inode tables. With flex_bg, the group can also have the bitmaps and tables of its neighbours. */
static bool metadata_used(struct e4_fs *fs, uint32_t group, const uint8_t *bm) {
    uint32_t per = 1, first, base = base_meta_blocks(fs, group);

    if ((fs->incompat & E4_INCOMPAT_FLEX_BG) && fs->sb.s_log_groups_per_flex < 31)
        per = 1u << fs->sb.s_log_groups_per_flex;
    if (!all_used(fs, bm, group, e4_group_first_block(fs, group), base))
        return false;
    first = group / per * per;
    for (uint32_t g = first; g < fs->groups && g - first < per; g++) {
        struct e4_group_desc *gd = e4_gd(fs, g);
        if (!all_used(fs, bm, group, e4_gd_block_bitmap(fs, gd), 1) || !all_used(fs, bm, group, e4_gd_inode_bitmap(fs, gd), 1) ||
            !all_used(fs, bm, group, e4_gd_inode_table(fs, gd), fs->inode_blocks_per_group))
            return false;
    }
    return true;
}

/* Reads or creates a group's block bitmap. */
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
    if (!(e4_buf_flags(*out) & E4_BUF_VERIFIED)) {
        uint32_t c = fs->csum ? e4_csum_bitmap(fs, (*out)->data, fs->clusters_per_group / 8) : 0;
        uint32_t want = gd->bg_block_bitmap_csum_lo | (gd64(fs) ? (uint32_t)gd->bg_block_bitmap_csum_hi << 16 : 0);
        if (!gd64(fs))
            c &= 0xFFFF;
        bool right = !fs->csum || c == want;
        if (!right || !metadata_used(fs, group, (*out)->data)) {
            e4_brelse(*out);
            *out = NULL;
            return e4_corrupt(fs, right ? "metadata marked as free in the block bitmap" : "block bitmap checksum", group);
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
    /* the same as in Linux: 2%, up to 4096 */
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

/* Returns the number of clusters which aren't available to everybody, i.e. the root reserve and
 * the ones kept for trees. */
uint64_t e4_held_back(struct e4_fs *fs) {
    return (e4_sb_r_blocks(&fs->sb) >> fs->cluster_bits) + fs->tree_clusters;
}

/* Returns the number of clusters available for an allocation. This excludes any that are held
 * back or reserved for cached data, unless the allocation is for a tree. at_once also excludes
 * those waiting for a commit. Otherwise these might be the only ones left for the trees, which
 * couldn't use them. Called with alloc_lock held. */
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

/* i_blocks in units of 512 bytes, or in blocks with HUGE_FILE_FL */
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

/* Finds a run of free clusters in a bitmap. It begins at the first free one from start on,
 * wrapping around at the end, and is up to want clusters long. Skips clusters freed by
 * uncommitted transactions. */
static bool find_run(struct e4_fs *fs, uint32_t group, const uint8_t *bm, uint32_t n, uint32_t start, uint32_t want,
                     uint32_t *first, uint32_t *len) {
    const uint8_t *p0 = NULL, *p1 = NULL, *p2 = NULL;
    bool has_pend = false;

    if (fs->pend[0]) {
        e4_os_lock_shared(fs->txlist_lock);
        uint8_t gbit = (uint8_t)(1u << (group & 7));
        if ((fs->pend_all[0][group >> 3] | fs->pend_all[1][group >> 3] | fs->pend_all[2][group >> 3]) & gbit) {
            /* all free clusters in this group are blocked, see e4_tx_pending_free */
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

/* Allocates up to want blocks near goal. *got is at least 1 on success. With bigalloc this
 * allocates whole clusters, and pblk has the same offset within its cluster as goal. tree means
 * that this is for the file's extent tree or block map, which are allowed to use the clusters
 * held back for them. */
int e4_new_blocks(struct e4_tx *h, struct e4_inode *in, uint64_t goal, uint32_t want, bool tree, uint64_t *pblk,
                  uint32_t *got) {
    struct e4_fs *fs = h->fs;
    uint32_t cbits = fs->cluster_bits, cmask = (1u << cbits) - 1;
    int err = 0;

    if (want == 0)
        want = 1;
    uint32_t in_cluster = (uint32_t)((goal - fs->first_data_block) & cmask);
    /* The goal can be past the end of the volume, if the offset is far beyond the last block of
     * a sparse file. We still need its offset within the cluster. */
    if (goal < fs->first_data_block || goal >= fs->blocks)
        goal = fs->first_data_block + in_cluster;
    uint32_t want_c = (in_cluster + want + cmask) >> cbits;

    /* Without RO_COMPAT_HUGE_FILE, i_blocks is a 32-bit 512-byte sector count (2 TiB cap). */
    if (in && !e4_ro_compat(fs, E4_RO_COMPAT_HUGE_FILE)) {
        uint64_t csect = 1ull << (cbits + fs->block_bits - 9);
        uint64_t cur = e4_inode_iblocks(in);
        if (cur >= 0xFFFFFFFFull || (0xFFFFFFFFull - cur) < csect)
            return E4_ERR_FBIG;
        uint64_t max_c = (0xFFFFFFFFull - cur) / csect;
        if (want_c > max_c) {
            want_c = (uint32_t)max_c;
            uint64_t max_blocks = ((uint64_t)want_c << cbits) - in_cluster;
            if (want > max_blocks)
                want = (uint32_t)max_blocks;
        }
    }

    /* Check the quota for the whole request. If that's too much, go up to the limit one cluster
     * at a time. */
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
            continue; /* skip damaged groups */
        }
        if (err)
            break;
        uint32_t n = e4_group_clusters(fs, g), start = 0, first, len;
        if (n && e4_group_first_block(fs, g) + ((uint64_t)n << cbits) > fs->blocks)
            n--; /* the volume ends partway through a cluster */
        if (k == 0)
            start = (uint32_t)((goal - e4_group_first_block(fs, g)) >> cbits);
        if (start >= n)
            start = 0;
        if (!find_run(fs, g, b->data, n, start, want_c, &first, &len)) {
            e4_brelse(b);
            continue;
        }
        if (len > e4_gd_free_blocks(fs, gd)) {
            e4_brelse(b);
            e4_corrupt(fs, "more free blocks in the bitmap than in the group's descriptor", g);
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
        /* With bigalloc, a block keeps its offset within the cluster, i.e. lblk and pblk are the
         * same modulo the cluster size. */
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

/* Frees the clusters covering [pblk, pblk + count). With bigalloc it's up to the caller to deal
 * with partially used clusters. */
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
        /* Do this first as it can fail. A cluster marked as free in the bitmap but not blocked
         * here could be reused too early. */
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
    /* Drop cached copies, as the blocks might end up as another file's data. */
    e4_bforget(fs, pblk, count);
    charge(in, -freed);
    return err;
}

/* ------------------------------------------------------------------------
 * Inodes
 * ------------------------------------------------------------------------ */

/* Chooses the group for a new inode, based on Linux's find_group_orlov and find_group_other. */
static uint32_t pick_group(struct e4_fs *fs, uint32_t parent_group, bool dir, bool top) {
    uint32_t ng = fs->groups;
    uint64_t avg_inodes = fs->free_inodes / ng, avg_clusters = fs->free_clusters / ng;
    uint64_t avg_dirs = fs->dirs / ng;

    if (dir && top) {
        /* Spread out top-level directories. Out of the groups with at least the average number
         * of free inodes and clusters, use the one with the fewest directories. Start after the
         * last one chosen. */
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
        /* Stay near the parent, but avoid groups with too many directories. */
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
        /* Try a quadratic hash over the groups, as in Linux, and then all of them in order. */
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

/* Whether an inode that the bitmap has as free belongs to a file, which means that the bitmap is
 * damaged. Only needed if there are no checksums. An inode table that hasn't been cleared yet can
 * have inodes left over from an older file system. */
static int belongs_to_file(struct e4_fs *fs, uint32_t group, uint32_t index, bool *used) {
    struct e4_group_desc *gd = e4_gd(fs, group);
    uint64_t byte = (uint64_t)index * fs->inode_size;
    struct e4_buf *b;
    int err;

    *used = false;
    if (fs->csum || (fs->gdt_csum && !(gd->bg_flags & E4_BG_INODE_ZEROED)))
        return 0;
    err = e4_bread(fs, e4_gd_inode_table(fs, gd) + (byte >> fs->block_bits), &b);
    if (err)
        return err;
    *used = ((const struct e4_inode_raw *)(b->data + (byte & (fs->block_size - 1))))->i_links_count != 0;
    e4_brelse(b);
    return 0;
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
        bool used;
        err = belongs_to_file(fs, g, found, &used);
        if (err || used) {
            e4_brelse(b);
            if (err)
                break;
            e4_corrupt(fs, "an inode in use is marked as free in the bitmap", (uint64_t)g * fs->inodes_per_group + found + 1);
            continue;
        }
        /* Initialize a group's block bitmap before its first inode. Linux does this as well, so
         * that the count of free blocks is correct. */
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

/* Decrements bg_used_dirs_count when an empty directory is converted to a symlink. */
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

/* Returns where a new file's data should start, i.e. after the inode table of its group. flex_bg
 * puts the tables of several groups together, so in that case use the end of all of them. */
uint64_t e4_data_goal(struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    uint32_t g = (in->ino - 1) / fs->inodes_per_group;
    if ((fs->incompat & E4_INCOMPAT_FLEX_BG) && fs->sb.s_log_groups_per_flex < 31) {
        uint32_t per = 1u << fs->sb.s_log_groups_per_flex;
        /* directories go to the start of the flex group, and files are spread out */
        g = g / per * per + (e4_is_dir(in) ? 0 : (in->ino % per));
        if (g >= fs->groups)
            g = fs->groups - 1;
    }
    return e4_group_first_block(fs, g);
}
