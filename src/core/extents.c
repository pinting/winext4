/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Extent trees (the format of Alex Tomas' extents, Linux fs/ext4/extents.c): lookup.
 * Every node read is checked (magic, counts, depth, ordering, checksum). */

#include "e4_int.h"

static inline uint64_t ext_pblk(const struct e4_extent *e) {
    return ((uint64_t)e->ee_start_hi << 32) | e->ee_start_lo;
}

static inline uint64_t idx_pblk(const struct e4_extent_idx *i) {
    return ((uint64_t)i->ei_leaf_hi << 32) | i->ei_leaf_lo;
}

static inline uint32_t ext_len(const struct e4_extent *e) {
    return e->ee_len <= E4_EXT_INIT_MAX_LEN ? e->ee_len : e->ee_len - E4_EXT_INIT_MAX_LEN;
}

static inline bool ext_unwritten(const struct e4_extent *e) {
    return e->ee_len > E4_EXT_INIT_MAX_LEN;
}

int e4_ext_check_header(struct e4_inode *in, const struct e4_extent_header *eh, unsigned room, int depth) {
    unsigned max = (room - sizeof(*eh)) / sizeof(struct e4_extent);
    if (eh->eh_magic != E4_EXT_MAGIC)
        return e4_corrupt(in->fs, "extent header magic", in->ino);
    if (eh->eh_max == 0 || eh->eh_max > max || eh->eh_entries > eh->eh_max)
        return e4_corrupt(in->fs, "extent header counts", in->ino);
    if (eh->eh_depth > E4_EXT_MAX_DEPTH || (depth >= 0 && eh->eh_depth != depth))
        return e4_corrupt(in->fs, "extent tree depth", in->ino);
    return 0;
}

/* checks the entries of a node: ordered, inside the file system, extents not overlapping */
static int check_entries(struct e4_inode *in, const struct e4_extent_header *eh) {
    struct e4_fs *fs = in->fs;
    if (eh->eh_depth == 0) {
        const struct e4_extent *e = (const void *)(eh + 1);
        uint64_t next = 0;
        for (unsigned i = 0; i < eh->eh_entries; i++) {
            uint64_t p = ext_pblk(&e[i]);
            uint32_t len = ext_len(&e[i]);
            if (len == 0 || p < fs->first_data_block || p >= fs->blocks || len > fs->blocks - p ||
                (uint64_t)e[i].ee_block < next || (uint64_t)e[i].ee_block + len > (1ull << 32))
                return e4_corrupt(fs, "extent", in->ino);
            next = (uint64_t)e[i].ee_block + len;
        }
    } else {
        const struct e4_extent_idx *x = (const void *)(eh + 1);
        for (unsigned i = 0; i < eh->eh_entries; i++) {
            uint64_t p = idx_pblk(&x[i]);
            if (p < fs->first_data_block || p >= fs->blocks || (i && x[i].ei_block <= x[i - 1].ei_block))
                return e4_corrupt(fs, "extent index", in->ino);
        }
    }
    return 0;
}

int e4_ext_bmap(struct e4_inode *in, uint32_t lblk, uint32_t max, struct e4_map *out) {
    struct e4_fs *fs = in->fs;
    const struct e4_extent_header *eh = (const void *)e4_raw(in)->i_block;
    struct e4_buf *b = NULL;
    uint32_t next_start = UINT32_MAX; /* first mapped block after lblk seen so far (bounds holes) */
    int err, depth;

    err = e4_ext_check_header(in, eh, sizeof(e4_raw(in)->i_block), -1);
    if (err)
        return err;
    depth = eh->eh_depth;
    err = check_entries(in, eh);
    if (err)
        return err;

    while (eh->eh_depth > 0) {
        const struct e4_extent_idx *x = (const void *)(eh + 1);
        int lo = 0, hi = eh->eh_entries - 1, pick = -1;
        if (eh->eh_entries == 0) {
            e4_brelse(b);
            return e4_corrupt(fs, "empty extent index node", in->ino);
        }
        /* the last index whose start is <= lblk (the first one covers everything before it) */
        while (lo <= hi) {
            int mid = (lo + hi) / 2;
            if (x[mid].ei_block <= lblk) {
                pick = mid;
                lo = mid + 1;
            } else
                hi = mid - 1;
        }
        if (pick < 0)
            pick = 0;
        if (pick + 1 < eh->eh_entries && x[pick + 1].ei_block < next_start)
            next_start = x[pick + 1].ei_block;
        uint64_t child = idx_pblk(&x[pick]);
        struct e4_buf *nb;
        err = e4_bread(fs, child, &nb);
        e4_brelse(b);
        if (err)
            return err;
        b = nb;
        eh = (const void *)b->data;
        depth--;
        err = e4_ext_check_header(in, eh, fs->block_size, depth);
        if (!err && !(b->flags & E4_BUF_VERIFIED)) {
            if (!e4_csum_extent_ok(fs, in->csum_seed, b->data))
                err = e4_corrupt(fs, "extent block checksum", child);
            else
                err = check_entries(in, eh);
            if (!err)
                __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        }
        if (err) {
            e4_brelse(b);
            return err;
        }
    }

    const struct e4_extent *e = (const void *)(eh + 1);
    int lo = 0, hi = eh->eh_entries - 1, pick = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (e[mid].ee_block <= lblk) {
            pick = mid;
            lo = mid + 1;
        } else
            hi = mid - 1;
    }
    out->lblk = lblk;
    if (pick >= 0 && lblk - e[pick].ee_block < ext_len(&e[pick])) {
        uint32_t into = lblk - e[pick].ee_block;
        out->pblk = ext_pblk(&e[pick]) + into;
        out->len = e4_min(ext_len(&e[pick]) - into, max);
        out->kind = ext_unwritten(&e[pick]) ? E4_MAP_UNWRITTEN : E4_MAP_DATA;
    } else {
        if (pick + 1 < eh->eh_entries && e[pick + 1].ee_block < next_start)
            next_start = e[pick + 1].ee_block;
        out->pblk = 0;
        out->kind = E4_MAP_HOLE;
        out->len = (uint32_t)e4_min((uint64_t)next_start - lblk, (uint64_t)max);
        if (out->len == 0)
            out->len = 1;
    }
    e4_brelse(b);
    return 0;
}
