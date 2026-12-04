/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Block maps of files without extents (ext2/ext3 style, Linux fs/ext4/indirect.c):
 * 12 direct blocks, then single, double and triple indirect blocks. */

#include "e4_int.h"

/* the path of offsets to lblk; returns the depth (1-4) or 0 if beyond the map */
static int ind_path(struct e4_fs *fs, uint32_t lblk, uint32_t off[4], uint64_t *span) {
    uint64_t per = fs->block_size / 4, l = lblk;

    if (l < E4_NDIR_BLOCKS) {
        off[0] = (uint32_t)l;
        *span = E4_NDIR_BLOCKS - l;
        return 1;
    }
    l -= E4_NDIR_BLOCKS;
    if (l < per) {
        off[0] = E4_IND_BLOCK;
        off[1] = (uint32_t)l;
        *span = per - l;
        return 2;
    }
    l -= per;
    if (l < per * per) {
        off[0] = E4_DIND_BLOCK;
        off[1] = (uint32_t)(l / per);
        off[2] = (uint32_t)(l % per);
        *span = per - off[2];
        return 3;
    }
    l -= per * per;
    if (l < per * per * per) {
        off[0] = E4_TIND_BLOCK;
        off[1] = (uint32_t)(l / (per * per));
        off[2] = (uint32_t)(l / per % per);
        off[3] = (uint32_t)(l % per);
        *span = per - off[3];
        return 4;
    }
    return 0;
}

/* how many blocks a missing pointer at level i (0 = in the inode) of a depth-d path covers */
static uint64_t hole_span(struct e4_fs *fs, int depth, int level, const uint32_t off[4]) {
    uint64_t per = fs->block_size / 4, span = 1;
    for (int i = level + 1; i < depth; i++)
        span *= per;
    /* minus what is already behind us inside the missing subtree */
    uint64_t done = 0, mul = 1;
    for (int i = depth - 1; i > level; i--) {
        done += off[i] * mul;
        mul *= per;
    }
    return span - done;
}

int e4_ind_bmap(struct e4_inode *in, uint32_t lblk, uint32_t max, struct e4_map *out) {
    struct e4_fs *fs = in->fs;
    uint32_t off[4];
    uint64_t span;
    int depth = ind_path(fs, lblk, off, &span);
    uint32_t ptr;
    struct e4_buf *b = NULL;
    int err;

    out->lblk = lblk;
    if (!depth) {
        out->kind = E4_MAP_HOLE;
        out->pblk = 0;
        out->len = max;
        return 0;
    }
    ptr = e4_raw(in)->i_block[off[0]];
    for (int level = 0;; level++) {
        if (ptr == 0) {
            e4_brelse(b);
            out->kind = E4_MAP_HOLE;
            out->pblk = 0;
            out->len = (uint32_t)e4_min(hole_span(fs, depth, level, off), (uint64_t)max);
            return 0;
        }
        if (ptr < fs->first_data_block || ptr >= fs->blocks) {
            e4_brelse(b);
            return e4_corrupt(fs, "block pointer out of range", in->ino);
        }
        if (level == depth - 1)
            break;
        struct e4_buf *nb;
        err = e4_bread(fs, ptr, &nb);
        e4_brelse(b);
        if (err)
            return err;
        b = nb;
        ptr = e4_le32(b->data + 4 * off[level + 1]);
    }
    /* ptr maps lblk; extend over contiguous pointers in the same block */
    out->kind = E4_MAP_DATA;
    out->pblk = ptr;
    out->len = 1;
    uint32_t limit = (uint32_t)e4_min(span, (uint64_t)max);
    const uint32_t *arr = b ? (const uint32_t *)b->data : e4_raw(in)->i_block;
    uint32_t base = off[depth - 1];
    while (out->len < limit) {
        uint32_t p = arr[base + out->len];
        if (p != ptr + out->len || p >= fs->blocks)
            break;
        out->len++;
    }
    e4_brelse(b);
    return 0;
}
