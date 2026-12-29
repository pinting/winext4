/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Block maps, for files without extents, as in ext2 and ext3 (Linux fs/ext4/indirect.c). There
 * are 12 direct blocks, followed by single, double and triple indirect blocks. */

#include "e4_int.h"

/* Works out the offsets on the path to lblk. Returns the depth (1 to 4), or 0 if it's beyond the
 * end of the map. */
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

/* Returns how many blocks are covered by a missing pointer at the given level (0 being the
 * inode) of a path of the given depth. */
static uint64_t hole_span(struct e4_fs *fs, int depth, int level, const uint32_t off[4]) {
    uint64_t per = fs->block_size / 4, span = 1;
    for (int i = level + 1; i < depth; i++)
        span *= per;
    /* subtract the part of the missing subtree that's before lblk */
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
    /* ptr maps lblk. Extend this for as long as the pointers in this block are contiguous. */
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

/* Writing, based on ext4_ind_map_blocks and ext4_ind_truncate in Linux. Indirect blocks are
 * metadata, so they're journalled, and zeroed when they're allocated. Data blocks are allocated
 * in runs, each within a single pointer block. */

struct ipath {
    int depth;
    uint32_t off[4];
    uint64_t span;
    struct e4_buf *b[4];    /* b[l] is the pointer block at level l, starting at 1 */
};

static uint32_t *ip_arr(struct e4_inode *in, struct ipath *p, int level) {
    return level == 0 ? e4_raw(in)->i_block : (uint32_t *)p->b[level]->data;
}

static void ip_release(struct ipath *p) {
    for (int i = 1; i < 4; i++) {
        e4_brelse(p->b[i]);
        p->b[i] = NULL;
    }
}

static int ip_dirty(struct e4_tx *h, struct e4_inode *in, struct ipath *p, int level) {
    return level == 0 ? e4_inode_write(h, in) : e4_tx_dirty(h, p->b[level]);
}

static bool all_zero(const uint32_t *a, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        if (a[i])
            return false;
    return true;
}

/* Frees any empty pointer blocks on a path, starting from the deepest. Returns their number or
 * an error. */
static int ip_prune(struct e4_tx *h, struct e4_inode *in, struct ipath *p) {
    int freed = 0;

    for (int k = 3; k >= 1; k--) {
        if (!p->b[k])
            continue;
        if (!all_zero((const uint32_t *)p->b[k]->data, in->fs->block_size / 4))
            break;
        uint64_t blk = p->b[k]->blk;
        ip_arr(in, p, k - 1)[p->off[k - 1]] = 0;
        int err = ip_dirty(h, in, p, k - 1);
        e4_brelse(p->b[k]);
        p->b[k] = NULL;
        if (!err)
            err = e4_free_blocks(h, in, blk, 1);
        if (err)
            return err;
        freed++;
    }
    return freed;
}

/* There was no space for whatever the path was created for, so free its new pointer blocks
 * again. Returns the error. */
static int ip_undo(struct e4_tx *h, struct e4_inode *in, struct ipath *p, int err) {
    if (err == E4_ERR_NOSPC || err == E4_ERR_DQUOT) {
        int rc = ip_prune(h, in, p);
        if (rc > 0)
            rc = e4_inode_write(h, in);     /* to update its block count */
        if (rc < 0)
            err = rc;
    }
    ip_release(p);
    return err;
}

/* Goes down to lblk. If h is set, missing pointer blocks are allocated. Otherwise this returns 1
 * if one is missing. */
static int ip_walk(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, struct ipath *p) {
    struct e4_fs *fs = in->fs;
    e4_memset(p, 0, sizeof(*p));
    p->depth = ind_path(fs, lblk, p->off, &p->span);
    if (!p->depth)
        return E4_ERR_FBIG;
    for (int l = 0; l + 1 < p->depth; l++) {
        uint32_t *arr = ip_arr(in, p, l);
        uint32_t ptr = arr[p->off[l]];
        int err;
        if (ptr == 0) {
            if (!h)
                return 1;
            uint64_t goal = l ? p->b[l]->blk + 1 : e4_data_goal(in), blk;
            uint32_t got;
            err = e4_new_blocks(h, in, goal, 1, true, &blk, &got);
            if (err)
                return err;
            if (blk > 0xFFFFFFFFull) {
                e4_free_blocks(h, in, blk, 1);
                return E4_ERR_NOSPC;
            }
            err = e4_bnew(fs, blk, &p->b[l + 1]);
            if (!err)
                err = e4_tx_dirty(h, p->b[l + 1]);
            if (err) {
                e4_free_blocks(h, in, blk, 1);
                return err;
            }
            arr[p->off[l]] = (uint32_t)blk;
            err = ip_dirty(h, in, p, l);
            if (err)
                return err;
            continue;
        }
        if (ptr < fs->first_data_block || ptr >= fs->blocks)
            return e4_corrupt(fs, "block pointer out of range", in->ino);
        err = e4_bread(fs, ptr, &p->b[l + 1]);
        if (err)
            return err;
    }
    return 0;
}

int e4_ind_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, struct e4_map *m) {
    struct e4_fs *fs = in->fs;
    struct ipath p;
    int err = ip_walk(h, in, lblk, &p);
    if (err)
        return ip_undo(h, in, &p, err);
    int l = p.depth - 1;
    uint32_t *arr = ip_arr(in, &p, l), at = p.off[l];
    if (arr[at]) {
        ip_release(&p);
        return e4_corrupt(fs, "allocating a mapped block", in->ino);
    }
    uint32_t n = 1, limit = (uint32_t)e4_min(p.span, (uint64_t)len);
    while (n < limit && arr[at + n] == 0)
        n++;
    uint64_t goal;
    if (at > 0 && arr[at - 1])
        goal = arr[at - 1] + 1ull;
    else if (l > 0)
        goal = p.b[l]->blk + 1;
    else
        goal = e4_data_goal(in);
    uint64_t pblk;
    uint32_t got;
    err = e4_new_blocks(h, in, goal, n, false, &pblk, &got);
    if (!err && pblk + got > 0x100000000ull) {
        if (e4_free_blocks(h, in, pblk, got))
            e4_write_failed(fs, E4_ERR_NOSPC, "giving back blocks a block map can't hold");
        err = E4_ERR_NOSPC; /* block maps can only store 32-bit block numbers */
    }
    if (!err) {
        for (uint32_t i = 0; i < got; i++)
            arr[at + i] = (uint32_t)(pblk + i);
        err = ip_dirty(h, in, &p, l);
        ip_release(&p);
    } else
        err = ip_undo(h, in, &p, err);
    if (err)
        return err;
    m->lblk = lblk;
    m->pblk = pblk;
    m->len = got;
    m->kind = E4_MAP_DATA;
    return 0;
}

int e4_ind_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget) {
    struct e4_fs *fs = in->fs;
    uint64_t lblk = from, looked = 0;
    int err = 0;

    while (lblk < to) {
        if (*budget == 0)
            return 1;
        struct e4_map m;
        err = e4_ind_bmap(in, (uint32_t)lblk, (uint32_t)e4_min((uint64_t)to - lblk, (uint64_t)UINT32_MAX), &m);
        if (err)
            return err;
        if (m.kind == E4_MAP_HOLE) {
            if (m.len == 0)
                break;
            /* A pointer block without any pointers looks like a hole as well. These get left
             * behind when the volume is full. */
            struct ipath e;
            err = ip_walk(NULL, in, (uint32_t)lblk, &e);
            if (err == E4_ERR_FBIG)
                break;      /* beyond what a block map can hold */
            struct e4_buf *last = e.b[3] ? e.b[3] : e.b[2] ? e.b[2] : e.b[1];
            if (err >= 0 && last && last->blk != looked) {
                looked = last->blk;
                err = ip_prune(h, in, &e);
                if (err > 0)
                    (*budget)--;
            }
            ip_release(&e);
            if (err < 0)
                return err;
            err = 0;
            lblk += m.len;
            continue;
        }
        struct ipath p;
        err = ip_walk(NULL, in, (uint32_t)lblk, &p);
        if (err) {
            ip_release(&p);
            return err < 0 ? err : e4_corrupt(fs, "block map changed", in->ino);
        }
        int l = p.depth - 1;
        uint32_t *arr = ip_arr(in, &p, l);
        uint32_t n = (uint32_t)e4_min((uint64_t)m.len, (uint64_t)to - lblk);
        for (uint32_t i = 0; i < n; i++)
            arr[p.off[l] + i] = 0;
        err = ip_dirty(h, in, &p, l);
        if (!err)
            err = e4_free_blocks(h, in, m.pblk, n);
        /* Also free any pointer blocks that are now empty. */
        if (!err) {
            err = ip_prune(h, in, &p);
            if (err > 0)
                err = 0;
        }
        ip_release(&p);
        if (err)
            return err;
        (*budget)--;
        lblk += n;
    }
    return 0;
}
