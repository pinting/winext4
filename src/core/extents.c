/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Extent trees, in the format of Alex Tomas' extents (Linux fs/ext4/extents.c). This part is for
 * lookups. Every node we read is checked: magic number, counts, depth, order and checksum. */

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

/* Checks that a node's entries are in order, that extents don't overlap, and that a file can have
 * these blocks. The last block number is reserved, see EXT_MAX_BLOCKS in Linux. */
static int check_entries(struct e4_inode *in, const struct e4_extent_header *eh) {
    struct e4_fs *fs = in->fs;
    if (eh->eh_depth == 0) {
        const struct e4_extent *e = (const void *)(eh + 1);
        uint64_t next = 0;
        for (unsigned i = 0; i < eh->eh_entries; i++) {
            uint64_t p = ext_pblk(&e[i]);
            uint32_t len = ext_len(&e[i]);
            if (len == 0 || !e4_blocks_ok(in, p, len) || (uint64_t)e[i].ee_block < next ||
                (uint64_t)e[i].ee_block + len > UINT32_MAX)
                return e4_corrupt(fs, "extent", in->ino);
            next = (uint64_t)e[i].ee_block + len;
        }
    } else {
        const struct e4_extent_idx *x = (const void *)(eh + 1);
        for (unsigned i = 0; i < eh->eh_entries; i++) {
            uint64_t p = idx_pblk(&x[i]);
            if (!e4_blocks_ok(in, p, 1) || (i && x[i].ei_block <= x[i - 1].ei_block))
                return e4_corrupt(fs, "extent index", in->ino);
        }
    }
    return 0;
}

int e4_ext_bmap(struct e4_inode *in, uint32_t lblk, uint32_t max, struct e4_map *out) {
    struct e4_fs *fs = in->fs;
    const struct e4_extent_header *eh = (const void *)e4_raw(in)->i_block;
    struct e4_buf *b = NULL;
    uint32_t next_start = UINT32_MAX; /* the first mapped block after lblk found so far, which is where a hole ends */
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
        /* Find the last entry starting at or before lblk. The first one covers everything before
         * it. */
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
        if (!err && !(e4_buf_flags(b) & E4_BUF_VERIFIED)) {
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

/* ------------------------------------------------------------------------
 * Writing, based on Linux's ext4_ext_insert_extent, ext4_ext_split, ext4_ext_grow_indepth and
 * ext4_ext_remove_space
 *
 * We work on a path from the root to a leaf. A full node is split at the point of insertion, so
 * that appending fills nodes completely. A full root is moved to a new block, and empty nodes
 * are freed. A root with a single small child takes over its entries.
 * ------------------------------------------------------------------------ */

struct xnode {
    struct e4_buf *b;               /* NULL for the root, which is in i_block */
    struct e4_extent_header *eh;
    int pos;                        /* index of the entry on the path, or -1 if it's before the first one */
};

struct xpath {
    struct xnode n[E4_EXT_MAX_DEPTH + 1];
    int depth;
};

/* Every type of entry starts with its first logical block. */
static inline uint32_t *entry_key(struct e4_extent_header *eh, int i) {
    return (uint32_t *)((uint8_t *)(eh + 1) + (size_t)i * 12);
}

static void xpath_release(struct xpath *p) {
    for (int i = 0; i <= p->depth; i++) {
        e4_brelse(p->n[i].b);
        p->n[i].b = NULL;
    }
}

/* Returns the last entry whose key is at most lblk, or -1. */
static int node_search(struct e4_extent_header *eh, uint32_t lblk) {
    int lo = 0, hi = eh->eh_entries - 1, pick = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (*entry_key(eh, mid) <= lblk) {
            pick = mid;
            lo = mid + 1;
        } else
            hi = mid - 1;
    }
    return pick;
}

static int xpath_find(struct e4_inode *in, uint32_t lblk, struct xpath *p) {
    struct e4_fs *fs = in->fs;
    struct e4_extent_header *eh = (void *)e4_raw(in)->i_block;
    int err;

    e4_memset(p, 0, sizeof(*p));
    err = e4_ext_check_header(in, eh, sizeof(e4_raw(in)->i_block), -1);
    if (!err)
        err = check_entries(in, eh);
    if (err)
        return err;
    p->depth = eh->eh_depth;
    p->n[0].eh = eh;
    for (int level = 0;; level++) {
        struct xnode *x = &p->n[level];
        x->pos = node_search(x->eh, lblk);
        if (level == p->depth)
            return 0;
        if (x->eh->eh_entries == 0) {
            p->depth = level;
            xpath_release(p);
            return e4_corrupt(fs, "empty extent index node", in->ino);
        }
        int at = x->pos < 0 ? 0 : x->pos;
        x->pos = at;
        uint64_t child = idx_pblk((struct e4_extent_idx *)entry_key(x->eh, at));
        struct e4_buf *b;
        err = e4_bread(fs, child, &b);
        if (err) {
            p->depth = level;
            xpath_release(p);
            return err;
        }
        p->n[level + 1].b = b;
        p->n[level + 1].eh = (void *)b->data;
        err = e4_ext_check_header(in, (void *)b->data, fs->block_size, p->depth - level - 1);
        if (!err && !(e4_buf_flags(b) & E4_BUF_VERIFIED)) {
            if (!e4_csum_extent_ok(fs, in->csum_seed, b->data))
                err = e4_corrupt(fs, "extent block checksum", child);
            else
                err = check_entries(in, (void *)b->data);
            if (!err)
                __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        }
        if (err) {
            p->depth = level + 1;
            xpath_release(p);
            return err;
        }
    }
}

/* Returns the first key in a later node, after the path's entry in the leaf, or UINT32_MAX. */
static uint32_t xpath_next_key(struct xpath *p) {
    for (int l = p->depth - 1; l >= 0; l--)
        if (p->n[l].pos + 1 < p->n[l].eh->eh_entries)
            return *entry_key(p->n[l].eh, p->n[l].pos + 1);
    return UINT32_MAX;
}

/* Called when a node has changed. Blocks get their checksum updated and are added to the
 * journal. The root is written along with the inode. */
static int node_dirty(struct e4_tx *h, struct e4_inode *in, struct xnode *x) {
    if (!x->b)
        return e4_inode_write(h, in);
    e4_csum_extent_set(in->fs, in->csum_seed, x->b->data);
    return e4_tx_dirty(h, x->b);
}

/* Updates the keys above a node whose first key has changed. */
static int fix_keys(struct e4_tx *h, struct e4_inode *in, struct xpath *p, int level) {
    for (int l = level; l > 0; l--) {
        struct xnode *up = &p->n[l - 1];
        uint32_t k = *entry_key(p->n[l].eh, 0);
        if (*entry_key(up->eh, up->pos) == k)
            break;
        *entry_key(up->eh, up->pos) = k;
        int err = node_dirty(h, in, up);
        if (err)
            return err;
        if (up->pos != 0)
            break;
    }
    return 0;
}

static void node_insert(struct e4_extent_header *eh, int at, const void *entry) {
    uint8_t *base = (uint8_t *)(eh + 1);
    e4_memmove(base + (size_t)(at + 1) * 12, base + (size_t)at * 12, (size_t)(eh->eh_entries - at) * 12);
    e4_memcpy(base + (size_t)at * 12, entry, 12);
    eh->eh_entries++;
}

static void node_delete(struct e4_extent_header *eh, int at) {
    uint8_t *base = (uint8_t *)(eh + 1);
    e4_memmove(base + (size_t)at * 12, base + (size_t)(at + 1) * 12, (size_t)(eh->eh_entries - at - 1) * 12);
    eh->eh_entries--;
    e4_memset(base + (size_t)eh->eh_entries * 12, 0, 12);
}

static uint64_t meta_goal(struct e4_inode *in, struct xpath *p) {
    for (int l = p->depth; l >= 0; l--)
        if (p->n[l].b)
            return p->n[l].b->blk + 1;
    return e4_data_goal(in);
}

/* Creates an empty node of depth d. */
static int new_node(struct e4_tx *h, struct e4_inode *in, uint64_t goal, int d, struct e4_buf **out) {
    struct e4_fs *fs = in->fs;
    uint64_t blk;
    uint32_t got;
    goal &= ~(uint64_t)((1u << fs->cluster_bits) - 1);
    int err = e4_new_blocks(h, in, goal, 1, true, &blk, &got);
    if (err)
        return err;
    err = e4_bnew(fs, blk, out);
    if (err) {
        e4_free_blocks(h, in, blk, 1);
        return err;
    }
    struct e4_extent_header *eh = (void *)(*out)->data;
    eh->eh_magic = E4_EXT_MAGIC;
    eh->eh_entries = 0;
    eh->eh_max = (uint16_t)((fs->block_size - sizeof(*eh)) / 12);
    eh->eh_depth = (uint16_t)d;
    eh->eh_generation = 0;
    __atomic_or_fetch(&(*out)->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    return 0;
}

/* The root is full, so move its entries to a new block below it. */
static int grow_root(struct e4_tx *h, struct e4_inode *in, struct xpath *p) {
    struct e4_extent_header *root = p->n[0].eh;
    struct e4_buf *b;
    int err = new_node(h, in, meta_goal(in, p), root->eh_depth, &b);
    if (err)
        return err;
    struct e4_extent_header *eh = (void *)b->data;
    e4_memcpy(eh + 1, root + 1, (size_t)root->eh_entries * 12);
    eh->eh_entries = root->eh_entries;
    e4_csum_extent_set(in->fs, in->csum_seed, b->data);
    err = e4_tx_dirty(h, b);
    if (!err) {
        struct e4_extent_idx idx = {0};
        idx.ei_block = eh->eh_entries ? *entry_key(eh, 0) : 0;
        idx.ei_leaf_lo = (uint32_t)b->blk;
        idx.ei_leaf_hi = (uint16_t)(b->blk >> 32);
        e4_memset(root + 1, 0, (size_t)root->eh_max * 12);
        e4_memcpy(root + 1, &idx, 12);
        root->eh_entries = 1;
        root->eh_depth++;
        err = e4_inode_write(h, in);
    }
    e4_brelse(b);
    return err;
}

/* Splits a full node other than the root. Its parent has to have room. */
static int split_node(struct e4_tx *h, struct e4_inode *in, struct xpath *p, int level) {
    struct xnode *x = &p->n[level], *up = &p->n[level - 1];
    struct e4_extent_header *eh = x->eh;
    int n = eh->eh_entries;
    int at = x->pos + 1; /* the position for the next entry */
    if (at < 1)
        at = 1;
    if (at > n - 1)
        at = n - 1;
    struct e4_buf *b;
    int err = new_node(h, in, x->b->blk + 1, eh->eh_depth, &b);
    if (err)
        return err;
    struct e4_extent_header *nh = (void *)b->data;
    e4_memcpy(nh + 1, entry_key(eh, at), (size_t)(n - at) * 12);
    nh->eh_entries = (uint16_t)(n - at);
    e4_memset(entry_key(eh, at), 0, (size_t)(n - at) * 12);
    eh->eh_entries = (uint16_t)at;
    struct e4_extent_idx idx = {0};
    idx.ei_block = *entry_key(nh, 0);
    idx.ei_leaf_lo = (uint32_t)b->blk;
    idx.ei_leaf_hi = (uint16_t)(b->blk >> 32);
    node_insert(up->eh, up->pos + 1, &idx);
    e4_csum_extent_set(in->fs, in->csum_seed, b->data);
    err = e4_tx_dirty(h, b);
    if (!err)
        err = node_dirty(h, in, x);
    if (!err)
        err = node_dirty(h, in, up);
    e4_brelse(b);
    return err;
}

/* Makes room in the leaf containing lblk. This splits one level per call. Returns 1 if the
 * caller has to look up the path again. */
static int make_room(struct e4_tx *h, struct e4_inode *in, struct xpath *p) {
    int l = p->depth;
    while (l >= 0 && p->n[l].eh->eh_entries >= p->n[l].eh->eh_max)
        l--;
    if (l == p->depth)
        return 0;
    if (l < 0) {
        if (p->depth >= E4_EXT_MAX_DEPTH)
            return e4_corrupt(in->fs, "extent tree too deep", in->ino);
        int err = grow_root(h, in, p);
        return err ? err : 1;
    }
    int err = split_node(h, in, p, l + 1);
    return err ? err : 1;
}

static bool can_merge(const struct e4_extent *a, const struct e4_extent *b) {
    /* Whether b directly follows a both logically and on disk, is in the same state, and the
     * result isn't too long. */
    if (ext_unwritten(a) != ext_unwritten(b))
        return false;
    if ((uint64_t)a->ee_block + ext_len(a) != b->ee_block || ext_pblk(a) + ext_len(a) != ext_pblk(b))
        return false;
    uint32_t max = ext_unwritten(a) ? E4_EXT_UNWRITTEN_MAX_LEN : E4_EXT_INIT_MAX_LEN;
    return ext_len(a) + ext_len(b) <= max;
}

static void ext_set(struct e4_extent *e, uint32_t lblk, uint64_t pblk, uint32_t len, bool unwritten) {
    e->ee_block = lblk;
    e->ee_len = (uint16_t)(unwritten ? len + E4_EXT_INIT_MAX_LEN : len);
    e->ee_start_lo = (uint32_t)pblk;
    e->ee_start_hi = (uint16_t)(pblk >> 32);
}

int e4_ext_insert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint64_t pblk, uint32_t len, bool unwritten) {
    struct xpath p;
    int err;

    while (len) {
        uint32_t max = unwritten ? E4_EXT_UNWRITTEN_MAX_LEN : E4_EXT_INIT_MAX_LEN;
        uint32_t n = e4_min(len, max);
        struct e4_extent ne;
        ext_set(&ne, lblk, pblk, n, unwritten);
        for (;;) {
            err = xpath_find(in, lblk, &p);
            if (err)
                return err;
            struct xnode *leaf = &p.n[p.depth];
            struct e4_extent *e = (void *)(leaf->eh + 1);
            int pos = leaf->pos, cnt = leaf->eh->eh_entries;
            if (pos >= 0 && (uint64_t)e[pos].ee_block + ext_len(&e[pos]) > lblk) {
                xpath_release(&p);
                return e4_corrupt(in->fs, "inserting an extent over a mapped block", in->ino);
            }
            if ((pos + 1 < cnt && e[pos + 1].ee_block < lblk + n) ||
                (pos + 1 >= cnt && xpath_next_key(&p) < lblk + n)) {
                xpath_release(&p);
                return e4_corrupt(in->fs, "inserting an extent over a mapped block", in->ino);
            }
            /* they can be merged */
            if (pos >= 0 && can_merge(&e[pos], &ne)) {
                uint32_t total = ext_len(&e[pos]) + n;
                if (pos + 1 < cnt && (uint64_t)e[pos].ee_block + total == e[pos + 1].ee_block &&
                    ext_pblk(&e[pos]) + total == ext_pblk(&e[pos + 1]) && ext_unwritten(&e[pos + 1]) == unwritten &&
                    total + ext_len(&e[pos + 1]) <= max) {
                    total += ext_len(&e[pos + 1]);
                    node_delete(leaf->eh, pos + 1);
                }
                ext_set(&e[pos], e[pos].ee_block, ext_pblk(&e[pos]), total, unwritten);
                err = node_dirty(h, in, leaf);
                xpath_release(&p);
                if (err)
                    return err;
                break;
            }
            if (pos + 1 < cnt && can_merge(&ne, &e[pos + 1])) {
                ext_set(&e[pos + 1], lblk, pblk, n + ext_len(&e[pos + 1]), unwritten);
                err = node_dirty(h, in, leaf);
                if (!err && pos + 1 == 0)
                    err = fix_keys(h, in, &p, p.depth);
                xpath_release(&p);
                if (err)
                    return err;
                break;
            }
            if (cnt >= leaf->eh->eh_max) {
                err = make_room(h, in, &p);
                xpath_release(&p);
                if (err < 0)
                    return err;
                continue;
            }
            node_insert(leaf->eh, pos + 1, &ne);
            err = node_dirty(h, in, leaf);
            if (!err && pos + 1 == 0)
                err = fix_keys(h, in, &p, p.depth);
            xpath_release(&p);
            if (err)
                return err;
            break;
        }
        lblk += n;
        pblk += n;
        len -= n;
    }
    return 0;
}

/* If the root has a single child whose entries fit into the root, move them there. */
static int collapse_root(struct e4_tx *h, struct e4_inode *in) {
    struct e4_extent_header *root = (void *)e4_raw(in)->i_block;
    while (root->eh_depth > 0 && root->eh_entries == 1) {
        struct e4_extent_idx *x = (void *)(root + 1);
        uint64_t blk = idx_pblk(x);
        struct e4_buf *b;
        int err = e4_bread(in->fs, blk, &b);
        if (err)
            return err;
        struct e4_extent_header *ch = (void *)b->data;
        if (ch->eh_magic != E4_EXT_MAGIC || ch->eh_entries > root->eh_max || ch->eh_depth != root->eh_depth - 1) {
            e4_brelse(b);
            return 0;
        }
        e4_memcpy(root + 1, ch + 1, (size_t)ch->eh_entries * 12);
        root->eh_entries = ch->eh_entries;
        root->eh_depth = ch->eh_depth;
        e4_brelse(b);
        err = e4_free_blocks(h, in, blk, 1);
        if (!err)
            err = e4_inode_write(h, in);
        if (err)
            return err;
    }
    return 0;
}

/* Marks unwritten blocks as written after they've received their data. This covers the first
 * *done of the len blocks at lblk, limited to what's in the same extent. Nothing is removed
 * along the way, and after each step the tree still describes the same data. So any step can
 * fail, for instance because there's no space for a tree block. */
int e4_ext_convert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, uint32_t *done) {
    struct xpath p;
    bool grown = false;

    for (;;) {
        int err = xpath_find(in, lblk, &p);
        if (err)
            return err;
        struct xnode *leaf = &p.n[p.depth];
        struct e4_extent *e = (void *)(leaf->eh + 1), *x = &e[leaf->pos], data;
        int pos = leaf->pos, cnt = leaf->eh->eh_entries;
        if (pos < 0 || !ext_unwritten(x) || lblk - x->ee_block >= ext_len(x)) {
            xpath_release(&p);
            return e4_corrupt(in->fs, "converting blocks that aren't unwritten", in->ino);
        }
        uint32_t from = x->ee_block, to = from + ext_len(x), n = e4_min(len, to - lblk), end = lblk + n;
        uint64_t pblk = ext_pblk(x) + (lblk - from);
        bool whole_step = true;

        ext_set(&data, lblk, pblk, n, false);
        if (lblk == from && end == to) {
            *x = data;
            if (pos + 1 < cnt && can_merge(x, x + 1)) {
                ext_set(x, lblk, pblk, n + ext_len(x + 1), false);
                node_delete(leaf->eh, pos + 1);
            }
            if (pos > 0 && can_merge(x - 1, x)) {
                ext_set(x - 1, x[-1].ee_block, ext_pblk(x - 1), ext_len(x - 1) + ext_len(x), false);
                node_delete(leaf->eh, pos);
            }
        } else if (lblk == from && pos > 0 && can_merge(x - 1, &data)) {
            ext_set(x - 1, x[-1].ee_block, ext_pblk(x - 1), ext_len(x - 1) + n, false);
            ext_set(x, end, pblk + n, to - end, true);
        } else if (end == to && pos + 1 < cnt && can_merge(&data, x + 1)) {
            ext_set(x + 1, lblk, pblk, n + ext_len(x + 1), false);
            ext_set(x, from, pblk - (lblk - from), lblk - from, true);
        } else if (cnt >= leaf->eh->eh_max) {
            err = make_room(h, in, &p);
            xpath_release(&p);
            if (err < 0) {
                /* the inode has to include the blocks that the tree has grown by so far */
                int e1 = grown ? e4_inode_write(h, in) : 0;
                return e1 ? e1 : err;
            }
            grown = true;
            continue;
        } else if (lblk == from) {
            ext_set(x, end, pblk + n, to - end, true);
            node_insert(leaf->eh, pos, &data);
        } else {
            /* This splits the extent before the data. The next round splits it after the data as
             * well, if necessary. */
            whole_step = end == to;
            ext_set(&data, lblk, pblk, to - lblk, !whole_step);
            ext_set(x, from, pblk - (lblk - from), lblk - from, true);
            node_insert(leaf->eh, pos + 1, &data);
        }
        err = node_dirty(h, in, leaf);
        xpath_release(&p);
        if (err)
            return err;
        if (whole_step) {
            *done = n;
            return collapse_root(h, in);
        }
    }
}

/* With bigalloc, clusters that have only been partially freed by a removal. They're freed at the
 * end if the file no longer maps any of their blocks. */
struct partial {
    uint32_t lclu[8];
    uint64_t pclu[8];
    int n;
};

static int add_partial(struct partial *pc, uint32_t lc, uint64_t pclu) {
    for (int i = 0; i < pc->n; i++)
        if (pc->pclu[i] == pclu)
            return 0;
    if (pc->n == 8)
        return E4_ERR_NOMEM; /* can't happen, as these are flushed before each piece */
    pc->lclu[pc->n] = lc;
    pc->pclu[pc->n] = pclu;
    pc->n++;
    return 0;
}

static int free_piece(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint64_t pblk, uint32_t len,
                      struct partial *pc) {
    struct e4_fs *fs = in->fs;
    uint32_t cb = fs->cluster_bits, cmask = (1u << cb) - 1;
    if (!cb)
        return e4_free_blocks(h, in, pblk, len);
    /* Free clusters that are completely inside the piece now, and remember partial ones at
     * either end. Logical and physical clusters line up, as lblk and pblk have the same offset
     * within a cluster. */
    int64_t c0 = (int64_t)(pblk >> cb), c1 = (int64_t)((pblk + len - 1) >> cb), f0 = c0, f1 = c1;
    int err = 0;
    if (pblk & cmask) {
        err = add_partial(pc, lblk >> cb, (uint64_t)c0 << cb);
        f0 = c0 + 1;
    }
    if (!err && ((pblk + len) & cmask)) {
        err = add_partial(pc, (lblk >> cb) + (uint32_t)(c1 - c0), (uint64_t)c1 << cb);
        f1 = c1 - 1;
    }
    if (!err && f0 <= f1)
        err = e4_free_blocks(h, in, (uint64_t)f0 << cb, (uint64_t)(f1 - f0 + 1) << cb);
    return err;
}

static int free_partials(struct e4_tx *h, struct e4_inode *in, struct partial *pc) {
    struct e4_fs *fs = in->fs;
    uint32_t cb = fs->cluster_bits;
    for (int i = 0; i < pc->n; i++) {
        uint32_t l = pc->lclu[i] << cb, end = l + (1u << cb);
        bool used = false;
        while (l < end && !used) {
            struct e4_map m;
            int err = e4_ext_bmap(in, l, end - l, &m);
            if (err)
                return err;
            if (m.kind != E4_MAP_HOLE)
                used = true;
            l += m.len;
        }
        if (!used) {
            int err = e4_free_blocks(h, in, pc->pclu[i], 1);
            if (err)
                return err;
        }
    }
    pc->n = 0;
    return 0;
}

/* Frees an empty node below the root, and removes its entry from the parent. */
static int drop_empty(struct e4_tx *h, struct e4_inode *in, struct xpath *p, int level) {
    int err = 0;
    while (level > 0 && p->n[level].eh->eh_entries == 0) {
        uint64_t blk = p->n[level].b->blk;
        struct xnode *up = &p->n[level - 1];
        node_delete(up->eh, up->pos);
        e4_brelse(p->n[level].b);
        p->n[level].b = NULL;
        p->depth = level - 1;
        err = e4_free_blocks(h, in, blk, 1);
        if (err)
            return err;
        if (up->eh->eh_entries && up->pos == 0) {
            err = fix_keys(h, in, p, level - 1);
            if (err)
                return err;
        }
        err = node_dirty(h, in, up);
        if (err)
            return err;
        level--;
    }
    if (level == 0 && p->n[0].eh->eh_entries == 0 && p->n[0].eh->eh_depth) {
        p->n[0].eh->eh_depth = 0;
        err = e4_inode_write(h, in);
    }
    return err;
}

int e4_ext_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget) {
    struct partial pc = {0};
    struct xpath p;
    int err = 0, more = 0;

    if (from >= to)
        return 0;
    for (;;) {
        if (*budget == 0) {
            more = 1;
            break;
        }
        if (pc.n >= 6) {
            err = free_partials(h, in, &pc);
            if (err)
                break;
        }
        err = xpath_find(in, to - 1, &p);
        if (err)
            break;
        struct xnode *leaf = &p.n[p.depth];
        struct e4_extent *e = (void *)(leaf->eh + 1);
        int pos = leaf->pos;
        if (leaf->eh->eh_entries == 0 && p.depth > 0) {
            err = drop_empty(h, in, &p, p.depth); /* left behind by an earlier error */
            xpath_release(&p);
            if (err)
                break;
            continue;
        }
        if (pos < 0 || (uint64_t)e[pos].ee_block + ext_len(&e[pos]) <= from) {
            /* There's nothing in the range here. If the index key is lower than the start of the
             * leaf's first extent, the previous leaf might still have something. */
            uint32_t key = p.depth ? *entry_key(p.n[p.depth - 1].eh, p.n[p.depth - 1].pos) : 0;
            xpath_release(&p);
            if (pos < 0 && key > from && key < to) {
                to = key;
                continue;
            }
            break;
        }
        struct e4_extent *x = &e[pos];
        uint32_t es = x->ee_block, el = ext_len(x), ee = es + el;
        uint64_t ep = ext_pblk(x);
        bool unw = ext_unwritten(x);
        uint32_t s = e4_max(from, es), t = (uint32_t)e4_min((uint64_t)to, (uint64_t)ee);
        if (s == es && t == ee) {
            node_delete(leaf->eh, pos);
            err = node_dirty(h, in, leaf);
            if (!err && pos == 0 && leaf->eh->eh_entries)
                err = fix_keys(h, in, &p, p.depth);
            if (!err && leaf->eh->eh_entries == 0)
                err = drop_empty(h, in, &p, p.depth);
        } else if (s == es) {
            ext_set(x, t, ep + (t - es), ee - t, unw);
            err = node_dirty(h, in, leaf);
            if (!err && pos == 0)
                err = fix_keys(h, in, &p, p.depth);
        } else if (t == ee) {
            ext_set(x, es, ep, s - es, unw);
            err = node_dirty(h, in, leaf);
        } else {
            /* The end of this extent gets added back as an extent of its own, so make room for
             * that first. On a full volume with a full leaf, we would otherwise lose it along
             * with the range being removed. */
            if (leaf->eh->eh_entries >= leaf->eh->eh_max) {
                err = make_room(h, in, &p);
                xpath_release(&p);
                if (err < 0)
                    break;
                err = 0;
                continue; /* the path has changed, so look it up again */
            }
            ext_set(x, es, ep, s - es, unw);
            err = node_dirty(h, in, leaf);
            xpath_release(&p);
            if (!err)
                err = e4_ext_insert(h, in, t, ep + (t - es), ee - t, unw);
            if (!err)
                err = free_piece(h, in, s, ep + (s - es), t - s, &pc);
            if (err)
                break;
            (*budget)--;
            to = s;
            if (from >= to)
                break;
            continue;
        }
        xpath_release(&p);
        if (!err)
            err = free_piece(h, in, s, ep + (s - es), t - s, &pc);
        if (err)
            break;
        (*budget)--;
        to = s;
        if (from >= to)
            break;
    }
    if (!err && pc.n)
        err = free_partials(h, in, &pc);
    if (!err)
        err = collapse_root(h, in);
    return err ? err : more;
}

int e4_ext_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m) {
    struct e4_fs *fs = in->fs;
    uint32_t cb = fs->cluster_bits, cmask = (1u << cb) - 1;
    struct xpath p;
    uint64_t goal = 0, forced = 0;
    int err;

    err = xpath_find(in, lblk, &p);
    if (err)
        return err;
    struct xnode *leaf = &p.n[p.depth];
    struct e4_extent *e = (void *)(leaf->eh + 1);
    int pos = leaf->pos;
    if (pos >= 0) {
        uint32_t end = e[pos].ee_block + ext_len(&e[pos]);
        if (end > lblk) {
            xpath_release(&p);
            return e4_corrupt(fs, "allocating a mapped block", in->ino);
        }
        goal = ext_pblk(&e[pos]) + (lblk - e[pos].ee_block);
        /* With bigalloc, the cluster containing the previous extent's last block might already
         * be ours. */
        if (cb && ((end - 1) >> cb) == (lblk >> cb))
            forced = goal;
    }
    uint32_t next_leaf = xpath_next_key(&p);
    if (pos + 1 >= leaf->eh->eh_entries && next_leaf != UINT32_MAX) {
        if (next_leaf <= lblk) {
            xpath_release(&p);
            return e4_corrupt(fs, "extent index keys out of order", in->ino);
        }
        len = e4_min(len, next_leaf - lblk);
    }
    int leaf_entries = leaf->eh->eh_entries;
    uint32_t next_ext = pos + 1 < leaf_entries ? e[pos + 1].ee_block : UINT32_MAX;
    if (pos + 1 < leaf->eh->eh_entries) {
        uint32_t next = e[pos + 1].ee_block;
        len = e4_min(len, next - lblk);
        if (cb && !forced && (next >> cb) == (lblk >> cb))
            forced = ext_pblk(&e[pos + 1]) - (next - lblk);
    }
    if (!goal)
        goal = meta_goal(in, &p);
    xpath_release(&p);
    if (cb && !forced && next_leaf != UINT32_MAX && pos + 1 >= 0 && (next_leaf >> cb) == (lblk >> cb)) {
        struct e4_map nm;
        err = e4_ext_bmap(in, next_leaf, 1, &nm);
        if (err)
            return err;
        if (nm.kind != E4_MAP_HOLE)
            forced = nm.pblk - (next_leaf - lblk);
    }
    if (cb) {
        goal = (goal & ~(uint64_t)cmask) | (lblk & cmask);
        /* A new extent mustn't reach into the cluster in which the next one starts. That cluster
         * belongs to the next extent, and its blocks get mapped separately. */
        uint32_t nx = pos + 1 < leaf_entries ? next_ext : next_leaf;
        if (!forced && nx != UINT32_MAX && (nx & cmask) && (nx >> cb) != (lblk >> cb) && lblk + len > (nx & ~cmask))
            len = (nx & ~cmask) - lblk;
    }

    uint64_t pblk;
    uint32_t got;
    if (forced) {
        /* This is inside a cluster that the file already has, so there's nothing to allocate. */
        pblk = forced;
        got = e4_min(len, (1u << cb) - (lblk & cmask));
    } else {
        err = e4_new_blocks(h, in, goal, len, false, &pblk, &got);
        if (err)
            return err;
    }
    err = e4_ext_insert(h, in, lblk, pblk, got, unwritten);
    if (err) {
        if (!forced && e4_free_blocks(h, in, pblk, got))
            e4_write_failed(fs, err, "giving back blocks that couldn't be mapped");
        return err;
    }
    m->lblk = lblk;
    m->pblk = pblk;
    m->len = got;
    m->kind = unwritten ? E4_MAP_UNWRITTEN : E4_MAP_DATA;
    return 0;
}
