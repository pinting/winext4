/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Quota (RO_COMPAT_QUOTA). Usage and limits for each user, group and project are stored in
 * hidden files, using the v2r1 tree format (Linux fs/quota/quota_tree.c and quota_v2.c, Jan
 * Kara; e2fsprogs lib/support/quotaio_tree.c).
 *
 * These files consist of 1 KiB blocks. Block 0 contains the header and the grace times. Block 1
 * is the root of a radix tree with four levels, one for each byte of the ID. The last level
 * points to data blocks containing entries of 72 bytes.
 *
 * We read all entries when mounting and keep them in memory, and charges only change them there.
 * An ID gets its entry in the file inside the handle that first gives it any usage, i.e. when
 * creating an inode or for a chown. This means that the commit only has to overwrite existing
 * entries (e4_quota_sync, called with all handles closed). These writes belong to the same
 * transaction as the changes that they account for.
 *
 * As in e2fsck, usage includes every inode from the root onwards, except for EA inodes and the
 * project quota file. An inode is also charged for its values in EA inodes. Limits apply to
 * every ID except for user and group 0. */

#include "e4_int.h"

#define QBLK         E4_QT_BLKSIZE
#define QBLK_SCRATCH (3 * QBLK) /* buffers for inserting: one for insert, and two for find_free_entry */
#define QENTRY       ((uint32_t)sizeof(struct e4_quota_dqblk))
#define QHDR         ((uint32_t)sizeof(struct e4_quota_block_header))
#define QPERBLK      ((QBLK - QHDR) / QENTRY)
#define QHASH        64
#define QB(x)        ((x) << 10) /* block limits are in units of 1 KiB (v2_qbtos) */

struct dq {
    struct dq *next;
    uint32_t id;
    uint32_t off;   /* offset of the entry in the file in bytes, or 0 if it has none yet */
    bool dirty;
    struct e4_quota_dqblk d;
};

struct e4_quota {
    int type;
    struct e4_inode *in;
    e4_lock *lock;      /* protects the entries in memory, no other lock is taken while holding this */
    e4_lock *tree_lock; /* protects the file while inserting */
    struct e4_quota_info info;
    struct dq *hash[QHASH];
    uint32_t pending;   /* number of entries which aren't in the file yet */
};

static const uint32_t qmagic[3] = {E4_QUOTA_MAGIC_USR, E4_QUOTA_MAGIC_GRP, E4_QUOTA_MAGIC_PRJ};
static const char *const qname[3] = {"user", "group", "project"};

static uint32_t qid(struct e4_inode *in, int type) {
    return type == 0 ? e4_inode_uid(in) : type == 1 ? e4_inode_gid(in) : e4_inode_projid(in);
}

/* Whether in counts towards the usage, as in pass 1 of e2fsck. */
static bool counted(struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    if (in->flags & E4_EA_INODE_FL)
        return false;
    if (in->ino != E4_ROOT_INO && in->ino < fs->first_ino)
        return false;
    return !(fs->sb.s_prj_quota_inum && in->ino == fs->sb.s_prj_quota_inum);
}

static struct dq *dq_find(struct e4_quota *q, uint32_t id) {
    for (struct dq *d = q->hash[id % QHASH]; d; d = d->next)
        if (d->id == id)
            return d;
    return NULL;
}

static struct dq *dq_add(struct e4_quota *q, uint32_t id) {
    struct dq *d = e4_os_zalloc(sizeof(*d));
    if (!d)
        return NULL;
    d->id = id;
    d->d.dqb_id = id;
    d->next = q->hash[id % QHASH];
    q->hash[id % QHASH] = d;
    return d;
}

static void dq_del(struct e4_quota *q, struct dq *d) {
    for (struct dq **pp = &q->hash[d->id % QHASH]; *pp; pp = &(*pp)->next)
        if (*pp == d) {
            *pp = d->next;
            e4_os_free(d);
            return;
        }
}

/* ------------------------------------------------------------------------
 * The file in 1 KiB blocks
 * ------------------------------------------------------------------------ */

static int qread(struct e4_quota *q, uint32_t blk, uint8_t *out) {
    struct e4_fs *fs = q->in->fs;
    uint64_t off = (uint64_t)blk << E4_QT_BLKSIZE_BITS;
    if (off + QBLK > q->in->size) {
        e4_memset(out, 0, QBLK);
        return 0;
    }
    struct e4_map m;
    int err = e4_bmap(q->in, (uint32_t)(off >> fs->block_bits), 1, &m);
    if (err)
        return err;
    if (m.kind != E4_MAP_DATA) {
        e4_memset(out, 0, QBLK);
        return 0;
    }
    struct e4_buf *b;
    err = e4_bread(fs, m.pblk, &b);
    if (err)
        return err;
    e4_memcpy(out, b->data + (off & (fs->block_size - 1)), QBLK);
    e4_brelse(b);
    return 0;
}

/* Writes len bytes at an offset of the file as part of the transaction. Allocates blocks and
 * extends the file if necessary. */
static int qwrite(struct e4_tx *h, struct e4_quota *q, uint64_t off, const void *data, uint32_t len) {
    struct e4_fs *fs = h->fs;
    uint32_t lblk = (uint32_t)(off >> fs->block_bits);
    struct e4_map m;
    int err = e4_bmap(q->in, lblk, 1, &m);
    if (err)
        return err;
    struct e4_buf *b;
    if (m.kind == E4_MAP_HOLE) {
        err = e4_map_alloc(h, q->in, lblk, 1, false, &m);
        if (err)
            return err;
        err = e4_bnew(fs, m.pblk, &b);
    } else if (m.kind == E4_MAP_UNWRITTEN) {
        return e4_corrupt(fs, "unwritten extent in a quota file", q->in->ino);
    } else {
        err = e4_bread(fs, m.pblk, &b);
    }
    if (err)
        return err;
    e4_memcpy(b->data + (off & (fs->block_size - 1)), data, len);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    if (!err && off + len > q->in->size) {
        uint64_t end = (off | (QBLK - 1)) + 1;
        e4_inode_set_size(q->in, end);
        err = e4_inode_write(h, q->in);
    }
    return err;
}

static int qwrite_blk(struct e4_tx *h, struct e4_quota *q, uint32_t blk, const uint8_t *data) {
    return qwrite(h, q, (uint64_t)blk << E4_QT_BLKSIZE_BITS, data, QBLK);
}

static int write_info(struct e4_tx *h, struct e4_quota *q) {
    return qwrite(h, q, sizeof(struct e4_quota_header), &q->info, sizeof(q->info));
}

/* ------------------------------------------------------------------------
 * Reading the tree at mount
 * ------------------------------------------------------------------------ */

static bool entry_unused(const uint8_t *e) {
    for (uint32_t i = 0; i < QENTRY; i++)
        if (e[i])
            return false;
    return true;
}

static int load_data(struct e4_quota *q, uint32_t blk, uint8_t *seen, uint8_t *buf) {
    if (seen[blk >> 3] & (1u << (blk & 7)))
        return 0;
    seen[blk >> 3] |= (uint8_t)(1u << (blk & 7));
    int err = qread(q, blk, buf);
    if (err)
        return err;
    for (uint32_t i = 0; i < QPERBLK; i++) {
        const uint8_t *e = buf + QHDR + i * QENTRY;
        if (entry_unused(e))
            continue;
        struct e4_quota_dqblk d;
        e4_memcpy(&d, e, QENTRY);
        /* an empty entry for ID 0 is stored with an itime of 1 (v2r1_mem2diskdqblk) */
        if (d.dqb_itime == 1 && !d.dqb_id && !d.dqb_curspace && !d.dqb_curinodes && !d.dqb_bhardlimit &&
            !d.dqb_bsoftlimit && !d.dqb_ihardlimit && !d.dqb_isoftlimit && !d.dqb_btime)
            d.dqb_itime = 0;
        if (dq_find(q, d.dqb_id))
            return e4_corrupt(q->in->fs, "quota entry twice", d.dqb_id);
        struct dq *x = dq_add(q, d.dqb_id);
        if (!x)
            return E4_ERR_NOMEM;
        x->d = d;
        x->off = (blk << E4_QT_BLKSIZE_BITS) + QHDR + i * QENTRY;
    }
    return 0;
}

static int load_tree(struct e4_quota *q, uint32_t blk, int depth, uint8_t *seen) {
    if (blk < E4_QT_TREEOFF || blk >= q->info.dqi_blocks)
        return e4_corrupt(q->in->fs, "quota tree reference", blk);
    /* Several references can share a block of entries, but not a block of the tree. In a damaged
     * file these could lead back to each other, and reading it would take forever. */
    if (seen[blk >> 3] & (1u << (blk & 7)))
        return e4_corrupt(q->in->fs, "quota tree block used twice", blk);
    seen[blk >> 3] |= (uint8_t)(1u << (blk & 7));
    uint8_t *buf = e4_os_alloc(2 * QBLK); /* one block for the tree and one for data */
    if (!buf)
        return E4_ERR_NOMEM;
    int err = qread(q, blk, buf);
    for (uint32_t i = 0; !err && i < QBLK / 4; i++) {
        uint32_t ref = e4_le32(buf + i * 4);
        if (!ref)
            continue;
        if (ref < E4_QT_TREEOFF || ref >= q->info.dqi_blocks)
            err = e4_corrupt(q->in->fs, "quota tree reference", ref);
        else if (depth == E4_QT_TREEDEPTH - 1)
            err = load_data(q, ref, seen, buf + QBLK);
        else
            err = load_tree(q, ref, depth + 1, seen);
    }
    e4_os_free(buf);
    return err;
}

static void quota_free_one(struct e4_quota *q) {
    if (!q)
        return;
    for (int i = 0; i < QHASH; i++)
        while (q->hash[i]) {
            struct dq *d = q->hash[i];
            q->hash[i] = d->next;
            e4_os_free(d);
        }
    e4_iput(q->in);
    if (q->lock)
        e4_os_lock_free(q->lock);
    if (q->tree_lock)
        e4_os_lock_free(q->tree_lock);
    e4_os_free(q);
}

void e4_quota_free(struct e4_fs *fs) {
    fs->quota_on = false;
    for (int t = 0; t < 3; t++) {
        quota_free_one(fs->quota[t]);
        fs->quota[t] = NULL;
    }
}

int e4_quota_init(struct e4_fs *fs, char *why, size_t why_len) {
    if (!e4_ro_compat(fs, E4_RO_COMPAT_QUOTA))
        return 0;
    uint32_t inum[3] = {fs->sb.s_usr_quota_inum, fs->sb.s_grp_quota_inum,
                        e4_ro_compat(fs, E4_RO_COMPAT_PROJECT) ? fs->sb.s_prj_quota_inum : 0};
    for (int t = 0; t < 3; t++) {
        if (!inum[t])
            continue;
        struct e4_quota *q = e4_os_zalloc(sizeof(*q));
        if (!q)
            return E4_ERR_NOMEM;
        fs->quota[t] = q;
        q->type = t;
        q->lock = e4_os_lock_new();
        q->tree_lock = e4_os_lock_new();
        if (!q->lock || !q->tree_lock)
            return E4_ERR_NOMEM;
        int err = e4_iget(fs, inum[t], &q->in);
        if (err) {
            e4_snprintf(why, why_len, "the %s quota file can't be read", qname[t]);
            return err;
        }
        uint8_t *buf = e4_os_alloc(QBLK);
        if (!buf)
            return E4_ERR_NOMEM;
        err = qread(q, 0, buf);
        struct e4_quota_header hd;
        e4_memcpy(&hd, buf, sizeof(hd));
        e4_memcpy(&q->info, buf + sizeof(hd), sizeof(q->info));
        e4_os_free(buf);
        if (!err && (hd.dqh_magic != qmagic[t] || hd.dqh_version != E4_QUOTA_VERSION)) {
            e4_snprintf(why, why_len, "the %s quota file isn't in the vfsv1 format", qname[t]);
            return E4_ERR_UNSUPP;
        }
        uint64_t qblocks = (q->in->size + QBLK - 1) >> E4_QT_BLKSIZE_BITS;
        if (!err && (q->info.dqi_blocks <= E4_QT_TREEOFF || q->info.dqi_blocks > qblocks ||
                     q->info.dqi_free_blk >= q->info.dqi_blocks || q->info.dqi_free_entry >= q->info.dqi_blocks))
            err = e4_corrupt(fs, "quota file header", inum[t]);
        uint8_t *seen = err ? NULL : e4_os_zalloc(q->info.dqi_blocks / 8 + 1);
        if (!err && !seen)
            err = E4_ERR_NOMEM;
        if (!err)
            err = load_tree(q, E4_QT_TREEOFF, 0, seen);
        e4_os_free(seen);
        if (err) {
            e4_snprintf(why, why_len, "the %s quota file is damaged", qname[t]);
            return err;
        }
        fs->quota_on = true;
    }
    return 0;
}

/* ------------------------------------------------------------------------
 * Inserting entries (Linux: do_insert_tree, find_free_dqentry, get_free_dqblk)
 * ------------------------------------------------------------------------ */

/* Checks a block number from one of the lists of free blocks, where 0 is the end of the list. */
static int check_free_ref(struct e4_quota *q, uint32_t blk) {
    return blk < q->info.dqi_blocks ? 0 : e4_corrupt(q->in->fs, "quota free list reference", blk);
}

static int get_free_blk(struct e4_tx *h, struct e4_quota *q, uint8_t *buf, uint32_t *out) {
    struct e4_quota_info old = q->info;
    uint32_t blk, next;
    int err;
    if (q->info.dqi_free_blk) {
        blk = q->info.dqi_free_blk;
        err = qread(q, blk, buf);
        if (err)
            return err;
        next = ((struct e4_quota_block_header *)buf)->dqdh_next_free;
        err = check_free_ref(q, next);
        if (err)
            return err;
        q->info.dqi_free_blk = next;
    } else {
        blk = q->info.dqi_blocks++;
    }
    e4_memset(buf, 0, QBLK);
    err = qwrite_blk(h, q, blk, buf);
    if (err) {
        /* The file couldn't grow because there's no space. Restore the header, as otherwise it
         * would refer to a block that the file doesn't have, and the next mount would treat the
         * file as damaged. */
        q->info = old;
        return err;
    }
    err = write_info(h, q);
    *out = blk;
    return err;
}

/* Finds a free entry for id in a data block, and returns its offset in bytes. */
static int find_free_entry(struct e4_tx *h, struct e4_quota *q, uint32_t id, uint8_t *scratch, uint32_t *blk_out,
                           uint32_t *off) {
    uint8_t *buf = scratch;
    uint32_t blk;
    int err = 0;
    struct e4_quota_block_header *dh = (void *)buf;
    if (q->info.dqi_free_entry) {
        blk = q->info.dqi_free_entry;
        err = qread(q, blk, buf);
    } else {
        err = get_free_blk(h, q, buf, &blk);
        if (!err) {
            q->info.dqi_free_entry = blk; /* an empty block becomes the only one in the free list */
            err = write_info(h, q);
        }
    }
    if (err)
        goto out;
    if (++dh->dqdh_entries == QPERBLK) {
        /* The block is now full, so remove it from the list of blocks with free entries. */
        uint8_t *nb = scratch + QBLK;
        err = check_free_ref(q, dh->dqdh_next_free);
        if (!err)
            err = check_free_ref(q, dh->dqdh_prev_free);
        if (!err && dh->dqdh_next_free) {
            err = qread(q, dh->dqdh_next_free, nb);
            ((struct e4_quota_block_header *)nb)->dqdh_prev_free = dh->dqdh_prev_free;
            if (!err)
                err = qwrite_blk(h, q, dh->dqdh_next_free, nb);
        }
        if (!err && dh->dqdh_prev_free) {
            err = qread(q, dh->dqdh_prev_free, nb);
            ((struct e4_quota_block_header *)nb)->dqdh_next_free = dh->dqdh_next_free;
            if (!err)
                err = qwrite_blk(h, q, dh->dqdh_prev_free, nb);
        } else if (!err) {
            q->info.dqi_free_entry = dh->dqdh_next_free;
            err = write_info(h, q);
        }
        dh->dqdh_next_free = dh->dqdh_prev_free = 0;
        if (err)
            goto out;
    }
    uint32_t i;
    for (i = 0; i < QPERBLK; i++)
        if (entry_unused(buf + QHDR + i * QENTRY))
            break;
    if (i == QPERBLK) {
        err = e4_corrupt(h->fs, "quota block on the free list is full", blk);
        goto out;
    }
    /* Write the entry itself, so that it's no longer free. */
    struct e4_quota_dqblk d = {0};
    d.dqb_id = id;
    if (!id)
        d.dqb_itime = 1;
    e4_memcpy(buf + QHDR + i * QENTRY, &d, QENTRY);
    err = qwrite_blk(h, q, blk, buf);
    *blk_out = blk;
    *off = (blk << E4_QT_BLKSIZE_BITS) + QHDR + i * QENTRY;
out:
    return err;
}

/* scratch has to be QBLK_SCRATCH bytes, allocated before the transaction changes anything. */
static int insert(struct e4_tx *h, struct e4_quota *q, uint32_t id, uint8_t *scratch, uint32_t *off) {
    uint8_t *buf = scratch;
    uint32_t blk = E4_QT_TREEOFF;
    int err = 0;
    for (int depth = 0; !err && depth < E4_QT_TREEDEPTH; depth++) {
        err = qread(q, blk, buf);
        if (err)
            break;
        uint32_t idx = (id >> ((E4_QT_TREEDEPTH - 1 - depth) * 8)) & 0xff;
        uint32_t ref = e4_le32(buf + idx * 4);
        if (depth == E4_QT_TREEDEPTH - 1) {
            if (ref) {
                err = e4_corrupt(h->fs, "quota entry is in the tree but not in its block", id);
                break;
            }
            uint32_t dblk = 0;
            err = find_free_entry(h, q, id, scratch + QBLK, &dblk, off);
            if (err)
                break;
            ref = dblk;
            e4_memcpy(buf + idx * 4, &ref, 4);
            err = qwrite_blk(h, q, blk, buf);
            break;
        }
        if (!ref) {
            err = get_free_blk(h, q, scratch + QBLK, &ref);
            if (err)
                break;
            /* Read this again, as get_free_blk might have changed the same block. */
            err = qread(q, blk, buf);
            if (err)
                break;
            e4_memcpy(buf + idx * 4, &ref, 4);
            err = qwrite_blk(h, q, blk, buf);
        }
        blk = ref;
    }
    return err;
}

/* Creates an entry for id in memory. Like those created by add_usage it counts as pending while
 * it isn't in the file. *added is set if the entry is new. */
static int reserve(struct e4_quota *q, uint32_t id, bool *added) {
    *added = false;
    e4_os_lock_excl(q->lock);
    struct dq *d = dq_find(q, id);
    if (!d && (d = dq_add(q, id))) {
        __atomic_add_fetch(&q->pending, 1, __ATOMIC_RELAXED);
        *added = true;
    }
    e4_os_unlock(q->lock);
    return d ? 0 : E4_ERR_NOMEM;
}

/* Adds an ID to the file, unless it's already there. It has to have been reserved. scratch has
 * to be QBLK_SCRATCH bytes. */
static int prepare_one(struct e4_tx *h, struct e4_quota *q, uint32_t id, uint8_t *scratch) {
    int err = 0;
    e4_os_lock_excl(q->tree_lock);
    e4_os_lock_excl(q->lock);
    struct dq *d = dq_find(q, id);
    if (!d && (d = dq_add(q, id))) {
        /* Another insert for this ID has failed and removed it in the meantime. Entries are only
         * removed with the tree lock held. */
        __atomic_add_fetch(&q->pending, 1, __ATOMIC_RELAXED);
    }
    bool have = !d || d->off != 0;
    if (!d)
        err = E4_ERR_NOMEM;
    e4_os_unlock(q->lock);
    if (!have) {
        uint32_t off = 0;
        err = insert(h, q, id, scratch, &off);
        e4_os_lock_excl(q->lock);
        if (!err) {
            d->off = off;
            d->dirty = true;
            __atomic_sub_fetch(&q->pending, 1, __ATOMIC_RELAXED);
        }
        e4_os_unlock(q->lock);
    }
    e4_os_unlock(q->tree_lock);
    return err;
}

/* Removes an entry created by reserve, unless it has been added to the file or has some usage by
 * now. If it were left as pending, the next commit would insert it, or fail to do so if the
 * volume is full. */
static void unreserve(struct e4_quota *q, uint32_t id) {
    e4_os_lock_excl(q->tree_lock);
    e4_os_lock_excl(q->lock);
    struct dq *d = dq_find(q, id);
    if (d && !d->off && !d->d.dqb_curspace && !d->d.dqb_curinodes) {
        dq_del(q, d);
        __atomic_sub_fetch(&q->pending, 1, __ATOMIC_RELAXED);
    }
    e4_os_unlock(q->lock);
    e4_os_unlock(q->tree_lock);
}

static bool has_slot(struct e4_quota *q, uint32_t id) {
    e4_os_lock_shared(q->lock);
    struct dq *d = dq_find(q, id);
    bool have = d && d->off;
    e4_os_unlock(q->lock);
    return have;
}

/* Adds the IDs that an inode is going to be charged to. Allocate the memory for all of them
 * first, as an insert failing halfway through would leave the file changed. */
int e4_quota_prepare(struct e4_tx *h, uint32_t uid, uint32_t gid, uint32_t projid) {
    uint32_t id[3] = {uid, gid, projid};
    bool need[3] = {false, false, false}, added[3] = {false, false, false}, any = false;
    for (int t = 0; t < 3; t++)
        if (h->fs->quota[t] && !has_slot(h->fs->quota[t], id[t]))
            need[t] = any = true;
    if (!any)
        return 0;
    uint8_t *scratch = e4_os_alloc(QBLK_SCRATCH);
    int err = scratch ? 0 : E4_ERR_NOMEM;
    for (int t = 0; t < 3 && !err; t++)
        if (need[t])
            err = reserve(h->fs->quota[t], id[t], &added[t]);
    for (int t = 0; t < 3 && !err; t++)
        if (need[t])
            err = prepare_one(h, h->fs->quota[t], id[t], scratch);
    for (int t = 0; t < 3 && err; t++)
        if (added[t])
            unreserve(h->fs->quota[t], id[t]);
    e4_os_free(scratch);
    return err;
}

/* Adds IDs which have some usage but aren't in the file. This only happens if the files were
 * missing some. Called in a separate handle, before a commit closes the transaction. */
int e4_quota_prepare_pending(struct e4_tx *h) {
    struct e4_fs *fs = h->fs;
    uint8_t *scratch = NULL;
    int err = 0;
    for (int t = 0; t < 3 && !err; t++) {
        struct e4_quota *q = fs->quota[t];
        while (q && __atomic_load_n(&q->pending, __ATOMIC_RELAXED)) {
            uint32_t id = 0;
            bool found = false;
            e4_os_lock_shared(q->lock);
            for (int i = 0; i < QHASH && !found; i++)
                for (struct dq *d = q->hash[i]; d && !found; d = d->next)
                    if (!d->off)
                        id = d->id, found = true;
            e4_os_unlock(q->lock);
            if (!found)
                break;
            if (!scratch && !(scratch = e4_os_alloc(QBLK_SCRATCH))) {
                err = E4_ERR_NOMEM;
                break;
            }
            err = prepare_one(h, q, id, scratch);
            if (err)
                break;
        }
    }
    e4_os_free(scratch);
    return err;
}

bool e4_quota_has_pending(struct e4_fs *fs) {
    for (int t = 0; t < 3; t++)
        if (fs->quota[t] && __atomic_load_n(&fs->quota[t]->pending, __ATOMIC_RELAXED))
            return true;
    return false;
}

/* ------------------------------------------------------------------------
 * Charges and limits
 * ------------------------------------------------------------------------ */

static uint64_t now_sec(void) {
    int64_t s;
    uint32_t ns;
    e4_os_now(&s, &ns);
    return (uint64_t)s;
}

static void add_usage(struct e4_quota *q, uint32_t id, int64_t bytes, int64_t inodes) {
    e4_os_lock_excl(q->lock);
    struct dq *d = dq_find(q, id);
    if (!d) {
        d = dq_add(q, id);
        if (!d) {
            e4_os_unlock(q->lock);
            return;
        }
        __atomic_add_fetch(&q->pending, 1, __ATOMIC_RELAXED);
    }
    struct e4_quota_dqblk *b = &d->d;
    b->dqb_curspace = (int64_t)b->dqb_curspace + bytes < 0 ? 0 : b->dqb_curspace + (uint64_t)bytes;
    b->dqb_curinodes = (int64_t)b->dqb_curinodes + inodes < 0 ? 0 : b->dqb_curinodes + (uint64_t)inodes;
    /* For soft limits, the grace period starts when the limit is exceeded and ends when usage
     * drops below it. */
    if (b->dqb_bsoftlimit && b->dqb_curspace > QB(b->dqb_bsoftlimit)) {
        if (!b->dqb_btime)
            b->dqb_btime = now_sec() + q->info.dqi_bgrace;
    } else
        b->dqb_btime = 0;
    if (b->dqb_isoftlimit && b->dqb_curinodes > b->dqb_isoftlimit) {
        if (!b->dqb_itime)
            b->dqb_itime = now_sec() + q->info.dqi_igrace;
    } else
        b->dqb_itime = 0;
    d->dirty = true;
    e4_os_unlock(q->lock);
}

void e4_quota_charge(struct e4_inode *in, int64_t bytes, int64_t inodes) {
    struct e4_fs *fs = in->fs;
    if ((!bytes && !inodes) || !counted(in))
        return;
    for (int t = 0; t < 3; t++)
        if (fs->quota[t])
            add_usage(fs->quota[t], qid(in, t), bytes, inodes);
}

static int check_id(struct e4_quota *q, uint32_t id, int64_t bytes, int64_t inodes) {
    if (q->type != 2 && id == 0)
        return 0;
    int err = 0;
    e4_os_lock_shared(q->lock);
    struct dq *d = dq_find(q, id);
    if (d) {
        const struct e4_quota_dqblk *b = &d->d;
        uint64_t sp = b->dqb_curspace + (uint64_t)(bytes > 0 ? bytes : 0);
        uint64_t ino = b->dqb_curinodes + (uint64_t)(inodes > 0 ? inodes : 0);
        uint64_t now = now_sec();
        if (bytes > 0 && ((b->dqb_bhardlimit && sp > QB(b->dqb_bhardlimit)) ||
                          (b->dqb_bsoftlimit && sp > QB(b->dqb_bsoftlimit) && b->dqb_btime && now >= b->dqb_btime)))
            err = E4_ERR_DQUOT;
        if (inodes > 0 && ((b->dqb_ihardlimit && ino > b->dqb_ihardlimit) ||
                           (b->dqb_isoftlimit && ino > b->dqb_isoftlimit && b->dqb_itime && now >= b->dqb_itime)))
            err = E4_ERR_DQUOT;
    }
    e4_os_unlock(q->lock);
    return err;
}

int e4_quota_check(struct e4_inode *in, int64_t bytes, int64_t inodes) {
    struct e4_fs *fs = in->fs;
    if (!counted(in))
        return 0;
    for (int t = 0; t < 3; t++)
        if (fs->quota[t]) {
            int err = check_id(fs->quota[t], qid(in, t), bytes, inodes);
            if (err)
                return err;
        }
    return 0;
}

/* Used by chown. Moves in's usage to the new IDs, which have to be in the file already, see
 * e4_quota_prepare. */
int e4_quota_transfer(struct e4_inode *in, uint32_t uid, uint32_t gid, uint32_t projid) {
    struct e4_fs *fs = in->fs;
    if (!counted(in))
        return 0;
    uint32_t to[3] = {uid, gid, projid};
    int64_t bytes = (int64_t)e4_inode_iblocks(in) * 512;
    int64_t inodes = 1 + e4_xattr_ea_inode_refs(in);
    for (int t = 0; t < 3; t++)
        if (fs->quota[t] && to[t] != qid(in, t)) {
            int err = check_id(fs->quota[t], to[t], bytes, inodes);
            if (err)
                return err;
        }
    for (int t = 0; t < 3; t++)
        if (fs->quota[t] && to[t] != qid(in, t)) {
            add_usage(fs->quota[t], qid(in, t), -bytes, -inodes);
            add_usage(fs->quota[t], to[t], bytes, inodes);
        }
    return 0;
}

/* Writes changed entries as part of the transaction being closed. All handles are closed at this
 * point. */
int e4_quota_sync(struct e4_tx *h) {
    struct e4_fs *fs = h->fs;
    for (int t = 0; t < 3; t++) {
        struct e4_quota *q = fs->quota[t];
        if (!q)
            continue;
        e4_os_lock_excl(q->lock);
        int err = 0;
        for (int i = 0; i < QHASH && !err; i++)
            for (struct dq *d = q->hash[i]; d && !err; d = d->next) {
                if (!d->dirty || !d->off)
                    continue;
                struct e4_quota_dqblk b = d->d;
                b.dqb_id = d->id;
                if (entry_unused((const uint8_t *)&b))
                    b.dqb_itime = 1;
                err = qwrite(h, q, d->off, &b, QENTRY);
                if (!err)
                    d->dirty = false;
            }
        e4_os_unlock(q->lock);
        if (err)
            return err;
    }
    return 0;
}
