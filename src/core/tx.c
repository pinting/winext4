/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Transactions and the journal writer. The on-disk format is that of jbd2 (Linux
 * fs/jbd2/commit.c, Stephen C. Tweedie, Red Hat): descriptor blocks with tags (checksum v2/v3,
 * 64-bit block numbers, escaping), the logged blocks, and a commit block.
 *
 * Handles hold the transaction lock shared while they change buffers. A commit takes it
 * exclusively, but only to close the transaction and copy its buffers. The next transaction can
 * change them right after that.
 *
 * A commit does the following:
 * 1. Flush, so that the previous transaction's home writes are on disk and its log can be
 *    overwritten.
 * 2. Write the journal superblock, which points to the start of the log, and the copies to the
 *    log. Flush.
 * 3. Write the commit block and flush again. Without this flush, a power cut could leave home
 *    writes on disk without the commit block, and they couldn't be undone.
 * 4. Write the copies to their home locations, without waiting.
 *
 * This takes three device flushes. The log holds at most the last committed transaction. After a
 * crash it gets replayed, which does no harm as it contains the latest state of those blocks.
 *
 * We don't write revoke records. Instead, a freed cluster isn't reused for as long as the
 * transaction that freed it might still be replayed. That ends when the next commit replaces it
 * in the log, or at a checkpoint, which flushes and marks the journal as empty. Checkpoints
 * happen when the volume is idle, being cleaned or short of space. See e4_tx_pending_free, which
 * keeps three generations.
 *
 * Without a journal, the copies are written to their home locations and flushed directly. */

#include "e4_int.h"

struct e4_txn {
    uint32_t tid;
    uint8_t pidx;               /* its maps of pending frees: fs->pend[pidx] */
    struct e4_buf *head;
    uint32_t nbufs;
    uint32_t resv;              /* credits reserved by its open handles */
    uint32_t *pend_groups;      /* groups in which this transaction has freed clusters */
    uint32_t npend, pend_cap;
    uint32_t nall;              /* number of groups blocked completely (fs->pend_all[pidx]) */
    uint64_t nclusters;         /* its share of fs->pend_clusters */
};

struct e4_jwriter {
    struct e4_inode *jinode;
    uint64_t *map;              /* physical block of each journal block */
    uint32_t first, last;       /* the log area is [first, last) */
    bool csum2, csum3, is64;
    uint32_t csum_seed;
    uint32_t tag_bytes;
    uint32_t seq;               /* ID of the next transaction */
    uint8_t *sb;                /* the block containing the journal superblock */
    /* Buffers for write_log, protected by commit_lock. They're allocated in advance, as a
     * transaction being written can't wait for memory. */
    uint8_t *desc, *data;
    bool live;                  /* the log contains the last transaction, whose home writes haven't been flushed */
    uint32_t tstart, tend;      /* its position in the log: [tstart, tend) */
    /* that transaction, whose freed clusters can't be reused until it can no longer be replayed */
    struct e4_txn *held;
};

struct frozen {
    uint64_t blk;
    uint8_t *data;
    struct e4_buf *buf;
};

static struct e4_txn *txn_new(uint32_t tid, uint8_t pidx) {
    struct e4_txn *t = e4_os_zalloc(sizeof(*t));
    if (t) {
        t->tid = tid ? tid : 1;
        t->pidx = pidx;
    }
    return t;
}

int e4_tx_init(struct e4_fs *fs) {
    fs->tx_lock = e4_os_lock_new();
    fs->commit_lock = e4_os_lock_new();
    fs->txlist_lock = e4_os_lock_new();
    fs->running = txn_new(1, 0);
    if (!fs->tx_lock || !fs->commit_lock || !fs->txlist_lock || !fs->running)
        return E4_ERR_NOMEM;
    fs->pend[0] = e4_os_zalloc(fs->groups * sizeof(uint8_t *));
    fs->pend[1] = e4_os_zalloc(fs->groups * sizeof(uint8_t *));
    fs->pend[2] = e4_os_zalloc(fs->groups * sizeof(uint8_t *));
    if (!fs->pend[0] || !fs->pend[1] || !fs->pend[2])
        return E4_ERR_NOMEM;
    for (int k = 0; k < 3; k++)
        if (!(fs->pend_all[k] = e4_os_zalloc((fs->groups + 7) / 8)))
            return E4_ERR_NOMEM;
    if (!fs->commit_ms)
        fs->commit_ms = 5000;
    /* Without a journal, limit transactions to a few MiB of metadata. */
    if (!fs->max_tx_bufs)
        fs->max_tx_bufs = (uint32_t)e4_max((8u << 20) >> fs->block_bits, 256u);
    fs->tx_hard = UINT32_MAX;
    __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
    return 0;
}

/* Tells the device that the clusters freed by t are unused (TRIM), as Linux's discard mount
 * option does. This happens before they can be reused. The caller holds commit_lock, which keeps
 * t's maps unchanged while allocations carry on. If the device refuses, we stop asking. */
static void discard_pending(struct e4_fs *fs, struct e4_txn *t) {
    enum { MAXR = 64 };
    uint64_t r[2 * MAXR];
    unsigned n = 0;
    uint32_t cbits = fs->cluster_bits + fs->block_bits;

    if (!__atomic_load_n(&fs->discard, __ATOMIC_RELAXED) || !t || !t->npend)
        return;
    for (uint32_t i = 0; i <= t->npend && __atomic_load_n(&fs->discard, __ATOMIC_RELAXED); i++) {
        const uint8_t *m = i < t->npend ? fs->pend[t->pidx][t->pend_groups[i]] : NULL;
        uint64_t base = m ? e4_group_first_block(fs, t->pend_groups[i]) << fs->block_bits : 0;
        for (uint32_t c = 0; m && c < fs->clusters_per_group;) {
            if (!(c & 7) && !m[c >> 3]) {
                c += 8;
                continue;
            }
            if (!(m[c >> 3] & (1u << (c & 7)))) {
                c++;
                continue;
            }
            uint32_t s = c;
            while (c < fs->clusters_per_group && (m[c >> 3] & (1u << (c & 7))))
                c++;
            r[2 * n] = base + ((uint64_t)s << cbits);
            r[2 * n + 1] = (uint64_t)(c - s) << cbits;
            if (++n < MAXR)
                continue;
            if (e4_os_discard(fs->dev, r, n))
                fs->discard = false;
            n = 0;
        }
        if (i == t->npend && n && fs->discard && e4_os_discard(fs->dev, r, n))
            fs->discard = false;
    }
    if (!fs->discard)
        E4_WARN("the device doesn't take TRIM: freed clusters are no longer discarded");
}

static void release_pending(struct e4_fs *fs, struct e4_txn *t) {
    uint8_t **p = fs->pend[t->pidx];
    for (uint32_t i = 0; i < t->npend; i++) {
        uint32_t g = t->pend_groups[i];
        e4_os_free(p[g]);
        p[g] = NULL;
    }
    t->npend = 0;
    fs->pend_clusters -= t->nclusters;
    t->nclusters = 0;
    if (t->nall) {
        e4_memset(fs->pend_all[t->pidx], 0, (fs->groups + 7) / 8);
        t->nall = 0;
    }
}

void e4_tx_free(struct e4_fs *fs) {
    if (fs->running) {
        /* Drop any buffers still on the list after a failed commit. */
        struct e4_buf *b = fs->running->head;
        while (b) {
            struct e4_buf *n = b->tx_next;
            b->tx_next = NULL;
            b->tx_tid = 0;
            __atomic_and_fetch(&b->flags, ~E4_BUF_DIRTY, __ATOMIC_RELAXED);
            e4_brelse(b);
            b = n;
        }
        release_pending(fs, fs->running);
        e4_os_free(fs->running->pend_groups);
        e4_os_free(fs->running);
        fs->running = NULL;
    }
    if (fs->jw && fs->jw->held) {
        release_pending(fs, fs->jw->held);
        e4_os_free(fs->jw->held->pend_groups);
        e4_os_free(fs->jw->held);
        fs->jw->held = NULL;
    }
    for (int k = 0; k < 3; k++) {
        if (fs->pend[k]) {
            for (uint32_t g = 0; g < fs->groups; g++)
                e4_os_free(fs->pend[k][g]);
            e4_os_free(fs->pend[k]);
            fs->pend[k] = NULL;
        }
        e4_os_free(fs->pend_all[k]);
        fs->pend_all[k] = NULL;
    }
    if (fs->tx_lock)
        e4_os_lock_free(fs->tx_lock);
    if (fs->commit_lock)
        e4_os_lock_free(fs->commit_lock);
    if (fs->txlist_lock)
        e4_os_lock_free(fs->txlist_lock);
    fs->tx_lock = fs->commit_lock = fs->txlist_lock = NULL;
}

int e4_write_failed(struct e4_fs *fs, int err, const char *what) {
    if (!fs->write_error) {
        fs->write_error = err ? err : E4_ERR_IO;
        E4_ERR("%s failed (%s): the volume is read-only from now on", what, e4_strerror(err));
        e4_snprintf(fs->ro_reason, sizeof(fs->ro_reason), "%s failed", what);
    }
    return err ? err : E4_ERR_IO;
}

/* ------------------------------------------------------------------------
 * Handles
 * ------------------------------------------------------------------------ */

int e4_tx_begin(struct e4_fs *fs, uint32_t credits, struct e4_tx *h) {
    h->fs = fs;
    h->credits = credits;
    h->dirtied = 0;
    if (fs->readonly)
        return E4_ERR_ROFS;
    for (;;) {
        if (fs->write_error)
            return E4_ERR_ROFS;
        e4_os_lock_shared(fs->tx_lock);
        struct e4_txn *t = fs->running;
        if (fs->closing && fs->closer != e4_os_self()) {
            e4_os_unlock(fs->tx_lock);
            return E4_ERR_ROFS;
        }
        uint32_t n = __atomic_load_n(&t->nbufs, __ATOMIC_RELAXED);
        uint32_t resv = __atomic_add_fetch(&t->resv, credits, __ATOMIC_RELAXED);
        if ((n == 0 && resv == credits) || (n + credits <= fs->max_tx_bufs && n + resv <= fs->tx_hard)) {
            h->tid = t->tid;
            return 0;
        }
        __atomic_sub_fetch(&t->resv, credits, __ATOMIC_RELAXED);
        e4_os_unlock(fs->tx_lock);
        if (n + credits <= fs->max_tx_bufs) {
            /* The handles open now could fill the log, so wait for them to finish. */
            e4_os_lock_excl(fs->tx_lock);
            e4_os_unlock(fs->tx_lock);
            continue;
        }
        /* it's full, so commit it first */
        int err = e4_commit(fs);
        if (err)
            return err;
    }
}

int e4_tx_dirty(struct e4_tx *h, struct e4_buf *b) {
    struct e4_fs *fs = h->fs;
    h->dirtied++;
    e4_os_lock_excl(fs->txlist_lock);
    struct e4_txn *t = fs->running;
    if (b->tx_tid != t->tid) {
        /* the list holds a reference to it */
        e4_os_mutex_lock(fs->bc.lock);
        b->refs++;
        e4_os_mutex_unlock(fs->bc.lock);
        b->tx_tid = t->tid;
        b->tx_next = t->head;
        t->head = b;
        __atomic_add_fetch(&t->nbufs, 1, __ATOMIC_RELAXED);
        __atomic_or_fetch(&b->flags, E4_BUF_DIRTY | E4_BUF_UPTODATE, __ATOMIC_RELEASE);
    }
    e4_os_unlock(fs->txlist_lock);
    return 0;
}

int e4_tx_end(struct e4_tx *h) {
    struct e4_fs *fs = h->fs;
    __atomic_sub_fetch(&fs->running->resv, h->credits, __ATOMIC_RELAXED);
    e4_os_unlock(fs->tx_lock);
    if (fs->write_error)
        return E4_ERR_IO;
    return 0;
}

int e4_tx_end_err(struct e4_tx *h, int err) {
    /* Any other error, such as no space or a name that already exists, happens either before
     * anything has been changed or after complete steps. */
    if (h->dirtied && (err == E4_ERR_NOMEM || err == E4_ERR_IO || err == E4_ERR_CORRUPT))
        e4_write_failed(h->fs, err, "an operation that had changed metadata");
    int e2 = e4_tx_end(h);
    return err ? err : e2;
}

int e4_tx_pending_free(struct e4_tx *h, uint32_t group, uint32_t first, uint32_t count) {
    struct e4_fs *fs = h->fs;
    int err = 0;
    e4_os_lock_excl(fs->txlist_lock);
    struct e4_txn *t = fs->running;
    uint8_t **p = fs->pend[t->pidx];
    t->nclusters += count;
    fs->pend_clusters += count;
    if (fs->pend_all[t->pidx][group >> 3] & (1u << (group & 7)))
        goto out; /* the whole group is blocked already */
    if (!p[group]) {
        if (t->npend == t->pend_cap) {
            uint32_t nc = t->pend_cap ? t->pend_cap * 2 : 16;
            uint32_t *ng = e4_os_alloc(nc * sizeof(*ng));
            if (!ng)
                goto whole;
            if (t->npend)
                e4_memcpy(ng, t->pend_groups, t->npend * sizeof(*ng));
            e4_os_free(t->pend_groups);
            t->pend_groups = ng;
            t->pend_cap = nc;
        }
        p[group] = e4_os_zalloc((fs->clusters_per_group + 7) / 8);
        if (!p[group])
            goto whole;
        t->pend_groups[t->npend++] = group;
    }
    for (uint32_t i = first; i < first + count && i < fs->clusters_per_group; i++)
        p[group][i >> 3] |= (uint8_t)(1u << (i & 7));
    goto out;
whole:
    /* There's no memory for the group's map, so block all of its free clusters while this
     * transaction might be replayed. This way freeing can't fail halfway through an operation.
     * These clusters don't get discarded either. */
    fs->pend_all[t->pidx][group >> 3] |= (uint8_t)(1u << (group & 7));
    t->nall++;
out:
    e4_os_unlock(fs->txlist_lock);
    return err;
}

/* Called with the allocator lock held. The pending maps change under txlist_lock. */
bool e4_tx_is_pending(struct e4_fs *fs, uint32_t group, uint32_t cluster) {
    bool r = false;
    if (!fs->pend[0])
        return false;
    e4_os_lock_shared(fs->txlist_lock);
    for (int k = 0; k < 3 && !r; k++) {
        const uint8_t *m = fs->pend[k][group];
        if ((m && (m[cluster >> 3] & (1u << (cluster & 7)))) || (fs->pend_all[k][group >> 3] & (1u << (group & 7))))
            r = true;
    }
    e4_os_unlock(fs->txlist_lock);
    return r;
}

/* ------------------------------------------------------------------------
 * The journal writer
 * ------------------------------------------------------------------------ */

static void jsb_csum(struct e4_jwriter *jw) {
    struct jbd2_super *s = (struct jbd2_super *)jw->sb;
    if (jw->csum2 || jw->csum3) {
        s->s_checksum = 0;
        s->s_checksum = be32(e4_crc32c(~0u, s, sizeof(*s)));
    }
}

static int jsb_write(struct e4_fs *fs, uint32_t start, uint32_t seq, unsigned flags) {
    struct e4_jwriter *jw = fs->jw;
    struct jbd2_super *s = (struct jbd2_super *)jw->sb;
    s->s_start = be32(start);
    s->s_sequence = be32(seq);
    jsb_csum(jw);
    return e4_dev_write(fs, jw->map[0], 1, jw->sb, flags);
}

void e4_jw_free(struct e4_fs *fs) {
    struct e4_jwriter *jw = fs->jw;
    if (!jw)
        return;
    if (jw->held) {
        /* the maps themselves are freed along with the transactions, see e4_tx_free */
        e4_os_free(jw->held->pend_groups);
        e4_os_free(jw->held);
    }
    e4_iput(jw->jinode);
    e4_os_free(jw->map);
    e4_os_free(jw->sb);
    e4_os_free(jw->desc);
    e4_os_free(jw->data);
    e4_os_free(jw);
    fs->jw = NULL;
}

/* the reason why a volume can't be mounted, as text */
struct reason {
    char *text;
    size_t len;
};

/* Opens the journal's inode, allocates memory for its blocks and finds out where they are. Sets
 * *blocks to their number. */
static int open_journal(struct e4_fs *fs, struct reason *why, uint64_t *blocks) {
    struct e4_jwriter *jw = fs->jw;
    int err = e4_iget(fs, fs->sb.s_journal_inum, &jw->jinode);

    if (err) {
        e4_snprintf(why->text, why->len, "can't read the journal inode (%s)", e4_strerror(err));
        return err;
    }
    uint64_t n = *blocks = jw->jinode->size >> fs->block_bits;
    if (n < JBD2_MIN_JOURNAL_BLOCKS / 4 || n > (1u << 30)) {
        e4_snprintf(why->text, why->len, "the journal size is bad");
        return e4_corrupt(fs, "journal size", n);
    }
    jw->sb = e4_os_alloc(fs->block_size);
    jw->map = e4_os_alloc(n * sizeof(*jw->map));
    jw->desc = e4_os_alloc(fs->block_size);
    jw->data = e4_os_alloc(fs->block_size);
    if (!jw->sb || !jw->map || !jw->desc || !jw->data)
        return E4_ERR_NOMEM;
    for (uint32_t l = 0; l < n;) {
        struct e4_map m;
        err = e4_bmap(jw->jinode, l, (uint32_t)(n - l), &m);
        if (err)
            return err;
        if (m.kind != E4_MAP_DATA) {
            e4_snprintf(why->text, why->len, "the journal has holes");
            return e4_corrupt(fs, "hole in the journal", l);
        }
        for (uint32_t i = 0; i < m.len && l < n; i++, l++)
            jw->map[l] = m.pblk + i;
    }
    return e4_dev_read(fs, jw->map[0], 1, jw->sb);
}

/* Checks that the journal is empty and that we're able to write to it. */
static int check_journal(struct e4_fs *fs, struct reason *why) {
    const struct jbd2_super *s = (const struct jbd2_super *)fs->jw->sb;
    uint32_t type = be32(s->s_header.h_blocktype), unknown = be32(s->s_feature_incompat) & ~JBD2_KNOWN_INCOMPAT;

    if (be32(s->s_header.h_magic) != JBD2_MAGIC || (type != JBD2_SUPERBLOCK_V1 && type != JBD2_SUPERBLOCK_V2) ||
        be32(s->s_blocksize) != fs->block_size) {
        e4_snprintf(why->text, why->len, "the journal superblock is bad");
        return e4_corrupt(fs, "journal superblock", 0);
    }
    if (type == JBD2_SUPERBLOCK_V1) {
        e4_snprintf(why->text, why->len, "a version 1 journal");
        return E4_ERR_UNSUPP;
    }
    if (unknown) {
        e4_snprintf(why->text, why->len, "the journal has unknown features 0x%x", unknown);
        return E4_ERR_UNSUPP;
    }
    if (be32(s->s_start) != 0) {
        e4_snprintf(why->text, why->len, "the journal isn't empty after recovery");
        return e4_corrupt(fs, "journal start", be32(s->s_start));
    }
    return 0;
}

/* Chooses the journal features as Linux does: 64-bit tags for large volumes, and checksum v3
 * with metadata_csum. */
static int choose_features(struct e4_fs *fs, struct reason *why, uint32_t *features) {
    const uint32_t csums = JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3;
    struct e4_jwriter *jw = fs->jw;
    struct jbd2_super *s = (struct jbd2_super *)jw->sb;
    uint32_t has = be32(s->s_feature_incompat), want = has;

    if (fs->blocks > 0xFFFFFFFFull)
        want |= JBD2_FEATURE_INCOMPAT_64BIT;
    if (fs->csum && !(want & csums))
        want |= JBD2_FEATURE_INCOMPAT_CSUM_V3;
    if (want & JBD2_FEATURE_INCOMPAT_CSUM_V3)
        want &= ~JBD2_FEATURE_INCOMPAT_CSUM_V2;
    jw->csum2 = want & JBD2_FEATURE_INCOMPAT_CSUM_V2;
    jw->csum3 = want & JBD2_FEATURE_INCOMPAT_CSUM_V3;
    jw->is64 = want & JBD2_FEATURE_INCOMPAT_64BIT;
    if (want & csums) {
        if (!(has & csums)) {
            s->s_checksum_type = JBD2_CRC32C_CHKSUM;
            s->s_feature_compat &= ~be32(JBD2_FEATURE_COMPAT_CHECKSUM);
        } else if (s->s_checksum_type != JBD2_CRC32C_CHKSUM) {
            e4_snprintf(why->text, why->len, "unknown journal checksum type");
            return E4_ERR_UNSUPP;
        }
        jw->csum_seed = e4_crc32c(~0u, s->s_uuid, 16);
    }
    if (jw->csum3)
        jw->tag_bytes = sizeof(struct jbd2_block_tag3);
    else {
        jw->tag_bytes = sizeof(struct jbd2_block_tag) + (jw->csum2 ? 2 : 0);
        if (!jw->is64)
            jw->tag_bytes -= 4;
    }
    *features = want;
    return 0;
}

/* Finds the part of the journal's blocks containing the log. */
static int find_log(struct e4_fs *fs, struct reason *why, uint64_t blocks, uint32_t features) {
    struct e4_jwriter *jw = fs->jw;
    const struct jbd2_super *s = (const struct jbd2_super *)jw->sb;
    uint32_t maxlen = be32(s->s_maxlen);

    jw->first = be32(s->s_first);
    jw->last = maxlen;
    if (features & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) {
        uint32_t fc = be32(s->s_num_fc_blks) ? be32(s->s_num_fc_blks) : JBD2_MIN_FC_BLOCKS;
        jw->last = fc < maxlen ? maxlen - fc : 0;
    }
    if (maxlen > blocks || jw->first == 0 || jw->first + 16 >= jw->last) {
        e4_snprintf(why->text, why->len, "the journal geometry is bad");
        return e4_corrupt(fs, "journal geometry", 0);
    }
    jw->seq = be32(s->s_sequence);
    return 0;
}

int e4_jw_init(struct e4_fs *fs, char *text, size_t len) {
    struct reason why = {text, len};
    struct e4_jwriter *jw;
    uint32_t features = 0;
    uint64_t blocks = 0;
    int err;

    if (!(fs->compat & E4_COMPAT_HAS_JOURNAL))
        return 0;
    if (!fs->sb.s_journal_inum) {
        e4_snprintf(text, len, "the journal is on another device");
        return E4_ERR_UNSUPP;
    }
    fs->jw = jw = e4_os_zalloc(sizeof(*jw));
    if (!jw)
        return E4_ERR_NOMEM;
    err = open_journal(fs, &why, &blocks);
    if (!err)
        err = check_journal(fs, &why);
    if (!err)
        err = choose_features(fs, &why, &features);
    if (!err)
        err = find_log(fs, &why, blocks, features);
    struct jbd2_super *s = (struct jbd2_super *)jw->sb;
    if (!err && features != be32(s->s_feature_incompat)) {
        s->s_feature_incompat = be32(features);
        err = jsb_write(fs, 0, jw->seq, E4_IO_DURABLE);
    }
    if (err) {
        e4_jw_free(fs);
        return err;
    }
    /* a quarter of the log, like j_max_transaction_buffers in Linux */
    fs->max_tx_bufs = (jw->last - jw->first) / 4;
    /* The size it can reach if every open handle uses all of its credits. The rest is for
     * descriptors, and for what the commit itself changes. */
    fs->tx_hard = fs->max_tx_bufs * 3;
    return 0;
}

/* The number of tags that fit into a descriptor block. The first tag is followed by the UUID. */
static uint32_t tags_per_desc(struct e4_fs *fs) {
    struct e4_jwriter *jw = fs->jw;
    uint32_t room = fs->block_size - sizeof(struct jbd2_header) - ((jw->csum2 || jw->csum3) ? 4 : 0) - 16;
    return room / jw->tag_bytes;
}

/* A block starting with the journal's magic number has to be escaped, i.e. its copy in the log
 * starts with zeroes instead. */
static bool is_escaped(const struct frozen *f) { return be32(e4_le32(f->data)) == JBD2_MAGIC; }

static void copy_for_log(uint8_t *to, const struct frozen *f, uint32_t bs) {
    e4_memcpy(to, f->data, bs);
    if (is_escaped(f))
        e4_memset(to, 0, 4);
}

static uint32_t copy_csum(struct e4_fs *fs, const struct frozen *f, uint32_t tid) {
    struct e4_jwriter *jw = fs->jw;
    const uint8_t *src = f->data;
    uint32_t seq = be32(tid);
    if (!jw->csum2 && !jw->csum3)
        return 0;
    if (is_escaped(f)) {
        copy_for_log(jw->data, f, fs->block_size);
        src = jw->data;
    }
    return e4_crc32c(e4_crc32c(jw->csum_seed, &seq, 4), src, fs->block_size);
}

/* Fills jw->desc with the descriptor block for n copies, with one tag for each. */
static void fill_descriptor(struct e4_fs *fs, const struct frozen *fr, uint32_t n, uint32_t tid) {
    struct e4_jwriter *jw = fs->jw;
    uint8_t *desc = jw->desc;
    uint32_t bs = fs->block_size;
    struct jbd2_header *h = (struct jbd2_header *)desc;
    uint32_t off = sizeof(*h);

    e4_memset(desc, 0, bs);
    h->h_magic = be32(JBD2_MAGIC);
    h->h_blocktype = be32(JBD2_DESCRIPTOR_BLOCK);
    h->h_sequence = be32(tid);
    for (uint32_t k = 0; k < n; k++) {
        const struct frozen *f = &fr[k];
        uint32_t flags = (is_escaped(f) ? JBD2_FLAG_ESCAPE : 0) | (k > 0 ? JBD2_FLAG_SAME_UUID : 0) |
                         (k == n - 1 ? JBD2_FLAG_LAST_TAG : 0);
        uint32_t c = copy_csum(fs, f, tid);
        if (jw->csum3) {
            struct jbd2_block_tag3 *t = (void *)(desc + off);
            t->t_blocknr = be32((uint32_t)f->blk);
            t->t_blocknr_high = jw->is64 ? be32((uint32_t)(f->blk >> 32)) : 0;
            t->t_flags = be32(flags);
            t->t_checksum = be32(c);
        } else {
            struct jbd2_block_tag *t = (void *)(desc + off);
            t->t_blocknr = be32((uint32_t)f->blk);
            t->t_flags = be16((uint16_t)flags);
            t->t_checksum = be16((uint16_t)c);
            if (jw->is64)
                t->t_blocknr_high = be32((uint32_t)(f->blk >> 32));
        }
        off += jw->tag_bytes;
        if (k == 0) {
            e4_memcpy(desc + off, ((struct jbd2_super *)jw->sb)->s_uuid, 16);
            off += 16;
        }
    }
    if (jw->csum2 || jw->csum3) {
        struct jbd2_block_tail *t = (void *)(desc + bs - sizeof(*t));
        t->t_checksum = 0;
        t->t_checksum = be32(e4_crc32c(jw->csum_seed, desc, bs));
    }
}

/* Returns the maximum number of blocks to write at once. */
static uint32_t longest_run(struct e4_fs *fs) { return e4_max(1u, (256u << 10) >> fs->block_bits); }

/* Writes jw->desc and the n copies it describes to the log, starting at pos. run is either NULL
 * or a buffer of longest_run() blocks. */
static int write_copies(struct e4_fs *fs, uint32_t pos, const struct frozen *fr, uint32_t n, uint8_t *run) {
    struct e4_jwriter *jw = fs->jw;
    uint32_t bs = fs->block_size, total = 1 + n, most = run ? longest_run(fs) : 1;
    uint8_t *room = run ? run : jw->data;

    for (uint32_t j = 0, r; j < total; j += r) {
        uint64_t pblk = jw->map[pos + j];
        for (r = 1; j + r < total && r < most && jw->map[pos + j + r] == pblk + r;)
            r++;
        const uint8_t *src = room;
        if (r == 1 && j == 0)
            src = jw->desc;
        else if (r == 1 && !is_escaped(&fr[j - 1]))
            src = fr[j - 1].data;
        else
            for (uint32_t m = 0; m < r; m++) {
                if (j + m == 0)
                    e4_memcpy(room, jw->desc, bs);
                else
                    copy_for_log(room + (size_t)m * bs, &fr[j + m - 1], bs);
            }
        int err = e4_dev_write(fs, pblk, r, src, 0);
        if (err)
            return err;
    }
    return 0;
}

static int write_commit_block(struct e4_fs *fs, uint32_t pos, uint32_t tid) {
    struct e4_jwriter *jw = fs->jw;
    struct jbd2_commit_header *c = (struct jbd2_commit_header *)jw->desc;
    int64_t sec;
    uint32_t nsec;

    e4_memset(c, 0, fs->block_size);
    c->h_magic = be32(JBD2_MAGIC);
    c->h_blocktype = be32(JBD2_COMMIT_BLOCK);
    c->h_sequence = be32(tid);
    e4_os_now(&sec, &nsec);
    c->h_commit_sec = be64((uint64_t)sec);
    c->h_commit_nsec = be32(nsec);
    if (jw->csum2 || jw->csum3) {
        c->h_chksum_type = JBD2_CRC32C_CHKSUM;
        c->h_chksum_size = 4;
        c->h_chksum[0] = be32(e4_crc32c(jw->csum_seed, c, fs->block_size));
    }
    return e4_dev_write(fs, jw->map[pos], 1, c, E4_IO_DURABLE);
}

/* Writes the log: descriptor blocks, each followed by its copies, and after a flush the commit
 * block. */
static int write_log(struct e4_fs *fs, struct frozen *fr, uint32_t n, uint32_t tid) {
    struct e4_jwriter *jw = fs->jw;
    uint32_t per = tags_per_desc(fs), need = n + (n + per - 1) / per + 1;
    int err = 0;

    if (need > jw->last - jw->first)
        return e4_write_failed(fs, E4_ERR_NOSPC, "a transaction larger than the journal");
    /* Start after the last transaction. That one has to stay intact, as it would be replayed
     * until the superblock points past it. If there isn't enough room, start at the beginning. */
    uint32_t pos = jw->live ? jw->tend : jw->first;
    if (pos + need > jw->last)
        pos = jw->first;
    if (jw->live && pos < jw->tend && pos + need > jw->tstart) {
        /* This would overwrite the last transaction. Its home writes are already on disk, so
         * mark the journal as empty first. */
        err = jsb_write(fs, 0, tid, E4_IO_DURABLE);
        if (err)
            return err;
    }
    uint32_t tstart = pos;
    uint8_t *run = e4_os_alloc((size_t)longest_run(fs) * fs->block_size); /* if this fails, write one block at a time */
    for (uint32_t i = 0; i < n && !err;) {
        uint32_t cnt = e4_min(per, n - i);
        fill_descriptor(fs, fr + i, cnt, tid);
        err = write_copies(fs, pos, fr + i, cnt, run);
        pos += 1 + cnt;
        i += cnt;
    }
    e4_os_free(run);
    /* The journal superblock points to the transaction. Everything before the commit block has
     * to be on disk before that is written. */
    if (!err)
        err = jsb_write(fs, tstart, tid, 0);
    if (!err)
        err = e4_os_flush(fs->dev);
    if (!err)
        err = write_commit_block(fs, pos, tid);
    if (!err) {
        jw->tstart = tstart;
        jw->tend = pos + 1;
    }
    return err;
}

/* Sorts by block number. This is a heapsort, as it needs neither recursion nor extra memory. */
static void sift(struct frozen *a, uint32_t start, uint32_t end) {
    uint32_t root = start;
    while (2 * root + 1 < end) {
        uint32_t child = 2 * root + 1;
        if (child + 1 < end && a[child].blk < a[child + 1].blk)
            child++;
        if (a[root].blk >= a[child].blk)
            return;
        struct frozen t = a[root];
        a[root] = a[child];
        a[child] = t;
        root = child;
    }
}

static void sort_frozen(struct frozen *a, uint32_t n) {
    if (n < 2)
        return;
    for (uint32_t i = n / 2; i-- > 0;)
        sift(a, i, n);
    for (uint32_t end = n - 1; end > 0; end--) {
        struct frozen t = a[0];
        a[0] = a[end];
        a[end] = t;
        sift(a, 0, end);
    }
}

/* Writes the copies to their home locations, combining contiguous blocks. */
static int write_home(struct e4_fs *fs, struct frozen *fr, uint32_t n, bool flush) {
    uint32_t bs = fs->block_size, max_run = longest_run(fs);
    uint8_t *run = e4_os_alloc((size_t)max_run * bs);
    int err = 0;

    for (uint32_t i = 0; i < n && !err;) {
        uint32_t k = 1;
        while (run && i + k < n && k < max_run && fr[i + k].blk == fr[i].blk + k)
            k++;
        if (k == 1)
            err = e4_dev_write(fs, fr[i].blk, 1, fr[i].data, 0);
        else {
            for (uint32_t j = 0; j < k; j++)
                e4_memcpy(run + (size_t)j * bs, fr[i + j].data, bs);
            err = e4_dev_write(fs, fr[i].blk, k, run, 0);
        }
        i += k;
    }
    e4_os_free(run);
    if (!err && flush)
        err = e4_os_flush(fs->dev);
    return err;
}

/* Copies the superblock with the current counters to its buffer in the transaction being closed. */
static int super_to_buffer(struct e4_fs *fs, struct e4_tx *h) {
    uint64_t blk = E4_SUPER_OFFSET >> fs->block_bits;
    uint32_t off = E4_SUPER_OFFSET & (fs->block_size - 1);
    struct e4_buf *b;
    int err = e4_bread(fs, blk, &b);
    if (err)
        return err;
    e4_os_lock_excl(fs->sb_lock);
    e4_super_update(fs);
    if (fs->csum)
        fs->sb.s_checksum = e4_csum_super(&fs->sb);
    e4_memcpy(b->data + off, &fs->sb, sizeof(fs->sb));
    __atomic_store_n(&fs->sb_dirty, 0, __ATOMIC_RELEASE); /* any change after this counts as a new one */
    e4_os_unlock(fs->sb_lock);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    return err;
}

/* The contents of a transaction's buffers at the time it was closed. */
struct copies {
    struct frozen *fr;
    uint32_t n;
    uint8_t *slab;      /* a single allocation for everything, or NULL if there wasn't enough memory */
};

static void free_copies(struct copies *c) {
    for (uint32_t i = 0; i < c->n && !c->slab; i++)
        e4_os_free(c->fr[i].data);
    e4_os_free(c->slab);
    e4_os_free(c->fr);
}

static int take_copies(struct e4_fs *fs, struct e4_txn *t, struct copies *c) {
    c->fr = e4_os_zalloc((size_t)t->nbufs * sizeof(*c->fr));
    if (!c->fr)
        return E4_ERR_NOMEM;
    c->slab = e4_os_alloc((size_t)t->nbufs * fs->block_size);
    for (struct e4_buf *b = t->head; b; b = b->tx_next) {
        struct frozen *f = &c->fr[c->n];
        f->data = c->slab ? c->slab + (size_t)c->n * fs->block_size : e4_os_alloc(fs->block_size);
        if (!f->data)
            return E4_ERR_NOMEM;
        e4_memcpy(f->data, b->data, fs->block_size);
        f->blk = b->blk;
        f->buf = b;
        c->n++;
    }
    return 0;
}

/* Closes the running transaction and replaces it with next. *closed stays NULL if there's
 * nothing to commit. On error, the transaction stays open. Called with commit_lock held. */
static int close_running(struct e4_fs *fs, struct e4_txn *next, struct e4_txn **closed, struct copies *c) {
    struct e4_txn *t;
    int err = 0;

    e4_os_lock_excl(fs->tx_lock);
    /* Set this before changing the running transaction and sb_dirty, see e4_commit_pending. */
    __atomic_store_n(&fs->committing, true, __ATOMIC_RELEASE);
    t = fs->running;
    if (fs->write_error) {
        err = E4_ERR_IO; /* a handle that failed in the meantime left a change half done, see e4_tx_end_err */
        goto out;
    }
    if (t->nbufs == 0 && !__atomic_load_n(&fs->sb_dirty, __ATOMIC_RELAXED)) {
        __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
        goto out;
    }
    struct e4_tx h = {fs, 1, t->tid, 0};
    err = e4_quota_sync(&h);
    /* Don't write the superblock only because of the counters. A mount takes these from the
     * descriptors, as Linux does. Each time we write it, a power cut can leave half of it, and
     * then only mend_super can help. */
    if (!err && __atomic_load_n(&fs->sb_dirty, __ATOMIC_ACQUIRE))
        err = super_to_buffer(fs, &h);
    if (!err)
        err = take_copies(fs, t, c);
    if (err)
        goto out;
    /* Remove the buffers from the running list. They stay dirty until they've been written home. */
    e4_os_lock_excl(fs->txlist_lock);
    for (uint32_t i = 0; i < c->n; i++) {
        struct e4_buf *b = c->fr[i].buf;
        b->tx_tid = 0;
        b->tx_next = NULL;
        b->commits++;
    }
    if (fs->jw)
        t->tid = fs->jw->seq;   /* transaction IDs are the journal's sequence numbers */
    next->tid = t->tid + 1 ? t->tid + 1 : 1; /* 0 means that a buffer isn't on any list */
    __atomic_store_n(&fs->running, next, __ATOMIC_RELEASE);
    e4_os_unlock(fs->txlist_lock);
    *closed = t;
out:
    e4_os_unlock(fs->tx_lock);
    return err;
}

/* Writes t to the log and then home, and frees it. */
static int write_transaction(struct e4_fs *fs, struct e4_txn *t, struct copies *c) {
    uint64_t t0 = e4_os_ticks_ms();
    int err = 0;

    sort_frozen(c->fr, c->n);
    if (fs->jw) {
        /* The last transaction's home writes have to be on disk before we overwrite its log. */
        if (fs->jw->live)
            err = e4_os_flush(fs->dev);
        if (!err)
            err = write_log(fs, c->fr, c->n, t->tid);
        if (err)
            e4_write_failed(fs, err, "writing the journal");
        else
            fs->jw->seq = t->tid + 1;
    }
    if (!err) {
        err = write_home(fs, c->fr, c->n, !fs->jw);
        if (err)
            e4_write_failed(fs, err, "writing metadata");
    }
    fs->kbytes_written += ((uint64_t)c->n << fs->block_bits) >> 10;
    E4_DBG("commit %u: %u blocks in %llu ms", t->tid, c->n, (unsigned long long)(e4_os_ticks_ms() - t0));

    if (!err)
        discard_pending(fs, fs->jw ? fs->jw->held : t);
    e4_os_lock_excl(fs->txlist_lock);
    for (uint32_t i = 0; i < c->n; i++) {
        struct e4_buf *b = c->fr[i].buf;
        if (--b->commits == 0 && b->tx_tid == 0 && !err)
            __atomic_and_fetch(&b->flags, ~E4_BUF_DIRTY, __ATOMIC_RELEASE);
    }
    /* This transaction's frees are now on disk. Without a journal, its clusters can be reused.
     * With one, only those of the transaction that it replaced in the log can. */
    struct e4_txn *done = t;
    if (fs->jw && !err) {
        done = fs->jw->held;
        fs->jw->held = t;
        __atomic_store_n(&fs->jw->live, true, __ATOMIC_RELAXED);
    }
    if (done)
        release_pending(fs, done);
    e4_os_unlock(fs->txlist_lock);
    for (uint32_t i = 0; i < c->n; i++)
        e4_brelse(c->fr[i].buf);
    if (done) {
        e4_os_free(done->pend_groups);
        e4_os_free(done);
    }
    __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
    return err;
}

/* Creates quota entries for IDs that didn't have any, as part of the transaction about to be
 * closed. The handle ignores the size limit, as this can be called from e4_tx_begin. */
static int prepare_quota(struct e4_fs *fs) {
    e4_os_lock_shared(fs->tx_lock);
    struct e4_tx h = {fs, 64, fs->running->tid, 0};
    int err = e4_quota_prepare_pending(&h);
    e4_os_unlock(fs->tx_lock);
    /* If we're out of memory it stays pending, and the next commit tries again. */
    return err && err != E4_ERR_NOMEM ? e4_write_failed(fs, err, "quota file update") : err;
}

static int commit(struct e4_fs *fs, bool *wrote) {
    struct e4_txn *next = NULL, *closed = NULL;
    struct copies c = {0};
    int err = 0;

    if (fs->readonly)
        return 0;
    if (fs->write_error)
        return E4_ERR_IO;
    if (e4_quota_has_pending(fs))
        err = prepare_quota(fs);
    if (err)
        return err;
    e4_os_lock_excl(fs->commit_lock);
    if (!fs->readonly) { /* it might have been shut down in the meantime */
        next = txn_new(0, (uint8_t)((fs->running->pidx + 1) % 3));
        err = next ? close_running(fs, next, &closed, &c) : E4_ERR_NOMEM;
    }
    if (closed) {
        err = write_transaction(fs, closed, &c);
        *wrote = !err;
    } else
        e4_os_free(next);
    free_copies(&c);
    __atomic_store_n(&fs->committing, false, __ATOMIC_RELEASE);
    e4_os_unlock(fs->commit_lock);
    return err;
}

int e4_commit(struct e4_fs *fs) {
    bool wrote = false;
    return commit(fs, &wrote);
}

/* Makes sure that everything done and written before this call is on disk when it returns, for
 * write-through. A commit flushes the device's cache. If there's nothing to commit, or another
 * thread has just done it, the data still has to be flushed. */
int e4_sync(struct e4_fs *fs) {
    bool wrote = false;
    int err = commit(fs, &wrote);
    return err || wrote ? err : e4_os_flush(fs->dev);
}

/* Empties the log. This flushes the last transaction's home writes, marks the journal as empty
 * and releases the freed clusters. Used when a volume is idle, is being marked as clean, or
 * doesn't have enough space for an allocation. */
int e4_checkpoint(struct e4_fs *fs) {
    struct e4_jwriter *jw = fs->jw;
    struct e4_txn *t;
    int err;

    if (!jw || fs->readonly)
        return 0;
    e4_os_lock_excl(fs->commit_lock);
    if (!jw->live || fs->write_error) {
        e4_os_unlock(fs->commit_lock);
        return fs->write_error ? E4_ERR_IO : 0;
    }
    err = e4_os_flush(fs->dev);
    if (!err)
        err = jsb_write(fs, 0, jw->seq, E4_IO_DURABLE);
    if (err) {
        e4_write_failed(fs, err, "emptying the journal");
        e4_os_unlock(fs->commit_lock);
        return err;
    }
    __atomic_store_n(&jw->live, false, __ATOMIC_RELAXED);
    discard_pending(fs, jw->held);
    e4_os_lock_excl(fs->txlist_lock);
    t = jw->held;
    jw->held = NULL;
    if (t)
        release_pending(fs, t);
    e4_os_unlock(fs->txlist_lock);
    if (t) {
        e4_os_free(t->pend_groups);
        e4_os_free(t);
    }
    e4_os_unlock(fs->commit_lock);
    return 0;
}

static uint32_t running_bufs(struct e4_fs *fs) {
    /* a commit might replace the running transaction and free it */
    e4_os_lock_shared(fs->txlist_lock);
    uint32_t n = fs->running->nbufs;
    e4_os_unlock(fs->txlist_lock);
    return n;
}

/* Whether there's anything left to commit or checkpoint. Called with commit_lock held. */
bool e4_tx_unclean(struct e4_fs *fs) { return running_bufs(fs) || (fs->jw && fs->jw->live); }

/* Whether the log has a transaction, and the volume has been idle for a commit interval. */
bool e4_checkpoint_due(struct e4_fs *fs) {
    if (!fs->jw || !__atomic_load_n(&fs->jw->live, __ATOMIC_RELAXED) || fs->readonly || fs->write_error)
        return false;
    return e4_os_ticks_ms() - __atomic_load_n(&fs->last_commit_ms, __ATOMIC_RELAXED) >= fs->commit_ms;
}

/* Returns the number of clusters which have been freed but can't be reused yet. They belong to
 * the running transaction, one being committed, or the one left in the log. */
uint64_t e4_frees_pending(struct e4_fs *fs) {
    e4_os_lock_shared(fs->txlist_lock);
    uint64_t n = fs->pend_clusters;
    e4_os_unlock(fs->txlist_lock);
    return n;
}

int e4_release_frees(struct e4_fs *fs) {
    int err = e4_commit(fs);
    if (!err)
        err = e4_checkpoint(fs);
    return err;
}

bool e4_retry_nospc(struct e4_fs *fs, int err, bool *tried) {
    if (err != E4_ERR_NOSPC || *tried)
        return false;
    *tried = true;
    /* another thread might have released them already */
    return !e4_frees_pending(fs) || !e4_release_frees(fs);
}

int e4_have_clusters(struct e4_fs *fs, uint64_t n) {
    e4_os_lock_shared(fs->alloc_lock);
    uint64_t free = fs->free_clusters;
    e4_os_unlock(fs->alloc_lock);
    uint64_t wait = e4_frees_pending(fs);
    return !wait || free >= wait + n + e4_held_back(fs) ? 0 : e4_release_frees(fs);
}

/* Whether there are changes that aren't on disk yet, either in the running transaction or in one
 * being written by another thread. Check that last, as the other thread sets committing before
 * it empties the others. */
bool e4_commit_pending(struct e4_fs *fs) {
    if (fs->readonly || fs->write_error || !__atomic_load_n(&fs->running, __ATOMIC_ACQUIRE))
        return false;
    return running_bufs(fs) || __atomic_load_n(&fs->sb_dirty, __ATOMIC_ACQUIRE) || e4_quota_has_pending(fs) ||
           __atomic_load_n(&fs->committing, __ATOMIC_ACQUIRE);
}

bool e4_commit_due(struct e4_fs *fs) {
    if (fs->readonly || fs->write_error || !__atomic_load_n(&fs->running, __ATOMIC_ACQUIRE))
        return false;
    if (!running_bufs(fs) && !__atomic_load_n(&fs->sb_dirty, __ATOMIC_RELAXED))
        return false;
    return e4_os_ticks_ms() - __atomic_load_n(&fs->last_commit_ms, __ATOMIC_RELAXED) >= fs->commit_ms;
}

/* ------------------------------------------------------------------------
 * Time stamps
 * ------------------------------------------------------------------------ */

void e4_encode_time(const struct e4_time *t, uint32_t *base, uint32_t *extra) {
    int64_t s = t->sec;
    /* the supported range is 1901-12-13 to 2446-05-10 */
    if (s < -0x80000000ll)
        s = -0x80000000ll;
    if (s > 0x37fffffffll)
        s = 0x37fffffffll;
    *base = (uint32_t)s;
    uint32_t epoch = (uint32_t)(((uint64_t)(s - (int32_t)(uint32_t)s)) >> 32) & 3;
    *extra = epoch | ((t->nsec > 999999999 ? 999999999 : t->nsec) << 2);
}
