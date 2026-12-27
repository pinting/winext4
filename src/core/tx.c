/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Transactions and the journal writer. The on-disk format is jbd2's
 * (Linux fs/jbd2/commit.c, Stephen C. Tweedie, Red Hat): descriptor blocks with block
 * tags (checksum v2/v3, 64-bit block numbers, escaping), the logged blocks, a commit
 * block.
 *
 * Handles hold the transaction lock shared while they change buffers; a commit takes it
 * exclusively only to close the transaction and copy its buffers (frozen copies), so the
 * next transaction can change them at once. The commit flushes (the previous
 * transaction's home writes are durable: its log may be overwritten), writes the journal
 * superblock (pointing at the log's start) and the copies to the log, flushes, writes the
 * commit block, flushes again (a home write that a power cut left on the disk without the commit
 * block couldn't be undone) and writes the copies home without waiting. The
 * log holds at most the last committed transaction, which is replayed after a crash
 * (harmless: it's the newest state of those blocks). So that no revoke records are
 * needed, a freed cluster isn't reused while the transaction that freed it may still be
 * replayed: until the next commit replaces it in the log, or a checkpoint (flush, journal
 * marked empty) when the volume is idle, clean or short of space (e4_tx_pending_free,
 * three generations). Three device syncs per commit. Without a journal the copies go
 * home and are flushed directly. */

#include "e4_int.h"

struct e4_txn {
    uint32_t tid;
    uint8_t pidx;               /* its pending-free maps: fs->pend[pidx] */
    struct e4_buf *head;
    uint32_t nbufs;
    uint32_t resv;              /* the credits of its open handles */
    uint32_t *pend_groups;      /* groups with clusters freed by this transaction */
    uint32_t npend, pend_cap;
    uint32_t nall;              /* groups it holds back whole (fs->pend_all[pidx]) */
    uint64_t nclusters;         /* its part of fs->pend_clusters */
};

struct e4_jwriter {
    struct e4_inode *jinode;
    uint64_t *map;              /* physical block of each journal block */
    uint32_t first, last;       /* the log area [first, last) */
    bool csum2, csum3, is64;
    uint32_t csum_seed;
    uint32_t tag_bytes;
    uint32_t seq;               /* the next transaction's id */
    uint8_t *sb;                /* the journal superblock's block */
    uint8_t *desc, *data;       /* blocks write_log works in (commit_lock): a transaction being
                                 * written can't wait for memory */
    bool live;                  /* the log holds the last transaction (home writes not flushed) */
    uint32_t tstart, tend;      /* where it is in the log: [tstart, tend) */
    struct e4_txn *held;        /* that transaction: its frees wait until it can't be replayed */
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
    /* without a journal: keep transactions to a few MiB of metadata */
    if (!fs->max_tx_bufs)
        fs->max_tx_bufs = (uint32_t)e4_max((8u << 20) >> fs->block_bits, 256u);
    fs->tx_hard = UINT32_MAX;
    __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
    return 0;
}

/* Tells the device that the clusters t freed hold nothing, before they can be reused (TRIM,
 * as Linux's discard mount option does): the caller holds commit_lock, so t's maps stay as
 * they are, and allocations go on meanwhile. A device that refuses is asked no more. */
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
        /* buffers still on the list (a commit failed): drop them */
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
            /* the handles open now could fill the log: let them end */
            e4_os_lock_excl(fs->tx_lock);
            e4_os_unlock(fs->tx_lock);
            continue;
        }
        /* full: commit it first */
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
        /* referenced while on the list */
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
    /* other errors (no space, a name that exists...) come before any change, or after
     * complete steps */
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
        goto out; /* the whole group waits already */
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
    /* no memory for the group's map: none of its free clusters is reused while this
     * transaction may be replayed (so freeing, done halfway in an operation, doesn't fail;
     * they aren't discarded either) */
    fs->pend_all[t->pidx][group >> 3] |= (uint8_t)(1u << (group & 7));
    t->nall++;
out:
    e4_os_unlock(fs->txlist_lock);
    return err;
}

/* called with the allocator lock held; the pending maps change under txlist_lock */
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
        /* the pending maps themselves go with the transactions (e4_tx_free) */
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

int e4_jw_init(struct e4_fs *fs, char *why, size_t why_len) {
    struct e4_jwriter *jw;
    int err;

    if (!(fs->compat & E4_COMPAT_HAS_JOURNAL))
        return 0;
    if (!fs->sb.s_journal_inum) {
        e4_snprintf(why, why_len, "the journal is on another device");
        return E4_ERR_UNSUPP;
    }
    jw = e4_os_zalloc(sizeof(*jw));
    if (!jw)
        return E4_ERR_NOMEM;
    fs->jw = jw;
    err = e4_iget(fs, fs->sb.s_journal_inum, &jw->jinode);
    if (err) {
        e4_snprintf(why, why_len, "can't read the journal inode (%s)", e4_strerror(err));
        goto fail;
    }
    uint64_t jblocks = jw->jinode->size >> fs->block_bits;
    if (jblocks < JBD2_MIN_JOURNAL_BLOCKS / 4 || jblocks > (1u << 30)) {
        e4_snprintf(why, why_len, "the journal size is bad");
        err = e4_corrupt(fs, "journal size", jblocks);
        goto fail;
    }
    jw->sb = e4_os_alloc(fs->block_size);
    jw->map = e4_os_alloc(jblocks * sizeof(*jw->map));
    jw->desc = e4_os_alloc(fs->block_size);
    jw->data = e4_os_alloc(fs->block_size);
    if (!jw->sb || !jw->map || !jw->desc || !jw->data) {
        err = E4_ERR_NOMEM;
        goto fail;
    }
    for (uint32_t l = 0; l < jblocks;) {
        struct e4_map m;
        err = e4_bmap(jw->jinode, l, (uint32_t)(jblocks - l), &m);
        if (err)
            goto fail;
        if (m.kind != E4_MAP_DATA) {
            e4_snprintf(why, why_len, "the journal has holes");
            err = e4_corrupt(fs, "hole in the journal", l);
            goto fail;
        }
        for (uint32_t i = 0; i < m.len && l < jblocks; i++, l++)
            jw->map[l] = m.pblk + i;
    }
    err = e4_dev_read(fs, jw->map[0], 1, jw->sb);
    if (err)
        goto fail;
    struct jbd2_super *s = (struct jbd2_super *)jw->sb;
    uint32_t type = be32(s->s_header.h_blocktype);
    if (be32(s->s_header.h_magic) != JBD2_MAGIC || (type != JBD2_SUPERBLOCK_V1 && type != JBD2_SUPERBLOCK_V2) ||
        be32(s->s_blocksize) != fs->block_size) {
        e4_snprintf(why, why_len, "the journal superblock is bad");
        err = e4_corrupt(fs, "journal superblock", 0);
        goto fail;
    }
    if (type == JBD2_SUPERBLOCK_V1) {
        e4_snprintf(why, why_len, "a version 1 journal");
        err = E4_ERR_UNSUPP;
        goto fail;
    }
    uint32_t incompat = be32(s->s_feature_incompat);
    if (incompat & ~JBD2_KNOWN_INCOMPAT) {
        e4_snprintf(why, why_len, "the journal has unknown features 0x%x", incompat & ~JBD2_KNOWN_INCOMPAT);
        err = E4_ERR_UNSUPP;
        goto fail;
    }
    if (be32(s->s_start) != 0) {
        e4_snprintf(why, why_len, "the journal isn't empty after recovery");
        err = e4_corrupt(fs, "journal start", be32(s->s_start));
        goto fail;
    }
    /* like Linux: 64-bit tags on big volumes, checksum v3 with metadata_csum */
    uint32_t want = incompat;
    if (fs->blocks > 0xFFFFFFFFull)
        want |= JBD2_FEATURE_INCOMPAT_64BIT;
    if (fs->csum && !(want & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)))
        want |= JBD2_FEATURE_INCOMPAT_CSUM_V3;
    if (want & JBD2_FEATURE_INCOMPAT_CSUM_V3)
        want &= ~JBD2_FEATURE_INCOMPAT_CSUM_V2;
    jw->csum2 = want & JBD2_FEATURE_INCOMPAT_CSUM_V2;
    jw->csum3 = want & JBD2_FEATURE_INCOMPAT_CSUM_V3;
    jw->is64 = want & JBD2_FEATURE_INCOMPAT_64BIT;
    if (jw->csum2 || jw->csum3) {
        if (!(incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3))) {
            s->s_checksum_type = JBD2_CRC32C_CHKSUM;
            s->s_feature_compat &= ~be32(JBD2_FEATURE_COMPAT_CHECKSUM);
        } else if (s->s_checksum_type != JBD2_CRC32C_CHKSUM) {
            e4_snprintf(why, why_len, "unknown journal checksum type");
            err = E4_ERR_UNSUPP;
            goto fail;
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
    uint32_t maxlen = be32(s->s_maxlen);
    jw->first = be32(s->s_first);
    jw->last = maxlen;
    if (want & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) {
        uint32_t fc = be32(s->s_num_fc_blks) ? be32(s->s_num_fc_blks) : JBD2_MIN_FC_BLOCKS;
        jw->last = fc < maxlen ? maxlen - fc : 0;
    }
    if (maxlen > jblocks || jw->first == 0 || jw->first + 16 >= jw->last) {
        e4_snprintf(why, why_len, "the journal geometry is bad");
        err = e4_corrupt(fs, "journal geometry", 0);
        goto fail;
    }
    jw->seq = be32(s->s_sequence);
    if (want != incompat) {
        s->s_feature_incompat = be32(want);
        err = jsb_write(fs, 0, jw->seq, E4_IO_DURABLE);
        if (err)
            goto fail;
    }
    /* Linux's j_max_transaction_buffers: a quarter of the log */
    fs->max_tx_bufs = (jw->last - jw->first) / 4;
    /* what it may grow to with every open handle using all its credits (the rest is for
     * descriptors and what the commit itself changes) */
    fs->tx_hard = fs->max_tx_bufs * 3;
    return 0;
fail:
    e4_jw_free(fs);
    return err;
}

/* tags that fit in one descriptor block (the first one also carries the UUID) */
static uint32_t tags_per_desc(struct e4_fs *fs) {
    struct e4_jwriter *jw = fs->jw;
    uint32_t room = fs->block_size - sizeof(struct jbd2_header) - ((jw->csum2 || jw->csum3) ? 4 : 0) - 16;
    return room / jw->tag_bytes;
}

/* writes the log: descriptor blocks, the copies (coalesced into contiguous runs), then
 * (after a flush) the commit block */
static int write_log(struct e4_fs *fs, struct frozen *fr, uint32_t n, uint32_t tid) {
    struct e4_jwriter *jw = fs->jw;
    uint32_t bs = fs->block_size, per = tags_per_desc(fs);
    uint32_t ndesc = (n + per - 1) / per;
    uint32_t max_run = e4_max(1u, (256u << 10) >> fs->block_bits);
    uint8_t *desc = jw->desc, *data = jw->data, *run = NULL;
    int err = 0;

    uint32_t need = n + ndesc + 1;
    if (need > jw->last - jw->first)
        return e4_write_failed(fs, E4_ERR_NOSPC, "a transaction larger than the journal");
    /* best-effort contiguous staging buffer; falls back to per-block writes under low memory */
    run = e4_os_alloc((size_t)max_run * bs);
    /* after the last transaction (still the one replayed until the superblock moves past
     * it, so it must stay intact); at the start when it doesn't fit */
    uint32_t pos = jw->live ? jw->tend : jw->first;
    if (pos + need > jw->last)
        pos = jw->first;
    if (jw->live && pos < jw->tend && pos + need > jw->tstart) {
        /* it would overwrite the last transaction (whose home writes are durable): the
         * journal is marked empty first */
        err = jsb_write(fs, 0, tid, E4_IO_DURABLE);
        if (err)
            goto out;
    }
    uint32_t tstart = pos;
    for (uint32_t i = 0; i < n;) {
        uint32_t cnt = e4_min(per, n - i);
        e4_memset(desc, 0, bs);
        struct jbd2_header *h = (struct jbd2_header *)desc;
        h->h_magic = be32(JBD2_MAGIC);
        h->h_blocktype = be32(JBD2_DESCRIPTOR_BLOCK);
        h->h_sequence = be32(tid);
        uint32_t off = sizeof(*h);
        uint32_t desc_pos = pos;
        for (uint32_t k = 0; k < cnt; k++) {
            struct frozen *f = &fr[i + k];
            const uint8_t *src = f->data;
            uint32_t flags = 0;
            if (be32(e4_le32(src)) == JBD2_MAGIC) {
                /* escaped: the copy in the log starts with zeros */
                e4_memcpy(data, src, bs);
                e4_memset(data, 0, 4);
                src = data;
                flags |= JBD2_FLAG_ESCAPE;
            }
            if (k > 0)
                flags |= JBD2_FLAG_SAME_UUID;
            if (k == cnt - 1)
                flags |= JBD2_FLAG_LAST_TAG;
            uint32_t c = 0;
            if (jw->csum2 || jw->csum3) {
                uint32_t bseq = be32(tid);
                c = e4_crc32c(jw->csum_seed, &bseq, 4);
                c = e4_crc32c(c, src, bs);
            }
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
                t->t_checksum = (jw->csum2) ? be16((uint16_t)c) : 0;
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
        /* Write descriptor + cnt data blocks in contiguous physical runs. */
        uint32_t total = 1 + cnt;
        for (uint32_t j = 0; j < total;) {
            uint64_t pblk = jw->map[desc_pos + j];
            uint32_t r = 1;
            while (run && j + r < total && r < max_run && jw->map[desc_pos + j + r] == pblk + r)
                r++;
            if (r == 1) {
                const uint8_t *src = j == 0 ? desc : fr[i + j - 1].data;
                if (j > 0 && be32(e4_le32(src)) == JBD2_MAGIC) {
                    e4_memcpy(data, src, bs);
                    e4_memset(data, 0, 4);
                    src = data;
                }
                err = e4_dev_write(fs, pblk, 1, src, 0);
            } else {
                for (uint32_t m = 0; m < r; m++) {
                    uint8_t *dst = run + (size_t)m * bs;
                    const uint8_t *src = (j + m) == 0 ? desc : fr[i + j + m - 1].data;
                    e4_memcpy(dst, src, bs);
                    if ((j + m) > 0 && be32(e4_le32(src)) == JBD2_MAGIC)
                        e4_memset(dst, 0, 4);
                }
                err = e4_dev_write(fs, pblk, r, run, 0);
            }
            if (err)
                goto out;
            j += r;
        }
        pos += total;
        i += cnt;
    }
    /* the journal superblock points at the transaction; everything before the commit
     * block must be on the medium first */
    err = jsb_write(fs, tstart, tid, 0);  /* made durable by the flush below */
    if (!err)
        err = e4_os_flush(fs->dev);
    if (err)
        goto out;
    e4_memset(desc, 0, bs);
    struct jbd2_commit_header *c = (struct jbd2_commit_header *)desc;
    c->h_magic = be32(JBD2_MAGIC);
    c->h_blocktype = be32(JBD2_COMMIT_BLOCK);
    c->h_sequence = be32(tid);
    int64_t sec;
    uint32_t nsec;
    e4_os_now(&sec, &nsec);
    c->h_commit_sec = be64((uint64_t)sec);
    c->h_commit_nsec = be32(nsec);
    if (jw->csum2 || jw->csum3) {
        c->h_chksum_type = JBD2_CRC32C_CHKSUM;
        c->h_chksum_size = 4;
        c->h_chksum[0] = be32(e4_crc32c(jw->csum_seed, desc, bs));
    }
    err = e4_dev_write(fs, jw->map[pos], 1, desc, E4_IO_DURABLE);
    if (!err) {
        jw->tstart = tstart;
        jw->tend = pos + 1;
    }
out:
    e4_os_free(run);
    return err;
}

/* sorts by block number (heap sort: no recursion, no allocation) */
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

/* writes the copies home, contiguous runs together */
static int write_home(struct e4_fs *fs, struct frozen *fr, uint32_t n, bool flush) {
    uint32_t bs = fs->block_size, max_run = e4_max(1u, (256u << 10) >> fs->block_bits);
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

/* the superblock with the current counters, into its buffer in the closing transaction */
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
    __atomic_store_n(&fs->sb_dirty, 0, __ATOMIC_RELEASE); /* (a change from here on is another one) */
    e4_os_unlock(fs->sb_lock);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    return err;
}

static int commit(struct e4_fs *fs, bool *wrote) {
    struct e4_txn *t, *next;
    struct frozen *fr = NULL;
    uint8_t *slab = NULL;
    uint32_t n = 0;
    int err = 0;

    if (fs->readonly)
        return 0;
    if (fs->write_error)
        return E4_ERR_IO;
    if (e4_quota_has_pending(fs)) {
        /* quota slots for ids that had none, in the transaction about to close (a
         * handle that ignores the size limit: this may run from e4_tx_begin) */
        e4_os_lock_shared(fs->tx_lock);
        struct e4_tx ph = {fs, 64, fs->running->tid, 0};
        err = e4_quota_prepare_pending(&ph);
        e4_os_unlock(fs->tx_lock);
        if (err == E4_ERR_NOMEM)
            return err; /* still pending: the next commit tries again */
        if (err)
            return e4_write_failed(fs, err, "quota file update");
    }
    e4_os_lock_excl(fs->commit_lock);
    if (fs->readonly) {
        /* shut down meanwhile */
        e4_os_unlock(fs->commit_lock);
        return 0;
    }
    next = txn_new(0, (uint8_t)((fs->running->pidx + 1) % 3));
    if (!next) {
        e4_os_unlock(fs->commit_lock);
        return E4_ERR_NOMEM;
    }
    e4_os_lock_excl(fs->tx_lock);
    /* (before the running transaction and sb_dirty change: see e4_commit_pending) */
    __atomic_store_n(&fs->committing, true, __ATOMIC_RELEASE);
    t = fs->running;
    if (fs->write_error) {
        /* a handle that ended meanwhile left a half-done change in it (e4_tx_end_err) */
        __atomic_store_n(&fs->committing, false, __ATOMIC_RELEASE);
        e4_os_unlock(fs->tx_lock);
        e4_os_unlock(fs->commit_lock);
        e4_os_free(next);
        return E4_ERR_IO;
    }
    if (t->nbufs == 0 && !__atomic_load_n(&fs->sb_dirty, __ATOMIC_RELAXED)) {
        __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
        __atomic_store_n(&fs->committing, false, __ATOMIC_RELEASE);
        e4_os_unlock(fs->tx_lock);
        e4_os_unlock(fs->commit_lock);
        e4_os_free(next);
        return 0;
    }
    struct e4_tx h = {fs, 1, t->tid, 0};
    err = e4_quota_sync(&h);
    /* Not for the counters alone: as with Linux, a mount takes them from the descriptors. Each time the superblock is
     * written, a power cut can leave half of it, and only mend_super helps then. */
    if (!err && __atomic_load_n(&fs->sb_dirty, __ATOMIC_ACQUIRE))
        err = super_to_buffer(fs, &h);
    if (!err) {
        fr = e4_os_zalloc((size_t)t->nbufs * sizeof(*fr));
        if (!fr)
            err = E4_ERR_NOMEM;
    }
    if (!err) {
        slab = e4_os_alloc((size_t)t->nbufs * fs->block_size);
        for (struct e4_buf *b = t->head; b; b = b->tx_next) {
            fr[n].data = slab ? (slab + (size_t)n * fs->block_size) : e4_os_alloc(fs->block_size);
            if (!fr[n].data) {
                err = E4_ERR_NOMEM;
                break;
            }
            e4_memcpy(fr[n].data, b->data, fs->block_size);
            fr[n].blk = b->blk;
            fr[n].buf = b;
            n++;
        }
    }
    if (err) {
        /* nothing was written: the transaction stays open */
        __atomic_store_n(&fs->committing, false, __ATOMIC_RELEASE);
        e4_os_unlock(fs->tx_lock);
        e4_os_unlock(fs->commit_lock);
        if (slab)
            e4_os_free(slab);
        else
            for (uint32_t i = 0; i < n; i++)
                e4_os_free(fr[i].data);
        e4_os_free(fr);
        e4_os_free(next);
        return err;
    }
    /* close it: the buffers leave the running list (they stay dirty until home) */
    e4_os_lock_excl(fs->txlist_lock);
    for (uint32_t i = 0; i < n; i++) {
        struct e4_buf *b = fr[i].buf;
        b->tx_tid = 0;
        b->tx_next = NULL;
        b->commits++;
    }
    next->tid = t->tid + 1 ? t->tid + 1 : 1;
    if (fs->jw && fs->jw->seq != t->tid) {
        /* transaction ids follow the journal's sequence */
        t->tid = fs->jw->seq;
        next->tid = t->tid + 1 ? t->tid + 1 : 1; /* (0: on no list) */
    }
    __atomic_store_n(&fs->running, next, __ATOMIC_RELEASE);
    e4_os_unlock(fs->txlist_lock);
    e4_os_unlock(fs->tx_lock);

    sort_frozen(fr, n);
    uint64_t t0 = e4_os_ticks_ms();
    if (fs->jw) {
        /* the last transaction's home writes are durable before its log is overwritten */
        if (fs->jw->live)
            err = e4_os_flush(fs->dev);
        if (!err)
            err = write_log(fs, fr, n, t->tid);
        if (err)
            e4_write_failed(fs, err, "writing the journal");
        else
            fs->jw->seq = t->tid + 1;
    }
    if (!err) {
        err = write_home(fs, fr, n, !fs->jw);
        if (err)
            e4_write_failed(fs, err, "writing metadata");
    }
    fs->kbytes_written += ((uint64_t)n << fs->block_bits) >> 10;
    E4_DBG("commit %u: %u blocks in %llu ms", t->tid, n, (unsigned long long)(e4_os_ticks_ms() - t0));

    if (!err)
        discard_pending(fs, fs->jw ? fs->jw->held : t);
    e4_os_lock_excl(fs->txlist_lock);
    for (uint32_t i = 0; i < n; i++) {
        struct e4_buf *b = fr[i].buf;
        if (--b->commits == 0 && b->tx_tid == 0 && !err)
            __atomic_and_fetch(&b->flags, ~E4_BUF_DIRTY, __ATOMIC_RELEASE);
    }
    /* the frees of this transaction are on disk now. Without a journal its clusters may be
     * reused; with one, those of the transaction it replaced in the log may */
    struct e4_txn *done = t;
    if (fs->jw && !err) {
        done = fs->jw->held;
        fs->jw->held = t;
        __atomic_store_n(&fs->jw->live, true, __ATOMIC_RELAXED);
    }
    if (done)
        release_pending(fs, done);
    e4_os_unlock(fs->txlist_lock);
    for (uint32_t i = 0; i < n; i++) {
        if (!slab)
            e4_os_free(fr[i].data);
        e4_brelse(fr[i].buf);
    }
    e4_os_free(slab);
    e4_os_free(fr);
    if (done) {
        e4_os_free(done->pend_groups);
        e4_os_free(done);
    }
    __atomic_store_n(&fs->last_commit_ms, e4_os_ticks_ms(), __ATOMIC_RELAXED);
    __atomic_store_n(&fs->committing, false, __ATOMIC_RELEASE);
    e4_os_unlock(fs->commit_lock);
    *wrote = !err;
    return err;
}

int e4_commit(struct e4_fs *fs) {
    bool wrote = false;
    return commit(fs, &wrote);
}

/* What was done and written before the call is on the medium when it returns: for write-through. A commit
 * flushes the device's cache; when there is nothing to commit, or another thread has just done it,
 * the data still needs a flush of its own. */
int e4_sync(struct e4_fs *fs) {
    bool wrote = false;
    int err = commit(fs, &wrote);
    return err || wrote ? err : e4_os_flush(fs->dev);
}

/* Empties the log: the last transaction's home writes made durable, the journal marked
 * empty, its frees released. For an idle volume, a clean one, and allocations short of
 * space. */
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
    /* (a commit may replace the running transaction and free it) */
    e4_os_lock_shared(fs->txlist_lock);
    uint32_t n = fs->running->nbufs;
    e4_os_unlock(fs->txlist_lock);
    return n;
}

/* whether anything is left to commit or to checkpoint; commit_lock held */
bool e4_tx_unclean(struct e4_fs *fs) { return running_bufs(fs) || (fs->jw && fs->jw->live); }

/* the log holds a transaction and the volume has been quiet for a commit interval */
bool e4_checkpoint_due(struct e4_fs *fs) {
    if (!fs->jw || !__atomic_load_n(&fs->jw->live, __ATOMIC_RELAXED) || fs->readonly || fs->write_error)
        return false;
    return e4_os_ticks_ms() - __atomic_load_n(&fs->last_commit_ms, __ATOMIC_RELAXED) >= fs->commit_ms;
}

/* clusters freed but not reusable yet: by the running transaction, by one that is being committed, and by
 * the one left in the log */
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
    /* (nothing waits: another thread may have released it since) */
    return !e4_frees_pending(fs) || !e4_release_frees(fs);
}

int e4_have_clusters(struct e4_fs *fs, uint64_t n) {
    e4_os_lock_shared(fs->alloc_lock);
    uint64_t free = fs->free_clusters;
    e4_os_unlock(fs->alloc_lock);
    uint64_t wait = e4_frees_pending(fs);
    return !wait || free >= wait + n + e4_held_back(fs) ? 0 : e4_release_frees(fs);
}

/* whether a change isn't on the disk yet: in the running transaction, or in one that another thread
 * is still writing (checked last: that thread sets it before it empties the others) */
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
    /* the representable range: 1901-12-13 to 2446-05-10 */
    if (s < -0x80000000ll)
        s = -0x80000000ll;
    if (s > 0x37fffffffll)
        s = 0x37fffffffll;
    *base = (uint32_t)s;
    uint32_t epoch = (uint32_t)(((uint64_t)(s - (int32_t)(uint32_t)s)) >> 32) & 3;
    *extra = epoch | ((t->nsec > 999999999 ? 999999999 : t->nsec) << 2);
}
