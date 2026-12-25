/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * jbd2 journal recovery, after Linux fs/jbd2/recovery.c (Stephen C. Tweedie, Red Hat):
 * a scan pass finds the last complete transaction, a revoke pass collects revoke
 * records, a replay pass writes the logged blocks home. Checksums v2/v3 are verified.
 * A read-only mount replays into pinned cache buffers (the overlay) instead of the disk.
 * The fast-commit area isn't replayed: if it holds fast commits of the transaction that was
 * running at the crash (changes Linux acknowledged to fsync), the volume is mounted
 * read-only and recovered in memory only, so that Linux or e2fsck can still replay them. */

#include "e4_int.h"

struct revoke_tab {
    uint64_t *blk;
    uint32_t *seq;
    uint32_t size, used;    /* open addressing; size is a power of two */
};

struct jrec {
    struct e4_fs *fs;
    struct e4_inode *jinode;
    struct jbd2_super jsb;
    uint32_t first, last;   /* log area [first, last) */
    uint32_t fc_end;        /* fast-commit area [last, fc_end); fc_end == last: none */
    uint32_t bs;
    bool csum2, csum3, is64;
    uint32_t csum_seed;
    uint32_t tag_bytes;
    struct e4_map run;      /* cached mapping of journal blocks */
    uint8_t *buf;           /* one block */
    uint8_t *data;          /* one block */
    struct revoke_tab rv;
    uint32_t end_tid;       /* first transaction not to replay */
    uint32_t replayed, revoked, bad_csum;
    bool overlay;
};

static inline bool tid_gt(uint32_t x, uint32_t y) { return (int32_t)(x - y) > 0; }
static inline bool tid_geq(uint32_t x, uint32_t y) { return (int32_t)(x - y) >= 0; }

static int jmap(struct jrec *j, uint32_t lblk, uint64_t *pblk) {
    if (!(j->run.kind == E4_MAP_DATA && lblk >= j->run.lblk && lblk - j->run.lblk < j->run.len)) {
        int err = e4_bmap(j->jinode, lblk, j->last - lblk + 1, &j->run);
        if (err)
            return err;
        if (j->run.kind != E4_MAP_DATA)
            return e4_corrupt(j->fs, "hole in the journal", lblk);
    }
    *pblk = j->run.pblk + (lblk - j->run.lblk);
    return 0;
}

static int jread(struct jrec *j, uint32_t lblk, uint8_t *buf) {
    uint64_t p;
    int err = jmap(j, lblk, &p);
    if (err)
        return err;
    return e4_dev_read(j->fs, p, 1, buf);
}

static uint32_t wrap(struct jrec *j, uint32_t b) {
    if (b >= j->last)
        b = j->first + (b - j->first) % (j->last - j->first);
    return b;
}

static int revoke_set(struct jrec *j, uint64_t blk, uint32_t seq) {
    struct revoke_tab *t = &j->rv;
    if ((t->used + 1) * 2 > t->size) {
        uint32_t ns = t->size ? t->size * 2 : 1024;
        uint64_t *nb = e4_os_alloc(ns * sizeof(*nb));
        uint32_t *nq = e4_os_alloc(ns * sizeof(*nq));
        if (!nb || !nq) {
            e4_os_free(nb);
            e4_os_free(nq);
            return E4_ERR_NOMEM;
        }
        for (uint32_t i = 0; i < ns; i++)
            nb[i] = UINT64_MAX;
        for (uint32_t i = 0; i < t->size; i++) {
            if (t->blk[i] == UINT64_MAX)
                continue;
            uint32_t h = (uint32_t)((t->blk[i] * 0x9E3779B97F4A7C15ull) >> 32) & (ns - 1);
            while (nb[h] != UINT64_MAX)
                h = (h + 1) & (ns - 1);
            nb[h] = t->blk[i];
            nq[h] = t->seq[i];
        }
        e4_os_free(t->blk);
        e4_os_free(t->seq);
        t->blk = nb;
        t->seq = nq;
        t->size = ns;
    }
    uint32_t h = (uint32_t)((blk * 0x9E3779B97F4A7C15ull) >> 32) & (t->size - 1);
    while (t->blk[h] != UINT64_MAX && t->blk[h] != blk)
        h = (h + 1) & (t->size - 1);
    if (t->blk[h] == blk) {
        if (tid_gt(seq, t->seq[h]))
            t->seq[h] = seq;
    } else {
        t->blk[h] = blk;
        t->seq[h] = seq;
        t->used++;
    }
    return 0;
}

/* revoked in transaction seq or later */
static bool revoked(struct jrec *j, uint64_t blk, uint32_t seq) {
    struct revoke_tab *t = &j->rv;
    if (!t->size)
        return false;
    uint32_t h = (uint32_t)((blk * 0x9E3779B97F4A7C15ull) >> 32) & (t->size - 1);
    while (t->blk[h] != UINT64_MAX) {
        if (t->blk[h] == blk)
            return !tid_gt(seq, t->seq[h]);
        h = (h + 1) & (t->size - 1);
    }
    return false;
}

static bool desc_csum_ok(struct jrec *j, uint8_t *blk) {
    if (!j->csum2 && !j->csum3)
        return true;
    struct jbd2_block_tail *t = (void *)(blk + j->bs - sizeof(*t));
    uint32_t want = t->t_checksum;
    t->t_checksum = 0;
    uint32_t got = e4_crc32c(j->csum_seed, blk, j->bs);
    t->t_checksum = want;
    return want == be32(got);
}

static bool commit_csum_ok(struct jrec *j, uint8_t *blk) {
    if (!j->csum2 && !j->csum3)
        return true;
    struct jbd2_commit_header *h = (void *)blk;
    uint32_t want = h->h_chksum[0];
    h->h_chksum[0] = 0;
    uint32_t got = e4_crc32c(j->csum_seed, blk, j->bs);
    h->h_chksum[0] = want;
    return want == be32(got);
}

static bool tag_csum_ok(struct jrec *j, const uint8_t *tag, const uint8_t *data, uint32_t seq) {
    if (!j->csum2 && !j->csum3)
        return true;
    uint32_t bseq = be32(seq);
    uint32_t c = e4_crc32c(j->csum_seed, &bseq, 4);
    c = e4_crc32c(c, data, j->bs);
    if (j->csum3)
        return ((const struct jbd2_block_tag3 *)tag)->t_checksum == be32(c);
    return ((const struct jbd2_block_tag *)tag)->t_checksum == be16((uint16_t)c);
}

/* a tag's block number and flags */
static void tag_decode(struct jrec *j, const uint8_t *tag, uint64_t *blk, uint32_t *flags) {
    if (j->csum3) {
        const struct jbd2_block_tag3 *t = (const void *)tag;
        *blk = be32(t->t_blocknr);
        if (j->is64)
            *blk |= (uint64_t)be32(t->t_blocknr_high) << 32;
        *flags = be32(t->t_flags);
    } else {
        const struct jbd2_block_tag *t = (const void *)tag;
        *blk = be32(t->t_blocknr);
        if (j->is64)
            *blk |= (uint64_t)be32(t->t_blocknr_high) << 32;
        *flags = be16(t->t_flags);
    }
}

/* iterates a descriptor block's tags; cb returns nonzero to stop */
typedef int (*tag_cb)(struct jrec *j, const uint8_t *tag, uint64_t blk, uint32_t flags, uint32_t index, void *ctx);

static int for_each_tag(struct jrec *j, const uint8_t *blk, tag_cb cb, void *ctx, uint32_t *count) {
    uint32_t size = j->bs - ((j->csum2 || j->csum3) ? (uint32_t)sizeof(struct jbd2_block_tail) : 0);
    uint32_t off = sizeof(struct jbd2_header), n = 0;
    while (off + j->tag_bytes <= size) {
        uint64_t b;
        uint32_t flags;
        tag_decode(j, blk + off, &b, &flags);
        if (cb) {
            int r = cb(j, blk + off, b, flags, n, ctx);
            if (r)
                return r;
        }
        n++;
        off += j->tag_bytes;
        if (!(flags & JBD2_FLAG_SAME_UUID))
            off += 16;
        if (flags & JBD2_FLAG_LAST_TAG)
            break;
    }
    *count = n;
    return 0;
}

enum { PASS_SCAN, PASS_REVOKE, PASS_REPLAY };

struct replay_ctx {
    uint32_t log_block;     /* journal block of the tag's data */
    uint32_t seq;
};

static int write_home(struct jrec *j, uint64_t blk, const uint8_t *data) {
    struct e4_fs *fs = j->fs;
    if (blk < fs->first_data_block || blk >= fs->blocks)
        return e4_corrupt(fs, "journal block target out of range", blk);
    if (j->overlay) {
        struct e4_buf *b;
        int err = e4_bget(fs, blk, &b);
        if (err)
            return err;
        e4_memcpy(b->data, data, fs->block_size);
        uint32_t old = __atomic_fetch_or(&b->flags, E4_BUF_UPTODATE | E4_BUF_PINNED | E4_BUF_OVERLAY, __ATOMIC_RELEASE);
        __atomic_and_fetch(&b->flags, ~E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        if (!(old & E4_BUF_OVERLAY))
            fs->overlay_count++; /* keep the reference: pinned until unmount */
        else
            e4_brelse(b);
        return 0;
    }
    return e4_dev_write(fs, blk, 1, data, 0);
}

static int replay_tag(struct jrec *j, const uint8_t *tag, uint64_t blk, uint32_t flags, uint32_t index, void *ctx) {
    struct replay_ctx *rc = ctx;
    uint32_t lb = wrap(j, rc->log_block + index);
    (void)flags;
    if (revoked(j, blk, rc->seq)) {
        j->revoked++;
        return 0;
    }
    int err = jread(j, lb, j->data);
    if (err)
        return err;
    if (!tag_csum_ok(j, tag, j->data, rc->seq)) {
        E4_ERR("journal: bad checksum of block %llu in transaction %u, not replayed", (unsigned long long)blk, rc->seq);
        j->bad_csum++;
        e4_corrupt(j->fs, "journal data block checksum", blk);
        return 0;
    }
    if (flags & JBD2_FLAG_ESCAPE) {
        uint32_t m = be32(JBD2_MAGIC);
        e4_memcpy(j->data, &m, 4);
    }
    err = write_home(j, blk, j->data);
    if (!err)
        j->replayed++;
    return err;
}

static int one_pass(struct jrec *j, int pass) {
    uint32_t next_tid = be32(j->jsb.s_sequence);
    uint32_t next_block = be32(j->jsb.s_start);
    uint64_t last_commit_time = 0, walked = 0;
    bool check_time = false;
    int err;

    /* (once around at most: a damaged log of descriptors without a commit has no end) */
    for (; walked < j->last - j->first; walked++) {
        if (pass != PASS_SCAN && tid_geq(next_tid, j->end_tid))
            break;
        uint32_t this_block = next_block;
        err = jread(j, this_block, j->buf);
        if (err)
            return err;
        next_block = wrap(j, next_block + 1);
        const struct jbd2_header *h = (const void *)j->buf;
        if (be32(h->h_magic) != JBD2_MAGIC || be32(h->h_sequence) != next_tid)
            break;
        uint32_t type = be32(h->h_blocktype);
        if (type == JBD2_DESCRIPTOR_BLOCK) {
            uint32_t count;
            if (!desc_csum_ok(j, j->buf)) {
                if (pass != PASS_SCAN) {
                    E4_ERR("journal: bad descriptor block checksum at %u", this_block);
                    return e4_corrupt(j->fs, "journal descriptor checksum", this_block);
                }
                check_time = true;
            }
            if (pass == PASS_REPLAY) {
                struct replay_ctx rc = {next_block, next_tid};
                err = for_each_tag(j, j->buf, replay_tag, &rc, &count);
                if (err)
                    return err;
                /* replay_tag read into j->data; j->buf (the descriptor) is intact */
            } else {
                for_each_tag(j, j->buf, NULL, NULL, &count);
            }
            next_block = wrap(j, next_block + count);
            walked += count;
        } else if (type == JBD2_COMMIT_BLOCK) {
            if (pass == PASS_SCAN) {
                const struct jbd2_commit_header *c = (const void *)j->buf;
                uint64_t t = be64(c->h_commit_sec);
                if (!commit_csum_ok(j, j->buf) || (check_time && t < last_commit_time)) {
                    /* an incomplete or stale transaction ends the log */
                    if (!commit_csum_ok(j, j->buf))
                        E4_WARN("journal: transaction %u has a bad commit checksum, recovery stops before it", next_tid);
                    break;
                }
                last_commit_time = t;
                check_time = false;
            }
            next_tid++;
        } else if (type == JBD2_REVOKE_BLOCK) {
            if (!desc_csum_ok(j, j->buf)) {
                if (pass == PASS_SCAN) {
                    check_time = true;
                    continue;
                }
                return e4_corrupt(j->fs, "journal revoke block checksum", this_block);
            }
            if (pass == PASS_REVOKE) {
                const struct jbd2_revoke_header *r = (const void *)j->buf;
                uint32_t used = be32(r->r_count), rsz = j->is64 ? 8 : 4;
                if (used > j->bs - ((j->csum2 || j->csum3) ? 4u : 0u) || used < sizeof(*r))
                    return e4_corrupt(j->fs, "journal revoke block count", this_block);
                for (uint32_t off = sizeof(*r); off + rsz <= used; off += rsz) {
                    uint64_t b = j->is64 ? be64(*(const uint64_t *)(j->buf + off)) : be32(*(const uint32_t *)(j->buf + off));
                    err = revoke_set(j, b, next_tid);
                    if (err)
                        return err;
                }
            }
        } else if (type == JBD2_FC_BLOCK) {
            break;
        } else {
            break;
        }
    }
    if (pass == PASS_SCAN)
        j->end_tid = next_tid;
    return 0;
}

static int load_jsb(struct jrec *j, char *why, size_t why_len) {
    struct e4_fs *fs = j->fs;
    struct jbd2_super *s = &j->jsb;
    int err = jread(j, 0, j->buf);
    if (err)
        return err;
    e4_memcpy(s, j->buf, sizeof(*s));
    uint32_t type = be32(s->s_header.h_blocktype);
    if (be32(s->s_header.h_magic) != JBD2_MAGIC || (type != JBD2_SUPERBLOCK_V1 && type != JBD2_SUPERBLOCK_V2)) {
        e4_snprintf(why, why_len, "the journal superblock is bad");
        return e4_corrupt(fs, "journal superblock", 0);
    }
    if (type == JBD2_SUPERBLOCK_V1) {
        s->s_feature_compat = s->s_feature_incompat = s->s_feature_ro_compat = 0;
    }
    uint32_t incompat = be32(s->s_feature_incompat);
    if (incompat & ~JBD2_KNOWN_INCOMPAT) {
        e4_snprintf(why, why_len, "the journal has unknown features 0x%x", incompat & ~JBD2_KNOWN_INCOMPAT);
        return E4_ERR_UNSUPP;
    }
    j->csum2 = incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2;
    j->csum3 = incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3;
    j->is64 = incompat & JBD2_FEATURE_INCOMPAT_64BIT;
    if (j->csum2 && j->csum3) {
        e4_snprintf(why, why_len, "the journal claims both checksum versions");
        return e4_corrupt(fs, "journal checksum features", 0);
    }
    if (j->csum2 || j->csum3) {
        uint32_t want = s->s_checksum;
        struct jbd2_super tmp = *s;
        tmp.s_checksum = 0;
        if (s->s_checksum_type != JBD2_CRC32C_CHKSUM || want != be32(e4_crc32c(~0u, &tmp, sizeof(tmp)))) {
            e4_snprintf(why, why_len, "the journal superblock checksum is wrong");
            return e4_corrupt(fs, "journal superblock checksum", 0);
        }
        j->csum_seed = e4_crc32c(~0u, s->s_uuid, 16);
    }
    if (j->csum3)
        j->tag_bytes = sizeof(struct jbd2_block_tag3);
    else {
        j->tag_bytes = sizeof(struct jbd2_block_tag) + (j->csum2 ? 2 : 0);
        if (!j->is64)
            j->tag_bytes -= 4;
    }
    uint64_t jblocks = j->jinode->size >> fs->block_bits;
    uint32_t maxlen = be32(s->s_maxlen);
    j->first = be32(s->s_first);
    j->last = maxlen;
    j->fc_end = maxlen;
    if (incompat & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) {
        uint32_t fc = be32(s->s_num_fc_blks) ? be32(s->s_num_fc_blks) : JBD2_MIN_FC_BLOCKS;
        if (fc >= maxlen) {
            e4_snprintf(why, why_len, "the journal's fast-commit area is too big");
            return e4_corrupt(fs, "journal fast-commit size", 0);
        }
        j->last = maxlen - fc;
    }
    if (be32(s->s_blocksize) != fs->block_size || maxlen > jblocks || j->first == 0 || j->first >= j->last) {
        e4_snprintf(why, why_len, "the journal geometry is bad");
        return e4_corrupt(fs, "journal geometry", 0);
    }
    uint32_t start = be32(s->s_start);
    if (start && (start < j->first || start >= j->last)) {
        e4_snprintf(why, why_len, "the journal start is outside the log");
        return e4_corrupt(fs, "journal start", start);
    }
    return 0;
}

/* ext4 fast-commit tags (Linux fs/ext4/fast_commit.h): a tag and its length, packed in the
 * fast-commit blocks, which start with a head and end each commit with a tail */
#define EXT4_FC_TAG_PAD     7
#define EXT4_FC_TAG_TAIL    8
#define EXT4_FC_TAG_HEAD    9

/* whether the fast-commit area holds a complete fast commit of transaction tid (the one
 * running at the crash: Linux replays those after the full commits). Checksums aren't
 * checked, so a damaged one counts too: it only costs a read-only mount. */
static bool fc_pending(struct jrec *j, uint32_t tid) {
    bool head = false;

    for (uint32_t b = j->last; b < j->fc_end; b++) {
        struct e4_map m;
        if (e4_bmap(j->jinode, b, 1, &m) || m.kind != E4_MAP_DATA ||
            e4_dev_read(j->fs, m.pblk + (b - m.lblk), 1, j->data))
            return false;
        for (uint32_t off = 0; off + 4 <= j->bs;) {
            uint16_t tag = e4_le16(j->data + off), len = e4_le16(j->data + off + 2);
            const uint8_t *v = j->data + off + 4;
            if (off + 4 + len > j->bs)
                return false;
            if (!head) {
                /* the first tag of the area is the head, of this transaction or stale */
                if (tag != EXT4_FC_TAG_HEAD || len < 8 || e4_le32(v + 4) != tid)
                    return false;
                head = true;
            } else if (tag == EXT4_FC_TAG_TAIL) {
                if (len < 8)
                    return false;
                return e4_le32(v) == tid;
            } else if (tag == 0 || tag > EXT4_FC_TAG_HEAD)
                return false;
            off += 4 + len;
            if (tag == EXT4_FC_TAG_PAD)
                break;  /* the rest of the block */
        }
    }
    return false;
}

int e4_journal_recover(struct e4_fs *fs, char *why, size_t why_len) {
    struct jrec j;
    int err;

    e4_memset(&j, 0, sizeof(j));
    j.fs = fs;
    j.bs = fs->block_size;
    j.overlay = fs->readonly;
    if (fs->sb.s_journal_inum == 0) {
        e4_snprintf(why, why_len, "needs recovery from an external journal");
        return E4_ERR_UNSUPP;
    }
    err = e4_iget(fs, fs->sb.s_journal_inum, &j.jinode);
    if (err) {
        e4_snprintf(why, why_len, "can't read the journal inode (%s)", e4_strerror(err));
        return err;
    }
    j.buf = e4_os_alloc(j.bs);
    j.data = e4_os_alloc(j.bs);
    if (!j.buf || !j.data) {
        err = E4_ERR_NOMEM;
        goto out;
    }
    err = load_jsb(&j, why, why_len);
    if (err)
        goto out;
    if (be32(j.jsb.s_start) == 0) {
        E4_LOG("journal: needs_recovery is set but the journal is empty");
        goto done;
    }
    err = one_pass(&j, PASS_SCAN);
    if (!err && !j.overlay && j.fc_end > j.last && fc_pending(&j, j.end_tid)) {
        E4_WARN("journal: fast commits of transaction %u are waiting to be replayed: mounted read-only", j.end_tid);
        j.overlay = true;
        fs->readonly = true;
        fs->discard = false;
        e4_strlcpy(fs->ro_reason, "the journal holds fast commits: mount it in Linux or run e2fsck first",
                   sizeof(fs->ro_reason));
    }
    if (!err)
        err = one_pass(&j, PASS_REVOKE);
    if (!err)
        err = one_pass(&j, PASS_REPLAY);
    if (err) {
        if (!why[0])
            e4_snprintf(why, why_len, "journal recovery failed (%s)", e4_strerror(err));
        goto out;
    }
    E4_LOG("journal: recovered transactions %u-%u: %u blocks replayed%s, %u revoked, %u with bad checksums",
           be32(j.jsb.s_sequence), j.end_tid - 1, j.replayed, j.overlay ? " into memory" : "", j.revoked, j.bad_csum);
done:
    if (!j.overlay) {
        /* the replayed blocks are home: empty the journal and clear needs_recovery */
        err = e4_os_flush(fs->dev);
        if (err)
            goto out;
        struct jbd2_super *s = (struct jbd2_super *)j.buf;
        err = jread(&j, 0, j.buf);
        if (err)
            goto out;
        s->s_sequence = be32(j.end_tid ? j.end_tid + 1 : be32(s->s_sequence) + 1);
        s->s_start = 0;
        if (j.csum2 || j.csum3) {
            s->s_checksum = 0;
            s->s_checksum = be32(e4_crc32c(~0u, s, sizeof(*s)));
        }
        uint64_t p;
        err = jmap(&j, 0, &p);
        if (!err)
            err = e4_dev_write(fs, p, 1, j.buf, E4_IO_DURABLE);
    }
out:
    e4_os_free(j.rv.blk);
    e4_os_free(j.rv.seq);
    e4_os_free(j.buf);
    e4_os_free(j.data);
    e4_iput(j.jinode);
    return err;
}
