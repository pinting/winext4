/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Recovery of jbd2 journals, based on Linux fs/jbd2/recovery.c (Stephen C. Tweedie, Red Hat).
 * The first pass finds the last complete transaction, the second one collects revoke records,
 * and the third writes the logged blocks to their home locations. We check v2 and v3 checksums.
 * For a read-only mount the blocks go into pinned cache buffers (the overlay) rather than to
 * disk.
 *
 * We don't replay the fast-commit area. If it has fast commits for the transaction running at
 * the time of the crash, these are changes for which Linux has already returned from fsync. In
 * that case the volume is mounted read-only and recovered only in memory, so that Linux or
 * e2fsck can still replay them. */

#include "e4_int.h"

struct revoke_tab {
    uint64_t *blk;
    uint32_t *seq;
    uint32_t size, used;    /* Uses open addressing. size is a power of two. */
};

struct jrec {
    struct e4_fs *fs;
    struct e4_inode *jinode;
    struct jbd2_super jsb;
    uint32_t first, last;   /* the log area is [first, last) */
    uint32_t fc_end;        /* the fast-commit area is [last, fc_end), or empty if fc_end == last */
    uint32_t bs;
    bool csum2, csum3, is64, async_commit;
    uint32_t csum_seed;
    uint32_t tag_bytes;
    struct e4_map run;      /* cached mapping of the journal's blocks */
    uint8_t *buf;           /* one block */
    uint8_t *data;          /* one block */
    struct revoke_tab rv;
    uint32_t end_tid;       /* the first transaction that isn't replayed */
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

/* Whether a block was revoked in transaction seq or later. */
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

/* Returns the block number and flags from a tag. */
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

/* Calls cb for each tag in a descriptor block. If it returns nonzero we stop. */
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

enum { PASS_SCAN, PASS_REVOKE, PASS_VERIFY, PASS_REPLAY };

struct replay_ctx {
    uint32_t log_block;     /* block in the journal containing the tag's data */
    uint32_t seq;
    bool bad;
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
            fs->overlay_count++; /* keeps the reference, so the buffer stays pinned until unmount */
        else
            e4_brelse(b);
        return 0;
    }
    return e4_dev_write(fs, blk, 1, data, 0);
}

static int verify_tag_scan(struct jrec *j, const uint8_t *tag, uint64_t blk, uint32_t flags, uint32_t index, void *ctx) {
    struct replay_ctx *rc = ctx;
    uint32_t lb = wrap(j, rc->log_block + index);
    (void)blk;
    (void)flags;
    int err = jread(j, lb, j->data);
    if (err)
        return err;
    if (!tag_csum_ok(j, tag, j->data, rc->seq)) {
        E4_WARN("journal: transaction %u has a bad data block checksum at log block %u, recovery stops before it",
                rc->seq, lb);
        rc->bad = true;
        return 1;
    }
    return 0;
}

static int verify_tag(struct jrec *j, const uint8_t *tag, uint64_t blk, uint32_t flags, uint32_t index, void *ctx) {
    struct replay_ctx *rc = ctx;
    uint32_t lb = wrap(j, rc->log_block + index);
    (void)flags;
    if (revoked(j, blk, rc->seq))
        return 0;
    int err = jread(j, lb, j->data);
    if (err)
        return err;
    if (!tag_csum_ok(j, tag, j->data, rc->seq)) {
        E4_ERR("journal: bad checksum of block %llu in transaction %u", (unsigned long long)blk, rc->seq);
        j->bad_csum++;
        e4_corrupt(j->fs, "journal data block checksum", blk);
        return 0;
    }
    return 0;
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

    /* Go around the log once at most. If it's damaged, it could consist of descriptors without
     * any commit. */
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
                if (j->async_commit) {
                    E4_WARN("journal: transaction %u has a bad descriptor checksum, recovery stops before it", next_tid);
                    break;
                }
                check_time = true;
            }
            if (pass == PASS_SCAN && j->async_commit) {
                struct replay_ctx rc = {next_block, next_tid, false};
                err = for_each_tag(j, j->buf, verify_tag_scan, &rc, &count);
                if (rc.bad)
                    break;
                if (err)
                    return err;
            } else if (pass == PASS_VERIFY) {
                struct replay_ctx rc = {next_block, next_tid, false};
                err = for_each_tag(j, j->buf, verify_tag, &rc, &count);
                if (err)
                    return err;
            } else if (pass == PASS_REPLAY) {
                struct replay_ctx rc = {next_block, next_tid, false};
                err = for_each_tag(j, j->buf, replay_tag, &rc, &count);
                if (err)
                    return err;
                /* replay_tag has read into j->data, so the descriptor in j->buf is still there. */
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
                    /* An incomplete or old transaction marks the end of the log. */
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
                    if (j->async_commit) {
                        E4_WARN("journal: transaction %u has a bad revoke checksum, recovery stops before it", next_tid);
                        break;
                    }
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

static bool jsb_valid(const struct jbd2_super *s) {
    struct jbd2_super tmp = *s;

    tmp.s_checksum = 0;
    return s->s_checksum_type == JBD2_CRC32C_CHKSUM && s->s_checksum == be32(e4_crc32c(~0u, &tmp, sizeof(tmp)));
}

/* If the disk is encrypted with CBC in sectors of 4096 bytes, a power cut while writing the
 * superblock garbles the 16 bytes after the part that was written. Everything that changes is in
 * the first 512 bytes, so these are in the list of users, which is empty here. Whether that was
 * all is shown by the checksum. */
static bool mend_jsb(struct jbd2_super *s) {
    struct jbd2_super tmp = *s;

    e4_memset((uint8_t *)&tmp + 512, 0, 16);
    if (!jsb_valid(&tmp))
        return false;
    *s = tmp;
    return true;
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
        if (!jsb_valid(s) && !mend_jsb(s)) {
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
    j->async_commit = (incompat & JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT) != 0;
    /* With this feature Linux doesn't wait for the blocks of a transaction before it writes the commit
     * block, so only checksums can tell whether they're all there. We don't support the oldest kind. */
    if (start && j->async_commit && !j->csum2 && !j->csum3) {
        e4_snprintf(why, why_len, "the journal has asynchronous commits: mount it in Linux or run e2fsck first");
        return E4_ERR_UNSUPP;
    }
    if (start && (start < j->first || start >= j->last)) {
        e4_snprintf(why, why_len, "the journal start is outside the log");
        return e4_corrupt(fs, "journal start", start);
    }
    return 0;
}

/* Tags for fast commits (Linux fs/ext4/fast_commit.h). The blocks contain tags with their
 * lengths, one after the other. The area starts with a head, and each commit ends with a tail. */
#define EXT4_FC_TAG_PAD     7
#define EXT4_FC_TAG_TAIL    8
#define EXT4_FC_TAG_HEAD    9

/* Whether the fast-commit area contains a complete fast commit for transaction tid. This is the
 * one that was running at the time of the crash, and Linux replays these after the full commits.
 * We don't check checksums, so this can return true for a damaged one. The only consequence is a
 * read-only mount. */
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
                /* The area starts with a head, belonging either to this transaction or to an
                 * older one. */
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
                break;  /* nothing else in this block */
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
    /* Verify every non-revoked data block checksum before writing anything to disk, so a damaged
     * journal can't partially overwrite the volume before we switch to read-only overlay mode. */
    if (!err && !j.overlay && (j.csum2 || j.csum3)) {
        err = one_pass(&j, PASS_VERIFY);
        if (!err && j.bad_csum) {
            j.overlay = true;
            fs->readonly = true;
            fs->discard = false;
            e4_strlcpy(fs->ro_reason, "the journal is damaged: run e2fsck first", sizeof(fs->ro_reason));
            j.bad_csum = 0; /* PASS_REPLAY will count the skipped blocks in overlay mode */
        }
    }
    if (!err)
        err = one_pass(&j, PASS_REPLAY);
    if (err) {
        if (!why[0])
            e4_snprintf(why, why_len, "journal recovery failed (%s)", e4_strerror(err));
        goto out;
    }
    if (j.bad_csum && !j.overlay) {
        /* What a transaction changed is only complete with all of its blocks. Writing to the volume
         * would make it worse, and e2fsck still needs the log. Linux doesn't mount it at all. */
        j.overlay = true;
        fs->readonly = true;
        fs->discard = false;
        e4_strlcpy(fs->ro_reason, "the journal is damaged: run e2fsck first", sizeof(fs->ro_reason));
    }
    E4_LOG("journal: recovered transactions %u-%u: %u blocks replayed%s, %u revoked, %u with bad checksums",
           be32(j.jsb.s_sequence), j.end_tid - 1, j.replayed, fs->overlay_count ? " into memory" : "", j.revoked, j.bad_csum);
done:
    if (!j.overlay) {
        /* The replayed blocks are all in their home locations, so mark the journal as empty and
         * clear needs_recovery. */
        err = e4_os_flush(fs->dev);
        if (err)
            goto out;
        struct jbd2_super *s = (struct jbd2_super *)j.buf;
        err = jread(&j, 0, j.buf);
        if (err)
            goto out;
        *s = j.jsb; /* which load_jsb might have repaired */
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
