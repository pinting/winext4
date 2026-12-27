/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Logical → physical mapping on top of extents and indirect maps; reading file
 * contents and symlink targets. */

#include "e4_int.h"

int e4_bmap(struct e4_inode *in, uint32_t lblk, uint32_t max, struct e4_map *out) {
    if (max == 0)
        max = 1;
    /* only files, directories and slow symlinks have a block map: device numbers and fast
     * symlink targets live in i_block */
    if (!e4_is_reg(in) && !e4_is_dir(in) && (!e4_is_lnk(in) || e4_fast_symlink(in)))
        return E4_ERR_INVAL;
    if (in->flags & E4_INLINE_DATA_FL)
        return E4_ERR_UNSUPP;
    if (in->flags & E4_EXTENTS_FL)
        return e4_ext_bmap(in, lblk, max, out);
    return e4_ind_bmap(in, lblk, max, out);
}

bool e4_read_needs_core(struct e4_inode *in) {
    return (in->flags & E4_INLINE_DATA_FL) || in->fs->overlay_count;
}

int e4_read(struct e4_inode *in, uint64_t off, void *buf, size_t len, size_t *done) {
    struct e4_fs *fs = in->fs;
    uint8_t *out = buf, *bounce = NULL;
    int err = 0;

    *done = 0;
    if (off >= in->size)
        return 0;
    if (len > in->size - off)
        len = (size_t)(in->size - off);
    if (!len)
        return 0;

    if (in->flags & E4_INLINE_DATA_FL) {
        uint32_t isz;
        err = e4_inline_size(in, &isz);
        if (err)
            return err;
        /* past the inline area (shouldn't happen): zeros */
        size_t n = off < isz ? e4_min(len, (size_t)(isz - off)) : 0;
        if (n) {
            err = e4_inline_read(in, (uint32_t)off, out, (uint32_t)n);
            if (err)
                return err;
        }
        e4_memset(out + n, 0, len - n);
        *done = len;
        return 0;
    }

    uint32_t bs = fs->block_size, mask = bs - 1;
    while (len) {
        uint64_t lb64 = off >> fs->block_bits;
        if (lb64 >= (1ull << 32))
            break;
        uint32_t inblk = (uint32_t)(off & mask);
        uint64_t want = ((uint64_t)inblk + len + mask) >> fs->block_bits;
        struct e4_map m;
        err = e4_bmap(in, (uint32_t)lb64, (uint32_t)e4_min(want, (uint64_t)UINT32_MAX), &m);
        if (err)
            break;
        uint64_t avail = ((uint64_t)m.len << fs->block_bits) - inblk;
        size_t n = (size_t)e4_min(avail, (uint64_t)len);
        if (m.kind != E4_MAP_DATA) {
            e4_memset(out, 0, n);
        } else if (inblk == 0 && n >= bs && !((uintptr_t)out & 7)) {
            /* whole blocks straight into the caller's buffer */
            uint32_t nb = (uint32_t)(n >> fs->block_bits);
            n = (size_t)nb << fs->block_bits;
            err = e4_data_read(fs, m.pblk, nb, out);
            if (err)
                break;
        } else {
            /* partial or unaligned: one block through a bounce buffer */
            if (!bounce && !(bounce = e4_os_alloc(bs))) {
                err = E4_ERR_NOMEM;
                break;
            }
            err = e4_data_read(fs, m.pblk, 1, bounce);
            if (err)
                break;
            n = e4_min(n, (size_t)(bs - inblk));
            e4_memcpy(out, bounce + inblk, n);
        }
        out += n;
        off += n;
        len -= n;
        *done += n;
    }
    e4_os_free(bounce);
    return err;
}

int e4_readlink(struct e4_inode *in, char *buf, size_t size, size_t *len) {
    struct e4_fs *fs = in->fs;

    if (!e4_is_lnk(in))
        return E4_ERR_INVAL;
    if (in->flags & E4_ENCRYPT_FL)
        return E4_ERR_ACCESS;
    if (in->size == 0 || in->size >= 65536 || (in->size >= fs->block_size && !(in->flags & E4_INLINE_DATA_FL)))
        return e4_corrupt(fs, "symlink size", in->ino);
    *len = (size_t)in->size;
    if (size < in->size)
        return E4_ERR_RANGE;
    if (e4_fast_symlink(in)) {
        e4_memcpy(buf, e4_raw(in)->i_block, (size_t)in->size);
        return 0;
    }
    size_t done;
    int err = e4_read(in, 0, buf, (size_t)in->size, &done);
    if (!err && done != in->size)
        err = e4_corrupt(fs, "short symlink", in->ino);
    return err;
}

/* ------------------------------------------------------------------------
 * Writing
 * ------------------------------------------------------------------------ */

/* blocks a handle of the data path may allocate and the credits it asks for */
#define CHUNK_BLOCKS 2048
#define CHUNK_CREDITS 64

static bool block_mapped_only(struct e4_inode *in) { return !(in->flags & E4_EXTENTS_FL); }

/* the largest logical block + 1 a file may use */
static uint64_t max_blocks(struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    if (in->flags & E4_EXTENTS_FL)
        return 0xFFFFFFFFull; /* the last block is reserved (Linux: EXT_MAX_BLOCKS) */
    uint64_t per = fs->block_size / 4;
    return E4_NDIR_BLOCKS + per + per * per + per * per * per;
}

int e4_map_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m) {
    int err;
    if (len == 0)
        len = 1;
    if ((uint64_t)lblk + len > max_blocks(in)) {
        if (lblk >= max_blocks(in))
            return E4_ERR_FBIG;
        len = (uint32_t)(max_blocks(in) - lblk);
    }
    err = e4_bmap(in, lblk, len, m);
    if (err)
        return err;
    if (m->kind == E4_MAP_DATA || (m->kind == E4_MAP_UNWRITTEN && unwritten))
        return 0;
    if (m->kind == E4_MAP_UNWRITTEN) {
        /* the caller has written (or zeroed) these blocks: they become data */
        err = e4_ext_convert(h, in, lblk, e4_min(m->len, len), &m->len);
        if (err)
            return err;
        m->kind = E4_MAP_DATA;
        return 0;
    }
    uint32_t n = e4_min(m->len, len);
    if (block_mapped_only(in))
        return e4_ind_alloc(h, in, lblk, n, m);
    return e4_ext_alloc(h, in, lblk, n, unwritten, m);
}

int e4_free_range(struct e4_inode *in, uint32_t from, uint32_t to) {
    struct e4_fs *fs = in->fs;
    int rc;
    do {
        struct e4_tx h;
        uint32_t budget = 32;
        int err = e4_tx_begin(fs, CHUNK_CREDITS + 32, &h);
        if (err)
            return err;
        if (block_mapped_only(in))
            rc = e4_ind_remove(&h, in, from, to, &budget);
        else
            rc = e4_ext_remove(&h, in, from, to, &budget);
        err = e4_tx_end_err(&h, rc < 0 ? rc : e4_inode_write(&h, in));
        if (err)
            return err;
    } while (rc > 0);
    return 0;
}

/* writes whole blocks from a possibly unaligned buffer */
static int write_blocks(struct e4_fs *fs, uint64_t pblk, uint32_t n, const uint8_t *src, uint8_t **bounce) {
    if (!((uintptr_t)src & 7))
        return e4_dev_write(fs, pblk, n, src, 0);
    uint32_t per = e4_max(1u, (64u << 10) >> fs->block_bits);
    if (!*bounce && !(*bounce = e4_os_alloc((size_t)per << fs->block_bits)))
        return E4_ERR_NOMEM;
    while (n) {
        uint32_t k = e4_min(n, per);
        e4_memcpy(*bounce, src, (size_t)k << fs->block_bits);
        int err = e4_dev_write(fs, pblk, k, *bounce, 0);
        if (err)
            return err;
        pblk += k;
        src += (size_t)k << fs->block_bits;
        n -= k;
    }
    return 0;
}

/* one block partly replaced: the rest is the old contents (keep_old) or zeros; in scratch,
 * a block's worth of memory, or NULL (inside a transaction a failure is a change to undo:
 * there the caller gets the memory before it) */
static int write_partial(struct e4_fs *fs, uint64_t pblk, uint32_t at, const uint8_t *src, uint32_t n, bool keep_old,
                         uint8_t *scratch) {
    uint8_t *blk = scratch ? scratch : e4_os_alloc(fs->block_size);
    int err = 0;
    if (!blk)
        return E4_ERR_NOMEM;
    if (keep_old)
        err = e4_dev_read(fs, pblk, 1, blk);
    else
        e4_memset(blk, 0, fs->block_size);
    if (!err) {
        if (src)
            e4_memcpy(blk + at, src, n);
        else
            e4_memset(blk + at, 0, n);
        err = e4_dev_write(fs, pblk, 1, blk, 0);
    }
    if (!scratch)
        e4_os_free(blk);
    return err;
}

/* zeros [from, end of its block) if that block is mapped data: bytes past the end of a file
 * must read as zeros when it grows */
static int zero_tail(struct e4_inode *in, uint64_t from, uint8_t *scratch) {
    struct e4_fs *fs = in->fs;
    uint32_t at = (uint32_t)(from & (fs->block_size - 1));
    if (!at || (in->flags & E4_INLINE_DATA_FL) || (from >> fs->block_bits) >= max_blocks(in))
        return 0;
    struct e4_map m;
    int err = e4_bmap(in, (uint32_t)(from >> fs->block_bits), 1, &m);
    if (err || m.kind != E4_MAP_DATA)
        return err;
    return write_partial(fs, m.pblk, at, NULL, fs->block_size - at, true, scratch);
}

static int check_data_write(struct e4_inode *in) {
    int err = e4_writable(in->fs);
    if (err)
        return err;
    if (e4_is_dir(in))
        return E4_ERR_ISDIR;
    /* (a symlink's data is its target: written whole by e4_make_symlink, and changed in
     * part it isn't one any more) */
    if (!e4_is_reg(in))
        return E4_ERR_INVAL;
    if (in->flags & (E4_IMMUTABLE_FL | E4_VERITY_FL))
        return E4_ERR_PERM;
    if (in->flags & E4_ENCRYPT_FL)
        return E4_ERR_ACCESS;
    return 0;
}

int e4_inline_convert(struct e4_tx *h, struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    struct e4_xattr_change *xc = NULL;
    uint32_t isz;
    uint8_t *data = NULL;
    int err;

    if (!(in->flags & E4_INLINE_DATA_FL))
        return 0;
    if (e4_is_dir(in))
        return e4_dir_inline_convert(h, in);
    err = e4_inline_size(in, &isz);
    if (err)
        return err;
    uint32_t n = (uint32_t)e4_min(in->size, (uint64_t)isz);
    if (n) {
        data = e4_os_zalloc(fs->block_size);
        if (!data)
            return E4_ERR_NOMEM;
        err = e4_inline_read(in, 0, data, n);
        if (err)
            goto out;
    }
    /* the inline data's attribute goes once the data is in the block: worked out now, before
     * anything changes (NODATA: it all fit in i_block) */
    err = e4_xattr_change_new(in, E4_XATTR_INDEX_SYSTEM, E4_XATTR_INLINE_NAME, 4, NULL, 0, 0, &xc);
    if (err == E4_ERR_NODATA)
        err = 0;
    if (err)
        goto out;
    /* the block first: until its data is there, the file stays inline (on a full volume its
     * contents would be lost) */
    uint32_t old_flags = in->flags, old_block[E4_N_BLOCKS];
    e4_memcpy(old_block, e4_raw(in)->i_block, sizeof(old_block));
    in->flags &= ~E4_INLINE_DATA_FL;
    if (fs->incompat & E4_INCOMPAT_EXTENTS)
        e4_ext_init_root(in);
    else
        e4_memset(e4_raw(in)->i_block, 0, sizeof(e4_raw(in)->i_block));
    if (n) {
        struct e4_map m;
        err = e4_map_alloc(h, in, 0, 1, false, &m);
        if (err) {
            in->flags = old_flags;
            e4_memcpy(e4_raw(in)->i_block, old_block, sizeof(old_block));
            int e = e4_inode_write(h, in); /* (if the allocation wrote the inode) */
            if (e)
                e4_write_failed(fs, e, "keeping a file inline");
            goto out;
        }
        err = e4_dev_write(fs, m.pblk, 1, data, 0);
    }
    if (!err && xc)
        err = e4_xattr_change_apply(h, in, xc);
    if (!err)
        err = e4_inode_write(h, in);
out:
    e4_xattr_change_free(xc);
    e4_os_free(data);
    return err;
}

/* a write under way */
struct write {
    struct e4_inode *in;
    const uint8_t *src;
    uint64_t off;
    size_t len;         /* what's left */
    uint8_t *bounce;    /* for whole blocks from an unaligned buffer */
    uint8_t *scratch;   /* a block, for partly written ones */
};

static uint32_t offset_in_block(const struct write *w) { return (uint32_t)(w->off & (w->in->fs->block_size - 1)); }

/* n bytes to the blocks at pb: the first and the last one may be written in part. old: what's in them counts */
static int write_to_blocks(struct write *w, uint64_t pb, size_t n, bool old) {
    struct e4_fs *fs = w->in->fs;
    uint32_t bs = fs->block_size, at = offset_in_block(w);
    size_t pos = 0;
    int err = 0;

    if (at || n < bs) {
        uint32_t k = (uint32_t)e4_min((size_t)(bs - at), n);
        err = write_partial(fs, pb, at, w->src, k, old, w->scratch);
        pos = k;
        pb++;
    }
    if (!err && n - pos >= bs) {
        uint32_t full = (uint32_t)((n - pos) >> fs->block_bits);
        err = write_blocks(fs, pb, full, w->src + pos, &w->bounce);
        pos += (size_t)full << fs->block_bits;
        pb += full;
    }
    if (!err && pos < n)
        err = write_partial(fs, pb, 0, w->src + pos, (uint32_t)(n - pos), old, w->scratch);
    return err;
}

/* how much of the write goes into the mapped blocks */
static size_t bytes_in(const struct write *w, const struct e4_map *m, uint32_t want) {
    uint64_t room = (uint64_t)e4_min(m->len, want) * w->in->fs->block_size - offset_in_block(w);
    return (size_t)e4_min(room, (uint64_t)w->len);
}

/* the memory a chunk may need, before its transaction changes anything */
static int prepare_buffers(struct write *w) {
    struct e4_inode *in = w->in;
    struct e4_fs *fs = in->fs;
    uint32_t bs = fs->block_size, mask = bs - 1, at = offset_in_block(w);

    if (!w->scratch && (at || ((w->off + w->len) & mask) || (w->off > in->size && (in->size & mask))) &&
        !(w->scratch = e4_os_alloc(bs)))
        return E4_ERR_NOMEM;
    if (!w->bounce && ((uintptr_t)(w->src + (at ? bs - at : 0)) & 7) && w->len >= (size_t)bs &&
        !(w->bounce = e4_os_alloc((size_t)e4_max(1u, (64u << 10) >> fs->block_bits) << fs->block_bits)))
        return E4_ERR_NOMEM;
    return 0;
}

/* the next chunk, of at most want blocks, with what it changes in the metadata; *n: its bytes */
static int write_chunk(struct write *w, uint32_t want, size_t *n) {
    struct e4_inode *in = w->in;
    struct e4_fs *fs = in->fs;
    uint32_t lblk = (uint32_t)(w->off >> fs->block_bits);
    bool fresh = false;
    struct e4_map m;
    struct e4_tx h;
    int err = prepare_buffers(w);

    if (!err)
        err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
    if (err)
        return err;
    if (in->flags & E4_INLINE_DATA_FL)
        err = e4_inline_convert(&h, in);
    /* growing from inside a block: the old tail must be zeros */
    if (!err && w->off > in->size)
        err = zero_tail(in, in->size, w->scratch);
    if (!err)
        err = e4_bmap(in, lblk, want, &m);
    if (!err && m.kind == E4_MAP_HOLE) {
        err = e4_map_alloc(&h, in, lblk, e4_min(m.len, want), false, &m);
        fresh = true;
    }
    if (!err) {
        *n = bytes_in(w, &m, want);
        err = write_to_blocks(w, m.pblk, *n, m.kind == E4_MAP_DATA && !fresh);
    }
    if (!err && m.kind == E4_MAP_UNWRITTEN) {
        uint32_t end = (uint32_t)((w->off + *n + fs->block_size - 1) >> fs->block_bits);
        struct e4_map cm;
        for (uint32_t l = lblk; !err && l < end; l += cm.len)
            err = e4_map_alloc(&h, in, l, end - l, false, &cm);
    }
    if (!err && w->off + *n > in->size)
        e4_inode_set_size(in, w->off + *n);
    int e1 = *n || fresh ? e4_inode_write(&h, in) : 0;
    return e4_tx_end_err(&h, err ? err : e1);
}

int e4_write(struct e4_inode *in, uint64_t off, const void *buf, size_t len, size_t *done) {
    struct e4_fs *fs = in->fs;
    struct write w = {.in = in, .src = buf, .off = off, .len = len};
    bool nospc_retried = false;
    int err;

    *done = 0;
    err = check_data_write(in);
    if (err || !len)
        return err;
    if ((in->flags & E4_APPEND_FL) && off != in->size)
        return E4_ERR_PERM;
    if (((off + len - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;

    while (w.len) {
        uint64_t blocks = ((uint64_t)offset_in_block(&w) + w.len + fs->block_size - 1) >> fs->block_bits;
        uint32_t want = (uint32_t)e4_min(blocks, (uint64_t)CHUNK_BLOCKS);
        struct e4_map m;
        size_t n = 0;

        /* what overwrites blocks within the size changes no metadata: it needs no transaction and no inode write */
        if (!(in->flags & E4_INLINE_DATA_FL) && w.off < in->size &&
            e4_bmap(in, (uint32_t)(w.off >> fs->block_bits), want, &m) == 0 && m.kind == E4_MAP_DATA && m.len > 0 &&
            w.off + bytes_in(&w, &m, want) <= in->size) {
            n = bytes_in(&w, &m, want);
            err = write_to_blocks(&w, m.pblk, n, true);
        } else {
            err = write_chunk(&w, want, &n);
            if (e4_retry_nospc(fs, err, &nospc_retried))
                continue;
            nospc_retried = false;
        }
        if (err)
            break;
        w.src += n;
        w.off += n;
        w.len -= n;
        *done += n;
    }
    e4_os_free(w.bounce);
    e4_os_free(w.scratch);
    return *done ? 0 : err;
}

/* the data of an inline file moves to a block of its own */
static int inline_to_block(struct e4_inode *in) {
    struct e4_tx h;
    bool nospc_retried = false;
    int err;

    do {
        err = e4_tx_begin(in->fs, CHUNK_CREDITS, &h);
        if (err)
            return err;
        err = e4_tx_end_err(&h, e4_inline_convert(&h, in));
    } while (e4_retry_nospc(in->fs, err, &nospc_retried));
    return err;
}

int e4_truncate(struct e4_inode *in, uint64_t size) {
    struct e4_fs *fs = in->fs;
    struct e4_tx h;
    int err;

    err = check_data_write(in);
    if (err)
        return err;
    if (size == in->size) {
        /* like Linux: what's been allocated past the end goes (such as for cached data that wasn't written yet) */
        if (in->flags & (E4_INLINE_DATA_FL | E4_APPEND_FL))
            return 0;
        return e4_free_range(in, (uint32_t)e4_min((size + fs->block_size - 1) >> fs->block_bits, (uint64_t)UINT32_MAX),
                             UINT32_MAX);
    }
    if (in->flags & E4_APPEND_FL)
        return E4_ERR_PERM;
    if (size && ((size - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;
    uint64_t old = in->size;
    uint8_t *scratch = NULL; /* (zero_tail's, before the transaction changes anything) */
    if ((e4_min(size, old) & (fs->block_size - 1)) && !(scratch = e4_os_alloc(fs->block_size)))
        return E4_ERR_NOMEM;
    if (in->flags & E4_INLINE_DATA_FL)
        err = inline_to_block(in);
    if (!err)
        err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
    if (err) {
        e4_os_free(scratch);
        return err;
    }
    err = zero_tail(in, e4_min(size, old), scratch);
    e4_os_free(scratch);
    bool shrink = size < old;
    if (!err && shrink)
        err = e4_orphan_add(&h, in); /* a crash in the middle: the mount finishes it */
    if (!err) {
        e4_inode_set_size(in, size);
        e4_inode_touch(in, E4_T_MTIME | E4_T_CTIME);
        err = e4_inode_write(&h, in);
    }
    err = e4_tx_end_err(&h, err);
    if (err)
        return err;
    if (!shrink)
        return 0;
    uint64_t from = (size + fs->block_size - 1) >> fs->block_bits;
    err = e4_free_range(in, (uint32_t)e4_min(from, (uint64_t)UINT32_MAX), UINT32_MAX);
    if (err)
        return err;
    if (e4_inode_links(in) == 0)
        return 0;   /* deleted but open: an orphan until it's closed */
    err = e4_tx_begin(fs, 8, &h);
    if (err)
        return err;
    err = e4_orphan_del(&h, in);
    return e4_tx_end_err(&h, err);
}

/* off to end becomes holes: whole blocks are freed, the partial ones at the ends zeroed in place */
static int free_and_zero(struct e4_inode *in, uint64_t off, uint64_t end) {
    struct e4_fs *fs = in->fs;
    uint64_t mask = fs->block_size - 1, first = off >> fs->block_bits, last = end >> fs->block_bits;
    uint64_t whole = (off + mask) >> fs->block_bits;
    struct { uint64_t s, t; } part[2] = {{0, 0}, {0, 0}};

    if (off & mask)
        part[0].s = off, part[0].t = e4_min(end, (first + 1) << fs->block_bits);
    if ((end & mask) && (last != first || !(off & mask)))
        part[1].s = e4_max(off, last << fs->block_bits), part[1].t = end;
    for (int k = 0; k < 2; k++) {
        struct e4_map m;
        if (part[k].s >= part[k].t)
            continue;
        int err = e4_bmap(in, (uint32_t)(part[k].s >> fs->block_bits), 1, &m);
        if (!err && m.kind == E4_MAP_DATA)
            err = write_partial(fs, m.pblk, (uint32_t)(part[k].s & mask), NULL, (uint32_t)(part[k].t - part[k].s), true,
                                NULL);
        if (err)
            return err;
    }
    return whole < last ? e4_free_range(in, (uint32_t)whole, (uint32_t)e4_min(last, (uint64_t)UINT32_MAX)) : 0;
}

/* The hole at lblk, of at most want blocks, gets blocks: unwritten extents, or zeroed ones in block maps (zero: 1 MiB
 * at most). grow_to: the size the file may grow to with it. *step: how many blocks are done */
static int fill_hole(struct e4_inode *in, uint32_t lblk, uint32_t want, const uint8_t *zero, uint64_t grow_to,
                     uint32_t *step) {
    struct e4_fs *fs = in->fs;
    struct e4_map m;
    struct e4_tx h;
    int err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
    if (err)
        return err;
    err = e4_bmap(in, lblk, want, &m);
    if (!err && m.kind == E4_MAP_HOLE) {
        err = e4_map_alloc(&h, in, lblk, e4_min(m.len, want), !zero, &m);
        uint32_t per = (1u << 20) >> fs->block_bits;
        for (uint32_t i = 0; !err && zero && i < m.len; i += per)
            err = e4_dev_write(fs, m.pblk + i, e4_min(per, m.len - i), zero, 0);
    }
    if (!err) {
        *step = e4_min(m.len, want);
        uint64_t grown = e4_min(grow_to, ((uint64_t)lblk + *step) << fs->block_bits);
        if (grown > in->size)
            e4_inode_set_size(in, grown);
        err = e4_inode_write(&h, in);
    }
    return e4_tx_end_err(&h, err);
}

static bool can_fallocate(const struct e4_inode *in, uint64_t end, unsigned mode) {
    bool keep = mode & E4_FALLOC_KEEP_SIZE;
    if ((mode & ~E4_FALLOC_KEEP_SIZE) == E4_FALLOC_PUNCH)
        return true;
    if (in->flags & E4_INLINE_DATA_FL)
        return in->fs->incompat & E4_INCOMPAT_EXTENTS;
    /* block-mapped files can't hold blocks past their size or unwritten ones: like on Linux,
     * only punching holes works there, unless the caller takes the time to write zeros */
    return (in->flags & E4_EXTENTS_FL) || ((mode & E4_FALLOC_MAPPED) && (!keep || end <= in->size));
}

int e4_fallocate(struct e4_inode *in, uint64_t off, uint64_t len, unsigned mode) {
    struct e4_fs *fs = in->fs;
    uint64_t end = off + len, grow_to = (mode & E4_FALLOC_KEEP_SIZE) ? 0 : end;
    int err = check_data_write(in);

    if (err)
        return err;
    if (!len)
        return 0;
    if (end < off || ((end - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;
    if (in->flags & E4_APPEND_FL)
        return E4_ERR_PERM;
    if (!can_fallocate(in, end, mode))
        return E4_ERR_UNSUPP;
    if (in->flags & E4_INLINE_DATA_FL)
        err = inline_to_block(in);
    if (!err && (mode & (E4_FALLOC_PUNCH | E4_FALLOC_ZERO)))
        err = free_and_zero(in, off, end);
    if (err || ((mode & E4_FALLOC_PUNCH) && !(mode & E4_FALLOC_ZERO)))
        return err;
    /* growing from inside a block: the old tail must be zeros */
    if (grow_to > in->size)
        err = zero_tail(in, in->size, NULL);
    if (err)
        return err;

    uint8_t *zero = NULL;
    if (block_mapped_only(in)) {
        zero = e4_os_zalloc(e4_min((size_t)CHUNK_BLOCKS << fs->block_bits, (size_t)1 << 20));
        if (!zero)
            return E4_ERR_NOMEM;
    }
    bool nospc_retried = false;
    for (uint64_t lb = off >> fs->block_bits, le = (end + fs->block_size - 1) >> fs->block_bits; lb < le;) {
        uint32_t step = 0;
        err = fill_hole(in, (uint32_t)lb, (uint32_t)e4_min(le - lb, (uint64_t)CHUNK_BLOCKS), zero, grow_to, &step);
        if (e4_retry_nospc(fs, err, &nospc_retried))
            continue;
        if (err)
            break;
        nospc_retried = false;
        lb += step;
    }
    e4_os_free(zero);
    return err;
}

int e4_mark_written(struct e4_inode *in, uint64_t off, uint64_t len) {
    struct e4_fs *fs = in->fs;
    uint32_t mask = fs->block_size - 1;
    uint64_t lb = off >> fs->block_bits, le = (off + len + mask) >> fs->block_bits;
    int err = check_data_write(in);
    bool nospc_retried = false;

    while (!err && lb < le) {
        struct e4_map m;
        uint32_t want = (uint32_t)e4_min(le - lb, (uint64_t)CHUNK_BLOCKS);
        err = e4_bmap(in, (uint32_t)lb, want, &m);
        if (err)
            break;
        uint32_t n = e4_max(e4_min(m.len, want), 1u);
        if (m.kind == E4_MAP_UNWRITTEN) {
            struct e4_tx h;
            err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
            if (err)
                break;
            err = e4_map_alloc(&h, in, (uint32_t)lb, n, false, &m);
            if (!err)
                n = e4_max(m.len, 1u);
            int e1 = err ? 0 : e4_inode_write(&h, in);
            err = e4_tx_end_err(&h, err ? err : e1);
            if (e4_retry_nospc(fs, err, &nospc_retried)) {
                err = 0;
                continue;
            }
            nospc_retried = false;
        }
        lb += n;
    }
    return err;
}
