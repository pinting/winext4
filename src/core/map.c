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
        uint32_t n = e4_min(m->len, len), budget = 4;
        uint64_t p = m->pblk;
        err = e4_ext_remove(h, in, lblk, lblk + n, true, &budget);
        if (err > 0)
            err = E4_ERR_CORRUPT;
        if (!err) {
            err = e4_ext_insert(h, in, lblk, p, n, false);
            /* (no room for the new extent: no space for a tree block, or no memory) the
             * blocks go back as they were, into the place the removal left, or else this
             * operation's changes must not be committed */
            if (err && e4_ext_insert(h, in, lblk, p, n, true))
                e4_write_failed(in->fs, err, "converting unwritten blocks");
        }
        if (err)
            return err;
        m->len = n;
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
            rc = e4_ext_remove(&h, in, from, to, false, &budget);
        err = e4_tx_end_err(&h, rc < 0 ? rc : e4_inode_write(&h, in));
        if (err)
            return err;
    } while (rc > 0);
    return 0;
}

/* writes whole blocks from a possibly unaligned buffer */
static int write_blocks_flags(struct e4_fs *fs, uint64_t pblk, uint32_t n, const uint8_t *src, uint8_t **bounce,
                              unsigned flags) {
    if (!((uintptr_t)src & 7))
        return e4_dev_write(fs, pblk, n, src, flags);
    uint32_t per = e4_max(1u, (64u << 10) >> fs->block_bits);
    if (!*bounce && !(*bounce = e4_os_alloc((size_t)per << fs->block_bits)))
        return E4_ERR_NOMEM;
    while (n) {
        uint32_t k = e4_min(n, per);
        e4_memcpy(*bounce, src, (size_t)k << fs->block_bits);
        int err = e4_dev_write(fs, pblk, k, *bounce, flags);
        if (err)
            return err;
        pblk += k;
        src += (size_t)k << fs->block_bits;
        n -= k;
    }
    return 0;
}

static int write_blocks(struct e4_fs *fs, uint64_t pblk, uint32_t n, const uint8_t *src, uint8_t **bounce) {
    return write_blocks_flags(fs, pblk, n, src, bounce, 0);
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

int e4_write_inplace(struct e4_inode *in, uint64_t off, const void *buf, size_t len, unsigned io_flags,
                     size_t *done) {
    struct e4_fs *fs = in->fs;
    const uint8_t *src = buf;
    uint8_t *bounce = NULL;
    uint32_t bs = fs->block_size, mask = bs - 1;
    int err;

    *done = 0;
    err = check_data_write(in);
    if (err || !len)
        return err;
    if ((in->flags & (E4_INLINE_DATA_FL | E4_APPEND_FL)) || (off & mask) || (len & mask) || off > in->size ||
        len > in->size - off)
        return E4_ERR_UNSUPP;
    if (((off + len - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;

    /* Pre-check that every block in [off, off+len) is already mapped data so a partial
     * fallback never occurs. */
    uint32_t total_blocks = (uint32_t)(len >> fs->block_bits);
    uint32_t lblk = (uint32_t)(off >> fs->block_bits);
    uint32_t rem = total_blocks;
    while (rem) {
        struct e4_map m;
        err = e4_bmap(in, lblk, rem, &m);
        if (err)
            return err;
        if (m.kind != E4_MAP_DATA || m.len == 0)
            return E4_ERR_UNSUPP;
        uint32_t step = e4_min(m.len, rem);
        lblk += step;
        rem -= step;
    }

    lblk = (uint32_t)(off >> fs->block_bits);
    rem = total_blocks;
    while (rem) {
        struct e4_map m;
        err = e4_bmap(in, lblk, rem, &m);
        if (err)
            break;
        uint32_t nb = e4_min(m.len, rem);
        err = write_blocks_flags(fs, m.pblk, nb, src, &bounce, io_flags);
        if (err)
            break;
        size_t bytes = (size_t)nb << fs->block_bits;
        src += bytes;
        lblk += nb;
        rem -= nb;
        *done += bytes;
    }
    e4_os_free(bounce);
    return err;
}

int e4_write(struct e4_inode *in, uint64_t off, const void *buf, size_t len, size_t *done) {
    struct e4_fs *fs = in->fs;
    const uint8_t *src = buf;
    uint8_t *bounce = NULL, *scratch = NULL;
    uint32_t bs = fs->block_size, mask = bs - 1;
    int err;

    *done = 0;
    err = check_data_write(in);
    if (err || !len)
        return err;
    if ((in->flags & E4_APPEND_FL) && off != in->size)
        return E4_ERR_PERM;
    if (((off + len - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;

    bool nospc_retried = false;
    while (len) {
        uint32_t lblk = (uint32_t)(off >> fs->block_bits), at = (uint32_t)(off & mask);
        uint32_t want = (uint32_t)e4_min(((uint64_t)at + len + mask) >> fs->block_bits, (uint64_t)CHUNK_BLOCKS);
        struct e4_map m;

        /* Fast path: pure in-place overwrite of already-allocated blocks within i_size
         * changes no metadata and needs no journal transaction or inode write. */
        if (!(in->flags & E4_INLINE_DATA_FL) && off < in->size && e4_bmap(in, lblk, want, &m) == 0 &&
            m.kind == E4_MAP_DATA && m.len > 0) {
            uint32_t nb = e4_min(m.len, want);
            size_t n = (size_t)e4_min((uint64_t)nb * bs - at, (uint64_t)len);
            if (off + n <= in->size) {
                size_t pos = 0;
                uint64_t pb = m.pblk;
                err = 0;
                if (at || n < bs) {
                    uint32_t k = (uint32_t)e4_min((size_t)(bs - at), n);
                    err = write_partial(fs, pb, at, src, k, true, scratch);
                    pos = k;
                    pb++;
                }
                if (!err && n - pos >= bs) {
                    uint32_t full = (uint32_t)((n - pos) >> fs->block_bits);
                    err = write_blocks(fs, pb, full, src + pos, &bounce);
                    pos += (size_t)full << fs->block_bits;
                    pb += full;
                }
                if (!err && pos < n)
                    err = write_partial(fs, pb, 0, src + pos, (uint32_t)(n - pos), true, scratch);
                if (err)
                    break;
                src += n;
                off += n;
                len -= n;
                *done += n;
                continue;
            }
        }

        /* the memory a chunk may need, before its transaction changes anything: partly
         * written blocks, whole blocks from an unaligned buffer */
        if (!scratch && (at || ((off + len) & mask) || (off > in->size && (in->size & mask))) &&
            !(scratch = e4_os_alloc(bs))) {
            err = E4_ERR_NOMEM;
            break;
        }
        if (!bounce && ((uintptr_t)(src + (at ? bs - at : 0)) & 7) && len >= (size_t)bs &&
            !(bounce = e4_os_alloc((size_t)e4_max(1u, (64u << 10) >> fs->block_bits) << fs->block_bits))) {
            err = E4_ERR_NOMEM;
            break;
        }
        struct e4_tx h;
        err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
        if (err)
            break;
        if (in->flags & E4_INLINE_DATA_FL)
            err = e4_inline_convert(&h, in);
        /* growing from inside a block: the old tail must be zeros */
        if (!err && off > in->size)
            err = zero_tail(in, in->size, scratch);
        bool fresh = false;
        if (!err) {
            err = e4_bmap(in, lblk, want, &m);
            if (!err && m.kind == E4_MAP_HOLE) {
                err = e4_map_alloc(&h, in, lblk, e4_min(m.len, want), false, &m);
                fresh = true;
            }
        }
        size_t n = 0;
        if (!err) {
            uint32_t nb = e4_min(m.len, want);
            n = (size_t)e4_min((uint64_t)nb * bs - at, (uint64_t)len);
            bool old = m.kind == E4_MAP_DATA && !fresh;
            /* head, middle, tail */
            size_t pos = 0;
            uint64_t pb = m.pblk;
            if (at || n < bs) {
                uint32_t k = (uint32_t)e4_min((size_t)(bs - at), n);
                err = write_partial(fs, pb, at, src, k, old, scratch);
                pos = k;
                pb++;
            }
            if (!err && n - pos >= bs) {
                uint32_t full = (uint32_t)((n - pos) >> fs->block_bits);
                err = write_blocks(fs, pb, full, src + pos, &bounce);
                pos += (size_t)full << fs->block_bits;
                pb += full;
            }
            if (!err && pos < n)
                err = write_partial(fs, pb, 0, src + pos, (uint32_t)(n - pos), old, scratch);
            if (!err && m.kind == E4_MAP_UNWRITTEN) {
                struct e4_map cm;
                uint32_t touched = (uint32_t)(((uint64_t)at + n + mask) >> fs->block_bits);
                for (uint32_t l = lblk; !err && l < lblk + touched; l += cm.len)
                    err = e4_map_alloc(&h, in, l, lblk + touched - l, false, &cm);
            }
        }
        if (!err && off + n > in->size)
            e4_inode_set_size(in, off + n);
        int e1 = n || fresh ? e4_inode_write(&h, in) : 0;
        err = e4_tx_end_err(&h, err ? err : e1);
        if (e4_retry_nospc(fs, err, &nospc_retried))
            continue;
        if (err)
            break;
        nospc_retried = false;
        src += n;
        off += n;
        len -= n;
        *done += n;
    }
    e4_os_free(bounce);
    e4_os_free(scratch);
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

int e4_fallocate(struct e4_inode *in, uint64_t off, uint64_t len, unsigned mode) {
    struct e4_fs *fs = in->fs;
    uint32_t bs = fs->block_size;
    int err = check_data_write(in);
    if (err)
        return err;
    if (!len)
        return 0;
    if (off + len < off || ((off + len - 1) >> fs->block_bits) >= max_blocks(in))
        return E4_ERR_FBIG;
    if (in->flags & E4_APPEND_FL)
        return E4_ERR_PERM;
    /* block-mapped files can't hold blocks past their size or unwritten ones: like on Linux,
     * only punching holes works there, unless the caller takes the time to write zeros */
    if (!(in->flags & E4_EXTENTS_FL) && !(in->flags & E4_INLINE_DATA_FL) &&
        (mode & ~E4_FALLOC_KEEP_SIZE) != E4_FALLOC_PUNCH &&
        !((mode & E4_FALLOC_MAPPED) && (!(mode & E4_FALLOC_KEEP_SIZE) || off + len <= in->size)))
        return E4_ERR_UNSUPP;
    if ((in->flags & E4_INLINE_DATA_FL) && !(in->fs->incompat & E4_INCOMPAT_EXTENTS) &&
        (mode & ~E4_FALLOC_KEEP_SIZE) != E4_FALLOC_PUNCH)
        return E4_ERR_UNSUPP;
    if (in->flags & E4_INLINE_DATA_FL) {
        err = inline_to_block(in);
        if (err)
            return err;
    }
    uint64_t end = off + len;
    if (mode & (E4_FALLOC_PUNCH | E4_FALLOC_ZERO)) {
        /* partial blocks at the ends are zeroed in place, whole blocks freed */
        uint64_t mask = bs - 1, hb = off >> fs->block_bits, tb = end >> fs->block_bits;
        uint64_t b0 = (off + mask) >> fs->block_bits, b1 = tb;
        struct { uint64_t s, t; } part[2] = {{0, 0}, {0, 0}};
        if (off & mask)
            part[0].s = off, part[0].t = e4_min(end, (hb + 1) << fs->block_bits);
        if ((end & mask) && (tb != hb || !(off & mask)))
            part[1].s = e4_max(off, tb << fs->block_bits), part[1].t = end;
        for (int k = 0; k < 2; k++) {
            if (part[k].s >= part[k].t)
                continue;
            struct e4_map m;
            err = e4_bmap(in, (uint32_t)(part[k].s >> fs->block_bits), 1, &m);
            if (err)
                return err;
            if (m.kind == E4_MAP_DATA) {
                err = write_partial(fs, m.pblk, (uint32_t)(part[k].s & mask), NULL, (uint32_t)(part[k].t - part[k].s),
                                    true, NULL);
                if (err)
                    return err;
            }
        }
        if (b0 < b1) {
            err = e4_free_range(in, (uint32_t)b0, (uint32_t)e4_min(b1, (uint64_t)UINT32_MAX));
            if (err)
                return err;
        }
        if (!(mode & E4_FALLOC_ZERO))
            return 0;
    }
    /* growing from inside a block: the old tail must be zeros */
    if (!(mode & E4_FALLOC_KEEP_SIZE) && end > in->size) {
        err = zero_tail(in, in->size, NULL);
        if (err)
            return err;
    }
    /* allocate the holes of the range: unwritten extents, or zeroed blocks in block maps */
    uint64_t lb = off >> fs->block_bits, le = (end + bs - 1) >> fs->block_bits;
    uint8_t *zero = NULL;
    bool nospc_retried = false;
    while (lb < le) {
        /* (before the transaction changes anything) */
        if (!zero && block_mapped_only(in) &&
            !(zero = e4_os_zalloc((size_t)CHUNK_BLOCKS << fs->block_bits > (1u << 20) ? (1u << 20)
                                                                                     : (size_t)CHUNK_BLOCKS << fs->block_bits))) {
            err = E4_ERR_NOMEM;
            break;
        }
        struct e4_tx h;
        err = e4_tx_begin(fs, CHUNK_CREDITS, &h);
        if (err)
            break;
        struct e4_map m;
        uint32_t want = (uint32_t)e4_min(le - lb, (uint64_t)CHUNK_BLOCKS);
        err = e4_bmap(in, (uint32_t)lb, want, &m);
        if (!err && m.kind == E4_MAP_HOLE) {
            err = e4_map_alloc(&h, in, (uint32_t)lb, e4_min(m.len, want), !block_mapped_only(in), &m);
            if (!err && block_mapped_only(in)) {
                uint32_t per = (1u << 20) >> fs->block_bits;
                for (uint32_t i = 0; !err && i < m.len; i += per)
                    err = e4_dev_write(fs, m.pblk + i, e4_min(per, m.len - i), zero, 0);
            }
        }
        uint32_t step = err ? 0 : e4_min(m.len, want);
        uint64_t grown = e4_min(end, (lb + step) << fs->block_bits);
        if (!err && !(mode & E4_FALLOC_KEEP_SIZE) && grown > in->size)
            e4_inode_set_size(in, grown);
        int e1 = err ? 0 : e4_inode_write(&h, in);
        err = e4_tx_end_err(&h, err ? err : e1);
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
