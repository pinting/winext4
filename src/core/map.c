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
