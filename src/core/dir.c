/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Reading directories. This covers entry blocks (Linux fs/ext4/dir.c and namei.c) and inline
 * directories (fs/ext4/inline.c), and calls the htree code for lookups in indexed directories. */

#include "e4_int.h"

bool e4_dirent_ok(struct e4_fs *fs, const uint8_t *blk, uint32_t off, uint32_t size) {
    if (off + E4_DIRENT_HEADER > size)
        return false;
    const struct e4_dirent *d = (const void *)(blk + off);
    uint32_t rl = e4_rec_len(d->rec_len, fs->block_size);
    unsigned nl = d->name_len;
    if (rl < E4_DIR_REC_LEN(1) || (rl & 3) || rl < E4_DIR_REC_LEN(nl) || off + rl > size ||
        d->inode > fs->inodes_count)
        return false;
    return true;
}

bool e4_dir_is_dx(struct e4_inode *dir) {
    return (dir->flags & E4_INDEX_FL) && (dir->fs->compat & E4_COMPAT_DIR_INDEX) &&
           !(dir->flags & E4_INLINE_DATA_FL);
}

bool e4_dir_casefolded(struct e4_inode *dir) {
    return dir->fs->cf_table && (dir->flags & E4_CASEFOLD_FL);
}

uint32_t e4_dir_leaf_size(struct e4_fs *fs, const uint8_t *blk) {
    if (fs->csum && e4_dirblock_has_tail(fs, blk))
        return fs->block_size - (uint32_t)sizeof(struct e4_dirent_tail);
    return fs->block_size;
}

/* Whether block lblk of an indexed directory is a dx node, like is_dx_block in Linux. */
static bool is_dx_block(struct e4_inode *dir, uint32_t lblk, const uint8_t *data) {
    if (!e4_dir_is_dx(dir))
        return false;
    if (lblk == 0)
        return true;
    const struct e4_dirent *d = (const void *)data;
    return d->inode == 0 && e4_rec_len(d->rec_len, dir->fs->block_size) == dir->fs->block_size;
}

int e4_dir_bread(struct e4_inode *dir, uint32_t lblk, struct e4_buf **out) {
    struct e4_fs *fs = dir->fs;
    struct e4_map m;
    struct e4_buf *b;
    int err;

    *out = NULL;
    err = e4_bmap(dir, lblk, 1, &m);
    if (err)
        return err;
    if (m.kind != E4_MAP_DATA)
        return 0; /* this is a hole, which the caller skips */
    err = e4_bread(fs, m.pblk, &b);
    if (err)
        return err;
    if (fs->csum && !(e4_buf_flags(b) & E4_BUF_VERIFIED)) {
        if (is_dx_block(dir, lblk, b->data)) {
            /* the htree code checks this, as it knows the offset of the count */
        } else if (e4_dirblock_has_tail(fs, b->data)) {
            if (!e4_csum_dirblock_ok(fs, dir->csum_seed, b->data)) {
                e4_brelse(b);
                return e4_corrupt(fs, "directory block checksum", m.pblk);
            }
            __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        } else {
            E4_WARN("directory %u block %u has no room for a checksum (e2fsck -D fixes that)", dir->ino, lblk);
            __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        }
    }
    *out = b;
    return 0;
}

static unsigned entry_type(struct e4_fs *fs, const struct e4_dirent *d) {
    if (!(fs->incompat & E4_INCOMPAT_FILETYPE) || d->file_type >= E4_FT_MAX)
        return E4_FT_UNKNOWN;
    return d->file_type;
}

static unsigned entry_name_len(struct e4_fs *fs, const struct e4_dirent *d) {
    (void)fs;
    return d->name_len;
}

/* Compares an entry's name with the one we're looking for. If that has a folded form we compare
 * casefolded names, like Linux's ext4_match. Names that aren't valid UTF-8 are compared as
 * bytes. */
/* Compares two names of the same length. A lookup does this for every entry in a leaf, and names
 * in a directory often start the same way (file0001, file0002). So compare the ends first, which
 * avoids most of the full comparisons. */
static inline bool same_name(const char *a, const char *b, unsigned len) {
    if (len >= 8) {
        uint64_t x, y;
        e4_memcpy(&x, a + len - 8, 8);
        e4_memcpy(&y, b + len - 8, 8);
        if (x != y)
            return false;
    } else if (len && a[len - 1] != b[len - 1])
        return false;
    return !e4_memcmp(a, b, len);
}

static bool name_match(struct e4_fs *fs, const char *ename, unsigned elen, const struct e4_qname *q) {
    if (elen == q->len && same_name(ename, q->name, elen))
        return true;
    if (q->folded && q->flen >= 0) {
        int n = e4_casefold(fs, ename, elen, q->scratch, E4_CF_MAX);
        if (n >= 0)
            return n == q->flen && !e4_memcmp(q->scratch, q->folded, (size_t)n);
    }
    return false;
}

int e4_dir_find_in_block(struct e4_inode *dir, const uint8_t *blk, uint32_t size, const struct e4_qname *q,
                         uint32_t *ino, unsigned *type, uint32_t *off) {
    struct e4_fs *fs = dir->fs;
    for (uint32_t o = 0; o < size;) {
        if (!e4_dirent_ok(fs, blk, o, size))
            return e4_corrupt(fs, "directory entry", dir->ino);
        const struct e4_dirent *d = (const void *)(blk + o);
        unsigned nl = entry_name_len(fs, d);
        if (d->inode && name_match(fs, d->name, nl, q)) {
            *ino = d->inode;
            if (type)
                *type = entry_type(fs, d);
            if (off)
                *off = o;
            return 0;
        }
        o += e4_rec_len(d->rec_len, fs->block_size);
    }
    return E4_ERR_NOENT;
}

/* In an inline directory, i_block contains the parent's inode number (4 bytes) and then entries.
 * The rest of these are in system.data. */

static int inline_dir_load(struct e4_inode *dir, uint8_t **data, uint32_t *size) {
    uint32_t isz;
    int err = e4_inline_size(dir, &isz);
    if (err)
        return err;
    if (isz < E4_MIN_INLINE_DATA_SIZE || dir->size > isz)
        return e4_corrupt(dir->fs, "inline directory size", dir->ino);
    uint8_t *buf = e4_os_alloc(isz);
    if (!buf)
        return E4_ERR_NOMEM;
    err = e4_inline_read(dir, 0, buf, isz);
    if (err) {
        e4_os_free(buf);
        return err;
    }
    *data = buf;
    *size = isz;
    return 0;
}

/* Goes through the entries of an inline directory. [4, 60) and [60, size) are separate areas. */
static int inline_iter(struct e4_inode *dir, const uint8_t *data, uint32_t size, uint32_t start, uint64_t cookie,
                       e4_filldir fill, void *ctx, const struct e4_qname *q, uint32_t *ino, unsigned *type) {
    struct e4_fs *fs = dir->fs;
    uint32_t area_end = E4_MIN_INLINE_DATA_SIZE;
    for (uint32_t o = start; o < size;) {
        if (o == E4_MIN_INLINE_DATA_SIZE)
            area_end = size;
        if (!e4_dirent_ok(fs, data, o, area_end))
            return e4_corrupt(fs, "inline directory entry", dir->ino);
        const struct e4_dirent *d = (const void *)(data + o);
        uint32_t next = o + e4_rec_len(d->rec_len, fs->block_size);
        unsigned nl = entry_name_len(fs, d);
        if (d->inode) {
            if (q) {
                if (name_match(fs, d->name, nl, q)) {
                    *ino = d->inode;
                    if (type)
                        *type = entry_type(fs, d);
                    return 0;
                }
            } else if (o + 2 >= cookie) {
                int r = fill(ctx, d->name, nl, d->inode, entry_type(fs, d), next >= size ? E4_COOKIE_EOF : next + 2);
                if (r)
                    return r < 0 ? r : 0;
            }
        }
        o = next;
    }
    return q ? E4_ERR_NOENT : 0;
}

/* ------------------------------------------------------------------------
 * readdir and lookup
 * ------------------------------------------------------------------------ */

/* For linear directories, the cookie is the offset in bytes of the next entry, with 0 being the
 * start. Returns 1 if part of the directory can't be read. */
static int linear_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx) {
    struct e4_fs *fs = dir->fs;
    uint64_t pos = cookie;
    uint32_t nblocks = (uint32_t)((dir->size + fs->block_size - 1) >> fs->block_bits);
    int damaged = 0;

    for (uint32_t lblk = (uint32_t)(pos >> fs->block_bits); lblk < nblocks; lblk++) {
        struct e4_buf *b;
        int err = e4_dir_bread(dir, lblk, &b);
        if (err == E4_ERR_CORRUPT) {
            damaged = 1; /* this has been logged, and we can still read the other blocks */
            continue;
        }
        if (err)
            return err;
        if (!b)
            continue;
        uint64_t base = (uint64_t)lblk << fs->block_bits;
        uint32_t size = is_dx_block(dir, lblk, b->data) ? 0 : e4_dir_leaf_size(fs, b->data);
        if (lblk == 0 && e4_dir_is_dx(dir)) {
            /* the dx root only contains "." and ".." */
            size = 0;
            const struct e4_dirent *dot = (const void *)b->data;
            if (e4_dirent_ok(fs, b->data, 0, fs->block_size) && e4_rec_len(dot->rec_len, fs->block_size) == 12) {
                const struct e4_dirent *dd = (const void *)(b->data + 12);
                int r = pos <= 0 ? fill(ctx, ".", 1, dot->inode, E4_FT_DIR, 12) : 0;
                if (!r && pos <= 12)
                    r = fill(ctx, "..", 2, dd->inode, E4_FT_DIR, fs->block_size);
                if (r) {
                    e4_brelse(b);
                    return r < 0 ? r : 0;
                }
            }
        }
        for (uint32_t o = 0; o < size;) {
            if (!e4_dirent_ok(fs, b->data, o, size)) {
                e4_corrupt(fs, "directory entry", dir->ino);
                damaged = 1;
                break;
            }
            const struct e4_dirent *d = (const void *)(b->data + o);
            uint32_t next = o + e4_rec_len(d->rec_len, fs->block_size);
            if (d->inode && base + o >= pos) {
                uint64_t nc = base + next;
                if (nc >= dir->size)
                    nc = E4_COOKIE_EOF;
                int r = fill(ctx, d->name, entry_name_len(fs, d), d->inode, entry_type(fs, d), nc);
                if (r) {
                    e4_brelse(b);
                    return r < 0 ? r : 0;
                }
            }
            o = next;
        }
        e4_brelse(b);
    }
    return damaged;
}

/* Whether a directory without an index gets one when it grows, see dirw.c. */
static bool gets_index(struct e4_inode *dir) {
    return (dir->fs->compat & E4_COMPAT_DIR_INDEX) && !(dir->flags & E4_ENCRYPT_FL) &&
           ((dir->flags & E4_INLINE_DATA_FL) || dir->size == dir->fs->block_size);
}

/* scan means from the beginning and in any order. */
static int list(struct e4_inode *dir, bool scan, uint64_t cookie, e4_filldir fill, void *ctx) {
    if (!e4_is_dir(dir))
        return E4_ERR_NOTDIR;
    if (cookie == E4_COOKIE_EOF)
        return 0;
    if (dir->flags & E4_INLINE_DATA_FL) {
        /* Cookies are 0 for ".", 1 for "..", and then the offset in bytes plus 2. */
        uint8_t *data;
        uint32_t size;
        int err = inline_dir_load(dir, &data, &size);
        if (err)
            return err;
        if (!scan && gets_index(dir)) {
            err = e4_dx_list_inline(dir, data, size, cookie, fill, ctx);
            goto out;
        }
        if (cookie == 0)
            err = fill(ctx, ".", 1, dir->ino, E4_FT_DIR, 1);
        if (!err && cookie <= 1)
            err = fill(ctx, "..", 2, e4_le32(data), E4_FT_DIR, 4 + 2);
        if (err) {
            err = err < 0 ? err : 0;
            goto out;
        }
        err = inline_iter(dir, data, size, 4, cookie < 6 ? 6 : cookie, fill, ctx, NULL, NULL, NULL);
    out:
        e4_os_free(data);
        return err;
    }
    if (e4_dir_is_dx(dir)) {
        int err = e4_dx_readdir(dir, cookie, fill, ctx);
        if (err != E4_ERR_UNSUPP)
            return err;
        /* The index can't be used, so read this as a linear directory. */
    } else if (!scan && gets_index(dir)) {
        struct e4_buf *b;
        int err = e4_dir_bread(dir, 0, &b);
        if (err || !b)
            return err == E4_ERR_CORRUPT ? 0 : err; /* the same as in linear_readdir */
        return e4_dx_list_block(dir, b, cookie, fill, ctx);
    }
    return linear_readdir(dir, cookie, fill, ctx);
}

int e4_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx) {
    int err = list(dir, false, cookie, fill, ctx);
    return err < 0 ? err : 0;
}

uint32_t e4_dir_names_added(struct e4_inode *dir) { return dir->names_added; }

int e4_dir_scan(struct e4_inode *dir, e4_filldir fill, void *ctx) { return list(dir, true, 0, fill, ctx); }

static int linear_lookup(struct e4_inode *dir, const struct e4_qname *q, uint32_t *ino, unsigned *type) {
    const char *name = q->name;
    unsigned len = q->len;
    struct e4_fs *fs = dir->fs;
    uint32_t nblocks = (uint32_t)((dir->size + fs->block_size - 1) >> fs->block_bits);
    int result = E4_ERR_NOENT;

    for (uint32_t lblk = 0; lblk < nblocks; lblk++) {
        struct e4_buf *b;
        int err = e4_dir_bread(dir, lblk, &b);
        if (err == E4_ERR_CORRUPT) {
            result = err;
            continue;
        }
        if (err)
            return err;
        if (!b)
            continue;
        if (is_dx_block(dir, lblk, b->data)) {
            if (lblk == 0) {
                /* "." and ".." come from the root block */
                const struct e4_dirent *dot = (const void *)b->data;
                const struct e4_dirent *dd = (const void *)(b->data + 12);
                if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.')) {
                    *ino = len == 1 ? dot->inode : dd->inode;
                    if (type)
                        *type = E4_FT_DIR;
                    e4_brelse(b);
                    return 0;
                }
            }
            e4_brelse(b);
            continue;
        }
        err = e4_dir_find_in_block(dir, b->data, e4_dir_leaf_size(fs, b->data), q, ino, type, NULL);
        e4_brelse(b);
        if (err == 0)
            return 0;
        if (err != E4_ERR_NOENT)
            result = err;
    }
    return result;
}

int e4_lookup(struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino, unsigned *type) {
    struct e4_qname q = {name, len, NULL, -1, NULL};
    char *folded = NULL;
    int err;

    if (!e4_is_dir(dir))
        return E4_ERR_NOTDIR;
    if (len == 0)
        return E4_ERR_NOENT;
    if (len > E4_NAME_LEN)
        return E4_ERR_NAMETOOLONG;
    if (e4_dir_casefolded(dir) && !(dir->flags & E4_ENCRYPT_FL)) {
        folded = e4_os_alloc(2 * E4_CF_MAX);
        if (!folded)
            return E4_ERR_NOMEM;
        q.flen = e4_casefold(dir->fs, name, len, folded, E4_CF_MAX);
        q.folded = folded;
        q.scratch = folded + E4_CF_MAX;
    }
    if (dir->flags & E4_INLINE_DATA_FL) {
        uint8_t *data;
        uint32_t size;
        if (len == 1 && name[0] == '.') {
            *ino = dir->ino;
            if (type)
                *type = E4_FT_DIR;
            err = 0;
        } else if ((err = inline_dir_load(dir, &data, &size)) == 0) {
            if (len == 2 && name[0] == '.' && name[1] == '.') {
                *ino = e4_le32(data);
                if (type)
                    *type = E4_FT_DIR;
            } else
                err = inline_iter(dir, data, size, 4, 0, NULL, NULL, &q, ino, type);
            e4_os_free(data);
        }
    } else {
        err = E4_ERR_UNSUPP;
        if (e4_dir_is_dx(dir))
            err = e4_dx_lookup(dir, &q, ino, type);
        if (err == E4_ERR_UNSUPP)
            err = linear_lookup(dir, &q, ino, type);
    }
    e4_os_free(folded);
    return err;
}
