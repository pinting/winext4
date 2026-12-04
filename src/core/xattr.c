/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Extended attributes (Linux fs/ext4/xattr.c, Andreas Gruenbacher's format): in the
 * inode after i_extra_isize, in one xattr block (possibly shared), and values in EA
 * inodes (ea_inode). Reading. */

#include "e4_int.h"

struct xregion {
    const uint8_t *first;   /* first entry */
    const uint8_t *end;     /* end of the region */
    const uint8_t *vbase;   /* value offsets are relative to this */
    const uint8_t *vmin;    /* values start no earlier (after the entries) */
};

/* checks the entries of a region; sets vmin past the terminator */
static int check_region(struct e4_inode *in, struct xregion *r) {
    const uint8_t *p = r->first;
    while (p + 4 <= r->end && e4_le32(p) != 0) {
        const struct e4_xattr_entry *e = (const void *)p;
        if (p + sizeof(*e) > r->end || e->e_name_len == 0 || p + E4_XATTR_ENTRY_SIZE(e->e_name_len) > r->end)
            return e4_corrupt(in->fs, "xattr entry", in->ino);
        p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
    }
    if (p + 4 > r->end)
        return e4_corrupt(in->fs, "xattr entries unterminated", in->ino);
    r->vmin = p + 4;
    for (p = r->first; e4_le32(p) != 0; p += E4_XATTR_ENTRY_SIZE(((const struct e4_xattr_entry *)p)->e_name_len)) {
        const struct e4_xattr_entry *e = (const void *)p;
        if (e->e_value_inum) {
            if (!(in->fs->incompat & E4_INCOMPAT_EA_INODE) || e->e_value_inum > in->fs->inodes_count ||
                e->e_value_inum < in->fs->first_ino)
                return e4_corrupt(in->fs, "xattr value inode", in->ino);
        } else if (e->e_value_size) {
            const uint8_t *v = r->vbase + e->e_value_offs;
            if (v < r->vmin || e->e_value_size > (size_t)(r->end - v))
                return e4_corrupt(in->fs, "xattr value", in->ino);
        }
    }
    return 0;
}

/* the in-inode region; false if the inode has none */
static bool ibody(struct e4_inode *in, struct xregion *r) {
    struct e4_fs *fs = in->fs;
    uint32_t start = E4_GOOD_OLD_INODE_SIZE + in->extra_isize;
    if (fs->inode_size <= E4_GOOD_OLD_INODE_SIZE || start + 8 > fs->inode_size)
        return false;
    if (e4_le32(in->raw + start) != E4_XATTR_MAGIC)
        return false;
    r->first = in->raw + start + 4;
    r->vbase = r->first;
    r->end = in->raw + fs->inode_size;
    return true;
}

/* reads and checks the xattr block; *bp referenced on success */
static int xblock(struct e4_inode *in, struct e4_buf **bp, struct xregion *r) {
    struct e4_fs *fs = in->fs;
    struct e4_buf *b;
    int err = e4_bread(fs, in->file_acl, &b);
    if (err)
        return err;
    const struct e4_xattr_header *h = (const void *)b->data;
    if (!(b->flags & E4_BUF_VERIFIED)) {
        if (h->h_magic != E4_XATTR_MAGIC || h->h_blocks != 1)
            err = e4_corrupt(fs, "xattr block header", in->file_acl);
        else if (fs->csum && h->h_checksum != e4_csum_xattr_block(fs, in->file_acl, b->data))
            err = e4_corrupt(fs, "xattr block checksum", in->file_acl);
        if (err) {
            e4_brelse(b);
            return err;
        }
    }
    r->first = b->data + sizeof(*h);
    r->vbase = b->data;
    r->end = b->data + fs->block_size;
    err = check_region(in, r);
    if (err) {
        e4_brelse(b);
        return err;
    }
    __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    *bp = b;
    return 0;
}

typedef int (*entry_cb)(void *ctx, struct e4_inode *in, const struct xregion *r, const struct e4_xattr_entry *e);

static int walk(struct e4_inode *in, entry_cb cb, void *ctx) {
    struct xregion r;
    int err;

    if (ibody(in, &r)) {
        err = check_region(in, &r);
        if (err)
            return err;
        for (const uint8_t *p = r.first; e4_le32(p) != 0;) {
            const struct e4_xattr_entry *e = (const void *)p;
            err = cb(ctx, in, &r, e);
            if (err)
                return err;
            p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
        }
    }
    if (in->file_acl) {
        struct e4_buf *b;
        err = xblock(in, &b, &r);
        if (err)
            return err;
        for (const uint8_t *p = r.first; e4_le32(p) != 0;) {
            const struct e4_xattr_entry *e = (const void *)p;
            err = cb(ctx, in, &r, e);
            if (err)
                break;
            p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
        }
        e4_brelse(b);
        return err;
    }
    return 0;
}

struct list_ctx {
    e4_xattr_cb cb;
    void *ctx;
};

static int list_one(void *ctx, struct e4_inode *in, const struct xregion *r, const struct e4_xattr_entry *e) {
    struct list_ctx *lc = ctx;
    (void)in;
    (void)r;
    return lc->cb(lc->ctx, e->e_name_index, e->e_name, e->e_name_len, e->e_value_size);
}

int e4_xattr_list(struct e4_inode *in, e4_xattr_cb cb, void *ctx) {
    struct list_ctx lc = {cb, ctx};
    int err = walk(in, list_one, &lc);
    return err > 0 ? 0 : err;
}

struct get_ctx {
    int index;
    const char *name;
    unsigned len;
    void *buf;
    size_t size;
    size_t *vlen;
    int result;
};

/* reads an EA inode's value */
static int ea_inode_read(struct e4_inode *parent, uint32_t ino, uint32_t size, void *buf) {
    struct e4_inode *ea;
    size_t done;
    int err = e4_iget(parent->fs, ino, &ea);
    if (err)
        return err == E4_ERR_NOENT ? e4_corrupt(parent->fs, "missing xattr value inode", ino) : err;
    if (!(ea->flags & E4_EA_INODE_FL) || ea->size != size) {
        e4_iput(ea);
        return e4_corrupt(parent->fs, "xattr value inode", ino);
    }
    e4_ilock_shared(ea);
    err = e4_read(ea, 0, buf, size, &done);
    e4_iunlock(ea);
    e4_iput(ea);
    if (!err && done != size)
        err = e4_corrupt(parent->fs, "short xattr value inode", ino);
    return err;
}

static int get_one(void *ctx, struct e4_inode *in, const struct xregion *r, const struct e4_xattr_entry *e) {
    struct get_ctx *g = ctx;
    if (e->e_name_index != g->index || e->e_name_len != g->len || e4_memcmp(e->e_name, g->name, g->len))
        return 0;
    *g->vlen = e->e_value_size;
    if (!g->buf && g->size == 0)
        g->result = 0;
    else if (g->size < e->e_value_size)
        g->result = E4_ERR_RANGE;
    else if (e->e_value_inum)
        g->result = ea_inode_read(in, e->e_value_inum, e->e_value_size, g->buf);
    else {
        e4_memcpy(g->buf, r->vbase + e->e_value_offs, e->e_value_size);
        g->result = 0;
    }
    return 1; /* found: stop */
}

int e4_xattr_get_int(struct e4_inode *in, int index, const char *name, unsigned len, void *buf, size_t size,
                     size_t *vlen) {
    size_t dummy;
    struct get_ctx g = {index, name, len, buf, size, vlen ? vlen : &dummy, E4_ERR_NODATA};
    int err = walk(in, get_one, &g);
    if (err < 0)
        return err;
    return g.result;
}

int e4_xattr_get(struct e4_inode *in, int index, const char *name, unsigned len, void *buf, size_t size,
                 size_t *vlen) {
    return e4_xattr_get_int(in, index, name, len, buf, size, vlen);
}

/* ------------------------------------------------------------------------
 * Inline data: the first 60 bytes in i_block, the rest in the system.data xattr
 * ------------------------------------------------------------------------ */

static int find_inline(struct e4_inode *in, const uint8_t **val, uint32_t *vsize) {
    struct xregion r;
    *val = NULL;
    *vsize = 0;
    if (!ibody(in, &r))
        return 0;
    int err = check_region(in, &r);
    if (err)
        return err;
    for (const uint8_t *p = r.first; e4_le32(p) != 0;) {
        const struct e4_xattr_entry *e = (const void *)p;
        if (e->e_name_index == E4_XATTR_INDEX_SYSTEM && e->e_name_len == 4 && !e4_memcmp(e->e_name, "data", 4)) {
            if (e->e_value_inum)
                return e4_corrupt(in->fs, "inline data in an EA inode", in->ino);
            *val = r.vbase + e->e_value_offs;
            *vsize = e->e_value_size;
            return 0;
        }
        p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
    }
    return 0;
}

int e4_inline_size(struct e4_inode *in, uint32_t *size) {
    const uint8_t *v;
    uint32_t vs;
    int err = find_inline(in, &v, &vs);
    if (err)
        return err;
    *size = E4_MIN_INLINE_DATA_SIZE + vs;
    return 0;
}

int e4_inline_read(struct e4_inode *in, uint32_t off, void *buf, uint32_t len) {
    const uint8_t *v;
    uint32_t vs;
    int err = find_inline(in, &v, &vs);
    if (err)
        return err;
    if ((uint64_t)off + len > E4_MIN_INLINE_DATA_SIZE + (uint64_t)vs)
        return e4_corrupt(in->fs, "inline data beyond its area", in->ino);
    uint8_t *out = buf;
    if (off < E4_MIN_INLINE_DATA_SIZE) {
        uint32_t n = e4_min(len, E4_MIN_INLINE_DATA_SIZE - off);
        e4_memcpy(out, (const uint8_t *)e4_raw(in)->i_block + off, n);
        out += n;
        len -= n;
        off += n;
    }
    if (len)
        e4_memcpy(out, v + (off - E4_MIN_INLINE_DATA_SIZE), len);
    return 0;
}
