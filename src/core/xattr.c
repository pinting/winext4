/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Extended attributes, in the format of Linux fs/ext4/xattr.c by Andreas Gruenbacher. They can
 * be in the inode after i_extra_isize, in a separate block that may be shared by several inodes,
 * and large values can be in inodes of their own (ea_inode). This part is for reading them. */

#include "e4_int.h"

struct xregion {
    const uint8_t *first;   /* first entry */
    const uint8_t *end;     /* end of the region */
    const uint8_t *vbase;   /* value offsets are relative to this */
    const uint8_t *vmin;    /* the lowest possible value offset, i.e. the end of the entries */
};

/* Checks the entries of a region, and sets vmin to the end of the terminator. */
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
        if (e->e_value_size > E4_XATTR_SIZE_MAX)
            return e4_corrupt(in->fs, "xattr value size", in->ino);
        if (e->e_value_inum) {
            if (!(in->fs->incompat & E4_INCOMPAT_EA_INODE) || e->e_value_inum > in->fs->inodes_count ||
                e->e_value_inum < in->fs->first_ino)
                return e4_corrupt(in->fs, "xattr value inode", in->ino);
        } else if (e->e_value_size) {
            const uint8_t *v = r->vbase + e->e_value_offs;
            if (v < r->vmin || v > r->end || e->e_value_size > (size_t)(r->end - v))
                return e4_corrupt(in->fs, "xattr value", in->ino);
        }
    }
    return 0;
}

/* Returns the region inside the inode, or false if it doesn't have one. */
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

/* Reads and checks the xattr block. On success the caller holds a reference to *bp. */
static int xblock(struct e4_inode *in, struct e4_buf **bp, struct xregion *r) {
    struct e4_fs *fs = in->fs;
    struct e4_buf *b;
    int err = e4_bread(fs, in->file_acl, &b);
    if (err)
        return err;
    const struct e4_xattr_header *h = (const void *)b->data;
    if (!(e4_buf_flags(b) & E4_BUF_VERIFIED)) {
        /* release_block might be changing the count and checksum for another inode */
        e4_os_mutex_lock(fs->xattr_lock);
        if (h->h_magic != E4_XATTR_MAGIC || h->h_blocks != 1)
            err = e4_corrupt(fs, "xattr block header", in->file_acl);
        else if (fs->csum && h->h_checksum != e4_csum_xattr_block(fs, in->file_acl, b->data))
            err = e4_corrupt(fs, "xattr block checksum", in->file_acl);
        e4_os_mutex_unlock(fs->xattr_lock);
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

/* Returns true if the inode definitely has no xattrs, i.e. it has no xattr block and no entries
 * in the inode itself. This doesn't need a lock. We might or might not see a change made at the
 * same time, but that's true of any query. Directory listings use this to avoid taking the lock. */
bool e4_xattr_none(struct e4_inode *in) {
    struct xregion r;
    return !in->file_acl && (!ibody(in, &r) || r.first + 4 > r.end || e4_le32(r.first) == 0);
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

/* Reads the value stored in an EA inode. */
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
    return 1; /* found it, so stop */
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
 * Inline data: the first 60 bytes are in i_block, and the rest is in the system.data xattr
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

/* ------------------------------------------------------------------------
 * Writing
 *
 * To change an inode's xattrs, we read them into a list, modify the list and lay them out again.
 * As many as possible go into the inode, always including system.data. The rest goes into an
 * xattr block, sorted the same way as on Linux, and values too large for that go into EA inodes.
 * We never change a block shared with other inodes (h_refcount > 1), but give the inode a new
 * one instead. The hashes are those of ext4_xattr_hash_entry and ext4_xattr_rehash in Linux.
 * ------------------------------------------------------------------------ */

struct xa {
    uint8_t index, nlen;
    char name[255];
    uint32_t vsize;
    uint8_t *value;     /* NULL if it's in an EA inode */
    uint32_t inum;
    uint32_t hash;      /* e_hash as read from disk, which entries with EA inodes keep */
    bool from_block;
    bool fresh;         /* this write took a reference to inum, which has to be dropped if it fails */
};

struct xlist {
    struct xa *a;
    unsigned n, cap;
};

static void xlist_free(struct xlist *l) {
    for (unsigned i = 0; i < l->n; i++)
        e4_os_free(l->a[i].value);
    e4_os_free(l->a);
    l->a = NULL;
    l->n = l->cap = 0;
}

static struct xa *xlist_add(struct xlist *l) {
    if (l->n == l->cap) {
        unsigned nc = l->cap ? l->cap * 2 : 8;
        struct xa *na = e4_os_zalloc(nc * sizeof(*na));
        if (!na)
            return NULL;
        if (l->n)
            e4_memcpy(na, l->a, l->n * sizeof(*na));
        e4_os_free(l->a);
        l->a = na;
        l->cap = nc;
    }
    struct xa *x = &l->a[l->n++];
    e4_memset(x, 0, sizeof(*x));
    return x;
}

static int collect_one(void *ctx, struct e4_inode *in, const struct xregion *r, const struct e4_xattr_entry *e) {
    (void)in;
    struct xlist *l = ctx;
    struct xa *x = xlist_add(l);
    if (!x)
        return E4_ERR_NOMEM;
    x->index = e->e_name_index;
    x->nlen = e->e_name_len;
    e4_memcpy(x->name, e->e_name, e->e_name_len);
    x->vsize = e->e_value_size;
    x->inum = e->e_value_inum;
    x->hash = e->e_hash;
    x->from_block = r->first != r->vbase;
    if (!x->inum) {
        x->value = e4_os_alloc(x->vsize ? x->vsize : 1);
        if (!x->value)
            return E4_ERR_NOMEM;
        e4_memcpy(x->value, r->vbase + e->e_value_offs, x->vsize);
    }
    return 0;
}

static uint32_t hash_entry(const char *name, unsigned nlen, const uint8_t *value, uint32_t vsize) {
    uint32_t h = 0;
    for (unsigned i = 0; i < nlen; i++)
        h = (h << 5) ^ (h >> 27) ^ (uint8_t)name[i];
    for (uint32_t i = 0; i < vsize; i += 4) {
        uint8_t w[4] = {0, 0, 0, 0};
        e4_memcpy(w, value + i, e4_min(4u, vsize - i));
        h = (h << 16) ^ (h >> 16) ^ e4_le32(w);
    }
    return h;
}

static uint32_t hash_ea_entry(const char *name, unsigned nlen, uint32_t ea_hash) {
    uint8_t w[4];
    e4_memcpy(w, &ea_hash, 4);
    return hash_entry(name, nlen, w, 4);
}

static bool xa_is_data(const struct xa *x) {
    return x->index == E4_XATTR_INDEX_SYSTEM && x->nlen == 4 && !e4_memcmp(x->name, "data", 4);
}

static uint32_t entry_bytes(const struct xa *x) {
    return E4_XATTR_ENTRY_SIZE(x->nlen) + (x->inum ? 0 : E4_XATTR_PAD(x->vsize));
}

/* Compares in the order that Linux uses for entries in a block: index, name length, name. */
static int xa_cmp(const struct xa *a, const struct xa *b) {
    if (a->index != b->index)
        return a->index - b->index;
    if (a->nlen != b->nlen)
        return a->nlen - b->nlen;
    return e4_memcmp(a->name, b->name, a->nlen);
}

/* Writes entries to a region. Entries start at first, and values are added from end downwards,
 * with offsets relative to vbase. Returns the number of bytes left, or -1 if they don't fit. */
static void lay_out(struct e4_fs *fs, uint8_t *first, uint8_t *end, uint8_t *vbase, struct xa **v, unsigned n,
                    bool block) {
    (void)fs;
    uint8_t *p = first, *vend = end;
    for (unsigned i = 0; i < n; i++) {
        struct xa *x = v[i];
        struct e4_xattr_entry *e = (void *)p;
        e->e_name_len = x->nlen;
        e->e_name_index = x->index;
        e->e_value_inum = x->inum;
        e->e_value_size = x->vsize;
        e4_memcpy(e->e_name, x->name, x->nlen);
        if (x->inum) {
            e->e_value_offs = 0;
            e->e_hash = x->hash;
        } else {
            uint32_t pad = E4_XATTR_PAD(x->vsize);
            if (x->vsize) {
                vend -= pad;
                e4_memset(vend, 0, pad);
                e4_memcpy(vend, x->value, x->vsize);
                e->e_value_offs = (uint16_t)(vend - vbase);
            } else
                e->e_value_offs = 0;
            e->e_hash = block ? hash_entry(x->name, x->nlen, x->value, x->vsize) : 0;
        }
        p += E4_XATTR_ENTRY_SIZE(x->nlen);
    }
    e4_memset(p, 0, 4); /* terminator */
}

static uint32_t ea_ref_get(struct e4_inode *ea) {
    struct e4_inode_raw *r = e4_raw(ea);
    return r->i_version_lo; /* The high half (i_ctime) is 0 for less than 2^32 references. */
}

static void ea_ref_set(struct e4_inode *ea, uint64_t ref) {
    struct e4_inode_raw *r = e4_raw(ea);
    r->i_ctime = (uint32_t)(ref >> 32);
    r->i_version_lo = (uint32_t)ref;
}

/* Drops a reference to an EA inode, and frees it if this was the last one. Called with an open
 * handle and xattr_lock held. */
static int ea_inode_put(struct e4_tx *h, struct e4_inode *parent, uint32_t ino) {
    struct e4_inode *ea;
    int err = e4_iget(parent->fs, ino, &ea);
    if (err)
        return err == E4_ERR_NOENT ? 0 : err;
    if (!(ea->flags & E4_EA_INODE_FL)) {
        e4_iput(ea);
        return e4_corrupt(parent->fs, "xattr value inode", ino);
    }
    uint64_t ref = ((uint64_t)e4_raw(ea)->i_ctime << 32) | ea_ref_get(ea);
    if (ref > 1) {
        ea_ref_set(ea, ref - 1);
        err = e4_inode_write(h, ea);
        e4_iput(ea);
        return err;
    }
    /* This was the last reference, so free its blocks and number now. Values are small, so one
     * handle is enough. */
    uint32_t budget = 1u << 20;
    if (ea->flags & E4_EXTENTS_FL)
        err = e4_ext_remove(h, ea, 0, UINT32_MAX, &budget);
    else
        err = e4_ind_remove(h, ea, 0, UINT32_MAX, &budget);
    if (err > 0)
        err = 0;
    if (!err) {
        e4_raw(ea)->i_links_count = 0;
        int64_t s;
        uint32_t ns;
        e4_os_now(&s, &ns);
        e4_raw(ea)->i_dtime = (uint32_t)s;
        ea->size = 0;
        ea->dying = true; /* stops iput from freeing it again */
        err = e4_inode_write(h, ea);
    }
    if (!err) {
        e4_quota_charge(ea, 0, -1);
        err = e4_free_inode_nr(h, ino, false);
    }
    e4_iput(ea);
    return err;
}

static int ea_inode_put_locked(struct e4_tx *h, struct e4_inode *parent, uint32_t ino) {
    e4_os_mutex_lock(parent->fs->xattr_lock);
    int err = ea_inode_put(h, parent, ino);
    e4_os_mutex_unlock(parent->fs->xattr_lock);
    return err;
}

static int ea_inode_get(struct e4_tx *h, struct e4_inode *parent, uint32_t ino) {
    struct e4_fs *fs = parent->fs;
    struct e4_inode *ea;
    int err = e4_iget(fs, ino, &ea);
    if (err)
        return err;
    e4_os_mutex_lock(fs->xattr_lock);
    uint64_t ref = ((uint64_t)e4_raw(ea)->i_ctime << 32) | ea_ref_get(ea);
    ea_ref_set(ea, ref + 1);
    err = e4_inode_write(h, ea);
    e4_os_mutex_unlock(fs->xattr_lock);
    e4_iput(ea);
    return err;
}

/* Creates an EA inode containing value, like ext4_xattr_inode_create in Linux. */
static int ea_inode_new(struct e4_tx *h, struct e4_inode *parent, const uint8_t *value, uint32_t vsize, uint32_t *ino,
                        uint32_t *hash) {
    struct e4_fs *fs = parent->fs;
    struct e4_inode *ea;
    int err = e4_inode_new(h, NULL, E4_S_IFREG | 0600, e4_inode_uid(parent), e4_inode_gid(parent), NULL, &ea);
    if (err)
        return err;
    ea->flags = (ea->flags & E4_EXTENTS_FL) | E4_EA_INODE_FL;
    e4_raw(ea)->i_links_count = 1;
    uint32_t bs = fs->block_size;
    uint8_t *blk = e4_os_alloc(bs);
    if (!blk)
        err = E4_ERR_NOMEM;
    for (uint32_t off = 0; !err && off < vsize;) {
        struct e4_map m;
        err = e4_map_alloc(h, ea, off >> fs->block_bits, (vsize - off + bs - 1) >> fs->block_bits, false, &m);
        for (uint32_t i = 0; !err && i < m.len && off < vsize; i++) {
            uint32_t n = e4_min(bs, vsize - off);
            e4_memset(blk, 0, bs);
            e4_memcpy(blk, value + off, n);
            err = e4_dev_write(fs, m.pblk + i, 1, blk, 0);
            off += n;
        }
    }
    e4_os_free(blk);
    if (!err) {
        ea->size = vsize;
        *hash = e4_crc32c(fs->csum_seed, value, vsize);
        e4_raw(ea)->i_atime = *hash;
        ea_ref_set(ea, 1);
        err = e4_inode_write(h, ea);
    }
    if (err) {
        e4_inode_discard(h, ea);
        return err;
    }
    *ino = ea->ino;
    e4_iput(ea);
    return 0;
}

/* Drops the inode's reference to its xattr block, which frees the block if nobody else is using
 * it. */
static int release_block_locked(struct e4_tx *h, struct e4_inode *in, uint64_t blk) {
    struct e4_fs *fs = in->fs;
    struct e4_buf *b;
    int err = e4_bread(fs, blk, &b);
    if (err)
        return err;
    struct e4_xattr_header *xh = (void *)b->data;
    if (xh->h_magic != E4_XATTR_MAGIC) {
        e4_brelse(b);
        return e4_corrupt(fs, "xattr block header", blk);
    }
    if (xh->h_refcount > 1) {
        xh->h_refcount--;
        if (fs->csum)
            xh->h_checksum = e4_csum_xattr_block(fs, blk, b->data);
        err = e4_tx_dirty(h, b);
        e4_brelse(b);
        /* the block no longer counts towards this inode's size */
        uint64_t sect = (uint64_t)fs->block_size << fs->cluster_bits >> 9;
        uint64_t cur = e4_inode_iblocks(in);
        e4_inode_set_iblocks(in, cur > sect ? cur - sect : 0);
        e4_quota_charge(in, -(int64_t)(sect << 9), 0);
        return err;
    }
    /* Drop the references to EA inodes that only this block had. */
    struct xregion r = {b->data + sizeof(*xh), b->data + fs->block_size, b->data, NULL};
    err = check_region(in, &r);
    for (const uint8_t *p = r.first; !err && e4_le32(p) != 0;) {
        const struct e4_xattr_entry *e = (const void *)p;
        if (e->e_value_inum)
            err = ea_inode_put(h, in, e->e_value_inum);
        p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
    }
    e4_brelse(b);
    if (!err)
        err = e4_free_blocks(h, in, blk, 1);
    return err;
}

static int release_block(struct e4_tx *h, struct e4_inode *in, uint64_t blk) {
    e4_os_mutex_lock(in->fs->xattr_lock);
    int err = release_block_locked(h, in, blk);
    e4_os_mutex_unlock(in->fs->xattr_lock);
    return err;
}

static int64_t ea_charge(struct e4_fs *fs, const struct xlist *l, int64_t *refs);

/* iv and bv need room for l->n + 1 pointers each. */
static int write_list(struct e4_tx *h, struct e4_inode *in, struct xlist *l, uint64_t old_block, bool old_shared,
                      struct xa **iv, struct xa **bv, int64_t old_charge, int64_t old_refs) {
    struct e4_fs *fs = in->fs;
    uint32_t istart = E4_GOOD_OLD_INODE_SIZE + in->extra_isize;
    bool has_ibody = fs->inode_size > E4_GOOD_OLD_INODE_SIZE && istart + 8 <= fs->inode_size;
    uint32_t iroom = has_ibody ? fs->inode_size - istart - 4 - 4 : 0; /* minus the magic number and terminator */
    uint32_t broom = fs->block_size - sizeof(struct e4_xattr_header) - 4;
    struct e4_buf *b = NULL;
    uint64_t blk = 0;
    unsigned ni = 0, nb = 0;
    int err = 0;

    /* system.data goes into the inode first */
    uint32_t iused = 0, bused = 0;
    for (int pass = 0; pass < 2; pass++)
        for (unsigned i = 0; i < l->n; i++) {
            struct xa *x = &l->a[i];
            if (xa_is_data(x) != (pass == 0))
                continue;
            uint32_t need = entry_bytes(x);
            /* A value in an EA inode counts towards i_blocks. If a symlink has one but no xattr
             * block, e2fsck thinks that i_block contains block numbers instead of the target, and
             * clears it. So leave these in the block. */
            bool stays_out = x->inum && e4_is_lnk(in);
            if (iused + need <= iroom && !stays_out) {
                iv[ni++] = x;
                iused += need;
            } else if (pass == 0) {
                err = E4_ERR_NOSPC;
                goto out;
            } else
                bv[nb++] = x;
        }
    for (unsigned i = 0; i < nb; i++)
        bused += entry_bytes(bv[i]);
    /* If it doesn't fit in the block, move the largest values to EA inodes. */
    while (bused > broom) {
        struct xa *big = NULL;
        for (unsigned i = 0; i < nb; i++)
            if (!bv[i]->inum && (!big || bv[i]->vsize > big->vsize))
                big = bv[i];
        if (!big || !(fs->incompat & E4_INCOMPAT_EA_INODE) || big->vsize <= 64) {
            err = E4_ERR_NOSPC;
            goto out;
        }
        {
            uint64_t csize = (uint64_t)fs->block_size << fs->cluster_bits;
            int64_t cur_refs, cur_sect = ea_charge(fs, l, &cur_refs);
            int64_t add_sect = (int64_t)(((big->vsize + csize - 1) / csize) * (csize >> 9));
            int64_t d_sect = (cur_sect + add_sect) - old_charge;
            int64_t d_refs = (cur_refs + 1) - old_refs;
            if (!e4_ro_compat(fs, E4_RO_COMPAT_HUGE_FILE) && d_sect > 0 &&
                e4_inode_iblocks(in) + (uint64_t)d_sect > 0xFFFFFFFFull) {
                err = E4_ERR_FBIG;
                goto out;
            }
            if (d_sect > 0 || d_refs > 0) {
                err = e4_quota_check(in, d_sect > 0 ? d_sect * 512 : 0, d_refs > 0 ? d_refs : 0);
                if (err)
                    goto out;
            }
        }
        uint32_t ino, hash;
        err = ea_inode_new(h, in, big->value, big->vsize, &ino, &hash);
        if (err)
            goto out;
        bused -= E4_XATTR_PAD(big->vsize);
        big->inum = ino;
        big->fresh = true;
        big->hash = hash_ea_entry(big->name, big->nlen, hash);
        e4_os_free(big->value);
        big->value = NULL;
    }
    /* sort the entries in the block */
    for (unsigned i = 1; i < nb; i++) {
        struct xa *t = bv[i];
        unsigned j = i;
        while (j > 0 && xa_cmp(bv[j - 1], t) > 0) {
            bv[j] = bv[j - 1];
            j--;
        }
        bv[j] = t;
    }

    /* Check the block before changing anything, so that a list we can't write is refused as a
     * whole. */
    if (nb) {
        if (old_block && !old_shared) {
            blk = old_block;
            err = e4_bread(fs, blk, &b);
        } else {
            uint32_t got;
            uint64_t goal = old_block ? old_block : e4_data_goal(in);
            goal &= ~(uint64_t)((1u << fs->cluster_bits) - 1);
            err = e4_new_blocks(h, in, goal, 1, false, &blk, &got);
            if (!err) {
                err = e4_bnew(fs, blk, &b);
                if (err)
                    e4_free_blocks(h, in, blk, 1);
            }
        }
        if (err) {
            b = NULL;
            goto out;
        }
    }

    /* write the region in the inode */
    if (has_ibody) {
        uint8_t *start = in->raw + istart;
        e4_memset(start, 0, fs->inode_size - istart);
        if (ni) {
            uint32_t magic = E4_XATTR_MAGIC;
            e4_memcpy(start, &magic, 4);
            lay_out(fs, start + 4, in->raw + fs->inode_size, start + 4, iv, ni, false);
        }
    }
    /* write the block */
    if (nb) {
        e4_memset(b->data, 0, fs->block_size);
        struct e4_xattr_header *xh = (void *)b->data;
        xh->h_magic = E4_XATTR_MAGIC;
        xh->h_refcount = 1;
        xh->h_blocks = 1;
        lay_out(fs, b->data + sizeof(*xh), b->data + fs->block_size, b->data, bv, nb, true);
        uint32_t hash = 0;
        for (const uint8_t *p = b->data + sizeof(*xh); e4_le32(p) != 0;) {
            const struct e4_xattr_entry *e = (const void *)p;
            if (!e->e_hash) {
                hash = 0;
                break;
            }
            hash = (hash << 16) ^ (hash >> 16) ^ e->e_hash;
            p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
        }
        xh->h_hash = hash;
        if (fs->csum)
            xh->h_checksum = e4_csum_xattr_block(fs, blk, b->data);
        __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        err = e4_tx_dirty(h, b);
        e4_brelse(b);
        if (err)
            goto out;
    }
    for (unsigned i = 0; i < l->n; i++)
        l->a[i].fresh = false; /* from here on it's in use */
    if (old_block && (old_shared || !nb))
        err = old_shared ? release_block(h, in, old_block) : e4_free_blocks(h, in, old_block, 1);
    if (!err) {
        in->file_acl = blk;
        if (nb && !(fs->compat & E4_COMPAT_EXT_ATTR)) {
            e4_os_lock_excl(fs->sb_lock);
            fs->sb.s_feature_compat |= E4_COMPAT_EXT_ATTR;
            fs->compat |= E4_COMPAT_EXT_ATTR;
            __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
            e4_os_unlock(fs->sb_lock);
        }
        err = e4_inode_write(h, in);
    }
out:
    for (unsigned i = 0; err && i < l->n; i++)
        if (l->a[i].fresh)
            ea_inode_put_locked(h, in, l->a[i].inum);
    return err;
}

/* Returns what an inode is charged for values in EA inodes, in 512-byte sectors. As in Linux
 * (ext4_xattr_inode_alloc_quota) and e2fsck, the size of each value in clusters also counts
 * towards the parent's i_blocks. */
static int64_t ea_charge(struct e4_fs *fs, const struct xlist *l, int64_t *refs) {
    int64_t sect = 0;
    uint64_t csize = (uint64_t)fs->block_size << fs->cluster_bits;
    *refs = 0;
    for (unsigned i = 0; i < l->n; i++)
        if (l->a[i].inum) {
            sect += (int64_t)(((l->a[i].vsize + csize - 1) / csize) * (csize >> 9));
            ++*refs;
        }
    return sect;
}

int64_t e4_xattr_ea_inode_refs(struct e4_inode *in) {
    if (!(in->fs->incompat & E4_INCOMPAT_EA_INODE))
        return 0;
    struct xlist l = {0};
    int64_t refs = 0;
    if (walk(in, collect_one, &l) >= 0)
        ea_charge(in->fs, &l, &refs);
    xlist_free(&l);
    return refs;
}

/* A change to an inode's xattrs. e4_xattr_change_new works it out and allocates all the memory
 * it needs, before a transaction changes anything. e4_xattr_change_apply then applies it,
 * provided that the inode's xattrs haven't changed since. e4_xattr_change_free frees it. */
struct e4_xattr_change {
    struct xlist l;
    struct xa **iv, **bv; /* for write_list */
    int64_t old_charge, old_refs;
    uint32_t drop_inum;   /* the EA inode containing the old value */
    bool drop_from_block;
};

void e4_xattr_change_free(struct e4_xattr_change *c) {
    if (!c)
        return;
    xlist_free(&c->l);
    e4_os_free(c->iv);
    e4_os_free(c->bv);
    e4_os_free(c);
}

/* Reads the current xattrs, as the basis for a change. */
static int change_begin(struct e4_inode *in, struct e4_xattr_change **out) {
    struct e4_xattr_change *c = e4_os_zalloc(sizeof(*c));
    int err;

    *out = c;
    if (!c)
        return E4_ERR_NOMEM;
    err = walk(in, collect_one, &c->l);
    if (err < 0)
        return err;
    c->old_charge = ea_charge(in->fs, &c->l, &c->old_refs);
    return 0;
}

/* Allocates the memory for laying out the changed list. */
static int change_ready(struct e4_xattr_change *c) {
    c->iv = e4_os_alloc((c->l.n + 1) * sizeof(*c->iv));
    c->bv = e4_os_alloc((c->l.n + 1) * sizeof(*c->bv));
    return c->iv && c->bv ? 0 : E4_ERR_NOMEM;
}

static int xlist_find(const struct xlist *l, int index, const char *name, unsigned len) {
    for (unsigned i = 0; i < l->n; i++)
        if (l->a[i].index == index && l->a[i].nlen == len && !e4_memcmp(l->a[i].name, name, len))
            return (int)i;
    return -1;
}

static void xlist_drop(struct xlist *l, int at) {
    e4_os_free(l->a[at].value);
    l->a[at] = l->a[l->n - 1];
    l->n--;
}

/* Gives the entry a value of its own. If it was using an EA inode, its reference gets dropped
 * when the change is applied. */
static int give_value(struct e4_xattr_change *c, struct xa *x, const void *value, size_t vlen) {
    uint8_t *copy = e4_os_alloc(vlen ? vlen : 1);

    if (!copy)
        return E4_ERR_NOMEM;
    e4_memcpy(copy, value, vlen);
    c->drop_inum = x->inum;
    c->drop_from_block = x->from_block;
    e4_os_free(x->value);
    x->value = copy;
    x->vsize = (uint32_t)vlen;
    x->inum = 0;
    x->hash = 0;
    x->from_block = false;
    return 0;
}

static int change_value(struct e4_xattr_change *c, int index, const char *name, unsigned len, const void *value,
                        size_t vlen, unsigned flags) {
    int at = xlist_find(&c->l, index, name, len);
    struct xa *x;

    if (at >= 0 && (flags & E4_XATTR_CREATE))
        return E4_ERR_EXIST;
    if (at < 0 && (!value || (flags & E4_XATTR_REPLACE)))
        return E4_ERR_NODATA;
    if (!value) {
        c->drop_inum = c->l.a[at].inum;
        c->drop_from_block = c->l.a[at].from_block;
        xlist_drop(&c->l, at);
        return 0;
    }
    if (at >= 0)
        x = &c->l.a[at];
    else {
        x = xlist_add(&c->l);
        if (!x)
            return E4_ERR_NOMEM;
        x->index = (uint8_t)index;
        x->nlen = (uint8_t)len;
        e4_memcpy(x->name, name, len);
    }
    return give_value(c, x, value, vlen);
}

int e4_xattr_change_new(struct e4_inode *in, int index, const char *name, unsigned len, const void *value,
                        size_t vlen, unsigned flags, struct e4_xattr_change **out) {
    struct e4_xattr_change *c;
    int err;

    *out = NULL;
    if (len == 0 || len > 255 || (value && vlen > 65536))
        return E4_ERR_RANGE;
    err = change_begin(in, &c);
    if (!err)
        err = change_value(c, index, name, len, value, vlen, flags);
    if (!err)
        err = change_ready(c);
    if (err)
        e4_xattr_change_free(c);
    else
        *out = c;
    return err;
}

/* Renames an attribute to to. This replaces an attribute with that name if it has no value. */
static int change_name(struct e4_inode *in, int index, const char *name, unsigned len, const char *to, unsigned to_len,
                       struct e4_xattr_change **out) {
    struct e4_xattr_change *c;
    struct xa *x;
    int at, err;

    *out = NULL;
    if (to_len == 0 || to_len > 255)
        return E4_ERR_RANGE;
    err = change_begin(in, &c);
    if (err)
        goto fail;
    at = xlist_find(&c->l, index, to, to_len);
    if (at >= 0) {
        err = E4_ERR_EXIST;
        if (c->l.a[at].inum || c->l.a[at].vsize > 1)
            goto fail;
        xlist_drop(&c->l, at);
    }
    at = xlist_find(&c->l, index, name, len);
    err = E4_ERR_NODATA;
    if (at < 0)
        goto fail;
    x = &c->l.a[at];
    if (x->inum) {
        /* The hash of an entry includes its name, and we can only calculate it if we have the
         * value. */
        uint8_t *value = e4_os_alloc(x->vsize ? x->vsize : 1);

        err = value ? ea_inode_read(in, x->inum, x->vsize, value) : E4_ERR_NOMEM;
        if (!err)
            err = give_value(c, x, value, x->vsize);
        e4_os_free(value);
        if (err)
            goto fail;
    }
    x->nlen = (uint8_t)to_len;
    e4_memcpy(x->name, to, to_len);
    x->hash = 0;
    err = change_ready(c);
    if (err)
        goto fail;
    *out = c;
    return 0;
fail:
    e4_xattr_change_free(c);
    return err;
}

int e4_xattr_change_apply(struct e4_tx *h, struct e4_inode *in, struct e4_xattr_change *c) {
    struct e4_fs *fs = in->fs;
    struct xlist *l = &c->l;
    int err = 0;

    uint64_t old_block = in->file_acl;
    bool shared = false;
    if (old_block) {
        struct e4_buf *b;
        err = e4_bread(fs, old_block, &b);
        if (err)
            return err;
        shared = ((struct e4_xattr_header *)b->data)->h_refcount > 1;
        e4_brelse(b);
    }
    bool drop_ours = !(shared && c->drop_from_block);
    /* Entries copied out of a shared block need their own references to their EA inodes. */
    for (unsigned i = 0; shared && i < l->n && !err; i++)
        if (l->a[i].inum && l->a[i].from_block) {
            err = ea_inode_get(h, in, l->a[i].inum);
            l->a[i].fresh = !err; /* dropped again if the block can't be written */
        }
    bool got_all = !err;
    if (!err)
        err = write_list(h, in, l, old_block, shared, c->iv, c->bv, c->old_charge, c->old_refs);
    for (unsigned i = 0; !got_all && i < l->n; i++)
        if (l->a[i].fresh)
            ea_inode_put_locked(h, in, l->a[i].inum);
    /* Drop the reference to the old value's EA inode, if this inode's copy had one. If the block
     * was shared it keeps its own reference. */
    if (!err && c->drop_inum && drop_ours)
        err = ea_inode_put_locked(h, in, c->drop_inum);
    int64_t new_refs, diff = ea_charge(fs, l, &new_refs) - c->old_charge;
    if (!err && (diff || new_refs != c->old_refs)) {
        int64_t cur = (int64_t)e4_inode_iblocks(in);
        e4_inode_set_iblocks(in, (uint64_t)(cur + diff < 0 ? 0 : cur + diff));
        e4_quota_charge(in, diff * 512, new_refs - c->old_refs);
        err = e4_inode_write(h, in);
    }
    return err;
}

/* Applies a change in its own transaction. */
static int commit_change(struct e4_inode *in, struct e4_xattr_change *c) {
    struct e4_tx h;
    int err = e4_tx_begin(in->fs, 16, &h);

    if (!err) {
        err = e4_xattr_change_apply(&h, in, c);
        if (!err) {
            e4_inode_touch(in, E4_T_CTIME);
            err = e4_inode_write(&h, in);
        }
        err = e4_tx_end_err(&h, err);
    }
    e4_xattr_change_free(c);
    return err;
}

static int may_change(struct e4_inode *in, int index, const char *name, unsigned len) {
    int err = e4_writable(in->fs);

    if (err)
        return err;
    if (in->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    if (index == E4_XATTR_INDEX_SYSTEM && len == 4 && !e4_memcmp(name, "data", 4))
        return E4_ERR_PERM; /* inline data is only for the core to change */
    return index == E4_XATTR_INDEX_ENCRYPTION ? E4_ERR_PERM : 0;
}

int e4_xattr_set(struct e4_inode *in, int index, const char *name, unsigned len, const void *value, size_t vlen,
                 unsigned flags) {
    bool nospc_retried = false;
    int err = may_change(in, index, name, len);

    if (err)
        return err;
    do {
        struct e4_xattr_change *c;

        err = e4_xattr_change_new(in, index, name, len, value, vlen, flags, &c);
        if (err)
            return err;
        err = commit_change(in, c);
    } while (e4_retry_nospc(in->fs, err, &nospc_retried));
    e4_windows_load(in);
    return err;
}

int e4_xattr_rename(struct e4_inode *in, int index, const char *name, unsigned len, const char *to, unsigned to_len) {
    bool nospc_retried = false;
    int err = may_change(in, index, name, len);

    if (!err)
        err = may_change(in, index, to, to_len);
    if (err)
        return err;
    if (len == to_len && !e4_memcmp(name, to, len))
        return 0;
    do {
        struct e4_xattr_change *c;

        err = change_name(in, index, name, len, to, to_len, &c);
        if (err)
            return err;
        err = commit_change(in, c);
    } while (e4_retry_nospc(in->fs, err, &nospc_retried));
    e4_windows_load(in);
    return err;
}

/* ------------------------------------------------------------------------
 * Windows' attributes
 * ------------------------------------------------------------------------ */

static const char dos_name[] = "DOSATTRIB";
#define DOS_NAME_LEN (sizeof(dos_name) - 1)

/* Parses "0x" followed by up to eight hexadecimal digits, optionally with a terminating null.
 * Returns 0 for anything else, as newer versions of Samba use a binary format. */
static uint32_t parse_dos(const uint8_t *text, uint32_t len) {
    uint32_t value = 0;

    if (len && !text[len - 1])
        len--;
    if (len < 3 || len > 10 || text[0] != '0' || (text[1] | 0x20) != 'x')
        return 0;
    for (uint32_t i = 2; i < len; i++) {
        uint8_t c = text[i], lower = c | 0x20;

        if (c >= '0' && c <= '9')
            value = value << 4 | (uint32_t)(c - '0');
        else if (lower >= 'a' && lower <= 'f')
            value = value << 4 | (uint32_t)(lower - 'a' + 10);
        else
            return 0;
    }
    return value | E4_DOS_KEPT;
}

struct windows_values {
    uint32_t dos, reparse;
    bool elsewhere;             /* the reparse point is in a separate inode */
    bool acl;
};

static int dos_index(const struct e4_inode *in) {
    return e4_is_reg(in) || e4_is_dir(in) ? E4_XATTR_INDEX_USER : E4_XATTR_INDEX_TRUSTED;
}

static bool is_called(const struct e4_xattr_entry *e, int index, const char *name, unsigned len) {
    return e->e_name_index == index && e->e_name_len == len && !e4_memcmp(e->e_name, name, len);
}

static int find_windows(void *ctx, struct e4_inode *in, const struct xregion *r, const struct e4_xattr_entry *e) {
    struct windows_values *v = ctx;
    const uint8_t *value = r->vbase + e->e_value_offs;

    if (is_called(e, dos_index(in), dos_name, DOS_NAME_LEN)) {
        if (!e->e_value_inum)   /* nobody would use a separate inode for ten bytes */
            v->dos = parse_dos(value, e->e_value_size);
    } else if (is_called(e, E4_XATTR_INDEX_USER, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1) && e->e_value_size >= 8) {
        if (e->e_value_inum)
            v->elsewhere = true;
        else
            v->reparse = e4_le32(value);
    } else if (is_called(e, E4_XATTR_INDEX_SECURITY, E4_XATTR_ACL, sizeof(E4_XATTR_ACL) - 1)) {
        static const uint8_t header[] = E4_ACL_HEADER;

        v->acl = e->e_value_inum || (e->e_value_size > sizeof(header) && !e4_memcmp(value, header, sizeof(header)));
    }
    return 0;
}

void e4_windows_load(struct e4_inode *in) {
    struct windows_values v = {0};

    /* If the xattrs can't be read, treat this as having none. The error is returned to anybody
     * who asks for them. */
    if (!e4_xattr_none(in))
        walk(in, find_windows, &v);
    if (v.elsewhere) {
        uint8_t *value = e4_os_alloc(E4_REPARSE_MAX);
        size_t size;

        if (value && !e4_xattr_get(in, E4_XATTR_INDEX_USER, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1, value,
                                   E4_REPARSE_MAX, &size))
            v.reparse = e4_le32(value);
        e4_os_free(value);
    }
    in->dos = v.dos;
    in->acl = v.acl;
    in->reparse = e4_is_reg(in) || e4_is_dir(in) ? v.reparse : 0;
}

int e4_dos_set(struct e4_inode *in, uint32_t dos) {
    static const char digits[] = "0123456789abcdef";
    uint32_t value = dos & ~E4_DOS_KEPT;
    char text[10] = "0x";
    unsigned len = 2;
    int shift = 28;

    if (!(dos & E4_DOS_KEPT)) {
        int err = e4_xattr_set(in, dos_index(in), dos_name, DOS_NAME_LEN, NULL, 0, 0);
        return err == E4_ERR_NODATA ? 0 : err;
    }
    while (shift > 0 && !(value >> shift))
        shift -= 4;
    for (; shift >= 0; shift -= 4)
        text[len++] = digits[(value >> shift) & 15];
    return e4_xattr_set(in, dos_index(in), dos_name, DOS_NAME_LEN, text, len, 0);
}

int e4_xattr_delete_inode(struct e4_tx *h, struct e4_inode *in) {
    struct xregion r;
    int err = 0;
    /* Return the quota charged for values in EA inodes. The inode's own blocks are returned as
     * they're freed. */
    if (in->fs->quota_on && (in->fs->incompat & E4_INCOMPAT_EA_INODE)) {
        struct xlist l = {0};
        int64_t refs = 0, sect = 0;
        if (walk(in, collect_one, &l) >= 0)
            sect = ea_charge(in->fs, &l, &refs);
        xlist_free(&l);
        e4_quota_charge(in, -sect * 512, -refs);
    }
    if (ibody(in, &r) && check_region(in, &r) == 0) {
        for (const uint8_t *p = r.first; !err && e4_le32(p) != 0;) {
            const struct e4_xattr_entry *e = (const void *)p;
            if (e->e_value_inum)
                err = ea_inode_put_locked(h, in, e->e_value_inum);
            p += E4_XATTR_ENTRY_SIZE(e->e_name_len);
        }
    }
    if (!err && in->file_acl) {
        err = release_block(h, in, in->file_acl);
        if (!err)
            in->file_acl = 0;
    }
    return err;
}
