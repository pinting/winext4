/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Writing to directories, based on Linux fs/ext4/namei.c. This covers:
 * - adding entries to leaf blocks (add_dirent_to_buf)
 * - linear directories, which grow by one block at a time
 * - hashed directories, where we split leaves (do_split) and index nodes, and add index levels
 *   (ext4_dx_add_entry), up to 3 with largedir
 * - turning a full one-block directory into an indexed one (make_indexed_dir)
 * - removing entries, and changing which inode they refer to
 * - creating directories
 * - inline directories, which are converted to block directories when they change */

#include "e4_int.h"

#define DX_MAX_LEVELS 3

unsigned e4_mode_to_ft(uint16_t mode) {
    switch (mode & E4_S_IFMT) {
    case E4_S_IFREG: return E4_FT_REG_FILE;
    case E4_S_IFDIR: return E4_FT_DIR;
    case E4_S_IFCHR: return E4_FT_CHRDEV;
    case E4_S_IFBLK: return E4_FT_BLKDEV;
    case E4_S_IFIFO: return E4_FT_FIFO;
    case E4_S_IFSOCK: return E4_FT_SOCK;
    case E4_S_IFLNK: return E4_FT_SYMLINK;
    default: return E4_FT_UNKNOWN;
    }
}

static uint16_t rec_len_enc(uint32_t len, uint32_t bs) {
    if (bs < 65536)
        return (uint16_t)len;
    if (len == bs)
        return 65535;
    return (uint16_t)((len & 65532) | ((len >> 16) & 3));
}

static uint32_t leaf_size(struct e4_fs *fs) {
    return fs->csum ? fs->block_size - (uint32_t)sizeof(struct e4_dirent_tail) : fs->block_size;
}

static void set_tail(struct e4_fs *fs, uint8_t *blk) {
    if (!fs->csum)
        return;
    struct e4_dirent_tail *t = (void *)(blk + fs->block_size - sizeof(*t));
    e4_memset(t, 0, sizeof(*t));
    t->det_rec_len = sizeof(*t);
    t->det_reserved_ft = E4_FT_DIR_CSUM;
}

static void init_leaf(struct e4_fs *fs, uint8_t *blk) {
    e4_memset(blk, 0, fs->block_size);
    struct e4_dirent *d = (void *)blk;
    d->rec_len = rec_len_enc(leaf_size(fs), fs->block_size);
    set_tail(fs, blk);
}

static int leaf_dirty(struct e4_tx *h, struct e4_inode *dir, struct e4_buf *b) {
    if (dir->fs->csum && e4_dirblock_has_tail(dir->fs, b->data))
        e4_csum_dirblock_set(dir->fs, dir->csum_seed, b->data);
    return e4_tx_dirty(h, b);
}

static void put_entry(struct e4_fs *fs, struct e4_dirent *d, const char *name, unsigned len, uint32_t ino,
                      unsigned type) {
    d->inode = ino;
    d->name_len = (uint8_t)len;
    d->file_type = (fs->incompat & E4_INCOMPAT_FILETYPE) ? (uint8_t)type : 0;
    e4_memcpy(d->name, name, len);
}

/* Adds an entry to a leaf with size usable bytes. Returns E4_ERR_NOSPC if it doesn't fit. */
static int add_to_block(struct e4_inode *dir, uint8_t *blk, uint32_t size, const char *name, unsigned len, uint32_t ino,
                        unsigned type) {
    struct e4_fs *fs = dir->fs;
    uint32_t need = E4_DIR_REC_LEN(len);
    for (uint32_t o = 0; o < size;) {
        if (!e4_dirent_ok(fs, blk, o, size))
            return e4_corrupt(fs, "directory entry", dir->ino);
        struct e4_dirent *d = (void *)(blk + o);
        uint32_t rl = e4_rec_len(d->rec_len, fs->block_size);
        uint32_t used = d->inode ? E4_DIR_REC_LEN(d->name_len) : 0;
        if (rl - used >= need) {
            if (used) {
                d->rec_len = rec_len_enc(used, fs->block_size);
                struct e4_dirent *n = (void *)(blk + o + used);
                n->rec_len = rec_len_enc(rl - used, fs->block_size);
                d = n;
            }
            put_entry(fs, d, name, len, ino, type);
            return 0;
        }
        o += rl;
    }
    return E4_ERR_NOSPC;
}

/* ------------------------------------------------------------------------
 * Blocks of a directory
 * ------------------------------------------------------------------------ */

/* Adds a zeroed block at the end of the directory, in the cache only. */
static int append_block(struct e4_tx *h, struct e4_inode *dir, uint32_t *lblk, struct e4_buf **out) {
    struct e4_fs *fs = dir->fs;
    uint64_t lb = dir->size >> fs->block_bits;
    struct e4_map m;
    if (lb >= 0xFFFFFFFFull)
        return E4_ERR_NOSPC;
    if (!(fs->incompat & E4_INCOMPAT_LARGEDIR) && dir->size + fs->block_size > 0x7FFFFFFFull &&
        (dir->size + fs->block_size) >> 32)
        return E4_ERR_NOSPC; /* limited to 4 GiB without largedir */
    int err = e4_map_alloc(h, dir, (uint32_t)lb, 1, false, &m);
    if (err)
        return err;
    err = e4_bnew(fs, m.pblk, out);
    if (err)
        return err;
    e4_inode_set_size(dir, (lb + 1) << fs->block_bits);
    *lblk = (uint32_t)lb;
    return 0;
}

static int dir_buf(struct e4_inode *dir, uint32_t lblk, struct e4_buf **b) {
    int err = e4_dir_bread(dir, lblk, b);
    if (!err && !*b)
        return e4_corrupt(dir->fs, "hole in a directory", dir->ino);
    return err;
}

/* ------------------------------------------------------------------------
 * Hashed directories
 * ------------------------------------------------------------------------ */

static unsigned root_limit(struct e4_fs *fs) {
    return (fs->block_size - 32 - (fs->csum ? (unsigned)sizeof(struct e4_dx_tail) : 0)) / sizeof(struct e4_dx_entry);
}

static unsigned node_limit(struct e4_fs *fs) {
    return (fs->block_size - 8 - (fs->csum ? (unsigned)sizeof(struct e4_dx_tail) : 0)) / sizeof(struct e4_dx_entry);
}

struct wframe {
    struct e4_buf *b;
    struct e4_dx_entry *entries;
    struct e4_dx_countlimit *cl;
    unsigned at, off; /* off is 32 for the root and 8 for other nodes */
};

struct wpath {
    struct wframe f[DX_MAX_LEVELS];
    int levels;
    int version;       /* includes the unsigned variants */
    unsigned max_levels;
};

static void wpath_release(struct wpath *p) {
    for (int i = 0; i < p->levels; i++) {
        e4_brelse(p->f[i].b);
        p->f[i].b = NULL;
    }
    p->levels = 0;
}

static int frame_dirty(struct e4_tx *h, struct e4_inode *dir, struct wframe *f) {
    if (dir->fs->csum)
        e4_csum_dx_set(dir->fs, dir->csum_seed, f->b->data, f->off);
    return e4_tx_dirty(h, f->b);
}

static int load_frame(struct e4_inode *dir, uint32_t lblk, unsigned off, unsigned limit, struct wframe *f) {
    int err = dir_buf(dir, lblk, &f->b);
    if (err)
        return err;
    f->cl = (void *)(f->b->data + off);
    f->entries = (void *)(f->b->data + off);
    f->off = off;
    if (f->cl->limit != limit || f->cl->count == 0 || f->cl->count > limit) {
        e4_brelse(f->b);
        f->b = NULL;
        return E4_ERR_UNSUPP;
    }
    if (dir->fs->csum && !(e4_buf_flags(f->b) & E4_BUF_VERIFIED)) {
        if (!e4_csum_dx_ok(dir->fs, dir->csum_seed, f->b->data, off)) {
            e4_brelse(f->b);
            f->b = NULL;
            return e4_corrupt(dir->fs, "htree node checksum", dir->ino);
        }
        __atomic_or_fetch(&f->b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    }
    return 0;
}

static unsigned frame_search(struct wframe *f, uint32_t hash) {
    unsigned lo = 1, hi = f->cl->count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (f->entries[mid].hash > hash)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo - 1;
}

/* Calculates the hash of a name in an indexed directory. *version is taken from the root. */
static int wprobe(struct e4_inode *dir, const char *name, unsigned len, struct wpath *p, struct e4_dx_hash *hh) {
    struct e4_fs *fs = dir->fs;
    int err;

    e4_memset(p, 0, sizeof(*p));
    err = load_frame(dir, 0, 32, root_limit(fs), &p->f[0]);
    if (err)
        return err;
    p->levels = 1;
    const struct e4_dx_root_info *info = (const void *)(p->f[0].b->data + 24);
    int v = info->hash_version;
    if (info->info_length != 8 || (v != E4_HASH_LEGACY && v != E4_HASH_HALF_MD4 && v != E4_HASH_TEA)) {
        wpath_release(p);
        return E4_ERR_UNSUPP;
    }
    if (fs->hash_unsigned)
        v += 3;
    p->version = v;
    p->max_levels = (fs->incompat & E4_INCOMPAT_LARGEDIR) ? E4_HTREE_LEVEL : E4_HTREE_LEVEL_COMPAT;
    unsigned indirect = info->indirect_levels;
    if (indirect >= p->max_levels) {
        wpath_release(p);
        return E4_ERR_UNSUPP;
    }
    err = e4_dirhash(fs, dir, v, name, len, hh);
    if (err) {
        wpath_release(p);
        return err;
    }
    for (unsigned level = 0;; level++) {
        struct wframe *f = &p->f[level];
        f->at = frame_search(f, hh->hash);
        if (level == indirect)
            return 0;
        err = load_frame(dir, f->entries[f->at].block & 0x0fffffff, 8, node_limit(fs), &p->f[level + 1]);
        if (err) {
            wpath_release(p);
            return err;
        }
        p->levels++;
        for (unsigned i = 0; i <= level; i++)
            if (p->f[i].b == p->f[level + 1].b) {
                wpath_release(p);
                return e4_corrupt(fs, "htree loop", dir->ino);
            }
    }
}

static int frame_insert(struct e4_inode *dir, struct wframe *f, unsigned at, uint32_t hash, uint32_t block) {
    unsigned n = f->cl->count;
    /* on a damaged volume, a new block might actually be in use, perhaps even by this node */
    if (n >= (f->off == 32 ? root_limit(dir->fs) : node_limit(dir->fs)) || at == 0 || at > n)
        return e4_corrupt(dir->fs, "htree node overwritten", dir->ino);
    e4_memmove(&f->entries[at + 1], &f->entries[at], (n - at) * sizeof(struct e4_dx_entry));
    f->entries[at].hash = hash;
    f->entries[at].block = block;
    f->cl->count = (uint16_t)(n + 1);
    return 0;
}

/* Whether b is part of the path. A damaged index might refer back to itself. */
static bool on_path(const struct wpath *p, const struct e4_buf *b) {
    for (int i = 0; i < p->levels; i++)
        if (p->f[i].b == b)
            return true;
    return false;
}

/* The index node at level is full, so split it, or add a level below the root. The path then has
 * room at that level. Returns 1 if the caller has to look up the path again. */
static int grow_index(struct e4_tx *h, struct e4_inode *dir, struct wpath *p, int level) {
    struct e4_fs *fs = dir->fs;
    int err;

    if (level == 0) {
        /* The root is full, so move its entries to a new node one level down. */
        struct e4_dx_root_info *info = (void *)(p->f[0].b->data + 24);
        if (info->indirect_levels + 1u >= p->max_levels)
            return E4_ERR_NOSPC; /* Linux calls this "directory index full" */
        uint32_t lb;
        struct e4_buf *nb;
        err = append_block(h, dir, &lb, &nb);
        if (err)
            return err;
        uint8_t *d = nb->data;
        e4_memset(d, 0, fs->block_size);
        struct e4_dirent *fake = (void *)d;
        fake->rec_len = rec_len_enc(fs->block_size, fs->block_size);
        struct e4_dx_countlimit *cl = (void *)(d + 8);
        unsigned n = p->f[0].cl->count;
        e4_memcpy(d + 8, p->f[0].entries, n * sizeof(struct e4_dx_entry));
        cl->limit = (uint16_t)node_limit(fs);
        cl->count = (uint16_t)n;
        if (fs->csum)
            e4_csum_dx_set(fs, dir->csum_seed, d, 8);
        __atomic_or_fetch(&nb->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
        err = e4_tx_dirty(h, nb);
        e4_brelse(nb);
        if (err)
            return err;
        p->f[0].cl->count = 1;
        p->f[0].entries[0].block = lb;
        info->indirect_levels++;
        err = frame_dirty(h, dir, &p->f[0]);
        if (!err)
            err = e4_inode_write(h, dir);
        return err ? err : 1;
    }
    /* For a node below the root, move half of it to a new node and add that to the parent. */
    struct wframe *up = &p->f[level - 1], *f = &p->f[level];
    if (up->cl->count >= up->cl->limit) {
        err = grow_index(h, dir, p, level - 1);
        return err;
    }
    uint32_t lb;
    struct e4_buf *nb;
    err = append_block(h, dir, &lb, &nb);
    if (err)
        return err;
    uint8_t *d = nb->data;
    e4_memset(d, 0, fs->block_size);
    struct e4_dirent *fake = (void *)d;
    fake->rec_len = rec_len_enc(fs->block_size, fs->block_size);
    struct e4_dx_countlimit *cl = (void *)(d + 8);
    unsigned n = f->cl->count, keep = n / 2;
    e4_memcpy(d + 8, &f->entries[keep], (n - keep) * sizeof(struct e4_dx_entry));
    uint32_t hash2 = f->entries[keep].hash;
    cl->limit = (uint16_t)node_limit(fs);
    cl->count = (uint16_t)(n - keep);
    f->cl->count = (uint16_t)keep;
    if (fs->csum)
        e4_csum_dx_set(fs, dir->csum_seed, d, 8);
    __atomic_or_fetch(&nb->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = e4_tx_dirty(h, nb);
    e4_brelse(nb);
    if (!err)
        err = frame_dirty(h, dir, f);
    if (!err) {
        err = frame_insert(dir, up, up->at + 1, hash2, lb);
        if (!err)
            err = frame_dirty(h, dir, up);
    }
    if (!err)
        err = e4_inode_write(h, dir);
    return err ? err : 1;
}

struct sent {
    uint32_t hash, off, size;
};

static void sort_sent(struct sent *a, unsigned n) {
    for (unsigned i = 1; i < n; i++) { /* insertion sort, as a leaf has a few hundred entries at most */
        struct sent t = a[i];
        unsigned j = i;
        while (j > 0 && a[j - 1].hash > t.hash) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = t;
    }
}

/* Splits the path's leaf, as do_split does in Linux. The half with the higher hashes goes into a
 * new block, and its index entry into the last frame. */
static int split_leaf(struct e4_tx *h, struct e4_inode *dir, struct wpath *p, struct e4_buf *leaf, int version) {
    struct e4_fs *fs = dir->fs;
    uint32_t size = leaf_size(fs), bs = fs->block_size;
    unsigned max = bs / E4_DIR_REC_LEN(1) + 1, n = 0;
    struct sent *s = e4_os_alloc(max * sizeof(*s));
    uint8_t *copy = e4_os_alloc(bs);
    int err = 0;

    if (!s || !copy) {
        err = E4_ERR_NOMEM;
        goto out;
    }
    e4_memcpy(copy, leaf->data, bs);
    uint32_t old_size = e4_dir_leaf_size(fs, copy);
    for (uint32_t o = 0; o < old_size;) {
        if (!e4_dirent_ok(fs, copy, o, old_size)) {
            err = e4_corrupt(fs, "directory entry", dir->ino);
            goto out;
        }
        struct e4_dirent *d = (void *)(copy + o);
        if (d->inode && n < max) {
            struct e4_dx_hash hh;
            err = e4_dirhash(fs, dir, version, d->name, d->name_len, &hh);
            if (err)
                goto out;
            s[n].hash = hh.hash;
            s[n].off = o;
            s[n].size = E4_DIR_REC_LEN(d->name_len);
            n++;
        }
        o += e4_rec_len(d->rec_len, bs);
    }
    if (n < 2) {
        err = E4_ERR_NOSPC; /* a single huge entry can't be split, but names are limited to 255 bytes */
        goto out;
    }
    sort_sent(s, n);
    /* Move about half of the bytes. If this separates entries with the same hash, mark the new
     * block as a continuation. */
    uint32_t total = 0, half = 0;
    for (unsigned i = 0; i < n; i++)
        total += s[i].size;
    unsigned split = n;
    for (unsigned i = n; i-- > 1;) {
        half += s[i].size;
        if (half >= total / 2) {
            split = i;
            break;
        }
    }
    if (split >= n)
        split = n - 1;
    uint32_t hash2 = s[split].hash;
    bool cont = hash2 == s[split - 1].hash;

    uint32_t lb;
    struct e4_buf *nb;
    err = append_block(h, dir, &lb, &nb);
    if (err)
        goto out;
    init_leaf(fs, nb->data);
    init_leaf(fs, leaf->data);
    uint32_t o1 = 0, o2 = 0;
    struct e4_dirent *last1 = NULL, *last2 = NULL;
    for (unsigned i = 0; i < n; i++) {
        struct e4_dirent *src = (void *)(copy + s[i].off);
        uint8_t *dst = i < split ? leaf->data : nb->data;
        uint32_t *o = i < split ? &o1 : &o2;
        struct e4_dirent *d = (void *)(dst + *o);
        e4_memcpy(d, src, E4_DIRENT_HEADER + src->name_len);
        d->rec_len = rec_len_enc(s[i].size, bs);
        *o += s[i].size;
        if (i < split)
            last1 = d;
        else
            last2 = d;
    }
    last1->rec_len = rec_len_enc(size - (uint32_t)((uint8_t *)last1 - leaf->data), bs);
    last2->rec_len = rec_len_enc(size - (uint32_t)((uint8_t *)last2 - nb->data), bs);
    __atomic_or_fetch(&nb->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = leaf_dirty(h, dir, nb);
    e4_brelse(nb);
    if (!err)
        err = leaf_dirty(h, dir, leaf);
    if (!err) {
        struct wframe *f = &p->f[p->levels - 1];
        err = frame_insert(dir, f, f->at + 1, hash2 | (cont ? 1 : 0), lb);
        if (!err)
            err = frame_dirty(h, dir, f);
    }
    if (!err)
        err = e4_inode_write(h, dir);
out:
    e4_os_free(s);
    e4_os_free(copy);
    return err;
}

static int dx_add(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type) {
    struct e4_fs *fs = dir->fs;
    for (int tries = 0; tries < 8; tries++) {
        struct wpath p;
        struct e4_dx_hash hh;
        int err = wprobe(dir, name, len, &p, &hh);
        if (err)
            return err;
        struct wframe *f = &p.f[p.levels - 1];
        struct e4_buf *leaf;
        err = dir_buf(dir, f->entries[f->at].block & 0x0fffffff, &leaf);
        if (!err && on_path(&p, leaf)) {
            e4_brelse(leaf);
            err = e4_corrupt(fs, "htree loop", dir->ino);
        }
        if (err) {
            wpath_release(&p);
            return err;
        }
        err = add_to_block(dir, leaf->data, e4_dir_leaf_size(fs, leaf->data), name, len, ino, type);
        if (err != E4_ERR_NOSPC) {
            if (!err)
                err = leaf_dirty(h, dir, leaf);
            e4_brelse(leaf);
            wpath_release(&p);
            return err;
        }
        /* The leaf is full. Make sure that its index node has room, then split it. */
        if (f->cl->count >= f->cl->limit) {
            e4_brelse(leaf);
            err = grow_index(h, dir, &p, p.levels - 1);
            wpath_release(&p);
            if (err < 0)
                return err;
            continue;
        }
        err = split_leaf(h, dir, &p, leaf, p.version);
        e4_brelse(leaf);
        wpath_release(&p);
        if (err)
            return err;
    }
    return e4_corrupt(fs, "can't add to an indexed directory", dir->ino);
}

/* Called when a one-block directory is full. Block 0 becomes the root of an index with two
 * leaves, as in Linux's make_indexed_dir. */
static int make_indexed(struct e4_tx *h, struct e4_inode *dir, struct e4_buf *b0) {
    struct e4_fs *fs = dir->fs;
    uint32_t bs = fs->block_size, size = e4_dir_leaf_size(fs, b0->data);
    uint8_t *d = b0->data;
    int err;

    struct e4_dirent *dot = (void *)d;
    if (!e4_dirent_ok(fs, d, 0, size) || dot->name_len != 1 || dot->name[0] != '.')
        return E4_ERR_UNSUPP;
    uint32_t dotlen = e4_rec_len(dot->rec_len, bs);
    if (!e4_dirent_ok(fs, d, dotlen, size))
        return E4_ERR_UNSUPP;
    struct e4_dirent *dd = (void *)(d + dotlen);
    if (dd->name_len != 2 || dd->name[0] != '.' || dd->name[1] != '.')
        return E4_ERR_UNSUPP;
    uint32_t rest = dotlen + e4_rec_len(dd->rec_len, bs);
    uint32_t self = dot->inode, parent = dd->inode;

    /* Move all entries after ".." to a new leaf. */
    uint32_t lb;
    struct e4_buf *nb;
    err = append_block(h, dir, &lb, &nb);
    if (err)
        return err;
    init_leaf(fs, nb->data);
    uint32_t o2 = 0;
    struct e4_dirent *last = NULL;
    for (uint32_t o = rest; o < size;) {
        if (!e4_dirent_ok(fs, d, o, size)) {
            e4_brelse(nb);
            return e4_corrupt(fs, "directory entry", dir->ino);
        }
        struct e4_dirent *s = (void *)(d + o);
        if (s->inode) {
            struct e4_dirent *t = (void *)(nb->data + o2);
            uint32_t rl = E4_DIR_REC_LEN(s->name_len);
            e4_memcpy(t, s, E4_DIRENT_HEADER + s->name_len);
            t->rec_len = rec_len_enc(rl, bs);
            o2 += rl;
            last = t;
        }
        o += e4_rec_len(s->rec_len, bs);
    }
    if (last)
        last->rec_len = rec_len_enc(leaf_size(fs) - (uint32_t)((uint8_t *)last - nb->data), bs);
    __atomic_or_fetch(&nb->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = leaf_dirty(h, dir, nb);
    e4_brelse(nb);
    if (err)
        return err;

    /* block 0 gets ".", "..", the root info and one index entry */
    e4_memset(d, 0, bs);
    dot = (void *)d;
    put_entry(fs, dot, ".", 1, self, E4_FT_DIR);
    dot->rec_len = 12;
    dd = (void *)(d + 12);
    put_entry(fs, dd, "..", 2, parent, E4_FT_DIR);
    dd->rec_len = rec_len_enc(bs - 12, bs);
    struct e4_dx_root_info *info = (void *)(d + 24);
    info->hash_version = (uint8_t)e4_dx_new_version(fs);
    info->info_length = 8;
    struct e4_dx_countlimit *cl = (void *)(d + 32);
    cl->limit = (uint16_t)root_limit(fs);
    cl->count = 1;
    ((struct e4_dx_entry *)(d + 32))[0].block = lb;
    if (fs->csum)
        e4_csum_dx_set(fs, dir->csum_seed, d, 32);
    __atomic_or_fetch(&b0->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = e4_tx_dirty(h, b0);
    if (err)
        return err;
    dir->flags |= E4_INDEX_FL;
    return e4_inode_write(h, dir);
}

/* ------------------------------------------------------------------------
 * Inline directories
 * ------------------------------------------------------------------------ */

int e4_dir_inline_convert(struct e4_tx *h, struct e4_inode *dir) {
    struct e4_fs *fs = dir->fs;
    uint32_t isz, bs = fs->block_size;
    uint8_t *data = NULL;
    int err = e4_inline_size(dir, &isz);
    if (err)
        return err;
    data = e4_os_alloc(isz);
    if (!data)
        return E4_ERR_NOMEM;
    err = e4_inline_read(dir, 0, data, isz);
    if (err)
        goto out;
    uint8_t *blk = e4_os_alloc(bs);
    if (!blk) {
        err = E4_ERR_NOMEM;
        goto out;
    }
    /* The xattr with the inline data gets removed once the block exists. Work this out now,
     * before anything has been changed. NODATA means that all the data fits in i_block. */
    struct e4_xattr_change *xc = NULL;
    err = e4_xattr_change_new(dir, E4_XATTR_INDEX_SYSTEM, E4_XATTR_INLINE_NAME, 4, NULL, 0, 0, &xc);
    if (err == E4_ERR_NODATA)
        err = 0;
    init_leaf(fs, blk);
    uint32_t size = leaf_size(fs), parent = e4_le32(data);
    struct e4_dirent *d = (void *)blk;
    put_entry(fs, d, ".", 1, dir->ino, E4_FT_DIR);
    d->rec_len = 12;
    d = (void *)(blk + 12);
    put_entry(fs, d, "..", 2, parent, E4_FT_DIR);
    d->rec_len = rec_len_enc(size - 12, bs);
    uint32_t area_end = E4_MIN_INLINE_DATA_SIZE;
    for (uint32_t o = 4; o < isz && !err;) {
        if (o == E4_MIN_INLINE_DATA_SIZE)
            area_end = isz;
        if (!e4_dirent_ok(fs, data, o, area_end)) {
            err = e4_corrupt(fs, "inline directory entry", dir->ino);
            break;
        }
        struct e4_dirent *s = (void *)(data + o);
        if (s->inode)
            err = add_to_block(dir, blk, size, s->name, s->name_len, s->inode, s->file_type);
        o += e4_rec_len(s->rec_len, bs);
    }
    if (!err) {
        /* Allocate the block first. Until we have it the directory stays inline, as on a full
         * volume it would otherwise lose its entries. */
        uint32_t old_flags = dir->flags, old_block[E4_N_BLOCKS];
        uint64_t old_size = dir->size;
        e4_memcpy(old_block, e4_raw(dir)->i_block, sizeof(old_block));
        dir->flags &= ~E4_INLINE_DATA_FL;
        if (fs->incompat & E4_INCOMPAT_EXTENTS)
            e4_ext_init_root(dir);
        else
            e4_memset(e4_raw(dir)->i_block, 0, sizeof(e4_raw(dir)->i_block));
        dir->size = 0;
        uint32_t lb;
        struct e4_buf *b;
        err = append_block(h, dir, &lb, &b);
        if (err) {
            dir->flags = old_flags;
            e4_memcpy(e4_raw(dir)->i_block, old_block, sizeof(old_block));
            dir->size = old_size;
            int e = e4_inode_write(h, dir); /* in case the allocation wrote the inode */
            if (e)
                e4_write_failed(fs, e, "keeping a directory inline");
        } else {
            e4_memcpy(b->data, blk, bs);
            __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
            err = leaf_dirty(h, dir, b);
            e4_brelse(b);
            if (!err && xc)
                err = e4_xattr_change_apply(h, dir, xc);
            if (!err)
                err = e4_inode_write(h, dir);
        }
    }
    e4_xattr_change_free(xc);
    e4_os_free(blk);
out:
    e4_os_free(data);
    return err;
}

/* ------------------------------------------------------------------------
 * The operations
 * ------------------------------------------------------------------------ */

static int check_dir_write(struct e4_inode *dir) {
    if (!e4_is_dir(dir))
        return E4_ERR_NOTDIR;
    if (dir->flags & E4_ENCRYPT_FL)
        return E4_ERR_ACCESS;
    if (dir->flags & E4_IMMUTABLE_FL)
        return E4_ERR_PERM;
    return 0;
}

/* Does the first part of e4_dir_add ahead of time, i.e. converts an inline directory to a block
 * directory. This is a complete change by itself. If e4_dir_add did it after a new inode had
 * been created and it failed, the operation would be left half done. */
int e4_dir_add_prepare(struct e4_tx *h, struct e4_inode *dir) {
    int err = check_dir_write(dir);
    if (err || !(dir->flags & E4_INLINE_DATA_FL))
        return 0; /* e4_dir_add will return the error */
    return e4_dir_inline_convert(h, dir);
}

int e4_dir_add(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type) {
    struct e4_fs *fs = dir->fs;
    int err = check_dir_write(dir);
    if (err)
        return err;
    if (len == 0 || len > E4_NAME_LEN)
        return E4_ERR_NAMETOOLONG;
    dir->names_added++;
    if (dir->flags & E4_INLINE_DATA_FL) {
        err = e4_dir_inline_convert(h, dir);
        if (err)
            return err;
    }
    if (e4_dir_is_dx(dir)) {
        err = dx_add(h, dir, name, len, ino, type);
        if (err != E4_ERR_UNSUPP)
            return err;
        /* As in Linux, clear the index flag if the index is damaged, and carry on without it. With
         * checksums we can't do this, as the blocks of the index have no room for the checksum of a
         * normal block. Linux wouldn't read them any more. */
        if (fs->csum)
            return e4_corrupt(fs, "directory index", dir->ino);
        E4_WARN("directory %u: bad index, adding linearly", dir->ino);
        dir->flags &= ~E4_INDEX_FL;
        err = e4_inode_write(h, dir);
        if (err)
            return err;
    }
    uint32_t nblocks = (uint32_t)(dir->size >> fs->block_bits);
    for (uint32_t lb = 0; lb < nblocks; lb++) {
        struct e4_buf *b;
        err = dir_buf(dir, lb, &b);
        if (err)
            return err;
        err = add_to_block(dir, b->data, e4_dir_leaf_size(fs, b->data), name, len, ino, type);
        if (err != E4_ERR_NOSPC) {
            if (!err)
                err = leaf_dirty(h, dir, b);
            e4_brelse(b);
            return err;
        }
        if (nblocks == 1 && (fs->compat & E4_COMPAT_DIR_INDEX) && !(dir->flags & E4_ENCRYPT_FL)) {
            err = make_indexed(h, dir, b);
            e4_brelse(b);
            if (err == E4_ERR_UNSUPP)
                break;
            if (err)
                return err;
            return dx_add(h, dir, name, len, ino, type);
        }
        e4_brelse(b);
    }
    uint32_t lb;
    struct e4_buf *b;
    err = append_block(h, dir, &lb, &b);
    if (err)
        return err;
    init_leaf(fs, b->data);
    __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = add_to_block(dir, b->data, leaf_size(fs), name, len, ino, type);
    if (!err)
        err = leaf_dirty(h, dir, b);
    e4_brelse(b);
    if (!err)
        err = e4_inode_write(h, dir);
    return err;
}

/* Searches the possible blocks once, for the exact name or, if folded isn't NULL, for a
 * casefolded match. */
static int find_pass(struct e4_inode *dir, bool linear, const char *name, unsigned len, const char *folded, int flen,
                     char *scratch, struct e4_buf **out, uint32_t *off, uint32_t *prev) {
    struct e4_fs *fs = dir->fs;
    uint32_t last = (uint32_t)(dir->size >> fs->block_bits);
    struct wpath p = {0};
    bool dx = false, special = len <= 2 && name[0] == '.' && (len == 1 || name[1] == '.');
    int err = 0;

    if (e4_dir_is_dx(dir) && !special && !linear) {
        struct e4_dx_hash hh;
        if (wprobe(dir, name, len, &p, &hh) == 0)
            dx = true;
    }
    *out = NULL;
    for (uint32_t lb = 0; lb < last;) {
        uint32_t blk = lb;
        if (dx) {
            struct wframe *f = &p.f[p.levels - 1];
            blk = f->entries[f->at].block & 0x0fffffff;
        }
        struct e4_buf *b;
        err = e4_dir_bread(dir, blk, &b);
        if (err)
            break;
        bool root = blk == 0 && e4_dir_is_dx(dir);
        if (b && (!root || special)) {
            uint32_t size = root ? fs->block_size : e4_dir_leaf_size(fs, b->data), pv = UINT32_MAX;
            for (uint32_t o = 0; o < size;) {
                if (!e4_dirent_ok(fs, b->data, o, size))
                    break;
                struct e4_dirent *d = (void *)(b->data + o);
                bool hit = false;
                if (d->inode && !folded)
                    hit = d->name_len == len && !e4_memcmp(d->name, name, len);
                else if (d->inode && d->name_len) {
                    int n = e4_casefold(fs, d->name, d->name_len, scratch, E4_CF_MAX);
                    hit = n == flen && !e4_memcmp(scratch, folded, (size_t)n);
                }
                if (hit) {
                    *out = b;
                    *off = o;
                    *prev = pv;
                    wpath_release(&p);
                    return 0;
                }
                pv = o;
                o += e4_rec_len(d->rec_len, fs->block_size);
            }
        }
        e4_brelse(b);
        if (dx) {
            /* Only go on to the next leaf if it continues the same hash. */
            struct wframe *f = &p.f[p.levels - 1];
            if (f->at + 1 < f->cl->count && (f->entries[f->at + 1].hash & 1)) {
                f->at++;
                continue;
            }
            break;
        }
        lb++;
    }
    wpath_release(&p);
    return err ? err : E4_ERR_NOENT;
}

static int find_exact_or_folded(struct e4_inode *dir, bool linear, const char *name, unsigned len, struct e4_buf **out,
                                uint32_t *off, uint32_t *prev) {
    int err = find_pass(dir, linear, name, len, NULL, -1, NULL, out, off, prev);
    if (err != E4_ERR_NOENT || !e4_dir_casefolded(dir))
        return err;
    char *scratch = e4_os_alloc(2 * E4_CF_MAX);
    if (!scratch)
        return E4_ERR_NOMEM;
    int flen = e4_casefold(dir->fs, name, len, scratch + E4_CF_MAX, E4_CF_MAX);
    if (flen >= 0)
        err = find_pass(dir, linear, name, len, scratch + E4_CF_MAX, flen, scratch, out, off, prev);
    e4_os_free(scratch);
    return err;
}

/* Finds the entry for name, trying an exact match before a casefolded one. Returns its block
 * with a reference, its offset and the offset of the previous entry, or UINT32_MAX if it's the
 * first. */
static int find_entry(struct e4_inode *dir, const char *name, unsigned len, struct e4_buf **out, uint32_t *off,
                      uint32_t *prev) {
    int err = find_exact_or_folded(dir, false, name, len, out, off, prev);
    /* The caller has already looked up the name, so it does exist. Names with the same hash can
     * carry on into the leaves of the next index node, where the hash lookup above doesn't go. */
    if (err == E4_ERR_NOENT && e4_dir_is_dx(dir))
        err = find_exact_or_folded(dir, true, name, len, out, off, prev);
    return err;
}

int e4_dir_remove(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino) {
    struct e4_fs *fs = dir->fs;
    struct e4_buf *b;
    uint32_t off, prev;
    int err = check_dir_write(dir);
    if (err)
        return err;
    if (dir->flags & E4_INLINE_DATA_FL) {
        err = e4_dir_inline_convert(h, dir);
        if (err)
            return err;
    }
    err = find_entry(dir, name, len, &b, &off, &prev);
    if (err)
        return err;
    struct e4_dirent *d = (void *)(b->data + off);
    if (ino)
        *ino = d->inode;
    if (prev != UINT32_MAX) {
        struct e4_dirent *p = (void *)(b->data + prev);
        uint32_t rl = e4_rec_len(p->rec_len, fs->block_size) + e4_rec_len(d->rec_len, fs->block_size);
        p->rec_len = rec_len_enc(rl, fs->block_size);
        e4_memset(d, 0, E4_DIRENT_HEADER);
    } else
        d->inode = 0;
    err = leaf_dirty(h, dir, b);
    e4_brelse(b);
    return err;
}

int e4_dir_set(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type) {
    struct e4_fs *fs = dir->fs;
    struct e4_buf *b;
    uint32_t off, prev;
    int err = check_dir_write(dir);
    if (err)
        return err;
    if (dir->flags & E4_INLINE_DATA_FL) {
        err = e4_dir_inline_convert(h, dir);
        if (err)
            return err;
    }
    err = find_entry(dir, name, len, &b, &off, &prev);
    if (err)
        return err;
    struct e4_dirent *d = (void *)(b->data + off);
    d->inode = ino;
    if (fs->incompat & E4_INCOMPAT_FILETYPE)
        d->file_type = (uint8_t)type;
    err = leaf_dirty(h, dir, b);
    e4_brelse(b);
    return err;
}

int e4_dir_init(struct e4_tx *h, struct e4_inode *dir, uint32_t parent) {
    struct e4_fs *fs = dir->fs;
    uint32_t lb, bs = fs->block_size;
    struct e4_buf *b;
    int err = append_block(h, dir, &lb, &b);
    if (err)
        return err;
    init_leaf(fs, b->data);
    struct e4_dirent *d = (void *)b->data;
    put_entry(fs, d, ".", 1, dir->ino, E4_FT_DIR);
    d->rec_len = 12;
    d = (void *)(b->data + 12);
    put_entry(fs, d, "..", 2, parent, E4_FT_DIR);
    d->rec_len = rec_len_enc(leaf_size(fs) - 12, bs);
    __atomic_or_fetch(&b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    err = leaf_dirty(h, dir, b);
    e4_brelse(b);
    if (!err)
        err = e4_inode_write(h, dir);
    return err;
}

int e4_dir_set_parent(struct e4_tx *h, struct e4_inode *dir, uint32_t parent) {
    struct e4_fs *fs = dir->fs;
    if (dir->flags & E4_INLINE_DATA_FL) {
        e4_raw(dir)->i_block[0] = parent;
        return e4_inode_write(h, dir);
    }
    struct e4_buf *b;
    int err = dir_buf(dir, 0, &b);
    if (err)
        return err;
    struct e4_dirent *dot = (void *)b->data;
    uint32_t o = e4_rec_len(dot->rec_len, fs->block_size);
    if (!e4_dirent_ok(fs, b->data, 0, fs->block_size) || !e4_dirent_ok(fs, b->data, o, fs->block_size)) {
        e4_brelse(b);
        return e4_corrupt(fs, "directory without \"..\"", dir->ino);
    }
    struct e4_dirent *dd = (void *)(b->data + o);
    if (dd->name_len != 2 || dd->name[0] != '.' || dd->name[1] != '.') {
        e4_brelse(b);
        return e4_corrupt(fs, "directory without \"..\"", dir->ino);
    }
    dd->inode = parent;
    if (e4_dir_is_dx(dir)) {
        if (fs->csum)
            e4_csum_dx_set(fs, dir->csum_seed, b->data, 32);
        err = e4_tx_dirty(h, b);
    } else
        err = leaf_dirty(h, dir, b);
    e4_brelse(b);
    return err;
}

static int empty_cb(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    (void)ino;
    (void)type;
    (void)next;
    if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
        return 0;
    *(bool *)ctx = false;
    return 1;
}

int e4_dir_empty(struct e4_inode *dir) {
    bool empty = true;
    int err = e4_dir_scan(dir, empty_cb, &empty);
    if (err < 0)
        return err;
    if (!empty)
        return E4_ERR_NOTEMPTY;
    return err ? E4_ERR_CORRUPT : 0; /* a block we can't read might contain names */
}
