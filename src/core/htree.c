/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Hashed directory indexes (htree, designed by Daniel Phillips): looking up names, and listing
 * them in hash order. Based on dx_probe, ext4_dx_find_entry and ext4_htree_next_block in Linux
 * fs/ext4/namei.c, and ext4_dx_readdir in dir.c. If the structure of the index is damaged we
 * return E4_ERR_UNSUPP, and the caller reads the whole directory instead, as Linux does. */

#include "e4_int.h"

#define MAX_LEVELS 3

struct dx_frame {
    struct e4_buf *b;
    const struct e4_dx_entry *entries;
    unsigned count;
    unsigned at;
};

struct dx_path {
    struct dx_frame f[MAX_LEVELS];
    int levels;         /* number of index levels, 1 if there's only the root */
    int version;        /* hash version including unsigned */
};

static void path_release(struct dx_path *p) {
    for (int i = 0; i < p->levels; i++) {
        e4_brelse(p->f[i].b);
        p->f[i].b = NULL;
    }
    p->levels = 0;
}

static uint32_t dx_block(const struct e4_dx_entry *e) { return e->block & 0x0fffffff; }

static unsigned root_limit(struct e4_fs *fs) {
    return (fs->block_size - 32 - (fs->csum ? (unsigned)sizeof(struct e4_dx_tail) : 0)) / sizeof(struct e4_dx_entry);
}

static unsigned node_limit(struct e4_fs *fs) {
    return (fs->block_size - 8 - (fs->csum ? (unsigned)sizeof(struct e4_dx_tail) : 0)) / sizeof(struct e4_dx_entry);
}

/* Reads and checks an index node. count_off is 32 for the root and 8 for other nodes. */
static int read_node(struct e4_inode *dir, uint32_t lblk, unsigned count_off, unsigned limit, struct dx_frame *f) {
    struct e4_fs *fs = dir->fs;
    struct e4_map m;
    int err = e4_bmap(dir, lblk, 1, &m);
    if (err)
        return err;
    if (m.kind != E4_MAP_DATA || lblk >= (dir->size >> fs->block_bits))
        return E4_ERR_UNSUPP;
    err = e4_bread(fs, m.pblk, &f->b);
    if (err)
        return err;
    const struct e4_dx_countlimit *cl = (const void *)(f->b->data + count_off);
    if (cl->limit != limit || cl->count == 0 || cl->count > cl->limit) {
        e4_brelse(f->b);
        f->b = NULL;
        E4_WARN("directory %u: bad htree node %u", dir->ino, lblk);
        return E4_ERR_UNSUPP;
    }
    if (count_off == 8) {
        const struct e4_dirent *d = (const void *)f->b->data;
        if (d->inode != 0 || e4_rec_len(d->rec_len, fs->block_size) != fs->block_size) {
            e4_brelse(f->b);
            f->b = NULL;
            return E4_ERR_UNSUPP;
        }
    }
    if (fs->csum && !(e4_buf_flags(f->b) & E4_BUF_VERIFIED)) {
        if (!e4_csum_dx_ok(fs, dir->csum_seed, f->b->data, count_off)) {
            e4_brelse(f->b);
            f->b = NULL;
            return e4_corrupt(fs, "htree node checksum", m.pblk);
        }
        __atomic_or_fetch(&f->b->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    }
    f->entries = (const struct e4_dx_entry *)(f->b->data + count_off);
    f->count = cl->count;
    f->at = 0;
    return 0;
}

/* Returns the index of the last entry whose hash is at most h. entries[0] has no hash, as its
 * space is used for the count and limit. */
static unsigned search(const struct dx_frame *f, uint32_t h) {
    unsigned lo = 1, hi = f->count; /* [lo, hi) */
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (f->entries[mid].hash > h)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo - 1;
}

/* Reads the root and the hash version, and sets levels to 0. */
static int read_root(struct e4_inode *dir, struct dx_path *p, unsigned *indirect) {
    struct e4_fs *fs = dir->fs;
    int err;

    e4_memset(p, 0, sizeof(*p));
    err = read_node(dir, 0, 32, root_limit(fs), &p->f[0]);
    if (err)
        return err;
    p->levels = 1;
    const uint8_t *d = p->f[0].b->data;
    const struct e4_dirent *dot = (const void *)d, *dotdot = (const void *)(d + 12);
    const struct e4_dx_root_info *info = (const void *)(d + 24);
    if (e4_rec_len(dot->rec_len, fs->block_size) != 12 || e4_rec_len(dotdot->rec_len, fs->block_size) != fs->block_size - 12 ||
        info->reserved_zero || info->info_length != 8 || (info->unused_flags & 1)) {
        path_release(p);
        return E4_ERR_UNSUPP;
    }
    int v = info->hash_version;
    if (v != E4_HASH_LEGACY && v != E4_HASH_HALF_MD4 && v != E4_HASH_TEA && v != E4_HASH_SIPHASH) {
        path_release(p);
        return E4_ERR_UNSUPP;
    }
    if (fs->hash_unsigned && v <= E4_HASH_TEA)
        v += 3;
    p->version = v;
    unsigned max_levels = (fs->incompat & E4_INCOMPAT_LARGEDIR) ? E4_HTREE_LEVEL : E4_HTREE_LEVEL_COMPAT;
    if (info->indirect_levels >= max_levels) {
        path_release(p);
        return E4_ERR_UNSUPP;
    }
    *indirect = info->indirect_levels;
    return 0;
}

/* Goes from the root to the leaf for hash h, like dx_probe in Linux. */
/* Goes down to the leaf for hash h, starting from the root in p. */
static int descend(struct e4_inode *dir, uint32_t h, struct dx_path *p, unsigned indirect, uint32_t *leaf) {
    int err;
    for (unsigned level = 0;; level++) {
        struct dx_frame *f = &p->f[level];
        f->at = search(f, h);
        if (level == indirect) {
            *leaf = dx_block(&f->entries[f->at]);
            return 0;
        }
        err = read_node(dir, dx_block(&f->entries[f->at]), 8, node_limit(dir->fs), &p->f[level + 1]);
        if (err) {
            path_release(p);
            return err;
        }
        p->levels++;
    }
}

static int probe(struct e4_inode *dir, uint32_t h, struct dx_path *p, uint32_t *leaf) {
    unsigned indirect;
    int err = read_root(dir, p, &indirect);
    if (err)
        return err;
    return descend(dir, h, p, indirect, leaf);
}

/* Moves to the next leaf in hash order, like ext4_htree_next_block in Linux. Returns 1 at the
 * end. If start_hash is set, *next_hash is set to the first hash of the next leaf, including the
 * collision bit. */
static int next_leaf(struct e4_inode *dir, struct dx_path *p, uint32_t *leaf, uint32_t *next_hash) {
    int level = p->levels - 1;
    while (level >= 0 && p->f[level].at + 1 >= p->f[level].count)
        level--;
    if (level < 0)
        return 1;
    p->f[level].at++;
    if (next_hash)
        *next_hash = p->f[level].entries[p->f[level].at].hash;
    for (int l = level; l + 1 < p->levels; l++) {
        e4_brelse(p->f[l + 1].b);
        p->f[l + 1].b = NULL;
        int err = read_node(dir, dx_block(&p->f[l].entries[p->f[l].at]), 8, node_limit(dir->fs), &p->f[l + 1]);
        if (err) {
            p->levels = l + 1;
            return err;
        }
    }
    *leaf = dx_block(&p->f[p->levels - 1].entries[p->f[p->levels - 1].at]);
    return 0;
}

static int read_leaf(struct e4_inode *dir, uint32_t lblk, struct e4_buf **b) {
    if (lblk >= (dir->size >> dir->fs->block_bits))
        return e4_corrupt(dir->fs, "htree leaf beyond the directory", dir->ino);
    int err = e4_dir_bread(dir, lblk, b);
    if (!err && !*b)
        return e4_corrupt(dir->fs, "htree leaf is a hole", dir->ino);
    return err;
}

int e4_dx_lookup(struct e4_inode *dir, const struct e4_qname *q, uint32_t *ino, unsigned *type) {
    struct e4_fs *fs = dir->fs;
    struct dx_path p;
    struct e4_dx_hash h;
    uint32_t leaf;
    int err;

    if ((q->len == 1 && q->name[0] == '.') || (q->len == 2 && q->name[0] == '.' && q->name[1] == '.'))
        return E4_ERR_UNSUPP; /* the linear code reads these from the root block */
    if (dir->flags & E4_ENCRYPT_FL)
        return E4_ERR_UNSUPP; /* these are hashes of encrypted names, so let the linear scan compare the bytes */
    {
        /* Get the hash version from the root, and then go down from there. */
        unsigned indirect;
        err = read_root(dir, &p, &indirect);
        if (err)
            return err;
        int v = p.version;
        if (v == E4_HASH_SIPHASH) {
            path_release(&p);
            return E4_ERR_UNSUPP;
        }
        err = q->flen >= 0 ? e4_dirhash_raw(v, fs->hash_seed, q->folded, (unsigned)q->flen, &h.hash, &h.minor)
                           : e4_dirhash_raw(v, fs->hash_seed, q->name, q->len, &h.hash, &h.minor);
        if (err) {
            path_release(&p);
            return E4_ERR_UNSUPP;
        }
        err = descend(dir, h.hash, &p, indirect, &leaf);
        if (err)
            return err;
    }
    for (;;) {
        struct e4_buf *b;
        err = read_leaf(dir, leaf, &b);
        if (err)
            break;
        err = e4_dir_find_in_block(dir, b->data, e4_dir_leaf_size(fs, b->data), q, ino, type, NULL);
        e4_brelse(b);
        if (err != E4_ERR_NOENT)
            break;
        /* Only carry on to the next leaf if it continues with the same hash. */
        uint32_t nh;
        int r = next_leaf(dir, &p, &leaf, &nh);
        if (r < 0) {
            err = r;
            break;
        }
        if (r == 1 || !(nh & 1) || (nh & ~1u) != h.hash) {
            err = E4_ERR_NOENT;
            break;
        }
    }
    path_release(&p);
    return err;
}

/* Listing in hash order. Cookies are 0 for the start, 1 after ".", 2 after "..", and ((hash >>
 * 1) << 32 | minor) + 3 for entries. A listing can resume from any cookie, so these have to be
 * unique and in ascending order. If names with the same hash are spread over several leaves, we
 * have to read those leaves together, as Linux does. */

struct dent {
    uint64_t key;
    uint32_t off;
    uint32_t leaf;
};

/* Sorts by key and then by position. As this is a total order, sorting a whole leaf and skipping
 * the entries before a cookie gives the same result as sorting only those after it. */
static inline bool dent_gt(const struct dent *a, const struct dent *b) {
    return a->key > b->key || (a->key == b->key && a->off > b->off);
}

static void heap_sift(struct dent *a, size_t n, size_t i) {
    for (;;) {
        size_t m = i, l = 2 * i + 1, r = l + 1;
        if (l < n && dent_gt(&a[l], &a[m]))
            m = l;
        if (r < n && dent_gt(&a[r], &a[m]))
            m = r;
        if (m == i)
            return;
        struct dent t = a[i];
        a[i] = a[m];
        a[m] = t;
        i = m;
    }
}

static void sort_dents(struct dent *a, size_t n) {
    for (size_t i = n / 2; i-- > 0;)
        heap_sift(a, n, i);
    for (size_t end = n; end > 1; end--) {
        struct dent t = a[0];
        a[0] = a[end - 1];
        a[end - 1] = t;
        heap_sift(a, end - 1, 0);
    }
}

/* To list a leaf in hash order we have to hash all of its names, which takes longer than the
 * rest of the listing. So we keep the order of recently listed leaves, along with a copy of the
 * leaf. Later listings compare the copy with what they've just read. If the leaf has changed, or
 * the slot is being used for another directory, this counts as a miss. */
#define DXC_SLOTS 128u

struct e4_dxc_slot {
    uint32_t ino, leaf, n;
    uint8_t version;
    uint8_t *data;          /* the leaf, of size block_size */
    struct dent *ents;      /* its entries in hash order */
};

static size_t dxc_cap(struct e4_fs *fs) { return fs->block_size / E4_DIR_REC_LEN(1) + 1; }

/* Whether the next leaf continues with the current one's last hash. */
static bool next_continues(const struct dx_path *p) {
    int level = p->levels - 1;
    while (level >= 0 && p->f[level].at + 1 >= p->f[level].count)
        level--;
    return level >= 0 && (p->f[level].entries[p->f[level].at + 1].hash & 1);
}

static struct e4_dxc_slot *dxc_slot(struct e4_fs *fs, uint32_t ino, uint32_t leaf) {
    return &fs->dxc[((ino * 2654435761u) ^ (leaf * 40503u)) & (DXC_SLOTS - 1)];
}

/* Returns the sorted entries for the leaf in data if they're cached. */
static bool dxc_get(struct e4_fs *fs, uint32_t ino, uint32_t leaf, uint8_t version, const uint8_t *data,
                    struct dent *ents, size_t *n) {
    bool hit = false;

    e4_os_mutex_lock(fs->dxc_lock);
    if (fs->dxc) {
        struct e4_dxc_slot *s = dxc_slot(fs, ino, leaf);
        if (s->data && s->ino == ino && s->leaf == leaf && s->version == version &&
            !e4_memcmp(s->data, data, fs->block_size)) {
            e4_memcpy(ents, s->ents, s->n * sizeof(*ents));
            *n = s->n;
            hit = true;
        }
    }
    e4_os_mutex_unlock(fs->dxc_lock);
    return hit;
}

static void dxc_put(struct e4_fs *fs, uint32_t ino, uint32_t leaf, uint8_t version, const uint8_t *data,
                    const struct dent *ents, size_t n) {
    e4_os_mutex_lock(fs->dxc_lock);
    if (!fs->dxc)
        fs->dxc = e4_os_zalloc(DXC_SLOTS * sizeof(*fs->dxc));
    if (fs->dxc) {
        struct e4_dxc_slot *s = dxc_slot(fs, ino, leaf);
        if (!s->data) {
            s->data = e4_os_alloc(fs->block_size);
            s->ents = e4_os_alloc(dxc_cap(fs) * sizeof(*s->ents));
            if (!s->data || !s->ents) {
                e4_os_free(s->data);
                e4_os_free(s->ents);
                s->data = NULL;
                s->ents = NULL;
            }
        }
        if (s->data) {
            e4_memcpy(s->data, data, fs->block_size);
            e4_memcpy(s->ents, ents, n * sizeof(*ents));
            s->ino = ino;
            s->leaf = leaf;
            s->version = version;
            s->n = (uint32_t)n;
        }
    }
    e4_os_mutex_unlock(fs->dxc_lock);
}

void e4_dxc_free(struct e4_fs *fs) {
    if (!fs->dxc)
        return;
    for (unsigned i = 0; i < DXC_SLOTS; i++) {
        e4_os_free(fs->dxc[i].data);
        e4_os_free(fs->dxc[i].ents);
    }
    e4_os_free(fs->dxc);
    fs->dxc = NULL;
}

static inline uint64_t make_key(uint32_t hash, uint32_t minor) {
    return (((uint64_t)(hash >> 1) << 32) | minor) + 3;
}

struct dx_list {
    struct e4_inode *dir;
    int version;
    char *fold;             /* buffer of E4_CF_MAX bytes, if names get casefolded before hashing */
    struct dent *ents;
    size_t n, cap;
};

/* Returns the hash and minor hash which determine a name's position in the listing. */
static void list_hash(struct dx_list *l, const struct e4_dirent *d, uint32_t o, const uint8_t *data, uint32_t *h, uint32_t *mi) {
    struct e4_inode *dir = l->dir;
    struct e4_fs *fs = dir->fs;

    if ((dir->flags & E4_ENCRYPT_FL) && (dir->flags & E4_CASEFOLD_FL)) {
        uint32_t ho = o + ((8 + d->name_len + 3) & ~3u);
        if (ho + 8 > o + e4_rec_len(d->rec_len, fs->block_size)) {
            e4_corrupt(fs, "directory entry without its hash", dir->ino);
            *h = *mi = 0;
        } else {
            *h = e4_le32(data + ho);
            *mi = e4_le32(data + ho + 4);
        }
        return;
    }
    int fl = l->fold ? e4_casefold(fs, d->name, d->name_len, l->fold, E4_CF_MAX) : -1;
    if (fl >= 0)
        e4_dirhash_raw(l->version, fs->hash_seed, l->fold, (unsigned)fl, h, mi);
    else
        e4_dirhash_raw(l->version, fs->hash_seed, d->name, d->name_len, h, mi);
    if (l->version == E4_HASH_LEGACY || l->version == E4_HASH_LEGACY_UNSIGNED)
        *mi = e4_crc32c(0, d->name, d->name_len); /* this version doesn't have a minor hash */
}

/* Makes room for the entries of another leaf. */
static int list_room(struct dx_list *l) {
    size_t leaf = dxc_cap(l->dir->fs);

    if (l->cap - l->n >= leaf)
        return 0;
    size_t cap = l->n ? l->cap * 2 + leaf : leaf;
    struct dent *e = e4_os_alloc(cap * sizeof(*e));
    if (!e)
        return E4_ERR_NOMEM;
    if (l->n)
        e4_memcpy(e, l->ents, l->n * sizeof(*e));
    e4_os_free(l->ents);
    l->ents = e;
    l->cap = cap;
    return 0;
}

static bool is_dots(const struct e4_dirent *d) {
    return d->name_len <= 2 && d->name_len && d->name[0] == '.' && d->name[d->name_len - 1] == '.';
}

/* Adds the entries in data[o, end) to ents, starting at *n and leaving out "." and "..". Returns
 * false if they're damaged. */
static bool list_area(struct dx_list *l, uint32_t leaf, const uint8_t *data, uint32_t o, uint32_t end, struct dent *ents,
                      size_t *n) {
    struct e4_fs *fs = l->dir->fs;

    while (o < end) {
        if (!e4_dirent_ok(fs, data, o, end)) {
            e4_corrupt(fs, "directory entry", l->dir->ino);
            return false;
        }
        const struct e4_dirent *d = (const void *)(data + o);
        if (d->inode && !is_dots(d)) {
            uint32_t h, mi;
            list_hash(l, d, o, data, &h, &mi);
            ents[*n].key = make_key(h, mi);
            ents[*n].off = o;
            ents[*n].leaf = leaf;
            ++*n;
        }
        o += e4_rec_len(d->rec_len, fs->block_size);
    }
    return true;
}

/* Adds a leaf's entries, sorted. */
static int list_leaf(struct dx_list *l, uint32_t leaf, const uint8_t *data) {
    struct e4_fs *fs = l->dir->fs;
    size_t n = 0;
    int err = list_room(l);

    if (err)
        return err;
    struct dent *ents = l->ents + l->n;
    if (!dxc_get(fs, l->dir->ino, leaf, (uint8_t)l->version, data, ents, &n)) {
        bool damaged = !list_area(l, leaf, data, 0, e4_dir_leaf_size(fs, data), ents, &n);
        sort_dents(ents, n);
        if (!damaged)
            dxc_put(fs, l->dir->ino, leaf, (uint8_t)l->version, data, ents, n);
    }
    l->n += n;
    return 0;
}

/* Returns the index of the first entry at or after the cookie. */
static size_t list_from(const struct dx_list *l, uint64_t cookie) {
    size_t first = 0;

    for (size_t hi = l->n; first < hi;) {
        size_t mid = first + (hi - first) / 2;
        if (l->ents[mid].key < cookie)
            first = mid + 1;
        else
            hi = mid;
    }
    return first;
}

/* Passes entry e in data to fill. */
static int emit(struct e4_fs *fs, const uint8_t *data, const struct dent *e, e4_filldir fill, void *ctx) {
    const struct e4_dirent *d = (const void *)(data + e->off);
    unsigned type = (fs->incompat & E4_INCOMPAT_FILETYPE) && d->file_type < E4_FT_MAX ? d->file_type : E4_FT_UNKNOWN;
    return fill(ctx, d->name, d->name_len, d->inode, type, e->key + 1);
}

/* Passes the entries of l from the cookie onwards to fill. b is the leaf at, and its reference
 * gets dropped. */
static int list_emit(struct dx_list *l, uint64_t cookie, struct e4_buf *b, uint32_t at, e4_filldir fill, void *ctx) {
    for (size_t i = list_from(l, cookie); i < l->n; i++) {
        const struct dent *e = &l->ents[i];
        if (e->leaf != at) {
            e4_brelse(b);
            int err = read_leaf(l->dir, e->leaf, &b);
            if (err)
                return err;
            at = e->leaf;
        }
        int r = emit(l->dir->fs, b->data, e, fill, ctx);
        if (r) {
            e4_brelse(b);
            return r;
        }
    }
    e4_brelse(b);
    return 0;
}

/* Lists "." and "..", unless the cookie is already past them. Updates the cookie. */
static int list_dots(uint32_t dot, uint32_t dotdot, uint64_t *cookie, e4_filldir fill, void *ctx) {
    int r = 0;

    if (*cookie == 0)
        r = fill(ctx, ".", 1, dot, E4_FT_DIR, 1);
    if (!r && *cookie <= 1)
        r = fill(ctx, "..", 2, dotdot, E4_FT_DIR, 2);
    if (!r && *cookie < 3)
        *cookie = 3;
    return r;
}

/* Allocates the buffer that list_hash needs for casefolding. */
static int list_fold(struct dx_list *l) {
    if (!e4_dir_casefolded(l->dir) || (l->dir->flags & E4_ENCRYPT_FL))
        return 0;
    l->fold = e4_os_alloc(E4_CF_MAX);
    return l->fold ? 0 : E4_ERR_NOMEM;
}

int e4_dx_new_version(struct e4_fs *fs) { return fs->def_hash > E4_HASH_TEA ? E4_HASH_HALF_MD4 : fs->def_hash; }

int e4_dx_list_block(struct e4_inode *dir, struct e4_buf *b, uint64_t cookie, e4_filldir fill, void *ctx) {
    struct e4_fs *fs = dir->fs;
    struct dx_list l = {.dir = dir, .version = e4_dx_new_version(fs) + (fs->hash_unsigned ? 3 : 0)};
    const struct e4_dirent *dot = (const void *)b->data;
    uint32_t size = e4_dir_leaf_size(fs, b->data), parent = 0;

    if (e4_dirent_ok(fs, b->data, 0, size)) {
        uint32_t o = e4_rec_len(dot->rec_len, fs->block_size);
        const struct e4_dirent *dd = (const void *)(b->data + o);
        if (e4_dirent_ok(fs, b->data, o, size) && is_dots(dd))
            parent = dd->inode;
    }
    int err = list_dots(dir->ino, parent, &cookie, fill, ctx);
    if (!err)
        err = list_fold(&l);
    if (!err)
        err = list_leaf(&l, 0, b->data);
    if (!err)
        err = list_emit(&l, cookie, b, 0, fill, ctx);
    else
        e4_brelse(b);
    e4_os_free(l.fold);
    e4_os_free(l.ents);
    return err < 0 ? err : 0;
}

int e4_dx_list_inline(struct e4_inode *dir, const uint8_t *data, uint32_t size, uint64_t cookie, e4_filldir fill, void *ctx) {
    struct e4_fs *fs = dir->fs;
    struct dx_list l = {.dir = dir, .version = e4_dx_new_version(fs) + (fs->hash_unsigned ? 3 : 0)};
    int err = list_dots(dir->ino, e4_le32(data), &cookie, fill, ctx);

    if (!err)
        err = list_fold(&l);
    if (!err)
        err = list_room(&l);
    if (!err) {
        bool ok = list_area(&l, 0, data, 4, E4_MIN_INLINE_DATA_SIZE, l.ents, &l.n) &&
                  list_area(&l, 0, data, E4_MIN_INLINE_DATA_SIZE, size, l.ents, &l.n);
        sort_dents(l.ents, l.n);
        for (size_t i = list_from(&l, cookie); !err && i < l.n; i++)
            err = emit(fs, data, &l.ents[i], fill, ctx);
        if (!err && !ok)
            err = E4_ERR_CORRUPT;
    }
    e4_os_free(l.fold);
    e4_os_free(l.ents);
    return err < 0 ? err : 0;
}

int e4_dx_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx) {
    struct dx_path p;
    struct dx_list l = {.dir = dir};
    unsigned indirect;
    uint32_t leaf;
    int err;

    err = read_root(dir, &p, &indirect);
    if (err)
        return err;
    l.version = p.version;
    if (p.version == E4_HASH_SIPHASH && !((dir->flags & E4_ENCRYPT_FL) && (dir->flags & E4_CASEFOLD_FL))) {
        path_release(&p);
        return E4_ERR_UNSUPP;
    }
    if (cookie < 3) {
        const uint8_t *d = p.f[0].b->data;
        const struct e4_dirent *dot = (const void *)d, *dotdot = (const void *)(d + 12);
        int r = list_dots(dot->inode, dotdot->inode, &cookie, fill, ctx);
        if (r) {
            err = r < 0 ? r : 0;
            goto out;
        }
    }
    uint32_t start_hash = (uint32_t)(((cookie - 3) >> 32) << 1);
    path_release(&p);
    err = probe(dir, start_hash, &p, &leaf);
    if (err)
        return err;
    err = list_fold(&l);
    if (err)
        goto out;
    for (;;) {
        struct e4_buf *b;
        int r;
        err = read_leaf(dir, leaf, &b);
        if (err)
            break;
        l.n = 0;
        err = list_leaf(&l, leaf, b->data);
        bool several = false;
        while (!err && next_continues(&p)) {
            several = true;
            e4_brelse(b);
            b = NULL;
            err = next_leaf(dir, &p, &leaf, NULL);
            if (!err)
                err = read_leaf(dir, leaf, &b);
            if (!err)
                err = list_leaf(&l, leaf, b->data);
        }
        if (err) {
            e4_brelse(b);
            break;
        }
        if (several)
            sort_dents(l.ents, l.n);
        r = list_emit(&l, cookie, b, leaf, fill, ctx);
        if (!r)
            r = next_leaf(dir, &p, &leaf, NULL);
        if (r) {
            err = r < 0 ? r : 0;
            break;
        }
    }
out:
    e4_os_free(l.fold);
    e4_os_free(l.ents);
    path_release(&p);
    return err;
}
