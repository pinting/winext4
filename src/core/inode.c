/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * In-memory inodes. This loads and checks on-disk inodes, based on Linux's __ext4_iget
 * (fs/ext4/inode.c), decodes their attributes, and keeps the table of inodes with references. */

#include "e4_int.h"

static inline uint32_t ihash(struct e4_fs *fs, uint32_t ino) {
    return (ino * 0x9E3779B1u >> 16) & fs->ihash_mask;
}

/* Finds inode ino on disk. Returns NULL on success, or otherwise why there's no such inode. */
static const char *locate(struct e4_fs *fs, uint32_t ino, uint64_t *blk, uint32_t *off) {
    if (ino == 0 || ino > fs->inodes_count)
        return "inode number out of range";
    uint32_t group = (ino - 1) / fs->inodes_per_group;
    uint32_t index = (ino - 1) % fs->inodes_per_group;
    struct e4_group_desc *gd = e4_gd(fs, group);
    if (fs->csum || fs->gdt_csum) {
        if (__atomic_load_n((uint16_t *)(void *)&gd->bg_flags, __ATOMIC_ACQUIRE) & E4_BG_INODE_UNINIT)
            return "inode in an uninitialized group";
        if (index >= fs->inodes_per_group - e4_gd_itable_unused(fs, gd) && ino >= fs->first_ino)
            return "inode in the unused part of the inode table";
    }
    uint64_t byte = (uint64_t)index * fs->inode_size;
    *blk = e4_gd_inode_table(fs, gd) + (byte >> fs->block_bits);
    *off = (uint32_t)(byte & (fs->block_size - 1));
    return NULL;
}

int e4_inode_loc(struct e4_fs *fs, uint32_t ino, uint64_t *blk, uint32_t *off) {
    const char *wrong = locate(fs, ino, blk, off);
    return wrong ? e4_corrupt(fs, wrong, ino) : 0;
}

void e4_decode_time(uint32_t base, uint32_t extra, bool has_extra, struct e4_time *t) {
    t->sec = (int32_t)base;
    t->nsec = 0;
    if (has_extra) {
        t->sec += (int64_t)(extra & 3) << 32;
        t->nsec = extra >> 2;
        if (t->nsec > 999999999)
            t->nsec = 999999999;
    }
}

static uint64_t raw_size(struct e4_fs *fs, const struct e4_inode_raw *r) {
    if ((fs->incompat & E4_INCOMPAT_LARGEDIR) || (r->i_mode & E4_S_IFMT) == E4_S_IFREG)
        return ((uint64_t)r->i_size_high << 32) | r->i_size_lo;
    return r->i_size_lo;
}

/* Checks an inode that has just been read. */
static int check_inode(struct e4_fs *fs, struct e4_inode *in, bool orphan) {
    struct e4_inode_raw *r = e4_raw(in);

    if (fs->inode_size > E4_GOOD_OLD_INODE_SIZE) {
        in->extra_isize = r->i_extra_isize;
        if (E4_GOOD_OLD_INODE_SIZE + (uint32_t)in->extra_isize > fs->inode_size || (in->extra_isize & 3))
            return e4_corrupt(fs, "inode extra size", in->ino);
    }
    in->csum_seed = fs->csum ? e4_inode_seed(fs, in->ino, r->i_generation) : 0;
    if (!e4_csum_inode_ok(fs, in->csum_seed, in->raw))
        return e4_corrupt(fs, "inode checksum", in->ino);
    in->mode = r->i_mode;
    in->flags = r->i_flags;
    in->size = raw_size(fs, r);
    in->file_acl = r->i_file_acl_lo;
    if (fs->incompat & E4_INCOMPAT_64BIT)
        in->file_acl |= (uint64_t)r->i_file_acl_high << 32;

    if (r->i_links_count == 0 && in->ino >= fs->first_ino && !(r->i_flags & E4_EA_INODE_FL) && !orphan)
        return E4_ERR_NOENT; /* it was deleted or never allocated, so the reference is out of date */
    if (in->mode == 0 && in->ino >= fs->first_ino)
        return E4_ERR_NOENT;
    if (in->file_acl && !e4_blocks_ok(in, in->file_acl, 1))
        return e4_corrupt(fs, "inode xattr block out of range", in->ino);
    if ((in->flags & E4_INLINE_DATA_FL) && !(fs->incompat & E4_INCOMPAT_INLINE_DATA))
        return e4_corrupt(fs, "inline data without the feature", in->ino);
    if ((in->flags & E4_INLINE_DATA_FL) && (in->flags & E4_EXTENTS_FL))
        return e4_corrupt(fs, "inode with both inline data and extents", in->ino);
    if ((int64_t)in->size < 0)
        return e4_corrupt(fs, "inode size", in->ino);

    unsigned type = in->mode & E4_S_IFMT;
    if (type != E4_S_IFREG && type != E4_S_IFDIR && type != E4_S_IFLNK && type != E4_S_IFCHR &&
        type != E4_S_IFBLK && type != E4_S_IFIFO && type != E4_S_IFSOCK && in->ino >= fs->first_ino)
        return e4_corrupt(fs, "inode type", in->ino);
    if ((in->flags & E4_EXTENTS_FL) && (type == E4_S_IFREG || type == E4_S_IFDIR || type == E4_S_IFLNK)) {
        int err = e4_ext_check_header(in, (const struct e4_extent_header *)r->i_block, sizeof(r->i_block), -1);
        if (err && !(type == E4_S_IFLNK && e4_fast_symlink(in)))
            return err;
    }
    return 0;
}

static int load(struct e4_fs *fs, uint32_t ino, bool orphan, struct e4_inode **out) {
    uint64_t blk;
    uint32_t off;
    struct e4_buf *b;
    struct e4_inode *in;
    int err;

    err = e4_inode_loc(fs, ino, &blk, &off);
    if (err)
        return err;
    in = e4_os_zalloc(sizeof(*in));
    if (!in)
        return E4_ERR_NOMEM;
    in->raw = e4_os_zalloc(e4_max(fs->inode_size, (uint32_t)sizeof(struct e4_inode_raw)));
    in->lock = e4_os_lock_new();
    if (!in->raw || !in->lock) {
        err = E4_ERR_NOMEM;
        goto fail;
    }
    in->fs = fs;
    in->ino = ino;
    in->open.size = -1;
    in->refs = 1;
    in->orph_slot = -1;
    err = e4_bread(fs, blk, &b);
    if (err)
        goto fail;
    e4_memcpy(in->raw, b->data + off, fs->inode_size);
    e4_brelse(b);
    err = check_inode(fs, in, orphan);
    if (err)
        goto fail;
    e4_windows_load(in);
    *out = in;
    return 0;
fail:
    if (in->lock)
        e4_os_lock_free(in->lock);
    e4_os_free(in->raw);
    e4_os_free(in);
    return err;
}

/* the LRU list of unreferenced inodes, protected by icache_lock */
static void lru_del(struct e4_fs *fs, struct e4_inode *in) {
    if (!in->on_lru)
        return;
    if (in->lru_prev)
        in->lru_prev->lru_next = in->lru_next;
    else
        fs->lru_first = in->lru_next;
    if (in->lru_next)
        in->lru_next->lru_prev = in->lru_prev;
    else
        fs->lru_last = in->lru_prev;
    in->lru_prev = in->lru_next = NULL;
    in->on_lru = false;
    fs->lru_count--;
}

static void lru_add(struct e4_fs *fs, struct e4_inode *in) {
    in->lru_next = NULL;
    in->lru_prev = fs->lru_last;
    if (fs->lru_last)
        fs->lru_last->lru_next = in;
    else
        fs->lru_first = in;
    fs->lru_last = in;
    in->on_lru = true;
    fs->lru_count++;
}

static void unhash(struct e4_fs *fs, struct e4_inode *in) {
    struct e4_inode **pp = &fs->ihash[ihash(fs, in->ino)];
    if (in->unhashed)
        return;
    while (*pp && *pp != in)
        pp = &(*pp)->hnext;
    if (*pp)
        *pp = in->hnext;
    in->unhashed = true;
    fs->icount--;
    fs->iseq[in->ino % E4_ISEQ]++;
}

/* Adds a new inode to the table. There might still be a deleted one with the same number, which
 * has been freed on disk but not yet in memory. If so, remove that from the table. Returns false
 * if the number is in use. */
bool e4_icache_add(struct e4_fs *fs, struct e4_inode *in) {
    struct e4_inode *o;
    uint32_t h = ihash(fs, in->ino);

    e4_os_mutex_lock(fs->icache_lock);
    for (o = fs->ihash[h]; o; o = o->hnext)
        if (o->ino == in->ino)
            break;
    if (o && (!o->dying || o->on_orphan)) {
        e4_os_mutex_unlock(fs->icache_lock);
        return false;
    }
    if (o)
        unhash(fs, o);
    in->hnext = fs->ihash[h];
    fs->ihash[h] = in;
    fs->icount++;
    e4_os_mutex_unlock(fs->icache_lock);
    return true;
}

static void inode_free(struct e4_inode *in) {
    e4_os_lock_free(in->lock);
    e4_os_free(in->raw);
    e4_os_free(in);
}

/* Drops inode ino from the cache if it's unreferenced. */
void e4_icache_forget(struct e4_fs *fs, uint32_t ino) {
    struct e4_inode *in;
    e4_os_mutex_lock(fs->icache_lock);
    for (in = fs->ihash[ihash(fs, ino)]; in; in = in->hnext)
        if (in->ino == ino)
            break;
    if (in && in->on_lru) {
        E4_WARN("inode %u: allocated while cached", ino);
        lru_del(fs, in);
        unhash(fs, in);
    } else
        in = NULL;
    e4_os_mutex_unlock(fs->icache_lock);
    if (in)
        inode_free(in);
}

int e4_iget(struct e4_fs *fs, uint32_t ino, struct e4_inode **out) { return e4_iget_flags(fs, ino, false, out); }

int e4_iget_flags(struct e4_fs *fs, uint32_t ino, bool orphan, struct e4_inode **out) {
    struct e4_inode *in, *nin = NULL;
    uint32_t seq = 0;
    int err;

    for (;;) {
        e4_os_mutex_lock(fs->icache_lock);
        for (in = fs->ihash[ihash(fs, ino)]; in; in = in->hnext)
            if (in->ino == ino)
                break;
        if (in && in->dying) {
            e4_os_mutex_unlock(fs->icache_lock);
            if (nin)
                inode_free(nin);
            return E4_ERR_NOENT;
        }
        if (in) {
            if (in->refs++ == 0)
                lru_del(fs, in);
            e4_os_mutex_unlock(fs->icache_lock);
            if (nin)
                inode_free(nin);
            *out = in;
            return 0;
        }
        if (nin && seq == fs->iseq[ino % E4_ISEQ]) {
            uint32_t h = ihash(fs, ino);
            nin->hnext = fs->ihash[h];
            fs->ihash[h] = nin;
            fs->icount++;
            e4_os_mutex_unlock(fs->icache_lock);
            *out = nin;
            return 0;
        }
        seq = fs->iseq[ino % E4_ISEQ];
        e4_os_mutex_unlock(fs->icache_lock);
        if (nin) {
            /* An inode was removed from the table after we read nin. It could have been this
             * one, changed or deleted in the meantime. */
            inode_free(nin);
            nin = NULL;
        }
        err = load(fs, ino, orphan, &nin);
        if (err)
            return err;
    }
}

static bool is_internal_inode(const struct e4_fs *fs, uint32_t ino) {
    if (ino != E4_ROOT_INO && ino < fs->first_ino)
        return true;
    if (ino == fs->sb.s_journal_inum || ino == fs->sb.s_usr_quota_inum ||
        ino == fs->sb.s_grp_quota_inum || ino == fs->sb.s_prj_quota_inum ||
        ino == fs->sb.s_orphan_file_inum || ino == fs->sb.s_snapshot_inum)
        return true;
    return false;
}

int e4_iget_id(struct e4_fs *fs, uint32_t ino, struct e4_inode **out) {
    const struct e4_inode_raw *r;
    struct e4_buf *b;
    struct e4_inode *in;
    uint64_t blk;
    uint32_t off;
    bool never;
    int err;

    if (is_internal_inode(fs, ino))
        return E4_ERR_PERM;
    if (locate(fs, ino, &blk, &off))
        return E4_ERR_NOENT;
    err = e4_bread(fs, blk, &b);
    if (err)
        return err;
    /* It has never been used, so it's all zeroes and has no checksum. */
    r = (const void *)(b->data + off);
    never = r->i_mode == 0 && r->i_links_count == 0;
    e4_brelse(b);
    if (never)
        return E4_ERR_NOENT;
    err = e4_iget(fs, ino, &in);
    if (err)
        return err;
    if (in->flags & E4_EA_INODE_FL) {
        e4_iput(in);
        return E4_ERR_PERM;
    }
    *out = in;
    return 0;
}

void e4_iref(struct e4_inode *in) {
    e4_os_mutex_lock(in->fs->icache_lock);
    in->refs++;
    e4_os_mutex_unlock(in->fs->icache_lock);
}

void e4_iput(struct e4_inode *in) {
    struct e4_fs *fs;

    if (!in)
        return;
    fs = in->fs;
    e4_os_mutex_lock(fs->icache_lock);
    if (--in->refs > 0) {
        e4_os_mutex_unlock(fs->icache_lock);
        return;
    }
    if (e4_raw(in)->i_links_count == 0 && in->ino >= fs->first_ino && !in->dying && !in->bad && !fs->readonly &&
        !fs->write_error && !fs->parking) {
        /* This was the last reference to a deleted inode, so free it. We can't be inside a
         * handle here. */
        in->dying = true;
        in->refs = 1;
        fs->evicting++;
        e4_os_mutex_unlock(fs->icache_lock);
        int err = e4_inode_evict(in);
        if (err && err != E4_ERR_ROFS)     /* if the volume has become read-only, that has been logged already */
            E4_WARN("inode %u: can't free it (%s); it stays an orphan", in->ino, e4_strerror(err));
        e4_os_mutex_lock(fs->icache_lock);
        fs->evicting--;
        in->refs--;
    }
    if (in->refs == 0 && in->on_orphan) {
        /* We couldn't free or truncate it, and other orphans still link to it. Keep it in memory
         * until the volume is unmounted. If it has any names left, it can still be opened again. */
        if (e4_raw(in)->i_links_count == 0)
            in->dying = true;
        e4_os_mutex_unlock(fs->icache_lock);
        return;
    }
    if (in->refs == 0 && !in->dying && !in->bad && e4_raw(in)->i_links_count != 0 && fs->lru_max) {
        /* Keep it for the next iget. If there are too many, drop the oldest one. */
        struct e4_inode *victim = NULL;
        lru_add(fs, in);
        if (fs->lru_count > fs->lru_max) {
            victim = fs->lru_first;
            lru_del(fs, victim);
            unhash(fs, victim);
        }
        e4_os_mutex_unlock(fs->icache_lock);
        if (victim)
            inode_free(victim);
        return;
    }
    unhash(fs, in);
    e4_os_mutex_unlock(fs->icache_lock);
    inode_free(in);
}

uint32_t e4_ino(struct e4_inode *in) { return in->ino; }

void e4_ilock_shared(struct e4_inode *in) { e4_os_lock_shared(in->lock); }
bool e4_ilock_tryshared(struct e4_inode *in) { return e4_os_try_shared(in->lock); }
void e4_ilock_excl(struct e4_inode *in) { e4_os_lock_excl(in->lock); }
void e4_iunlock(struct e4_inode *in) { e4_os_unlock(in->lock); }

bool e4_fast_symlink(struct e4_inode *in) {
    struct e4_inode_raw *r = e4_raw(in);
    if (!e4_is_lnk(in) || (in->flags & E4_INLINE_DATA_FL))
        return false;
    if (in->flags & E4_EA_INODE_FL)
        return false;
    /* As in Linux's ext4_inode_is_fast_symlink, it has no data blocks, not counting an xattr
     * block. */
    if (in->flags & E4_EXTENTS_FL) {
        const struct e4_extent_header *eh = (const void *)r->i_block;
        if (eh->eh_magic == E4_EXT_MAGIC)
            return false;
    }
    /* With this feature, i_blocks also includes values in EA inodes. So go by the size instead,
     * as Linux does. It puts any target in the inode that fits there. */
    if (in->fs->incompat & E4_INCOMPAT_EA_INODE)
        return in->size < sizeof(r->i_block);
    uint64_t blocks = r->i_blocks_lo;
    if (e4_ro_compat(in->fs, E4_RO_COMPAT_HUGE_FILE))
        blocks |= (uint64_t)r->i_blocks_high << 32;
    uint64_t ea = in->file_acl ? ((uint64_t)in->fs->block_size << in->fs->cluster_bits) >> 9 : 0;
    if (in->flags & E4_HUGE_FILE_FL)
        ea = in->file_acl ? 1u << in->fs->cluster_bits : 0;
    return blocks - ea == 0 && in->size < sizeof(r->i_block);
}

void e4_getattr(struct e4_inode *in, struct e4_attr *a) {
    struct e4_fs *fs = in->fs;
    struct e4_inode_raw *r = e4_raw(in);
    uint16_t extra = in->extra_isize;
    bool big = fs->inode_size > E4_GOOD_OLD_INODE_SIZE;

    e4_memset(a, 0, sizeof(*a));
    a->ino = in->ino;
    a->mode = in->mode;
    a->uid = r->i_uid | ((uint32_t)r->i_uid_high << 16);
    a->gid = r->i_gid | ((uint32_t)r->i_gid_high << 16);
    a->links = r->i_links_count;
    if (e4_is_dir(in) && a->links == 1 && e4_ro_compat(fs, E4_RO_COMPAT_DIR_NLINK))
        a->links = 1; /* more than 65000 subdirectories, so the number is unknown */
    a->size = in->size;
    uint64_t blocks = r->i_blocks_lo;
    if (e4_ro_compat(fs, E4_RO_COMPAT_HUGE_FILE)) {
        blocks |= (uint64_t)r->i_blocks_high << 32;
        if (in->flags & E4_HUGE_FILE_FL)
            blocks <<= fs->block_bits - 9;
    }
    a->alloc_bytes = blocks << 9;
    a->flags = in->flags;
    a->generation = r->i_generation;
    if (big && E4_FITS_IN_INODE(extra, i_projid) && e4_ro_compat(fs, E4_RO_COMPAT_PROJECT))
        a->projid = r->i_projid;
    e4_decode_time(r->i_atime, r->i_atime_extra, big && E4_FITS_IN_INODE(extra, i_atime_extra), &a->atime);
    e4_decode_time(r->i_mtime, r->i_mtime_extra, big && E4_FITS_IN_INODE(extra, i_mtime_extra), &a->mtime);
    e4_decode_time(r->i_ctime, r->i_ctime_extra, big && E4_FITS_IN_INODE(extra, i_ctime_extra), &a->ctime);
    if (big && E4_FITS_IN_INODE(extra, i_crtime_extra)) {
        e4_decode_time(r->i_crtime, r->i_crtime_extra, true, &a->crtime);
        a->has_crtime = true;
    } else if (big && E4_FITS_IN_INODE(extra, i_crtime)) {
        e4_decode_time(r->i_crtime, 0, false, &a->crtime);
        a->has_crtime = true;
    }
    unsigned type = in->mode & E4_S_IFMT;
    if (type == E4_S_IFCHR || type == E4_S_IFBLK) {
        uint32_t old = r->i_block[0], nw = r->i_block[1];
        if (old) {
            a->rdev_major = (old >> 8) & 0xff;
            a->rdev_minor = old & 0xff;
        } else {
            a->rdev_major = (nw & 0xfff00) >> 8;
            a->rdev_minor = (nw & 0xff) | ((nw >> 12) & 0xfff00);
        }
    }
    a->encrypted = in->flags & E4_ENCRYPT_FL;
    a->dos = in->dos;
    a->reparse = in->reparse;
    a->acl = in->acl;
}

void e4_set_open_size(struct e4_inode *in, int64_t size) { __atomic_store_n(&in->open.size, size, __ATOMIC_RELAXED); }

void e4_set_open_space(struct e4_inode *in, uint64_t end) { __atomic_store_n(&in->open.space, end, __ATOMIC_RELAXED); }

struct e4_open_sizes e4_open_sizes(struct e4_inode *in) {
    return (struct e4_open_sizes){__atomic_load_n(&in->open.size, __ATOMIC_RELAXED),
                                  __atomic_load_n(&in->open.space, __ATOMIC_RELAXED)};
}

bool e4_cached_attr(struct e4_fs *fs, uint32_t ino, struct e4_attr *a, struct e4_open_sizes *open, bool *xattrs) {
    struct e4_inode *in;
    bool ok = false;

    e4_os_mutex_lock(fs->icache_lock);
    for (in = fs->ihash[ihash(fs, ino)]; in; in = in->hnext)
        if (in->ino == ino)
            break;
    if (in && !in->dying && !in->bad) {
        e4_getattr(in, a);
        *open = e4_open_sizes(in);
        *xattrs = !e4_xattr_none(in);
        ok = true;
    }
    e4_os_mutex_unlock(fs->icache_lock);
    return ok;
}
