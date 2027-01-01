/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Writing inodes. This covers writing them to the inode table, creating them (Linux
 * __ext4_new_inode in fs/ext4/ialloc.c), timestamps, link counts, and deleting them when the
 * last reference is gone (ext4_evict_inode in fs/ext4/inode.c). */

#include "e4_int.h"

int e4_writable(struct e4_fs *fs) {
    if (fs->readonly || fs->write_error)
        return E4_ERR_ROFS;
    return 0;
}

uint32_t e4_inode_uid(struct e4_inode *in) {
    struct e4_inode_raw *r = e4_raw(in);
    return r->i_uid | ((uint32_t)r->i_uid_high << 16);
}

uint32_t e4_inode_gid(struct e4_inode *in) {
    struct e4_inode_raw *r = e4_raw(in);
    return r->i_gid | ((uint32_t)r->i_gid_high << 16);
}

uint32_t e4_inode_projid(struct e4_inode *in) {
    if (in->fs->inode_size > E4_GOOD_OLD_INODE_SIZE && E4_FITS_IN_INODE(in->extra_isize, i_projid) &&
        (e4_ro_compat(in->fs, E4_RO_COMPAT_PROJECT)))
        return e4_raw(in)->i_projid;
    return 0;
}

uint32_t e4_inode_links(struct e4_inode *in) { return e4_raw(in)->i_links_count; }

void e4_inode_set_links(struct e4_inode *in, uint32_t links) {
    struct e4_fs *fs = in->fs;
    if (e4_is_dir(in) && links >= E4_LINK_MAX) {
        /* with dir_nlink, this means that there are too many to count */
        links = 1;
        if (!e4_ro_compat(fs, E4_RO_COMPAT_DIR_NLINK)) {
            e4_os_lock_excl(fs->sb_lock);
            fs->sb.s_feature_ro_compat |= E4_RO_COMPAT_DIR_NLINK;
            __atomic_or_fetch(&fs->ro_compat, E4_RO_COMPAT_DIR_NLINK, __ATOMIC_RELAXED);
            __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
            e4_os_unlock(fs->sb_lock);
        }
    }
    e4_raw(in)->i_links_count = (uint16_t)links;
}

void e4_inode_set_size(struct e4_inode *in, uint64_t size) {
    struct e4_fs *fs = in->fs;
    in->size = size;
    if (size > 0x7FFFFFFFull && e4_is_reg(in) && !e4_ro_compat(fs, E4_RO_COMPAT_LARGE_FILE)) {
        e4_os_lock_excl(fs->sb_lock);
        fs->sb.s_feature_ro_compat |= E4_RO_COMPAT_LARGE_FILE;
        __atomic_or_fetch(&fs->ro_compat, E4_RO_COMPAT_LARGE_FILE, __ATOMIC_RELAXED);
        __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
        e4_os_unlock(fs->sb_lock);
    }
}

void e4_inode_set_time(struct e4_inode *in, unsigned which, const struct e4_time *t) {
    struct e4_inode_raw *r = e4_raw(in);
    bool big = in->fs->inode_size > E4_GOOD_OLD_INODE_SIZE;
    uint16_t x = in->extra_isize;
    uint32_t base, extra;
    e4_encode_time(t, &base, &extra);
    if (which & E4_T_ATIME) {
        r->i_atime = base;
        if (big && E4_FITS_IN_INODE(x, i_atime_extra))
            r->i_atime_extra = extra;
    }
    if (which & E4_T_MTIME) {
        r->i_mtime = base;
        if (big && E4_FITS_IN_INODE(x, i_mtime_extra))
            r->i_mtime_extra = extra;
    }
    if (which & E4_T_CTIME) {
        r->i_ctime = base;
        if (big && E4_FITS_IN_INODE(x, i_ctime_extra))
            r->i_ctime_extra = extra;
    }
    if (which & E4_T_CRTIME) {
        if (big && E4_FITS_IN_INODE(x, i_crtime))
            r->i_crtime = base;
        if (big && E4_FITS_IN_INODE(x, i_crtime_extra))
            r->i_crtime_extra = extra;
    }
}

void e4_inode_touch(struct e4_inode *in, unsigned which) {
    struct e4_time t;
    e4_os_now(&t.sec, &t.nsec);
    e4_inode_set_time(in, which, &t);
}

int e4_inode_write(struct e4_tx *h, struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    struct e4_inode_raw *r = e4_raw(in);
    uint64_t blk;
    uint32_t off;
    struct e4_buf *b;
    int err;

    err = e4_inode_loc(fs, in->ino, &blk, &off);
    if (err)
        return err;
    err = e4_bread(fs, blk, &b);
    if (err)
        return err;
    /* Encode and copy it under the same lock, as another orphan might be changing the link in
     * i_dtime, see orphan.c. */
    e4_lock *l = e4_bc_shard(fs, blk);
    e4_os_lock_excl(l);
    r->i_mode = in->mode;
    r->i_flags = in->flags;
    r->i_size_lo = (uint32_t)in->size;
    r->i_size_high = (uint32_t)(in->size >> 32);
    r->i_file_acl_lo = (uint32_t)in->file_acl;
    if (fs->incompat & E4_INCOMPAT_64BIT)
        r->i_file_acl_high = (uint16_t)(in->file_acl >> 32);
    e4_csum_inode_set(fs, in->csum_seed, in->raw);
    e4_memcpy(b->data + off, in->raw, fs->inode_size);
    e4_os_unlock(l);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    return err;
}

/* Returns the flags that a new inode inherits from its directory, like ext4_mask_flags in Linux. */
static uint32_t inherit_flags(uint32_t dflags, uint16_t mode) {
    uint32_t f = dflags & E4_FL_INHERITED;
    switch (mode & E4_S_IFMT) {
    case E4_S_IFDIR:
        return f;
    case E4_S_IFREG:
        return f & ~(E4_DIRSYNC_FL | E4_TOPDIR_FL | E4_CASEFOLD_FL | E4_PROJINHERIT_FL);
    default:
        return f & (E4_NODUMP_FL | E4_NOATIME_FL);
    }
}

void e4_ext_init_root(struct e4_inode *in) {
    struct e4_extent_header *eh = (struct e4_extent_header *)e4_raw(in)->i_block;
    e4_memset(e4_raw(in)->i_block, 0, sizeof(e4_raw(in)->i_block));
    eh->eh_magic = E4_EXT_MAGIC;
    eh->eh_entries = 0;
    eh->eh_max = (sizeof(e4_raw(in)->i_block) - sizeof(*eh)) / sizeof(struct e4_extent);
    eh->eh_depth = 0;
    in->flags |= E4_EXTENTS_FL;
}

/* Allocates memory for e4_inode_new, before a transaction changes anything. */
struct e4_inode *e4_inode_mem(struct e4_fs *fs) {
    struct e4_inode *in = e4_os_zalloc(sizeof(*in));
    if (!in)
        return NULL;
    in->raw = e4_os_zalloc(e4_max(fs->inode_size, (uint32_t)sizeof(struct e4_inode_raw)));
    in->lock = e4_os_lock_new();
    if (!in->raw || !in->lock) {
        e4_inode_mem_free(in);
        return NULL;
    }
    return in;
}

void e4_inode_mem_free(struct e4_inode *in) {
    if (!in)
        return;
    if (in->lock)
        e4_os_lock_free(in->lock);
    e4_os_free(in->raw);
    e4_os_free(in);
}

/* mem comes from e4_inode_mem, and this function always takes ownership of it. If it's NULL we
 * allocate it here. */
int e4_inode_new(struct e4_tx *h, struct e4_inode *dir, uint16_t mode, uint32_t uid, uint32_t gid,
                 struct e4_inode *mem, struct e4_inode **out) {
    struct e4_fs *fs = h->fs;
    struct e4_inode *in;
    uint32_t ino;
    int err;

    /* Allocate the memory first, as after allocating the number we would have to undo that on
     * failure. */
    in = mem ? mem : e4_inode_mem(fs);
    if (!in)
        return E4_ERR_NOMEM;
    if (fs->inode_size > E4_GOOD_OLD_INODE_SIZE) {
        uint32_t want = e4_max((uint32_t)fs->want_extra_isize, 32u);
        want = e4_min(want, fs->inode_size - E4_GOOD_OLD_INODE_SIZE);
        in->extra_isize = (uint16_t)(want & ~3u);
    }
    uint32_t projid = 0;
    if (dir && (dir->flags & E4_PROJINHERIT_FL) && fs->inode_size > E4_GOOD_OLD_INODE_SIZE &&
        E4_FITS_IN_INODE(in->extra_isize, i_projid))
        projid = e4_inode_projid(dir);
    /* Do the same for the quota entries. An entry without any usage is a complete change by
     * itself. */
    err = e4_quota_prepare(h, uid, gid, projid);
    if (!err)
        err = e4_new_inode_nr(h, dir, (mode & E4_S_IFMT) == E4_S_IFDIR, &ino);
    if (err) {
        e4_inode_mem_free(in);
        return err;
    }
    in->fs = fs;
    in->ino = ino;
    in->refs = 1;
    in->orph_slot = -1;
    in->open.size = -1;
    in->mode = mode;
    struct e4_inode_raw *r = e4_raw(in);
    r->i_mode = mode;
    r->i_uid = (uint16_t)uid;
    r->i_uid_high = (uint16_t)(uid >> 16);
    r->i_gid = (uint16_t)gid;
    r->i_gid_high = (uint16_t)(gid >> 16);
    if (fs->inode_size > E4_GOOD_OLD_INODE_SIZE)
        r->i_extra_isize = in->extra_isize;
    e4_os_lock_excl(fs->alloc_lock);
    if (!fs->next_generation) {
        int64_t s;
        uint32_t ns;
        e4_os_now(&s, &ns);
        fs->next_generation = (uint32_t)s * 2654435761u ^ ns;
    }
    fs->next_generation = fs->next_generation * 1103515245u + 12345u;
    r->i_generation = fs->next_generation;
    e4_os_unlock(fs->alloc_lock);
    in->flags = dir ? inherit_flags(dir->flags, mode) : E4_EA_INODE_FL;
    if (!fs->cf_table)
        in->flags &= ~E4_CASEFOLD_FL;
    unsigned type = mode & E4_S_IFMT;
    if ((fs->incompat & E4_INCOMPAT_EXTENTS) && (type == E4_S_IFREG || type == E4_S_IFDIR || type == E4_S_IFLNK))
        e4_ext_init_root(in);
    if (projid)
        r->i_projid = projid;
    in->csum_seed = fs->csum ? e4_inode_seed(fs, ino, r->i_generation) : 0;
    e4_inode_touch(in, E4_T_ATIME | E4_T_MTIME | E4_T_CTIME | E4_T_CRTIME);

    /* Add it to the inode cache. If there's a referenced inode with this number, that reference
     * is out of date. There shouldn't be an unreferenced one, as we don't keep freed inodes, but
     * make sure of it. */
    e4_icache_forget(fs, ino);
    if (!e4_icache_add(fs, in)) {
        e4_os_lock_free(in->lock);
        e4_os_free(in->raw);
        e4_os_free(in);
        return e4_corrupt(fs, "a free inode is in use", ino);
    }

    /* e4_inode_discard undoes the charge */
    err = e4_quota_check(in, 0, 1);
    e4_quota_charge(in, 0, 1);
    if (!err)
        err = e4_quota_prepare(h, e4_inode_uid(in), e4_inode_gid(in), e4_inode_projid(in));
    if (!err)
        err = e4_inode_write(h, in);
    if (err) {
        e4_inode_discard(h, in);
        return err;
    }
    *out = in;
    return 0;
}

/* Abandons a new inode inside the handle that created it, before it has got a name. If this
 * fails, the handle's changes can't be committed, so the volume becomes read-only. */
void e4_inode_discard(struct e4_tx *h, struct e4_inode *in) {
    uint32_t budget = 1u << 20;
    int err = 0;
    if ((in->flags & E4_EXTENTS_FL) && !(in->flags & E4_INLINE_DATA_FL) && !e4_fast_symlink(in))
        err = e4_ext_remove(h, in, 0, UINT32_MAX, &budget);
    else if (e4_is_reg(in) || e4_is_dir(in))
        err = e4_ind_remove(h, in, 0, UINT32_MAX, &budget);
    int e = e4_xattr_delete_inode(h, in);
    if (!err)
        err = e;
    e4_raw(in)->i_links_count = 0;
    int64_t s;
    uint32_t ns;
    e4_os_now(&s, &ns);
    e4_raw(in)->i_dtime = (uint32_t)s;
    in->size = 0;
    in->dying = true; /* makes iput only free the memory */
    e = e4_inode_write(h, in);
    if (!err)
        err = e;
    e4_quota_charge(in, 0, -1);
    e = e4_free_inode_nr(h, in->ino, e4_is_dir(in));
    if (!err)
        err = e;
    if (err)
        e4_write_failed(h->fs, err > 0 ? E4_ERR_CORRUPT : err, "giving up a new inode");
    e4_iput(in);
}

/* Whether an inode has blocks mapped by i_block, unlike fast symlinks, devices and inline files. */
static bool has_blocks(struct e4_inode *in) {
    unsigned t = in->mode & E4_S_IFMT;
    if (in->flags & E4_INLINE_DATA_FL)
        return false;
    if (t == E4_S_IFLNK)
        return !e4_fast_symlink(in);
    return t == E4_S_IFREG || t == E4_S_IFDIR;
}

int e4_inode_evict(struct e4_inode *in) {
    struct e4_fs *fs = in->fs;
    struct e4_tx h;
    int err = 0;

    if (has_blocks(in)) {
        e4_inode_set_size(in, 0);
        err = e4_free_range(in, 0, UINT32_MAX);
        if (err)
            return err;
    }
    err = e4_tx_begin(fs, 16, &h);
    if (err)
        return err;
    err = e4_xattr_delete_inode(&h, in);
    if (!err)
        err = e4_orphan_del(&h, in);
    if (!err) {
        int64_t s;
        uint32_t ns;
        e4_os_now(&s, &ns);
        e4_raw(in)->i_dtime = (uint32_t)s;
        in->size = 0;
    }
    if (!err)
        err = e4_inode_write(&h, in);
    if (!err) {
        e4_quota_charge(in, 0, -1);
        err = e4_free_inode_nr(&h, in->ino, e4_is_dir(in));
    }
    return e4_tx_end_err(&h, err);
}
