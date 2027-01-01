/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Operations on names, based on Linux fs/ext4/namei.c: ext4_create, ext4_mkdir, ext4_symlink,
 * ext4_mknod, ext4_link, ext4_unlink, ext4_rmdir and ext4_rename. Also changes to attributes
 * (ext4_setattr) and periodic work. Each of these is a single transaction. */

#include "e4_int.h"

#define NAMEI_CREDITS 96

static bool dot_or_dotdot(const char *n, unsigned len) {
    return (len == 1 && n[0] == '.') || (len == 2 && n[0] == '.' && n[1] == '.');
}

/* Checks whether a name can be added to dir. */
static int check_name(struct e4_inode *dir, const char *name, unsigned len) {
    if (len == 0)
        return E4_ERR_INVAL;
    if (len > E4_NAME_LEN)
        return E4_ERR_NAMETOOLONG;
    if (dot_or_dotdot(name, len))
        return E4_ERR_EXIST;
    for (unsigned i = 0; i < len; i++)
        if (name[i] == '/' || name[i] == 0)
            return E4_ERR_INVAL;
    if (e4_dir_casefolded(dir) && dir->fs->cf_strict) {
        char *buf = e4_os_alloc(E4_CF_MAX);
        if (!buf)
            return E4_ERR_NOMEM;
        int n = e4_casefold(dir->fs, name, len, buf, E4_CF_MAX);
        e4_os_free(buf);
        if (n < 0)
            return E4_ERR_INVAL; /* strict casefolding only allows valid UTF-8 */
    }
    return 0;
}

static int check_dir(struct e4_inode *dir) {
    int err = e4_writable(dir->fs);
    if (err)
        return err;
    if (!e4_is_dir(dir))
        return E4_ERR_NOTDIR;
    if (e4_inode_links(dir) == 0)
        return E4_ERR_NOENT; /* the directory has been removed */
    if (dir->flags & E4_ENCRYPT_FL)
        return E4_ERR_ACCESS;
    if (dir->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    return 0;
}

static void dir_link_inc(struct e4_inode *dir) {
    uint32_t l = e4_inode_links(dir);
    if (l != 1 || !e4_ro_compat(dir->fs, E4_RO_COMPAT_DIR_NLINK)) /* 1 means that there are too many to count */
        e4_inode_set_links(dir, l + 1);
}

static void dir_link_dec(struct e4_inode *dir) {
    uint32_t l = e4_inode_links(dir);
    if (l > 2)
        e4_inode_set_links(dir, l - 1);
}

/* Symlink targets are stored in i_block if they fit (fast symlinks), and otherwise in a block
 * (slow symlinks). */
/* Allocates the buffer for a slow symlink's block, before the transaction changes anything.
 * Returns NULL if it isn't needed or we're out of memory. */
static uint8_t *target_block(struct e4_fs *fs, const char *target, unsigned tlen) {
    if (tlen < sizeof(((struct e4_inode_raw *)0)->i_block))
        return NULL;
    uint8_t *blk = e4_os_zalloc(fs->block_size);
    if (blk)
        e4_memcpy(blk, target, tlen);
    return blk;
}

/* blk is the buffer returned by target_block. */
static int write_target(struct e4_tx *h, struct e4_inode *in, const char *target, unsigned tlen, const uint8_t *blk) {
    struct e4_fs *fs = in->fs;
    struct e4_inode_raw *r = e4_raw(in);
    if (tlen < sizeof(r->i_block)) {
        in->flags &= ~E4_EXTENTS_FL;
        e4_memset(r->i_block, 0, sizeof(r->i_block));
        e4_memcpy(r->i_block, target, tlen);
        e4_inode_set_size(in, tlen);
        return 0;
    }
    struct e4_map m;
    e4_inode_set_size(in, tlen); /* from now on this is a slow symlink */
    int err = e4_map_alloc(h, in, 0, 1, false, &m);
    if (!err)
        err = e4_dev_write(fs, m.pblk, 1, blk, 0);
    return err;
}

int e4_create(struct e4_inode *dir, const char *name, unsigned len, const struct e4_create_args *a,
              struct e4_inode **out) {
    struct e4_fs *fs = dir->fs;
    struct e4_inode *in = NULL;
    struct e4_tx h;
    uint32_t found;
    int err;

    err = check_dir(dir);
    if (!err)
        err = check_name(dir, name, len);
    if (err)
        return err;
    unsigned type = a->mode & E4_S_IFMT;
    if (type != E4_S_IFREG && type != E4_S_IFDIR && type != E4_S_IFLNK && type != E4_S_IFCHR && type != E4_S_IFBLK &&
        type != E4_S_IFIFO && type != E4_S_IFSOCK)
        return E4_ERR_INVAL;
    if (type == E4_S_IFLNK && (!a->target || a->target_len == 0 || a->target_len >= fs->block_size ||
                               a->target_len >= 4096))
        return a->target_len ? E4_ERR_NAMETOOLONG : E4_ERR_INVAL;
    err = e4_lookup(dir, name, len, &found, NULL);
    if (err != E4_ERR_NOENT)
        return err ? err : E4_ERR_EXIST;

    uint8_t *tblk = NULL;
    if (type == E4_S_IFLNK && !(tblk = target_block(fs, a->target, a->target_len)) &&
        a->target_len >= sizeof(e4_raw(dir)->i_block))
        return E4_ERR_NOMEM;
    bool nospc_retried = false;
retry_create:;
    struct e4_inode *mem = e4_inode_mem(fs); /* do this before the transaction changes anything */
    if (!mem) {
        e4_os_free(tblk);
        return E4_ERR_NOMEM;
    }
    err = e4_tx_begin(fs, NAMEI_CREDITS, &h);
    if (err) {
        e4_inode_mem_free(mem);
        e4_os_free(tblk);
        return err;
    }
    err = e4_dir_add_prepare(&h, dir);
    if (err)
        e4_inode_mem_free(mem);
    else
        err = e4_inode_new(&h, dir, a->mode, a->uid, a->gid, mem, &in);
    if (err)
        goto out;
    struct e4_inode_raw *r = e4_raw(in);
    switch (type) {
    case E4_S_IFDIR:
        e4_inode_set_links(in, 2);
        err = e4_dir_init(&h, in, dir->ino);
        break;
    case E4_S_IFLNK:
        e4_inode_set_links(in, 1);
        err = write_target(&h, in, a->target, a->target_len, tblk);
        break;
    case E4_S_IFCHR:
    case E4_S_IFBLK:
        e4_inode_set_links(in, 1);
        if (a->rdev_major < 256 && a->rdev_minor < 256) {
            r->i_block[0] = (a->rdev_major << 8) | a->rdev_minor;
            r->i_block[1] = 0;
        } else {
            r->i_block[0] = 0;
            r->i_block[1] = (a->rdev_minor & 0xff) | (a->rdev_major << 8) | ((a->rdev_minor & ~0xffu) << 12);
        }
        break;
    default:
        e4_inode_set_links(in, 1);
        break;
    }
    if (!err)
        err = e4_inode_write(&h, in);
    if (!err)
        err = e4_dir_add(&h, dir, name, len, in->ino, e4_mode_to_ft(a->mode));
    if (err) {
        e4_inode_discard(&h, in);
        in = NULL;
        goto out;
    }
    if (type == E4_S_IFDIR)
        dir_link_inc(dir);
    e4_inode_touch(dir, E4_T_MTIME | E4_T_CTIME);
    err = e4_inode_write(&h, dir);
out:
    err = e4_tx_end_err(&h, err);
    if (err) {
        e4_iput(in);
        in = NULL;
        if (e4_retry_nospc(fs, err, &nospc_retried))
            goto retry_create;
        e4_os_free(tblk);
        return err;
    }
    e4_os_free(tblk);
    *out = in;
    return 0;
}

/* Removes one of in's links. After the last one it becomes an orphan until nobody refers to it
 * any more. */
static int drop_link(struct e4_tx *h, struct e4_inode *in) {
    if (e4_is_dir(in))
        e4_inode_set_links(in, 0);
    else if (e4_inode_links(in) > 0)
        e4_inode_set_links(in, e4_inode_links(in) - 1);
    e4_inode_touch(in, E4_T_CTIME);
    int err = 0;
    if (e4_inode_links(in) == 0)
        err = e4_orphan_add(h, in);
    if (!err)
        err = e4_inode_write(h, in);
    return err;
}

int e4_link(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, struct e4_inode *victim) {
    struct e4_fs *fs = dir->fs;
    struct e4_tx h;
    uint32_t found;
    int err = check_dir(dir);
    if (!err)
        err = check_name(dir, name, len);
    if (err)
        return err;
    if (e4_is_dir(in))
        return E4_ERR_PERM;
    if (in->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    if (e4_inode_links(in) == 0)
        return E4_ERR_NOENT;
    if (e4_inode_links(in) >= E4_LINK_MAX)
        return E4_ERR_MLINK;
    err = e4_lookup(dir, name, len, &found, NULL);
    if (err && err != E4_ERR_NOENT)
        return err;
    if (err)
        victim = NULL;
    else if (!victim || victim->ino != found)
        return victim ? E4_ERR_NOENT : E4_ERR_EXIST;
    else if (victim == in)
        return 0; /* both names already refer to the same inode */
    else if (e4_is_dir(victim))
        return E4_ERR_ISDIR;
    else if (victim->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    bool nospc_retried = false;
    do {
        err = e4_tx_begin(fs, NAMEI_CREDITS * 2, &h);
        if (err)
            return err;
        if (victim) {
            err = e4_dir_set(&h, dir, name, len, in->ino, e4_mode_to_ft(in->mode));
            if (!err)
                err = drop_link(&h, victim);
        } else
            err = e4_dir_add(&h, dir, name, len, in->ino, e4_mode_to_ft(in->mode));
        if (!err) {
            e4_inode_set_links(in, e4_inode_links(in) + 1);
            e4_inode_touch(in, E4_T_CTIME);
            err = e4_inode_write(&h, in);
        }
        if (!err) {
            e4_inode_touch(dir, E4_T_MTIME | E4_T_CTIME);
            err = e4_inode_write(&h, dir);
        }
        err = e4_tx_end_err(&h, err);
    } while (e4_retry_nospc(fs, err, &nospc_retried));
    return err;
}

int e4_unlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in) {
    struct e4_fs *fs = dir->fs;
    struct e4_tx h;
    uint32_t ino;
    int err = check_dir(dir);
    if (err)
        return err;
    if (dot_or_dotdot(name, len))
        return E4_ERR_INVAL;
    if (in->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    if (in->ino == E4_ROOT_INO || in->ino < fs->first_ino)
        return E4_ERR_BUSY;
    if (e4_is_dir(in)) {
        err = e4_dir_empty(in);
        if (err)
            return err;
    }
    err = e4_lookup(dir, name, len, &ino, NULL);
    if (err)
        return err;
    if (ino != in->ino)
        return E4_ERR_NOENT;
    err = e4_tx_begin(fs, NAMEI_CREDITS, &h);
    if (err)
        return err;
    err = e4_dir_remove(&h, dir, name, len, &ino);
    if (!err)
        err = drop_link(&h, in);
    if (!err) {
        if (e4_is_dir(in))
            dir_link_dec(dir);
        e4_inode_touch(dir, E4_T_MTIME | E4_T_CTIME);
        err = e4_inode_write(&h, dir);
    }
    return e4_tx_end_err(&h, err);
}

/* Whether dir is anc or somewhere below it. Follows ".." up to the root. */
static int is_below(struct e4_inode *dir, struct e4_inode *anc) {
    struct e4_fs *fs = dir->fs;
    uint32_t ino = dir->ino;
    for (unsigned depth = 0; depth < 4096; depth++) {
        if (ino == anc->ino)
            return 1;
        if (ino == E4_ROOT_INO)
            return 0;
        struct e4_inode *d;
        int err = e4_iget(fs, ino, &d);
        if (err)
            return err;
        uint32_t parent;
        err = e4_lookup(d, "..", 2, &parent, NULL);
        e4_iput(d);
        if (err)
            return err;
        if (parent == ino)
            return 0;
        ino = parent;
    }
    return e4_corrupt(fs, "directory loop", dir->ino);
}

static bool same_folded(struct e4_inode *dir, const char *a, unsigned al, const char *b, unsigned bl) {
    if (!e4_dir_casefolded(dir))
        return false;
    char *buf = e4_os_alloc(2 * E4_CF_MAX);
    if (!buf)
        return false;
    int na = e4_casefold(dir->fs, a, al, buf, E4_CF_MAX);
    int nb = e4_casefold(dir->fs, b, bl, buf + E4_CF_MAX, E4_CF_MAX);
    bool r = na >= 0 && na == nb && !e4_memcmp(buf, buf + E4_CF_MAX, (size_t)na);
    e4_os_free(buf);
    return r;
}

int e4_rename(struct e4_inode *odir, const char *oname, unsigned olen, struct e4_inode *src, struct e4_inode *ndir,
              const char *nname, unsigned nlen, struct e4_inode *victim, unsigned flags) {
    struct e4_fs *fs = odir->fs;
    struct e4_tx h;
    uint32_t ino;
    int err;

    err = check_dir(odir);
    if (!err && ndir != odir)
        err = check_dir(ndir);
    if (!err && dot_or_dotdot(oname, olen))
        err = E4_ERR_INVAL;
    if (!err)
        err = check_name(ndir, nname, nlen);
    if (err)
        return err;
    if (src->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return E4_ERR_PERM;
    err = e4_lookup(odir, oname, olen, &ino, NULL);
    if (err)
        return err;
    if (ino != src->ino)
        return E4_ERR_NOENT;

    /* In a casefolded directory, renaming "a" to "A" keeps the same entry. */
    bool recase = odir == ndir && same_folded(odir, oname, olen, nname, nlen);
    if (recase && olen == nlen && !e4_memcmp(oname, nname, olen))
        return 0;
    if (e4_is_dir(src) && ndir != odir) {
        int r = is_below(ndir, src);
        if (r < 0)
            return r;
        if (r)
            return E4_ERR_INVAL;
    }
    err = e4_lookup(ndir, nname, nlen, &ino, NULL);
    if (err && err != E4_ERR_NOENT)
        return err;
    bool exists = !err && !recase;
    if (exists) {
        if (flags & E4_RENAME_NOREPLACE)
            return E4_ERR_EXIST;
        if (!victim || victim->ino != ino)
            return victim ? E4_ERR_NOENT : E4_ERR_EXIST;
        /* If the file already has the new name as well, Linux does nothing. As on NTFS, we remove the
         * old name. */
        if (victim == src && (e4_is_dir(src) || e4_inode_links(src) < 2))
            return E4_ERR_CORRUPT;
        if (victim->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
            return E4_ERR_PERM;
        if (e4_is_dir(src) != e4_is_dir(victim))
            return e4_is_dir(src) ? E4_ERR_NOTDIR : E4_ERR_ISDIR;
        if (e4_is_dir(victim)) {
            err = e4_dir_empty(victim);
            if (err)
                return err;
        }
    } else
        victim = NULL;

    bool nospc_retried = false;
retry_rename:
    err = e4_tx_begin(fs, NAMEI_CREDITS * 2, &h);
    if (err)
        return err;
    unsigned ft = e4_mode_to_ft(src->mode);
    /* Prepare both directories first. If an inline directory needs a block and the volume is
     * full, the file would otherwise end up with both names. */
    err = e4_dir_add_prepare(&h, ndir);
    if (!err && odir != ndir)
        err = e4_dir_add_prepare(&h, odir);
    if (err)
        goto out;
    if (recase) {
        /* Remove the old name first, as both names fold to the same entry. */
        err = e4_dir_remove(&h, odir, oname, olen, NULL);
        if (!err) {
            err = e4_dir_add(&h, ndir, nname, nlen, src->ino, ft);
            if (err)
                e4_dir_add(&h, odir, oname, olen, src->ino, ft); /* try to keep the old name */
        }
    } else {
        if (victim == src)
            ; /* this name is already there */
        else if (victim)
            err = e4_dir_set(&h, ndir, nname, nlen, src->ino, ft);
        else
            err = e4_dir_add(&h, ndir, nname, nlen, src->ino, ft);
        if (!err)
            err = e4_dir_remove(&h, odir, oname, olen, NULL);
    }
    if (!err && victim) {
        err = drop_link(&h, victim);
        if (!err && e4_is_dir(victim))
            dir_link_dec(ndir);
    }
    if (!err && e4_is_dir(src) && odir != ndir) {
        err = e4_dir_set_parent(&h, src, ndir->ino);
        if (!err) {
            dir_link_dec(odir);
            dir_link_inc(ndir);
        }
    }
    if (!err) {
        e4_inode_touch(src, E4_T_CTIME);
        err = e4_inode_write(&h, src);
    }
    if (!err) {
        e4_inode_touch(odir, E4_T_MTIME | E4_T_CTIME);
        err = e4_inode_write(&h, odir);
    }
    if (!err && ndir != odir) {
        e4_inode_touch(ndir, E4_T_MTIME | E4_T_CTIME);
        err = e4_inode_write(&h, ndir);
    }
out:
    err = e4_tx_end_err(&h, err);
    if (e4_retry_nospc(fs, err, &nospc_retried))
        goto retry_rename;
    return err;
}

/* Flags that users can change, like EXT4_FL_USER_MODIFIABLE in Linux but without those that we
 * don't support. */
#define USER_FLAGS (E4_SECRM_FL | E4_UNRM_FL | E4_SYNC_FL | E4_IMMUTABLE_FL | E4_APPEND_FL | E4_NODUMP_FL | \
                    E4_NOATIME_FL | E4_NOTAIL_FL | E4_DIRSYNC_FL | E4_TOPDIR_FL | E4_PROJINHERIT_FL | E4_CASEFOLD_FL)

int e4_setattr(struct e4_inode *in, const struct e4_setattr *sa) {
    struct e4_fs *fs = in->fs;
    struct e4_tx h;
    int err = e4_writable(fs);
    if (err)
        return err;
    if ((in->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) && (sa->mask & ~(E4_SET_FLAGS | E4_SET_ATIME)))
        return E4_ERR_PERM;
    if (sa->mask & E4_SET_FLAGS) {
        uint32_t change = (in->flags ^ sa->flags) & USER_FLAGS;
        if (change & E4_CASEFOLD_FL) {
            if (!e4_is_dir(in) || !fs->cf_table)
                return E4_ERR_INVAL;
            err = e4_dir_empty(in);
            if (err)
                return err;
        }
    }
    if ((sa->mask & E4_SET_PROJID) && !e4_ro_compat(fs, E4_RO_COMPAT_PROJECT))
        return E4_ERR_UNSUPP;
    if ((sa->mask & E4_SET_PROJID) && (fs->inode_size <= E4_GOOD_OLD_INODE_SIZE ||
                                       !E4_FITS_IN_INODE(in->extra_isize, i_projid)))
        return E4_ERR_UNSUPP;
    bool nospc_retried = false;
retry:
    err = e4_tx_begin(fs, 8, &h);
    if (err)
        return err;
    struct e4_inode_raw *r = e4_raw(in);
    if (sa->mask & (E4_SET_UID | E4_SET_GID | E4_SET_PROJID)) {
        uint32_t uid = sa->mask & E4_SET_UID ? sa->uid : e4_inode_uid(in);
        uint32_t gid = sa->mask & E4_SET_GID ? sa->gid : e4_inode_gid(in);
        uint32_t pid = sa->mask & E4_SET_PROJID ? sa->projid : e4_inode_projid(in);
        err = e4_quota_prepare(&h, uid, gid, pid);
        if (!err)
            err = e4_quota_transfer(in, uid, gid, pid);
        if (err) {
            err = e4_tx_end_err(&h, err);
            if (e4_retry_nospc(fs, err, &nospc_retried))
                goto retry;
            return err;
        }
        r->i_uid = (uint16_t)uid;
        r->i_uid_high = (uint16_t)(uid >> 16);
        r->i_gid = (uint16_t)gid;
        r->i_gid_high = (uint16_t)(gid >> 16);
        if (sa->mask & E4_SET_PROJID)
            r->i_projid = pid;
    }
    if (sa->mask & E4_SET_MODE)
        in->mode = (uint16_t)((in->mode & E4_S_IFMT) | (sa->mode & 07777));
    if (sa->mask & E4_SET_FLAGS)
        in->flags = (in->flags & ~USER_FLAGS) | (sa->flags & USER_FLAGS);
    if (sa->mask & E4_SET_ATIME)
        e4_inode_set_time(in, E4_T_ATIME, &sa->atime);
    if (sa->mask & E4_SET_MTIME)
        e4_inode_set_time(in, E4_T_MTIME, &sa->mtime);
    if (sa->mask & E4_SET_CRTIME)
        e4_inode_set_time(in, E4_T_CRTIME, &sa->crtime);
    if (sa->mask & E4_SET_CTIME)
        e4_inode_set_time(in, E4_T_CTIME, &sa->ctime);
    else if (sa->mask & ~(E4_SET_ATIME | E4_SET_MTIME | E4_SET_CRTIME))
        e4_inode_touch(in, E4_T_CTIME);
    err = e4_inode_write(&h, in);
    return e4_tx_end_err(&h, err);
}

int e4_tick(struct e4_fs *fs) {
    int err = 0;
    if (fs->readonly)
        return 0;
    if (fs->mmp_block)
        err = e4_mmp_tick(fs);
    if (!err && e4_commit_due(fs))
        err = e4_commit(fs);
    else if (!err && e4_checkpoint_due(fs))
        err = e4_checkpoint(fs);
    return err;
}

/* Turns an empty file or directory called name in dir into a symlink to target. This is needed
 * as Windows creates the file or directory first and then sets its reparse point. */
int e4_make_symlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, const char *target,
                    unsigned tlen) {
    struct e4_fs *fs = in->fs;
    uint32_t found;
    bool was_dir = e4_is_dir(in);
    int err = e4_writable(fs);
    if (err)
        return err;
    if (was_dir) {
        if (in->ino == E4_ROOT_INO || in->ino < fs->first_ino)
            return E4_ERR_BUSY;
        err = e4_dir_empty(in);
        if (err)
            return err;
        /* A multi-block empty directory can't safely free block 0 before the transaction, and
         * freeing many blocks inside one transaction may not fit NAMEI_CREDITS. */
        if (in->size > fs->block_size)
            return E4_ERR_UNSUPP;
    } else if (!e4_is_reg(in) || in->size)
        return E4_ERR_INVAL;
    else if (e4_inode_links(in) > 1)
        return E4_ERR_UNSUPP;
    if (in->flags & (E4_INLINE_DATA_FL | E4_IMMUTABLE_FL | E4_APPEND_FL | E4_VERITY_FL | E4_ENCRYPT_FL))
        return E4_ERR_UNSUPP;
    if (!tlen || tlen >= fs->block_size || tlen >= 4096)
        return tlen ? E4_ERR_NAMETOOLONG : E4_ERR_INVAL;
    err = e4_lookup(dir, name, len, &found, NULL);
    if (!err && found != in->ino)
        err = E4_ERR_NOENT;
    if (err)
        return err;
    /* Free any blocks that fallocate left on a regular file. A directory's block is freed as
     * part of the change itself, as otherwise a crash in between would leave a directory without
     * any blocks. */
    if (!was_dir)
        err = e4_free_range(in, 0, UINT32_MAX);
    if (err)
        return err;
    struct e4_tx h;
    uint8_t *tblk = target_block(fs, target, tlen);
    if (!tblk && tlen >= sizeof(e4_raw(in)->i_block))
        return E4_ERR_NOMEM;
    /* The directory is gone before the block for the target has been allocated, so make sure
     * that there's one available. */
    if (was_dir) {
        err = e4_reserve_clusters(fs, 4);
        if (!err) {
            err = e4_have_clusters(fs, 4);
            if (err)
                e4_unreserve_clusters(fs, 4);
        }
        if (err) {
            e4_os_free(tblk);
            return err;
        }
    }
    bool nospc_retried = was_dir; /* we can't retry for a directory, but it already has its space */
retry_symlink:
    err = e4_tx_begin(fs, NAMEI_CREDITS, &h);
    if (err) {
        if (was_dir)
            e4_unreserve_clusters(fs, 4);
        e4_os_free(tblk);
        return err;
    }
    /* The last step changes the type of the entry, so make sure that an inline directory gets
     * its block now. */
    err = e4_dir_add_prepare(&h, dir);
    if (err) {
        if (was_dir)
            e4_unreserve_clusters(fs, 4);
        err = e4_tx_end_err(&h, err);
        if (e4_retry_nospc(fs, err, &nospc_retried))
            goto retry_symlink;
        e4_os_free(tblk);
        return err;
    }
    if (was_dir) {
        uint32_t budget = 1u << 20;
        if (in->flags & E4_EXTENTS_FL)
            err = e4_ext_remove(&h, in, 0, UINT32_MAX, &budget);
        else
            err = e4_ind_remove(&h, in, 0, UINT32_MAX, &budget);
        if (err > 0)
            err = 0;
    }
    if (was_dir && !err) {
        in->flags &= ~E4_INDEX_FL;
        e4_inode_set_links(in, 1);
        dir_link_dec(dir);
        e4_inode_touch(dir, E4_T_MTIME | E4_T_CTIME);
        err = e4_inode_write(&h, dir);
        if (!err)
            err = e4_dir_count_dec(&h, in->ino);
    }
    if (!err) {
        /* If the target can't be stored, leave the file as it was. */
        uint16_t old_mode = in->mode;
        uint32_t old_flags = in->flags;
        uint32_t old_block[E4_N_BLOCKS];
        e4_memcpy(old_block, e4_raw(in)->i_block, sizeof(old_block));
        in->mode = (uint16_t)(E4_S_IFLNK | 0777);
        e4_raw(in)->i_mode = in->mode;
        if (was_dir)
            e4_unreserve_clusters(fs, 4);
        err = write_target(&h, in, target, tlen, tblk);
        if (err && !was_dir) {
            in->mode = old_mode;
            e4_raw(in)->i_mode = old_mode;
            in->flags = old_flags;
            e4_memcpy(e4_raw(in)->i_block, old_block, sizeof(old_block));
            e4_inode_set_size(in, 0);
        } else if (err) {
            /* Something else got the last block after all. Leave an empty file. This isn't what
             * was asked for, but it's better than a directory without blocks. */
            in->mode = (uint16_t)(E4_S_IFREG | 0644);
            e4_raw(in)->i_mode = in->mode;
            e4_inode_set_size(in, 0);
            int e = e4_inode_write(&h, in);
            if (!e)
                e = e4_dir_set(&h, dir, name, len, in->ino, e4_mode_to_ft(in->mode));
            if (e)
                err = e; /* the change is incomplete, see e4_tx_end_err */
        }
    } else if (was_dir)
        e4_unreserve_clusters(fs, 4);
    if (!err) {
        e4_inode_touch(in, E4_T_CTIME);
        err = e4_inode_write(&h, in);
    }
    if (!err)
        err = e4_dir_set(&h, dir, name, len, in->ino, e4_mode_to_ft(in->mode));
    err = e4_tx_end_err(&h, err);
    if (e4_retry_nospc(fs, err, &nospc_retried))
        goto retry_symlink;
    e4_os_free(tblk);
    return err;
}
