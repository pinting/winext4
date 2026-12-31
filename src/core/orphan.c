/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Orphans, based on Linux fs/ext4/orphan.c. These are inodes which have lost their last name
 * while still open, and files which are being truncated. They're either in a linked list, which
 * starts at s_last_orphan and continues through i_dtime, or with orphan_file in the slots of a
 * special file. Each block of that ends with a magic number and a checksum. When mounting after
 * a crash we delete the unlinked inodes, and truncate the others to their size. */

#include "e4_int.h"

/* ------------------------------------------------------------------------
 * The orphan file
 * ------------------------------------------------------------------------ */

/* see ext4_orphan_file_block_csum_verify in Linux, this uses the physical block number */
static uint32_t of_csum(struct e4_fs *fs, uint64_t pblk, const uint8_t *data) {
    uint64_t b = pblk;
    uint32_t c = e4_crc32c(fs->orphan_file->csum_seed, &b, 8);
    return e4_crc32c(c, data, fs->orphan_per_block * 4);
}

static int of_block(struct e4_fs *fs, uint32_t lblk, struct e4_buf **out) {
    struct e4_map m;
    int err = e4_bmap(fs->orphan_file, lblk, 1, &m);
    if (err)
        return err;
    if (m.kind != E4_MAP_DATA)
        return e4_corrupt(fs, "hole in the orphan file", lblk);
    err = e4_bread(fs, m.pblk, out);
    if (err)
        return err;
    /* take the lock, as another thread might be changing a slot and the checksum */
    e4_os_mutex_lock(fs->orphan_lock);
    if (!(e4_buf_flags(*out) & E4_BUF_VERIFIED)) {
        const struct e4_orphan_block_tail *t = (const void *)((*out)->data + fs->block_size - sizeof(*t));
        if (t->ob_magic != E4_ORPHAN_BLOCK_MAGIC || (fs->csum && t->ob_checksum != of_csum(fs, m.pblk, (*out)->data))) {
            e4_os_mutex_unlock(fs->orphan_lock);
            e4_brelse(*out);
            *out = NULL;
            return e4_corrupt(fs, "orphan file block", lblk);
        }
        __atomic_or_fetch(&(*out)->flags, E4_BUF_VERIFIED, __ATOMIC_RELAXED);
    }
    e4_os_mutex_unlock(fs->orphan_lock);
    return 0;
}

static int of_set(struct e4_tx *h, uint32_t slot, uint32_t ino) {
    struct e4_fs *fs = h->fs;
    uint32_t lblk = slot / fs->orphan_per_block, at = slot % fs->orphan_per_block;
    struct e4_buf *b;
    int err = of_block(fs, lblk, &b);
    if (err)
        return err;
    /* Two orphans in the same block can change at the same time. With large blocks they're all
     * in block 0. Without the lock, the last checksum to be stored might be one calculated
     * before the other slot was written. */
    e4_os_mutex_lock(fs->orphan_lock);
    e4_memcpy(b->data + at * 4, &ino, 4);
    struct e4_orphan_block_tail *t = (void *)(b->data + fs->block_size - sizeof(*t));
    if (fs->csum)
        t->ob_checksum = of_csum(fs, b->blk, b->data);
    e4_os_mutex_unlock(fs->orphan_lock);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    return err;
}

int e4_orphan_init(struct e4_fs *fs) {
    if (!(fs->compat & E4_COMPAT_ORPHAN_FILE) || !fs->sb.s_orphan_file_inum)
        return 0;
    fs->orphan_lock = e4_os_mutex_new();
    if (!fs->orphan_lock)
        return E4_ERR_NOMEM;
    int err = e4_iget(fs, fs->sb.s_orphan_file_inum, &fs->orphan_file);
    if (err)
        return err;
    fs->orphan_per_block = (fs->block_size - (uint32_t)sizeof(struct e4_orphan_block_tail)) / 4;
    /* Linux refuses larger ones as well, and mke2fs doesn't create any */
    if (!e4_is_reg(fs->orphan_file) || fs->orphan_file->size >> fs->block_bits > E4_ORPHAN_FILE_MAX_BLOCKS)
        return e4_corrupt(fs, "orphan file size", fs->orphan_file->ino);
    uint32_t blocks = (uint32_t)(fs->orphan_file->size >> fs->block_bits);
    fs->orphan_slots = blocks * fs->orphan_per_block;
    fs->orphan_used = e4_os_zalloc((fs->orphan_slots + 7) / 8 + 1);
    if (!fs->orphan_used)
        return E4_ERR_NOMEM;
    if (!(fs->ro_compat & E4_RO_COMPAT_ORPHAN_PRESENT))
        return 0;
    for (uint32_t l = 0; l < blocks; l++) {
        struct e4_buf *b;
        err = of_block(fs, l, &b);
        if (err)
            return err;
        for (uint32_t i = 0; i < fs->orphan_per_block; i++)
            if (e4_le32(b->data + i * 4)) {
                uint32_t s = l * fs->orphan_per_block + i;
                fs->orphan_used[s >> 3] |= (uint8_t)(1u << (s & 7));
            }
        e4_brelse(b);
    }
    return 0;
}

void e4_orphan_free(struct e4_fs *fs) {
    e4_iput(fs->orphan_file);
    fs->orphan_file = NULL;
    e4_os_free(fs->orphan_used);
    fs->orphan_used = NULL;
    if (fs->orphan_lock)
        e4_os_mutex_free(fs->orphan_lock);
    fs->orphan_lock = NULL;
}

/* ------------------------------------------------------------------------
 * Adding and removing
 * ------------------------------------------------------------------------ */

int e4_orphan_add(struct e4_tx *h, struct e4_inode *in) {
    struct e4_fs *fs = h->fs;
    int err;

    if (in->on_orphan)
        return 0;
    e4_os_lock_excl(fs->sb_lock);
    if (fs->orphan_used) {
        for (uint32_t s = 0; s < fs->orphan_slots; s++) {
            if (fs->orphan_used[s >> 3] & (1u << (s & 7)))
                continue;
            fs->orphan_used[s >> 3] |= (uint8_t)(1u << (s & 7));
            if (!(fs->sb.s_feature_ro_compat & E4_RO_COMPAT_ORPHAN_PRESENT)) {
                fs->sb.s_feature_ro_compat |= E4_RO_COMPAT_ORPHAN_PRESENT;
                __atomic_or_fetch(&fs->ro_compat, E4_RO_COMPAT_ORPHAN_PRESENT, __ATOMIC_RELAXED);
                __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
            }
            e4_os_unlock(fs->sb_lock);
            err = of_set(h, s, in->ino);
            e4_os_lock_excl(fs->sb_lock);
            if (err) {
                fs->orphan_used[s >> 3] &= (uint8_t)~(1u << (s & 7));
                e4_os_unlock(fs->sb_lock);
                return err;
            }
            in->orph_slot = (int32_t)s;
            in->on_orphan = true;
            e4_os_unlock(fs->sb_lock);
            return 0;
        }
        /* If it's full, use the list, as Linux does. */
    }
    e4_raw(in)->i_dtime = fs->sb.s_last_orphan;
    fs->sb.s_last_orphan = in->ino;
    __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
    in->orph_prev = NULL;
    in->orph_next = fs->orphans;
    if (fs->orphans)
        fs->orphans->orph_prev = in;
    fs->orphans = in;
    in->on_orphan = true;
    e4_os_unlock(fs->sb_lock);
    h->dirtied++; /* the superblock is a part of this change, see e4_tx_end_err */
    return e4_inode_write(h, in);
}

/* Changes the link in another inode on the list. That inode might be in use, so change only this
 * field, under the lock that e4_inode_write uses for copying inodes. The caller holds sb_lock,
 * so that the list changes at the same time. Being on the list also means that the inode stays
 * in memory. */
static int set_link(struct e4_tx *h, struct e4_inode *in, uint32_t next) {
    struct e4_fs *fs = h->fs;
    uint64_t blk;
    uint32_t off;
    struct e4_buf *b;
    int err = e4_inode_loc(fs, in->ino, &blk, &off);
    if (!err)
        err = e4_bread(fs, blk, &b);
    if (err)
        return err;
    e4_lock *l = e4_bc_shard(fs, blk);
    e4_os_lock_excl(l);
    e4_raw(in)->i_dtime = next;
    ((struct e4_inode_raw *)(b->data + off))->i_dtime = next;
    e4_csum_inode_set(fs, in->csum_seed, b->data + off);
    e4_os_unlock(l);
    err = e4_tx_dirty(h, b);
    e4_brelse(b);
    return err;
}

int e4_orphan_del(struct e4_tx *h, struct e4_inode *in) {
    struct e4_fs *fs = h->fs;
    int err = 0;

    if (!in->on_orphan)
        return 0;
    if (in->orph_slot >= 0) {
        uint32_t s = (uint32_t)in->orph_slot;
        err = of_set(h, s, 0);
        if (err)
            return err;
        e4_os_lock_excl(fs->sb_lock);
        fs->orphan_used[s >> 3] &= (uint8_t)~(1u << (s & 7));
        e4_os_unlock(fs->sb_lock);
        in->orph_slot = -1;
        in->on_orphan = false;
        return 0;
    }
    e4_os_lock_excl(fs->sb_lock);
    uint32_t next = e4_raw(in)->i_dtime;
    struct e4_inode *prev = in->orph_prev;
    if (!prev) {
        fs->sb.s_last_orphan = next;
        __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
        fs->orphans = in->orph_next;
        h->dirtied++;
    } else {
        err = set_link(h, prev, next);
        if (err) {
            e4_os_unlock(fs->sb_lock);
            return err;
        }
        prev->orph_next = in->orph_next;
    }
    if (in->orph_next)
        in->orph_next->orph_prev = prev;
    in->orph_prev = in->orph_next = NULL;
    in->on_orphan = false;
    e4_raw(in)->i_dtime = 0;
    e4_os_unlock(fs->sb_lock);
    return e4_inode_write(h, in);
}

/* ------------------------------------------------------------------------
 * Recovery at mount
 * ------------------------------------------------------------------------ */

/* Finishes one orphan, which has to be the only entry of the in-memory list. */
static int finish(struct e4_fs *fs, struct e4_inode *in) {
    int err;
    if (e4_inode_links(in) == 0) {
        in->dying = true;
        err = e4_inode_evict(in);
        if (!err)
            E4_LOG("orphan inode %u deleted", in->ino);
        return err;
    }
    struct e4_tx h;
    if ((e4_is_reg(in) || e4_is_dir(in)) && !(in->flags & E4_INLINE_DATA_FL)) {
        uint64_t from = (in->size + fs->block_size - 1) >> fs->block_bits;
        err = e4_free_range(in, (uint32_t)e4_min(from, (uint64_t)UINT32_MAX), UINT32_MAX);
        if (err)
            return err;
    }
    err = e4_tx_begin(fs, 8, &h);
    if (err)
        return err;
    err = e4_tx_end_err(&h, e4_orphan_del(&h, in));
    if (!err)
        E4_LOG("orphan inode %u truncated to %llu bytes", in->ino, (unsigned long long)in->size);
    return err;
}

int e4_orphan_recover(struct e4_fs *fs) {
    int err = 0;
    unsigned n = 0;
    bool left = false; /* set if there were orphans we couldn't read, which stay where they are */

    /* As in Linux, don't free anything on a volume that has errors. A damaged inode could have the
     * blocks of another file. e2fsck deals with the orphans as well. */
    if ((fs->mount_state & E4_ERROR_FS) && (fs->sb.s_last_orphan || (fs->ro_compat & E4_RO_COMPAT_ORPHAN_PRESENT))) {
        E4_WARN("the volume has errors: its orphans are left for e2fsck");
        return 0;
    }

    while (fs->sb.s_last_orphan && !err) {
        uint32_t ino = fs->sb.s_last_orphan;
        if (++n > fs->inodes_count || ino < fs->first_ino || ino > fs->inodes_count) {
            E4_WARN("orphan list is damaged at inode %u: left for e2fsck", ino);
            e4_corrupt(fs, "orphan list", ino);
            fs->sb.s_last_orphan = 0;
            __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
            break;
        }
        struct e4_inode *in;
        err = e4_iget_flags(fs, ino, true, &in);
        if (err == E4_ERR_NOMEM || err == E4_ERR_IO) {
            /* This is because of memory or I/O. Keep the list for the next mount, as otherwise
             * these inodes would never be freed. */
            E4_WARN("orphan inode %u can't be read now (%s): left for the next mount", ino, e4_strerror(err));
            left = true;
            err = 0;
            break;
        }
        if (err) {
            E4_WARN("orphan inode %u is damaged or free (%s): orphan list dropped", ino, e4_strerror(err));
            fs->sb.s_last_orphan = 0;
            __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
            err = 0;
            break;
        }
        in->on_orphan = true;
        in->orph_prev = in->orph_next = NULL;
        fs->orphans = in;
        err = finish(fs, in);
        if (fs->orphans == in) {
            fs->orphans = NULL;
            in->on_orphan = false;
        }
        e4_iput(in);
    }
    for (uint32_t s = 0; !err && fs->orphan_used && s < fs->orphan_slots; s++) {
        if (!(fs->orphan_used[s >> 3] & (1u << (s & 7))))
            continue;
        struct e4_buf *b;
        err = of_block(fs, s / fs->orphan_per_block, &b);
        if (err)
            break;
        uint32_t ino = e4_le32(b->data + (s % fs->orphan_per_block) * 4);
        e4_brelse(b);
        struct e4_inode *in;
        int ierr = ino < fs->first_ino || ino > fs->inodes_count ? E4_ERR_CORRUPT : e4_iget_flags(fs, ino, true, &in);
        if (ierr == E4_ERR_NOMEM || ierr == E4_ERR_IO) {
            E4_WARN("orphan inode %u can't be read now (%s): left for the next mount", ino, e4_strerror(ierr));
            left = true;
            continue;
        }
        if (ierr) {
            struct e4_tx h;
            E4_WARN("orphan file slot %u names a bad inode %u: cleared", s, ino);
            err = e4_tx_begin(fs, 4, &h);
            if (!err) {
                err = of_set(&h, s, 0);
                fs->orphan_used[s >> 3] &= (uint8_t)~(1u << (s & 7));
                err = e4_tx_end_err(&h, err);
            }
            continue;
        }
        in->on_orphan = true;
        in->orph_slot = (int32_t)s;
        err = finish(fs, in);
        e4_iput(in);
    }
    if (!err && !left && (fs->sb.s_feature_ro_compat & E4_RO_COMPAT_ORPHAN_PRESENT)) {
        e4_os_lock_excl(fs->sb_lock);
        fs->sb.s_feature_ro_compat &= ~E4_RO_COMPAT_ORPHAN_PRESENT;
        __atomic_and_fetch(&fs->ro_compat, ~(uint32_t)E4_RO_COMPAT_ORPHAN_PRESENT, __ATOMIC_RELAXED);
        __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELAXED);
        e4_os_unlock(fs->sb_lock);
    }
    return err;
}
