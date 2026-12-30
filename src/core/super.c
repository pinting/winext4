/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The superblock and group descriptors: probing, deciding which features are supported, mounting
 * and unmounting. The checks follow Linux's ext4_fill_super() and ext4_check_descriptors()
 * (fs/ext4/super.c). */

#include "e4_int.h"

/* define this to build a read-only version */
#ifndef E4_WRITE_SUPPORT
#define E4_WRITE_SUPPORT 1
#endif

uint64_t e4_sb_blocks(const struct e4_super *sb) {
    uint64_t v = sb->s_blocks_count_lo;
    if (sb->s_feature_incompat & E4_INCOMPAT_64BIT)
        v |= (uint64_t)sb->s_blocks_count_hi << 32;
    return v;
}

uint64_t e4_sb_free_blocks(const struct e4_super *sb) {
    uint64_t v = sb->s_free_blocks_count_lo;
    if (sb->s_feature_incompat & E4_INCOMPAT_64BIT)
        v |= (uint64_t)sb->s_free_blocks_count_hi << 32;
    return v;
}

uint64_t e4_sb_r_blocks(const struct e4_super *sb) {
    uint64_t v = sb->s_r_blocks_count_lo;
    if (sb->s_feature_incompat & E4_INCOMPAT_64BIT)
        v |= (uint64_t)sb->s_r_blocks_count_hi << 32;
    return v;
}

static bool is_power_of(uint32_t x, uint32_t base) {
    uint32_t n = base;
    while (n < x)
        n *= base;
    return n == x;
}

static bool sb_has_super(const struct e4_super *sb, uint32_t group) {
    if (group == 0)
        return true;
    if (sb->s_feature_compat & E4_COMPAT_SPARSE_SUPER2)
        return group == sb->s_backup_bgs[0] || group == sb->s_backup_bgs[1];
    if (group <= 1 || !(sb->s_feature_ro_compat & E4_RO_COMPAT_SPARSE_SUPER))
        return true;
    if (!(group & 1))
        return false;
    return is_power_of(group, 3) || is_power_of(group, 5) || is_power_of(group, 7);
}

bool e4_group_has_super(struct e4_fs *fs, uint32_t group) {
    return sb_has_super(&fs->sb, group);
}

uint64_t e4_group_first_block(struct e4_fs *fs, uint32_t group) {
    return (uint64_t)group * fs->blocks_per_group + fs->first_data_block;
}

/* ------------------------------------------------------------------------
 * Group descriptors
 * ------------------------------------------------------------------------ */

struct e4_group_desc *e4_gd(struct e4_fs *fs, uint32_t group) {
    uint32_t blk = group / fs->desc_per_block, idx = group % fs->desc_per_block;
    return (struct e4_group_desc *)(fs->gdt[blk]->data + (size_t)idx * fs->desc_size);
}

#define GD_FIELD64(name, lo, hi)                                                    \
    uint64_t name(struct e4_fs *fs, const struct e4_group_desc *gd) {               \
        uint64_t v = gd->lo;                                                        \
        if (fs->desc_size >= E4_DESC_SIZE_64)                                       \
            v |= (uint64_t)gd->hi << 32;                                            \
        return v;                                                                   \
    }
#define GD_FIELD32(name, lo, hi)                                                    \
    uint32_t name(struct e4_fs *fs, const struct e4_group_desc *gd) {               \
        uint32_t v = gd->lo;                                                        \
        if (fs->desc_size >= E4_DESC_SIZE_64)                                       \
            v |= (uint32_t)gd->hi << 16;                                            \
        return v;                                                                   \
    }

GD_FIELD64(e4_gd_block_bitmap, bg_block_bitmap_lo, bg_block_bitmap_hi)
GD_FIELD64(e4_gd_inode_bitmap, bg_inode_bitmap_lo, bg_inode_bitmap_hi)
GD_FIELD64(e4_gd_inode_table, bg_inode_table_lo, bg_inode_table_hi)
GD_FIELD32(e4_gd_free_blocks, bg_free_blocks_count_lo, bg_free_blocks_count_hi)
GD_FIELD32(e4_gd_free_inodes, bg_free_inodes_count_lo, bg_free_inodes_count_hi)
GD_FIELD32(e4_gd_used_dirs, bg_used_dirs_count_lo, bg_used_dirs_count_hi)
/* called without a lock, see gd_set_itable_unused */
uint32_t e4_gd_itable_unused(struct e4_fs *fs, const struct e4_group_desc *gd) {
    uint32_t v = __atomic_load_n((uint16_t *)(void *)&gd->bg_itable_unused_lo, __ATOMIC_ACQUIRE);
    if (fs->desc_size >= E4_DESC_SIZE_64)
        v |= (uint32_t)__atomic_load_n((uint16_t *)(void *)&gd->bg_itable_unused_hi, __ATOMIC_ACQUIRE) << 16;
    return v;
}

/* Returns the location of descriptor block nr, like descriptor_loc in Linux. */
static uint64_t desc_loc(struct e4_fs *fs, uint32_t nr) {
    /* The block containing the primary superblock. This isn't first_data_block, which is 0 with
     * bigalloc. */
    uint64_t sb_block = fs->block_size == 1024 ? 1 : 0;
    uint32_t group = fs->desc_per_block * nr;
    unsigned has_super = 0;

    if (!(fs->incompat & E4_INCOMPAT_META_BG) || nr < fs->sb.s_first_meta_bg)
        return sb_block + nr + 1;
    if (e4_group_has_super(fs, group))
        has_super = 1;
    if (fs->block_size == 1024 && nr == 0 && fs->first_data_block == 0)
        has_super++;
    return e4_group_first_block(fs, group) + has_super;
}

static void gdt_release(struct e4_fs *fs) {
    if (fs->gdt) {
        for (uint32_t i = 0; i < fs->gdt_blocks; i++)
            if (fs->gdt[i]) {
                /* blocks replayed into memory stay pinned until the cache is freed */
                if (!(fs->gdt[i]->flags & E4_BUF_OVERLAY))
                    __atomic_and_fetch(&fs->gdt[i]->flags, ~E4_BUF_PINNED, __ATOMIC_RELAXED);
                e4_brelse(fs->gdt[i]);
            }
        e4_os_free(fs->gdt);
        fs->gdt = NULL;
    }
    e4_os_free(fs->gdt_loc);
    fs->gdt_loc = NULL;
    e4_os_free(fs->meta);
    fs->meta = NULL;
    fs->meta_count = 0;
}

static int gdt_load(struct e4_fs *fs, char *why, size_t why_len) {
    int err;

    fs->gdt = e4_os_zalloc(fs->gdt_blocks * sizeof(*fs->gdt));
    fs->gdt_loc = e4_os_zalloc(fs->gdt_blocks * sizeof(*fs->gdt_loc));
    if (!fs->gdt || !fs->gdt_loc)
        return E4_ERR_NOMEM;
    for (uint32_t i = 0; i < fs->gdt_blocks; i++) {
        fs->gdt_loc[i] = desc_loc(fs, i);
        err = e4_bread(fs, fs->gdt_loc[i], &fs->gdt[i]);
        if (err) {
            e4_snprintf(why, why_len, "can't read group descriptor block %llu", (unsigned long long)fs->gdt_loc[i]);
            return err;
        }
        __atomic_or_fetch(&fs->gdt[i]->flags, E4_BUF_PINNED, __ATOMIC_RELAXED);
    }

    /* as in Linux's ext4_check_descriptors */
    bool flex = fs->incompat & E4_INCOMPAT_FLEX_BG;
    uint64_t first = fs->first_data_block;
    for (uint32_t g = 0; g < fs->groups; g++) {
        struct e4_group_desc *gd = e4_gd(fs, g);
        uint64_t last = (g == fs->groups - 1 || flex) ? fs->blocks - 1 : first + fs->blocks_per_group - 1;
        uint64_t bb = e4_gd_block_bitmap(fs, gd), ib = e4_gd_inode_bitmap(fs, gd), it = e4_gd_inode_table(fs, gd);
        if (bb < first || bb > last || ib < first || ib > last || it < first ||
            it + fs->inode_blocks_per_group - 1 > last || it + fs->inode_blocks_per_group - 1 < it) {
            e4_snprintf(why, why_len, "group %u's bitmaps or inode table lie outside the group", g);
            return e4_corrupt(fs, "group descriptor", g);
        }
        if ((fs->csum || fs->gdt_csum) && gd->bg_checksum != e4_csum_gd(fs, g, gd)) {
            e4_corrupt(fs, "group descriptor checksum", g);
            if (!fs->readonly) {
                fs->readonly = true;
                e4_snprintf(fs->ro_reason, sizeof(fs->ro_reason), "group %u's descriptor checksum is wrong", g);
            }
        }
        if (!flex)
            first += fs->blocks_per_group;
    }
    /* Linux doesn't mount these at all. Reading does no harm, but we mustn't write to them. */
    uint64_t overlap = UINT64_MAX;
    err = e4_meta_ranges(fs, &overlap);
    if (!err && overlap != UINT64_MAX) {
        e4_corrupt(fs, "group descriptors that overlap", overlap);
        if (!fs->readonly) {
            fs->readonly = true;
            e4_snprintf(fs->ro_reason, sizeof(fs->ro_reason), "two parts of the metadata are both at block %llu",
                        (unsigned long long)overlap);
        }
    }
    return err;
}

int e4_corrupt(struct e4_fs *fs, const char *what, uint64_t where) {
    __atomic_add_fetch(&fs->corrupt_count, 1, __ATOMIC_RELAXED);
    E4_ERR("corruption: %s (%llu)", what, (unsigned long long)where);
    e4_os_corrupt(fs->dev, what, where);
    if (!fs->readonly) {
        /* gets recorded in the superblock by the next commit, like __ext4_error in Linux */
        fs->err_what = what;
        fs->err_where = where;
        __atomic_store_n(&fs->err_pending, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&fs->sb_dirty, 1, __ATOMIC_RELEASE);
        /* The free space information might be wrong from now on, so don't discard anything. */
        __atomic_store_n(&fs->discard, false, __ATOMIC_RELAXED);
        /* errors=remount-ro or panic, as set by tune2fs -e: stop writing */
        if (fs->running && (fs->sb.s_errors == E4_ERRORS_RO || fs->sb.s_errors == E4_ERRORS_PANIC))
            e4_write_failed(fs, E4_ERR_CORRUPT, "reading damaged metadata (errors=remount-ro)");
    }
    return E4_ERR_CORRUPT;
}

/* Copies the counters and error records into the superblock in memory. Called with sb_lock held. */
void e4_super_update(struct e4_fs *fs) {
    int64_t sec;
    uint32_t nsec;
    e4_os_now(&sec, &nsec);
    if (fs->alloc_lock) {
        e4_os_lock_shared(fs->alloc_lock);
        uint64_t freeb = e4_min(fs->free_clusters << fs->cluster_bits, fs->blocks);
        fs->sb.s_free_blocks_count_lo = (uint32_t)freeb;
        if (fs->incompat & E4_INCOMPAT_64BIT)
            fs->sb.s_free_blocks_count_hi = (uint32_t)(freeb >> 32);
        fs->sb.s_free_inodes_count = (uint32_t)fs->free_inodes;
        e4_os_unlock(fs->alloc_lock);
    }
    if (__atomic_exchange_n(&fs->err_pending, 0, __ATOMIC_ACQ_REL)) {
        struct e4_super *sb = &fs->sb;
        sb->s_state |= E4_ERROR_FS;
        sb->s_error_count++;
        if (!sb->s_first_error_time) {
            sb->s_first_error_time = (uint32_t)sec;
            sb->s_first_error_time_hi = (uint8_t)(sec >> 32);
            sb->s_first_error_block = fs->err_where;
            e4_memset(sb->s_first_error_func, 0, sizeof(sb->s_first_error_func));
            e4_strlcpy((char *)sb->s_first_error_func, fs->err_what ? fs->err_what : "?", sizeof(sb->s_first_error_func));
            sb->s_first_error_errcode = 117; /* EUCLEAN, which is what Linux records for corruption */
        }
        sb->s_last_error_time = (uint32_t)sec;
        sb->s_last_error_time_hi = (uint8_t)(sec >> 32);
        sb->s_last_error_block = fs->err_where;
        e4_memset(sb->s_last_error_func, 0, sizeof(sb->s_last_error_func));
        e4_strlcpy((char *)sb->s_last_error_func, fs->err_what ? fs->err_what : "?", sizeof(sb->s_last_error_func));
        sb->s_last_error_errcode = 117;
        fs->mount_state |= E4_ERROR_FS;
    }
    fs->sb.s_wtime = (uint32_t)sec;
    fs->sb.s_wtime_hi = (uint8_t)(sec >> 32);
    fs->sb.s_kbytes_written = fs->kbytes_written;
}

/* ------------------------------------------------------------------------
 * Probing: feature policy
 * ------------------------------------------------------------------------ */

static void verdict(struct e4_probe *p, enum e4_verdict v, const char *why) {
    /* Keep the strictest verdict, REFUSE being stricter than RO. */
    if (p->verdict == E4_REFUSE || (p->verdict == E4_MOUNT_RO && v == E4_MOUNT_RO))
        return;
    p->verdict = v;
    e4_strlcpy(p->why, why, sizeof(p->why));
}

void e4_probe_super(const void *raw, uint64_t dev_size, struct e4_probe *p) {
    const struct e4_super *sb = raw;

    e4_memset(p, 0, sizeof(*p));
    if (sb->s_magic != E4_SUPER_MAGIC || sb->s_log_block_size > E4_MAX_BLOCK_LOG - E4_MIN_BLOCK_LOG ||
        sb->s_rev_level > 1)
        return;
    uint32_t bs = 1024u << sb->s_log_block_size;
    uint32_t isize = sb->s_rev_level == 0 ? E4_GOOD_OLD_INODE_SIZE : sb->s_inode_size;
    uint32_t cbits = (sb->s_feature_ro_compat & E4_RO_COMPAT_BIGALLOC) ? sb->s_log_cluster_size - sb->s_log_block_size : 0;
    uint64_t blocks = e4_sb_blocks(sb);

    if (isize < E4_GOOD_OLD_INODE_SIZE || isize > bs || (isize & (isize - 1)) ||
        sb->s_inodes_per_group == 0 || sb->s_inodes_per_group > bs * 8 || sb->s_blocks_per_group == 0 ||
        sb->s_blocks_per_group > (bs * 8) << (cbits > 30 ? 0 : cbits) || cbits > 16 ||
        blocks <= sb->s_first_data_block || sb->s_first_data_block > (bs == 1024 ? 1u : 0u) ||
        sb->s_inodes_count == 0 ||
        (sb->s_rev_level > 0 && (sb->s_first_ino < E4_GOOD_OLD_FIRST_INO || sb->s_first_ino > sb->s_inodes_count)))
        return;
    /* A block's group and its cluster's group have to be the same. */
    if ((sb->s_feature_ro_compat & E4_RO_COMPAT_BIGALLOC) &&
        (sb->s_clusters_per_group == 0 || sb->s_clusters_per_group > bs * 8 ||
         sb->s_blocks_per_group != (uint64_t)sb->s_clusters_per_group << cbits))
        return;
    e4_memcpy(p->uuid, sb->s_uuid, 16);
    if (sb->s_feature_ro_compat & E4_RO_COMPAT_METADATA_CSUM) {
        if (sb->s_checksum_type != E4_CRC32C_CHKSUM)
            return;
        p->bad_csum = sb->s_checksum != e4_csum_super(sb);
        if (p->bad_csum)
            return; /* Damaged, so leave it alone, unless mend_super can repair it. */
    }

    p->verdict = E4_MOUNT_RW;
    e4_memcpy(p->label, sb->s_volume_name, 16);
    p->label[16] = 0;
    p->block_size = bs;
    p->blocks = blocks;
    p->incompat = sb->s_feature_incompat;
    p->ro_compat = sb->s_feature_ro_compat;
    p->compat = sb->s_feature_compat;
    p->needs_recovery = sb->s_feature_incompat & E4_INCOMPAT_RECOVER;

    if (sb->s_feature_incompat & E4_INCOMPAT_JOURNAL_DEV) {
        verdict(p, E4_REFUSE, "an external journal device, not a file system");
        return;
    }
    if (sb->s_feature_incompat & ~E4_INCOMPAT_SUPP) {
        char why[96];
        e4_snprintf(why, sizeof(why), "unsupported incompatible features 0x%x", sb->s_feature_incompat & ~E4_INCOMPAT_SUPP);
        verdict(p, E4_REFUSE, why);
        return;
    }
    if (blocks > dev_size / bs) {
        verdict(p, E4_REFUSE, "the file system is larger than the device");
        return;
    }
    uint64_t groups = (blocks - sb->s_first_data_block + sb->s_blocks_per_group - 1) / sb->s_blocks_per_group;
    if (groups * sb->s_inodes_per_group != sb->s_inodes_count) {
        verdict(p, E4_REFUSE, "inode count doesn't match the groups");
        return;
    }
    if ((sb->s_feature_incompat & E4_INCOMPAT_64BIT) &&
        (sb->s_desc_size < E4_DESC_SIZE_64 || sb->s_desc_size > E4_MAX_DESC_SIZE || (sb->s_desc_size & (sb->s_desc_size - 1)))) {
        verdict(p, E4_REFUSE, "bad group descriptor size");
        return;
    }
    if ((sb->s_feature_incompat & E4_INCOMPAT_CASEFOLD) &&
        (sb->s_encoding != E4_ENC_UTF8_12_1 || (sb->s_encoding_flags & ~E4_ENC_STRICT_MODE_FL))) {
        verdict(p, E4_REFUSE, "unknown casefold encoding");
        return;
    }
    if ((sb->s_feature_incompat & E4_INCOMPAT_RECOVER) && !(sb->s_feature_compat & E4_COMPAT_HAS_JOURNAL)) {
        verdict(p, E4_REFUSE, "needs journal recovery but has no journal");
        return;
    }
    if ((sb->s_feature_compat & E4_COMPAT_HAS_JOURNAL) && sb->s_journal_inum == 0) {
        if (sb->s_feature_incompat & E4_INCOMPAT_RECOVER) {
            verdict(p, E4_REFUSE, "needs recovery from an external journal");
            return;
        }
        verdict(p, E4_MOUNT_RO, "the journal is on another device");
    }
    if (sb->s_feature_ro_compat & ~E4_RO_COMPAT_SUPP) {
        char why[96];
        e4_snprintf(why, sizeof(why), "unsupported read-only features 0x%x", sb->s_feature_ro_compat & ~E4_RO_COMPAT_SUPP);
        verdict(p, E4_MOUNT_RO, why);
    }
    if (sb->s_feature_ro_compat & E4_RO_COMPAT_READONLY)
        verdict(p, E4_MOUNT_RO, "marked read-only");
    if (!E4_WRITE_SUPPORT)
        verdict(p, E4_MOUNT_RO, "this build of the driver can't write");
}

/* ------------------------------------------------------------------------
 * Mount and unmount
 * ------------------------------------------------------------------------ */

int e4_super_write(struct e4_fs *fs) {
    uint32_t ss = fs->sector_size;
    uint64_t start = E4_SUPER_OFFSET / ss * ss;
    uint32_t len = (uint32_t)(((E4_SUPER_OFFSET + sizeof(struct e4_super) + ss - 1) / ss * ss) - start);
    uint8_t *buf;
    int err;

    if (fs->readonly)
        return E4_ERR_ROFS;
    if (fs->csum)
        fs->sb.s_checksum = e4_csum_super(&fs->sb);
    buf = e4_os_alloc(len);
    if (!buf)
        return E4_ERR_NOMEM;
    err = e4_os_read(fs->dev, start, buf, len);
    if (!err) {
        e4_memcpy(buf + (E4_SUPER_OFFSET - start), &fs->sb, sizeof(fs->sb));
        err = e4_os_write(fs->dev, start, buf, len, E4_IO_DURABLE);
    }
    e4_os_free(buf);
    return err;
}

/* Fills in the geometry from fs->sb, which has been probed already. */
static void geometry(struct e4_fs *fs) {
    const struct e4_super *sb = &fs->sb;

    fs->block_bits = 10 + sb->s_log_block_size;
    fs->block_size = 1u << fs->block_bits;
    fs->incompat = sb->s_feature_incompat;
    fs->ro_compat = sb->s_feature_ro_compat;
    fs->compat = sb->s_feature_compat;
    fs->cluster_bits = (fs->ro_compat & E4_RO_COMPAT_BIGALLOC) ? sb->s_log_cluster_size - sb->s_log_block_size : 0;
    fs->inode_size = sb->s_rev_level == 0 ? E4_GOOD_OLD_INODE_SIZE : sb->s_inode_size;
    fs->first_ino = sb->s_rev_level == 0 ? E4_GOOD_OLD_FIRST_INO : sb->s_first_ino;
    fs->inodes_per_group = sb->s_inodes_per_group;
    fs->blocks_per_group = sb->s_blocks_per_group;
    fs->clusters_per_group = (fs->ro_compat & E4_RO_COMPAT_BIGALLOC) ? sb->s_clusters_per_group : sb->s_blocks_per_group;
    fs->desc_size = (fs->incompat & E4_INCOMPAT_64BIT) ? sb->s_desc_size : E4_DESC_SIZE_32;
    fs->desc_per_block = fs->block_size / fs->desc_size;
    fs->first_data_block = sb->s_first_data_block;
    fs->blocks = e4_sb_blocks(sb);
    fs->groups = (uint32_t)((fs->blocks - fs->first_data_block + fs->blocks_per_group - 1) / fs->blocks_per_group);
    fs->gdt_blocks = (fs->groups + fs->desc_per_block - 1) / fs->desc_per_block;
    fs->inodes_count = sb->s_inodes_count;
    fs->inode_blocks_per_group = (uint32_t)(((uint64_t)fs->inodes_per_group * fs->inode_size + fs->block_size - 1) >> fs->block_bits);
    fs->csum = fs->ro_compat & E4_RO_COMPAT_METADATA_CSUM;
    fs->gdt_csum = !fs->csum && (fs->ro_compat & E4_RO_COMPAT_GDT_CSUM);
    if (fs->incompat & E4_INCOMPAT_CSUM_SEED)
        fs->csum_seed = sb->s_checksum_seed;
    else
        fs->csum_seed = e4_crc32c(~0u, sb->s_uuid, 16);
    e4_memcpy(fs->hash_seed, sb->s_hash_seed, sizeof(fs->hash_seed));
    fs->def_hash = sb->s_def_hash_version;
    fs->hash_unsigned = sb->s_flags & E4_FLAGS_UNSIGNED_HASH;
    fs->min_extra_isize = sb->s_min_extra_isize;
    fs->want_extra_isize = sb->s_want_extra_isize;
}

/* A power cut while writing the superblock can leave one of its sectors old and the other one
 * new. The counters are in the first half and the checksum is at the end of the second. Both
 * halves are then valid, but the checksum doesn't match them. The journal has a complete copy,
 * but we need the superblock to find the journal.
 *
 * So do what e2fsck does and compare it with a backup. The backup has to be valid and match in
 * all fields that never change while a volume is mounted. If the volume has only one group, and
 * so no backups, use the checksum of its first descriptor. That one lies within a single sector
 * and depends on the volume's checksum seed. e4_probe_super checks that the geometry makes
 * sense. The checksum is only corrected in *sb. The replay or the mount writes it to disk. */
static bool same_volume(const struct e4_super *a, const struct e4_super *b) {
    const uint32_t ro_changes = E4_RO_COMPAT_LARGE_FILE | E4_RO_COMPAT_ORPHAN_PRESENT | E4_RO_COMPAT_DIR_NLINK | E4_RO_COMPAT_EXTRA_ISIZE;

#define SAME(f) (a->f == b->f)
    return !e4_memcmp(a->s_uuid, b->s_uuid, sizeof(a->s_uuid)) &&
           !e4_memcmp(a->s_hash_seed, b->s_hash_seed, sizeof(a->s_hash_seed)) &&
           !((a->s_feature_incompat ^ b->s_feature_incompat) & ~E4_INCOMPAT_RECOVER) &&
           !((a->s_feature_ro_compat ^ b->s_feature_ro_compat) & ~ro_changes) &&
           !((a->s_feature_compat ^ b->s_feature_compat) & ~E4_COMPAT_EXT_ATTR) && SAME(s_rev_level) &&
           SAME(s_inodes_count) && SAME(s_blocks_count_lo) && SAME(s_blocks_count_hi) && SAME(s_first_data_block) &&
           SAME(s_log_block_size) && SAME(s_log_cluster_size) && SAME(s_blocks_per_group) && SAME(s_clusters_per_group) &&
           SAME(s_inodes_per_group) && SAME(s_first_ino) && SAME(s_inode_size) && SAME(s_desc_size) &&
           SAME(s_reserved_gdt_blocks) && SAME(s_first_meta_bg) && SAME(s_log_groups_per_flex) && SAME(s_mkfs_time) &&
           SAME(s_def_hash_version) && SAME(s_journal_inum) && SAME(s_journal_dev) && SAME(s_mmp_block) &&
           SAME(s_checksum_type) && SAME(s_checksum_seed) && SAME(s_orphan_file_inum) && SAME(s_usr_quota_inum) &&
           SAME(s_grp_quota_inum) && SAME(s_prj_quota_inum) && SAME(s_encoding) && SAME(s_encoding_flags);
#undef SAME
}

/* If the disk is encrypted with CBC in sectors of 4096 bytes, the tear also garbles the 16 bytes
 * after it. In the superblock that's the start of the mount options, which Linux would refuse to
 * mount with. Takes them from the backup, or if there is none, removes them if they aren't text. */
static void mend_mount_opts(struct e4_super *sb, const struct e4_super *backup) {
    bool ended = false, garbled = false;

    for (uint32_t i = 0; i < sizeof(sb->s_mount_opts); i++) {
        uint8_t c = sb->s_mount_opts[i];
        if (!c)
            ended = true;
        else if (ended || c <= ' ' || c > '~')
            garbled = true;
    }
    if (!garbled)
        return;
    if (backup)
        e4_memcpy(sb->s_mount_opts, backup->s_mount_opts, sizeof(sb->s_mount_opts));
    else
        e4_memset(sb->s_mount_opts, 0, sizeof(sb->s_mount_opts));
}

static int mend_super(void *dev, uint32_t sector_size, uint64_t dev_size, struct e4_super *sb) {
    struct e4_fs *fs = e4_os_zalloc(sizeof(*fs)); /* only used for its geometry */
    uint8_t *buf = NULL;
    uint32_t len = 0;
    int err = E4_ERR_CORRUPT;

    if (!fs)
        return E4_ERR_NOMEM;
    e4_memcpy(&fs->sb, sb, sizeof(*sb));
    /* e4_probe_super has already checked everything that geometry() divides by */
    if (((sb->s_feature_incompat & E4_INCOMPAT_64BIT) && (sb->s_desc_size < E4_DESC_SIZE_64 || sb->s_desc_size > E4_MAX_DESC_SIZE)) ||
        e4_sb_blocks(sb) > dev_size >> (10 + sb->s_log_block_size))
        goto out;
    geometry(fs);
    len = fs->block_size;
    if (len < sector_size)
        goto out;
    buf = e4_os_alloc(len);
    if (!buf) {
        err = E4_ERR_NOMEM;
        goto out;
    }
    if (fs->groups == 1) {
        const struct e4_group_desc *gd = (const struct e4_group_desc *)buf;
        if (!e4_os_read(dev, desc_loc(fs, 0) << fs->block_bits, buf, len) && gd->bg_inode_table_lo &&
            gd->bg_checksum == e4_csum_gd(fs, 0, gd)) {
            mend_mount_opts(sb, NULL);
            err = 0;
        }
        goto out;
    }
    bool two = sb->s_feature_compat & E4_COMPAT_SPARSE_SUPER2;
    const uint32_t at[3] = {two ? sb->s_backup_bgs[0] : 1, two ? sb->s_backup_bgs[1] : 3, two ? 0 : 5};
    for (int i = 0; i < 3 && err; i++) {
        const struct e4_super *b = (const struct e4_super *)buf;
        if (at[i] == 0 || at[i] >= fs->groups)
            continue;
        if (!e4_os_read(dev, e4_group_first_block(fs, at[i]) << fs->block_bits, buf, len) && b->s_magic == E4_SUPER_MAGIC &&
            b->s_checksum_type == E4_CRC32C_CHKSUM && b->s_checksum == e4_csum_super(b) && same_volume(sb, b)) {
            mend_mount_opts(sb, b);
            err = 0;
        }
    }
out:
    if (!err)
        sb->s_checksum = e4_csum_super(sb);
    e4_os_free(buf);
    e4_os_free(fs);
    return err;
}

static const char damaged[] = "the superblock is damaged, and nothing vouches for the rest of it (e2fsck may repair it)";

/* Reads the superblock (bytes 1024 to 2047) in whole device sectors, and repairs it if possible. */
static int load_super(void *dev, uint32_t sector_size, uint64_t dev_size, struct e4_super *out, struct e4_probe *p, bool *mended) {
    uint32_t len = e4_max(sector_size, 4096u);
    uint8_t *buf = e4_os_alloc(len);
    int err;

    *mended = false;
    if (!buf)
        return E4_ERR_NOMEM;
    err = e4_os_read(dev, 0, buf, len);
    if (!err)
        e4_memcpy(out, buf + E4_SUPER_OFFSET, sizeof(*out));
    e4_os_free(buf);
    if (err)
        return err;
    e4_probe_super(out, dev_size, p);
    if (!p->bad_csum)
        return 0;
    err = mend_super(dev, sector_size, dev_size, out);
    if (err == E4_ERR_NOMEM)
        return err;
    if (!err) {
        *mended = true;
        e4_probe_super(out, dev_size, p);
        return 0;
    }
    p->verdict = E4_REFUSE;
    e4_strlcpy(p->why, damaged, sizeof(p->why));
    return 0;
}

int e4_probe_dev(void *dev, uint64_t dev_size, uint32_t sector_size, struct e4_probe *out) {
    struct e4_super *sb = e4_os_alloc(sizeof(*sb));
    bool mended;
    int err;

    e4_memset(out, 0, sizeof(*out));
    if (!sb)
        return E4_ERR_NOMEM;
    err = load_super(dev, sector_size, dev_size, sb, out, &mended);
    e4_os_free(sb);
    return err;
}

static int read_super(struct e4_fs *fs, struct e4_probe *p) {
    bool mended;
    int err = load_super(fs->dev, fs->sector_size, fs->dev_size, &fs->sb, p, &mended);

    if (!err && mended)
        E4_WARN("the superblock was only half written when the power went: put right");
    return err;
}

static void fs_free(struct e4_fs *fs) {
    e4_orphan_free(fs);
    e4_quota_free(fs);
    e4_jw_free(fs);
    e4_tx_free(fs);
    e4_alloc_free(fs);
    gdt_release(fs);
    /* Free the inodes left in the table. These are cached inodes without references, plus any
     * left behind by a failed mount or by an unmount with open files. */
    for (uint32_t i = 0; fs->ihash && i <= fs->ihash_mask; i++) {
        struct e4_inode *in = fs->ihash[i];
        while (in) {
            struct e4_inode *n = in->hnext;
            e4_os_lock_free(in->lock);
            e4_os_free(in->raw);
            e4_os_free(in);
            in = n;
        }
        fs->ihash[i] = NULL;
    }
    e4_bc_free(fs);
    e4_dxc_free(fs);
    if (fs->dxc_lock)
        e4_os_mutex_free(fs->dxc_lock);
    if (fs->xattr_lock)
        e4_os_mutex_free(fs->xattr_lock);
    if (fs->icache_lock)
        e4_os_mutex_free(fs->icache_lock);
    e4_os_free(fs->ihash);
    if (fs->sb_lock)
        e4_os_lock_free(fs->sb_lock);
    e4_os_free(fs);
}

/* Stops writing for the rest of the mount. */
static void go_readonly(struct e4_fs *fs, const char *why) {
    e4_mmp_stop(fs);
    e4_jw_free(fs);
    fs->readonly = true;
    e4_strlcpy(fs->ro_reason, why, sizeof(fs->ro_reason));
    E4_WARN("read-only: %s", why);
}

/* Multiple mount protection. This has to happen before anything is written, as a volume mounted
 * by another system looks like one whose journal needs replaying. */
static int mount_mmp(struct e4_fs *fs) {
    struct e4_probe p;
    int err = e4_mmp_start(fs, fs->ro_reason, sizeof(fs->ro_reason));

    if (err && err != E4_ERR_NOMEM) {
        E4_WARN("read-only: %s", fs->ro_reason);
        fs->readonly = true;
        fs->discard = false;
        return 0;
    }
    if (err || !fs->mmp_block)
        return err;
    /* Read the superblock again, as another system might still have been using the volume the
     * first time. */
    err = read_super(fs, &p);
    if (err)
        return err;
    if (p.verdict != E4_MOUNT_RW || fs->sb.s_log_block_size != (uint32_t)(fs->block_bits - 10))
        return E4_ERR_BUSY;
    geometry(fs);
    return 0;
}

/* The read-write part of mounting: journal writer, allocator, orphans and mount state. */
static int mount_rw(struct e4_fs *fs, const struct e4_mount_opts *opts) {
    char reason[96] = "";
    int err;

    if (opts && opts->commit_sec)
        fs->commit_ms = opts->commit_sec * 1000;
    err = e4_tx_init(fs);
    if (!err)
        err = e4_alloc_init(fs);
    if (err)
        return err;
    err = e4_jw_init(fs, reason, sizeof(reason));
    if (!err)
        err = e4_quota_init(fs, reason, sizeof(reason));
    if (!err) {
        err = e4_orphan_init(fs);
        if (err)
            e4_snprintf(reason, sizeof(reason), "the orphan file is damaged");
    }
    if (err == E4_ERR_NOMEM)
        return err;
    if (err) {
        go_readonly(fs, reason[0] ? reason : e4_strerror(err));
        return 0;
    }

    /* as in Linux's ext4_setup_super */
    int64_t sec;
    uint32_t nsec;
    e4_os_now(&sec, &nsec);
    e4_os_lock_excl(fs->sb_lock);
    fs->mount_state = fs->sb.s_state;
    if (!(fs->sb.s_state & E4_VALID_FS))
        E4_WARN("mounting a volume that wasn't checked after an unclean shutdown (e2fsck recommended)");
    if (fs->sb.s_state & E4_ERROR_FS)
        E4_WARN("the volume has errors recorded (e2fsck recommended)");
    if (!fs->jw)
        fs->sb.s_state &= ~E4_VALID_FS;
    fs->sb.s_mnt_count++;
    fs->sb.s_mtime = (uint32_t)sec;
    fs->sb.s_mtime_hi = (uint8_t)(sec >> 32);
    if (fs->jw) {
        fs->sb.s_feature_incompat |= E4_INCOMPAT_RECOVER;
        fs->incompat |= E4_INCOMPAT_RECOVER;
    }
    fs->kbytes_written = fs->sb.s_kbytes_written;
    e4_super_update(fs);
    err = e4_super_write(fs);
    e4_os_unlock(fs->sb_lock);
    if (err == E4_ERR_NOMEM)
        return err;
    if (err) {
        e4_write_failed(fs, err, "writing the superblock");
        go_readonly(fs, "the superblock can't be written");
        return 0;
    }
    err = e4_orphan_recover(fs);
    if (!err)
        err = e4_commit(fs);
    if (err && err != E4_ERR_NOMEM) {
        E4_WARN("finishing orphans failed (%s)", e4_strerror(err));
        err = 0; /* The volume stays mounted, and a write error has already made it read-only. */
    }
    return err;
}

int e4_mount(void *dev, uint64_t dev_size, uint32_t sector_size, const struct e4_mount_opts *opts,
             struct e4_fs **out, char *why, size_t why_len) {
    struct e4_probe p;
    struct e4_fs *fs;
    int err;
    char dummy[8];

    if (!why) {
        why = dummy;
        why_len = sizeof(dummy);
    }
    why[0] = 0;
    e4_crc_init();
    fs = e4_os_zalloc(sizeof(*fs));
    if (!fs)
        return E4_ERR_NOMEM;
    fs->dev = dev;
    fs->dev_size = dev_size;
    fs->sector_size = sector_size ? sector_size : 512;
    fs->sb_lock = e4_os_lock_new();
    fs->icache_lock = e4_os_mutex_new();
    fs->dxc_lock = e4_os_mutex_new();
    fs->xattr_lock = e4_os_mutex_new();
    fs->ihash_mask = 4095;
    fs->lru_max = 4096;
    fs->ihash = e4_os_zalloc((fs->ihash_mask + 1) * sizeof(*fs->ihash));
    if (!fs->sb_lock || !fs->icache_lock || !fs->dxc_lock || !fs->xattr_lock || !fs->ihash) {
        err = E4_ERR_NOMEM;
        goto fail;
    }

    err = read_super(fs, &p);
    if (err) {
        e4_snprintf(why, why_len, "can't read the superblock");
        goto fail;
    }
    if (p.verdict == E4_NOT_EXT4 || p.verdict == E4_REFUSE) {
        e4_strlcpy(why, p.verdict == E4_NOT_EXT4 ? "no ext4 superblock" : p.why, why_len);
        err = p.verdict == E4_NOT_EXT4 ? E4_ERR_INVAL : E4_ERR_UNSUPP;
        goto fail;
    }
    if (fs->sector_size > (1024u << fs->sb.s_log_block_size)) {
        e4_snprintf(why, why_len, "the block size is smaller than the device's sectors");
        err = E4_ERR_UNSUPP;
        goto fail;
    }
    geometry(fs);
    fs->readonly = (opts && opts->readonly) || p.verdict == E4_MOUNT_RO;
    fs->discard = !fs->readonly && !(opts && opts->nodiscard);
    if (p.verdict == E4_MOUNT_RO)
        e4_strlcpy(fs->ro_reason, p.why, sizeof(fs->ro_reason));
    else if (fs->readonly)
        e4_strlcpy(fs->ro_reason, "mounted read-only", sizeof(fs->ro_reason));
    if (!fs->readonly) {
        err = mount_mmp(fs);
        if (err)
            goto fail;
    }

    uint64_t cache = (opts && opts->cache_mb ? opts->cache_mb : 64) * 1024ull * 1024;
    uint32_t nbuf = (uint32_t)e4_max(cache >> fs->block_bits, 512ull);
    err = e4_bc_init(fs, nbuf + fs->gdt_blocks);
    if (err)
        goto fail;
    err = gdt_load(fs, why, why_len);
    if (err)
        goto fail;

    if ((fs->compat & E4_COMPAT_HAS_JOURNAL) && (fs->incompat & E4_INCOMPAT_RECOVER)) {
        err = e4_journal_recover(fs, why, why_len);
        if (err)
            goto fail;
        if (fs->readonly) /* it became read-only in the meantime because of fast commits */
            e4_mmp_stop(fs);
        /* The replay might have changed the superblock and descriptors. */
        struct e4_buf *sbb = NULL;
        uint64_t sbblk = E4_SUPER_OFFSET >> fs->block_bits;
        uint32_t sboff = E4_SUPER_OFFSET & (fs->block_size - 1);
        if (fs->overlay_count && (sbb = e4_bc_overlay(fs, sbblk))) {
            e4_memcpy(&fs->sb, sbb->data + sboff, sizeof(fs->sb));
            e4_brelse(sbb);
        } else if (!fs->overlay_count) {
            err = read_super(fs, &p);
            if (err)
                goto fail;
        }
        struct e4_probe p2;
        e4_probe_super(&fs->sb, dev_size, &p2);
        if (p2.verdict == E4_NOT_EXT4 || p2.verdict == E4_REFUSE ||
            fs->sb.s_log_block_size != (uint32_t)(fs->block_bits - 10)) {
            e4_snprintf(why, why_len, "the superblock replayed from the journal is bad");
            err = e4_corrupt(fs, "replayed superblock", 0);
            goto fail;
        }
        geometry(fs);
        if (!fs->readonly) {
            fs->sb.s_feature_incompat &= ~E4_INCOMPAT_RECOVER;
            fs->incompat &= ~E4_INCOMPAT_RECOVER;
            err = e4_super_write(fs);
            if (err)
                goto fail;
        }
        gdt_release(fs);
        e4_bc_shrink(fs, true);
        err = gdt_load(fs, why, why_len);
        if (err)
            goto fail;
    }

    if (fs->incompat & E4_INCOMPAT_CASEFOLD) {
        err = e4_cf_init(fs);
        if (err) {
            e4_snprintf(why, why_len, "casefold tables unavailable");
            goto fail;
        }
    }

    struct e4_inode *root;
    err = e4_iget(fs, E4_ROOT_INO, &root);
    if (err) {
        e4_snprintf(why, why_len, "can't read the root directory (%s)", e4_strerror(err));
        goto fail;
    }
    bool dir = e4_is_dir(root);
    e4_iput(root);
    if (!dir) {
        e4_snprintf(why, why_len, "the root inode isn't a directory");
        err = e4_corrupt(fs, "root inode", E4_ROOT_INO);
        goto fail;
    }

    if (!fs->readonly) {
        err = mount_rw(fs, opts);
        if (err) {
            e4_snprintf(why, why_len, "%s", e4_strerror(err));
            goto fail;
        }
    }

    if (fs->readonly)
        e4_strlcpy(why, fs->ro_reason, why_len);
    E4_LOG("mounted %s: %llu blocks of %u bytes, %u groups, features 0x%x/0x%x/0x%x%s%s", fs->readonly ? "read-only" : "read-write",
           (unsigned long long)fs->blocks, fs->block_size, fs->groups, fs->compat, fs->incompat, fs->ro_compat,
           fs->readonly ? ": " : "", fs->readonly ? fs->ro_reason : "");
    *out = fs;
    return 0;

fail:
    if (!why[0])
        e4_strlcpy(why, e4_strerror(err), why_len);
    e4_mmp_stop(fs);
    fs_free(fs);
    return err;
}

static bool orphan_file_used(struct e4_fs *fs) {
    if (!fs->orphan_used)
        return false;
    for (uint32_t i = 0; i < (fs->orphan_slots + 7) / 8; i++)
        if (fs->orphan_used[i])
            return true;
    return false;
}

/* Commits and marks the volume as clean, with the state it had before the mount and no recovery
 * needed. Unlinked inodes that are still open stay on the orphan list for the next mount. */
static int write_clean(struct e4_fs *fs) {
    int err = E4_ERR_BUSY;

    /* Repeat until there's nothing left to commit, and hold commit_lock from then on. If the
     * volume were marked clean with a transaction in its log, that transaction would be lost. */
    for (int i = 0; i < 16; i++) {
        err = e4_commit(fs);
        if (!err)
            err = e4_checkpoint(fs);
        e4_os_lock_excl(fs->commit_lock);
        if (err || fs->write_error || !e4_tx_unclean(fs))
            break;
        e4_os_unlock(fs->commit_lock);
        err = E4_ERR_BUSY;
    }
    if (err == E4_ERR_BUSY)
        e4_os_lock_excl(fs->commit_lock);
    if (!err && !fs->write_error) {
        e4_os_lock_excl(fs->sb_lock);
        e4_super_update(fs);
        fs->sb.s_state = fs->mount_state | (fs->sb.s_state & E4_ERROR_FS);
        if (fs->jw)
            fs->sb.s_state |= E4_VALID_FS & fs->mount_state;
        else if (!(fs->sb.s_state & E4_ERROR_FS))
            fs->sb.s_state |= fs->mount_state & E4_VALID_FS;
        fs->sb.s_feature_incompat &= ~E4_INCOMPAT_RECOVER;
        fs->incompat &= ~E4_INCOMPAT_RECOVER;
        if (!fs->sb.s_last_orphan && !fs->orphans && !orphan_file_used(fs)) {
            fs->sb.s_feature_ro_compat &= ~E4_RO_COMPAT_ORPHAN_PRESENT;
            __atomic_and_fetch(&fs->ro_compat, ~(uint32_t)E4_RO_COMPAT_ORPHAN_PRESENT, __ATOMIC_RELAXED);
        }
        err = e4_super_write(fs);
        e4_os_unlock(fs->sb_lock);
    }
    e4_mmp_stop(fs);
    /* Nothing gets written after this. Any further change fails, as on a read-only volume. */
    fs->readonly = true;
    e4_os_unlock(fs->commit_lock);
    return err;
}

/* Called on shutdown to delete files that were deleted while still open, so that the volume has
 * no orphans. Anybody still using one is left with an empty inode that can't be changed. */
static void evict_deleted(struct e4_fs *fs) {
    for (;;) {
        struct e4_inode *in = NULL;
        e4_os_mutex_lock(fs->icache_lock);
        for (uint32_t i = 0; i <= fs->ihash_mask && !in; i++)
            for (in = fs->ihash[i]; in; in = in->hnext)
                if (in->on_orphan && !in->bad && e4_raw(in)->i_links_count == 0 && in->ino >= fs->first_ino)
                    break;
        if (in) {
            in->refs++;
            in->dying = true; /* freed here rather than by the last iput */
        }
        e4_os_mutex_unlock(fs->icache_lock);
        if (!in)
            return;
        e4_ilock_excl(in);
        int err = e4_inode_evict(in);
        e4_iunlock(in);
        if (err) {
            E4_WARN("inode %u: can't free it (%s); it stays an orphan", in->ino, e4_strerror(err));
            in->bad = true;
        }
        e4_iput(in);
    }
}

int e4_shutdown(struct e4_fs *fs) {
    if (fs->readonly || !fs->tx_lock)
        return 0;
    /* Wait for the inodes that are already being freed. The rest are up to us. */
    e4_os_mutex_lock(fs->icache_lock);
    fs->parking = true;
    while (fs->evicting) {
        e4_os_mutex_unlock(fs->icache_lock);
        e4_os_sleep_ms(1);
        e4_os_mutex_lock(fs->icache_lock);
    }
    e4_os_mutex_unlock(fs->icache_lock);
    /* Wait for open handles to finish. New ones are refused. */
    e4_os_lock_excl(fs->tx_lock);
    fs->closing = true;
    fs->closer = e4_os_self();
    e4_os_unlock(fs->tx_lock);
    evict_deleted(fs);
    e4_os_lock_excl(fs->tx_lock);
    fs->closer = NULL;
    e4_os_unlock(fs->tx_lock);
    int err = write_clean(fs);
    e4_snprintf(fs->ro_reason, sizeof(fs->ro_reason), "the system is shutting down");
    return err;
}

uint32_t e4_super_ident(const void *raw) {
    const struct e4_super *sb = raw;
    uint32_t c = e4_crc32c(~0u, sb->s_uuid, sizeof(sb->s_uuid));

    c = e4_crc32c(c, &sb->s_magic, sizeof(sb->s_magic));
    c = e4_crc32c(c, &sb->s_mkfs_time, sizeof(sb->s_mkfs_time));
    c = e4_crc32c(c, &sb->s_mtime, sizeof(sb->s_mtime));
    c = e4_crc32c(c, &sb->s_mnt_count, sizeof(sb->s_mnt_count));
    return e4_crc32c(c, &sb->s_lastcheck, sizeof(sb->s_lastcheck));
}

void e4_abandon(struct e4_fs *fs, const char *why) {
    if (fs->readonly || !fs->tx_lock)
        return;
    e4_os_lock_excl(fs->tx_lock);
    fs->closing = true;
    e4_os_unlock(fs->tx_lock);
    /* wait for any commit that's in progress */
    e4_os_lock_excl(fs->commit_lock);
    fs->readonly = true;
    e4_os_unlock(fs->commit_lock);
    e4_strlcpy(fs->ro_reason, why, sizeof(fs->ro_reason));
}

int e4_unmount(struct e4_fs *fs) {
    int err = 0;
    if (!fs->readonly && fs->tx_lock)
        err = write_clean(fs);
    e4_orphan_free(fs);
    e4_jw_free(fs);
    e4_quota_free(fs);
    if (fs->icount > fs->lru_count)
        E4_WARN("unmount with %u inodes still referenced", fs->icount - fs->lru_count);
    fs_free(fs);
    return err;
}

int e4_set_label(struct e4_fs *fs, const char *label, unsigned len) {
    int err = e4_writable(fs);
    if (err)
        return err;
    if (len > E4_LABEL_MAX)
        return E4_ERR_NAMETOOLONG;
    e4_os_lock_excl(fs->sb_lock);
    e4_memset(fs->sb.s_volume_name, 0, sizeof(fs->sb.s_volume_name));
    e4_memcpy(fs->sb.s_volume_name, label, len);
    fs->sb_dirty = 1;
    e4_os_unlock(fs->sb_lock);
    err = e4_commit(fs);
    if (err)
        return err;
    /* Also update the backups, as Linux does when changing the label. */
    uint8_t *blk = e4_os_alloc(fs->block_size);
    if (!blk)
        return E4_ERR_NOMEM;
    for (uint32_t g = 1; g < fs->groups && !err; g++) {
        if (!e4_group_has_super(fs, g))
            continue;
        uint64_t b = e4_group_first_block(fs, g);
        err = e4_dev_read(fs, b, 1, blk);
        if (err)
            break;
        struct e4_super *bs = (struct e4_super *)blk;
        if (bs->s_magic != E4_SUPER_MAGIC)
            continue; /* not a backup that we recognize, so leave it alone */
        e4_memcpy(bs->s_volume_name, fs->sb.s_volume_name, sizeof(bs->s_volume_name));
        if (fs->csum)
            bs->s_checksum = e4_csum_super(bs);
        err = e4_dev_write(fs, b, 1, blk, 0);
    }
    e4_os_free(blk);
    if (!err)
        err = e4_os_flush(fs->dev);
    return err;
}

bool e4_readonly(struct e4_fs *fs) { return fs->readonly || fs->write_error; }

void e4_statfs(struct e4_fs *fs, struct e4_statfs *st) {
    uint64_t free_clusters = 0, free_inodes = 0;

    e4_memset(st, 0, sizeof(*st));
    /* a writable mount counts them under alloc_lock */
    for (uint32_t g = 0; !fs->alloc_lock && g < fs->groups; g++) {
        struct e4_group_desc *gd = e4_gd(fs, g);
        free_clusters += e4_gd_free_blocks(fs, gd);
        free_inodes += e4_gd_free_inodes(fs, gd);
    }
    e4_os_lock_shared(fs->sb_lock);
    st->block_size = fs->block_size;
    st->cluster_size = fs->block_size << fs->cluster_bits;
    st->blocks = fs->blocks;
    if (fs->alloc_lock) {
        e4_os_lock_shared(fs->alloc_lock);
        uint64_t res = fs->reserved_clusters;
        free_clusters = fs->free_clusters;
        free_inodes = fs->free_inodes;
        e4_os_unlock(fs->alloc_lock);
        free_clusters = free_clusters > res ? free_clusters - res : 0;
    }
    st->free_blocks = e4_min(free_clusters << fs->cluster_bits, fs->blocks);
    uint64_t r = e4_held_back(fs) << fs->cluster_bits;
    st->avail_blocks = st->free_blocks > r ? st->free_blocks - r : 0;
    st->inodes = fs->inodes_count;
    st->free_inodes = free_inodes;
    e4_memcpy(st->uuid, fs->sb.s_uuid, 16);
    e4_memcpy(st->label, fs->sb.s_volume_name, 16);
    st->label[16] = 0;
    st->incompat = fs->incompat;
    st->ro_compat = __atomic_load_n(&fs->ro_compat, __ATOMIC_RELAXED);
    st->compat = fs->compat;
    st->readonly = fs->readonly;
    st->casefold = fs->incompat & E4_INCOMPAT_CASEFOLD;
    st->max_name = E4_NAME_LEN;
    e4_os_unlock(fs->sb_lock);
}
