/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Creates an empty ext4 filesystem, with 4 KiB blocks and the features that mkfs.ext4 has been
 * using by default for years, so that Linux and boot loaders of any age can use it.
 *
 * Everything belonging to the filesystem is at the beginning of a block group: the copies of the
 * superblock and descriptors, the bitmaps and inode tables of the next 16 groups (flex_bg), the
 * first directories and the journal. So for each group it's enough to know how many blocks are
 * in use.
 *
 * Bitmaps and inode tables that aren't in use yet are marked as uninitialized rather than written.
 * Whoever uses them first initializes them. */

#include <stdlib.h>
#include "format.h"
#include "../core/ondisk.h"
#include "../core/e4_crc.h"

#define BLOCK           E4_FORMAT_BLOCK
#define GROUP_BLOCKS    32768u                  /* as many as one bitmap has bits */
#define FLEX_LOG        4
#define FLEX_GROUPS     (1u << FLEX_LOG)
#define INODE_SIZE      256u
#define EXTRA_ISIZE     32u
#define BLOCK_INODES    (BLOCK / INODE_SIZE)
#define BLOCK_DESCS     (BLOCK / E4_DESC_SIZE_64)
#define LOST_FOUND_INO  11u
#define LOST_FOUND_BLOCKS 4u
#define LEAF_EXTENTS    ((BLOCK - sizeof(struct e4_extent_header)) / sizeof(struct e4_extent))
#define INODE_EXTENTS   4u
#define PIECE           (1u << 20)              /* size of a write */
#define JOURNAL_PIECE   1024u                   /* don't split the journal into smaller extents */

typedef struct {
    const e4_format_options *opts;
    const e4_format_device *dev;
    uint64_t blocks;
    uint32_t groups, inodes_per_group, table_blocks, desc_blocks;
    uint32_t csum_seed;
    uint32_t *used;                 /* number of blocks in use, for each group */
    struct e4_group_desc *descs;    /* desc_blocks blocks */
    uint8_t *zeros;                 /* PIECE bytes */
    uint8_t *block;                 /* for building a block */
    uint64_t root_block, lost_found_block;
    struct e4_extent journal[LEAF_EXTENTS];
    uint32_t journal_extents, journal_blocks;
    uint64_t journal_leaf;          /* 0 if the extents fit into the inode */
} formatter;

/* ------------------------------------------------------------------------
 * Layout
 * ------------------------------------------------------------------------ */

static bool is_power_of(uint32_t n, uint32_t base) {
    while (n % base == 0)
        n /= base;
    return n == 1;
}

/* Whether a group has a copy of the superblock and the descriptors (sparse_super). */
static bool has_super(uint32_t group) {
    return group <= 1 || is_power_of(group, 3) || is_power_of(group, 5) || is_power_of(group, 7);
}

static uint32_t group_size(const formatter *f, uint32_t group) {
    uint64_t left = f->blocks - (uint64_t)group * GROUP_BLOCKS;

    return left < GROUP_BLOCKS ? (uint32_t)left : GROUP_BLOCKS;
}

static uint32_t room(const formatter *f, uint32_t group) { return group_size(f, group) - f->used[group]; }

/* Number of groups that have their bitmaps and inode tables in this one. */
static uint32_t hosted_groups(const formatter *f, uint32_t group) {
    if (group % FLEX_GROUPS)
        return 0;
    return e4_min(f->groups - group, FLEX_GROUPS);
}

static uint32_t group_overhead(const formatter *f, uint32_t group) {
    return (has_super(group) ? 1 + f->desc_blocks : 0) + hosted_groups(f, group) * (2 + f->table_blocks);
}

/* Bytes per inode. Large volumes are used for large files. */
static uint32_t inode_ratio(uint64_t size) {
    if (size < 512ull << 20)
        return 8192;
    if (size < 4ull << 40)
        return 16384;
    return size < 16ull << 40 ? 32768 : 65536;
}

static uint32_t choose_journal_blocks(uint64_t blocks) {
    uint32_t size = 4096;

    if (blocks < 32768)
        return 1024;
    /* a 32nd to a 64th of the volume, up to 1 GiB */
    while (size < 262144 && (uint64_t)size * 64 <= blocks)
        size *= 2;
    return size;
}

static uint64_t take_blocks(formatter *f, uint32_t group, uint32_t count) {
    uint64_t block = (uint64_t)group * GROUP_BLOCKS + f->used[group];

    f->used[group] += count;
    return block;
}

static int set_dimensions(formatter *f) {
    uint64_t size = f->opts->size;
    uint32_t ratio = inode_ratio(size);

    if (size < E4_FORMAT_MIN_SIZE || size > E4_FORMAT_MAX_SIZE)
        return E4_FORMAT_SIZE;
    f->blocks = size / BLOCK;
    f->groups = (uint32_t)((f->blocks + GROUP_BLOCKS - 1) / GROUP_BLOCKS);
    f->inodes_per_group = (uint32_t)((uint64_t)GROUP_BLOCKS * BLOCK / ratio);
    if (f->groups == 1)
        f->inodes_per_group = (uint32_t)((size / ratio + 63) / 64 * 64);
    f->table_blocks = f->inodes_per_group / BLOCK_INODES;
    f->desc_blocks = (f->groups + BLOCK_DESCS - 1) / BLOCK_DESCS;

    /* leave out the last group if there's hardly any room apart from its own metadata */
    if (f->groups > 1 && group_size(f, f->groups - 1) < group_overhead(f, f->groups - 1) + 64) {
        f->groups--;
        f->blocks = (uint64_t)f->groups * GROUP_BLOCKS;
        f->desc_blocks = (f->groups + BLOCK_DESCS - 1) / BLOCK_DESCS;
    }
    return E4_FORMAT_OK;
}

/* Puts the journal in the middle of the volume, in extents that are as large as possible. */
static int place_journal(formatter *f) {
    uint32_t left = choose_journal_blocks(f->blocks), file_block = 0;
    uint32_t group = f->groups / 2 / FLEX_GROUPS * FLEX_GROUPS;

    f->journal_blocks = left;
    if (group + 1 < f->groups)
        group++; /* the first one has the inode tables */
    for (uint32_t i = 0; i < f->groups && left > 0; i++, group = (group + 1) % f->groups) {
        uint32_t count = e4_min(left, room(f, group));
        struct e4_extent *ex = &f->journal[f->journal_extents];

        if (count == 0 || (count < left && count < JOURNAL_PIECE) || f->journal_extents == LEAF_EXTENTS)
            continue;
        uint64_t start = take_blocks(f, group, count);
        ex->ee_block = file_block;
        ex->ee_len = (uint16_t)count; /* 32768 is the largest one for written extents */
        ex->ee_start_lo = (uint32_t)start;
        ex->ee_start_hi = (uint16_t)(start >> 32);
        f->journal_extents++;
        file_block += count;
        left -= count;
    }
    return left ? E4_FORMAT_SIZE : E4_FORMAT_OK;
}

static int lay_out(formatter *f) {
    int r;

    for (uint32_t g = 0; g < f->groups; g++) {
        uint32_t hosted = hosted_groups(f, g);

        if (has_super(g))
            f->used[g] = 1 + f->desc_blocks;
        if (!hosted)
            continue;
        uint64_t bitmaps = take_blocks(f, g, hosted * (2 + f->table_blocks));
        for (uint32_t i = 0; i < hosted; i++) {
            struct e4_group_desc *gd = &f->descs[g + i];
            uint64_t blocks = bitmaps + i, inodes = bitmaps + hosted + i;
            uint64_t table = bitmaps + 2 * hosted + (uint64_t)i * f->table_blocks;

            gd->bg_block_bitmap_lo = (uint32_t)blocks;
            gd->bg_block_bitmap_hi = (uint32_t)(blocks >> 32);
            gd->bg_inode_bitmap_lo = (uint32_t)inodes;
            gd->bg_inode_bitmap_hi = (uint32_t)(inodes >> 32);
            gd->bg_inode_table_lo = (uint32_t)table;
            gd->bg_inode_table_hi = (uint32_t)(table >> 32);
        }
    }
    if (room(f, 0) < 1 + LOST_FOUND_BLOCKS + 1)
        return E4_FORMAT_SIZE;
    f->root_block = take_blocks(f, 0, 1);
    f->lost_found_block = take_blocks(f, 0, LOST_FOUND_BLOCKS);
    r = place_journal(f);
    if (!r && f->journal_extents > INODE_EXTENTS) {
        uint32_t g = 0;

        while (g < f->groups && room(f, g) == 0)
            g++;
        if (g == f->groups)
            return E4_FORMAT_SIZE;
        f->journal_leaf = take_blocks(f, g, 1);
    }
    return r;
}

/* ------------------------------------------------------------------------
 * Writing
 * ------------------------------------------------------------------------ */

static int write_blocks(formatter *f, uint64_t block, const void *data, uint32_t count) {
    return f->dev->write(f->dev->ctx, block * BLOCK, data, (size_t)count * BLOCK) ? E4_FORMAT_IO : E4_FORMAT_OK;
}

static int write_zeros(formatter *f, uint64_t block, uint64_t count) {
    while (count > 0) {
        uint32_t n = (uint32_t)e4_min(count, (uint64_t)(PIECE / BLOCK));
        int r = write_blocks(f, block, f->zeros, n);

        if (r)
            return r;
        block += n;
        count -= n;
    }
    return E4_FORMAT_OK;
}

static int flush(formatter *f) { return f->dev->flush(f->dev->ctx) ? E4_FORMAT_IO : E4_FORMAT_OK; }

/* Clears the places where other filesystems, containers and RAID have their signatures, unless they
 * would be overwritten anyway. Otherwise the volume could later be taken for what it was before. */
static int wipe_signatures(formatter *f) {
    /* Btrfs' copies of its superblock, and the ones of a LUKS2 header with a large JSON area */
    static const uint64_t copies[] = { 1ull << 20, 2ull << 20, 4ull << 20, 64ull << 20, 256ull << 30 };
    const uint64_t end = f->opts->size / BLOCK, piece = PIECE / BLOCK;
    int r = write_zeros(f, 0, piece);

    for (unsigned i = 0; i < sizeof(copies) / sizeof(copies[0]) && !r; i++)
        if (copies[i] / BLOCK < end)
            r = write_zeros(f, copies[i] / BLOCK, 1);
    if (!r)
        r = write_zeros(f, end - piece, piece);
    return r ? r : flush(f);
}

/* ------------------------------------------------------------------------
 * Files
 * ------------------------------------------------------------------------ */

static uint32_t inode_seed(const formatter *f, uint32_t ino) {
    const uint32_t generation = 0;

    return e4_crc32c(e4_crc32c(f->csum_seed, &ino, 4), &generation, 4);
}

static void *start_block(formatter *f) {
    e4_memset(f->block, 0, BLOCK);
    return f->block;
}

/* Adds an entry at offset at. Returns the offset after it. */
static uint32_t add_name(uint8_t *block, uint32_t at, uint32_t ino, const char *name, bool last) {
    struct e4_dirent *de = (void *)(block + at);
    uint32_t len = 0;

    while (name[len])
        len++;
    de->inode = ino;
    de->name_len = (uint8_t)len;
    de->file_type = ino ? E4_FT_DIR : E4_FT_UNKNOWN;
    e4_memcpy(de->name, name, len);
    de->rec_len = (uint16_t)(last ? BLOCK - sizeof(struct e4_dirent_tail) - at : E4_DIR_REC_LEN(len));
    return at + de->rec_len;
}

static int write_dir_block(formatter *f, uint32_t ino, uint64_t block) {
    struct e4_dirent_tail *tail = (void *)(f->block + BLOCK - sizeof(*tail));

    tail->det_rec_len = sizeof(*tail);
    tail->det_reserved_ft = E4_FT_DIR_CSUM;
    tail->det_checksum = e4_crc32c(inode_seed(f, ino), f->block, BLOCK - sizeof(*tail));
    return write_blocks(f, block, f->block, 1);
}

static int write_directories(formatter *f) {
    uint8_t *b = start_block(f);
    uint32_t at = add_name(b, 0, E4_ROOT_INO, ".", false);
    int r;

    at = add_name(b, at, E4_ROOT_INO, "..", false);
    add_name(b, at, LOST_FOUND_INO, "lost+found", true);
    r = write_dir_block(f, E4_ROOT_INO, f->root_block);

    /* e2fsck needs empty blocks here, as it can't always allocate more */
    for (uint32_t i = 0; i < LOST_FOUND_BLOCKS && !r; i++) {
        b = start_block(f);
        at = 0;
        if (i == 0) {
            at = add_name(b, at, LOST_FOUND_INO, ".", false);
            add_name(b, at, E4_ROOT_INO, "..", true);
        } else
            add_name(b, at, 0, "", true);
        r = write_dir_block(f, LOST_FOUND_INO, f->lost_found_block + i);
    }
    return r;
}

static int write_journal(formatter *f) {
    struct jbd2_super *js;
    int r = E4_FORMAT_OK;

    /* The journal of an earlier filesystem might be in the same place, and must never be replayed. */
    for (uint32_t i = 0; i < f->journal_extents && !r; i++) {
        const struct e4_extent *ex = &f->journal[i];
        r = write_zeros(f, ex->ee_start_lo | (uint64_t)ex->ee_start_hi << 32, ex->ee_len);
    }
    if (r)
        return r;

    if (f->journal_leaf) {
        struct e4_extent_header *eh = start_block(f);
        const uint32_t tail = sizeof(*eh) + LEAF_EXTENTS * sizeof(struct e4_extent);

        eh->eh_magic = E4_EXT_MAGIC;
        eh->eh_entries = (uint16_t)f->journal_extents;
        eh->eh_max = LEAF_EXTENTS;
        e4_memcpy(eh + 1, f->journal, f->journal_extents * sizeof(struct e4_extent));
        uint32_t csum = e4_crc32c(inode_seed(f, E4_JOURNAL_INO), f->block, tail);
        e4_memcpy(f->block + tail, &csum, sizeof(csum));
        r = write_blocks(f, f->journal_leaf, f->block, 1);
        if (r)
            return r;
    }

    /* s_start is 0, which means that it's empty. Mounting turns on the features. */
    js = start_block(f);
    js->s_header.h_magic = be32(JBD2_MAGIC);
    js->s_header.h_blocktype = be32(JBD2_SUPERBLOCK_V2);
    js->s_blocksize = be32(BLOCK);
    js->s_maxlen = be32(f->journal_blocks);
    js->s_first = be32(1);
    js->s_sequence = be32(1);
    js->s_nr_users = be32(1);
    return write_blocks(f, f->journal[0].ee_start_lo | (uint64_t)f->journal[0].ee_start_hi << 32, f->block, 1);
}

/* ------------------------------------------------------------------------
 * Inodes
 * ------------------------------------------------------------------------ */

static struct e4_inode_raw *start_inode(formatter *f, uint8_t *table, uint32_t ino, uint16_t mode, uint16_t links) {
    struct e4_inode_raw *ri = (void *)(table + (ino - 1) * INODE_SIZE);
    const uint32_t now = (uint32_t)f->opts->now;
    /* the lower two bits of the extra fields continue the seconds beyond 2038 */
    const uint32_t epoch = (uint32_t)((f->opts->now - (int32_t)now) >> 32) & 3;

    ri->i_mode = mode;
    ri->i_links_count = links;
    ri->i_flags = E4_EXTENTS_FL;
    ri->i_extra_isize = EXTRA_ISIZE;
    ri->i_atime = ri->i_ctime = ri->i_mtime = ri->i_crtime = now;
    ri->i_atime_extra = ri->i_ctime_extra = ri->i_mtime_extra = ri->i_crtime_extra = epoch;
    return ri;
}

static struct e4_extent_header *start_extents(struct e4_inode_raw *ri, uint32_t entries, uint32_t depth) {
    struct e4_extent_header *eh = (void *)ri->i_block;

    eh->eh_magic = E4_EXT_MAGIC;
    eh->eh_entries = (uint16_t)entries;
    eh->eh_max = INODE_EXTENTS;
    eh->eh_depth = (uint16_t)depth;
    return eh;
}

static void set_size(struct e4_inode_raw *ri, uint64_t blocks, uint32_t metadata_blocks) {
    const uint64_t size = blocks * BLOCK;

    ri->i_size_lo = (uint32_t)size;
    ri->i_size_high = (uint32_t)(size >> 32);
    ri->i_blocks_lo = (uint32_t)((blocks + metadata_blocks) * (BLOCK / 512));
}

static void finish_inode(formatter *f, uint8_t *table, uint32_t ino) {
    struct e4_inode_raw *ri = (void *)(table + (ino - 1) * INODE_SIZE);
    /* the fields for the checksum are still 0 */
    uint32_t csum = e4_crc32c(inode_seed(f, ino), ri, INODE_SIZE);

    ri->i_checksum_lo = (uint16_t)csum;
    ri->i_checksum_hi = (uint16_t)(csum >> 16);
}

static void add_directory(formatter *f, uint8_t *table, uint32_t ino, uint16_t mode, uint16_t links, uint64_t block,
                          uint32_t blocks) {
    struct e4_inode_raw *ri = start_inode(f, table, ino, E4_S_IFDIR | mode, links);
    struct e4_extent *ex = (void *)(start_extents(ri, 1, 0) + 1);

    ex->ee_len = (uint16_t)blocks;
    ex->ee_start_lo = (uint32_t)block;
    ex->ee_start_hi = (uint16_t)(block >> 32);
    set_size(ri, blocks, 0);
    finish_inode(f, table, ino);
}

static void add_journal(formatter *f, uint8_t *table) {
    struct e4_inode_raw *ri = start_inode(f, table, E4_JOURNAL_INO, E4_S_IFREG | 0600, 1);

    if (f->journal_leaf) {
        struct e4_extent_idx *ix = (void *)(start_extents(ri, 1, 1) + 1);
        ix->ei_leaf_lo = (uint32_t)f->journal_leaf;
        ix->ei_leaf_hi = (uint16_t)(f->journal_leaf >> 32);
    } else {
        struct e4_extent_header *eh = start_extents(ri, f->journal_extents, 0);
        e4_memcpy(eh + 1, f->journal, f->journal_extents * sizeof(struct e4_extent));
    }
    set_size(ri, f->journal_blocks, f->journal_leaf ? 1 : 0);
    finish_inode(f, table, E4_JOURNAL_INO);
}

/* Writes the first block of the inode table, which has the only inodes in use. backup is set to the
 * copy of the journal's inode for the superblock. */
static int write_inodes(formatter *f, uint32_t *backup) {
    const uint64_t table = f->descs[0].bg_inode_table_lo;
    uint8_t *b = start_block(f);
    const struct e4_inode_raw *journal = (void *)(b + (E4_JOURNAL_INO - 1) * INODE_SIZE);

    add_directory(f, b, E4_ROOT_INO, 0755, 3, f->root_block, 1);
    add_directory(f, b, LOST_FOUND_INO, 0700, 2, f->lost_found_block, LOST_FOUND_BLOCKS);
    add_journal(f, b);
    e4_memcpy(backup, journal->i_block, sizeof(journal->i_block));
    backup[E4_N_BLOCKS] = journal->i_size_high;
    backup[E4_N_BLOCKS + 1] = journal->i_size_lo;
    return write_blocks(f, table, b, 1);
}

/* ------------------------------------------------------------------------
 * Bitmaps, descriptors and superblock
 * ------------------------------------------------------------------------ */

static void set_bits(uint8_t *map, uint32_t from, uint32_t to) {
    for (; from < to && from % 8; from++)
        map[from / 8] |= (uint8_t)(1u << from % 8);
    for (; from + 8 <= to; from += 8)
        map[from / 8] = 0xFF;
    for (; from < to; from++)
        map[from / 8] |= (uint8_t)(1u << from % 8);
}

static int write_block_bitmap(formatter *f, uint32_t group, struct e4_group_desc *gd) {
    uint8_t *map = start_block(f);
    uint32_t csum;

    set_bits(map, 0, f->used[group]);
    set_bits(map, group_size(f, group), GROUP_BLOCKS);
    csum = e4_crc32c(f->csum_seed, map, GROUP_BLOCKS / 8);
    gd->bg_block_bitmap_csum_lo = (uint16_t)csum;
    gd->bg_block_bitmap_csum_hi = (uint16_t)(csum >> 16);
    return write_blocks(f, gd->bg_block_bitmap_lo | (uint64_t)gd->bg_block_bitmap_hi << 32, map, 1);
}

static int write_first_inode_bitmap(formatter *f, struct e4_group_desc *gd) {
    uint8_t *map = start_block(f);
    uint32_t csum;

    set_bits(map, 0, LOST_FOUND_INO);
    set_bits(map, f->inodes_per_group, BLOCK * 8);
    csum = e4_crc32c(f->csum_seed, map, f->inodes_per_group / 8);
    gd->bg_inode_bitmap_csum_lo = (uint16_t)csum;
    gd->bg_inode_bitmap_csum_hi = (uint16_t)(csum >> 16);
    return write_blocks(f, gd->bg_inode_bitmap_lo | (uint64_t)gd->bg_inode_bitmap_hi << 32, map, 1);
}

static int write_groups(formatter *f, uint64_t *free_blocks) {
    int r = E4_FORMAT_OK;

    *free_blocks = 0;
    for (uint32_t g = 0; g < f->groups && !r; g++) {
        struct e4_group_desc *gd = &f->descs[g];
        const uint32_t le_group = g, own = has_super(g) ? 1 + f->desc_blocks : 0;
        const uint32_t inodes = f->inodes_per_group - (g == 0 ? LOST_FOUND_INO : 0);

        *free_blocks += room(f, g);
        gd->bg_free_blocks_count_lo = (uint16_t)room(f, g);
        gd->bg_free_inodes_count_lo = (uint16_t)inodes;
        gd->bg_itable_unused_lo = (uint16_t)inodes;
        if (g == 0) {
            gd->bg_used_dirs_count_lo = 2;
            r = write_first_inode_bitmap(f, gd);
        } else
            gd->bg_flags |= E4_BG_INODE_UNINIT;

        /* If a group only has a copy of the superblock and descriptors, everybody can work out its
         * bitmap. This isn't allowed for the last group. */
        if (!r && (f->used[g] != own || g == f->groups - 1))
            r = write_block_bitmap(f, g, gd);
        else
            gd->bg_flags |= E4_BG_BLOCK_UNINIT;

        gd->bg_checksum = (uint16_t)e4_crc32c(e4_crc32c(f->csum_seed, &le_group, 4), gd, sizeof(*gd));
    }
    return r;
}

static void fill_super(formatter *f, struct e4_super *sb, uint64_t free_blocks, const uint32_t *journal_backup) {
    const e4_format_options *o = f->opts;
    const uint64_t reserved = f->blocks / 100; /* for root, so that Linux can go on if it's full */
    const uint32_t now = (uint32_t)o->now;
    const uint8_t now_hi = (uint8_t)(o->now >> 32);

    sb->s_inodes_count = f->inodes_per_group * f->groups;
    sb->s_blocks_count_lo = (uint32_t)f->blocks;
    sb->s_blocks_count_hi = (uint32_t)(f->blocks >> 32);
    sb->s_r_blocks_count_lo = (uint32_t)reserved;
    sb->s_r_blocks_count_hi = (uint32_t)(reserved >> 32);
    sb->s_free_blocks_count_lo = (uint32_t)free_blocks;
    sb->s_free_blocks_count_hi = (uint32_t)(free_blocks >> 32);
    sb->s_free_inodes_count = sb->s_inodes_count - LOST_FOUND_INO;
    sb->s_log_block_size = sb->s_log_cluster_size = 2;
    sb->s_blocks_per_group = sb->s_clusters_per_group = GROUP_BLOCKS;
    sb->s_inodes_per_group = f->inodes_per_group;
    sb->s_wtime = sb->s_lastcheck = sb->s_mkfs_time = now;
    sb->s_wtime_hi = sb->s_lastcheck_hi = sb->s_mkfs_time_hi = now_hi;
    sb->s_max_mnt_count = 0xFFFF;
    sb->s_magic = E4_SUPER_MAGIC;
    sb->s_state = E4_VALID_FS;
    sb->s_errors = E4_ERRORS_CONTINUE;
    sb->s_rev_level = 1;
    sb->s_first_ino = E4_GOOD_OLD_FIRST_INO;
    sb->s_inode_size = INODE_SIZE;
    sb->s_feature_compat = E4_COMPAT_HAS_JOURNAL | E4_COMPAT_EXT_ATTR | E4_COMPAT_DIR_INDEX;
    sb->s_feature_incompat = E4_INCOMPAT_FILETYPE | E4_INCOMPAT_EXTENTS | E4_INCOMPAT_64BIT | E4_INCOMPAT_FLEX_BG |
                             (o->ea_inode ? E4_INCOMPAT_EA_INODE : 0);
    sb->s_feature_ro_compat = E4_RO_COMPAT_SPARSE_SUPER | E4_RO_COMPAT_LARGE_FILE | E4_RO_COMPAT_HUGE_FILE |
                              E4_RO_COMPAT_DIR_NLINK | E4_RO_COMPAT_EXTRA_ISIZE | E4_RO_COMPAT_METADATA_CSUM;
    e4_memcpy(sb->s_uuid, o->uuid, sizeof(sb->s_uuid));
    e4_memcpy(sb->s_volume_name, o->label, sizeof(sb->s_volume_name));
    e4_memcpy(sb->s_hash_seed, o->hash_seed, sizeof(sb->s_hash_seed));
    sb->s_def_hash_version = E4_HASH_HALF_MD4;
    sb->s_flags = E4_FLAGS_SIGNED_HASH;
    sb->s_desc_size = E4_DESC_SIZE_64;
    sb->s_default_mount_opts = 0x000C; /* user_xattr and acl */
    sb->s_journal_inum = E4_JOURNAL_INO;
    sb->s_jnl_backup_type = 1;
    e4_memcpy(sb->s_jnl_blocks, journal_backup, sizeof(sb->s_jnl_blocks));
    sb->s_min_extra_isize = sb->s_want_extra_isize = EXTRA_ISIZE;
    sb->s_log_groups_per_flex = FLEX_LOG;
    sb->s_checksum_type = E4_CRC32C_CHKSUM;
}

/* Writes the superblock of a group, or its copy. */
static int write_super(formatter *f, const struct e4_super *sb, uint32_t group) {
    struct e4_super *copy = (void *)((uint8_t *)start_block(f) + (group == 0 ? E4_SUPER_OFFSET : 0));

    *copy = *sb;
    copy->s_block_group_nr = (uint16_t)group;
    copy->s_checksum = e4_crc32c(~0u, copy, offsetof(struct e4_super, s_checksum));
    return write_blocks(f, (uint64_t)group * GROUP_BLOCKS, f->block, 1);
}

static int write_supers(formatter *f, const struct e4_super *sb) {
    int r = E4_FORMAT_OK;

    for (uint32_t g = f->groups; g-- > 0 && !r;) {
        if (!has_super(g))
            continue;
        for (uint32_t i = 0; i < f->desc_blocks && !r; i += PIECE / BLOCK)
            r = write_blocks(f, (uint64_t)g * GROUP_BLOCKS + 1 + i, (uint8_t *)f->descs + (size_t)i * BLOCK,
                             e4_min(f->desc_blocks - i, PIECE / BLOCK));
        if (!r && g == 0)
            r = flush(f);
        if (!r)
            r = write_super(f, sb, g);
    }
    return r ? r : flush(f);
}

static int write_all(formatter *f, e4_format_result *result) {
    struct e4_super sb;
    uint32_t journal_backup[E4_N_BLOCKS + 2];
    uint64_t free_blocks = 0;
    int r = wipe_signatures(f);

    if (!r)
        r = write_journal(f);
    if (!r)
        r = write_directories(f);
    if (!r)
        r = write_inodes(f, journal_backup);
    if (!r)
        r = write_groups(f, &free_blocks);
    if (r)
        return r;
    e4_memset(&sb, 0, sizeof(sb));
    fill_super(f, &sb, free_blocks, journal_backup);
    r = write_supers(f, &sb);
    if (!r && result) {
        result->blocks = f->blocks;
        result->free_blocks = free_blocks;
        result->journal_blocks = f->journal_blocks;
        result->inodes = sb.s_inodes_count;
    }
    return r;
}

int e4_format(const e4_format_options *opts, const e4_format_device *dev, e4_format_result *result) {
    formatter *f = calloc(1, sizeof(*f));
    int r;

    if (!f)
        return E4_FORMAT_NOMEM;
    f->opts = opts;
    f->dev = dev;
    r = set_dimensions(f);
    if (!r) {
        e4_crc_init();
        f->csum_seed = e4_crc32c(~0u, opts->uuid, sizeof(opts->uuid));
        f->used = calloc(f->groups, sizeof(*f->used));
        f->descs = calloc(f->desc_blocks, BLOCK);
        f->zeros = calloc(1, PIECE);
        f->block = calloc(1, BLOCK);
        r = f->used && f->descs && f->zeros && f->block ? lay_out(f) : E4_FORMAT_NOMEM;
    }
    if (!r)
        r = write_all(f, result);
    free(f->used);
    free(f->descs);
    free(f->zeros);
    free(f->block);
    free(f);
    return r;
}
