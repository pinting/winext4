/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The core's internal structures and functions. */
#ifndef E4_INT_H
#define E4_INT_H

#include "e4.h"
#include "ondisk.h"
#include "e4_crc.h"

#define E4_LOG(...)  e4_os_log(2, __VA_ARGS__)
#define E4_WARN(...) e4_os_log(1, __VA_ARGS__)
#define E4_ERR(...)  e4_os_log(0, __VA_ARGS__)
#define E4_DBG(...)  e4_os_log(3, __VA_ARGS__)

/* ------------------------------------------------------------------------
 * Block cache (bcache.c)
 * ------------------------------------------------------------------------ */

#define E4_BUF_UPTODATE 0x01    /* data holds the block */
#define E4_BUF_DIRTY    0x02    /* changed, not yet written home */
#define E4_BUF_PINNED   0x04    /* never evicted (group descriptors, replayed blocks) */
#define E4_BUF_OVERLAY  0x08    /* replayed from the journal on a read-only mount: newer than the disk */
#define E4_BUF_VERIFIED 0x10    /* checksum checked once */

struct e4_buf {
    uint64_t blk;
    volatile long refs;
    volatile uint32_t flags;
    struct e4_buf *hnext;
    struct e4_buf *lru_prev, *lru_next;
    struct e4_fs *fs;
    uint8_t *data;
};

#define E4_BC_SHARDS 32

struct e4_bcache {
    e4_lock *lock;
    struct e4_buf **hash;
    uint32_t hash_mask;
    uint32_t count, max;
    struct e4_buf lru;          /* sentinel: unreferenced buffers, least recently used first */
    e4_lock *shard[E4_BC_SHARDS];
};

int e4_bc_init(struct e4_fs *fs, uint32_t max_buffers);
void e4_bc_free(struct e4_fs *fs);
/* the block, read if needed */
int e4_bread(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
/* the block without reading it (the caller fills it) */
int e4_bget(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
void e4_brelse(struct e4_buf *b);
/* evicts unreferenced clean buffers (all of them with all = true) */
void e4_bc_shrink(struct e4_fs *fs, bool all);
/* the replayed copy of blk on a read-only mount, if any (referenced) */
struct e4_buf *e4_bc_overlay(struct e4_fs *fs, uint64_t blk);

/* device access in blocks */
int e4_dev_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);
int e4_dev_write(struct e4_fs *fs, uint64_t blk, uint32_t count, const void *buf, unsigned flags);
/* reads data blocks, with replayed blocks taken from the overlay */
int e4_data_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);

/* ------------------------------------------------------------------------
 * The file system
 * ------------------------------------------------------------------------ */

struct e4_journal;

struct e4_fs {
    void *dev;
    uint64_t dev_size;
    uint32_t sector_size;

    struct e4_super sb;         /* in-memory copy; sb_lock */
    e4_lock *sb_lock;

    uint32_t block_size, block_bits;
    uint32_t cluster_bits;      /* log2(blocks per cluster) */
    uint32_t inode_size;
    uint32_t inodes_per_group, blocks_per_group, clusters_per_group;
    uint32_t desc_size, desc_per_block;
    uint32_t groups;
    uint32_t first_data_block;
    uint32_t inodes_count;
    uint32_t first_ino;
    uint32_t inode_blocks_per_group;
    uint64_t blocks;
    uint32_t incompat, ro_compat, compat;
    bool csum;                  /* metadata_csum */
    bool gdt_csum;
    uint32_t csum_seed;
    uint32_t hash_seed[4];
    uint8_t def_hash;
    bool hash_unsigned;
    uint16_t min_extra_isize, want_extra_isize;

    uint32_t gdt_blocks;
    struct e4_buf **gdt;        /* pinned descriptor blocks */
    uint64_t *gdt_loc;          /* their block numbers */

    bool readonly;
    char ro_reason[96];

    struct e4_bcache bc;

    e4_lock *icache_lock;
    struct e4_inode **ihash;
    uint32_t ihash_mask;
    uint32_t icount;

    struct e4_journal *journal;
    uint32_t overlay_count;     /* replayed blocks kept in memory */

    const void *cf_table;       /* casefold: the normalization tables, NULL without casefold */
    bool cf_strict;

    volatile long corrupt_count;
};

static inline uint32_t e4_le32(const void *p) { uint32_t v; e4_memcpy(&v, p, 4); return v; }
static inline uint16_t e4_le16(const void *p) { uint16_t v; e4_memcpy(&v, p, 2); return v; }

/* group descriptors (super.c) */
struct e4_group_desc *e4_gd(struct e4_fs *fs, uint32_t group);
uint64_t e4_gd_block_bitmap(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_gd_inode_bitmap(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_gd_inode_table(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_free_blocks(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_free_inodes(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_used_dirs(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_itable_unused(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_sb_blocks(const struct e4_super *sb);
uint64_t e4_sb_free_blocks(const struct e4_super *sb);
uint64_t e4_sb_r_blocks(const struct e4_super *sb);
uint64_t e4_group_first_block(struct e4_fs *fs, uint32_t group);
bool e4_group_has_super(struct e4_fs *fs, uint32_t group);

/* writes the in-memory superblock (with its checksum) to disk, sb_lock held or exclusive use */
int e4_super_write(struct e4_fs *fs);

/* reports corruption: logs, counts, tells the OS; returns E4_ERR_CORRUPT */
int e4_corrupt(struct e4_fs *fs, const char *what, uint64_t where);

/* ------------------------------------------------------------------------
 * Checksums (csum.c)
 * ------------------------------------------------------------------------ */

uint32_t e4_csum_super(const struct e4_super *sb);
uint16_t e4_csum_gd(struct e4_fs *fs, uint32_t group, const struct e4_group_desc *gd);
uint32_t e4_csum_inode(struct e4_fs *fs, uint32_t seed, const uint8_t *raw);
bool e4_csum_inode_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *raw);
void e4_csum_inode_set(struct e4_fs *fs, uint32_t seed, uint8_t *raw);
uint32_t e4_inode_seed(struct e4_fs *fs, uint32_t ino, uint32_t gen);
bool e4_csum_extent_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk);
void e4_csum_extent_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk);
bool e4_csum_dirblock_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk);
void e4_csum_dirblock_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk);
bool e4_dirblock_has_tail(struct e4_fs *fs, const uint8_t *blk);
/* dx node (root or interior) at blk with its count/limit at count_off; false if no room for a tail */
int e4_csum_dx(struct e4_fs *fs, uint32_t seed, const uint8_t *blk, unsigned count_off, uint32_t *out);
bool e4_csum_dx_ok(struct e4_fs *fs, uint32_t seed, const uint8_t *blk, unsigned count_off);
void e4_csum_dx_set(struct e4_fs *fs, uint32_t seed, uint8_t *blk, unsigned count_off);
uint32_t e4_csum_xattr_block(struct e4_fs *fs, uint64_t blk, const uint8_t *data);
uint32_t e4_csum_bitmap(struct e4_fs *fs, const uint8_t *data, uint32_t bytes);
uint32_t e4_csum_mmp(struct e4_fs *fs, const struct e4_mmp *mmp);

/* ------------------------------------------------------------------------
 * Inodes (inode.c)
 * ------------------------------------------------------------------------ */

struct e4_inode {
    struct e4_fs *fs;
    uint32_t ino;
    volatile long refs;
    struct e4_inode *hnext;
    e4_lock *lock;

    uint8_t *raw;               /* the on-disk inode (fs->inode_size bytes) */
    uint32_t csum_seed;

    uint16_t mode;
    uint32_t flags;
    uint64_t size;
    uint16_t extra_isize;
    uint64_t file_acl;
    bool bad;                   /* failed validation after load */
};

static inline struct e4_inode_raw *e4_raw(struct e4_inode *inode) { return (struct e4_inode_raw *)inode->raw; }
static inline bool e4_is_dir(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFDIR; }
static inline bool e4_is_reg(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFREG; }
static inline bool e4_is_lnk(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFLNK; }

/* the inode's block and byte offset in it */
int e4_inode_loc(struct e4_fs *fs, uint32_t ino, uint64_t *blk, uint32_t *off);
uint32_t e4_inode_blocks_used(struct e4_inode *inode); /* i_block blocks of non-extent maps */
void e4_decode_time(uint32_t base, uint32_t extra, bool has_extra, struct e4_time *t);
bool e4_fast_symlink(struct e4_inode *inode);

/* ------------------------------------------------------------------------
 * Block maps (extents.c, indirect.c, inline.c)
 * ------------------------------------------------------------------------ */

int e4_ext_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);
int e4_ind_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);
/* checks the extent header of a node (root: in i_block, max_entries from its size) */
int e4_ext_check_header(struct e4_inode *inode, const struct e4_extent_header *eh, unsigned room, int depth);

/* inline data: the size of the inline area and its contents */
int e4_inline_size(struct e4_inode *inode, uint32_t *size);
int e4_inline_read(struct e4_inode *inode, uint32_t off, void *buf, uint32_t len);

/* ------------------------------------------------------------------------
 * Directories (dir.c, htree.c, hash.c)
 * ------------------------------------------------------------------------ */

/* rec_len decoding for 64 KiB blocks */
static inline uint32_t e4_rec_len(uint16_t raw, uint32_t bs) {
    if (bs < 65536)
        return raw;
    if (raw == 65535 || raw == 0)
        return bs;
    return (raw & 65532u) | ((uint32_t)(raw & 3) << 16);
}

/* checks one entry at off in a block of size bs (the usable part, without the tail) */
bool e4_dirent_ok(struct e4_fs *fs, const uint8_t *blk, uint32_t off, uint32_t size);

struct e4_dx_hash {
    uint32_t hash, minor;
    int version;
};

/* hash of a name for directory dir (version and seed from the dx root) */
int e4_dirhash(struct e4_fs *fs, struct e4_inode *dir, int version, const char *name, unsigned len,
               struct e4_dx_hash *out);
int e4_dirhash_raw(int version, const uint32_t *seed, const char *name, unsigned len, uint32_t *hash, uint32_t *minor);

/* reads directory block lblk (logical) and verifies it (leaf checksum when not a dx node) */
int e4_dir_bread(struct e4_inode *dir, uint32_t lblk, struct e4_buf **out);
bool e4_dir_is_dx(struct e4_inode *dir);
#define E4_CF_MAX 4096

/* a name looked up: in casefolded directories also its casefolded form (flen >= 0) and a
 * scratch buffer of E4_CF_MAX bytes for folding entry names */
struct e4_qname {
    const char *name;
    unsigned len;
    const char *folded;
    int flen;
    char *scratch;
};

/* scans a leaf block for the name; *off gets the entry's offset */
int e4_dir_find_in_block(struct e4_inode *dir, const uint8_t *blk, uint32_t size, const struct e4_qname *q,
                         uint32_t *ino, unsigned *type, uint32_t *off);
int e4_dx_lookup(struct e4_inode *dir, const struct e4_qname *q, uint32_t *ino, unsigned *type);
int e4_dx_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx);
/* usable bytes of a leaf block (without the checksum tail) */
uint32_t e4_dir_leaf_size(struct e4_fs *fs, const uint8_t *blk);

/* ------------------------------------------------------------------------
 * Casefolding (casefold.c)
 * ------------------------------------------------------------------------ */

int e4_cf_init(struct e4_fs *fs);
/* casefolds name into out (NFD + full casefold, as Linux's utf8_casefold); returns the
 * length, or a negative error for invalid UTF-8 (then names compare as bytes) */
int e4_casefold(struct e4_fs *fs, const char *name, unsigned len, char *out, unsigned out_len);

/* ------------------------------------------------------------------------
 * Xattrs (xattr.c)
 * ------------------------------------------------------------------------ */

int e4_xattr_get_int(struct e4_inode *inode, int index, const char *name, unsigned len, void *buf, size_t size,
                     size_t *vlen);

/* ------------------------------------------------------------------------
 * Journal (journal.c)
 * ------------------------------------------------------------------------ */

/* replays the journal if it needs recovery: to disk on read-write mounts, into pinned
 * overlay buffers on read-only ones */
int e4_journal_recover(struct e4_fs *fs, char *why, size_t why_len);

/* small helpers (util.c) */
void e4_strlcpy(char *dst, const char *src, size_t size);
void e4_snprintf(char *dst, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
uint32_t e4_log2(uint64_t x);

#endif
