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
    /* writing (tx.c): the running transaction's list; tx_tid is its tid while the buffer
     * is on it (0: not), commits counts commits that still have to write it home */
    struct e4_buf *tx_next;
    uint32_t tx_tid;
    uint32_t commits;
};

/* (bits that other threads may be changing: E4_BUF_*) */
static inline uint32_t e4_buf_flags(const struct e4_buf *b) { return __atomic_load_n(&b->flags, __ATOMIC_ACQUIRE); }

#define E4_BC_SHARDS 32

struct e4_bcache {
    e4_mutex *lock;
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
/* drops cached copies of freed blocks that nobody references */
void e4_bforget(struct e4_fs *fs, uint64_t blk, uint64_t count);
/* the replayed copy of blk on a read-only mount, if any (referenced) */
struct e4_buf *e4_bc_overlay(struct e4_fs *fs, uint64_t blk);

/* a new block: in the cache, zeroed and up to date, without reading it */
int e4_bnew(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
/* the shard lock of a block: held while copying bytes into a buffer shared by several
 * inodes or groups (inode tables, descriptor blocks) */
e4_lock *e4_bc_shard(struct e4_fs *fs, uint64_t blk);

/* device access in blocks */
int e4_dev_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);
int e4_dev_write(struct e4_fs *fs, uint64_t blk, uint32_t count, const void *buf, unsigned flags);
/* reads data blocks, with replayed blocks taken from the overlay */
int e4_data_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);

/* ------------------------------------------------------------------------
 * The file system
 * ------------------------------------------------------------------------ */

struct e4_journal;
struct e4_txn;
struct e4_jwriter;

#define E4_ISEQ 64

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
    bool discard;               /* freed clusters are discarded when they become reusable */
    char ro_reason[96];

    struct e4_bcache bc;

    e4_mutex *icache_lock;
    struct e4_inode **ihash;
    uint32_t ihash_mask;
    uint32_t icount;            /* inodes in the table, referenced or cached */
    uint32_t iseq[E4_ISEQ];     /* bumped when an inode leaves the table: what an iget read
                                 * from disk meanwhile may be out of date */
    /* unreferenced inodes kept for the next iget (a directory listing, a stat), least
     * recently used first; at most lru_max (0: none kept) */
    struct e4_inode *lru_first, *lru_last;
    uint32_t lru_count, lru_max;

    /* shared xattr blocks' and EA inodes' reference counts (xattr.c). Taken inside handles,
     * and by readers checking a block's checksum; before alloc_lock */
    e4_mutex *xattr_lock;

    /* htree leaves recently listed, in hash order (htree.c) */
    e4_mutex *dxc_lock;
    struct e4_dxc_slot *dxc;

    struct e4_journal *journal;
    uint32_t overlay_count;     /* replayed blocks kept in memory */

    const void *cf_table;       /* casefold: the normalization tables, NULL without casefold */
    bool cf_strict;

    volatile long corrupt_count;

    /* writing (tx.c): handles hold tx_lock shared, a commit's freeze holds it exclusive */
    e4_lock *tx_lock;
    e4_lock *commit_lock;       /* one commit at a time */
    e4_lock *txlist_lock;       /* the running transaction's buffer list */
    struct e4_txn *running;
    uint32_t max_tx_bufs;       /* commit before a transaction grows past this */
    uint32_t tx_hard;           /* never: the log would be too small for it */
    bool parking;               /* shutting down: iput leaves deleted inodes to it (icache_lock) */
    uint32_t evicting;          /* iputs freeing a deleted inode (icache_lock) */
    bool closing;               /* shutting down: no new handles ... */
    void *closer;               /* ... but this thread's, which frees the deleted files */
    struct e4_jwriter *jw;      /* NULL without a journal (or read-only) */
    uint32_t commit_ms;         /* commit interval */
    uint64_t last_commit_ms;
    volatile long sb_dirty;     /* the superblock changed: write it with the next commit */
    bool committing;            /* a transaction is being written (atomic) */
    int write_error;            /* a failed write stopped writing: the volume is read-only now */
    uint16_t mount_state;       /* s_state before the mount: restored at unmount */
    volatile int err_pending;   /* a corruption to record in the superblock */
    const char *err_what;
    uint64_t err_where;
    uint64_t kbytes_written;

    /* allocation (alloc.c); alloc_lock protects the counters and the bitmaps' contents */
    e4_lock *alloc_lock;
    uint64_t free_clusters;
    uint64_t free_inodes;
    uint64_t dirs;
    uint64_t reserved_clusters; /* promised to files that grew in the cache (delayed allocation) */
    uint64_t tree_clusters;     /* held back for blocks of extent trees and block maps: writing accepted data into
                                 * blocks its file already has can need some (Linux: s_resv_clusters) */
    uint8_t **pend[3];          /* per group: clusters freed by a transaction that may still be replayed
                                 * (running, committing, the one left in the log) */
    uint64_t pend_clusters;     /* how many of the free clusters wait in the maps (txlist_lock) */
    uint8_t *pend_all[3];       /* per generation, a bit per group: all its clusters wait (no memory
                                 * was there for its map: e4_tx_pending_free) */
    uint32_t last_group;        /* where the last new file went */
    uint32_t next_generation;

    /* orphans (orphan.c): the in-memory order of the on-disk list */
    struct e4_inode *orphans;   /* sb_lock */
    e4_mutex *orphan_lock;      /* an orphan file block's slots and checksum change together */
    uint8_t *orphan_used;       /* orphan file: slots in use */
    uint32_t orphan_slots, orphan_per_block;
    struct e4_inode *orphan_file;

    /* multiple-mount protection (mmp.c) */
    uint64_t mmp_block;
    uint32_t mmp_seq;
    uint64_t mmp_last_ms;
    uint32_t mmp_interval;

    /* quota (quota.c) */
    struct e4_quota *quota[3];
    bool quota_on;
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
/* (bits are set at run time too: the first large file, orphan, full directory) */
static inline bool e4_ro_compat(struct e4_fs *fs, uint32_t f) {
    return __atomic_load_n(&fs->ro_compat, __ATOMIC_RELAXED) & f;
}
uint32_t e4_gd_itable_unused(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_sb_blocks(const struct e4_super *sb);
uint64_t e4_sb_free_blocks(const struct e4_super *sb);
uint64_t e4_sb_r_blocks(const struct e4_super *sb);
uint64_t e4_group_first_block(struct e4_fs *fs, uint32_t group);
bool e4_group_has_super(struct e4_fs *fs, uint32_t group);

/* the counters and error records into fs->sb; sb_lock held */
void e4_super_update(struct e4_fs *fs);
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
    struct e4_inode *lru_prev, *lru_next;  /* on fs's LRU list while unreferenced */
    bool on_lru;
    e4_lock *lock;

    uint8_t *raw;               /* the on-disk inode (fs->inode_size bytes) */
    uint32_t csum_seed;

    uint16_t mode;
    uint32_t flags;
    uint64_t size;
    uint16_t extra_isize;
    uint64_t file_acl;
    bool bad;                   /* failed validation after load */
    int64_t open_size;          /* the size the OS layer shows while it has the file open, -1: none */
    uint32_t names_added;       /* to a directory, since it's in memory */
    volatile uint32_t dos;      /* user.DOSATTRIB, as e4_attr.dos */
    volatile uint32_t reparse;  /* user.SmbReparse's tag, as e4_attr.reparse */
    volatile bool acl;          /* as e4_attr.acl */

    /* writing */
    bool dying;                 /* being deleted at its last reference: iget refuses it */
    bool unhashed;              /* no longer in the table (a new inode has its number) */
    bool on_orphan;             /* on the orphan list (or in the orphan file) */
    struct e4_inode *orph_prev, *orph_next;
    int32_t orph_slot;          /* orphan file slot, -1: none */
};

void e4_dxc_free(struct e4_fs *fs);

static inline struct e4_inode_raw *e4_raw(struct e4_inode *inode) { return (struct e4_inode_raw *)inode->raw; }
static inline bool e4_is_dir(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFDIR; }
static inline bool e4_is_reg(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFREG; }
static inline bool e4_is_lnk(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFLNK; }

/* iget that also loads deleted inodes (orphans) */
int e4_iget_flags(struct e4_fs *fs, uint32_t ino, bool orphan, struct e4_inode **out);
/* drops the cached (unreferenced) inode ino, if there is one */
void e4_icache_forget(struct e4_fs *fs, uint32_t ino);
/* puts a new inode in the table; false if its number is in use */
bool e4_icache_add(struct e4_fs *fs, struct e4_inode *in);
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
/* A directory of one block (b, released here) or kept in its inode, listed as it will be with the
 * index it gets when it grows, so that a listing can go on across that (as Linux does) */
int e4_dx_list_block(struct e4_inode *dir, struct e4_buf *b, uint64_t cookie, e4_filldir fill, void *ctx);
int e4_dx_list_inline(struct e4_inode *dir, const uint8_t *data, uint32_t size, uint64_t cookie, e4_filldir fill, void *ctx);
/* the hash version (without "unsigned") of a new index */
int e4_dx_new_version(struct e4_fs *fs);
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

/* ------------------------------------------------------------------------
 * Transactions (tx.c)
 * ------------------------------------------------------------------------ */

/* A handle on the running transaction: every change to metadata happens inside one.
 * Lock order: inode locks (directory before child) → handle → allocator → buffers. No
 * inode lock may be taken while holding a handle unless it is only ever taken inside
 * handles (EA inodes, quota files). */
struct e4_tx {
    struct e4_fs *fs;
    uint32_t credits;
    uint32_t tid;
    uint32_t dirtied;           /* buffers it has changed (e4_tx_end_err) */
};

/* starts a handle for an operation that changes at most credits blocks */
int e4_tx_begin(struct e4_fs *fs, uint32_t credits, struct e4_tx *h);
/* the buffer's contents changed (or will before the handle ends) */
int e4_tx_dirty(struct e4_tx *h, struct e4_buf *b);
int e4_tx_end(struct e4_tx *h);
/* ends the handle of an operation that ended with err, and returns err or the end's error:
 * an operation that fails without memory, on an I/O error or on damage after changing
 * buffers leaves its half-done change in the running transaction, which must then never
 * be committed: the volume becomes read-only (Linux's journal abort) */
int e4_tx_end_err(struct e4_tx *h, int err);
/* remembers clusters freed by the running transaction: not reused before it commits */
int e4_tx_pending_free(struct e4_tx *h, uint32_t group, uint32_t first, uint32_t count);
/* makes sure that n more clusters can be had at once, not only when the frees that wait are
 * released: for an operation that can't be undone. No handle held */
int e4_have_clusters(struct e4_fs *fs, uint64_t n);
/* how many of the free clusters can't be used before a commit */
uint64_t e4_frees_pending(struct e4_fs *fs);
bool e4_tx_unclean(struct e4_fs *fs);
bool e4_tx_is_pending(struct e4_fs *fs, uint32_t group, uint32_t cluster);
int e4_tx_init(struct e4_fs *fs);
void e4_tx_free(struct e4_fs *fs);
/* the journal writer: needs a recovered (empty) journal */
int e4_jw_init(struct e4_fs *fs, char *why, size_t why_len);
void e4_jw_free(struct e4_fs *fs);
/* marks the volume read-only after a failed write; returns err */
int e4_write_failed(struct e4_fs *fs, int err, const char *what);

/* time stamps */
void e4_encode_time(const struct e4_time *t, uint32_t *base, uint32_t *extra);

/* ------------------------------------------------------------------------
 * Allocation (alloc.c)
 * ------------------------------------------------------------------------ */

int e4_alloc_init(struct e4_fs *fs);
void e4_alloc_free(struct e4_fs *fs);
uint32_t e4_group_clusters(struct e4_fs *fs, uint32_t group);
/* up to want blocks near goal (bigalloc: goal's offset in its cluster is kept); meta may use
 * the root reserve. Charges in's i_blocks and quota. */
uint64_t e4_held_back(struct e4_fs *fs);
int e4_new_blocks(struct e4_tx *h, struct e4_inode *in, uint64_t goal, uint32_t want, bool tree, uint64_t *pblk,
                  uint32_t *got);
int e4_free_blocks(struct e4_tx *h, struct e4_inode *in, uint64_t pblk, uint64_t count);
int e4_new_inode_nr(struct e4_tx *h, struct e4_inode *dir, bool is_dir, uint32_t *ino);
int e4_free_inode_nr(struct e4_tx *h, uint32_t ino, bool is_dir);
int e4_dir_count_dec(struct e4_tx *h, uint32_t ino);
uint64_t e4_data_goal(struct e4_inode *in);
uint64_t e4_inode_iblocks(struct e4_inode *in);
void e4_inode_set_iblocks(struct e4_inode *in, uint64_t sectors);

/* ------------------------------------------------------------------------
 * Inode writing (inodew.c)
 * ------------------------------------------------------------------------ */

/* encodes the in-memory fields into raw and copies the inode into its table block */
int e4_inode_write(struct e4_tx *h, struct e4_inode *in);
/* a new inode (links 0) in the icache, referenced */
struct e4_inode *e4_inode_mem(struct e4_fs *fs);
void e4_inode_mem_free(struct e4_inode *in);
int e4_inode_new(struct e4_tx *h, struct e4_inode *dir, uint16_t mode, uint32_t uid, uint32_t gid,
                 struct e4_inode *mem, struct e4_inode **out);
/* gives up a new inode inside the handle that made it; drops the reference */
void e4_inode_discard(struct e4_tx *h, struct e4_inode *in);
#define E4_T_ATIME  1
#define E4_T_MTIME  2
#define E4_T_CTIME  4
#define E4_T_CRTIME 8
void e4_inode_set_time(struct e4_inode *in, unsigned which, const struct e4_time *t);
void e4_inode_touch(struct e4_inode *in, unsigned which);
void e4_inode_set_links(struct e4_inode *in, uint32_t links);
uint32_t e4_inode_links(struct e4_inode *in);
void e4_inode_set_size(struct e4_inode *in, uint64_t size);
uint32_t e4_inode_uid(struct e4_inode *in);
uint32_t e4_inode_gid(struct e4_inode *in);
uint32_t e4_inode_projid(struct e4_inode *in);
/* frees a deleted inode's blocks and number (its last reference is gone); no handle held */
int e4_inode_evict(struct e4_inode *in);
/* whether the volume can be changed (else the error) */
int e4_writable(struct e4_fs *fs);

/* ------------------------------------------------------------------------
 * Block maps, writing (extents.c, indirect.c, map.c)
 * ------------------------------------------------------------------------ */

void e4_ext_init_root(struct e4_inode *in);
int e4_ext_insert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint64_t pblk, uint32_t len, bool unwritten);
/* the first *done of the len unwritten blocks at lblk become data */
int e4_ext_convert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, uint32_t *done);
/* removes the mapping of [from, to) and frees the blocks; *budget limits the extents
 * handled (0 left: call again in a new handle); returns 1 when more remains */
int e4_ext_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget);
/* allocates blocks for the hole at lblk (at most len, within the hole) */
int e4_ext_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m);
int e4_ind_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, struct e4_map *m);
/* frees the blocks of [from, to) of a block-mapped file; returns 1 when more remains */
int e4_ind_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget);

/* maps [lblk, lblk + len) allocating holes (and with !unwritten converting unwritten
 * extents): m gets the first piece */
int e4_map_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m);
/* frees the blocks of logical blocks >= from in handles of their own (the inode is locked);
 * the caller has set the size */
int e4_free_range(struct e4_inode *in, uint32_t from, uint32_t to);
/* inline data becomes an extent-mapped (or block-mapped) file */
int e4_inline_convert(struct e4_tx *h, struct e4_inode *in);

/* ------------------------------------------------------------------------
 * Orphans, MMP, quota (orphan.c, mmp.c, quota.c)
 * ------------------------------------------------------------------------ */

int e4_orphan_init(struct e4_fs *fs);
void e4_orphan_free(struct e4_fs *fs);
int e4_orphan_add(struct e4_tx *h, struct e4_inode *in);
int e4_orphan_del(struct e4_tx *h, struct e4_inode *in);
/* processes the orphans a crash left (read-write mounts) */
int e4_orphan_recover(struct e4_fs *fs);

int e4_mmp_start(struct e4_fs *fs, char *why, size_t why_len);
int e4_mmp_tick(struct e4_fs *fs);
void e4_mmp_stop(struct e4_fs *fs);

int e4_quota_init(struct e4_fs *fs, char *why, size_t why_len);
void e4_quota_free(struct e4_fs *fs);
/* usage changes of an inode's owners: bytes and inodes */
void e4_quota_charge(struct e4_inode *in, int64_t bytes, int64_t inodes);
/* moves an inode's usage between owners (chown / project change) */
/* E4_ERR_DQUOT if the change would pass a limit of one of in's ids */
int e4_quota_check(struct e4_inode *in, int64_t bytes, int64_t inodes);
/* gives the ids slots in the quota files (in the handle that first gives them usage) */
int e4_quota_prepare(struct e4_tx *h, uint32_t uid, uint32_t gid, uint32_t projid);
int e4_quota_prepare_pending(struct e4_tx *h);
bool e4_quota_has_pending(struct e4_fs *fs);
/* moves in's usage to new ids (prepared); E4_ERR_DQUOT if that passes their limits */
int e4_quota_transfer(struct e4_inode *in, uint32_t uid, uint32_t gid, uint32_t projid);
int e4_quota_sync(struct e4_tx *h);

/* reads what Windows keeps in xattrs into in->dos, in->reparse and in->acl: when the inode is loaded, and after its xattrs have changed */
void e4_windows_load(struct e4_inode *in);

/* xattr writing (xattr.c) */
struct e4_xattr_change;
int e4_xattr_change_new(struct e4_inode *in, int index, const char *name, unsigned len, const void *value,
                        size_t vlen, unsigned flags, struct e4_xattr_change **out);
int e4_xattr_change_apply(struct e4_tx *h, struct e4_inode *in, struct e4_xattr_change *c);
void e4_xattr_change_free(struct e4_xattr_change *c);
/* drops the xattr block and EA inodes of a deleted inode */
/* how many EA inodes in's attributes use (in its body and its block) */
int64_t e4_xattr_ea_inode_refs(struct e4_inode *in);
int e4_xattr_delete_inode(struct e4_tx *h, struct e4_inode *in);

/* directory writing (dirw.c) */
int e4_dir_add_prepare(struct e4_tx *h, struct e4_inode *dir);
int e4_dir_add(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type);
int e4_dir_remove(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino);
int e4_dir_set(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type);
int e4_dir_init(struct e4_tx *h, struct e4_inode *dir, uint32_t parent);
int e4_dir_set_parent(struct e4_tx *h, struct e4_inode *dir, uint32_t parent);
int e4_dir_empty(struct e4_inode *dir);
int e4_dir_inline_convert(struct e4_tx *h, struct e4_inode *dir);
unsigned e4_mode_to_ft(uint16_t mode);

/* small helpers (util.c) */
void e4_strlcpy(char *dst, const char *src, size_t size);
void e4_snprintf(char *dst, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
uint32_t e4_log2(uint64_t x);

#endif
