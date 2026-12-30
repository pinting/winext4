/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Internal structures and functions of the core. */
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

#define E4_BUF_UPTODATE 0x01    /* data contains the block's contents */
#define E4_BUF_DIRTY    0x02    /* changed but not yet written to its home location */
#define E4_BUF_PINNED   0x04    /* never evicted, for group descriptors and replayed blocks */
#define E4_BUF_OVERLAY  0x08    /* replayed from the journal on a read-only mount, so newer than what's on disk */
#define E4_BUF_VERIFIED 0x10    /* the checksum has been checked */

struct e4_buf {
    uint64_t blk;
    volatile long refs;
    volatile uint32_t flags;
    struct e4_buf *hnext;
    struct e4_buf *lru_prev, *lru_next;
    struct e4_fs *fs;
    uint8_t *data;
    /* For writing (tx.c), the running transaction's list. tx_tid is the ID of that transaction
     * while the buffer is on the list, and 0 otherwise. commits is the number of commits which
     * still have to write it home. */
    struct e4_buf *tx_next;
    uint32_t tx_tid;
    uint32_t commits;
};

/* other threads might be changing these flags (E4_BUF_*) */
static inline uint32_t e4_buf_flags(const struct e4_buf *b) { return __atomic_load_n(&b->flags, __ATOMIC_ACQUIRE); }

#define E4_BC_SHARDS 32

struct e4_bcache {
    e4_mutex *lock;
    struct e4_buf **hash;
    uint32_t hash_mask;
    uint32_t count, max;
    struct e4_buf lru;          /* sentinel of the list of unreferenced buffers, least recently used first */
    e4_lock *shard[E4_BC_SHARDS];
};

int e4_bc_init(struct e4_fs *fs, uint32_t max_buffers);
void e4_bc_free(struct e4_fs *fs);
/* Returns the block, reading it if necessary. */
int e4_bread(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
/* Returns the block without reading it, for callers who are going to fill it themselves. */
int e4_bget(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
void e4_brelse(struct e4_buf *b);
/* Evicts unreferenced clean buffers. If all is set, this evicts all of them. */
void e4_bc_shrink(struct e4_fs *fs, bool all);
/* Drops cached copies of freed blocks if they're unreferenced. */
void e4_bforget(struct e4_fs *fs, uint64_t blk, uint64_t count);
/* On a read-only mount, returns the replayed copy of blk with a reference, or NULL. */
struct e4_buf *e4_bc_overlay(struct e4_fs *fs, uint64_t blk);

/* Returns a new block, zeroed and up to date, without reading it from disk. */
int e4_bnew(struct e4_fs *fs, uint64_t blk, struct e4_buf **out);
/* Returns the shard lock of a block. Hold this while copying data into a buffer that several
 * inodes or groups share, i.e. inode tables and descriptor blocks. */
e4_lock *e4_bc_shard(struct e4_fs *fs, uint64_t blk);

/* Device access in units of blocks. */
int e4_dev_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);
int e4_dev_write(struct e4_fs *fs, uint64_t blk, uint32_t count, const void *buf, unsigned flags);
/* Reads data blocks, using the overlay for blocks that have been replayed. */
int e4_data_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf);

/* ------------------------------------------------------------------------
 * The file system
 * ------------------------------------------------------------------------ */

struct e4_journal;
struct e4_txn;
struct e4_jwriter;

#define E4_ISEQ 64

struct e4_range {
    uint64_t start, count;
};

struct e4_fs {
    void *dev;
    uint64_t dev_size;
    uint32_t sector_size;

    struct e4_super sb;         /* in-memory copy, protected by sb_lock */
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
    struct e4_buf **gdt;        /* descriptor blocks, which are pinned */
    uint64_t *gdt_loc;          /* their block numbers */
    struct e4_range *meta;      /* superblocks, descriptors, bitmaps and inode tables, sorted */
    uint32_t meta_count;

    bool readonly;
    bool discard;               /* whether to discard freed clusters once they can be reused */
    char ro_reason[96];

    struct e4_bcache bc;

    e4_mutex *icache_lock;
    struct e4_inode **ihash;
    uint32_t ihash_mask;
    uint32_t icount;            /* number of inodes in the table, both referenced and cached */
    /* Incremented when an inode is removed from the table. Tells iget that what it was reading from
     * disk in the meantime might be out of date. */
    uint32_t iseq[E4_ISEQ];
    /* Unreferenced inodes kept for the next iget, such as after a directory listing or stat.
     * Least recently used first, and at most lru_max of them. If that's 0 we don't keep any. */
    struct e4_inode *lru_first, *lru_last;
    uint32_t lru_count, lru_max;

    /* Protects the reference counts of shared xattr blocks and EA inodes (xattr.c). Taken within
     * handles, and by readers while checking a block's checksum. Take this before alloc_lock. */
    e4_mutex *xattr_lock;

    /* recently listed htree leaves in hash order (htree.c) */
    e4_mutex *dxc_lock;
    struct e4_dxc_slot *dxc;

    struct e4_journal *journal;
    uint32_t overlay_count;     /* number of replayed blocks kept in memory */

    const void *cf_table;       /* normalization tables for casefold, or NULL */
    bool cf_strict;

    volatile long corrupt_count;

    /* For writing (tx.c). Handles hold tx_lock shared, and a commit takes it exclusively while
     * closing the transaction. */
    e4_lock *tx_lock;
    e4_lock *commit_lock;       /* only one commit at a time */
    e4_lock *txlist_lock;       /* protects the running transaction's list of buffers */
    struct e4_txn *running;
    uint32_t max_tx_bufs;       /* commit before a transaction gets larger than this */
    uint32_t tx_hard;           /* absolute maximum, as the log wouldn't have room for more */
    bool parking;               /* shutting down, so iput leaves deleted inodes alone (icache_lock) */
    uint32_t evicting;          /* number of iputs currently freeing a deleted inode (icache_lock) */
    bool closing;               /* shutting down, so no new handles are allowed... */
    void *closer;               /* ...except by this thread, which frees the deleted files */
    struct e4_jwriter *jw;      /* NULL if there's no journal or the volume is read-only */
    uint32_t commit_ms;         /* commit interval */
    uint64_t last_commit_ms;
    volatile long sb_dirty;     /* the superblock has changed, so the next commit has to write it */
    bool committing;            /* a transaction is being written (atomic) */
    int write_error;            /* error from a failed write, after which the volume became read-only */
    uint16_t mount_state;       /* s_state from before the mount, restored when unmounting */
    volatile int err_pending;   /* there's an error to record in the superblock */
    const char *err_what;
    uint64_t err_where;
    uint64_t kbytes_written;

    /* Allocation (alloc.c). alloc_lock protects the counters and the contents of the bitmaps. */
    e4_lock *alloc_lock;
    uint64_t free_clusters;
    uint64_t free_inodes;
    uint64_t dirs;
    uint64_t reserved_clusters; /* reserved for files that have grown in the cache (delayed allocation) */
    /* Reserved for blocks of extent trees and block maps. Writing data that we've already accepted
     * can need some of these, even into blocks that the file already has. This is s_resv_clusters
     * in Linux. */
    uint64_t tree_clusters;
    /* Per group, clusters freed by a transaction that might still be replayed: the running one, the
     * one being committed and those in the log. */
    uint8_t **pend[3];
    uint64_t pend_clusters;     /* number of free clusters blocked by these maps (txlist_lock) */
    /* One bit per group for each generation, set if all of the group's clusters are blocked. This
     * is used if there wasn't enough memory for the map, see e4_tx_pending_free. */
    uint8_t *pend_all[3];
    uint32_t last_group;        /* the group of the last new file */
    uint32_t next_generation;

    /* Orphans (orphan.c), in the same order as the list on disk. */
    struct e4_inode *orphans;   /* protected by sb_lock */
    e4_mutex *orphan_lock;      /* protects an orphan file block's slots together with its checksum */
    uint8_t *orphan_used;       /* slots in use in the orphan file */
    uint32_t orphan_slots, orphan_per_block;
    struct e4_inode *orphan_file;

    /* Multiple mount protection (mmp.c) */
    uint64_t mmp_block;
    uint32_t mmp_seq;
    uint64_t mmp_last_ms;
    uint32_t mmp_interval;

    /* Quota (quota.c) */
    struct e4_quota *quota[3];
    bool quota_on;
};

static inline uint32_t e4_le32(const void *p) { uint32_t v; e4_memcpy(&v, p, 4); return v; }
static inline uint16_t e4_le16(const void *p) { uint16_t v; e4_memcpy(&v, p, 2); return v; }

/* Group descriptors (super.c) */
struct e4_group_desc *e4_gd(struct e4_fs *fs, uint32_t group);
uint64_t e4_gd_block_bitmap(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_gd_inode_bitmap(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_gd_inode_table(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_free_blocks(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_free_inodes(struct e4_fs *fs, const struct e4_group_desc *gd);
uint32_t e4_gd_used_dirs(struct e4_fs *fs, const struct e4_group_desc *gd);
/* these flags can get set while mounted, by the first large file, orphan or full directory */
static inline bool e4_ro_compat(struct e4_fs *fs, uint32_t f) {
    return __atomic_load_n(&fs->ro_compat, __ATOMIC_RELAXED) & f;
}
uint32_t e4_gd_itable_unused(struct e4_fs *fs, const struct e4_group_desc *gd);
uint64_t e4_sb_blocks(const struct e4_super *sb);
uint64_t e4_sb_free_blocks(const struct e4_super *sb);
uint64_t e4_sb_r_blocks(const struct e4_super *sb);
uint64_t e4_group_first_block(struct e4_fs *fs, uint32_t group);
bool e4_group_has_super(struct e4_fs *fs, uint32_t group);
int e4_meta_ranges(struct e4_fs *fs, uint64_t *overlap);
bool e4_blocks_ok(struct e4_inode *in, uint64_t blk, uint64_t count);

/* Copies the counters and error records to fs->sb. Called with sb_lock held. */
void e4_super_update(struct e4_fs *fs);
/* Writes the superblock and its checksum to disk. The caller has to hold sb_lock or have
 * exclusive use of fs. */
int e4_super_write(struct e4_fs *fs);

/* Logs and counts the corruption, and tells the OS layer about it. Returns E4_ERR_CORRUPT. */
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
/* Calculates the checksum of the dx node (root or interior) at blk, whose count and limit are at
 * count_off. Returns false if there's no room for a tail. */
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
    struct e4_inode *lru_prev, *lru_next;  /* in fs's LRU list while unreferenced */
    bool on_lru;
    e4_lock *lock;

    uint8_t *raw;               /* the inode as on disk, fs->inode_size bytes */
    uint32_t csum_seed;

    uint16_t mode;
    uint32_t flags;
    uint64_t size;
    uint16_t extra_isize;
    uint64_t file_acl;
    bool bad;                   /* failed validation when loaded */
    struct e4_open_sizes open;  /* what the OS layer reports while it has the file open */
    uint32_t names_added;       /* number of names added to a directory since it was loaded */
    volatile uint32_t dos;      /* from user.DOSATTRIB, see e4_attr.dos */
    volatile uint32_t reparse;  /* tag from user.SmbReparse, see e4_attr.reparse */
    volatile bool acl;          /* see e4_attr.acl */

    /* writing */
    bool dying;                 /* being deleted now that its last reference is gone, so iget refuses it */
    bool unhashed;              /* no longer in the table, as a new inode has the same number */
    bool on_orphan;             /* in the orphan list or orphan file */
    struct e4_inode *orph_prev, *orph_next;
    int32_t orph_slot;          /* slot in the orphan file, or -1 */
};

void e4_dxc_free(struct e4_fs *fs);

static inline struct e4_inode_raw *e4_raw(struct e4_inode *inode) { return (struct e4_inode_raw *)inode->raw; }
static inline bool e4_is_dir(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFDIR; }
static inline bool e4_is_reg(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFREG; }
static inline bool e4_is_lnk(const struct e4_inode *i) { return (i->mode & E4_S_IFMT) == E4_S_IFLNK; }

/* Like iget, but also loads deleted inodes (orphans). */
int e4_iget_flags(struct e4_fs *fs, uint32_t ino, bool orphan, struct e4_inode **out);
/* Drops inode ino from the cache if it's unreferenced. */
void e4_icache_forget(struct e4_fs *fs, uint32_t ino);
/* Adds a new inode to the table. Returns false if its number is already in use. */
bool e4_icache_add(struct e4_fs *fs, struct e4_inode *in);
/* Returns the block containing the inode, and its offset in bytes within that. */
int e4_inode_loc(struct e4_fs *fs, uint32_t ino, uint64_t *blk, uint32_t *off);
uint32_t e4_inode_blocks_used(struct e4_inode *inode); /* number of i_block entries used by block maps */
void e4_decode_time(uint32_t base, uint32_t extra, bool has_extra, struct e4_time *t);
bool e4_fast_symlink(struct e4_inode *inode);

/* ------------------------------------------------------------------------
 * Block maps (extents.c, indirect.c, inline.c)
 * ------------------------------------------------------------------------ */

int e4_ext_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);
int e4_ind_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);
/* Checks the extent header of a node. For the root in i_block, max_entries depends on the size
 * of that. */
int e4_ext_check_header(struct e4_inode *inode, const struct e4_extent_header *eh, unsigned room, int depth);

/* Returns the size of the inline data area, or copies its contents. */
int e4_inline_size(struct e4_inode *inode, uint32_t *size);
int e4_inline_read(struct e4_inode *inode, uint32_t off, void *buf, uint32_t len);

/* ------------------------------------------------------------------------
 * Directories (dir.c, htree.c, hash.c)
 * ------------------------------------------------------------------------ */

/* Decodes rec_len, which is stored differently for 64 KiB blocks. */
static inline uint32_t e4_rec_len(uint16_t raw, uint32_t bs) {
    if (bs < 65536)
        return raw;
    if (raw == 65535 || raw == 0)
        return bs;
    return (raw & 65532u) | ((uint32_t)(raw & 3) << 16);
}

/* Checks the entry at offset off in a block. bs is the usable size, without the tail. */
bool e4_dirent_ok(struct e4_fs *fs, const uint8_t *blk, uint32_t off, uint32_t size);

struct e4_dx_hash {
    uint32_t hash, minor;
    int version;
};

/* Calculates the hash of a name in directory dir. The version and seed come from the dx root. */
int e4_dirhash(struct e4_fs *fs, struct e4_inode *dir, int version, const char *name, unsigned len,
               struct e4_dx_hash *out);
int e4_dirhash_raw(int version, const uint32_t *seed, const char *name, unsigned len, uint32_t *hash, uint32_t *minor);

/* Reads logical block lblk of a directory and checks it, including its checksum if it's a leaf. */
int e4_dir_bread(struct e4_inode *dir, uint32_t lblk, struct e4_buf **out);
bool e4_dir_is_dx(struct e4_inode *dir);
#define E4_CF_MAX 4096

/* A name to look up. In casefolded directories this also has its casefolded form (flen >= 0),
 * and a buffer of E4_CF_MAX bytes for folding the names of entries. */
struct e4_qname {
    const char *name;
    unsigned len;
    const char *folded;
    int flen;
    char *scratch;
};

/* Searches a leaf block for the name. *off is set to the entry's offset. */
int e4_dir_find_in_block(struct e4_inode *dir, const uint8_t *blk, uint32_t size, const struct e4_qname *q,
                         uint32_t *ino, unsigned *type, uint32_t *off);
int e4_dx_lookup(struct e4_inode *dir, const struct e4_qname *q, uint32_t *ino, unsigned *type);
int e4_dx_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx);
/* Lists a directory that has only one block, or is stored in its inode. The entries are in the
 * order that they'll have once the directory gets an index, so that a listing can carry on if it
 * grows in between. Linux does the same. This drops the reference to b. */
int e4_dx_list_block(struct e4_inode *dir, struct e4_buf *b, uint64_t cookie, e4_filldir fill, void *ctx);
int e4_dx_list_inline(struct e4_inode *dir, const uint8_t *data, uint32_t size, uint64_t cookie, e4_filldir fill, void *ctx);
/* Returns the hash version for a new index, not including "unsigned". */
int e4_dx_new_version(struct e4_fs *fs);
/* Returns the usable size of a leaf block, without the checksum tail. */
uint32_t e4_dir_leaf_size(struct e4_fs *fs, const uint8_t *blk);

/* ------------------------------------------------------------------------
 * Casefolding (casefold.c)
 * ------------------------------------------------------------------------ */

int e4_cf_init(struct e4_fs *fs);
/* Casefolds name into out (NFD plus full casefolding, like Linux's utf8_casefold). Returns the
 * length, or a negative error if it's not valid UTF-8, in which case names are compared as
 * bytes. */
int e4_casefold(struct e4_fs *fs, const char *name, unsigned len, char *out, unsigned out_len);

/* ------------------------------------------------------------------------
 * Xattrs (xattr.c)
 * ------------------------------------------------------------------------ */

int e4_xattr_get_int(struct e4_inode *inode, int index, const char *name, unsigned len, void *buf, size_t size,
                     size_t *vlen);

/* ------------------------------------------------------------------------
 * Journal (journal.c)
 * ------------------------------------------------------------------------ */

/* Replays the journal if it needs recovery. For read-write mounts this writes to disk, and for
 * read-only ones to pinned overlay buffers. */
int e4_journal_recover(struct e4_fs *fs, char *why, size_t why_len);

/* ------------------------------------------------------------------------
 * Transactions (tx.c)
 * ------------------------------------------------------------------------ */

/* A handle on the running transaction. All changes to metadata have to happen inside one. The
 * lock order is: inode locks (directory before child), handle, allocator, buffers. Don't take an
 * inode lock while holding a handle, unless it's only ever taken inside handles (EA inodes and
 * quota files). */
struct e4_tx {
    struct e4_fs *fs;
    uint32_t credits;
    uint32_t tid;
    uint32_t dirtied;           /* number of buffers it has changed, see e4_tx_end_err */
};

/* Starts a handle for an operation which changes at most credits blocks. */
int e4_tx_begin(struct e4_fs *fs, uint32_t credits, struct e4_tx *h);
/* Call this when a buffer's contents have changed, or will have before the handle ends. */
int e4_tx_dirty(struct e4_tx *h, struct e4_buf *b);
int e4_tx_end(struct e4_tx *h);
/* Ends the handle of an operation that returned err. Returns err, or any error from ending it.
 * If an operation has changed buffers and then failed because of memory, I/O or corruption, its
 * incomplete change is in the running transaction. This can never be committed, so the volume
 * becomes read-only, like a journal abort in Linux. */
int e4_tx_end_err(struct e4_tx *h, int err);
/* Records clusters freed by the running transaction, so that they aren't reused before it has
 * been committed. */
int e4_tx_pending_free(struct e4_tx *h, uint32_t group, uint32_t first, uint32_t count);
/* Makes sure that n more clusters are available right now, without having to wait for pending
 * frees. This is for operations that can't be undone. Don't call this with a handle. */
int e4_have_clusters(struct e4_fs *fs, uint64_t n);
/* Returns the number of free clusters that can't be used before the next commit. */
uint64_t e4_frees_pending(struct e4_fs *fs);
bool e4_tx_unclean(struct e4_fs *fs);
bool e4_tx_is_pending(struct e4_fs *fs, uint32_t group, uint32_t cluster);
int e4_tx_init(struct e4_fs *fs);
void e4_tx_free(struct e4_fs *fs);
/* Sets up the journal writer. The journal has to have been recovered, i.e. be empty. */
int e4_jw_init(struct e4_fs *fs, char *why, size_t why_len);
void e4_jw_free(struct e4_fs *fs);
/* Makes the volume read-only after a failed write. Returns err. */
int e4_write_failed(struct e4_fs *fs, int err, const char *what);

/* Timestamps */
void e4_encode_time(const struct e4_time *t, uint32_t *base, uint32_t *extra);

/* ------------------------------------------------------------------------
 * Allocation (alloc.c)
 * ------------------------------------------------------------------------ */

int e4_alloc_init(struct e4_fs *fs);
void e4_alloc_free(struct e4_fs *fs);
uint32_t e4_group_clusters(struct e4_fs *fs, uint32_t group);
/* Allocates up to want blocks near goal. With bigalloc this keeps goal's offset within its
 * cluster. meta allocations can use the root reserve. The blocks are added to in's i_blocks and
 * quota. */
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

/* Encodes the in-memory fields into raw, and copies the inode to its block in the table. */
int e4_inode_write(struct e4_tx *h, struct e4_inode *in);
/* Creates an inode with no links in the inode cache. The caller gets a reference. */
struct e4_inode *e4_inode_mem(struct e4_fs *fs);
void e4_inode_mem_free(struct e4_inode *in);
int e4_inode_new(struct e4_tx *h, struct e4_inode *dir, uint16_t mode, uint32_t uid, uint32_t gid,
                 struct e4_inode *mem, struct e4_inode **out);
/* Abandons a new inode, inside the handle that created it. This drops the reference. */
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
/* Frees the blocks and number of a deleted inode whose last reference is gone. Don't call this
 * with a handle. */
int e4_inode_evict(struct e4_inode *in);
/* Returns 0 if the volume can be changed, and otherwise the error. */
int e4_writable(struct e4_fs *fs);

/* ------------------------------------------------------------------------
 * Block maps, writing (extents.c, indirect.c, map.c)
 * ------------------------------------------------------------------------ */

void e4_ext_init_root(struct e4_inode *in);
int e4_ext_insert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint64_t pblk, uint32_t len, bool unwritten);
/* Marks the first *done of the len unwritten blocks at lblk as written. */
int e4_ext_convert(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, uint32_t *done);
/* Unmaps [from, to) and frees the blocks. *budget limits the number of extents to deal with. If
 * it reaches 0, call this again in a new handle. Returns 1 if there's more to do. */
int e4_ext_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget);
/* Allocates at most len blocks for the hole at lblk, without going past its end. */
int e4_ext_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m);
int e4_ind_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, struct e4_map *m);
/* Frees the blocks of [from, to) in a file with a block map. Returns 1 if there's more to do. */
int e4_ind_remove(struct e4_tx *h, struct e4_inode *in, uint32_t from, uint32_t to, uint32_t *budget);

/* Maps [lblk, lblk + len), allocating blocks for holes. If unwritten isn't set, this also marks
 * unwritten extents as written. m is set to the first piece. */
int e4_map_alloc(struct e4_tx *h, struct e4_inode *in, uint32_t lblk, uint32_t len, bool unwritten, struct e4_map *m);
/* Frees the blocks of logical blocks from onwards, using its own handles. The inode has to be
 * locked, and its size already set. */
int e4_free_range(struct e4_inode *in, uint32_t from, uint32_t to);
/* Converts an inline file to one with extents or a block map. */
int e4_inline_convert(struct e4_tx *h, struct e4_inode *in);

/* ------------------------------------------------------------------------
 * Orphans, MMP, quota (orphan.c, mmp.c, quota.c)
 * ------------------------------------------------------------------------ */

int e4_orphan_init(struct e4_fs *fs);
void e4_orphan_free(struct e4_fs *fs);
int e4_orphan_add(struct e4_tx *h, struct e4_inode *in);
int e4_orphan_del(struct e4_tx *h, struct e4_inode *in);
/* Deals with orphans left by a crash. For read-write mounts only. */
int e4_orphan_recover(struct e4_fs *fs);

int e4_mmp_start(struct e4_fs *fs, char *why, size_t why_len);
int e4_mmp_tick(struct e4_fs *fs);
void e4_mmp_stop(struct e4_fs *fs);

int e4_quota_init(struct e4_fs *fs, char *why, size_t why_len);
void e4_quota_free(struct e4_fs *fs);
/* Adds to the usage of an inode's owners, in bytes and inodes. */
void e4_quota_charge(struct e4_inode *in, int64_t bytes, int64_t inodes);
/* Moves an inode's usage to different owners, for chown or a change of project. */
/* Returns E4_ERR_DQUOT if this would exceed a limit for one of in's IDs. */
int e4_quota_check(struct e4_inode *in, int64_t bytes, int64_t inodes);
/* Creates entries for these IDs in the quota files, inside the handle that first adds to their
 * usage. */
int e4_quota_prepare(struct e4_tx *h, uint32_t uid, uint32_t gid, uint32_t projid);
int e4_quota_prepare_pending(struct e4_tx *h);
bool e4_quota_has_pending(struct e4_fs *fs);
/* Moves in's usage to new IDs, which have to be prepared already. Returns E4_ERR_DQUOT if this
 * would exceed their limits. */
int e4_quota_transfer(struct e4_inode *in, uint32_t uid, uint32_t gid, uint32_t projid);
int e4_quota_sync(struct e4_tx *h);

/* Reads the information that Windows keeps in xattrs into in->dos, in->reparse and in->acl.
 * Called when an inode is loaded and after its xattrs have changed. */
void e4_windows_load(struct e4_inode *in);

/* Writing xattrs (xattr.c) */
struct e4_xattr_change;
int e4_xattr_change_new(struct e4_inode *in, int index, const char *name, unsigned len, const void *value,
                        size_t vlen, unsigned flags, struct e4_xattr_change **out);
int e4_xattr_change_apply(struct e4_tx *h, struct e4_inode *in, struct e4_xattr_change *c);
void e4_xattr_change_free(struct e4_xattr_change *c);
/* Frees the xattr block and EA inodes of a deleted inode. */
/* Returns the number of EA inodes used by in's xattrs, both in the inode itself and in its
 * block. */
int64_t e4_xattr_ea_inode_refs(struct e4_inode *in);
int e4_xattr_delete_inode(struct e4_tx *h, struct e4_inode *in);

/* Writing to directories (dirw.c) */
int e4_dir_add_prepare(struct e4_tx *h, struct e4_inode *dir);
int e4_dir_add(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type);
int e4_dir_remove(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino);
int e4_dir_set(struct e4_tx *h, struct e4_inode *dir, const char *name, unsigned len, uint32_t ino, unsigned type);
int e4_dir_init(struct e4_tx *h, struct e4_inode *dir, uint32_t parent);
int e4_dir_set_parent(struct e4_tx *h, struct e4_inode *dir, uint32_t parent);
int e4_dir_empty(struct e4_inode *dir);
int e4_dir_inline_convert(struct e4_tx *h, struct e4_inode *dir);
unsigned e4_mode_to_ft(uint16_t mode);

/* Small helpers (util.c) */
void e4_strlcpy(char *dst, const char *src, size_t size);
void e4_snprintf(char *dst, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
uint32_t e4_log2(uint64_t x);

#endif
