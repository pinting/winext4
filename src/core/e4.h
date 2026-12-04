/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The ext4 core's API, used by the FSD and the host tests.
 *
 * Objects: an e4_fs is a mounted volume; an e4_inode is a referenced in-memory inode
 * (e4_iget/e4_iput). Every function returns 0 or a negative E4_ERR_*. Locking: callers
 * hold an inode's lock (e4_ilock_*) shared for reads of its contents and exclusive for
 * changes; the core locks everything else itself. */
#ifndef E4_H
#define E4_H

#include "e4_types.h"
#include "e4_os.h"

enum {
    E4_OK = 0,
    E4_ERR_IO = -1,
    E4_ERR_CORRUPT = -2,
    E4_ERR_NOMEM = -3,
    E4_ERR_NOENT = -4,
    E4_ERR_NOTDIR = -5,
    E4_ERR_ISDIR = -6,
    E4_ERR_EXIST = -7,
    E4_ERR_NOSPC = -8,
    E4_ERR_ROFS = -9,
    E4_ERR_NOTEMPTY = -10,
    E4_ERR_INVAL = -11,
    E4_ERR_NAMETOOLONG = -12,
    E4_ERR_FBIG = -13,
    E4_ERR_PERM = -14,
    E4_ERR_UNSUPP = -15,
    E4_ERR_RANGE = -16,     /* buffer too small */
    E4_ERR_NODATA = -17,    /* no such xattr */
    E4_ERR_MLINK = -18,
    E4_ERR_ACCESS = -19,    /* encrypted, no key */
    E4_ERR_BUSY = -20,
    E4_ERR_DQUOT = -21,
    E4_ERR_LOOP = -22,
};

const char *e4_strerror(int err);

struct e4_fs;
struct e4_inode;

/* ------------------------------------------------------------------------
 * Probing and mounting
 * ------------------------------------------------------------------------ */

enum e4_verdict {
    E4_NOT_EXT4 = 0,    /* no (valid) superblock */
    E4_MOUNT_RW,
    E4_MOUNT_RO,        /* features or state allow read-only only */
    E4_REFUSE,          /* ext4, but can't be mounted */
};

struct e4_probe {
    enum e4_verdict verdict;
    uint8_t uuid[16];
    char label[17];
    uint32_t block_size;
    uint64_t blocks;
    uint32_t incompat, ro_compat, compat;
    bool needs_recovery;
    char why[96];       /* reason for RO/REFUSE */
};

/* Looks at the 1024 bytes at byte 1024 of a device of dev_size bytes. No I/O. */
void e4_probe_super(const void *sb, uint64_t dev_size, struct e4_probe *out);

struct e4_mount_opts {
    bool readonly;          /* the device or the user asks for read-only */
    uint32_t cache_mb;      /* metadata cache size; 0: default */
    uint32_t commit_sec;    /* commit interval; 0: default (5 s) */
};

/* dev is passed to e4_os_read/write. why gets a reason on failure or read-only mounts. */
int e4_mount(void *dev, uint64_t dev_size, uint32_t sector_size, const struct e4_mount_opts *opts,
             struct e4_fs **out, char *why, size_t why_len);
/* Writes everything back and frees the fs; every inode must have been put. */
int e4_unmount(struct e4_fs *fs);

struct e4_statfs {
    uint32_t block_size;
    uint32_t cluster_size;
    uint64_t blocks;
    uint64_t free_blocks;       /* for everyone */
    uint64_t avail_blocks;      /* minus the reserved blocks */
    uint64_t inodes;
    uint64_t free_inodes;
    uint8_t uuid[16];
    char label[17];
    uint32_t incompat, ro_compat, compat;
    bool readonly;
    bool casefold;              /* the volume has the casefold feature */
    uint32_t max_name;          /* 255 */
};
void e4_statfs(struct e4_fs *fs, struct e4_statfs *st);
bool e4_readonly(struct e4_fs *fs);

/* ------------------------------------------------------------------------
 * Inodes
 * ------------------------------------------------------------------------ */

struct e4_time {
    int64_t sec;
    uint32_t nsec;
};

/* A snapshot of an inode's attributes (e4_getattr). */
struct e4_attr {
    uint32_t ino;
    uint16_t mode;          /* E4_S_IF* | permissions */
    uint32_t uid, gid;
    uint32_t links;
    uint64_t size;
    uint64_t alloc_bytes;   /* i_blocks in bytes */
    uint32_t flags;         /* E4_*_FL */
    uint32_t generation;
    uint32_t projid;
    struct e4_time atime, mtime, ctime, crtime;
    bool has_crtime;
    uint32_t rdev_major, rdev_minor;    /* character and block devices */
    bool encrypted;         /* no access to contents or names */
};

int e4_iget(struct e4_fs *fs, uint32_t ino, struct e4_inode **out);
void e4_iref(struct e4_inode *inode);
void e4_iput(struct e4_inode *inode);
uint32_t e4_ino(struct e4_inode *inode);
void e4_getattr(struct e4_inode *inode, struct e4_attr *a);

void e4_ilock_shared(struct e4_inode *inode);
void e4_ilock_excl(struct e4_inode *inode);
void e4_iunlock(struct e4_inode *inode);

/* ------------------------------------------------------------------------
 * File contents
 * ------------------------------------------------------------------------ */

enum { E4_MAP_HOLE = 0, E4_MAP_DATA = 1, E4_MAP_UNWRITTEN = 2 };

struct e4_map {
    uint32_t lblk;      /* first logical block */
    uint32_t len;       /* blocks */
    uint64_t pblk;      /* first physical block (DATA, UNWRITTEN) */
    int kind;
};

/* The mapping of lblk: the run of up to max blocks starting there with the same kind
 * (physically contiguous for DATA/UNWRITTEN). Holes extend to the next mapped block. */
int e4_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);

/* Reads [off, off+len) clamped at the file size; holes and unwritten extents read as
 * zeros. *done gets the bytes read. Inline data is supported. */
int e4_read(struct e4_inode *inode, uint64_t off, void *buf, size_t len, size_t *done);

/* Whether the file's data must be read through e4_read (inline data, or blocks replayed
 * from the journal only into memory) instead of mapping it with e4_bmap. */
bool e4_read_needs_core(struct e4_inode *inode);

/* symlink target (not NUL-terminated); E4_ERR_RANGE with *len set if size is too small */
int e4_readlink(struct e4_inode *inode, char *buf, size_t size, size_t *len);

/* ------------------------------------------------------------------------
 * Directories
 * ------------------------------------------------------------------------ */

/* Called for each entry: return 0 to go on, 1 to stop before this entry (it's returned
 * again when resuming from the last cookie), or a negative error. next is the cookie that
 * resumes after this entry. "." and ".." are included. */
typedef int (*e4_filldir)(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type,
                          uint64_t next);

/* cookie 0 starts at the beginning; E4_COOKIE_EOF is returned as the next cookie of no
 * entry, it means the end */
#define E4_COOKIE_EOF UINT64_MAX
int e4_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx);

/* exact lookup (casefolded directories: by the casefolded name, like Linux) */
int e4_lookup(struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino, unsigned *type);

/* whether the directory is casefolded (+F) */
bool e4_dir_casefolded(struct e4_inode *dir);

/* ------------------------------------------------------------------------
 * Extended attributes
 * ------------------------------------------------------------------------ */

/* index: E4_XATTR_INDEX_*; name without the prefix */
typedef int (*e4_xattr_cb)(void *ctx, int index, const char *name, unsigned len, uint32_t value_size);
int e4_xattr_list(struct e4_inode *inode, e4_xattr_cb cb, void *ctx);
/* E4_ERR_NODATA if missing; E4_ERR_RANGE (with *vlen) if size is too small; buf may be
 * NULL with size 0 to ask the size */
int e4_xattr_get(struct e4_inode *inode, int index, const char *name, unsigned len, void *buf, size_t size,
                 size_t *vlen);

/* ------------------------------------------------------------------------
 * Names (name.c): the name policy shared with the FSD
 * ------------------------------------------------------------------------ */

/* Converts an ext4 name to UTF-16 (invalid bytes → U+DC80+b, forbidden characters →
 * U+F000+c). Returns the number of UTF-16 units, or E4_ERR_RANGE if out is too small. */
int e4_name_to_utf16(const char *name, unsigned len, uint16_t *out, unsigned out_len);
/* The reverse; E4_ERR_INVAL for names ext4 can't store ("." / ".." / '/' / NUL / bad
 * surrogates), E4_ERR_NAMETOOLONG over 255 bytes. Returns the length in bytes. */
int e4_name_from_utf16(const uint16_t *name, unsigned len, char *out, unsigned out_len);

#endif
