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
    bool bad_csum;      /* it looks like a superblock, but its checksum is wrong (uuid is set) */
    char why[96];       /* reason for RO/REFUSE */
};

/* Looks at the 1024 bytes at byte 1024 of a device of dev_size bytes. No I/O. */
void e4_probe_super(const void *sb, uint64_t dev_size, struct e4_probe *out);
/* The same for a device, which is read (dev and sector_size as for e4_mount). A superblock that a power cut has left
 * half written counts as a whole one, if a backup vouches for it; the mount puts it right. Returns an E4_ERR_*. */
int e4_probe_dev(void *dev, uint64_t dev_size, uint32_t sector_size, struct e4_probe *out);

struct e4_mount_opts {
    bool readonly;          /* the device or the user asks for read-only */
    uint32_t cache_mb;      /* metadata cache size; 0: default */
    uint32_t commit_sec;    /* commit interval; 0: default (5 s) */
    bool nodiscard;         /* don't tell the device about freed clusters (TRIM) */
};

/* dev is passed to e4_os_read/write. why gets a reason on failure or read-only mounts. */
int e4_mount(void *dev, uint64_t dev_size, uint32_t sector_size, const struct e4_mount_opts *opts,
             struct e4_fs **out, char *why, size_t why_len);
/* System shutdown: commits, leaves the volume clean and refuses writes from then on
 * (files may still be open; those deleted meanwhile are emptied and freed; e4_unmount still
 * frees the fs). */
int e4_shutdown(struct e4_fs *fs);
/* The volume is someone else's now (a formatter's): nothing is written any more, what isn't
 * on disk yet is lost. */
void e4_abandon(struct e4_fs *fs, const char *why);
/* a number that tells the volume whose superblock (raw, 1 KiB) this is from others, and from
 * itself once anything else has mounted or checked it: it doesn't change during a mount of ours */
uint32_t e4_super_ident(const void *raw);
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
 * Writing. Callers hold the locks of every inode an operation changes exclusively: the
 * directories and the inodes named (a rename: both directories, the source and the
 * replaced inode). Inside the core every change is part of a transaction; e4_commit makes
 * everything before it durable.
 * ------------------------------------------------------------------------ */

int e4_commit(struct e4_fs *fs);
/* the same, and file data written before the call is on the medium too (write-through) */
int e4_sync(struct e4_fs *fs);
/* whether the commit interval passed with changes pending */
bool e4_commit_due(struct e4_fs *fs);
/* whether changes wait for a commit, or for one that another thread is making */
bool e4_commit_pending(struct e4_fs *fs);
/* empties the journal (the last transaction's home writes made durable) and releases the
 * clusters its transaction freed */
int e4_checkpoint(struct e4_fs *fs);
bool e4_checkpoint_due(struct e4_fs *fs);
/* freed clusters wait until their transaction can't be replayed; short of space, commit
 * and checkpoint (e4_release_frees) and try again */
int e4_release_frees(struct e4_fs *fs);
/* after an operation that ended with err: true if it ran out of space, and is to be tried again, once
 * (*tried), now that the freed clusters that waited can be had */
bool e4_retry_nospc(struct e4_fs *fs, int err, bool *tried);
/* periodic work, about once a second: commits when due, MMP updates */
int e4_tick(struct e4_fs *fs);
/* space promised to cached data that isn't allocated yet (delayed allocation), in clusters */
int e4_reserve_clusters(struct e4_fs *fs, uint64_t clusters);
void e4_unreserve_clusters(struct e4_fs *fs, uint64_t clusters);
/* the volume label (up to 16 bytes), written to every superblock copy */
int e4_set_label(struct e4_fs *fs, const char *label, unsigned len);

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
    uint32_t dos;           /* E4_DOS_KEPT and Windows' attributes, if the file has some of its own */
    uint32_t reparse;       /* the tag of the reparse point that is kept in E4_XATTR_REPARSE, or 0 */
    bool acl;               /* it may have a security descriptor in E4_XATTR_ACL */
};

int e4_iget(struct e4_fs *fs, uint32_t ino, struct e4_inode **out);
/* the same for a number that somebody made up or remembers (opening by ID), not one that the file
 * system refers to: E4_ERR_NOENT if there's no such inode, which isn't corruption */
int e4_iget_id(struct e4_fs *fs, uint32_t ino, struct e4_inode **out);
void e4_iref(struct e4_inode *inode);
void e4_iput(struct e4_inode *inode);
uint32_t e4_ino(struct e4_inode *inode);
void e4_getattr(struct e4_inode *inode, struct e4_attr *a);

void e4_ilock_shared(struct e4_inode *inode);
bool e4_ilock_tryshared(struct e4_inode *inode);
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

/* a new inode named name in dir: mode gives the type (regular, directory, symlink with
 * target, device with rdev, FIFO, socket) and permissions */
struct e4_create_args {
    uint16_t mode;
    uint32_t uid, gid;
    uint32_t rdev_major, rdev_minor;
    const char *target;     /* symlinks */
    unsigned target_len;
};
int e4_create(struct e4_inode *dir, const char *name, unsigned len, const struct e4_create_args *a,
              struct e4_inode **out);
/* another name for in (not a directory), replacing victim (NULL: none; not a directory) */
int e4_link(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, struct e4_inode *victim);
/* removes the name of in from dir (an empty directory is removed); in is deleted with its
 * last name and reference */
int e4_unlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in);
/* moves oname of odir (the inode src) to nname of ndir, replacing victim (NULL: none;
 * a directory only by an empty directory) */
#define E4_RENAME_NOREPLACE 1
int e4_rename(struct e4_inode *odir, const char *oname, unsigned olen, struct e4_inode *src, struct e4_inode *ndir,
              const char *nname, unsigned nlen, struct e4_inode *victim, unsigned flags);
/* turns the empty regular file in (named name in dir) into a symlink */
int e4_make_symlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, const char *target,
                    unsigned tlen);
/* writes data, allocating and growing the file; *done bytes written */
int e4_write(struct e4_inode *inode, uint64_t off, const void *buf, size_t len, size_t *done);
int e4_truncate(struct e4_inode *inode, uint64_t size);
#define E4_FALLOC_KEEP_SIZE 1   /* allocate without growing the size */
#define E4_FALLOC_PUNCH     2   /* free the range (keeps the size) */
#define E4_FALLOC_ZERO      4   /* the range reads as zeros afterwards */
#define E4_FALLOC_MAPPED    8   /* also in a block map, up to the file's size: zeros are written there. (Without
                                 * KEEP_SIZE the size grows with them) */
int e4_fallocate(struct e4_inode *inode, uint64_t off, uint64_t len, unsigned mode);
/* After a direct write into unwritten extents (which fallocate made, and which read as
 * zeros meanwhile) has reached the disk: [off, off+len) holds data now. Blocks of the
 * range that are holes or data already stay as they are. */
int e4_mark_written(struct e4_inode *inode, uint64_t off, uint64_t len);

/* What the OS layer shows for an inode it has open, kept here for listings, which find it through the
 * inode they hold without looking up the open file. Plain stores and loads, no lock. */
struct e4_open_sizes {
    int64_t size;       /* its cache may be ahead of the inode's own size; -1: nothing has it open */
    uint64_t space;     /* where the space ends that is reserved for the file, 0: none is */
};

void e4_set_open_size(struct e4_inode *inode, int64_t size);
void e4_set_open_space(struct e4_inode *inode, uint64_t end);
struct e4_open_sizes e4_open_sizes(struct e4_inode *inode);

/* The attributes, the open sizes (as e4_open_sizes) and whether there may be xattrs of inode ino if
 * it is in the inode cache, under one lock and without a reference: false if it isn't there
 * (or is bad or being deleted), and the caller takes the e4_iget way. For listings. */
bool e4_cached_attr(struct e4_fs *fs, uint32_t ino, struct e4_attr *a, struct e4_open_sizes *open, bool *xattrs);

struct e4_setattr {
    unsigned mask;
    uint16_t mode;          /* permission bits only */
    uint32_t uid, gid, projid;
    uint32_t flags;         /* user-changeable E4_*_FL */
    struct e4_time atime, mtime, ctime, crtime;
};
#define E4_SET_MODE   0x01
#define E4_SET_UID    0x02
#define E4_SET_GID    0x04
#define E4_SET_ATIME  0x08
#define E4_SET_MTIME  0x10
#define E4_SET_CTIME  0x20
#define E4_SET_CRTIME 0x40
#define E4_SET_FLAGS  0x80
#define E4_SET_PROJID 0x100
int e4_setattr(struct e4_inode *inode, const struct e4_setattr *sa);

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
/* all entries, in the order that is the quickest (next means nothing); 1 if some of the directory
 * can't be read, after the entries that can */
int e4_dir_scan(struct e4_inode *dir, e4_filldir fill, void *ctx);

/* links.c: the names a file has, and the directories they are in. found is called under the directory's lock, and
 * returns 1 to end the search; so does cancelled (may be NULL), which is called between the directories */
struct e4_name_search {
    int (*found)(void *ctx, uint32_t dir, const char *name, unsigned len);
    bool (*cancelled)(void *ctx);
    void *ctx;
};
/* Looks in the hints first (inode numbers of directories; 0 is none), and in the whole volume only if names are
 * missing then. E4_ERR_NOENT: it has none; E4_ERR_BUSY: cancelled, after those that were found */
int e4_find_names(struct e4_inode *file, const uint32_t *hints, unsigned nhints, const struct e4_name_search *s);
/* changes when a name is added to the directory: one that wasn't there still isn't if it's the same (dir
 * locked, and referenced in between) */
uint32_t e4_dir_names_added(struct e4_inode *dir);

/* exact lookup (casefolded directories: by the casefolded name, like Linux) */
int e4_lookup(struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino, unsigned *type);

/* whether the directory is casefolded (+F) */
bool e4_dir_casefolded(struct e4_inode *dir);

/* ------------------------------------------------------------------------
 * Extended attributes
 * ------------------------------------------------------------------------ */

/* index: E4_XATTR_INDEX_*; name without the prefix */
typedef int (*e4_xattr_cb)(void *ctx, int index, const char *name, unsigned len, uint32_t value_size);
bool e4_xattr_none(struct e4_inode *in);
int e4_xattr_list(struct e4_inode *inode, e4_xattr_cb cb, void *ctx);
/* E4_ERR_NODATA if missing; E4_ERR_RANGE (with *vlen) if size is too small; buf may be
 * NULL with size 0 to ask the size */
/* sets (value != NULL) or removes an xattr */
#define E4_XATTR_CREATE  1      /* fail if it exists */
#define E4_XATTR_REPLACE 2      /* fail if it doesn't */
int e4_xattr_set(struct e4_inode *inode, int index, const char *name, unsigned len, const void *value, size_t vlen,
                 unsigned flags);
/* gives an xattr another name, in one transaction. One that has that name already goes if it's empty or a single
 * byte (a stream without data), else: E4_ERR_EXIST */
int e4_xattr_rename(struct e4_inode *inode, int index, const char *name, unsigned len, const char *to, unsigned to_len);
int e4_xattr_get(struct e4_inode *inode, int index, const char *name, unsigned len, void *buf, size_t size,
                 size_t *vlen);

/* Windows' attributes (hidden, system, ...), which ext4 has no place for: Samba's extended attribute
 * user.DOSATTRIB keeps them, as text ("0x22"), or trusted.DOSATTRIB for links, which can't have the other for Linux. Changing them needs the inode's lock exclusively;
 * dos without E4_DOS_KEPT: the file has none of its own any more. */
#define E4_DOS_KEPT 0x80000000u
int e4_dos_set(struct e4_inode *inode, uint32_t dos);

/* A file's or directory's reparse point (junctions, ...), whole and as Windows has it, is in this attribute of
 * E4_XATTR_INDEX_USER, as Samba keeps it: use e4_xattr_get and e4_xattr_set. (What Linux has an inode type for is
 * one of that type.) */
#define E4_XATTR_REPARSE "SmbReparse"
#define E4_REPARSE_MAX 16384

/* A file's object ID for Windows, 64 bytes as FSCTL_GET_OBJECT_ID gives them. Nobody else has a name for this. */
#define E4_XATTR_OBJECT_ID "WindowsObjectId"

/* Windows' security descriptor, in this attribute of E4_XATTR_INDEX_SECURITY, as Samba keeps it. In front of the
 * descriptor is what NDR has there for version 1 of Samba's format: the version, the union's tag (the version again)
 * and a pointer that isn't NULL. */
#define E4_XATTR_ACL "NTACL"
#define E4_ACL_HEADER { 1, 0, 1, 0, 0, 0, 2, 0 }

/* ------------------------------------------------------------------------
 * Names (name.c): the name policy shared with the FSD
 * ------------------------------------------------------------------------ */

/* Converts an ext4 name to UTF-16 (invalid bytes → U+DC80+b, forbidden characters →
 * U+F000+c). Returns the number of UTF-16 units, or E4_ERR_RANGE if out is too small. */
int e4_name_to_utf16(const char *name, unsigned len, uint16_t *out, unsigned out_len);
/* The reverse; E4_ERR_INVAL for names ext4 can't store ("." / ".." / '/' / NUL / bad
 * surrogates), E4_ERR_NAMETOOLONG over 255 bytes. Returns the length in bytes. */
int e4_name_from_utf16(const uint16_t *name, unsigned len, char *out, unsigned out_len);
/* whether no character of the name is one that Windows forbids in names (as itself: as U+F0xx they're fine) */
bool e4_name_allowed(const uint16_t *name, unsigned len);

#endif
