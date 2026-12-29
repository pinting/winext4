/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The API of the ext4 core, used by the driver and by the tests that run on the host.
 *
 * An e4_fs is a mounted volume. An e4_inode is an in-memory inode with a reference (e4_iget and
 * e4_iput). All functions returning an int return 0 or a negative E4_ERR_*, unless noted
 * otherwise. Callers have to hold an inode's lock (e4_ilock_*), shared for reading its contents
 * and exclusively for changing them. The core takes care of all other locks. */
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
    E4_ERR_RANGE = -16,     /* buffer is too small */
    E4_ERR_NODATA = -17,    /* the xattr doesn't exist */
    E4_ERR_MLINK = -18,
    E4_ERR_ACCESS = -19,    /* encrypted, and we don't have the key */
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
    E4_NOT_EXT4 = 0,    /* no superblock, or an invalid one */
    E4_MOUNT_RW,
    E4_MOUNT_RO,        /* its features or state only allow it to be mounted read-only */
    E4_REFUSE,          /* this is ext4, but we can't mount it */
};

struct e4_probe {
    enum e4_verdict verdict;
    uint8_t uuid[16];
    char label[17];
    uint32_t block_size;
    uint64_t blocks;
    uint32_t incompat, ro_compat, compat;
    bool needs_recovery;
    bool bad_csum;      /* looks like a superblock, but the checksum is wrong (uuid is still set) */
    char why[96];       /* the reason for RO or REFUSE */
};

/* Checks the 1024 bytes found at offset 1024 of a device of dev_size bytes. This doesn't do any
 * I/O. */
void e4_probe_super(const void *sb, uint64_t dev_size, struct e4_probe *out);
/* Does the same for a device, by reading from it. dev and sector_size are the same as for
 * e4_mount. If a power cut has left the superblock half written, it still counts as valid as
 * long as it matches a backup, and mounting repairs it. Returns an E4_ERR_*. */
int e4_probe_dev(void *dev, uint64_t dev_size, uint32_t sector_size, struct e4_probe *out);

struct e4_mount_opts {
    bool readonly;          /* set if the device is read-only or the user wants it to be */
    uint32_t cache_mb;      /* size of the metadata cache, or 0 for the default */
    uint32_t commit_sec;    /* commit interval, or 0 for the default of 5 seconds */
    bool nodiscard;         /* don't tell the device about freed clusters (TRIM) */
};

/* dev gets passed to e4_os_read and e4_os_write. If mounting fails or the mount is read-only,
 * why is set to the reason. */
int e4_mount(void *dev, uint64_t dev_size, uint32_t sector_size, const struct e4_mount_opts *opts,
             struct e4_fs **out, char *why, size_t why_len);
/* Called on system shutdown. Commits, marks the volume as clean and refuses any writes from then
 * on. Files can still be open at this point, and ones that have been deleted are emptied and
 * freed. e4_unmount still has to be called to free fs. */
int e4_shutdown(struct e4_fs *fs);
/* Call this if something else has taken over the volume, such as a format utility. Nothing gets
 * written from then on, and any changes that aren't on disk yet are lost. */
void e4_abandon(struct e4_fs *fs, const char *why);
/* Returns a number identifying a volume, given its superblock (raw, 1 KiB). It also changes if
 * something else has mounted or checked the volume, but not while we have it mounted. */
uint32_t e4_super_ident(const void *raw);
/* Writes everything back and frees fs. There can't be any references to inodes left. */
int e4_unmount(struct e4_fs *fs);

struct e4_statfs {
    uint32_t block_size;
    uint32_t cluster_size;
    uint64_t blocks;
    uint64_t free_blocks;       /* includes the reserved blocks */
    uint64_t avail_blocks;      /* excludes the reserved blocks */
    uint64_t inodes;
    uint64_t free_inodes;
    uint8_t uuid[16];
    char label[17];
    uint32_t incompat, ro_compat, compat;
    bool readonly;
    bool casefold;              /* whether the volume has the casefold feature */
    uint32_t max_name;          /* always 255 */
};
void e4_statfs(struct e4_fs *fs, struct e4_statfs *st);
bool e4_readonly(struct e4_fs *fs);

/* Writing. For any change, the caller has to exclusively lock the directories and all inodes
 * involved. For a rename these are both directories, the source and the inode being replaced.
 * Inside the core, all changes are part of a transaction. When e4_commit returns, everything
 * done before it is on disk. */

int e4_commit(struct e4_fs *fs);
/* Like e4_commit, but also for file data written before the call. Used for write-through. */
int e4_sync(struct e4_fs *fs);
/* Whether there are changes, and the commit interval has passed. */
bool e4_commit_due(struct e4_fs *fs);
/* Whether there are changes waiting for a commit, including one that another thread is doing
 * now. */
bool e4_commit_pending(struct e4_fs *fs);
/* Empties the journal, by making sure that the last transaction's home writes are on disk. This
 * also releases the clusters freed by that transaction. */
int e4_checkpoint(struct e4_fs *fs);
bool e4_checkpoint_due(struct e4_fs *fs);
/* Freed clusters can't be reused while their transaction might be replayed. If there isn't
 * enough space, this does a commit and a checkpoint, after which the caller can try again. */
int e4_release_frees(struct e4_fs *fs);
/* Call this after an operation that returned err. Returns true if it ran out of space but there
 * were freed clusters waiting, which can now be used. The caller should then try again. This
 * only happens once, for which it uses *tried. */
bool e4_retry_nospc(struct e4_fs *fs, int err, bool *tried);
/* Periodic work, to be called about once a second. Commits if it's time to, and updates the MMP
 * block. */
int e4_tick(struct e4_fs *fs);
/* Reserves space for cached data that hasn't been allocated yet (delayed allocation), in
 * clusters. */
int e4_reserve_clusters(struct e4_fs *fs, uint64_t clusters);
void e4_unreserve_clusters(struct e4_fs *fs, uint64_t clusters);
/* Sets the volume label (up to 16 bytes) in all copies of the superblock. */
int e4_set_label(struct e4_fs *fs, const char *label, unsigned len);

/* ------------------------------------------------------------------------
 * Inodes
 * ------------------------------------------------------------------------ */

struct e4_time {
    int64_t sec;
    uint32_t nsec;
};

/* An inode's attributes at the time of the call (e4_getattr). */
struct e4_attr {
    uint32_t ino;
    uint16_t mode;          /* E4_S_IF* and permissions */
    uint32_t uid, gid;
    uint32_t links;
    uint64_t size;
    uint64_t alloc_bytes;   /* i_blocks in bytes */
    uint32_t flags;         /* E4_*_FL */
    uint32_t generation;
    uint32_t projid;
    struct e4_time atime, mtime, ctime, crtime;
    bool has_crtime;
    uint32_t rdev_major, rdev_minor;    /* for character and block devices */
    bool encrypted;         /* its contents and names can't be accessed */
    uint32_t dos;           /* E4_DOS_KEPT plus the Windows attributes, if the file has any stored */
    uint32_t reparse;       /* tag of the reparse point stored in E4_XATTR_REPARSE, or 0 */
    bool acl;               /* might have a security descriptor in E4_XATTR_ACL */
};

int e4_iget(struct e4_fs *fs, uint32_t ino, struct e4_inode **out);
/* Like e4_iget, but for a number that didn't come from the filesystem itself, such as when
 * opening by ID. If there's no such inode this returns E4_ERR_NOENT, rather than treating it as
 * corruption. */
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
    uint32_t len;       /* length in blocks */
    uint64_t pblk;      /* first physical block, for DATA and UNWRITTEN */
    int kind;
};

/* Returns the mapping of lblk, which covers up to max blocks of the same kind. For DATA and
 * UNWRITTEN these are contiguous on disk. A hole extends up to the next mapped block. */
int e4_bmap(struct e4_inode *inode, uint32_t lblk, uint32_t max, struct e4_map *out);

/* Reads [off, off + len), but not beyond the file's size. Holes and unwritten extents read as
 * zeroes. *done is set to the number of bytes read. This also works for inline data. */
int e4_read(struct e4_inode *inode, uint64_t off, void *buf, size_t len, size_t *done);

/* Returns true if the file has to be read using e4_read rather than by mapping it with e4_bmap.
 * This is the case for inline data, and for blocks that were replayed from the journal in memory
 * only. */
bool e4_read_needs_core(struct e4_inode *inode);

/* Creates an inode called name in dir. mode gives its type and permissions. The type can be a
 * regular file, directory, symlink (with target), device (with rdev), FIFO or socket. */
struct e4_create_args {
    uint16_t mode;
    uint32_t uid, gid;
    uint32_t rdev_major, rdev_minor;
    const char *target;     /* for symlinks */
    unsigned target_len;
};
int e4_create(struct e4_inode *dir, const char *name, unsigned len, const struct e4_create_args *a,
              struct e4_inode **out);
/* Adds another name for in, which can't be a directory. This replaces victim, which can't be one
 * either. victim is NULL if the name doesn't exist yet. */
int e4_link(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, struct e4_inode *victim);
/* Removes the name of in from dir. Directories have to be empty. The inode is deleted once it
 * has neither names nor references. */
int e4_unlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in);
/* Moves oname in odir, which is inode src, to nname in ndir. This replaces victim, or NULL if
 * there's nothing to replace. A directory can only replace an empty directory. */
#define E4_RENAME_NOREPLACE 1
int e4_rename(struct e4_inode *odir, const char *oname, unsigned olen, struct e4_inode *src, struct e4_inode *ndir,
              const char *nname, unsigned nlen, struct e4_inode *victim, unsigned flags);
/* Turns in, an empty regular file called name in dir, into a symlink. */
int e4_make_symlink(struct e4_inode *dir, const char *name, unsigned len, struct e4_inode *in, const char *target,
                    unsigned tlen);
/* Writes data, allocating blocks and extending the file as needed. *done is set to the number of
 * bytes written. */
int e4_write(struct e4_inode *inode, uint64_t off, const void *buf, size_t len, size_t *done);
int e4_truncate(struct e4_inode *inode, uint64_t size);
#define E4_FALLOC_KEEP_SIZE 1   /* allocate without changing the size */
#define E4_FALLOC_PUNCH     2   /* free the range, without changing the size */
#define E4_FALLOC_ZERO      4   /* make the range read as zeroes */
/* Also allow this for block maps, by writing zeroes. This works up to the file's size, or without
 * KEEP_SIZE also beyond it, in which case the file is extended. */
#define E4_FALLOC_MAPPED    8
int e4_fallocate(struct e4_inode *inode, uint64_t off, uint64_t len, unsigned mode);
/* Call this once a direct write to unwritten extents has reached the disk. These come from
 * fallocate, and read as zeroes until then. This marks [off, off + len) as containing data. Any
 * blocks in the range that are holes or data already stay as they are. */
int e4_mark_written(struct e4_inode *inode, uint64_t off, uint64_t len);

/* The sizes that the OS layer reports for an open inode. They're here so that directory listings
 * can find them from the inode, without having to look up the open file. These are plain loads
 * and stores without a lock. */
struct e4_open_sizes {
    int64_t size;       /* can be larger than the inode's own size because of the cache, or -1 if it isn't open */
    uint64_t space;     /* end of the space reserved for the file, or 0 if there isn't any */
};

void e4_set_open_size(struct e4_inode *inode, int64_t size);
void e4_set_open_space(struct e4_inode *inode, uint64_t end);
struct e4_open_sizes e4_open_sizes(struct e4_inode *inode);

/* For directory listings. If inode ino is in the cache, returns its attributes, its open sizes
 * (see e4_open_sizes) and whether it might have xattrs. This takes a single lock and no
 * reference. Returns false if the inode isn't cached, is bad or is being deleted, and the caller
 * then has to use e4_iget. */
bool e4_cached_attr(struct e4_fs *fs, uint32_t ino, struct e4_attr *a, struct e4_open_sizes *open, bool *xattrs);

struct e4_setattr {
    unsigned mask;
    uint16_t mode;          /* only the permission bits */
    uint32_t uid, gid, projid;
    uint32_t flags;         /* E4_*_FL that users can change */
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

/* Returns the target of a symlink, which isn't null-terminated. If size is too small this
 * returns E4_ERR_RANGE and sets *len. */
int e4_readlink(struct e4_inode *inode, char *buf, size_t size, size_t *len);

/* ------------------------------------------------------------------------
 * Directories
 * ------------------------------------------------------------------------ */

/* Called for each entry, including "." and "..". Returns 0 to continue, a negative error, or 1
 * to stop before this entry. In the last case, the entry is returned again when resuming from
 * the last cookie. next is the cookie for resuming after this entry. */
typedef int (*e4_filldir)(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type,
                          uint64_t next);

/* Use cookie 0 to start at the beginning. E4_COOKIE_EOF means the end, and is never the cookie
 * of an entry. */
#define E4_COOKIE_EOF UINT64_MAX
int e4_readdir(struct e4_inode *dir, uint64_t cookie, e4_filldir fill, void *ctx);
/* Returns all entries in whatever order is fastest, so next isn't meaningful. If part of the
 * directory can't be read, this returns 1 after the entries that can be. */
int e4_dir_scan(struct e4_inode *dir, e4_filldir fill, void *ctx);

/* For finding a file's names and the directories they're in (links.c). found is called with the
 * directory locked, and returns 1 to end the search. cancelled, which can be NULL, is called
 * between directories and also returns 1 to end it. */
struct e4_name_search {
    int (*found)(void *ctx, uint32_t dir, const char *name, unsigned len);
    bool (*cancelled)(void *ctx);
    void *ctx;
};
/* Finds the names of a file. hints are the inode numbers of directories to search first, or 0
 * for none. The rest of the volume is only searched if there are names missing after that.
 * Returns E4_ERR_NOENT if the file has none, or E4_ERR_BUSY if the search was cancelled, in
 * which case some names might have been found. */
int e4_find_names(struct e4_inode *file, const uint32_t *hints, unsigned nhints, const struct e4_name_search *s);
/* Returns a number that changes whenever a name is added to the directory. If it's still the
 * same, a name that didn't exist before still doesn't. The directory has to be locked, and there
 * has to be a reference to it in between. */
uint32_t e4_dir_names_added(struct e4_inode *dir);

/* Finds an exact name or, as on Linux, the casefolded name if the directory is casefolded. */
int e4_lookup(struct e4_inode *dir, const char *name, unsigned len, uint32_t *ino, unsigned *type);

/* Whether the directory is casefolded (+F). */
bool e4_dir_casefolded(struct e4_inode *dir);

/* ------------------------------------------------------------------------
 * Extended attributes
 * ------------------------------------------------------------------------ */

/* index is an E4_XATTR_INDEX_*, and name doesn't include the prefix. */
typedef int (*e4_xattr_cb)(void *ctx, int index, const char *name, unsigned len, uint32_t value_size);
bool e4_xattr_none(struct e4_inode *in);
int e4_xattr_list(struct e4_inode *inode, e4_xattr_cb cb, void *ctx);
/* Returns E4_ERR_NODATA if the xattr doesn't exist, and E4_ERR_RANGE with *vlen set if size is
 * too small. To find out the size, use a buf of NULL and a size of 0. */
/* Sets an xattr, or removes it if value is NULL. */
#define E4_XATTR_CREATE  1      /* fail if it exists */
#define E4_XATTR_REPLACE 2      /* fail if it doesn't exist */
int e4_xattr_set(struct e4_inode *inode, int index, const char *name, unsigned len, const void *value, size_t vlen,
                 unsigned flags);
/* Renames an xattr in a single transaction. If one with the new name exists, it gets replaced if
 * it's empty or only a single byte, i.e. a stream without data. Otherwise this returns
 * E4_ERR_EXIST. */
int e4_xattr_rename(struct e4_inode *inode, int index, const char *name, unsigned len, const char *to, unsigned to_len);
int e4_xattr_get(struct e4_inode *inode, int index, const char *name, unsigned len, void *buf, size_t size,
                 size_t *vlen);

/* For Windows attributes that ext4 has no equivalent for, such as hidden and system. We store
 * them as Samba does, as text ("0x22") in the xattr user.DOSATTRIB. For symlinks we use
 * trusted.DOSATTRIB, as Linux doesn't allow user xattrs on those. To change them you need to
 * hold the inode's lock exclusively. Setting dos without E4_DOS_KEPT removes them from the file. */
#define E4_DOS_KEPT 0x80000000u
int e4_dos_set(struct e4_inode *inode, uint32_t dos);

/* A file or directory's reparse point (junctions etc.) in Windows' format is stored in this
 * xattr, with an index of E4_XATTR_INDEX_USER. This is the same as Samba. Use e4_xattr_get and
 * e4_xattr_set for it. If Linux has an inode type for something, such as symlinks, we use that
 * instead. */
#define E4_XATTR_REPARSE "SmbReparse"
#define E4_REPARSE_MAX 16384

/* A file's object ID on Windows, i.e. the 64 bytes returned by FSCTL_GET_OBJECT_ID. There's no
 * established name for this. */
#define E4_XATTR_OBJECT_ID "WindowsObjectId"

/* The Windows security descriptor is stored in this xattr, with an index of
 * E4_XATTR_INDEX_SECURITY. This is the same as Samba. The descriptor is preceded by the NDR
 * header of version 1 of Samba's format: the version, the union's tag (again the version) and a
 * pointer that isn't null. */
#define E4_XATTR_ACL "NTACL"
#define E4_ACL_HEADER { 1, 0, 1, 0, 0, 0, 2, 0 }

/* ------------------------------------------------------------------------
 * Names (name.c): the name policy shared with the FSD
 * ------------------------------------------------------------------------ */

/* Converts an ext4 name to UTF-16. Invalid bytes become U+DC80+b, and forbidden characters
 * U+F000+c. Returns the length in UTF-16 units, or E4_ERR_RANGE if out is too small. */
int e4_name_to_utf16(const char *name, unsigned len, uint16_t *out, unsigned out_len);
/* Does the opposite. Returns the length in bytes, E4_ERR_NAMETOOLONG for more than 255 bytes, or
 * E4_ERR_INVAL if ext4 can't store the name. This is the case for ".", "..", slashes, nulls and
 * invalid surrogates. */
int e4_name_from_utf16(const uint16_t *name, unsigned len, char *out, unsigned out_len);
/* Returns true if the name has none of the characters forbidden by Windows. Their U+F0xx
 * equivalents are okay. */
bool e4_name_allowed(const uint16_t *name, unsigned len);

#endif
