/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * A file's attributes and allocated size as reported to Windows.
 *
 * The only attribute with an ext4 equivalent is read-only, for files that nobody can write to.
 * As in Samba, we store the others in the xattr user.DOSATTRIB (e4_attr.dos in the core), but
 * only if they differ from the defaults. These are archive for files, and hidden for names
 * starting with a dot. For a symlink that was created for a directory, this also contains the
 * directory attribute. */

#include "winext4.h"
#include "ondisk.h"

#ifndef FILE_ATTRIBUTE_PINNED
#define FILE_ATTRIBUTE_PINNED 0x00080000
#define FILE_ATTRIBUTE_UNPINNED 0x00100000
#endif

/* attributes that programs can set and read back */
#define KEPT_OF_ALL (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_OFFLINE | \
                     FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_ATTRIBUTE_PINNED | FILE_ATTRIBUTE_UNPINNED)
/* For a directory, read-only just tells Explorer to look for a desktop.ini, so we store it here
 * rather than changing the mode. */
#define KEPT_OF_DIRS (KEPT_OF_ALL | FILE_ATTRIBUTE_READONLY)
#define KEPT_OF_FILES (KEPT_OF_ALL | FILE_ATTRIBUTE_TEMPORARY)

static bool is_type(const struct e4_attr* a, unsigned type) { return (a->mode & E4_S_IFMT) == type; }

ULONG e4_reparse_tag(const struct e4_attr* a) {
    switch (a->mode & E4_S_IFMT) {
    case E4_S_IFLNK: return IO_REPARSE_TAG_SYMLINK;
    case E4_S_IFIFO: return 0x80000024;     /* IO_REPARSE_TAG_LX_FIFO */
    case E4_S_IFCHR: return 0x80000025;     /* IO_REPARSE_TAG_LX_CHR */
    case E4_S_IFBLK: return 0x80000026;     /* IO_REPARSE_TAG_LX_BLK */
    case E4_S_IFSOCK: return 0x80000023;    /* IO_REPARSE_TAG_AF_UNIX */
    default: return a->reparse;
    }
}

/* Whether this is a symlink that was created on Windows for a directory. For other symlinks we
 * have to look at the target, see e4_link_is_folder. */
bool e4_is_folder_link(const struct e4_attr* a) {
    return is_type(a, E4_S_IFLNK) && (a->dos & E4_DOS_KEPT) && (a->dos & FILE_ATTRIBUTE_DIRECTORY);
}

/* Whether the last component of a name starts with a dot. */
bool e4_is_dot_name(const WCHAR* name, ULONG chars) {
    return chars >= 2 && name[0] == L'.' && !(chars == 2 && name[1] == L'.');
}

/* Returns the attributes of a file that doesn't have any stored. */
static ULONG own_attributes(const struct e4_attr* a, bool dot) {
    return (is_type(a, E4_S_IFDIR) ? 0 : FILE_ATTRIBUTE_ARCHIVE) | (dot ? FILE_ATTRIBUTE_HIDDEN : 0);
}

bool e4_is_sparse(const struct e4_attr* a) {
    return is_type(a, E4_S_IFREG) && (a->dos & E4_DOS_KEPT) && (a->dos & FILE_ATTRIBUTE_SPARSE_FILE);
}

bool e4_is_readonly(const struct e4_attr* a) {
    if (is_type(a, E4_S_IFLNK))
        return false;   /* symlinks always have all permissions */
    if (!(a->mode & 0222) || (a->flags & E4_IMMUTABLE_FL))
        return true;
    return is_type(a, E4_S_IFDIR) && (a->dos & E4_DOS_KEPT) && (a->dos & FILE_ATTRIBUTE_READONLY);
}

ULONG e4_file_attributes(const struct e4_attr* a, bool dot) {
    ULONG r;

    if (a->ino == E4_ROOT_INO)
        dot = false;
    r = a->dos & E4_DOS_KEPT ? a->dos & (is_type(a, E4_S_IFDIR) ? KEPT_OF_ALL : KEPT_OF_FILES) : own_attributes(a, dot);
    if (is_type(a, E4_S_IFDIR) || e4_is_folder_link(a))
        r |= FILE_ATTRIBUTE_DIRECTORY;
    if (e4_reparse_tag(a))
        r |= FILE_ATTRIBUTE_REPARSE_POINT;
    if (e4_is_readonly(a) && a->ino != E4_ROOT_INO)
        r |= FILE_ATTRIBUTE_READONLY;
    if (e4_is_sparse(a))
        r |= FILE_ATTRIBUTE_SPARSE_FILE;
    return r ? r : FILE_ATTRIBUTE_NORMAL;
}

ULONG e4_fcb_attributes(e4_fcb* fcb, e4_ccb* ccb) {
    ULONG attributes = fcb->is_volume ? FILE_ATTRIBUTE_NORMAL : e4_file_attributes(&fcb->attr, ccb && ccb->dot_name);

    if (fcb->leads_to_folder)
        attributes |= FILE_ATTRIBUTE_DIRECTORY;
    if (ccb && ccb->fcb && ccb->fcb->base)
        attributes &= ~FILE_ATTRIBUTE_DIRECTORY;    /* a directory's stream is a file as far as Windows is concerned */
    return attributes ? attributes : FILE_ATTRIBUTE_NORMAL;
}

/* Whether a file can be overwritten by an open that specifies these attributes. If the file is
 * hidden or a system file, the open has to specify that as well. This doesn't apply if it's only
 * hidden because of its name, as programs written for Linux wouldn't expect it. */
bool e4_may_overwrite(const struct e4_attr* a, ULONG asked) {
    return !(a->dos & E4_DOS_KEPT) || !(a->dos & ~asked & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM));
}

/* Translates the read-only attribute to a change of the mode. Returns false if there's nothing
 * to change. */
bool e4_want_readonly(const struct e4_attr* a, ULONG want, struct e4_setattr* sa) {
    uint16_t perm = a->mode & 07777, mode = perm;

    if (is_type(a, E4_S_IFLNK))
        return false;
    if (!(want & FILE_ATTRIBUTE_READONLY)) {
        if (!(perm & 0222))
            mode |= (uint16_t)(0222 & (is_type(a, E4_S_IFDIR) ? g_e4.dir_mode : g_e4.file_mode)) | 0200;
    } else if (!is_type(a, E4_S_IFDIR))
        mode &= (uint16_t)~0222;
    if (mode == perm)
        return false;
    sa->mode = mode;
    sa->mask |= E4_SET_MODE;
    return true;
}

/* Returns the attributes of a new file in dir, whose attributes are a, given what the creator
 * asked for. The flag for Windows Search is inherited from the directory. A name starting with a
 * dot is always hidden, whether the creator asked for it or not. */
ULONG e4_new_attributes(const struct e4_attr* dir, bool is_dir, bool dot, ULONG asked) {
    ULONG r = asked & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_OFFLINE |
                       FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_READONLY);

    if (!is_dir)
        r |= FILE_ATTRIBUTE_ARCHIVE;
    if (dot)
        r |= FILE_ATTRIBUTE_HIDDEN;
    return r | (dir->dos & E4_DOS_KEPT ? dir->dos & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED : 0);
}

/* Stores all of these attributes, apart from read-only for files, which is part of the mode.
 * Special files can't have any. Called with main held exclusively. */
NTSTATUS e4_keep_attributes(e4_fcb* fcb, bool dot, ULONG want) {
    const struct e4_attr* a = &fcb->attr;
    ULONG kept_of = fcb->is_dir ? KEPT_OF_DIRS : KEPT_OF_FILES | FILE_ATTRIBUTE_SPARSE_FILE;
    uint32_t keep = want & kept_of;
    int err;

    if (!fcb->is_dir && !is_type(a, E4_S_IFREG) && !is_type(a, E4_S_IFLNK))
        return STATUS_SUCCESS;
    if (e4_is_folder_link(a))
        keep |= FILE_ATTRIBUTE_DIRECTORY;
    if (keep != own_attributes(a, dot && fcb->ino != E4_ROOT_INO))
        keep |= E4_DOS_KEPT;
    else
        keep = 0;
    if (keep == a->dos)
        return STATUS_SUCCESS;
    e4_ilock_excl(fcb->inode);
    err = e4_dos_set(fcb->inode, keep);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
    return err ? e4_xattr_status(fcb, err) : STATUS_SUCCESS;
}

/* Sets the archive attribute, after a file has been written to or renamed. Called with main held
 * exclusively. */
void e4_keep_archive(e4_fcb* fcb, bool dot) {
    ULONG now = e4_file_attributes(&fcb->attr, dot);

    if (!fcb->is_dir && !(now & (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_DIRECTORY)))
        e4_keep_attributes(fcb, dot, now | FILE_ATTRIBUTE_ARCHIVE);
}

/* FSCTL_SET_SPARSE. Called with main held exclusively. */
NTSTATUS e4_keep_sparse(e4_fcb* fcb, bool dot, bool sparse) {
    ULONG now = e4_file_attributes(&fcb->attr, dot) & ~FILE_ATTRIBUTE_SPARSE_FILE;

    return e4_keep_attributes(fcb, dot, sparse ? now | FILE_ATTRIBUTE_SPARSE_FILE : now);
}

/* Returns the allocated size reported to Windows for a file of the given size. NTFS allocates
 * clusters as soon as a file is extended, and programs rely on this, so the allocated size can
 * only be less than the size if the file has the sparse attribute. Reporting what ext4 has
 * actually allocated so far, including tree blocks and xattrs, isn't what they expect. reserved
 * is the end of the space that a program has asked to reserve, or 0 if it hasn't. */
uint64_t e4_shown_space(const e4_vcb* vcb, const struct e4_attr* a, uint64_t size, uint64_t reserved) {
    uint64_t bs = vcb->block_size;

    if (!is_type(a, E4_S_IFREG))
        return 0;
    return e4_is_sparse(a) ? a->alloc_bytes : max((size + bs - 1) & ~(bs - 1), reserved);
}

uint64_t e4_fcb_shown_space(e4_fcb* fcb) {
    return e4_shown_space(fcb->vcb, &fcb->attr, (uint64_t)fcb->header.FileSize.QuadPart, fcb->prealloc_end);
}

/* Returns the file's size. For symlinks this is 0, as their target is in the reparse point. */
uint64_t e4_fcb_shown_size(e4_fcb* fcb) {
    return is_type(&fcb->attr, E4_S_IFREG) ? (uint64_t)fcb->header.FileSize.QuadPart : 0;
}
