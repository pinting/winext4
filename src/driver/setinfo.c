/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_SET_INFORMATION: times and attributes, sizes, deletion, renaming and hard links.
 *
 * The lock order is the file's main, then the volume's namespace lock, and then the inodes'
 * locks. The namespace lock is taken exclusively for renames and links, and shared for creating
 * and deleting names. If we hold it shared, a directory's inode is locked before its child's. If
 * we hold it exclusively, inodes are locked in ascending order of their numbers. */

#include "winext4.h"
#include "ondisk.h"

#ifndef FILE_DISPOSITION_DELETE
#define FILE_DISPOSITION_DELETE 0x01
#define FILE_DISPOSITION_POSIX_SEMANTICS 0x02
#define FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK 0x04
#define FILE_DISPOSITION_ON_CLOSE 0x08
#define FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE 0x10
#endif
#ifndef FILE_RENAME_REPLACE_IF_EXISTS
#define FILE_RENAME_REPLACE_IF_EXISTS 0x01
#define FILE_RENAME_POSIX_SEMANTICS 0x02
#define FILE_RENAME_IGNORE_READONLY_ATTRIBUTE 0x40
#endif
#ifndef FILE_LINK_REPLACE_IF_EXISTS
#define FILE_LINK_REPLACE_IF_EXISTS 0x01
#define FILE_LINK_POSIX_SEMANTICS 0x02
#define FILE_LINK_IGNORE_READONLY_ATTRIBUTE 0x40
#endif

/* FILE_RENAME_INFORMATION and FILE_LINK_INFORMATION, and their Ex versions */
typedef struct {
    union {
        BOOLEAN ReplaceIfExists;
        ULONG Flags;
    };
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} E4_RENAME_INFO;

typedef struct {
    ULONG Flags;
} E4_DISPOSITION_INFO_EX;

typedef struct {
    ULONG Flags;
} E4_CASE_SENSITIVE_INFO;

static NTSTATUS core_status(int err) { return err == E4_ERR_FBIG ? STATUS_FILE_TOO_LARGE : e4_status(err); }

/* ------------------------------------------------------------------------
 * Times and attributes
 * ------------------------------------------------------------------------ */

static NTSTATUS set_basic(e4_fcb* fcb, e4_ccb* ccb, const FILE_BASIC_INFORMATION* b) {
    struct e4_setattr sa;
    int err;

    RtlZeroMemory(&sa, sizeof(sa));
    if ((b->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !fcb->is_dir && !fcb->leads_to_folder)
        return STATUS_INVALID_PARAMETER;
    if ((b->FileAttributes & FILE_ATTRIBUTE_TEMPORARY) && fcb->is_dir)
        return STATUS_INVALID_PARAMETER;

    /* -1 means to stop updating this time for the handle, and -2 to start again. Neither changes
     * anything now. */
    if (b->LastWriteTime.QuadPart == -1)
        ccb->user_mtime = true;
    else if (b->LastWriteTime.QuadPart == -2)
        ccb->user_mtime = false;
    else if (b->LastWriteTime.QuadPart) {
        e4_from_nt_time(b->LastWriteTime.QuadPart, &sa.mtime);
        sa.mask |= E4_SET_MTIME;
        ccb->user_mtime = true;
    }
    if (b->LastAccessTime.QuadPart == -1)
        ccb->user_atime = true;
    else if (b->LastAccessTime.QuadPart == -2)
        ccb->user_atime = false;
    else if (b->LastAccessTime.QuadPart) {
        e4_from_nt_time(b->LastAccessTime.QuadPart, &sa.atime);
        sa.mask |= E4_SET_ATIME;
    }
    if (b->ChangeTime.QuadPart == -1)
        ccb->user_ctime = true;
    else if (b->ChangeTime.QuadPart == -2)
        ccb->user_ctime = false;
    else if (b->ChangeTime.QuadPart > 0) {
        e4_from_nt_time(b->ChangeTime.QuadPart, &sa.ctime);
        sa.mask |= E4_SET_CTIME;
        ccb->user_ctime = true;
    }
    if (b->CreationTime.QuadPart > 0 && fcb->attr.has_crtime) {
        e4_from_nt_time(b->CreationTime.QuadPart, &sa.crtime);
        sa.mask |= E4_SET_CRTIME;
    }
    /* 0 means no change, and FILE_ATTRIBUTE_NORMAL means no attributes. */
    if (b->FileAttributes) {
        ULONG want = b->FileAttributes & ~FILE_ATTRIBUTE_SPARSE_FILE;
        uint32_t before = fcb->attr.dos;
        NTSTATUS Status;

        if (e4_is_sparse(&fcb->attr))
            want |= FILE_ATTRIBUTE_SPARSE_FILE;     /* there's a separate request for changing this one */
        Status = e4_keep_attributes(fcb, ccb->dot_name, want);
        if (!NT_SUCCESS(Status))
            return Status;
        ccb->user_attributes = true;
        if (!e4_want_readonly(&fcb->attr, want, &sa) && before != fcb->attr.dos && !sa.mask) {
            e4_now(&sa.ctime);
            sa.mask |= E4_SET_CTIME;
        }
    }
    if (!sa.mask)
        return STATUS_SUCCESS;
    if (!(sa.mask & E4_SET_CTIME) && (sa.mask & ~E4_SET_ATIME)) {
        e4_now(&sa.ctime);
        sa.mask |= E4_SET_CTIME;
    }
    e4_ilock_excl(fcb->inode);
    err = e4_setattr(fcb->inode, &sa);
    /* this replaces the time of the last write */
    if (!err && (sa.mask & E4_SET_MTIME))
        fcb->wrote_mtime = 0;
    if (!err && (sa.mask & E4_SET_CTIME))
        fcb->wrote_ctime = 0;
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
    return err ? core_status(err) : STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Deleting
 * ------------------------------------------------------------------------ */

static void notify_dir_delete(e4_vcb* vcb, e4_fcb* fcb) {
    /* If NotifyIrp is NULL, FsRtl looks for entries whose StreamID (FileObject->FsContext) is
     * fcb, and completes any pending change notifications for the directory with
     * STATUS_DELETE_PENDING. */
    FsRtlNotifyFullChangeDirectory(vcb->notify_sync, &vcb->notify_list, fcb, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
}

static NTSTATUS set_disposition(e4_vcb* vcb, e4_fcb* fcb, PFILE_OBJECT fo, e4_ccb* ccb, ULONG flags) {
    bool del = (flags & FILE_DISPOSITION_DELETE) != 0;

    if (fcb->base)
        return e4_stream_dispose(fcb, fo, ccb, del, (flags & FILE_DISPOSITION_ON_CLOSE) != 0,
                                 (flags & FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE) != 0);
    if (fcb->deleted)
        return STATUS_FILE_DELETED;
    if (!del) {
        if (flags & FILE_DISPOSITION_ON_CLOSE)
            ccb->delete_on_close = false;
        else {
            e4_name_stays(fcb, ccb);
            if (fo)
                fo->DeletePending = FALSE;
        }
        return STATUS_SUCCESS;
    }
    if (fcb->ino == E4_ROOT_INO)
        return STATUS_CANNOT_DELETE;
    if (ccb->by_id || !ccb->parent)
        return STATUS_INVALID_PARAMETER;    /* same as NTFS, as it's not clear which name this would be for */
    if (e4_is_readonly(&fcb->attr) && !(flags & FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE))
        return STATUS_CANNOT_DELETE;
    if (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return STATUS_CANNOT_DELETE;
    if (fcb->is_dir) {
        NTSTATUS Status = e4_fsd_dir_empty(fcb->inode);
        if (!NT_SUCCESS(Status))
            return Status;
    } else if (((flags & FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK) || e4_fcb_links(fcb) <= 1) &&
               (!(flags & FILE_DISPOSITION_POSIX_SEMANTICS) || fcb->sop.ImageSectionObject) &&
               !MmFlushImageSection(&fcb->sop, MmFlushForDelete))
        /* It's a program that's running, unless this is only one of several names, or it's
         * mapped and this isn't a POSIX delete. */
        return STATUS_CANNOT_DELETE;

    if (flags & FILE_DISPOSITION_ON_CLOSE) {
        ccb->delete_on_close = true;
        return STATUS_SUCCESS;
    }
    e4_name_goes(fcb, ccb);
    if (flags & FILE_DISPOSITION_POSIX_SEMANTICS)
        ccb->posix_delete = true;
    if (fo)
        fo->DeletePending = TRUE;
    if (fcb->is_dir)
        notify_dir_delete(vcb, fcb);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Sizes
 * ------------------------------------------------------------------------ */

/* A named stream has enough space for its data and nothing more. */
static NTSTATUS set_stream_size(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size) {
    NTSTATUS Status = e4_stream_resize(fcb, fo, size);

    if (NT_SUCCESS(Status))
        e4_note_write(fcb->base, fo);
    return Status;
}

static NTSTATUS set_eof(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size, bool for_mapping) {
    uint64_t old = (uint64_t)fcb->header.FileSize.QuadPart;
    NTSTATUS Status;

    if (fcb->base)
        return set_stream_size(fcb, fo, size);
    if (fcb->is_dir || (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_PARAMETER;
    if (size == (uint64_t)fcb->header.FileSize.QuadPart)
        return STATUS_SUCCESS;
    if (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return STATUS_ACCESS_DENIED;
    Status = e4_truncate_file(fcb, fo, size);
    if (NT_SUCCESS(Status) && for_mapping && size > old) {
        Status = e4_alloc_grown(fcb);
        if (!NT_SUCCESS(Status))
            e4_truncate_file(fcb, fo, old);
    }
    if (NT_SUCCESS(Status)) {
        e4_note_write(fcb, fo);
        fo->Flags |= FO_FILE_SIZE_CHANGED;
    }
    return Status;
}

/* Allocates whole blocks past the end of the file, up to reserved. The file keeps these while
 * it's open. This doesn't work for block maps, in which case there's no guarantee that the space
 * is there. */
static NTSTATUS reserve_space(e4_fcb* fcb, uint64_t size, uint64_t reserved) {
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    e4_ilock_excl(fcb->inode);
    err = e4_fallocate(fcb->inode, size, reserved - size, E4_FALLOC_KEEP_SIZE);
    e4_iunlock(fcb->inode);
    if (!err)
        e4_fcb_reserve(fcb, reserved);
    else if (err != E4_ERR_UNSUPP) {
        Status = core_status(err);
        e4_undo_prealloc(fcb, size, reserved);
    }
    e4_fcb_refresh(fcb);
    return Status;
}

/* Frees the blocks between two offsets past the end of the file. */
static NTSTATUS free_space(e4_fcb* fcb, uint64_t from, uint64_t to) {
    int err;

    e4_ilock_excl(fcb->inode);
    err = e4_fallocate(fcb->inode, from, to - from, E4_FALLOC_PUNCH | E4_FALLOC_KEEP_SIZE);
    e4_iunlock(fcb->inode);
    if (fcb->alloc_valid_end > from)
        fcb->alloc_valid_end = from;
    if (!err && fcb->prealloc_end > from)
        e4_fcb_reserve(fcb, from);
    e4_fcb_refresh(fcb);
    return err && err != E4_ERR_UNSUPP ? core_status(err) : STATUS_SUCCESS;
}

static NTSTATUS set_allocation(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t alloc) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart, mask = fcb->vcb->block_size - 1ull;
    uint64_t used = (size + mask) & ~mask, wanted, had;
    NTSTATUS Status = STATUS_SUCCESS;

    if (fcb->base)
        return alloc < size ? set_stream_size(fcb, fo, alloc) : STATUS_SUCCESS;
    if (fcb->is_dir || (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_PARAMETER;
    if (alloc < size) {
        if (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
            return STATUS_ACCESS_DENIED;
        Status = e4_truncate_file(fcb, fo, alloc);
        if (NT_SUCCESS(Status)) {
            e4_note_write(fcb, fo);
            fo->Flags |= FO_FILE_SIZE_CHANGED;
        }
        return Status;
    }
    if (alloc > INT64_MAX - mask)
        return STATUS_DISK_FULL;
    wanted = (alloc + mask) & ~mask;
    had = e4_fcb_alloc_size(fcb);
    /* Do this even if there are already enough blocks because of a write preallocating them, as
     * this is the size that gets reported. */
    if (wanted > used && wanted > fcb->prealloc_end)
        Status = reserve_space(fcb, size, wanted);
    if (NT_SUCCESS(Status) && wanted < had)
        Status = free_space(fcb, wanted, had);
    return Status;
}

/* ------------------------------------------------------------------------
 * Renaming and hard links
 * ------------------------------------------------------------------------ */

static int cmp_ino(const void* a, const void* b) {
    uint32_t x = e4_ino(*(struct e4_inode* const*)a), y = e4_ino(*(struct e4_inode* const*)b);
    return x < y ? -1 : x > y;
}

/* Locks up to four inodes in ascending order, and any duplicates only once. */
static ULONG lock_inodes(struct e4_inode** in, ULONG n, struct e4_inode** locked) {
    ULONG i, j, m = 0;

    for (i = 0; i < n; i++) {
        if (!in[i])
            continue;
        for (j = 0; j < m; j++)
            if (locked[j] == in[i])
                break;
        if (j == m)
            locked[m++] = in[i];
    }
    /* insertion sort, as there are four at most */
    for (i = 1; i < m; i++)
        for (j = i; j > 0 && cmp_ino(&locked[j - 1], &locked[j]) > 0; j--) {
            struct e4_inode* t = locked[j];
            locked[j] = locked[j - 1];
            locked[j - 1] = t;
        }
    for (i = 0; i < m; i++)
        e4_ilock_excl(locked[i]);
    return m;
}

static void unlock_inodes(struct e4_inode** locked, ULONG m) {
    while (m)
        e4_iunlock(locked[--m]);
}

/* Returns the parent of a path, which is "\" for names in the root. */
static void parent_path(const UNICODE_STRING* path, UNICODE_STRING* out) {
    USHORT n = path->Length / sizeof(WCHAR);

    while (n > 0 && path->Buffer[n - 1] != L'\\')
        n--;
    if (n > 1)
        n--;    /* leave out the separator, except for the root */
    out->Buffer = path->Buffer;
    out->Length = out->MaximumLength = (USHORT)(n * sizeof(WCHAR));
}

static NTSTATUS join_path(const UNICODE_STRING* dir, const WCHAR* name, USHORT bytes, UNICODE_STRING* out) {
    bool root = dir->Length == sizeof(WCHAR) && dir->Buffer[0] == L'\\';
    ULONG len = (ULONG)(root ? 0 : dir->Length) + sizeof(WCHAR) + bytes;
    WCHAR* buf;

    if (len > 0xFFF0)
        return STATUS_OBJECT_NAME_INVALID;
    buf = e4_alloc(PagedPool, len);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!root)
        RtlCopyMemory(buf, dir->Buffer, dir->Length);
    buf[(root ? 0 : dir->Length) / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory((uint8_t*)buf + (root ? 0 : dir->Length) + sizeof(WCHAR), name, bytes);
    out->Buffer = buf;
    out->Length = (USHORT)len;
    out->MaximumLength = (USHORT)len;
    return STATUS_SUCCESS;
}

static bool path_under(const UNICODE_STRING* p, const UNICODE_STRING* dir) {
    UNICODE_STRING head;

    if (p->Length <= dir->Length || p->Buffer[dir->Length / sizeof(WCHAR)] != L'\\')
        return false;
    head.Buffer = p->Buffer;
    head.Length = head.MaximumLength = dir->Length;
    return RtlEqualUnicodeString(&head, dir, TRUE);
}

/* Finds an open file or directory below the directory at path. Returns it with a reference, or
 * NULL ([MS-FSA] 2.1.4.2). Called with ns held exclusively, so names can't change. */
static e4_fcb* find_open_inside(e4_vcb* vcb, const UNICODE_STRING* path) {
    e4_fcb* found = NULL;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);   /* exclusive because we're taking a reference */
    for (LIST_ENTRY* le = vcb->ccbs.Flink; le != &vcb->ccbs && !found; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, list);

        if (!c->closed && path_under(&c->name, path)) {
            found = e4_file_of(c->fcb);
            e4_fcb_ref(found);
        }
    }
    ExReleaseResourceLite(&vcb->resource);
    return found;
}

/* After a rename, updates the names of all handles to the file, and to anything below it. */
static void rename_handles(e4_vcb* vcb, e4_fcb* fcb, const UNICODE_STRING* old, const UNICODE_STRING* new_path,
                           uint32_t oparent, const char* oname, unsigned olen, uint32_t nparent, const char* nname,
                           unsigned nlen) {
    LIST_ENTRY* le;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = vcb->ccbs.Flink; le != &vcb->ccbs; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, list);
        bool same = e4_file_of(c->fcb) == fcb && c->parent == oparent && c->name8_len == olen &&
                    RtlEqualMemory(c->name8, oname, olen);
        bool under = fcb->is_dir && path_under(&c->name, old);
        ULONG len, tail;
        WCHAR* buf;

        if (!same && !under)
            continue;
        if (same) {
            c->parent = nparent;
            c->name8_len = (UCHAR)nlen;
            RtlCopyMemory(c->name8, nname, nlen);
        }
        /* Keep whatever comes after the renamed part, i.e. the names below it or a stream's
         * name. */
        tail = c->name.Length > old->Length ? c->name.Length - old->Length : 0;
        len = (ULONG)new_path->Length + tail;
        if (len > 0xFFF0)
            continue;
        buf = e4_alloc(PagedPool, len);
        if (same)
            c->dot_name = nlen >= 2 && nname[0] == '.' && !(nlen == 2 && nname[1] == '.');
        if (!buf)
            continue;   /* Keep the old name. It's only for display, and we don't use it to find the file. */
        RtlCopyMemory(buf, new_path->Buffer, new_path->Length);
        RtlCopyMemory((uint8_t*)buf + new_path->Length, (uint8_t*)c->name.Buffer + old->Length, tail);
        ExAcquireResourceExclusiveLite(&vcb->name_lock, TRUE);
        e4_free(c->name.Buffer);
        c->name.Buffer = buf;
        c->name.Length = c->name.MaximumLength = (USHORT)len;
        ExReleaseResourceLite(&vcb->name_lock);
    }
    ExReleaseResourceLite(&vcb->resource);
}

/* Renames an open stream, for a new name of the form ":name". */
static NTSTATUS rename_stream(PIRP Irp, e4_fcb* fcb, e4_ccb* ccb, bool* renamed) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    const E4_RENAME_INFO* ri = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = sl->Parameters.SetFile.Length;
    bool replace;
    UNICODE_STRING to;

    *renamed = false;
    if (len < FIELD_OFFSET(E4_RENAME_INFO, FileName) || ri->FileNameLength > len - FIELD_OFFSET(E4_RENAME_INFO, FileName) ||
        ri->FileNameLength < sizeof(WCHAR) || (ri->FileNameLength & 1) || ri->FileNameLength > 0xFFF0 ||
        ri->FileName[0] != L':')
        return STATUS_SUCCESS;
    *renamed = true;
    if (!fcb->base)
        return STATUS_INVALID_PARAMETER;    /* the main data of the file can't be turned into a named stream */
    replace = sl->Parameters.SetFile.FileInformationClass == FileRenameInformationEx
                  ? (ri->Flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0
                  : ri->ReplaceIfExists;
    to.Buffer = (WCHAR*)ri->FileName;
    to.Length = to.MaximumLength = (USHORT)ri->FileNameLength;
    return e4_stream_rename(fcb, ccb, &to, replace);
}

/* A rename, or the creation of a hard link. */
struct rename {
    e4_vcb* vcb;
    PIRP Irp;
    e4_fcb* fcb;
    e4_ccb* ccb;
    bool link, replace, posix, ignore_readonly;

    UNICODE_STRING name;        /* new name in directory new_dir */
    e4_ccb* target;             /* handle of that directory, or NULL if it's the one that the file is already in */
    uint32_t new_dir;
    UNICODE_STRING new_path;
    char* text;                 /* buffer containing the next two */
    char* name8;                /* new name in UTF-8 */
    char* other8;               /* name as stored of the file currently using the new name */
    WCHAR* found;
    int name8_len, other8_len;

    struct e4_inode *from, *to; /* source and target directories */
    struct e4_inode* victim;    /* file being replaced */
    e4_fcb* victim_fcb;         /* its FCB, if it's in use */
    bool exact;                 /* the victim's name is the same as the new one, including case */
    bool nothing_to_do;
};

/* Reads the request, and checks whether this is possible for the handle. */
static NTSTATUS read_rename(struct rename* r) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(r->Irp);
    FILE_INFORMATION_CLASS cls = sl->Parameters.SetFile.FileInformationClass;
    PFILE_OBJECT target = sl->Parameters.SetFile.FileObject;
    E4_RENAME_INFO* ri = r->Irp->AssociatedIrp.SystemBuffer;
    ULONG len = sl->Parameters.SetFile.Length, flags;

    if (len < FIELD_OFFSET(E4_RENAME_INFO, FileName) || ri->FileNameLength > len - FIELD_OFFSET(E4_RENAME_INFO, FileName) ||
        (ri->FileNameLength & 1) || ri->FileNameLength > 0xFFF0)
        return STATUS_INVALID_PARAMETER;
    if (cls == FileRenameInformationEx || cls == FileLinkInformationEx)
        flags = ri->Flags;
    else
        flags = ri->ReplaceIfExists ? FILE_RENAME_REPLACE_IF_EXISTS : 0;
    r->replace = (flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0;
    r->posix = (flags & FILE_RENAME_POSIX_SEMANTICS) != 0;
    r->ignore_readonly = (flags & FILE_RENAME_IGNORE_READONLY_ATTRIBUTE) != 0;

    if (r->fcb->deleted || r->fcb->ino == E4_ROOT_INO)
        return STATUS_ACCESS_DENIED;
    if (!r->ccb->parent || (r->ccb->by_id && !r->link))
        return STATUS_INVALID_PARAMETER;    /* same as NTFS, as it's not clear which name this would be for */
    if (r->link && r->fcb->is_dir)
        return STATUS_FILE_IS_A_DIRECTORY;
    if (r->fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return STATUS_ACCESS_DENIED;

    /* The target is either an open directory plus the last component, or a name in the same
     * directory. */
    if (target) {
        const e4_fcb* dir = target->FsContext;

        r->target = target->FsContext2;
        if (!dir || dir->type != E4_NODE_FCB || !r->target)
            return STATUS_INVALID_PARAMETER;
        if (dir->vcb != r->vcb)
            return STATUS_NOT_SAME_DEVICE;
        if (!dir->is_dir || !dir->inode || dir->ino == r->fcb->ino)     /* we can't move a directory into itself */
            return STATUS_INVALID_PARAMETER;
        r->name = target->FileName;
        r->new_dir = dir->ino;
    } else {
        r->name.Buffer = ri->FileName;
        r->name.Length = r->name.MaximumLength = (USHORT)ri->FileNameLength;
        for (USHORT i = 0; i < r->name.Length / sizeof(WCHAR); i++)
            if (r->name.Buffer[i] == L'\\')
                return STATUS_INVALID_PARAMETER;
        r->new_dir = r->ccb->parent;
    }
    return r->name.Length ? STATUS_SUCCESS : STATUS_OBJECT_NAME_INVALID;
}

/* Allocates the buffers for names, and converts the new one to UTF-8. */
static NTSTATUS convert_name(struct rename* r) {
    const uint16_t* chars = (const uint16_t*)r->name.Buffer;
    unsigned n = r->name.Length / sizeof(WCHAR);

    r->text = e4_alloc(PagedPool, 512);
    r->found = e4_alloc(PagedPool, 256 * sizeof(WCHAR));
    if (!r->text || !r->found)
        return STATUS_INSUFFICIENT_RESOURCES;
    r->name8 = r->text;
    r->other8 = r->text + 256;
    r->name8_len = e4_name_from_utf16(chars, n, r->name8, 256);
    return r->name8_len < 0 || !e4_name_allowed(chars, n) ? STATUS_OBJECT_NAME_INVALID : STATUS_SUCCESS;
}

/* Opens both directories and works out the new path. ns has to be held exclusively for this and
 * everything that follows, as that's what protects the names of handles. */
static NTSTATUS open_folders(struct rename* r) {
    UNICODE_STRING dir;
    NTSTATUS Status;
    int err;

    if (!r->target)
        parent_path(&r->ccb->name, &dir);
    else if (r->target->name.Length)
        dir = r->target->name;
    else
        RtlInitUnicodeString(&dir, L"\\");
    Status = join_path(&dir, r->name.Buffer, r->name.Length, &r->new_path);
    if (!NT_SUCCESS(Status))
        return Status;
    err = e4_iget(r->vcb->fs, r->ccb->parent, &r->from);
    if (!err)
        err = e4_iget(r->vcb->fs, r->new_dir, &r->to);
    return err ? core_status(err) : STATUS_SUCCESS;
}

/* Called for a file that prevents the operation because it's open. If this could be because its
 * holder is caching the handle (an oplock), returns STATUS_RETRY and sets busy to the file. The
 * caller then releases all locks and asks the holder to close it. We don't do this if busy is
 * NULL. */
static NTSTATUS in_the_way(e4_fcb* open, e4_fcb** busy) {
    if (!busy || !(FsRtlCurrentOplockH(&open->oplock) || FsRtlCurrentBatchOplock(&open->oplock)))
        return STATUS_ACCESS_DENIED;
    e4_fcb_ref(open);
    *busy = open;
    return STATUS_RETRY;
}

/* Finds the file currently using the new name, either exactly or, for a case-insensitive open,
 * as the only match. ino is set to 0 if there isn't one. */
static NTSTATUS look_for_victim(struct rename* r, uint32_t* ino) {
    unsigned type;
    int err;

    e4_ilock_shared(r->to);
    err = e4_lookup(r->to, r->name8, (unsigned)r->name8_len, ino, &type);
    r->exact = err == 0;
    if (r->exact) {
        RtlCopyMemory(r->other8, r->name8, r->name8_len);
        r->other8_len = r->name8_len;
    } else if (err == E4_ERR_NOENT && !r->ccb->case_sensitive) {
        err = e4_ci_lookup(r->vcb, r->to, &r->name, ino, &type, r->found);
        if (!err) {
            r->other8_len = e4_name_from_utf16((const uint16_t*)r->found, r->name.Length / sizeof(WCHAR), r->other8, 256);
            if (r->other8_len < 0)
                err = E4_ERR_CORRUPT;
        }
    }
    e4_iunlock(r->to);
    if (err == E4_ERR_NOENT) {
        *ino = 0;
        err = 0;
    }
    return err ? core_status(err) : STATUS_SUCCESS;
}

/* Checks whether the file with the new name can be replaced. */
static NTSTATUS check_victim(struct rename* r, uint32_t ino, e4_fcb** busy) {
    struct e4_attr a;
    bool is_dir;
    e4_fcb* fcb;
    int err;

    if (!r->replace)
        return STATUS_OBJECT_NAME_COLLISION;
    err = e4_iget(r->vcb->fs, ino, &r->victim);
    if (err)
        return core_status(err);
    e4_getattr(r->victim, &a);
    is_dir = (a.mode & E4_S_IFMT) == E4_S_IFDIR;
    if (r->posix && is_dir != r->fcb->is_dir)
        return is_dir ? STATUS_FILE_IS_A_DIRECTORY : STATUS_NOT_A_DIRECTORY;
    /* A directory can only be replaced with POSIX semantics, and has to be empty. e4_rename
     * checks the latter. */
    if ((!r->posix && (r->fcb->is_dir || is_dir)) || (a.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) ||
        (!is_dir && e4_is_readonly(&a) && !r->ignore_readonly) || !e4_may_replace(r->Irp, r->to, r->victim))
        return STATUS_ACCESS_DENIED;

    fcb = r->victim_fcb = e4_fcb_find(r->vcb, ino);
    if (!fcb)
        return STATUS_SUCCESS;
    if (!e4_unused(fcb)) {
        NTSTATUS Status = in_the_way(fcb, busy);

        if (Status == STATUS_RETRY || !r->posix)
            return Status;
        if (fcb->share.SharedDelete < fcb->share.OpenCount || e4_fcb_streams_refuse_delete(fcb))
            return STATUS_SHARING_VIOLATION;
    }
    return a.links <= 1 && fcb->sop.ImageSectionObject && !MmFlushImageSection(&fcb->sop, MmFlushForDelete)
               ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

/* Checks whether the file can be given the new name. */
static NTSTATUS check_rename(struct rename* r, e4_fcb** busy) {
    uint32_t ino;
    NTSTATUS Status;
    int err;

    /* We can't move a directory if anything inside it is open. */
    if (r->fcb->is_dir) {
        e4_fcb* inside = find_open_inside(r->vcb, &r->ccb->name);

        if (inside) {
            r->victim_fcb = inside;     /* this way its reference is dropped along with the others */
            return in_the_way(inside, busy);
        }
    }
    Status = look_for_victim(r, &ino);
    if (!NT_SUCCESS(Status) || !ino)
        return Status;
    if (ino != r->fcb->ino)
        return check_victim(r, ino, busy);
    /* The name already belongs to this file. */
    if (r->link) {
        r->nothing_to_do = true;
        return r->replace ? STATUS_SUCCESS : STATUS_OBJECT_NAME_COLLISION;
    }
    if (r->new_dir == r->ccb->parent && r->other8_len == r->ccb->name8_len &&
        RtlEqualMemory(r->other8, r->ccb->name8, r->other8_len)) {
        r->nothing_to_do = r->exact;    /* otherwise this is a change of case */
        return STATUS_SUCCESS;
    }
    /* It's another hard link, so only that one is left afterwards. */
    if (!r->replace)
        return STATUS_OBJECT_NAME_COLLISION;
    if ((e4_is_readonly(&r->fcb->attr) && !r->ignore_readonly) ||
        !e4_may_replace(r->Irp, r->to, r->fcb->inode))
        return STATUS_ACCESS_DENIED;
    err = e4_iget(r->vcb->fs, ino, &r->victim);
    return err ? core_status(err) : STATUS_SUCCESS;
}

/* If the victim's name differs in case, replace that name first, and then change the case. If
 * there's a crash in between, there's still a file, rather than the victim having disappeared. */
static int change_names(struct rename* r) {
    e4_vcb* vcb = r->vcb;
    struct e4_inode *all[4] = { r->from, r->to, r->fcb->inode, r->victim }, *locked[4];
    bool respell = r->victim && !r->exact;
    const char* name = respell ? r->other8 : r->name8;
    unsigned len = (unsigned)(respell ? r->other8_len : r->name8_len);
    ULONG n = lock_inodes(all, 4, locked);
    int err;

    if (r->link)
        err = e4_link(r->to, name, len, r->fcb->inode, r->victim);
    else
        err = e4_rename(r->from, r->ccb->name8, r->ccb->name8_len, r->fcb->inode, r->to, name, len, r->victim, 0);
    if (err)
        goto out;
    if (!r->link)
        e4_ci_cache_del_utf8(vcb, e4_ino(r->from), r->ccb->name8, r->ccb->name8_len);
    if (!r->victim)
        e4_ci_cache_add(vcb, e4_ino(r->to), r->name.Buffer, r->name.Length / sizeof(WCHAR));
    if (!respell)
        goto out;
    if (!e4_rename(r->to, r->other8, (unsigned)r->other8_len, r->fcb->inode, r->to, r->name8, (unsigned)r->name8_len, NULL, 0)) {
        e4_ci_cache_del_utf8(vcb, e4_ino(r->to), r->other8, (unsigned)r->other8_len);
        e4_ci_cache_add(vcb, e4_ino(r->to), r->name.Buffer, r->name.Length / sizeof(WCHAR));
    } else {
        /* there's no space for the new name, so keep the case of the old one */
        RtlCopyMemory(r->name8, r->other8, r->other8_len);
        r->name8_len = r->other8_len;
    }
out:
    unlock_inodes(locked, n);
    return err;
}

/* Updates the names of all handles, and sends change notifications for the directories. */
static void announce_rename(struct rename* r) {
    UNICODE_STRING old = r->ccb->name, copy;
    ULONG filter = r->fcb->is_dir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME;
    bool same_dir = r->from == r->to;

    /* Copy the old name for the notification, as the handle's buffer is about to be replaced. */
    copy.Buffer = e4_alloc(PagedPool, old.Length ? old.Length : 2);
    copy.Length = copy.MaximumLength = old.Length;
    if (copy.Buffer)
        RtlCopyMemory(copy.Buffer, old.Buffer, old.Length);
    /* we need its name as well, for finding the other handles */
    r->other8_len = r->ccb->name8_len;
    RtlCopyMemory(r->other8, r->ccb->name8, r->other8_len);
    rename_handles(r->vcb, r->fcb, copy.Buffer ? &copy : &old, &r->new_path, r->ccb->parent, r->other8,
                   (unsigned)r->other8_len, r->new_dir, r->name8, (unsigned)r->name8_len);
    if (!copy.Buffer)
        return;
    e4_notify(r->vcb, &copy, filter, same_dir ? FILE_ACTION_RENAMED_OLD_NAME : FILE_ACTION_REMOVED);
    e4_notify(r->vcb, &r->new_path, filter, same_dir ? FILE_ACTION_RENAMED_NEW_NAME : FILE_ACTION_ADDED);
    e4_free(copy.Buffer);
}

static NTSTATUS do_rename(struct rename* r, e4_fcb** busy) {
    NTSTATUS Status = open_folders(r);
    int err;

    if (NT_SUCCESS(Status))
        Status = check_rename(r, busy);
    if (!NT_SUCCESS(Status) || r->nothing_to_do)
        return Status;
    err = change_names(r);
    if (err)
        return err == E4_ERR_INVAL && !r->link ? STATUS_ACCESS_DENIED : core_status(err);

    if (r->victim && r->victim_fcb) {
        e4_fcb_refresh(r->victim_fcb);
        if (r->victim_fcb->attr.links == 0) {
            r->victim_fcb->deleted = true;
            InterlockedExchange(&r->vcb->unpurged, 1);
        }
    }
    if (r->link)
        e4_notify(r->vcb, &r->new_path, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_ADDED);
    else
        announce_rename(r);
    e4_note_directory(r->fcb, r->new_dir);
    e4_fcb_refresh(r->fcb);
    if (!r->link)
        e4_keep_archive(r->fcb, r->ccb->dot_name);
    return STATUS_SUCCESS;
}

/* Many programs save a file by writing a new one and renaming it to the old one's name, and expect to
 * have one of the two after a power cut. So write the new one's data before the rename, as Linux does.
 * If that fails, the old file stays. This is done without holding ns, as it can take a while. */
static NTSTATUS write_before_replacing(const struct rename* r) {
    return r->link || !r->replace || r->fcb->is_dir ? STATUS_SUCCESS : e4_flush_file(r->fcb);
}

/* For busy see in_the_way. The caller then tries again. */
static NTSTATUS rename_or_link(e4_vcb* vcb, PIRP Irp, e4_fcb* fcb, e4_ccb* ccb, bool link, e4_fcb** busy) {
    struct rename r = { .vcb = vcb, .Irp = Irp, .fcb = fcb, .ccb = ccb, .link = link };
    NTSTATUS Status = read_rename(&r);

    if (NT_SUCCESS(Status))
        Status = convert_name(&r);
    if (NT_SUCCESS(Status))
        Status = write_before_replacing(&r);
    if (NT_SUCCESS(Status)) {
        ExAcquireResourceExclusiveLite(&vcb->ns, TRUE);
        Status = do_rename(&r, busy);
        ExReleaseResourceLite(&vcb->ns);
    }
    if (r.victim)
        e4_iput(r.victim);
    if (r.from)
        e4_iput(r.from);
    if (r.to)
        e4_iput(r.to);
    if (r.victim_fcb)
        e4_fcb_put(r.victim_fcb);
    e4_free(r.new_path.Buffer);
    e4_free(r.text);
    e4_free(r.found);
    return Status;
}

/* ------------------------------------------------------------------------
 * The dispatch
 * ------------------------------------------------------------------------ */

static NTSTATUS set_position(e4_vcb* vcb, PFILE_OBJECT fo, const FILE_POSITION_INFORMATION* p) {
    if (p->CurrentByteOffset.QuadPart < 0 ||
        ((fo->Flags & FO_NO_INTERMEDIATE_BUFFERING) && (p->CurrentByteOffset.QuadPart & (vcb->kdev.sector - 1))))
        return STATUS_INVALID_PARAMETER;
    fo->CurrentByteOffset = p->CurrentByteOffset;
    return STATUS_SUCCESS;
}

/* Changing to case-insensitive (+F) needs the casefold feature and an empty directory. */
static NTSTATUS set_case_sensitive(e4_fcb* fcb, bool sensitive) {
    struct e4_setattr sa = { .mask = E4_SET_FLAGS };
    int err;

    if (!fcb->is_dir)
        return STATUS_INVALID_PARAMETER;
    if (sensitive == !e4_dir_casefolded(fcb->inode))
        return STATUS_SUCCESS;
    sa.flags = sensitive ? (fcb->attr.flags & ~E4_CASEFOLD_FL) : (fcb->attr.flags | E4_CASEFOLD_FL);
    e4_ilock_excl(fcb->inode);
    err = e4_setattr(fcb->inode, &sa);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
    return err == E4_ERR_NOTEMPTY ? STATUS_DIRECTORY_NOT_EMPTY
           : err == E4_ERR_INVAL  ? STATUS_NOT_SUPPORTED
           : err                  ? core_status(err)
                                  : STATUS_SUCCESS;
}

/* renames and links check their buffers themselves, see read_rename */
static ULONG least_length(FILE_INFORMATION_CLASS class) {
    switch (class) {
    case FilePositionInformation:        return sizeof(FILE_POSITION_INFORMATION);
    case FileBasicInformation:           return sizeof(FILE_BASIC_INFORMATION);
    case FileDispositionInformation:     return sizeof(FILE_DISPOSITION_INFORMATION);
    case FileDispositionInformationEx:   return sizeof(E4_DISPOSITION_INFO_EX);
    case FileEndOfFileInformation:       return sizeof(FILE_END_OF_FILE_INFORMATION);
    case FileAllocationInformation:      return sizeof(FILE_ALLOCATION_INFORMATION);
    case FileValidDataLengthInformation: return sizeof(FILE_VALID_DATA_LENGTH_INFORMATION);
    case FileCaseSensitiveInformation:   return sizeof(E4_CASE_SENSITIVE_INFO);
    default:                             return 0;
    }
}

/* Whether this is the lazy writer telling us how much of the file it has written. */
static bool is_advance(PIO_STACK_LOCATION sl) {
    return sl->Parameters.SetFile.FileInformationClass == FileEndOfFileInformation && sl->Parameters.SetFile.AdvanceOnly;
}

/* Whether holders of oplocks have to be told, i.e. if this changes the file's contents or name,
 * or deletes it. */
static bool concerns_holders(PIRP Irp, PIO_STACK_LOCATION sl) {
    if (Irp->Flags & IRP_PAGING_IO)
        return false;
    switch (sl->Parameters.SetFile.FileInformationClass) {
    case FileEndOfFileInformation:
    case FileAllocationInformation:
    case FileValidDataLengthInformation:
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        return true;
    default:
        return false;
    }
}

/* fcb is the stream's FCB if this is for a stream. Its main and the file's are both held
 * exclusively. For busy see in_the_way. */
static NTSTATUS set_locked(e4_vcb* vcb, PIRP Irp, e4_fcb* fcb, e4_fcb** busy) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_ccb* ccb = fo->FsContext2;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS Status;
    LONGLONG size;
    bool renamed;

    switch (sl->Parameters.SetFile.FileInformationClass) {
    case FileBasicInformation:
        Status = set_basic(e4_file_of(fcb), ccb, buf);
        if (NT_SUCCESS(Status))
            e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_ACTION_MODIFIED);
        return Status;
    case FileDispositionInformation:
        return set_disposition(vcb, fcb, fo, ccb, ((FILE_DISPOSITION_INFORMATION*)buf)->DeleteFile
                               ? FILE_DISPOSITION_DELETE | FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK : 0);
    case FileDispositionInformationEx:
        return set_disposition(vcb, fcb, fo, ccb, ((E4_DISPOSITION_INFO_EX*)buf)->Flags);
    case FileEndOfFileInformation:
        size = ((FILE_END_OF_FILE_INFORMATION*)buf)->EndOfFile.QuadPart;
        if (size < 0)
            return STATUS_INVALID_PARAMETER;
        /* a paging request is CreateFileMapping extending the file */
        Status = set_eof(fcb, fo, (uint64_t)size, (Irp->Flags & IRP_PAGING_IO) != 0);
        if (NT_SUCCESS(Status))
            e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_SIZE, FILE_ACTION_MODIFIED);
        return Status;
    case FileAllocationInformation:
        size = ((FILE_ALLOCATION_INFORMATION*)buf)->AllocationSize.QuadPart;
        return size < 0 ? STATUS_INVALID_PARAMETER : set_allocation(fcb, fo, (uint64_t)size);
    case FileValidDataLengthInformation:
        /* Everything up to the size already reads as written data or zeroes. */
        size = ((FILE_VALID_DATA_LENGTH_INFORMATION*)buf)->ValidDataLength.QuadPart;
        return fcb->is_dir || size < 0 || size > fcb->header.FileSize.QuadPart ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
    case FileRenameInformation:
    case FileRenameInformationEx:
        Status = rename_stream(Irp, fcb, ccb, &renamed);
        if (renamed)
            return Status;
        return fcb->base ? STATUS_INVALID_PARAMETER : rename_or_link(vcb, Irp, fcb, ccb, false, busy);
    case FileLinkInformation:
    case FileLinkInformationEx:
        return fcb->base ? STATUS_INVALID_PARAMETER : rename_or_link(vcb, Irp, fcb, ccb, true, busy);
    case FileCaseSensitiveInformation:
        return set_case_sensitive(fcb, ((E4_CASE_SENSITIVE_INFO*)buf)->Flags & E4_FILE_CS_FLAG_CASE_SENSITIVE_DIR);
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

/* Repeat this until nobody is preventing it any more. In between we ask them to close the file,
 * without holding any locks. */
static NTSTATUS set_info(e4_vcb* vcb, PIRP Irp, e4_fcb* fcb) {
    bool asks = concerns_holders(Irp, IoGetCurrentIrpStackLocation(Irp)), underway;
    e4_fcb* file = e4_file_of(fcb);
    ULONG tries = 0, mapped_tries = 0;

    for (;;) {
        e4_fcb* busy = NULL;
        NTSTATUS Status = asks ? e4_oplock_wait(fcb, Irp) : STATUS_SUCCESS;

        if (!NT_SUCCESS(Status))
            return Status;
        ExAcquireResourceExclusiveLite(&file->main, TRUE);
        if (file != fcb)
            ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        if (asks)
            e4_oplock_news(fcb, Irp);
        Status = set_locked(vcb, Irp, fcb, tries < 3 ? &busy : NULL);
        if (file != fcb)
            ExReleaseResourceLite(&fcb->main);
        ExReleaseResourceLite(&file->main);

        if (busy) {
            e4_oplock_break_handle(busy, Irp, true, &underway);
            e4_fcb_put(busy);
            tries++;
        } else if (Status == STATUS_USER_MAPPED_FILE && asks && mapped_tries++ < MAPPED_TRIES)
            e4_os_sleep_ms(10);
        else
            return Status;
        if (Irp->Cancel)
            return busy ? STATUS_CANCELLED : Status;
        if (vcb->flags & VCB_DISMOUNTED)
            return busy ? STATUS_VOLUME_DISMOUNTED : Status;
    }
}

NTSTATUS e4_set_info(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    FILE_INFORMATION_CLASS class = sl->Parameters.SetFile.FileInformationClass;
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    bool too_short = sl->Parameters.SetFile.Length < least_length(class);
    e4_fcb* file;
    NTSTATUS Status;

    if (!fcb || fcb->type != E4_NODE_FCB || !fo->FsContext2)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (class == FilePositionInformation)
        return e4_complete(Irp, too_short ? STATUS_INFO_LENGTH_MISMATCH
                                          : set_position(vcb, fo, Irp->AssociatedIrp.SystemBuffer), 0);
    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    file = e4_file_of(fcb);
    if (fcb->is_volume || !file->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (file->attr.encrypted && class != FileDispositionInformation && class != FileDispositionInformationEx)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (too_short)
        return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
    /* The paging writes have already updated the size on disk. We can't lock the file here, as the
     * lazy writer might hold its paging lock, which has to be taken after main. */
    if (is_advance(sl))
        return e4_complete(Irp, STATUS_SUCCESS, 0);

    /* a link can be created in the same directory as the file */
    if (class == FileLinkInformation || class == FileLinkInformationEx)
        e4_find_own_name(file, fo->FsContext2, Irp, true);
    Status = set_info(vcb, Irp, fcb);
    /* For a write-through handle, such as with MOVEFILE_WRITE_THROUGH, the change has to be on
     * disk before we return. */
    if (NT_SUCCESS(Status) && (fo->Flags & FO_WRITE_THROUGH) && !(Irp->Flags & IRP_PAGING_IO) &&
        e4_commit_pending(vcb->fs)) {
        int err = e4_commit(vcb->fs);
        if (err)
            Status = core_status(err);
    }
    return e4_complete(Irp, Status, 0);
}
