/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_DIRECTORY_CONTROL: enumeration (every information class Windows uses) and
 * change notification. The enumeration position is the core's readdir cookie, kept in
 * the CCB; patterns match case-insensitively, like on NTFS. */

#include "winext4.h"
#include "ondisk.h"

#define MAX_NAME_UNITS 256

/* symlinks in one answer: with more of them it ends */
#define MAX_LINKS 64

struct fill_ctx {
    e4_vcb* vcb;
    e4_fcb* dir;
    e4_ccb* ccb;
    FILE_INFORMATION_CLASS cls;
    uint8_t* buf;
    ULONG len;
    ULONG used;             /* end of the last entry */
    ULONG last;             /* offset of the last entry (for NextEntryOffset) */
    ULONG count;
    bool single;
    bool skip_dots;
    bool stopped;           /* fill stopped the walk (buffer full, single entry): not the end */
    NTSTATUS status;
    NTSTATUS fault;         /* an exception caught in fill (the walk stopped there) */
    WCHAR* name;            /* MAX_NAME_UNITS */
    UNICODE_STRING upat;    /* upcased pattern */
    struct {
        uint32_t ino;
        ULONG at;           /* the entry */
    } links[MAX_LINKS];     /* symlinks: whether they lead to folders is found out when no lock is held any more */
    ULONG link_count;
};

static ULONG fixed_size(FILE_INFORMATION_CLASS cls) {
    switch (cls) {
    case FileDirectoryInformation: return FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
    case FileFullDirectoryInformation: return FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
    case FileIdFullDirectoryInformation: return FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
    case FileBothDirectoryInformation: return FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
    case FileIdBothDirectoryInformation: return FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
    case FileNamesInformation: return FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
    case FileIdExtdDirectoryInformation: return FIELD_OFFSET(E4_FILE_ID_EXTD_DIR_INFORMATION, FileName);
    case FileIdExtdBothDirectoryInformation: return FIELD_OFFSET(E4_FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName);
    default: return 0;
    }
}

/* what is told of an entry; of the name alone if only names are asked for */
struct entry {
    uint32_t ino;
    UNICODE_STRING name;
    struct e4_attr a;
    uint64_t space, reserved;
    ULONG attrs;
    ULONG tag;
    ULONG ea_size;
};

static bool wants_ea_size(FILE_INFORMATION_CLASS cls) { return cls != FileNamesInformation && cls != FileDirectoryInformation; }

/* the attributes of the folder's own inode, or of another one. SKIP: the entry is damaged */
#define SKIP 1

static int read_attributes(struct fill_ctx* c, struct entry* e, bool is_parent) {
    bool want_ea = wants_ea_size(c->cls), xattrs;
    struct e4_inode* in;
    struct e4_open_sizes open;
    int err;

    if (e->ino == c->dir->ino) {
        e->a = c->dir->attr;
        if (want_ea)
            e->ea_size = e4_ea_size_inode(c->dir->inode, e->a.encrypted, true);
        return 0;
    }
    /* a cached inode without xattrs (the usual case) needs no reference */
    if (!e4_cached_attr(c->vcb->fs, e->ino, &e->a, &open, &xattrs) ||
        (xattrs && want_ea && !e->a.encrypted && !e4_reparse_tag(&e->a))) {
        err = e4_iget(c->vcb->fs, e->ino, &in);
        if (err == E4_ERR_NOMEM)
            return err; /* (the next call starts with this entry) */
        if (err) {
            /* leave it out rather than fail the listing */
            WARN("directory %u: entry %u: %s\n", c->dir->ino, e->ino, e4_strerror(err));
            return SKIP;
        }
        e4_getattr(in, &e->a);
        open = e4_open_sizes(in);
        if (want_ea && !e4_reparse_tag(&e->a)) {
            /* waiting for a child's lock is fine (whoever has it doesn't wait for its
             * directory's), for the parent's it isn't: a removal of this directory
             * has it and waits for ours */
            if (e->ino > c->dir->ino && !is_parent)
                e->ea_size = e4_ea_size_inode(in, e->a.encrypted, false);
            else if (e4_ilock_tryshared(in)) {
                e->ea_size = e4_ea_size_inode(in, e->a.encrypted, true);
                e4_iunlock(in);
            }
        }
        e4_iput(in);
    }
    if ((e->a.mode & E4_S_IFMT) == E4_S_IFREG && open.size >= 0) {
        e->a.size = (uint64_t)open.size;
        e->reserved = open.space;
    }
    return 0;
}

/* All classes but the names' begin like FILE_DIRECTORY_INFORMATION, and all end with the name, of which there's room for
 * name_bytes. */
static void write_entry(FILE_INFORMATION_CLASS cls, uint8_t* out, const struct entry* e, ULONG name_bytes) {
    ULONG ea_or_tag = e->tag ? e->tag : e->ea_size, fixed = fixed_size(cls);
    FILE_DIRECTORY_INFORMATION* d = (void*)out;

    RtlZeroMemory(out, fixed);
    if (cls == FileNamesInformation)
        ((FILE_NAMES_INFORMATION*)out)->FileNameLength = e->name.Length;
    else {
        d->CreationTime.QuadPart = e4_nt_time(e->a.has_crtime ? &e->a.crtime : &e->a.mtime);
        d->LastAccessTime.QuadPart = e4_nt_time(&e->a.atime);
        d->LastWriteTime.QuadPart = e4_nt_time(&e->a.mtime);
        d->ChangeTime.QuadPart = e4_nt_time(&e->a.ctime);
        d->EndOfFile.QuadPart = (e->a.mode & E4_S_IFMT) == E4_S_IFREG ? (LONGLONG)e->a.size : 0;
        d->AllocationSize.QuadPart = (LONGLONG)e->space;
        d->FileAttributes = e->attrs;
        d->FileNameLength = e->name.Length;
    }
    switch (cls) {
    case FileFullDirectoryInformation:
        ((FILE_FULL_DIR_INFORMATION*)out)->EaSize = ea_or_tag;
        break;
    case FileIdFullDirectoryInformation:
        ((FILE_ID_FULL_DIR_INFORMATION*)out)->EaSize = ea_or_tag;
        ((FILE_ID_FULL_DIR_INFORMATION*)out)->FileId.QuadPart = e->ino;
        break;
    case FileBothDirectoryInformation:
        ((FILE_BOTH_DIR_INFORMATION*)out)->EaSize = ea_or_tag;
        break;
    case FileIdBothDirectoryInformation:
        ((FILE_ID_BOTH_DIR_INFORMATION*)out)->EaSize = ea_or_tag;
        ((FILE_ID_BOTH_DIR_INFORMATION*)out)->FileId.QuadPart = e->ino;
        break;
    case FileIdExtdDirectoryInformation: {
        E4_FILE_ID_EXTD_DIR_INFORMATION* x = (void*)out;

        x->EaSize = e->ea_size;
        x->ReparsePointTag = e->tag;
        RtlCopyMemory(x->FileId.Identifier, &e->ino, sizeof(e->ino));
        break;
    }
    case FileIdExtdBothDirectoryInformation: {
        E4_FILE_ID_EXTD_BOTH_DIR_INFORMATION* x = (void*)out;

        x->EaSize = e->ea_size;
        x->ReparsePointTag = e->tag;
        RtlCopyMemory(x->FileId.Identifier, &e->ino, sizeof(e->ino));
        break;
    }
    default:
        break;
    }
    RtlCopyMemory(out + fixed, e->name.Buffer, name_bytes);
}

/* the entry goes behind those that are there already; 1: the answer ends before it, or with it */
static int append_entry(struct fill_ctx* c, const struct entry* e) {
    ULONG fixed = fixed_size(c->cls), start = c->count ? (c->used + 7) & ~7UL : 0, name_bytes = e->name.Length;
    bool leads_somewhere = e->tag == IO_REPARSE_TAG_SYMLINK && !e->a.reparse && !e4_is_folder_link(&e->a);

    if (leads_somewhere && c->link_count == MAX_LINKS)
        return 1;       /* next time */
    if (start > c->len || c->len - start < fixed + name_bytes) {
        if (c->count)
            return 1;   /* next time */
        c->status = STATUS_BUFFER_OVERFLOW;
        if (c->len < fixed)
            return 1;
        /* the first entry doesn't fit whole: as much of the name as fits */
        name_bytes = (c->len - fixed) & ~1UL;
    }
    write_entry(c->cls, c->buf + start, e, name_bytes);
    if (c->count)
        *(ULONG*)(c->buf + c->last) = start - c->last;     /* NextEntryOffset */
    if (leads_somewhere) {
        c->links[c->link_count].ino = e->ino;
        c->links[c->link_count++].at = start;
    }
    c->last = start;
    c->used = start + fixed + name_bytes;
    c->count++;
    return 0;
}

static int fill_one(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct fill_ctx* c = ctx;
    bool is_parent = len == 2 && name[0] == '.' && name[1] == '.', is_self = len == 1 && name[0] == '.';
    struct entry e = { .ino = ino };
    int n, r;

    UNREFERENCED_PARAMETER(type);
    if (c->single && c->count)
        return 1;
    n = (is_self || is_parent) && c->skip_dots ? 0 : e4_name_to_utf16(name, len, (uint16_t*)c->name, MAX_NAME_UNITS);
    e.name.Buffer = c->name;
    e.name.Length = e.name.MaximumLength = (USHORT)(max(n, 0) * sizeof(WCHAR));
    if (n <= 0 || (!c->ccb->match_all && !FsRtlIsNameInExpression(&c->upat, &e.name, TRUE, NULL))) {
        c->ccb->cookie = next;
        return 0;
    }
    if (c->cls != FileNamesInformation) {
        r = read_attributes(c, &e, is_parent);
        if (r == SKIP) {
            c->ccb->cookie = next;
            return 0;
        }
        if (r)
            return r;
        e.attrs = e4_file_attributes(&e.a, e4_is_dot_name(e.name.Buffer, (ULONG)n));
        e.space = e4_shown_space(c->vcb, &e.a, e.a.size, e.reserved);
        e.tag = e4_reparse_tag(&e.a);
    }
    if (append_entry(c, &e))
        return 1;
    c->ccb->cookie = next;
    return c->status == STATUS_BUFFER_OVERFLOW ? 1 : 0;
}

/* the core returns 0 both at the end and when fill stops it: remember which */
static int fill(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct fill_ctx* c = ctx;
    int r;

    /* FsRtlIsNameInExpression raises when memory is short, the buffer (if it's the caller's
     * own) when it's bad: not through the core, which has buffers and locks to let go */
    __try {
        r = fill_one(ctx, name, len, ino, type, next);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        c->fault = GetExceptionCode();
        r = 1;
    }
    if (r > 0)
        c->stopped = true;
    return r;
}

static NTSTATUS set_pattern(e4_ccb* ccb, PUNICODE_STRING pat) {
    e4_free(ccb->pattern.Buffer);
    RtlZeroMemory(&ccb->pattern, sizeof(ccb->pattern));
    ccb->match_all = !pat || !pat->Length || (pat->Length == sizeof(WCHAR) && pat->Buffer[0] == L'*');
    if (ccb->match_all)
        return STATUS_SUCCESS;
    ccb->pattern.Buffer = e4_alloc(PagedPool, pat->Length);
    if (!ccb->pattern.Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;
    ccb->pattern.Length = ccb->pattern.MaximumLength = pat->Length;
    RtlUpcaseUnicodeString(&ccb->pattern, pat, FALSE);
    return STATUS_SUCCESS;
}

/* symlinks to folders are folders for Windows. No lock is held: where they lead can be anywhere */
static NTSTATUS mark_folder_links(struct fill_ctx* c) {
    NTSTATUS Status = STATUS_SUCCESS;

    for (ULONG i = 0; i < c->link_count && NT_SUCCESS(Status); i++) {
        struct e4_inode* in;
        bool folder;

        if (e4_iget(c->vcb->fs, c->links[i].ino, &in))
            continue;
        folder = e4_link_is_folder(c->vcb, c->dir->ino, in);
        e4_iput(in);
        if (!folder)
            continue;
        __try {
            ((FILE_DIRECTORY_INFORMATION*)(c->buf + c->links[i].at))->FileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
        } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            Status = GetExceptionCode();
        }
    }
    return Status;
}

static NTSTATUS query_directory(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo->FsContext;
    e4_ccb* ccb = fo->FsContext2;
    struct fill_ctx c;
    NTSTATUS Status;
    bool first;
    int err;

    if (!fcb->is_dir)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    RtlZeroMemory(&c, sizeof(c));
    c.cls = sl->Parameters.QueryDirectory.FileInformationClass;
    if (!fixed_size(c.cls))
        return e4_complete(Irp, STATUS_INVALID_INFO_CLASS, 0);
    c.len = sl->Parameters.QueryDirectory.Length;
    if (c.len < fixed_size(c.cls))
        return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
    c.buf = e4_user_buffer(Irp);
    if (!c.buf)
        return e4_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    if (fcb->attr.encrypted)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    first = !ccb->enum_started;
    if (first || (sl->Flags & SL_RESTART_SCAN)) {
        if (first || sl->Parameters.QueryDirectory.FileName) {
            Status = set_pattern(ccb, sl->Parameters.QueryDirectory.FileName);
            if (!NT_SUCCESS(Status))
                goto out;
        }
        ccb->cookie = 0;
        ccb->enum_done = false;
        ccb->enum_started = true;
    }
    if (ccb->enum_done) {
        Status = STATUS_NO_MORE_FILES;
        goto out;
    }

    c.vcb = vcb;
    c.dir = fcb;
    c.ccb = ccb;
    c.single = (sl->Flags & SL_RETURN_SINGLE_ENTRY) != 0;
    c.skip_dots = fcb->ino == E4_ROOT_INO;
    c.status = STATUS_SUCCESS;
    c.upat = ccb->pattern;
    c.name = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR));
    if (!c.name) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    e4_ilock_shared(fcb->inode);
    Status = STATUS_SUCCESS;
    err = 0;
    __try {
        if (!Irp->MdlAddress && Irp->RequestorMode != KernelMode)
            ProbeForWrite(c.buf, c.len, 1);
        err = e4_readdir(fcb->inode, ccb->cookie, fill, &c);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    e4_iunlock(fcb->inode);
    e4_free(c.name);

    /* the cookie is past the entries that are in the buffer: they are returned, and the next
     * call meets the error again */
    if (!NT_SUCCESS(c.fault) && !(c.count && c.fault == STATUS_INSUFFICIENT_RESOURCES))
        Status = c.fault;
    if (!NT_SUCCESS(Status))
        goto out;
    if (err < 0 && !c.count) {
        Status = e4_status(err);
        goto out;
    }
    if (err == 0 && !c.stopped)
        ccb->enum_done = true;      /* ran to the end */
    if (ccb->cookie == E4_COOKIE_EOF)
        ccb->enum_done = true;

    if (c.count == 0)
        Status = c.status != STATUS_SUCCESS ? c.status : first ? STATUS_NO_SUCH_FILE : STATUS_NO_MORE_FILES;
    else
        Status = c.status;

out:
    ExReleaseResourceLite(&fcb->main);
    if (c.link_count && NT_SUCCESS(Status))
        Status = mark_folder_links(&c);
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? c.used : 0);
}

static NTSTATUS notify_change(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo->FsContext;
    e4_ccb* ccb = fo->FsContext2;
    NTSTATUS Status = STATUS_SUCCESS;

    if (!fcb->is_dir || (fo->Flags & FO_CLEANUP_COMPLETE))
        return e4_complete(Irp, fcb->is_dir ? STATUS_NOTIFY_CLEANUP : STATUS_INVALID_PARAMETER, 0);
    if (e4_is_going(fcb, ccb))
        return e4_complete(Irp, STATUS_DELETE_PENDING, 0);
    /* FsRtl keeps the name's address and reads it under its own lock, when changes are
     * reported (e4_notify): renames replace it when none are */
    ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
    /* (raises when memory is short; the IRP is still ours then) */
    __try {
        FsRtlNotifyFullChangeDirectory(vcb->notify_sync, &vcb->notify_list, ccb, (PSTRING)&ccb->name,
                                       (sl->Flags & SL_WATCH_TREE) != 0, FALSE,
                                       sl->Parameters.NotifyDirectory.CompletionFilter, Irp, NULL, NULL);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    ExReleaseResourceLite(&vcb->name_lock);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    return STATUS_PENDING;
}

NTSTATUS e4_dir_control(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;

    if (!fcb || fcb->type != E4_NODE_FCB || !fcb->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    switch (sl->MinorFunction) {
    case IRP_MN_QUERY_DIRECTORY:
        return query_directory(vcb, Irp);
    case IRP_MN_NOTIFY_CHANGE_DIRECTORY:
        return notify_change(vcb, Irp);
    }
    return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* reports a change of path to the directory watchers */
void e4_notify(e4_vcb* vcb, const UNICODE_STRING* path, ULONG filter, ULONG action) {
    USHORT n, off;

    if (!path)
        return;
    ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);     /* path is often a handle's */
    if (path->Length && path->Buffer) {
        n = path->Length / sizeof(WCHAR);
        off = n;
        while (off > 0 && path->Buffer[off - 1] != L'\\')
            off--;
        __try {
            FsRtlNotifyFullReportChange(vcb->notify_sync, &vcb->notify_list, (PSTRING)path,
                                        (USHORT)(off * sizeof(WCHAR)), NULL, NULL, filter, action, NULL);
        } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            /* out of memory: a lost notification, not a lost lock */
        }
    }
    ExReleaseResourceLite(&vcb->name_lock);
}
