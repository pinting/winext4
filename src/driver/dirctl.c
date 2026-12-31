/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_DIRECTORY_CONTROL: directory listings, in all of the information classes that Windows
 * uses, and change notifications. The position in a listing is a readdir cookie from the core,
 * which we store in the CCB. As on NTFS, patterns are case-insensitive. */

#include "winext4.h"
#include "ondisk.h"

#define MAX_NAME_UNITS 256

/* maximum number of symlinks to return at once */
#define MAX_LINKS 64

struct fill_ctx {
    e4_vcb* vcb;
    e4_fcb* dir;
    e4_ccb* ccb;
    FILE_INFORMATION_CLASS cls;
    uint8_t* buf;
    ULONG len;
    ULONG used;             /* end of the last entry */
    ULONG last;             /* offset of the last entry, for NextEntryOffset */
    ULONG count;
    bool single;
    bool skip_dots;
    /* set if fill stopped because the buffer was full or only one entry was wanted, rather than
     * because of the end */
    bool stopped;
    NTSTATUS status;
    NTSTATUS fault;         /* exception caught in fill, which ended the listing */
    WCHAR* name;            /* MAX_NAME_UNITS characters */
    UNICODE_STRING upat;    /* pattern in uppercase */
    struct {
        uint32_t ino;
        ULONG at;           /* offset of the entry */
    /* symlinks, for which we find out whether they lead to directories after releasing all locks */
    } links[MAX_LINKS];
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

/* Information about an entry, which is just the name if only names are wanted. */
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

/* Gets an entry's attributes, either from the directory's own inode or another one. Returns SKIP
 * if the entry is damaged. */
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
    /* Usually the inode is cached and has no xattrs, in which case we don't need a reference. */
    if (!e4_cached_attr(c->vcb->fs, e->ino, &e->a, &open, &xattrs) ||
        (xattrs && want_ea && !e->a.encrypted && !e4_reparse_tag(&e->a))) {
        err = e4_iget(c->vcb->fs, e->ino, &in);
        if (err == E4_ERR_NOMEM)
            return err; /* the next call starts with this entry */
        if (err) {
            /* Leave it out rather than fail the whole listing. */
            WARN("directory %u: entry %u: %s\n", c->dir->ino, e->ino, e4_strerror(err));
            return SKIP;
        }
        e4_getattr(in, &e->a);
        open = e4_open_sizes(in);
        if (want_ea && !e4_reparse_tag(&e->a)) {
            /* We can wait for a child's lock, as nobody holding that waits for its directory's.
             * We can't do that for the parent, as anybody removing this directory holds the
             * parent's lock while waiting for ours. */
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

/* Apart from the classes with only names, all of them begin like FILE_DIRECTORY_INFORMATION. All
 * of them end with the name, for which there are name_bytes. */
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

/* Appends an entry to the buffer. Returns 1 if the listing has to end, with or without this
 * entry. */
static int append_entry(struct fill_ctx* c, const struct entry* e) {
    ULONG fixed = fixed_size(c->cls), start = c->count ? (c->used + 7) & ~7UL : 0, name_bytes = e->name.Length;
    bool leads_somewhere = e->tag == IO_REPARSE_TAG_SYMLINK && !e->a.reparse && !e4_is_folder_link(&e->a);

    if (leads_somewhere && c->link_count == MAX_LINKS)
        return 1;       /* return it next time */
    if (start > c->len || c->len - start < fixed + name_bytes) {
        if (c->count)
            return 1;   /* return it next time */
        c->status = STATUS_BUFFER_OVERFLOW;
        if (c->len < fixed)
            return 1;
        /* If the first entry doesn't fit, return as much of its name as possible. */
        name_bytes = (c->len - fixed) & ~1UL;
    }
    write_entry(c->cls, c->buf + start, e, name_bytes);
    if (c->count)
        *(ULONG*)(c->buf + c->last) = start - c->last;     /* sets NextEntryOffset */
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
    if (c->status == STATUS_BUFFER_OVERFLOW)
        return 1;       /* the name got cut, so return it again when they come with a larger buffer */
    c->ccb->cookie = next;
    return 0;
}

/* The core returns 0 both at the end and if fill stops it, so we have to remember which it was. */
static int fill(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct fill_ctx* c = ctx;
    int r;

    /* FsRtlIsNameInExpression raises an exception if there isn't enough memory, and so does
     * accessing the caller's buffer if it's invalid. We can't let this through the core, as it
     * has buffers and locks to release. */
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

/* For Windows, symlinks to directories are directories. Called without any locks, as these can
 * lead anywhere. */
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

    /* The cookie is already past the entries in the buffer. So return those, and the next call
     * encounters the same error. */
    if (!NT_SUCCESS(c.fault) && !(c.count && c.fault == STATUS_INSUFFICIENT_RESOURCES))
        Status = c.fault;
    if (!NT_SUCCESS(Status))
        goto out;
    if (err < 0 && !c.count) {
        Status = e4_status(err);
        goto out;
    }
    if (err == 0 && !c.stopped)
        ccb->enum_done = true;      /* we reached the end */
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
    ObReferenceObject(fo);      /* keeps ccb, even if the request is completed straight away */
    /* FsRtl keeps a pointer to the name and reads it under its own lock when we report changes
     * (e4_notify). A rename only replaces the name while nobody is doing that. */
    ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
    /* this raises an exception if there isn't enough memory, in which case the IRP still belongs
     * to us */
    __try {
        FsRtlNotifyFullChangeDirectory(vcb->notify_sync, &vcb->notify_list, ccb, (PSTRING)&ccb->name,
                                       (sl->Flags & SL_WATCH_TREE) != 0, FALSE,
                                       sl->Parameters.NotifyDirectory.CompletionFilter, Irp, NULL, NULL);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    /* If another thread is closing the handle, e4_cleanup might have looked for requests before this
     * one was there, and nobody would ever complete it. */
    if (NT_SUCCESS(Status) && ccb->closed)
        FsRtlNotifyCleanup(vcb->notify_sync, &vcb->notify_list, ccb);
    ExReleaseResourceLite(&vcb->name_lock);
    if (!NT_SUCCESS(Status))
        e4_complete(Irp, Status, 0);
    ObDereferenceObject(fo);
    return NT_SUCCESS(Status) ? STATUS_PENDING : Status;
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

/* Called with name_lock held, as path often belongs to a handle. */
static void report_change(e4_vcb* vcb, const UNICODE_STRING* path, ULONG filter, ULONG action) {
    USHORT off = path->Length / sizeof(WCHAR);

    if (!path->Length || !path->Buffer)
        return;
    while (off > 0 && path->Buffer[off - 1] != L'\\')
        off--;
    __try {
        FsRtlNotifyFullReportChange(vcb->notify_sync, &vcb->notify_list, (PSTRING)path, (USHORT)(off * sizeof(WCHAR)), NULL,
                                    NULL, filter, action, NULL);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        /* There isn't enough memory, so this notification is lost. The caller still has to release
         * the lock. */
    }
}

/* Reports a change of path to anybody watching the directory. If path belongs to a handle, pass
 * the handle's own string and not a copy, as a rename can free its text at any time. */
void e4_notify(e4_vcb* vcb, const UNICODE_STRING* path, ULONG filter, ULONG action) {
    if (!path)
        return;
    ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
    report_change(vcb, path, filter, action);
    ExReleaseResourceLite(&vcb->name_lock);
}

/* The same for the handle's file, even if it's a handle to a stream. */
void e4_notify_file(e4_vcb* vcb, const e4_ccb* ccb, ULONG filter, ULONG action) {
    UNICODE_STRING path;

    ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
    path = e4_file_path(ccb);
    report_change(vcb, &path, filter, action);
    ExReleaseResourceLite(&vcb->name_lock);
}
