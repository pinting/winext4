/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CREATE: opening files, directories and the volume. Names are walked component
 * by component through the core; a case-insensitive open (the Win32 default) falls back
 * to the unique case-insensitive match when the exact name doesn't exist. Symlinks met
 * on the way return STATUS_REPARSE with their target. */

#include "winext4.h"
#include "ondisk.h"

#define WRITE_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | \
                      WRITE_OWNER | FILE_DELETE_CHILD)
#define READ_ACCESS (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_LIST_DIRECTORY | FILE_TRAVERSE)

#define MAX_NAME_UNITS 256

/* ------------------------------------------------------------------------
 * The open
 * ------------------------------------------------------------------------ */

struct open_req {
    e4_vcb* vcb;
    PIRP Irp;
    PFILE_OBJECT fo;
    ULONG options;
    ULONG disposition;
    USHORT share;
    ACCESS_MASK want;
    bool ci;
    bool readonly;
    UNICODE_STRING stream;  /* the named stream to open, if there's one in the path */
    bool underway;          /* an oplock's break has begun, and isn't waited for (FILE_COMPLETE_IF_OPLOCKED) */
    e4_caller caller;
};

/* What r gets of the rights it wants on a file that is in folder (inode NULL: on a new one, all of them). also: what the
 * opening itself needs, overwriting for example. */
static NTSTATUS grant_access(struct open_req* r, struct e4_inode* inode, uint32_t folder, ACCESS_MASK also, ACCESS_MASK* granted) {
    ACCESS_MASK want = r->want & ~MAXIMUM_ALLOWED, got = want | FILE_ALL_ACCESS, never = 0;
    bool all = (r->want & MAXIMUM_ALLOWED) != 0;
    struct e4_attr a = { 0 };
    NTSTATUS Status;

    if (inode)
        e4_getattr(inode, &a);
    if (r->readonly && (want & WRITE_ACCESS))
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (r->readonly || (a.flags & E4_IMMUTABLE_FL))
        never = WRITE_ACCESS;
    else if (inode && (a.mode & E4_S_IFMT) != E4_S_IFDIR && e4_is_readonly(&a))
        never = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA;
    if ((want & never) ||
        (a.encrypted && (want & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE))))
        return STATUS_ACCESS_DENIED;
    if (inode) {
        Status = e4_rights(&r->caller, r->vcb, inode, folder, r->want, also, &got);
        if (!NT_SUCCESS(Status))
            return Status;
        /* who can't write to a file may not keep others from reading it */
        if (a.acl && !(r->share & FILE_SHARE_READ) && !e4_allows(&r->caller, inode, FILE_GENERIC_WRITE)) {
            if (r->options & FILE_DISALLOW_EXCLUSIVE)
                return STATUS_ACCESS_DENIED;
            r->share |= FILE_SHARE_READ;
        }
    }
    *granted = all ? got & ~never : want;
    return STATUS_SUCCESS;
}

/* what emptying a file takes ([MS-FSA] 2.1.5.1.2) */
static ACCESS_MASK rights_to_empty(ULONG disposition, bool stream) {
    return (stream ? 0 : FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES) | (disposition == FILE_SUPERSEDE ? DELETE : FILE_WRITE_DATA);
}

#define DATA_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE | DELETE)

/* a file's streams are locked after the file */
static void lock_open(e4_fcb* fcb) {
    if (fcb->base)
        ExAcquireResourceExclusiveLite(&fcb->base->main, TRUE);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
}

static void unlock_open(e4_fcb* fcb) {
    ExReleaseResourceLite(&fcb->main);
    if (fcb->base)
        ExReleaseResourceLite(&fcb->base->main);
}

/* Each stream is shared by itself, but the file's deletion is that of all of them (MS-FSA 2.1.5.1.2.1) */
static NTSTATUS check_delete_sharing(const struct open_req* r, e4_fcb* fcb, ACCESS_MASK granted) {
    if (fcb->base ? !(r->share & FILE_SHARE_DELETE) && (granted & DATA_ACCESS) && fcb->base->share.Deleters
                  : (granted & DELETE) && !fcb->is_volume && e4_fcb_streams_refuse_delete(fcb))
        return STATUS_SHARING_VIOLATION;
    return STATUS_SUCCESS;
}

static bool is_going(const e4_fcb* fcb) { return fcb->delete_pending || fcb->deleted; }

static NTSTATUS attach_file(struct open_req* r, e4_fcb* fcb, e4_ccb* ccb, ACCESS_MASK granted, bool overwrite) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(r->Irp);
    PACCESS_STATE as = sl->Parameters.Create.SecurityContext->AccessState;
    bool wait = !(r->options & FILE_COMPLETE_IF_OPLOCKED);
    NTSTATUS Status;
    ULONG tries = 0;

    /* Batch and filter oplocks before the share check: IoCheckShareAccess notes the sharing in the file object, and
     * with it there FsRtl leaves a filter oplock alone though the file is opened for writing. An open that wants an
     * oplock of its own fails if there's one, and leaves that one alone. */
    if (!fcb->is_dir && !fcb->is_volume &&
        (FsRtlCurrentBatchOplock(&fcb->oplock) || (r->options & FILE_OPEN_REQUIRING_OPLOCK))) {
        Status = FsRtlCheckOplock(&fcb->oplock, r->Irp, NULL, NULL, NULL);
        if (Status == STATUS_OPLOCK_BREAK_IN_PROGRESS)
            r->underway = true;
        else if (Status != STATUS_SUCCESS)
            return Status;
    }
again:
    lock_open(fcb);
    Status = check_delete_sharing(r, fcb, granted);
    if (r->vcb->flags & VCB_DISMOUNTED)
        Status = STATUS_VOLUME_DISMOUNTED;  /* while it was waited for */
    else if ((is_going(fcb) || (fcb->base && is_going(fcb->base))) && !fcb->is_volume)
        Status = STATUS_DELETE_PENDING;
    else if (!NT_SUCCESS(Status)) {
    } else if (!fcb->is_dir && !fcb->is_volume && ((granted & (FILE_WRITE_DATA | FILE_APPEND_DATA)) || overwrite) &&
             fcb->sop.ImageSectionObject && !MmFlushImageSection(&fcb->sop, MmFlushForWrite))
        Status = STATUS_SHARING_VIOLATION;
    else if ((r->options & FILE_DELETE_ON_CLOSE) && !fcb->is_dir && !fcb->is_volume && fcb->sop.ImageSectionObject &&
             !MmFlushImageSection(&fcb->sop, MmFlushForWrite))
        Status = STATUS_CANNOT_DELETE;  /* a running program */
    else if (!(r->share & FILE_SHARE_WRITE) && !fcb->is_dir && !fcb->is_volume &&
             (granted & DATA_ACCESS) &&
             MmDoesFileHaveUserWritableReferences(&fcb->sop))
        Status = STATUS_SHARING_VIOLATION;  /* mapped by a program that has closed its handles, but can write to it */
    else if (fcb->handles > 0) {
        if (overwrite)
            Status = IoCheckShareAccess(granted | FILE_WRITE_DATA, r->share, r->fo, &fcb->share, FALSE);
        if (NT_SUCCESS(Status))
            Status = IoCheckShareAccess(granted, r->share, r->fo, &fcb->share, TRUE);
        if (!NT_SUCCESS(Status)) {
            /* it may be in use only by one who keeps the handle in case it's needed again */
            unlock_open(fcb);
            if (tries++ < 3 && e4_oplock_break_handle(fcb, r->Irp, wait, &r->underway))
                goto again;
            return Status;
        }
        /* the holder of an oplock hears of the open; if it has to answer, that's waited for without the lock, and
         * without counting as an open file: the file can be a deleted one afterwards */
        if (!fcb->is_dir && !fcb->is_volume) {
            NTSTATUS st = FsRtlCheckOplockEx(&fcb->oplock, r->Irp, OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);

            if (st == STATUS_OPLOCK_BREAK_IN_PROGRESS && !wait)
                r->underway = true;
            else if (st != STATUS_SUCCESS) {
                IoRemoveShareAccess(r->fo, &fcb->share);
                unlock_open(fcb);
                if (NT_SUCCESS(st))
                    st = e4_oplock_wait(fcb, r->Irp);
                if (!NT_SUCCESS(st))
                    return st;
                goto again;
            }
        }
    } else
        IoSetShareAccess(granted, r->share, r->fo, &fcb->share);
    if (NT_SUCCESS(Status)) {
        fcb->handles++;
        if (fcb->base)
            fcb->base->stream_handles++;
        e4_fast_io_update(fcb);
    }
    unlock_open(fcb);
    if (!NT_SUCCESS(Status))
        return Status;

    r->fo->FsContext = fcb;
    r->fo->FsContext2 = ccb;
    r->fo->SectionObjectPointer = &fcb->sop;
    r->fo->Vpb = r->vcb->vpb;
    if (!(r->options & FILE_NO_INTERMEDIATE_BUFFERING) && !fcb->is_volume && !fcb->is_dir && !fcb->base)
        r->fo->Flags |= FO_CACHE_SUPPORTED;
    if (r->options & FILE_WRITE_THROUGH)
        r->fo->Flags |= FO_WRITE_THROUGH;
    as->PreviouslyGrantedAccess |= granted;
    as->RemainingDesiredAccess &= ~(granted | MAXIMUM_ALLOWED);
    e4_ccb_attach(ccb, fcb);
    InterlockedIncrement(&r->vcb->open_files);
    InterlockedIncrement(&r->vcb->open_handles);
    return STATUS_SUCCESS;
}

static NTSTATUS attach(struct open_req* r, e4_fcb* fcb, e4_ccb* ccb, ACCESS_MASK granted, bool overwrite) {
    PIO_SECURITY_CONTEXT sc = IoGetCurrentIrpStackLocation(r->Irp)->Parameters.Create.SecurityContext;
    ACCESS_MASK desired = sc->DesiredAccess;
    NTSTATUS Status;

    /* FsRtl goes by the access asked for: one that empties the file writes, whatever it asks for */
    if (overwrite)
        sc->DesiredAccess |= FILE_WRITE_DATA;
    ccb->granted = granted;
    Status = attach_file(r, fcb, ccb, granted, overwrite);
    sc->DesiredAccess = desired;
    return Status;
}

/* FILE_OPEN_REQUIRING_OPLOCK, FILE_RESERVE_OPFILTER: nobody gets at the file between this open and the request for the
 * oplock */
static NTSTATUS reserve_oplock(struct open_req* r, e4_fcb* fcb) {
    NTSTATUS Status;

    if (!(r->options & (FILE_OPEN_REQUIRING_OPLOCK | FILE_RESERVE_OPFILTER)) || fcb->is_dir || r->underway)
        return STATUS_SUCCESS;
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    Status = FsRtlOplockFsctrl(&fcb->oplock, r->Irp, (ULONG)fcb->handles);
    e4_fast_io_update(fcb);
    ExReleaseResourceLite(&fcb->main);
    return Status;
}

/* undoes attach (an overwrite failed after the share check) */
static void detach(struct open_req* r, e4_fcb* fcb) {
    lock_open(fcb);
    IoRemoveShareAccess(r->fo, &fcb->share);
    fcb->handles--;
    if (fcb->base)
        fcb->base->stream_handles--;
    unlock_open(fcb);
    r->fo->FsContext = r->fo->FsContext2 = NULL;
    InterlockedDecrement(&r->vcb->open_files);
    InterlockedDecrement(&r->vcb->open_handles);
}

/* Whether this user may lock and dismount the volume: who may manage volumes, or may read or write this one by its device's
 * permissions, also if the handle asks for less. (fsutil volume dismount asks for FILE_TRAVERSE alone, and an administrator's
 * privileges are off until a program turns them on.) */
static bool may_manage(struct open_req* r) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(r->Irp);
    PACCESS_STATE state = sl->Parameters.Create.SecurityContext->AccessState;
    KPROCESSOR_MODE mode = (sl->Flags & SL_FORCE_ACCESS_CHECK) ? UserMode : r->Irp->RequestorMode;
    PSECURITY_DESCRIPTOR sd = NULL;
    BOOLEAN allocated = FALSE;
    ACCESS_MASK granted = 0;
    NTSTATUS Status;
    bool may;

    if (SeSinglePrivilegeCheck(RtlConvertLongToLuid(SE_MANAGE_VOLUME_PRIVILEGE), mode))
        return true;
    if (!NT_SUCCESS(ObGetObjectSecurity(r->fo->DeviceObject, &sd, &allocated)))
        return false;
    may = sd && SeAccessCheck(sd, &state->SubjectSecurityContext, FALSE, MAXIMUM_ALLOWED, 0, NULL, IoGetFileObjectGenericMapping(),
                              mode, &granted, &Status);
    ObReleaseObjectSecurity(sd, allocated);
    return may && (granted & (FILE_READ_DATA | FILE_WRITE_DATA));
}

static NTSTATUS open_volume(struct open_req* r) {
    e4_vcb* vcb = r->vcb;
    e4_ccb* ccb;
    ACCESS_MASK granted;
    NTSTATUS Status;

    if (r->disposition != FILE_OPEN && r->disposition != FILE_OPEN_IF)
        return STATUS_ACCESS_DENIED;
    if (r->options & FILE_DIRECTORY_FILE)
        return STATUS_NOT_A_DIRECTORY;
    if (!(r->share & (FILE_SHARE_READ | FILE_SHARE_WRITE)) && vcb->open_handles > 0)
        return STATUS_SHARING_VIOLATION;
    /* What the volume's device allows this user, as Windows has checked before it asked us: every user gets some handle, but
     * only few one to read the disk by. (It may be opened for writing, to lock and dismount it, but its blocks are only
     * written while it's locked.) */
    granted = IoGetCurrentIrpStackLocation(r->Irp)->Parameters.Create.SecurityContext->AccessState->PreviouslyGrantedAccess;
    ccb = e4_ccb_new();
    if (!ccb)
        return STATUS_INSUFFICIENT_RESOURCES;
    ccb->dasd = true;
    ccb->manages = (granted & (FILE_READ_DATA | FILE_WRITE_DATA)) || may_manage(r);
    e4_fcb_ref(vcb->volume_fcb);
    Status = attach(r, vcb->volume_fcb, ccb, granted, false);
    if (!NT_SUCCESS(Status)) {
        e4_fcb_put(vcb->volume_fcb);
        e4_ccb_free(ccb);
        return Status;
    }
    r->Irp->IoStatus.Information = FILE_OPENED;
    return STATUS_SUCCESS;
}

/* the path buffer: the canonical name of what's being opened, from the root */
struct pathbuf {
    WCHAR* buf;
    USHORT len;     /* bytes */
    USHORT max;     /* bytes */
};

static NTSTATUS path_append(struct pathbuf* p, const WCHAR* comp, USHORT bytes) {
    bool sep = !(p->len == sizeof(WCHAR) && p->buf[0] == L'\\');
    ULONG need = (ULONG)p->len + (sep ? sizeof(WCHAR) : 0) + bytes;

    if (need > p->max)
        return STATUS_OBJECT_NAME_INVALID;
    if (sep)
        p->buf[p->len / sizeof(WCHAR)] = L'\\', p->len += sizeof(WCHAR);
    RtlCopyMemory((uint8_t*)p->buf + p->len, comp, bytes);
    p->len += bytes;
    return STATUS_SUCCESS;
}


static bool is_create_disposition(ULONG d) {
    return d == FILE_CREATE || d == FILE_OPEN_IF || d == FILE_OVERWRITE_IF || d == FILE_SUPERSEDE;
}

/* What FILE_CREATE is told if there is a file of that name: programs try again if the name is about to be free */
static NTSTATUS refuse_to_create(e4_vcb* vcb, uint32_t ino) {
    e4_fcb* fcb = e4_fcb_find(vcb, ino);
    bool going = fcb && fcb->delete_pending;

    if (fcb)
        e4_fcb_put(fcb);
    return going ? STATUS_DELETE_PENDING : STATUS_OBJECT_NAME_COLLISION;
}

static NTSTATUS create_status(int err) {
    switch (err) {
    case E4_ERR_EXIST: return STATUS_OBJECT_NAME_COLLISION;
    case E4_ERR_NOSPC: return STATUS_DISK_FULL;
    case E4_ERR_DQUOT: return STATUS_QUOTA_EXCEEDED;
    case E4_ERR_NAMETOOLONG: return STATUS_OBJECT_NAME_INVALID;
    case E4_ERR_INVAL: return STATUS_OBJECT_NAME_INVALID;
    case E4_ERR_MLINK: return STATUS_TOO_MANY_LINKS;
    }
    return e4_status(err);
}

/* the mode of a new file or directory: the configured one, the read-only attribute and
 * the parent's setgid bit (as Linux does) */
static void new_owner(const struct e4_attr* parent, bool dir, ULONG attrs, struct e4_create_args* a) {
    a->mode = (uint16_t)(dir ? (E4_S_IFDIR | g_e4.dir_mode) : (E4_S_IFREG | g_e4.file_mode));
    if (!dir && (attrs & FILE_ATTRIBUTE_READONLY))
        a->mode &= (uint16_t)~0222;
    a->uid = g_e4.default_uid;
    a->gid = g_e4.default_gid;
    if (parent->mode & 02000) {
        a->gid = parent->gid;
        if (dir)
            a->mode |= 02000;
    }
}

/* a file that was overwritten gets the attributes asked for besides its own, a superseded one instead of them */
static NTSTATUS attributes_of_emptied(e4_fcb* fcb, bool dot, bool superseded, ULONG asked) {
    ULONG want = e4_new_attributes(&fcb->attr, false, false, asked) | (dot ? e4_file_attributes(&fcb->attr, dot) & FILE_ATTRIBUTE_HIDDEN : 0);
    struct e4_setattr sa = { 0 };
    int err = 0;

    if (!superseded)
        want |= e4_file_attributes(&fcb->attr, dot) & ~FILE_ATTRIBUTE_SPARSE_FILE;
    if (e4_want_readonly(&fcb->attr, want, &sa)) {
        e4_ilock_excl(fcb->inode);
        err = e4_setattr(fcb->inode, &sa);
        e4_iunlock(fcb->inode);
        e4_fcb_refresh(fcb);
    }
    return err ? create_status(err) : e4_keep_attributes(fcb, dot, want & ~FILE_ATTRIBUTE_SPARSE_FILE);
}

static NTSTATUS check_delete_on_close(e4_fcb* fcb) {
    if (fcb->ino == E4_ROOT_INO)
        return STATUS_CANNOT_DELETE;
    if (e4_is_readonly(&fcb->attr) || (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)))
        return STATUS_CANNOT_DELETE;
    if (fcb->is_dir)
        return e4_fsd_dir_empty(fcb->inode);
    return STATUS_SUCCESS;
}

static bool is_overwrite_disposition(ULONG d) {
    return d == FILE_OVERWRITE || d == FILE_OVERWRITE_IF || d == FILE_SUPERSEDE;
}

/* the stream that r asks for: found or made, by its disposition; the file's main held exclusively */
static NTSTATUS find_or_make_stream(const struct open_req* r, e4_fcb* file, bool new_file, bool dot, e4_stream_name* stream,
                                    ULONG* result) {
    NTSTATUS Status = e4_stream_find(file, &r->stream, stream);

    if (NT_SUCCESS(Status)) {
        *result = r->disposition == FILE_SUPERSEDE ? FILE_SUPERSEDED
                  : is_overwrite_disposition(r->disposition) ? FILE_OVERWRITTEN
                                                             : FILE_OPENED;
        return r->disposition == FILE_CREATE ? STATUS_OBJECT_NAME_COLLISION : STATUS_SUCCESS;
    }
    if (Status != STATUS_OBJECT_NAME_NOT_FOUND || !is_create_disposition(r->disposition))
        return Status;
    if (r->readonly)
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (!new_file && !e4_may_add(&r->caller, file->inode, false))   /* (the same right as FILE_WRITE_DATA) */
        return STATUS_ACCESS_DENIED;
    *result = FILE_CREATED;
    Status = e4_stream_make(file, &r->stream, stream);
    if (NT_SUCCESS(Status))
        e4_keep_archive(file, dot);
    return Status;
}

static NTSTATUS empty_stream(e4_fcb* fcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_USER_MAPPED_FILE;

    for (int i = 0; Status == STATUS_USER_MAPPED_FILE && i <= MAPPED_TRIES; i++) {
        if (i)
            e4_os_sleep_ms(10);
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        Status = e4_stream_resize(fcb, fo, 0);
        ExReleaseResourceLite(&fcb->main);
    }
    if (NT_SUCCESS(Status))
        e4_note_write(fcb->base, fo);
    return Status == STATUS_USER_MAPPED_FILE ? STATUS_SHARING_VIOLATION : Status;
}

/* Opens file's stream; ccb has the file's name. new_file: it was made for this stream just now, so that its attributes
 * don't matter yet. */
static NTSTATUS open_stream(struct open_req* r, e4_fcb* file, e4_ccb* ccb, bool new_file, ULONG_PTR* info) {
    e4_vcb* vcb = r->vcb;
    e4_stream_name stream;
    e4_fcb* fcb = NULL;
    ACCESS_MASK granted;
    ULONG result = 0;
    NTSTATUS Status;

    if (r->options & FILE_DIRECTORY_FILE)
        return STATUS_NOT_A_DIRECTORY;
    Status = grant_access(r, new_file ? NULL : file->inode, ccb->parent,
                          is_overwrite_disposition(r->disposition) ? rights_to_empty(r->disposition, true) : 0, &granted);
    if (!NT_SUCCESS(Status))
        return Status;
    if (r->options & FILE_DELETE_ON_CLOSE) {
        if (!(r->want & (DELETE | MAXIMUM_ALLOWED)))
            return STATUS_ACCESS_DENIED;
        if (!file->is_dir && e4_is_readonly(&file->attr))
            return STATUS_CANNOT_DELETE;
    }
    if (!new_file && !file->is_dir && is_overwrite_disposition(r->disposition) && e4_is_readonly(&file->attr))
        return STATUS_ACCESS_DENIED;

    for (int tries = 0; tries < 100; tries++) {
        ExAcquireResourceExclusiveLite(&file->main, TRUE);
        Status = is_going(file) ? STATUS_DELETE_PENDING : find_or_make_stream(r, file, new_file, ccb->dot_name, &stream, &result);
        if (NT_SUCCESS(Status))
            Status = e4_fcb_stream(file, &stream, &fcb);
        ExReleaseResourceLite(&file->main);
        if (!NT_SUCCESS(Status))
            return Status;
        Status = e4_stream_append(ccb, &stream);
        if (NT_SUCCESS(Status))
            Status = attach(r, fcb, ccb, granted, is_overwrite_disposition(r->disposition) && result != FILE_CREATED);
        /* (deleted by its last user meanwhile: its name is free) */
        if (Status != STATUS_DELETE_PENDING || !fcb->deleted)
            break;
        e4_fcb_put(fcb);
    }
    if (!NT_SUCCESS(Status)) {
        e4_fcb_put(fcb);
        return Status;
    }
    if (result == FILE_SUPERSEDED || result == FILE_OVERWRITTEN)
        Status = empty_stream(fcb, r->fo);
    if (NT_SUCCESS(Status))
        Status = reserve_oplock(r, fcb);
    if (!NT_SUCCESS(Status)) {
        detach(r, fcb);
        e4_fcb_put(fcb);
        return Status;
    }
    ccb->delete_on_close = (r->options & FILE_DELETE_ON_CLOSE) != 0;
    if (result == FILE_CREATED)
        e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_STREAM_NAME, FILE_ACTION_ADDED_STREAM);
    *info = new_file ? FILE_CREATED : result;
    return Status;
}

/* a handle's own name (path) without the stream that is in it */
void e4_cut_stream(const UNICODE_STRING* path, USHORT* file_len, UNICODE_STRING* stream) {
    USHORT n = path->Length / sizeof(WCHAR), i = 0;

    while (i < n && path->Buffer[i] != L':')
        i++;
    *file_len = (USHORT)(i * sizeof(WCHAR));
    stream->Buffer = path->Buffer + min(i + 1, n);
    stream->Length = stream->MaximumLength = i < n ? (USHORT)((n - i - 1) * sizeof(WCHAR)) : 0;
}

NTSTATUS e4_fsd_create(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    PFILE_OBJECT related = fo->RelatedFileObject;
    e4_fcb* rel_fcb = related ? related->FsContext : NULL;
    e4_ccb* rel_ccb = related ? related->FsContext2 : NULL;
    struct open_req r;
    UNICODE_STRING name, comp;
    struct pathbuf path;
    struct e4_inode* cur;
    struct e4_attr a;
    e4_fcb* fcb;
    e4_ccb* ccb;
    WCHAR* found;
    char* u8;
    char* name8;
    void* scratch;
    PSECURITY_DESCRIPTOR sd;    /* a new file's own */
    int name8_len;
    uint32_t parent, names = 0;
    ACCESS_MASK granted;
    NTSTATUS Status;
    bool trailing, target_dir = (sl->Flags & SL_OPEN_TARGET_DIRECTORY) != 0, exists, again;
    void* eas = Irp->AssociatedIrp.SystemBuffer;
    ULONG ea_len = sl->Parameters.Create.EaLength, tries = 0;
    USHORT pos, n, rel_len = 0;
    uint32_t ino;
    int err, len;
    enum e4_stream_kind kind;
    UNICODE_STRING own_stream = { 0 }, path_of_file;
    WCHAR* own_buf = NULL;      /* (the stream of the handle that this open is relative to) */

from_the_start:
    /* (again, if the name was created or deleted by someone else meanwhile) */
    RtlZeroMemory(&comp, sizeof(comp));
    RtlZeroMemory(&path, sizeof(path));
    cur = NULL;
    fcb = NULL;
    ccb = NULL;
    found = NULL;
    u8 = name8 = NULL;
    scratch = NULL;
    sd = NULL;
    name8_len = len = 0;
    parent = 0;
    trailing = exists = again = false;
    RtlZeroMemory(&r, sizeof(r));
    r.vcb = vcb;
    r.Irp = Irp;
    r.fo = fo;
    r.options = sl->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    r.disposition = sl->Parameters.Create.Options >> 24;
    r.share = sl->Parameters.Create.ShareAccess;
    r.want = sl->Parameters.Create.SecurityContext->DesiredAccess;
    r.ci = !(sl->Flags & SL_CASE_SENSITIVE);
    r.readonly = (vcb->flags & VCB_READONLY) != 0;
    e4_caller_of_create(&r.caller, Irp);
    Irp->IoStatus.Information = 0;

    if (vcb->flags & VCB_LOCKED)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (related && (!rel_fcb || rel_fcb->vcb != vcb))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    name = fo->FileName;

    /* the volume */
    if (name.Length == 0 && (!related || (rel_ccb && rel_ccb->dasd)))
        return e4_complete(Irp, open_volume(&r), Irp->IoStatus.Information);

    if (r.readonly && (r.disposition == FILE_SUPERSEDE || r.disposition == FILE_OVERWRITE ||
                       r.disposition == FILE_OVERWRITE_IF || (r.options & FILE_DELETE_ON_CLOSE) || target_dir))
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (ea_len && r.readonly)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if ((r.options & FILE_DIRECTORY_FILE) && (r.options & FILE_NON_DIRECTORY_FILE))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (r.disposition > FILE_MAXIMUM_DISPOSITION)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if ((r.options & FILE_DIRECTORY_FILE) && r.disposition != FILE_CREATE && r.disposition != FILE_OPEN &&
        r.disposition != FILE_OPEN_IF)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (ea_len) {
        ULONG bad = 0;
        if (!eas)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        Status = IoCheckEaBufferValidity(eas, ea_len, &bad);
        if (!NT_SUCCESS(Status)) {
            Irp->IoStatus.Information = bad;
            return e4_complete(Irp, Status, bad);
        }
    }

    /* by file ID: the ID is the inode number */
    if (r.options & FILE_OPEN_BY_FILE_ID) {
        ULONGLONG id;

        if (target_dir)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (name.Length != 8 && name.Length != 16)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        RtlCopyMemory(&id, name.Buffer, 8);
        if (id == 0 || id > 0xFFFFFFFFULL || (name.Length == 16 && *(ULONGLONG*)(name.Buffer + 4)))
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (id != E4_ROOT_INO && id < 11)
            return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);  /* reserved inodes (journal, ...) */
        err = e4_iget_id(vcb->fs, (uint32_t)id, &cur);
        if (err)
            return e4_complete(Irp, err == E4_ERR_NOENT ? STATUS_INVALID_PARAMETER : e4_status(err), 0);
        path.max = sizeof(WCHAR);
        path.buf = e4_alloc(PagedPool, path.max);
        if (!path.buf) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        path.buf[0] = L'\\';
        path.len = sizeof(WCHAR);
        goto opened;
    }

    Status = e4_stream_split(&name, &r.stream, &kind);
    if (Status == STATUS_OBJECT_TYPE_MISMATCH || (NT_SUCCESS(Status) && target_dir && kind != E4_NO_STREAM))
        Status = STATUS_OBJECT_NAME_INVALID;
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    /* the data of a folder isn't the folder, and the other way round */
    if (kind == E4_FILE_DATA && !(r.options & FILE_DIRECTORY_FILE))
        r.options |= FILE_NON_DIRECTORY_FILE;
    if (kind == E4_FOLDER_ITSELF && !(r.options & FILE_NON_DIRECTORY_FILE))
        r.options |= FILE_DIRECTORY_FILE;

    if (related) {
        if (name.Length && name.Buffer[0] == L'\\')
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        /* by the handle of a stream: that stream again, but nothing is in it */
        if (rel_fcb->base && (name.Length || kind != E4_NO_STREAM))
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        rel_fcb = e4_file_of(rel_fcb);
        if (!rel_fcb->inode)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (!rel_fcb->is_dir && name.Length)
            return e4_complete(Irp, STATUS_OBJECT_PATH_NOT_FOUND, 0);
    } else if (!name.Length || name.Buffer[0] != L'\\')
        return e4_complete(Irp, STATUS_OBJECT_NAME_INVALID, 0);

    /* a trailing backslash: it must be a directory */
    if (name.Length > sizeof(WCHAR) && name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\') {
        name.Length -= sizeof(WCHAR);
        trailing = true;
        if (name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\')
            return e4_complete(Irp, STATUS_OBJECT_NAME_INVALID, 0);
    }
    /* the root has no parent to open */
    if (target_dir && !related && name.Length <= sizeof(WCHAR))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (related)
        ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);     /* a rename may replace it */
    path.max = (USHORT)min(0xFFF0, (related ? rel_ccb->name.Length : 0) + name.Length + 2 * sizeof(WCHAR));
    path.buf = e4_alloc(PagedPool, path.max);
    scratch = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR) + 256 + 256);
    if (!path.buf || !scratch) {
        if (related)
            ExReleaseResourceLite(&vcb->name_lock);
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    found = (WCHAR*)scratch;
    u8 = (char*)scratch + MAX_NAME_UNITS * sizeof(WCHAR);
    name8 = u8 + 256;
    if (related) {
        e4_cut_stream(&rel_ccb->name, &rel_len, &own_stream);
        if (own_stream.Length && !own_buf)
            own_buf = e4_alloc(PagedPool, own_stream.Length);
        if (rel_ccb->name.Length > path.max || (own_stream.Length && !own_buf)) {
            Status = rel_ccb->name.Length > path.max ? STATUS_OBJECT_NAME_INVALID : STATUS_INSUFFICIENT_RESOURCES;
            ExReleaseResourceLite(&vcb->name_lock);
            goto out;
        }
        if (own_stream.Length) {
            RtlCopyMemory(own_buf, own_stream.Buffer, own_stream.Length);
            r.stream = own_stream;
            r.stream.Buffer = own_buf;
        }
        RtlCopyMemory(path.buf, rel_ccb->name.Buffer, rel_len);
        path.len = rel_len;
        if (!path.len) {
            path.buf[0] = L'\\';
            path.len = sizeof(WCHAR);
        }
        cur = rel_fcb->inode;
        e4_iref(cur);
        parent = rel_ccb->parent;
        name8_len = rel_ccb->name8_len;
        RtlCopyMemory(name8, rel_ccb->name8, name8_len);
        ExReleaseResourceLite(&vcb->name_lock);
    } else {
        path.buf[0] = L'\\';
        path.len = sizeof(WCHAR);
        err = e4_iget(vcb->fs, E4_ROOT_INO, &cur);
        if (err) {
            Status = e4_status(err);
            goto out;
        }
    }

    /* walk */
    n = name.Length / sizeof(WCHAR);
    pos = (!related) ? 1 : 0;
    if (!related && pos < n && name.Buffer[pos] == L'\\')
        pos++;
    while (pos < n) {
        USHORT end = pos;
        bool last;
        struct e4_inode* next = NULL;
        unsigned type;

        while (end < n && name.Buffer[end] != L'\\')
            end++;
        last = end >= n;
        comp.Buffer = name.Buffer + pos;
        comp.Length = comp.MaximumLength = (USHORT)((end - pos) * sizeof(WCHAR));
        if (!comp.Length || (comp.Length == sizeof(WCHAR) && comp.Buffer[0] == L'.') ||
            (comp.Length == 2 * sizeof(WCHAR) && comp.Buffer[0] == L'.' && comp.Buffer[1] == L'.')) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }

        e4_getattr(cur, &a);
        if ((a.mode & E4_S_IFMT) != E4_S_IFDIR) {
            Status = STATUS_OBJECT_PATH_NOT_FOUND;
            goto out;
        }
        if (a.encrypted || (!r.caller.traverses && !e4_allows(&r.caller, cur, FILE_TRAVERSE))) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }

        len = e4_name_from_utf16((const uint16_t*)comp.Buffer, comp.Length / sizeof(WCHAR), u8, 256);
        if (len < 0 || !e4_name_allowed((const uint16_t*)comp.Buffer, comp.Length / sizeof(WCHAR))) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }

        e4_ilock_shared(cur);
        err = e4_lookup(cur, u8, (unsigned)len, &ino, &type);
        if (err == 0)
            RtlCopyMemory(found, comp.Buffer, comp.Length);
        else if (err == E4_ERR_NOENT && r.ci)
            err = e4_ci_lookup(vcb, cur, &comp, &ino, &type, found);
        names = e4_dir_names_added(cur);
        /* (the inode before the lock goes: a name can be deleted after that, and its inode with it) */
        if (!err && !(last && target_dir)) {
            err = e4_iget(vcb->fs, ino, &next);
            if (err == E4_ERR_NOENT)
                err = E4_ERR_CORRUPT;
        }
        e4_iunlock(cur);

        if (last && target_dir) {
            /* rename and link targets: the parent, and whether the name exists */
            if (err && err != E4_ERR_NOENT) {
                Status = e4_status(err);
                goto out;
            }
            exists = err == 0;
            goto open_target;
        }
        if (err == E4_ERR_NOENT) {
            if (!last)
                Status = STATUS_OBJECT_PATH_NOT_FOUND;
            else if (!is_create_disposition(r.disposition))
                Status = STATUS_OBJECT_NAME_NOT_FOUND;
            else if (r.readonly)
                Status = STATUS_MEDIA_WRITE_PROTECTED;
            else
                goto create_new;
            goto out;
        }
        if (err) {
            Status = e4_status(err);
            goto out;
        }

        /* the name as stored (a case-insensitive match has the on-disk spelling) */
        parent = e4_ino(cur);
        name8_len = e4_name_from_utf16((const uint16_t*)found, comp.Length / sizeof(WCHAR), name8, 256);
        if (name8_len < 0)
            name8_len = 0;
        e4_iput(cur);
        cur = next;
        Status = path_append(&path, found, comp.Length);
        if (!NT_SUCCESS(Status))
            goto out;

        e4_getattr(cur, &a);
        if (!last && ((a.mode & E4_S_IFMT) == E4_S_IFLNK || a.reparse)) {
            /* a symlink or junction on the way: the I/O manager reparses with the rest of the name */
            fcb = NULL;
            Status = e4_fcb_get(vcb, ino, &fcb);
            if (NT_SUCCESS(Status)) {
                void* rp;
                ULONG rplen;

                Status = e4_build_reparse(fcb, &rp, &rplen);
                e4_fcb_put(fcb);
                fcb = NULL;
                if (NT_SUCCESS(Status)) {
                    ((PREPARSE_DATA_BUFFER)rp)->Reserved = (USHORT)(fo->FileName.Length - end * sizeof(WCHAR));
                    Irp->Tail.Overlay.AuxiliaryBuffer = rp;
                    Irp->IoStatus.Information = ((PREPARSE_DATA_BUFFER)rp)->ReparseTag;
                    Status = STATUS_REPARSE;
                }
            }
            goto out;
        }
        pos = end + 1;
    }
    if (target_dir) {
        /* "\" or a related open without a name: no parent */
        Status = STATUS_INVALID_PARAMETER;
        goto out;
    }

opened:
    e4_getattr(cur, &a);
    {
        bool is_dir = (a.mode & E4_S_IFMT) == E4_S_IFDIR, is_folder = is_dir;
        ULONG tag = e4_reparse_tag(&a);
        ULONG_PTR result = FILE_OPENED;

        /* the name of a junction or of a link to a folder is taken: a new file isn't made where it leads */
        if (tag && r.disposition == FILE_CREATE && !r.stream.Length && !(r.options & FILE_OPEN_REPARSE_POINT) &&
            (is_dir || e4_is_folder_link(&a) || ((a.mode & E4_S_IFMT) == E4_S_IFLNK && parent && e4_link_is_folder(vcb, parent, cur)))) {
            Status = r.options & FILE_NON_DIRECTORY_FILE ? STATUS_FILE_IS_A_DIRECTORY : refuse_to_create(vcb, e4_ino(cur));
            goto out;
        }
        if (tag && !(r.options & FILE_OPEN_REPARSE_POINT)) {
            void* rp;
            ULONG rplen;

            Status = e4_fcb_get(vcb, e4_ino(cur), &fcb);
            if (!NT_SUCCESS(Status))
                goto out;
            Status = e4_build_reparse(fcb, &rp, &rplen);
            e4_fcb_put(fcb);
            fcb = NULL;
            if (NT_SUCCESS(Status)) {
                /* (a stream is the target's) */
                ((PREPARSE_DATA_BUFFER)rp)->Reserved =
                    r.stream.Length && !own_buf ? (USHORT)(fo->FileName.Length - name.Length) : 0;
                Irp->Tail.Overlay.AuxiliaryBuffer = rp;
                Irp->IoStatus.Information = ((PREPARSE_DATA_BUFFER)rp)->ReparseTag;
                Status = STATUS_REPARSE;
            }
            goto out;
        }
        if (r.stream.Length) {
            Status = ea_len ? STATUS_INVALID_PARAMETER : e4_fcb_get(vcb, e4_ino(cur), &fcb);
            if (!NT_SUCCESS(Status))
                goto out;
            ccb = e4_ccb_new();
            if (!ccb) {
                Status = STATUS_INSUFFICIENT_RESOURCES;
                goto out;
            }
            e4_ccb_set_name(ccb, path.buf, path.len, path.max);
            path.buf = NULL;
            ccb->case_sensitive = !r.ci;
            ccb->parent = parent;
            ccb->name8_len = (UCHAR)name8_len;
            if (name8_len)
                RtlCopyMemory(ccb->name8, name8, name8_len);
            Status = open_stream(&r, fcb, ccb, false, &Irp->IoStatus.Information);
            if (NT_SUCCESS(Status))
                ccb = NULL;
            else    /* it's deleted already, so its name is free, or another file's */
                again = Status == STATUS_DELETE_PENDING && fcb->deleted;
            goto out;       /* (the stream has its own reference to the file) */
        }
        /* a link to a folder is one itself, for who opens the link */
        if ((a.mode & E4_S_IFMT) == E4_S_IFLNK)
            is_folder = e4_is_folder_link(&a) || (parent && e4_link_is_folder(vcb, parent, cur));
        if ((r.options & FILE_NON_DIRECTORY_FILE) && is_folder) {
            Status = STATUS_FILE_IS_A_DIRECTORY;
            goto out;
        }
        if (r.disposition == FILE_CREATE) {
            Status = refuse_to_create(vcb, e4_ino(cur));
            goto out;
        }
        if ((trailing || (r.options & FILE_DIRECTORY_FILE)) && !is_folder) {
            Status = trailing ? STATUS_OBJECT_NAME_INVALID : STATUS_NOT_A_DIRECTORY;
            goto out;
        }
        if (r.disposition == FILE_OVERWRITE || r.disposition == FILE_OVERWRITE_IF || r.disposition == FILE_SUPERSEDE) {
            if (is_dir) {
                Status = STATUS_OBJECT_NAME_COLLISION;
                goto out;
            }
            /* (superseding a file takes the right to delete it, not to write to it) */
            if ((a.mode & E4_S_IFMT) != E4_S_IFREG || (a.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) ||
                (e4_is_readonly(&a) && r.disposition != FILE_SUPERSEDE)) {
                Status = STATUS_ACCESS_DENIED;
                goto out;
            }
            if (!e4_may_overwrite(&a, sl->Parameters.Create.FileAttributes)) {
                Status = STATUS_ACCESS_DENIED;
                goto out;
            }
            result = r.disposition == FILE_SUPERSEDE ? FILE_SUPERSEDED : FILE_OVERWRITTEN;
        }
        if ((r.options & FILE_DELETE_ON_CLOSE) && !(r.want & (DELETE | MAXIMUM_ALLOWED))) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }
        Status = grant_access(&r, cur, parent, result == FILE_OPENED ? 0 : rights_to_empty(r.disposition, false), &granted);
        if (!NT_SUCCESS(Status))
            goto out;

        Status = e4_fcb_get(vcb, e4_ino(cur), &fcb);
        if (!NT_SUCCESS(Status))
            goto out;
        fcb->leads_to_folder = is_folder && !is_dir;
        if (r.options & FILE_DELETE_ON_CLOSE) {
            Status = check_delete_on_close(fcb);
            if (!NT_SUCCESS(Status))
                goto out;
        }
        ccb = e4_ccb_new();
        if (!ccb) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        e4_ccb_set_name(ccb, path.buf, path.len, path.max);
        ccb->case_sensitive = !r.ci;
        ccb->parent = parent;
        ccb->name8_len = (UCHAR)name8_len;
        if (name8_len)
            RtlCopyMemory(ccb->name8, name8, name8_len);
        ccb->delete_on_close = (r.options & FILE_DELETE_ON_CLOSE) != 0;
        path.buf = NULL;
        /* where a folder is, is known at once, and what's opened by its handle needs it: a file's name is looked for
         * when somebody asks for it */
        ccb->by_id = (r.options & FILE_OPEN_BY_FILE_ID) != 0;
        if (ccb->by_id)
            ccb->delete_on_close = false;
        if (ccb->by_id && is_dir)
            e4_find_own_name(fcb, ccb, Irp, true);
        Status = attach(&r, fcb, ccb, granted, result != FILE_OPENED);
        if (!NT_SUCCESS(Status)) {
            /* it's deleted already, so its name is free, or another file's */
            again = Status == STATUS_DELETE_PENDING && fcb->deleted && !(r.options & FILE_OPEN_BY_FILE_ID);
            goto out;
        }
        if (result != FILE_OPENED) {
            /* overwrite: the data goes, optional initial allocation is reserved, EAs replace old ones */
            ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
            Status = e4_truncate_file(fcb, fo, 0);
            for (int i = 0; Status == STATUS_USER_MAPPED_FILE && i < MAPPED_TRIES; i++) {
                ExReleaseResourceLite(&fcb->main);
                e4_os_sleep_ms(10);
                ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
                Status = e4_truncate_file(fcb, fo, 0);
            }
            if (Status == STATUS_USER_MAPPED_FILE)
                Status = STATUS_SHARING_VIOLATION;
            if (NT_SUCCESS(Status))
                Status = e4_stream_remove_all(fcb);
            if (NT_SUCCESS(Status)) {
                fcb->prealloc_end = 0;
                fcb->sparse = false;
                Status = attributes_of_emptied(fcb, ccb->dot_name, r.disposition == FILE_SUPERSEDE,
                                               sl->Parameters.Create.FileAttributes);
            }
            if (NT_SUCCESS(Status) && Irp->Overlay.AllocationSize.QuadPart > 0) {
                uint64_t alloc = (uint64_t)Irp->Overlay.AllocationSize.QuadPart;
                uint64_t bs = vcb->block_size;
                e4_ilock_excl(fcb->inode);
                err = e4_fallocate(fcb->inode, 0, alloc, E4_FALLOC_KEEP_SIZE);
                e4_iunlock(fcb->inode);
                if (err && err != E4_ERR_UNSUPP) {
                    Status = create_status(err);
                    e4_undo_prealloc(fcb, 0, alloc);
                } else {
                    if (!err)
                        fcb->prealloc_end = (alloc + bs - 1) & ~(bs - 1);
                    e4_fcb_refresh(fcb);
                }
            }
            ExReleaseResourceLite(&fcb->main);
            if (NT_SUCCESS(Status) && ea_len)
                Status = e4_apply_eas(fcb, eas, ea_len);
            if (!NT_SUCCESS(Status)) {
                detach(&r, fcb);
                goto out;
            }
            e4_note_write(fcb, fo);
            fo->Flags |= FO_FILE_SIZE_CHANGED;
            e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_ACTION_MODIFIED);
        }
        Status = reserve_oplock(&r, fcb);
        if (!NT_SUCCESS(Status)) {
            detach(&r, fcb);
            goto out;
        }
        fcb = NULL;
        ccb = NULL;
        Irp->IoStatus.Information = result;
    }
    goto out;

create_new:
    /* cur is the parent, u8/len the new name, comp its UTF-16 spelling */
    {
        struct e4_create_args ca;
        struct e4_inode* in = NULL;
        bool mkdir = (r.options & FILE_DIRECTORY_FILE) != 0, attached = false;

        if (r.stream.Length && (mkdir || ea_len)) {
            Status = mkdir ? STATUS_NOT_A_DIRECTORY : STATUS_INVALID_PARAMETER;
            goto out;
        }

        if (trailing && !mkdir) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }
        if (mkdir && (sl->Parameters.Create.FileAttributes & FILE_ATTRIBUTE_TEMPORARY)) {
            Status = STATUS_INVALID_PARAMETER;
            goto out;
        }
        e4_getattr(cur, &a);
        if (a.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }
        /* Windows' services (the indexer, restore points) leave this on every volume they
         * may write: not on Linux' file systems, unless asked for */
        if (!g_e4.allow_svi && e4_ino(cur) == E4_ROOT_INO) {
            UNICODE_STRING svi = RTL_CONSTANT_STRING(L"System Volume Information");
            if (RtlEqualUnicodeString(&comp, &svi, TRUE)) {
                Status = STATUS_ACCESS_DENIED;
                goto out;
            }
        }
        if ((r.options & FILE_DELETE_ON_CLOSE) && !mkdir &&
            (sl->Parameters.Create.FileAttributes & FILE_ATTRIBUTE_READONLY)) {
            Status = STATUS_CANNOT_DELETE;
            goto out;
        }
        if ((r.options & FILE_DELETE_ON_CLOSE) && !(r.want & (DELETE | MAXIMUM_ALLOWED))) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }
        RtlZeroMemory(&ca, sizeof(ca));
        new_owner(&a, mkdir, sl->Parameters.Create.FileAttributes, &ca);
        if (!e4_may_add(&r.caller, cur, mkdir)) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }
        Status = grant_access(&r, NULL, 0, 0, &granted);
        if (!NT_SUCCESS(Status))
            goto out;
        Status = e4_sd_for_new(&r.caller, cur, mkdir, &sd);
        if (!NT_SUCCESS(Status))
            goto out;

        Status = path_append(&path, comp.Buffer, comp.Length);
        if (!NT_SUCCESS(Status))
            goto out;
        ccb = e4_ccb_new();
        if (!ccb) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        parent = e4_ino(cur);
        e4_ccb_set_name(ccb, path.buf, path.len, path.max);
        ccb->case_sensitive = !r.ci;
        ccb->parent = parent;
        ccb->name8_len = (UCHAR)len;
        RtlCopyMemory(ccb->name8, u8, len);
        ccb->delete_on_close = (r.options & FILE_DELETE_ON_CLOSE) != 0;
        path.buf = NULL;

        ExAcquireResourceSharedLite(&vcb->ns, TRUE);
        e4_ilock_excl(cur);
        /* in another spelling, too (e4_create looks for this one itself) */
        if (r.ci && e4_dir_names_added(cur) != names) {
            unsigned type;
            err = e4_ci_lookup(vcb, cur, &comp, &ino, &type, found);
            err = err ? (err == E4_ERR_NOENT ? 0 : err) : E4_ERR_EXIST;
        } else
            err = 0;
        if (!err)
            err = e4_create(cur, u8, (unsigned)len, &ca, &in);
        if (err) {
            e4_iunlock(cur);
            ExReleaseResourceLite(&vcb->ns);
            Status = create_status(err);
            /* someone else was quicker: then that's the file to open */
            again = err == E4_ERR_EXIST && r.disposition != FILE_CREATE;
            goto out;
        }
        e4_ci_cache_add(vcb, parent, comp.Buffer, comp.Length / sizeof(WCHAR));
        /* its creator has it open before anyone else can find it: what others may do with it then is for the
         * creator to say */
        ino = e4_ino(in);
        if (sd) {
            e4_ilock_excl(in);
            err = e4_sd_store(in, sd);
            e4_iunlock(in);
        }
        Status = err ? create_status(err) : e4_fcb_get(vcb, ino, &fcb);
        e4_iput(in);
        if (NT_SUCCESS(Status) && !r.stream.Length) {
            Status = attach(&r, fcb, ccb, granted, false);
            attached = NT_SUCCESS(Status);
        }
        if (attached)
            reserve_oplock(&r, fcb);
        e4_iunlock(cur);
        ExReleaseResourceLite(&vcb->ns);
        if (!NT_SUCCESS(Status))
            goto undo_create;
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        Status = e4_keep_attributes(fcb, ccb->dot_name,
                                    e4_new_attributes(&a, mkdir, ccb->dot_name, sl->Parameters.Create.FileAttributes));
        ExReleaseResourceLite(&fcb->main);
        if (NT_SUCCESS(Status) && r.stream.Length)
            Status = open_stream(&r, fcb, ccb, true, &Irp->IoStatus.Information);
        if (!NT_SUCCESS(Status)) {
            if (attached)
                detach(&r, fcb);
            goto undo_create;
        }
        if (r.stream.Length) {
            path_of_file = e4_file_path(ccb);
            e4_notify(vcb, &path_of_file, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_ADDED);
            ccb = NULL;
            goto out;
        }
        if (!mkdir && Irp->Overlay.AllocationSize.QuadPart > 0) {
            uint64_t alloc = (uint64_t)Irp->Overlay.AllocationSize.QuadPart;
            uint64_t bs = vcb->block_size;
            e4_ilock_excl(fcb->inode);
            err = e4_fallocate(fcb->inode, 0, alloc, E4_FALLOC_KEEP_SIZE);
            e4_iunlock(fcb->inode);
            if (err && err != E4_ERR_UNSUPP) {
                Status = create_status(err);
                detach(&r, fcb);
                goto undo_create;
            }
            if (!err)
                fcb->prealloc_end = (alloc + bs - 1) & ~(bs - 1);
            e4_fcb_refresh(fcb);
        }
        if (ea_len) {
            Status = e4_apply_eas(fcb, eas, ea_len);
            if (!NT_SUCCESS(Status)) {
                detach(&r, fcb);
                goto undo_create;
            }
        }
        e4_notify(vcb, &ccb->name, mkdir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME,
                  FILE_ACTION_ADDED);
        fcb = NULL;
        ccb = NULL;
        Irp->IoStatus.Information = FILE_CREATED;
        goto out;

    undo_create:
        /* the new file goes again */
        if (fcb) {
            e4_unlink_name(vcb, fcb, parent, u8, (unsigned)len);
        } else {
            struct e4_inode* gone;
            if (!e4_iget(vcb->fs, ino, &gone)) {
                ExAcquireResourceSharedLite(&vcb->ns, TRUE);
                e4_ilock_excl(cur);
                e4_ilock_excl(gone);
                if (!e4_unlink(cur, u8, (unsigned)len, gone))
                    e4_ci_cache_del_utf8(vcb, e4_ino(cur), u8, (unsigned)len);
                e4_iunlock(gone);
                e4_iunlock(cur);
                ExReleaseResourceLite(&vcb->ns);
                e4_iput(gone);
            }
        }
        goto out;
    }

open_target:
    /* cur is the target's parent directory; the I/O manager wants the last component in
     * the file object's name */
    e4_getattr(cur, &a);
    Status = grant_access(&r, cur, parent, 0, &granted);
    if (!NT_SUCCESS(Status))
        goto out;
    Status = e4_fcb_get(vcb, e4_ino(cur), &fcb);
    if (!NT_SUCCESS(Status))
        goto out;
    ccb = e4_ccb_new();
    if (!ccb) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    e4_ccb_set_name(ccb, path.buf, path.len, path.max);
    ccb->case_sensitive = !r.ci;
    ccb->parent = parent;
    ccb->name8_len = (UCHAR)name8_len;
    if (name8_len)
        RtlCopyMemory(ccb->name8, name8, name8_len);
    path.buf = NULL;
    Status = attach(&r, fcb, ccb, granted, false);
    if (!NT_SUCCESS(Status))
        goto out;
    RtlMoveMemory(fo->FileName.Buffer, comp.Buffer, comp.Length);
    fo->FileName.Length = comp.Length;
    fcb = NULL;
    ccb = NULL;
    Irp->IoStatus.Information = exists ? FILE_EXISTS : FILE_DOES_NOT_EXIST;

out:
    if (ccb)
        e4_ccb_free(ccb);
    if (fcb)
        e4_fcb_put(fcb);
    if (cur)
        e4_iput(cur);
    e4_free(path.buf);
    e4_free(scratch);
    if (sd)
        ExFreePool(sd);
    e4_free(own_buf);
    own_buf = NULL;
    if (again && tries++ < 100)
        goto from_the_start;
    /* a new or emptied file's write-through handle: that is on the disk already when the call returns */
    if (Status == STATUS_SUCCESS && (r.options & FILE_WRITE_THROUGH) && !target_dir &&
        Irp->IoStatus.Information != FILE_OPENED && e4_commit_pending(vcb->fs)) {
        err = e4_commit(vcb->fs);
        if (err)
            WARN("committing a new file failed: %s\n", e4_strerror(err));
    }
    if (Status == STATUS_SUCCESS && r.underway)
        Status = STATUS_OPLOCK_BREAK_IN_PROGRESS;
    /* (STATUS_REPARSE is a success as well) */
    return e4_complete(Irp, Status, NT_SUCCESS(Status)                                  ? Irp->IoStatus.Information
                                    : Status == STATUS_SHARING_VIOLATION && r.underway ? FILE_OPBATCH_BREAK_UNDERWAY
                                                                                       : 0);
}

/* ------------------------------------------------------------------------
 * FastIoQueryOpen: a file's attributes by name without opening it (GetFileAttributesEx,
 * NtQueryFullAttributesFile), which spares the file object, its create, cleanup and close,
 * and their trips through the filter stack. Only for what needs nothing else: an absolute
 * name without streams, links or other reparse points on the way, of a file or directory
 * nobody has open (an FCB can hold sizes and times the inode doesn't have yet). FALSE
 * sends the create instead, which also gives every error its proper status.
 * ------------------------------------------------------------------------ */

BOOLEAN __stdcall e4_fast_query_open(PIRP Irp, PFILE_NETWORK_OPEN_INFORMATION ni, PDEVICE_OBJECT dev) {
    e4_vcb* vcb = dev->DeviceExtension;
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    UNICODE_STRING name, comp = { 0 };
    struct e4_inode* cur = NULL;
    struct e4_attr a;
    WCHAR* found;
    char* u8;
    ULONG options;
    USHORT pos, n, i;
    uint32_t ino;
    uint64_t open_size;
    LONG handles = 0;
    unsigned type;
    int err, len;
    e4_caller caller;
    BOOLEAN done = FALSE;
    LONG64 t0 = e4_perf_now();

    if (!vcb || vcb->type != E4_NODE_VCB || (vcb->flags & (VCB_DISMOUNTED | VCB_LOCKED)) || !vcb->fs)
        return FALSE;
    if (sl->MajorFunction != IRP_MJ_CREATE || !fo || fo->RelatedFileObject || (sl->Flags & SL_OPEN_TARGET_DIRECTORY))
        return FALSE;
    options = sl->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    if ((options & FILE_OPEN_BY_FILE_ID) || !sl->Parameters.Create.SecurityContext)
        return FALSE;
    e4_caller_of_create(&caller, Irp);
    name = fo->FileName;
    n = name.Length / sizeof(WCHAR);
    if (n < 2 || name.Buffer[0] != L'\\' || name.Buffer[n - 1] == L'\\')
        return FALSE;
    for (i = 0; i < n; i++)
        if (name.Buffer[i] == L':')
            return FALSE;

    found = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR) + 256);
    if (!found)
        return FALSE;
    u8 = (char*)found + MAX_NAME_UNITS * sizeof(WCHAR);

    FsRtlEnterFileSystem();
    if (e4_iget(vcb->fs, E4_ROOT_INO, &cur))
        goto out;
    for (pos = 1; pos < n;) {
        USHORT end = pos;
        struct e4_inode* next;

        while (end < n && name.Buffer[end] != L'\\')
            end++;
        comp.Buffer = name.Buffer + pos;
        comp.Length = comp.MaximumLength = (USHORT)((end - pos) * sizeof(WCHAR));
        if (!comp.Length || comp.Length > MAX_NAME_UNITS * sizeof(WCHAR) ||
            (comp.Length == sizeof(WCHAR) && comp.Buffer[0] == L'.') ||
            (comp.Length == 2 * sizeof(WCHAR) && comp.Buffer[0] == L'.' && comp.Buffer[1] == L'.'))
            goto out;
        e4_getattr(cur, &a);
        if ((a.mode & E4_S_IFMT) != E4_S_IFDIR || a.encrypted ||
            (!caller.traverses && !e4_allows(&caller, cur, FILE_TRAVERSE)))
            goto out;
        len = e4_name_from_utf16((const uint16_t*)comp.Buffer, comp.Length / sizeof(WCHAR), u8, 256);
        if (len < 0 || !e4_name_allowed((const uint16_t*)comp.Buffer, comp.Length / sizeof(WCHAR)))
            goto out;
        e4_ilock_shared(cur);
        err = e4_lookup(cur, u8, (unsigned)len, &ino, &type);
        if (err == E4_ERR_NOENT && !(sl->Flags & SL_CASE_SENSITIVE))
            err = e4_ci_lookup(vcb, cur, &comp, &ino, &type, found);
        e4_iunlock(cur);
        if (err || e4_iget(vcb->fs, ino, &next))
            goto out;
        e4_iput(cur);
        cur = next;
        e4_getattr(cur, &a);
        if (e4_reparse_tag(&a))
            goto out;
        pos = end + 1;
    }

    type = a.mode & E4_S_IFMT;
    if ((type != E4_S_IFREG && type != E4_S_IFDIR) || e4_ino(cur) == E4_ROOT_INO)
        goto out;
    if (((options & FILE_DIRECTORY_FILE) && type != E4_S_IFDIR) || ((options & FILE_NON_DIRECTORY_FILE) && type == E4_S_IFDIR))
        goto out;
    if (a.acl && !e4_allows(&caller, cur, FILE_READ_ATTRIBUTES))
        goto out;
    if (type == E4_S_IFREG && e4_fcb_open_size(vcb, e4_ino(cur), &open_size, &handles)) {
        /* open: its FCB has the say; closed, but still cached: as a listing shows it */
        if (handles)
            goto out;
        a.size = open_size;
    }

    RtlZeroMemory(ni, sizeof(*ni));
    ni->CreationTime.QuadPart = e4_nt_time(a.has_crtime ? &a.crtime : &a.mtime);
    ni->LastAccessTime.QuadPart = e4_nt_time(&a.atime);
    ni->LastWriteTime.QuadPart = e4_nt_time(&a.mtime);
    ni->ChangeTime.QuadPart = e4_nt_time(&a.ctime);
    if (type == E4_S_IFREG) {
        /* as an open file reports them */
        ni->EndOfFile.QuadPart = (LONGLONG)a.size;
        ni->AllocationSize.QuadPart = (LONGLONG)e4_shown_space(vcb, &a, a.size);
    }
    ni->FileAttributes = e4_file_attributes(&a, e4_is_dot_name(comp.Buffer, comp.Length / sizeof(WCHAR)));
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = sizeof(*ni);
    done = TRUE;

out:
    if (cur)
        e4_iput(cur);
    FsRtlExitFileSystem();
    e4_free(found);
    if (done)
        e4_perf_add(&g_e4.fast_count[2], &g_e4.fast_ticks[2], t0);
    return done;
}
