/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CREATE, i.e. opening files, directories and the volume. We go through a path one
 * component at a time. If the open is case-insensitive, which is the default for Win32, and
 * there's no exact match, we use the case-insensitive match if there's only one. If we encounter
 * a symlink on the way, we return STATUS_REPARSE with its target. */

#include "winext4.h"
#include "ondisk.h"

#define WRITE_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | \
                      WRITE_OWNER | FILE_DELETE_CHILD)
#define READ_ACCESS (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_LIST_DIRECTORY | FILE_TRAVERSE)

#define MAX_NAME_UNITS 256

/* ------------------------------------------------------------------------
 * The open
 * ------------------------------------------------------------------------ */

struct pathbuf {
    WCHAR* buf;
    USHORT len;     /* in bytes */
    USHORT max;     /* in bytes */
};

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
    UNICODE_STRING stream;  /* the named stream to open, if the path has one */
    bool underway;          /* an oplock break has started but we don't wait for it (FILE_COMPLETE_IF_OPLOCKED) */
    e4_caller caller;

    /* The request. */
    PIO_STACK_LOCATION sl;
    bool target_dir;        /* open the directory that a new name goes into, e.g. for a rename */
    void* eas;
    ULONG ea_len;

    /* Where we've got to on the way to the file. release_request frees all of this. */
    UNICODE_STRING name;    /* name from the request, without the stream or a trailing backslash */
    bool trailing;          /* there was a trailing backslash, so it has to be a directory */
    WCHAR* own_stream;      /* stream of the handle that this open is relative to */
    struct pathbuf path;    /* path from the root, using the names as stored */
    struct e4_inode* cur;   /* the file, or the directory that a new one goes into */
    uint32_t parent;        /* parent directory of cur, or 0 if unknown */
    void* scratch;          /* buffer containing the next three */
    WCHAR* found;           /* name as stored */
    char* u8;               /* last component of the path in UTF-8 */
    char* name8;            /* name of cur, as stored */
    int u8_len, name8_len;
    UNICODE_STRING comp;    /* last component of the path */
    uint32_t names;         /* e4_dir_names_added of cur from when the name wasn't found */
    bool exists;            /* whether it was found (target_dir) */
    e4_fcb* fcb;
    e4_ccb* ccb;
    PSECURITY_DESCRIPTOR sd;    /* security descriptor for a new file */
    bool again;             /* somebody else has created or deleted the name in the meantime, so start again */
};

/* What the path has led to. */
enum place { THE_FILE, NOTHING_YET, TARGET_FOLDER };

/* Works out which access rights r gets for a file in directory folder. If inode is NULL it's a
 * new file, for which all are granted. also contains any rights needed by the open itself, such
 * as for overwriting. */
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
        /* Somebody who can't write to a file isn't allowed to prevent others from reading it. */
        if (a.acl && !(r->share & FILE_SHARE_READ) && !e4_allows(&r->caller, inode, FILE_GENERIC_WRITE)) {
            if (r->options & FILE_DISALLOW_EXCLUSIVE)
                return STATUS_ACCESS_DENIED;
            r->share |= FILE_SHARE_READ;
        }
    }
    *granted = all ? got & ~never : want;
    return STATUS_SUCCESS;
}

/* Returns the access rights needed to overwrite a file ([MS-FSA] 2.1.5.1.2). */
static ACCESS_MASK rights_to_empty(ULONG disposition, bool stream) {
    return (stream ? 0 : FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES) | (disposition == FILE_SUPERSEDE ? DELETE : FILE_WRITE_DATA);
}

#define DATA_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE | DELETE)

/* Lock the file before its streams. */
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

/* Sharing is separate for each stream, but deleting the file affects all of them (MS-FSA
 * 2.1.5.1.2.1). */
static NTSTATUS check_delete_sharing(const struct open_req* r, e4_fcb* fcb, ACCESS_MASK granted) {
    if (fcb->base ? !(r->share & FILE_SHARE_DELETE) && (granted & DATA_ACCESS) && fcb->base->share.Deleters
                  : (granted & DELETE) && !fcb->is_volume && e4_fcb_streams_refuse_delete(fcb))
        return STATUS_SHARING_VIOLATION;
    return STATUS_SUCCESS;
}

/* Whether the thing being opened has been deleted or is about to be. This is either this name of
 * the file, or the stream. */
static bool is_deleted(e4_fcb* fcb, const e4_ccb* ccb) {
    e4_fcb* file = e4_file_of(fcb);

    return fcb->deleted || file->deleted || (fcb->base && fcb->delete_pending) ||
           e4_name_is_going(file, ccb->parent, ccb->name8, ccb->name8_len);
}

static NTSTATUS attach_file(struct open_req* r, e4_fcb* fcb, e4_ccb* ccb, ACCESS_MASK granted, bool overwrite) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(r->Irp);
    PACCESS_STATE as = sl->Parameters.Create.SecurityContext->AccessState;
    bool wait = !(r->options & FILE_COMPLETE_IF_OPLOCKED);
    NTSTATUS Status;
    ULONG tries = 0;

    /* Break batch and filter oplocks before the share check. IoCheckShareAccess stores the
     * sharing mode in the file object, and once that's there FsRtl doesn't break a filter oplock
     * even if the file is being opened for writing. If the open wants its own oplock and there's
     * already one, it fails without breaking that. */
    if (!fcb->is_dir && !fcb->is_volume &&
        (FsRtlCurrentBatchOplock(&fcb->oplock) || (r->options & FILE_OPEN_REQUIRING_OPLOCK))) {
        Status = e4_oplock_open(fcb, r->Irp);
        if (Status == STATUS_OPLOCK_BREAK_IN_PROGRESS)
            r->underway = true;
        else if (Status != STATUS_SUCCESS)
            return Status;
    }
again:
    lock_open(fcb);
    Status = check_delete_sharing(r, fcb, granted);
    if (r->vcb->flags & VCB_DISMOUNTED)
        Status = STATUS_VOLUME_DISMOUNTED;  /* this happened while we were waiting */
    else if (!fcb->is_volume && is_deleted(fcb, ccb))
        Status = STATUS_DELETE_PENDING;
    else if (!NT_SUCCESS(Status)) {
    } else if (!fcb->is_dir && !fcb->is_volume && ((granted & (FILE_WRITE_DATA | FILE_APPEND_DATA)) || overwrite) &&
             fcb->sop.ImageSectionObject && !MmFlushImageSection(&fcb->sop, MmFlushForWrite))
        Status = STATUS_SHARING_VIOLATION;
    else if ((r->options & FILE_DELETE_ON_CLOSE) && !fcb->is_dir && !fcb->is_volume && fcb->sop.ImageSectionObject &&
             !MmFlushImageSection(&fcb->sop, MmFlushForWrite))
        Status = STATUS_CANNOT_DELETE;  /* it's a program that's running */
    else if (!(r->share & FILE_SHARE_WRITE) && !fcb->is_dir && !fcb->is_volume &&
             (granted & DATA_ACCESS) &&
             MmDoesFileHaveUserWritableReferences(&fcb->sop))
        /* A program has closed its handles, but still has the file mapped and can write to it. */
        Status = STATUS_SHARING_VIOLATION;
    else if (fcb->handles > 0) {
        if (overwrite)
            Status = IoCheckShareAccess(granted | FILE_WRITE_DATA, r->share, r->fo, &fcb->share, FALSE);
        if (NT_SUCCESS(Status))
            Status = IoCheckShareAccess(granted, r->share, r->fo, &fcb->share, TRUE);
        if (!NT_SUCCESS(Status)) {
            /* The file might only be in use by somebody caching their handle in case it's needed
             * again. */
            unlock_open(fcb);
            if (tries++ < 3 && e4_oplock_break_handle(fcb, r->Irp, wait, &r->underway))
                goto again;
            return Status;
        }
        /* Tell the holder of an oplock about the open. If they have to acknowledge this, we wait
         * without holding the lock and without counting as an open file. The file might have
         * been deleted by the time we're done. */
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
    /* after this, anybody deleting the name will find this handle */
    if (NT_SUCCESS(Status) && !e4_ccb_attach(ccb, fcb)) {
        IoRemoveShareAccess(r->fo, &fcb->share);
        Status = STATUS_ACCESS_DENIED;
    }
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
    InterlockedIncrement(&r->vcb->open_files);
    return STATUS_SUCCESS;
}

static NTSTATUS attach(struct open_req* r, e4_fcb* fcb, e4_ccb* ccb, ACCESS_MASK granted, bool overwrite) {
    PIO_SECURITY_CONTEXT sc = IoGetCurrentIrpStackLocation(r->Irp)->Parameters.Create.SecurityContext;
    ACCESS_MASK desired = sc->DesiredAccess;
    NTSTATUS Status;

    /* FsRtl looks at the access requested, but overwriting always writes to the file. */
    if (overwrite)
        sc->DesiredAccess |= FILE_WRITE_DATA;
    ccb->granted = granted;
    Status = attach_file(r, fcb, ccb, granted, overwrite);
    sc->DesiredAccess = desired;
    return Status;
}

/* Handles FILE_OPEN_REQUIRING_OPLOCK and FILE_RESERVE_OPFILTER. These prevent anybody else from
 * accessing the file between this open and the request for the oplock. */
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

/* Undoes attach, if overwriting has failed after the share check. */
static void detach(struct open_req* r, e4_fcb* fcb) {
    e4_ccb* ccb = r->fo->FsContext2;

    lock_open(fcb);
    IoRemoveShareAccess(r->fo, &fcb->share);
    fcb->handles--;
    if (fcb->base)
        fcb->base->stream_handles--;
    /* Somebody might have deleted its name, leaving the actual deletion to the last handle. */
    ccb->closed = true;
    ccb->delete_on_close = false;
    if (!fcb->is_volume)
        e4_let_go(r->vcb, e4_file_of(fcb), NULL, ccb);
    unlock_open(fcb);
    r->fo->FsContext = r->fo->FsContext2 = NULL;
    InterlockedDecrement(&r->vcb->open_files);
    InterlockedDecrement(&r->vcb->open_handles);
}

/* Whether this user can lock and dismount the volume. This is allowed for anybody with the
 * privilege to manage volumes, or whom the device's permissions allow to read or write the
 * volume. It doesn't matter if the handle asks for less than that. "fsutil volume dismount" only
 * asks for FILE_TRAVERSE, and an administrator's privileges are disabled until a program enables
 * them. */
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
    /* This is what the volume's device allows for this user, which Windows checked before
     * calling us. Every user can get a handle, but only a few can get one to read the raw disk.
     * It can be opened for writing, to lock and dismount it, but writes only succeed while it's
     * locked. */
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

/* The path buffer contains the canonical name of the file being opened, starting at the root. */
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

/* Returns the error for FILE_CREATE if the file already exists. Programs try again if it's being
 * deleted. */
static NTSTATUS refuse_to_create(const struct open_req* r) {
    e4_fcb* fcb = e4_fcb_find(r->vcb, e4_ino(r->cur));
    bool going = fcb && e4_name_is_going(fcb, r->parent, r->name8, (unsigned)r->name8_len);

    if (fcb)
        e4_fcb_put(fcb);
    return going ? STATUS_DELETE_PENDING : STATUS_OBJECT_NAME_COLLISION;
}

static NTSTATUS create_status(int err) {
    return err == E4_ERR_INVAL ? STATUS_OBJECT_NAME_INVALID : e4_status(err);
}

/* Works out the mode of a new file or directory from the configured mode, the read-only
 * attribute and, as in Linux, the parent's setgid bit. */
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

/* If a file is overwritten, the new attributes are added to its existing ones. If it's
 * superseded, they replace them. */
static NTSTATUS attributes_of_emptied(e4_fcb* fcb, bool dot, bool superseded, ULONG asked) {
    ULONG want = e4_new_attributes(&fcb->attr, false, false, asked) |
                 (dot ? e4_file_attributes(&fcb->attr, dot) & FILE_ATTRIBUTE_HIDDEN : 0);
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

/* Finds or creates the stream wanted by r, depending on the disposition. The file's main has to
 * be held exclusively. */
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
    if (!new_file && !e4_may_add(&r->caller, file->inode, false))   /* the same access right as FILE_WRITE_DATA */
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

/* Opens a stream of file. ccb contains the file's name. new_file means that the file has just
 * been created for this stream. In this case its attributes don't matter yet, and its main is
 * held. */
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
    if (!new_file && !file->is_dir && is_overwrite_disposition(r->disposition) && r->disposition != FILE_SUPERSEDE &&
        e4_is_readonly(&file->attr))
        return STATUS_ACCESS_DENIED;

    for (int tries = 0; tries < 100; tries++) {
        ExAcquireResourceExclusiveLite(&file->main, TRUE);
        Status = is_deleted(file, ccb) ? STATUS_DELETE_PENDING
                                       : find_or_make_stream(r, file, new_file, ccb->dot_name, &stream, &result);
        if (NT_SUCCESS(Status))
            Status = e4_fcb_stream(file, &stream, &fcb);
        ExReleaseResourceLite(&file->main);
        if (!NT_SUCCESS(Status))
            return Status;
        Status = e4_stream_append(ccb, &stream);
        if (NT_SUCCESS(Status))
            Status = attach(r, fcb, ccb, granted, is_overwrite_disposition(r->disposition) && result != FILE_CREATED);
        /* its last user has deleted it in the meantime, so the name is available */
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
    *info = result;
    return Status;
}

/* Splits off the stream from a handle's own name in path. */
void e4_cut_stream(const UNICODE_STRING* path, USHORT* file_len, UNICODE_STRING* stream) {
    USHORT n = path->Length / sizeof(WCHAR), i = 0;

    while (i < n && path->Buffer[i] != L':')
        i++;
    *file_len = (USHORT)(i * sizeof(WCHAR));
    stream->Buffer = path->Buffer + min(i + 1, n);
    stream->Length = stream->MaximumLength = i < n ? (USHORT)((n - i - 1) * sizeof(WCHAR)) : 0;
}

/* Does the checks that are possible without looking for the file. For errors in the EAs, info is
 * set to the offset. */
static NTSTATUS check_request(const struct open_req* r, ULONG_PTR* info) {
    bool folder = (r->options & FILE_DIRECTORY_FILE) != 0;
    ULONG bad = 0;
    NTSTATUS Status;

    if (r->readonly && (is_overwrite_disposition(r->disposition) || (r->options & FILE_DELETE_ON_CLOSE) || r->target_dir ||
                        r->ea_len))
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (r->disposition > FILE_MAXIMUM_DISPOSITION || (folder && (r->options & FILE_NON_DIRECTORY_FILE)))
        return STATUS_INVALID_PARAMETER;
    if (folder && r->disposition != FILE_CREATE && r->disposition != FILE_OPEN && r->disposition != FILE_OPEN_IF)
        return STATUS_INVALID_PARAMETER;
    if (!r->ea_len)
        return STATUS_SUCCESS;
    if (!r->eas)
        return STATUS_INVALID_PARAMETER;
    Status = IoCheckEaBufferValidity(r->eas, r->ea_len, &bad);
    if (!NT_SUCCESS(Status))
        *info = bad;
    return Status;
}

/* Opens by file ID, which is the inode number. */
static NTSTATUS start_by_id(struct open_req* r) {
    const UNICODE_STRING* name = &r->fo->FileName;
    ULONGLONG id;
    int err;

    if (r->target_dir || (name->Length != 8 && name->Length != 16))
        return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(&id, name->Buffer, 8);
    if (id == 0 || id > 0xFFFFFFFFULL || (name->Length == 16 && *(ULONGLONG*)(name->Buffer + 4)))
        return STATUS_INVALID_PARAMETER;
    if (id != E4_ROOT_INO && id < 11)
        return STATUS_ACCESS_DENIED;    /* reserved inodes, such as the journal */
    err = e4_iget_id(r->vcb->fs, (uint32_t)id, &r->cur);
    if (err)
        return err == E4_ERR_NOENT ? STATUS_INVALID_PARAMETER
             : err == E4_ERR_PERM  ? STATUS_ACCESS_DENIED
                                   : e4_status(err);
    r->path.max = sizeof(WCHAR);
    r->path.buf = e4_alloc(PagedPool, r->path.max);
    if (!r->path.buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    r->path.buf[0] = L'\\';
    r->path.len = sizeof(WCHAR);
    return STATUS_SUCCESS;
}

/* Splits the name in the request into its parts, and checks these as far as possible. */
static NTSTATUS split_name(struct open_req* r) {
    PFILE_OBJECT related = r->fo->RelatedFileObject;
    UNICODE_STRING* name = &r->name;
    enum e4_stream_kind kind;
    NTSTATUS Status = e4_stream_split(name, &r->stream, &kind);

    if (Status == STATUS_OBJECT_TYPE_MISMATCH || (NT_SUCCESS(Status) && r->target_dir && kind != E4_NO_STREAM))
        Status = STATUS_OBJECT_NAME_INVALID;
    if (!NT_SUCCESS(Status))
        return Status;
    /* A directory can't be opened as "::$DATA", or a file as "::$INDEX_ALLOCATION". */
    if (kind == E4_FILE_DATA && !(r->options & FILE_DIRECTORY_FILE))
        r->options |= FILE_NON_DIRECTORY_FILE;
    if (kind == E4_FOLDER_ITSELF && !(r->options & FILE_NON_DIRECTORY_FILE))
        r->options |= FILE_DIRECTORY_FILE;

    if (related) {
        const e4_fcb* fcb = related->FsContext;

        if (name->Length && name->Buffer[0] == L'\\')
            return STATUS_INVALID_PARAMETER;
        /* This is relative to a stream's handle. The empty name refers to the stream itself, and
         * there's nothing inside it. */
        if (fcb->base && (name->Length || kind != E4_NO_STREAM))
            return STATUS_INVALID_PARAMETER;
        fcb = e4_file_of(related->FsContext);
        if (!fcb->inode)
            return STATUS_INVALID_PARAMETER;
        if (!fcb->is_dir && name->Length)
            return STATUS_OBJECT_PATH_NOT_FOUND;
    } else if (!name->Length || name->Buffer[0] != L'\\')
        return STATUS_OBJECT_NAME_INVALID;

    if (name->Length > sizeof(WCHAR) && name->Buffer[name->Length / sizeof(WCHAR) - 1] == L'\\') {
        name->Length -= sizeof(WCHAR);
        r->trailing = true;
        if (name->Buffer[name->Length / sizeof(WCHAR) - 1] == L'\\')
            return STATUS_OBJECT_NAME_INVALID;
    }
    /* The root doesn't have a parent to open. */
    return r->target_dir && !related && name->Length <= sizeof(WCHAR) ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

/* Starts at the file of another handle. Called with name_lock held, as a rename might replace
 * that handle's name. */
static NTSTATUS start_at_handle(struct open_req* r, e4_fcb* fcb, const e4_ccb* ccb) {
    UNICODE_STRING stream;
    USHORT len;

    if (ccb->name.Length > r->path.max)
        return STATUS_OBJECT_NAME_INVALID;
    e4_cut_stream(&ccb->name, &len, &stream);
    if (stream.Length) {
        r->own_stream = e4_alloc(PagedPool, stream.Length);
        if (!r->own_stream)
            return STATUS_INSUFFICIENT_RESOURCES;
        RtlCopyMemory(r->own_stream, stream.Buffer, stream.Length);
        r->stream = stream;
        r->stream.Buffer = r->own_stream;
    }
    if (len) {
        RtlCopyMemory(r->path.buf, ccb->name.Buffer, len);
        r->path.len = len;
    }
    r->cur = fcb->inode;
    e4_iref(r->cur);
    r->parent = ccb->parent;
    r->name8_len = ccb->name8_len;
    RtlCopyMemory(r->name8, ccb->name8, ccb->name8_len);
    return STATUS_SUCCESS;
}

/* Opens by name. Sets cur to where the walk starts. */
static NTSTATUS start_by_name(struct open_req* r) {
    PFILE_OBJECT related = r->fo->RelatedFileObject;
    const e4_ccb* ccb = related ? related->FsContext2 : NULL;
    NTSTATUS Status = split_name(r);
    int err;

    if (!NT_SUCCESS(Status))
        return Status;
    if (related && !ccb)
        return STATUS_INVALID_PARAMETER;
    if (related)
        ExAcquireResourceSharedLite(&r->vcb->name_lock, TRUE);
    r->path.max = (USHORT)min(0xFFF0, (related ? ccb->name.Length : 0) + r->name.Length + 2 * sizeof(WCHAR));
    r->path.buf = e4_alloc(PagedPool, r->path.max);
    r->scratch = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR) + 256 + 256);
    if (!r->path.buf || !r->scratch)
        Status = STATUS_INSUFFICIENT_RESOURCES;
    else {
        r->found = r->scratch;
        r->u8 = (char*)r->scratch + MAX_NAME_UNITS * sizeof(WCHAR);
        r->name8 = r->u8 + 256;
        r->path.buf[0] = L'\\';
        r->path.len = sizeof(WCHAR);
        if (related)
            Status = start_at_handle(r, e4_file_of(related->FsContext), ccb);
    }
    if (related)
        ExReleaseResourceLite(&r->vcb->name_lock);
    if (!NT_SUCCESS(Status) || related)
        return Status;
    err = e4_iget(r->vcb->fs, E4_ROOT_INO, &r->cur);
    return err ? e4_status(err) : STATUS_SUCCESS;
}

/* cur is a symlink or has some other reparse point, so the I/O manager or a filter takes over
 * from here. rest is the number of bytes at the end of the request's name that we haven't looked
 * up yet. */
static NTSTATUS reparse(struct open_req* r, ULONG rest) {
    PREPARSE_DATA_BUFFER data;
    e4_fcb* fcb;
    void* buf;
    ULONG len;
    NTSTATUS Status = e4_fcb_get(r->vcb, e4_ino(r->cur), &fcb);

    if (!NT_SUCCESS(Status))
        return Status;
    Status = e4_build_reparse(fcb, &buf, &len);
    e4_fcb_put(fcb);
    if (!NT_SUCCESS(Status))
        return Status;
    data = buf;
    data->Reserved = (USHORT)rest;
    r->Irp->Tail.Overlay.AuxiliaryBuffer = buf;
    r->Irp->IoStatus.Information = data->ReparseTag;
    return STATUS_REPARSE;
}

/* Looks up comp in directory cur. Returns 0 along with its inode, unless this is the last
 * component (last) for a target_dir, where the inode isn't needed. */
static int look_up(struct open_req* r, bool last, uint32_t* ino, struct e4_inode** in) {
    unsigned type;
    int err;

    e4_ilock_shared(r->cur);
    err = e4_lookup(r->cur, r->u8, (unsigned)r->u8_len, ino, &type);
    if (err == 0)
        RtlCopyMemory(r->found, r->comp.Buffer, r->comp.Length);
    else if (err == E4_ERR_NOENT && r->ci)
        err = e4_ci_lookup(r->vcb, r->cur, &r->comp, ino, &type, r->found);
    r->names = e4_dir_names_added(r->cur);
    /* Get the inode before releasing the lock. After that, somebody could delete the name and
     * the inode with it. */
    if (!err && !(last && r->target_dir)) {
        err = e4_iget(r->vcb->fs, *ino, in);
        if (err == E4_ERR_NOENT)
            err = E4_ERR_CORRUPT;
    }
    e4_iunlock(r->cur);
    return err;
}

/* Checks whether we can look up comp in directory cur. This also puts its UTF-8 version in u8. */
static NTSTATUS check_step(struct open_req* r) {
    const uint16_t* chars = (const uint16_t*)r->comp.Buffer;
    unsigned n = r->comp.Length / sizeof(WCHAR);
    struct e4_attr a;

    if (!n || (n <= 2 && chars[0] == L'.' && chars[n - 1] == L'.'))
        return STATUS_OBJECT_NAME_INVALID;
    e4_getattr(r->cur, &a);
    if ((a.mode & E4_S_IFMT) != E4_S_IFDIR)
        return STATUS_OBJECT_PATH_NOT_FOUND;
    if (a.encrypted || (!r->caller.traverses && !e4_allows(&r->caller, r->cur, FILE_TRAVERSE)))
        return STATUS_ACCESS_DENIED;
    r->u8_len = e4_name_from_utf16(chars, n, r->u8, 256);
    return r->u8_len < 0 || !e4_name_allowed(chars, n) ? STATUS_OBJECT_NAME_INVALID : STATUS_SUCCESS;
}

/* Follows the name from cur. If this returns STATUS_SUCCESS, place says what cur is. */
static NTSTATUS walk(struct open_req* r, enum place* place) {
    const UNICODE_STRING* name = &r->name;
    USHORT n = name->Length / sizeof(WCHAR), pos = r->fo->RelatedFileObject ? 0 : 1, end;

    if (pos && pos < n && name->Buffer[pos] == L'\\')
        pos++;
    for (; pos < n; pos = end + 1) {
        struct e4_inode* next = NULL;
        struct e4_attr a;
        uint32_t ino;
        NTSTATUS Status;
        bool last;
        int err;

        for (end = pos; end < n && name->Buffer[end] != L'\\'; end++)
            ;
        last = end >= n;
        r->comp.Buffer = name->Buffer + pos;
        r->comp.Length = r->comp.MaximumLength = (USHORT)((end - pos) * sizeof(WCHAR));
        Status = check_step(r);
        if (!NT_SUCCESS(Status))
            return Status;

        err = look_up(r, last, &ino, &next);
        if (err && err != E4_ERR_NOENT)
            return e4_status(err);
        if (last && r->target_dir) {
            r->exists = !err;
            *place = TARGET_FOLDER;
            return STATUS_SUCCESS;
        }
        if (err) {
            if (!last)
                return STATUS_OBJECT_PATH_NOT_FOUND;
            if (!is_create_disposition(r->disposition))
                return STATUS_OBJECT_NAME_NOT_FOUND;
            *place = NOTHING_YET;
            return r->readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS;
        }

        /* Add the name as stored, which can differ in case. */
        r->parent = e4_ino(r->cur);
        r->name8_len = e4_name_from_utf16((const uint16_t*)r->found, r->comp.Length / sizeof(WCHAR), r->name8, 256);
        if (r->name8_len < 0)
            r->name8_len = 0;
        e4_iput(r->cur);
        r->cur = next;
        Status = path_append(&r->path, r->found, r->comp.Length);
        if (!NT_SUCCESS(Status))
            return Status;
        e4_getattr(r->cur, &a);
        if (!last && ((a.mode & E4_S_IFMT) == E4_S_IFLNK || a.reparse))
            return reparse(r, r->fo->FileName.Length - end * sizeof(WCHAR));
    }
    *place = THE_FILE;
    /* there's no parent to open for "\" or for a handle's own file */
    return r->target_dir ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

/* Creates the CCB for the handle, which takes ownership of the path. name8 is its name in
 * directory parent. */
static NTSTATUS make_ccb(struct open_req* r, const char* name8, int len) {
    r->ccb = e4_ccb_new();
    if (!r->ccb)
        return STATUS_INSUFFICIENT_RESOURCES;
    e4_ccb_set_name(r->ccb, r->path.buf, r->path.len, r->path.max);
    r->path.buf = NULL;
    r->ccb->case_sensitive = !r->ci;
    r->ccb->parent = r->parent;
    r->ccb->name8_len = (UCHAR)len;
    if (len)
        RtlCopyMemory(r->ccb->name8, name8, len);
    return STATUS_SUCCESS;
}

/* Reserves the space requested for a new or overwritten file. Called with main held exclusively. */
static NTSTATUS reserve_space(struct open_req* r, e4_fcb* fcb) {
    uint64_t alloc = (uint64_t)r->Irp->Overlay.AllocationSize.QuadPart, mask = r->vcb->block_size - 1ull;
    int err;

    if (r->Irp->Overlay.AllocationSize.QuadPart <= 0)
        return STATUS_SUCCESS;
    e4_ilock_excl(fcb->inode);
    err = e4_fallocate(fcb->inode, 0, alloc, E4_FALLOC_KEEP_SIZE);
    e4_iunlock(fcb->inode);
    if (err && err != E4_ERR_UNSUPP) {
        e4_undo_prealloc(fcb, 0, alloc);
        return create_status(err);
    }
    if (!err)
        e4_fcb_reserve(fcb, (alloc + mask) & ~mask);
    e4_fcb_refresh(fcb);
    return STATUS_SUCCESS;
}

/* The file is being overwritten or superseded. Removes its data and streams, and sets the
 * attributes and EAs from the request. */
static NTSTATUS empty_file(struct open_req* r) {
    e4_fcb* fcb = r->fcb;
    NTSTATUS Status;

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    Status = e4_truncate_file(fcb, r->fo, 0);
    for (int i = 0; Status == STATUS_USER_MAPPED_FILE && i < MAPPED_TRIES; i++) {
        ExReleaseResourceLite(&fcb->main);
        e4_os_sleep_ms(10);
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        Status = e4_truncate_file(fcb, r->fo, 0);
    }
    if (Status == STATUS_USER_MAPPED_FILE)
        Status = STATUS_SHARING_VIOLATION;
    if (NT_SUCCESS(Status))
        Status = e4_stream_remove_all(fcb, &r->ccb->name);
    if (NT_SUCCESS(Status)) {
        e4_fcb_reserve(fcb, 0);
        fcb->sparse = false;
        Status = attributes_of_emptied(fcb, r->ccb->dot_name, r->disposition == FILE_SUPERSEDE,
                                       r->sl->Parameters.Create.FileAttributes);
    }
    if (NT_SUCCESS(Status))
        Status = reserve_space(r, fcb);
    ExReleaseResourceLite(&fcb->main);
    if (NT_SUCCESS(Status) && r->ea_len)
        Status = e4_apply_eas(fcb, r->eas, r->ea_len);
    if (!NT_SUCCESS(Status))
        return Status;
    e4_note_write(fcb, r->fo);
    r->fo->Flags |= FO_FILE_SIZE_CHANGED;
    e4_notify(r->vcb, &r->ccb->name, FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_ACTION_MODIFIED);
    return STATUS_SUCCESS;
}

static NTSTATUS open_stream_of_cur(struct open_req* r) {
    NTSTATUS Status;

    if (r->ea_len)
        return STATUS_INVALID_PARAMETER;
    Status = e4_fcb_get(r->vcb, e4_ino(r->cur), &r->fcb);
    if (NT_SUCCESS(Status))
        Status = make_ccb(r, r->name8, r->name8_len);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = open_stream(r, r->fcb, r->ccb, false, &r->Irp->IoStatus.Information);
    /* the stream has its own reference to the file, and release_request drops this one */
    if (NT_SUCCESS(Status))
        r->ccb = NULL;
    else    /* it has already been deleted, so the name is either available or now belongs to another file */
        r->again = Status == STATUS_DELETE_PENDING && r->fcb->deleted;
    return Status;
}

/* Checks whether a file with attributes a can be opened as requested. This doesn't include
 * access rights and sharing. */
static NTSTATUS check_existing(const struct open_req* r, const struct e4_attr* a, bool is_folder) {
    if ((r->options & FILE_NON_DIRECTORY_FILE) && is_folder)
        return STATUS_FILE_IS_A_DIRECTORY;
    if (r->disposition == FILE_CREATE)
        return refuse_to_create(r);
    if (r->trailing && !is_folder)
        return STATUS_OBJECT_NAME_INVALID;
    if ((r->options & FILE_DIRECTORY_FILE) && !is_folder)
        return STATUS_NOT_A_DIRECTORY;
    if (is_overwrite_disposition(r->disposition)) {
        if ((a->mode & E4_S_IFMT) == E4_S_IFDIR)
            return STATUS_OBJECT_NAME_COLLISION;
        if ((a->mode & E4_S_IFMT) != E4_S_IFREG || (a->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)))
            return STATUS_ACCESS_DENIED;
        /* superseding needs the right to delete the file rather than to write to it */
        if (e4_is_readonly(a) && r->disposition != FILE_SUPERSEDE)
            return STATUS_ACCESS_DENIED;
        if (!e4_may_overwrite(a, r->sl->Parameters.Create.FileAttributes))
            return STATUS_ACCESS_DENIED;
    }
    if ((r->options & FILE_DELETE_ON_CLOSE) && !(r->want & (DELETE | MAXIMUM_ALLOWED)))
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

/* Opens an existing file, which is cur. */
static NTSTATUS open_existing(struct open_req* r) {
    bool by_id = (r->options & FILE_OPEN_BY_FILE_ID) != 0, empties = is_overwrite_disposition(r->disposition);
    bool is_dir, is_link, is_folder;
    ACCESS_MASK granted;
    struct e4_attr a;
    NTSTATUS Status;

    e4_getattr(r->cur, &a);
    is_dir = (a.mode & E4_S_IFMT) == E4_S_IFDIR;
    is_link = (a.mode & E4_S_IFMT) == E4_S_IFLNK;
    if (e4_reparse_tag(&a) && !(r->options & FILE_OPEN_REPARSE_POINT)) {
        /* If the name belongs to a junction or a link to a directory, it counts as existing. We
         * don't create a new file at the target. */
        if (r->disposition == FILE_CREATE && !r->stream.Length &&
            (is_dir || e4_is_folder_link(&a) || (is_link && r->parent && e4_link_is_folder(r->vcb, r->parent, r->cur))))
            return r->options & FILE_NON_DIRECTORY_FILE ? STATUS_FILE_IS_A_DIRECTORY : refuse_to_create(r);
        /* the stream is one of the target */
        return reparse(r, r->stream.Length && !r->own_stream ? r->fo->FileName.Length - r->name.Length : 0);
    }
    if (r->stream.Length)
        return open_stream_of_cur(r);

    /* If a link to a directory is opened itself, it counts as a directory. */
    is_folder = is_dir || (is_link && (e4_is_folder_link(&a) || (r->parent && e4_link_is_folder(r->vcb, r->parent, r->cur))));
    Status = check_existing(r, &a, is_folder);
    if (NT_SUCCESS(Status))
        Status = grant_access(r, r->cur, r->parent, empties ? rights_to_empty(r->disposition, false) : 0, &granted);
    if (NT_SUCCESS(Status))
        Status = e4_fcb_get(r->vcb, e4_ino(r->cur), &r->fcb);
    if (!NT_SUCCESS(Status))
        return Status;
    r->fcb->leads_to_folder = is_folder && !is_dir;
    if (r->options & FILE_DELETE_ON_CLOSE)
        Status = check_delete_on_close(r->fcb);
    if (NT_SUCCESS(Status))
        Status = make_ccb(r, r->name8, r->name8_len);
    if (!NT_SUCCESS(Status))
        return Status;
    r->ccb->by_id = by_id;
    r->ccb->delete_on_close = (r->options & FILE_DELETE_ON_CLOSE) && !by_id;
    /* For a directory we can easily find the parent now, and anything opened relative to its
     * handle needs it. For a file, we only look for a name when somebody asks for it. */
    if (by_id && is_dir)
        e4_find_own_name(r->fcb, r->ccb, r->Irp, true);

    Status = attach(r, r->fcb, r->ccb, granted, empties);
    if (!NT_SUCCESS(Status)) {
        /* it has already been deleted, so the name is either available or now belongs to another
         * file */
        r->again = Status == STATUS_DELETE_PENDING && r->fcb->deleted && !by_id;
        return Status;
    }
    if (empties)
        Status = empty_file(r);
    if (NT_SUCCESS(Status))
        Status = reserve_oplock(r, r->fcb);
    if (!NT_SUCCESS(Status)) {
        detach(r, r->fcb);
        return Status;
    }
    r->fcb = NULL;      /* these now belong to the handle */
    r->ccb = NULL;
    r->Irp->IoStatus.Information = !empties ? FILE_OPENED : r->disposition == FILE_SUPERSEDE ? FILE_SUPERSEDED : FILE_OVERWRITTEN;
    return Status;
}

/* Checks whether a file called comp can be created in directory cur, whose attributes are a.
 * This doesn't include access rights. */
static NTSTATUS check_new(const struct open_req* r, const struct e4_attr* a) {
    bool mkdir = (r->options & FILE_DIRECTORY_FILE) != 0;
    ULONG attrs = r->sl->Parameters.Create.FileAttributes;

    if (r->stream.Length && mkdir)
        return STATUS_NOT_A_DIRECTORY;
    if (r->stream.Length && r->ea_len)
        return STATUS_INVALID_PARAMETER;
    if (r->trailing && !mkdir)
        return STATUS_OBJECT_NAME_INVALID;
    if (mkdir && (attrs & FILE_ATTRIBUTE_TEMPORARY))
        return STATUS_INVALID_PARAMETER;
    if (a->flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return STATUS_ACCESS_DENIED;
    /* Windows services, such as the indexer and restore points, create this on every volume that
     * they can write to. Don't let them do this on a Linux filesystem, unless the user has
     * allowed it. */
    if (!g_e4.allow_svi && e4_ino(r->cur) == E4_ROOT_INO) {
        UNICODE_STRING svi = RTL_CONSTANT_STRING(L"System Volume Information");

        if (RtlEqualUnicodeString(&r->comp, &svi, TRUE))
            return STATUS_ACCESS_DENIED;
    }
    if (r->options & FILE_DELETE_ON_CLOSE) {
        if (!mkdir && (attrs & FILE_ATTRIBUTE_READONLY))
            return STATUS_CANNOT_DELETE;
        if (!(r->want & (DELETE | MAXIMUM_ALLOWED)))
            return STATUS_ACCESS_DENIED;
    }
    return STATUS_SUCCESS;
}

/* Creates the file and, unless we're going to open one of its streams, opens it before anybody
 * else can find it. This way it's up to the creator how it can be shared. For a stream, the
 * file's main is still held on success, so that the caller can also create and open that first.
 * ino is set to 0 if no file was created. */
static NTSTATUS make_file(struct open_req* r, const struct e4_create_args* ca, ACCESS_MASK granted, uint32_t* ino, bool* attached) {
    e4_vcb* vcb = r->vcb;
    struct e4_inode* in = NULL;
    NTSTATUS Status;
    int err = 0;

    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    e4_ilock_excl(r->cur);
    /* Check for the name in a different case. e4_create checks for the exact name itself. */
    if (r->ci && e4_dir_names_added(r->cur) != r->names) {
        uint32_t other;
        unsigned type;

        err = e4_ci_lookup(vcb, r->cur, &r->comp, &other, &type, r->found);
        err = err ? (err == E4_ERR_NOENT ? 0 : err) : E4_ERR_EXIST;
    }
    if (!err)
        err = e4_create(r->cur, r->u8, (unsigned)r->u8_len, ca, &in);
    if (err) {
        Status = create_status(err);
        /* Somebody else was faster, so open their file. */
        r->again = err == E4_ERR_EXIST && r->disposition != FILE_CREATE;
        goto unlock;
    }
    e4_ci_cache_add(vcb, r->parent, r->comp.Buffer, r->comp.Length / sizeof(WCHAR));
    *ino = e4_ino(in);
    if (r->sd) {
        e4_ilock_excl(in);
        err = e4_sd_store(in, r->sd);
        e4_iunlock(in);
    }
    Status = err == E4_ERR_INVAL ? STATUS_INVALID_SECURITY_DESCR
             : err               ? create_status(err)
                                 : e4_fcb_get(vcb, *ino, &r->fcb);
    e4_iput(in);
    if (NT_SUCCESS(Status) && !r->stream.Length) {
        Status = attach(r, r->fcb, r->ccb, granted, false);
        *attached = NT_SUCCESS(Status);
    }
    /* Keep main held exclusively until create_new finishes attributes, space reservation, EAs,
     * and any oplock reservation, so no concurrent opener can race with setup or observe a
     * dangling oplock on failure. */
    if (NT_SUCCESS(Status))
        ExAcquireResourceExclusiveLite(&r->fcb->main, TRUE);
unlock:
    e4_iunlock(r->cur);
    ExReleaseResourceLite(&vcb->ns);
    return Status;
}

/* Deletes the new file again. */
static void unmake_file(struct open_req* r, uint32_t ino) {
    e4_vcb* vcb = r->vcb;
    struct e4_inode* gone;

    if (r->fcb) {
        e4_unlink_name(vcb, r->fcb, r->parent, r->u8, (unsigned)r->u8_len);
        return;
    }
    if (e4_iget(vcb->fs, ino, &gone))
        return;
    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    e4_ilock_excl(r->cur);
    e4_ilock_excl(gone);
    if (!e4_unlink(r->cur, r->u8, (unsigned)r->u8_len, gone))
        e4_ci_cache_del_utf8(vcb, r->parent, r->u8, (unsigned)r->u8_len);
    e4_iunlock(gone);
    e4_iunlock(r->cur);
    ExReleaseResourceLite(&vcb->ns);
    e4_iput(gone);
}

/* Creates a file or directory called comp in directory cur. */
static NTSTATUS create_new(struct open_req* r) {
    bool mkdir = (r->options & FILE_DIRECTORY_FILE) != 0, attached = false, held;
    ULONG attrs = r->sl->Parameters.Create.FileAttributes;
    struct e4_create_args ca;
    ACCESS_MASK granted;
    struct e4_attr a;
    uint32_t ino = 0;
    NTSTATUS Status;

    e4_getattr(r->cur, &a);
    Status = check_new(r, &a);
    if (NT_SUCCESS(Status) && !e4_may_add(&r->caller, r->cur, mkdir))
        Status = STATUS_ACCESS_DENIED;
    if (NT_SUCCESS(Status))
        Status = grant_access(r, NULL, 0, 0, &granted);
    if (NT_SUCCESS(Status))
        Status = e4_sd_for_new(&r->caller, r->cur, mkdir, &r->sd);
    if (NT_SUCCESS(Status))
        Status = path_append(&r->path, r->comp.Buffer, r->comp.Length);
    if (!NT_SUCCESS(Status))
        return Status;
    r->parent = e4_ino(r->cur);
    Status = make_ccb(r, r->u8, r->u8_len);
    if (!NT_SUCCESS(Status))
        return Status;
    r->ccb->delete_on_close = (r->options & FILE_DELETE_ON_CLOSE) != 0;

    RtlZeroMemory(&ca, sizeof(ca));
    new_owner(&a, mkdir, attrs, &ca);
    Status = make_file(r, &ca, granted, &ino, &attached);
    held = NT_SUCCESS(Status);
    if (NT_SUCCESS(Status)) {
        Status = e4_keep_attributes(r->fcb, r->ccb->dot_name, e4_new_attributes(&a, mkdir, r->ccb->dot_name, attrs));
        if (NT_SUCCESS(Status) && !mkdir && !r->stream.Length)
            Status = reserve_space(r, r->fcb);
    }
    if (NT_SUCCESS(Status) && r->stream.Length)
        Status = open_stream(r, r->fcb, r->ccb, true, &r->Irp->IoStatus.Information);
    else if (NT_SUCCESS(Status) && r->ea_len)
        Status = e4_apply_eas(r->fcb, r->eas, r->ea_len);
    if (NT_SUCCESS(Status) && attached)
        Status = reserve_oplock(r, r->fcb);
    if (held)
        ExReleaseResourceLite(&r->fcb->main);
    if (!NT_SUCCESS(Status)) {
        if (attached)
            detach(r, r->fcb);
        if (ino)
            unmake_file(r, ino);
        return Status;
    }

    e4_notify_file(r->vcb, r->ccb, mkdir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_ADDED);
    /* these now belong to the handle, and a stream has its own reference to the file */
    if (!r->stream.Length)
        r->fcb = NULL;
    r->ccb = NULL;
    r->Irp->IoStatus.Information = FILE_CREATED;
    return Status;
}

/* cur is the directory that a rename or a new link goes into. The I/O manager expects the new
 * name in the file object. */
static NTSTATUS open_target(struct open_req* r) {
    ACCESS_MASK granted;
    NTSTATUS Status = grant_access(r, r->cur, r->parent, 0, &granted);

    if (NT_SUCCESS(Status))
        Status = e4_fcb_get(r->vcb, e4_ino(r->cur), &r->fcb);
    if (NT_SUCCESS(Status))
        Status = make_ccb(r, r->name8, r->name8_len);
    if (NT_SUCCESS(Status))
        Status = attach(r, r->fcb, r->ccb, granted, false);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlMoveMemory(r->fo->FileName.Buffer, r->comp.Buffer, r->comp.Length);
    r->fo->FileName.Length = r->comp.Length;
    r->fcb = NULL;
    r->ccb = NULL;
    r->Irp->IoStatus.Information = r->exists ? FILE_EXISTS : FILE_DOES_NOT_EXIST;
    return Status;
}

static void init_request(struct open_req* r, e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    RtlZeroMemory(r, sizeof(*r));
    r->vcb = vcb;
    r->Irp = Irp;
    r->sl = sl;
    r->fo = sl->FileObject;
    r->name = r->fo->FileName;
    r->options = sl->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    r->disposition = sl->Parameters.Create.Options >> 24;
    r->share = sl->Parameters.Create.ShareAccess;
    r->want = sl->Parameters.Create.SecurityContext->DesiredAccess;
    r->eas = Irp->AssociatedIrp.SystemBuffer;
    r->ea_len = sl->Parameters.Create.EaLength;
    r->target_dir = (sl->Flags & SL_OPEN_TARGET_DIRECTORY) != 0;
    r->ci = !(sl->Flags & SL_CASE_SENSITIVE);
    r->readonly = (vcb->flags & VCB_READONLY) != 0;
    e4_caller_of_create(&r->caller, Irp);
}

static void release_request(struct open_req* r) {
    if (r->ccb)
        e4_ccb_free(r->ccb);
    if (r->fcb)
        e4_fcb_put(r->fcb);
    if (r->cur)
        e4_iput(r->cur);
    e4_free(r->path.buf);
    e4_free(r->scratch);
    if (r->sd)
        ExFreePool(r->sd);
    e4_free(r->own_stream);
}

static NTSTATUS open_file(struct open_req* r) {
    enum place place = THE_FILE;
    NTSTATUS Status;

    if (r->options & FILE_OPEN_BY_FILE_ID)
        Status = start_by_id(r);
    else {
        Status = start_by_name(r);
        if (NT_SUCCESS(Status))
            Status = walk(r, &place);
    }
    if (Status != STATUS_SUCCESS)       /* STATUS_REPARSE counts as success as well */
        return Status;
    return place == THE_FILE ? open_existing(r) : place == NOTHING_YET ? create_new(r) : open_target(r);
}

NTSTATUS e4_fsd_create(e4_vcb* vcb, PIRP Irp) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject, related = fo->RelatedFileObject;
    const e4_fcb* fcb = related ? related->FsContext : NULL;
    const e4_ccb* ccb = related ? related->FsContext2 : NULL;
    ULONG_PTR info = 0;
    struct open_req r;
    NTSTATUS Status;

    if (vcb->flags & VCB_LOCKED)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (related && (!fcb || fcb->vcb != vcb))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    init_request(&r, vcb, Irp);
    Irp->IoStatus.Information = 0;
    if (!fo->FileName.Length && (!related || (ccb && ccb->dasd))) {
        Status = open_volume(&r);
        return e4_complete(Irp, Status, Irp->IoStatus.Information);
    }
    Status = check_request(&r, &info);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, info);

    Status = open_file(&r);
    release_request(&r);
    /* start again if somebody else has created or deleted the name in the meantime */
    for (ULONG tries = 0; r.again && tries < 100; tries++) {
        init_request(&r, vcb, Irp);
        Irp->IoStatus.Information = 0;
        Status = open_file(&r);
        release_request(&r);
    }

    /* For a new or overwritten file opened with write-through, this has to be on disk before the
     * call returns. */
    if (Status == STATUS_SUCCESS && (r.options & FILE_WRITE_THROUGH) && !r.target_dir &&
        Irp->IoStatus.Information != FILE_OPENED && e4_commit_pending(vcb->fs)) {
        int err = e4_commit(vcb->fs);

        if (err)
            WARN("committing a new file failed: %s\n", e4_strerror(err));
    }
    /* this includes STATUS_REPARSE, and the status saying that an oplock break is in progress */
    if (NT_SUCCESS(Status))
        info = Irp->IoStatus.Information;
    else if (Status == STATUS_SHARING_VIOLATION && r.underway)
        info = FILE_OPBATCH_BREAK_UNDERWAY;
    if (Status == STATUS_SUCCESS && r.underway)
        Status = STATUS_OPLOCK_BREAK_IN_PROGRESS;
    return e4_complete(Irp, Status, info);
}

/* FastIoQueryOpen returns a file's attributes by name without opening it. This is used by
 * GetFileAttributesEx and NtQueryFullAttributesFile, and avoids the file object along with the
 * IRPs for create, cleanup and close and their way through the filter stack. We only do this in
 * the simple case: an absolute name without streams or reparse points on the way, of a file or
 * directory that nobody has open. If it's open, the FCB can have sizes and times which aren't in
 * the inode yet. If we return FALSE there'll be a normal create, which also returns the right
 * status for any error. */

/* State of a request that FastIoQueryOpen can answer. */
struct by_name {
    e4_vcb* vcb;
    e4_caller caller;
    bool case_sensitive;
    UNICODE_STRING last;        /* last component of the name */
    struct e4_inode* cur;       /* with a reference */
    struct e4_attr a;           /* attributes of cur */
    WCHAR* found;               /* MAX_NAME_UNITS characters */
    char* u8;                   /* 256 bytes */
};

static bool is_dots(PCUNICODE_STRING s) {
    return (s->Length == sizeof(WCHAR) || s->Length == 2 * sizeof(WCHAR)) && s->Buffer[0] == L'.' &&
           (s->Length == sizeof(WCHAR) || s->Buffer[1] == L'.');
}

/* Goes from directory cur to the entry called q->last. */
static bool step_down(struct by_name* q) {
    ULONG units = q->last.Length / sizeof(WCHAR);
    const uint16_t* text = (const uint16_t*)q->last.Buffer;
    struct e4_inode* next;
    uint32_t ino;
    unsigned type;
    int err, len;

    if (!units || units > MAX_NAME_UNITS || is_dots(&q->last) || (q->a.mode & E4_S_IFMT) != E4_S_IFDIR || q->a.encrypted ||
        (!q->caller.traverses && !e4_allows(&q->caller, q->cur, FILE_TRAVERSE)))
        return false;
    len = e4_name_from_utf16(text, units, q->u8, 256);
    if (len < 0 || !e4_name_allowed(text, units))
        return false;
    e4_ilock_shared(q->cur);
    err = e4_lookup(q->cur, q->u8, (unsigned)len, &ino, &type);
    if (err == E4_ERR_NOENT && !q->case_sensitive)
        err = e4_ci_lookup(q->vcb, q->cur, &q->last, &ino, &type, q->found);
    /* As in look_up, get the inode before anybody can delete it and use its number for another file. */
    if (!err)
        err = e4_iget(q->vcb->fs, ino, &next);
    e4_iunlock(q->cur);
    if (err)
        return false;
    e4_iput(q->cur);
    q->cur = next;
    e4_getattr(next, &q->a);
    return !e4_reparse_tag(&q->a);
}

static bool walk_to(struct by_name* q, PCUNICODE_STRING name) {
    USHORT n = name->Length / sizeof(WCHAR), end;

    if (e4_iget(q->vcb->fs, E4_ROOT_INO, &q->cur))
        return false;
    e4_getattr(q->cur, &q->a);
    for (USHORT pos = 1; pos < n; pos = end + 1) {
        for (end = pos; end < n && name->Buffer[end] != L'\\';)
            end++;
        q->last.Buffer = name->Buffer + pos;
        q->last.Length = q->last.MaximumLength = (USHORT)((end - pos) * sizeof(WCHAR));
        if (!step_down(q))
            return false;
    }
    return true;
}

/* We've found q->cur, so return its attributes. options are those of the open. */
static bool answer_by_name(struct by_name* q, ULONG options, PFILE_NETWORK_OPEN_INFORMATION ni) {
    unsigned type = q->a.mode & E4_S_IFMT;
    uint64_t open_size;
    LONG handles = 0;

    if ((type != E4_S_IFREG && type != E4_S_IFDIR) || e4_ino(q->cur) == E4_ROOT_INO)
        return false;
    if (options & (type == E4_S_IFDIR ? FILE_NON_DIRECTORY_FILE : FILE_DIRECTORY_FILE))
        return false;
    if (q->a.acl && !e4_allows(&q->caller, q->cur, FILE_READ_ATTRIBUTES))
        return false;
    if (type == E4_S_IFREG && e4_fcb_open_size(q->vcb, e4_ino(q->cur), &open_size, &handles)) {
        /* If it's open, use the information in its FCB. If it's closed but still cached, return
         * the same as in a directory listing. */
        if (handles)
            return false;
        q->a.size = open_size;
    }

    RtlZeroMemory(ni, sizeof(*ni));
    ni->CreationTime.QuadPart = e4_nt_time(q->a.has_crtime ? &q->a.crtime : &q->a.mtime);
    ni->LastAccessTime.QuadPart = e4_nt_time(&q->a.atime);
    ni->LastWriteTime.QuadPart = e4_nt_time(&q->a.mtime);
    ni->ChangeTime.QuadPart = e4_nt_time(&q->a.ctime);
    if (type == E4_S_IFREG) {
        /* the same as for an open file */
        ni->EndOfFile.QuadPart = (LONGLONG)q->a.size;
        ni->AllocationSize.QuadPart = (LONGLONG)e4_shown_space(q->vcb, &q->a, q->a.size, 0);
    }
    ni->FileAttributes = e4_file_attributes(&q->a, e4_is_dot_name(q->last.Buffer, q->last.Length / sizeof(WCHAR)));
    return true;
}

/* Whether this is an absolute name of something other than the root, without a stream. */
static bool is_plain_name(PCUNICODE_STRING name) {
    USHORT n = name->Length / sizeof(WCHAR);

    if (n < 2 || name->Buffer[0] != L'\\' || name->Buffer[n - 1] == L'\\')
        return false;
    for (USHORT i = 0; i < n; i++)
        if (name->Buffer[i] == L':')
            return false;
    return true;
}

BOOLEAN __stdcall e4_fast_query_open(PIRP Irp, PFILE_NETWORK_OPEN_INFORMATION ni, PDEVICE_OBJECT dev) {
    e4_vcb* vcb = dev->DeviceExtension;
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    struct by_name q = { .vcb = vcb, .case_sensitive = (sl->Flags & SL_CASE_SENSITIVE) != 0 };
    ULONG options = sl->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    LONG64 t0 = e4_perf_now();
    bool done;

    if (!vcb || vcb->type != E4_NODE_VCB || (vcb->flags & (VCB_DISMOUNTED | VCB_LOCKED)) || !vcb->fs)
        return FALSE;
    if (sl->MajorFunction != IRP_MJ_CREATE || !fo || fo->RelatedFileObject || (sl->Flags & SL_OPEN_TARGET_DIRECTORY) ||
        (options & FILE_OPEN_BY_FILE_ID) || !sl->Parameters.Create.SecurityContext || !is_plain_name(&fo->FileName))
        return FALSE;
    e4_caller_of_create(&q.caller, Irp);
    q.found = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR) + 256);
    if (!q.found)
        return FALSE;
    q.u8 = (char*)q.found + MAX_NAME_UNITS * sizeof(WCHAR);

    FsRtlEnterFileSystem();
    done = walk_to(&q, &fo->FileName) && answer_by_name(&q, options, ni);
    if (q.cur)
        e4_iput(q.cur);
    FsRtlExitFileSystem();
    e4_free(q.found);
    if (!done)
        return FALSE;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = sizeof(*ni);
    e4_perf_add(&g_e4.fast_count[2], &g_e4.fast_ticks[2], t0);
    return TRUE;
}
