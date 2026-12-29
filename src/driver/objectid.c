/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Object IDs ([MS-FSA] 2.1.5.10.1, .2, .13, .35 and .36). These are 16 bytes which Windows' link
 * tracking uses to identify a file, plus 48 bytes saying where it came from. We store them
 * unchanged in an xattr of our own. There's no index of these on the volume, as Linux wouldn't
 * update it. This means that files can't be opened by object ID, and we don't claim to support
 * that (FILE_SUPPORTS_OBJECT_IDS). */

#include "winext4.h"
#include "ondisk.h"

#define NAME E4_XATTR_OBJECT_ID, sizeof(E4_XATTR_OBJECT_ID) - 1

static int index_of(const e4_fcb* file) {
    uint16_t type = file->attr.mode & E4_S_IFMT;

    return type == E4_S_IFREG || type == E4_S_IFDIR ? E4_XATTR_INDEX_USER : E4_XATTR_INDEX_TRUSTED;
}

static NTSTATUS load(e4_fcb* file, FILE_OBJECTID_BUFFER* id) {
    size_t size = 0;
    int err;

    e4_ilock_shared(file->inode);
    err = e4_xattr_get(file->inode, index_of(file), NAME, id, sizeof(*id), &size);
    e4_iunlock(file->inode);
    if (err == E4_ERR_NODATA || err == E4_ERR_RANGE || (!err && size != sizeof(*id)))
        return STATUS_OBJECTID_NOT_FOUND;
    return err ? e4_status(err) : STATUS_SUCCESS;
}

/* Stores the ID, or removes it if id is NULL. */
static NTSTATUS store(e4_fcb* file, const FILE_OBJECTID_BUFFER* id) {
    int err;

    e4_ilock_excl(file->inode);
    err = e4_xattr_set(file->inode, index_of(file), NAME, id, id ? sizeof(*id) : 0, 0);
    e4_iunlock(file->inode);
    e4_fcb_refresh(file);
    return err && err != E4_ERR_NODATA ? e4_xattr_status(file, err) : STATUS_SUCCESS;
}

/* Creates an ID. The volume doesn't have one, so the part for that stays zero. */
static NTSTATUS make(e4_fcb* file, FILE_OBJECTID_BUFFER* id) {
    UUID made;
    NTSTATUS Status = ExUuidCreate(&made);

    if (!NT_SUCCESS(Status))
        return Status;
    RtlZeroMemory(id, sizeof(*id));
    RtlCopyMemory(id->ObjectId, &made, sizeof(id->ObjectId));
    RtlCopyMemory(id->BirthObjectId, &made, sizeof(id->BirthObjectId));
    return store(file, id);
}

static NTSTATUS give(e4_fcb* file, bool make_one, FILE_OBJECTID_BUFFER* out, ULONG room, ULONG_PTR* written) {
    FILE_OBJECTID_BUFFER id;
    NTSTATUS Status;

    if (!out || room < sizeof(id))
        return STATUS_INVALID_PARAMETER;
    Status = load(file, &id);
    if (Status == STATUS_OBJECTID_NOT_FOUND && make_one)
        Status = file->vcb->flags & VCB_READONLY ? STATUS_MEDIA_WRITE_PROTECTED : make(file, &id);
    if (NT_SUCCESS(Status)) {
        *out = id;
        *written = sizeof(id);
    }
    return Status;
}

/* Sets the whole ID. This is only allowed for backup programs restoring a file. */
static NTSTATUS set(e4_fcb* file, KPROCESSOR_MODE mode, const FILE_OBJECTID_BUFFER* id, ULONG len) {
    FILE_OBJECTID_BUFFER now;
    LUID restore = { SE_RESTORE_PRIVILEGE, 0 };
    NTSTATUS Status;

    if (!id || len != sizeof(*id))
        return STATUS_INVALID_PARAMETER;
    if (!SeSinglePrivilegeCheck(restore, mode))
        return STATUS_ACCESS_DENIED;
    Status = load(file, &now);
    if (Status != STATUS_OBJECTID_NOT_FOUND)
        return NT_SUCCESS(Status) ? STATUS_OBJECT_NAME_COLLISION : Status;
    return store(file, id);
}

/* Sets the part after the ID itself. */
static NTSTATUS set_extended(e4_fcb* file, const void* data, ULONG len) {
    FILE_OBJECTID_BUFFER id;
    NTSTATUS Status;

    if (!data || len != sizeof(id.ExtendedInfo))
        return STATUS_INVALID_PARAMETER;
    Status = load(file, &id);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlCopyMemory(id.ExtendedInfo, data, len);
    return store(file, &id);
}

/* Handles the five requests, for a handle to the file or to one of its streams. */
NTSTATUS e4_object_id_fsctl(PIRP Irp, ULONG_PTR* written) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sl->Parameters.FileSystemControl.FsControlCode;
    ULONG len = sl->Parameters.FileSystemControl.InputBufferLength;
    e4_fcb* file = e4_file_of(sl->FileObject->FsContext);
    e4_ccb* ccb = sl->FileObject->FsContext2;
    void* data = Irp->AssociatedIrp.SystemBuffer;
    bool reads = code == FSCTL_GET_OBJECT_ID || code == FSCTL_CREATE_OR_GET_OBJECT_ID;
    NTSTATUS Status;

    if (!file->inode || !ccb)
        return STATUS_INVALID_PARAMETER;
    if (!reads && (file->vcb->flags & VCB_READONLY))
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (!reads && code != FSCTL_SET_OBJECT_ID && !(ccb->granted & (FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)))
        return STATUS_ACCESS_DENIED;
    ExAcquireResourceExclusiveLite(&file->main, TRUE);
    if (file->deleted)
        Status = STATUS_FILE_DELETED;
    else if (reads)
        Status = give(file, code == FSCTL_CREATE_OR_GET_OBJECT_ID, data,
                      sl->Parameters.FileSystemControl.OutputBufferLength, written);
    else if (code == FSCTL_SET_OBJECT_ID)
        Status = set(file, Irp->RequestorMode, data, len);
    else if (code == FSCTL_SET_OBJECT_ID_EXTENDED)
        Status = set_extended(file, data, len);
    else
        Status = store(file, NULL);
    ExReleaseResourceLite(&file->main);
    return Status;
}
