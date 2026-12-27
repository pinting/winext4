/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Oplocks: a program (the SMB server for a client that wants to cache a file, an indexer or a
 * scanner that wants to give way to others) asks to be told before somebody else gets at the
 * file in a way it cares about. FsRtl keeps them; the file system asks it at the right places.
 *
 * - An operation that must wait until the holder has reacted waits with no lock held: the holder
 *   needs them to write its data back and to close its handle.
 * - Oplocks are granted with the file's lock held exclusively. A cache that only reads gets no
 *   say, just the news: changes are announced with the lock held (e4_oplock_news), so one
 *   granted since the operation's first look (e4_oplock_wait) can't keep what it read before.
 * - Directories have none: a client refreshes their listings by itself. */

#include "winext4.h"
#include "ondisk.h"

static bool has_oplocks(e4_fcb* fcb) { return (fcb->inode || fcb->base) && !fcb->is_dir && !fcb->is_volume; }

void e4_fast_io_update(e4_fcb* fcb) {
    fcb->header.IsFastIoPossible = !FsRtlOplockIsFastIoPossible(&fcb->oplock)         ? FastIoIsNotPossible
                                   : FsRtlAreThereCurrentFileLocks(&fcb->lock) ? FastIoIsQuestionable
                                                                               : FastIoIsPossible;
}

/* Before Irp gets at the file, with no lock held: who must know of it is told, and waited for if it may have
 * changes of its own. Fails if the request is cancelled meanwhile. */
NTSTATUS e4_oplock_wait(e4_fcb* fcb, PIRP Irp) {
    NTSTATUS Status;

    if (!has_oplocks(fcb))
        return STATUS_SUCCESS;
    Status = FsRtlCheckOplock(&fcb->oplock, Irp, NULL, NULL, NULL);
    if (NT_SUCCESS(Status) && (fcb->vcb->flags & VCB_DISMOUNTED))
        Status = STATUS_VOLUME_DISMOUNTED;      /* it can have been long */
    return NT_SUCCESS(Status) ? STATUS_SUCCESS : Status;
}

/* The same with the file's lock held, for a change: nobody is waited for. */
void e4_oplock_news(e4_fcb* fcb, PIRP Irp) {
    if (has_oplocks(fcb))
        FsRtlCheckOplockEx(&fcb->oplock, Irp, OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);
}

/* An open that found the file in use, or a rename onto it: a holder that only keeps its handle open for later
 * use may close it now. TRUE if it's worth another try. No lock is held. */
bool e4_oplock_break_handle(e4_fcb* fcb, PIRP Irp, bool wait, bool* underway) {
    NTSTATUS Status;

    if (!has_oplocks(fcb))
        return false;
    if (FsRtlCurrentBatchOplock(&fcb->oplock))
        Status = FsRtlCheckOplockEx(&fcb->oplock, Irp, wait ? 0 : OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);
    else if (FsRtlCurrentOplockH(&fcb->oplock))
        Status = FsRtlOplockBreakH(&fcb->oplock, Irp, wait ? 0 : OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);
    else
        return false;
    if (Status == STATUS_OPLOCK_BREAK_IN_PROGRESS)
        *underway = true;
    /* a holder that closed its handle: e4_cleanup says so with the lock held, before the handle is counted out */
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    ExReleaseResourceLite(&fcb->main);
    return Status == STATUS_SUCCESS;
}

/* FSCTL_REQUEST_OPLOCK and its older kinds, and the holders' answers to a break; completes the IRP, or keeps
 * it until the oplock is broken */
NTSTATUS e4_oplock_fsctl(e4_fcb* fcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    REQUEST_OPLOCK_INPUT_BUFFER* in = Irp->AssociatedIrp.SystemBuffer;
    ULONG code = sl->Parameters.FileSystemControl.FsControlCode, count = 0;
    bool request = true, handle = false;
    NTSTATUS Status;

    if (!has_oplocks(fcb) || (!fcb->base && (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    switch (code) {
    case FSCTL_REQUEST_OPLOCK:
        if (!in || sl->Parameters.FileSystemControl.InputBufferLength < sizeof(*in) ||
            sl->Parameters.FileSystemControl.OutputBufferLength < sizeof(REQUEST_OPLOCK_OUTPUT_BUFFER))
            return e4_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        request = (in->Flags & REQUEST_OPLOCK_INPUT_FLAG_REQUEST) != 0;
        if (request == ((in->Flags & REQUEST_OPLOCK_INPUT_FLAG_ACK) != 0))
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);   /* one of the two */
        handle = (in->RequestedOplockLevel & OPLOCK_LEVEL_CACHE_HANDLE) != 0;
        break;
    case FSCTL_REQUEST_BATCH_OPLOCK:
    case FSCTL_REQUEST_FILTER_OPLOCK:
        handle = true;
        break;
    case FSCTL_REQUEST_OPLOCK_LEVEL_1:
    case FSCTL_REQUEST_OPLOCK_LEVEL_2:
        break;
    default:
        request = false;
    }

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_fcb_async_drain(fcb);    /* writes still on their way come before what the holder reads */
    if (request) {
        /* a shared one is refused if there are byte-range locks, an exclusive one if there are other handles */
        count = FsRtlOplockIsSharedRequest(Irp) ? FsRtlAreThereCurrentOrInProgressFileLocks(&fcb->lock)
                                                : (ULONG)fcb->handles;
        Status = handle && e4_is_going(fcb, IoGetCurrentIrpStackLocation(Irp)->FileObject->FsContext2) ? STATUS_DELETE_PENDING
                 /* a mapped view writes without asking anybody */
                 : MmDoesFileHaveUserWritableReferences(&fcb->sop)
                     ? code == FSCTL_REQUEST_OPLOCK ? STATUS_CANNOT_GRANT_REQUESTED_OPLOCK : STATUS_OPLOCK_NOT_GRANTED
                     : STATUS_SUCCESS;
        if (!NT_SUCCESS(Status)) {
            ExReleaseResourceLite(&fcb->main);
            return e4_complete(Irp, Status, 0);
        }
    }
    Status = FsRtlOplockFsctrl(&fcb->oplock, Irp, count);
    e4_fast_io_update(fcb);
    ExReleaseResourceLite(&fcb->main);
    return Status;
}
