/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Oplocks. A program can ask to be told before somebody else accesses a file in a way that
 * affects it. This is used by the SMB server for clients that cache files, and by programs such
 * as indexers and virus scanners that don't want to get in the way. FsRtl keeps track of
 * oplocks, and the filesystem has to call it in the right places.
 * - If an operation has to wait for the holder to respond, it can't hold any locks. The holder
 *   needs them to write back its data and close its handle.
 * - Oplocks are granted with the file's lock held exclusively. For read caching we only have to
 *   tell the holder, without waiting. We do this with the lock held (e4_oplock_news), so that
 *   anybody granted an oplock since the first check (e4_oplock_wait) can't hold on to outdated
 *   data.
 * - We do the waiting ourselves rather than leaving it to FsRtl. When FsRtl waits for the holder
 *   of a level 1, batch or filter oplock, it continues without its own lock. If another oplock
 *   has been granted in the meantime, it changes that one without the lock, and then releases a
 *   lock it doesn't hold, which crashes Windows (seen on Windows 11 24H2). If we give it a
 *   callback it returns instead, and we ask again.
 * - Directories don't have oplocks, as clients refresh their listings by themselves. */

#include "winext4.h"
#include "ondisk.h"

static bool has_oplocks(e4_fcb* fcb) { return (fcb->inode || fcb->base) && !fcb->is_dir && !fcb->is_volume; }

void e4_fast_io_update(e4_fcb* fcb) {
    fcb->header.IsFastIoPossible = !FsRtlOplockIsFastIoPossible(&fcb->oplock)         ? FastIoIsNotPossible
                                   : FsRtlAreThereCurrentFileLocks(&fcb->lock) ? FastIoIsQuestionable
                                                                               : FastIoIsPossible;
}

typedef NTSTATUS(__stdcall* ask_fn)(POPLOCK oplock, PIRP Irp, ULONG flags, PVOID ctx, POPLOCK_WAIT_COMPLETE_ROUTINE done,
                                    POPLOCK_FS_PREPOST_IRP prepost);

/* Checks the things that FsRtlCheckOplockEx doesn't: an open's options, including whether it
 * waits (FILE_COMPLETE_IF_OPLOCKED) and whether it's allowed to break an oplock at all
 * (FILE_OPEN_REQUIRING_OPLOCK). */
static NTSTATUS __stdcall check_by_options(POPLOCK oplock, PIRP Irp, ULONG flags, PVOID ctx,
                                           POPLOCK_WAIT_COMPLETE_ROUTINE done, POPLOCK_FS_PREPOST_IRP prepost) {
    UNREFERENCED_PARAMETER(flags);
    return FsRtlCheckOplock(oplock, Irp, ctx, done, prepost);
}

static VOID __stdcall holder_done(PVOID ctx, PIRP Irp) {
    UNREFERENCED_PARAMETER(Irp);
    KeSetEvent(ctx, IO_NO_INCREMENT, FALSE);
}

/* Keeps calling FsRtl (check_by_options, FsRtlCheckOplockEx or FsRtlOplockBreakH) until there's
 * nobody left to wait for. Called without any locks. */
static NTSTATUS ask_and_wait(ask_fn ask, POPLOCK oplock, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    KEVENT done;
    NTSTATUS Status;

    for (;;) {
        KeInitializeEvent(&done, NotificationEvent, FALSE);
        Status = ask(oplock, Irp, 0, &done, holder_done, NULL);
        if (Status != STATUS_PENDING)
            return Status;
        /* If the program exits or cancels the request, FsRtl returns the IRP immediately.
         * CancelSynchronousIo does this by queueing an APC to this thread and waiting for it, so
         * APCs have to be enabled here. We're not holding any locks that would prevent this. For
         * reads and writes, the filter manager disables them regardless. */
        FsRtlExitFileSystem();
        if (!NT_SUCCESS(FsRtlCancellableWaitForSingleObject(&done, NULL, Irp))) {
            IoCancelIrp(Irp);
            KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, NULL);
        }
        FsRtlEnterFileSystem();
        /* FsRtl marked it as pending, but we still own it and complete it as usual */
        sl->Control &= ~SL_PENDING_RETURNED;
        if (!NT_SUCCESS(Irp->IoStatus.Status))
            return Irp->IoStatus.Status;
    }
}

/* For opens. Called without any locks. FsRtl does what the options say
 * (FILE_COMPLETE_IF_OPLOCKED and FILE_OPEN_REQUIRING_OPLOCK). */
NTSTATUS e4_oplock_open(e4_fcb* fcb, PIRP Irp) { return ask_and_wait(check_by_options, &fcb->oplock, Irp); }

/* Call this before Irp accesses the file, without holding any locks. This tells the holders of
 * oplocks if necessary, and waits for them if they might have changes of their own. Fails if the
 * request gets cancelled in the meantime. */
NTSTATUS e4_oplock_wait(e4_fcb* fcb, PIRP Irp) {
    NTSTATUS Status;

    if (!has_oplocks(fcb))
        return STATUS_SUCCESS;
    Status = ask_and_wait(check_by_options, &fcb->oplock, Irp);
    if (NT_SUCCESS(Status) && (fcb->vcb->flags & VCB_DISMOUNTED))
        Status = STATUS_VOLUME_DISMOUNTED;      /* this could have taken a long time */
    return NT_SUCCESS(Status) ? STATUS_SUCCESS : Status;
}

/* Does the same with the file's lock held, for a change. This doesn't wait for anybody. */
void e4_oplock_news(e4_fcb* fcb, PIRP Irp) {
    if (has_oplocks(fcb))
        FsRtlCheckOplockEx(&fcb->oplock, Irp, OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);
}

/* Called if an open has found the file in use, or for a rename that would replace it. If
 * somebody is only caching their handle, this asks them to close it. Returns true if it's worth
 * trying again. Called without any locks. */
bool e4_oplock_break_handle(e4_fcb* fcb, PIRP Irp, bool wait, bool* underway) {
    ask_fn ask;
    NTSTATUS Status;

    if (!has_oplocks(fcb))
        return false;
    if (FsRtlCurrentBatchOplock(&fcb->oplock))
        ask = FsRtlCheckOplockEx;
    else if (FsRtlCurrentOplockH(&fcb->oplock))
        ask = FsRtlOplockBreakH;
    else
        return false;
    Status = wait ? ask_and_wait(ask, &fcb->oplock, Irp)
                  : ask(&fcb->oplock, Irp, OPLOCK_FLAG_COMPLETE_IF_OPLOCKED, NULL, NULL, NULL);
    if (Status == STATUS_OPLOCK_BREAK_IN_PROGRESS)
        *underway = true;
    /* If the holder has closed its handle, e4_cleanup tells FsRtl about this with the lock held,
     * before it reduces the handle count. So wait for the lock. */
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    ExReleaseResourceLite(&fcb->main);
    return Status == STATUS_SUCCESS;
}

/* Handles FSCTL_REQUEST_OPLOCK and its older versions, as well as acknowledgements of a break.
 * This completes the IRP, or keeps it until the oplock is broken. */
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
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);   /* it has to be exactly one of these */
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
    e4_fcb_async_drain(fcb);    /* wait for writes in progress, so that the holder doesn't read outdated data */
    if (request) {
        /* A shared oplock is refused if there are any byte-range locks, and an exclusive one if
         * there are other handles. */
        count = FsRtlOplockIsSharedRequest(Irp) ? FsRtlAreThereCurrentOrInProgressFileLocks(&fcb->lock)
                                                : (ULONG)fcb->handles;
        Status = handle && e4_is_going(fcb, IoGetCurrentIrpStackLocation(Irp)->FileObject->FsContext2) ? STATUS_DELETE_PENDING
                 /* writes through a mapping don't break oplocks */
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
