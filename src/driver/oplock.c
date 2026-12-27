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
 * - The waiting is done here, not by FsRtl. If FsRtl waits for the holder of a level 1, batch or filter oplock, it goes on
 *   without its own lock, and if another oplock has been granted meanwhile, it changes that one without the lock and
 *   releases what it doesn't hold: Windows crashes (seen in Windows 11 24H2). With a routine to call it gives up instead,
 *   and is asked again.
 * - Directories have none: a client refreshes their listings by itself. */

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

/* What FsRtlCheckOplockEx doesn't look at: an open's options, whether it waits (FILE_COMPLETE_IF_OPLOCKED) and whether it
 * may break an oplock at all (FILE_OPEN_REQUIRING_OPLOCK) */
static NTSTATUS __stdcall check_by_options(POPLOCK oplock, PIRP Irp, ULONG flags, PVOID ctx,
                                           POPLOCK_WAIT_COMPLETE_ROUTINE done, POPLOCK_FS_PREPOST_IRP prepost) {
    UNREFERENCED_PARAMETER(flags);
    return FsRtlCheckOplock(oplock, Irp, ctx, done, prepost);
}

static VOID __stdcall holder_done(PVOID ctx, PIRP Irp) {
    UNREFERENCED_PARAMETER(Irp);
    KeSetEvent(ctx, IO_NO_INCREMENT, FALSE);
}

/* Asks FsRtl (check_by_options, FsRtlCheckOplockEx, FsRtlOplockBreakH) until there's nobody left to wait for.
 * With no lock held. */
static NTSTATUS ask_and_wait(ask_fn ask, POPLOCK oplock, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    KEVENT done;
    NTSTATUS Status;

    for (;;) {
        KeInitializeEvent(&done, NotificationEvent, FALSE);
        Status = ask(oplock, Irp, 0, &done, holder_done, NULL);
        if (Status != STATUS_PENDING)
            return Status;
        /* The program ends, or has cancelled the request: FsRtl gives the IRP back at once then. CancelSynchronousIo
         * does that by an APC to this thread and waits for it, so APCs must get through: no lock is held that they would
         * have to be kept off for. (For reads and writes the filter manager keeps them off all the same.) */
        FsRtlExitFileSystem();
        if (!NT_SUCCESS(FsRtlCancellableWaitForSingleObject(&done, NULL, Irp))) {
            IoCancelIrp(Irp);
            KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, NULL);
        }
        FsRtlEnterFileSystem();
        sl->Control &= ~SL_PENDING_RETURNED;    /* FsRtl marked it, but it's still ours, and answered as usual */
        if (!NT_SUCCESS(Irp->IoStatus.Status))
            return Irp->IoStatus.Status;
    }
}

/* An open, with no lock held: FsRtl does what its options say (FILE_COMPLETE_IF_OPLOCKED, FILE_OPEN_REQUIRING_OPLOCK) */
NTSTATUS e4_oplock_open(e4_fcb* fcb, PIRP Irp) { return ask_and_wait(check_by_options, &fcb->oplock, Irp); }

/* Before Irp gets at the file, with no lock held: who must know of it is told, and waited for if it may have
 * changes of its own. Fails if the request is cancelled meanwhile. */
NTSTATUS e4_oplock_wait(e4_fcb* fcb, PIRP Irp) {
    NTSTATUS Status;

    if (!has_oplocks(fcb))
        return STATUS_SUCCESS;
    Status = ask_and_wait(check_by_options, &fcb->oplock, Irp);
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
