/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CLEANUP (the last handle of a file object is closed) and IRP_MJ_CLOSE (the
 * file object goes away). */

#include "winext4.h"

NTSTATUS e4_cleanup(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_SUCCESS, 0);

    if (ccb && ccb->dasd)
        e4_unlock_on_cleanup(vcb, fo);
    if (fcb->is_dir)
        FsRtlNotifyCleanup(vcb->notify_sync, &vcb->notify_list, ccb);
    else if (!fcb->is_volume)
        FsRtlFastUnlockAll(&fcb->lock, fo, IoGetRequestorProcess(Irp), NULL);

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    IoRemoveShareAccess(fo, &fcb->share);
    fcb->handles--;
    if (!fcb->is_dir && !fcb->is_volume)
        CcUninitializeCacheMap(fo, NULL, NULL);
    ExReleaseResourceLite(&fcb->main);

    fo->Flags |= FO_CLEANUP_COMPLETE;
    InterlockedDecrement(&vcb->open_handles);
    return e4_complete(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS e4_close(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_SUCCESS, 0);

    fo->FsContext = fo->FsContext2 = NULL;
    e4_ccb_free(ccb);
    e4_fcb_put(fcb);
    e4_complete(Irp, STATUS_SUCCESS, 0);
    /* last: this may free the VCB */
    if (InterlockedDecrement(&vcb->open_files) == 0)
        e4_vcb_check_free(vcb);
    return STATUS_SUCCESS;
}
