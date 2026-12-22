/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The dispatch routine of mounted volumes: top-level IRP, exception handling, state
 * checks, routing. */

#include "winext4.h"

static bool needs_mounted(UCHAR major) {
    return major != IRP_MJ_CLEANUP && major != IRP_MJ_CLOSE && major != IRP_MJ_PNP && major != IRP_MJ_POWER;
}

static NTSTATUS route(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    switch (sl->MajorFunction) {
    case IRP_MJ_CREATE:
        return e4_fsd_create(vcb, Irp);
    case IRP_MJ_CLEANUP:
        return e4_cleanup(vcb, Irp);
    case IRP_MJ_CLOSE:
        return e4_close(vcb, Irp);
    case IRP_MJ_READ:
        return e4_fsd_read(vcb, Irp);
    case IRP_MJ_WRITE:
        return e4_fsd_write(vcb, Irp);
    case IRP_MJ_QUERY_INFORMATION:
        return e4_query_info(vcb, Irp);
    case IRP_MJ_SET_INFORMATION:
        return e4_set_info(vcb, Irp);
    case IRP_MJ_QUERY_VOLUME_INFORMATION:
        return e4_query_volume(vcb, Irp);
    case IRP_MJ_SET_VOLUME_INFORMATION:
        return e4_set_volume(vcb, Irp);
    case IRP_MJ_DIRECTORY_CONTROL:
        return e4_dir_control(vcb, Irp);
    case IRP_MJ_QUERY_EA:
        return e4_query_ea(vcb, Irp);
    case IRP_MJ_SET_EA:
        return e4_set_ea(vcb, Irp);
    case IRP_MJ_QUERY_SECURITY:
        return e4_query_security(vcb, Irp);
    case IRP_MJ_SET_SECURITY:
        return e4_set_security(vcb, Irp);
    case IRP_MJ_LOCK_CONTROL:
        return e4_lock_control(vcb, Irp);
    case IRP_MJ_FLUSH_BUFFERS:
        return e4_flush(vcb, Irp);
    case IRP_MJ_FILE_SYSTEM_CONTROL:
        if (sl->MinorFunction == IRP_MN_USER_FS_REQUEST || sl->MinorFunction == IRP_MN_KERNEL_CALL)
            return e4_user_fsctl(vcb, Irp);
        return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    case IRP_MJ_PNP:
        return e4_fsd_pnp(vcb, Irp);
    case IRP_MJ_SHUTDOWN:
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    case IRP_MJ_DEVICE_CONTROL:
        /* Volume IOCTLs go to the device under the file system, but only from a handle of the volume: a directory that
         * answers for its volume looks like a mount point (GetVolumePathName). */
        if (sl->FileObject && sl->FileObject->FsContext && !((e4_fcb*)sl->FileObject->FsContext)->is_volume)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(vcb->target, Irp);
    }
    return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static LONG filter(ULONG code) {
    /* the faults an FSD expects (bad user buffers, in-page errors); others still crash */
    return FsRtlIsNtstatusExpected(code) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

NTSTATUS e4_fsd_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    e4_vcb* vcb = DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;
    bool top = false;

    FsRtlEnterFileSystem();
    if (!IoGetTopLevelIrp()) {
        IoSetTopLevelIrp(Irp);
        top = true;
    }

    if ((vcb->flags & VCB_DISMOUNTED) && needs_mounted(sl->MajorFunction)) {
        Status = e4_complete(Irp, STATUS_VOLUME_DISMOUNTED, 0);
        goto out;
    }

    /* another card in the reader: the open starts over, and finds what is in it now */
    if (sl->MajorFunction == IRP_MJ_CREATE && !vcb->kdev.override_verify && e4_medium_lost(vcb)) {
        bool relative = sl->FileObject && sl->FileObject->RelatedFileObject;

        Status = relative ? e4_complete(Irp, STATUS_VOLUME_DISMOUNTED, 0) : e4_complete(Irp, STATUS_REPARSE, IO_REMOUNT);
        goto out;
    }

    __try {
        LONG64 t0 = e4_perf_now();
        UCHAR major = sl->MajorFunction;
        Status = route(vcb, Irp);
        if (major < WINEXT4_PERF_MAJORS)
            e4_perf_add(&g_e4.irp_count[major], &g_e4.irp_ticks[major], t0);
    } __except (filter(GetExceptionCode())) {
        Status = GetExceptionCode();
        DBG("exception %08lx in major %u\n", Status, sl->MajorFunction);
        e4_complete(Irp, Status, 0);
    }

out:
    if (top)
        IoSetTopLevelIrp(NULL);
    FsRtlExitFileSystem();
    return Status;
}

/* an MDL's system address; a mapping that fails where the thread may wait is tried again
 * for 0.1 s (system PTEs short for a moment, or Driver Verifier's low-resources simulation,
 * don't fail the request at once) */
void* e4_mdl_address(PMDL mdl) {
    ULONG tries = 0;
    void* va;

    while (!(va = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute))) {
        if (KeGetCurrentIrql() > APC_LEVEL || ++tries >= 10)
            return NULL;
        e4_os_sleep_ms(10);
    }
    return va;
}

/* the caller's buffer: through the MDL when there is one (the volume device does direct
 * I/O), else the user address, which the caller must touch inside __try */
void* e4_user_buffer(PIRP Irp) {
    if (Irp->MdlAddress)
        return e4_mdl_address(Irp->MdlAddress);
    return Irp->UserBuffer;
}
