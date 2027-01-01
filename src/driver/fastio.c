/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Fast I/O (cached reads, writes and attribute queries without an IRP), byte-range locks and
 * flushing. */

#include "winext4.h"
#include "ondisk.h"

/* Named streams always use IRPs. */
static e4_fcb* fast_fcb(PFILE_OBJECT fo) {
    e4_fcb* fcb = fo ? fo->FsContext : NULL;

    if (!fcb || fcb->type != E4_NODE_FCB || fcb->base || (fcb->vcb->flags & VCB_DISMOUNTED))
        return NULL;
    return fcb;
}

static BOOLEAN __stdcall fast_io_check_if_possible(PFILE_OBJECT fo, PLARGE_INTEGER off, ULONG len, BOOLEAN wait,
                                                    ULONG key, BOOLEAN read, PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(wait);
    UNREFERENCED_PARAMETER(iosb);
    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir)
        return FALSE;
    if (read)
        return FsRtlFastCheckLockForRead(&fcb->lock, off, &(LARGE_INTEGER){ .QuadPart = len }, key, fo, PsGetCurrentProcess());
    if (FsRtlCurrentOplock(&fcb->oplock) || (fcb->vcb->flags & VCB_READONLY) || (fo->Flags & FO_WRITE_THROUGH) ||
        fcb->sparse || fcb->attr.encrypted ||
        (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_VERITY_FL | E4_APPEND_FL | E4_INLINE_DATA_FL)))
        return FALSE;
    if (off->QuadPart < 0 || (uint64_t)off->QuadPart + len > (uint64_t)fcb->header.FileSize.QuadPart ||
        (uint64_t)off->QuadPart + len > fcb->alloc_valid_end)
        return FALSE;
    return FsRtlFastCheckLockForWrite(&fcb->lock, off, &(LARGE_INTEGER){ .QuadPart = len }, key, fo, PsGetCurrentProcess());
}

static BOOLEAN __stdcall fast_query_basic(PFILE_OBJECT fo, BOOLEAN wait, PFILE_BASIC_INFORMATION b, PIO_STATUS_BLOCK iosb,
                                          PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || !wait)
        return FALSE;
    FsRtlEnterFileSystem();
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    RtlZeroMemory(b, sizeof(*b));
    b->CreationTime.QuadPart = e4_nt_time(fcb->attr.has_crtime ? &fcb->attr.crtime : &fcb->attr.mtime);
    b->LastAccessTime.QuadPart = e4_nt_time(&fcb->attr.atime);
    b->LastWriteTime.QuadPart = e4_fcb_mtime(fcb);
    b->ChangeTime.QuadPart = e4_fcb_ctime(fcb);
    b->FileAttributes = e4_fcb_attributes(fcb, fo->FsContext2);
    ExReleaseResourceLite(&fcb->main);
    FsRtlExitFileSystem();
    iosb->Status = STATUS_SUCCESS;
    iosb->Information = sizeof(*b);
    return TRUE;
}

static BOOLEAN __stdcall fast_query_standard(PFILE_OBJECT fo, BOOLEAN wait, PFILE_STANDARD_INFORMATION s,
                                             PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || !wait)
        return FALSE;
    FsRtlEnterFileSystem();
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    RtlZeroMemory(s, sizeof(*s));
    if (!fcb->is_dir) {
        s->EndOfFile.QuadPart = (LONGLONG)e4_fcb_shown_size(fcb);
        s->AllocationSize.QuadPart = (LONGLONG)e4_fcb_shown_space(fcb);
    }
    s->NumberOfLinks = e4_fcb_links(fcb);
    s->DeletePending = e4_is_going(fcb, fo->FsContext2);
    s->Directory = fcb->is_dir || fcb->leads_to_folder;
    ExReleaseResourceLite(&fcb->main);
    FsRtlExitFileSystem();
    iosb->Status = STATUS_SUCCESS;
    iosb->Information = sizeof(*s);
    return TRUE;
}

static BOOLEAN __stdcall fast_query_network_open(PFILE_OBJECT fo, BOOLEAN wait, PFILE_NETWORK_OPEN_INFORMATION n,
                                                 PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    FILE_BASIC_INFORMATION b;
    FILE_STANDARD_INFORMATION s;

    if (!fast_query_basic(fo, wait, &b, iosb, dev) || !fast_query_standard(fo, wait, &s, iosb, dev))
        return FALSE;
    RtlZeroMemory(n, sizeof(*n));
    n->CreationTime = b.CreationTime;
    n->LastAccessTime = b.LastAccessTime;
    n->LastWriteTime = b.LastWriteTime;
    n->ChangeTime = b.ChangeTime;
    n->AllocationSize = s.AllocationSize;
    n->EndOfFile = s.EndOfFile;
    n->FileAttributes = b.FileAttributes;
    iosb->Information = sizeof(*n);
    return TRUE;
}

static BOOLEAN __stdcall fast_read(PFILE_OBJECT fo, PLARGE_INTEGER off, ULONG len, BOOLEAN wait, ULONG key, PVOID buf,
                                   PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    LONG64 t0 = e4_perf_now();
    BOOLEAN r;

    if (!fcb || !fcb->inode || fcb->is_dir || fcb->attr.encrypted)
        return FALSE;
    r = FsRtlCopyRead(fo, off, len, wait, key, buf, iosb, dev);
    e4_perf_add(&g_e4.fast_count[0], &g_e4.fast_ticks[0], t0);
    return r;
}

/* Whether a write can go directly to the cache, i.e. if it's within the file's size and doesn't
 * need any new blocks. */
static bool plain_write(e4_fcb* fcb, PFILE_OBJECT fo, const LARGE_INTEGER* off, ULONG len) {
    uint64_t end = (uint64_t)off->QuadPart + len;

    return !fcb->sparse && !fcb->deleted && !(fcb->vcb->flags & VCB_READONLY) &&
           !(fo->Flags & (FO_WRITE_THROUGH | FO_NO_INTERMEDIATE_BUFFERING)) &&
           !fcb->attr.encrypted &&
           !(fcb->attr.flags & (E4_IMMUTABLE_FL | E4_VERITY_FL | E4_APPEND_FL | E4_INLINE_DATA_FL)) &&
           off->QuadPart >= 0 && end <= (uint64_t)fcb->header.FileSize.QuadPart && end <= fcb->alloc_valid_end;
}

/* This is like FsRtlCopyWrite, but checks our own conditions while holding the file's lock. If
 * we checked them without the lock, somebody could truncate the file or punch a hole straight
 * after, and the data wouldn't have any blocks. */
static BOOLEAN __stdcall fast_write(PFILE_OBJECT fo, PLARGE_INTEGER off, ULONG len, BOOLEAN wait, ULONG key, PVOID buf,
                                    PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);
    LARGE_INTEGER n;
    LONG64 t0;
    BOOLEAN r = FALSE;
    NTSTATUS Status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir || !len || !fo->PrivateCacheMap || IoGetTopLevelIrp() ||
        !plain_write(fcb, fo, off, len) || !CcCanIWrite(fo, len, wait, FALSE))
        return FALSE;
    t0 = e4_perf_now();
    n.QuadPart = len;
    FsRtlEnterFileSystem();
    if (ExAcquireResourceSharedLite(&fcb->main, wait)) {
        /* If this has to break an oplock, use an IRP instead. No new oplock can be granted while
         * we hold this lock. */
        if (fo->PrivateCacheMap && plain_write(fcb, fo, off, len) && !FsRtlCurrentOplock(&fcb->oplock) &&
            FsRtlFastCheckLockForWrite(&fcb->lock, off, &n, key, fo, IoGetCurrentProcess())) {
            IoSetTopLevelIrp((PIRP)FSRTL_FAST_IO_TOP_LEVEL_IRP);
            __try {
                r = CcCopyWrite(fo, off, len, wait, buf);
            } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER
                                                                    : EXCEPTION_CONTINUE_SEARCH) {
                r = FALSE;      /* let the IRP return the error */
            }
            IoSetTopLevelIrp(NULL);
        }
        ExReleaseResourceLite(&fcb->main);
    }
    if (r && fcb->vcb->quick_removal)
        Status = e4_write_behind(fcb, fo, (uint64_t)off->QuadPart, len);
    FsRtlExitFileSystem();
    if (r) {
        e4_count_cached(len);
        e4_note_write(fcb, fo);
        if (NT_SUCCESS(Status))
            fo->CurrentByteOffset.QuadPart = off->QuadPart + len;
        iosb->Status = Status;
        iosb->Information = NT_SUCCESS(Status) ? len : 0;
    }
    e4_perf_add(&g_e4.fast_count[1], &g_e4.fast_ticks[1], t0);
    return r;
}

static BOOLEAN __stdcall fast_lock(PFILE_OBJECT fo, PLARGE_INTEGER off, PLARGE_INTEGER len, PEPROCESS proc, ULONG key,
                                   BOOLEAN fail_immediately, BOOLEAN exclusive, PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);
    BOOLEAN r;

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir)
        return FALSE;
    /* A byte-range lock has to break read caching, so use an IRP. */
    if (FsRtlCurrentOplock(&fcb->oplock))
        return FALSE;
    FsRtlEnterFileSystem();
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    r = FsRtlFastLock(&fcb->lock, fo, off, len, proc, key, fail_immediately, exclusive, iosb, NULL, FALSE);
    if (r)
        e4_fast_io_update(fcb);
    ExReleaseResourceLite(&fcb->main);
    FsRtlExitFileSystem();
    return r;
}

static BOOLEAN __stdcall fast_unlock_single(PFILE_OBJECT fo, PLARGE_INTEGER off, PLARGE_INTEGER len, PEPROCESS proc,
                                            ULONG key, PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir)
        return FALSE;
    iosb->Information = 0;
    iosb->Status = FsRtlFastUnlockSingle(&fcb->lock, fo, off, len, proc, key, NULL, FALSE);
    e4_fast_io_update(fcb);
    return TRUE;
}

static BOOLEAN __stdcall fast_unlock_all(PFILE_OBJECT fo, PEPROCESS proc, PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir)
        return FALSE;
    iosb->Information = 0;
    iosb->Status = FsRtlFastUnlockAll(&fcb->lock, fo, proc, NULL);
    e4_fast_io_update(fcb);
    return TRUE;
}

static BOOLEAN __stdcall fast_unlock_all_by_key(PFILE_OBJECT fo, PVOID proc, ULONG key, PIO_STATUS_BLOCK iosb,
                                                PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    UNREFERENCED_PARAMETER(dev);
    if (!fcb || !fcb->inode || fcb->is_dir)
        return FALSE;
    iosb->Information = 0;
    iosb->Status = FsRtlFastUnlockAllByKey(&fcb->lock, fo, proc, key, NULL);
    e4_fast_io_update(fcb);
    return TRUE;
}

static BOOLEAN __stdcall fast_mdl_read(PFILE_OBJECT fo, PLARGE_INTEGER off, ULONG len, ULONG key, PMDL* mdl,
                                       PIO_STATUS_BLOCK iosb, PDEVICE_OBJECT dev) {
    e4_fcb* fcb = fast_fcb(fo);

    if (!fcb || !fcb->inode || fcb->is_dir || fcb->attr.encrypted)
        return FALSE;
    return FsRtlMdlReadDev(fo, off, len, key, mdl, iosb, dev);
}

/* Called when somebody is about to create a section for the file or flush it. We lock the file
 * for this, as Windows would by default. If the section can be written to, it needs blocks, see
 * e4_alloc_grown. */
static NTSTATUS NTAPI acquire_for_section(PFS_FILTER_CALLBACK_DATA data, PVOID* context) {
    PFSRTL_COMMON_FCB_HEADER header = data->FileObject->FsContext;
    ULONG protection = data->Parameters.AcquireForSectionSynchronization.PageProtection;
    e4_fcb* fcb = fast_fcb(data->FileObject);
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(context);
    if (header && header->Resource)
        ExAcquireResourceExclusiveLite(header->Resource, TRUE);
    if (fcb && data->Parameters.AcquireForSectionSynchronization.SyncType == SyncTypeCreateSection)
        e4_before_section(fcb);
    if (fcb && data->Parameters.AcquireForSectionSynchronization.SyncType == SyncTypeCreateSection &&
        (protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE))) {
        Status = e4_alloc_grown(fcb);
        if (!NT_SUCCESS(Status)) {
            ExReleaseResourceLite(header->Resource);
            return Status;
        }
    }
    return STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY;
}

static void __stdcall release_for_section(PFILE_OBJECT fo) {
    PFSRTL_COMMON_FCB_HEADER header = fo->FsContext;

    if (header && header->Resource)
        ExReleaseResourceLite(header->Resource);
}

NTSTATUS e4_section_init(PDRIVER_OBJECT DriverObject) {
    FS_FILTER_CALLBACKS callbacks;

    RtlZeroMemory(&callbacks, sizeof(callbacks));
    callbacks.SizeOfFsFilterCallbacks = sizeof(callbacks);
    callbacks.PreAcquireForSectionSynchronization = acquire_for_section;
    return FsRtlRegisterFileSystemFilterCallbacks(DriverObject, &callbacks);
}

void e4_fastio_init(void) {
    FAST_IO_DISPATCH* f = &g_e4.fast_io;

    RtlZeroMemory(f, sizeof(*f));
    f->SizeOfFastIoDispatch = sizeof(*f);
    f->FastIoCheckIfPossible = fast_io_check_if_possible;
    f->FastIoRead = fast_read;
    f->FastIoWrite = fast_write;
    f->FastIoQueryBasicInfo = fast_query_basic;
    f->FastIoQueryStandardInfo = fast_query_standard;
    f->FastIoQueryNetworkOpenInfo = fast_query_network_open;
    f->FastIoQueryOpen = e4_fast_query_open;
    f->FastIoLock = fast_lock;
    f->FastIoUnlockSingle = fast_unlock_single;
    f->FastIoUnlockAll = fast_unlock_all;
    f->FastIoUnlockAllByKey = fast_unlock_all_by_key;
    f->MdlRead = fast_mdl_read;
    f->MdlReadComplete = FsRtlMdlReadCompleteDev;
    f->ReleaseFileForNtCreateSection = release_for_section;
    e4_cc_init();
}

/* ------------------------------------------------------------------------
 * IRP_MJ_LOCK_CONTROL
 * ------------------------------------------------------------------------ */

NTSTATUS e4_lock_control(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(vcb);
    if (!fcb || fcb->type != E4_NODE_FCB || !e4_file_of(fcb)->inode || fcb->is_dir)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (sl->MinorFunction == IRP_MN_LOCK) {
        Status = e4_oplock_wait(fcb, Irp);
        if (!NT_SUCCESS(Status))
            return e4_complete(Irp, Status, 0);
    }
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    if (sl->MinorFunction == IRP_MN_LOCK)
        e4_oplock_news(fcb, Irp);
    Status = FsRtlProcessFileLock(&fcb->lock, Irp, NULL);   /* this completes the IRP */
    e4_fast_io_update(fcb);
    ExReleaseResourceLite(&fcb->main);
    return Status;
}
