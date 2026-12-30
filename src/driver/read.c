/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_READ. For writes see write.c. Cached reads use the cache manager. Its paging reads and
 * any non-cached reads use the core (e4_read), which handles extents, holes, inline data, and
 * blocks which were replayed from the journal in memory only. Reads of the volume itself go to
 * the lower device. */

#include "winext4.h"
#include "ondisk.h"

static NTSTATUS fwd_done(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* I/O to the volume itself (DASD). This goes directly to the device and is synchronous. */
NTSTATUS e4_volume_io(e4_vcb* vcb, PIRP Irp, bool write) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    LARGE_INTEGER off = write ? sl->Parameters.Write.ByteOffset : sl->Parameters.Read.ByteOffset;
    ULONG len = write ? sl->Parameters.Write.Length : sl->Parameters.Read.Length;
    uint64_t size = (uint64_t)vcb->volume_fcb->header.FileSize.QuadPart;
    PIO_STACK_LOCATION next;
    KEVENT ev;
    NTSTATUS Status;

    if (write && !(vcb->flags & (VCB_LOCKED | VCB_DISMOUNTED)))
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (off.LowPart == FILE_USE_FILE_POINTER_POSITION && off.HighPart == -1)
        off = fo->CurrentByteOffset;
    if (off.QuadPart < 0 || (off.QuadPart | len) & (vcb->kdev.sector - 1))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if ((uint64_t)off.QuadPart >= size)
        return e4_complete(Irp, write ? STATUS_INVALID_PARAMETER : STATUS_END_OF_FILE, 0);
    if (len > size - (uint64_t)off.QuadPart)
        len = (ULONG)(size - (uint64_t)off.QuadPart);
    /* This is something like a format utility or filesystem checker, writing to a locked volume.
     * From now on we can't write anything ourselves, not even when dismounting. The volume goes
     * away when it's unlocked. */
    if (write && !(vcb->flags & (VCB_RAW | VCB_DISMOUNTED))) {
        e4_abandon(vcb->fs, "the volume is being overwritten");
        e4_vcb_set(vcb, VCB_RAW | VCB_READONLY);
    }

    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    IoCopyCurrentIrpStackLocationToNext(Irp);
    next = IoGetNextIrpStackLocation(Irp);
    if (write) {
        next->Parameters.Write.ByteOffset = off;
        next->Parameters.Write.Length = len;
    } else {
        next->Parameters.Read.ByteOffset = off;
        next->Parameters.Read.Length = len;
    }
    next->FileObject = NULL;
    IoSetCompletionRoutine(Irp, fwd_done, &ev, TRUE, TRUE, TRUE);
    Status = IoCallDriver(vcb->target, Irp);
    if (Status == STATUS_PENDING)
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
    Status = Irp->IoStatus.Status;
    if (NT_SUCCESS(Status) && (fo->Flags & FO_SYNCHRONOUS_IO) && !(Irp->Flags & IRP_PAGING_IO))
        fo->CurrentByteOffset.QuadPart = off.QuadPart + (LONGLONG)Irp->IoStatus.Information;
    IoCompleteRequest(Irp, IO_DISK_INCREMENT);
    return Status;
}

/* Handles non-cached and paging reads. */
static NTSTATUS read_direct(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, PFILE_OBJECT fo, uint64_t off, ULONG len, bool paging,
                            ULONG_PTR* info, bool* main_locked) {
    uint8_t* buf = NULL;
    size_t done = 0;
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    ULONG n;
    int err;

    if (!paging && ((off | len) & (vcb->kdev.sector - 1)))
        return STATUS_INVALID_PARAMETER;
    if (off >= size)
        return STATUS_END_OF_FILE;
    if (!Irp->MdlAddress)
        return STATUS_INVALID_PARAMETER;

    n = (ULONG)min((uint64_t)len, size - off);
    /* Non-cached reads have to return what others have written to the cache, so flush that
     * first. */
    if (!paging && fcb->sop.DataSectionObject) {
        IO_STATUS_BLOCK iosb;
        LARGE_INTEGER lo;

        lo.QuadPart = (LONGLONG)off;
        CcFlushCache(&fcb->sop, &lo, n, &iosb);
        if (!NT_SUCCESS(iosb.Status))
            return iosb.Status;
    }

    /* Fast path for block-aligned reads of regular files. We pass on the caller's locked MDL
     * using IoBuildPartialMdl, without having to map it or lock its pages again. This isn't
     * possible for inline data, or if a read-only mount has replayed journal blocks in memory. */
    uint32_t bs = vcb->block_size;
    if (!e4_read_needs_core(fcb->inode) && (off & (bs - 1)) == 0 && n >= bs) {
        struct e4_attr attr;
        e4_ilock_shared(fcb->inode);
        e4_getattr(fcb->inode, &attr);
        uint64_t disk_avail = off < attr.size ? min((uint64_t)n, attr.size - off) : 0;
        ULONG whole = (ULONG)(disk_avail & ~(uint64_t)(bs - 1));
        if (whole >= bs) {
            uint32_t bbits = e4_block_bits(vcb);
            /* Overlapped direct reads and paging reads can be asynchronous, if the whole range
             * is in E4_MAP_DATA extents. */
            if (whole == len && (paging || !(fo->Flags & FO_SYNCHRONOUS_IO))) {
                e4_io_run runs[E4_MAX_ASYNC_RUNS];
                ULONG nruns = 0, apos = 0;
                bool pure_data = true;
                int berr = 0;
                while (apos < whole) {
                    struct e4_map m;
                    uint32_t lb = (uint32_t)((off + apos) >> bbits);
                    uint32_t want = (whole - apos) >> bbits;
                    berr = e4_bmap(fcb->inode, lb, want, &m);
                    if (berr) {
                        pure_data = false;
                        break;
                    }
                    if (m.kind != E4_MAP_DATA || m.len == 0) {
                        pure_data = false;
                        break;
                    }
                    ULONG step = min(m.len, want) << bbits;
                    uint64_t doff = m.pblk << bbits;
                    ULONG moff = apos;
                    while (step) {
                        if (nruns >= E4_MAX_ASYNC_RUNS) {
                            pure_data = false;
                            break;
                        }
                        ULONG chunk = min(step, (ULONG)E4_IO_CHUNK);
                        runs[nruns].disk_off = doff;
                        runs[nruns].mdl_off = moff;
                        runs[nruns].len = chunk;
                        nruns++;
                        doff += chunk;
                        moff += chunk;
                        step -= chunk;
                    }
                    if (!pure_data)
                        break;
                    apos += min(m.len, want) << bbits;
                }
                if (berr) {
                    e4_iunlock(fcb->inode);
                    return e4_status(berr);
                }
                if (pure_data && nruns > 0) {
                    e4_fcb_async_begin(fcb);
                    e4_iunlock(fcb->inode);
                    if (*main_locked) {
                        ExReleaseResourceLite(&fcb->main);
                        *main_locked = false;
                    }
                    NTSTATUS ast = e4_kdev_mdl_io_async(&vcb->kdev, fcb, Irp, fo, IRP_MJ_READ, runs, nruns, off, len,
                                                        paging ? len : n, false, false);
                    if (ast == STATUS_PENDING)
                        return STATUS_PENDING;
                    e4_fcb_async_end(fcb);
                    return ast;
                }
            }
            ULONG pos = 0;
            NTSTATUS st = STATUS_SUCCESS;
            while (pos < whole) {
                struct e4_map m;
                uint32_t lb = (uint32_t)((off + pos) >> bbits);
                uint32_t want = (whole - pos) >> bbits;
                err = e4_bmap(fcb->inode, lb, want, &m);
                if (err) {
                    st = e4_status(err);
                    break;
                }
                ULONG step = min(m.len, want) << bbits;
                if (m.kind == E4_MAP_DATA) {
                    st = e4_kdev_mdl_io(&vcb->kdev, IRP_MJ_READ, m.pblk << bbits, Irp->MdlAddress, pos, step);
                    if (!NT_SUCCESS(st))
                        break;
                } else {
                    if (!buf) {
                        buf = e4_mdl_address(Irp->MdlAddress);
                        if (!buf) {
                            st = STATUS_INSUFFICIENT_RESOURCES;
                            break;
                        }
                    }
                    RtlZeroMemory(buf + pos, step);
                }
                pos += step;
            }
            if (NT_SUCCESS(st) && pos < n) {
                /* Use e4_read for a partial block at the end, if there is one. */
                if (!buf)
                    buf = e4_mdl_address(Irp->MdlAddress);
                if (!buf)
                    st = STATUS_INSUFFICIENT_RESOURCES;
                else {
                    size_t tail_done = 0;
                    err = e4_read(fcb->inode, off + pos, buf + pos, n - pos, &tail_done);
                    if (err)
                        st = e4_status(err);
                    else
                        pos += (ULONG)tail_done;
                }
            }
            e4_iunlock(fcb->inode);
            if (!NT_SUCCESS(st))
                return st;
            if (pos < len) {
                if (!buf) {
                    buf = e4_mdl_address(Irp->MdlAddress);
                    if (!buf)
                        return STATUS_INSUFFICIENT_RESOURCES;
                }
                RtlZeroMemory(buf + pos, len - pos);
            }
            *info = paging ? len : n;
            return STATUS_SUCCESS;
        }
        e4_iunlock(fcb->inode);
    }

    buf = e4_mdl_address(Irp->MdlAddress);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;

    e4_ilock_shared(fcb->inode);
    err = e4_read(fcb->inode, off, buf, n, &done);
    e4_iunlock(fcb->inode);
    if (err)
        return e4_status(err);
    if (done < len)
        RtlZeroMemory(buf + done, len - done);
    /* The memory manager needs whole pages, while a non-cached read returns the bytes up to the
     * end of the file. Anything between the size on disk and the one seen by Windows is for
     * cached data that hasn't been written yet, and reads as zeroes. */
    *info = paging ? len : n;
    return STATUS_SUCCESS;
}

struct direct_req {
    PIO_WORKITEM wi;
    e4_vcb* vcb;
    PIRP Irp;
    e4_direct_fn fn;
};

static void __stdcall direct_work(PDEVICE_OBJECT dev, PVOID ctx) {
    struct direct_req* q = ctx;

    UNREFERENCED_PARAMETER(dev);
    FsRtlEnterFileSystem();
    IoSetTopLevelIrp(q->Irp);
    if (q->vcb->flags & VCB_DISMOUNTED)     /* this happened after it was posted */
        e4_complete(q->Irp, STATUS_VOLUME_DISMOUNTED, 0);
    else
        (void)q->fn(q->vcb, q->Irp);
    IoSetTopLevelIrp(NULL);
    FsRtlExitFileSystem();
    IoFreeWorkItem(q->wi);
    e4_free(q);
}

bool e4_post_direct(e4_vcb* vcb, PIRP Irp, e4_direct_fn fn) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    struct direct_req* q;

    /* Only do this for overlapped non-cached I/O, if the file already has direct I/O in
     * progress, i.e. if a program is queueing up requests. */
    if (!fcb || fcb->type != E4_NODE_FCB || fcb->is_volume || !(Irp->Flags & IRP_NOCACHE) ||
        (Irp->Flags & IRP_PAGING_IO) || (fo->Flags & FO_SYNCHRONOUS_IO) || (sl->MinorFunction & IRP_MN_MDL) ||
        !Irp->MdlAddress || fcb->async_io == 0)
        return false;
    q = e4_alloc(NonPagedPoolNx, sizeof(*q));
    if (!q)
        return false;
    q->wi = IoAllocateWorkItem(vcb->vdo);
    if (!q->wi) {
        e4_free(q);
        return false;
    }
    q->vcb = vcb;
    q->Irp = Irp;
    q->fn = fn;
    IoMarkIrpPending(Irp);
    IoQueueWorkItem(q->wi, direct_work, DelayedWorkQueue, q);
    return true;
}

static NTSTATUS read_irp(e4_vcb* vcb, PIRP Irp);

/* Sending a request to the disk and handling its completion takes up time on the CPU that sends
 * it. If a program has many unbuffered requests in progress from a single thread, all of this
 * would happen on the same CPU. So if there are already requests in progress, we send further
 * ones from worker threads. */
NTSTATUS e4_fsd_read(e4_vcb* vcb, PIRP Irp) {
    e4_fcb* fcb = e4_named_stream(Irp);

    if (Irp->Flags & (IRP_PAGING_IO | IRP_NOCACHE)) {
        e4_statistics* s = e4_statistics_here(vcb);

        InterlockedIncrement(&s->reads);
        InterlockedAdd(&s->read_bytes, (LONG)IoGetCurrentIrpStackLocation(Irp)->Parameters.Read.Length);
    }
    if (fcb)
        return e4_stream_read(fcb, Irp);
    if (e4_post_direct(vcb, Irp, read_irp))
        return STATUS_PENDING;
    return read_irp(vcb, Irp);
}

/* Locks the file for a cached read. For the handle's first one this also creates its cache map. */
static NTSTATUS lock_cached(e4_fcb* fcb, PFILE_OBJECT fo, LARGE_INTEGER off) {
    NTSTATUS Status = STATUS_SUCCESS;

    if (fo->PrivateCacheMap) {
        ExAcquireResourceSharedLite(&fcb->main, TRUE);
        return STATUS_SUCCESS;
    }
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    if (off.QuadPart < fcb->header.FileSize.QuadPart)
        Status = e4_init_cache(fcb, fo);
    ExConvertExclusiveToSharedLite(&fcb->main);
    return Status;
}

/* Reads using the cache. Called with main held shared, see lock_cached. */
static NTSTATUS read_cached(e4_fcb* fcb, PIRP Irp, LARGE_INTEGER off, ULONG len, ULONG_PTR* info) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;

    if ((uint64_t)off.QuadPart >= size)
        return STATUS_END_OF_FILE;
    if (len > size - (uint64_t)off.QuadPart)
        len = (ULONG)(size - (uint64_t)off.QuadPart);
    /* The cache manager raises an exception if the buffer is invalid or there's an I/O error,
     * and we still have to release our lock. */
    __try {
        if (sl->MinorFunction & IRP_MN_MDL)
            CcMdlRead(fo, &off, len, &Irp->MdlAddress, &Irp->IoStatus);
        else {
            void* buf = e4_user_buffer(Irp);

            if (!buf)
                return STATUS_INSUFFICIENT_RESOURCES;
            /* Always wait. This means that an asynchronous request can block its caller for a
             * bit. */
            if (!CcCopyRead(fo, &off, len, TRUE, buf, &Irp->IoStatus))
                return STATUS_UNSUCCESSFUL;
        }
        *info = Irp->IoStatus.Information;
        return Irp->IoStatus.Status;
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return GetExceptionCode();
    }
}

/* Checks whether this is a valid read for the file. */
static NTSTATUS check_read(e4_fcb* fcb, LARGE_INTEGER off) {
    if (!fcb->inode)
        return STATUS_FILE_DELETED;
    if ((fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_DEVICE_REQUEST;       /* directories, symlinks and devices */
    if (fcb->attr.encrypted)
        return STATUS_ACCESS_DENIED;
    return off.QuadPart < 0 ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

static NTSTATUS read_irp(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    LARGE_INTEGER off = sl->Parameters.Read.ByteOffset;
    ULONG len = sl->Parameters.Read.Length, tries = 0;
    bool paging = (Irp->Flags & IRP_PAGING_IO) != 0;
    bool nocache = (Irp->Flags & IRP_NOCACHE) != 0;
    ULONG_PTR info;
    NTSTATUS Status;
    bool locked;

    if (sl->MinorFunction & IRP_MN_COMPLETE) {
        CcMdlReadComplete(fo, Irp->MdlAddress);
        Irp->MdlAddress = NULL;
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    }
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (fcb->is_volume)
        return e4_volume_io(vcb, Irp, false);
    if (off.LowPart == FILE_USE_FILE_POINTER_POSITION && off.HighPart == -1)
        off = fo->CurrentByteOffset;
    Status = check_read(fcb, len ? off : (LARGE_INTEGER){ 0 });
    if (!NT_SUCCESS(Status) || len == 0)
        return e4_complete(Irp, Status, 0);

    if (!paging) {
        Status = e4_oplock_wait(fcb, Irp);
        if (NT_SUCCESS(Status) && !FsRtlCheckLockForReadAccess(&fcb->lock, Irp))
            Status = STATUS_FILE_LOCK_CONFLICT;
        if (!NT_SUCCESS(Status))
            return e4_complete(Irp, Status, 0);
    }

    do {
        info = 0;
        locked = !paging;
        Status = STATUS_SUCCESS;
        if (locked && !nocache)
            Status = lock_cached(fcb, fo, off);
        else if (locked)
            ExAcquireResourceSharedLite(&fcb->main, TRUE);
        if (!NT_SUCCESS(Status)) {
        } else if (nocache || paging) {
            Status = read_direct(vcb, fcb, Irp, fo, (uint64_t)off.QuadPart, len, paging, &info, &locked);
            if (Status == STATUS_PENDING)
                return STATUS_PENDING;
        } else
            Status = read_cached(fcb, Irp, off, len, &info);
        if (NT_SUCCESS(Status) && !paging) {
            if (fo->Flags & FO_SYNCHRONOUS_IO)
                fo->CurrentByteOffset.QuadPart = off.QuadPart + (LONGLONG)info;
            if (!nocache)
                fo->Flags |= FO_FILE_FAST_IO_READ;
        }
        if (locked)
            ExReleaseResourceLite(&fcb->main);
    } while (!paging && e4_cant_wait_retry(Status, &tries, fcb->ino, "reading"));
    return e4_complete(Irp, Status, NT_SUCCESS(Status) ? info : 0);
}

/* ------------------------------------------------------------------------
 * Cache manager callbacks
 * ------------------------------------------------------------------------ */

static BOOLEAN __stdcall acquire_for_lazy_write(PVOID ctx, BOOLEAN wait) {
    e4_fcb* fcb = ctx;

    if (!ExAcquireResourceSharedLite(&fcb->paging, wait))
        return FALSE;
    IoSetTopLevelIrp((PIRP)FSRTL_CACHE_TOP_LEVEL_IRP);
    return TRUE;
}

static void __stdcall release_from_lazy_write(PVOID ctx) {
    e4_fcb* fcb = ctx;

    IoSetTopLevelIrp(NULL);
    ExReleaseResourceLite(&fcb->paging);
}

static BOOLEAN __stdcall acquire_for_read_ahead(PVOID ctx, BOOLEAN wait) {
    e4_fcb* fcb = ctx;

    if (!ExAcquireResourceSharedLite(&fcb->main, wait))
        return FALSE;
    IoSetTopLevelIrp((PIRP)FSRTL_CACHE_TOP_LEVEL_IRP);
    return TRUE;
}

static void __stdcall release_from_read_ahead(PVOID ctx) {
    e4_fcb* fcb = ctx;

    IoSetTopLevelIrp(NULL);
    ExReleaseResourceLite(&fcb->main);
}

NTSTATUS e4_cc_init(void) {
    g_e4.cc_callbacks.AcquireForLazyWrite = acquire_for_lazy_write;
    g_e4.cc_callbacks.ReleaseFromLazyWrite = release_from_lazy_write;
    g_e4.cc_callbacks.AcquireForReadAhead = acquire_for_read_ahead;
    g_e4.cc_callbacks.ReleaseFromReadAhead = release_from_read_ahead;
    return STATUS_SUCCESS;
}
