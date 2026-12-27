/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_READ (writes: write.c). Cached reads go through the cache manager; its paging
 * reads, and non-cached reads, through the core (e4_read: extents, holes, inline data,
 * blocks replayed from the journal into memory). Reads of the volume itself go to the
 * device under it. */

#include "winext4.h"
#include "ondisk.h"

static NTSTATUS fwd_done(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* I/O on the volume itself (DASD): straight to the device, synchronously */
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
    /* a formatter or a checker at work on the locked volume: the file system writes nothing
     * over it from now on, not even at the dismount, and goes when the lock does */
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

/* non-cached and paging reads */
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
    /* a non-cached reader sees what cached writers wrote: that goes to disk first */
    if (!paging && fcb->sop.DataSectionObject) {
        IO_STATUS_BLOCK iosb;
        LARGE_INTEGER lo;

        lo.QuadPart = (LONGLONG)off;
        CcFlushCache(&fcb->sop, &lo, n, &iosb);
        if (!NT_SUCCESS(iosb.Status))
            return iosb.Status;
    }

    /* Fast zero-relock MDL path: block-aligned reads of regular non-inline data without
     * read-only journal overlay pass the caller's locked MDL directly via IoBuildPartialMdl
     * (no MmGetSystemAddressForMdlSafe, no MmProbeAndLockPages/MmUnlockPages). */
    uint32_t bs = vcb->block_size;
    if (!e4_read_needs_core(fcb->inode) && (off & (bs - 1)) == 0 && n >= bs) {
        struct e4_attr attr;
        e4_ilock_shared(fcb->inode);
        e4_getattr(fcb->inode, &attr);
        uint64_t disk_avail = off < attr.size ? min((uint64_t)n, attr.size - off) : 0;
        ULONG whole = (ULONG)(disk_avail & ~(uint64_t)(bs - 1));
        if (whole >= bs) {
            uint32_t bbits = e4_block_bits(vcb);
            /* Async path for OVERLAPPED direct reads and paging reads when the entire
             * transfer is backed by on-disk E4_MAP_DATA extents. */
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
                /* read the remaining partial tail block (if any) via e4_read */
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
    /* the memory manager wants whole pages; a non-cached reader the bytes up to the end
     * (past the size on disk, up to the one Windows sees, is cached data's room: zeros) */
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
    if (q->vcb->flags & VCB_DISMOUNTED)     /* since it was posted */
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

    /* only overlapped non-cached I/O of a file with direct I/O in flight: a queue of requests */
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

/* Sending a request to the disk and taking its completion costs the CPU that sends it: a
 * program keeping many unbuffered requests in flight from one thread would pay it all on one
 * CPU, so requests that find others in flight go down from worker threads. */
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

/* through the cache; main is held shared */
static NTSTATUS read_cached(e4_fcb* fcb, PIRP Irp, LARGE_INTEGER off, ULONG len, ULONG_PTR* info) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    NTSTATUS Status;

    if ((uint64_t)off.QuadPart >= size)
        return STATUS_END_OF_FILE;
    if (len > size - (uint64_t)off.QuadPart)
        len = (ULONG)(size - (uint64_t)off.QuadPart);
    Status = e4_init_cache(fcb, fo);
    if (!NT_SUCCESS(Status))
        return Status;
    /* the cache manager raises (a bad buffer, an in-page error): the lock must go */
    __try {
        if (sl->MinorFunction & IRP_MN_MDL)
            CcMdlRead(fo, &off, len, &Irp->MdlAddress, &Irp->IoStatus);
        else {
            void* buf = e4_user_buffer(Irp);

            if (!buf)
                return STATUS_INSUFFICIENT_RESOURCES;
            /* always waiting: an asynchronous request blocks its caller a little */
            if (!CcCopyRead(fo, &off, len, TRUE, buf, &Irp->IoStatus))
                return STATUS_UNSUCCESSFUL;
        }
        *info = Irp->IoStatus.Information;
        return Irp->IoStatus.Status;
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return GetExceptionCode();
    }
}

/* whether a request for so much of a file is one: else what it's told */
static NTSTATUS check_read(e4_fcb* fcb, LARGE_INTEGER off) {
    if (!fcb->inode)
        return STATUS_FILE_DELETED;
    if ((fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_DEVICE_REQUEST;       /* directories, links, devices */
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
        if (locked)
            ExAcquireResourceSharedLite(&fcb->main, TRUE);
        if (nocache || paging) {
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
