/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The core's OS interface in the kernel: pool memory, ERESOURCE locks, block I/O with
 * IRPs sent to the volume device. The I/O completes through a completion routine and an
 * event, so it doesn't depend on APC delivery (it works with normal kernel APCs
 * disabled, as they are while an ERESOURCE is held). */

#include "winext4.h"
#include "e4.h"

/* Memory the system is short of for a moment doesn't fail a file operation half way, or (in
 * the journal) make the volume read-only: device reads and above all writes are tried
 * again for a while (small allocations: e4_alloc). */
#define NOMEM_WAIT_MS       10
#define NOMEM_TRIES         10      /* reads */
#define NOMEM_TRIES_WRITE   200     /* writes and flushes: 2 s */
#define VERIFY_WAIT_MS      100
#define VERIFY_TRIES        10

static bool no_memory(NTSTATUS st) {
    return st == STATUS_INSUFFICIENT_RESOURCES || st == STATUS_WORKING_SET_QUOTA || st == STATUS_NO_MEMORY ||
           st == STATUS_COMMITMENT_LIMIT;
}

/* true (after a pause) if a request that failed with st is to be tried again */
static bool nomem_retry(NTSTATUS st, bool write, ULONG* tries) {
    if (!no_memory(st) || KeGetCurrentIrql() > APC_LEVEL ||
        (*tries)++ >= (ULONG)(write ? NOMEM_TRIES_WRITE : NOMEM_TRIES))
        return false;
    e4_os_sleep_ms(NOMEM_WAIT_MS);
    return true;
}

/* (e4_alloc tries small allocations again) */
static void* pool_alloc(size_t size, bool zero) {
    if (size == 0)
        size = 1;
    return zero ? e4_zalloc(PagedPool, size) : e4_alloc(PagedPool, size);
}

void* e4_os_alloc(size_t size) { return pool_alloc(size, false); }
void* e4_os_zalloc(size_t size) { return pool_alloc(size, true); }
void e4_os_free(void* p) { e4_free(p); }

struct e4_lock {
    ERESOURCE r;
};

e4_lock* e4_os_lock_new(void) {
    e4_lock* l = e4_alloc(NonPagedPoolNx, sizeof(*l));
    if (l)
        ExInitializeResourceLite(&l->r);
    return l;
}

void e4_os_lock_free(e4_lock* l) {
    ExDeleteResourceLite(&l->r);
    e4_free(l);
}

void e4_os_lock_shared(e4_lock* l) {
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&l->r, TRUE);
}

void e4_os_lock_excl(e4_lock* l) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&l->r, TRUE);
}

bool e4_os_try_shared(e4_lock* l) {
    KeEnterCriticalRegion();
    if (ExAcquireResourceSharedLite(&l->r, FALSE))
        return true;
    KeLeaveCriticalRegion();
    return false;
}

bool e4_os_try_excl(e4_lock* l) {
    KeEnterCriticalRegion();
    if (ExAcquireResourceExclusiveLite(&l->r, FALSE))
        return true;
    KeLeaveCriticalRegion();
    return false;
}

void e4_os_unlock(e4_lock* l) {
    ExReleaseResourceLite(&l->r);
    KeLeaveCriticalRegion();
}

/* push locks: an interlocked operation when uncontended (an ERESOURCE costs several);
 * normal kernel APCs stay off while one is held, as for the resources */
struct e4_mutex {
    EX_PUSH_LOCK pl;
};

e4_mutex* e4_os_mutex_new(void) {
    e4_mutex* m = e4_alloc(NonPagedPoolNx, sizeof(*m));
    if (m)
        m->pl = 0;  /* ExInitializePushLock */
    return m;
}

void e4_os_mutex_free(e4_mutex* m) { e4_free(m); }

void e4_os_mutex_lock(e4_mutex* m) {
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusiveEx(&m->pl, 0);
}

void e4_os_mutex_unlock(e4_mutex* m) {
    ExReleasePushLockExclusiveEx(&m->pl, 0);
    KeLeaveCriticalRegion();
}

static NTSTATUS __stdcall io_done(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

#define IO_CHUNK E4_IO_CHUNK

/* one synchronous transfer of up to IO_CHUNK bytes */
static NTSTATUS io_chunk(e4_kdev* d, UCHAR major, uint64_t off, void* buf, ULONG len, unsigned flags) {
    PIRP irp;
    PMDL mdl;
    KEVENT ev;
    NTSTATUS st;
    PIO_STACK_LOCATION sp;
    BOOLEAN locked = FALSE;

    st = STATUS_SUCCESS;
    irp = IoAllocateIrp(d->target->StackSize, FALSE);
    if (!irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    mdl = IoAllocateMdl(buf, len, FALSE, FALSE, NULL);
    if (!mdl) {
        IoFreeIrp(irp);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    __try {
        MmProbeAndLockPages(mdl, KernelMode, major == IRP_MJ_READ ? IoWriteAccess : IoReadAccess);
        locked = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        st = GetExceptionCode();
    }
    if (!locked) {
        IoFreeMdl(mdl);
        IoFreeIrp(irp);
        return st;
    }
    irp->MdlAddress = mdl;
    irp->Flags = IRP_NOCACHE;
    irp->RequestorMode = KernelMode;
    irp->Tail.Overlay.Thread = PsGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = d->fo;
    sp = IoGetNextIrpStackLocation(irp);
    sp->MajorFunction = major;
    sp->FileObject = d->fo;
    if (major == IRP_MJ_READ) {
        sp->Parameters.Read.Length = len;
        sp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG)off;
    } else {
        sp->Parameters.Write.Length = len;
        sp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)off;
        if (flags & E4_IO_FUA)
            sp->Flags |= SL_WRITE_THROUGH;
    }
    if (d->override_verify)
        sp->Flags |= SL_OVERRIDE_VERIFY_VOLUME;
    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    IoSetCompletionRoutine(irp, io_done, &ev, TRUE, TRUE, TRUE);
    st = IoCallDriver(d->target, irp);
    if (st == STATUS_PENDING)
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
    st = irp->IoStatus.Status;
    if (NT_SUCCESS(st) && irp->IoStatus.Information != len)
        st = STATUS_UNEXPECTED_IO_ERROR;
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    IoFreeIrp(irp);
    return st;
}

/* what a device answers that isn't there any more, or has no medium: asking again won't help */
static bool device_gone(NTSTATUS st) {
    return st == STATUS_NO_MEDIA_IN_DEVICE || st == STATUS_NO_SUCH_DEVICE || st == STATUS_DEVICE_DOES_NOT_EXIST ||
           st == STATUS_DEVICE_REMOVED || st == STATUS_DELETE_PENDING || st == STATUS_DEVICE_NOT_CONNECTED;
}

/* Windows' disk driver wants the medium verified after a change of it, but also when a request
 * to a removable disk (a USB stick) timed out. So is it still the one that was mounted? If not,
 * the volume is gone: nothing of it may reach the new one, and e4_medium_lost dismounts it. */
bool e4_kdev_same_medium(e4_kdev* d) {
    e4_kdev probe = { .target = d->target, .fo = d->fo, .sector = d->sector, .override_verify = TRUE };
    ULONG len = d->sector > 4096 ? d->sector : 4096;
    PDEVICE_OBJECT dev = IoGetDeviceToVerify(PsGetCurrentThread());
    NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
    bool same = false;
    uint8_t* buf;

    IoSetDeviceToVerify(PsGetCurrentThread(), NULL);
    KeWaitForSingleObject(&d->verify_gate, Executive, KernelMode, FALSE, NULL);
    if (d->gone) {
        KeSetEvent(&d->verify_gate, IO_NO_INCREMENT, FALSE);
        return false;
    }
    buf = e4_alloc(NonPagedPoolNx, len);
    /* after a reset the device may need a moment; one without a medium says so */
    for (ULONG tries = 0; buf && tries < VERIFY_TRIES; tries++) {
        st = io_chunk(&probe, IRP_MJ_READ, 0, buf, len, 0);
        if (NT_SUCCESS(st) || device_gone(st))
            break;
        e4_os_sleep_ms(VERIFY_WAIT_MS);
    }
    if (NT_SUCCESS(st))
        same = e4_super_ident(buf + 1024) == d->ident;
    e4_free(buf);
    if (same) {
        /* it is: the devices that insist are told, as every file system does */
        for (int i = 0; i < 2; i++)
            if (d->verify_dev[i])
                d->verify_dev[i]->Flags &= ~DO_VERIFY_VOLUME;
        if (dev)
            dev->Flags &= ~DO_VERIFY_VOLUME;
        LOG("the disk wanted its medium verified: it's the same one\n");
    } else if (!no_memory(st)) {
        InterlockedExchange(&d->gone, 1);
        WARN("the medium was changed or taken out (0x%08lx)\n", st);
    }
    KeSetEvent(&d->verify_gate, IO_NO_INCREMENT, FALSE);
    return same;
}

/* true if a request that failed with st is to be sent again: the medium is the same */
static bool verify_retry(e4_kdev* d, NTSTATUS st, ULONG* tries) {
    if (st != STATUS_VERIFY_REQUIRED || d->override_verify || !e4_kdev_same_medium(d))
        return false;
    if ((*tries)++ >= VERIFY_TRIES)
        return false;
    if (*tries > 1)
        e4_os_sleep_ms(VERIFY_WAIT_MS);
    return true;
}

/* Zero-relock MDL transfer using a caller-owned locked MDL (IoBuildPartialMdl, no
 * MmProbeAndLockPages / MmUnlockPages / MmGetSystemAddressForMdlSafe). */
NTSTATUS e4_kdev_mdl_io(e4_kdev* d, UCHAR major, uint64_t off, PMDL orig_mdl, ULONG mdl_off, ULONG len, unsigned flags) {
    PUCHAR base = (PUCHAR)MmGetMdlVirtualAddress(orig_mdl);
    bool write = major != IRP_MJ_READ;
    ULONG tries = 0, verify_tries = 0;

    while (len) {
        ULONG n = min(len, (ULONG)IO_CHUNK);
        PIRP irp = IoAllocateIrp(d->target->StackSize, FALSE);
        PMDL pmdl;
        KEVENT ev;
        NTSTATUS st;
        PIO_STACK_LOCATION sp;

        if (!irp) {
            if (nomem_retry(STATUS_NO_MEMORY, write, &tries))
                continue;
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if (d->gone) {
            IoFreeIrp(irp);
            return STATUS_WRONG_VOLUME;
        }
        pmdl = IoAllocateMdl(base + mdl_off, n, FALSE, FALSE, NULL);
        if (!pmdl) {
            IoFreeIrp(irp);
            if (nomem_retry(STATUS_NO_MEMORY, write, &tries))
                continue;
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        IoBuildPartialMdl(orig_mdl, pmdl, base + mdl_off, n);
        irp->MdlAddress = pmdl;
        irp->Flags = IRP_NOCACHE;
        irp->RequestorMode = KernelMode;
        irp->Tail.Overlay.Thread = PsGetCurrentThread();
        irp->Tail.Overlay.OriginalFileObject = d->fo;
        sp = IoGetNextIrpStackLocation(irp);
        sp->MajorFunction = major;
        sp->FileObject = d->fo;
        if (major == IRP_MJ_READ) {
            sp->Parameters.Read.Length = n;
            sp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG)off;
        } else {
            sp->Parameters.Write.Length = n;
            sp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)off;
            if (flags & E4_IO_FUA)
                sp->Flags |= SL_WRITE_THROUGH;
        }
        if (d->override_verify)
            sp->Flags |= SL_OVERRIDE_VERIFY_VOLUME;
        KeInitializeEvent(&ev, NotificationEvent, FALSE);
        IoSetCompletionRoutine(irp, io_done, &ev, TRUE, TRUE, TRUE);
        st = IoCallDriver(d->target, irp);
        if (st == STATUS_PENDING)
            KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
        if (NT_SUCCESS(st) && irp->IoStatus.Information != n)
            st = STATUS_UNEXPECTED_IO_ERROR;
        IoFreeMdl(pmdl);
        IoFreeIrp(irp);
        if (!NT_SUCCESS(st)) {
            if (nomem_retry(st, write, &tries) || verify_retry(d, st, &verify_tries))
                continue;
            InterlockedIncrement(&d->io_errors);
            InterlockedIncrement64(&g_e4.io_errors);
            ERR("%s of %lu bytes at %llu failed: 0x%08lx", major == IRP_MJ_READ ? "read" : "write", n,
                (unsigned long long)off, st);
            return st;
        }
        mdl_off += n;
        off += n;
        len -= n;
    }
    return STATUS_SUCCESS;
}

typedef struct e4_async_ctx {
    e4_kdev* kdev;
    e4_fcb* fcb;
    PIRP orig_irp;
    PFILE_OBJECT fo;
    uint64_t file_off;
    ULONG total_len;
    ULONG_PTR success_info;
    volatile LONG remaining;
    volatile LONG status;
    UCHAR major;
    bool mark_modified;
    bool update_pos;
} e4_async_ctx;

/* completes the request of an asynchronous transfer */
static void async_finish(e4_async_ctx* c, NTSTATUS st) {
    ULONG_PTR info = NT_SUCCESS(st) ? c->success_info : 0;

    if (NT_SUCCESS(st)) {
        if (c->update_pos && c->fo)
            c->fo->CurrentByteOffset.QuadPart = (LONGLONG)c->file_off + (LONGLONG)info;
        if (c->mark_modified && c->fo)
            e4_note_write(c->fo->FsContext, c->fo);
    } else {
        ERR("async %s of %lu bytes failed: 0x%08lx", c->major == IRP_MJ_READ ? "read" : "write", c->total_len, st);
    }
    e4_fcb_async_end(c->fcb);
    c->orig_irp->IoStatus.Status = st;
    c->orig_irp->IoStatus.Information = info;
    IoCompleteRequest(c->orig_irp, NT_SUCCESS(st) ? IO_DISK_INCREMENT : IO_NO_INCREMENT);
}

static NTSTATUS __stdcall async_io_done(PDEVICE_OBJECT dev, PIRP sub_irp, PVOID Context) {
    e4_async_ctx* ctx = Context;
    PMDL pmdl = sub_irp->MdlAddress;
    ULONG expected = pmdl ? MmGetMdlByteCount(pmdl) : 0;
    NTSTATUS st = sub_irp->IoStatus.Status;

    UNREFERENCED_PARAMETER(dev);
    if (NT_SUCCESS(st) && sub_irp->IoStatus.Information != expected)
        st = STATUS_UNEXPECTED_IO_ERROR;
    if (!NT_SUCCESS(st)) {
        InterlockedIncrement(&ctx->kdev->io_errors);
        InterlockedIncrement64(&g_e4.io_errors);
        InterlockedCompareExchange(&ctx->status, st, STATUS_SUCCESS);
    }
    if (pmdl)
        IoFreeMdl(pmdl);
    IoFreeIrp(sub_irp);

    if (InterlockedDecrement(&ctx->remaining) == 0) {
        e4_async_ctx done = *ctx;

        e4_free(ctx);
        async_finish(&done, (NTSTATUS)done.status);
    }
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* Asynchronous zero-relock MDL transfer across 1..E4_MAX_ASYNC_RUNS runs.
 * Caller must have called e4_fcb_async_begin(fcb) and released FCB/inode locks.
 * Returns STATUS_PENDING on dispatch (orig_irp will be completed asynchronously);
 * on allocation failure returns STATUS_INSUFFICIENT_RESOURCES without touching orig_irp
 * (caller must call e4_fcb_async_end(fcb)). */
static NTSTATUS mdl_io_async(e4_kdev* d, e4_fcb* fcb, PIRP orig_irp, PFILE_OBJECT fo, UCHAR major,
                             const e4_io_run* runs, ULONG nruns, uint64_t file_off, ULONG total_len,
                             ULONG_PTR success_info, unsigned flags, bool mark_modified, bool update_pos) {
    PMDL orig_mdl = orig_irp->MdlAddress;
    PUCHAR base = (PUCHAR)MmGetMdlVirtualAddress(orig_mdl);
    PDEVICE_OBJECT target = d->target;
    PIRP sub_irps[E4_MAX_ASYNC_RUNS];
    PMDL sub_mdls[E4_MAX_ASYNC_RUNS];
    e4_async_ctx* ctx;
    ULONG i;

    if (nruns == 0 || nruns > E4_MAX_ASYNC_RUNS)
        return STATUS_INVALID_PARAMETER;

    ctx = e4_alloc(NonPagedPoolNx, sizeof(*ctx));
    if (!ctx)
        return STATUS_INSUFFICIENT_RESOURCES;

    for (i = 0; i < nruns; i++) {
        sub_irps[i] = IoAllocateIrp(target->StackSize, FALSE);
        if (!sub_irps[i])
            goto fail;
        sub_mdls[i] = IoAllocateMdl(base + runs[i].mdl_off, runs[i].len, FALSE, FALSE, NULL);
        if (!sub_mdls[i]) {
            IoFreeIrp(sub_irps[i]);
            goto fail;
        }
        IoBuildPartialMdl(orig_mdl, sub_mdls[i], base + runs[i].mdl_off, runs[i].len);
    }

    ctx->kdev = d;
    ctx->fcb = fcb;
    ctx->orig_irp = orig_irp;
    ctx->fo = fo;
    ctx->file_off = file_off;
    ctx->total_len = total_len;
    ctx->success_info = success_info;
    ctx->remaining = (LONG)nruns;
    ctx->status = STATUS_SUCCESS;
    ctx->major = major;
    ctx->mark_modified = mark_modified;
    ctx->update_pos = update_pos;

    for (i = 0; i < nruns; i++) {
        PIRP irp = sub_irps[i];
        PIO_STACK_LOCATION sp;

        irp->MdlAddress = sub_mdls[i];
        irp->Flags = IRP_NOCACHE;
        irp->RequestorMode = KernelMode;
        irp->Tail.Overlay.Thread = orig_irp->Tail.Overlay.Thread;
        irp->Tail.Overlay.OriginalFileObject = d->fo;
        sp = IoGetNextIrpStackLocation(irp);
        sp->MajorFunction = major;
        sp->FileObject = d->fo;
        if (major == IRP_MJ_READ) {
            sp->Parameters.Read.Length = runs[i].len;
            sp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG)runs[i].disk_off;
        } else {
            sp->Parameters.Write.Length = runs[i].len;
            sp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)runs[i].disk_off;
            if (flags & E4_IO_FUA)
                sp->Flags |= SL_WRITE_THROUGH;
        }
        if (d->override_verify)
            sp->Flags |= SL_OVERRIDE_VERIFY_VOLUME;
        IoSetCompletionRoutine(irp, async_io_done, ctx, TRUE, TRUE, TRUE);
    }

    IoMarkIrpPending(orig_irp);
    for (i = 0; i < nruns; i++)
        (void)IoCallDriver(target, sub_irps[i]);
    return STATUS_PENDING;

fail:
    while (i--) {
        IoFreeMdl(sub_mdls[i]);
        IoFreeIrp(sub_irps[i]);
    }
    e4_free(ctx);
    return STATUS_INSUFFICIENT_RESOURCES;
}

NTSTATUS e4_kdev_mdl_io_async(e4_kdev* d, e4_fcb* fcb, PIRP orig_irp, PFILE_OBJECT fo, UCHAR major,
                              const e4_io_run* runs, ULONG nruns, uint64_t file_off, ULONG total_len,
                              ULONG_PTR success_info, unsigned flags, bool mark_modified, bool update_pos) {
    ULONG tries = 0;
    NTSTATUS st;

    /* a medium that can be changed: the disk may refuse any request until somebody has looked at
     * it, which a completion routine can't. (Such disks take one request at a time anyway.) */
    if (!d->override_verify) {
        e4_async_ctx c = { .fcb = fcb, .orig_irp = orig_irp, .fo = fo, .file_off = file_off, .total_len = total_len,
                           .success_info = success_info, .major = major, .mark_modified = mark_modified,
                           .update_pos = update_pos };

        IoMarkIrpPending(orig_irp);
        st = STATUS_SUCCESS;
        for (ULONG i = 0; i < nruns && NT_SUCCESS(st); i++)
            st = e4_kdev_mdl_io(d, major, runs[i].disk_off, orig_irp->MdlAddress, runs[i].mdl_off, runs[i].len, flags);
        async_finish(&c, st);
        return STATUS_PENDING;
    }

    do
        st = mdl_io_async(d, fcb, orig_irp, fo, major, runs, nruns, file_off, total_len, success_info, flags,
                          mark_modified, update_pos);
    while (nomem_retry(st, major != IRP_MJ_READ, &tries));
    return st;
}

static int io(e4_kdev* d, UCHAR major, uint64_t off, void* buf, size_t len, unsigned flags) {
    uint8_t* p = buf;
    ULONG tries = 0, verify_tries = 0;
    LONG64 t0 = e4_perf_now();
    int k = major == IRP_MJ_READ ? 0 : 1;

    InterlockedAdd64(&g_e4.dev_bytes[k], (LONG64)len);
    while (len) {
        ULONG n = (ULONG)min(len, (size_t)IO_CHUNK);
        NTSTATUS st;
        if (d->gone)
            return E4_ERR_IO;
        st = io_chunk(d, major, off, p, n, flags);
        if (nomem_retry(st, major != IRP_MJ_READ, &tries) || verify_retry(d, st, &verify_tries))
            continue;
        if (!NT_SUCCESS(st)) {
            InterlockedIncrement(&d->io_errors);
            InterlockedIncrement64(&g_e4.io_errors);
            ERR("%s of %lu bytes at %llu failed: 0x%08lx", major == IRP_MJ_READ ? "read" : "write", n,
                (unsigned long long)off, st);
            return no_memory(st) ? E4_ERR_NOMEM : E4_ERR_IO;
        }
        p += n;
        off += n;
        len -= n;
    }
    e4_perf_add(&g_e4.dev_count[k], &g_e4.dev_ticks[k], t0);
    return 0;
}

int e4_os_read(void* dev, uint64_t off, void* buf, size_t len) {
    return io(dev, IRP_MJ_READ, off, buf, len, 0);
}

int e4_os_write(void* dev, uint64_t off, const void* buf, size_t len, unsigned flags) {
    return io(dev, IRP_MJ_WRITE, off, (void*)buf, len, flags);
}

int e4_os_flush(void* dev) {
    e4_kdev* d = dev;
    PIRP irp;
    KEVENT ev;
    NTSTATUS st;
    PIO_STACK_LOCATION sp;
    LONG64 t0 = e4_perf_now();
    ULONG tries = 0, verify_tries = 0;

again:
    if (d->gone)
        return E4_ERR_IO;
    irp = IoAllocateIrp(d->target->StackSize, FALSE);
    if (!irp) {
        if (nomem_retry(STATUS_NO_MEMORY, true, &tries))
            goto again;
        return E4_ERR_NOMEM;
    }
    irp->RequestorMode = KernelMode;
    irp->Tail.Overlay.Thread = PsGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = d->fo;
    sp = IoGetNextIrpStackLocation(irp);
    sp->MajorFunction = IRP_MJ_FLUSH_BUFFERS;
    sp->FileObject = d->fo;
    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    IoSetCompletionRoutine(irp, io_done, &ev, TRUE, TRUE, TRUE);
    st = IoCallDriver(d->target, irp);
    if (st == STATUS_PENDING)
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
    st = irp->IoStatus.Status;
    IoFreeIrp(irp);
    if (nomem_retry(st, true, &tries))
        goto again;
    /* Windows' disk driver answers so for a removable disk (a USB stick) that let a request
     * time out. Reads and writes can override it (SL_OVERRIDE_VERIFY_VOLUME: the disk driver
     * then tries again by itself), but a flush can't: it's only to be sent again. */
    if (verify_retry(d, st, &verify_tries))
        goto again;
    if (st == STATUS_VERIFY_REQUIRED && d->override_verify && verify_tries++ < VERIFY_TRIES) {
        /* a read, which can override it, tells whether the disk was pulled out: WinLUKS answers
         * flushes like this then, and its container stays open for as long as we try */
        uint8_t* buf = e4_alloc(NonPagedPoolNx, d->sector);
        bool gone = buf && device_gone(io_chunk(d, IRP_MJ_READ, 0, buf, d->sector, 0));

        e4_free(buf);
        if (!gone) {
            e4_os_sleep_ms(VERIFY_WAIT_MS);
            goto again;
        }
    }
    e4_perf_add(&g_e4.dev_count[2], &g_e4.dev_ticks[2], t0);
    /* devices without a cache may not implement flushing */
    if (!NT_SUCCESS(st) && st != STATUS_INVALID_DEVICE_REQUEST && st != STATUS_NOT_SUPPORTED) {
        ERR("flush failed: 0x%08lx", st);
        return E4_ERR_IO;
    }
    return 0;
}

/* TRIM through the storage stack (partition manager, WinLUKS, the disk), as NTFS sends it */
int e4_os_discard(void* dev, const uint64_t* r, unsigned n) {
    e4_kdev* d = dev;
    ULONG off = (sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) + 7) & ~7UL;
    ULONG len = off + n * sizeof(DEVICE_DATA_SET_RANGE);
    PDEVICE_MANAGE_DATA_SET_ATTRIBUTES a = e4_alloc(NonPagedPoolNx, len);
    DEVICE_DATA_SET_RANGE* ranges;
    IO_STATUS_BLOCK iosb;
    KEVENT ev;
    PIRP irp;
    NTSTATUS st;

    if (!a)
        return 0;   /* this time only */
    if (d->gone || (e4_kdev_doubt(d) && !e4_kdev_same_medium(d))) {
        e4_free(a);
        return 0;
    }
    RtlZeroMemory(a, len);
    a->Size = sizeof(*a);
    a->Action = DeviceDsmAction_Trim;
    /* freed clusters are never read: they needn't read back as zeros (without this, stacks
     * that can't promise zeros refuse: STATUS_TRIM_READ_ZERO_NOT_SUPPORTED) */
    a->Flags = 0x40000000;  /* DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT */
    a->DataSetRangesOffset = off;
    a->DataSetRangesLength = n * sizeof(DEVICE_DATA_SET_RANGE);
    ranges = (DEVICE_DATA_SET_RANGE*)((PUCHAR)a + off);
    for (unsigned i = 0; i < n; i++) {
        ranges[i].StartingOffset = (LONGLONG)r[2 * i];
        ranges[i].LengthInBytes = r[2 * i + 1];
    }
    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    irp = IoBuildDeviceIoControlRequest(IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, d->target, a, len, NULL, 0, FALSE, &ev,
                                        &iosb);
    if (!irp) {
        e4_free(a);
        return 0;
    }
    IoGetNextIrpStackLocation(irp)->FileObject = d->fo;
    st = IoCallDriver(d->target, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
        st = iosb.Status;
    }
    e4_free(a);
    if (!NT_SUCCESS(st)) {
        LOG("TRIM of %u range(s) failed: 0x%08lx\n", n, st);
        /* the device can't: ask no more. Anything else: only these ranges stay undiscarded */
        return st == STATUS_NOT_SUPPORTED || st == STATUS_INVALID_DEVICE_REQUEST || st == STATUS_NOT_IMPLEMENTED ||
                       st == (NTSTATUS)0xC0000472L /* STATUS_TRIM_READ_ZERO_NOT_SUPPORTED */
                   ? E4_ERR_UNSUPP
                   : 0;
    }
    InterlockedAdd64(&g_e4.trims, (LONG64)n);
    return 0;
}

void* e4_os_self(void) { return PsGetCurrentThread(); }

/* The clock that programs read, and that the driver's other times come from: by the precise one, which is up to
 * a tick ahead, a new file would be from the future. */
void e4_os_now(int64_t* sec, uint32_t* nsec) {
    LARGE_INTEGER t;
    KeQuerySystemTime(&t);
    int64_t v = t.QuadPart - 116444736000000000LL;
    int64_t s = v / 10000000, r = v % 10000000;
    if (r < 0) {
        r += 10000000;
        s--;
    }
    *sec = s;
    *nsec = (uint32_t)r * 100;
}

uint64_t e4_os_ticks_ms(void) { return KeQueryInterruptTime() / 10000; }

void e4_os_sleep_ms(uint32_t ms) {
    LARGE_INTEGER t;
    t.QuadPart = -(LONGLONG)ms * 10000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
}

void e4_os_log(int level, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    e4_logv(level, fmt, ap);
    va_end(ap);
}

void e4_os_corrupt(void* dev, const char* what, uint64_t where) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(what);
    UNREFERENCED_PARAMETER(where);
    InterlockedIncrement64(&g_e4.corruption_errors);
}
