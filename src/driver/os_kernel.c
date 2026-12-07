/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The core's OS interface in the kernel: pool memory, ERESOURCE locks, block I/O with
 * IRPs sent to the volume device. The I/O completes through a completion routine and an
 * event, so it doesn't depend on APC delivery (it works with normal kernel APCs
 * disabled, as they are while an ERESOURCE is held). */

#include "winext4.h"
#include "e4.h"

/* Windows 8.1 and later; not in MinGW's headers */
NTKERNELAPI VOID NTAPI KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime);

void* e4_os_alloc(size_t size) { return e4_alloc(PagedPool, size ? size : 1); }
void* e4_os_zalloc(size_t size) { return e4_zalloc(PagedPool, size ? size : 1); }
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

static NTSTATUS __stdcall io_done(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

#define IO_CHUNK (1024 * 1024)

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

/* Zero-relock MDL transfer using a caller-owned locked MDL (IoBuildPartialMdl, no
 * MmProbeAndLockPages / MmUnlockPages / MmGetSystemAddressForMdlSafe). */
NTSTATUS e4_kdev_mdl_io(e4_kdev* d, UCHAR major, uint64_t off, PMDL orig_mdl, ULONG mdl_off, ULONG len, unsigned flags) {
    PUCHAR base = (PUCHAR)MmGetMdlVirtualAddress(orig_mdl);

    while (len) {
        ULONG n = min(len, (ULONG)IO_CHUNK);
        PIRP irp = IoAllocateIrp(d->target->StackSize, FALSE);
        PMDL pmdl;
        KEVENT ev;
        NTSTATUS st;
        PIO_STACK_LOCATION sp;

        if (!irp)
            return STATUS_INSUFFICIENT_RESOURCES;
        pmdl = IoAllocateMdl(base + mdl_off, n, FALSE, FALSE, NULL);
        if (!pmdl) {
            IoFreeIrp(irp);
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

static int io(e4_kdev* d, UCHAR major, uint64_t off, void* buf, size_t len, unsigned flags) {
    uint8_t* p = buf;
    while (len) {
        ULONG n = (ULONG)min(len, (size_t)IO_CHUNK);
        NTSTATUS st = io_chunk(d, major, off, p, n, flags);
        if (!NT_SUCCESS(st)) {
            InterlockedIncrement(&d->io_errors);
            InterlockedIncrement64(&g_e4.io_errors);
            ERR("%s of %lu bytes at %llu failed: 0x%08lx", major == IRP_MJ_READ ? "read" : "write", n,
                (unsigned long long)off, st);
            if (st == STATUS_INSUFFICIENT_RESOURCES || st == STATUS_WORKING_SET_QUOTA ||
                st == STATUS_NO_MEMORY || st == STATUS_COMMITMENT_LIMIT)
                return E4_ERR_NOMEM;
            return E4_ERR_IO;
        }
        p += n;
        off += n;
        len -= n;
    }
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

    irp = IoAllocateIrp(d->target->StackSize, FALSE);
    if (!irp)
        return E4_ERR_NOMEM;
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
    /* devices without a cache may not implement flushing */
    if (!NT_SUCCESS(st) && st != STATUS_INVALID_DEVICE_REQUEST && st != STATUS_NOT_SUPPORTED) {
        ERR("flush failed: 0x%08lx", st);
        return E4_ERR_IO;
    }
    return 0;
}

void e4_os_now(int64_t* sec, uint32_t* nsec) {
    LARGE_INTEGER t;
    KeQuerySystemTimePrecise(&t);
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
