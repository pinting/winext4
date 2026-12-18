/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WinExt4: system power transitions.
 *
 * A mounted volume must not end up in the hibernation file: Windows would resume with what
 * it knew of the file system, while Linux on a dual-boot machine may have replayed the
 * journal and changed the volume in between. Writing on top of that corrupts it. Windows'
 * fast startup makes every "shut down" such a hibernation.
 *
 * So while hibernation is on, volumes are only mounted read-only (mount.c; refusing them
 * would make Windows offer to format them). That leaves the ones mounted before it was turned
 * on, and what Windows caches of the others. So before the system leaves S0, if it can write a hibernation file at all, every volume is
 * dismounted: everything written back, the journal empty, the volume clean. Files still open
 * fail from then on (as after "fsutil volume dismount"); the volume devices and their drive
 * letters stay, and the first access after the resume mounts what is on the disk then. We
 * aren't told whether the target is S3 or S4, but hybrid sleep writes the hibernation file on
 * the way into S3 too, and S3 can turn into S4 later ("hibernate after"). With hibernation
 * off nothing changes: the volumes stay mounted across sleep.
 *
 * \Callback\PowerState's PO_CB_SYSTEM_STATE_LOCK arrives at PASSIVE_LEVEL, before any device
 * is told about the transition and while the disks are still running. The dismounting runs in
 * a worker thread that the callback waits for, with a time limit: the transition must not
 * hang on us. (WinLUKS does the same with the volumes that ext4 may be mounted on, see
 * luks/src/driver/power.c; the system calls the two one after the other.) */

#include "winext4.h"

#define DISMOUNT_TIMEOUT_S  120
#define MOUNTING_WAIT_MS    10000

static PCALLBACK_OBJECT cb_obj;
static PIO_WORKITEM work;
static KEVENT done;
static FAST_MUTEX work_lock;        /* protects the two below and the state of done */
static bool running;
static bool again;                  /* another transition began while the dismounting ran */
static volatile LONG leaving;       /* between PO_CB_SYSTEM_STATE_LOCK FALSE and TRUE */
static volatile LONG mounting;      /* mounts under way */

/* Devices whose VPB we locked, so that nothing (not even RAW) mounts on them before the
 * resume; unlocked then. */
typedef struct held_dev {
    LIST_ENTRY list;
    PDEVICE_OBJECT dev;
} held_dev;
static LIST_ENTRY held;             /* held_lock */
static FAST_MUTEX held_lock;

/* SYSTEM_POWER_CAPABILITIES up to what's looked at here (the kernel headers lack it) */
typedef struct {
    BOOLEAN PowerButtonPresent, SleepButtonPresent, LidPresent;
    BOOLEAN SystemS1, SystemS2, SystemS3, SystemS4, SystemS5;
    BOOLEAN HiberFilePresent;
    UCHAR rest[67];
} power_caps;
C_ASSERT(sizeof(power_caps) == 76);

/* whether Windows can write a hibernation file now; if we can't tell, assume it can. (No
 * allocation: one that fails, under memory pressure or Driver Verifier's low-resources
 * simulation, turned every mount read-only.) */
bool e4_hibernation_on(void) {
    power_caps caps;
    NTSTATUS Status;
    ULONG tries = 0;

    for (;;) {
        RtlZeroMemory(&caps, sizeof(caps));
        Status = ZwPowerInformation(SystemPowerCapabilities, NULL, 0, &caps, sizeof(caps));
        if (NT_SUCCESS(Status) || (Status != STATUS_INSUFFICIENT_RESOURCES && Status != STATUS_NO_MEMORY) ||
            KeGetCurrentIrql() != PASSIVE_LEVEL || tries++ >= 10)
            break;
        e4_os_sleep_ms(10);
    }
    if (!NT_SUCCESS(Status)) {
        WARN("can't tell whether hibernation is on (0x%08lx): taken as on\n", Status);
        return true;
    }
    return caps.SystemS4 &&
           (caps.HiberFilePresent ||
            /* early in the boot the file isn't there yet */
            e4_reg_dword_at(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power", L"HibernateEnabled", 0) != 0);
}

/* A mount begins; false: not now. Every true is followed by e4_power_mount_end. */
bool e4_power_mount_begin(void) {
    InterlockedIncrement(&mounting);
    if (!InterlockedCompareExchange(&leaving, 0, 0))
        return true;
    InterlockedDecrement(&mounting);
    return false;
}

void e4_power_mount_end(void) { InterlockedDecrement(&mounting); }

/* e4_dismount of a volume with VCB_POWER locks the VPB it leaves on dev; this remembers to
 * unlock it */
static void hold(held_dev* h, PDEVICE_OBJECT dev) {
    ObReferenceObject(dev);
    h->dev = dev;
    ExAcquireFastMutex(&held_lock);
    InsertTailList(&held, &h->list);
    ExReleaseFastMutex(&held_lock);
}

static void release_held(void) {
    for (;;) {
        held_dev* h = NULL;
        KIRQL irql;

        ExAcquireFastMutex(&held_lock);
        if (!IsListEmpty(&held))
            h = CONTAINING_RECORD(RemoveHeadList(&held), held_dev, list);
        ExReleaseFastMutex(&held_lock);
        if (!h)
            return;
        IoAcquireVpbSpinLock(&irql);
        /* (a mounted one isn't ours any more: someone unlocked it and it was mounted) */
        if (h->dev->Vpb && !(h->dev->Vpb->Flags & VPB_MOUNTED))
            h->dev->Vpb->Flags &= ~VPB_LOCKED;
        IoReleaseVpbSpinLock(irql);
        ObDereferenceObject(h->dev);
        e4_free(h);
    }
}

static ULONG dismount_all(void) {
    ULONG n = 0;

    FsRtlEnterFileSystem();
    for (e4_vcb* vcb = e4_vcb_next(NULL); vcb; vcb = e4_vcb_next(vcb)) {
        held_dev* h;

        if (vcb->flags & VCB_DISMOUNTED)
            continue;
        /* one that is locked (a formatter's) stays locked by its locker, and unlocked by it */
        h = (vcb->flags & VCB_LOCKED) ? NULL : e4_alloc(NonPagedPoolNx, sizeof(*h));
        if (h) {
            e4_vcb_set(vcb, VCB_POWER);
            hold(h, vcb->real);
        }
        e4_dismount(vcb);
        n++;
    }
    FsRtlExitFileSystem();
    return n;
}

static VOID NTAPI work_routine(PDEVICE_OBJECT DeviceObject, PVOID context) {
    bool more;

    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(context);
    do {
        /* the mounts that began before the transition did */
        for (ULONG ms = 0; InterlockedCompareExchange(&mounting, 0, 0) && ms < MOUNTING_WAIT_MS; ms += 10)
            e4_sleep_ms(10);
        LOG("dismounted %lu volume(s) before the power transition\n", dismount_all());

        ExAcquireFastMutex(&work_lock);
        more = again;
        again = false;
        if (!more) {
            running = false;
            /* the transition may be over already: it timed out waiting for us */
            if (!InterlockedCompareExchange(&leaving, 0, 0))
                release_held();
            KeSetEvent(&done, IO_NO_INCREMENT, FALSE);
        }
        ExReleaseFastMutex(&work_lock);
    } while (more);
}

static VOID NTAPI power_callback(PVOID context, PVOID arg1, PVOID arg2) {
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(context);
    if ((ULONG_PTR)arg1 != PO_CB_SYSTEM_STATE_LOCK)
        return;
    if (arg2) {
        if (InterlockedExchange(&leaving, 0)) {
            LOG("back in S0\n");
            ExAcquireFastMutex(&work_lock);
            if (!running)
                release_held();
            ExReleaseFastMutex(&work_lock);
        }
        return;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ERR("leaving S0 at IRQL %u: can't dismount here\n", KeGetCurrentIrql());
        return;
    }
    if (!e4_hibernation_on()) {
        LOG("leaving S0; the volumes stay mounted\n");
        return;
    }

    /* no new mounts from here until we are back in S0 */
    InterlockedExchange(&leaving, 1);
    LOG("leaving S0, and Windows may write the hibernation file: dismounting the volumes\n");

    /* done is only set by a run that started after this point */
    ExAcquireFastMutex(&work_lock);
    KeClearEvent(&done);
    if (running)
        again = true;
    else {
        running = true;
        IoQueueWorkItem(work, work_routine, DelayedWorkQueue, NULL);
    }
    ExReleaseFastMutex(&work_lock);

    timeout.QuadPart = -(LONGLONG)DISMOUNT_TIMEOUT_S * 10000000;
    if (KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, &timeout) == STATUS_TIMEOUT)
        ERR("dismounting takes more than %u s: letting the transition go on\n", DISMOUNT_TIMEOUT_S);
}

NTSTATUS e4_power_init(void) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    NTSTATUS Status;

    InitializeListHead(&held);
    ExInitializeFastMutex(&held_lock);
    ExInitializeFastMutex(&work_lock);
    KeInitializeEvent(&done, NotificationEvent, TRUE);
    work = IoAllocateWorkItem(g_e4.ctldev);
    if (!work)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlInitUnicodeString(&name, L"\\Callback\\PowerState");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    Status = ExCreateCallback(&cb_obj, &oa, FALSE, TRUE);
    if (NT_SUCCESS(Status) && !ExRegisterCallback(cb_obj, power_callback, NULL)) {
        ObDereferenceObject(cb_obj);
        Status = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!NT_SUCCESS(Status)) {
        IoFreeWorkItem(work);
        work = NULL;
    }
    return Status;
}
