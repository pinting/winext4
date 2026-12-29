/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WinExt4: system power transitions.
 *
 * A volume mustn't be mounted while the system hibernates. After resuming, Windows would carry
 * on with what it knew about the filesystem. On a dual-boot machine, Linux could have replayed
 * the journal and changed the volume in between, and writing to it then causes corruption. With
 * Windows' fast startup, every shutdown is a hibernation like this.
 *
 * So while hibernation is enabled, volumes are only mounted read-only, see mount.c. If we
 * refused to mount them, Windows would offer to format them. This leaves volumes which were
 * mounted before hibernation was enabled, and anything that Windows has cached from the others.
 *
 * So if the system can write a hibernation file at all, we dismount every volume before it
 * leaves S0. This writes everything back, empties the journal and marks the volume as clean. Any
 * files still open return errors from then on, as after "fsutil volume dismount". The volume
 * devices and their drive letters stay, and the first access after resuming mounts the volume
 * again. We don't get told whether the system is entering S3 or S4. However, hybrid sleep also
 * writes the hibernation file when entering S3, and S3 can turn into S4 later ("hibernate
 * after"). If hibernation is disabled, volumes stay mounted during sleep.
 *
 * We get PO_CB_SYSTEM_STATE_LOCK from \Callback\PowerState. This is at PASSIVE_LEVEL, before any
 * devices are told about the transition, and with the disks still running. The dismounting is
 * done by a worker thread. The callback waits for this, but only for a limited time, so that we
 * can't block the transition. WinLUKS does the same for the volumes that ext4 might be mounted
 * on, see luks/src/driver/power.c. The system calls these two one after the other. */

#include "winext4.h"

#define DISMOUNT_TIMEOUT_S  120
#define MOUNTING_WAIT_MS    10000

static PCALLBACK_OBJECT cb_obj;
static PIO_WORKITEM work;
static KEVENT done;
static FAST_MUTEX work_lock;        /* protects the next two variables and the state of done */
static bool running;
static bool again;                  /* another transition started while we were dismounting */
static volatile LONG leaving;       /* set between PO_CB_SYSTEM_STATE_LOCK being FALSE and TRUE */
static volatile LONG mounting;      /* number of mounts in progress */

/* Devices whose VPB we've locked, to prevent anything from being mounted on them before the
 * system resumes, including RAW. They're unlocked afterwards. */
typedef struct held_dev {
    LIST_ENTRY list;
    PDEVICE_OBJECT dev;
} held_dev;
static LIST_ENTRY held;             /* protected by held_lock */
static FAST_MUTEX held_lock;

/* The start of SYSTEM_POWER_CAPABILITIES, up to the last field that we use. The kernel headers
 * don't have this. */
typedef struct {
    BOOLEAN PowerButtonPresent, SleepButtonPresent, LidPresent;
    BOOLEAN SystemS1, SystemS2, SystemS3, SystemS4, SystemS5;
    BOOLEAN HiberFilePresent;
    UCHAR rest[67];
} power_caps;
C_ASSERT(sizeof(power_caps) == 76);

/* Whether Windows can currently write a hibernation file. If we can't tell, assume that it can.
 * This doesn't allocate any memory. When it did, a failed allocation caused volumes to be
 * mounted read-only, if the system was low on memory or with Driver Verifier's low resources
 * simulation. */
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
            /* early during boot, the file doesn't exist yet */
            e4_reg_dword_at(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power", L"HibernateEnabled", 0) != 0);
}

/* Called before mounting. Returns false if this isn't possible at the moment. If it returns
 * true, the caller has to call e4_power_mount_end afterwards. */
bool e4_power_mount_begin(void) {
    InterlockedIncrement(&mounting);
    if (!InterlockedCompareExchange(&leaving, 0, 0))
        return true;
    InterlockedDecrement(&mounting);
    return false;
}

void e4_power_mount_end(void) { InterlockedDecrement(&mounting); }

/* For a volume with VCB_POWER, e4_dismount locks the VPB that it leaves on dev. This remembers
 * to unlock it later. */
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
        /* if it's mounted, somebody else has unlocked it in the meantime, so leave it alone */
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
        /* If somebody else has locked it, such as a format utility, it's up to them to unlock
         * it. */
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
        /* Wait for any mounts that started before the transition. */
        for (ULONG ms = 0; InterlockedCompareExchange(&mounting, 0, 0) && ms < MOUNTING_WAIT_MS; ms += 10)
            e4_sleep_ms(10);
        LOG("dismounted %lu volume(s) before the power transition\n", dismount_all());

        ExAcquireFastMutex(&work_lock);
        more = again;
        again = false;
        if (!more) {
            running = false;
            /* The transition might be over already, if it timed out waiting for us. */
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

    /* no new mounts from here until we're back in S0 */
    InterlockedExchange(&leaving, 1);
    LOG("leaving S0, and Windows may write the hibernation file: dismounting the volumes\n");

    /* make sure that done only gets set by a run that starts after this */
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
