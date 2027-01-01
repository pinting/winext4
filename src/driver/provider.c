/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The volume provider. Windows doesn't give drive letters to partitions of a type that it
 * doesn't know (MBR type 0x83 or GPT "Linux filesystem"), and creates hidden volumes for them.
 * For a fixed disk without a partition table it doesn't create a volume at all.
 *
 * If one of these contains an ext4 filesystem, we create a volume device
 * \Device\WinExt4Volume<n> on top of it, tell the mount manager about it and ask for a drive
 * letter. The filesystem then gets mounted on this as on any other volume. The unique ID is
 * "WINEXT4:" plus the ext4 UUID, so that the letter can be remembered.
 *
 * We open the lower device exclusively, which causes RAW to be mounted there, so nothing else
 * can write to it underneath the filesystem. If the disk is safely removed, we dismount cleanly,
 * or refuse if there are open files. After a surprise removal all I/O fails and the volume
 * device gets deleted.
 *
 * Adapted from volume.c in WinLUKS (same author, LGPL-2.1-or-later). */

#include "winext4.h"
#include <initguid.h>
#include <wdmguid.h>

/* Define this here, as ntddstor.h has already been included and only declares it. */
DEFINE_GUID(E4_GUID_DEVINTERFACE_DISK, 0x53f56307L, 0xb6bf, 0x11d0, 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b);
DEFINE_GUID(E4_GUID_DEVINTERFACE_HIDDEN_VOLUME, 0x7f108a28L, 0x9833, 0x4b3b, 0xb7, 0x80, 0x2c, 0x6b, 0x5f, 0xa5, 0xc0, 0x62);

#define LOCK_RETRIES 20
#define LOCK_RETRY_MS 250



static NTSTATUS teardown(e4_voldev* vd, bool force, bool device_gone, bool in_pnp_callback);

/* ------------------------------------------------------------------------
 * Mount manager
 * ------------------------------------------------------------------------ */

static NTSTATUS mountmgr_ioctl(ULONG code, void* in, ULONG inlen, void* out, ULONG outlen, ULONG_PTR* ret_len) {
    UNICODE_STRING name;
    PFILE_OBJECT fo;
    PDEVICE_OBJECT dev;
    NTSTATUS Status;

    RtlInitUnicodeString(&name, MOUNTMGR_DEVICE_NAME);
    Status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &fo, &dev);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = e4_dev_ioctl(dev, fo, code, in, inlen, out, outlen, ret_len);
    ObDereferenceObject(fo);
    return Status;
}

static NTSTATUS mountmgr_arrival(e4_voldev* vd) {
    ULONG len = FIELD_OFFSET(MOUNTMGR_TARGET_NAME, DeviceName) + vd->devname.Length;
    MOUNTMGR_TARGET_NAME* tn = e4_alloc(PagedPool, len);
    NTSTATUS Status;

    if (!tn)
        return STATUS_INSUFFICIENT_RESOURCES;
    tn->DeviceNameLength = vd->devname.Length;
    RtlCopyMemory(tn->DeviceName, vd->devname.Buffer, vd->devname.Length);
    Status = mountmgr_ioctl(IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION, tn, len, NULL, 0, NULL);
    e4_free(tn);
    return Status;
}

/* ------------------------------------------------------------------------
 * Drive letters
 *
 * The mount manager stores a volume's letter in its database by unique ID, but only for as long
 * as the volume exists, as removing its mount points also removes the database entries. So we
 * remember letters ourselves in Parameters\DriveLetters, with the ext4 UUID as the value's name.
 * The data is "X", or "" if the user has removed the letter. We update this when a volume gets a
 * letter and when it goes away, so that changes made in Disk Management are kept.
 * ------------------------------------------------------------------------ */

static void uuid_text(const uint8_t* u, WCHAR* out) {
    static const char hex[] = "0123456789abcdef";
    unsigned o = 0;

    for (unsigned i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out[o++] = L'-';
        out[o++] = (WCHAR)hex[u[i] >> 4];
        out[o++] = (WCHAR)hex[u[i] & 15];
    }
    out[o] = 0;
}

static NTSTATUS letters_key(HANDLE* h) {
    static const WCHAR sub[] = L"\\Parameters\\DriveLetters";
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    NTSTATUS Status;

    path.MaximumLength = g_e4.regpath.Length + sizeof(sub);
    path.Length = 0;
    path.Buffer = e4_alloc(PagedPool, path.MaximumLength);
    if (!path.Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlAppendUnicodeStringToString(&path, &g_e4.regpath);
    RtlAppendUnicodeToString(&path, sub);
    InitializeObjectAttributes(&oa, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwCreateKey(h, KEY_QUERY_VALUE | KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
    e4_free(path.Buffer);
    return Status;
}

/* Looks up the remembered letter. Returns false if there isn't one. *letter is set to 0 if the
 * volume isn't supposed to have a letter. */
static bool remembered_letter(e4_voldev* vd, WCHAR* letter) {
    WCHAR name[40];
    UNICODE_STRING us;
    uint8_t buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 16];
    KEY_VALUE_PARTIAL_INFORMATION* kv = (void*)buf;
    ULONG ret;
    HANDLE h;
    bool found = false;

    *letter = 0;
    if (!NT_SUCCESS(letters_key(&h)))
        return false;
    uuid_text(vd->uuid, name);
    RtlInitUnicodeString(&us, name);
    if (NT_SUCCESS(ZwQueryValueKey(h, &us, KeyValuePartialInformation, kv, sizeof(buf), &ret)) && kv->Type == REG_SZ) {
        WCHAR c = kv->DataLength >= sizeof(WCHAR) ? *(WCHAR*)kv->Data : 0;
        found = true;
        if (c >= L'a' && c <= L'z')
            c -= 32;
        *letter = c >= L'A' && c <= L'Z' ? c : 0;
    }
    ZwClose(h);
    return found;
}

static void remember_letter(e4_voldev* vd, WCHAR letter) {
    WCHAR name[40], data[2] = { letter, 0 };
    UNICODE_STRING us;
    HANDLE h;

    if (!NT_SUCCESS(letters_key(&h)))
        return;
    uuid_text(vd->uuid, name);
    RtlInitUnicodeString(&us, name);
    ZwSetValueKey(h, &us, 0, REG_SZ, data, letter ? sizeof(data) : sizeof(WCHAR));
    ZwClose(h);
}

/* Returns the drive letter from a list of mount points, or 0 if there isn't one. */
static WCHAR letter_of(const MOUNTMGR_MOUNT_POINTS* mps, ULONG len) {
    static const WCHAR dos[] = L"\\DosDevices\\";

    for (ULONG i = 0; i < mps->NumberOfMountPoints; i++) {
        const MOUNTMGR_MOUNT_POINT* mp = &mps->MountPoints[i];
        const WCHAR* n;

        if ((ULONG_PTR)(&mps->MountPoints[i + 1]) > (ULONG_PTR)mps + len ||
            mp->SymbolicLinkNameOffset + mp->SymbolicLinkNameLength > len)
            break;
        n = (const WCHAR*)((const uint8_t*)mps + mp->SymbolicLinkNameOffset);
        if (mp->SymbolicLinkNameLength == sizeof(dos) + sizeof(WCHAR) && !memcmp(n, dos, sizeof(dos) - sizeof(WCHAR)) && n[13] == L':')
            return n[12];
    }
    return 0;
}

/* Sends IOCTL_MOUNTMGR_QUERY_POINTS or IOCTL_MOUNTMGR_DELETE_POINTS for the volume device.
 * *letter is set to the drive letter among its mount points. */
static NTSTATUS mountmgr_points(e4_voldev* vd, ULONG code, WCHAR* letter) {
    ULONG inlen = sizeof(MOUNTMGR_MOUNT_POINT) + vd->devname.Length;
    ULONG outlen = 4096;
    MOUNTMGR_MOUNT_POINT* mp;
    void* out = NULL;
    NTSTATUS Status = STATUS_SUCCESS;

    *letter = 0;
    mp = e4_zalloc(PagedPool, inlen);
    if (!mp)
        return STATUS_INSUFFICIENT_RESOURCES;
    mp->DeviceNameOffset = sizeof(MOUNTMGR_MOUNT_POINT);
    mp->DeviceNameLength = vd->devname.Length;
    RtlCopyMemory((uint8_t*)mp + sizeof(MOUNTMGR_MOUNT_POINT), vd->devname.Buffer, vd->devname.Length);

    for (int tries = 0; tries < 3; tries++) {
        ULONG_PTR ret = 0;

        out = e4_zalloc(PagedPool, outlen);
        if (!out) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        Status = mountmgr_ioctl(code, mp, inlen, out, outlen, &ret);
        if (Status == STATUS_BUFFER_OVERFLOW && ret >= sizeof(ULONG) && ((MOUNTMGR_MOUNT_POINTS*)out)->Size > outlen) {
            outlen = ((MOUNTMGR_MOUNT_POINTS*)out)->Size + 1024;
            e4_free(out);
            out = NULL;
            continue;
        }
        if (NT_SUCCESS(Status))
            *letter = letter_of(out, (ULONG)min(ret, (ULONG_PTR)outlen));
        break;
    }
    e4_free(out);
    e4_free(mp);
    return Status;
}

static NTSTATUS mountmgr_create_letter(e4_voldev* vd, WCHAR letter) {
    WCHAR link[] = L"\\DosDevices\\X:";
    ULONG linklen = sizeof(link) - sizeof(WCHAR);
    ULONG len = sizeof(MOUNTMGR_CREATE_POINT_INPUT) + linklen + vd->devname.Length;
    MOUNTMGR_CREATE_POINT_INPUT* cp = e4_zalloc(PagedPool, len);
    NTSTATUS Status;

    if (!cp)
        return STATUS_INSUFFICIENT_RESOURCES;
    link[12] = letter;
    cp->SymbolicLinkNameOffset = sizeof(*cp);
    cp->SymbolicLinkNameLength = (USHORT)linklen;
    cp->DeviceNameOffset = (USHORT)(sizeof(*cp) + linklen);
    cp->DeviceNameLength = vd->devname.Length;
    RtlCopyMemory((uint8_t*)cp + cp->SymbolicLinkNameOffset, link, linklen);
    RtlCopyMemory((uint8_t*)cp + cp->DeviceNameOffset, vd->devname.Buffer, vd->devname.Length);
    Status = mountmgr_ioctl(IOCTL_MOUNTMGR_CREATE_POINT, cp, len, NULL, 0, NULL);
    e4_free(cp);
    return Status;
}

/* Assigns a drive letter. This is the one restored by the mount manager, the one that we've
 * remembered, or the next free one. If automount is off or the user has removed the letter, we
 * don't assign one. */
static void mountmgr_letter(e4_voldev* vd) {
    MOUNTMGR_QUERY_AUTO_MOUNT am;
    MOUNTMGR_DRIVE_LETTER_INFORMATION dli;
    ULONG len = FIELD_OFFSET(MOUNTMGR_DRIVE_LETTER_TARGET, DeviceName) + vd->devname.Length;
    MOUNTMGR_DRIVE_LETTER_TARGET* t;
    ULONG_PTR ret = 0;
    WCHAR letter;
    NTSTATUS Status;

    if (NT_SUCCESS(mountmgr_points(vd, IOCTL_MOUNTMGR_QUERY_POINTS, &letter)) && letter) {
        LOG("volume %lu: drive letter %c: (restored by the mount manager)\n", vd->number, (char)letter);
        remember_letter(vd, letter);
        vd->lettered = true;
        return;
    }
    Status = mountmgr_ioctl(IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT, NULL, 0, &am, sizeof(am), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(am) && am.CurrentState == Disabled) {
        LOG("volume %lu: automount is off: no drive letter\n", vd->number);
        return;
    }
    vd->lettered = true;
    if (remembered_letter(vd, &letter)) {
        if (!letter) {
            LOG("volume %lu: no drive letter (it was removed)\n", vd->number);
            return;
        }
        Status = mountmgr_create_letter(vd, letter);
        if (NT_SUCCESS(Status)) {
            LOG("volume %lu: drive letter %c: (remembered)\n", vd->number, (char)letter);
            return;
        }
        LOG("volume %lu: the remembered drive letter %c: isn't available (%08lx)\n", vd->number, (char)letter, Status);
    }
    t = e4_alloc(PagedPool, len);
    if (!t)
        return;
    t->DeviceNameLength = vd->devname.Length;
    RtlCopyMemory(t->DeviceName, vd->devname.Buffer, vd->devname.Length);
    RtlZeroMemory(&dli, sizeof(dli));
    Status = mountmgr_ioctl(IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER, t, len, &dli, sizeof(dli), &ret);
    e4_free(t);
    if (!NT_SUCCESS(Status))
        WARN("volume %lu: IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER returned %08lx\n", vd->number, Status);
    else if (dli.CurrentDriveLetter) {
        LOG("volume %lu: drive letter %c:\n", vd->number, dli.CurrentDriveLetter);
        remember_letter(vd, (WCHAR)dli.CurrentDriveLetter);
    }
}

/* ------------------------------------------------------------------------
 * The list of devices
 * ------------------------------------------------------------------------ */

bool e4_is_lower_of_voldev(PDEVICE_OBJECT dev) {
    LIST_ENTRY* le;
    bool r = false;

    e4_lock_global_shared();
    for (le = g_e4.voldevs.Flink; le != &g_e4.voldevs; le = le->Flink) {
        e4_voldev* vd = CONTAINING_RECORD(le, e4_voldev, list);
        if (vd->lower_base == dev) {
            r = true;
            break;
        }
    }
    e4_unlock_global();
    return r;
}

/* ------------------------------------------------------------------------
 * Work items, for things that can't be done from within a PnP callback
 * ------------------------------------------------------------------------ */

typedef struct {
    PIO_WORKITEM item;
    e4_voldev* vd;          /* for teardown and unregistering */
    bool teardown, unregister;
    PVOID notify;
    UNICODE_STRING path;    /* for new devices */
    bool is_disk;
} e4_work;

static void probe_device(PUNICODE_STRING path, bool is_disk);

static void free_work(e4_work* w) {
    IoFreeWorkItem(w->item);
    e4_free(w->path.Buffer);
    e4_free(w);
}

static void __stdcall work_routine(PDEVICE_OBJECT DeviceObject, PVOID ctx) {
    e4_work* w = ctx;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (w->path.Buffer)
        probe_device(&w->path, w->is_disk);
    if (w->vd) {
        PDEVICE_OBJECT devobj = w->vd->devobj;

        if (w->teardown) {
            LOG("volume %lu: underlying device removed, tearing down\n", w->vd->number);
            teardown(w->vd, true, true, false);
        }
        if (w->unregister && w->notify)
            IoUnregisterPlugPlayNotificationEx(w->notify);
        ObDereferenceObject(devobj);
    }
    free_work(w);
}

static e4_work* alloc_work(void) {
    e4_work* w = e4_zalloc(NonPagedPoolNx, sizeof(e4_work));

    if (!w)
        return NULL;
    w->item = IoAllocateWorkItem(g_e4.ctldev);
    if (!w->item) {
        e4_free(w);
        return NULL;
    }
    return w;
}

/* Uses the work item that was allocated along with the volume, so that a removal can't fail
 * because of memory. */
static bool queue_vd_work(e4_voldev* vd, bool td, bool unregister, PVOID notify) {
    e4_work* w = InterlockedExchangePointer((PVOID*)&vd->work, NULL);

    if (!w)
        w = alloc_work();
    if (!w)
        return false;
    w->vd = vd;
    w->teardown = td;
    w->unregister = unregister;
    w->notify = notify;
    ObReferenceObject(vd->devobj);
    IoQueueWorkItem(w->item, work_routine, DelayedWorkQueue, w);
    return true;
}

/* ------------------------------------------------------------------------
 * PnP notifications from the lower device
 * ------------------------------------------------------------------------ */

/* Called when we know whether the removal that we closed this volume for has gone ahead
 * (teardown left vd->query). If something else prevented it, such as an open file on another
 * partition, open the volume again. The disk is staying, so there won't be another notification
 * for it. */
static bool removal_decided(e4_voldev* vd, bool cancelled, bool complete) {
    e4_work* w;

    if (!cancelled && !complete)
        return false;
    w = InterlockedExchangePointer((PVOID*)&vd->query, NULL);
    if (!w)
        return false;
    LOG("volume %lu: the removal it was closed for %s\n", vd->number, cancelled ? "was cancelled: opening it again" : "is done");
    if (!cancelled) {
        e4_free(w->path.Buffer);
        w->path.Buffer = NULL;
    }
    IoQueueWorkItem(w->item, work_routine, DelayedWorkQueue, w);
    return true;
}

static NTSTATUS __stdcall target_callback(PVOID NotificationStructure, PVOID Context) {
    TARGET_DEVICE_REMOVAL_NOTIFICATION* n = NotificationStructure;
    e4_voldev* vd = Context;
    NTSTATUS Status;

    if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_QUERY_REMOVE)) {
        if (vd->teardown_started)
            return STATUS_SUCCESS;
        LOG("volume %lu: underlying device query-remove\n", vd->number);
        Status = teardown(vd, false, false, true);
        if (!NT_SUCCESS(Status)) {
            LOG("volume %lu: vetoing removal (%08lx)\n", vd->number, Status);
            return STATUS_UNSUCCESSFUL;
        }
    } else if (removal_decided(vd, IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_CANCELLED) != 0,
                               IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_COMPLETE) != 0)) {
        /* we've already closed the volume */
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_COMPLETE)) {
        if (InterlockedCompareExchange(&vd->teardown_started, 0, 0))
            return STATUS_SUCCESS;
        LOG("volume %lu: underlying device removed without warning\n", vd->number);
        InterlockedExchange(&vd->state, VD_DEAD);
        if (!queue_vd_work(vd, true, false, NULL))
            ERR("volume %lu: couldn't queue teardown\n", vd->number);
    } else {
        const GUID* g = &n->Event;
        LOG("volume %lu: notification {%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}\n", vd->number, g->Data1,
            g->Data2, g->Data3, g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5],
            g->Data4[6], g->Data4[7]);
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Teardown
 * ------------------------------------------------------------------------ */

/* Dismounts whatever is mounted on the volume device. *h keeps it locked until it's deleted. */
static NTSTATUS dismount_fs(e4_voldev* vd, bool force, HANDLE* h) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status, lock_status;
    PVPB vpb;
    KIRQL irql;
    bool mounted;

    *h = NULL;
    IoAcquireVpbSpinLock(&irql);
    vpb = vd->devobj->Vpb;
    mounted = vpb && (vpb->Flags & VPB_MOUNTED);
    if (!mounted && vpb)
        vpb->Flags |= VPB_LOCKED;      /* this prevents any further mounts */
    IoReleaseVpbSpinLock(irql);
    if (!mounted)
        return STATUS_SUCCESS;

    InitializeObjectAttributes(&oa, &vd->devname, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwCreateFile(h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening for dismount failed: %08lx\n", vd->number, Status);
        *h = NULL;
        return force ? STATUS_SUCCESS : Status;
    }

    lock_status = ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(lock_status)) {
        LOG("volume %lu: FSCTL_LOCK_VOLUME returned %08lx%s\n", vd->number, lock_status, force ? ", forcing" : "");
        if (!force) {
            ZwClose(*h);
            *h = NULL;
            return STATUS_DEVICE_BUSY;
        }
    }
    Status = ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: FSCTL_DISMOUNT_VOLUME returned %08lx\n", vd->number, Status);
        if (!force) {
            if (NT_SUCCESS(lock_status))
                ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0);
            ZwClose(*h);
            *h = NULL;
            return Status;
        }
    }
    IoAcquireVpbSpinLock(&irql);
    vpb = vd->devobj->Vpb;
    if (vpb && !(vpb->Flags & VPB_MOUNTED))
        vpb->Flags |= VPB_LOCKED;
    IoReleaseVpbSpinLock(irql);
    return STATUS_SUCCESS;
}

/* Prevents mounts on the volume, or allows them again if it's not being closed after all. PnP
 * does the same to volumes on a device that's being removed, and dismounting doesn't clear it.
 *
 * VPB_LOCKED isn't enough for this. It can only be set once the dismount is over, and a mount
 * following a failed verification doesn't check it (IoVerifyVolume, where RAW accepts any
 * device). If something is mounted on a device when it's deleted, the device never goes away.
 * Windows then crashes when shutting down, as PopFlushVolumes finds it in the list of volumes. */
static void forbid_mounts(PDEVICE_OBJECT devobj, bool forbid) {
    KIRQL irql;

    IoAcquireVpbSpinLock(&irql);
    if (devobj->Vpb) {
        if (forbid)
            devobj->Vpb->Flags |= VPB_REMOVE_PENDING;
        else
            devobj->Vpb->Flags &= ~VPB_REMOVE_PENDING;
    }
    IoReleaseVpbSpinLock(irql);
}

/* This is the last step before deleting the device. Afterwards nothing is mounted on it, unless
 * the filesystem has refused to dismount, and nothing can be. The I/O manager holds the
 * DeviceLock while mounting and verifying. By taking it, we wait for anybody doing so at the
 * moment, and keep others out until the device has been deleted (end_mounts_done). *h is the
 * handle from the dismount. Returns true if we've got the lock. */
static bool end_mounts(e4_voldev* vd, HANDLE* h) {
    PDEVICE_OBJECT devobj = vd->devobj;

    for (int tries = 0;; tries++) {
        LARGE_INTEGER timeout;
        bool locked, mounted;
        HANDLE again;
        KIRQL irql;

        /* nothing can legitimately hold it for this long, as there's no way to reach the disk */
        timeout.QuadPart = -10LL * 10000000;
        KeEnterCriticalRegion();
        locked = KeWaitForSingleObject(&devobj->DeviceLock, Executive, KernelMode, FALSE, &timeout) == STATUS_SUCCESS;

        forbid_mounts(devobj, true);
        IoAcquireVpbSpinLock(&irql);
        mounted = devobj->Vpb && (devobj->Vpb->Flags & VPB_MOUNTED);
        IoReleaseVpbSpinLock(irql);

        if (!mounted || tries == 3) {
            if (mounted || !locked)
                LOG("volume %lu: still mounted: %u, locked: %u\n", vd->number, mounted, locked);
            return locked;
        }

        if (locked)
            KeSetEvent(&devobj->DeviceLock, IO_NO_INCREMENT, FALSE);
        KeLeaveCriticalRegion();

        LOG("volume %lu: mounted again during the close\n", vd->number);
        dismount_fs(vd, true, &again);
        if (*h)
            ZwClose(*h);
        *h = again;
        e4_sleep_ms(100);
    }
}

static void end_mounts_done(PDEVICE_OBJECT devobj, bool locked) {
    if (locked)
        KeSetEvent(&devobj->DeviceLock, IO_NO_INCREMENT, FALSE);
    KeLeaveCriticalRegion();
}

static void free_resources(e4_voldev* vd) {
    e4_work* w = InterlockedExchangePointer((PVOID*)&vd->work, NULL);

    if (w)
        free_work(w);
    if (vd->lock_handle) {
        ZwClose(vd->lock_handle);
        vd->lock_handle = NULL;
    }
    if (vd->lower_fo) {
        ObDereferenceObject(vd->lower_fo);
        vd->lower_fo = NULL;
        vd->lower_dev = NULL;
        vd->lower_base = NULL;
    }
    e4_free(vd->lower_path.Buffer);
    vd->lower_path.Buffer = NULL;
}

/* Removes the volume device. force means to dismount even if there are open files. device_gone
 * means that the lower device no longer exists. in_pnp_callback means that we've been called by
 * our own notification callback, and so can't unregister it. */
static NTSTATUS teardown(e4_voldev* vd, bool force, bool device_gone, bool in_pnp_callback) {
    WCHAR letter = 0;
    PDEVICE_OBJECT devobj = vd->devobj;
    HANDLE dh = NULL;
    PVOID notify;
    NTSTATUS Status;
    bool locked;

    if (InterlockedCompareExchange(&vd->teardown_started, 1, 0) != 0)
        return STATUS_DEVICE_BUSY;
    ObReferenceObject(devobj);
    LOG("volume %lu: closing (force %u, device gone %u)\n", vd->number, force, device_gone);

    if (in_pnp_callback || device_gone)
        InterlockedExchange(&vd->no_target_relation, 1);
    if (device_gone) {
        devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vd->state, VD_DEAD);
    } else
        InterlockedCompareExchange(&vd->state, VD_CLOSING, VD_ACTIVE);

    forbid_mounts(devobj, true);
    Status = dismount_fs(vd, force, &dh);
    if (!NT_SUCCESS(Status)) {
        forbid_mounts(devobj, false);
        if (!device_gone)
            InterlockedExchange(&vd->no_target_relation, 0);
        InterlockedCompareExchange(&vd->state, VD_ACTIVE, VD_CLOSING);
        InterlockedExchange(&vd->teardown_started, 0);
        ObDereferenceObject(devobj);
        return Status;
    }

    InterlockedExchange(&vd->state, VD_DEAD);
    for (int tries = 0;; tries++) {
        Status = mountmgr_points(vd, IOCTL_MOUNTMGR_DELETE_POINTS, &letter);
        if (NT_SUCCESS(Status) || Status != STATUS_INSUFFICIENT_RESOURCES || tries == 39)
            break;
        e4_sleep_ms(50);
    }
    if (!NT_SUCCESS(Status))
        LOG("volume %lu: IOCTL_MOUNTMGR_DELETE_POINTS returned %08lx\n", vd->number, Status);
    else if (vd->lettered)
        remember_letter(vd, letter);    /* remember the letter that it had, in case it was changed or removed */

    ExWaitForRundownProtectionRelease(&vd->rundown);
    locked = end_mounts(vd, &dh);
    IoDeleteDevice(devobj);
    end_mounts_done(devobj, locked);
    if (dh)
        ZwClose(dh);

    notify = InterlockedExchangePointer(&vd->pnp_notify, NULL);

    e4_lock_global_excl();
    RemoveEntryList(&vd->list);
    InitializeListHead(&vd->list);
    e4_unlock_global();
    InterlockedDecrement(&g_e4.volume_devices);

    if (notify) {
        if (in_pnp_callback) {
            /* Stay registered until we know whether the device is really going away, see
             * removal_decided. */
            e4_work* w = InterlockedExchangePointer((PVOID*)&vd->work, NULL);

            if (w) {
                w->vd = vd;
                w->unregister = true;
                w->notify = notify;
                w->path = vd->lower_path;
                w->is_disk = vd->is_disk;
                vd->lower_path.Buffer = NULL;
                ObReferenceObject(devobj);
                InterlockedExchangePointer((PVOID*)&vd->query, w);
            } else if (!queue_vd_work(vd, false, true, notify))
                ERR("volume %lu: couldn't queue unregistration\n", vd->number);
        } else
            IoUnregisterPlugPlayNotificationEx(notify);
    }
    free_resources(vd);
    LOG("volume %lu: closed\n", vd->number);
    ObDereferenceObject(devobj);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * New devices: check what's on them, and create a volume device if necessary
 * ------------------------------------------------------------------------ */

/* Gets exclusive access to the lower device. This opens it exclusively rather than using
 * FSCTL_LOCK_VOLUME, which causes deadlocks during a safe removal. See lock_lower in WinLUKS. */
static NTSTATUS lock_lower(e4_voldev* vd) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    HANDLE h = NULL;
    ACCESS_MASK access = vd->readonly ? (GENERIC_READ | SYNCHRONIZE) : (GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE);
    PFILE_OBJECT lfo;

    InitializeObjectAttributes(&oa, &vd->lower_path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    for (int i = 0; i < LOCK_RETRIES; i++) {
        Status = ZwCreateFile(&h, access, &oa, &iosb, NULL, 0, 0, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if ((Status == STATUS_MEDIA_WRITE_PROTECTED || Status == STATUS_ACCESS_DENIED) && (access & GENERIC_WRITE)) {
            access = GENERIC_READ | SYNCHRONIZE;
            i--;
            continue;
        }
        if (Status != STATUS_SHARING_VIOLATION)
            break;
        e4_sleep_ms(LOCK_RETRY_MS);
    }
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening the device underneath exclusively returned %08lx\n", vd->number, Status);
        return Status == STATUS_SHARING_VIOLATION ? STATUS_DEVICE_BUSY : Status;
    }
    Status = ObReferenceObjectByHandle(h, 0, E4_FILE_TYPE, KernelMode, (void**)&lfo, NULL);
    if (NT_SUCCESS(Status)) {
        if (lfo->DeviceObject != vd->lower_base)
            Status = STATUS_MEDIA_CHANGED;
        ObDereferenceObject(lfo);
    }
    if (!NT_SUCCESS(Status)) {
        ZwClose(h);
        return Status;
    }
    if (!(access & GENERIC_WRITE))
        vd->readonly = true;
    vd->lock_handle = h;
    return STATUS_SUCCESS;
}

static void format_devname(ULONG number, WCHAR* buf, PUNICODE_STRING us) {
    static const WCHAR prefix[] = L"\\Device\\WinExt4Volume";
    ULONG len = sizeof(prefix) / sizeof(WCHAR) - 1, i = 0;
    WCHAR digits[12];

    RtlCopyMemory(buf, prefix, sizeof(prefix) - sizeof(WCHAR));
    do {
        digits[i++] = (WCHAR)(L'0' + number % 10);
        number /= 10;
    } while (number);
    while (i > 0)
        buf[len++] = digits[--i];
    buf[len] = 0;
    us->Buffer = buf;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = E4_MAX_DEVNAME * sizeof(WCHAR);
}

/* A device that might contain an ext4 volume. */
typedef struct {
    PUNICODE_STRING path;
    PFILE_OBJECT fo;
    PDEVICE_OBJECT dev;
    ULONG64 length;
    ULONG sector;
    struct e4_probe probe;
} candidate;

/* Whether this status means that a new disk isn't ready yet. */
static bool is_getting_ready(NTSTATUS Status) {
    return Status == STATUS_DEVICE_NOT_READY || Status == STATUS_VERIFY_REQUIRED || Status == STATUS_NO_MEDIA_IN_DEVICE;
}

/* Opens it directly, so that this doesn't cause anything to be mounted. */
static bool open_candidate(candidate* c) {
    NTSTATUS Status;

    for (int tries = 0;; tries++) {
        Status = IoGetDeviceObjectPointer(c->path, FILE_READ_ATTRIBUTES, &c->fo, &c->dev);
        if (NT_SUCCESS(Status))
            return true;
        if (tries == 9 || (!is_getting_ready(Status) && Status != STATUS_SHARING_VIOLATION))
            break;
        e4_sleep_ms(100);
    }
    LOG("%wZ: can't be opened (%08lx)\n", c->path, Status);
    c->fo = NULL;
    return false;
}

/* For whole disks, we only want fixed ones without a partition table. Windows creates a volume
 * by itself for removable media without one. */
static bool is_unpartitioned(candidate* c) {
    DRIVE_LAYOUT_INFORMATION_EX* dl;
    ULONG dllen = 4096;
    ULONG_PTR ret;
    bool parts = false;

    if (c->fo->DeviceObject->Characteristics & FILE_REMOVABLE_MEDIA)
        return false;
    dl = e4_alloc(PagedPool, dllen);
    if (!dl)
        return false;
    if (NT_SUCCESS(e4_dev_ioctl(c->dev, c->fo, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, dl, dllen, &ret))) {
        parts = dl->PartitionStyle == PARTITION_STYLE_GPT;
        /* an MBR without any partitions counts as not having one */
        for (ULONG i = 0; dl->PartitionStyle == PARTITION_STYLE_MBR && i < dl->PartitionCount; i++)
            if (dl->PartitionEntry[i].Mbr.PartitionType != PARTITION_ENTRY_UNUSED)
                parts = true;
    }
    e4_free(dl);
    return !parts;
}

static bool read_dimensions(candidate* c) {
    GET_LENGTH_INFORMATION gli;
    DISK_GEOMETRY geom;
    ULONG_PTR ret;
    NTSTATUS Status;

    c->sector = 512;
    Status = e4_dev_ioctl(c->dev, c->fo, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geom, sizeof(geom), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(geom) && geom.BytesPerSector >= 512 && geom.BytesPerSector <= 65536 &&
        !(geom.BytesPerSector & (geom.BytesPerSector - 1)))
        c->sector = geom.BytesPerSector;
    for (int tries = 0;; tries++) {
        Status = e4_dev_ioctl(c->dev, c->fo, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof(gli), &ret);
        if (NT_SUCCESS(Status) || tries == 9 || !is_getting_ready(Status))
            break;
        e4_sleep_ms(100);
    }
    if (!NT_SUCCESS(Status) || ret < sizeof(gli)) {
        WARN("%wZ: its length isn't known (%08lx)\n", c->path, Status);
        return false;
    }
    c->length = (ULONG64)gli.Length.QuadPart;
    return gli.Length.QuadPart >= 65536;
}

/* Whether it contains an ext4 filesystem that we're allowed to mount. */
static bool has_our_volume(candidate* c) {
    e4_kdev kd = { .target = c->dev, .fo = c->fo, .sector = c->sector, .override_verify = TRUE };
    int err;

    for (int tries = 0;; tries++) {
        err = e4_probe_dev(&kd, c->length, c->sector, &c->probe);
        if (!err || tries == 9)
            break;
        e4_sleep_ms(100);
    }
    if (err)
        WARN("%wZ: can't be read: %s\n", c->path, e4_strerror(err));
    else if (c->probe.verdict == E4_REFUSE)
        WARN("%wZ: ext4 that can't be mounted: %s\n", c->path, c->probe.why);
    else if (c->probe.verdict != E4_NOT_EXT4) {
        if (!e4_removable_refused(c->dev, c->fo))
            return true;
        WARN("%wZ: ext4 on a removable disk, left alone (AllowRemovable is 0)\n", c->path);
    }
    return false;
}

/* Creates the volume device, without telling anybody about it yet. On success this takes over
 * the candidate's file object. */
static e4_voldev* create_voldev(candidate* c, bool is_disk) {
    ULONG number = (ULONG)InterlockedIncrement(&g_e4.next_voldev);
    WCHAR devname_buf[E4_MAX_DEVNAME];
    UNICODE_STRING devname;
    PDEVICE_OBJECT devobj;
    e4_voldev* vd;
    NTSTATUS Status;

    format_devname(number, devname_buf, &devname);
    Status = IoCreateDevice(g_e4.drvobj, sizeof(e4_voldev), &devname, FILE_DEVICE_DISK, 0, FALSE, &devobj);
    if (!NT_SUCCESS(Status)) {
        ERR("IoCreateDevice(%wZ) returned %08lx\n", &devname, Status);
        return NULL;
    }
    vd = devobj->DeviceExtension;
    RtlZeroMemory(vd, sizeof(*vd));
    vd->type = E4_NODE_VOLDEV;
    vd->devobj = devobj;
    vd->number = number;
    format_devname(number, vd->devname_buf, &vd->devname);
    ExInitializeRundownProtection(&vd->rundown);
    InitializeListHead(&vd->list);
    vd->is_disk = is_disk;
    vd->lower_fo = c->fo;
    c->fo = NULL;
    vd->lower_dev = c->dev;
    vd->lower_base = vd->lower_fo->DeviceObject;
    vd->length = c->length;
    vd->sector_size = c->sector;
    vd->removable = (vd->lower_base->Characteristics & FILE_REMOVABLE_MEDIA) != 0;
    vd->readonly = e4_dev_ioctl(c->dev, vd->lower_fo, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL) ==
                   STATUS_MEDIA_WRITE_PROTECTED;
    RtlCopyMemory(vd->uuid, c->probe.uuid, 16);
    RtlCopyMemory(vd->unique_id, "WINEXT4:", 8);
    RtlCopyMemory(vd->unique_id + 8, c->probe.uuid, 16);
    vd->unique_id_len = 24;
    vd->work = (PIO_WORKITEM)alloc_work();
    vd->lower_path.Buffer = e4_alloc(PagedPool, c->path->Length);
    if (vd->work && vd->lower_path.Buffer) {
        RtlCopyMemory(vd->lower_path.Buffer, c->path->Buffer, c->path->Length);
        vd->lower_path.Length = vd->lower_path.MaximumLength = c->path->Length;
        return vd;
    }
    free_resources(vd);
    IoDeleteDevice(devobj);
    return NULL;
}

/* Adds vd to the list, unless there's already a volume with the same device or UUID. *dying is
 * set if that one is about to go away. */
static NTSTATUS try_enlist(e4_voldev* vd, bool* dying) {
    NTSTATUS Status = STATUS_SUCCESS;

    *dying = false;
    e4_lock_global_excl();
    for (LIST_ENTRY* le = g_e4.voldevs.Flink; le != &g_e4.voldevs; le = le->Flink) {
        e4_voldev* v = CONTAINING_RECORD(le, e4_voldev, list);
        bool same_device = v->lower_base == vd->lower_base;

        if (!same_device && RtlCompareMemory(v->uuid, vd->uuid, 16) != 16)
            continue;
        Status = same_device ? STATUS_DEVICE_BUSY : STATUS_OBJECT_NAME_COLLISION;
        if (v->state != VD_ACTIVE)
            *dying = true;
    }
    if (NT_SUCCESS(Status))
        InsertTailList(&g_e4.voldevs, &vd->list);
    e4_unlock_global();
    return Status;
}

/* Gets exclusive access to the lower device. vd has to be in the list before this, as opening it
 * causes a mount, and the filesystem has to know that we're using the device. */
static bool claim_device(e4_voldev* vd) {
    NTSTATUS Status;
    bool dying;

    /* if an old volume is still being removed, wait for it, as somebody might have unplugged the
     * disk and plugged it back in quickly */
    for (int tries = 0;; tries++) {
        Status = try_enlist(vd, &dying);
        if (NT_SUCCESS(Status) || !dying || tries == 60)
            break;
        e4_sleep_ms(50);
    }
    if (!NT_SUCCESS(Status)) {
        if (Status == STATUS_OBJECT_NAME_COLLISION)
            WARN("%wZ: another ext4 volume with the same UUID is already open\n", &vd->lower_path);
        return false;
    }
    if (NT_SUCCESS(lock_lower(vd)))
        return true;
    e4_lock_global_excl();
    RemoveEntryList(&vd->list);
    e4_unlock_global();
    return false;
}

static void start_voldev(e4_voldev* vd) {
    PDEVICE_OBJECT devobj = vd->devobj;

    devobj->Flags |= DO_DIRECT_IO;
    devobj->AlignmentRequirement = vd->lower_dev->AlignmentRequirement;
    devobj->StackSize = (CCHAR)(vd->lower_dev->StackSize + 1);
    devobj->SectorSize = (USHORT)vd->sector_size;
    if (vd->readonly)
        devobj->Characteristics |= FILE_READ_ONLY_DEVICE;
    if (vd->removable)
        devobj->Characteristics |= FILE_REMOVABLE_MEDIA;
    e4_set_device_dacl(devobj, true);
    devobj->Flags &= ~DO_DEVICE_INITIALIZING;
    InterlockedIncrement(&g_e4.volume_devices);
}

/* Tells the mount manager about the volume, and registers for notifications about the lower
 * device. */
static NTSTATUS announce_voldev(e4_voldev* vd) {
    NTSTATUS Status = IoRegisterPlugPlayNotification(EventCategoryTargetDeviceChange, 0, vd->lower_fo, g_e4.drvobj,
                                                     target_callback, vd, &vd->pnp_notify);

    if (!NT_SUCCESS(Status)) {
        ERR("volume %lu: IoRegisterPlugPlayNotification returned %08lx\n", vd->number, Status);
        vd->pnp_notify = NULL;
        return Status;
    }
    if (vd->state == VD_DEAD) {
        /* The device went away before vd->pnp_notify was set, so its teardown might not have
         * seen that. */
        PVOID notify = InterlockedExchangePointer(&vd->pnp_notify, NULL);
        if (notify)
            IoUnregisterPlugPlayNotificationEx(notify);
    }
    for (int tries = 0;; tries++) {
        Status = mountmgr_arrival(vd);
        if (NT_SUCCESS(Status) || Status != STATUS_INSUFFICIENT_RESOURCES || tries == 9)
            break;
        e4_sleep_ms(50);
    }
    if (!NT_SUCCESS(Status))
        ERR("volume %lu: IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION returned %08lx\n", vd->number, Status);
    return Status;
}

static void add_volume(candidate* c, bool is_disk) {
    e4_voldev* vd = create_voldev(c, is_disk);
    PDEVICE_OBJECT devobj;

    if (!vd)
        return;
    devobj = vd->devobj;
    if (!claim_device(vd)) {
        free_resources(vd);
        IoDeleteDevice(devobj);
        return;
    }
    start_voldev(vd);
    /* The lower device can go away from here on, which causes a teardown. Take a reference so
     * that vd stays valid. */
    ObReferenceObject(devobj);
    if (NT_SUCCESS(announce_voldev(vd))) {
        LOG("volume %lu: ext4 \"%s\" on %wZ (%llu bytes, %lu-byte sectors%s)\n", vd->number, c->probe.label, c->path,
            (unsigned long long)vd->length, vd->sector_size, vd->readonly ? ", read-only" : "");
        mountmgr_letter(vd);
    } else
        teardown(vd, true, false, false);
    ObDereferenceObject(devobj);
}

static void probe_device(PUNICODE_STRING path, bool is_disk) {
    candidate c = { .path = path };

    if (g_e4.shutting_down || !open_candidate(&c))
        return;
    if (c.fo->DeviceObject->DriverObject != g_e4.drvobj && !e4_is_lower_of_voldev(c.fo->DeviceObject) &&
        (!is_disk || is_unpartitioned(&c)) && read_dimensions(&c) && has_our_volume(&c))
        add_volume(&c, is_disk);
    if (c.fo)
        ObDereferenceObject(c.fo);
}

/* ------------------------------------------------------------------------
 * Device interface notifications
 * ------------------------------------------------------------------------ */

static NTSTATUS queue_probe(const UNICODE_STRING* path, bool is_disk) {
    e4_work* w = alloc_work();

    if (!w)
        return STATUS_INSUFFICIENT_RESOURCES;
    w->path.Buffer = e4_alloc(PagedPool, path->Length);
    if (!w->path.Buffer) {
        free_work(w);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(w->path.Buffer, path->Buffer, path->Length);
    w->path.Length = w->path.MaximumLength = path->Length;
    w->is_disk = is_disk;
    IoQueueWorkItem(w->item, work_routine, DelayedWorkQueue, w);
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall iface_callback(PVOID NotificationStructure, PVOID Context) {
    DEVICE_INTERFACE_CHANGE_NOTIFICATION* n = NotificationStructure;

    if (IsEqualGUID(&n->Event, &GUID_DEVICE_INTERFACE_ARRIVAL) && !g_e4.shutting_down)
        queue_probe(n->SymbolicLinkName, Context == (PVOID)2);
    return STATUS_SUCCESS;
}

/* Probes all devices of a kind. This does nothing for those that we have a volume for already. */
static NTSTATUS rescan_kind(const GUID* kind, bool is_disk) {
    NTSTATUS Status;
    PWSTR list;

    Status = IoGetDeviceInterfaces(kind, NULL, 0, &list);
    if (!NT_SUCCESS(Status))
        return Status;
    for (PWSTR name = list; *name && NT_SUCCESS(Status);) {
        UNICODE_STRING us;

        RtlInitUnicodeString(&us, name);
        Status = queue_probe(&us, is_disk);
        name += us.Length / sizeof(WCHAR) + 1;
    }
    ExFreePool(list);
    return Status;
}

NTSTATUS e4_provider_rescan(void) {
    NTSTATUS Status;

    if (g_e4.shutting_down)
        return STATUS_DEVICE_NOT_READY;
    Status = rescan_kind(&E4_GUID_DEVINTERFACE_HIDDEN_VOLUME, false);
    return NT_SUCCESS(Status) ? rescan_kind(&E4_GUID_DEVINTERFACE_DISK, true) : Status;
}

void e4_provider_start(void) {
    NTSTATUS Status;

    Status = IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange, PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                                            (PVOID)&E4_GUID_DEVINTERFACE_HIDDEN_VOLUME, g_e4.drvobj, iface_callback, (PVOID)1,
                                            &g_e4.notify_hidden);
    if (!NT_SUCCESS(Status))
        ERR("hidden volume notifications: %08lx\n", Status);
    Status = IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange, PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                                            (PVOID)&E4_GUID_DEVINTERFACE_DISK, g_e4.drvobj, iface_callback, (PVOID)2,
                                            &g_e4.notify_disk);
    if (!NT_SUCCESS(Status))
        ERR("disk notifications: %08lx\n", Status);
}

void e4_provider_stop(void) {
    if (g_e4.notify_hidden)
        IoUnregisterPlugPlayNotificationEx(g_e4.notify_hidden);
    if (g_e4.notify_disk)
        IoUnregisterPlugPlayNotificationEx(g_e4.notify_disk);
    g_e4.notify_hidden = g_e4.notify_disk = NULL;
}

/* ------------------------------------------------------------------------
 * I/O on the volume devices
 * ------------------------------------------------------------------------ */

static NTSTATUS fwd_complete(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    e4_voldev* vd = ctx;

    UNREFERENCED_PARAMETER(dev);
    if (irp->PendingReturned)
        IoMarkIrpPending(irp);
    ExReleaseRundownProtection(&vd->rundown);
    return STATUS_CONTINUE_COMPLETION;
}

/* Passes the IRP on to the lower device. */
static NTSTATUS forward(e4_voldev* vd, PIRP Irp) {
    if (!ExAcquireRundownProtection(&vd->rundown))
        return e4_complete(Irp, STATUS_NO_SUCH_DEVICE, 0);
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoGetNextIrpStackLocation(Irp)->FileObject = vd->lower_fo;
    IoSetCompletionRoutine(Irp, fwd_complete, vd, TRUE, TRUE, TRUE);
    return IoCallDriver(vd->lower_dev, Irp);
}

static NTSTATUS rw(e4_voldev* vd, PIRP Irp, bool write) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    uint64_t off = (uint64_t)(write ? sl->Parameters.Write.ByteOffset.QuadPart : sl->Parameters.Read.ByteOffset.QuadPart);
    ULONG len = write ? sl->Parameters.Write.Length : sl->Parameters.Read.Length;

    if (write && vd->readonly)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if ((LONGLONG)off < 0 || off > vd->length || len > vd->length - off || ((off | len) & (vd->sector_size - 1)))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (len == 0)
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    return forward(vd, Irp);
}

/* Returns data to the mount manager. All of its structures begin with the length as a USHORT,
 * and have a variable part beginning at offset. len is the length of that, and fixed is the size
 * of the structure. */
static NTSTATUS answer_mountdev(PIRP Irp, const void* data, USHORT len, ULONG fixed, ULONG offset) {
    ULONG room = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength;
    uint8_t* out = Irp->AssociatedIrp.SystemBuffer;

    if (room < fixed)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    RtlZeroMemory(out, fixed);
    *(USHORT*)out = len;
    if (room < offset + len)
        return e4_complete(Irp, STATUS_BUFFER_OVERFLOW, fixed);
    RtlCopyMemory(out + offset, data, len);
    return e4_complete(Irp, STATUS_SUCCESS, offset + len);
}

/* If the structure has any padding the caller needs to zero it first, as it gets copied as well. */
static NTSTATUS answer_ioctl(PIRP Irp, const void* data, ULONG len) {
    if (IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength < len)
        return e4_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, data, len);
    return e4_complete(Irp, STATUS_SUCCESS, len);
}

/* Handles requests from the mount manager. Returns false if this isn't one. */
static bool mountdev_ioctl(e4_voldev* vd, PIRP Irp, ULONG code, NTSTATUS* Status) {
    switch (code) {
    case IOCTL_MOUNTDEV_QUERY_DEVICE_NAME:
        *Status = answer_mountdev(Irp, vd->devname.Buffer, vd->devname.Length, sizeof(MOUNTDEV_NAME),
                                  FIELD_OFFSET(MOUNTDEV_NAME, Name));
        return true;
    case IOCTL_MOUNTDEV_QUERY_UNIQUE_ID:
        *Status = answer_mountdev(Irp, vd->unique_id, (USHORT)vd->unique_id_len, sizeof(MOUNTDEV_UNIQUE_ID),
                                  FIELD_OFFSET(MOUNTDEV_UNIQUE_ID, UniqueId));
        return true;
    case IOCTL_MOUNTDEV_QUERY_SUGGESTED_LINK_NAME:
    case IOCTL_MOUNTDEV_QUERY_STABLE_GUID:
        *Status = e4_complete(Irp, STATUS_NOT_FOUND, 0);
        return true;
    case IOCTL_MOUNTDEV_LINK_CREATED:
    case IOCTL_MOUNTDEV_LINK_DELETED:
    case CTL_CODE(MOUNTDEVCONTROLTYPE, 4, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS):
    case CTL_CODE(MOUNTDEVCONTROLTYPE, 5, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS):
        *Status = e4_complete(Irp, STATUS_SUCCESS, 0);
        return true;
    }
    return false;
}

static NTSTATUS vd_ioctl(e4_voldev* vd, PIRP Irp) {
    ULONG code = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.IoControlCode;
    GET_LENGTH_INFORMATION length = { .Length.QuadPart = (LONGLONG)vd->length };
    PARTITION_INFORMATION part;
    PARTITION_INFORMATION_EX part_ex;
    VOLUME_GET_GPT_ATTRIBUTES_INFORMATION gpt = { 0 };
    ULONG changes = 0;
    BOOLEAN dynamic = FALSE;
    NTSTATUS Status;

    if (mountdev_ioctl(vd, Irp, code, &Status))
        return Status;
    if (vd->state == VD_DEAD)
        return e4_complete(Irp, STATUS_NO_SUCH_DEVICE, 0);

    switch (code) {
    case IOCTL_DISK_GET_LENGTH_INFO:
        return answer_ioctl(Irp, &length, sizeof(length));
    case IOCTL_DISK_GET_PARTITION_INFO:
        RtlZeroMemory(&part, sizeof(part));
        part.PartitionLength = length.Length;
        part.PartitionType = PARTITION_IFS;
        part.RecognizedPartition = TRUE;
        return answer_ioctl(Irp, &part, sizeof(part));
    case IOCTL_DISK_GET_PARTITION_INFO_EX:
        RtlZeroMemory(&part_ex, sizeof(part_ex));
        part_ex.PartitionStyle = PARTITION_STYLE_MBR;
        part_ex.PartitionLength = length.Length;
        part_ex.Mbr.PartitionType = PARTITION_IFS;
        part_ex.Mbr.RecognizedPartition = TRUE;
        return answer_ioctl(Irp, &part_ex, sizeof(part_ex));
    case IOCTL_VOLUME_GET_GPT_ATTRIBUTES:
        return answer_ioctl(Irp, &gpt, sizeof(gpt));
    case IOCTL_VOLUME_IS_DYNAMIC:
        return answer_ioctl(Irp, &dynamic, sizeof(dynamic));
    case IOCTL_DISK_CHECK_VERIFY:
    case IOCTL_STORAGE_CHECK_VERIFY:
    case IOCTL_STORAGE_CHECK_VERIFY2:
        /* If there isn't enough room for the media change count, the caller doesn't want it. */
        if (IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(changes))
            return answer_ioctl(Irp, &changes, sizeof(changes));
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    case IOCTL_DISK_SET_PARTITION_INFO:
    case IOCTL_DISK_SET_PARTITION_INFO_EX:
    case IOCTL_DISK_IS_WRITABLE:
        return e4_complete(Irp, vd->readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS, 0);
    case IOCTL_DISK_MEDIA_REMOVAL:
    case IOCTL_STORAGE_MEDIA_REMOVAL:
    case IOCTL_DISK_UPDATE_PROPERTIES:
    case IOCTL_VOLUME_ONLINE:
    case IOCTL_VOLUME_OFFLINE:
    case IOCTL_VOLUME_POST_ONLINE:
    case IOCTL_VOLUME_IS_IO_CAPABLE:
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    case IOCTL_VOLUME_IS_OFFLINE:
        return e4_complete(Irp, STATUS_UNSUCCESSFUL, 0);
    case IOCTL_DISK_GET_DRIVE_LAYOUT:
    case IOCTL_DISK_GET_DRIVE_LAYOUT_EX:
    case IOCTL_DISK_SET_DRIVE_LAYOUT:
    case IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
    case IOCTL_DISK_CREATE_DISK:
    case IOCTL_DISK_DELETE_DRIVE_LAYOUT:
        /* this is a volume rather than a disk with partitions */
        return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    /* Pass on everything else to the lower device, including geometry, storage properties,
     * extents and the device number. */
    return forward(vd, Irp);
}

/* Handles IRP_MN_QUERY_DEVICE_RELATIONS for TargetDeviceRelation. As we're not a PnP device we
 * return the PDO below us. This receives notifications for handles (used by Explorer) and the
 * filesystem's volume events, see io.c in WinLUKS.
 *
 * We only do this if there's a file object. When attaching a virtual disk stored on our volume,
 * vhdmp.sys asks without one and never drops the reference that it gets. In our case this would
 * be a reference to the actual disk, whose driver then couldn't be unloaded after the disk is
 * removed. No NVMe disk would start again until the next reboot. */
static NTSTATUS query_target_relation(e4_voldev* vd, PIRP Irp) {
    PDEVICE_OBJECT top;
    PIRP Irp2;
    PIO_STACK_LOCATION sp;
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status;

    if (vd->state == VD_DEAD || vd->no_target_relation || !IoGetCurrentIrpStackLocation(Irp)->FileObject ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || !ExAcquireRundownProtection(&vd->rundown)) {
        Status = Irp->IoStatus.Status;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return Status;
    }
    top = IoGetAttachedDeviceReference(vd->lower_base);
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    Irp2 = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, top, NULL, 0, NULL, &event, &iosb);
    if (Irp2) {
        Irp2->IoStatus.Status = STATUS_NOT_SUPPORTED;
        Irp2->IoStatus.Information = 0;
        sp = IoGetNextIrpStackLocation(Irp2);
        sp->MinorFunction = IRP_MN_QUERY_DEVICE_RELATIONS;
        sp->Parameters.QueryDeviceRelations.Type = TargetDeviceRelation;
        sp->FileObject = vd->lower_fo;
        Status = IoCallDriver(top, Irp2);
        if (Status == STATUS_PENDING) {
            KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
            Status = iosb.Status;
        }
    } else
        Status = STATUS_INSUFFICIENT_RESOURCES;
    ObDereferenceObject(top);
    ExReleaseRundownProtection(&vd->rundown);

    if (NT_SUCCESS(Status) && iosb.Information)
        return e4_complete(Irp, STATUS_SUCCESS, iosb.Information);
    Status = Irp->IoStatus.Status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

NTSTATUS e4_voldev_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    e4_voldev* vd = DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    switch (sl->MajorFunction) {
    case IRP_MJ_CREATE:
        /* Only allow the device itself to be opened. A name, or an open relative to one of these
         * handles, belongs to a mounted filesystem, and has bypassed it if it gets here. This
         * has to work in any state, as the mount manager opens us during teardown to find our
         * mount points. Nothing can be mounted at that point as the VPB is locked, and reads and
         * writes fail. */
        if (sl->FileObject && (sl->FileObject->FileName.Length || sl->FileObject->RelatedFileObject))
            return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
        return e4_complete(Irp, STATUS_SUCCESS, FILE_OPENED);
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    case IRP_MJ_READ:
    case IRP_MJ_WRITE:
        if (vd->state == VD_DEAD)
            return e4_complete(Irp, STATUS_NO_SUCH_DEVICE, 0);
        return rw(vd, Irp, sl->MajorFunction == IRP_MJ_WRITE);
    case IRP_MJ_FLUSH_BUFFERS:
        if (vd->state == VD_DEAD)
            return e4_complete(Irp, STATUS_NO_SUCH_DEVICE, 0);
        return forward(vd, Irp);
    case IRP_MJ_DEVICE_CONTROL:
    case IRP_MJ_INTERNAL_DEVICE_CONTROL:
        return vd_ioctl(vd, Irp);
    case IRP_MJ_PNP:
        if (sl->MinorFunction == IRP_MN_QUERY_DEVICE_RELATIONS &&
            sl->Parameters.QueryDeviceRelations.Type == TargetDeviceRelation)
            return query_target_relation(vd, Irp);
        {
            NTSTATUS Status = Irp->IoStatus.Status;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Status;
        }
    case IRP_MJ_POWER:
        PoStartNextPowerIrp(Irp);
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    case IRP_MJ_SHUTDOWN:
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    }
    return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}
