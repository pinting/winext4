/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Mounting: the file system recognizer path (IRP_MN_MOUNT_VOLUME on the control device),
 * verify, lock/unlock/dismount, PnP on mounted volumes, and the VCB's teardown.
 *
 * VPB lifetime (as FastFAT): a mounted VCB holds one reference on its VPB. At dismount
 * with files still open, the real device gets a fresh VPB (so the volume can be mounted
 * again) and the old one stays with the VCB until its last file object is closed. */

#include "winext4.h"
#include "ondisk.h"

/* ------------------------------------------------------------------------
 * Device queries
 * ------------------------------------------------------------------------ */

static NTSTATUS query_device(PDEVICE_OBJECT dev, uint64_t* length, ULONG* sector, bool* writable, bool* removable) {
    GET_LENGTH_INFORMATION gli;
    DISK_GEOMETRY geom;
    PARTITION_INFORMATION_EX pi;
    ULONG_PTR ret;
    NTSTATUS Status;

    *sector = 512;
    Status = e4_dev_ioctl(dev, NULL, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geom, sizeof(geom), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(geom) && geom.BytesPerSector >= 512 && geom.BytesPerSector <= 65536 &&
        !(geom.BytesPerSector & (geom.BytesPerSector - 1)))
        *sector = geom.BytesPerSector;
    if (removable)
        *removable = NT_SUCCESS(Status) && ret >= sizeof(geom) && geom.MediaType == RemovableMedia;

    Status = e4_dev_ioctl(dev, NULL, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof(gli), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(gli))
        *length = (uint64_t)gli.Length.QuadPart;
    else {
        Status = e4_dev_ioctl(dev, NULL, IOCTL_DISK_GET_PARTITION_INFO_EX, NULL, 0, &pi, sizeof(pi), &ret);
        if (!NT_SUCCESS(Status) || ret < sizeof(pi))
            return NT_SUCCESS(Status) ? STATUS_INVALID_DEVICE_REQUEST : Status;
        *length = (uint64_t)pi.PartitionLength.QuadPart;
    }

    if (writable)
        *writable = e4_dev_ioctl(dev, NULL, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL) != STATUS_MEDIA_WRITE_PROTECTED;
    return STATUS_SUCCESS;
}

/* Windows' "quick removal" policy (the default for USB disks): the disk may be pulled
 * at any time, so nothing waits in a cache after the last handle goes. "Better
 * performance" sets WriteCacheEnableOverride. */
static bool quick_removal(PDEVICE_OBJECT dev, bool removable) {
    STORAGE_HOTPLUG_INFO hp;
    ULONG_PTR ret;
    NTSTATUS Status;

    RtlZeroMemory(&hp, sizeof(hp));
    Status = e4_dev_ioctl(dev, NULL, IOCTL_STORAGE_GET_HOTPLUG_INFO, NULL, 0, &hp, sizeof(hp), &ret);
    if (!NT_SUCCESS(Status) || ret < sizeof(hp))
        return removable;
    return (hp.MediaRemovable || hp.DeviceHotplug || removable) && !hp.WriteCacheEnableOverride;
}

/* reads the superblock area (bytes 0..4095, at least one sector) */
static NTSTATUS read_super(e4_kdev* kd, ULONG sector, uint8_t** out, ULONG* outlen) {
    ULONG len = sector > 4096 ? sector : 4096;
    uint8_t* buf = e4_alloc(NonPagedPoolNx, len);
    int err;

    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    err = e4_os_read(kd, 0, buf, len);
    if (err) {
        e4_free(buf);
        return err == E4_ERR_NOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_UNRECOGNIZED_VOLUME;
    }
    *out = buf;
    *outlen = len;
    return STATUS_SUCCESS;
}

static USHORT label_utf16(const char* label, WCHAR* out, USHORT max_chars);

/* after the label changed on disk: the VCB's and the VPB's copies */
void e4_vcb_label_changed(e4_vcb* vcb) {
    struct e4_statfs st;
    KIRQL irql;

    e4_statfs(vcb->fs, &st);
    vcb->label_len = label_utf16(st.label, vcb->label, 32);
    IoAcquireVpbSpinLock(&irql);
    vcb->vpb->VolumeLabelLength = vcb->label_len > MAXIMUM_VOLUME_LABEL_LENGTH ? MAXIMUM_VOLUME_LABEL_LENGTH : vcb->label_len;
    RtlCopyMemory(vcb->vpb->VolumeLabel, vcb->label, vcb->vpb->VolumeLabelLength);
    IoReleaseVpbSpinLock(irql);
}

/* the label (UTF-8, up to 16 bytes) as UTF-16 for the VPB */
static USHORT label_utf16(const char* label, WCHAR* out, USHORT max_chars) {
    unsigned n = 0;
    int r;

    while (n < 16 && label[n])
        n++;
    r = e4_name_to_utf16(label, n, (uint16_t*)out, max_chars);
    return r > 0 ? (USHORT)(r * sizeof(WCHAR)) : 0;
}

/* ------------------------------------------------------------------------
 * Mount
 * ------------------------------------------------------------------------ */

static NTSTATUS mount_volume(PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT target = sl->Parameters.MountVolume.DeviceObject;
    PVPB vpb = sl->Parameters.MountVolume.Vpb;
    PDEVICE_OBJECT real = vpb->RealDevice;
    PDEVICE_OBJECT vdo = NULL;
    e4_vcb* vcb = NULL;
    struct e4_probe probe;
    struct e4_mount_opts opts;
    struct e4_statfs st;
    e4_kdev probe_dev;
    uint8_t* sb = NULL;
    ULONG sblen, sector;
    uint64_t length;
    bool writable, removable;
    char why[128];
    NTSTATUS Status;
    KIRQL irql;
    int err;

    /* our own volume devices are mounted on; the devices under them never are (the
     * provider holds them, RAW is mounted there) */
    if (real->DriverObject == g_e4.drvobj && (!real->DeviceExtension || *(ULONG*)real->DeviceExtension != E4_NODE_VOLDEV))
        return STATUS_UNRECOGNIZED_VOLUME;
    if (e4_is_lower_of_voldev(real))
        return STATUS_UNRECOGNIZED_VOLUME;
    if (real->DriverObject == g_e4.drvobj && ((e4_voldev*)real->DeviceExtension)->state != VD_ACTIVE)
        return STATUS_UNRECOGNIZED_VOLUME;  /* being torn down */
    if (g_e4.shutting_down)
        return STATUS_UNRECOGNIZED_VOLUME;
    if (vpb->Flags & VPB_LOCKED)
        return STATUS_ACCESS_DENIED;

    Status = query_device(target, &length, &sector, &writable, &removable);
    if (!NT_SUCCESS(Status))
        return STATUS_UNRECOGNIZED_VOLUME;
    if (length < 2048 || sector > 65536)
        return STATUS_UNRECOGNIZED_VOLUME;

    RtlZeroMemory(&probe_dev, sizeof(probe_dev));
    probe_dev.target = target;
    probe_dev.sector = sector;
    probe_dev.override_verify = TRUE;
    Status = read_super(&probe_dev, sector, &sb, &sblen);
    if (!NT_SUCCESS(Status))
        return Status == STATUS_INSUFFICIENT_RESOURCES ? Status : STATUS_UNRECOGNIZED_VOLUME;
    e4_probe_super(sb + 1024, length, &probe);
    e4_free(sb);
    if (probe.verdict == E4_NOT_EXT4)
        return STATUS_UNRECOGNIZED_VOLUME;
    if (probe.verdict == E4_REFUSE) {
        WARN("not mounting an ext4 volume: %s\n", probe.why);
        return STATUS_UNRECOGNIZED_VOLUME;
    }

    Status = IoCreateDevice(g_e4.drvobj, sizeof(e4_vcb), NULL, FILE_DEVICE_DISK_FILE_SYSTEM, 0, FALSE, &vdo);
    if (!NT_SUCCESS(Status))
        return Status;
    vcb = vdo->DeviceExtension;
    RtlZeroMemory(vcb, sizeof(*vcb));
    vcb->type = E4_NODE_VCB;
    vcb->vdo = vdo;
    vcb->target = target;
    vcb->real = real;
    vcb->vpb = vpb;
    vcb->kdev.target = target;
    vcb->kdev.sector = sector;
    vcb->kdev.override_verify = TRUE;
    ExInitializeResourceLite(&vcb->resource);
    ExInitializeResourceLite(&vcb->ns);
    ExInitializeResourceLite(&vcb->ci_lock);
    InitializeListHead(&vcb->ci_dirs);
    InitializeListHead(&vcb->fcbs);
    for (ULONG i = 0; i < E4_FCB_BUCKETS; i++)
        InitializeListHead(&vcb->fcb_hash[i]);
    vcb->fcb_hash_lock = 0;
    InitializeListHead(&vcb->ccbs);
    InitializeListHead(&vcb->notify_list);
    FsRtlNotifyInitializeSync(&vcb->notify_sync);
    if (removable)
        vcb->flags |= VCB_REMOVABLE;
    vcb->quick_removal = quick_removal(target, removable);

    RtlZeroMemory(&opts, sizeof(opts));
    opts.readonly = !writable || (real->Characteristics & FILE_READ_ONLY_DEVICE) != 0 || g_e4.force_readonly;
    opts.nodiscard = !g_e4.discard;
    why[0] = 0;
    err = e4_mount(&vcb->kdev, length, sector, &opts, &vcb->fs, why, sizeof(why));
    if (err) {
        ERR("mounting ext4 %02x%02x%02x%02x failed: %s%s%s\n", probe.uuid[0], probe.uuid[1], probe.uuid[2], probe.uuid[3],
            e4_strerror(err), why[0] ? ": " : "", why);
        vcb->fs = NULL;
        Status = err == E4_ERR_UNSUPP ? STATUS_UNRECOGNIZED_VOLUME :
                 err == E4_ERR_CORRUPT ? STATUS_DISK_CORRUPT_ERROR : e4_status(err);
        goto fail;
    }

    e4_statfs(vcb->fs, &st);
    vcb->block_size = st.block_size;
    RtlCopyMemory(vcb->uuid, st.uuid, 16);
    vcb->label_len = label_utf16(st.label, vcb->label, 32);
    if (e4_readonly(vcb->fs))
        vcb->flags |= VCB_READONLY;

    vdo->StackSize = (CCHAR)(target->StackSize + 1);
    vdo->SectorSize = (USHORT)sector;
    vdo->AlignmentRequirement = target->AlignmentRequirement;
    vdo->Flags |= DO_DIRECT_IO;

    Status = e4_fcb_get(vcb, E4_ROOT_INO, &vcb->root_fcb);
    if (NT_SUCCESS(Status))
        Status = e4_fcb_volume(vcb, &vcb->volume_fcb);
    if (!NT_SUCCESS(Status))
        goto fail;
    vcb->volume_fcb->header.FileSize.QuadPart = (LONGLONG)length;
    vcb->volume_fcb->header.AllocationSize.QuadPart = (LONGLONG)length;
    vcb->volume_fcb->header.ValidDataLength.QuadPart = (LONGLONG)length;

    IoAcquireVpbSpinLock(&irql);
    vpb->DeviceObject = vdo;
    vpb->SerialNumber = (ULONG)vcb->uuid[0] << 24 | (ULONG)vcb->uuid[1] << 16 | (ULONG)vcb->uuid[2] << 8 | vcb->uuid[3];
    vpb->VolumeLabelLength = vcb->label_len > MAXIMUM_VOLUME_LABEL_LENGTH ? MAXIMUM_VOLUME_LABEL_LENGTH : vcb->label_len;
    RtlCopyMemory(vpb->VolumeLabel, vcb->label, vpb->VolumeLabelLength);
    vpb->ReferenceCount++;      /* the VCB's */
    IoReleaseVpbSpinLock(irql);

    e4_lock_global_excl();
    InsertTailList(&g_e4.vcbs, &vcb->list);
    e4_unlock_global();
    InterlockedIncrement(&g_e4.mounted);

    vdo->Flags &= ~DO_DEVICE_INITIALIZING;
    real->Flags &= ~DO_VERIFY_VOLUME;

    LOG("mounted ext4 \"%s\" %02x%02x%02x%02x-...: %llu blocks of %lu%s%s%s%s\n", st.label, st.uuid[0], st.uuid[1],
        st.uuid[2], st.uuid[3], (unsigned long long)st.blocks, st.block_size,
        (vcb->flags & VCB_READONLY) ? ", read-only" : "", vcb->quick_removal ? ", quick removal" : "", why[0] ? ": " : "",
        why);
    return STATUS_SUCCESS;

fail:
    if (vcb->root_fcb)
        e4_fcb_put(vcb->root_fcb);
    if (vcb->volume_fcb)
        e4_fcb_put(vcb->volume_fcb);
    if (vcb->fs)
        e4_unmount(vcb->fs);
    e4_ci_cache_free(vcb);
    FsRtlNotifyUninitializeSync(&vcb->notify_sync);
    ExDeleteResourceLite(&vcb->ci_lock);
    ExDeleteResourceLite(&vcb->resource);
    ExDeleteResourceLite(&vcb->ns);
    IoDeleteDevice(vdo);
    return Status;
}

/* ------------------------------------------------------------------------
 * Verify (removable media: is it still the same volume?)
 * ------------------------------------------------------------------------ */

static NTSTATUS verify_volume(PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT vdo = sl->Parameters.VerifyVolume.DeviceObject;
    e4_vcb* vcb = vdo->DeviceExtension;
    struct e4_probe probe;
    uint8_t* sb;
    ULONG sblen;
    NTSTATUS Status;

    if (!vcb || vcb->type != E4_NODE_VCB)
        return STATUS_INVALID_PARAMETER;
    if (vcb->flags & VCB_DISMOUNTED)
        return STATUS_WRONG_VOLUME;

    Status = read_super(&vcb->kdev, vcb->kdev.sector, &sb, &sblen);
    if (NT_SUCCESS(Status)) {
        e4_probe_super(sb + 1024, ~0ULL, &probe);
        e4_free(sb);
        if (probe.verdict == E4_NOT_EXT4 || RtlCompareMemory(probe.uuid, vcb->uuid, 16) != 16)
            Status = STATUS_WRONG_VOLUME;
    } else
        Status = STATUS_WRONG_VOLUME;

    vcb->real->Flags &= ~DO_VERIFY_VOLUME;
    if (!NT_SUCCESS(Status))
        WARN("verify: the medium changed, the volume is gone\n");
    return Status;
}

/* ------------------------------------------------------------------------
 * Lock, dismount, teardown
 * ------------------------------------------------------------------------ */

/* purges the cache of every file nobody has a handle to (the cache manager keeps its own
 * file object references; lock and dismount want them gone). Uses a fixed stack batch so
 * dismount never skips purging under low-memory pressure. */
static void purge_all(e4_vcb* vcb, bool force) {
    LIST_ENTRY* le;
    e4_fcb* batch[32];

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = vcb->fcbs.Flink; le != &vcb->fcbs; le = le->Flink)
        CONTAINING_RECORD(le, e4_fcb, list)->purge_mark = false;
    for (;;) {
        ULONG n = 0, i;

        for (le = vcb->fcbs.Flink; le != &vcb->fcbs && n < 32; le = le->Flink) {
            e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, list);
            if (!fcb->purge_mark && !fcb->is_volume && (force || fcb->handles == 0)) {
                fcb->purge_mark = true;
                fcb->refs++;
                batch[n++] = fcb;
            }
        }
        ExReleaseResourceLite(&vcb->resource);
        if (n == 0)
            return;
        for (i = 0; i < n; i++) {
            e4_fcb* fcb = batch[i];
            ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
            e4_fcb_async_drain(fcb);
            if (fcb->sop.ImageSectionObject)
                MmFlushImageSection(&fcb->sop, MmFlushForWrite);
            if (fcb->sop.DataSectionObject) {
                CcFlushCache(&fcb->sop, NULL, 0, NULL);
                CcPurgeCacheSection(&fcb->sop, NULL, 0, FALSE);
            }
            ExReleaseResourceLite(&fcb->main);
            e4_fcb_put(fcb);
        }
        ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    }
}

static NTSTATUS lock_volume(e4_vcb* vcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL irql;

    if (fo)
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_LOCK);
    purge_all(vcb, false);
    /* a locked volume is consistent on disk (raw readers and writers come next) */
    if (!(vcb->flags & VCB_READONLY))
        e4_flush_volume(vcb, true);

    /* give Explorer/Defender a moment to close handles after FSRTL_VOLUME_LOCK */
    for (int tries = 0;; tries++) {
        ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
        if (vcb->flags & VCB_LOCKED)
            Status = STATUS_ACCESS_DENIED;
        else if (vcb->open_handles > (fo ? 1 : 0)) {
            if (fo && tries < 10) {
                ExReleaseResourceLite(&vcb->resource);
                e4_sleep_ms(50);
                purge_all(vcb, false);
                continue;
            }
            LOG("lock: %ld handle(s) open\n", vcb->open_handles - (fo ? 1 : 0));
            Status = STATUS_ACCESS_DENIED;
        } else {
            IoAcquireVpbSpinLock(&irql);
            if (vcb->vpb->Flags & VPB_LOCKED)
                Status = STATUS_ACCESS_DENIED;
            else
                vcb->vpb->Flags |= VPB_LOCKED;
            IoReleaseVpbSpinLock(irql);
            if (NT_SUCCESS(Status)) {
                vcb->flags |= VCB_LOCKED;
                vcb->locker = fo;
            }
        }
        ExReleaseResourceLite(&vcb->resource);
        break;
    }

    if (!NT_SUCCESS(Status) && fo)
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_LOCK_FAILED);
    return Status;
}

static NTSTATUS unlock_volume(e4_vcb* vcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_NOT_LOCKED;
    KIRQL irql;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    if ((vcb->flags & VCB_LOCKED) && (!fo || vcb->locker == fo)) {
        vcb->flags &= ~VCB_LOCKED;
        vcb->locker = NULL;
        IoAcquireVpbSpinLock(&irql);
        vcb->vpb->Flags &= ~VPB_LOCKED;
        if (vcb->real && vcb->real->Vpb)
            vcb->real->Vpb->Flags &= ~VPB_LOCKED;
        IoReleaseVpbSpinLock(irql);
        Status = STATUS_SUCCESS;
    }
    ExReleaseResourceLite(&vcb->resource);
    if (NT_SUCCESS(Status) && fo)
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_UNLOCK);
    return Status;
}

/* a locked volume's lock goes with the handle that took it */
void e4_unlock_on_cleanup(e4_vcb* vcb, PFILE_OBJECT fo) {
    if ((vcb->flags & VCB_LOCKED) && vcb->locker == fo)
        unlock_volume(vcb, NULL);
}

/* Frees the VCB once it's dismounted and its last file object is closed. Returns true
 * if it's gone. */
bool e4_vcb_check_free(e4_vcb* vcb) {
    KIRQL irql;
    bool free_vpb = false;
    PVPB vpb = vcb->vpb;

    if (!(vcb->flags & VCB_DISMOUNTED) || InterlockedCompareExchange(&vcb->open_files, 0, 0) != 0)
        return false;
    if (InterlockedExchange(&vcb->freed, 1))
        return false;

    if (vcb->root_fcb)
        e4_fcb_put(vcb->root_fcb);
    if (vcb->volume_fcb)
        e4_fcb_put(vcb->volume_fcb);
    vcb->root_fcb = vcb->volume_fcb = NULL;
    if (!IsListEmpty(&vcb->fcbs))
        ERR("dismount: FCBs left behind\n");
    else if (vcb->fs) {
        int err = e4_unmount(vcb->fs);
        if (err)
            ERR("unmount: %s\n", e4_strerror(err));
        vcb->fs = NULL;
    }

    IoAcquireVpbSpinLock(&irql);
    vpb->ReferenceCount--;
    if (vpb->DeviceObject == vcb->vdo)
        vpb->DeviceObject = NULL;
    /* a VPB swapped out of the real device is ours to free when nobody references it */
    if (vpb->ReferenceCount == 0 && vpb->RealDevice->Vpb != vpb)
        free_vpb = true;
    IoReleaseVpbSpinLock(irql);
    if (free_vpb)
        ExFreePool(vpb);

    e4_ci_cache_free(vcb);
    FsRtlNotifyUninitializeSync(&vcb->notify_sync);
    ExDeleteResourceLite(&vcb->ci_lock);
    ExDeleteResourceLite(&vcb->resource);
    ExDeleteResourceLite(&vcb->ns);
    InterlockedDecrement(&g_e4.mounted);
    LOG("volume freed\n");
    {
        /* A successful mount owns the reference the I/O manager took on the target
         * device (IopMountVolume) before sending IRP_MN_MOUNT_VOLUME; it is released
         * with the VCB, as NTFS and FAT do. Without this every mount left the device
         * under us referenced for good, so its driver could never unload. */
        PDEVICE_OBJECT target = vcb->target;
        IoDeleteDevice(vcb->vdo);   /* vcb is the vdo's extension: gone from here */
        ObDereferenceObject(target);
    }
    return true;
}

/* Evicts any deleted FCBs still waiting for Cc/Mm's IRP_MJ_CLOSE so the orphan list is
 * empty before leaving the volume clean. */
static void evict_deleted(e4_vcb* vcb) {
    LIST_ENTRY* le;
    e4_fcb** list;
    ULONG n = 0, i, max = 0;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = vcb->fcbs.Flink; le != &vcb->fcbs; le = le->Flink)
        max++;
    list = max ? e4_alloc(PagedPool, max * sizeof(*list)) : NULL;
    if (list) {
        for (le = vcb->fcbs.Flink; le != &vcb->fcbs; le = le->Flink) {
            e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, list);
            if (!fcb->is_volume && fcb->deleted && fcb->inode) {
                fcb->refs++;
                list[n++] = fcb;
            }
        }
    }
    ExReleaseResourceLite(&vcb->resource);

    for (i = 0; i < n; i++) {
        e4_fcb* fcb = list[i];
        struct e4_inode* in;
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        in = fcb->inode;
        if (in) {
            e4_ilock_excl(in);
            e4_fcb_async_drain(fcb);
            e4_iunlock(in);
        }
        fcb->inode = NULL;
        ExReleaseResourceLite(&fcb->main);
        if (in) {
            e4_set_open_size(in, -1);
            e4_iput(in);
        }
        e4_fcb_put(fcb);
    }
    e4_free(list);
}

/* Takes the volume off its device: new opens mount anew, open files fail from now on. */
NTSTATUS e4_dismount(e4_vcb* vcb, bool force) {
    PVPB newvpb = NULL;
    KIRQL irql;

    UNREFERENCED_PARAMETER(force);
    if (vcb->flags & VCB_DISMOUNTED)
        return STATUS_SUCCESS;

    FsRtlNotifyCleanupAll(vcb->notify_sync, &vcb->notify_list);
    purge_all(vcb, true);
    /* the volume is left clean now, while the device is surely there (the VCB itself may
     * live on for a long time with files open; they can't change anything any more) */
    if (!(vcb->flags & VCB_READONLY) && vcb->fs) {
        int err;
        e4_flush_volume(vcb, false);
        evict_deleted(vcb);
        err = e4_shutdown(vcb->fs);
        if (err)
            ERR("dismount: leaving the volume clean failed: %s\n", e4_strerror(err));
        vcb->flags |= VCB_READONLY;
    }

    newvpb = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(VPB), E4_TAG);

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    vcb->flags |= VCB_DISMOUNTED;
    ExReleaseResourceLite(&vcb->resource);

    e4_lock_global_excl();
    RemoveEntryList(&vcb->list);
    InitializeListHead(&vcb->list);
    e4_unlock_global();

    IoAcquireVpbSpinLock(&irql);
    if (vcb->real->Vpb == vcb->vpb && newvpb && vcb->vpb->ReferenceCount > 1) {
        /* files are open: give the device a fresh VPB, keep the old one for them.
         * Preserve VPB_LOCKED so nothing remounts while the lock holder still owns it. */
        RtlZeroMemory(newvpb, sizeof(VPB));
        newvpb->Type = IO_TYPE_VPB;
        newvpb->Size = sizeof(VPB);
        newvpb->RealDevice = vcb->real;
        newvpb->Flags = vcb->vpb->Flags & (VPB_REMOVE_PENDING | VPB_LOCKED);
        vcb->real->Vpb = newvpb;
        newvpb = NULL;
    } else {
        vcb->vpb->Flags &= ~VPB_MOUNTED;
        if (!(vcb->flags & VCB_LOCKED))
            vcb->vpb->Flags &= ~VPB_LOCKED;
        vcb->vpb->DeviceObject = NULL;
    }
    vcb->vpb->Flags &= ~VPB_MOUNTED;
    IoReleaseVpbSpinLock(irql);
    if (newvpb)
        ExFreePoolWithTag(newvpb, E4_TAG);

    LOG("dismounted (%ld file object(s) still open)\n", vcb->open_files);
    e4_vcb_check_free(vcb);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * IRP_MJ_FILE_SYSTEM_CONTROL
 * ------------------------------------------------------------------------ */

NTSTATUS e4_volume_fsctl(e4_vcb* vcb, PIRP Irp, ULONG code, bool* handled) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    NTSTATUS Status;

    *handled = true;
    switch (code) {
    case FSCTL_LOCK_VOLUME:
        if (!ccb || !ccb->dasd)
            return STATUS_INVALID_PARAMETER;
        return lock_volume(vcb, fo);
    case FSCTL_UNLOCK_VOLUME:
        if (!ccb || !ccb->dasd)
            return STATUS_INVALID_PARAMETER;
        return unlock_volume(vcb, fo);
    case FSCTL_DISMOUNT_VOLUME:
        if (!ccb || !ccb->dasd)
            return STATUS_INVALID_PARAMETER;
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_DISMOUNT);
        Status = e4_dismount(vcb, true);
        /* tells the file system filters the dismount is over, as FAT does */
        FsRtlDismountComplete(vcb->target, Status);
        if (!NT_SUCCESS(Status))
            FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_DISMOUNT_FAILED);
        return Status;
    case FSCTL_IS_VOLUME_MOUNTED:
        return (vcb->flags & VCB_DISMOUNTED) ? STATUS_VOLUME_DISMOUNTED : STATUS_SUCCESS;
    }
    *handled = false;
    return STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS e4_fs_control(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    if (DeviceObject == g_e4.ctldev) {
        switch (sl->MinorFunction) {
        case IRP_MN_MOUNT_VOLUME:
            Status = mount_volume(Irp);
            break;
        case IRP_MN_VERIFY_VOLUME:
            Status = verify_volume(Irp);
            break;
        default:
            Status = STATUS_INVALID_DEVICE_REQUEST;
        }
        return e4_complete(Irp, Status, 0);
    }
    return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* ------------------------------------------------------------------------
 * PnP on a mounted volume (the device under it is going away)
 * ------------------------------------------------------------------------ */

static NTSTATUS pnp_done(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS pass_down_sync(e4_vcb* vcb, PIRP Irp) {
    KEVENT ev;
    NTSTATUS Status;

    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, pnp_done, &ev, TRUE, TRUE, TRUE);
    Status = IoCallDriver(vcb->target, Irp);
    if (Status == STATUS_PENDING)
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
    return Irp->IoStatus.Status;
}

static NTSTATUS fsd_pnp(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    switch (sl->MinorFunction) {
    case IRP_MN_QUERY_REMOVE_DEVICE:
        Status = lock_volume(vcb, NULL);
        if (!NT_SUCCESS(Status))
            return e4_complete(Irp, Status, 0);
        Status = pass_down_sync(vcb, Irp);
        if (NT_SUCCESS(Status))
            e4_dismount(vcb, true);
        else
            unlock_volume(vcb, NULL);
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return Status;
    case IRP_MN_CANCEL_REMOVE_DEVICE:
        unlock_volume(vcb, NULL);
        break;
    case IRP_MN_REMOVE_DEVICE:
    case IRP_MN_SURPRISE_REMOVAL:
        if (!(vcb->flags & VCB_DISMOUNTED)) {
            Status = pass_down_sync(vcb, Irp);
            e4_dismount(vcb, true);
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Status;
        }
        break;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(vcb->target, Irp);
}

NTSTATUS e4_fsd_pnp(e4_vcb* vcb, PIRP Irp) {
    NTSTATUS Status;

    /* dismounting may free the VCB: not before we're done with it */
    e4_vcb_ref_internal(vcb);
    Status = fsd_pnp(vcb, Irp);
    e4_vcb_unref_internal(vcb);
    return Status;
}

/* An internal reference keeps a dismounted VCB alive while we still use it. */
void e4_vcb_ref_internal(e4_vcb* vcb) {
    InterlockedIncrement(&vcb->open_files);
}

void e4_vcb_unref_internal(e4_vcb* vcb) {
    if (InterlockedDecrement(&vcb->open_files) == 0)
        e4_vcb_check_free(vcb);
}

/* IRP_MJ_SHUTDOWN: every volume's cached data and metadata to disk, the volumes left
 * clean; nothing is written after this */
void e4_shutdown_all(void) {
    LIST_ENTRY* le;

    if (g_e4.shutting_down)
        return;
    g_e4.shutting_down = true;
    e4_tick_stop();
    e4_lock_global_shared();
    for (le = g_e4.vcbs.Flink; le != &g_e4.vcbs; le = le->Flink) {
        e4_vcb* vcb = CONTAINING_RECORD(le, e4_vcb, list);
        int err;

        if (vcb->flags & (VCB_DISMOUNTED | VCB_READONLY))
            continue;
        e4_flush_volume(vcb, false);
        evict_deleted(vcb);
        err = e4_shutdown(vcb->fs);
        vcb->flags |= VCB_SHUTDOWN | VCB_READONLY;
        if (err)
            ERR("shutdown: %s\n", e4_strerror(err));
        else
            LOG("shutdown: the volume is clean\n");
    }
    e4_unlock_global();
}
