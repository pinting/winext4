/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Mounting volumes (IRP_MN_MOUNT_VOLUME on the control device), verifying, locking, unlocking
 * and dismounting them, handling PnP requests, and freeing VCBs.
 *
 * VPBs work as in FastFAT. A mounted VCB has a reference to its VPB. If the volume is dismounted
 * with open files, the device gets a new VPB so that it can be mounted again. The old one stays
 * with the VCB until the last file object is closed.
 *
 * Dismounted VCBs are freed by the commit thread (e4_reap). It waits until there are no file
 * objects or internal references (open_files), and no opens in progress, for which the VPB has a
 * reference. If the VCB were freed by whoever drops the last reference, the I/O manager could
 * already be sending an open to it. */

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

/* Whether the disk uses Windows' "quick removal" policy, which is the default for USB disks. It
 * could then be pulled out at any time, so nothing should stay in the cache after the last
 * handle is closed. "Better performance" sets WriteCacheEnableOverride. */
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

/* The user can choose not to mount volumes on removable disks, as anything not yet written is
 * lost when they're pulled out. This is Parameters\AllowRemovable, which install.bat asks about.
 * It applies to disks connected by USB or FireWire, and to removable media. It doesn't apply to
 * everything that's hot-pluggable, as this includes some internal disks. WinLUKS also reports
 * this for all of its volumes, and decides for itself which ones to open. */
bool e4_removable_refused(PDEVICE_OBJECT dev, PFILE_OBJECT fo) {
    STORAGE_PROPERTY_QUERY q;
    STORAGE_DEVICE_DESCRIPTOR dd;
    ULONG_PTR ret;
    NTSTATUS Status;

    if (g_e4.allow_removable)
        return false;
    if (dev->Characteristics & FILE_REMOVABLE_MEDIA)
        return true;
    RtlZeroMemory(&q, sizeof(q));
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    RtlZeroMemory(&dd, sizeof(dd));
    Status = e4_dev_ioctl(dev, fo, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &dd, sizeof(dd), &ret);
    return NT_SUCCESS(Status) && ret >= FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, RawPropertiesLength) &&
           (dd.RemovableMedia || dd.BusType == BusTypeUsb || dd.BusType == BusType1394);
}

/* Reads the area containing the superblock. This is bytes 0 to 4095, or at least one sector. */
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

/* Copies the label to the VPB. Called with the VPB spinlock held. */
static void copy_label(e4_vcb* vcb) {
    vcb->vpb->VolumeLabelLength = min(vcb->label_len, (USHORT)MAXIMUM_VOLUME_LABEL_LENGTH);
    RtlCopyMemory(vcb->vpb->VolumeLabel, vcb->label, vcb->vpb->VolumeLabelLength);
}

/* Called after the label has been changed on disk. Updates the copies in the VCB and VPB. */
void e4_vcb_label_changed(e4_vcb* vcb) {
    struct e4_statfs st;
    KIRQL irql;

    e4_statfs(vcb->fs, &st);
    vcb->label_len = label_utf16(st.label, vcb->label, 32);
    IoAcquireVpbSpinLock(&irql);
    copy_label(vcb);
    IoReleaseVpbSpinLock(irql);
}

/* Converts the label, which is up to 16 bytes of UTF-8, to UTF-16 for the VPB. */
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

/* Frees everything that belongs to a VCB except for its volume. The VCB itself is freed along
 * with its device. */
static void free_vcb(e4_vcb* vcb) {
    for (int i = 0; i < 2; i++)
        if (vcb->kdev.verify_dev[i])
            ObDereferenceObject(vcb->kdev.verify_dev[i]);
    if (vcb->spare_vpb)
        ExFreePoolWithTag(vcb->spare_vpb, E4_TAG);
    e4_ci_cache_free(vcb);
    FsRtlNotifyUninitializeSync(&vcb->notify_sync);
    ExDeleteResourceLite(&vcb->ci_lock);
    ExDeleteResourceLite(&vcb->walk_lock);
    ExDeleteResourceLite(&vcb->name_lock);
    ExDeleteResourceLite(&vcb->resource);
    ExDeleteResourceLite(&vcb->ns);
    IoDeleteDevice(vcb->vdo);
}

typedef struct {
    uint64_t length;
    ULONG sector;
    bool writable, removable;
    struct e4_probe probe;
} device_info;

/* Checks whether we could mount this device at all, before reading anything from it. */
static NTSTATUS check_device(PDEVICE_OBJECT real, PVPB vpb) {
    /* We mount our own volume devices, but never the devices below them. The provider keeps
     * those open, with RAW mounted on them. */
    if (real->DriverObject == g_e4.drvobj) {
        e4_voldev* vd = real->DeviceExtension;

        if (!vd || *(ULONG*)vd != E4_NODE_VOLDEV || vd->state != VD_ACTIVE) /* or if it's about to be deleted */
            return STATUS_UNRECOGNIZED_VOLUME;
    }
    if (e4_is_lower_of_voldev(real) || g_e4.shutting_down)
        return STATUS_UNRECOGNIZED_VOLUME;
    return (vpb->Flags & VPB_LOCKED) ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

/* Checks whether the device contains an ext4 filesystem that we can mount. */
static NTSTATUS look_for_ext4(PDEVICE_OBJECT target, PDEVICE_OBJECT real, device_info* d) {
    e4_kdev kd = { .target = target, .override_verify = TRUE };
    int err;

    if (!NT_SUCCESS(query_device(target, &d->length, &d->sector, &d->writable, &d->removable)) || d->length < 2048 ||
        d->sector > 65536)
        return STATUS_UNRECOGNIZED_VOLUME;
    kd.sector = d->sector;
    err = e4_probe_dev(&kd, d->length, d->sector, &d->probe);
    if (err)
        return err == E4_ERR_NOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_UNRECOGNIZED_VOLUME;
    if (d->probe.verdict == E4_NOT_EXT4)
        return STATUS_UNRECOGNIZED_VOLUME;
    if (d->probe.verdict == E4_REFUSE) {
        WARN("not mounting an ext4 volume: %s\n", d->probe.why);
        return STATUS_UNRECOGNIZED_VOLUME;
    }
    /* our own volume devices are only created for disks that pass this check */
    if (real->DriverObject != g_e4.drvobj && e4_removable_refused(target, NULL)) {
        WARN("not mounting an ext4 volume on a removable disk (AllowRemovable is 0)\n");
        return STATUS_UNRECOGNIZED_VOLUME;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS create_vcb(PDEVICE_OBJECT target, PVPB vpb, const device_info* d, e4_vcb** out) {
    PDEVICE_OBJECT vdo;
    e4_vcb* vcb;
    NTSTATUS Status = IoCreateDevice(g_e4.drvobj, sizeof(e4_vcb), NULL, FILE_DEVICE_DISK_FILE_SYSTEM, 0, FALSE, &vdo);

    if (!NT_SUCCESS(Status))
        return Status;
    vdo->StackSize = (CCHAR)(target->StackSize + 1);
    vdo->SectorSize = (USHORT)d->sector;
    vdo->AlignmentRequirement = target->AlignmentRequirement;
    vdo->Flags |= DO_DIRECT_IO;

    vcb = vdo->DeviceExtension;
    RtlZeroMemory(vcb, sizeof(*vcb));
    vcb->type = E4_NODE_VCB;
    vcb->vdo = vdo;
    vcb->target = target;
    vcb->real = vpb->RealDevice;
    vcb->vpb = vpb;
    vcb->kdev.target = target;
    vcb->kdev.sector = d->sector;
    vcb->kdev.override_verify = TRUE;
    KeInitializeEvent(&vcb->kdev.verify_gate, SynchronizationEvent, TRUE);
    KeInitializeEvent(&vcb->gate, SynchronizationEvent, TRUE);
    ExInitializeResourceLite(&vcb->resource);
    ExInitializeResourceLite(&vcb->ns);
    ExInitializeResourceLite(&vcb->name_lock);
    ExInitializeResourceLite(&vcb->walk_lock);
    ExInitializeResourceLite(&vcb->ci_lock);
    InitializeListHead(&vcb->ci_dirs);
    InitializeListHead(&vcb->fcbs);
    for (ULONG i = 0; i < E4_FCB_BUCKETS; i++)
        InitializeListHead(&vcb->fcb_hash[i]);
    vcb->fcb_hash_lock = 0;
    InitializeListHead(&vcb->ccbs);
    InitializeListHead(&vcb->notify_list);
    FsRtlNotifyInitializeSync(&vcb->notify_sync);
    if (d->removable)
        e4_vcb_set(vcb, VCB_REMOVABLE);
    vcb->quick_removal = quick_removal(target, d->removable);
    /* Allocate this now, so that dismounting can't fail because of memory. */
    vcb->spare_vpb = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(VPB), E4_TAG);
    if (!vcb->spare_vpb) {
        free_vcb(vcb);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *out = vcb;
    return STATUS_SUCCESS;
}

/* Mounts the volume in the core. st is set to its statistics, and why to the reason if it's
 * read-only or can't be mounted. */
static NTSTATUS open_fs(e4_vcb* vcb, const device_info* d, struct e4_statfs* st, char* why, size_t why_len) {
    struct e4_mount_opts opts = { .nodiscard = !g_e4.discard };
    int err;

    opts.readonly = !d->writable || (vcb->real->Characteristics & FILE_READ_ONLY_DEVICE) || g_e4.force_readonly;
    if (!opts.readonly && e4_hibernation_on()) {
        WARN("hibernation (or fast startup) is on: mounting read-only; \"powercfg /hibernate off\" allows writing\n");
        opts.readonly = true;
    }
    why[0] = 0;
    err = e4_mount(&vcb->kdev, d->length, d->sector, &opts, &vcb->fs, why, why_len);
    if (err) {
        const uint8_t* id = d->probe.uuid;

        ERR("mounting ext4 %02x%02x%02x%02x failed: %s%s%s\n", id[0], id[1], id[2], id[3], e4_strerror(err),
            why[0] ? ": " : "", why);
        vcb->fs = NULL;
        return err == E4_ERR_UNSUPP    ? STATUS_UNRECOGNIZED_VOLUME
               : err == E4_ERR_CORRUPT ? STATUS_DISK_CORRUPT_ERROR
                                       : e4_status(err);
    }
    e4_statfs(vcb->fs, st);
    vcb->block_size = st->block_size;
    RtlCopyMemory(vcb->uuid, st->uuid, 16);
    vcb->label_len = label_utf16(st->label, vcb->label, 32);
    if (e4_readonly(vcb->fs))
        e4_vcb_set(vcb, VCB_READONLY);
    return STATUS_SUCCESS;
}

/* Creates the FCBs that every volume needs. */
static NTSTATUS open_first_fcbs(e4_vcb* vcb, uint64_t length) {
    NTSTATUS Status = e4_fcb_get(vcb, E4_ROOT_INO, &vcb->root_fcb);

    if (NT_SUCCESS(Status))
        Status = e4_fcb_volume(vcb, &vcb->volume_fcb);
    if (!NT_SUCCESS(Status))
        return Status;
    vcb->volume_fcb->header.FileSize.QuadPart = (LONGLONG)length;
    vcb->volume_fcb->header.AllocationSize.QuadPart = (LONGLONG)length;
    vcb->volume_fcb->header.ValidDataLength.QuadPart = (LONGLONG)length;
    return STATUS_SUCCESS;
}

/* Remembers the superblock as it is after mounting, so that we can tell if the medium has been
 * changed. */
static NTSTATUS remember_medium(e4_vcb* vcb) {
    e4_kdev kd = { .target = vcb->target, .sector = vcb->kdev.sector, .override_verify = TRUE };
    PDEVICE_OBJECT real = vcb->real;
    uint8_t* sb;
    ULONG len;
    NTSTATUS Status = read_super(&kd, kd.sector, &sb, &len);

    if (!NT_SUCCESS(Status))
        return Status;
    vcb->kdev.ident = e4_super_ident(sb + 1024);
    e4_free(sb);
    vcb->kdev.verify_dev[0] = real;
    if (real->DriverObject == g_e4.drvobj)
        vcb->kdev.verify_dev[1] = ((e4_voldev*)real->DeviceExtension)->lower_base;
    for (int i = 0; i < 2; i++)
        if (vcb->kdev.verify_dev[i])
            ObReferenceObject(vcb->kdev.verify_dev[i]);
    return STATUS_SUCCESS;
}

/* Makes the volume available for use. */
static void publish(e4_vcb* vcb) {
    const uint8_t* id = vcb->uuid;
    KIRQL irql;

    IoAcquireVpbSpinLock(&irql);
    vcb->vpb->DeviceObject = vcb->vdo;
    vcb->vpb->SerialNumber = (ULONG)id[0] << 24 | (ULONG)id[1] << 16 | (ULONG)id[2] << 8 | id[3];
    copy_label(vcb);
    vcb->vpb->ReferenceCount++;     /* this one is for the VCB */
    IoReleaseVpbSpinLock(irql);

    e4_lock_global_excl();
    vcb->seq = ++g_e4.vcb_seq;
    InsertTailList(&g_e4.vcbs, &vcb->list);
    e4_unlock_global();
    InterlockedIncrement(&g_e4.mounted);

    vcb->vdo->Flags &= ~DO_DEVICE_INITIALIZING;
    vcb->real->Flags &= ~DO_VERIFY_VOLUME;
    vcb->kdev.override_verify = !(vcb->flags & VCB_REMOVABLE);
}

static NTSTATUS mount_ext4(PDEVICE_OBJECT target, PVPB vpb, const device_info* d) {
    struct e4_statfs st;
    e4_vcb* vcb;
    char why[128];
    NTSTATUS Status = create_vcb(target, vpb, d, &vcb);

    if (!NT_SUCCESS(Status))
        return Status;
    Status = open_fs(vcb, d, &st, why, sizeof(why));
    if (NT_SUCCESS(Status))
        Status = open_first_fcbs(vcb, d->length);
    if (NT_SUCCESS(Status) && d->removable)
        Status = remember_medium(vcb);
    if (!NT_SUCCESS(Status)) {
        if (vcb->root_fcb)
            e4_fcb_put(vcb->root_fcb);
        if (vcb->volume_fcb)
            e4_fcb_put(vcb->volume_fcb);
        if (vcb->fs)
            e4_unmount(vcb->fs);
        free_vcb(vcb);
        return Status;
    }
    publish(vcb);
    LOG("mounted ext4 \"%s\" %02x%02x%02x%02x-...: %llu blocks of %lu%s%s%s%s\n", st.label, st.uuid[0], st.uuid[1],
        st.uuid[2], st.uuid[3], (unsigned long long)st.blocks, st.block_size,
        (vcb->flags & VCB_READONLY) ? ", read-only" : "", vcb->quick_removal ? ", quick removal" : "", why[0] ? ": " : "",
        why);
    return STATUS_SUCCESS;
}

static NTSTATUS mount_volume(PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT target = sl->Parameters.MountVolume.DeviceObject;
    PVPB vpb = sl->Parameters.MountVolume.Vpb;
    device_info d;
    NTSTATUS Status = check_device(vpb->RealDevice, vpb);

    if (NT_SUCCESS(Status))
        Status = look_for_ext4(target, vpb->RealDevice, &d);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!e4_power_mount_begin())
        return STATUS_DEVICE_NOT_READY;     /* the system is going to sleep */
    Status = mount_ext4(target, vpb, &d);
    e4_power_mount_end();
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
    if (!vcb->kdev.override_verify)
        /* If not, the commit thread dismounts it. We can't do it here as the I/O manager has
         * locked the device. */
        return e4_kdev_same_medium(&vcb->kdev) ? STATUS_SUCCESS : STATUS_WRONG_VOLUME;

    Status = read_super(&vcb->kdev, vcb->kdev.sector, &sb, &sblen);
    if (NT_SUCCESS(Status)) {
        e4_probe_super(sb + 1024, ~0ULL, &probe);
        e4_free(sb);
        if ((probe.verdict == E4_NOT_EXT4 && !probe.bad_csum) || RtlCompareMemory(probe.uuid, vcb->uuid, 16) != 16)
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

/* Purges the cache for files without handles, or for all files. The cache manager keeps its own
 * references to file objects, which have to go away for locking and dismounting. */
static bool want_all(e4_fcb* fcb) {
    UNREFERENCED_PARAMETER(fcb);
    return true;
}

static bool want_closed(e4_fcb* fcb) { return fcb->handles == 0; }

/* ctx is where to store the first error, or NULL. */
static void purge_one(e4_fcb* fcb, void* ctx) {
    NTSTATUS* Status = ctx;
    IO_STATUS_BLOCK iosb;

    iosb.Status = STATUS_SUCCESS;
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_fcb_async_drain(fcb);
    if (fcb->sop.ImageSectionObject)
        MmFlushImageSection(&fcb->sop, MmFlushForWrite);
    if (fcb->sop.DataSectionObject) {
        CcFlushCache(&fcb->sop, NULL, 0, &iosb);
        CcPurgeCacheSection(&fcb->sop, NULL, 0, FALSE);
    }
    ExReleaseResourceLite(&fcb->main);
    if (!NT_SUCCESS(iosb.Status)) {
        ERR("inode %u: some of its data couldn't be written: %08lx\n", fcb->ino, iosb.Status);
        if (Status && NT_SUCCESS(*Status))
            *Status = iosb.Status;
    }
}

static void purge_all(e4_vcb* vcb) { e4_fcb_each(vcb, want_all, purge_one, NULL); }

/* Purges the cache for files without handles. If any data couldn't be written, *lost is set to
 * the error, unless there already was one. */
static void purge_closed(e4_vcb* vcb, NTSTATUS* lost) { e4_fcb_each(vcb, want_closed, purge_one, lost); }

/* The same, and writes everything else to disk. */
static void purge_and_flush(e4_vcb* vcb, NTSTATUS* lost) {
    purge_closed(vcb, lost);
    if (!(vcb->flags & VCB_READONLY)) {
        NTSTATUS Status = e4_flush_volume(vcb, true);

        if (NT_SUCCESS(*lost))
            *lost = Status;
    }
}

/* Waits for direct I/O to a file, by requests that started while the volume was writable. These
 * check VCB_READONLY while holding the inode's lock, or hold main throughout. */
static void drain_one(e4_fcb* fcb, void* ctx) {
    UNREFERENCED_PARAMETER(ctx);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    if (fcb->inode) {
        e4_ilock_excl(fcb->inode);
        e4_fcb_async_drain(fcb);
        e4_iunlock(fcb->inode);
    }
    ExReleaseResourceLite(&fcb->main);
}

/* Writes everything to disk and marks the volume as clean. Nothing gets written after this. */
static int leave_clean(e4_vcb* vcb) {
    e4_flush_volume(vcb, false);
    e4_vcb_set(vcb, VCB_READONLY);
    e4_fcb_each(vcb, want_all, drain_one, NULL);
    return e4_shutdown(vcb->fs);
}

static NTSTATUS unlock_volume(e4_vcb* vcb, PFILE_OBJECT fo);

/* This fails if there are open files. It also fails if any data couldn't be written. The programs
 * have already been told that it was, and Windows drops it after the first attempt. So this is the
 * last chance to tell somebody, for instance whoever wants to remove the disk. They can then try
 * again. */
static NTSTATUS lock_volume(e4_vcb* vcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_SUCCESS, lost = STATUS_SUCCESS;
    KIRQL irql;

    if (fo)
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_LOCK);
    /* The disk has to be consistent while the volume is locked, as the holder can read and write
     * it directly. */
    purge_and_flush(vcb, &lost);

    /* Give programs such as Explorer and Defender some time to close their handles after
     * FSRTL_VOLUME_LOCK. */
    for (int tries = 0;; tries++) {
        ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
        if (vcb->flags & VCB_LOCKED)
            Status = STATUS_ACCESS_DENIED;
        else if (vcb->open_handles > (fo ? 1 : 0)) {
            if (fo && tries < 10) {
                ExReleaseResourceLite(&vcb->resource);
                e4_sleep_ms(50);
                purge_closed(vcb, &lost);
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
                e4_vcb_set(vcb, VCB_LOCKED);
                vcb->locker = fo;
            }
        }
        ExReleaseResourceLite(&vcb->resource);
        break;
    }

    /* Whoever had files open might have written something after we flushed the volume. Now that
     * nobody can open any more files, do it again. */
    if (NT_SUCCESS(Status)) {
        purge_and_flush(vcb, &lost);
        if (!NT_SUCCESS(lost))
            unlock_volume(vcb, NULL);
    }
    if (!NT_SUCCESS(lost)) {
        LOG("lock: refused, as data has been lost: %08lx\n", lost);
        Status = lost;
    }
    if (!NT_SUCCESS(Status) && fo)
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_LOCK_FAILED);
    return Status;
}

static NTSTATUS unlock_volume(e4_vcb* vcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_NOT_LOCKED;
    KIRQL irql;

    /* If the volume was written to directly, it has to be mounted again. */
    if ((vcb->flags & VCB_RAW) && (vcb->flags & VCB_LOCKED) && (!fo || vcb->locker == fo))
        e4_dismount(vcb);

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    if ((vcb->flags & VCB_LOCKED) && (!fo || vcb->locker == fo)) {
        e4_vcb_clear(vcb, VCB_LOCKED);
        vcb->locker = NULL;
        IoAcquireVpbSpinLock(&irql);
        if (vcb->vpb)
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

/* Closing the handle that locked a volume also unlocks it. */
void e4_unlock_on_cleanup(e4_vcb* vcb, PFILE_OBJECT fo) {
    if ((vcb->flags & VCB_LOCKED) && vcb->locker == fo)
        unlock_volume(vcb, NULL);
}

/* Frees a dismounted VCB that's no longer in use. */
static void reap_vcb(e4_vcb* vcb) {
    PDEVICE_OBJECT target = vcb->target;
    bool free_vpb = false;
    KIRQL irql;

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
    if (vcb->vpb) {
        PVPB vpb = vcb->vpb;

        IoAcquireVpbSpinLock(&irql);
        if (vpb->DeviceObject == vcb->vdo)
            vpb->DeviceObject = NULL;
        /* If we've replaced the device's VPB, it's up to us to free the old one once there are
         * no references to it. */
        free_vpb = --vpb->ReferenceCount == 0 && vcb->own_vpb;
        IoReleaseVpbSpinLock(irql);
        if (free_vpb)
            ExFreePool(vpb);
    }
    free_vcb(vcb);
    InterlockedDecrement(&g_e4.mounted);
    LOG("volume freed\n");
    /* Before sending IRP_MN_MOUNT_VOLUME, the I/O manager takes a reference to the target device
     * (IopMountVolume). If mounting succeeds the filesystem has to drop this, which we do along
     * with the VCB, like NTFS and FAT. If we didn't, the driver of the lower device could never
     * be unloaded. */
    ObDereferenceObject(target);
}

/* Whether a dismounted VCB is no longer in use. After that nobody else can start using it. */
static bool unused(e4_vcb* vcb) {
    bool idle = true;
    KIRQL irql;

    if (vcb->vpb) {
        /* Apart from the VCB, the VPB has references from opens in progress and from file
         * objects. */
        IoAcquireVpbSpinLock(&irql);
        idle = vcb->vpb->ReferenceCount <= 1;
        IoReleaseVpbSpinLock(irql);
    }
    return idle && InterlockedCompareExchange(&vcb->open_files, 0, 0) == 0;
}

bool e4_reap(void) {
    for (;;) {
        e4_vcb* vcb = NULL;
        LIST_ENTRY* le;
        bool left;

        e4_lock_global_excl();
        for (le = g_e4.dying.Flink; le != &g_e4.dying; le = le->Flink)
            if (unused(CONTAINING_RECORD(le, e4_vcb, list))) {
                vcb = CONTAINING_RECORD(le, e4_vcb, list);
                RemoveEntryList(&vcb->list);
                break;
            }
        left = !IsListEmpty(&g_e4.dying);
        e4_unlock_global();
        if (!vcb)
            return left;
        FsRtlEnterFileSystem();
        reap_vcb(vcb);
        FsRtlExitFileSystem();
    }
}

void e4_vcb_release(e4_vcb* vcb) {
    /* Read this first, as the VCB can be freed as soon as we decrement the count. */
    bool dismounted = (vcb->flags & VCB_DISMOUNTED) != 0;

    if (InterlockedDecrement(&vcb->open_files) == 0 && dismounted)
        KeSetEvent(&g_e4.reap, IO_NO_INCREMENT, FALSE);
}

e4_vcb* e4_vcb_next(e4_vcb* prev) {
    e4_vcb* next = NULL;
    LIST_ENTRY* le;

    e4_lock_global_shared();
    for (le = g_e4.vcbs.Flink; le != &g_e4.vcbs; le = le->Flink) {
        e4_vcb* vcb = CONTAINING_RECORD(le, e4_vcb, list);
        if (!prev || vcb->seq > prev->seq) {
            next = vcb;
            InterlockedIncrement(&next->open_files);
            break;
        }
    }
    e4_unlock_global();
    if (prev)
        e4_vcb_release(prev);
    return next;
}

/* Dismounts a volume. After this a new open mounts it again, and any files that are still open
 * return errors. The caller has to have a reference to the VCB. */
NTSTATUS e4_dismount(e4_vcb* vcb) {
    PVPB vpb = vcb->vpb;
    KIRQL irql;

    KeWaitForSingleObject(&vcb->gate, Executive, KernelMode, FALSE, NULL);
    if (vcb->flags & VCB_DISMOUNTED) {
        KeSetEvent(&vcb->gate, IO_NO_INCREMENT, FALSE);
        return STATUS_SUCCESS;
    }

    FsRtlNotifyCleanupAll(vcb->notify_sync, &vcb->notify_list);
    purge_all(vcb);
    /* Mark the volume as clean now, while the device is still there. The VCB can stay around for
     * a long time if there are files open, but they can't change anything any more. */
    if (!(vcb->flags & VCB_READONLY)) {
        int err = leave_clean(vcb);
        if (err)
            ERR("dismount: leaving the volume clean failed: %s\n", e4_strerror(err));
    }

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    e4_vcb_set(vcb, VCB_DISMOUNTED);
    ExReleaseResourceLite(&vcb->resource);

    IoAcquireVpbSpinLock(&irql);
    vpb->Flags &= ~VPB_MOUNTED;
    if (vcb->real->Vpb != vpb)
        vcb->own_vpb = true;
    else if (vpb->ReferenceCount > 1) {
        /* There are files open, so give the device a new VPB and keep the old one for them. Copy
         * VPB_LOCKED, so that nothing gets mounted while somebody has the volume locked. */
        PVPB fresh = vcb->spare_vpb;

        vcb->spare_vpb = NULL;
        RtlZeroMemory(fresh, sizeof(VPB));
        fresh->Type = IO_TYPE_VPB;
        fresh->Size = sizeof(VPB);
        fresh->RealDevice = vcb->real;
        fresh->Flags = vpb->Flags & (VPB_REMOVE_PENDING | VPB_LOCKED);
        vcb->real->Vpb = fresh;
        vcb->own_vpb = true;
    } else {
        /* nobody else is using it, so it stays with the device */
        if (!(vcb->flags & (VCB_LOCKED | VCB_POWER)))
            vpb->Flags &= ~VPB_LOCKED;
        vpb->DeviceObject = NULL;
        vpb->ReferenceCount--;
        vcb->vpb = NULL;
    }
    if ((vcb->flags & VCB_POWER) && vcb->real->Vpb)
        vcb->real->Vpb->Flags |= VPB_LOCKED;
    IoReleaseVpbSpinLock(irql);

    LOG("dismounted (%ld file object(s) still open)\n", vcb->open_files);
    e4_lock_global_excl();
    RemoveEntryList(&vcb->list);
    InsertTailList(&g_e4.dying, &vcb->list);
    e4_unlock_global();
    KeSetEvent(&vcb->gate, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&g_e4.reap, IO_NO_INCREMENT, FALSE);
    return STATUS_SUCCESS;
}

/* Whether the volume's medium is gone. This only checks if Windows asks us to. If it's gone, we
 * dismount the volume without writing anything. The caller has to have a reference to the VCB,
 * and can't hold any locks. */
bool e4_medium_lost(e4_vcb* vcb) {
    e4_kdev* d = &vcb->kdev;

    if (d->override_verify || (vcb->flags & (VCB_DISMOUNTED | VCB_RAW)))
        return false;
    if (!d->gone && e4_kdev_doubt(d))
        e4_kdev_same_medium(d);
    if (!d->gone)
        return false;
    e4_abandon(vcb->fs, "its medium was changed");
    e4_vcb_set(vcb, VCB_READONLY);
    e4_dismount(vcb);
    return true;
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
        if (!ccb->manages)
            return STATUS_ACCESS_DENIED;
        return lock_volume(vcb, fo);
    case FSCTL_UNLOCK_VOLUME:
        if (!ccb || !ccb->dasd)
            return STATUS_INVALID_PARAMETER;
        return unlock_volume(vcb, fo);
    case FSCTL_DISMOUNT_VOLUME:
        if (!ccb || !ccb->dasd)
            return STATUS_INVALID_PARAMETER;
        if (!ccb->manages)
            return STATUS_ACCESS_DENIED;
        FsRtlNotifyVolumeEvent(fo, FSRTL_VOLUME_DISMOUNT);
        Status = e4_dismount(vcb);
        /* Like FAT, tell filesystem filters that the dismount has completed. */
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
 * PnP requests for a mounted volume, whose device is being removed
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
            e4_dismount(vcb);
        /* Unlock it whether it's been dismounted or not. If something else prevents the removal,
         * only the device gets told that it was cancelled. A lock left on its VPB would make the
         * volume inaccessible until it's plugged in again. Until this has been decided, the I/O
         * manager doesn't allow any mounts (VPB_REMOVE_PENDING). */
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
            e4_dismount(vcb);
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

    /* Take a reference, as otherwise the dismount might free the VCB before we're done with it. */
    InterlockedIncrement(&vcb->open_files);
    Status = fsd_pnp(vcb, Irp);
    e4_vcb_release(vcb);
    return Status;
}

/* IRP_MJ_SHUTDOWN. Writes all data and metadata of every volume to disk and marks them as clean.
 * Nothing gets written after this. */
void e4_shutdown_all(void) {
    e4_vcb* vcb;

    if (g_e4.shutting_down)
        return;
    g_e4.shutting_down = true;
    e4_tick_stop();
    FsRtlEnterFileSystem();
    for (vcb = e4_vcb_next(NULL); vcb; vcb = e4_vcb_next(vcb)) {
        KeWaitForSingleObject(&vcb->gate, Executive, KernelMode, FALSE, NULL);
        if (!(vcb->flags & (VCB_DISMOUNTED | VCB_READONLY))) {
            int err = leave_clean(vcb);

            e4_vcb_set(vcb, VCB_SHUTDOWN);
            if (err)
                ERR("shutdown: %s\n", e4_strerror(err));
            else
                LOG("shutdown: the volume is clean\n");
        }
        KeSetEvent(&vcb->gate, IO_NO_INCREMENT, FALSE);
    }
    FsRtlExitFileSystem();
}
