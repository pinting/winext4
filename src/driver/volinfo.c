/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_QUERY_VOLUME_INFORMATION and IRP_MJ_SET_VOLUME_INFORMATION. */

#include "winext4.h"

NTKERNELAPI PCHAR NTAPI PsGetProcessImageFileName(PEPROCESS Process);

/* cmd.exe's mklink makes junctions only on volumes that are called NTFS ("Local NTFS volumes are required"), whatever
 * they can do: it hears that name, and nobody else does */
static PCWSTR name_for(PIRP Irp) {
    PEPROCESS process = IoGetRequestorProcess(Irp);
    ANSI_STRING cmd = RTL_CONSTANT_STRING("cmd.exe"), caller;

    if (!process || Irp->RequestorMode == KernelMode)
        return L"ext4";
    RtlInitAnsiString(&caller, PsGetProcessImageFileName(process));
    return RtlEqualString(&cmd, &caller, TRUE) ? L"NTFS" : L"ext4";
}

static NTSTATUS var_copy(void* dst, ULONG room, const void* src, ULONG bytes, ULONG* copied) {
    ULONG n = min(room, bytes) & ~1UL;

    RtlCopyMemory(dst, src, n);
    *copied = n;
    return n < bytes ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

NTSTATUS e4_query_volume(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = sl->Parameters.QueryVolume.Length;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    struct e4_statfs st;
    ULONG used = 0, n, sector = vcb->kdev.sector, bps, spu;
    NTSTATUS Status = STATUS_SUCCESS;

    e4_statfs(vcb->fs, &st);
    /* allocation unit = block; a 1 KiB-block volume on a 4 KiB-sector disk is reported
     * with block-sized "sectors" */
    bps = sector <= st.block_size ? sector : st.block_size;
    spu = st.block_size / bps;

    switch (sl->Parameters.QueryVolume.FsInformationClass) {
    case FileFsVolumeInformation: {
        FILE_FS_VOLUME_INFORMATION* v = buf;

        if (len < FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        v->VolumeCreationTime.QuadPart = 0;
        v->VolumeSerialNumber = vcb->vpb->SerialNumber;
        v->VolumeLabelLength = vcb->label_len;
        v->SupportsObjects = FALSE;
        Status = var_copy(v->VolumeLabel, len - FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel), vcb->label,
                          vcb->label_len, &n);
        used = FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel) + n;
        break;
    }
    case FileFsSizeInformation: {
        FILE_FS_SIZE_INFORMATION* s = buf;

        if (len < sizeof(*s))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        s->TotalAllocationUnits.QuadPart = (LONGLONG)st.blocks;
        s->AvailableAllocationUnits.QuadPart = (LONGLONG)st.avail_blocks;
        s->SectorsPerAllocationUnit = spu;
        s->BytesPerSector = bps;
        used = sizeof(*s);
        break;
    }
    case FileFsFullSizeInformation: {
        FILE_FS_FULL_SIZE_INFORMATION* s = buf;

        if (len < sizeof(*s))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        s->TotalAllocationUnits.QuadPart = (LONGLONG)st.blocks;
        s->CallerAvailableAllocationUnits.QuadPart = (LONGLONG)st.avail_blocks;
        s->ActualAvailableAllocationUnits.QuadPart = (LONGLONG)st.free_blocks;
        s->SectorsPerAllocationUnit = spu;
        s->BytesPerSector = bps;
        used = sizeof(*s);
        break;
    }
    case FileFsDeviceInformation: {
        FILE_FS_DEVICE_INFORMATION* d = buf;

        if (len < sizeof(*d))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        d->DeviceType = FILE_DEVICE_DISK;
        d->Characteristics = vcb->real->Characteristics | FILE_DEVICE_IS_MOUNTED;
        if (vcb->flags & VCB_READONLY)
            d->Characteristics |= FILE_READ_ONLY_DEVICE;
        used = sizeof(*d);
        break;
    }
    case FileFsAttributeInformation: {
        FILE_FS_ATTRIBUTE_INFORMATION* a = buf;

        if (len < FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        a->FileSystemAttributes = FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK |
                                  FILE_SUPPORTS_REPARSE_POINTS | FILE_SUPPORTS_SPARSE_FILES | FILE_SUPPORTS_HARD_LINKS |
                                  FILE_SUPPORTS_EXTENDED_ATTRIBUTES | FILE_SUPPORTS_OPEN_BY_FILE_ID |
                                  FILE_SUPPORTS_POSIX_UNLINK_RENAME | FILE_NAMED_STREAMS |
                                  FILE_PERSISTENT_ACLS;
        if (vcb->flags & VCB_READONLY)
            a->FileSystemAttributes |= FILE_READ_ONLY_VOLUME;
        a->MaximumComponentNameLength = 255;
        a->FileSystemNameLength = 4 * sizeof(WCHAR);
        Status = var_copy(a->FileSystemName, len - FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName),
                          name_for(Irp), 4 * sizeof(WCHAR), &n);
        used = FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + n;
        break;
    }
    case FileFsSectorSizeInformation: {
        E4_FILE_FS_SECTOR_SIZE_INFORMATION* s = buf;

        if (len < sizeof(*s))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        RtlZeroMemory(s, sizeof(*s));
        s->LogicalBytesPerSector = sector;
        s->PhysicalBytesPerSectorForAtomicity = sector;
        s->PhysicalBytesPerSectorForPerformance = sector;
        s->FileSystemEffectivePhysicalBytesPerSectorForAtomicity = sector;
        s->Flags = E4_SSINFO_FLAGS_ALIGNED_DEVICE | E4_SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE;
        used = sizeof(*s);
        break;
    }
    case FileFsObjectIdInformation: {
        FILE_FS_OBJECTID_INFORMATION* o = buf;

        if (len < sizeof(*o))
            return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
        RtlZeroMemory(o, sizeof(*o));
        RtlCopyMemory(o->ObjectId, vcb->uuid, 16);
        used = sizeof(*o);
        break;
    }
    default:
        Status = STATUS_INVALID_PARAMETER;
    }
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? used : 0);
}

NTSTATUS e4_set_volume(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    FILE_FS_LABEL_INFORMATION* l = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = sl->Parameters.SetVolume.Length;
    char label[64];
    unsigned n = 0;
    ULONG i, units;
    int r;

    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (sl->Parameters.SetVolume.FsInformationClass != FileFsLabelInformation)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (!l || len < FIELD_OFFSET(FILE_FS_LABEL_INFORMATION, VolumeLabel) ||
        l->VolumeLabelLength > len - FIELD_OFFSET(FILE_FS_LABEL_INFORMATION, VolumeLabel) || (l->VolumeLabelLength & 1))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    /* 16 bytes of UTF-8 at most */
    units = l->VolumeLabelLength / sizeof(WCHAR);
    for (i = 0; i < units; i++) {
        if (l->VolumeLabel[i] < 0x20 || l->VolumeLabel[i] == L'\\' || l->VolumeLabel[i] == L'/')
            return e4_complete(Irp, STATUS_INVALID_VOLUME_LABEL, 0);
    }
    if (units) {
        r = e4_name_from_utf16((const uint16_t*)l->VolumeLabel, units, label, sizeof(label));
        if (r < 0 || r > 16)
            return e4_complete(Irp, STATUS_INVALID_VOLUME_LABEL, 0);
        n = (unsigned)r;
    }
    r = e4_set_label(vcb->fs, label, n);
    if (r)
        return e4_complete(Irp, e4_status(r), 0);
    e4_vcb_label_changed(vcb);
    return e4_complete(Irp, STATUS_SUCCESS, 0);
}
