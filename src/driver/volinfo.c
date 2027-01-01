/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_QUERY_VOLUME_INFORMATION and IRP_MJ_SET_VOLUME_INFORMATION. */

#include "winext4.h"

NTKERNELAPI PCHAR NTAPI PsGetProcessImageFileName(PEPROCESS Process);

/* cmd.exe's mklink only creates junctions if the volume says that it's NTFS ("Local NTFS volumes
 * are required"), whatever it actually supports. So we return that name to cmd.exe, but not to
 * anybody else. */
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

static NTSTATUS about_volume(e4_vcb* vcb, FILE_FS_VOLUME_INFORMATION* v, ULONG len, ULONG* used) {
    const ULONG fixed = FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    NTSTATUS Status;
    ULONG n;

    v->VolumeCreationTime.QuadPart = 0;
    v->VolumeSerialNumber = vcb->vpb->SerialNumber;
    v->VolumeLabelLength = vcb->label_len;
    v->SupportsObjects = FALSE;
    Status = var_copy(v->VolumeLabel, len - fixed, vcb->label, vcb->label_len, &n);
    *used = fixed + n;
    return Status;
}

/* The allocation unit is one block. If the volume has 1 KiB blocks and the disk 4 KiB sectors,
 * we report the block size as the sector size. */
static ULONG shown_sector(e4_vcb* vcb, const struct e4_statfs* st) { return min(vcb->kdev.sector, st->block_size); }

static void about_size(e4_vcb* vcb, FILE_FS_SIZE_INFORMATION* s) {
    struct e4_statfs st;

    e4_statfs(vcb->fs, &st);
    s->TotalAllocationUnits.QuadPart = (LONGLONG)st.blocks;
    s->AvailableAllocationUnits.QuadPart = (LONGLONG)st.avail_blocks;
    s->BytesPerSector = shown_sector(vcb, &st);
    s->SectorsPerAllocationUnit = st.block_size / s->BytesPerSector;
}

static void about_full_size(e4_vcb* vcb, FILE_FS_FULL_SIZE_INFORMATION* s) {
    struct e4_statfs st;

    e4_statfs(vcb->fs, &st);
    s->TotalAllocationUnits.QuadPart = (LONGLONG)st.blocks;
    s->CallerAvailableAllocationUnits.QuadPart = (LONGLONG)st.avail_blocks;
    s->ActualAvailableAllocationUnits.QuadPart = (LONGLONG)st.free_blocks;
    s->BytesPerSector = shown_sector(vcb, &st);
    s->SectorsPerAllocationUnit = st.block_size / s->BytesPerSector;
}

static void about_device(e4_vcb* vcb, FILE_FS_DEVICE_INFORMATION* d) {
    d->DeviceType = FILE_DEVICE_DISK;
    d->Characteristics = vcb->real->Characteristics | FILE_DEVICE_IS_MOUNTED;
    if (vcb->flags & VCB_READONLY)
        d->Characteristics |= FILE_READ_ONLY_DEVICE;
}

static NTSTATUS about_file_system(e4_vcb* vcb, PIRP Irp, FILE_FS_ATTRIBUTE_INFORMATION* a, ULONG len, ULONG* used) {
    const ULONG fixed = FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    NTSTATUS Status;
    ULONG n;

    a->FileSystemAttributes = FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK |
                              FILE_SUPPORTS_REPARSE_POINTS | FILE_SUPPORTS_SPARSE_FILES | FILE_SUPPORTS_HARD_LINKS |
                              FILE_SUPPORTS_EXTENDED_ATTRIBUTES | FILE_SUPPORTS_OPEN_BY_FILE_ID |
                              FILE_SUPPORTS_POSIX_UNLINK_RENAME | FILE_NAMED_STREAMS |
                              FILE_PERSISTENT_ACLS;
    if (vcb->flags & VCB_READONLY)
        a->FileSystemAttributes |= FILE_READ_ONLY_VOLUME;
    a->MaximumComponentNameLength = 255;
    a->FileSystemNameLength = 4 * sizeof(WCHAR);
    Status = var_copy(a->FileSystemName, len - fixed, name_for(Irp), 4 * sizeof(WCHAR), &n);
    *used = fixed + n;
    return Status;
}

static void about_sectors(e4_vcb* vcb, E4_FILE_FS_SECTOR_SIZE_INFORMATION* s) {
    ULONG sector = vcb->kdev.sector;

    RtlZeroMemory(s, sizeof(*s));
    s->LogicalBytesPerSector = sector;
    s->PhysicalBytesPerSectorForAtomicity = sector;
    s->PhysicalBytesPerSectorForPerformance = sector;
    s->FileSystemEffectivePhysicalBytesPerSectorForAtomicity = sector;
    s->Flags = E4_SSINFO_FLAGS_ALIGNED_DEVICE | E4_SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE;
}

/* Returns the minimum size of the buffer, without any names, or 0 if we don't know the class. */
static ULONG least_length(FS_INFORMATION_CLASS class) {
    switch (class) {
    case FileFsVolumeInformation: return FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    case FileFsSizeInformation: return sizeof(FILE_FS_SIZE_INFORMATION);
    case FileFsFullSizeInformation: return sizeof(FILE_FS_FULL_SIZE_INFORMATION);
    case FileFsDeviceInformation: return sizeof(FILE_FS_DEVICE_INFORMATION);
    case FileFsAttributeInformation: return FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    case FileFsSectorSizeInformation: return sizeof(E4_FILE_FS_SECTOR_SIZE_INFORMATION);
    case FileFsObjectIdInformation: return sizeof(FILE_FS_OBJECTID_INFORMATION);
    default: return 0;
    }
}

NTSTATUS e4_query_volume(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    FS_INFORMATION_CLASS class = sl->Parameters.QueryVolume.FsInformationClass;
    ULONG len = sl->Parameters.QueryVolume.Length, used = least_length(class);
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS Status = STATUS_SUCCESS;

    if (!used)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (len < used)
        return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
    RtlZeroMemory(buf, used);       /* including any padding, as Windows returns all of it */
    switch (class) {
    case FileFsVolumeInformation:
        Status = about_volume(vcb, buf, len, &used);
        break;
    case FileFsSizeInformation:
        about_size(vcb, buf);
        break;
    case FileFsFullSizeInformation:
        about_full_size(vcb, buf);
        break;
    case FileFsDeviceInformation:
        about_device(vcb, buf);
        break;
    case FileFsAttributeInformation:
        Status = about_file_system(vcb, Irp, buf, len, &used);
        break;
    case FileFsSectorSizeInformation:
        about_sectors(vcb, buf);
        break;
    default:    /* FileFsObjectIdInformation */
        RtlCopyMemory(((FILE_FS_OBJECTID_INFORMATION*)buf)->ObjectId, vcb->uuid, 16);
    }
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? used : 0);
}

NTSTATUS e4_set_volume(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    FILE_FS_LABEL_INFORMATION* l = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = sl->Parameters.SetVolume.Length;
    char label[64];
    unsigned n = 0;
    ULONG i, units;
    int r;

    if (!fcb || (!fcb->is_volume && fcb != vcb->root_fcb))
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (sl->Parameters.SetVolume.FsInformationClass != FileFsLabelInformation)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (!l || len < FIELD_OFFSET(FILE_FS_LABEL_INFORMATION, VolumeLabel) ||
        l->VolumeLabelLength > len - FIELD_OFFSET(FILE_FS_LABEL_INFORMATION, VolumeLabel) || (l->VolumeLabelLength & 1))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    /* up to 16 bytes of UTF-8 */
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
