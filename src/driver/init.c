/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Driver entry and unload, the control device, pool accounting. */

#include "winext4.h"
#include "e4_crc.h"

e4_driver g_e4;

DRIVER_INITIALIZE DriverEntry;
static DRIVER_DISPATCH dispatch;

/* ------------------------------------------------------------------------
 * Pool accounting
 * ------------------------------------------------------------------------ */

typedef struct {
    SIZE_T size;
    SIZE_T pad;
} pool_header;

void* e4_alloc(POOL_TYPE type, SIZE_T size) {
    pool_header* h;

    if (size > ((SIZE_T)-1) - sizeof(pool_header))
        return NULL;
    if (type == NonPagedPool)
        type = NonPagedPoolNx;
    h = ExAllocatePoolWithTag(type, size + sizeof(pool_header), E4_TAG);
    if (!h)
        return NULL;
    h->size = size;
    InterlockedIncrement64(&g_e4.pool_allocations);
    InterlockedAdd64(&g_e4.pool_bytes, (LONG64)size);
    return h + 1;
}

void* e4_zalloc(POOL_TYPE type, SIZE_T size) {
    void* p = e4_alloc(type, size);

    if (p)
        RtlZeroMemory(p, size);
    return p;
}

void e4_free(void* p) {
    pool_header* h;

    if (!p)
        return;
    h = (pool_header*)p - 1;
    InterlockedDecrement64(&g_e4.pool_allocations);
    InterlockedAdd64(&g_e4.pool_bytes, -(LONG64)h->size);
    ExFreePoolWithTag(h, E4_TAG);
}

/* ------------------------------------------------------------------------
 * Control device
 * ------------------------------------------------------------------------ */

static NTSTATUS complete(PIRP Irp, NTSTATUS Status, ULONG_PTR info) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS control_ioctl(PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG outlen = sl->Parameters.DeviceIoControl.OutputBufferLength;
    void* buf = Irp->AssociatedIrp.SystemBuffer;

    switch (sl->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_WINEXT4_GET_STATS: {
        winext4_stats* st = buf;

        if (outlen < sizeof(winext4_stats))
            return complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        RtlZeroMemory(st, sizeof(*st));
        st->version = WINEXT4_STATS_VERSION;
        st->mounted = (uint32_t)g_e4.mounted;
        st->volume_devices = (uint32_t)g_e4.volume_devices;
        st->self_test_failures = g_e4.self_test_failures;
        st->pool_allocations = g_e4.pool_allocations;
        st->pool_bytes = g_e4.pool_bytes;
        st->corruption_errors = (uint64_t)g_e4.corruption_errors;
        st->io_errors = (uint64_t)g_e4.io_errors;
        RtlStringCbCopyA(st->version_string, sizeof(st->version_string), WINEXT4_VERSION);
        return complete(Irp, STATUS_SUCCESS, sizeof(winext4_stats));
    }
    case IOCTL_WINEXT4_READ_LOG: {
        ULONG n;
        NTSTATUS Status = e4_log_read(buf, outlen, &n);

        return complete(Irp, Status, n);
    }
    }
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS control_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    switch (sl->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        return complete(Irp, STATUS_SUCCESS, 0);
    case IRP_MJ_DEVICE_CONTROL:
        return control_ioctl(Irp);
    case IRP_MJ_FILE_SYSTEM_CONTROL:
        if (sl->MinorFunction == IRP_MN_MOUNT_VOLUME)
            return complete(Irp, STATUS_UNRECOGNIZED_VOLUME, 0);
        break;
    }
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    if (DeviceObject == g_e4.ctldev)
        return control_dispatch(DeviceObject, Irp);
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

typedef struct {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
    ULONG SubAuthority[2];
} sid2;

/* SYSTEM and Administrators get full access; with world_read_attributes Everyone may open
 * the device to read attributes (as Explorer does with volumes), nothing more. */
void e4_set_device_dacl(PDEVICE_OBJECT devobj, bool world_read_attributes) {
    static sid2 system_sid = { SID_REVISION, 1, { SECURITY_NT_AUTHORITY }, { SECURITY_LOCAL_SYSTEM_RID, 0 } };
    static sid2 admins_sid = { SID_REVISION, 2, { SECURITY_NT_AUTHORITY }, { SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS } };
    static sid2 world_sid = { SID_REVISION, 1, { SECURITY_WORLD_SID_AUTHORITY }, { SECURITY_WORLD_RID, 0 } };
    SECURITY_DESCRIPTOR sd;
    ULONG acl_size;
    PACL acl;
    HANDLE h;
    NTSTATUS Status;

    acl_size = sizeof(ACL) + 3 * (ULONG)sizeof(ACCESS_ALLOWED_ACE) + RtlLengthSid(&system_sid) + RtlLengthSid(&admins_sid) +
               RtlLengthSid(&world_sid);
    acl = e4_alloc(PagedPool, acl_size);
    if (!acl) {
        ERR("device DACL: out of memory\n");
        return;
    }
    Status = RtlCreateAcl(acl, acl_size, ACL_REVISION);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, &system_sid);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, &admins_sid);
    if (NT_SUCCESS(Status) && world_read_attributes)
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE | READ_CONTROL, &world_sid);
    if (NT_SUCCESS(Status))
        Status = RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(Status))
        Status = RtlSetDaclSecurityDescriptor(&sd, TRUE, acl, FALSE);
    if (NT_SUCCESS(Status))
        Status = ObOpenObjectByPointer(devobj, OBJ_KERNEL_HANDLE, NULL, WRITE_DAC, E4_DEVICE_TYPE, KernelMode, &h);
    if (NT_SUCCESS(Status)) {
        Status = ZwSetSecurityObject(h, DACL_SECURITY_INFORMATION, &sd);
        ZwClose(h);
    }
    if (!NT_SUCCESS(Status))
        ERR("device DACL: %08lx\n", Status);
    e4_free(acl);
}

/* Control device: SYSTEM and Administrators only. */
static NTSTATUS create_control_device(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING name, dosname;
    NTSTATUS Status;

    RtlInitUnicodeString(&name, WINEXT4_DEVICE_NAME);
    RtlInitUnicodeString(&dosname, WINEXT4_DOS_NAME);
    Status = IoCreateDevice(DriverObject, 0, &name, FILE_DEVICE_DISK_FILE_SYSTEM, FILE_DEVICE_SECURE_OPEN, FALSE, &g_e4.ctldev);
    if (!NT_SUCCESS(Status))
        return Status;
    e4_set_device_dacl(g_e4.ctldev, false);
    Status = IoCreateSymbolicLink(&dosname, &name);
    if (!NT_SUCCESS(Status)) {
        IoDeleteDevice(g_e4.ctldev);
        g_e4.ctldev = NULL;
        return Status;
    }
    g_e4.ctldev->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Load
 * ------------------------------------------------------------------------ */

/* There's no DriverUnload: once a file system driver has registered (IoRegisterFileSystem),
 * Windows never calls it, even after IoUnregisterFileSystem (tested: the service stays in
 * STOP_PENDING forever). Without one, "sc stop" fails at once (1052) and the driver stays
 * loaded until the next boot, like NTFS and FAT. */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS Status;

    RtlZeroMemory(&g_e4, sizeof(g_e4));
    g_e4.drvobj = DriverObject;
    e4_log_init();
    ExInitializeResourceLite(&g_e4.lock);
    e4_crc_init();

    g_e4.regpath.Buffer = ExAllocatePoolWithTag(PagedPool, RegistryPath->Length + sizeof(WCHAR), E4_TAG);
    if (!g_e4.regpath.Buffer) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    RtlZeroMemory(g_e4.regpath.Buffer, RegistryPath->Length + sizeof(WCHAR));
    RtlCopyMemory(g_e4.regpath.Buffer, RegistryPath->Buffer, RegistryPath->Length);
    g_e4.regpath.Length = RegistryPath->Length;
    g_e4.regpath.MaximumLength = RegistryPath->Length + sizeof(WCHAR);

    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = dispatch;
    DriverObject->DriverUnload = NULL;

    Status = create_control_device(DriverObject);
    if (!NT_SUCCESS(Status)) {
        ERR("control device: %08lx\n", Status);
        goto fail;
    }

    IoRegisterFileSystem(g_e4.ctldev);
    LOG("WinExt4 %s loaded\n", WINEXT4_VERSION);
    return STATUS_SUCCESS;

fail:
    ExDeleteResourceLite(&g_e4.lock);
    if (g_e4.regpath.Buffer)
        ExFreePoolWithTag(g_e4.regpath.Buffer, E4_TAG);
    e4_log_free();
    return Status;
}
