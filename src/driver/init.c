/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Driver entry and unload, the control device, and counting pool allocations.
 *
 * The functions for synchronous IOCTLs and device DACLs (e4_dev_ioctl and e4_set_device_dacl)
 * are adapted from driver/volume.c in WinLUKS (same author, LGPL-2.1-or-later). */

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

/* If the system is briefly low on memory, this shouldn't make a file operation fail. If a small
 * allocation fails and we're allowed to wait, we retry it for 0.1 seconds. For large ones the
 * callers have their own fallbacks. */
#define ALLOC_RETRY_MAX     (64 * 1024)
#define ALLOC_TRIES         10
#define ALLOC_WAIT_MS       10

void* e4_alloc(POOL_TYPE type, SIZE_T size) {
    pool_header* h;
    ULONG tries = 0;

    if (size > ((SIZE_T)-1) - sizeof(pool_header))
        return NULL;
    if (type == NonPagedPool)
        type = NonPagedPoolNx;
    while (!(h = ExAllocatePoolWithTag(type, size + sizeof(pool_header), E4_TAG))) {
        if (size > ALLOC_RETRY_MAX || KeGetCurrentIrql() > APC_LEVEL || ++tries >= ALLOC_TRIES)
            return NULL;
        e4_os_sleep_ms(ALLOC_WAIT_MS);
    }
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

NTSTATUS e4_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR info) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, NT_SUCCESS(Status) ? IO_DISK_INCREMENT : IO_NO_INCREMENT);
    return Status;
}
#define complete e4_complete

NTSTATUS e4_status(int err) {
    switch (err) {
    case E4_OK: return STATUS_SUCCESS;
    case E4_ERR_IO: return STATUS_IO_DEVICE_ERROR;
    case E4_ERR_CORRUPT: return STATUS_FILE_CORRUPT_ERROR;
    case E4_ERR_NOMEM: return STATUS_INSUFFICIENT_RESOURCES;
    case E4_ERR_NOENT: return STATUS_OBJECT_NAME_NOT_FOUND;
    case E4_ERR_NOTDIR: return STATUS_NOT_A_DIRECTORY;
    case E4_ERR_ISDIR: return STATUS_FILE_IS_A_DIRECTORY;
    case E4_ERR_EXIST: return STATUS_OBJECT_NAME_COLLISION;
    case E4_ERR_NOSPC: return STATUS_DISK_FULL;
    case E4_ERR_ROFS: return STATUS_MEDIA_WRITE_PROTECTED;
    case E4_ERR_NOTEMPTY: return STATUS_DIRECTORY_NOT_EMPTY;
    case E4_ERR_INVAL: return STATUS_INVALID_PARAMETER;
    case E4_ERR_NAMETOOLONG: return STATUS_OBJECT_NAME_INVALID;
    case E4_ERR_FBIG: return STATUS_DISK_FULL;
    case E4_ERR_PERM: return STATUS_ACCESS_DENIED;
    case E4_ERR_UNSUPP: return STATUS_NOT_SUPPORTED;
    case E4_ERR_RANGE: return STATUS_BUFFER_OVERFLOW;
    case E4_ERR_NODATA: return STATUS_NO_EAS_ON_FILE;
    case E4_ERR_MLINK: return STATUS_TOO_MANY_LINKS;
    case E4_ERR_ACCESS: return STATUS_ACCESS_DENIED;
    case E4_ERR_BUSY: return STATUS_DEVICE_BUSY;
    case E4_ERR_DQUOT: return STATUS_QUOTA_EXCEEDED;
    case E4_ERR_LOOP: return STATUS_REPARSE_POINT_NOT_RESOLVED;
    default: return STATUS_UNSUCCESSFUL;
    }
}

void e4_lock_global_excl(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_e4.lock, TRUE);
}

void e4_lock_global_shared(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&g_e4.lock, TRUE);
}

void e4_unlock_global(void) {
    ExReleaseResourceLite(&g_e4.lock);
    KeLeaveCriticalRegion();
}

void e4_sleep_ms(ULONG ms) {
    LARGE_INTEGER t;
    t.QuadPart = -(LONGLONG)ms * 10000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
}

bool e4_cant_wait_retry(NTSTATUS Status, ULONG* tries, ULONG ino, const char* what) {
    if (Status != STATUS_CANT_WAIT || *tries >= 50)
        return false;
    if (!(*tries)++)
        WARN("%s inode %u: the cache manager couldn't wait; trying again\n", what, ino);
    e4_sleep_ms(min(*tries, 20UL));
    return true;
}

NTSTATUS e4_dev_ioctl(PDEVICE_OBJECT dev, PFILE_OBJECT fo, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen,
                      ULONG_PTR* ret_len) {
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    PIRP Irp;
    NTSTATUS Status;

    KeInitializeEvent(&event, NotificationEvent, FALSE);
    Irp = IoBuildDeviceIoControlRequest(code, dev, in, inlen, out, outlen, FALSE, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    IoGetNextIrpStackLocation(Irp)->FileObject = fo;
    IoGetNextIrpStackLocation(Irp)->Flags |= SL_OVERRIDE_VERIFY_VOLUME;
    Status = IoCallDriver(dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        Status = iosb.Status;
    }
    if (ret_len)
        *ret_len = iosb.Information;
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
        {
            LARGE_INTEGER f;
            KeQueryPerformanceCounter(&f);
            st->perf_freq = (uint64_t)f.QuadPart;
        }
        for (int i = 0; i < WINEXT4_PERF_MAJORS; i++) {
            st->irp_count[i] = (uint64_t)g_e4.irp_count[i];
            st->irp_ticks[i] = (uint64_t)g_e4.irp_ticks[i];
        }
        for (int i = 0; i < 4; i++) {
            st->fast_count[i] = (uint64_t)g_e4.fast_count[i];
            st->fast_ticks[i] = (uint64_t)g_e4.fast_ticks[i];
        }
        for (int i = 0; i < 3; i++) {
            st->dev_count[i] = (uint64_t)g_e4.dev_count[i];
            st->dev_ticks[i] = (uint64_t)g_e4.dev_ticks[i];
        }
        for (int i = 0; i < 8; i++) {
            st->probe_count[i] = (uint64_t)g_e4.probe_count[i];
            st->probe_ticks[i] = (uint64_t)g_e4.probe_ticks[i];
        }
        st->dev_bytes[0] = (uint64_t)g_e4.dev_bytes[0];
        st->dev_bytes[1] = (uint64_t)g_e4.dev_bytes[1];
        st->trim_ranges = (uint64_t)g_e4.trims;

        return complete(Irp, STATUS_SUCCESS, sizeof(winext4_stats));
    }
    case IOCTL_WINEXT4_READ_LOG: {
        ULONG n;
        NTSTATUS Status = e4_log_read(buf, outlen, &n);

        return complete(Irp, Status, n);
    }
    case IOCTL_WINEXT4_RESCAN:
        return complete(Irp, e4_provider_rescan(), 0);
    }
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS control_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    switch (sl->MajorFunction) {
    case IRP_MJ_CREATE:
        return complete(Irp, STATUS_SUCCESS, FILE_OPENED);
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        return complete(Irp, STATUS_SUCCESS, 0);
    case IRP_MJ_DEVICE_CONTROL:
        return control_ioctl(Irp);
    case IRP_MJ_FILE_SYSTEM_CONTROL:
        return e4_fs_control(DeviceObject, Irp);
    case IRP_MJ_SHUTDOWN:
        e4_shutdown_all();
        return complete(Irp, STATUS_SUCCESS, 0);
    }
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    ULONG type;

    if (DeviceObject == g_e4.ctldev)
        return control_dispatch(DeviceObject, Irp);
    type = DeviceObject->DeviceExtension ? *(ULONG*)DeviceObject->DeviceExtension : 0;
    if (type == E4_NODE_VCB)
        return e4_fsd_dispatch(DeviceObject, Irp);
    if (type == E4_NODE_VOLDEV)
        return e4_voldev_dispatch(DeviceObject, Irp);
    return complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static ULONG reg_dword(PCWSTR name, ULONG def) {
    UNICODE_STRING path;
    WCHAR buf[300];

    RtlInitEmptyUnicodeString(&path, buf, sizeof(buf) - sizeof(WCHAR));
    RtlAppendUnicodeStringToString(&path, &g_e4.regpath);
    RtlAppendUnicodeToString(&path, L"\\Parameters");
    buf[path.Length / sizeof(WCHAR)] = 0;
    return e4_reg_dword_at(buf, name, def);
}

#ifndef RTL_QUERY_REGISTRY_TYPECHECK    /* missing from the MinGW headers */
#define RTL_QUERY_REGISTRY_TYPECHECK 0x00000100
#define RTL_QUERY_REGISTRY_TYPECHECK_SHIFT 24
#endif

/* Reads a number from the registry. Anything of another type is ignored. Without the type check, a
 * longer value could be written over our stack, as Windows takes the default for the buffer's size. */
ULONG e4_reg_dword_at(PCWSTR buf, PCWSTR name, ULONG def) {
    ULONG v = def;
    RTL_QUERY_REGISTRY_TABLE q[2];

    RtlZeroMemory(q, sizeof(q));
    q[0].Flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TYPECHECK;
    q[0].Name = (PWSTR)name;
    q[0].EntryContext = &v;
    q[0].DefaultType = (REG_DWORD << RTL_QUERY_REGISTRY_TYPECHECK_SHIFT) | REG_NONE;
    RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, buf, q, NULL, NULL);
    return v;
}

typedef struct {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
    ULONG SubAuthority[2];
} sid2;

/* Gives full access to SYSTEM and Administrators. If world_read_attributes is set, everyone else
 * can open the device to read its attributes, as Explorer does for volumes. */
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

/* Creates the control device, which only SYSTEM and Administrators can access. */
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

/* We don't have a DriverUnload. Once a driver has called IoRegisterFileSystem, Windows never
 * calls it, even after IoUnregisterFileSystem. We've tested this, and the service stays in
 * STOP_PENDING. Without a DriverUnload, "sc stop" fails immediately with error 1052, and the
 * driver stays loaded until the next boot, like NTFS and FAT. */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS Status;
    ULONG umask;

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

    InitializeListHead(&g_e4.vcbs);
    InitializeListHead(&g_e4.dying);
    KeInitializeEvent(&g_e4.reap, SynchronizationEvent, FALSE);
    InitializeListHead(&g_e4.voldevs);
    g_e4.automount = reg_dword(L"AutoMount", 1) != 0;
    g_e4.default_uid = reg_dword(L"DefaultUid", 0);
    g_e4.default_gid = reg_dword(L"DefaultGid", 0);
    umask = reg_dword(L"DefaultUmask", 022);
    g_e4.file_mode = reg_dword(L"DefaultFileMode", 0666 & ~umask) & 0777;
    g_e4.dir_mode = reg_dword(L"DefaultDirMode", 0777 & ~umask) & 0777;
    g_e4.allow_removable = reg_dword(L"AllowRemovable", 1) != 0;
    g_e4.force_readonly = reg_dword(L"ReadOnly", 0) != 0;
    /* As with NTFS, TRIM is enabled unless it's been turned off here or for the whole system
     * (fsutil behavior set DisableDeleteNotify 1). */
    g_e4.discard = reg_dword(L"Discard", 1) != 0 &&
                   e4_reg_dword_at(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FileSystem",
                                L"DisableDeleteNotification", 0) == 0;
    g_e4.allow_svi = reg_dword(L"SystemVolumeInformation", 0) != 0;

    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = dispatch;
    DriverObject->DriverUnload = NULL;
    e4_fastio_init();
    DriverObject->FastIoDispatch = &g_e4.fast_io;
    Status = e4_section_init(DriverObject);
    if (!NT_SUCCESS(Status)) {
        ERR("section callbacks: %08lx\n", Status);
        goto fail;
    }

    Status = create_control_device(DriverObject);
    if (!NT_SUCCESS(Status)) {
        ERR("control device: %08lx\n", Status);
        goto fail;
    }

    Status = e4_power_init();
    if (!NT_SUCCESS(Status)) {
        UNICODE_STRING dosname;

        ERR("power callback: %08lx\n", Status);
        RtlInitUnicodeString(&dosname, WINEXT4_DOS_NAME);
        IoDeleteSymbolicLink(&dosname);
        IoDeleteDevice(g_e4.ctldev);
        goto fail;
    }

    IoRegisterFileSystem(g_e4.ctldev);
    IoRegisterShutdownNotification(g_e4.ctldev);
    e4_tick_start();
    if (g_e4.automount)
        e4_provider_start();
    LOG("WinExt4 %s loaded%s\n", WINEXT4_VERSION, g_e4.automount ? "" : " (AutoMount off)");
    return STATUS_SUCCESS;

fail:
    ExDeleteResourceLite(&g_e4.lock);
    if (g_e4.regpath.Buffer)
        ExFreePoolWithTag(g_e4.regpath.Buffer, E4_TAG);
    e4_log_free();
    return Status;
}
