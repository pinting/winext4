/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The control device \Device\WinExt4 (\\.\WinExt4): diagnostics for the test tools.
 * Administrators and SYSTEM only. Nothing here is needed to use the driver. */
#ifndef WINEXT4_IOCTL_H
#define WINEXT4_IOCTL_H

#define WINEXT4_DEVICE_NAME L"\\Device\\WinExt4"
#define WINEXT4_DOS_NAME    L"\\DosDevices\\WinExt4"

#define WINEXT4_IOCTL(n, access) CTL_CODE(FILE_DEVICE_DISK_FILE_SYSTEM, 0x900 + (n), METHOD_BUFFERED, access)

/* Driver counters (out: winext4_stats). */
#define IOCTL_WINEXT4_GET_STATS WINEXT4_IOCTL(1, FILE_READ_ACCESS)
/* The debug log since the last read (out: text; STATUS_BUFFER_OVERFLOW if more is pending). */
#define IOCTL_WINEXT4_READ_LOG  WINEXT4_IOCTL(2, FILE_READ_ACCESS)

#define WINEXT4_STATS_VERSION 1

typedef struct {
    uint32_t version;            /* WINEXT4_STATS_VERSION */
    uint32_t mounted;            /* mounted file systems */
    uint32_t volume_devices;     /* volume devices the provider created */
    uint32_t self_test_failures; /* the core's self tests at load */
    int64_t  pool_allocations;   /* outstanding pool allocations of the driver */
    int64_t  pool_bytes;
    uint64_t corruption_errors;  /* corrupt structures found since load */
    uint64_t io_errors;          /* failed device I/O since load */
    char     version_string[32];
} winext4_stats;

#endif
