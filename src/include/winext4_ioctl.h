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

#define WINEXT4_STATS_VERSION 3
#define WINEXT4_PERF_MAJORS 28   /* IRP_MJ_CREATE .. IRP_MJ_PNP */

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
    /* version 2: where the time goes (since load; QueryPerformanceCounter ticks at perf_freq) */
    uint64_t perf_freq;
    uint64_t irp_count[WINEXT4_PERF_MAJORS];  /* IRPs dispatched to mounted volumes, by major */
    uint64_t irp_ticks[WINEXT4_PERF_MAJORS];  /* time in the dispatch routine (not async completion) */
    uint64_t fast_count[4];                   /* fast I/O: read, write, query, other */
    uint64_t fast_ticks[4];
    uint64_t dev_count[3];                    /* synchronous device I/O of the core: read, write, flush */
    uint64_t dev_ticks[3];
    uint64_t dev_bytes[2];
    uint64_t probe_count[8];                  /* code sections being profiled (driver/winext4.h) */
    uint64_t probe_ticks[8];
    /* version 3 */
    uint64_t trim_ranges;                     /* byte ranges of freed clusters TRIMmed */
} winext4_stats;

#endif
