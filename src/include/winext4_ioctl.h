/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The control device \Device\WinExt4 (\\.\WinExt4), used by mkext4 and by the test tools for
 * diagnostics. It's only accessible to Administrators and SYSTEM, and isn't needed for using the
 * driver. */
#ifndef WINEXT4_IOCTL_H
#define WINEXT4_IOCTL_H

#define WINEXT4_DEVICE_NAME L"\\Device\\WinExt4"
#define WINEXT4_DOS_NAME    L"\\DosDevices\\WinExt4"

#define WINEXT4_IOCTL(n, access) CTL_CODE(FILE_DEVICE_DISK_FILE_SYSTEM, 0x900 + (n), METHOD_BUFFERED, access)

/* Returns the driver's counters as a winext4_stats. */
#define IOCTL_WINEXT4_GET_STATS WINEXT4_IOCTL(1, FILE_READ_ACCESS)
/* Returns the text logged since the last call, with STATUS_BUFFER_OVERFLOW if there's more. */
#define IOCTL_WINEXT4_READ_LOG  WINEXT4_IOCTL(2, FILE_READ_ACCESS)

/* Looks for ext4 on the disks and partitions that Windows has no volume for, as when they arrive.
 * mkext4 needs this after creating one. Doesn't wait until this is done. */
#define IOCTL_WINEXT4_RESCAN    WINEXT4_IOCTL(3, FILE_WRITE_ACCESS)

#define WINEXT4_STATS_VERSION 3
#define WINEXT4_PERF_MAJORS 28   /* IRP_MJ_CREATE .. IRP_MJ_PNP */

typedef struct {
    uint32_t version;            /* WINEXT4_STATS_VERSION */
    uint32_t mounted;            /* number of mounted filesystems */
    uint32_t volume_devices;     /* number of volume devices created by the provider */
    uint32_t self_test_failures; /* failures of the core's self tests when the driver was loaded */
    int64_t  pool_allocations;   /* number of pool allocations that haven't been freed */
    int64_t  pool_bytes;
    uint64_t corruption_errors;  /* number of corrupt structures found since the driver was loaded */
    uint64_t io_errors;          /* number of failed device I/Os since the driver was loaded */
    char     version_string[32];
    /* Version 2. These show where time is spent, since the driver was loaded. The unit is ticks
     * of QueryPerformanceCounter, whose frequency is perf_freq. */
    uint64_t perf_freq;
    uint64_t irp_count[WINEXT4_PERF_MAJORS];  /* IRPs sent to mounted volumes, by major function */
    uint64_t irp_ticks[WINEXT4_PERF_MAJORS];  /* time spent in the dispatch routine, not including asynchronous completion */
    uint64_t fast_count[4];                   /* fast I/O: read, write, query, other */
    uint64_t fast_ticks[4];
    uint64_t dev_count[3];                    /* synchronous device I/O by the core: read, write, flush */
    uint64_t dev_ticks[3];
    uint64_t dev_bytes[2];
    uint64_t probe_count[8];                  /* sections of code being profiled, see driver/winext4.h */
    uint64_t probe_ticks[8];
    /* Version 3 */
    uint64_t trim_ranges;                     /* number of ranges of freed clusters that were trimmed */
} winext4_stats;

#endif
