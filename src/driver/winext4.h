/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * WinExt4 driver: shared declarations. */
#ifndef WINEXT4_H
#define WINEXT4_H

#include <ntifs.h>
#include <ntddk.h>
#include <ntstrsafe.h>
#include <stdint.h>
#include <stdbool.h>

#include "compat.h"
#include "winext4_ioctl.h"

#define E4_TAG 'x4tE'

/* driver-wide state */
typedef struct {
    PDRIVER_OBJECT drvobj;
    PDEVICE_OBJECT ctldev;          /* \Device\WinExt4: control device and file system device */
    UNICODE_STRING regpath;
    ERESOURCE lock;                 /* global lists */
    volatile LONG mounted;
    volatile LONG volume_devices;
    volatile LONG64 pool_allocations;
    volatile LONG64 pool_bytes;
    volatile LONG64 corruption_errors;
    volatile LONG64 io_errors;
    ULONG self_test_failures;
} e4_driver;

extern e4_driver g_e4;

/* log.c */
void e4_log_init(void);
void e4_log_free(void);
void e4_logv(int level, const char* fmt, va_list ap);
void e4_logf(int level, const char* fmt, ...);
NTSTATUS e4_log_read(void* buf, ULONG len, ULONG* written);

#define E4L_ERR  0
#define E4L_WARN 1
#define E4L_INFO 2
#define E4L_DBG  3

#define LOG(...)  e4_logf(E4L_INFO, __VA_ARGS__)
#define WARN(...) e4_logf(E4L_WARN, __VA_ARGS__)
#define ERR(...)  e4_logf(E4L_ERR, __VA_ARGS__)
#ifdef E4_DEBUG
#define DBG(...)  e4_logf(E4L_DBG, __VA_ARGS__)
#else
#define DBG(...)  do { } while (0)
#endif

void e4_set_device_dacl(PDEVICE_OBJECT devobj, bool world_read_attributes);

/* tracked pool allocations (counted, so the tests see leaks) */
/* the device the core reads and writes (e4_os_read's dev) */
typedef struct e4_kdev {
    PDEVICE_OBJECT target;      /* top of the volume's stack */
    PFILE_OBJECT fo;            /* optional file object for the IRPs */
    ULONG sector;
    BOOLEAN override_verify;    /* SL_OVERRIDE_VERIFY_VOLUME (during mount/verify) */
    volatile LONG io_errors;
} e4_kdev;

void* e4_alloc(POOL_TYPE type, SIZE_T size);
void* e4_zalloc(POOL_TYPE type, SIZE_T size);
void e4_free(void* p);

#endif
