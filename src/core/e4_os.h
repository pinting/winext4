/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * What the core needs from its host: memory, locks, block I/O, time and logging. The
 * driver implements it with kernel calls (driver/os_kernel.c), the host tests with POSIX
 * (volume-drivers tests/unit/ext4). The core includes no other system header. */
#ifndef E4_OS_H
#define E4_OS_H

#include "e4_types.h"

/* memory: never fails silently; NULL on exhaustion */
void *e4_os_alloc(size_t size);
void *e4_os_zalloc(size_t size);
void e4_os_free(void *p);

/* A reader/writer lock that may be held across I/O. Not recursive. */
typedef struct e4_lock e4_lock;
e4_lock *e4_os_lock_new(void);
void e4_os_lock_free(e4_lock *l);
void e4_os_lock_shared(e4_lock *l);
void e4_os_lock_excl(e4_lock *l);
bool e4_os_try_shared(e4_lock *l);
bool e4_os_try_excl(e4_lock *l);
void e4_os_unlock(e4_lock *l);

/* A mutex for short sections that never block on I/O or take another lock of its kind
 * (table lookups): cheaper than e4_lock. Not recursive. */
typedef struct e4_mutex e4_mutex;
e4_mutex *e4_os_mutex_new(void);
void e4_os_mutex_free(e4_mutex *m);
void e4_os_mutex_lock(e4_mutex *m);
void e4_os_mutex_unlock(e4_mutex *m);

/* Block I/O on the volume: byte offsets and lengths are multiples of the device's sector
 * size and buffers are 8-byte aligned. Returns 0 or a negative E4_ERR_*. */
/* on the medium when e4_os_write returns, and so before anything written later. (Not merely a write with FUA: many
 * disks ignore that, and Windows then doesn't even pass it on.) */
#define E4_IO_DURABLE   0x1
int e4_os_read(void *dev, uint64_t off, void *buf, size_t len);
int e4_os_write(void *dev, uint64_t off, const void *buf, size_t len, unsigned flags);
int e4_os_flush(void *dev);
/* Tells the device that n byte ranges (offset, length pairs in r, multiples of the sector
 * size) hold nothing (TRIM). Advisory: their contents may change or stay. Nonzero: the
 * device can't, and is asked no more. */
int e4_os_discard(void *dev, const uint64_t *r, unsigned n);

/* wall clock: seconds since 1970 (UTC) and nanoseconds */
void e4_os_now(int64_t *sec, uint32_t *nsec);

/* a monotonic tick count in milliseconds */
uint64_t e4_os_ticks_ms(void);

/* the calling thread (only compared) */
void *e4_os_self(void);

/* waits (multiple-mount protection at mount time) */
void e4_os_sleep_ms(uint32_t ms);

/* logging; level: 0 error, 1 warning, 2 info, 3 debug */
void e4_os_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* called for every corruption found (the driver counts it and writes an event) */
void e4_os_corrupt(void *dev, const char *what, uint64_t where);

#endif
