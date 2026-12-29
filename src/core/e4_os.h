/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The functions that the core needs from its host: memory, locks, block I/O, time and logging.
 * The driver implements these with kernel calls (driver/os_kernel.c), and the tests running on
 * the host with POSIX (tests/unit/ext4 in volume-drivers). The core doesn't include any other
 * system headers. */
#ifndef E4_OS_H
#define E4_OS_H

#include "e4_types.h"

/* Allocates memory. Returns NULL if there isn't enough. */
void *e4_os_alloc(size_t size);
void *e4_os_zalloc(size_t size);
void e4_os_free(void *p);

/* A reader/writer lock that can be held during I/O. It's not recursive. */
typedef struct e4_lock e4_lock;
e4_lock *e4_os_lock_new(void);
void e4_os_lock_free(e4_lock *l);
void e4_os_lock_shared(e4_lock *l);
void e4_os_lock_excl(e4_lock *l);
bool e4_os_try_shared(e4_lock *l);
bool e4_os_try_excl(e4_lock *l);
void e4_os_unlock(e4_lock *l);

/* A mutex for short sections, such as table lookups, which don't do I/O or take another mutex.
 * It's cheaper than e4_lock, and also not recursive. */
typedef struct e4_mutex e4_mutex;
e4_mutex *e4_os_mutex_new(void);
void e4_os_mutex_free(e4_mutex *m);
void e4_os_mutex_lock(e4_mutex *m);
void e4_os_mutex_unlock(e4_mutex *m);

/* Block I/O on the volume. Offsets and lengths are in bytes and multiples of the device's sector
 * size, and buffers are aligned to 8 bytes. Returns 0 or a negative E4_ERR_*. */
/* The data has to be on the medium when e4_os_write returns, and so before anything written
 * later. Writing with FUA isn't enough, as many disks ignore it, and in that case Windows
 * doesn't even pass it on. */
#define E4_IO_DURABLE   0x1
int e4_os_read(void *dev, uint64_t off, void *buf, size_t len);
int e4_os_write(void *dev, uint64_t off, const void *buf, size_t len, unsigned flags);
int e4_os_flush(void *dev);
/* Tells the device that n ranges are unused (TRIM). r contains pairs of offset and length in
 * bytes, which are multiples of the sector size. This is only a hint, so the contents might or
 * might not change. Nonzero means that the device doesn't support this, and it won't be called
 * again. */
int e4_os_discard(void *dev, const uint64_t *r, unsigned n);

/* Returns the current time as seconds since 1970 (UTC) and nanoseconds. */
void e4_os_now(int64_t *sec, uint32_t *nsec);

/* Returns a monotonic tick count in milliseconds. */
uint64_t e4_os_ticks_ms(void);

/* Returns the calling thread. This is only used for comparisons. */
void *e4_os_self(void);

/* Waits. Used by multiple mount protection while mounting. */
void e4_os_sleep_ms(uint32_t ms);

/* Logs a message. level is 0 for errors, 1 for warnings, 2 for info and 3 for debug. */
void e4_os_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Called whenever corruption is found. The driver counts these and writes an event. */
void e4_os_corrupt(void *dev, const char *what, uint64_t where);

#endif
