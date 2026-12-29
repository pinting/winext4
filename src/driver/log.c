/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Debug log. Messages go to the kernel debugger, and to a ring buffer that the test tools read
 * through the control device. The first errors are stored separately as well. One error can
 * cause so many others that they fill the ring buffer, and it's usually the first one that shows
 * the reason. */

#include "winext4.h"

#define LOG_SIZE (256 * 1024)
#define ERRORS_SIZE 4096

static char* ring;
static ULONG64 head, tail;      /* positions in bytes, where head - tail <= LOG_SIZE */
static char errors[ERRORS_SIZE];        /* the first errors since the log was last read */
static ULONG errors_len, errors_read;
static bool lines_lost;                 /* some messages have been overwritten since then */
static KSPIN_LOCK ring_lock;

void e4_log_init(void) {
    KeInitializeSpinLock(&ring_lock);
    ring = ExAllocatePoolWithTag(NonPagedPoolNx, LOG_SIZE, E4_TAG);
}

void e4_log_free(void) {
    if (ring)
        ExFreePoolWithTag(ring, E4_TAG);
    ring = NULL;
}

static const char* const level_names[] = { "ERR ", "WARN ", "", "dbg " };

void e4_logv(int level, const char* fmt, va_list ap) {
    char line[512];
    size_t prefix, len;
    KIRQL irql;

    if (level < 0 || level > E4L_DBG)
        level = E4L_INFO;
    RtlStringCbCopyA(line, sizeof(line), level_names[level]);
    prefix = strlen(line);
    RtlStringCbVPrintfA(line + prefix, sizeof(line) - prefix - 1, fmt, ap);
    len = strlen(line);
    if (len == 0 || line[len - 1] != '\n') {
        line[len++] = '\n';
        line[len] = 0;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, level == E4L_ERR ? DPFLTR_ERROR_LEVEL : DPFLTR_INFO_LEVEL, "winext4: %s", line);

    if (!ring)
        return;
    KeAcquireSpinLock(&ring_lock, &irql);
    for (size_t i = 0; i < len; i++) {
        ring[head % LOG_SIZE] = line[i];
        head++;
    }
    if (head - tail > LOG_SIZE) {
        tail = head - LOG_SIZE;
        lines_lost = true;
    }
    if (level == E4L_ERR && len <= ERRORS_SIZE - errors_len) {
        RtlCopyMemory(errors + errors_len, line, len);
        errors_len += (ULONG)len;
    }
    KeReleaseSpinLock(&ring_lock, irql);
}

void e4_logf(int level, const char* fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    e4_logv(level, fmt, ap);
    va_end(ap);
}

/* Returns the messages in the ring buffer. If any have been lost, this returns the stored errors
 * first. */
NTSTATUS e4_log_read(void* buf, ULONG len, ULONG* written) {
    KIRQL irql;
    ULONG n = 0;
    char* out = buf;

    *written = 0;
    if (!ring)
        return STATUS_SUCCESS;
    KeAcquireSpinLock(&ring_lock, &irql);
    while (lines_lost && errors_read < errors_len && n < len)
        out[n++] = errors[errors_read++];
    while (tail < head && n < len) {
        out[n++] = ring[tail % LOG_SIZE];
        tail++;
    }
    bool more = tail < head;
    if (!more) {
        errors_len = errors_read = 0;
        lines_lost = false;
    }
    KeReleaseSpinLock(&ring_lock, irql);
    *written = n;
    return more ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}
