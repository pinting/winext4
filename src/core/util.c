/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Small helpers, as the core doesn't use a C library. */

#include "e4_int.h"

const char *e4_strerror(int err) {
    switch (err) {
    case E4_OK: return "success";
    case E4_ERR_IO: return "I/O error";
    case E4_ERR_CORRUPT: return "file system corrupted";
    case E4_ERR_NOMEM: return "out of memory";
    case E4_ERR_NOENT: return "not found";
    case E4_ERR_NOTDIR: return "not a directory";
    case E4_ERR_ISDIR: return "is a directory";
    case E4_ERR_EXIST: return "already exists";
    case E4_ERR_NOSPC: return "no space left";
    case E4_ERR_ROFS: return "read-only file system";
    case E4_ERR_NOTEMPTY: return "directory not empty";
    case E4_ERR_INVAL: return "invalid argument";
    case E4_ERR_NAMETOOLONG: return "name too long";
    case E4_ERR_FBIG: return "file too big";
    case E4_ERR_PERM: return "operation not permitted";
    case E4_ERR_UNSUPP: return "not supported";
    case E4_ERR_RANGE: return "buffer too small";
    case E4_ERR_NODATA: return "no such attribute";
    case E4_ERR_MLINK: return "too many links";
    case E4_ERR_ACCESS: return "encrypted";
    case E4_ERR_BUSY: return "busy";
    case E4_ERR_DQUOT: return "quota exceeded";
    case E4_ERR_LOOP: return "too many levels of links";
    default: return "unknown error";
    }
}

void e4_strlcpy(char *dst, const char *src, size_t size) {
    size_t i = 0;
    if (!size)
        return;
    for (; i + 1 < size && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 0;
}

uint32_t e4_log2(uint64_t x) {
    uint32_t r = 0;
    while (x > 1) {
        x >>= 1;
        r++;
    }
    return r;
}

struct out {
    char *p;
    size_t left;
};

static void put(struct out *o, char c) {
    if (o->left > 1) {
        *o->p++ = c;
        o->left--;
    }
}

static void put_num(struct out *o, uint64_t v, unsigned base, bool neg, int width, char pad) {
    char tmp[24];
    int n = 0;
    do {
        unsigned d = (unsigned)(v % base);
        tmp[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v /= base;
    } while (v);
    if (neg)
        tmp[n++] = '-';
    while (width-- > n)
        put(o, pad);
    while (n)
        put(o, tmp[--n]);
}

/* Supports %s %c %d %u %x %llu %lld %llx %lu %ld %lx %zu %p %%, optionally with 0 and a width. */
void e4_snprintf(char *dst, size_t size, const char *fmt, ...) {
    struct out o = {dst, size};
    va_list ap;

    if (!size)
        return;
    va_start(ap, fmt);
    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            put(&o, *fmt);
            continue;
        }
        fmt++;
        char pad = ' ';
        int width = 0, lng = 0;
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9')
            width = width * 10 + (*fmt++ - '0');
        while (*fmt == 'l') {
            lng++;
            fmt++;
        }
        if (*fmt == 'z') {
            lng = 2;
            fmt++;
        }
        switch (*fmt) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s)
                s = "(null)";
            while (*s)
                put(&o, *s++);
            break;
        }
        case 'c':
            put(&o, (char)va_arg(ap, int));
            break;
        case 'd': {
            int64_t v = lng >= 2 ? va_arg(ap, long long) : lng ? va_arg(ap, long) : va_arg(ap, int);
            put_num(&o, v < 0 ? (uint64_t)-v : (uint64_t)v, 10, v < 0, width, pad);
            break;
        }
        case 'u':
        case 'x': {
            uint64_t v = lng >= 2 ? va_arg(ap, unsigned long long) : lng ? va_arg(ap, unsigned long) : va_arg(ap, unsigned);
            put_num(&o, v, *fmt == 'x' ? 16 : 10, false, width, pad);
            break;
        }
        case 'p':
            put_num(&o, (uintptr_t)va_arg(ap, void *), 16, false, 0, ' ');
            break;
        case '%':
            put(&o, '%');
            break;
        default:
            put(&o, '?');
            if (!*fmt)
                fmt--;
            break;
        }
    }
    va_end(ap);
    *o.p = 0;
}
