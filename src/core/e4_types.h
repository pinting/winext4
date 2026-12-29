/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Basic types for the core. This only uses freestanding headers, as there's no C library in the
 * kernel. */
#ifndef E4_TYPES_H
#define E4_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>

/* the compiler either inlines these, or calls the versions exported by the kernel or the C
 * library */
#define e4_memcpy  __builtin_memcpy
#define e4_memmove __builtin_memmove
#define e4_memset  __builtin_memset
#define e4_memcmp  __builtin_memcmp
#define e4_min(a, b) ((a) < (b) ? (a) : (b))
#define e4_max(a, b) ((a) > (b) ? (a) : (b))
#define e4_unlikely(x) __builtin_expect(!!(x), 0)

#endif
