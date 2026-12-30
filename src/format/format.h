/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Creates an empty ext4 filesystem. This is portable, as the unit tests also use it on the host. */
#ifndef E4_FORMAT_H
#define E4_FORMAT_H

#include "../core/e4_types.h"

#define E4_FORMAT_BLOCK     4096u
#define E4_FORMAT_MIN_SIZE  (16ull << 20)
#define E4_FORMAT_MAX_SIZE  (64ull << 40)

typedef struct {
    uint64_t size;              /* of the device, in bytes */
    char label[16];             /* UTF-8, without a null if all 16 bytes are used */
    uint8_t uuid[16];           /* random */
    uint8_t hash_seed[16];      /* random */
    int64_t now;                /* seconds since 1970 */
    bool ea_inode;              /* allow extended attributes of up to 64 KB */
} e4_format_options;

/* These return 0 on success. Offsets and lengths are multiples of 4096. */
typedef struct {
    void *ctx;
    int (*write)(void *ctx, uint64_t offset, const void *data, size_t len);
    int (*flush)(void *ctx);
} e4_format_device;

typedef struct {
    uint64_t blocks, free_blocks, journal_blocks;
    uint32_t inodes;
} e4_format_result;

#define E4_FORMAT_OK        0
#define E4_FORMAT_SIZE      (-1)    /* the device is too small or too large */
#define E4_FORMAT_NOMEM     (-2)
#define E4_FORMAT_IO        (-3)

/* The superblock is written last, so that nothing takes the device for a filesystem if this gets
 * interrupted. */
int e4_format(const e4_format_options *opts, const e4_format_device *dev, e4_format_result *result);

#endif
