/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * CRC32C (Castagnoli, reflected polynomial 0x82F63B78; slicing by 8) and CRC16 (ANSI,
 * reflected polynomial 0xA001), as ext4 and jbd2 use them. Tables are built on first use. */

#include "e4_crc.h"

static uint32_t crc32c_table[8][256];
static uint16_t crc16_table[256];
static volatile int tables_ready;

void e4_crc_init(void) {
    if (tables_ready)
        return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1)));
        crc32c_table[0][i] = c;

        uint16_t d = (uint16_t)i;
        for (int k = 0; k < 8; k++)
            d = (uint16_t)((d >> 1) ^ (0xA001u & (0u - (d & 1))));
        crc16_table[i] = d;
    }
    for (uint32_t i = 0; i < 256; i++)
        for (int t = 1; t < 8; t++)
            crc32c_table[t][i] = (crc32c_table[t - 1][i] >> 8) ^ crc32c_table[0][crc32c_table[t - 1][i] & 0xff];
    tables_ready = 1;
}

/* Linux's crc32c_le(): no pre- or post-inversion here; callers seed with ~0 as ext4 does. */
uint32_t e4_crc32c(uint32_t crc, const void* data, size_t len) {
    const uint8_t* p = data;

    while (len && ((uintptr_t)p & 7)) {
        crc = crc32c_table[0][(crc ^ *p++) & 0xff] ^ (crc >> 8);
        len--;
    }
    while (len >= 8) {
        uint32_t lo = ((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24) ^ crc;
        uint32_t hi = (uint32_t)p[4] | (uint32_t)p[5] << 8 | (uint32_t)p[6] << 16 | (uint32_t)p[7] << 24;
        crc = crc32c_table[7][lo & 0xff] ^ crc32c_table[6][(lo >> 8) & 0xff] ^ crc32c_table[5][(lo >> 16) & 0xff] ^
              crc32c_table[4][lo >> 24] ^ crc32c_table[3][hi & 0xff] ^ crc32c_table[2][(hi >> 8) & 0xff] ^
              crc32c_table[1][(hi >> 16) & 0xff] ^ crc32c_table[0][hi >> 24];
        p += 8;
        len -= 8;
    }
    while (len--)
        crc = crc32c_table[0][(crc ^ *p++) & 0xff] ^ (crc >> 8);
    return crc;
}

uint16_t e4_crc16(uint16_t crc, const void* data, size_t len) {
    const uint8_t* p = data;

    while (len--)
        crc = (uint16_t)((crc >> 8) ^ crc16_table[(crc ^ *p++) & 0xff]);
    return crc;
}
