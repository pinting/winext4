/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi */
#ifndef E4_CRC_H
#define E4_CRC_H

#include "e4_types.h"

void e4_crc_init(void);
uint32_t e4_crc32c(uint32_t crc, const void* data, size_t len);
uint16_t e4_crc16(uint16_t crc, const void* data, size_t len);

#endif
