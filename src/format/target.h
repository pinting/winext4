/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The device that a format program is going to overwrite: finds out whether that's allowed, locks
 * and writes it. WinLUKS has the same code (src/cli/target.c, same author, LGPL-2.1-or-later). */
#pragma once

#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    HANDLE h;
    WCHAR nt_path[MAX_PATH];    /* \Device\... */
    uint64_t size;
    DWORD sector;               /* smallest unit for reading and writing */
    DWORD physical_sector;
    WCHAR letter;               /* or 0 */
    char contents[192];         /* what's on it now, for showing it to the user */
    uint8_t* buffer;            /* for aligned writes */
    bool locked;
    const WCHAR* own_volumes;   /* see target_open */
} target;

/* Converts "X:", "diskNpM", "diskN" or a \Device\ path to an NT path. */
bool target_find(const WCHAR* name, WCHAR* nt_path, size_t chars);

/* Opens a device, and makes sure that it's neither needed by Windows nor in use by another driver.
 * own_volumes is what the names of the volumes start with that the program's own driver has on top of
 * partitions, or NULL if there are none. These can be formatted.
 * These print the reason if they fail, starting with the name of the program. Nothing is changed
 * before target_write. */
bool target_open(target* t, const char* program, const WCHAR* nt_path, const WCHAR* own_volumes);

/* Locks the device, and checks it again. A lot can happen while the user is being asked. */
bool target_lock(target* t, const char* program);

/* Asks the user whether to overwrite the device. */
bool target_confirm(const target* t, const char* program, const WCHAR* name);

/* Tells an SSD that the old contents aren't needed any more. Does nothing if this isn't supported. */
void target_discard(target* t);

/* These return 0 on success, and can be used as callbacks. The offset and length have to be multiples of
 * 4096. */
int target_write(void* t, uint64_t offset, const void* data, size_t len);
int target_flush(void* t);

/* Lets Windows look at the device again, and closes it. */
void target_close(target* t);
