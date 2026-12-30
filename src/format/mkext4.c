/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * mkext4.exe creates an empty ext4 filesystem on a partition, a disk without partitions or an open
 * WinLUKS container. */

#include "target.h"
#include "format.h"
#include "../include/winext4_ioctl.h"
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

#define EXIT_OK     0
#define EXIT_USAGE  1
#define EXIT_NO     2   /* the user has said no, or the device can't be used */
#define EXIT_ERROR  5

static int usage(void) {
    fprintf(stderr,
            "mkext4 - create an ext4 file system\n"
            "\n"
            "usage: mkext4 <device> [--label NAME] [--ea-inode] [--yes]\n"
            "  <device>      X: (a drive), diskNpM (partition M of disk N) or diskN (a disk without partitions)\n"
            "  --label NAME  name of the volume, up to 16 bytes in UTF-8\n"
            "  --ea-inode    allow streams, access rights and other attributes of up to 64 KB each instead of 4 KB\n"
            "                for all of a file's. Linux needs a kernel from 2017 or later (4.13).\n"
            "  --yes         don't ask before overwriting the device\n"
            "exit codes: 0 ok, 1 usage, 2 nothing was changed, 5 error\n");
    return EXIT_USAGE;
}

/* Returns false if the arguments are invalid. */
static bool parse(int argc, WCHAR** argv, const WCHAR** device, e4_format_options* o, bool* yes) {
    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--yes"))
            *yes = true;
        else if (!wcscmp(argv[i], L"--ea-inode"))
            o->ea_inode = true;
        else if (!wcscmp(argv[i], L"--label") && i + 1 < argc) {
            char label[sizeof(o->label) * 4];
            int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[++i], -1, label, sizeof(label), NULL, NULL);

            /* the last byte is the null */
            if (len <= 0 || (size_t)len - 1 > sizeof(o->label)) {
                fprintf(stderr, "mkext4: the label can't be longer than 16 bytes\n");
                return false;
            }
            memcpy(o->label, label, (size_t)len - 1);
        } else if (argv[i][0] != L'-' && !*device)
            *device = argv[i];
        else
            return false;
    }
    return *device != NULL;
}

static bool make_ids(e4_format_options* o) {
    if (BCryptGenRandom(NULL, o->uuid, sizeof(o->uuid), BCRYPT_USE_SYSTEM_PREFERRED_RNG) ||
        BCryptGenRandom(NULL, o->hash_seed, sizeof(o->hash_seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG))
        return false;
    /* these bits say that the UUID is a random one */
    o->uuid[6] = (uint8_t)((o->uuid[6] & 0x0F) | 0x40);
    o->uuid[8] = (uint8_t)((o->uuid[8] & 0x3F) | 0x80);
    return true;
}

/* Windows doesn't create volumes for partitions of a Linux type and unpartitioned disks, so WinExt4 has to do
 * it. */
static void tell_driver(void) {
    HANDLE h = CreateFileW(L"\\\\.\\WinExt4", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, 0, NULL);
    DWORD ret;

    if (h == INVALID_HANDLE_VALUE) {
        printf("WinExt4 isn't running, so Windows can't show the volume.\n");
        return;
    }
    DeviceIoControl(h, IOCTL_WINEXT4_RESCAN, NULL, 0, NULL, 0, &ret, NULL);
    CloseHandle(h);
}

static int format(target* t, const e4_format_options* o) {
    const e4_format_device dev = { t, target_write, target_flush };
    e4_format_result result;
    int r;

    target_discard(t);
    r = e4_format(o, &dev, &result);
    if (r) {
        const DWORD err = GetLastError();

        if (r == E4_FORMAT_SIZE)
            fprintf(stderr, "mkext4: ext4 volumes made by this program have between 16 MiB and 64 TiB\n");
        else if (r == E4_FORMAT_NOMEM)
            fprintf(stderr, "mkext4: out of memory\n");
        else
            fprintf(stderr, "mkext4: writing failed (error %lu), so the device has no valid contents now\n", err);
        return EXIT_ERROR;
    }
    printf("Created an ext4 volume with %.1f GiB (%.1f GiB free) for up to %u files.\n",
           (double)result.blocks * E4_FORMAT_BLOCK / (1 << 30), (double)result.free_blocks * E4_FORMAT_BLOCK / (1 << 30),
           result.inodes);
    return EXIT_OK;
}

int wmain(int argc, WCHAR** argv) {
    e4_format_options o = { 0 };
    const WCHAR* device = NULL;
    WCHAR nt_path[MAX_PATH];
    bool yes = false;
    target t;
    int r = EXIT_NO;

    SetConsoleOutputCP(CP_UTF8);
    if (!parse(argc, argv, &device, &o, &yes))
        return usage();
    if (!target_find(device, nt_path, MAX_PATH)) {
        fprintf(stderr, "mkext4: there's no device \"%ls\"\n", device);
        return EXIT_USAGE;
    }
    if (!target_open(&t, "mkext4", nt_path, L"\\Device\\WinExt4Volume"))
        return EXIT_NO;
    if (t.size < E4_FORMAT_MIN_SIZE || t.size > E4_FORMAT_MAX_SIZE)
        fprintf(stderr, "mkext4: the device has to have between 16 MiB and 64 TiB\n");
    else if (!make_ids(&o))
        fprintf(stderr, "mkext4: Windows has no random numbers for us\n");
    else if ((yes || target_confirm(&t, "mkext4", device)) && target_lock(&t, "mkext4")) {
        o.size = t.size;
        o.now = time(NULL);
        r = format(&t, &o);
    }
    target_close(&t);
    if (r == EXIT_OK)
        tell_driver();
    return r;
}
