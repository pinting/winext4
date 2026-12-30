/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi */

#include "target.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define WRITE_SIZE  (1u << 20)
#define PROBE_SIZE  (68u * 1024)

/* ------------------------------------------------------------------------
 * Names
 * ------------------------------------------------------------------------ */

static bool query_link(const WCHAR* link, WCHAR* nt_path, size_t chars) {
    WCHAR found[MAX_PATH + 2];

    /* there can be several, and the first one is the current one */
    if (!QueryDosDeviceW(link, found, MAX_PATH + 2) || wcslen(found) >= chars)
        return false;

    wcscpy(nt_path, found);

    return true;
}

bool target_find(const WCHAR* name, WCHAR* nt_path, size_t chars) {
    unsigned long disk, partition = 0;
    int end = 0;
    WCHAR c = name[0];

    if (((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z')) && name[1] == L':' &&
        (!name[2] || (name[2] == L'\\' && !name[3]))) {
        WCHAR link[3] = { c, L':', 0 };

        return query_link(link, nt_path, chars);
    }

    if (!_wcsnicmp(name, L"\\Device\\", 8) && wcslen(name) < chars) {
        wcscpy(nt_path, name);
        return true;
    }

    if ((swscanf(name, L"disk%lup%lu%n", &disk, &partition, &end) == 2 && end > 0 && !name[end] && partition > 0) ||
        (partition = 0, end = 0, swscanf(name, L"disk%lu%n", &disk, &end) == 1 && end > 0 && !name[end])) {
        _snwprintf(nt_path, chars, L"\\Device\\Harddisk%lu\\Partition%lu", disk, partition);
        nt_path[chars - 1] = 0;
        return true;
    }

    return false;
}

static HANDLE open_nt_path(const WCHAR* nt_path, const WCHAR* suffix, DWORD access, DWORD flags) {
    WCHAR path[MAX_PATH + 32];

    _snwprintf(path, ARRAYSIZE(path), L"\\\\?\\GLOBALROOT%ls%ls", nt_path, suffix);
    path[ARRAYSIZE(path) - 1] = 0;

    return CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, flags, NULL);
}

static bool ask_device(HANDLE h, DWORD code, void* out, DWORD size) {
    DWORD ret;

    return DeviceIoControl(h, code, NULL, 0, out, size, &ret, NULL) != 0;
}

/* The name that the device itself has, whichever link it was opened by. */
static bool query_device_name(HANDLE h, WCHAR device[MAX_PATH + 1]) {
    uint8_t buf[sizeof(USHORT) + MAX_PATH * sizeof(WCHAR)];
    USHORT len;

    /* IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, which returns the length and the name */
    if (!ask_device(h, CTL_CODE('M', 2, METHOD_BUFFERED, FILE_ANY_ACCESS), buf, sizeof(buf)))
        return false;

    memcpy(&len, buf, sizeof(len));
    if (len > sizeof(buf) - sizeof(len))
        return false;

    memcpy(device, buf + sizeof(len), len);
    device[len / sizeof(WCHAR)] = 0;

    return true;
}

/* Returns the drive letter that refers to the same device, or 0. */
static WCHAR find_letter(HANDLE h) {
    WCHAR device[MAX_PATH + 1], link[3] = L"A:", found[MAX_PATH + 2];

    if (!query_device_name(h, device))
        return 0;

    for (; link[0] <= L'Z'; link[0]++) {
        if (QueryDosDeviceW(link, found, ARRAYSIZE(found)) && !_wcsicmp(found, device))
            return link[0];
    }

    return 0;
}

/* ------------------------------------------------------------------------
 * Checks
 * ------------------------------------------------------------------------ */

static void complain(const char* program, const char* what, DWORD err) {
    WCHAR msg[256] = L"";

    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK, NULL, err, 0,
                   msg, ARRAYSIZE(msg), NULL);
    fprintf(stderr, "%s: %s: %ls(error %lu)\n", program, what, msg, err);
}

static void complain_in_use(const char* program) {
    fprintf(stderr,
            "%s: it is in use. Close the programs that have files open on it, and any container on it. If it holds\n"
            "a Linux file system that Windows shows as a drive, delete the partition in Disk Management first and\n"
            "create a new one there, without formatting it.\n", program);
}

static bool same_partition(HANDLE a, HANDLE b) {
    STORAGE_DEVICE_NUMBER x, y;

    return ask_device(a, IOCTL_STORAGE_GET_DEVICE_NUMBER, &x, sizeof(x)) &&
           ask_device(b, IOCTL_STORAGE_GET_DEVICE_NUMBER, &y, sizeof(y)) && x.DeviceType == y.DeviceType &&
           x.DeviceNumber == y.DeviceNumber && x.PartitionNumber == y.PartitionNumber;
}

/* Whether this is the volume that Windows runs or starts from. */
static bool is_needed_by_windows(HANDLE h) {
    WCHAR windows[MAX_PATH], start[MAX_PATH];
    DWORD size = sizeof(start);
    bool needed = false;

    if (GetSystemWindowsDirectoryW(windows, MAX_PATH) && windows[1] == L':') {
        WCHAR path[7] = { L'\\', L'\\', L'.', L'\\', windows[0], L':', 0 };
        HANDLE other = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

        needed = other == INVALID_HANDLE_VALUE || same_partition(h, other);
        if (other != INVALID_HANDLE_VALUE)
            CloseHandle(other);
    }

    if (!needed && !RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", L"SystemPartition", RRF_RT_REG_SZ, NULL, start, &size)) {
        HANDLE other = open_nt_path(start, L"", 0, 0);

        if (other != INVALID_HANDLE_VALUE) {
            needed = same_partition(h, other);
            CloseHandle(other);
        }
    }

    return needed;
}

/* Returns what the partition is needed for, or NULL. */
static const char* find_purpose(HANDLE h) {
    static const struct { GUID type; const char* purpose; } reserved[] = {
        { { 0xc12a7328, 0xf81f, 0x11d2, { 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b } }, "the EFI system partition" },
        { { 0xe3c9e316, 0x0b5c, 0x4db8, { 0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae } }, "a reserved partition of Windows" },
        { { 0xde94bba4, 0x06d1, 0x4d40, { 0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac } }, "a recovery partition of Windows" },
        { { 0x5808c8aa, 0x7e8f, 0x42e0, { 0x85, 0xd2, 0xe1, 0xe9, 0x04, 0x34, 0xcf, 0xb3 } }, "part of a dynamic disk" },
        { { 0xaf9b60a0, 0x1431, 0x4f62, { 0xbc, 0x68, 0x33, 0x11, 0x71, 0x4a, 0x69, 0xad } }, "part of a dynamic disk" },
        { { 0xe75caf8f, 0xf680, 0x4cee, { 0xaf, 0xa3, 0xb0, 0x01, 0xe5, 0x6e, 0xfc, 0x2d } }, "part of a storage pool" },
    };
    PARTITION_INFORMATION_EX info;

    if (!ask_device(h, IOCTL_DISK_GET_PARTITION_INFO_EX, &info, sizeof(info)))
        return NULL; /* a volume that isn't a partition, such as an open container */

    if (info.PartitionStyle == PARTITION_STYLE_GPT) {
        for (size_t i = 0; i < ARRAYSIZE(reserved); i++) {
            if (!memcmp(&info.Gpt.PartitionType, &reserved[i].type, sizeof(GUID)))
                return reserved[i].purpose;
        }
    } else if (info.PartitionStyle == PARTITION_STYLE_MBR && info.PartitionNumber > 0) {
        switch (info.Mbr.PartitionType) {
            case 0x05:
            case 0x0F:
                return "an extended partition, which contains others";
            case 0x27:
                return "a recovery partition of Windows";
            case 0x42:
                return "part of a dynamic disk";
            case 0xEE:
            case 0xEF:
                return "needed for starting the computer";
        }
    }

    return NULL;
}

/* For a whole disk: whether it has partitions. */
static bool has_partitions(HANDLE h) {
    static union {
        DRIVE_LAYOUT_INFORMATION_EX layout;
        uint8_t bytes[64 * 1024];
    } buf;
    STORAGE_DEVICE_NUMBER number;

    if (!ask_device(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, &number, sizeof(number)) || number.DeviceType != FILE_DEVICE_DISK ||
        number.PartitionNumber != 0)
        return false;

    if (!ask_device(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &buf, sizeof(buf)))
        return GetLastError() == ERROR_INSUFFICIENT_BUFFER;

    if (buf.layout.PartitionStyle == PARTITION_STYLE_GPT)
        return buf.layout.PartitionCount > 0;

    for (DWORD i = 0; buf.layout.PartitionStyle == PARTITION_STYLE_MBR && i < buf.layout.PartitionCount; i++) {
        if (buf.layout.PartitionEntry[i].Mbr.PartitionType != PARTITION_ENTRY_UNUSED)
            return true;
    }

    return false;
}

/* Whether a volume has data in this part of a disk. */
static bool volume_overlaps(HANDLE volume, DWORD disk, uint64_t start, uint64_t length) {
    static union {
        VOLUME_DISK_EXTENTS extents;
        uint8_t bytes[16 * 1024];
    } buf;

    if (!ask_device(volume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &buf, sizeof(buf)))
        return false;

    for (DWORD i = 0; i < buf.extents.NumberOfDiskExtents; i++) {
        const DISK_EXTENT* e = &buf.extents.Extents[i];
        const uint64_t at = (uint64_t)e->StartingOffset.QuadPart;

        if (e->DiskNumber == disk && at < start + length && start < at + (uint64_t)e->ExtentLength.QuadPart)
            return true;
    }

    return false;
}

/* Some drivers have volumes of their own on top of the partitions or disks. They don't always keep
 * others from opening these, so locking wouldn't notice. Returns whether there is such a volume on
 * top of the target, or the target itself is one. Those whose names start with own_volumes are fine,
 * as we know that their driver lets go of them when they're locked. */
static bool has_volume_on_top(const target* t, const WCHAR* own_volumes) {
    STORAGE_DEVICE_NUMBER number;
    PARTITION_INFORMATION_EX info;
    WCHAR own[MAX_PATH + 1], other[MAX_PATH + 1], path[MAX_PATH];
    uint64_t start = 0;
    bool found = false;
    HANDLE h, search;

    if (!query_device_name(t->h, own))
        own[0] = 0;
    else if (own_volumes && !_wcsnicmp(own, own_volumes, wcslen(own_volumes)))
        return false;

    if (!ask_device(t->h, IOCTL_STORAGE_GET_DEVICE_NUMBER, &number, sizeof(number)) || number.DeviceType != FILE_DEVICE_DISK) {
        /* This isn't a partition or a disk. Open containers don't tell where they are. */
        VOLUME_DISK_EXTENTS extents;

        return ask_device(t->h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &extents, sizeof(extents)) ||
               GetLastError() == ERROR_MORE_DATA;
    }

    /* the volume could have passed on the question to the partition, whose name is another one */
    _snwprintf(path, ARRAYSIZE(path), L"\\Device\\Harddisk%lu\\Partition%lu", number.DeviceNumber, number.PartitionNumber);
    h = open_nt_path(path, L"", 0, 0);
    if (h != INVALID_HANDLE_VALUE) {
        found = own[0] && query_device_name(h, other) && _wcsicmp(own, other) != 0;
        CloseHandle(h);
    }

    if (number.PartitionNumber != 0 && ask_device(t->h, IOCTL_DISK_GET_PARTITION_INFO_EX, &info, sizeof(info)))
        start = (uint64_t)info.StartingOffset.QuadPart;

    search = found ? INVALID_HANDLE_VALUE : FindFirstVolumeW(path, ARRAYSIZE(path));
    if (search == INVALID_HANDLE_VALUE)
        return found;

    do {
        const size_t len = wcslen(path);

        if (len > 0 && path[len - 1] == L'\\')
            path[len - 1] = 0; /* or else this would open its root directory */

        h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE)
            continue;

        found = query_device_name(h, other) && _wcsicmp(own, other) != 0 &&
                (same_partition(t->h, h) || volume_overlaps(h, number.DeviceNumber, start, t->size));
        CloseHandle(h);
    } while (!found && FindNextVolumeW(search, path, ARRAYSIZE(path)));

    FindVolumeClose(search);

    return found;
}

static bool read_start(target* t, DWORD size) {
    OVERLAPPED ov = { 0 };
    DWORD got;

    return ReadFile(t->h, t->buffer, size, &got, &ov) && got == size;
}

/* Finds out what's on the device now. */
static void describe_contents(target* t) {
    const DWORD size = t->size < PROBE_SIZE ? (DWORD)t->size : PROBE_SIZE;
    WCHAR label[MAX_PATH + 1], fs[MAX_PATH + 1], root[MAX_PATH + 32];
    char label8[128] = "", fs8[24] = "";

    _snwprintf(root, ARRAYSIZE(root), L"\\\\?\\GLOBALROOT%ls\\", t->nt_path);
    root[ARRAYSIZE(root) - 1] = 0;

    if (GetVolumeInformationW(root, label, ARRAYSIZE(label), NULL, NULL, NULL, fs, ARRAYSIZE(fs))) {
        /* a carriage return in the label could hide what comes before it */
        for (WCHAR* c = label; *c; c++) {
            if (iswcntrl(*c))
                *c = L'?';
        }
        /* these leave out what's too long */
        WideCharToMultiByte(CP_UTF8, 0, label, -1, label8, sizeof(label8), NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, fs, -1, fs8, sizeof(fs8), NULL, NULL);
        label8[sizeof(label8) - 1] = fs8[sizeof(fs8) - 1] = 0;
        snprintf(t->contents, sizeof(t->contents), label8[0] ? "the %s volume \"%s\"" : "%s", fs8, label8);
    } else if (!read_start(t, size))
        strcpy(t->contents, "something that can't be read");
    else if (!memcmp(t->buffer, "LUKS\xba\xbe", 6))
        strcpy(t->contents, "a LUKS container");
    else if (t->buffer[0] || memcmp(t->buffer, t->buffer + 1, size - 1))
        strcpy(t->contents, "data that Windows doesn't recognize");
    else
        strcpy(t->contents, "only zeros at its start, so it's probably empty");
}

static bool get_dimensions(target* t) {
    GET_LENGTH_INFORMATION length;
    DISK_GEOMETRY geometry;
    STORAGE_PROPERTY_QUERY query = { .PropertyId = StorageAccessAlignmentProperty, .QueryType = PropertyStandardQuery };
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment = { 0 };
    DWORD ret;

    if (!ask_device(t->h, IOCTL_DISK_GET_LENGTH_INFO, &length, sizeof(length)) ||
        !ask_device(t->h, IOCTL_DISK_GET_DRIVE_GEOMETRY, &geometry, sizeof(geometry)))
        return false;

    t->size = (uint64_t)length.Length.QuadPart;
    t->sector = t->physical_sector = geometry.BytesPerSector;

    if (DeviceIoControl(t->h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &alignment, sizeof(alignment), &ret, NULL) &&
        ret >= sizeof(alignment) && alignment.BytesPerPhysicalSector > t->sector)
        t->physical_sector = alignment.BytesPerPhysicalSector;

    return true;
}

static bool check_target(target* t, const char* program) {
    const char* purpose;

    if (!get_dimensions(t)) {
        complain(program, "can't find out its size", GetLastError());
        return false;
    }

    if (t->sector == 0 || 4096 % t->sector) {
        fprintf(stderr, "%s: sectors of %lu bytes aren't supported\n", program, t->sector);
        return false;
    }

    if (!DeviceIoControl(t->h, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, &(DWORD){ 0 }, NULL) &&
        GetLastError() == ERROR_WRITE_PROTECT) {
        fprintf(stderr, "%s: it is read-only\n", program);
        return false;
    }

    if (is_needed_by_windows(t->h)) {
        fprintf(stderr, "%s: Windows needs this volume\n", program);
        return false;
    }

    purpose = find_purpose(t->h);
    if (purpose) {
        fprintf(stderr, "%s: this is %s\n", program, purpose);
        return false;
    }

    if (has_partitions(t->h)) {
        fprintf(stderr, "%s: this disk has partitions: choose one of them, or delete them first\n", program);
        return false;
    }

    if (has_volume_on_top(t, t->own_volumes)) {
        complain_in_use(program);
        return false;
    }

    return true;
}

bool target_open(target* t, const char* program, const WCHAR* nt_path, const WCHAR* own_volumes) {
    memset(t, 0, sizeof(*t));
    wcsncpy(t->nt_path, nt_path, MAX_PATH - 1);
    t->own_volumes = own_volumes;

    t->h = open_nt_path(nt_path, L"", GENERIC_READ | GENERIC_WRITE, FILE_FLAG_NO_BUFFERING);
    if (t->h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();

        t->h = NULL;
        if (err == ERROR_SHARING_VIOLATION)
            complain_in_use(program);
        else if (err == ERROR_ACCESS_DENIED)
            fprintf(stderr, "%s: it can't be opened: run this as administrator, and close whatever uses it\n", program);
        else
            complain(program, "it can't be opened", err);
        return false;
    }

    t->buffer = VirtualAlloc(NULL, WRITE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!t->buffer) {
        complain(program, "out of memory", GetLastError());
        target_close(t);
        return false;
    }

    if (!check_target(t, program)) {
        target_close(t);
        return false;
    }

    describe_contents(t);
    t->letter = find_letter(t->h);

    return true;
}

bool target_confirm(const target* t, const char* program, const WCHAR* name) {
    WCHAR answer[16] = L"";
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode, got = 0;
    const double gib = (double)t->size / (1 << 30);

    if (!GetConsoleMode(in, &mode)) {
        fprintf(stderr, "%s: there's nobody to ask: use --yes to overwrite %ls without asking\n", program, name);
        return false;
    }

    printf("%ls", name);
    if (t->letter && (name[1] != L':' || towupper(name[0]) != t->letter))
        printf(" (%lc:)", t->letter);
    printf(gib < 1 ? ", %.1f MiB, holds %s.\n" : ", %.1f GiB, holds %s.\n", gib < 1 ? gib * 1024 : gib, t->contents);
    printf("EVERYTHING ON IT WILL BE LOST. Type yes in uppercase to go on: ");
    fflush(stdout);

    if (!ReadConsoleW(in, answer, ARRAYSIZE(answer) - 1, &got, NULL))
        got = 0;

    if (got < 3 || wcsncmp(answer, L"YES", 3) || (answer[3] && answer[3] != L'\r' && answer[3] != L'\n')) {
        printf("Nothing was changed.\n");
        return false;
    }

    return true;
}

/* ------------------------------------------------------------------------
 * Locking and writing
 * ------------------------------------------------------------------------ */

bool target_lock(target* t, const char* program) {
    const DWORD deadline = GetTickCount() + 5000;
    const uint64_t size = t->size;
    DWORD ret;

    /* virus scanners and Explorer often have something open for a moment */
    while (!DeviceIoControl(t->h, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &ret, NULL)) {
        if ((int32_t)(GetTickCount() - deadline) >= 0) {
            if (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_BUSY)
                complain_in_use(program);
            else
                complain(program, "it can't be locked", GetLastError());
            return false;
        }
        Sleep(250);
    }

    t->locked = true;

    /* NTFS' volumes end before the partition does. Not every file system knows this. */
    DeviceIoControl(t->h, FSCTL_ALLOW_EXTENDED_DASD_IO, NULL, 0, NULL, 0, &ret, NULL);

    /* somebody could have partitioned the disk since target_open, for instance */
    if (!check_target(t, program))
        return false;

    if (t->size != size) {
        fprintf(stderr, "%s: its size has just changed\n", program);
        return false;
    }

    return true;
}

void target_discard(target* t) {
    struct {
        DEVICE_MANAGE_DATA_SET_ATTRIBUTES attributes;
        DEVICE_DATA_SET_RANGE range;
    } in = { 0 };
    DWORD ret;

    in.attributes.Size = sizeof(in.attributes);
    in.attributes.Action = DeviceDsmAction_Trim;
    in.attributes.DataSetRangesOffset = offsetof(typeof(in), range);
    in.attributes.DataSetRangesLength = sizeof(in.range);
    in.range.LengthInBytes = t->size - t->size % 4096;

    DeviceIoControl(t->h, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, &in, sizeof(in), NULL, 0, &ret, NULL);
}

int target_write(void* ctx, uint64_t offset, const void* data, size_t len) {
    target* t = ctx;

    while (len > 0) {
        const DWORD n = len < WRITE_SIZE ? (DWORD)len : WRITE_SIZE;
        OVERLAPPED ov = { .Offset = (DWORD)offset, .OffsetHigh = (DWORD)(offset >> 32) };
        DWORD done;

        memcpy(t->buffer, data, n);
        if (!WriteFile(t->h, t->buffer, n, &done, &ov) || done != n)
            return -1;

        data = (const uint8_t*)data + n;
        offset += n;
        len -= n;
    }

    return 0;
}

int target_flush(void* ctx) {
    return FlushFileBuffers(((target*)ctx)->h) ? 0 : -1;
}

void target_close(target* t) {
    DWORD ret;

    if (t->buffer) {
        SecureZeroMemory(t->buffer, WRITE_SIZE);
        VirtualFree(t->buffer, 0, MEM_RELEASE);
        t->buffer = NULL;
    }

    if (!t->h)
        return;

    if (t->locked) {
        /* the next one to open it gets what's on it now */
        DeviceIoControl(t->h, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &ret, NULL);
        DeviceIoControl(t->h, IOCTL_DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, &ret, NULL);
        DeviceIoControl(t->h, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &ret, NULL);
        t->locked = false;
    }

    CloseHandle(t->h);
    t->h = NULL;
}
