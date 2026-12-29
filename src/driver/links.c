/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Finding the names of files, for listing all of them (FileHardLinkInformation) and for files
 * opened by ID. ext4 doesn't store with a file which directories it's in. So we remember those
 * while the file is in use, and search the others if necessary. */

#include "winext4.h"
#include "ondisk.h"

/* How long to spend searching for a file's path. Filter drivers ask for the path of every file
 * that gets opened. */
#define PATIENCE_MS 2000
#define PATH_BYTES 0xFFF0

/* FILE_LINKS_INFORMATION and FILE_LINK_ENTRY_INFORMATION, see [MS-FSCC] 2.4.23. */
typedef struct {
    ULONG BytesNeeded;
    ULONG EntriesReturned;
} links_header;

typedef struct {
    ULONG NextEntryOffset;
    LONGLONG ParentFileId;
    ULONG FileNameLength;       /* in characters */
    WCHAR FileName[1];
} link_entry;

#define ENTRY_BYTES 24              /* minimum size of an entry */

typedef struct {
    e4_vcb* vcb;
    PIRP Irp;
    ULONGLONG deadline;         /* 0 if there isn't one */
    /* for finding a single name */
    uint32_t dir;
    unsigned len;
    char name[256];
    /* for listing all names */
    e4_fcb* file;
    uint8_t* out;
    ULONG room, end, last, count;
    ULONG needed;
    WCHAR wide[256];
} name_search;

/* Records a directory containing the file, most recent first. These are only hints, so races
 * don't matter. */
void e4_note_directory(e4_fcb* file, uint32_t dir) {
    uint32_t moved = dir;

    if (!dir || file->is_dir)
        return;
    for (ULONG i = 0; i < ARRAYSIZE(file->seen_in); i++) {
        uint32_t next = file->seen_in[i];

        file->seen_in[i] = moved;
        if (next == dir)
            return;
        moved = next;
    }
}

static bool is_cancelled(void* ctx) {
    name_search* s = ctx;

    return s->Irp->Cancel || (s->vcb->flags & VCB_DISMOUNTED) ||
           (s->Irp->Tail.Overlay.Thread && PsIsThreadTerminating(s->Irp->Tail.Overlay.Thread)) ||
           (s->deadline && KeQueryInterruptTime() > s->deadline);
}

static int take_first(void* ctx, uint32_t dir, const char* name, unsigned len) {
    name_search* s = ctx;

    s->dir = dir;
    s->len = min(len, (unsigned)sizeof(s->name));
    RtlCopyMemory(s->name, name, s->len);
    return 1;
}

/* Puts "\name" in front of the path, which is at the end of its buffer. */
static bool prepend(name_search* s, WCHAR* path, USHORT* start) {
    int n = e4_name_to_utf16(s->name, s->len, (uint16_t*)s->wide, ARRAYSIZE(s->wide));

    if (n <= 0 || *start < n + 1)
        return false;
    *start -= (USHORT)(n + 1);
    path[*start] = L'\\';
    RtlCopyMemory(path + *start + 1, s->wide, n * sizeof(WCHAR));
    return true;
}

/* Builds the path of a file from the name that we've found. We hold ns, so it can't be renamed
 * at the same time. Returns STATUS_RETRY if the name no longer exists. */
static NTSTATUS build_path(name_search* s, const e4_fcb* file, WCHAR* path, USHORT* start) {
    struct e4_name_search up = { .found = take_first, .ctx = s };
    struct e4_inode* dir;
    uint32_t ino;
    int err = e4_iget(s->vcb->fs, s->dir, &dir);

    if (err)
        return err == E4_ERR_NOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_RETRY;
    e4_ilock_shared(dir);
    err = e4_lookup(dir, s->name, s->len, &ino, NULL);
    e4_iunlock(dir);
    if (err || ino != file->ino) {
        e4_iput(dir);
        return err && err != E4_ERR_NOENT ? e4_status(err) : STATUS_RETRY;
    }
    for (;;) {
        if (!prepend(s, path, start)) {
            e4_iput(dir);
            return STATUS_NAME_TOO_LONG;
        }
        if (s->dir == E4_ROOT_INO)
            break;
        err = e4_find_names(dir, NULL, 0, &up);
        e4_iput(dir);
        if (!err)
            err = e4_iget(s->vcb->fs, s->dir, &dir);
        if (err)
            return e4_status(err);
    }
    e4_iput(dir);
    return STATUS_SUCCESS;
}

/* For files opened by ID, we only look for a name when somebody needs one. We then use the first
 * one that we find, and the handle keeps it. If patient is set, this searches the whole volume
 * however long that takes. Called without any locks. */
void e4_find_own_name(e4_fcb* file, e4_ccb* ccb, PIRP Irp, bool patient) {
    e4_vcb* vcb = file->vcb;
    struct e4_name_search how = { .found = take_first, .cancelled = is_cancelled };
    name_search* s;
    WCHAR* path;

    if (!ccb || ccb->parent || !file->inode || file->ino == E4_ROOT_INO || file->deleted ||
        (ccb->looked_for_name && !patient))
        return;
    s = e4_alloc(PagedPool, sizeof(*s));
    path = e4_alloc(PagedPool, PATH_BYTES);
    if (!s || !path)
        goto out;
    RtlZeroMemory(s, sizeof(*s));
    s->vcb = vcb;
    s->Irp = Irp;
    how.ctx = s;
    for (int tries = 0; tries < 3; tries++) {
        USHORT start = PATH_BYTES / sizeof(WCHAR);
        uint32_t dir;
        unsigned len;
        char* name;
        NTSTATUS Status;

        s->deadline = patient ? 0 : KeQueryInterruptTime() + PATIENCE_MS * 10000ull;
        if (e4_find_names(file->inode, file->seen_in, ARRAYSIZE(file->seen_in), &how) || !s->len)
            break;
        dir = s->dir;
        len = s->len;
        name = e4_alloc(PagedPool, len);
        if (!name)
            break;
        RtlCopyMemory(name, s->name, len);
        ExAcquireResourceSharedLite(&vcb->ns, TRUE);
        Status = build_path(s, file, path, &start);
        if (NT_SUCCESS(Status)) {
            UNICODE_STRING tail;
            USHORT bytes = (USHORT)(PATH_BYTES - start * sizeof(WCHAR)), file_len, max;
            WCHAR* buf;

            ExAcquireResourceExclusiveLite(&vcb->name_lock, TRUE);
            /* for a handle to a stream, keep the stream's name */
            e4_cut_stream(&ccb->name, &file_len, &tail);
            max = tail.Length ? tail.Length + sizeof(WCHAR) : 0;
            buf = ccb->parent || (ULONG)bytes + max > PATH_BYTES ? NULL : e4_alloc(PagedPool, bytes + max);
            if (buf) {
                WCHAR* old = ccb->name.Buffer;

                RtlCopyMemory(buf, path + start, bytes);
                if (max) {
                    buf[bytes / sizeof(WCHAR)] = L':';
                    RtlCopyMemory(buf + bytes / sizeof(WCHAR) + 1, tail.Buffer, tail.Length);
                }
                RtlCopyMemory(ccb->name8, name, len);
                ccb->name8_len = (UCHAR)len;
                e4_ccb_set_name(ccb, buf, bytes + max, bytes + max);
                ccb->parent = dir;
                e4_free(old);
                e4_note_directory(file, dir);
            }
            ExReleaseResourceLite(&vcb->name_lock);
        }
        ExReleaseResourceLite(&vcb->ns);
        e4_free(name);
        if (Status != STATUS_RETRY)
            break;
        s->len = 0;
    }
out:
    ccb->looked_for_name = true;
    e4_free(s);
    e4_free(path);
}

static int list_name(void* ctx, uint32_t dir, const char* name, unsigned len) {
    name_search* s = ctx;
    int n = e4_name_to_utf16(name, len, (uint16_t*)s->wide, ARRAYSIZE(s->wide));
    ULONG at = s->needed;

    if (n <= 0)
        return 0;
    s->needed += (FIELD_OFFSET(link_entry, FileName) + n * sizeof(WCHAR) + 7) & ~7UL;
    e4_note_directory(s->file, dir);
    /* Once an entry doesn't fit, don't add any others, so that we return the beginning of the
     * list. */
    if (s->needed <= s->room && s->end == s->count) {
        link_entry* e = (link_entry*)(s->out + at);

        RtlZeroMemory(e, FIELD_OFFSET(link_entry, FileName));
        e->ParentFileId = dir;
        e->FileNameLength = n;
        RtlCopyMemory(e->FileName, s->wide, n * sizeof(WCHAR));
        if (s->last)
            ((link_entry*)(s->out + s->last))->NextEntryOffset = at - s->last;
        s->last = at;
        s->end++;
    }
    s->count++;
    return 0;
}

/* FileHardLinkInformation. This can take a long time on a large volume, so it can be cancelled.
 * Called without any locks. */
NTSTATUS e4_list_links(e4_fcb* file, PIRP Irp, void* out, ULONG room, ULONG* used) {
    struct e4_name_search how = { .found = list_name, .cancelled = is_cancelled };
    links_header* header = out;
    uint32_t hints[ARRAYSIZE(file->seen_in)];
    name_search* s;
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    if (room < sizeof(links_header) + ENTRY_BYTES)
        return STATUS_INFO_LENGTH_MISMATCH;
    if (!file->inode)
        return STATUS_INVALID_PARAMETER;
    s = e4_alloc(PagedPool, sizeof(*s));
    if (!s)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(s, sizeof(*s));
    RtlZeroMemory(out, room);
    s->vcb = file->vcb;
    s->Irp = Irp;
    s->file = file;
    s->out = out;
    s->room = room;
    s->needed = sizeof(links_header);
    how.ctx = s;
    /* make a copy, as list_name changes the original */
    RtlCopyMemory(hints, file->seen_in, sizeof(hints));
    err = e4_find_names(file->inode, hints, ARRAYSIZE(hints), &how);
    if (err == E4_ERR_BUSY)
        Status = STATUS_CANCELLED;
    else if (err && err != E4_ERR_NOENT)
        Status = e4_status(err);
    else {
        header->BytesNeeded = s->needed;
        header->EntriesReturned = s->end;
        *used = s->end == s->count ? s->needed : sizeof(links_header);
        Status = s->end == s->count ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
        if (s->end != s->count && s->last)
            *used = s->last + FIELD_OFFSET(link_entry, FileName) +
                    ((link_entry*)(s->out + s->last))->FileNameLength * sizeof(WCHAR);
    }
    e4_free(s);
    return Status;
}
