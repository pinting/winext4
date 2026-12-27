/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Named streams ("file:stream"). ext4 has none: a stream is an extended attribute of its file, by the name and in the
 * form that Samba's streams_xattr module gives it: "user.DosStream.<name>:$DATA", its data and one byte more, a zero.
 * So it's as large as an attribute can be: 64 KiB with ext4's feature ea_inode, else what is left of one block for all
 * the file's attributes.
 *
 * Every change of a stream goes into its attribute at once, with the journal. There's no data that waits in the cache
 * and turns out to be too much later, when nobody is left to be told. The cache is only there for a stream that is
 * mapped into memory.
 *
 * An open stream has an FCB of its own, which holds its file's (base): locks, oplocks, sharing and the size are the
 * stream's, all the rest is asked of the file. It has no inode, so that nothing takes it for the file itself.
 * Locks: a file's main comes before its streams'. */

#include "winext4.h"
#include "ondisk.h"

#define PREFIX "DosStream."
#define PREFIX_LEN (sizeof(PREFIX) - 1)
#define SUFFIX ":$DATA"
#define SUFFIX_LEN (sizeof(SUFFIX) - 1)
#define MAX_XATTR_NAME (255 - 5)    /* Linux counts "user." as well */
#define MAX_SIZE 65535u             /* and takes no value above 64 KiB */
#define MAX_CHARS 255

/* what an error of writing the file's extended attributes is for Windows */
NTSTATUS e4_xattr_status(const e4_fcb* file, int err) {
    struct e4_statfs st;

    switch (err) {
    case E4_ERR_NOSPC:
        /* it's the file's attributes that are full, more often than the disk */
        e4_statfs(file->vcb->fs, &st);
        return st.avail_blocks ? STATUS_FILE_TOO_LARGE : STATUS_DISK_FULL;
    case E4_ERR_RANGE: return STATUS_FILE_TOO_LARGE;
    case E4_ERR_NODATA: return STATUS_FILE_DELETED;
    }
    return e4_status(err);
}

/* ------------------------------------------------------------------------
 * Names
 * ------------------------------------------------------------------------ */

static bool same_text(const WCHAR* a, ULONG chars, PCWSTR b) {
    UNICODE_STRING x, y;

    x.Buffer = (WCHAR*)a;
    x.Length = x.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
    RtlInitUnicodeString(&y, b);
    return RtlEqualUnicodeString(&x, &y, TRUE);
}

/* Takes the stream off a path: "file:stream", "file:stream:$DATA", "file::$DATA" (the file's data), or
 * "folder::$INDEX_ALLOCATION" and "folder:$I30:$INDEX_ALLOCATION" (the folder itself). STATUS_OBJECT_TYPE_MISMATCH: it's
 * something else than data. */
NTSTATUS e4_stream_split(UNICODE_STRING* path, UNICODE_STRING* stream, enum e4_stream_kind* kind) {
    USHORT n = path->Length / sizeof(WCHAR), colon = 0, second, i;
    const WCHAR* p = path->Buffer;

    RtlZeroMemory(stream, sizeof(*stream));
    *kind = E4_NO_STREAM;
    while (colon < n && p[colon] != L':')
        colon++;
    if (colon == n)
        return STATUS_SUCCESS;
    for (i = colon, second = n; i < n; i++) {
        if (p[i] == L'\\' || p[i] == L'/')
            return STATUS_OBJECT_NAME_INVALID;
        if (p[i] == L':' && i > colon) {
            if (second < n)
                return STATUS_OBJECT_NAME_INVALID;
            second = i;
        }
    }
    if (p[n - 1] == L':' || second - colon - 1 > MAX_CHARS)
        return STATUS_OBJECT_NAME_INVALID;
    stream->Buffer = path->Buffer + colon + 1;
    stream->Length = stream->MaximumLength = (USHORT)((second - colon - 1) * sizeof(WCHAR));
    path->Length = (USHORT)(colon * sizeof(WCHAR));
    if (second < n && same_text(p + second + 1, n - second - 1, L"$INDEX_ALLOCATION")) {
        if (stream->Length && !same_text(stream->Buffer, stream->Length / sizeof(WCHAR), L"$I30"))
            return STATUS_INVALID_PARAMETER;
        stream->Length = 0;
        *kind = E4_FOLDER_ITSELF;
        return STATUS_SUCCESS;
    }
    if (second < n && !same_text(p + second + 1, n - second - 1, L"$DATA"))
        return STATUS_OBJECT_TYPE_MISMATCH;
    *kind = stream->Length ? E4_NAMED_STREAM : E4_FILE_DATA;
    return STATUS_SUCCESS;
}

/* a stream's name as its attribute's, without "user."; its length, or 0 if it can't be one */
static unsigned attribute_name(const UNICODE_STRING* stream, char out[256]) {
    char name[256];
    int n = e4_name_from_utf16((const uint16_t*)stream->Buffer, stream->Length / sizeof(WCHAR), name, sizeof(name));

    if (n <= 0 || n + PREFIX_LEN + SUFFIX_LEN > MAX_XATTR_NAME)
        return 0;
    RtlCopyMemory(out, PREFIX, PREFIX_LEN);
    RtlCopyMemory(out + PREFIX_LEN, name, n);
    RtlCopyMemory(out + PREFIX_LEN + n, SUFFIX, SUFFIX_LEN);
    return (unsigned)(n + PREFIX_LEN + SUFFIX_LEN);
}

/* whether a "user." attribute is a stream, or belongs to one: such aren't extended attributes to Windows */
bool e4_is_stream_attribute(const char* name, unsigned len) {
    return len >= PREFIX_LEN - 1 && RtlEqualMemory(name, PREFIX, PREFIX_LEN - 1);
}

/* the stream's name (MAX_CHARS at most) of an attribute; its length in characters, or 0 if it's none */
static ULONG stream_name(const char* name, unsigned len, WCHAR* out) {
    int n;

    if (len <= PREFIX_LEN || !RtlEqualMemory(name, PREFIX, PREFIX_LEN))
        return 0;
    name += PREFIX_LEN;
    len -= PREFIX_LEN;
    if (len > SUFFIX_LEN && RtlEqualMemory(name + len - SUFFIX_LEN, SUFFIX, SUFFIX_LEN))
        len -= SUFFIX_LEN;
    n = e4_name_to_utf16(name, len, (uint16_t*)out, MAX_CHARS);
    /* (a stream may have characters in its name that a file can't, but not these) */
    for (int i = 0; i < n; i++)
        if (out[i] > 0xF000 && out[i] < 0xF080 && out[i] != 0xF000 + L':' && out[i] != 0xF000 + L'\\')
            out[i] -= 0xF000;
    return n > 0 ? (ULONG)n : 0;
}

/* Links and devices can't have attributes of the user for Linux, only those of the system */
static int index_of(const e4_fcb* file) {
    uint16_t type = file->attr.mode & E4_S_IFMT;

    return type == E4_S_IFREG || type == E4_S_IFDIR ? E4_XATTR_INDEX_USER : E4_XATTR_INDEX_TRUSTED;
}

/* (an attribute that would be a stream's, but in the namespace that is for the other files, isn't one: a damaged volume
 * can have those, and they could be found, but not opened or removed) */
struct search {
    int index;
    const UNICODE_STRING* want;
    e4_stream_name* found;
    WCHAR name[MAX_CHARS];
};

static int search_one(void* ctx, int index, const char* name, unsigned len, uint32_t value_size) {
    struct search* s = ctx;
    UNICODE_STRING have;

    if (index != s->index)
        return 0;
    have.Buffer = s->name;
    have.Length = have.MaximumLength = (USHORT)(stream_name(name, len, s->name) * sizeof(WCHAR));
    if (!have.Length || !RtlEqualUnicodeString(&have, s->want, TRUE))
        return 0;
    RtlCopyMemory(s->found->name, name, len);
    s->found->len = (UCHAR)len;
    s->found->size = value_size ? value_size - 1 : 0;
    return 1;
}

/* the attribute of a file's stream; STATUS_OBJECT_NAME_NOT_FOUND if there's no such stream */
NTSTATUS e4_stream_find(e4_fcb* file, const UNICODE_STRING* stream, e4_stream_name* found) {
    struct search* s = e4_alloc(PagedPool, sizeof(*s));
    int err;

    if (!s)
        return STATUS_INSUFFICIENT_RESOURCES;
    s->index = index_of(file);
    s->want = stream;
    s->found = found;
    found->len = 0;
    e4_ilock_shared(file->inode);
    err = e4_xattr_list(file->inode, search_one, s);
    e4_iunlock(file->inode);
    e4_free(s);
    if (found->len)
        return STATUS_SUCCESS;
    return err < 0 ? e4_status(err) : STATUS_OBJECT_NAME_NOT_FOUND;
}

/* an empty stream; the file's main held exclusively */
NTSTATUS e4_stream_make(e4_fcb* file, const UNICODE_STRING* stream, e4_stream_name* made) {
    unsigned len = attribute_name(stream, made->name);
    int err;

    if (!len)
        return STATUS_OBJECT_NAME_INVALID;
    made->len = (UCHAR)len;
    made->size = 0;
    e4_ilock_excl(file->inode);
    err = e4_xattr_set(file->inode, index_of(file), made->name, len, "", 1, E4_XATTR_CREATE);
    e4_iunlock(file->inode);
    e4_fcb_refresh(file);
    return err ? e4_xattr_status(file, err) : STATUS_SUCCESS;
}

NTSTATUS e4_stream_remove(e4_fcb* file, const e4_stream_name* stream) {
    int err;

    e4_ilock_excl(file->inode);
    err = e4_xattr_set(file->inode, index_of(file), stream->name, stream->len, NULL, 0, 0);
    e4_iunlock(file->inode);
    e4_fcb_refresh(file);
    return err && err != E4_ERR_NODATA ? e4_xattr_status(file, err) : STATUS_SUCCESS;
}

struct first {
    int index;
    e4_stream_name* found;
};

static int take_first(void* ctx, int index, const char* name, unsigned len, uint32_t value_size) {
    const struct first* f = ctx;

    UNREFERENCED_PARAMETER(value_size);
    if (index != f->index || len <= PREFIX_LEN || !RtlEqualMemory(name, PREFIX, PREFIX_LEN))
        return 0;
    RtlCopyMemory(f->found->name, name, len);
    f->found->len = (UCHAR)len;
    return 1;
}

/* the first of the file's streams; its length is 0 if there's none */
static NTSTATUS first_stream(e4_fcb* file, e4_stream_name* found) {
    struct first f = { index_of(file), found };
    int err;

    found->len = 0;
    e4_ilock_shared(file->inode);
    err = e4_xattr_list(file->inode, take_first, &f);
    e4_iunlock(file->inode);
    return found->len || err >= 0 ? STATUS_SUCCESS : e4_status(err);
}

/* whether the file has named streams; without memory to look: yes */
bool e4_stream_any(e4_fcb* file) {
    e4_stream_name* stream;
    bool any = true;

    if (e4_xattr_none(file->inode))
        return false;
    stream = e4_alloc(PagedPool, sizeof(*stream));
    if (stream) {
        any = !NT_SUCCESS(first_stream(file, stream)) || stream->len;
        e4_free(stream);
    }
    return any;
}

/* "path:stream", to be freed with e4_free */
static NTSTATUS make_path(const UNICODE_STRING* path, const e4_stream_name* stream, UNICODE_STRING* name) {
    WCHAR* buf = e4_alloc(PagedPool, path->Length + (MAX_CHARS + 1) * sizeof(WCHAR));
    ULONG chars, len;

    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(buf, path->Buffer, path->Length);
    buf[path->Length / sizeof(WCHAR)] = L':';
    chars = stream_name(stream->name, stream->len, buf + path->Length / sizeof(WCHAR) + 1);
    len = path->Length + (chars + 1) * sizeof(WCHAR);
    if (len > 0xFFF0) {
        e4_free(buf);
        return STATUS_OBJECT_NAME_INVALID;
    }
    name->Buffer = buf;
    name->Length = name->MaximumLength = (USHORT)len;
    return STATUS_SUCCESS;
}

/* who watches the folder is told; without memory for the name, nobody is */
static void notify_removal(e4_vcb* vcb, const UNICODE_STRING* path, const e4_stream_name* stream) {
    UNICODE_STRING name;

    if (!NT_SUCCESS(make_path(path, stream, &name)))
        return;
    e4_notify(vcb, &name, FILE_NOTIFY_CHANGE_STREAM_NAME, FILE_ACTION_REMOVED_STREAM);
    e4_free(name.Buffer);
}

/* A file that is emptied loses its streams, whoever has them open: their handles have nothing to read any more. path: the
 * file's; its main held exclusively */
NTSTATUS e4_stream_remove_all(e4_fcb* file, const UNICODE_STRING* path) {
    e4_stream_name* stream;
    NTSTATUS Status = STATUS_SUCCESS;

    if (e4_xattr_none(file->inode))
        return STATUS_SUCCESS;
    stream = e4_alloc(PagedPool, sizeof(*stream));
    if (!stream)
        return STATUS_INSUFFICIENT_RESOURCES;
    for (;;) {
        Status = first_stream(file, stream);
        if (!NT_SUCCESS(Status) || !stream->len)
            break;
        Status = e4_stream_remove(file, stream);
        if (!NT_SUCCESS(Status))
            break;
        e4_fcb_forget_stream(file, stream, true);
        notify_removal(file->vcb, path, stream);
    }
    e4_free(stream);
    return Status;
}

/* ------------------------------------------------------------------------
 * FileStreamInformation
 * ------------------------------------------------------------------------ */

struct listing {
    e4_vcb* vcb;
    int index;
    uint8_t* out;
    ULONG room, used, last;
    NTSTATUS Status;
    WCHAR name[MAX_CHARS + 8];
};

static void list_stream(struct listing* l, ULONG chars, uint64_t size, uint64_t space) {
    ULONG at = l->used ? (l->used + 7) & ~7u : 0, bytes;
    FILE_STREAM_INFORMATION* s = (FILE_STREAM_INFORMATION*)(l->out + at);

    RtlCopyMemory(l->name + 1 + chars, L":$DATA", 6 * sizeof(WCHAR));
    l->name[0] = L':';
    bytes = (chars + 7) * sizeof(WCHAR);
    if (at > l->room || l->room - at < FIELD_OFFSET(FILE_STREAM_INFORMATION, StreamName) + bytes) {
        l->Status = STATUS_BUFFER_OVERFLOW;
        return;
    }
    s->NextEntryOffset = 0;
    s->StreamNameLength = bytes;
    s->StreamSize.QuadPart = (LONGLONG)size;
    s->StreamAllocationSize.QuadPart = (LONGLONG)space;
    RtlCopyMemory(s->StreamName, l->name, bytes);
    if (l->used)
        ((FILE_STREAM_INFORMATION*)(l->out + l->last))->NextEntryOffset = at - l->last;
    l->last = at;
    l->used = at + FIELD_OFFSET(FILE_STREAM_INFORMATION, StreamName) + bytes;
}

static int list_one(void* ctx, int index, const char* name, unsigned len, uint32_t value_size) {
    struct listing* l = ctx;
    ULONG chars = index == l->index ? stream_name(name, len, l->name + 1) : 0;
    uint64_t size = value_size ? value_size - 1 : 0, bs = l->vcb->block_size;

    if (chars && NT_SUCCESS(l->Status))
        list_stream(l, chars, size, (size + bs - 1) & ~(bs - 1));
    return !NT_SUCCESS(l->Status);
}

/* the file's main held */
NTSTATUS e4_stream_list(e4_fcb* file, void* out, ULONG room, ULONG* used) {
    struct listing* l;
    NTSTATUS Status;
    int err = 0;

    *used = 0;
    if (room < sizeof(FILE_STREAM_INFORMATION))
        return STATUS_INFO_LENGTH_MISMATCH;
    l = e4_zalloc(PagedPool, sizeof(*l));
    if (!l)
        return STATUS_INSUFFICIENT_RESOURCES;
    l->vcb = file->vcb;
    l->index = index_of(file);
    l->out = out;
    l->room = room;
    if (!file->is_dir)
        list_stream(l, 0, e4_fcb_shown_size(file), e4_fcb_shown_space(file));
    if (NT_SUCCESS(l->Status) && !e4_xattr_none(file->inode)) {
        e4_ilock_shared(file->inode);
        err = e4_xattr_list(file->inode, list_one, l);
        e4_iunlock(file->inode);
    }
    Status = err < 0 ? e4_status(err) : l->Status;
    *used = l->used;
    e4_free(l);
    return Status;
}

/* ------------------------------------------------------------------------
 * Contents
 * ------------------------------------------------------------------------ */

/* the attribute's value, with room for one of more bytes; the inode locked */
static int load(e4_fcb* fcb, size_t room, uint8_t** value, size_t* size) {
    struct e4_inode* in = fcb->base->inode;
    size_t len = 0;
    int err;

    *value = NULL;
    err = e4_xattr_get(in, index_of(fcb->base), fcb->stream.name, fcb->stream.len, NULL, 0, &len);
    if (err && err != E4_ERR_RANGE)
        return err;
    *value = e4_zalloc(PagedPool, max(len, room) + 1);
    if (!*value)
        return E4_ERR_NOMEM;
    err = e4_xattr_get(in, index_of(fcb->base), fcb->stream.name, fcb->stream.len, *value, len, &len);
    *size = len ? len - 1 : 0;
    if (err) {
        e4_free(*value);
        *value = NULL;
    }
    return err;
}

static int store(e4_fcb* fcb, uint8_t* value, size_t size) {
    value[size] = 0;
    return e4_xattr_set(fcb->base->inode, index_of(fcb->base), fcb->stream.name, fcb->stream.len, value, size + 1,
                        E4_XATTR_REPLACE);
}

/* puts data (NULL: zeros) at off; the stream becomes longer if it has to, unless keep_size */
static NTSTATUS put(e4_fcb* fcb, uint64_t off, const void* data, ULONG len, bool keep_size) {
    struct e4_inode* in = fcb->base->inode;
    uint8_t* value;
    size_t size;
    int err;

    if (off + len > MAX_SIZE)
        return STATUS_FILE_TOO_LARGE;
    e4_ilock_excl(in);
    err = load(fcb, (size_t)(off + len), &value, &size);
    if (!err) {
        if (keep_size)
            len = off < size ? (ULONG)min((uint64_t)len, size - off) : 0;
        if (len) {
            value[size] = 0;    /* (past the end: the value's extra byte, whatever it was) */
            if (data)
                RtlCopyMemory(value + off, data, len);
            else
                RtlZeroMemory(value + off, len);
            err = store(fcb, value, max(size, (size_t)(off + len)));
        }
        e4_free(value);
    }
    e4_iunlock(in);
    return err ? e4_xattr_status(fcb->base, err) : STATUS_SUCCESS;
}

/* what was written through a mapping goes into the attribute; main held */
static NTSTATUS write_mapped(e4_fcb* fcb) {
    IO_STATUS_BLOCK iosb;

    iosb.Status = STATUS_SUCCESS;
    if (fcb->sop.DataSectionObject)
        CcFlushCache(&fcb->sop, NULL, 0, &iosb);
    return iosb.Status;
}

/* what the memory holds is read anew; false if a program has it mapped, so that it stays */
static bool forget_mapped(e4_fcb* fcb) {
    bool gone = true;

    if (fcb->sop.DataSectionObject) {
        ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
        gone = CcPurgeCacheSection(&fcb->sop, NULL, 0, FALSE) != FALSE;
        ExReleaseResourceLite(&fcb->paging);
    }
    return gone;
}

static NTSTATUS set_header_size(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size) {
    NTSTATUS Status;

    ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
    Status = e4_fcb_set_size(fcb, fo, size);
    ExReleaseResourceLite(&fcb->paging);
    return Status;
}

/* the range as it is now, for programs that have the stream mapped */
static NTSTATUS show_mapped(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, const void* data, ULONG len) {
    LARGE_INTEGER from, to;
    NTSTATUS Status = e4_init_cache(fcb, fo);

    if (!NT_SUCCESS(Status))
        return Status;
    from.QuadPart = (LONGLONG)off;
    to.QuadPart = (LONGLONG)(off + len);
    __try {
        if (data)
            CcCopyWrite(fo, &from, len, TRUE, (void*)data);
        else
            CcZeroData(fo, &from, &to, TRUE);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    return NT_SUCCESS(Status) ? write_mapped(fcb) : Status;
}

/* a write or zeros (data NULL); main held exclusively */
static NTSTATUS change(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, const void* data, ULONG len) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart, end = off + len;
    NTSTATUS Status = write_mapped(fcb);

    if (NT_SUCCESS(Status))
        Status = put(fcb, off, data, len, false);
    if (NT_SUCCESS(Status) && end > size) {
        Status = set_header_size(fcb, fo, end);
        fo->Flags |= FO_FILE_SIZE_CHANGED;
    }
    if (NT_SUCCESS(Status) && !forget_mapped(fcb))
        Status = show_mapped(fcb, fo, off, data, len);
    return Status;
}

/* main held exclusively */
NTSTATUS e4_stream_resize(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size) {
    uint64_t old = (uint64_t)fcb->header.FileSize.QuadPart;
    LARGE_INTEGER to;
    NTSTATUS Status;
    uint8_t* value;
    size_t had;
    int err;

    if (size == old)
        return STATUS_SUCCESS;
    if (size > MAX_SIZE)
        return STATUS_FILE_TOO_LARGE;
    to.QuadPart = (LONGLONG)size;
    if (size < old && !MmCanFileBeTruncated(&fcb->sop, &to))
        return STATUS_USER_MAPPED_FILE;
    Status = write_mapped(fcb);
    if (!NT_SUCCESS(Status))
        return Status;
    e4_ilock_excl(fcb->base->inode);
    err = load(fcb, (size_t)size, &value, &had);
    if (!err) {
        value[had] = 0;
        err = store(fcb, value, (size_t)size);
        e4_free(value);
    }
    e4_iunlock(fcb->base->inode);
    if (err)
        return e4_xattr_status(fcb->base, err);
    Status = set_header_size(fcb, fo, size);
    forget_mapped(fcb);
    fo->Flags |= FO_FILE_SIZE_CHANGED;
    return Status;
}

static bool aligned(const e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, ULONG len) {
    return !(fo->Flags & FO_NO_INTERMEDIATE_BUFFERING) || !((off | len) & (fcb->vcb->kdev.sector - 1));
}

/* a read from the attribute; paging: whole pages, zeros past the end */
static NTSTATUS read_attribute(e4_fcb* fcb, uint64_t off, void* buf, ULONG len, bool paging, ULONG* done) {
    uint8_t* value = NULL;
    size_t size = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    e4_ilock_shared(fcb->base->inode);
    err = load(fcb, 0, &value, &size);
    e4_iunlock(fcb->base->inode);
    if (err)
        return e4_xattr_status(fcb->base, err);
    if (off >= size) {
        e4_free(value);
        return STATUS_END_OF_FILE;
    }
    *done = (ULONG)min((uint64_t)len, size - off);
    __try {
        RtlCopyMemory(buf, value + off, *done);
        if (paging) {
            RtlZeroMemory((uint8_t*)buf + *done, len - *done);
            *done = len;
        }
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    e4_free(value);
    return Status;
}

/* a read of a stream that is in memory: what a program has written to its view of it is nowhere else yet */
static NTSTATUS read_mapped(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, void* buf, ULONG len, ULONG* done) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    LARGE_INTEGER from;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status;

    if (off >= size)
        return STATUS_END_OF_FILE;
    Status = e4_init_cache(fcb, fo);
    if (!NT_SUCCESS(Status))
        return Status;
    from.QuadPart = (LONGLONG)off;
    __try {
        CcCopyRead(fo, &from, (ULONG)min((uint64_t)len, size - off), TRUE, buf, &iosb);
        Status = iosb.Status;
        *done = (ULONG)iosb.Information;
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    return Status;
}

NTSTATUS e4_stream_read(e4_fcb* fcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    LARGE_INTEGER off = sl->Parameters.Read.ByteOffset;
    ULONG len = sl->Parameters.Read.Length, done = 0;
    bool paging = (Irp->Flags & IRP_PAGING_IO) != 0;
    void* buf;
    NTSTATUS Status;

    if (sl->MinorFunction & IRP_MN_MDL)     /* (whoever wants the cache's own pages asks for a copy then) */
        return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (!len)
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    if (off.LowPart == FILE_USE_FILE_POINTER_POSITION && off.HighPart == -1)
        off = fo->CurrentByteOffset;
    if (off.QuadPart < 0 || (!paging && !aligned(fcb, fo, (uint64_t)off.QuadPart, len)))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    buf = e4_user_buffer(Irp);
    if (!buf)
        return e4_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    if (paging) {
        Status = read_attribute(fcb, (uint64_t)off.QuadPart, buf, len, true, &done);
        return e4_complete(Irp, Status, NT_SUCCESS(Status) ? done : 0);
    }
    Status = e4_oplock_wait(fcb, Irp);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    if (!FsRtlCheckLockForReadAccess(&fcb->lock, Irp))
        return e4_complete(Irp, STATUS_FILE_LOCK_CONFLICT, 0);
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    Status = fcb->sop.DataSectionObject && !fcb->deleted
                 ? read_mapped(fcb, fo, (uint64_t)off.QuadPart, buf, len, &done)
                 : read_attribute(fcb, (uint64_t)off.QuadPart, buf, len, false, &done);
    ExReleaseResourceLite(&fcb->main);
    if (NT_SUCCESS(Status) && (fo->Flags & FO_SYNCHRONOUS_IO))
        fo->CurrentByteOffset.QuadPart = off.QuadPart + done;
    return e4_complete(Irp, Status, NT_SUCCESS(Status) ? done : 0);
}

/* the caller's data, in memory that can't change or go away */
static NTSTATUS copy_of_data(PIRP Irp, ULONG len, void** copy) {
    void* buf = e4_user_buffer(Irp);
    NTSTATUS Status = STATUS_SUCCESS;

    *copy = e4_alloc(PagedPool, len);
    if (!buf || !*copy)
        Status = STATUS_INSUFFICIENT_RESOURCES;
    else
        __try {
            RtlCopyMemory(*copy, buf, len);
        } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            Status = GetExceptionCode();
        }
    if (!NT_SUCCESS(Status)) {
        e4_free(*copy);
        *copy = NULL;
    }
    return Status;
}

/* the memory manager's pages: they don't make the stream longer */
static NTSTATUS paging_write(e4_fcb* fcb, PIRP Irp, uint64_t off, ULONG len) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    void* data;
    NTSTATUS Status;

    if (off >= size || fcb->deleted)
        return STATUS_SUCCESS;
    len = (ULONG)min((uint64_t)len, size - off);
    Status = copy_of_data(Irp, len, &data);
    if (NT_SUCCESS(Status)) {
        Status = put(fcb, off, data, len, true);
        e4_free(data);
    }
    return Status == STATUS_FILE_DELETED ? STATUS_SUCCESS : Status;
}

static NTSTATUS may_write(const e4_fcb* fcb) {
    const e4_fcb* file = fcb->base;

    if (fcb->vcb->flags & VCB_READONLY)
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (fcb->deleted)
        return STATUS_FILE_DELETED;
    return file->attr.encrypted || (file->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) ? STATUS_ACCESS_DENIED
                                                                                      : STATUS_SUCCESS;
}

static NTSTATUS sync_if_asked(e4_fcb* fcb, PFILE_OBJECT fo) {
    int err = fo->Flags & FO_WRITE_THROUGH ? e4_sync(fcb->vcb->fs) : 0;

    return err ? e4_xattr_status(fcb->base, err) : STATUS_SUCCESS;
}

NTSTATUS e4_stream_write(e4_fcb* fcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    LARGE_INTEGER off = sl->Parameters.Write.ByteOffset;
    ULONG len = sl->Parameters.Write.Length;
    bool to_eof = off.LowPart == FILE_WRITE_TO_END_OF_FILE && off.HighPart == -1;
    void* data = NULL;
    NTSTATUS Status;

    if (sl->MinorFunction & IRP_MN_MDL)
        return e4_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (Irp->Flags & IRP_PAGING_IO) {
        Status = fcb->vcb->flags & VCB_READONLY ? STATUS_MEDIA_WRITE_PROTECTED
                                                : paging_write(fcb, Irp, (uint64_t)off.QuadPart, len);
        return e4_complete(Irp, Status, NT_SUCCESS(Status) ? len : 0);
    }
    Status = may_write(fcb);
    if (!NT_SUCCESS(Status) || !len)
        return e4_complete(Irp, Status, 0);
    Status = e4_oplock_wait(fcb, Irp);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    if (!FsRtlCheckLockForWriteAccess(&fcb->lock, Irp))
        return e4_complete(Irp, STATUS_FILE_LOCK_CONFLICT, 0);
    if (len > MAX_SIZE)
        return e4_complete(Irp, STATUS_FILE_TOO_LARGE, 0);
    Status = copy_of_data(Irp, len, &data);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_oplock_news(fcb, Irp);
    if (to_eof)
        off = fcb->header.FileSize;
    else if (off.LowPart == FILE_USE_FILE_POINTER_POSITION && off.HighPart == -1)
        off = fo->CurrentByteOffset;
    if (off.QuadPart < 0 || !aligned(fcb, fo, (uint64_t)off.QuadPart, len))
        Status = STATUS_INVALID_PARAMETER;
    else if (off.QuadPart > MAX_SIZE)
        Status = STATUS_FILE_TOO_LARGE;
    else
        Status = change(fcb, fo, (uint64_t)off.QuadPart, data, len);
    if (NT_SUCCESS(Status)) {
        e4_note_write(fcb->base, fo);
        if (fo->Flags & FO_SYNCHRONOUS_IO)
            fo->CurrentByteOffset.QuadPart = off.QuadPart + len;
        Status = sync_if_asked(fcb, fo);
    }
    ExReleaseResourceLite(&fcb->main);
    e4_free(data);
    return e4_complete(Irp, Status, NT_SUCCESS(Status) ? len : 0);
}

/* FSCTL_SET_ZERO_DATA */
NTSTATUS e4_stream_zero(e4_fcb* fcb, PIRP Irp, uint64_t from, uint64_t to) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    NTSTATUS Status = may_write(fcb);

    if (NT_SUCCESS(Status))
        Status = e4_oplock_wait(fcb, Irp);
    if (!NT_SUCCESS(Status))
        return Status;
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_oplock_news(fcb, Irp);
    to = min(to, (uint64_t)fcb->header.FileSize.QuadPart);
    if (from < to) {
        Status = change(fcb, fo, from, NULL, (ULONG)(to - from));
        if (NT_SUCCESS(Status))
            e4_note_write(fcb->base, fo);
    }
    ExReleaseResourceLite(&fcb->main);
    return Status;
}

/* ------------------------------------------------------------------------
 * Changes of the stream itself
 * ------------------------------------------------------------------------ */

/* the path of the handle's file, without the stream */
UNICODE_STRING e4_file_path(const e4_ccb* ccb) {
    UNICODE_STRING path = ccb->name;
    USHORT i;

    for (i = 0; i < path.Length / sizeof(WCHAR); i++)
        if (path.Buffer[i] == L':')
            path.Length = (USHORT)(i * sizeof(WCHAR));
    return path;
}

/* ":stream" behind the path of a handle that others can't see yet, or whose names are locked */
NTSTATUS e4_stream_append(e4_ccb* ccb, const e4_stream_name* stream) {
    UNICODE_STRING path = e4_file_path(ccb), name;
    NTSTATUS Status = make_path(&path, stream, &name);

    if (!NT_SUCCESS(Status))
        return Status;
    e4_free(ccb->name.Buffer);
    ccb->name = name;
    return STATUS_SUCCESS;
}

NTSTATUS e4_stream_dispose(e4_fcb* fcb, PFILE_OBJECT fo, e4_ccb* ccb, bool del, bool on_close, bool ignore_readonly) {
    const e4_fcb* file = fcb->base;

    if (del && ((!file->is_dir && e4_is_readonly(&file->attr) && !ignore_readonly) ||
                (file->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL)) || !MmFlushImageSection(&fcb->sop, MmFlushForDelete)))
        return STATUS_CANNOT_DELETE;
    if (on_close)
        ccb->delete_on_close = del;
    else {
        fcb->delete_pending = del;
        fo->DeletePending = del;
    }
    return STATUS_SUCCESS;
}

/* all of its handles say the new name */
static void rename_handles(e4_fcb* fcb) {
    e4_vcb* vcb = fcb->vcb;
    LIST_ENTRY* le;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    ExAcquireResourceExclusiveLite(&vcb->name_lock, TRUE);
    for (le = fcb->base->ccbs.Flink; le != &fcb->base->ccbs; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, of_file);

        if (c->fcb == fcb)
            (void)e4_stream_append(c, &fcb->stream);    /* (without memory it's the old one that is shown) */
    }
    ExReleaseResourceLite(&vcb->name_lock);
    ExReleaseResourceLite(&vcb->resource);
}

/* Renames an open stream to the ":name" or ":name:$DATA" in to; the file's main and the stream's held exclusively */
NTSTATUS e4_stream_rename(e4_fcb* fcb, e4_ccb* ccb, const UNICODE_STRING* to, bool replace) {
    e4_fcb* file = fcb->base;
    UNICODE_STRING path = *to, stream;
    enum e4_stream_kind kind;
    e4_stream_name names[2];
    NTSTATUS Status;
    int err;

    Status = e4_stream_split(&path, &stream, &kind);
    if (Status == STATUS_OBJECT_TYPE_MISMATCH)
        return Status;
    if (!NT_SUCCESS(Status) || path.Length || kind != E4_NAMED_STREAM)
        return STATUS_INVALID_PARAMETER;
    names[1].len = (UCHAR)attribute_name(&stream, names[1].name);
    if (!names[1].len)
        return STATUS_INVALID_PARAMETER;
    Status = may_write(fcb);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = e4_stream_find(file, &stream, &names[0]);
    if (NT_SUCCESS(Status) && names[0].len == fcb->stream.len &&
        RtlEqualMemory(names[0].name, fcb->stream.name, fcb->stream.len))
        return STATUS_SUCCESS;      /* its own name, in whatever spelling: it keeps the one it has */
    if (NT_SUCCESS(Status)) {
        if (!replace)
            return STATUS_OBJECT_NAME_COLLISION;
        if (names[0].size || !e4_fcb_forget_stream(file, &names[0], false))
            return STATUS_INVALID_PARAMETER;
        names[1] = names[0];        /* (takes its place, in its spelling) */
    } else if (Status != STATUS_OBJECT_NAME_NOT_FOUND)
        return Status;
    e4_ilock_excl(file->inode);
    err = e4_xattr_rename(file->inode, index_of(file), fcb->stream.name, fcb->stream.len, names[1].name, names[1].len);
    e4_iunlock(file->inode);
    if (err)
        return e4_xattr_status(fcb->base, err);
    e4_notify(fcb->vcb, &ccb->name, FILE_NOTIFY_CHANGE_STREAM_NAME, FILE_ACTION_REMOVED_STREAM);
    e4_fcb_rename_stream(fcb, &names[1]);
    rename_handles(fcb);
    e4_fcb_refresh(file);
    e4_notify(fcb->vcb, &ccb->name, FILE_NOTIFY_CHANGE_STREAM_NAME, FILE_ACTION_ADDED_STREAM);
    return STATUS_SUCCESS;
}

/* IRP_MJ_CLEANUP's part for the stream; the file's main held exclusively */
void e4_stream_cleanup(e4_fcb* fcb, PIRP Irp, e4_ccb* ccb) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    e4_fcb* file = fcb->base;
    bool writable = !(fcb->vcb->flags & VCB_READONLY);
    LARGE_INTEGER zero = { 0 };

    FsRtlFastUnlockAll(&fcb->lock, fo, IoGetRequestorProcess(Irp), NULL);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    FsRtlCheckOplock(&fcb->oplock, Irp, NULL, NULL, NULL);
    if (writable && (fo->Flags & FO_FILE_MODIFIED) && !file->deleted) {
        e4_store_write_time(file);
        if (!ccb->user_attributes)
            e4_keep_archive(file, ccb->dot_name);
        e4_notify(fcb->vcb, &ccb->name,
                  FILE_NOTIFY_CHANGE_STREAM_WRITE | (fo->Flags & FO_FILE_SIZE_CHANGED ? FILE_NOTIFY_CHANGE_STREAM_SIZE : 0),
                  FILE_ACTION_MODIFIED_STREAM);
    }
    if (ccb->delete_on_close)
        fcb->delete_pending = true;
    IoRemoveShareAccess(fo, &fcb->share);
    fcb->handles--;
    file->stream_handles--;
    if (!fcb->handles && fcb->delete_pending && writable && !fcb->deleted && !file->deleted) {
        NTSTATUS Status = e4_stream_remove(file, &fcb->stream);

        if (NT_SUCCESS(Status)) {
            fcb->deleted = true;
            e4_notify(fcb->vcb, &ccb->name, FILE_NOTIFY_CHANGE_STREAM_NAME, FILE_ACTION_REMOVED_STREAM);
        } else if (Status != STATUS_MEDIA_WRITE_PROTECTED)
            WARN("deleting a stream of inode %u failed: %08lx\n", file->ino, Status);
    }
    if (!fcb->handles)
        fcb->delete_pending = false;
    CcUninitializeCacheMap(fo, fcb->deleted ? &zero : NULL, NULL);
    ExReleaseResourceLite(&fcb->main);
}
