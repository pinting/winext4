/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * FCBs (one per inode in use, shared by its hard links) and CCBs (one per open file
 * object), and the conversions of ext4 attributes to Windows ones. */

#include "winext4.h"
#include "ondisk.h"

LONGLONG e4_nt_time(const struct e4_time* t) {
    /* 100 ns units since 1601; earlier times clamp to 1601 */
    LONGLONG s = t->sec + 11644473600LL;
    if (s < 0)
        return 0;
    if (s > 0x7FFFFFFFFFFFFFFFLL / 10000000 - 1)
        return 0x7FFFFFFFFFFFFFFFLL;
    return s * 10000000 + t->nsec / 100;
}

void e4_from_nt_time(LONGLONG nt, struct e4_time* t) {
    /* floor division: times before 1970 have a negative second and a positive nsec */
    LONGLONG rel = nt - 116444736000000000LL;
    LONGLONG sec = rel / 10000000, rem = rel % 10000000;
    if (rem < 0) {
        rem += 10000000;
        sec--;
    }
    t->sec = sec;
    t->nsec = (uint32_t)rem * 100;
}

void e4_now(struct e4_time* t) {
    LARGE_INTEGER now;
    KeQuerySystemTime(&now);
    e4_from_nt_time(now.QuadPart, t);
}

/* The file was written through fo now: its times say so from here on, unless fo's user looks after
 * them. The inode gets them at the handle's cleanup (e4_store_write_time): not the time of that, which
 * can be long after the last write, and after somebody else has set the times. */
void e4_note_write(e4_fcb* fcb, PFILE_OBJECT fo) {
    e4_ccb* ccb = fo->FsContext2;
    LARGE_INTEGER now;

    InterlockedOr((volatile LONG*)&fo->Flags, FO_FILE_MODIFIED);
    KeQuerySystemTime(&now);
    /* (many writes to a tick, and other processors read these) */
    if ((!ccb || !ccb->user_mtime) && fcb->wrote_mtime != now.QuadPart)
        fcb->wrote_mtime = now.QuadPart;
    if ((!ccb || !ccb->user_ctime) && fcb->wrote_ctime != now.QuadPart)
        fcb->wrote_ctime = now.QuadPart;
}

/* whether the inode's time is that of the write at nt already: the core sets it a little earlier or later */
static bool time_is_fresh(const struct e4_time* have, LONGLONG nt, bool has_nsec) {
    struct e4_time t;
    int64_t dsec, dns;

    e4_from_nt_time(nt, &t);
    if (!has_nsec)
        return have->sec == t.sec;
    dsec = have->sec - t.sec;
    if (dsec < -1 || dsec > 1)
        return false;
    dns = dsec * 1000000000LL + ((int64_t)have->nsec - (int64_t)t.nsec);
    /* (the clock's tick, ~15.6 ms, may have come between them) */
    return dns >= -16000000LL && dns <= 16000000LL;
}

LONGLONG e4_fcb_mtime(e4_fcb* fcb) {
    LONGLONG nt = fcb->wrote_mtime;
    return nt && !time_is_fresh(&fcb->attr.mtime, nt, fcb->attr.has_crtime) ? nt : e4_nt_time(&fcb->attr.mtime);
}

LONGLONG e4_fcb_ctime(e4_fcb* fcb) {
    LONGLONG nt = fcb->wrote_ctime;
    return nt && !time_is_fresh(&fcb->attr.ctime, nt, fcb->attr.has_crtime) ? nt : e4_nt_time(&fcb->attr.ctime);
}

/* puts what e4_note_write noted into the inode */
void e4_store_write_time(e4_fcb* fcb) {
    LONGLONG mtime = InterlockedExchange64(&fcb->wrote_mtime, 0), ctime = InterlockedExchange64(&fcb->wrote_ctime, 0);
    struct e4_setattr sa;

    RtlZeroMemory(&sa, sizeof(sa));
    if (ctime && !time_is_fresh(&fcb->attr.ctime, ctime, fcb->attr.has_crtime)) {
        e4_from_nt_time(ctime, &sa.ctime);
        sa.mask |= E4_SET_CTIME;
    }
    if (mtime && !time_is_fresh(&fcb->attr.mtime, mtime, fcb->attr.has_crtime)) {
        e4_from_nt_time(mtime, &sa.mtime);
        sa.mask |= E4_SET_MTIME;
    }
    if (!sa.mask)
        return;
    e4_ilock_excl(fcb->inode);
    e4_setattr(fcb->inode, &sa);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
}

static e4_fcb* fcb_alloc(e4_vcb* vcb) {
    e4_fcb* fcb = e4_zalloc(NonPagedPoolNx, sizeof(e4_fcb));
    if (!fcb)
        return NULL;
    fcb->type = E4_NODE_FCB;
    fcb->vcb = vcb;
    fcb->refs = 1;
    fcb->grown_from = ~0ULL;
    ExInitializeResourceLite(&fcb->main);
    ExInitializeResourceLite(&fcb->paging);
    ExInitializeFastMutex(&fcb->header_mutex);
    KeInitializeSpinLock(&fcb->async_lock);
    KeInitializeEvent(&fcb->async_done, NotificationEvent, TRUE);
    fcb->header.NodeTypeCode = (CSHORT)0x4534;
    fcb->header.NodeByteSize = sizeof(e4_fcb);
    fcb->header.Resource = &fcb->main;
    fcb->header.PagingIoResource = &fcb->paging;
    fcb->header.IsFastIoPossible = FastIoIsPossible;
    FsRtlSetupAdvancedHeader(&fcb->header, &fcb->header_mutex);
    FsRtlInitializeFileLock(&fcb->lock, NULL, NULL);
    FsRtlInitializeOplock(&fcb->oplock);
    InitializeListHead(&fcb->list);
    InitializeListHead(&fcb->streams);
    InitializeListHead(&fcb->ccbs);
    InitializeListHead(&fcb->hash_list);
    return fcb;
}

static void fcb_free(e4_fcb* fcb) {
    e4_fcb_async_drain(fcb);
    FsRtlUninitializeFileLock(&fcb->lock);
    FsRtlUninitializeOplock(&fcb->oplock);
    FsRtlTeardownPerStreamContexts(&fcb->header);
    if (fcb->inode) {
        e4_set_open_size(fcb->inode, -1);
        e4_set_open_space(fcb->inode, 0);
        e4_iput(fcb->inode);
    }
    ExDeleteResourceLite(&fcb->main);
    ExDeleteResourceLite(&fcb->paging);
    e4_free(fcb);
}

/* the attributes from the inode (the sizes Windows sees are the header's) */
void e4_fcb_refresh(e4_fcb* fcb) {
    struct e4_attr attr;

    if (!fcb->inode)
        return;
    /* made aside: e4_getattr zeroes what it fills, and other threads look at the type and the
     * flags with no lock held (a write by one had the other's fail, the file being "no file") */
    e4_getattr(fcb->inode, &attr);
    fcb->attr = attr;
    fcb->is_dir = (fcb->attr.mode & E4_S_IFMT) == E4_S_IFDIR;
}

NTSTATUS e4_fcb_set_size(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size) {
    uint64_t bs = fcb->vcb->block_size;
    LARGE_INTEGER old_alloc = fcb->header.AllocationSize, old_size = fcb->header.FileSize;
    NTSTATUS Status = STATUS_SUCCESS;

    if (fcb->is_dir)
        return STATUS_SUCCESS;
    fcb->header.AllocationSize.QuadPart = (LONGLONG)((size + bs - 1) & ~(bs - 1));
    fcb->header.FileSize.QuadPart = (LONGLONG)size;
    fcb->header.ValidDataLength.QuadPart = (LONGLONG)size;
    if (fo && fcb->sop.SharedCacheMap) {
        CC_FILE_SIZES sizes;

        sizes.AllocationSize = fcb->header.AllocationSize;
        sizes.FileSize = fcb->header.FileSize;
        sizes.ValidDataLength = fcb->header.ValidDataLength;
        /* raises when it can't extend the section: the caller's locks must go all the same */
        __try {
            CcSetFileSizes(fo, &sizes);
        } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            Status = GetExceptionCode();
            fcb->header.AllocationSize = old_alloc;
            fcb->header.FileSize = fcb->header.ValidDataLength = old_size;
        }
    }
    if (fcb->inode)
        e4_set_open_size(fcb->inode, fcb->header.FileSize.QuadPart);
    return Status;
}

/* the file has space up to end, whatever its size is (0: none beyond that) */
void e4_fcb_reserve(e4_fcb* fcb, uint64_t end) {
    fcb->prealloc_end = end;
    e4_set_open_space(fcb->inode, end);
}

NTSTATUS e4_init_cache(e4_fcb* fcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_SUCCESS;
    CC_FILE_SIZES sizes;

    if (fo->PrivateCacheMap)
        return STATUS_SUCCESS;
    sizes.AllocationSize = fcb->header.AllocationSize;
    sizes.FileSize = fcb->header.FileSize;
    sizes.ValidDataLength = fcb->header.ValidDataLength;
    /* (raises when memory is short) */
    __try {
        CcInitializeCacheMap(fo, &sizes, FALSE, &g_e4.cc_callbacks, fcb);
        CcSetReadAheadGranularity(fo, 256 * 1024);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    return Status;
}

uint64_t e4_fcb_alloc_size(e4_fcb* fcb) {
    uint64_t a = fcb->attr.alloc_bytes, h = (uint64_t)fcb->header.AllocationSize.QuadPart;
    if (fcb->sparse || (!fcb->is_dir && (fcb->attr.flags & E4_EXTENTS_FL) && a < (uint64_t)fcb->header.FileSize.QuadPart))
        return a;
    return a > h ? a : h;
}

/* the FCB of inode ino, referenced; vcb->resource must not be held */
NTSTATUS e4_fcb_get(e4_vcb* vcb, uint32_t ino, e4_fcb** out) {
    e4_fcb* fcb;
    struct e4_inode* inode;
    LIST_ENTRY* le;
    int err;

    LIST_ENTRY* bucket = &vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)];

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = bucket->Flink; le != bucket; le = le->Flink) {
        fcb = CONTAINING_RECORD(le, e4_fcb, hash_list);
        if (fcb->inode && fcb->ino == ino) {
            fcb->refs++;
            ExReleaseResourceLite(&vcb->resource);
            *out = fcb;
            return STATUS_SUCCESS;
        }
    }
    err = e4_iget(vcb->fs, ino, &inode);
    if (err) {
        ExReleaseResourceLite(&vcb->resource);
        return err == E4_ERR_NOENT ? STATUS_OBJECT_NAME_NOT_FOUND : e4_status(err);
    }
    fcb = fcb_alloc(vcb);
    if (!fcb) {
        e4_iput(inode);
        ExReleaseResourceLite(&vcb->resource);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    fcb->inode = inode;
    fcb->ino = ino;
    e4_fcb_refresh(fcb);
    if ((fcb->attr.mode & E4_S_IFMT) == E4_S_IFREG && (fcb->attr.alloc_bytes < fcb->attr.size || e4_is_sparse(&fcb->attr)))
        fcb->sparse = true;
    e4_fcb_set_size(fcb, NULL, fcb->attr.size);
    InsertTailList(&vcb->fcbs, &fcb->list);
    ExAcquirePushLockExclusiveEx(&vcb->fcb_hash_lock, 0);
    InsertHeadList(bucket, &fcb->hash_list);
    ExReleasePushLockExclusiveEx(&vcb->fcb_hash_lock, 0);
    ExReleaseResourceLite(&vcb->resource);
    *out = fcb;
    return STATUS_SUCCESS;
}

/* the size Windows sees of an open file (its cached data may not be on disk yet) and its
 * handles (may be NULL); false if the inode has no FCB, or is a directory */
bool e4_fcb_open_size(e4_vcb* vcb, uint32_t ino, uint64_t* size, LONG* handles) {
    LIST_ENTRY* bucket = &vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)];
    LIST_ENTRY* le;
    bool found = false;

    /* most buckets are empty (a listing asks for every entry): a racing insert is no
     * different from an FCB made just after the look, and the read dereferences nothing */
    if (*(LIST_ENTRY* volatile*)&bucket->Flink == bucket)
        return false;
    /* an FCB leaves the table under the lock before it is freed: shared is enough to look */
    KeEnterCriticalRegion();
    ExAcquirePushLockSharedEx(&vcb->fcb_hash_lock, 0);
    for (le = bucket->Flink; le != bucket; le = le->Flink) {
        e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, hash_list);
        if (fcb->inode && fcb->ino == ino) {
            *size = (uint64_t)fcb->header.FileSize.QuadPart;
            if (handles)
                *handles = fcb->handles;
            found = !fcb->is_dir;
            break;
        }
    }
    ExReleasePushLockSharedEx(&vcb->fcb_hash_lock, 0);
    KeLeaveCriticalRegion();
    return found;
}

/* the FCB of an inode if one exists (referenced), else NULL */
e4_fcb* e4_fcb_find(e4_vcb* vcb, uint32_t ino) {
    LIST_ENTRY* bucket = &vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)];
    LIST_ENTRY* le;
    e4_fcb* found = NULL;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = bucket->Flink; le != bucket; le = le->Flink) {
        e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, hash_list);
        if (fcb->inode && fcb->ino == ino) {
            fcb->refs++;
            found = fcb;
            break;
        }
    }
    ExReleaseResourceLite(&vcb->resource);
    return found;
}

NTSTATUS e4_fcb_volume(e4_vcb* vcb, e4_fcb** out) {
    e4_fcb* fcb = fcb_alloc(vcb);
    if (!fcb)
        return STATUS_INSUFFICIENT_RESOURCES;
    fcb->is_volume = true;
    fcb->header.IsFastIoPossible = FastIoIsNotPossible;
    fcb->header.FileSize.QuadPart = (LONGLONG)(vcb->kdev.target ? 0 : 0);
    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    InsertTailList(&vcb->fcbs, &fcb->list);
    ExReleaseResourceLite(&vcb->resource);
    *out = fcb;
    return STATUS_SUCCESS;
}

static bool same_stream(const e4_stream_name* a, const e4_stream_name* b) {
    return a->len == b->len && RtlEqualMemory(a->name, b->name, a->len);
}

/* the FCB of a file's stream, if it's in use; vcb->resource held */
static e4_fcb* find_stream(e4_fcb* file, const e4_stream_name* stream) {
    LIST_ENTRY* le;

    for (le = file->streams.Flink; le != &file->streams; le = le->Flink) {
        e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, streams);

        if (!fcb->deleted && same_stream(&fcb->stream, stream))
            return fcb;
    }
    return NULL;
}

/* the FCB of a file's named stream, referenced; the file's main held exclusively */
NTSTATUS e4_fcb_stream(e4_fcb* file, const e4_stream_name* stream, e4_fcb** out) {
    e4_vcb* vcb = file->vcb;
    e4_fcb* fcb;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    fcb = find_stream(file, stream);
    if (fcb)
        fcb->refs++;
    else {
        fcb = fcb_alloc(vcb);
        if (fcb) {
            fcb->base = file;
            file->refs++;
            fcb->stream = *stream;
            fcb->header.IsFastIoPossible = FastIoIsNotPossible;
            e4_fcb_set_size(fcb, NULL, stream->size);
            InsertTailList(&vcb->fcbs, &fcb->list);
            InsertTailList(&file->streams, &fcb->streams);
        }
    }
    ExReleaseResourceLite(&vcb->resource);
    *out = fcb;
    return fcb ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

/* the stream goes: false if somebody has it open, who then keeps it unless there's no mercy */
bool e4_fcb_forget_stream(e4_fcb* file, const e4_stream_name* stream, bool even_open) {
    e4_fcb* fcb;
    bool open;

    ExAcquireResourceExclusiveLite(&file->vcb->resource, TRUE);
    fcb = find_stream(file, stream);
    open = fcb && fcb->handles;
    if (fcb && (!open || even_open))
        fcb->deleted = true;    /* (its name is free now) */
    ExReleaseResourceLite(&file->vcb->resource);
    return !open;
}

void e4_fcb_rename_stream(e4_fcb* fcb, const e4_stream_name* to) {
    ExAcquireResourceExclusiveLite(&fcb->vcb->resource, TRUE);
    fcb->stream = *to;
    ExReleaseResourceLite(&fcb->vcb->resource);
}

/* whether a named stream is open to somebody who doesn't share its deletion: the file goes with all its streams */
bool e4_fcb_streams_refuse_delete(e4_fcb* file) {
    bool refused = false;
    LIST_ENTRY* le;

    if (!file->stream_handles)
        return false;
    ExAcquireResourceSharedLite(&file->vcb->resource, TRUE);
    for (le = file->streams.Flink; le != &file->streams; le = le->Flink) {
        const SHARE_ACCESS* share = &CONTAINING_RECORD(le, e4_fcb, streams)->share;

        refused = refused || share->SharedDelete < share->OpenCount;
    }
    ExReleaseResourceLite(&file->vcb->resource);
    return refused;
}

void e4_fcb_ref(e4_fcb* fcb) {
    ExAcquireResourceExclusiveLite(&fcb->vcb->resource, TRUE);
    fcb->refs++;
    ExReleaseResourceLite(&fcb->vcb->resource);
}

void e4_fcb_put(e4_fcb* fcb) {
    e4_vcb* vcb = fcb->vcb;
    e4_fcb* file = fcb->base;
    bool last;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    last = --fcb->refs == 0;
    if (last) {
        RemoveEntryList(&fcb->list);
        if (file)
            RemoveEntryList(&fcb->streams);
        ExAcquirePushLockExclusiveEx(&vcb->fcb_hash_lock, 0);
        RemoveEntryList(&fcb->hash_list);
        ExReleasePushLockExclusiveEx(&vcb->fcb_hash_lock, 0);
    }
    ExReleaseResourceLite(&vcb->resource);
    if (last) {
        fcb_free(fcb);
        if (file)
            e4_fcb_put(file);
    }
}

void e4_fcb_each(e4_vcb* vcb, bool (*want)(e4_fcb* fcb), void (*fn)(e4_fcb* fcb, void* ctx), void* ctx) {
    e4_fcb* batch[32];      /* no allocation: walks don't fail when memory is short */
    LIST_ENTRY* le;
    ULONG n, i;

    ExAcquireResourceExclusiveLite(&vcb->walk_lock, TRUE);
    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = vcb->fcbs.Flink; le != &vcb->fcbs; le = le->Flink)
        CONTAINING_RECORD(le, e4_fcb, list)->walk_mark = false;
    do {
        n = 0;
        for (le = vcb->fcbs.Flink; le != &vcb->fcbs && n < 32; le = le->Flink) {
            e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, list);
            if (!fcb->walk_mark && !fcb->is_volume && want(fcb)) {
                fcb->walk_mark = true;
                fcb->refs++;
                batch[n++] = fcb;
            }
        }
        ExReleaseResourceLite(&vcb->resource);
        for (i = 0; i < n; i++) {
            fn(batch[i], ctx);
            e4_fcb_put(batch[i]);
        }
        ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    } while (n);
    ExReleaseResourceLite(&vcb->resource);
    ExReleaseResourceLite(&vcb->walk_lock);
}

static int any_entry(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    UNREFERENCED_PARAMETER(ino);
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(next);
    if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
        return 0;
    *(bool*)ctx = true;
    return 1;
}

/* whether a directory has no names but . and .. (an error counts as not empty) */
NTSTATUS e4_fsd_dir_empty(struct e4_inode* dir) {
    bool found = false;
    int err;

    e4_ilock_shared(dir);
    err = e4_dir_scan(dir, any_entry, &found);
    e4_iunlock(dir);
    if (err < 0)
        return e4_status(err);
    if (found)
        return STATUS_DIRECTORY_NOT_EMPTY;
    return err ? STATUS_FILE_CORRUPT_ERROR : STATUS_SUCCESS; /* (what can't be read may have names) */
}

e4_ccb* e4_ccb_new(void) {
    /* (nonpaged: a write's completion, at DISPATCH_LEVEL, looks at it in e4_note_write) */
    e4_ccb* ccb = e4_zalloc(NonPagedPoolNx, sizeof(e4_ccb));
    if (ccb) {
        ccb->type = E4_NODE_CCB;
        InitializeListHead(&ccb->list);
    }
    return ccb;
}

/* a new handle's name; buf is the CCB's from now on */
void e4_ccb_set_name(e4_ccb* ccb, WCHAR* buf, USHORT len, USHORT max) {
    USHORT n = len / sizeof(WCHAR), i = n;

    ccb->name.Buffer = buf;
    ccb->name.Length = len;
    ccb->name.MaximumLength = max;
    while (i > 0 && buf[i - 1] != L'\\')
        i--;
    ccb->dot_name = e4_is_dot_name(buf + i, n - i);
}

void e4_ccb_attach(e4_ccb* ccb, e4_fcb* fcb) {
    e4_vcb* vcb = fcb->vcb;
    ccb->vcb = vcb;
    ccb->fcb = fcb;
    e4_note_directory(e4_file_of(fcb), ccb->parent);
    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    InsertTailList(&vcb->ccbs, &ccb->list);
    InsertTailList(&e4_file_of(fcb)->ccbs, &ccb->of_file);
    ExReleaseResourceLite(&vcb->resource);
}

void e4_ccb_free(e4_ccb* ccb) {
    if (!ccb)
        return;
    if (ccb->vcb) {
        ExAcquireResourceExclusiveLite(&ccb->vcb->resource, TRUE);
        RemoveEntryList(&ccb->list);
        RemoveEntryList(&ccb->of_file);
        ExReleaseResourceLite(&ccb->vcb->resource);
    }
    e4_free(ccb->name.Buffer);
    e4_free(ccb->pattern.Buffer);
    e4_free(ccb);
}
