/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * FCBs and CCBs, and the conversion of ext4 attributes to those of Windows. There's one FCB for
 * each inode in use, which its hard links share, and one CCB for each open file object. */

#include "winext4.h"
#include "ondisk.h"

LONGLONG e4_nt_time(const struct e4_time* t) {
    /* units of 100 ns since 1601, with anything earlier becoming 1601 */
    LONGLONG s = t->sec + 11644473600LL;
    if (s < 0)
        return 0;
    if (s > 0x7FFFFFFFFFFFFFFFLL / 10000000 - 1)
        return 0x7FFFFFFFFFFFFFFFLL;
    return s * 10000000 + t->nsec / 100;
}

void e4_from_nt_time(LONGLONG nt, struct e4_time* t) {
    /* Round down, so that times before 1970 have negative seconds and positive nanoseconds. */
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

/* Records that the file has been written to through fo, which updates its times unless fo's user
 * has set them explicitly. The inode gets them when the handle is cleaned up
 * (e4_store_write_time). We can't use the time of the cleanup, as that can be long after the
 * last write, and somebody else might have set the times by then. */
void e4_note_write(e4_fcb* fcb, PFILE_OBJECT fo) {
    e4_ccb* ccb = fo->FsContext2;
    LARGE_INTEGER now;

    InterlockedOr((volatile LONG*)&fo->Flags, FO_FILE_MODIFIED);
    KeQuerySystemTime(&now);
    /* Avoid storing the same value again, as there can be many writes per tick and other
     * processors read these. */
    if ((!ccb || !ccb->user_mtime) && fcb->wrote_mtime != now.QuadPart)
        fcb->wrote_mtime = now.QuadPart;
    if ((!ccb || !ccb->user_ctime) && fcb->wrote_ctime != now.QuadPart)
        fcb->wrote_ctime = now.QuadPart;
}

/* Whether the inode's time is already that of the write at nt. The core sets it a little earlier
 * or later. */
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
    /* the clock's tick of around 15.6 ms might have happened in between */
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

/* Updates the inode with the times recorded by e4_note_write. */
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
    KeInitializeEvent(&fcb->paging_done, NotificationEvent, TRUE);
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
    KIRQL irql;

    e4_fcb_async_drain(fcb);
    /* Wait until the last e4_fcb_async_end has released async_lock. */
    KeAcquireSpinLock(&fcb->async_lock, &irql);
    KeReleaseSpinLock(&fcb->async_lock, irql);
    FsRtlUninitializeFileLock(&fcb->lock);
    FsRtlUninitializeOplock(&fcb->oplock);
    FsRtlTeardownPerStreamContexts(&fcb->header);
    if (fcb->inode)
        e4_iput(fcb->inode);
    ExDeleteResourceLite(&fcb->main);
    ExDeleteResourceLite(&fcb->paging);
    e4_free(fcb);
}

/* Updates the attributes from the inode. The sizes seen by Windows are in the header. */
void e4_fcb_refresh(e4_fcb* fcb) {
    struct e4_attr attr;

    if (!fcb->inode)
        return;
    /* Read these into a separate variable first, as e4_getattr zeroes its output, and other
     * threads read the type and flags without a lock. Otherwise a write by one thread could make
     * another's fail, because it doesn't look like a regular file. */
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
        /* This raises an exception if it can't extend the section, and the caller still has to
         * release its locks. */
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

/* Reserves space for the file up to end, regardless of its size. 0 means nothing beyond the
 * size. */
void e4_fcb_reserve(e4_fcb* fcb, uint64_t end) {
    fcb->prealloc_end = end;
    e4_set_open_space(fcb->inode, end);
}

/* Call this with main held exclusively before the file gets into memory, by caching or mapping it.
 * Direct overwrites of a file that isn't in memory finish without any locks held (overwrite_direct).
 * If we didn't wait for them, we could read the old data from the disk and keep it. */
void e4_before_section(e4_fcb* fcb) {
    if (!fcb->sop.DataSectionObject)
        e4_fcb_async_drain(fcb);
}

NTSTATUS e4_init_cache(e4_fcb* fcb, PFILE_OBJECT fo) {
    NTSTATUS Status = STATUS_SUCCESS;
    CC_FILE_SIZES sizes;

    if (fo->PrivateCacheMap)
        return STATUS_SUCCESS;
    e4_before_section(fcb);
    sizes.AllocationSize = fcb->header.AllocationSize;
    sizes.FileSize = fcb->header.FileSize;
    sizes.ValidDataLength = fcb->header.ValidDataLength;
    /* this raises an exception if there isn't enough memory */
    __try {
        CcInitializeCacheMap(fo, &sizes, FALSE, &g_e4.cc_callbacks, fcb);
        CcSetReadAheadGranularity(fo, 256 * 1024);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    return Status;
}

/* Writes the file's cached data to the disk, or only the given range of it. CcFlushCache doesn't wait for
 * pages that the lazy writer is writing at the moment, so we have to, as they aren't on the disk yet. The
 * lazy writer needs the paging lock to start a write, but it can release the lock before the write has
 * finished. If a flush fails, purge the failed range when main is held exclusively so Windows' cache
 * manager doesn't forget to mark the first page of a view dirty on the next write. Call this with main
 * held. */
NTSTATUS e4_flush_cache(e4_fcb* fcb, PLARGE_INTEGER off, ULONG len) {
    LONG errors = fcb->write_errors;
    IO_STATUS_BLOCK iosb;

    iosb.Status = STATUS_SUCCESS;
    if (fcb->sop.DataSectionObject) {
        ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
        KeWaitForSingleObject(&fcb->paging_done, Executive, KernelMode, FALSE, NULL);
        CcFlushCache(&fcb->sop, off, len, &iosb);
        KeWaitForSingleObject(&fcb->paging_done, Executive, KernelMode, FALSE, NULL);
        if (!NT_SUCCESS(iosb.Status) || fcb->write_errors != errors) {
            if (NT_SUCCESS(iosb.Status))
                iosb.Status = STATUS_IO_DEVICE_ERROR;
            if (ExIsResourceAcquiredExclusiveLite(&fcb->main))
                CcPurgeCacheSection(&fcb->sop, off, len, FALSE);
        }
        ExReleaseResourceLite(&fcb->paging);
    }
    return iosb.Status;
}

uint64_t e4_fcb_alloc_size(e4_fcb* fcb) {
    uint64_t a = fcb->attr.alloc_bytes, h = (uint64_t)fcb->header.AllocationSize.QuadPart;
    if (fcb->sparse || (!fcb->is_dir && (fcb->attr.flags & E4_EXTENTS_FL) && a < (uint64_t)fcb->header.FileSize.QuadPart))
        return a;
    return a > h ? a : h;
}

/* Returns the FCB for inode ino with a reference. Don't call this with vcb->resource held. */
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

/* Returns the size of an open file as seen by Windows, as there might be cached data that isn't
 * on disk yet. Also returns the number of handles unless that's NULL. Returns false if the inode
 * has no FCB or is a directory. */
bool e4_fcb_open_size(e4_vcb* vcb, uint32_t ino, uint64_t* size, LONG* handles) {
    LIST_ENTRY* bucket = &vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)];
    LIST_ENTRY* le;
    bool found = false;

    /* Directory listings call this for every entry, and most buckets are empty. We can check for
     * that without the lock. If an FCB is added at the same time, that's no different from it
     * being created just afterwards. This doesn't dereference anything from the list. */
    if (*(LIST_ENTRY* volatile*)&bucket->Flink == bucket)
        return false;
    /* FCBs are removed from the table under this lock before they're freed, so holding it shared
     * is enough for a lookup. */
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

/* Returns the FCB for an inode with a reference, or NULL if there isn't one. */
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

/* Returns the FCB of a file's stream if it's in use. Called with vcb->resource held. */
static e4_fcb* find_stream(e4_fcb* file, const e4_stream_name* stream) {
    LIST_ENTRY* le;

    for (le = file->streams.Flink; le != &file->streams; le = le->Flink) {
        e4_fcb* fcb = CONTAINING_RECORD(le, e4_fcb, streams);

        if (!fcb->deleted && same_stream(&fcb->stream, stream))
            return fcb;
    }
    return NULL;
}

/* Returns the FCB of a file's named stream with a reference. Called with the file's main held
 * exclusively. */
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

/* Called when a stream is being deleted. Returns false if somebody has it open. In that case
 * they get to keep it, unless even_open is set. */
bool e4_fcb_forget_stream(e4_fcb* file, const e4_stream_name* stream, bool even_open) {
    e4_fcb* fcb;
    bool open;

    ExAcquireResourceExclusiveLite(&file->vcb->resource, TRUE);
    fcb = find_stream(file, stream);
    open = fcb && fcb->handles;
    if (fcb && (!open || even_open))
        fcb->deleted = true;    /* its name can now be used again */
    ExReleaseResourceLite(&file->vcb->resource);
    return !open;
}

void e4_fcb_rename_stream(e4_fcb* fcb, const e4_stream_name* to) {
    ExAcquireResourceExclusiveLite(&fcb->vcb->resource, TRUE);
    fcb->stream = *to;
    ExReleaseResourceLite(&fcb->vcb->resource);
}

/* Whether anybody has a named stream open without allowing deletion. Deleting the file would
 * delete all of its streams. */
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
        /* Do this under the lock. If the file is being opened again, its new FCB sets these. */
        if (fcb->inode) {
            e4_set_open_size(fcb->inode, -1);
            e4_set_open_space(fcb->inode, 0);
        }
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
    e4_fcb* batch[32];      /* use a fixed size, so that this can't fail because of memory */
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

/* Checks whether a directory has any names other than "." and "..". If there's an error it
 * counts as not empty. */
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
    return err ? STATUS_FILE_CORRUPT_ERROR : STATUS_SUCCESS; /* there might be names in a block that we can't read */
}

e4_ccb* e4_ccb_new(void) {
    /* This has to be nonpaged, as e4_note_write accesses it from the completion of a write at
     * DISPATCH_LEVEL. */
    e4_ccb* ccb = e4_zalloc(NonPagedPoolNx, sizeof(e4_ccb));
    if (ccb) {
        ccb->type = E4_NODE_CCB;
        InitializeListHead(&ccb->list);
    }
    return ccb;
}

/* Sets the name of a new handle. The CCB takes ownership of buf. */
void e4_ccb_set_name(e4_ccb* ccb, WCHAR* buf, USHORT len, USHORT max) {
    USHORT n = len / sizeof(WCHAR), i = n;

    ccb->name.Buffer = buf;
    ccb->name.Length = len;
    ccb->name.MaximumLength = max;
    while (i > 0 && buf[i - 1] != L'\\')
        i--;
    ccb->dot_name = e4_is_dot_name(buf + i, n - i);
}

/* Adds a new handle to those of the volume and the file. Returns false if somebody has locked the
 * volume since the open began. They hold vcb->resource while they check that there are no handles. */
bool e4_ccb_attach(e4_ccb* ccb, e4_fcb* fcb) {
    e4_vcb* vcb = fcb->vcb;
    bool locked;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    locked = (vcb->flags & VCB_LOCKED) != 0;
    if (!locked) {
        ccb->vcb = vcb;
        ccb->fcb = fcb;
        InsertTailList(&vcb->ccbs, &ccb->list);
        InsertTailList(&e4_file_of(fcb)->ccbs, &ccb->of_file);
        InterlockedIncrement(&vcb->open_handles);
    }
    ExReleaseResourceLite(&vcb->resource);
    if (!locked)
        e4_note_directory(e4_file_of(fcb), ccb->parent);
    return !locked;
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
