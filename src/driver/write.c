/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_WRITE, IRP_MJ_FLUSH_BUFFERS, changing the size of files, and the commit thread.
 *
 * A cached write immediately allocates any holes as unwritten extents, so that if the volume is
 * full or the quota exceeded it's the write that fails, and not the lazy writer. It then
 * increases the size seen by Windows and copies the data into the cache. Later, paging writes
 * from the cache or memory manager write the data to these blocks using the core. This marks the
 * extents as written and updates the size on disk in the same transaction. Until then the blocks
 * read as zeroes, so a crash never exposes old data.
 *
 * Files with block maps (as in ext2 and ext3) can't have unwritten extents. The paging write
 * allocates their blocks or, if the volume is low on space, the cached write allocates and
 * zeroes them (alloc_holes).
 *
 * Non-cached writes go directly to the core. */

#include "winext4.h"
#include "ondisk.h"

static NTSTATUS core_status(int err) {
    switch (err) {
    case E4_ERR_NOSPC: return STATUS_DISK_FULL;
    case E4_ERR_DQUOT: return STATUS_QUOTA_EXCEEDED;
    case E4_ERR_FBIG: return STATUS_FILE_TOO_LARGE;
    }
    return e4_status(err);
}

/* Returns the maximum file size, which is 2^32 blocks. For block maps it's really 2^32 - 1, but
 * this is only a quick check, and the core refuses anything else. */
static uint64_t max_size(e4_vcb* vcb) {
    return ((uint64_t)1 << 32) * vcb->block_size - vcb->block_size;
}

/* Whether [off, off + len) contains holes, for which the cache would have to allocate blocks. */
static bool has_holes(struct e4_inode* in, uint32_t bbits, uint64_t off, uint64_t len) {
    uint64_t lb = off >> bbits, end = (off + len - 1) >> bbits;
    while (lb <= end) {
        struct e4_map m;
        if (e4_bmap(in, (uint32_t)lb, (uint32_t)min(end - lb + 1, (uint64_t)0x7FFFFFFF), &m) || m.len == 0)
            return true;
        if (m.kind == E4_MAP_HOLE)
            return true;
        lb += m.len;
    }
    return false;
}

/* Preallocating [off, end) has failed. Free any blocks that we did get past the end of the file,
 * as otherwise nobody could use them for as long as the file exists. Called with main held
 * exclusively. */
void e4_undo_prealloc(e4_fcb* fcb, uint64_t off, uint64_t end) {
    uint64_t mask = fcb->vcb->block_size - 1;
    uint64_t used = max(fcb->attr.size, (uint64_t)fcb->header.FileSize.QuadPart);
    uint64_t from = max(max(off & ~mask, (used + mask) & ~mask), fcb->prealloc_end);

    end = (end + mask) & ~mask;
    if (from >= end)
        return;
    e4_ilock_excl(fcb->inode);
    e4_fallocate(fcb->inode, from, end - from, E4_FALLOC_PUNCH | E4_FALLOC_KEEP_SIZE);
    e4_iunlock(fcb->inode);
    /* this also frees blocks that were already there, so a write mustn't rely on them */
    if (fcb->alloc_valid_end > from)
        fcb->alloc_valid_end = from;
}

/* Allocates blocks for holes in the range of a cached write. The inode has to be locked
 * exclusively. */
static int alloc_holes(e4_fcb* fcb, uint64_t off, ULONG len) {
    struct e4_inode* in = fcb->inode;
    int err = e4_fallocate(in, off, len, E4_FALLOC_KEEP_SIZE);
    struct e4_statfs st;
    struct e4_attr attr;

    if (err != E4_ERR_UNSUPP)
        return err;
    /* Block maps can't have unwritten blocks, so the paging write has to allocate them. This is
     * safe as long as the volume has more free space than twice the size of the memory. If not,
     * allocate the blocks now and zero them. Once we've told the program that its data has been
     * written, there's no way to report that the disk is full. */
    e4_statfs(fcb->vcb->fs, &st);
    if (st.avail_blocks * st.block_size / PAGE_SIZE > 2ULL * SharedUserData->NumberOfPhysicalPages)
        return err;
    e4_getattr(in, &attr);
    err = e4_fallocate(in, off, len, E4_FALLOC_MAPPED);
    if (err && err != E4_ERR_UNSUPP)
        e4_truncate(in, attr.size);
    return err;
}

/* Allocates the blocks for a cached write as unwritten extents, before accepting its data. */
static NTSTATUS prealloc(e4_fcb* fcb, uint64_t off, ULONG len) {
    struct e4_inode* in = fcb->inode;
    uint64_t end = off + len;
    uint32_t bbits = e4_block_bits(fcb->vcb);
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    if (end <= fcb->alloc_valid_end)
        return STATUS_SUCCESS;

    /* There can't be anything past the size on disk and the preallocated end. */
    if (off < max(fcb->attr.size, fcb->prealloc_end)) {
        e4_ilock_shared(in);
        bool holes = has_holes(in, bbits, off, len);
        e4_iunlock(in);
        if (!holes) {
            if (off <= fcb->alloc_valid_end)
                fcb->alloc_valid_end = end;
            return STATUS_SUCCESS;
        }
    }

    e4_ilock_excl(in);
    err = alloc_holes(fcb, off, len);
    if (err && err != E4_ERR_UNSUPP)
        Status = core_status(err);
    else if (!err && off <= fcb->alloc_valid_end)
        fcb->alloc_valid_end = end;
    e4_iunlock(in);
    if (!NT_SUCCESS(Status))
        e4_undo_prealloc(fcb, off, end);
    return Status;
}

/* A write has failed after extending the inode. Truncate it back to the size known by Windows.
 * Called with main held exclusively. */
static void cut_to_size(e4_fcb* fcb) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    struct e4_attr attr;

    e4_ilock_excl(fcb->inode);
    e4_getattr(fcb->inode, &attr);
    if (attr.size > size)
        e4_truncate(fcb->inode, size);
    e4_iunlock(fcb->inode);
}

/* Like e4_write, but returns an error if not everything was written. e4_write treats a partial
 * write as a success. */
static int write_all(struct e4_inode* in, uint64_t off, const uint8_t* buf, size_t len) {
    while (len) {
        size_t done = 0;
        int err = e4_write(in, off, buf, len, &done);

        if (err || !done)
            return err ? err : E4_ERR_IO;
        off += done;
        buf += done;
        len -= done;
    }
    return 0;
}

/* The file is growing from old to at least upto. Its cached page at old might contain bytes past
 * the old end, either because it used to be larger or because of writes to a mapping. These have
 * to read as zeroes now. Pages that are completely past the old end aren't an issue, as we never
 * kept them or the cache has purged them. */
static void zero_cached_tail(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t old, uint64_t upto) {
    LARGE_INTEGER s, e;
    uint64_t page_end = (old + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);

    if (!(old & (PAGE_SIZE - 1)) || !fcb->sop.SharedCacheMap || upto <= old)
        return;
    s.QuadPart = (LONGLONG)old;
    e.QuadPart = (LONGLONG)min(upto, page_end);
    __try {
        CcZeroData(fo, &s, &e, TRUE);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        WARN("zeroing past the end of inode %u failed: %08lx\n", fcb->ino, GetExceptionCode());
    }
}

/* Called before the size changes from eof, in either direction. Writes the page containing eof
 * to disk, which excludes anything past the end as paging writes stop there. It's then removed
 * from memory, so that the next read gets the core's zeroes past the end. This only needs the
 * data section, as there might not be a cache map if the file was mapped or its handles are
 * closed. from_page_on, for shrinking, also removes everything after that page. Returns false if
 * the page is still mapped by a program. */
static bool drop_eof_page(e4_fcb* fcb, uint64_t eof, bool from_page_on) {
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER s;

    if (!fcb->sop.DataSectionObject)
        return true;
    if (!(eof & (PAGE_SIZE - 1)) && !from_page_on)
        return true;
    s.QuadPart = (LONGLONG)(eof & ~(uint64_t)(PAGE_SIZE - 1));
    if (eof & (PAGE_SIZE - 1)) {
        CcFlushCache(&fcb->sop, &s, PAGE_SIZE, &iosb);
        if (!NT_SUCCESS(iosb.Status))
            return false;
    }
    return CcPurgeCacheSection(&fcb->sop, &s, from_page_on ? 0 : PAGE_SIZE, FALSE) != FALSE;
}

/* Finds the extents for overwriting whole blocks in place, within the size on disk. The caller
 * holds e4_ilock_shared(fcb->inode). Returns STATUS_SUCCESS and sets *out_nruns if all of them
 * are E4_MAP_DATA, and STATUS_NOT_SUPPORTED if they aren't. If there are more than max_runs this
 * returns STATUS_BUFFER_OVERFLOW, and the caller uses the synchronous write_inplace_mdl. */
static NTSTATUS collect_write_runs(e4_vcb* vcb, e4_fcb* fcb, uint64_t off, ULONG len, e4_io_run* runs, ULONG max_runs,
                                   ULONG* out_nruns, bool allow_unwritten, bool* unwritten) {
    uint32_t bs = vcb->block_size;
    uint32_t bbits = e4_block_bits(vcb);
    struct e4_attr attr;
    uint32_t total_blocks = len >> bbits;
    uint32_t cur = (uint32_t)(off >> bbits);
    uint32_t rem = total_blocks;
    ULONG nruns = 0, pos = 0;
    int err;

    if ((off & (bs - 1)) || (len & (bs - 1)) || !total_blocks)
        return STATUS_NOT_SUPPORTED;
    if (vcb->flags & VCB_READONLY)      /* dismounting waits for anybody who has got past this */
        return STATUS_MEDIA_WRITE_PROTECTED;
    e4_getattr(fcb->inode, &attr);
    if ((attr.flags & (E4_INLINE_DATA_FL | E4_APPEND_FL | E4_IMMUTABLE_FL | E4_VERITY_FL)) || attr.encrypted ||
        off > attr.size || len > attr.size - off)
        return STATUS_NOT_SUPPORTED;

    while (rem) {
        struct e4_map m;
        err = e4_bmap(fcb->inode, cur, rem, &m);
        if (err)
            return core_status(err);
        if (m.kind == E4_MAP_UNWRITTEN && allow_unwritten && m.len) {
            *unwritten = true;
        } else if (m.kind != E4_MAP_DATA || m.len == 0) {
            /* for files with extents, we need to allocate blocks first (fill_direct) */
            return (attr.flags & E4_EXTENTS_FL) && m.kind != E4_MAP_DATA ? STATUS_MORE_PROCESSING_REQUIRED
                                                                         : STATUS_NOT_SUPPORTED;
        }
        uint32_t step = min(m.len, rem);
        ULONG bytes = step << bbits;
        uint64_t doff = m.pblk << bbits;
        ULONG moff = pos;
        while (bytes) {
            if (nruns >= max_runs)
                return STATUS_BUFFER_OVERFLOW;
            ULONG chunk = min(bytes, (ULONG)E4_IO_CHUNK);
            runs[nruns].disk_off = doff;
            runs[nruns].mdl_off = moff;
            runs[nruns].len = chunk;
            nruns++;
            doff += chunk;
            moff += chunk;
            bytes -= chunk;
        }
        pos += step << bbits;
        cur += step;
        rem -= step;
    }
    *out_nruns = nruns;
    return STATUS_SUCCESS;
}

/* Overwrites blocks in place directly from an MDL, without taking the lock again. All blocks
 * have to be E4_MAP_DATA and within the inode's size on disk. If not, this returns
 * STATUS_NOT_SUPPORTED, and the caller uses e4_write instead. The caller holds
 * e4_ilock_shared(fcb->inode). */
static NTSTATUS write_inplace_mdl(e4_vcb* vcb, e4_fcb* fcb, uint64_t off, PMDL mdl, ULONG len) {
    uint32_t bs = vcb->block_size;
    uint32_t bbits = e4_block_bits(vcb);
    struct e4_attr attr;
    struct e4_map first;
    uint32_t total_blocks = len >> bbits;
    uint32_t lblk = (uint32_t)(off >> bbits);
    int err;

    if ((off & (bs - 1)) || (len & (bs - 1)) || !total_blocks)
        return STATUS_NOT_SUPPORTED;
    if (vcb->flags & VCB_READONLY)      /* dismounting waits for anybody who has got past this */
        return STATUS_MEDIA_WRITE_PROTECTED;
    e4_getattr(fcb->inode, &attr);
    if ((attr.flags & (E4_INLINE_DATA_FL | E4_APPEND_FL | E4_IMMUTABLE_FL | E4_VERITY_FL)) || attr.encrypted ||
        off > attr.size || len > attr.size - off)
        return STATUS_NOT_SUPPORTED;

    err = e4_bmap(fcb->inode, lblk, total_blocks, &first);
    if (err)
        return core_status(err);
    if (first.kind != E4_MAP_DATA || first.len == 0)
        return STATUS_NOT_SUPPORTED;

    /* Usually, a single extent covers the whole write. */
    if (first.len >= total_blocks)
        return e4_kdev_mdl_io(&vcb->kdev, IRP_MJ_WRITE, first.pblk << bbits, mdl, 0, len);

    /* If there are several, check that all of them are E4_MAP_DATA before writing anything. */
    uint32_t cur = lblk + first.len;
    uint32_t rem = total_blocks - first.len;
    while (rem) {
        struct e4_map m;
        err = e4_bmap(fcb->inode, cur, rem, &m);
        if (err)
            return core_status(err);
        if (m.kind != E4_MAP_DATA || m.len == 0)
            return STATUS_NOT_SUPPORTED;
        uint32_t step = min(m.len, rem);
        cur += step;
        rem -= step;
    }

    NTSTATUS st = e4_kdev_mdl_io(&vcb->kdev, IRP_MJ_WRITE, first.pblk << bbits, mdl, 0, first.len << bbits);
    if (!NT_SUCCESS(st))
        return st;
    ULONG pos = first.len << bbits;
    cur = lblk + first.len;
    rem = total_blocks - first.len;
    while (rem) {
        struct e4_map m;
        err = e4_bmap(fcb->inode, cur, rem, &m);
        if (err)
            return core_status(err);
        uint32_t step = min(m.len, rem);
        ULONG bytes = step << bbits;
        st = e4_kdev_mdl_io(&vcb->kdev, IRP_MJ_WRITE, m.pblk << bbits, mdl, pos, bytes);
        if (!NT_SUCCESS(st))
            return st;
        pos += bytes;
        cur += step;
        rem -= step;
    }
    return STATUS_SUCCESS;
}

/* Paging writes, from the cache manager and memory manager. These consist of whole pages, the
 * last of which can go past the end of the file. */
static NTSTATUS paging_write(e4_fcb* fcb, PIRP Irp, uint64_t off, ULONG len, ULONG_PTR* info) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart;
    uint8_t* buf;
    int err;

    *info = len;
    if (!fcb->inode || off >= size)
        return STATUS_SUCCESS;  /* it was deleted, or this is the rest of the last page */
    if (!Irp->MdlAddress)
        return STATUS_INVALID_PARAMETER;

    ULONG wlen = (ULONG)min((uint64_t)len, size - off);
    if (((off | wlen) & (fcb->vcb->block_size - 1)) == 0) {
        e4_io_run runs[E4_MAX_ASYNC_RUNS];
        ULONG nruns = 0;
        e4_ilock_shared(fcb->inode);
        NTSTATUS rst = collect_write_runs(fcb->vcb, fcb, off, wlen, runs, E4_MAX_ASYNC_RUNS, &nruns, false, NULL);
        if (rst == STATUS_MORE_PROCESSING_REQUIRED)
            rst = STATUS_NOT_SUPPORTED;
        if (NT_SUCCESS(rst)) {
            e4_fcb_async_begin(fcb);
            e4_iunlock(fcb->inode);
            NTSTATUS ast = e4_kdev_mdl_io_async(&fcb->vcb->kdev, fcb, Irp, NULL, IRP_MJ_WRITE, runs, nruns, off, wlen,
                                                len, false, false);
            if (ast == STATUS_PENDING)
                return STATUS_PENDING;
            e4_fcb_async_end(fcb);
            *info = 0;
            return ast;
        }
        NTSTATUS fst = rst == STATUS_BUFFER_OVERFLOW
                           ? write_inplace_mdl(fcb->vcb, fcb, off, Irp->MdlAddress, wlen)
                           : rst;
        e4_iunlock(fcb->inode);
        if (fst != STATUS_NOT_SUPPORTED) {
            if (!NT_SUCCESS(fst))
                *info = 0;
            return fst;
        }
    }

    buf = e4_mdl_address(Irp->MdlAddress);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    e4_ilock_excl(fcb->inode);
    err = write_all(fcb->inode, off, buf, wlen);
    e4_iunlock(fcb->inode);
    if (err) {
        ERR("writing inode %u at %llu failed: %s\n", fcb->ino, (unsigned long long)off, e4_strerror(err));
        *info = 0;
        return core_status(err);
    }
    return STATUS_SUCCESS;
}

/* Handles non-cached writes to blocks that haven't been allocated yet. This happens if a file is
 * extended with SetEndOfFile and then written unbuffered, as CopyFile does with large files.
 * It's done in a worker thread, so that the caller can carry on with its next overlapped writes
 * rather than waiting for this one.
 *
 * We allocate the blocks as unwritten, meaning they read as zeroes for now, write to them
 * without holding the inode's lock, and then mark them as written. The FCB stays locked shared
 * throughout, to keep out truncation, cleanup and cached I/O. If this returns
 * STATUS_NOT_SUPPORTED, the caller has to use the normal path, which also reports errors such as
 * a full disk. */
static NTSTATUS fill_direct(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, uint64_t off, ULONG len) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    e4_io_run runs[E4_MAX_ASYNC_RUNS];
    ULONG nruns = 0, i;
    bool unwritten = false;
    struct e4_attr attr;
    NTSTATUS st = STATUS_NOT_SUPPORTED;
    int err;

    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    e4_oplock_news(fcb, Irp);
    if (!fcb->inode || fcb->sop.DataSectionObject || off > (uint64_t)fcb->header.FileSize.QuadPart ||
        len > (uint64_t)fcb->header.FileSize.QuadPart - off)
        goto out;
    e4_ilock_excl(fcb->inode);
    /* The size on disk can be lower than ours. There's no data after that. */
    e4_getattr(fcb->inode, &attr);
    err = off + len > attr.size ? E4_ERR_RANGE : e4_fallocate(fcb->inode, off, len, E4_FALLOC_KEEP_SIZE);
    e4_iunlock(fcb->inode);
    if (err)
        goto out;
    e4_ilock_shared(fcb->inode);
    st = collect_write_runs(vcb, fcb, off, len, runs, E4_MAX_ASYNC_RUNS, &nruns, true, &unwritten);
    e4_iunlock(fcb->inode);
    if (!NT_SUCCESS(st)) {
        st = STATUS_NOT_SUPPORTED;
        goto out;
    }
    for (i = 0; i < nruns && NT_SUCCESS(st); i++)
        st = e4_kdev_mdl_io(&vcb->kdev, IRP_MJ_WRITE, runs[i].disk_off, Irp->MdlAddress, runs[i].mdl_off, runs[i].len);
    if (NT_SUCCESS(st) && unwritten) {
        e4_ilock_excl(fcb->inode);
        err = e4_mark_written(fcb->inode, off, len);
        e4_iunlock(fcb->inode);
        if (err)
            st = core_status(err);
    }
    if (fcb->sop.DataSectionObject) {
        /* A cached read might have created a cache map in the meantime, as it does so with a
         * shared lock as well. In that case the cache can contain zeroes from the unwritten
         * extents. */
        LARGE_INTEGER loff;
        loff.QuadPart = (LONGLONG)off;
        ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
        (void)CcPurgeCacheSection(&fcb->sop, &loff, len, FALSE);
        ExReleaseResourceLite(&fcb->paging);
    }
    if (NT_SUCCESS(st) && e4_is_through(Irp)) {
        err = e4_sync(vcb->fs);
        if (err)
            st = core_status(err);
    }
    if (NT_SUCCESS(st))
        e4_note_write(fcb, fo);
out:
    ExReleaseResourceLite(&fcb->main);
    return st;
}

struct fill_req {
    PIO_WORKITEM wi;
    e4_vcb* vcb;
    e4_fcb* fcb;
    PIRP Irp;
    uint64_t off;
    ULONG len;
};

static NTSTATUS write_irp(e4_vcb* vcb, PIRP Irp, bool may_post);

static void __stdcall fill_work(PDEVICE_OBJECT dev, PVOID ctx) {
    struct fill_req* q = ctx;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(dev);
    FsRtlEnterFileSystem();
    IoSetTopLevelIrp(q->Irp);
    if (q->vcb->flags & VCB_DISMOUNTED)     /* this happened after it was posted */
        st = STATUS_VOLUME_DISMOUNTED;
    else
        st = fill_direct(q->vcb, q->fcb, q->Irp, q->off, q->len);
    if (st == STATUS_NOT_SUPPORTED)
        (void)write_irp(q->vcb, q->Irp, false);
    else
        e4_complete(q->Irp, st, NT_SUCCESS(st) ? q->len : 0);
    IoSetTopLevelIrp(NULL);
    FsRtlExitFileSystem();
    IoFreeWorkItem(q->wi);
    e4_free(q);
}

/* Passes the write on to fill_work. Returns false if that isn't possible. */
static bool post_fill(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, uint64_t off, ULONG len) {
    struct fill_req* q = e4_alloc(NonPagedPoolNx, sizeof(*q));

    if (!q)
        return false;
    q->wi = IoAllocateWorkItem(vcb->vdo);
    if (!q->wi) {
        e4_free(q);
        return false;
    }
    q->vcb = vcb;
    q->fcb = fcb;
    q->Irp = Irp;
    q->off = off;
    q->len = len;
    IoMarkIrpPending(Irp);
    IoQueueWorkItem(q->wi, fill_work, DelayedWorkQueue, q);
    return true;
}

static NTSTATUS write_posted(e4_vcb* vcb, PIRP Irp) { return write_irp(vcb, Irp, true); }

/* As with e4_fsd_read, if there are already requests in progress, others are sent from worker
 * threads. */
NTSTATUS e4_fsd_write(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = e4_named_stream(Irp);

    if (Irp->Flags & (IRP_PAGING_IO | IRP_NOCACHE)) {
        e4_statistics* s = e4_statistics_here(vcb);

        InterlockedIncrement(&s->writes);
        InterlockedAdd(&s->write_bytes, (LONG)sl->Parameters.Write.Length);
    }
    if (fcb)
        return e4_stream_write(fcb, Irp);
    if (!(sl->MinorFunction & IRP_MN_COMPLETE) && e4_post_direct(vcb, Irp, write_posted))
        return STATUS_PENDING;
    return write_irp(vcb, Irp, true);
}

/* A write request that doesn't come from the memory manager. */

typedef struct {
    e4_vcb* vcb;
    e4_fcb* fcb;
    PFILE_OBJECT fo;
    PIRP Irp;
    LARGE_INTEGER off;
    ULONG len;
    bool nocache;
    bool grew;          /* whether the file has been extended */
    ULONG_PTR done;     /* number of bytes written, to be returned to the caller */
} write_req;

static bool is_at_end(const LARGE_INTEGER* off) { return off->LowPart == FILE_WRITE_TO_END_OF_FILE && off->HighPart == -1; }

static bool is_at_pointer(const LARGE_INTEGER* off) {
    return off->LowPart == FILE_USE_FILE_POINTER_POSITION && off->HighPart == -1;
}

/* For write-through, also flushes the metadata and the device's cache. */
static NTSTATUS sync_through(e4_vcb* vcb, PIRP Irp) {
    int err = e4_is_through(Irp) ? e4_sync(vcb->fs) : 0;

    return err ? core_status(err) : STATUS_SUCCESS;
}

/* The same after a write to the cache. The cache manager only knows about write-through for the
 * handle, and has written the data in that case. If it was only asked for with this request, we
 * have to do that. */
static NTSTATUS sync_cached(e4_vcb* vcb, PIRP Irp, PLARGE_INTEGER off, ULONG len) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    IO_STATUS_BLOCK iosb;

    if (e4_is_through(Irp) && !(fo->Flags & FO_WRITE_THROUGH)) {
        /* if it was appended, off isn't an actual offset */
        CcFlushCache(fo->SectionObjectPointer, off->QuadPart < 0 ? NULL : off, len, &iosb);
        if (!NT_SUCCESS(iosb.Status))
            return iosb.Status;
    }
    return sync_through(vcb, Irp);
}

/* Completes a write for which the caller has filled the cache's pages itself. */
static NTSTATUS complete_mdl(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status = STATUS_SUCCESS;

    /* for a write-through handle this writes the data, which might fail */
    __try {
        CcMdlWriteComplete(sl->FileObject, &sl->Parameters.Write.ByteOffset, Irp->MdlAddress);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
    }
    Irp->MdlAddress = NULL;
    if (NT_SUCCESS(Status))
        Status = sync_cached(vcb, Irp, &sl->Parameters.Write.ByteOffset, sl->Parameters.Write.Length);
    return e4_complete(Irp, Status, 0);
}

static NTSTATUS check_writable(e4_vcb* vcb, e4_fcb* fcb) {
    if (!fcb->inode)
        return STATUS_FILE_DELETED;
    if (vcb->flags & VCB_READONLY)
        return STATUS_MEDIA_WRITE_PROTECTED;
    if ((fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_DEVICE_REQUEST;
    if (fcb->attr.encrypted || (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_VERITY_FL)))
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

/* Updates the state after a successful write. Called with main held. */
static void note_written(write_req* w, uint64_t off) {
    if (w->fo->Flags & FO_SYNCHRONOUS_IO)
        w->fo->CurrentByteOffset.QuadPart = (LONGLONG)(off + w->done);
    e4_note_write(w->fcb, w->fo);
    if (w->grew)
        w->fo->Flags |= FO_FILE_SIZE_CHANGED;
}

/* Overwrites whole existing blocks of a file that isn't cached, bypassing the cache. This uses
 * shared locks and the caller's buffer, and doesn't need a journal commit, so any number of
 * these can run at the same time. STATUS_NOT_SUPPORTED means that the caller has to use the
 * normal path. For STATUS_PENDING the request gets completed elsewhere, and might no longer
 * exist. */
static NTSTATUS overwrite_direct(write_req* w, bool may_post) {
    e4_fcb* fcb = w->fcb;
    LARGE_INTEGER at = w->off;
    e4_io_run runs[E4_MAX_ASYNC_RUNS];
    ULONG nruns = 0;
    NTSTATUS Status = STATUS_BUFFER_OVERFLOW;
    uint64_t off, size;

    if (!w->nocache || !w->Irp->MdlAddress || is_at_end(&at) || (fcb->attr.flags & E4_APPEND_FL))
        return STATUS_NOT_SUPPORTED;
    if (is_at_pointer(&at))
        at = w->fo->CurrentByteOffset;
    off = (uint64_t)at.QuadPart;
    if (at.QuadPart < 0 || ((off | w->len) & (w->vcb->block_size - 1)))
        return STATUS_NOT_SUPPORTED;

    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    e4_oplock_news(fcb, w->Irp);
    size = (uint64_t)fcb->header.FileSize.QuadPart;
    if (fcb->sop.DataSectionObject || (fcb->attr.flags & E4_INLINE_DATA_FL) || off > size || w->len > size - off) {
        ExReleaseResourceLite(&fcb->main);
        return STATUS_NOT_SUPPORTED;
    }

    e4_ilock_shared(fcb->inode);
    if (!(w->fo->Flags & FO_SYNCHRONOUS_IO) && !e4_is_through(w->Irp))
        Status = collect_write_runs(w->vcb, fcb, off, w->len, runs, E4_MAX_ASYNC_RUNS, &nruns, false, NULL);
    if (NT_SUCCESS(Status)) {
        e4_fcb_async_begin(fcb);
        e4_iunlock(fcb->inode);
        /* do this before sending it, as once it completes the file could be closed and its FCB
         * freed */
        ExReleaseResourceLite(&fcb->main);
        Status = e4_kdev_mdl_io_async(&w->vcb->kdev, fcb, w->Irp, w->fo, IRP_MJ_WRITE, runs, nruns, off, w->len, w->len,
                                      true, false);
        if (Status != STATUS_PENDING)
            e4_fcb_async_end(fcb);
        return Status;
    }
    if (Status == STATUS_MORE_PROCESSING_REQUIRED) { /* we need to allocate blocks */
        e4_iunlock(fcb->inode);
        ExReleaseResourceLite(&fcb->main);
        return may_post && post_fill(w->vcb, fcb, w->Irp, off, w->len) ? STATUS_PENDING : STATUS_NOT_SUPPORTED;
    }
    if (Status == STATUS_BUFFER_OVERFLOW) /* there are too many extents, or the caller is waiting for it anyway */
        Status = write_inplace_mdl(w->vcb, fcb, off, w->Irp->MdlAddress, w->len);
    e4_iunlock(fcb->inode);
    if (NT_SUCCESS(Status))
        Status = sync_through(w->vcb, w->Irp);
    if (NT_SUCCESS(Status)) {
        w->done = w->len;
        note_written(w, off);
    }
    ExReleaseResourceLite(&fcb->main);
    return Status;
}

/* Extends the file to at least end. Called with main held exclusively. This doesn't take the paging
 * lock, as the lazy writer holds it all the while it's writing, and a program that writes a large
 * file spent almost half its time waiting for that. A paging write only reads the size once, and
 * it doesn't matter whether it sees the old or the new one. If we fail, it might have written with a
 * size that isn't valid any more, so wait for it before cutting the file. */
static NTSTATUS grow_to(write_req* w, uint64_t end) {
    NTSTATUS Status;

    if (end <= (uint64_t)w->fcb->header.FileSize.QuadPart)
        return STATUS_SUCCESS;
    Status = e4_fcb_set_size(w->fcb, w->fo, end);
    if (NT_SUCCESS(Status))
        w->grew = true;
    else {
        ExAcquireResourceExclusiveLite(&w->fcb->paging, TRUE);
        cut_to_size(w->fcb);
        ExReleaseResourceLite(&w->fcb->paging);
    }
    return Status;
}

/* Copies the data to the cache, or for MDL writes returns the cache's pages to the caller. If
 * buf is NULL we use the request's own buffer. The cache manager raises an exception if the
 * buffer is invalid or it can't read a page, and we still have to release our locks in that
 * case. */
static NTSTATUS copy_to_cache(write_req* w, void* buf) {
    bool wants_pages = !buf && (IoGetCurrentIrpStackLocation(w->Irp)->MinorFunction & IRP_MN_MDL);
    NTSTATUS Status = STATUS_SUCCESS;

    __try {
        if (wants_pages) {
            CcPrepareMdlWrite(w->fo, &w->off, w->len, &w->Irp->MdlAddress, &w->Irp->IoStatus);
            Status = w->Irp->IoStatus.Status;
            w->done = w->Irp->IoStatus.Information;
        } else {
            if (!buf)
                buf = e4_user_buffer(w->Irp);
            if (!buf)
                Status = STATUS_INSUFFICIENT_RESOURCES;
            else if (!CcCopyWrite(w->fo, &w->off, w->len, TRUE, buf))
                Status = STATUS_UNSUCCESSFUL;
            else
                w->done = w->len;
        }
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Status = GetExceptionCode();
        w->done = 0;
    }
    return Status;
}

static NTSTATUS write_cached(write_req* w) {
    e4_fcb* fcb = w->fcb;
    uint64_t off = (uint64_t)w->off.QuadPart, old = (uint64_t)fcb->header.FileSize.QuadPart;
    /* If there's a gap between the old end and the write, it has to read as zeroes. If the write
     * starts at the old end or before that there's no gap, as it replaces whatever the page
     * contained. Anything past the new end is dealt with when the file grows again. If we
     * dropped the page for these as well, the last page of a log or database journal would be
     * written and read back for every line appended. */
    bool gap = false;
    NTSTATUS Status = prealloc(fcb, off, w->len);

    if (!NT_SUCCESS(Status))
        return Status;
    if (off > old)
        gap = !drop_eof_page(fcb, old, false);
    Status = grow_to(w, off + w->len);
    if (NT_SUCCESS(Status))
        Status = e4_init_cache(fcb, w->fo);
    if (!NT_SUCCESS(Status))
        return Status;
    if (gap)
        zero_cached_tail(fcb, w->fo, old, off);
    Status = copy_to_cache(w, NULL);
    /* If the disk couldn't read the page with the old end, the file mustn't be longer than before,
     * with zeroes where the data should have been. (Windows has already checked the buffer.) */
    if (!NT_SUCCESS(Status) && w->grew && NT_SUCCESS(e4_truncate_file(fcb, w->fo, old)))
        w->grew = false;
    /* the caller fills the pages itself, see complete_mdl */
    if (!NT_SUCCESS(Status) || (IoGetCurrentIrpStackLocation(w->Irp)->MinorFunction & IRP_MN_MDL))
        return Status;
    return sync_cached(w->vcb, w->Irp, &w->off, w->len);
}

/* Writes the cached data in the range to disk and then purges it. *purged is set to false if a
 * program has it mapped. */
static NTSTATUS purge_range(write_req* w, bool* purged) {
    e4_fcb* fcb = w->fcb;
    /* If this is the only handle and it doesn't use the cache, purge the whole file. This also
     * gets rid of the section if somebody else has read the file, such as a virus scanner, so
     * that further writes can use overwrite_direct. */
    bool all = fcb->handles == 1 && !w->fo->PrivateCacheMap;
    PLARGE_INTEGER from = all ? NULL : &w->off;
    ULONG len = all ? 0 : w->len;
    IO_STATUS_BLOCK iosb;

    *purged = true;
    if (!fcb->sop.DataSectionObject)
        return STATUS_SUCCESS;
    CcFlushCache(&fcb->sop, from, len, &iosb);
    if (!NT_SUCCESS(iosb.Status))
        return iosb.Status;
    ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
    *purged = CcPurgeCacheSection(&fcb->sop, from, len, FALSE) != FALSE;
    ExReleaseResourceLite(&fcb->paging);
    if (*purged && all)
        MmForceSectionClosed(&fcb->sop, TRUE);
    return STATUS_SUCCESS;
}

/* A program has the range mapped. So write through the cache and flush it straight away, to keep
 * the mapping and the disk consistent. */
static NTSTATUS write_under_view(write_req* w, void* buf) {
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status = prealloc(w->fcb, (uint64_t)w->off.QuadPart, w->len);

    if (NT_SUCCESS(Status))
        Status = grow_to(w, (uint64_t)w->off.QuadPart + w->len);
    if (NT_SUCCESS(Status))
        Status = e4_init_cache(w->fcb, w->fo);
    if (NT_SUCCESS(Status))
        Status = copy_to_cache(w, buf);
    if (!NT_SUCCESS(Status))
        return Status;
    CcFlushCache(&w->fcb->sop, &w->off, w->len, &iosb);
    return iosb.Status;
}

static NTSTATUS write_to_disk(write_req* w, const uint8_t* buf) {
    int err;

    e4_ilock_excl(w->fcb->inode);
    err = write_all(w->fcb->inode, (uint64_t)w->off.QuadPart, buf, w->len);
    e4_iunlock(w->fcb->inode);
    if (err) {
        cut_to_size(w->fcb);    /* part of it might have been written */
        return core_status(err);
    }
    w->done = w->len;
    return grow_to(w, (uint64_t)w->off.QuadPart + w->len);
}

static NTSTATUS write_uncached(write_req* w) {
    e4_fcb* fcb = w->fcb;
    uint64_t off = (uint64_t)w->off.QuadPart, old = (uint64_t)fcb->header.FileSize.QuadPart;
    NTSTATUS Status;
    uint8_t* buf;
    bool purged;

    if ((off | w->len) & (w->vcb->kdev.sector - 1))
        return STATUS_INVALID_PARAMETER;
    if (off > old && !drop_eof_page(fcb, old, false))
        zero_cached_tail(fcb, w->fo, old, off);
    Status = purge_range(w, &purged);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!w->Irp->MdlAddress)
        return STATUS_INVALID_PARAMETER;
    buf = e4_mdl_address(w->Irp->MdlAddress);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    Status = purged ? write_to_disk(w, buf) : write_under_view(w, buf);
    return NT_SUCCESS(Status) ? sync_through(w->vcb, w->Irp) : Status;
}

/* Does the write. Called with main held exclusively. */
static NTSTATUS write_locked(write_req* w) {
    e4_fcb* fcb = w->fcb;
    NTSTATUS Status;

    /* Only work this out once, so that retrying writes to the same place. Otherwise the data
     * could be appended twice. */
    if (is_at_end(&w->off))
        w->off = fcb->header.FileSize;
    else if (is_at_pointer(&w->off))
        w->off = w->fo->CurrentByteOffset;
    if (w->off.QuadPart < 0)
        return STATUS_INVALID_PARAMETER;
    /* append-only files can only be written to at their end */
    if ((fcb->attr.flags & E4_APPEND_FL) && w->off.QuadPart != fcb->header.FileSize.QuadPart)
        return STATUS_ACCESS_DENIED;
    if ((uint64_t)w->off.QuadPart + w->len > max_size(w->vcb))
        return STATUS_DISK_FULL;
    Status = w->nocache ? write_uncached(w) : write_cached(w);
    if (NT_SUCCESS(Status))
        note_written(w, (uint64_t)w->off.QuadPart);
    return Status;
}

static NTSTATUS write_irp(e4_vcb* vcb, PIRP Irp, bool may_post) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    write_req w = { .vcb = vcb, .Irp = Irp, .fo = sl->FileObject, .off = sl->Parameters.Write.ByteOffset,
                    .len = sl->Parameters.Write.Length, .nocache = (Irp->Flags & IRP_NOCACHE) != 0 };
    e4_fcb* fcb = w.fo ? w.fo->FsContext : NULL;
    NTSTATUS Status;
    ULONG tries = 0;

    if (sl->MinorFunction & IRP_MN_COMPLETE)
        return complete_mdl(vcb, Irp);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (fcb->is_volume)
        return e4_volume_io(vcb, Irp, true);
    w.fcb = fcb;
    Status = check_writable(vcb, fcb);
    if (!NT_SUCCESS(Status) || w.len == 0)
        return e4_complete(Irp, Status, 0);

    if (Irp->Flags & IRP_PAGING_IO) {
        if (w.off.QuadPart < 0)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        Status = paging_write(fcb, Irp, (uint64_t)w.off.QuadPart, w.len, &w.done);
        return Status == STATUS_PENDING ? Status : e4_complete(Irp, Status, w.done);
    }

    Status = e4_oplock_wait(fcb, Irp);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    if (!FsRtlCheckLockForWriteAccess(&fcb->lock, Irp))
        return e4_complete(Irp, STATUS_FILE_LOCK_CONFLICT, 0);

    Status = overwrite_direct(&w, may_post);
    if (Status == STATUS_PENDING)
        return Status;
    if (Status != STATUS_NOT_SUPPORTED)
        return e4_complete(Irp, Status, w.done);

    /* If there are too many dirty pages, wait here for the disk to catch up, without holding any
     * locks. The I/O manager's fast path does the same. Without this, a large copy to a slow
     * disk fills up the memory. */
    if (!w.nocache) {
        e4_count_cached(w.len);
        CcCanIWrite(w.fo, w.len, TRUE, FALSE);
    }
    do {
        w.done = 0;
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        e4_oplock_news(fcb, Irp);
        e4_fcb_async_drain(fcb);
        Status = write_locked(&w);
        e4_fcb_refresh(fcb);
        ExReleaseResourceLite(&fcb->main);
    } while (e4_cant_wait_retry(Status, &tries, fcb->ino, "writing"));
    if (NT_SUCCESS(Status) && !w.nocache && vcb->quick_removal)
        Status = e4_write_behind(fcb, w.fo, (uint64_t)w.off.QuadPart, w.done);
    return e4_complete(Irp, Status, NT_SUCCESS(Status) ? w.done : 0);
}

/* Windows' lazy writer writes the cache to disk while programs go on filling it, but it only looks
 * once a second. With a fast disk, a program that writes a large file has reached the limit for
 * dirty pages long before that and stands still. So wake the lazy writer up after every 32 MiB. */
#define WAKE_AFTER (32 << 20)

static volatile LONG64 cached_bytes;
static volatile LONG waking;

static void __stdcall wake_work(PDEVICE_OBJECT dev, PVOID ctx) {
    UNREFERENCED_PARAMETER(dev);
    IoFreeWorkItem(ctx);
    CcWaitForCurrentLazyWriterActivity();
    InterlockedExchange(&waking, 0);
}

void e4_count_cached(ULONG len) {
    PIO_WORKITEM item;

    if (InterlockedAdd64(&cached_bytes, len) < WAKE_AFTER || InterlockedExchange(&waking, 1))
        return;
    InterlockedExchange64(&cached_bytes, 0);
    item = IoAllocateWorkItem(g_e4.ctldev);
    if (item)
        IoQueueWorkItem(item, wake_work, DelayedWorkQueue, item);
    else
        InterlockedExchange(&waking, 0);
}

/* Called after a cached write to a disk set to quick removal, such as a USB stick, without any
 * locks held. These can be pulled out at any time, so data shouldn't stay in the cache for long.
 * Programs have to wait for each megabyte to be written, and get told if that fails. The rest is
 * written when the file is closed, or by the commit thread within a second (tick_all).
 *
 * This also stops a large copy to a slow stick from filling the cache up to the limit set by
 * Windows. After that everybody writing to the volume has to wait, and creating a small file
 * took more than a minute. Other disks aren't affected by this. */
#define WRITE_BEHIND (1u << 20)

NTSTATUS e4_write_behind(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, uint64_t len) {
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER from;
    uint64_t to;
    bool enough;

    if (!len || fcb->deleted || (fo->Flags & FO_WRITE_THROUGH))
        return STATUS_SUCCESS;
    ExAcquireFastMutex(fcb->header.FastMutex);
    if (!fcb->behind || off < fcb->behind_from)
        fcb->behind_from = off;
    if (!fcb->behind || off + len > fcb->behind_to)
        fcb->behind_to = off + len;
    fcb->behind += len;
    from.QuadPart = (LONGLONG)fcb->behind_from;
    to = fcb->behind_to;
    enough = fcb->behind >= WRITE_BEHIND;
    if (enough)
        fcb->behind = 0;
    ExReleaseFastMutex(fcb->header.FastMutex);
    InterlockedExchange(&fcb->vcb->unwritten, 1);
    if (!enough || !fcb->sop.DataSectionObject)
        return STATUS_SUCCESS;
    if (to - (uint64_t)from.QuadPart < 1u << 31)
        CcFlushCache(&fcb->sop, &from, (ULONG)(to - (uint64_t)from.QuadPart), &iosb);
    else
        CcFlushCache(&fcb->sop, NULL, 0, &iosb);
    if (!NT_SUCCESS(iosb.Status))
        WARN("writing inode %u behind its writer failed: %08lx\n", fcb->ino, iosb.Status);
    return iosb.Status;
}

/* ------------------------------------------------------------------------
 * Size changes, unlinking
 * ------------------------------------------------------------------------ */

/* Used for SetEndOfFile and overwrites. Called with main held exclusively. */
NTSTATUS e4_truncate_file(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size) {
    uint64_t old = (uint64_t)fcb->header.FileSize.QuadPart;
    struct e4_attr attr;
    LARGE_INTEGER ls;
    NTSTATUS Status = STATUS_SUCCESS;
    bool dropped = true;
    int err;

    if (size > max_size(fcb->vcb))
        return STATUS_DISK_FULL;
    ls.QuadPart = (LONGLONG)size;
    if (size < old && !MmCanFileBeTruncated(&fcb->sop, &ls))
        return STATUS_USER_MAPPED_FILE;
    /* When extending, first remove the page with the old end from memory, as it can have data
     * past that. */
    if (size > old)
        dropped = drop_eof_page(fcb, old, false);
    ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
    /* When shrinking, the cache has to release the pages past the new size first. */
    if (size < old) {
        Status = e4_fcb_set_size(fcb, fo, size);
        if (!NT_SUCCESS(Status)) {
            ExReleaseResourceLite(&fcb->paging);
            return Status;
        }
    }
    e4_ilock_excl(fcb->inode);
    e4_fcb_async_drain(fcb);
    e4_getattr(fcb->inode, &attr);
    err = e4_truncate(fcb->inode, size);
    /* The file had cached data in allocated blocks past the size on disk, which hadn't been
     * written yet. That size has just been increased to the new one. Now free the blocks past
     * it. */
    if (!err && size < old && attr.size < size)
        err = e4_truncate(fcb->inode, size);
    e4_iunlock(fcb->inode);
    if (err) {
        Status = core_status(err);
        if (size < old)
            e4_fcb_set_size(fcb, fo, old);
    } else if (size >= old) {
        Status = e4_fcb_set_size(fcb, fo, size);
        if (!NT_SUCCESS(Status)) {
            e4_ilock_excl(fcb->inode);
            e4_truncate(fcb->inode, old);
            e4_iunlock(fcb->inode);
        }
    }
    ExReleaseResourceLite(&fcb->paging);
    if (NT_SUCCESS(Status) && size > old && !dropped)
        zero_cached_tail(fcb, fo, old, size);
    /* When shrinking, nothing past the new end can stay in memory, and the page containing it
     * has to be read again to get zeroes after the end. Purging the cache map doesn't affect the
     * data section if there's no cache map. */
    if (NT_SUCCESS(Status) && size < old)
        drop_eof_page(fcb, size, true);
    /* this is also needed if it failed partway through, or if only blocks past the end were
     * freed */
    if (fcb->alloc_valid_end > size)
        fcb->alloc_valid_end = size;
    if (NT_SUCCESS(Status) && size < old)
        e4_fcb_reserve(fcb, 0);     /* this has been freed as well */
    if (NT_SUCCESS(Status) && size > old)
        fcb->grown_from = min(fcb->grown_from, old);
    else if (fcb->grown_from >= size)
        fcb->grown_from = ~0ULL;
    e4_fcb_refresh(fcb);
    return Status;
}

/* If a program writes to a mapped view, there's no way to tell it that the disk is full. This
 * only comes up when the pages get written, and the data would be lost. NTFS allocates a file's
 * clusters when it's extended. We allocate blocks for cached writes when they happen, and for
 * the part by which a program has extended the file, when it's mapped for writing. Older holes
 * stay as they are, for example in a disk image created on Linux. Called with main held
 * exclusively. */
NTSTATUS e4_alloc_grown(e4_fcb* fcb) {
    uint64_t size = (uint64_t)fcb->header.FileSize.QuadPart, from = fcb->grown_from;
    int err;

    if (from >= size || e4_is_sparse(&fcb->attr) || fcb->is_dir || fcb->is_volume || !fcb->inode || fcb->deleted ||
        (fcb->vcb->flags & VCB_READONLY))
        return STATUS_SUCCESS;
    e4_ilock_excl(fcb->inode);
    err = e4_fallocate(fcb->inode, from, size - from, E4_FALLOC_KEEP_SIZE | E4_FALLOC_MAPPED);
    e4_iunlock(fcb->inode);
    if (!err) {
        fcb->grown_from = ~0ULL;
        if (from <= fcb->alloc_valid_end)
            fcb->alloc_valid_end = max(fcb->alloc_valid_end, size);
    }
    e4_fcb_refresh(fcb);
    /* this is a block map, and the size on disk hasn't been updated yet, so the paging writes
     * allocate the blocks */
    return !err || err == E4_ERR_UNSUPP ? STATUS_SUCCESS : core_status(err);
}

/* Removes one of the names of fcb's inode, given by parent and name. */
NTSTATUS e4_unlink_name(e4_vcb* vcb, e4_fcb* fcb, uint32_t parent, const char* name, unsigned len) {
    struct e4_inode* dir;
    int err;

    if (!parent)
        return STATUS_INVALID_PARAMETER;
    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    err = e4_iget(vcb->fs, parent, &dir);
    if (!err) {
        e4_ilock_excl(dir);
        e4_ilock_excl(fcb->inode);
        err = e4_unlink(dir, name, len, fcb->inode);
        if (!err) {
            e4_ci_cache_del_utf8(vcb, parent, name, len);
            if (fcb->is_dir)
                e4_ci_cache_invalidate(vcb, fcb->ino);
        }
        e4_iunlock(fcb->inode);
        e4_iunlock(dir);
        e4_iput(dir);
    }
    ExReleaseResourceLite(&vcb->ns);
    e4_fcb_refresh(fcb);
    if (err)
        return err == E4_ERR_NOTEMPTY ? STATUS_DIRECTORY_NOT_EMPTY : core_status(err);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Flushing
 * ------------------------------------------------------------------------ */

NTSTATUS e4_flush_file(e4_fcb* fcb) {
    IO_STATUS_BLOCK iosb;

    iosb.Status = STATUS_SUCCESS;
    if (fcb->sop.DataSectionObject || !KeReadStateEvent(&fcb->async_done)) {
        ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
        e4_fcb_async_drain(fcb);
        if (fcb->sop.DataSectionObject)
            CcFlushCache(&fcb->sop, NULL, 0, &iosb);
        ExReleaseResourceLite(&fcb->main);
    }
    return iosb.Status;
}

static bool want_flush(e4_fcb* fcb) { return fcb->sop.DataSectionObject || !KeReadStateEvent(&fcb->async_done); }

static void flush_one(e4_fcb* fcb, void* ctx) {
    NTSTATUS* Status = ctx;
    NTSTATUS s = e4_flush_file(fcb);

    if (!NT_SUCCESS(s) && NT_SUCCESS(*Status))
        *Status = s;
}

/* Writes the cached data of every file and, if commit is set, the metadata. Also flushes the
 * device's cache in that case. */
NTSTATUS e4_flush_volume(e4_vcb* vcb, bool commit) {
    NTSTATUS Status = STATUS_SUCCESS;

    e4_fcb_each(vcb, want_flush, flush_one, &Status);
    if (commit && !(vcb->flags & VCB_READONLY)) {
        int err = e4_sync(vcb->fs);
        if (err && NT_SUCCESS(Status))
            Status = core_status(err);
    }
    return Status;
}

NTSTATUS e4_flush(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    NTSTATUS Status;
    int err;

    /* The volume is locked, and a program such as a format utility has written to it, see e4_volume_io. */
    if ((vcb->flags & VCB_RAW) && fcb && fcb->type == E4_NODE_FCB && fcb->is_volume) {
        err = e4_os_flush(&vcb->kdev);
        return e4_complete(Irp, err ? core_status(err) : STATUS_SUCCESS, 0);
    }
    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (fcb->is_volume)
        return e4_complete(Irp, e4_flush_volume(vcb, true), 0);
    Status = e4_flush_file(fcb);
    if (NT_SUCCESS(Status)) {
        /* Write the metadata and flush the device's cache. Overwriting blocks in place doesn't
         * need a transaction. */
        err = e4_sync(vcb->fs);
        if (err)
            Status = core_status(err);
    }
    return e4_complete(Irp, Status, 0);
}

/* The commit thread. About once a second it calls e4_tick for every writable volume. It also
 * does the commits for disks which can be pulled out at any time, and frees dismounted volumes. */

#define TICK_MS  1000
/* How long to wait before checking again whether a dismounted volume is still in use. We do this up
 * to REAP_FAST times after one has been freed, and then once per tick. */
#define REAP_MS  20
#define REAP_FAST 50    /* see above */
/* For quick removal, how long after a change to commit. Nobody is going to pull out a disk that
 * quickly, and it lets several files being copied share a commit. With a commit for each, it
 * took ten writes to a USB stick per small file. */
#define SOON_MS  100

static KEVENT tick_stop, tick_soon;
static PVOID tick_thread;

static bool is_behind(e4_fcb* fcb) { return fcb->behind != 0; }

static void write_rest(e4_fcb* fcb, void* ctx) {
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(ctx);
    ExAcquireFastMutex(fcb->header.FastMutex);
    fcb->behind = 0;
    ExReleaseFastMutex(fcb->header.FastMutex);
    Status = e4_flush_file(fcb);
    /* It's still in the cache, so anybody flushing or closing the file gets told about this. */
    if (!NT_SUCCESS(Status))
        WARN("writing inode %u failed: %08lx\n", fcb->ino, Status);
}

static void tick_all(void) {
    e4_vcb* vcb;

    /* Don't hold any locks here, as a volume can take a long time when freed blocks are being
     * trimmed. */
    for (vcb = e4_vcb_next(NULL); vcb; vcb = e4_vcb_next(vcb)) {
        bool written = false;
        int err = 0;

        if (!vcb->kdev.override_verify) {
            bool lost;

            FsRtlEnterFileSystem();
            lost = e4_medium_lost(vcb);
            FsRtlExitFileSystem();
            if (lost)
                continue;
        }
        if (vcb->flags & (VCB_DISMOUNTED | VCB_READONLY | VCB_LOCKED | VCB_SHUTDOWN))
            continue;
        FsRtlEnterFileSystem();
        e4_purge_unlinked(vcb);
        /* It could be gone at any time, so also write the data of files that are still open. */
        if (vcb->quick_removal) {
            InterlockedExchange(&vcb->commit_soon, 0);
            written = InterlockedExchange(&vcb->unwritten, 0);
            if (written)
                e4_fcb_each(vcb, is_behind, write_rest, NULL);
            if (written || e4_commit_pending(vcb->fs))
                err = e4_sync(vcb->fs);
        }
        if (!err) /* do this every time, as while files are being copied there's always something to commit */
            err = e4_tick(vcb->fs);
        FsRtlExitFileSystem();
        /* this can also be because an operation failed, in which case there's nothing to commit
         * and no error to report */
        if (e4_readonly(vcb->fs)) {
            ERR("the volume went read-only%s%s\n", err ? ": " : "", err ? e4_strerror(err) : "");
            e4_vcb_set(vcb, VCB_READONLY);
        }
    }
}

void e4_commit_soon(e4_vcb* vcb) {
    if (!vcb->commit_soon && !InterlockedExchange(&vcb->commit_soon, 1))
        KeSetEvent(&tick_soon, IO_NO_INCREMENT, FALSE);
}

static void __stdcall tick_main(PVOID ctx) {
    PVOID events[3] = { &tick_stop, &g_e4.reap, &tick_soon };
    ULONGLONG next = KeQueryInterruptTime() + TICK_MS * 10000ULL;
    ULONG fast = 0;

    UNREFERENCED_PARAMETER(ctx);
    for (;;) {
        ULONGLONG now = KeQueryInterruptTime();
        LARGE_INTEGER timeout;
        NTSTATUS Status;

        timeout.QuadPart = now >= next ? 0 : -(LONGLONG)(next - now);
        if (fast && timeout.QuadPart < -REAP_MS * 10000LL)
            timeout.QuadPart = -REAP_MS * 10000LL;
        Status = KeWaitForMultipleObjects(3, events, WaitAny, Executive, KernelMode, FALSE, &timeout, NULL);
        if (Status == STATUS_WAIT_0)
            break;
        if (Status == STATUS_WAIT_2) {
            next = min(next, KeQueryInterruptTime() + SOON_MS * 10000ULL);
            continue;
        }
        if (Status == STATUS_WAIT_1)
            fast = REAP_FAST;
        else if (fast)
            fast--;
        if (!e4_reap())
            fast = 0;
        if (KeQueryInterruptTime() >= next) {
            tick_all();
            next = KeQueryInterruptTime() + TICK_MS * 10000ULL;
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

void e4_tick_start(void) {
    HANDLE h;
    NTSTATUS Status;

    KeInitializeEvent(&tick_stop, NotificationEvent, FALSE);
    KeInitializeEvent(&tick_soon, SynchronizationEvent, FALSE);
    Status = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, tick_main, NULL);
    if (!NT_SUCCESS(Status)) {
        ERR("commit thread: %08lx\n", Status);
        return;
    }
    ObReferenceObjectByHandle(h, THREAD_ALL_ACCESS, NULL, KernelMode, &tick_thread, NULL);
    ZwClose(h);
}

void e4_tick_stop(void) {
    if (!tick_thread)
        return;
    KeSetEvent(&tick_stop, IO_NO_INCREMENT, FALSE);
    KeWaitForSingleObject(tick_thread, Executive, KernelMode, FALSE, NULL);
    ObDereferenceObject(tick_thread);
    tick_thread = NULL;
}
