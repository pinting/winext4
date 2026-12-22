/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CLEANUP (the last handle of a file object is closed) and IRP_MJ_CLOSE (the
 * file object goes away). */

#include "winext4.h"

static bool time_is_fresh(const struct e4_time* have, const struct e4_time* now, bool has_nsec) {
    if (!has_nsec)
        return have->sec == now->sec;
    int64_t dsec = have->sec - now->sec;
    if (dsec < -1 || dsec > 1)
        return false;
    int64_t dns = dsec * 1000000000LL + ((int64_t)have->nsec - (int64_t)now->nsec);
    /* Within the same ~15.6 ms KeQuerySystemTime tick (or up to 20 ms ahead when set by
     * e4_os_now's precise clock during e4_create / e4_write). */
    return dns >= -16000000LL && dns <= 20000000LL;
}

/* the last write's time on a handle that wrote (unless it set the times itself) */
static void touch_modified(e4_fcb* fcb, e4_ccb* ccb) {
    struct e4_setattr sa;
    struct e4_time now;
    bool has_nsec = fcb->attr.has_crtime;

    RtlZeroMemory(&sa, sizeof(sa));
    e4_now(&now);
    if ((!ccb || !ccb->user_ctime) && !time_is_fresh(&fcb->attr.ctime, &now, has_nsec)) {
        sa.ctime = now;
        sa.mask |= E4_SET_CTIME;
    }
    if ((!ccb || !ccb->user_mtime) && !time_is_fresh(&fcb->attr.mtime, &now, has_nsec)) {
        sa.mtime = now;
        sa.mask |= E4_SET_MTIME;
    }
    if (!sa.mask)
        return;
    e4_ilock_excl(fcb->inode);
    e4_setattr(fcb->inode, &sa);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
}

/* discards cached data of a deleted file (nothing left to write back) */
static void purge_deleted(e4_fcb* fcb, PFILE_OBJECT fo) {
    if (!fcb->is_dir && fcb->sop.DataSectionObject) {
        LARGE_INTEGER zero = { 0 };
        ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
        if (MmCanFileBeTruncated(&fcb->sop, &zero)) {
            e4_fcb_set_size(fcb, fo, 0);
            CcPurgeCacheSection(&fcb->sop, NULL, 0, FALSE);
        }
        ExReleaseResourceLite(&fcb->paging);
        if (fcb->sop.DataSectionObject)
            InterlockedExchange(&fcb->vcb->unpurged, 1);
    }
}

static bool want_unlinked(e4_fcb* fcb) { return fcb->deleted && !fcb->is_dir && fcb->sop.DataSectionObject; }

static void purge_unlinked(e4_fcb* fcb, void* ctx) {
    UNREFERENCED_PARAMETER(ctx);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    if (!fcb->handles)
        purge_deleted(fcb, NULL);
    ExReleaseResourceLite(&fcb->main);
}

/* A file deleted while it was mapped keeps its data for as long as it is, and one replaced by a rename may be
 * cached. Windows keeps their pages, and with them the file and its blocks, until memory runs short: discard them
 * once nobody uses them any more. */
void e4_purge_unlinked(e4_vcb* vcb) {
    if (InterlockedExchange(&vcb->unpurged, 0))
        e4_fcb_each(vcb, want_unlinked, purge_unlinked, NULL);
}

/* the name goes: if no other handle holds the file, its cache goes first */
static void delete_now(e4_vcb* vcb, e4_fcb* fcb, PFILE_OBJECT fo, e4_ccb* ccb, uint32_t parent,
                       const char* name, unsigned len, bool last_handle) {
    NTSTATUS Status;
    bool last_link = fcb->attr.links <= 1 || fcb->is_dir;

    if (last_link && last_handle)
        purge_deleted(fcb, fo);
    Status = e4_unlink_name(vcb, fcb, parent, name, len);
    if (!NT_SUCCESS(Status)) {
        WARN("deleting inode %u at close failed: %08lx\n", fcb->ino, Status);
        return;
    }
    if (fcb->is_dir || fcb->attr.links == 0)
        fcb->deleted = true;
    if (ccb)
        e4_notify(vcb, &ccb->name, fcb->is_dir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME,
                  FILE_ACTION_REMOVED);
}

NTSTATUS e4_cleanup(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    bool writable = !(vcb->flags & VCB_READONLY), unlinked = false;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_SUCCESS, 0);

    if (ccb && ccb->dasd)
        e4_unlock_on_cleanup(vcb, fo);
    if (fcb->is_dir)
        FsRtlNotifyCleanup(vcb->notify_sync, &vcb->notify_list, ccb);
    else if (!fcb->is_volume)
        FsRtlFastUnlockAll(&fcb->lock, fo, IoGetRequestorProcess(Irp), NULL);

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_fcb_async_drain(fcb);
    /* this handle's oplock goes, or its answer to a break is this */
    if (!fcb->is_dir && !fcb->is_volume) {
        FsRtlCheckOplock(&fcb->oplock, Irp, NULL, NULL, NULL);
        e4_fast_io_update(fcb);
    }
    if (writable && fcb->inode && !fcb->is_volume) {
        if ((fo->Flags & FO_FILE_MODIFIED) && !fcb->deleted) {
            touch_modified(fcb, ccb);
            if (ccb) {
                ULONG filter = FILE_NOTIFY_CHANGE_LAST_WRITE;
                if (fo->Flags & FO_FILE_SIZE_CHANGED)
                    filter |= FILE_NOTIFY_CHANGE_SIZE;
                e4_notify(vcb, &ccb->name, filter, FILE_ACTION_MODIFIED);
            }
        }
        /* delete-on-close becomes the file's delete-pending with this handle's name */
        if (ccb && ccb->delete_on_close && !fcb->delete_pending && ccb->parent) {
            fcb->delete_pending = true;
            fcb->del_parent = ccb->parent;
            fcb->del_len = ccb->name8_len;
            RtlCopyMemory(fcb->del_name, ccb->name8, ccb->name8_len);
        }
        if (ccb && ccb->posix_delete) {
            ccb->posix_delete = false;
            fcb->delete_pending = false;
            delete_now(vcb, fcb, fo, ccb, ccb->parent, ccb->name8, ccb->name8_len, fcb->handles <= 1);
            unlinked = true;
        }
    }
    IoRemoveShareAccess(fo, &fcb->share);
    fcb->handles--;
    if (fcb->handles == 0 && fcb->delete_pending) {
        fcb->delete_pending = false;
        if (writable && !fcb->deleted) {
            delete_now(vcb, fcb, fo, ccb, fcb->del_parent, fcb->del_name, fcb->del_len, true);
            unlinked = true;
        }
    } else if (fcb->handles == 0 && fcb->deleted) {
        purge_deleted(fcb, fo);
    } else if (fcb->handles == 0 && writable && !fcb->is_dir && !fcb->is_volume && fcb->inode && fcb->prealloc_end) {
        uint64_t bs = vcb->block_size;
        uint64_t rounded = ((uint64_t)fcb->header.FileSize.QuadPart + bs - 1) & ~(bs - 1);
        if (fcb->prealloc_end > rounded) {
            e4_ilock_excl(fcb->inode);
            e4_fcb_async_drain(fcb);
            e4_fallocate(fcb->inode, rounded, fcb->prealloc_end - rounded, E4_FALLOC_PUNCH | E4_FALLOC_KEEP_SIZE);
            e4_iunlock(fcb->inode);
            if (fcb->alloc_valid_end > rounded)
                fcb->alloc_valid_end = rounded;
            e4_fcb_refresh(fcb);
        }
        fcb->prealloc_end = 0;
    }
    if (!fcb->is_dir && !fcb->is_volume) {
        LARGE_INTEGER zero = { 0 };
        /* quick removal: the data goes now, while the cache map still exists */
        if (writable && vcb->quick_removal && !fcb->deleted && (fo->Flags & FO_FILE_MODIFIED) &&
            fcb->sop.DataSectionObject) {
            IO_STATUS_BLOCK iosb;
            CcFlushCache(&fcb->sop, NULL, 0, &iosb);
            if (!NT_SUCCESS(iosb.Status))
                WARN("writing inode %u at close failed: %08lx\n", fcb->ino, iosb.Status);
        }
        CcUninitializeCacheMap(fo, (fcb->deleted && fcb->handles == 0) ? &zero : NULL, NULL);
    }
    /* a deleted file's inode goes with its FCB, at the close: requests on it may still run */
    ExReleaseResourceLite(&fcb->main);

    /* a write-through handle: the deletion is on the disk when CloseHandle returns */
    if (unlinked && (fo->Flags & FO_WRITE_THROUGH) && e4_commit_pending(vcb->fs)) {
        int err = e4_commit(vcb->fs);
        if (err)
            WARN("committing a deletion failed: %s\n", e4_strerror(err));
    }
    /* ... and the metadata soon after it, together with what else changes meanwhile */
    if (writable && vcb->quick_removal && vcb->fs && e4_commit_pending(vcb->fs))
        e4_commit_soon(vcb);

    fo->Flags |= FO_CLEANUP_COMPLETE;
    InterlockedDecrement(&vcb->open_handles);
    return e4_complete(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS e4_close(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_SUCCESS, 0);

    fo->FsContext = fo->FsContext2 = NULL;
    e4_ccb_free(ccb);
    e4_fcb_put(fcb);
    e4_complete(Irp, STATUS_SUCCESS, 0);
    /* last: the VCB may be gone then */
    e4_vcb_release(vcb);
    return STATUS_SUCCESS;
}
