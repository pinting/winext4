/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CLEANUP (the last handle of a file object is closed) and IRP_MJ_CLOSE (the
 * file object goes away). */

#include "winext4.h"
#include "ondisk.h"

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

/* The blocks of a deleted file that nobody has open go at once, as programs expect that look for free space next.
 * The inode goes with its FCB, at the close: Windows may keep a file object of the file for seconds. */
static void free_deleted(e4_fcb* fcb, PFILE_OBJECT fo) {
    purge_deleted(fcb, fo);
    if (fcb->is_dir || fcb->is_volume || !fcb->inode || (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG ||
        (fcb->vcb->flags & VCB_READONLY))
        return;
    e4_fcb_refresh(fcb);
    if (fcb->attr.alloc_bytes) {
        NTSTATUS Status = e4_truncate_file(fcb, fo, 0); /* (what fails is done at the close) */
        if (!NT_SUCCESS(Status))
            WARN("freeing deleted inode %u: %08lx, %llu bytes, size %llu\n", fcb->ino, Status, fcb->attr.alloc_bytes,
                 fcb->header.FileSize.QuadPart);
    }
}

static bool want_unlinked(e4_fcb* fcb) { return fcb->deleted && fcb->inode && !fcb->is_dir && fcb->sop.DataSectionObject; }

static void purge_unlinked(e4_fcb* fcb, void* ctx) {
    UNREFERENCED_PARAMETER(ctx);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    if (e4_unused(fcb))
        free_deleted(fcb, NULL);
    ExReleaseResourceLite(&fcb->main);
}

/* A file deleted while it was mapped keeps its data for as long as it is, and one replaced by a rename may be
 * cached. Windows keeps their pages, and with them the file and its blocks, until memory runs short: discard them
 * once nobody uses them any more. */
void e4_purge_unlinked(e4_vcb* vcb) {
    if (InterlockedExchange(&vcb->unpurged, 0))
        e4_fcb_each(vcb, want_unlinked, purge_unlinked, NULL);
}

/* The name of the handle goes. (What's cached stays until that has worked: if a rename has put another file in its place,
 * this one may live on by its other names.) */
static void delete_name(e4_vcb* vcb, e4_fcb* file, e4_ccb* ccb) {
    UNICODE_STRING path = e4_file_path(ccb);
    NTSTATUS Status;

    Status = e4_unlink_name(vcb, file, ccb->parent, ccb->name8, ccb->name8_len);
    if (!NT_SUCCESS(Status)) {
        e4_name_stays(file, ccb);
        /* (a rename has replaced it) */
        if (Status != STATUS_MEDIA_WRITE_PROTECTED && Status != STATUS_OBJECT_NAME_NOT_FOUND)
            WARN("deleting inode %u at close failed: %08lx\n", file->ino, Status);
        return;
    }
    e4_name_gone(file, ccb);
    if (file->is_dir || file->attr.links == 0)
        file->deleted = true;
    e4_notify(vcb, &path, file->is_dir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_REMOVED);
}

/* A handle of the file (fo) or of one of its streams (fo NULL) has gone, and doesn't count any more: with the last one
 * by a name that is to be deleted goes that name, and with the last one of all what a deleted file has. Whether a name
 * went; main held exclusively */
bool e4_let_go(e4_vcb* vcb, e4_fcb* file, PFILE_OBJECT fo, e4_ccb* ccb) {
    bool goes;

    if (ccb && ccb->fcb == file && ccb->delete_on_close && ccb->parent)
        e4_name_goes(file, ccb);
    goes = ccb && e4_name_let_go(file, ccb);
    if (goes && ((vcb->flags & VCB_READONLY) || file->deleted)) {
        e4_name_stays(file, ccb);
        goes = false;
    }
    if (goes)
        delete_name(vcb, file, ccb);
    if (file->deleted && e4_unused(file))
        free_deleted(file, fo);
    return goes;
}

/* what the handle's user has done is committed, as far as somebody counts on that */
static NTSTATUS finish_cleanup(e4_vcb* vcb, PIRP Irp, bool unlinked) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    /* a write-through handle: the deletion is on the disk when CloseHandle returns */
    if (unlinked && (fo->Flags & FO_WRITE_THROUGH) && e4_commit_pending(vcb->fs)) {
        int err = e4_commit(vcb->fs);
        if (err)
            WARN("committing a deletion failed: %s\n", e4_strerror(err));
    }
    /* quick removal: the metadata soon after the data, together with what else changes meanwhile */
    if (!(vcb->flags & VCB_READONLY) && vcb->quick_removal && vcb->fs && e4_commit_pending(vcb->fs))
        e4_commit_soon(vcb);

    fo->Flags |= FO_CLEANUP_COMPLETE;
    InterlockedDecrement(&vcb->open_handles);
    return e4_complete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS cleanup_stream(e4_vcb* vcb, PIRP Irp, e4_fcb* fcb, e4_ccb* ccb) {
    e4_fcb* file = fcb->base;
    bool unlinked;

    ExAcquireResourceExclusiveLite(&file->main, TRUE);
    e4_stream_cleanup(fcb, Irp, ccb);
    unlinked = e4_let_go(vcb, file, NULL, ccb) || fcb->deleted;
    ExReleaseResourceLite(&file->main);
    return finish_cleanup(vcb, Irp, unlinked);
}

NTSTATUS e4_cleanup(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    bool writable = !(vcb->flags & VCB_READONLY), unlinked;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_SUCCESS, 0);
    if (ccb)
        ccb->closed = true;
    if (fcb->base)
        return cleanup_stream(vcb, Irp, fcb, ccb);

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
            e4_store_write_time(fcb);
            if (ccb && !ccb->user_attributes)
                e4_keep_archive(fcb, ccb->dot_name);
            if (ccb) {
                ULONG filter = FILE_NOTIFY_CHANGE_LAST_WRITE;
                if (fo->Flags & FO_FILE_SIZE_CHANGED)
                    filter |= FILE_NOTIFY_CHANGE_SIZE;
                e4_notify(vcb, &ccb->name, filter, FILE_ACTION_MODIFIED);
            }
        }
    }
    IoRemoveShareAccess(fo, &fcb->share);
    fcb->handles--;
    unlinked = e4_let_go(vcb, fcb, fo, ccb);
    if (fcb->handles == 0 && fcb->prealloc_end && !fcb->deleted && writable) {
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
        e4_fcb_reserve(fcb, 0);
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

    return finish_cleanup(vcb, Irp, unlinked);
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
