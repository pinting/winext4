/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CLEANUP, sent when the last handle of a file object is closed, and IRP_MJ_CLOSE, sent
 * when the file object goes away. */

#include "winext4.h"
#include "ondisk.h"

/* Discards a deleted file's cached data, as there's no need to write it. */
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

/* Frees the blocks of a deleted file as soon as nobody has it open, as programs expect to see
 * the free space straight away. The inode is freed along with its FCB when the file object is
 * closed, and Windows can keep that for several seconds. */
static void free_deleted(e4_fcb* fcb, PFILE_OBJECT fo) {
    purge_deleted(fcb, fo);
    if (fcb->is_dir || fcb->is_volume || !fcb->inode || (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG ||
        (fcb->vcb->flags & VCB_READONLY))
        return;
    e4_fcb_refresh(fcb);
    if (fcb->attr.alloc_bytes) {
        NTSTATUS Status = e4_truncate_file(fcb, fo, 0); /* if this fails, closing the file object does it */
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

/* If a file is deleted while it's mapped, or replaced by a rename while it's cached, Windows
 * holds on to its pages until memory runs low. The file and its blocks can't be freed until
 * then. So discard them once nobody is using them any more. */
void e4_purge_unlinked(e4_vcb* vcb) {
    if (InterlockedExchange(&vcb->unpurged, 0))
        e4_fcb_each(vcb, want_unlinked, purge_unlinked, NULL);
}

/* Deletes the handle's name. We keep the cached data until this has succeeded. If a rename has
 * put another file in its place, this file might still have other names. */
static void delete_name(e4_vcb* vcb, e4_fcb* file, e4_ccb* ccb) {
    UNICODE_STRING path = e4_file_path(ccb);
    NTSTATUS Status;

    Status = e4_unlink_name(vcb, file, ccb->parent, ccb->name8, ccb->name8_len);
    if (!NT_SUCCESS(Status)) {
        e4_name_stays(file, ccb);
        /* a rename has replaced it */
        if (Status != STATUS_MEDIA_WRITE_PROTECTED && Status != STATUS_OBJECT_NAME_NOT_FOUND)
            WARN("deleting inode %u at close failed: %08lx\n", file->ino, Status);
        return;
    }
    e4_name_gone(file, ccb);
    if (file->is_dir || file->attr.links == 0)
        file->deleted = true;
    e4_notify(vcb, &path, file->is_dir ? FILE_NOTIFY_CHANGE_DIR_NAME : FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_REMOVED);
}

/* Called when a handle to the file (fo) or one of its streams (fo is NULL) has been closed, and
 * is no longer included in the count. If the name is to be deleted and this was the last handle
 * using it, delete it. If this was the last handle to a deleted file, free its data. Returns
 * true if a name was deleted. Called with main held exclusively. */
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

/* Commits what was done through the handle, if somebody is relying on that. */
static NTSTATUS finish_cleanup(e4_vcb* vcb, PIRP Irp, bool unlinked) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    /* For a write-through handle, the deletion has to be on disk before CloseHandle returns. */
    if (unlinked && (fo->Flags & FO_WRITE_THROUGH) && e4_commit_pending(vcb->fs)) {
        int err = e4_commit(vcb->fs);
        if (err)
            WARN("committing a deletion failed: %s\n", e4_strerror(err));
    }
    /* For quick removal, write the metadata shortly after the data, together with any other
     * changes made in the meantime. */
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
    /* Drop this handle's oplock. If the oplock was being broken, this counts as the
     * acknowledgement. */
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
        /* For quick removal, write the data now, while the cache map still exists. */
        if (writable && vcb->quick_removal && !fcb->deleted && (fo->Flags & FO_FILE_MODIFIED) &&
            fcb->sop.DataSectionObject) {
            IO_STATUS_BLOCK iosb;
            CcFlushCache(&fcb->sop, NULL, 0, &iosb);
            if (!NT_SUCCESS(iosb.Status))
                WARN("writing inode %u at close failed: %08lx\n", fcb->ino, iosb.Status);
        }
        CcUninitializeCacheMap(fo, (fcb->deleted && fcb->handles == 0) ? &zero : NULL, NULL);
    }
    /* A deleted file's inode is freed along with its FCB when the file object is closed, as
     * there might still be requests using it. */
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
    /* do this last, as the VCB might no longer exist afterwards */
    e4_vcb_release(vcb);
    return STATUS_SUCCESS;
}
