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

ULONG e4_reparse_tag(uint16_t mode) {
    switch (mode & E4_S_IFMT) {
    case E4_S_IFLNK: return IO_REPARSE_TAG_SYMLINK;
    case E4_S_IFIFO: return 0x80000024;     /* IO_REPARSE_TAG_LX_FIFO */
    case E4_S_IFCHR: return 0x80000025;     /* IO_REPARSE_TAG_LX_CHR */
    case E4_S_IFBLK: return 0x80000026;     /* IO_REPARSE_TAG_LX_BLK */
    case E4_S_IFSOCK: return 0x80000023;    /* IO_REPARSE_TAG_AF_UNIX */
    default: return 0;
    }
}

ULONG e4_file_attributes(const struct e4_attr* a, PCUNICODE_STRING name, bool readonly_vol) {
    ULONG r = 0;
    unsigned type = a->mode & E4_S_IFMT;

    UNREFERENCED_PARAMETER(readonly_vol);
    if (type == E4_S_IFDIR)
        r |= FILE_ATTRIBUTE_DIRECTORY;
    if (e4_reparse_tag(a->mode))
        r |= FILE_ATTRIBUTE_REPARSE_POINT;
    if (!(a->mode & 0222) && type != E4_S_IFLNK)
        r |= FILE_ATTRIBUTE_READONLY;
    if (a->flags & E4_IMMUTABLE_FL)
        r |= FILE_ATTRIBUTE_READONLY;
    if (name && name->Length >= 2 * sizeof(WCHAR) && name->Buffer[0] == L'.' &&
        !(name->Length == 2 * sizeof(WCHAR) && name->Buffer[1] == L'.'))
        r |= FILE_ATTRIBUTE_HIDDEN;
    if (type == E4_S_IFREG && a->alloc_bytes < a->size)
        r |= FILE_ATTRIBUTE_SPARSE_FILE;
    if (!r)
        r = FILE_ATTRIBUTE_ARCHIVE;
    else if (type == E4_S_IFREG && !(r & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SPARSE_FILE)))
        r |= FILE_ATTRIBUTE_ARCHIVE;
    return r;
}

static e4_fcb* fcb_alloc(e4_vcb* vcb) {
    e4_fcb* fcb = e4_zalloc(NonPagedPoolNx, sizeof(e4_fcb));
    if (!fcb)
        return NULL;
    fcb->type = E4_NODE_FCB;
    fcb->vcb = vcb;
    fcb->refs = 1;
    ExInitializeResourceLite(&fcb->main);
    ExInitializeResourceLite(&fcb->paging);
    ExInitializeFastMutex(&fcb->header_mutex);
    fcb->header.NodeTypeCode = (CSHORT)0x4534;
    fcb->header.NodeByteSize = sizeof(e4_fcb);
    fcb->header.Resource = &fcb->main;
    fcb->header.PagingIoResource = &fcb->paging;
    fcb->header.IsFastIoPossible = FastIoIsPossible;
    FsRtlSetupAdvancedHeader(&fcb->header, &fcb->header_mutex);
    FsRtlInitializeFileLock(&fcb->lock, NULL, NULL);
    FsRtlInitializeOplock(&fcb->oplock);
    return fcb;
}

static void fcb_free(e4_fcb* fcb) {
    FsRtlUninitializeFileLock(&fcb->lock);
    FsRtlUninitializeOplock(&fcb->oplock);
    FsRtlTeardownPerStreamContexts(&fcb->header);
    if (fcb->inode)
        e4_iput(fcb->inode);
    ExDeleteResourceLite(&fcb->main);
    ExDeleteResourceLite(&fcb->paging);
    e4_free(fcb);
}

void e4_fcb_refresh(e4_fcb* fcb) {
    if (!fcb->inode)
        return;
    e4_getattr(fcb->inode, &fcb->attr);
    fcb->is_dir = (fcb->attr.mode & E4_S_IFMT) == E4_S_IFDIR;
    if (!fcb->is_dir) {
        uint64_t alloc = (fcb->attr.size + fcb->vcb->block_size - 1) & ~(uint64_t)(fcb->vcb->block_size - 1);
        fcb->header.AllocationSize.QuadPart = (LONGLONG)alloc;
        fcb->header.FileSize.QuadPart = (LONGLONG)fcb->attr.size;
        fcb->header.ValidDataLength.QuadPart = (LONGLONG)fcb->attr.size;
    }
}

/* the FCB of inode ino, referenced; vcb->resource must not be held */
NTSTATUS e4_fcb_get(e4_vcb* vcb, uint32_t ino, e4_fcb** out) {
    e4_fcb* fcb;
    struct e4_inode* inode;
    LIST_ENTRY* le;
    int err;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (le = vcb->fcbs.Flink; le != &vcb->fcbs; le = le->Flink) {
        fcb = CONTAINING_RECORD(le, e4_fcb, list);
        if (!fcb->is_volume && fcb->ino == ino) {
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
    InsertTailList(&vcb->fcbs, &fcb->list);
    ExReleaseResourceLite(&vcb->resource);
    *out = fcb;
    return STATUS_SUCCESS;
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

void e4_fcb_ref(e4_fcb* fcb) {
    ExAcquireResourceExclusiveLite(&fcb->vcb->resource, TRUE);
    fcb->refs++;
    ExReleaseResourceLite(&fcb->vcb->resource);
}

void e4_fcb_put(e4_fcb* fcb) {
    e4_vcb* vcb = fcb->vcb;
    bool last;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    last = --fcb->refs == 0;
    if (last)
        RemoveEntryList(&fcb->list);
    ExReleaseResourceLite(&vcb->resource);
    if (last)
        fcb_free(fcb);
}

e4_ccb* e4_ccb_new(void) {
    e4_ccb* ccb = e4_zalloc(PagedPool, sizeof(e4_ccb));
    if (ccb)
        ccb->type = E4_NODE_CCB;
    return ccb;
}

void e4_ccb_free(e4_ccb* ccb) {
    if (!ccb)
        return;
    e4_free(ccb->name.Buffer);
    e4_free(ccb->pattern.Buffer);
    e4_free(ccb);
}
