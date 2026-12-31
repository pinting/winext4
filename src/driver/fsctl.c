/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_FILE_SYSTEM_CONTROL from programs: the volume's state (mount.c), reparse points,
 * allocated ranges, retrieval pointers and the dirty state. */

#include "winext4.h"
#include "ondisk.h"

/* maximum amount to return at once, after which the caller gets told that there's more data */
#define MAX_RANGES_OUT (1u << 20)

/* For METHOD_NEITHER, the buffers are at addresses supplied by the caller. */
static NTSTATUS neither_in(PIRP Irp, void* user, ULONG len, void* copy) {
    NTSTATUS Status = STATUS_SUCCESS;

    __try {
        if (Irp->RequestorMode != KernelMode)
            ProbeForRead(user, len, 1);
        RtlCopyMemory(copy, user, len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
    }
    return Status;
}

static NTSTATUS neither_out(PIRP Irp, void* user, const void* data, ULONG len) {
    NTSTATUS Status = STATUS_SUCCESS;

    __try {
        if (Irp->RequestorMode != KernelMode)
            ProbeForWrite(user, len, 1);
        RtlCopyMemory(user, data, len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
    }
    return Status;
}

static NTSTATUS allocated_ranges(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, ULONG_PTR* info) {
    struct e4_inode* in = e4_file_of(fcb)->inode;
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG inlen = sl->Parameters.FileSystemControl.InputBufferLength;
    ULONG outlen = min(sl->Parameters.FileSystemControl.OutputBufferLength, MAX_RANGES_OUT);
    FILE_ALLOCATED_RANGE_BUFFER q, *out;
    ULONG max = outlen / sizeof(FILE_ALLOCATED_RANGE_BUFFER), n = 0;
    uint64_t start, end, bs = vcb->block_size, size;
    NTSTATUS Status;
    int err = 0;

    *info = 0;
    if (inlen < sizeof(q))
        return STATUS_INVALID_PARAMETER;
    Status = neither_in(Irp, sl->Parameters.FileSystemControl.Type3InputBuffer, sizeof(q), &q);
    if (!NT_SUCCESS(Status))
        return Status;
    if (q.FileOffset.QuadPart < 0 || q.Length.QuadPart < 0 || q.FileOffset.QuadPart > MAXLONGLONG - q.Length.QuadPart)
        return STATUS_INVALID_PARAMETER;
    if (fcb->is_dir)
        return STATUS_INVALID_PARAMETER;
    if (max == 0)
        return STATUS_BUFFER_TOO_SMALL;
    out = e4_alloc(PagedPool, max * sizeof(*out));
    if (!out)
        return STATUS_INSUFFICIENT_RESOURCES;

    /* There can be data without blocks, for block maps or if it was written through a mapping.
     * Don't report these as holes, as a program copying the file might only copy the ranges
     * returned here. */
    if (!(vcb->flags & VCB_READONLY) && !fcb->base && fcb->alloc_valid_end < (uint64_t)fcb->header.FileSize.QuadPart) {
        Status = e4_flush_file(fcb);
        if (!NT_SUCCESS(Status)) {
            e4_free(out);
            return Status;
        }
    }
    size = (uint64_t)fcb->header.FileSize.QuadPart;
    start = (uint64_t)q.FileOffset.QuadPart;
    end = min(size, start + (uint64_t)q.Length.QuadPart);
    Status = STATUS_SUCCESS;

    e4_ilock_shared(in);
    if (fcb->base || e4_read_needs_core(in)) {
        /* For inline data and named streams, everything counts as allocated. */
        if (start < end) {
            out[0].FileOffset.QuadPart = (LONGLONG)start;
            out[0].Length.QuadPart = (LONGLONG)(end - start);
            n = 1;
        }
    } else {
        uint64_t pos = start / bs * bs;

        while (pos < end) {
            struct e4_map m;
            uint64_t lblk = pos / bs, a, b;

            if (lblk > 0xFFFFFFFFULL)
                break;
            err = e4_bmap(in, (uint32_t)lblk, (uint32_t)min(0xFFFFFFFFULL - lblk, (end - pos + bs - 1) / bs), &m);
            if (err || m.len == 0)
                break;
            a = max(start, (uint64_t)m.lblk * bs);
            b = min(end, ((uint64_t)m.lblk + m.len) * bs);
            if (m.kind != E4_MAP_HOLE && a < b) {
                if (n && (uint64_t)(out[n - 1].FileOffset.QuadPart + out[n - 1].Length.QuadPart) == a)
                    out[n - 1].Length.QuadPart += (LONGLONG)(b - a);
                else if (n == max) {
                    Status = STATUS_BUFFER_OVERFLOW;
                    break;
                } else {
                    out[n].FileOffset.QuadPart = (LONGLONG)a;
                    out[n].Length.QuadPart = (LONGLONG)(b - a);
                    n++;
                }
            }
            pos = ((uint64_t)m.lblk + m.len) * bs;
        }
    }
    e4_iunlock(in);

    if (err)
        Status = e4_status(err);
    if (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) {
        NTSTATUS s2 = neither_out(Irp, Irp->UserBuffer, out, n * sizeof(*out));
        if (!NT_SUCCESS(s2))
            Status = s2;
        else
            *info = n * sizeof(*out);
    }
    e4_free(out);
    return Status;
}

static NTSTATUS retrieval_pointers(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, ULONG_PTR* info) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG inlen = sl->Parameters.FileSystemControl.InputBufferLength;
    ULONG outlen = min(sl->Parameters.FileSystemControl.OutputBufferLength, MAX_RANGES_OUT);
    STARTING_VCN_INPUT_BUFFER in;
    RETRIEVAL_POINTERS_BUFFER* out;
    ULONG max, n = 0, need;
    uint64_t vcn, blocks, bs = vcb->block_size;
    NTSTATUS Status;
    int err = 0;

    *info = 0;
    if (inlen < sizeof(in) || outlen < sizeof(RETRIEVAL_POINTERS_BUFFER))
        return inlen < sizeof(in) ? STATUS_INVALID_PARAMETER : STATUS_BUFFER_TOO_SMALL;
    Status = neither_in(Irp, sl->Parameters.FileSystemControl.Type3InputBuffer, sizeof(in), &in);
    if (!NT_SUCCESS(Status))
        return Status;
    if (fcb->is_dir || fcb->is_volume || in.StartingVcn.QuadPart < 0)
        return STATUS_INVALID_PARAMETER;
    blocks = ((uint64_t)fcb->header.FileSize.QuadPart + bs - 1) / bs;
    vcn = (uint64_t)in.StartingVcn.QuadPart;
    if (vcn >= blocks)
        return STATUS_END_OF_FILE;
    max = (outlen - FIELD_OFFSET(RETRIEVAL_POINTERS_BUFFER, Extents)) / sizeof(out->Extents[0]);
    out = e4_zalloc(PagedPool, outlen);
    if (!out)
        return STATUS_INSUFFICIENT_RESOURCES;
    out->StartingVcn.QuadPart = (LONGLONG)vcn;

    e4_ilock_shared(fcb->inode);
    if (e4_read_needs_core(fcb->inode))
        Status = STATUS_INVALID_PARAMETER;
    else {
        while (vcn < blocks) {
            struct e4_map m;
            LONGLONG lcn;

            if (vcn > 0xFFFFFFFFULL)
                break;
            err = e4_bmap(fcb->inode, (uint32_t)vcn, (uint32_t)min(blocks - vcn, 0x7FFFFFFFULL), &m);
            if (err || m.len == 0)
                break;
            lcn = m.kind == E4_MAP_HOLE ? -1 : (LONGLONG)m.pblk;
            if (n && lcn == -1 && out->Extents[n - 1].Lcn.QuadPart == -1)
                out->Extents[n - 1].NextVcn.QuadPart = (LONGLONG)min(blocks, (uint64_t)m.lblk + m.len);
            else if (n == max) {
                Status = STATUS_BUFFER_OVERFLOW;
                break;
            } else {
                out->Extents[n].Lcn.QuadPart = lcn;
                out->Extents[n].NextVcn.QuadPart = (LONGLONG)min(blocks, (uint64_t)m.lblk + m.len);
                n++;
            }
            vcn = (uint64_t)m.lblk + m.len;
        }
    }
    e4_iunlock(fcb->inode);

    if (err)
        Status = e4_status(err);
    out->ExtentCount = n;
    need = FIELD_OFFSET(RETRIEVAL_POINTERS_BUFFER, Extents) + n * sizeof(out->Extents[0]);
    if (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) {
        NTSTATUS s2 = neither_out(Irp, Irp->UserBuffer, out, need);
        if (!NT_SUCCESS(s2))
            Status = s2;
        else
            *info = need;
    }
    e4_free(out);
    return Status;
}

/* Whether nobody else has locked any of the range, for changes that aren't IRP_MJ_WRITE */
bool e4_may_change_range(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t start, uint64_t end) {
    LARGE_INTEGER off = { .QuadPart = (LONGLONG)start }, len = { .QuadPart = (LONGLONG)(end - start) };

    return FsRtlFastCheckLockForWrite(&fcb->lock, &off, &len, 0, fo, PsGetCurrentProcess());
}

/* FSCTL_SET_ZERO_DATA. Frees whole blocks in the range, and zeroes the rest. */
static NTSTATUS zero_data(e4_fcb* fcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    FILE_ZERO_DATA_INFORMATION* z = Irp->AssociatedIrp.SystemBuffer;
    uint64_t start, end, size;
    LARGE_INTEGER off;
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    if (sl->Parameters.FileSystemControl.InputBufferLength < sizeof(*z) || !z)
        return STATUS_INVALID_PARAMETER;
    if (z->FileOffset.QuadPart < 0 || z->BeyondFinalZero.QuadPart < z->FileOffset.QuadPart)
        return STATUS_INVALID_PARAMETER;
    if (fcb->base)
        return e4_stream_zero(fcb, Irp, (uint64_t)z->FileOffset.QuadPart, (uint64_t)z->BeyondFinalZero.QuadPart);
    if (fcb->is_dir || (fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG)
        return STATUS_INVALID_PARAMETER;
    if (fcb->attr.flags & (E4_IMMUTABLE_FL | E4_APPEND_FL))
        return STATUS_ACCESS_DENIED;

    Status = e4_oplock_wait(fcb, Irp);
    if (!NT_SUCCESS(Status))
        return Status;
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    e4_oplock_news(fcb, Irp);
    size = (uint64_t)fcb->header.FileSize.QuadPart;
    start = (uint64_t)z->FileOffset.QuadPart;
    end = min((uint64_t)z->BeyondFinalZero.QuadPart, size);
    if (start < end && !e4_may_change_range(fcb, sl->FileObject, start, end)) {
        Status = STATUS_FILE_LOCK_CONFLICT;
    } else if (start < end) {
        /* First write out the cached data in the range and purge it. */
        if (fcb->sop.DataSectionObject) {
            Status = e4_flush_cache(fcb, NULL, 0);
            if (NT_SUCCESS(Status)) {
                uint64_t p = start;
                ExAcquireResourceExclusiveLite(&fcb->paging, TRUE);
                while (p < end) {
                    ULONG chunk = (ULONG)min(end - p, (uint64_t)0xFFFFF000);
                    off.QuadPart = (LONGLONG)p;
                    if (!CcPurgeCacheSection(&fcb->sop, &off, chunk, FALSE)) {
                        Status = STATUS_USER_MAPPED_FILE;
                        break;
                    }
                    p += chunk;
                }
                ExReleaseResourceLite(&fcb->paging);
            }
        }
        if (NT_SUCCESS(Status)) {
            e4_ilock_excl(fcb->inode);
            e4_fcb_async_drain(fcb);
            err = e4_fallocate(fcb->inode, start, end - start, E4_FALLOC_PUNCH | E4_FALLOC_KEEP_SIZE);
            e4_iunlock(fcb->inode);
            if (fcb->alloc_valid_end > start)
                fcb->alloc_valid_end = start;
            if (err)
                Status = err == E4_ERR_NOSPC ? STATUS_DISK_FULL : e4_status(err);
        }
        e4_fcb_refresh(fcb);
        if (NT_SUCCESS(Status) && fcb->attr.alloc_bytes < (uint64_t)fcb->header.FileSize.QuadPart)
            fcb->sparse = true;
    }
    ExReleaseResourceLite(&fcb->main);
    if (NT_SUCCESS(Status))
        e4_note_write(fcb, sl->FileObject);
    return Status;
}

/* size of each entry, which has to be a multiple of 64 */
#define STATISTICS_SIZE ((sizeof(FILESYSTEM_STATISTICS) + sizeof(FAT_STATISTICS) + 63) & ~63u)

/* FSCTL_FILESYSTEM_GET_STATISTICS. Returns as many entries as fit, one for each processor. There
 * are only types for Microsoft's own filesystems, so we use FAT, whose specific part is the
 * shortest. We leave that as zeroes. */
static NTSTATUS get_statistics(e4_vcb* vcb, void* out, ULONG room, ULONG_PTR* written) {
    ULONG entries = min(KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), E4_STATISTICS), all = entries * STATISTICS_SIZE;
    uint8_t* list;

    if (!out || room < sizeof(FILESYSTEM_STATISTICS))
        return STATUS_BUFFER_TOO_SMALL;
    list = e4_zalloc(PagedPool, all);
    if (!list)
        return STATUS_INSUFFICIENT_RESOURCES;
    for (ULONG i = 0; i < entries; i++) {
        FILESYSTEM_STATISTICS* s = (FILESYSTEM_STATISTICS*)(list + i * STATISTICS_SIZE);
        const e4_statistics* from = &vcb->statistics[i];

        s->FileSystemType = FILESYSTEM_STATISTICS_TYPE_FAT;
        s->Version = 1;
        s->SizeOfCompleteStructure = STATISTICS_SIZE;
        s->UserFileReads = s->UserDiskReads = (ULONG)from->reads;
        s->UserFileReadBytes = (ULONG)from->read_bytes;
        s->UserFileWrites = s->UserDiskWrites = (ULONG)from->writes;
        s->UserFileWriteBytes = (ULONG)from->write_bytes;
    }
    *written = min(room, all);
    RtlCopyMemory(out, list, *written);
    e4_free(list);
    return room < all ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* Requests that change a file. These all fail if the volume is read-only. A handle to a stream
 * works as well as one to the file. */
static NTSTATUS change_by_fsctl(e4_vcb* vcb, e4_fcb* fcb, PIRP Irp, ULONG code) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG inlen = sl->Parameters.FileSystemControl.InputBufferLength;
    ULONG outlen = sl->Parameters.FileSystemControl.OutputBufferLength;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    e4_ccb* ccb = sl->FileObject->FsContext2;
    e4_fcb* file = e4_file_of(fcb);
    bool sparse = true;
    NTSTATUS Status;

    if (vcb->flags & VCB_READONLY)
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (code == FSCTL_SET_ZERO_DATA)
        return file->inode ? zero_data(fcb, Irp) : STATUS_INVALID_PARAMETER;
    if (code == FSCTL_SET_SPARSE) {
        if (fcb->base)          /* a stream never has any holes, whatever its attributes are */
            return STATUS_SUCCESS;
        if (fcb->is_dir || !fcb->inode || (inlen && (inlen < sizeof(FILE_SET_SPARSE_BUFFER) || !buf)))
            return STATUS_INVALID_PARAMETER;
        if (ccb && !(ccb->granted & (FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)))
            return STATUS_ACCESS_DENIED;
        if (inlen)
            sparse = ((FILE_SET_SPARSE_BUFFER*)buf)->SetSparse != FALSE;
    } else {
        if (outlen)
            return STATUS_INVALID_PARAMETER;
        if (!file->inode || !ccb)
            return code == FSCTL_SET_REPARSE_POINT ? STATUS_INVALID_PARAMETER : STATUS_NOT_A_REPARSE_POINT;
    }

    ExAcquireResourceExclusiveLite(&file->main, TRUE);
    if (code == FSCTL_SET_REPARSE_POINT)
        Status = e4_set_reparse(file, ccb, file != fcb, buf, inlen);
    else if (code == FSCTL_DELETE_REPARSE_POINT)
        Status = e4_delete_reparse(file, ccb, buf, inlen);
    else {
        /* Any file can have holes on ext4, so we only need to store the attribute. */
        Status = e4_keep_sparse(file, ccb && ccb->dot_name, sparse);
        if (NT_SUCCESS(Status))
            file->sparse = sparse;
    }
    ExReleaseResourceLite(&file->main);
    return Status;
}

NTSTATUS e4_user_fsctl(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sl->Parameters.FileSystemControl.FsControlCode;
    ULONG outlen = sl->Parameters.FileSystemControl.OutputBufferLength;
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    ULONG_PTR info = 0;
    NTSTATUS Status;
    bool handled;

    Status = e4_volume_fsctl(vcb, Irp, code, &handled);
    if (handled)
        return e4_complete(Irp, Status, 0);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    switch (code) {
    case FSCTL_GET_REPARSE_POINT:
        if (sl->Parameters.FileSystemControl.InputBufferLength)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (!outlen || !Irp->AssociatedIrp.SystemBuffer)
            return e4_complete(Irp, STATUS_INVALID_USER_BUFFER, 0);
        if (!e4_file_of(fcb)->inode)
            return e4_complete(Irp, STATUS_NOT_A_REPARSE_POINT, 0);
        Status = e4_get_reparse(e4_file_of(fcb), Irp, Irp->AssociatedIrp.SystemBuffer, outlen, &info);
        break;
    case FSCTL_QUERY_ALLOCATED_RANGES:
        if (!e4_file_of(fcb)->inode)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        Status = allocated_ranges(vcb, fcb, Irp, &info);
        break;
    case FSCTL_GET_RETRIEVAL_POINTERS:
        if (fcb->base)  /* on NTFS, the data of small files doesn't have clusters either */
            return e4_complete(Irp, STATUS_END_OF_FILE, 0);
        if (!fcb->inode)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        Status = retrieval_pointers(vcb, fcb, Irp, &info);
        break;
    case FSCTL_IS_VOLUME_DIRTY:
        if (outlen < sizeof(ULONG) || !Irp->AssociatedIrp.SystemBuffer)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        *(ULONG*)Irp->AssociatedIrp.SystemBuffer = 0;
        info = sizeof(ULONG);
        Status = STATUS_SUCCESS;
        break;
    case FSCTL_CREATE_OR_GET_OBJECT_ID:
    case FSCTL_GET_OBJECT_ID:
    case FSCTL_SET_OBJECT_ID:
    case FSCTL_SET_OBJECT_ID_EXTENDED:
    case FSCTL_DELETE_OBJECT_ID:
        Status = e4_object_id_fsctl(Irp, &info);
        break;
    case FSCTL_FILESYSTEM_GET_STATISTICS:
        Status = get_statistics(vcb, Irp->AssociatedIrp.SystemBuffer, outlen, &info);
        break;
    case FSCTL_ALLOW_EXTENDED_DASD_IO:
        Status = STATUS_SUCCESS;
        break;
    case FSCTL_SET_REPARSE_POINT:
    case FSCTL_DELETE_REPARSE_POINT:
    case FSCTL_SET_SPARSE:
    case FSCTL_SET_ZERO_DATA:
        Status = change_by_fsctl(vcb, fcb, Irp, code);
        /* For a write-through handle, the change has to be on disk before we return. */
        if (Status == STATUS_SUCCESS && (sl->FileObject->Flags & FO_WRITE_THROUGH)) {
            int err = e4_sync(vcb->fs);
            if (err)
                Status = e4_status(err);
        }
        break;
    case FSCTL_MARK_HANDLE:
        Status = STATUS_SUCCESS;
        break;
    case FSCTL_REQUEST_OPLOCK:
    case FSCTL_REQUEST_OPLOCK_LEVEL_1:
    case FSCTL_REQUEST_OPLOCK_LEVEL_2:
    case FSCTL_REQUEST_BATCH_OPLOCK:
    case FSCTL_REQUEST_FILTER_OPLOCK:
    case FSCTL_OPLOCK_BREAK_ACKNOWLEDGE:
    case FSCTL_OPLOCK_BREAK_ACK_NO_2:
    case FSCTL_OPBATCH_ACK_CLOSE_PENDING:
    case FSCTL_OPLOCK_BREAK_NOTIFY:
        return e4_oplock_fsctl(fcb, Irp);
    default:
        Status = STATUS_INVALID_DEVICE_REQUEST;
    }
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? info : 0);
}
