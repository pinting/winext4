/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_FILE_SYSTEM_CONTROL from users: volume state (mount.c), reparse points,
 * allocated ranges, retrieval pointers, dirty state. */

#include "winext4.h"
#include "ondisk.h"

/* METHOD_NEITHER buffers are the caller's addresses */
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
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG inlen = sl->Parameters.FileSystemControl.InputBufferLength;
    ULONG outlen = sl->Parameters.FileSystemControl.OutputBufferLength;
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

    size = fcb->attr.size;
    start = (uint64_t)q.FileOffset.QuadPart;
    end = min(size, start + (uint64_t)q.Length.QuadPart);
    Status = STATUS_SUCCESS;

    e4_ilock_shared(fcb->inode);
    if (e4_read_needs_core(fcb->inode)) {
        /* inline data: all of it is "allocated" */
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
            err = e4_bmap(fcb->inode, (uint32_t)lblk, (uint32_t)min(0xFFFFFFFFULL - lblk, (end - pos + bs - 1) / bs), &m);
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
    e4_iunlock(fcb->inode);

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
    ULONG outlen = sl->Parameters.FileSystemControl.OutputBufferLength;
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
    blocks = (fcb->attr.size + bs - 1) / bs;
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
        if (!fcb->inode)
            return e4_complete(Irp, STATUS_NOT_A_REPARSE_POINT, 0);
        Status = e4_get_reparse(fcb, Irp, Irp->AssociatedIrp.SystemBuffer, outlen, &info);
        break;
    case FSCTL_QUERY_ALLOCATED_RANGES:
        if (!fcb->inode)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        Status = allocated_ranges(vcb, fcb, Irp, &info);
        break;
    case FSCTL_GET_RETRIEVAL_POINTERS:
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
    case FSCTL_ALLOW_EXTENDED_DASD_IO:
        Status = STATUS_SUCCESS;
        break;
    case FSCTL_SET_REPARSE_POINT:
    case FSCTL_DELETE_REPARSE_POINT:
    case FSCTL_SET_SPARSE:
    case FSCTL_SET_ZERO_DATA:
    case FSCTL_MARK_HANDLE:
        Status = (vcb->flags & VCB_READONLY) ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_NOT_IMPLEMENTED;
        break;
    default:
        /* oplocks are not granted (until writing works), object IDs and the rest don't exist */
        Status = STATUS_INVALID_DEVICE_REQUEST;
    }
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? info : 0);
}
