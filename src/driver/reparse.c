/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Reparse points: symlinks and the WSL special files.
 *
 * A relative symlink becomes IO_REPARSE_TAG_SYMLINK with SYMLINK_FLAG_RELATIVE ('/' →
 * '\', components through the name policy), which Windows follows. An absolute target
 * means nothing outside Linux' namespace, so it becomes IO_REPARSE_TAG_LX_SYMLINK
 * (version 2, UTF-8 target), which WSL understands and Windows doesn't follow. FIFOs,
 * sockets and device nodes get the WSL tags with no data. */

#include "winext4.h"
#include "ondisk.h"

#define MAX_TARGET 4096

static NTSTATUS relative_target(const char* t, size_t tlen, WCHAR** out, USHORT* out_bytes) {
    /* each byte becomes at most one UTF-16 unit, plus the separators */
    ULONG cap = (ULONG)tlen + 1;
    WCHAR* w = e4_alloc(PagedPool, cap * sizeof(WCHAR));
    ULONG n = 0;
    size_t i = 0;

    if (!w)
        return STATUS_INSUFFICIENT_RESOURCES;
    while (i < tlen) {
        size_t j = i;
        int r;

        while (j < tlen && t[j] != '/')
            j++;
        if (j > i) {
            if (n)
                w[n++] = L'\\';
            r = e4_name_to_utf16(t + i, (unsigned)(j - i), (uint16_t*)w + n, cap - n);
            if (r < 0) {
                e4_free(w);
                return STATUS_REPARSE_POINT_NOT_RESOLVED;
            }
            n += (ULONG)r;
        }
        i = j + 1;
    }
    if (n * sizeof(WCHAR) > 0x7FF0) {
        e4_free(w);
        return STATUS_NAME_TOO_LONG;
    }
    *out = w;
    *out_bytes = (USHORT)(n * sizeof(WCHAR));
    return STATUS_SUCCESS;
}

/* builds the reparse data of a symlink or special file (pool memory the I/O manager may
 * free: ExAllocatePoolWithTag, not the counted allocator) */
NTSTATUS e4_build_symlink_reparse(e4_fcb* fcb, void** out, ULONG* outlen) {
    PREPARSE_DATA_BUFFER rp;
    ULONG tag = e4_reparse_tag(fcb->attr.mode), len;
    char* t = NULL;
    size_t tlen = 0;
    NTSTATUS Status;
    int err;

    if (!tag)
        return STATUS_NOT_A_REPARSE_POINT;

    if (tag != IO_REPARSE_TAG_SYMLINK) {
        len = REPARSE_DATA_BUFFER_HEADER_SIZE;
        rp = ExAllocatePoolWithTag(PagedPool, len, E4_TAG);
        if (!rp)
            return STATUS_INSUFFICIENT_RESOURCES;
        RtlZeroMemory(rp, len);
        rp->ReparseTag = tag;
        *out = rp;
        *outlen = len;
        return STATUS_SUCCESS;
    }

    t = e4_alloc(PagedPool, MAX_TARGET);
    if (!t)
        return STATUS_INSUFFICIENT_RESOURCES;
    e4_ilock_shared(fcb->inode);
    err = e4_readlink(fcb->inode, t, MAX_TARGET, &tlen);
    e4_iunlock(fcb->inode);
    if (err) {
        e4_free(t);
        return e4_status(err);
    }

    if (tlen == 0 || t[0] == '/') {
        len = REPARSE_DATA_BUFFER_HEADER_SIZE + 4 + (ULONG)tlen;
        rp = ExAllocatePoolWithTag(PagedPool, len, E4_TAG);
        if (!rp) {
            e4_free(t);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlZeroMemory(rp, len);
        rp->ReparseTag = IO_REPARSE_TAG_LX_SYMLINK_E4;
        rp->ReparseDataLength = (USHORT)(4 + tlen);
        *(ULONG*)rp->GenericReparseBuffer.DataBuffer = 2;
        RtlCopyMemory(rp->GenericReparseBuffer.DataBuffer + 4, t, tlen);
    } else {
        WCHAR* w;
        USHORT wb;

        Status = relative_target(t, tlen, &w, &wb);
        if (!NT_SUCCESS(Status)) {
            e4_free(t);
            return Status;
        }
        len = FIELD_OFFSET(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) + 2 * (ULONG)wb;
        rp = ExAllocatePoolWithTag(PagedPool, len, E4_TAG);
        if (!rp) {
            e4_free(w);
            e4_free(t);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlZeroMemory(rp, len);
        rp->ReparseTag = IO_REPARSE_TAG_SYMLINK;
        rp->ReparseDataLength = (USHORT)(len - REPARSE_DATA_BUFFER_HEADER_SIZE);
        rp->SymbolicLinkReparseBuffer.SubstituteNameOffset = 0;
        rp->SymbolicLinkReparseBuffer.SubstituteNameLength = wb;
        rp->SymbolicLinkReparseBuffer.PrintNameOffset = wb;
        rp->SymbolicLinkReparseBuffer.PrintNameLength = wb;
        rp->SymbolicLinkReparseBuffer.Flags = SYMLINK_FLAG_RELATIVE;
        RtlCopyMemory(rp->SymbolicLinkReparseBuffer.PathBuffer, w, wb);
        RtlCopyMemory((uint8_t*)rp->SymbolicLinkReparseBuffer.PathBuffer + wb, w, wb);
        e4_free(w);
    }
    e4_free(t);
    *out = rp;
    *outlen = len;
    return STATUS_SUCCESS;
}

/* FSCTL_GET_REPARSE_POINT */
NTSTATUS e4_get_reparse(e4_fcb* fcb, PIRP Irp, void* out, ULONG outlen, ULONG_PTR* written) {
    void* rp;
    ULONG len;
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(Irp);
    *written = 0;
    if (!fcb->inode)
        return STATUS_INVALID_PARAMETER;
    Status = e4_build_symlink_reparse(fcb, &rp, &len);
    if (!NT_SUCCESS(Status))
        return Status;
    if (outlen < REPARSE_DATA_BUFFER_HEADER_SIZE) {
        ExFreePoolWithTag(rp, E4_TAG);
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (outlen < len) {
        RtlCopyMemory(out, rp, outlen);
        *written = outlen;
        ExFreePoolWithTag(rp, E4_TAG);
        return STATUS_BUFFER_OVERFLOW;
    }
    RtlCopyMemory(out, rp, len);
    *written = len;
    ExFreePoolWithTag(rp, E4_TAG);
    return STATUS_SUCCESS;
}
