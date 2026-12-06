/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Reparse points: symlinks and the WSL special files.
 *
 * A relative symlink becomes IO_REPARSE_TAG_SYMLINK with SYMLINK_FLAG_RELATIVE ('/' →
 * '\', components through the name policy), which Windows follows. WSL's convention for
 * Windows drives maps /mnt/<letter>/... to an absolute symlink to <LETTER>:\... (both
 * ways). Any other absolute target means nothing outside Linux' namespace, so it becomes
 * IO_REPARSE_TAG_LX_SYMLINK (version 2, UTF-8 target), which WSL understands and Windows
 * doesn't follow. FIFOs, sockets and device nodes get the WSL tags with no data.
 *
 * Setting a symlink reparse point (CreateSymbolicLink) turns the empty file into a
 * symlink with the reverse mapping. */

#include "winext4.h"
#include "ondisk.h"

#define MAX_TARGET 4096

/* /mnt/c or /mnt/c/...: the drive letter's offset of the rest, else 0 */
static size_t drive_target(const char* t, size_t tlen) {
    if (tlen < 6 || RtlCompareMemory(t, "/mnt/", 5) != 5)
        return 0;
    if (!((t[5] >= 'a' && t[5] <= 'z') || (t[5] >= 'A' && t[5] <= 'Z')))
        return 0;
    if (tlen > 6 && t[6] != '/')
        return 0;
    return 6;
}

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

    if (drive_target(t, tlen)) {
        /* \??\C:\rest as the substitute name, C:\rest as the print name */
        WCHAR* w = NULL;
        USHORT wb = 0, pb;
        size_t rest = 6;

        while (rest < tlen && t[rest] == '/')
            rest++;
        if (rest < tlen) {
            Status = relative_target(t + rest, tlen - rest, &w, &wb);
            if (!NT_SUCCESS(Status)) {
                e4_free(t);
                return Status;
            }
        }
        pb = (USHORT)(3 * sizeof(WCHAR) + wb);   /* C:\ */
        len = FIELD_OFFSET(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) + 4 * sizeof(WCHAR) + 2 * (ULONG)pb;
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
        rp->SymbolicLinkReparseBuffer.SubstituteNameLength = (USHORT)(4 * sizeof(WCHAR) + pb);
        rp->SymbolicLinkReparseBuffer.PrintNameOffset = (USHORT)(4 * sizeof(WCHAR) + pb);
        rp->SymbolicLinkReparseBuffer.PrintNameLength = pb;
        rp->SymbolicLinkReparseBuffer.Flags = 0;
        {
            WCHAR* s = rp->SymbolicLinkReparseBuffer.PathBuffer;
            WCHAR* p = s + 4 + pb / sizeof(WCHAR);
            WCHAR letter = (WCHAR)(t[5] >= 'a' ? t[5] - 32 : t[5]);

            s[0] = L'\\';
            s[1] = L'?';
            s[2] = L'?';
            s[3] = L'\\';
            s[4] = p[0] = letter;
            s[5] = p[1] = L':';
            s[6] = p[2] = L'\\';
            if (wb) {
                RtlCopyMemory(s + 7, w, wb);
                RtlCopyMemory(p + 3, w, wb);
            }
        }
        e4_free(w);
    } else if (tlen == 0 || t[0] == '/') {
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

/* a Windows path (backslashes) as a Linux one, component by component; prefix is put
 * first */
static NTSTATUS linux_path(const WCHAR* p, USHORT units, const char* prefix, char* out, size_t cap, size_t* olen) {
    size_t n = 0;
    USHORT i = 0;

    while (*prefix && n < cap)
        out[n++] = *prefix++;
    while (i < units) {
        USHORT j = i;
        int r;

        while (j < units && p[j] != L'\\')
            j++;
        if (j > i) {
            if (n && out[n - 1] != '/') {
                if (n >= cap)
                    return STATUS_NAME_TOO_LONG;
                out[n++] = '/';
            }
            if (j - i == 1 && p[i] == L'.') {
                if (n + 1 > cap)
                    return STATUS_NAME_TOO_LONG;
                out[n++] = '.';
            } else if (j - i == 2 && p[i] == L'.' && p[i + 1] == L'.') {
                if (n + 2 > cap)
                    return STATUS_NAME_TOO_LONG;
                out[n++] = '.';
                out[n++] = '.';
            } else {
                r = e4_name_from_utf16((const uint16_t*)p + i, j - i, out + n, (unsigned)(cap - n));
                if (r < 0)
                    return STATUS_OBJECT_NAME_INVALID;
                n += (size_t)r;
            }
        }
        i = j + 1;
    }
    *olen = n;
    return STATUS_SUCCESS;
}

/* FSCTL_SET_REPARSE_POINT with a symlink: the empty file becomes one */
NTSTATUS e4_set_symlink(e4_fcb* fcb, e4_ccb* ccb, const void* data, ULONG len) {
    const REPARSE_DATA_BUFFER* rp = data;
    e4_vcb* vcb = fcb->vcb;
    char* target;
    size_t tlen = 0;
    struct e4_inode* dir;
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    if (len < REPARSE_DATA_BUFFER_HEADER_SIZE || rp->ReparseDataLength > len - REPARSE_DATA_BUFFER_HEADER_SIZE)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if ((fcb->attr.mode & E4_S_IFMT) == E4_S_IFLNK)
        return STATUS_NOT_SUPPORTED;    /* already a symlink */
    if (fcb->is_dir) {
        Status = e4_fsd_dir_empty(fcb->inode);
        if (!NT_SUCCESS(Status))
            return Status;
    } else if ((fcb->attr.mode & E4_S_IFMT) != E4_S_IFREG || fcb->header.FileSize.QuadPart || fcb->attr.size)
        return STATUS_DIRECTORY_NOT_EMPTY;
    if (!ccb->parent)
        return STATUS_INVALID_PARAMETER;
    target = e4_alloc(PagedPool, MAX_TARGET);
    if (!target)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK) {
        const struct {
            USHORT so, sl, po, pl;
            ULONG flags;
        }* h = (const void*)&rp->SymbolicLinkReparseBuffer;
        ULONG room = rp->ReparseDataLength;
        const WCHAR* base = rp->SymbolicLinkReparseBuffer.PathBuffer;
        ULONG fixed = FIELD_OFFSET(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) - REPARSE_DATA_BUFFER_HEADER_SIZE;
        const WCHAR* sub;
        USHORT units;

        if (room < fixed || (ULONG)h->so + h->sl > room - fixed || (h->so | h->sl) & 1 || !h->sl) {
            Status = STATUS_IO_REPARSE_DATA_INVALID;
            goto out;
        }
        sub = (const WCHAR*)((const uint8_t*)base + h->so);
        units = h->sl / sizeof(WCHAR);
        if (h->flags & SYMLINK_FLAG_RELATIVE) {
            if (sub[0] == L'\\') {
                Status = STATUS_NOT_SUPPORTED;  /* relative to the drive's root: no meaning here */
                goto out;
            }
            Status = linux_path(sub, units, "", target, MAX_TARGET, &tlen);
        } else {
            /* \??\C:\... (or C:\...) → /mnt/c/... */
            char prefix[8] = "/mnt/x/";
            if (units >= 4 && sub[0] == L'\\' && sub[1] == L'?' && sub[2] == L'?' && sub[3] == L'\\') {
                sub += 4;
                units -= 4;
            }
            if (units < 2 || sub[1] != L':' || !((sub[0] >= L'A' && sub[0] <= L'Z') || (sub[0] >= L'a' && sub[0] <= L'z'))) {
                Status = STATUS_NOT_SUPPORTED;  /* UNC and volume GUID paths */
                goto out;
            }
            prefix[5] = (char)(sub[0] >= L'a' ? sub[0] : sub[0] + 32);
            Status = linux_path(sub + 2, units - 2, prefix, target, MAX_TARGET, &tlen);
            if (NT_SUCCESS(Status) && tlen > 6 && target[tlen - 1] == '/')
                tlen--;
        }
    } else if (rp->ReparseTag == IO_REPARSE_TAG_LX_SYMLINK_E4) {
        if (rp->ReparseDataLength < 5 || *(const ULONG*)rp->GenericReparseBuffer.DataBuffer != 2) {
            Status = STATUS_IO_REPARSE_DATA_INVALID;
            goto out;
        }
        tlen = rp->ReparseDataLength - 4u;
        if (tlen >= MAX_TARGET) {
            Status = STATUS_NAME_TOO_LONG;
            goto out;
        }
        RtlCopyMemory(target, rp->GenericReparseBuffer.DataBuffer + 4, tlen);
    } else {
        Status = STATUS_IO_REPARSE_TAG_INVALID;
        goto out;
    }
    if (!NT_SUCCESS(Status))
        goto out;
    if (!tlen) {
        Status = STATUS_IO_REPARSE_DATA_INVALID;
        goto out;
    }

    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    err = e4_iget(vcb->fs, ccb->parent, &dir);
    if (!err) {
        bool dir_first = e4_ino(dir) < fcb->ino;
        e4_ilock_excl(dir_first ? dir : fcb->inode);
        e4_ilock_excl(dir_first ? fcb->inode : dir);
        err = e4_make_symlink(dir, ccb->name8, ccb->name8_len, fcb->inode, target, (unsigned)tlen);
        e4_iunlock(fcb->inode);
        e4_iunlock(dir);
        e4_iput(dir);
    }
    ExReleaseResourceLite(&vcb->ns);
    e4_fcb_refresh(fcb);
    if (err)
        Status = err == E4_ERR_NOSPC ? STATUS_DISK_FULL : err == E4_ERR_NAMETOOLONG ? STATUS_NAME_TOO_LONG : e4_status(err);
    else
        e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_ACTION_MODIFIED);
out:
    e4_free(target);
    return Status;
}
