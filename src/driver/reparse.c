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
 * symlink with the reverse mapping. If it was a directory, that's noted with the link's attributes.
 *
 * All others (junctions, links to shares, what programs have of their own) mean nothing to Linux: they stay in an
 * extended attribute of the file or empty directory, as they are. */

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

/* whether a and its length are within the data after a header of so many bytes */
static bool is_within(ULONG data, ULONG header, USHORT offset, USHORT length) {
    return data >= header && !((offset | length) & 1) && (ULONG)offset + length <= data - header;
}

/* Whether the I/O manager can be given it: what is on the disk may be from anybody */
/* one that Windows gives out ([MS-FSCC] 2.1.2.1): not 0, 1 or 2, and nothing in the bits that are reserved */
static bool is_tag(ULONG tag) { return tag > 2 && !(tag & 0x0FFF0000); }

static bool is_sound(const REPARSE_DATA_BUFFER* rp, ULONG len) {
    ULONG data;

    if (len < REPARSE_DATA_BUFFER_HEADER_SIZE || len > E4_REPARSE_MAX)
        return false;
    data = rp->ReparseDataLength;
    if (!is_tag(rp->ReparseTag))
        return false;
    if (!IsReparseTagMicrosoft(rp->ReparseTag))
        return len == data + REPARSE_GUID_DATA_BUFFER_HEADER_SIZE;
    if (len != data + REPARSE_DATA_BUFFER_HEADER_SIZE)
        return false;
    if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT)
        return is_within(data, 8, rp->MountPointReparseBuffer.SubstituteNameOffset,
                         rp->MountPointReparseBuffer.SubstituteNameLength) &&
               is_within(data, 8, rp->MountPointReparseBuffer.PrintNameOffset,
                         rp->MountPointReparseBuffer.PrintNameLength) &&
               rp->MountPointReparseBuffer.SubstituteNameLength;
    if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK)
        return is_within(data, 12, rp->SymbolicLinkReparseBuffer.SubstituteNameOffset,
                         rp->SymbolicLinkReparseBuffer.SubstituteNameLength) &&
               is_within(data, 12, rp->SymbolicLinkReparseBuffer.PrintNameOffset,
                         rp->SymbolicLinkReparseBuffer.PrintNameLength) &&
               rp->SymbolicLinkReparseBuffer.SubstituteNameLength;
    return true;
}

static NTSTATUS load_kept(e4_fcb* fcb, void** out, ULONG* outlen) {
    void* rp = ExAllocatePoolWithTag(PagedPool, E4_REPARSE_MAX, E4_TAG);
    size_t len = 0;
    int err;

    if (!rp)
        return STATUS_INSUFFICIENT_RESOURCES;
    e4_ilock_shared(fcb->inode);
    err = e4_xattr_get(fcb->inode, E4_XATTR_INDEX_USER, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1, rp,
                       E4_REPARSE_MAX, &len);
    e4_iunlock(fcb->inode);
    if (err || !is_sound(rp, (ULONG)len)) {
        ExFreePoolWithTag(rp, E4_TAG);
        return err == E4_ERR_NODATA ? STATUS_NOT_A_REPARSE_POINT : err && err != E4_ERR_RANGE ? e4_status(err)
                                                                                               : STATUS_IO_REPARSE_DATA_INVALID;
    }
    *out = rp;
    *outlen = (ULONG)len;
    return STATUS_SUCCESS;
}

/* builds the reparse data of a file (pool memory the I/O manager may
 * free: ExAllocatePoolWithTag, not the counted allocator) */
NTSTATUS e4_build_reparse(e4_fcb* fcb, void** out, ULONG* outlen) {
    PREPARSE_DATA_BUFFER rp;
    ULONG tag = e4_reparse_tag(&fcb->attr), len;
    char* t = NULL;
    size_t tlen = 0;
    NTSTATUS Status;
    int err;

    if (!tag)
        return STATUS_NOT_A_REPARSE_POINT;
    if (fcb->attr.reparse)
        return load_kept(fcb, out, outlen);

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
    Status = e4_build_reparse(fcb, &rp, &len);
    if (!NT_SUCCESS(Status))
        return Status;
    if (outlen < (ULONG)(IsReparseTagMicrosoft(((PREPARSE_DATA_BUFFER)rp)->ReparseTag)
                             ? REPARSE_DATA_BUFFER_HEADER_SIZE : REPARSE_GUID_DATA_BUFFER_HEADER_SIZE)) {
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

/* A symlink that Linux can follow, too: the empty file or directory becomes one. STATUS_NOT_SUPPORTED: Linux can't */
static NTSTATUS make_linux_link(e4_fcb* fcb, e4_ccb* ccb, const void* data, ULONG len) {
    const REPARSE_DATA_BUFFER* rp = data;
    e4_vcb* vcb = fcb->vcb;
    char* target;
    size_t tlen = 0;
    struct e4_inode* dir;
    ULONG attributes = e4_file_attributes(&fcb->attr, ccb->dot_name);
    bool was_dir = fcb->is_dir;
    NTSTATUS Status = STATUS_SUCCESS;
    int err;

    UNREFERENCED_PARAMETER(len);
    /* (a link of Linux has no streams that other programs than this driver could read) */
    if (!ccb->parent || (!was_dir && (fcb->header.FileSize.QuadPart || fcb->attr.size)) || e4_stream_any(fcb))
        return STATUS_NOT_SUPPORTED;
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
    } else
        Status = STATUS_NOT_SUPPORTED;
    if (!NT_SUCCESS(Status))
        goto out;
    if (!tlen) {
        Status = STATUS_IO_REPARSE_DATA_INVALID;
        goto out;
    }

    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    err = e4_iget(vcb->fs, ccb->parent, &dir);
    if (!err) {
        /* as unlinking locks them */
        e4_ilock_excl(dir);
        e4_ilock_excl(fcb->inode);
        err = e4_make_symlink(dir, ccb->name8, ccb->name8_len, fcb->inode, target, (unsigned)tlen);
        /* (its attributes had another place while it was none) */
        if (!err)
            e4_xattr_set(fcb->inode, E4_XATTR_INDEX_USER, "DOSATTRIB", 9, NULL, 0, 0);
        if (!err && was_dir)
            e4_dos_set(fcb->inode, FILE_ATTRIBUTE_DIRECTORY | E4_DOS_KEPT);
        e4_iunlock(fcb->inode);
        e4_iunlock(dir);
        e4_iput(dir);
    }
    ExReleaseResourceLite(&vcb->ns);
    e4_fcb_refresh(fcb);
    if (!err) {
        fcb->leads_to_folder = was_dir;
        e4_keep_attributes(fcb, ccb->dot_name, attributes & ~FILE_ATTRIBUTE_READONLY);
    }
    if (err)
        Status = err == E4_ERR_NOSPC ? STATUS_DISK_FULL : err == E4_ERR_NAMETOOLONG ? STATUS_NAME_TOO_LONG : e4_status(err);
out:
    e4_free(target);
    return Status;
}

static NTSTATUS store_kept(e4_fcb* fcb, const void* data, ULONG len) {
    int err;

    e4_ilock_excl(fcb->inode);
    err = e4_xattr_set(fcb->inode, E4_XATTR_INDEX_USER, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1, data, len, 0);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
    if (err == E4_ERR_NOSPC) {
        struct e4_statfs st;

        /* more often than the disk, the file's attributes are full */
        e4_statfs(fcb->vcb->fs, &st);
        return st.avail_blocks ? STATUS_FILE_TOO_LARGE : STATUS_DISK_FULL;
    }
    return err ? e4_status(err) : STATUS_SUCCESS;
}

/* whether the reparse point that a file has is of the same owner as this one */
static NTSTATUS check_owner(e4_fcb* fcb, const REPARSE_GUID_DATA_BUFFER* rp, ULONG len) {
    ULONG tag = e4_reparse_tag(&fcb->attr);
    REPARSE_GUID_DATA_BUFFER* now;
    NTSTATUS Status;
    ULONG n;

    if (rp->ReparseTag != tag)
        return STATUS_IO_REPARSE_TAG_MISMATCH;
    if (IsReparseTagMicrosoft(tag))
        return STATUS_SUCCESS;
    Status = e4_build_reparse(fcb, (void**)&now, &n);
    if (!NT_SUCCESS(Status))
        return Status;
    if (len < REPARSE_GUID_DATA_BUFFER_HEADER_SIZE ||
        !RtlEqualMemory(&now->ReparseGuid, &rp->ReparseGuid, sizeof(now->ReparseGuid)))
        Status = STATUS_REPARSE_ATTRIBUTE_CONFLICT;
    ExFreePoolWithTag(now, E4_TAG);
    return Status;
}

static bool may_change(const e4_ccb* ccb) { return (ccb->granted & (FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)) != 0; }

static void changed(e4_fcb* fcb, e4_ccb* ccb) {
    e4_keep_archive(fcb, ccb->dot_name);
    e4_notify(fcb->vcb, &ccb->name, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_ACTION_MODIFIED);
}

/* FSCTL_SET_REPARSE_POINT ([MS-FSA] 2.1.5.10.37) for the file fcb; by_stream: the handle is that of one of its named
 * streams. main held exclusively */
NTSTATUS e4_set_reparse(e4_fcb* fcb, e4_ccb* ccb, bool by_stream, const void* data, ULONG len) {
    const REPARSE_DATA_BUFFER* rp = data;
    uint16_t type = fcb->attr.mode & E4_S_IFMT;
    NTSTATUS Status;

    if (!may_change(ccb))
        return STATUS_ACCESS_DENIED;
    if (!data || !len)
        return STATUS_INVALID_BUFFER_SIZE;
    if (len < REPARSE_DATA_BUFFER_HEADER_SIZE || len > E4_REPARSE_MAX)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (!is_tag(rp->ReparseTag))
        return STATUS_IO_REPARSE_TAG_INVALID;
    if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT && (!fcb->is_dir || by_stream))
        return STATUS_NOT_A_DIRECTORY;
    if (!is_sound(rp, len))
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (fcb->ino == E4_ROOT_INO)
        return STATUS_ACCESS_DENIED;
    if (e4_reparse_tag(&fcb->attr)) {
        Status = check_owner(fcb, data, len);
        if (!NT_SUCCESS(Status))
            return Status;
        if (!fcb->attr.reparse)
            return STATUS_NOT_SUPPORTED;    /* a link of Linux: it has to be made anew */
    } else if (fcb->is_dir) {
        Status = e4_fsd_dir_empty(fcb->inode);
        if (!NT_SUCCESS(Status))
            return Status;
    } else if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK && fcb->header.FileSize.QuadPart)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (type != E4_S_IFREG && type != E4_S_IFDIR)
        return STATUS_NOT_SUPPORTED;

    Status = STATUS_NOT_SUPPORTED;
    if (!fcb->attr.reparse && (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK || rp->ReparseTag == IO_REPARSE_TAG_LX_SYMLINK_E4))
        Status = make_linux_link(fcb, ccb, data, len);
    if (Status == STATUS_NOT_SUPPORTED)
        Status = store_kept(fcb, data, len);
    if (NT_SUCCESS(Status))
        changed(fcb, ccb);
    return Status;
}

/* FSCTL_DELETE_REPARSE_POINT ([MS-FSA] 2.1.5.10.3); main held exclusively */
NTSTATUS e4_delete_reparse(e4_fcb* fcb, e4_ccb* ccb, const void* data, ULONG len) {
    const REPARSE_DATA_BUFFER* rp = data;
    NTSTATUS Status;

    if (!may_change(ccb))
        return STATUS_ACCESS_DENIED;
    if (!data || !len)
        return STATUS_INVALID_BUFFER_SIZE;
    if ((len != REPARSE_DATA_BUFFER_HEADER_SIZE && len != REPARSE_GUID_DATA_BUFFER_HEADER_SIZE) || rp->ReparseDataLength)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (!is_tag(rp->ReparseTag))
        return STATUS_IO_REPARSE_TAG_INVALID;
    if (!IsReparseTagMicrosoft(rp->ReparseTag) && len != REPARSE_GUID_DATA_BUFFER_HEADER_SIZE)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (!e4_reparse_tag(&fcb->attr))
        return STATUS_NOT_A_REPARSE_POINT;
    Status = check_owner(fcb, data, len);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!fcb->attr.reparse)
        return STATUS_NOT_SUPPORTED;    /* a link of Linux can't become a plain file again: it can be deleted */
    Status = store_kept(fcb, NULL, 0);
    if (NT_SUCCESS(Status))
        changed(fcb, ccb);
    return Status;
}

/* ------------------------------------------------------------------------
 * Where links lead
 * ------------------------------------------------------------------------ */

#define MAX_HOPS 8

static size_t read_link(struct e4_inode* link, char* target) {
    size_t len = 0;
    int err;

    e4_ilock_shared(link);
    err = e4_readlink(link, target, MAX_TARGET, &len);
    e4_iunlock(link);
    return err ? 0 : len;
}

/* the inode that a name in dir is of; dir is released */
static struct e4_inode* step(e4_vcb* vcb, struct e4_inode* dir, const char* name, size_t len) {
    struct e4_inode* next = NULL;
    struct e4_attr a;
    uint32_t ino;

    e4_getattr(dir, &a);
    if ((a.mode & E4_S_IFMT) == E4_S_IFDIR && !a.encrypted && !a.reparse && len <= 255) {
        e4_ilock_shared(dir);
        if (e4_lookup(dir, name, (unsigned)len, &ino, NULL) || e4_iget(vcb->fs, ino, &next))
            next = NULL;
        e4_iunlock(dir);
    }
    e4_iput(dir);
    return next;
}

/* Whether a symlink in dir leads to a folder of this volume. Windows' links say themselves whether they are for a file
 * or a folder, Linux' don't. No locks are held. */
bool e4_link_is_folder(e4_vcb* vcb, uint32_t dir, struct e4_inode* link) {
    /* what is left of the path, and a link's target on its way in front of that */
    char *path = e4_alloc(PagedPool, 3 * MAX_TARGET), *target;
    struct e4_inode* cur = NULL;
    size_t len, pos = 0;
    ULONG hops = 0;
    struct e4_attr a;
    bool folder = false;

    if (!path)
        return false;
    target = path + 2 * MAX_TARGET;
    len = read_link(link, path);
    if (!len || path[0] == '/' || e4_iget(vcb->fs, dir, &cur))
        goto out;
    while (cur) {
        size_t end;
        struct e4_inode* from;

        while (pos < len && path[pos] == '/')
            pos++;
        if (pos == len)
            break;
        for (end = pos; end < len && path[end] != '/'; end++)
            ;
        if (end - pos == 1 && path[pos] == '.') {
            pos = end;
            continue;
        }
        from = cur;
        e4_iref(from);      /* (a link starts where it is) */
        cur = step(vcb, cur, path + pos, end - pos);
        pos = end;
        if (cur) {
            e4_getattr(cur, &a);
            if ((a.mode & E4_S_IFMT) == E4_S_IFLNK) {
                size_t n = read_link(cur, target);

                e4_iput(cur);
                cur = NULL;
                if (n && target[0] != '/' && ++hops <= MAX_HOPS && n + len - pos <= 2 * MAX_TARGET) {
                    RtlMoveMemory(path + n, path + pos, len - pos);
                    RtlCopyMemory(path, target, n);
                    len = n + len - pos;
                    pos = 0;
                    cur = from;
                    from = NULL;
                }
            }
        }
        if (from)
            e4_iput(from);
    }
    if (cur) {
        e4_getattr(cur, &a);
        folder = (a.mode & E4_S_IFMT) == E4_S_IFDIR;
        e4_iput(cur);
    }
out:
    e4_free(path);
    return folder;
}
