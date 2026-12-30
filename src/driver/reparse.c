/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Reparse points, which we use for symlinks, WSL's special files and anything created by Windows
 * programs.
 *
 * A relative symlink appears as IO_REPARSE_TAG_SYMLINK with SYMLINK_FLAG_RELATIVE, which Windows
 * can follow. We replace / with \, and convert the components like any other name. WSL uses
 * /mnt/<letter>/... for Windows drives, so we convert between that and absolute symlinks to
 * <LETTER>:\... in both directions. Any other absolute target only makes sense on Linux. These
 * appear as IO_REPARSE_TAG_LX_SYMLINK (version 2, with the target in UTF-8), which WSL
 * understands and Windows doesn't follow. FIFOs, sockets and device nodes get WSL's tags without
 * any data.
 *
 * When a program sets a symlink reparse point (CreateSymbolicLink), we do the reverse and turn
 * the empty file into a symlink. If it was a directory, we record this in the symlink's
 * attributes.
 *
 * Linux has no equivalent for anything else, such as junctions, links to shares, and programs'
 * own reparse points. We store these unchanged in an xattr of the file or empty directory. */

#include "winext4.h"
#include "ondisk.h"

#define MAX_TARGET 4096

/* Matches /mnt/c and /mnt/c/... */
static bool is_on_drive(const char* t, size_t tlen) {
    return tlen >= 6 && RtlCompareMemory(t, "/mnt/", 5) == 5 && ((t[5] >= 'a' && t[5] <= 'z') || (t[5] >= 'A' && t[5] <= 'Z')) &&
           (tlen == 6 || t[6] == '/');
}

static NTSTATUS relative_target(const char* t, size_t tlen, WCHAR** out, USHORT* out_bytes) {
    /* each byte becomes one UTF-16 unit at most, plus the separators */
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

/* Checks that an offset and length lie within the data, given the size of the header. The data has
 * to be at least that long. */
static bool is_within(ULONG data, ULONG header, USHORT offset, USHORT length) {
    return !((offset | length) & 1) && (ULONG)offset + length <= data - header;
}

/* Whether this is a valid tag as assigned by Microsoft ([MS-FSCC] 2.1.2.1), i.e. not 0, 1 or 2,
 * and with no reserved bits set. */
static bool is_tag(ULONG tag) { return tag > 2 && !(tag & 0x0FFF0000); }

/* Whether it has the longer header, which includes a GUID. This is possible for Microsoft's tags
 * as well. */
static bool has_guid(const REPARSE_DATA_BUFFER* rp, ULONG len) {
    return len == (ULONG)rp->ReparseDataLength + REPARSE_GUID_DATA_BUFFER_HEADER_SIZE;
}

/* Checks whether it's safe to pass this on to the I/O manager, as we can't trust what's on disk. */
static bool is_sound(const REPARSE_DATA_BUFFER* rp, ULONG len) {
    ULONG data;

    if (len < REPARSE_DATA_BUFFER_HEADER_SIZE || len > E4_REPARSE_MAX)
        return false;
    data = rp->ReparseDataLength;
    if (!is_tag(rp->ReparseTag))
        return false;
    if (has_guid(rp, len))
        return rp->ReparseTag != IO_REPARSE_TAG_MOUNT_POINT && rp->ReparseTag != IO_REPARSE_TAG_SYMLINK;
    if (!IsReparseTagMicrosoft(rp->ReparseTag) || len != data + REPARSE_DATA_BUFFER_HEADER_SIZE)
        return false;
    if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT)
        return data >= 8 &&
               is_within(data, 8, rp->MountPointReparseBuffer.SubstituteNameOffset,
                         rp->MountPointReparseBuffer.SubstituteNameLength) &&
               is_within(data, 8, rp->MountPointReparseBuffer.PrintNameOffset,
                         rp->MountPointReparseBuffer.PrintNameLength) &&
               rp->MountPointReparseBuffer.SubstituteNameLength;
    if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK)
        return data >= 12 &&
               is_within(data, 12, rp->SymbolicLinkReparseBuffer.SubstituteNameOffset,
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

/* Allocates zeroed reparse data with room for the given number of bytes after the header. The
 * I/O manager might free this, so it doesn't use the counting allocator. */
static REPARSE_DATA_BUFFER* new_data(ULONG tag, ULONG bytes, ULONG* len) {
    REPARSE_DATA_BUFFER* rp;

    *len = REPARSE_DATA_BUFFER_HEADER_SIZE + bytes;
    rp = ExAllocatePoolWithTag(PagedPool, *len, E4_TAG);
    if (!rp)
        return NULL;
    RtlZeroMemory(rp, *len);
    rp->ReparseTag = tag;
    rp->ReparseDataLength = (USHORT)bytes;
    return rp;
}

#define LINK_HEADER (FIELD_OFFSET(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) - REPARSE_DATA_BUFFER_HEADER_SIZE)

/* Creates a Windows link. The user sees path unchanged, while the path that gets followed has
 * prefix in front. */
static NTSTATUS windows_link(PCWSTR prefix, const WCHAR* path, USHORT bytes, ULONG flags, void** out, ULONG* len) {
    USHORT first = (USHORT)(wcslen(prefix) * sizeof(WCHAR));
    REPARSE_DATA_BUFFER* rp = new_data(IO_REPARSE_TAG_SYMLINK, LINK_HEADER + first + 2 * (ULONG)bytes, len);
    uint8_t* names;

    if (!rp)
        return STATUS_INSUFFICIENT_RESOURCES;
    rp->SymbolicLinkReparseBuffer.SubstituteNameLength = first + bytes;
    rp->SymbolicLinkReparseBuffer.PrintNameOffset = first + bytes;
    rp->SymbolicLinkReparseBuffer.PrintNameLength = bytes;
    rp->SymbolicLinkReparseBuffer.Flags = flags;
    names = (uint8_t*)rp->SymbolicLinkReparseBuffer.PathBuffer;
    RtlCopyMemory(names, prefix, first);
    RtlCopyMemory(names + first, path, bytes);
    RtlCopyMemory(names + first + bytes, path, bytes);
    *out = rp;
    return STATUS_SUCCESS;
}

/* Converts /mnt/c/rest to C:\rest. */
static NTSTATUS drive_link(const char* target, size_t tlen, void** out, ULONG* len) {
    WCHAR *rest = NULL, *path;
    USHORT bytes = 0;
    size_t from = 6;
    NTSTATUS Status;

    while (from < tlen && target[from] == '/')
        from++;
    if (from < tlen) {
        Status = relative_target(target + from, tlen - from, &rest, &bytes);
        if (!NT_SUCCESS(Status))
            return Status;
    }
    path = e4_alloc(PagedPool, 3 * sizeof(WCHAR) + bytes);
    if (path) {
        path[0] = (WCHAR)(target[5] >= 'a' ? target[5] - 32 : target[5]);
        path[1] = L':';
        path[2] = L'\\';
        if (rest)
            RtlCopyMemory(path + 3, rest, bytes);
        Status = windows_link(L"\\??\\", path, (USHORT)(3 * sizeof(WCHAR) + bytes), 0, out, len);
    } else
        Status = STATUS_INSUFFICIENT_RESOURCES;
    e4_free(path);
    e4_free(rest);
    return Status;
}

/* For paths that only make sense on Linux. */
static NTSTATUS wsl_link(const char* target, size_t tlen, void** out, ULONG* len) {
    REPARSE_DATA_BUFFER* rp = new_data(IO_REPARSE_TAG_LX_SYMLINK_E4, 4 + (ULONG)tlen, len);

    if (!rp)
        return STATUS_INSUFFICIENT_RESOURCES;
    *(ULONG*)rp->GenericReparseBuffer.DataBuffer = 2;   /* version */
    RtlCopyMemory(rp->GenericReparseBuffer.DataBuffer + 4, target, tlen);
    *out = rp;
    return STATUS_SUCCESS;
}

static NTSTATUS relative_link(const char* target, size_t tlen, void** out, ULONG* len) {
    WCHAR* path;
    USHORT bytes;
    NTSTATUS Status = relative_target(target, tlen, &path, &bytes);

    if (!NT_SUCCESS(Status))
        return Status;
    Status = windows_link(L"", path, bytes, SYMLINK_FLAG_RELATIVE, out, len);
    e4_free(path);
    return Status;
}

/* Returns the reparse data of a file, to be freed with ExFreePool. */
NTSTATUS e4_build_reparse(e4_fcb* fcb, void** out, ULONG* outlen) {
    ULONG tag = e4_reparse_tag(&fcb->attr);
    char* target;
    size_t tlen = 0;
    NTSTATUS Status;
    int err;

    if (!tag)
        return STATUS_NOT_A_REPARSE_POINT;
    if (fcb->attr.reparse)
        return load_kept(fcb, out, outlen);
    if (tag != IO_REPARSE_TAG_SYMLINK) {
        *out = new_data(tag, 0, outlen);
        return *out ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
    }

    target = e4_alloc(PagedPool, MAX_TARGET);
    if (!target)
        return STATUS_INSUFFICIENT_RESOURCES;
    e4_ilock_shared(fcb->inode);
    err = e4_readlink(fcb->inode, target, MAX_TARGET, &tlen);
    e4_iunlock(fcb->inode);
    if (err)
        Status = e4_status(err);
    else if (is_on_drive(target, tlen))
        Status = drive_link(target, tlen, out, outlen);
    else if (!tlen || target[0] == '/')
        Status = wsl_link(target, tlen, out, outlen);
    else
        Status = relative_link(target, tlen, out, outlen);
    e4_free(target);
    return Status;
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
    /* Like NTFS, only return partial data if there's at least enough room for the longer header. */
    if (outlen < min(len, sizeof(REPARSE_GUID_DATA_BUFFER))) {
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

/* Converts a Windows path with backslashes to a Linux one, component by component, and puts
 * prefix in front. */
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

/* Converts the target of a Windows link to a Linux path. Returns STATUS_NOT_SUPPORTED if that's
 * not possible. */
static NTSTATUS linux_target(const REPARSE_DATA_BUFFER* rp, char* target, size_t* tlen) {
    const WCHAR* path = rp->SymbolicLinkReparseBuffer.PathBuffer + rp->SymbolicLinkReparseBuffer.SubstituteNameOffset / sizeof(WCHAR);
    USHORT units = rp->SymbolicLinkReparseBuffer.SubstituteNameLength / sizeof(WCHAR);
    char prefix[8] = "/mnt/x/";
    NTSTATUS Status;

    if (rp->SymbolicLinkReparseBuffer.Flags & SYMLINK_FLAG_RELATIVE)
        /* this is relative to the drive's root, which has no equivalent on Linux */
        return path[0] == L'\\' ? STATUS_NOT_SUPPORTED
                                : linux_path(path, units, "", target, MAX_TARGET, tlen);
    /* \??\C:\... or C:\... becomes /mnt/c/... */
    if (units >= 4 && path[0] == L'\\' && path[1] == L'?' && path[2] == L'?' && path[3] == L'\\') {
        path += 4;
        units -= 4;
    }
    if (units < 2 || path[1] != L':' || !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')))
        return STATUS_NOT_SUPPORTED;    /* a UNC path or volume GUID path */
    prefix[5] = (char)(path[0] >= L'a' ? path[0] : path[0] + 32);
    Status = linux_path(path + 2, units - 2, prefix, target, MAX_TARGET, tlen);
    if (NT_SUCCESS(Status) && *tlen > 6 && target[*tlen - 1] == '/')
        --*tlen;
    return Status;
}

/* Returns the target of a WSL link. */
static NTSTATUS wsl_target(const REPARSE_DATA_BUFFER* rp, char* target, size_t* tlen) {
    if (rp->ReparseDataLength < 5 || *(const ULONG*)rp->GenericReparseBuffer.DataBuffer != 2)
        return STATUS_IO_REPARSE_DATA_INVALID;
    *tlen = rp->ReparseDataLength - 4u;
    if (*tlen >= MAX_TARGET)
        return STATUS_NAME_TOO_LONG;
    RtlCopyMemory(target, rp->GenericReparseBuffer.DataBuffer + 4, *tlen);
    return STATUS_SUCCESS;
}

/* Turns the file into a symlink, using the name that it was opened by. This keeps its
 * attributes. */
static int become_symlink(e4_fcb* fcb, e4_ccb* ccb, const char* target, size_t tlen) {
    e4_vcb* vcb = fcb->vcb;
    ULONG attributes = e4_file_attributes(&fcb->attr, ccb->dot_name);
    bool was_dir = fcb->is_dir;
    struct e4_inode* dir;
    int err;

    ExAcquireResourceSharedLite(&vcb->ns, TRUE);
    err = e4_iget(vcb->fs, ccb->parent, &dir);
    if (!err) {
        /* the same order as when deleting a name */
        e4_ilock_excl(dir);
        e4_ilock_excl(fcb->inode);
        err = e4_make_symlink(dir, ccb->name8, ccb->name8_len, fcb->inode, target, (unsigned)tlen);
        /* symlinks store their attributes in a different xattr */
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
    return err;
}

/* Turns the empty file or directory into a symlink that Linux can follow as well. rp has already
 * been checked. Returns STATUS_NOT_SUPPORTED if Linux couldn't follow it. */
static NTSTATUS make_linux_link(e4_fcb* fcb, e4_ccb* ccb, const REPARSE_DATA_BUFFER* rp) {
    char* target;
    size_t tlen = 0;
    NTSTATUS Status;

    /* On Linux, a symlink can't have streams that anything other than this driver could read. */
    if (!ccb->parent || (!fcb->is_dir && (fcb->header.FileSize.QuadPart || fcb->attr.size)) || e4_stream_any(fcb))
        return STATUS_NOT_SUPPORTED;
    target = e4_alloc(PagedPool, MAX_TARGET);
    if (!target)
        return STATUS_INSUFFICIENT_RESOURCES;
    Status = rp->ReparseTag == IO_REPARSE_TAG_SYMLINK ? linux_target(rp, target, &tlen) : wsl_target(rp, target, &tlen);
    if (NT_SUCCESS(Status) && !tlen)
        Status = STATUS_IO_REPARSE_DATA_INVALID;
    if (NT_SUCCESS(Status)) {
        int err = become_symlink(fcb, ccb, target, tlen);

        Status = err == E4_ERR_NAMETOOLONG ? STATUS_NAME_TOO_LONG : err ? e4_status(err) : STATUS_SUCCESS;
    }
    e4_free(target);
    return Status;
}

static NTSTATUS store_kept(e4_fcb* fcb, const void* data, ULONG len) {
    int err;

    e4_ilock_excl(fcb->inode);
    err = e4_xattr_set(fcb->inode, E4_XATTR_INDEX_USER, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1, data, len, 0);
    e4_iunlock(fcb->inode);
    e4_fcb_refresh(fcb);
    return err ? e4_xattr_status(fcb, err) : STATUS_SUCCESS;
}

/* Checks whether a file's existing reparse point has the same owner as this one. */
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

/* FSCTL_SET_REPARSE_POINT ([MS-FSA] 2.1.5.10.37) for file fcb. by_stream means that the handle
 * is for one of its named streams. Called with main held exclusively. */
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
    if (!is_sound(rp, len))
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT && (!fcb->is_dir || by_stream))
        return STATUS_NOT_A_DIRECTORY;
    if (fcb->ino == E4_ROOT_INO)
        return STATUS_ACCESS_DENIED;
    if (e4_reparse_tag(&fcb->attr)) {
        Status = check_owner(fcb, data, len);
        if (!NT_SUCCESS(Status))
            return Status;
        if (!fcb->attr.reparse)
            return STATUS_NOT_SUPPORTED;    /* for a Linux symlink, it has to be deleted and created again */
    } else if (fcb->is_dir) {
        Status = e4_fsd_dir_empty(fcb->inode);
        if (!NT_SUCCESS(Status))
            return Status;
    } else if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK && fcb->header.FileSize.QuadPart)
        return STATUS_IO_REPARSE_DATA_INVALID;
    if (type != E4_S_IFREG && type != E4_S_IFDIR)
        return STATUS_NOT_SUPPORTED;

    Status = STATUS_NOT_SUPPORTED;
    if (!fcb->attr.reparse && !has_guid(rp, len) &&
        (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK || rp->ReparseTag == IO_REPARSE_TAG_LX_SYMLINK_E4))
        Status = make_linux_link(fcb, ccb, rp);
    if (Status == STATUS_NOT_SUPPORTED)
        Status = store_kept(fcb, data, len);
    if (NT_SUCCESS(Status))
        changed(fcb, ccb);
    return Status;
}

/* FSCTL_DELETE_REPARSE_POINT ([MS-FSA] 2.1.5.10.3). Called with main held exclusively. */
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
        return STATUS_NOT_SUPPORTED;    /* a Linux symlink can't be turned back into a normal file, but only deleted */
    Status = store_kept(fcb, NULL, 0);
    if (NT_SUCCESS(Status))
        changed(fcb, ccb);
    return Status;
}

/* ------------------------------------------------------------------------
 * Following symlinks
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

/* Looks up a name in dir and returns its inode. Drops the reference to dir. */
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

/* Whether a symlink in dir leads to a directory on this volume. Windows' links store whether
 * they're for a file or a directory, but Linux's don't. Called without any locks. */
bool e4_link_is_folder(e4_vcb* vcb, uint32_t dir, struct e4_inode* link) {
    /* The rest of the path, and space for putting the target of another link in front of it. */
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
        e4_iref(from);      /* the target is relative to the link's directory */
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
