/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_CREATE: opening files, directories and the volume. Names are walked component
 * by component through the core; a case-insensitive open (the Win32 default) falls back
 * to the unique case-insensitive match when the exact name doesn't exist. Symlinks met
 * on the way return STATUS_REPARSE with their target. */

#include "winext4.h"
#include "ondisk.h"

#define WRITE_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | \
                      WRITE_OWNER | FILE_DELETE_CHILD)
#define READ_ACCESS (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_LIST_DIRECTORY | FILE_TRAVERSE)

#define MAX_NAME_UNITS 256

/* ------------------------------------------------------------------------
 * Case-insensitive lookup
 * ------------------------------------------------------------------------ */

struct ci_ctx {
    PCUNICODE_STRING want;
    WCHAR* buf;             /* MAX_NAME_UNITS */
    uint32_t ino;
    unsigned type;
    unsigned matches;
    WCHAR* found;           /* MAX_NAME_UNITS: the matching on-disk name */
    USHORT found_len;
};

static int ci_fill(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct ci_ctx* c = ctx;
    UNICODE_STRING us;
    int n;

    UNREFERENCED_PARAMETER(next);
    if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
        return 0;
    n = e4_name_to_utf16(name, len, (uint16_t*)c->buf, MAX_NAME_UNITS);
    if (n <= 0 || (USHORT)(n * sizeof(WCHAR)) != c->want->Length)
        return 0;
    us.Buffer = c->buf;
    us.Length = us.MaximumLength = (USHORT)(n * sizeof(WCHAR));
    if (!RtlEqualUnicodeString(&us, c->want, TRUE))
        return 0;
    if (++c->matches == 1) {
        c->ino = ino;
        c->type = type;
        RtlCopyMemory(c->found, c->buf, us.Length);
        c->found_len = us.Length;
    }
    return 0;
}

/* dir locked shared */
static int ci_lookup(struct e4_inode* dir, PCUNICODE_STRING want, uint32_t* ino, unsigned* type, WCHAR* found) {
    struct ci_ctx c;
    int err;

    RtlZeroMemory(&c, sizeof(c));
    c.want = want;
    c.found = found;
    c.buf = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR));
    if (!c.buf)
        return E4_ERR_NOMEM;
    err = e4_readdir(dir, 0, ci_fill, &c);
    e4_free(c.buf);
    if (err)
        return err;
    if (c.matches != 1)
        return E4_ERR_NOENT;
    *ino = c.ino;
    *type = c.type;
    return 0;
}

/* ------------------------------------------------------------------------
 * The open
 * ------------------------------------------------------------------------ */

struct open_req {
    e4_vcb* vcb;
    PIRP Irp;
    PFILE_OBJECT fo;
    ULONG options;
    ULONG disposition;
    USHORT share;
    ACCESS_MASK want;
    bool ci;
    bool readonly;
};

static NTSTATUS grant_access(struct open_req* r, const struct e4_attr* a, bool is_dir, ACCESS_MASK* granted) {
    ACCESS_MASK want = r->want;

    if (want & MAXIMUM_ALLOWED) {
        want &= ~MAXIMUM_ALLOWED;
        want |= r->readonly || (a && (a->flags & E4_IMMUTABLE_FL)) ? (READ_ACCESS | SYNCHRONIZE | READ_CONTROL) : FILE_ALL_ACCESS;
    }
    if (want & WRITE_ACCESS) {
        if (r->readonly)
            return STATUS_MEDIA_WRITE_PROTECTED;
        if (a && (a->flags & E4_IMMUTABLE_FL))
            return STATUS_ACCESS_DENIED;
    }
    if (a && a->encrypted && (want & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE)))
        return STATUS_ACCESS_DENIED;
    UNREFERENCED_PARAMETER(is_dir);
    *granted = want;
    return STATUS_SUCCESS;
}

static NTSTATUS attach(struct open_req* r, e4_fcb* fcb, e4_ccb* ccb, ACCESS_MASK granted) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(r->Irp);
    PACCESS_STATE as = sl->Parameters.Create.SecurityContext->AccessState;
    NTSTATUS Status = STATUS_SUCCESS;

    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    if (fcb->handles > 0)
        Status = IoCheckShareAccess(granted, r->share, r->fo, &fcb->share, TRUE);
    else
        IoSetShareAccess(granted, r->share, r->fo, &fcb->share);
    if (NT_SUCCESS(Status))
        fcb->handles++;
    ExReleaseResourceLite(&fcb->main);
    if (!NT_SUCCESS(Status))
        return Status;

    r->fo->FsContext = fcb;
    r->fo->FsContext2 = ccb;
    r->fo->SectionObjectPointer = &fcb->sop;
    r->fo->Vpb = r->vcb->vpb;
    if (!(r->options & FILE_NO_INTERMEDIATE_BUFFERING) && !fcb->is_volume && !fcb->is_dir)
        r->fo->Flags |= FO_CACHE_SUPPORTED;
    as->PreviouslyGrantedAccess |= granted;
    as->RemainingDesiredAccess &= ~(granted | MAXIMUM_ALLOWED);
    InterlockedIncrement(&r->vcb->open_files);
    InterlockedIncrement(&r->vcb->open_handles);
    return STATUS_SUCCESS;
}

static NTSTATUS open_volume(struct open_req* r) {
    e4_vcb* vcb = r->vcb;
    e4_ccb* ccb;
    ACCESS_MASK granted;
    NTSTATUS Status;

    if (r->disposition != FILE_OPEN && r->disposition != FILE_OPEN_IF)
        return STATUS_ACCESS_DENIED;
    if (r->options & FILE_DIRECTORY_FILE)
        return STATUS_NOT_A_DIRECTORY;
    /* the volume itself may be opened for writing (to lock and dismount it), but its
     * blocks are only written while it's locked */
    granted = r->want & MAXIMUM_ALLOWED ? (r->want & ~MAXIMUM_ALLOWED) | FILE_ALL_ACCESS : r->want;
    ccb = e4_ccb_new();
    if (!ccb)
        return STATUS_INSUFFICIENT_RESOURCES;
    ccb->dasd = true;
    e4_fcb_ref(vcb->volume_fcb);
    Status = attach(r, vcb->volume_fcb, ccb, granted);
    if (!NT_SUCCESS(Status)) {
        e4_fcb_put(vcb->volume_fcb);
        e4_ccb_free(ccb);
        return Status;
    }
    r->Irp->IoStatus.Information = FILE_OPENED;
    return STATUS_SUCCESS;
}

/* Strips a "::$DATA" / ":$DATA" stream suffix. Named streams don't exist on ext4. */
static NTSTATUS strip_stream(PUNICODE_STRING name) {
    USHORT n = name->Length / sizeof(WCHAR), i, colon = n;
    static const WCHAR data[] = L"$DATA";
    UNICODE_STRING s, d;

    for (i = 0; i < n; i++) {
        if (name->Buffer[i] == L':') {
            colon = i;
            break;
        }
        if (name->Buffer[i] == L'\\')
            colon = n;
    }
    if (colon == n)
        return STATUS_SUCCESS;
    for (i = colon; i < n; i++)
        if (name->Buffer[i] == L'\\')
            return STATUS_OBJECT_NAME_INVALID;
    /* name:  name::$DATA  name:$DATA? no: "name:stream" and "name:stream:$DATA" are streams */
    s.Buffer = name->Buffer + colon + 1;
    s.Length = s.MaximumLength = (USHORT)((n - colon - 1) * sizeof(WCHAR));
    RtlInitUnicodeString(&d, data);
    if (s.Length == 0 || (s.Length > sizeof(WCHAR) && s.Buffer[0] == L':' &&
                          (s.Buffer++, s.Length -= sizeof(WCHAR), RtlEqualUnicodeString(&s, &d, TRUE)))) {
        name->Length = (USHORT)(colon * sizeof(WCHAR));
        return STATUS_SUCCESS;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* the path buffer: the canonical name of what's being opened, from the root */
struct pathbuf {
    WCHAR* buf;
    USHORT len;     /* bytes */
    USHORT max;     /* bytes */
};

static NTSTATUS path_append(struct pathbuf* p, const WCHAR* comp, USHORT bytes) {
    bool sep = !(p->len == sizeof(WCHAR) && p->buf[0] == L'\\');
    ULONG need = (ULONG)p->len + (sep ? sizeof(WCHAR) : 0) + bytes;

    if (need > p->max)
        return STATUS_OBJECT_NAME_INVALID;
    if (sep)
        p->buf[p->len / sizeof(WCHAR)] = L'\\', p->len += sizeof(WCHAR);
    RtlCopyMemory((uint8_t*)p->buf + p->len, comp, bytes);
    p->len += bytes;
    return STATUS_SUCCESS;
}

NTSTATUS e4_fsd_create(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    PFILE_OBJECT related = fo->RelatedFileObject;
    e4_fcb* rel_fcb = related ? related->FsContext : NULL;
    e4_ccb* rel_ccb = related ? related->FsContext2 : NULL;
    struct open_req r;
    UNICODE_STRING name;
    struct pathbuf path = { 0 };
    struct e4_inode* cur = NULL;
    struct e4_attr a;
    e4_fcb* fcb = NULL;
    e4_ccb* ccb = NULL;
    WCHAR* found = NULL;
    char* u8 = NULL;
    ACCESS_MASK granted;
    NTSTATUS Status;
    bool trailing = false;
    USHORT pos, n;
    uint32_t ino;
    int err;

    RtlZeroMemory(&r, sizeof(r));
    r.vcb = vcb;
    r.Irp = Irp;
    r.fo = fo;
    r.options = sl->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    r.disposition = sl->Parameters.Create.Options >> 24;
    r.share = sl->Parameters.Create.ShareAccess;
    r.want = sl->Parameters.Create.SecurityContext->DesiredAccess;
    r.ci = !(sl->Flags & SL_CASE_SENSITIVE);
    r.readonly = (vcb->flags & VCB_READONLY) != 0;
    Irp->IoStatus.Information = 0;

    if (vcb->flags & VCB_LOCKED)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    if (related && (!rel_fcb || rel_fcb->vcb != vcb))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    name = fo->FileName;

    /* the volume */
    if (name.Length == 0 && (!related || (rel_ccb && rel_ccb->dasd)))
        return e4_complete(Irp, open_volume(&r), Irp->IoStatus.Information);

    if (r.readonly && (r.disposition == FILE_SUPERSEDE || r.disposition == FILE_OVERWRITE ||
                       r.disposition == FILE_OVERWRITE_IF || (r.options & FILE_DELETE_ON_CLOSE)))
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (sl->Flags & SL_OPEN_TARGET_DIRECTORY)
        return e4_complete(Irp, r.readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_NOT_IMPLEMENTED, 0);
    if (sl->Parameters.Create.EaLength && r.readonly)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if ((r.options & FILE_DIRECTORY_FILE) && (r.options & FILE_NON_DIRECTORY_FILE))
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    /* by file ID: the ID is the inode number */
    if (r.options & FILE_OPEN_BY_FILE_ID) {
        ULONGLONG id;

        if (name.Length != 8 && name.Length != 16)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        RtlCopyMemory(&id, name.Buffer, 8);
        if (id == 0 || id > 0xFFFFFFFFULL || (name.Length == 16 && *(ULONGLONG*)(name.Buffer + 4)))
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (id != E4_ROOT_INO && id < 11)
            return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);  /* reserved inodes (journal, ...) */
        err = e4_iget(vcb->fs, (uint32_t)id, &cur);
        if (err)
            return e4_complete(Irp, err == E4_ERR_NOENT ? STATUS_INVALID_PARAMETER : e4_status(err), 0);
        path.max = sizeof(WCHAR);
        path.buf = e4_alloc(PagedPool, path.max);
        if (!path.buf) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        path.buf[0] = L'\\';
        path.len = sizeof(WCHAR);
        goto opened;
    }

    Status = strip_stream(&name);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);

    if (related) {
        if (name.Length && name.Buffer[0] == L'\\')
            return e4_complete(Irp, STATUS_OBJECT_NAME_INVALID, 0);
        if (!rel_fcb->inode)
            return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (!rel_fcb->is_dir && name.Length)
            return e4_complete(Irp, STATUS_OBJECT_PATH_NOT_FOUND, 0);
    } else if (!name.Length || name.Buffer[0] != L'\\')
        return e4_complete(Irp, STATUS_OBJECT_NAME_INVALID, 0);

    /* a trailing backslash: it must be a directory */
    if (name.Length > sizeof(WCHAR) && name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\') {
        name.Length -= sizeof(WCHAR);
        trailing = true;
        if (name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\')
            return e4_complete(Irp, STATUS_OBJECT_NAME_INVALID, 0);
    }

    path.max = (USHORT)min(0xFFF0, (related ? rel_ccb->name.Length : 0) + name.Length + 2 * sizeof(WCHAR));
    path.buf = e4_alloc(PagedPool, path.max);
    found = e4_alloc(PagedPool, MAX_NAME_UNITS * sizeof(WCHAR));
    u8 = e4_alloc(PagedPool, 256);
    if (!path.buf || !found || !u8) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    if (related) {
        if (rel_ccb->name.Length > path.max) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }
        RtlCopyMemory(path.buf, rel_ccb->name.Buffer, rel_ccb->name.Length);
        path.len = rel_ccb->name.Length;
        if (!path.len) {
            path.buf[0] = L'\\';
            path.len = sizeof(WCHAR);
        }
        cur = rel_fcb->inode;
        e4_iref(cur);
    } else {
        path.buf[0] = L'\\';
        path.len = sizeof(WCHAR);
        err = e4_iget(vcb->fs, E4_ROOT_INO, &cur);
        if (err) {
            Status = e4_status(err);
            goto out;
        }
    }

    /* walk */
    n = name.Length / sizeof(WCHAR);
    pos = (!related) ? 1 : 0;
    while (pos < n) {
        UNICODE_STRING comp;
        USHORT end = pos;
        bool last;
        struct e4_inode* next;
        unsigned type;
        int len;

        while (end < n && name.Buffer[end] != L'\\')
            end++;
        last = end >= n;
        comp.Buffer = name.Buffer + pos;
        comp.Length = comp.MaximumLength = (USHORT)((end - pos) * sizeof(WCHAR));
        if (!comp.Length || (comp.Length == sizeof(WCHAR) && comp.Buffer[0] == L'.') ||
            (comp.Length == 2 * sizeof(WCHAR) && comp.Buffer[0] == L'.' && comp.Buffer[1] == L'.')) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }

        e4_getattr(cur, &a);
        if ((a.mode & E4_S_IFMT) != E4_S_IFDIR) {
            Status = STATUS_OBJECT_PATH_NOT_FOUND;
            goto out;
        }
        if (a.encrypted) {
            Status = STATUS_ACCESS_DENIED;
            goto out;
        }

        len = e4_name_from_utf16((const uint16_t*)comp.Buffer, comp.Length / sizeof(WCHAR), u8, 256);
        if (len < 0) {
            Status = STATUS_OBJECT_NAME_INVALID;
            goto out;
        }

        e4_ilock_shared(cur);
        err = e4_lookup(cur, u8, (unsigned)len, &ino, &type);
        if (err == 0)
            RtlCopyMemory(found, comp.Buffer, comp.Length);
        else if (err == E4_ERR_NOENT && r.ci)
            err = ci_lookup(cur, &comp, &ino, &type, found);
        e4_iunlock(cur);

        if (err == E4_ERR_NOENT) {
            if (!last)
                Status = STATUS_OBJECT_PATH_NOT_FOUND;
            else if (r.readonly && (r.disposition == FILE_CREATE || r.disposition == FILE_OPEN_IF))
                Status = STATUS_MEDIA_WRITE_PROTECTED;
            else if (r.disposition == FILE_CREATE || r.disposition == FILE_OPEN_IF)
                Status = STATUS_NOT_IMPLEMENTED;
            else
                Status = STATUS_OBJECT_NAME_NOT_FOUND;
            goto out;
        }
        if (err) {
            Status = e4_status(err);
            goto out;
        }

        err = e4_iget(vcb->fs, ino, &next);
        if (err) {
            Status = err == E4_ERR_NOENT ? STATUS_FILE_CORRUPT_ERROR : e4_status(err);
            goto out;
        }
        e4_iput(cur);
        cur = next;
        Status = path_append(&path, found, comp.Length);
        if (!NT_SUCCESS(Status))
            goto out;

        e4_getattr(cur, &a);
        if (!last && (a.mode & E4_S_IFMT) == E4_S_IFLNK) {
            /* a symlink on the way: the I/O manager reparses with the rest of the name */
            fcb = NULL;
            Status = e4_fcb_get(vcb, ino, &fcb);
            if (NT_SUCCESS(Status)) {
                void* rp;
                ULONG rplen;

                Status = e4_build_symlink_reparse(fcb, &rp, &rplen);
                e4_fcb_put(fcb);
                fcb = NULL;
                if (NT_SUCCESS(Status)) {
                    ((PREPARSE_DATA_BUFFER)rp)->Reserved = (USHORT)(fo->FileName.Length - end * sizeof(WCHAR));
                    Irp->Tail.Overlay.AuxiliaryBuffer = rp;
                    Irp->IoStatus.Information = ((PREPARSE_DATA_BUFFER)rp)->ReparseTag;
                    Status = STATUS_REPARSE;
                }
            }
            goto out;
        }
        pos = end + 1;
    }

opened:
    e4_getattr(cur, &a);
    {
        bool is_dir = (a.mode & E4_S_IFMT) == E4_S_IFDIR;
        ULONG tag = e4_reparse_tag(a.mode);

        if (tag && !(r.options & FILE_OPEN_REPARSE_POINT)) {
            void* rp;
            ULONG rplen;

            Status = e4_fcb_get(vcb, e4_ino(cur), &fcb);
            if (!NT_SUCCESS(Status))
                goto out;
            Status = e4_build_symlink_reparse(fcb, &rp, &rplen);
            e4_fcb_put(fcb);
            fcb = NULL;
            if (NT_SUCCESS(Status)) {
                Irp->Tail.Overlay.AuxiliaryBuffer = rp;
                Irp->IoStatus.Information = ((PREPARSE_DATA_BUFFER)rp)->ReparseTag;
                Status = STATUS_REPARSE;
            }
            goto out;
        }
        if ((trailing || (r.options & FILE_DIRECTORY_FILE)) && !is_dir) {
            Status = trailing ? STATUS_OBJECT_NAME_INVALID : STATUS_NOT_A_DIRECTORY;
            goto out;
        }
        if ((r.options & FILE_NON_DIRECTORY_FILE) && is_dir) {
            Status = STATUS_FILE_IS_A_DIRECTORY;
            goto out;
        }
        if (r.disposition == FILE_CREATE) {
            Status = STATUS_OBJECT_NAME_COLLISION;
            goto out;
        }
        Status = grant_access(&r, &a, is_dir, &granted);
        if (!NT_SUCCESS(Status))
            goto out;

        Status = e4_fcb_get(vcb, e4_ino(cur), &fcb);
        if (!NT_SUCCESS(Status))
            goto out;
        ccb = e4_ccb_new();
        if (!ccb) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        ccb->name.Buffer = path.buf;
        ccb->name.Length = path.len;
        ccb->name.MaximumLength = path.max;
        ccb->case_sensitive = !r.ci;
        path.buf = NULL;
        Status = attach(&r, fcb, ccb, granted);
        if (!NT_SUCCESS(Status))
            goto out;
        fcb = NULL;
        ccb = NULL;
        Irp->IoStatus.Information = FILE_OPENED;
    }

out:
    if (ccb)
        e4_ccb_free(ccb);
    if (fcb)
        e4_fcb_put(fcb);
    if (cur)
        e4_iput(cur);
    e4_free(path.buf);
    e4_free(found);
    e4_free(u8);
    return e4_complete(Irp, Status, Irp->IoStatus.Information);
}
