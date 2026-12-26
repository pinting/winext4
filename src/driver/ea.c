/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Extended attributes: the user.* xattrs are the file's EAs (the name without "user.").
 * WSL's $LXUID, $LXGID, $LXMOD and $LXDEV are synthesized from the inode when asked for
 * by name (they don't appear in listings: they aren't stored). */

#include "winext4.h"
#include "ondisk.h"

#define MAX_EAS 512

struct ea_ent {
    char name[256];
    UCHAR nlen;
    ULONG vsize;
};

struct collect {
    struct ea_ent* e;
    ULONG n;
};

static bool name_eq(const char* a, unsigned alen, const char* b, unsigned blen) {
    if (alen != blen)
        return false;
    for (unsigned i = 0; i < alen; i++) {
        char x = a[i], y = b[i];
        if (x >= 'a' && x <= 'z')
            x -= 32;
        if (y >= 'a' && y <= 'z')
            y -= 32;
        if (x != y)
            return false;
    }
    return true;
}

static bool valid_ea_name(const char* name, unsigned len) {
    static const char bad[] = "\"*+,/:;<=>?[\\]|";

    /* (e4_dos_set's, and named streams) */
    if (len == 0 || len > 254 || name_eq(name, len, "DOSATTRIB", 9) ||
        name_eq(name, len, E4_XATTR_REPARSE, sizeof(E4_XATTR_REPARSE) - 1) ||
        name_eq(name, len, E4_XATTR_OBJECT_ID, sizeof(E4_XATTR_OBJECT_ID) - 1) || e4_is_stream_attribute(name, len))
        return false;
    for (unsigned i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c > 0x7E)
            return false;
        for (const char* b = bad; *b; b++)
            if (c == (unsigned char)*b)
                return false;
    }
    return true;
}

static int collect_one(void* ctx, int index, const char* name, unsigned len, uint32_t value_size) {
    struct collect* c = ctx;

    if (index != E4_XATTR_INDEX_USER || !valid_ea_name(name, len) || value_size > 65535)
        return 0;
    if (c->e && c->n < MAX_EAS) {
        RtlCopyMemory(c->e[c->n].name, name, len);
        c->e[c->n].name[len] = 0;
        c->e[c->n].nlen = (UCHAR)len;
        c->e[c->n].vsize = value_size;
    }
    if (c->n < MAX_EAS)
        c->n++;
    return 0;
}

static ULONG entry_size(ULONG nlen, ULONG vlen) {
    return FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) + nlen + 1 + vlen;
}

struct ea_size_ctx {
    ULONG total;
    ULONG count;
};

static int sum_ea_size(void* ctx, int index, const char* name, unsigned len, uint32_t value_size) {
    struct ea_size_ctx* s = ctx;

    if (index != E4_XATTR_INDEX_USER || !valid_ea_name(name, len) || value_size > 65535)
        return 0;
    if (s->count < MAX_EAS) {
        s->total += (entry_size(len, value_size) + 3) & ~3UL;
        s->count++;
    }
    return 0;
}

ULONG e4_ea_size_inode(struct e4_inode* in, bool encrypted, bool locked) {
    struct ea_size_ctx s = { 0 };

    if (!in || encrypted || e4_xattr_none(in))
        return 0;
    if (!locked)
        e4_ilock_shared(in);
    e4_xattr_list(in, sum_ea_size, &s);
    if (!locked)
        e4_iunlock(in);
    return s.total;
}

/* FileEaInformation: what a full listing would take */
ULONG e4_ea_size(e4_fcb* fcb) {
    return e4_ea_size_inode(fcb->inode, fcb->attr.encrypted, false);
}

/* a synthesized WSL EA; false if name isn't one */
static bool lx_ea(e4_fcb* fcb, const char* name, unsigned len, uint8_t* val, ULONG* vlen) {
    unsigned type = fcb->attr.mode & E4_S_IFMT;

    if (name_eq(name, len, "$LXUID", 6)) {
        *(ULONG*)val = fcb->attr.uid;
        *vlen = 4;
    } else if (name_eq(name, len, "$LXGID", 6)) {
        *(ULONG*)val = fcb->attr.gid;
        *vlen = 4;
    } else if (name_eq(name, len, "$LXMOD", 6)) {
        *(ULONG*)val = fcb->attr.mode;
        *vlen = 4;
    } else if (name_eq(name, len, "$LXDEV", 6) && (type == E4_S_IFCHR || type == E4_S_IFBLK)) {
        ((ULONG*)val)[0] = fcb->attr.rdev_major;
        ((ULONG*)val)[1] = fcb->attr.rdev_minor;
        *vlen = 8;
    } else
        return false;
    return true;
}

/* appends one FILE_FULL_EA_INFORMATION; false if it doesn't fit */
static bool put_ea(uint8_t* out, ULONG len, ULONG* used, ULONG* last, ULONG count, const char* name, UCHAR nlen,
                   const void* val, ULONG vlen) {
    ULONG start = count ? (*used + 3) & ~3UL : 0;
    ULONG size = entry_size(nlen, vlen);
    FILE_FULL_EA_INFORMATION* e;

    if (start > len || len - start < size)
        return false;
    e = (FILE_FULL_EA_INFORMATION*)(out + start);
    e->NextEntryOffset = 0;
    e->Flags = 0;
    e->EaNameLength = nlen;
    e->EaValueLength = (USHORT)vlen;
    RtlCopyMemory(e->EaName, name, nlen);
    e->EaName[nlen] = 0;
    if (vlen)
        RtlCopyMemory(e->EaName + nlen + 1, val, vlen);
    if (count)
        ((FILE_FULL_EA_INFORMATION*)(out + *last))->NextEntryOffset = start - *last;
    *last = start;
    *used = start + size;
    return true;
}

static int get_value(e4_fcb* fcb, const struct ea_ent* e, uint8_t* val, ULONG* vlen) {
    size_t got = 0;
    int err = e4_xattr_get(fcb->inode, E4_XATTR_INDEX_USER, e->name, e->nlen, val, 65536, &got);

    *vlen = (ULONG)got;
    return err;
}

NTSTATUS e4_query_ea(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    ULONG len = sl->Parameters.QueryEa.Length, list_len = sl->Parameters.QueryEa.EaListLength;
    bool single = (sl->Flags & SL_RETURN_SINGLE_ENTRY) != 0;
    struct collect c = { 0 };
    uint8_t* out;
    uint8_t* val = NULL;
    uint8_t* list = NULL;
    ULONG used = 0, last = 0, count = 0, vlen;
    NTSTATUS Status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(vcb);
    if (!fcb || fcb->type != E4_NODE_FCB || !e4_file_of(fcb)->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    fcb = e4_file_of(fcb);
    if (fcb->attr.encrypted)
        return e4_complete(Irp, STATUS_ACCESS_DENIED, 0);
    out = e4_user_buffer(Irp);
    if (!out && len)
        return e4_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    c.e = e4_alloc(PagedPool, MAX_EAS * sizeof(struct ea_ent));
    val = e4_alloc(PagedPool, 65536);
    if (!c.e || !val) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    if (sl->Parameters.QueryEa.EaList && list_len)
        /* the I/O manager already copied the caller's EaList into a kernel buffer */
        list = sl->Parameters.QueryEa.EaList;

    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    e4_ilock_shared(fcb->inode);
    {
        int err = e4_xattr_list(fcb->inode, collect_one, &c);
        if (err)
            Status = e4_status(err);
    }

    __try {
        if (len && !Irp->MdlAddress && Irp->RequestorMode != KernelMode)
            ProbeForWrite(out, len, 1);
        if (!NT_SUCCESS(Status)) {
        } else if (list) {
            /* by name: each one asked for, empty if missing */
            ULONG off = 0;

            for (;;) {
                FILE_GET_EA_INFORMATION* g = (FILE_GET_EA_INFORMATION*)(list + off);
                ULONG i;

                if (off > list_len || list_len - off < FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) ||
                    list_len - off - FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) < g->EaNameLength) {
                    Status = STATUS_EA_LIST_INCONSISTENT;
                    break;
                }
                vlen = 0;
                if (!lx_ea(fcb, g->EaName, g->EaNameLength, val, &vlen)) {
                    for (i = 0; i < c.n; i++)
                        if (name_eq(c.e[i].name, c.e[i].nlen, g->EaName, g->EaNameLength))
                            break;
                    if (i < c.n) {
                        int err = get_value(fcb, &c.e[i], val, &vlen);
                        if (err) {
                            Status = e4_status(err);
                            break;
                        }
                    }
                }
                if (!put_ea(out, len, &used, &last, count, g->EaName, g->EaNameLength, val, vlen)) {
                    Status = count ? STATUS_BUFFER_OVERFLOW : STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                count++;
                if (single || !g->NextEntryOffset)
                    break;
                off += g->NextEntryOffset;
            }
        } else {
            /* a listing from the index (1-based in the request, 0-based in the CCB) */
            ULONG i;

            if (sl->Flags & SL_INDEX_SPECIFIED)
                ccb->ea_index = sl->Parameters.QueryEa.EaIndex ? sl->Parameters.QueryEa.EaIndex - 1 : 0;
            else if (sl->Flags & SL_RESTART_SCAN)
                ccb->ea_index = 0;
            i = ccb->ea_index;
            if (c.n == 0)
                Status = STATUS_NO_EAS_ON_FILE;
            else if (i >= c.n)
                Status = STATUS_NO_MORE_EAS;
            for (; NT_SUCCESS(Status) && i < c.n; i++) {
                int err = get_value(fcb, &c.e[i], val, &vlen);
                if (err) {
                    Status = e4_status(err);
                    break;
                }
                if (!put_ea(out, len, &used, &last, count, c.e[i].name, c.e[i].nlen, val, vlen)) {
                    Status = count ? STATUS_BUFFER_OVERFLOW : STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                count++;
                if (single) {
                    i++;
                    break;
                }
            }
            ccb->ea_index = i;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
    }
    e4_iunlock(fcb->inode);
    ExReleaseResourceLite(&fcb->main);

out:
    e4_free(c.e);
    e4_free(val);
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? used : 0);
}

/* applies a FILE_FULL_EA_INFORMATION list (already validated): an empty value removes
 * the EA, names match case-insensitively (as on Windows); $LXUID, $LXGID and $LXMOD
 * change the owner and the permissions */
NTSTATUS e4_apply_eas(e4_fcb* fcb, const FILE_FULL_EA_INFORMATION* eas, ULONG len) {
    struct collect c = { 0 };
    struct e4_setattr sa;
    const uint8_t* p = (const uint8_t*)eas;
    ULONG off = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    int err = 0;

    if (fcb->attr.encrypted)
        return STATUS_ACCESS_DENIED;
    c.e = e4_alloc(PagedPool, MAX_EAS * sizeof(struct ea_ent));
    if (!c.e)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(&sa, sizeof(sa));

    e4_ilock_excl(fcb->inode);
    err = e4_xattr_list(fcb->inode, collect_one, &c);
    for (;;) {
        const FILE_FULL_EA_INFORMATION* e = (const FILE_FULL_EA_INFORMATION*)(p + off);
        const char* name = e->EaName;
        unsigned nlen = e->EaNameLength;
        const uint8_t* val = (const uint8_t*)e->EaName + nlen + 1;
        ULONG vlen = e->EaValueLength, i;

        if (err)
            break;
        if (off + FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) > len) {
            Status = STATUS_EA_LIST_INCONSISTENT;
            break;
        }
        if (name_eq(name, nlen, "$LXUID", 6) || name_eq(name, nlen, "$LXGID", 6) || name_eq(name, nlen, "$LXMOD", 6)) {
            ULONG v;
            if (vlen != 4) {
                Status = STATUS_INVALID_EA_NAME;
                break;
            }
            RtlCopyMemory(&v, val, 4);
            if (name[3] == 'U' || name[3] == 'u') {
                sa.uid = v;
                sa.mask |= E4_SET_UID;
            } else if (name[3] == 'G' || name[3] == 'g') {
                sa.gid = v;
                sa.mask |= E4_SET_GID;
            } else {
                sa.mode = (uint16_t)(v & 07777);
                sa.mask |= E4_SET_MODE;
            }
        } else if (name_eq(name, nlen, "$LXDEV", 6)) {
            /* device numbers are given at creation, by mknod */
        } else if (!valid_ea_name(name, nlen)) {
            Status = STATUS_INVALID_EA_NAME;
            break;
        } else {
            /* the old spelling goes */
            for (i = 0; i < c.n && !err; i++) {
                if (!c.e[i].nlen || !name_eq(c.e[i].name, c.e[i].nlen, name, nlen))
                    continue;
                if (vlen && c.e[i].nlen == nlen && RtlEqualMemory(c.e[i].name, name, nlen))
                    continue;   /* replaced in place below */
                err = e4_xattr_set(fcb->inode, E4_XATTR_INDEX_USER, c.e[i].name, c.e[i].nlen, NULL, 0, 0);
                if (err == E4_ERR_NODATA)
                    err = 0;
                c.e[i].nlen = 0;
            }
            if (!err && vlen)
                err = e4_xattr_set(fcb->inode, E4_XATTR_INDEX_USER, name, nlen, val, vlen, 0);
            if (!err && vlen && c.n < MAX_EAS) {
                bool known = false;
                for (i = 0; i < c.n; i++)
                    if (c.e[i].nlen == nlen && RtlEqualMemory(c.e[i].name, name, nlen))
                        known = true;
                if (!known) {
                    RtlCopyMemory(c.e[c.n].name, name, nlen);
                    c.e[c.n].nlen = (UCHAR)nlen;
                    c.n++;
                }
            }
        }
        if (!e->NextEntryOffset)
            break;
        off += e->NextEntryOffset;
    }
    if (!err && NT_SUCCESS(Status) && sa.mask) {
        e4_now(&sa.ctime);
        sa.mask |= E4_SET_CTIME;
        err = e4_setattr(fcb->inode, &sa);
    }
    e4_iunlock(fcb->inode);
    e4_free(c.e);
    e4_fcb_refresh(fcb);
    if (err)
        return err == E4_ERR_NOSPC ? STATUS_DISK_FULL : err == E4_ERR_RANGE ? STATUS_EA_TOO_LARGE : e4_status(err);
    return Status;
}

NTSTATUS e4_set_ea(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    ULONG len = sl->Parameters.SetEa.Length, bad = 0;
    void* buf;
    void* kbuf = NULL;
    NTSTATUS Status = STATUS_SUCCESS;

    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (!fcb || fcb->type != E4_NODE_FCB || !e4_file_of(fcb)->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    fcb = e4_file_of(fcb);
    buf = e4_user_buffer(Irp);
    if (!buf || !len)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    /* a copy, always: the caller can still write to its buffer, and what's checked must be
     * what's used */
    {
        kbuf = e4_alloc(PagedPool, len);
        if (!kbuf)
            return e4_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        __try {
            if (!Irp->MdlAddress && Irp->RequestorMode != KernelMode)
                ProbeForRead(buf, len, 1);
            RtlCopyMemory(kbuf, buf, len);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Status = GetExceptionCode();
        }
        if (!NT_SUCCESS(Status)) {
            e4_free(kbuf);
            return e4_complete(Irp, Status, 0);
        }
        buf = kbuf;
    }
    Status = IoCheckEaBufferValidity(buf, len, &bad);
    if (!NT_SUCCESS(Status)) {
        e4_free(kbuf);
        return e4_complete(Irp, Status, bad);
    }
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    Status = e4_apply_eas(fcb, buf, len);
    ExReleaseResourceLite(&fcb->main);
    e4_free(kbuf);
    if (NT_SUCCESS(Status) && ccb)
        e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_EA, FILE_ACTION_MODIFIED);
    return e4_complete(Irp, Status, 0);
}
