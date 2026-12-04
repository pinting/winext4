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

static bool valid_ea_name(const char* name, unsigned len) {
    static const char bad[] = "\"*+,/:;<=>?[\\]|";

    if (len == 0 || len > 254)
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

/* FileEaInformation: what a full listing would take */
ULONG e4_ea_size(e4_fcb* fcb) {
    struct collect c = { 0 };
    ULONG total = 0;

    if (!fcb->inode || fcb->attr.encrypted)
        return 0;
    c.e = e4_alloc(PagedPool, MAX_EAS * sizeof(struct ea_ent));
    if (!c.e)
        return 0;
    e4_ilock_shared(fcb->inode);
    e4_xattr_list(fcb->inode, collect_one, &c);
    e4_iunlock(fcb->inode);
    for (ULONG i = 0; i < c.n; i++)
        total += (entry_size(c.e[i].nlen, c.e[i].vsize) + 3) & ~3UL;
    e4_free(c.e);
    return total;
}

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
    if (!fcb || fcb->type != E4_NODE_FCB || !fcb->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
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
    if (sl->Parameters.QueryEa.EaList && list_len) {
        list = e4_alloc(PagedPool, list_len);
        if (!list) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        __try {
            if (Irp->RequestorMode != KernelMode)
                ProbeForRead(sl->Parameters.QueryEa.EaList, list_len, 1);
            RtlCopyMemory(list, sl->Parameters.QueryEa.EaList, list_len);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Status = GetExceptionCode();
        }
        if (!NT_SUCCESS(Status))
            goto out;
    }

    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    e4_ilock_shared(fcb->inode);
    {
        int err = e4_xattr_list(fcb->inode, collect_one, &c);
        if (err)
            Status = e4_status(err);
    }

    __try {
        if (!NT_SUCCESS(Status)) {
        } else if (list) {
            /* by name: each one asked for, empty if missing */
            ULONG off = 0;

            for (;;) {
                FILE_GET_EA_INFORMATION* g = (FILE_GET_EA_INFORMATION*)(list + off);
                ULONG i;

                if (off + FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) > list_len ||
                    off + FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) + g->EaNameLength > list_len) {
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
    e4_free(list);
    return e4_complete(Irp, Status, (NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW) ? used : 0);
}

NTSTATUS e4_set_ea(e4_vcb* vcb, PIRP Irp) {
    return e4_complete(Irp, (vcb->flags & VCB_READONLY) ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_NOT_IMPLEMENTED, 0);
}
