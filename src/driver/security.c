/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Security: ext4 stores POSIX ownership and modes, not Windows ACLs (POSIX ACLs in
 * system.posix_acl_* are not translated). Every file reports the same descriptor:
 * owner and group Administrators, Everyone full access (inherited in directories), like
 * FAT. Read-only volumes refuse writes before any of this matters. */

#include "winext4.h"

#pragma pack(push, 1)
typedef struct {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    UCHAR Authority[6];
    ULONG SubAuthority[2];
} sid2;

typedef struct {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    UCHAR Authority[6];
    ULONG SubAuthority[1];
} sid1;

typedef struct {
    UCHAR AceType;
    UCHAR AceFlags;
    USHORT AceSize;
    ACCESS_MASK Mask;
    sid1 Sid;
} ace_everyone;

typedef struct {
    UCHAR AclRevision;
    UCHAR Sbz1;
    USHORT AclSize;
    USHORT AceCount;
    USHORT Sbz2;
    ace_everyone ace;
} acl1;

typedef struct {
    UCHAR Revision;
    UCHAR Sbz1;
    USHORT Control;
    ULONG Owner;
    ULONG Group;
    ULONG Sacl;
    ULONG Dacl;
} sd_rel;
#pragma pack(pop)

static const sid2 admins = { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } };

NTSTATUS e4_query_security(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    SECURITY_INFORMATION si = sl->Parameters.QuerySecurity.SecurityInformation;
    ULONG len = sl->Parameters.QuerySecurity.Length;
    uint8_t tmp[sizeof(sd_rel) + 2 * sizeof(sid2) + sizeof(acl1)];
    sd_rel* sd = (sd_rel*)tmp;
    ULONG off = sizeof(sd_rel);
    void* out;
    NTSTATUS Status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(vcb);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    RtlZeroMemory(tmp, sizeof(tmp));
    sd->Revision = SECURITY_DESCRIPTOR_REVISION;
    sd->Control = SE_SELF_RELATIVE;
    if (si & OWNER_SECURITY_INFORMATION) {
        sd->Owner = off;
        RtlCopyMemory(tmp + off, &admins, sizeof(admins));
        off += sizeof(admins);
    }
    if (si & GROUP_SECURITY_INFORMATION) {
        sd->Group = off;
        RtlCopyMemory(tmp + off, &admins, sizeof(admins));
        off += sizeof(admins);
    }
    if (si & DACL_SECURITY_INFORMATION) {
        acl1* acl = (acl1*)(tmp + off);

        sd->Control |= SE_DACL_PRESENT;
        sd->Dacl = off;
        acl->AclRevision = ACL_REVISION;
        acl->AclSize = sizeof(acl1);
        acl->AceCount = 1;
        acl->ace.AceType = ACCESS_ALLOWED_ACE_TYPE;
        acl->ace.AceFlags = e4_file_of(fcb)->is_dir ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : 0;
        acl->ace.AceSize = sizeof(ace_everyone);
        acl->ace.Mask = FILE_ALL_ACCESS;
        acl->ace.Sid.Revision = 1;
        acl->ace.Sid.SubAuthorityCount = 1;
        acl->ace.Sid.Authority[5] = 1;     /* SECURITY_WORLD_SID_AUTHORITY */
        acl->ace.Sid.SubAuthority[0] = 0;  /* SECURITY_WORLD_RID */
        off += sizeof(acl1);
    }

    /* IRP_MJ_QUERY_SECURITY returns STATUS_BUFFER_OVERFLOW with the required size in
     * IoStatus.Information; the I/O manager copies LengthNeeded and translates it to
     * STATUS_BUFFER_TOO_SMALL for the caller. */
    if (len < off)
        return e4_complete(Irp, STATUS_BUFFER_OVERFLOW, off);
    out = e4_user_buffer(Irp);
    if (!out)
        return e4_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    __try {
        if (!Irp->MdlAddress && Irp->RequestorMode != KernelMode)
            ProbeForWrite(out, off, 1);
        RtlCopyMemory(out, tmp, off);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
    }
    return e4_complete(Irp, Status, NT_SUCCESS(Status) ? off : 0);
}

NTSTATUS e4_set_security(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_ccb* ccb = sl->FileObject ? sl->FileObject->FsContext2 : NULL;

    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (ccb && ccb->name.Length)
        e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_SECURITY, FILE_ACTION_MODIFIED);
    return e4_complete(Irp, STATUS_SUCCESS, 0);
}
