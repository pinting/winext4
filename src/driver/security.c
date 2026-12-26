/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Who may do what. A file that has been given access rights by Windows keeps its security descriptor in the extended
 * attribute security.NTACL, as Samba does (version 1 of its format: the descriptor alone). Linux goes by its own modes
 * and doesn't know of it, nor does the driver go by Linux' owners, modes and POSIX ACLs.
 *
 * All other files have the same descriptor: owner and group Administrators, full access for everyone, which folders
 * hand down. Only in the root folder everyone has no more than they have on a new NTFS volume: its owner and its access
 * rights are the administrators' to change, or any user could lock all others out of the volume.
 *
 * A new file gets a descriptor of its own only if its maker gave it one, or if its folder has one: volumes where nobody
 * sets access rights stay as Linux made them.
 *
 * The rules are those of [MS-FSA] 2.1.5.1; the kernel's SeAccessCheck reads the descriptors. */

#include "winext4.h"
#include "ondisk.h"

#ifndef SEF_DACL_AUTO_INHERIT
#define SEF_DACL_AUTO_INHERIT 0x01
#endif

#define SD_MAX 65535

static const uint8_t header[] = E4_ACL_HEADER;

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
    ACE_HEADER header;
    ACCESS_MASK mask;
    sid2 sid;
} ace2;

typedef struct {
    ACE_HEADER header;
    ACCESS_MASK mask;
    sid1 sid;
} ace1;

typedef struct {
    SECURITY_DESCRIPTOR_RELATIVE sd;
    sid2 owner, group;
    ACL acl;
    ace1 everyone;
} default_sd;

typedef struct {
    SECURITY_DESCRIPTOR_RELATIVE sd;
    sid2 owner, group;
    ACL acl;
    ace2 administrators;
    ace1 everyone, handed_down;
} root_sd;

typedef struct {
    SECURITY_DESCRIPTOR_RELATIVE sd;
    sid2 owner, group;
    ACL acl;
    ace2 administrators;
} closed_sd;
#pragma pack(pop)

#define ADMINISTRATORS { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } }
#define EVERYONE { 1, 1, { 0, 0, 0, 0, 0, 1 }, { 0 } }
#define FOLDERS_HAND_DOWN (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
#define MODIFY (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE)
#define SD_HEADER(type) { SECURITY_DESCRIPTOR_REVISION, 0, SE_SELF_RELATIVE | SE_DACL_PRESENT, FIELD_OFFSET(type, owner), \
                          FIELD_OFFSET(type, group), 0, FIELD_OFFSET(type, acl) }

static const default_sd default_of_files = {
    .sd = SD_HEADER(default_sd),
    .owner = ADMINISTRATORS,
    .group = ADMINISTRATORS,
    .acl = { ACL_REVISION, 0, sizeof(default_sd) - FIELD_OFFSET(default_sd, acl), 1, 0 },
    .everyone = { { ACCESS_ALLOWED_ACE_TYPE, 0, sizeof(ace1) }, FILE_ALL_ACCESS, EVERYONE },
};

static const root_sd default_of_root = {
    .sd = SD_HEADER(root_sd),
    .owner = ADMINISTRATORS,
    .group = ADMINISTRATORS,
    .acl = { ACL_REVISION, 0, sizeof(root_sd) - FIELD_OFFSET(root_sd, acl), 3, 0 },
    .administrators = { { ACCESS_ALLOWED_ACE_TYPE, 0, sizeof(ace2) }, FILE_ALL_ACCESS, ADMINISTRATORS },
    .everyone = { { ACCESS_ALLOWED_ACE_TYPE, 0, sizeof(ace1) }, MODIFY, EVERYONE },
    .handed_down = { { ACCESS_ALLOWED_ACE_TYPE, FOLDERS_HAND_DOWN | INHERIT_ONLY_ACE, sizeof(ace1) }, FILE_ALL_ACCESS, EVERYONE },
};

/* instead of one on the disk that isn't valid: nobody is let in by it, but an administrator can give the file another */
static const closed_sd descriptor_of_damaged = {
    .sd = SD_HEADER(closed_sd),
    .owner = ADMINISTRATORS,
    .group = ADMINISTRATORS,
    .acl = { ACL_REVISION, 0, sizeof(closed_sd) - FIELD_OFFSET(closed_sd, acl), 1, 0 },
    .administrators = { { ACCESS_ALLOWED_ACE_TYPE, 0, sizeof(ace2) }, FILE_ALL_ACCESS, ADMINISTRATORS },
};

/* anybody may do anything with it */
static bool open_to_all(const struct e4_attr* a) { return !a->acl && a->ino != E4_ROOT_INO; }

/* ------------------------------------------------------------------------
 * Descriptors
 * ------------------------------------------------------------------------ */

/* what is stored and what is read back pass the same check */
static bool is_valid(PSECURITY_DESCRIPTOR sd, size_t size) {
    return size <= SD_MAX && RtlValidRelativeSecurityDescriptor(sd, (ULONG)size, OWNER_SECURITY_INFORMATION);
}

/* the descriptor that the inode has of its own, for ExFreePool; E4_ERR_NODATA: it has none, E4_ERR_INVAL: it isn't valid */
static int load_own(struct e4_inode* inode, PSECURITY_DESCRIPTOR* out) {
    uint8_t* value = NULL;
    size_t size = 0;
    int err;

    e4_ilock_shared(inode);
    err = e4_xattr_get(inode, E4_XATTR_INDEX_SECURITY, E4_XATTR_ACL, sizeof(E4_XATTR_ACL) - 1, NULL, 0, &size);
    if (!err && size > SD_MAX + sizeof(header))
        err = E4_ERR_INVAL;
    if (!err) {
        value = ExAllocatePoolWithTag(PagedPool, max(size, 1), E4_TAG);
        err = value ? e4_xattr_get(inode, E4_XATTR_INDEX_SECURITY, E4_XATTR_ACL, sizeof(E4_XATTR_ACL) - 1, value, size,
                                   &size) : E4_ERR_NOMEM;
    }
    e4_iunlock(inode);
    if (!err && (size <= sizeof(header) || !RtlEqualMemory(value, header, sizeof(header))))
        err = E4_ERR_NODATA;    /* (another version of the format) */
    if (!err) {
        size -= sizeof(header);
        RtlMoveMemory(value, value + sizeof(header), size);
        if (!is_valid(value, size))
            err = E4_ERR_INVAL;
    }
    if (err && value)
        ExFreePool(value);
    if (!err)
        *out = value;
    return err;
}

static PSECURITY_DESCRIPTOR copy_of(const void* sd, ULONG size) {
    void* copy = ExAllocatePoolWithTag(PagedPool, size, E4_TAG);

    if (copy)
        RtlCopyMemory(copy, sd, size);
    return copy;
}

/* The file's descriptor, its own or the default one: from the paged pool, for ExFreePool. The inode's lock isn't held.
 * Nobody is let in because a descriptor can't be read: that's an error. */
static NTSTATUS load(struct e4_inode* inode, PSECURITY_DESCRIPTOR* out) {
    struct e4_attr a;
    int err;

    e4_getattr(inode, &a);
    err = a.acl ? load_own(inode, out) : E4_ERR_NODATA;
    if (err == E4_ERR_INVAL)
        *out = copy_of(&descriptor_of_damaged, sizeof(descriptor_of_damaged));
    else if (err != E4_ERR_NODATA)
        return e4_status(err);
    else if (a.ino == E4_ROOT_INO)
        *out = copy_of(&default_of_root, sizeof(default_of_root));
    else {
        *out = copy_of(&default_of_files, sizeof(default_of_files));
        if (*out && (a.mode & E4_S_IFMT) == E4_S_IFDIR)
            ((default_sd*)*out)->everyone.header.AceFlags = FOLDERS_HAND_DOWN;
    }
    return *out ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

/* sd becomes the file's; its inode's lock is held exclusively. E4_ERR_INVAL: it isn't valid (Se*'s functions let
 * a group pass that is no SID) */
int e4_sd_store(struct e4_inode* inode, PSECURITY_DESCRIPTOR sd) {
    ULONG size = RtlLengthSecurityDescriptor(sd);
    uint8_t* value;
    int err;

    if (size > SD_MAX)
        return E4_ERR_RANGE;
    if (!is_valid(sd, size))
        return E4_ERR_INVAL;
    value = e4_alloc(PagedPool, sizeof(header) + size);
    if (!value)
        return E4_ERR_NOMEM;
    RtlCopyMemory(value, header, sizeof(header));
    RtlCopyMemory(value + sizeof(header), sd, size);
    err = e4_xattr_set(inode, E4_XATTR_INDEX_SECURITY, E4_XATTR_ACL, sizeof(E4_XATTR_ACL) - 1, value,
                       sizeof(header) + size, 0);
    e4_free(value);
    return err;
}

/* Whether the entries that a new file inherits are marked as such, and are added to those that its maker gave it: in
 * folders where Windows' tools have said so, but a maker's own list stays as it is (NTFS doesn't even heed
 * SE_DACL_AUTO_INHERIT_REQ in it). */
static bool marks_inherited(PSECURITY_DESCRIPTOR parent, PSECURITY_DESCRIPTOR given) {
    /* (Control is at the same place in absolute and self-relative descriptors) */
    if (given && (((PISECURITY_DESCRIPTOR_RELATIVE)given)->Control & SE_DACL_PRESENT))
        return false;
    return (((PISECURITY_DESCRIPTOR_RELATIVE)parent)->Control & SE_DACL_AUTO_INHERITED) != 0;
}

/* What a new file in dir has to be given (for ExFreePool), or NULL if the default one is right */
NTSTATUS e4_sd_for_new(const e4_caller* c, struct e4_inode* dir, bool is_dir, PSECURITY_DESCRIPTOR* out) {
    PSECURITY_DESCRIPTOR given = c->access ? c->access->SecurityDescriptor : NULL, parent;
    struct e4_attr a;
    NTSTATUS Status;

    *out = NULL;
    e4_getattr(dir, &a);
    if (!given && !a.acl)
        return STATUS_SUCCESS;
    Status = load(dir, &parent);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = SeAssignSecurityEx(parent, given, out, NULL, is_dir,
                                marks_inherited(parent, given) ? SEF_DACL_AUTO_INHERIT : 0,
                                c->subject, IoGetFileObjectGenericMapping(), PagedPool);
    ExFreePool(parent);
    return Status;
}

/* ------------------------------------------------------------------------
 * Checks
 * ------------------------------------------------------------------------ */

void e4_caller_of_create(e4_caller* c, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    c->access = sl->Parameters.Create.SecurityContext->AccessState;
    c->subject = &c->access->SubjectSecurityContext;
    c->mode = sl->Flags & SL_FORCE_ACCESS_CHECK ? UserMode : Irp->RequestorMode;
    c->backup = (sl->Parameters.Create.Options & FILE_OPEN_FOR_BACKUP_INTENT) != 0;
    c->traverses = c->mode == KernelMode || (c->access->Flags & TOKEN_HAS_TRAVERSE_PRIVILEGE);
}

static bool has_privilege(const e4_caller* c, ULONG privilege) {
    PRIVILEGE_SET set;

    RtlZeroMemory(&set, sizeof(set));
    set.PrivilegeCount = 1;
    set.Control = PRIVILEGE_SET_ALL_NECESSARY;
    set.Privilege[0].Luid.LowPart = privilege;
    return SePrivilegeCheck(&set, c->subject, c->mode);
}

static NTSTATUS check(const e4_caller* c, PSECURITY_DESCRIPTOR sd, ACCESS_MASK want, ACCESS_MASK had, ACCESS_MASK* got) {
    PPRIVILEGE_SET used = NULL;
    NTSTATUS Status = STATUS_ACCESS_DENIED;
    bool ok = SeAccessCheck(sd, c->subject, FALSE, want, had, &used, IoGetFileObjectGenericMapping(), c->mode, got, &Status);

    if (used) {
        if (ok && c->access)
            SeAppendPrivileges(c->access, used);
        SeFreePrivileges(used);
    }
    return ok ? STATUS_SUCCESS : NT_SUCCESS(Status) ? STATUS_ACCESS_DENIED : Status;
}

/* whether the caller may do all this with the file; no lock of its is held */
bool e4_allows(const e4_caller* c, struct e4_inode* inode, ACCESS_MASK want) {
    PSECURITY_DESCRIPTOR sd;
    struct e4_attr a;
    ACCESS_MASK got;
    bool ok;

    e4_getattr(inode, &a);
    if (c->mode == KernelMode || open_to_all(&a))
        return true;
    if (!NT_SUCCESS(load(inode, &sd)))
        return false;
    ok = NT_SUCCESS(check(c, sd, want, 0, &got));
    ExFreePool(sd);
    return ok;
}

/* whether new files may be made in the folder */
bool e4_may_add(const e4_caller* c, struct e4_inode* dir, bool is_dir) {
    return e4_allows(c, dir, is_dir ? FILE_ADD_SUBDIRECTORY : FILE_ADD_FILE) || (c->backup && has_privilege(c, SE_RESTORE_PRIVILEGE));
}

/* what the folder's rights give of a file in it, whatever the file's own are */
static ACCESS_MASK from_folder(const e4_caller* c, e4_vcb* vcb, uint32_t folder) {
    struct e4_inode* dir;
    ACCESS_MASK got = 0;

    if (!folder || e4_iget(vcb->fs, folder, &dir))
        return 0;
    if (e4_allows(c, dir, FILE_DELETE_CHILD))
        got |= DELETE;
    if (e4_allows(c, dir, FILE_LIST_DIRECTORY))
        got |= FILE_READ_ATTRIBUTES;
    e4_iput(dir);
    return got;
}

/* What the caller gets of the rights they want on a file (all that they can have, for MAXIMUM_ALLOWED), found in folder
 * (0: unknown). also: what they need for what the opening itself does. No lock of the inodes is held. */
NTSTATUS e4_rights(const e4_caller* c, e4_vcb* vcb, struct e4_inode* inode, uint32_t folder, ACCESS_MASK want,
                   ACCESS_MASK also, ACCESS_MASK* granted) {
    static const ACCESS_MASK of_backup = READ_CONTROL | ACCESS_SYSTEM_SECURITY | FILE_GENERIC_READ | FILE_TRAVERSE;
    static const ACCESS_MASK of_restore = WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY | FILE_GENERIC_WRITE |
                                          FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | DELETE;
    bool all = (want & MAXIMUM_ALLOWED) != 0;
    ACCESS_MASK had = 0, left = want | also, got;
    PSECURITY_DESCRIPTOR sd;
    struct e4_attr a;
    NTSTATUS Status;

    e4_getattr(inode, &a);
    if (c->mode == KernelMode) {
        *granted = (want & ~MAXIMUM_ALLOWED) | (all ? FILE_ALL_ACCESS : 0);
        return STATUS_SUCCESS;
    }
    if (c->backup && has_privilege(c, SE_BACKUP_PRIVILEGE))
        had |= all ? of_backup : left & of_backup;
    if (c->backup && has_privilege(c, SE_RESTORE_PRIVILEGE))
        had |= all ? of_restore : left & of_restore;
    left &= ~had;
    if (open_to_all(&a)) {
        if ((left & ACCESS_SYSTEM_SECURITY) && !has_privilege(c, SE_SECURITY_PRIVILEGE))
            return STATUS_PRIVILEGE_NOT_HELD;
        *granted = had | (left & ~MAXIMUM_ALLOWED) | (all ? FILE_ALL_ACCESS : 0);
        return STATUS_SUCCESS;
    }
    if (!left) {
        *granted = had;
        return STATUS_SUCCESS;
    }
    Status = load(inode, &sd);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = check(c, sd, left, had, &got);
    if (NT_SUCCESS(Status))
        had |= got;
    if (all || (!NT_SUCCESS(Status) && (left & (DELETE | FILE_READ_ATTRIBUTES)))) {
        ACCESS_MASK more = from_folder(c, vcb, folder);

        if (!all)
            more &= left;
        had |= more;
        if (!NT_SUCCESS(Status) && more) {
            left &= ~more;
            Status = STATUS_SUCCESS;
            if (left & ~MAXIMUM_ALLOWED)
                Status = check(c, sd, left, had, &got);
            else
                got = 0;
            if (NT_SUCCESS(Status))
                had |= got;
        }
    }
    ExFreePool(sd);
    *granted = had;
    return Status;
}

/* whether who sends this request may replace the file victim in the folder dir with another one */
bool e4_may_replace(PIRP Irp, struct e4_inode* dir, struct e4_inode* victim) {
    SECURITY_SUBJECT_CONTEXT subject;
    e4_caller c = { .subject = &subject, .mode = Irp->RequestorMode };
    bool ok;

    SeCaptureSubjectContext(&subject);
    ok = e4_allows(&c, victim, DELETE) || e4_allows(&c, dir, FILE_DELETE_CHILD);
    SeReleaseSubjectContext(&subject);
    return ok;
}

/* what the user who asks could do with the file, whatever its handle was opened for */
ACCESS_MASK e4_effective_access(e4_fcb* file, e4_ccb* ccb, PIRP Irp) {
    SECURITY_SUBJECT_CONTEXT subject;
    e4_caller c = { .subject = &subject, .mode = Irp->RequestorMode };
    ACCESS_MASK got = 0;

    if (file->vcb->flags & VCB_READONLY)
        return FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    if (!file->inode || open_to_all(&file->attr))
        return FILE_ALL_ACCESS;
    SeCaptureSubjectContext(&subject);
    if (!NT_SUCCESS(e4_rights(&c, file->vcb, file->inode, ccb ? ccb->parent : 0, MAXIMUM_ALLOWED, 0, &got)))
        got = 0;
    SeReleaseSubjectContext(&subject);
    return got;
}

/* ------------------------------------------------------------------------
 * The requests
 * ------------------------------------------------------------------------ */

NTSTATUS e4_query_security(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    SECURITY_INFORMATION si = sl->Parameters.QuerySecurity.SecurityInformation;
    ULONG len = sl->Parameters.QuerySecurity.Length;
    PSECURITY_DESCRIPTOR sd;
    void* out;
    NTSTATUS Status;

    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    fcb = e4_file_of(fcb);
    if (!fcb->inode)
        fcb = vcb->root_fcb;    /* (the volume itself) */
    ExAcquireResourceSharedLite(&fcb->main, TRUE);
    Status = load(fcb->inode, &sd);
    ExReleaseResourceLite(&fcb->main);
    if (!NT_SUCCESS(Status))
        return e4_complete(Irp, Status, 0);
    out = len ? e4_user_buffer(Irp) : NULL;
    if (len && !out)
        Status = STATUS_INSUFFICIENT_RESOURCES;
    else {
        __try {
            if (out && !Irp->MdlAddress && Irp->RequestorMode != KernelMode)
                ProbeForWrite(out, len, 1);
            Status = SeQuerySecurityDescriptorInfo(&si, out, &len, &sd);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Status = GetExceptionCode();
        }
    }
    ExFreePool(sd);
    /* IRP_MJ_QUERY_SECURITY returns STATUS_BUFFER_OVERFLOW with the required size in
     * IoStatus.Information; the I/O manager copies LengthNeeded and translates it to
     * STATUS_BUFFER_TOO_SMALL for the caller. */
    if (Status == STATUS_BUFFER_TOO_SMALL)
        Status = STATUS_BUFFER_OVERFLOW;
    return e4_complete(Irp, Status, NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW ? len : 0);
}

static NTSTATUS set_security(e4_fcb* fcb, SECURITY_INFORMATION si, PSECURITY_DESCRIPTOR change) {
    PSECURITY_DESCRIPTOR before, sd;
    NTSTATUS Status = load(fcb->inode, &before);

    if (!NT_SUCCESS(Status))
        return Status;
    sd = before;
    Status = SeSetSecurityDescriptorInfo(NULL, &si, change, &sd, PagedPool, IoGetFileObjectGenericMapping());
    if (NT_SUCCESS(Status)) {
        int err;

        e4_ilock_excl(fcb->inode);
        err = e4_sd_store(fcb->inode, sd);
        e4_iunlock(fcb->inode);
        e4_fcb_refresh(fcb);
        Status = err == E4_ERR_INVAL ? STATUS_INVALID_SECURITY_DESCR : err ? e4_xattr_status(fcb, err) : STATUS_SUCCESS;
        if (sd != before)
            ExFreePool(sd);
    }
    ExFreePool(before);
    return Status;
}

NTSTATUS e4_set_security(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    e4_ccb* ccb = sl->FileObject ? sl->FileObject->FsContext2 : NULL;
    NTSTATUS Status;

    if (vcb->flags & VCB_READONLY)
        return e4_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);
    if (!fcb || fcb->type != E4_NODE_FCB || !ccb || !e4_file_of(fcb)->inode)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    fcb = e4_file_of(fcb);
    ExAcquireResourceExclusiveLite(&fcb->main, TRUE);
    Status = set_security(fcb, sl->Parameters.SetSecurity.SecurityInformation, sl->Parameters.SetSecurity.SecurityDescriptor);
    if (NT_SUCCESS(Status))
        e4_keep_archive(fcb, ccb->dot_name);
    ExReleaseResourceLite(&fcb->main);
    if (NT_SUCCESS(Status))
        e4_notify(vcb, &ccb->name, FILE_NOTIFY_CHANGE_SECURITY, FILE_ACTION_MODIFIED);
    return e4_complete(Irp, Status, 0);
}
