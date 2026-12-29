/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Access control. If a file has been given an ACL on Windows, we store its security descriptor
 * in the xattr security.NTACL. This is the same as Samba, using version 1 of its format, which
 * is only the descriptor. Linux uses its own permissions and ignores this. The driver in turn
 * ignores Linux's owners, modes and POSIX ACLs.
 *
 * All other files have the same default descriptor. The owner and group are Administrators, and
 * everyone has full access, which directories pass on to anything inside them. The root
 * directory is different, with everyone having the same rights as on a new NTFS volume. Only
 * administrators can change its owner and ACL, as otherwise any user could lock everybody else
 * out of the volume.
 *
 * A new file only gets its own descriptor if its creator has provided one, or if its directory
 * has one. So if nobody sets any ACLs, the volume stays as Linux created it.
 *
 * The rules are those in [MS-FSA] 2.1.5.1. The kernel's SeAccessCheck evaluates the descriptors. */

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

/* Used if the descriptor on disk is invalid. This gives nobody access, but an administrator can
 * set a new one. */
static const closed_sd descriptor_of_damaged = {
    .sd = SD_HEADER(closed_sd),
    .owner = ADMINISTRATORS,
    .group = ADMINISTRATORS,
    .acl = { ACL_REVISION, 0, sizeof(closed_sd) - FIELD_OFFSET(closed_sd, acl), 1, 0 },
    .administrators = { { ACCESS_ALLOWED_ACE_TYPE, 0, sizeof(ace2) }, FILE_ALL_ACCESS, ADMINISTRATORS },
};

/* Whether everyone has full access. */
static bool open_to_all(const struct e4_attr* a) { return !a->acl && a->ino != E4_ROOT_INO; }

/* ------------------------------------------------------------------------
 * Descriptors
 * ------------------------------------------------------------------------ */

/* Used both when storing a descriptor and when reading it back. */
static bool is_valid(PSECURITY_DESCRIPTOR sd, size_t size) {
    return size <= SD_MAX && RtlValidRelativeSecurityDescriptor(sd, (ULONG)size, OWNER_SECURITY_INFORMATION);
}

/* Reads the inode's own descriptor, to be freed with ExFreePool. Returns E4_ERR_NODATA if it
 * doesn't have one, and E4_ERR_INVAL if it isn't valid. */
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
        err = E4_ERR_NODATA;    /* this is another version of the format */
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

/* Returns a file's descriptor, either its own or the default one. This is allocated from the
 * paged pool, to be freed with ExFreePool. Called without holding the inode's lock. If the
 * descriptor can't be read we return an error rather than allowing access. */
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

/* Stores sd as the file's descriptor. Called with the inode locked exclusively. Returns
 * E4_ERR_INVAL if it isn't valid, as the Se* functions accept a group which isn't a valid SID. */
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

/* Whether to mark the inherited entries in a new file's ACL as such, and add them to the ones
 * provided by its creator. We do this for directories where Windows' tools have set the flag for
 * it, but we don't change an explicit list from the creator. NTFS also ignores
 * SE_DACL_AUTO_INHERIT_REQ there. */
static bool marks_inherited(PSECURITY_DESCRIPTOR parent, PSECURITY_DESCRIPTOR given) {
    /* Control has the same offset in absolute and self-relative descriptors */
    if (given && (((PISECURITY_DESCRIPTOR_RELATIVE)given)->Control & SE_DACL_PRESENT))
        return false;
    return (((PISECURITY_DESCRIPTOR_RELATIVE)parent)->Control & SE_DACL_AUTO_INHERITED) != 0;
}

/* Returns the descriptor for a new file in dir, to be freed with ExFreePool, or NULL if it
 * should have the default one. */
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

/* Whether the caller has all of these rights to the file. Called without holding any of its
 * locks. */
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

/* Whether the caller can create new files in the directory. */
bool e4_may_add(const e4_caller* c, struct e4_inode* dir, bool is_dir) {
    return e4_allows(c, dir, is_dir ? FILE_ADD_SUBDIRECTORY : FILE_ADD_FILE) || (c->backup && has_privilege(c, SE_RESTORE_PRIVILEGE));
}

/* Returns the rights to a file that come from its directory, whatever the file's own ACL says. */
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

/* Works out which of the requested rights the caller gets for a file in directory folder (0 if
 * unknown). For MAXIMUM_ALLOWED this is everything they can have. also contains the rights
 * needed by the open itself. Called without holding any inode locks. */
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

/* Whether the user sending this request can replace victim in directory dir with another file. */
bool e4_may_replace(PIRP Irp, struct e4_inode* dir, struct e4_inode* victim) {
    SECURITY_SUBJECT_CONTEXT subject;
    e4_caller c = { .subject = &subject, .mode = Irp->RequestorMode };
    bool ok;

    SeCaptureSubjectContext(&subject);
    ok = e4_allows(&c, victim, DELETE) || e4_allows(&c, dir, FILE_DELETE_CHILD);
    SeReleaseSubjectContext(&subject);
    return ok;
}

/* Returns the rights that the calling user has to the file, whatever its handle was opened with. */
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
        fcb = vcb->root_fcb;    /* for the volume itself */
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
    /* IRP_MJ_QUERY_SECURITY has to return STATUS_BUFFER_OVERFLOW, with the size needed in
     * IoStatus.Information. The I/O manager copies that to LengthNeeded, and turns the status
     * into STATUS_BUFFER_TOO_SMALL. */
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
