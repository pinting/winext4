/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_QUERY_INFORMATION (setting: setinfo.c). */

#include "winext4.h"
#include "ondisk.h"

ULONG e4_ea_size(e4_fcb* fcb);

static LONGLONG creation_time(const struct e4_attr* a) {
    /* without a birth time (128-byte inodes), the modification time is the best guess */
    return e4_nt_time(a->has_crtime ? &a->crtime : &a->mtime);
}

static void fill_basic(e4_fcb* fcb, e4_ccb* ccb, FILE_BASIC_INFORMATION* b) {
    fcb = e4_file_of(fcb);
    RtlZeroMemory(b, sizeof(*b));
    if (fcb->inode) {
        b->CreationTime.QuadPart = creation_time(&fcb->attr);
        b->LastAccessTime.QuadPart = e4_nt_time(&fcb->attr.atime);
        b->LastWriteTime.QuadPart = e4_fcb_mtime(fcb);
        b->ChangeTime.QuadPart = e4_fcb_ctime(fcb);
    }
    b->FileAttributes = e4_fcb_attributes(fcb, ccb);
}

static void fill_standard(e4_fcb* fcb, FILE_STANDARD_INFORMATION* s) {
    RtlZeroMemory(s, sizeof(*s));
    if (fcb->is_volume) {
        s->EndOfFile = fcb->header.FileSize;
        s->AllocationSize = fcb->header.AllocationSize;
        s->NumberOfLinks = 1;
        return;
    }
    if (fcb->base) {
        s->EndOfFile = fcb->header.FileSize;
        s->AllocationSize = fcb->header.AllocationSize;
    } else if (!fcb->is_dir) {
        s->EndOfFile.QuadPart = (LONGLONG)e4_fcb_shown_size(fcb);
        s->AllocationSize.QuadPart = (LONGLONG)e4_fcb_shown_space(fcb);
    }
    s->NumberOfLinks = e4_fcb_links(e4_file_of(fcb));
    s->DeletePending = fcb->delete_pending;
    s->Directory = fcb->is_dir || fcb->leads_to_folder;
}

static void fill_stat(e4_fcb* fcb, e4_ccb* ccb, E4_FILE_STAT_INFORMATION* s) {
    FILE_BASIC_INFORMATION b;
    FILE_STANDARD_INFORMATION st;

    fill_basic(fcb, ccb, &b);
    fill_standard(fcb, &st);
    RtlZeroMemory(s, sizeof(*s));
    fcb = e4_file_of(fcb);
    s->FileId.QuadPart = fcb->ino;
    s->CreationTime = b.CreationTime;
    s->LastAccessTime = b.LastAccessTime;
    s->LastWriteTime = b.LastWriteTime;
    s->ChangeTime = b.ChangeTime;
    s->AllocationSize = st.AllocationSize;
    s->EndOfFile = st.EndOfFile;
    s->FileAttributes = b.FileAttributes;
    s->ReparseTag = fcb->inode ? e4_reparse_tag(&fcb->attr) : 0;
    s->NumberOfLinks = st.NumberOfLinks;
    s->EffectiveAccess = (fcb->vcb->flags & VCB_READONLY) ? (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE) : FILE_ALL_ACCESS;
}

/* copies a name into a variable-length structure; STATUS_BUFFER_OVERFLOW if it's cut */
static NTSTATUS put_name(void* base, ULONG fixed, ULONG avail, WCHAR* dst, const UNICODE_STRING* name, ULONG* used) {
    ULONG room = avail > fixed ? avail - fixed : 0;
    ULONG n = min(room, (ULONG)name->Length) & ~1UL;

    UNREFERENCED_PARAMETER(base);
    RtlCopyMemory(dst, name->Buffer, n);
    *used = fixed + n;
    return n < name->Length ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

static const UNICODE_STRING* display_name(e4_ccb* ccb, UNICODE_STRING* tmp) {
    if (ccb && ccb->name.Length)
        return &ccb->name;
    RtlInitUnicodeString(tmp, L"\\");
    return tmp;
}

NTSTATUS e4_query_info(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sl->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;    /* the stream's, if one is open */
    e4_fcb* file;
    e4_ccb* ccb = fo ? fo->FsContext2 : NULL;
    ULONG len = sl->Parameters.QueryFile.Length;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG used = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    UNICODE_STRING tmp;

    UNREFERENCED_PARAMETER(vcb);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    file = e4_file_of(fcb);
    switch (sl->Parameters.QueryFile.FileInformationClass) {
    case FileHardLinkInformation:
        Status = e4_list_links(file, Irp, buf, len, &used);
        return e4_complete(Irp, Status, NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW ? used : 0);
    case FileNameInformation:
    case FileNormalizedNameInformation:
    case FileAllInformation:
        e4_find_own_name(file, ccb, Irp, false);
        break;
    default:
        break;
    }
    ExAcquireResourceSharedLite(&file->main, TRUE);
    switch (sl->Parameters.QueryFile.FileInformationClass) {
    case FileBasicInformation:
        if (len < sizeof(FILE_BASIC_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        fill_basic(fcb, ccb, buf);
        used = sizeof(FILE_BASIC_INFORMATION);
        break;
    case FileStandardInformation:
        if (len < sizeof(FILE_STANDARD_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        fill_standard(fcb, buf);
        used = sizeof(FILE_STANDARD_INFORMATION);
        break;
    case FileInternalInformation:
        if (len < sizeof(FILE_INTERNAL_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        ((FILE_INTERNAL_INFORMATION*)buf)->IndexNumber.QuadPart = file->ino;
        used = sizeof(FILE_INTERNAL_INFORMATION);
        break;
    case FileEaInformation:
        if (len < sizeof(FILE_EA_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        ((FILE_EA_INFORMATION*)buf)->EaSize = e4_ea_size(file);
        used = sizeof(FILE_EA_INFORMATION);
        break;
    case FilePositionInformation:
        if (len < sizeof(FILE_POSITION_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        ((FILE_POSITION_INFORMATION*)buf)->CurrentByteOffset = fo->CurrentByteOffset;
        used = sizeof(FILE_POSITION_INFORMATION);
        break;
    case FileNameInformation:
    case FileNormalizedNameInformation: {
        FILE_NAME_INFORMATION* n = buf;
        const UNICODE_STRING* nm;

        if (len < FIELD_OFFSET(FILE_NAME_INFORMATION, FileName)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
        nm = display_name(ccb, &tmp);
        n->FileNameLength = nm->Length;
        Status = put_name(n, FIELD_OFFSET(FILE_NAME_INFORMATION, FileName), len, n->FileName, nm, &used);
        ExReleaseResourceLite(&vcb->name_lock);
        break;
    }
    case FileAllInformation: {
        FILE_ALL_INFORMATION* a = buf;
        const UNICODE_STRING* nm;

        if (len < FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        RtlZeroMemory(a, FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName));
        fill_basic(fcb, ccb, &a->BasicInformation);
        fill_standard(fcb, &a->StandardInformation);
        a->InternalInformation.IndexNumber.QuadPart = file->ino;
        a->EaInformation.EaSize = e4_ea_size(file);
        a->PositionInformation.CurrentByteOffset = fo->CurrentByteOffset;
        a->AlignmentInformation.AlignmentRequirement = vcb->vdo->AlignmentRequirement;
        ExAcquireResourceSharedLite(&vcb->name_lock, TRUE);
        nm = display_name(ccb, &tmp);
        a->NameInformation.FileNameLength = nm->Length;
        Status = put_name(a, FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName), len,
                          a->NameInformation.FileName, nm, &used);
        ExReleaseResourceLite(&vcb->name_lock);
        break;
    }
    case FileNetworkOpenInformation: {
        FILE_NETWORK_OPEN_INFORMATION* n = buf;
        FILE_BASIC_INFORMATION b;
        FILE_STANDARD_INFORMATION s;

        if (len < sizeof(*n)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        fill_basic(fcb, ccb, &b);
        fill_standard(fcb, &s);
        n->CreationTime = b.CreationTime;
        n->LastAccessTime = b.LastAccessTime;
        n->LastWriteTime = b.LastWriteTime;
        n->ChangeTime = b.ChangeTime;
        n->AllocationSize = s.AllocationSize;
        n->EndOfFile = s.EndOfFile;
        n->FileAttributes = b.FileAttributes;
        used = sizeof(*n);
        break;
    }
    case FileAttributeTagInformation: {
        FILE_ATTRIBUTE_TAG_INFORMATION* t = buf;

        if (len < sizeof(*t)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        t->FileAttributes = e4_fcb_attributes(file, ccb);
        t->ReparseTag = file->inode ? e4_reparse_tag(&file->attr) : 0;
        used = sizeof(*t);
        break;
    }
    case FileStreamInformation:
        Status = file->is_volume ? STATUS_INVALID_PARAMETER : e4_stream_list(file, buf, len, &used);
        break;
    case FileStandardLinkInformation: {
        FILE_STANDARD_LINK_INFORMATION* l = buf;

        if (len < sizeof(*l)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        l->NumberOfAccessibleLinks = l->TotalNumberOfLinks = e4_fcb_links(file);
        l->DeletePending = fcb->delete_pending;
        l->Directory = file->is_dir || file->leads_to_folder;
        used = sizeof(*l);
        break;
    }
    case FileIdInformation: {
        E4_FILE_ID_INFORMATION* i = buf;

        if (len < sizeof(*i)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        RtlZeroMemory(i, sizeof(*i));
        i->VolumeSerialNumber = vcb->vpb->SerialNumber;
        RtlCopyMemory(i->FileId.Identifier, &file->ino, sizeof(file->ino));
        used = sizeof(*i);
        break;
    }
    case FileStatInformation:
        if (len < sizeof(E4_FILE_STAT_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        fill_stat(fcb, ccb, buf);
        used = sizeof(E4_FILE_STAT_INFORMATION);
        break;
    case FileStatLxInformation: {
        E4_FILE_STAT_LX_INFORMATION* x = buf;

        if (len < sizeof(*x)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        fill_stat(fcb, ccb, (E4_FILE_STAT_INFORMATION*)x);
        x->LxFlags = E4_LX_FILE_METADATA_HAS_UID | E4_LX_FILE_METADATA_HAS_GID | E4_LX_FILE_METADATA_HAS_MODE;
        x->LxUid = file->attr.uid;
        x->LxGid = file->attr.gid;
        x->LxMode = file->attr.mode;
        x->LxDeviceIdMajor = x->LxDeviceIdMinor = 0;
        if ((file->attr.mode & E4_S_IFMT) == E4_S_IFCHR || (file->attr.mode & E4_S_IFMT) == E4_S_IFBLK) {
            x->LxFlags |= E4_LX_FILE_METADATA_HAS_DEVICE_ID;
            x->LxDeviceIdMajor = file->attr.rdev_major;
            x->LxDeviceIdMinor = file->attr.rdev_minor;
        }
        if (file->is_dir && !e4_dir_casefolded(file->inode))
            x->LxFlags |= E4_LX_FILE_CASE_SENSITIVE_DIR;
        used = sizeof(*x);
        break;
    }
    case FileCaseSensitiveInformation: {
        E4_FILE_CASE_SENSITIVE_INFORMATION* c = buf;

        if (len < sizeof(*c)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!file->is_dir) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        c->Flags = e4_dir_casefolded(file->inode) ? 0 : E4_FILE_CS_FLAG_CASE_SENSITIVE_DIR;
        used = sizeof(*c);
        break;
    }
    case FileCompressionInformation: {
        FILE_COMPRESSION_INFORMATION* c = buf;

        if (len < sizeof(*c)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        RtlZeroMemory(c, sizeof(*c));
        /* (the size itself, unless the file is one that can take less: GetCompressedFileSize) */
        c->CompressedFileSize.QuadPart =
            fcb->base                    ? fcb->header.FileSize.QuadPart
            : e4_is_sparse(&file->attr) ? (LONGLONG)e4_fcb_shown_space(file)
                                        : (LONGLONG)e4_fcb_shown_size(file);
        used = sizeof(*c);
        break;
    }
    default:
        Status = STATUS_INVALID_PARAMETER;
    }
    ExReleaseResourceLite(&file->main);
    return e4_complete(Irp, Status, NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW ? used : 0);
}
