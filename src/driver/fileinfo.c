/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * IRP_MJ_QUERY_INFORMATION. For setting information see setinfo.c. */

#include "winext4.h"
#include "ondisk.h"

ULONG e4_ea_size(e4_fcb* fcb);

static LONGLONG creation_time(const struct e4_attr* a) {
    /* inodes of 128 bytes don't store a creation time, so use the modification time */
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

static void fill_standard(e4_fcb* fcb, const e4_ccb* ccb, FILE_STANDARD_INFORMATION* s) {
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
    s->DeletePending = e4_is_going(fcb, ccb);
    s->Directory = fcb->is_dir || fcb->leads_to_folder;
}

static void fill_stat(e4_fcb* fcb, e4_ccb* ccb, PIRP Irp, E4_FILE_STAT_INFORMATION* s) {
    FILE_BASIC_INFORMATION b;
    FILE_STANDARD_INFORMATION st;

    fill_basic(fcb, ccb, &b);
    fill_standard(fcb, ccb, &st);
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
    s->EffectiveAccess = e4_effective_access(fcb, ccb, Irp);
}

/* Copies a name to a structure of variable length. Returns STATUS_BUFFER_OVERFLOW if it had to
 * be truncated. */
static NTSTATUS put_name(ULONG fixed, ULONG avail, WCHAR* dst, const UNICODE_STRING* name, ULONG* used) {
    ULONG room = avail > fixed ? avail - fixed : 0;
    ULONG n = min(room, (ULONG)name->Length) & ~1UL;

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

/* Returns the handle's name, following the fixed part of the structure. */
static NTSTATUS answer_name(e4_fcb* fcb, e4_ccb* ccb, ULONG fixed, ULONG len, FILE_NAME_INFORMATION* n, ULONG* used) {
    UNICODE_STRING tmp;
    const UNICODE_STRING* name;
    NTSTATUS Status;

    ExAcquireResourceSharedLite(&fcb->vcb->name_lock, TRUE);
    name = display_name(ccb, &tmp);
    n->FileNameLength = name->Length;
    Status = put_name(fixed, len, n->FileName, name, used);
    ExReleaseResourceLite(&fcb->vcb->name_lock);
    return Status;
}

static void fill_network_open(e4_fcb* fcb, e4_ccb* ccb, FILE_NETWORK_OPEN_INFORMATION* n) {
    FILE_BASIC_INFORMATION b;
    FILE_STANDARD_INFORMATION s;

    fill_basic(fcb, ccb, &b);
    fill_standard(fcb, ccb, &s);
    n->CreationTime = b.CreationTime;
    n->LastAccessTime = b.LastAccessTime;
    n->LastWriteTime = b.LastWriteTime;
    n->ChangeTime = b.ChangeTime;
    n->AllocationSize = s.AllocationSize;
    n->EndOfFile = s.EndOfFile;
    n->FileAttributes = b.FileAttributes;
}

static void fill_stat_lx(e4_fcb* fcb, e4_ccb* ccb, PIRP Irp, E4_FILE_STAT_LX_INFORMATION* x) {
    e4_fcb* file = e4_file_of(fcb);
    uint32_t type = file->attr.mode & E4_S_IFMT;

    fill_stat(fcb, ccb, Irp, (E4_FILE_STAT_INFORMATION*)x);
    x->LxFlags = E4_LX_FILE_METADATA_HAS_UID | E4_LX_FILE_METADATA_HAS_GID | E4_LX_FILE_METADATA_HAS_MODE;
    x->LxUid = file->attr.uid;
    x->LxGid = file->attr.gid;
    x->LxMode = file->attr.mode;
    x->LxDeviceIdMajor = x->LxDeviceIdMinor = 0;
    if (type == E4_S_IFCHR || type == E4_S_IFBLK) {
        x->LxFlags |= E4_LX_FILE_METADATA_HAS_DEVICE_ID;
        x->LxDeviceIdMajor = file->attr.rdev_major;
        x->LxDeviceIdMinor = file->attr.rdev_minor;
    }
    if (file->is_dir && !e4_dir_casefolded(file->inode))
        x->LxFlags |= E4_LX_FILE_CASE_SENSITIVE_DIR;
}

/* Returns the minimum size of the buffer. This is the size of the structure, or of its fixed
 * part if it ends with a name or a list. */
static ULONG least_length(FILE_INFORMATION_CLASS class) {
    switch (class) {
    case FileBasicInformation:          return sizeof(FILE_BASIC_INFORMATION);
    case FileStandardInformation:       return sizeof(FILE_STANDARD_INFORMATION);
    case FileInternalInformation:       return sizeof(FILE_INTERNAL_INFORMATION);
    case FileEaInformation:             return sizeof(FILE_EA_INFORMATION);
    case FilePositionInformation:       return sizeof(FILE_POSITION_INFORMATION);
    case FileNameInformation:
    case FileNormalizedNameInformation: return FIELD_OFFSET(FILE_NAME_INFORMATION, FileName);
    case FileAllInformation:            return FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName);
    case FileNetworkOpenInformation:    return sizeof(FILE_NETWORK_OPEN_INFORMATION);
    case FileAttributeTagInformation:   return sizeof(FILE_ATTRIBUTE_TAG_INFORMATION);
    case FileStandardLinkInformation:   return sizeof(FILE_STANDARD_LINK_INFORMATION);
    case FileIdInformation:             return sizeof(E4_FILE_ID_INFORMATION);
    case FileStatInformation:           return sizeof(E4_FILE_STAT_INFORMATION);
    case FileStatLxInformation:         return sizeof(E4_FILE_STAT_LX_INFORMATION);
    case FileCaseSensitiveInformation:  return sizeof(E4_FILE_CASE_SENSITIVE_INFORMATION);
    case FileCompressionInformation:    return sizeof(FILE_COMPRESSION_INFORMATION);
    default:                            return 0;
    }
}

/* fcb is the stream's FCB if this is for a stream. Called with main held shared. *used starts
 * out as the minimum size, and gets changed for names and lists. */
static NTSTATUS answer(e4_fcb* fcb, PIRP Irp, void* buf, ULONG len, ULONG* used) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    e4_fcb* file = e4_file_of(fcb);
    e4_ccb* ccb = sl->FileObject->FsContext2;

    switch (sl->Parameters.QueryFile.FileInformationClass) {
    case FileBasicInformation:
        fill_basic(fcb, ccb, buf);
        return STATUS_SUCCESS;
    case FileStandardInformation:
        fill_standard(fcb, ccb, buf);
        return STATUS_SUCCESS;
    case FileInternalInformation:
        ((FILE_INTERNAL_INFORMATION*)buf)->IndexNumber.QuadPart = file->ino;
        return STATUS_SUCCESS;
    case FileEaInformation:
        ((FILE_EA_INFORMATION*)buf)->EaSize = e4_ea_size(file);
        return STATUS_SUCCESS;
    case FilePositionInformation:
        ((FILE_POSITION_INFORMATION*)buf)->CurrentByteOffset = sl->FileObject->CurrentByteOffset;
        return STATUS_SUCCESS;
    case FileNameInformation:
    case FileNormalizedNameInformation:
        return answer_name(fcb, ccb, *used, len, buf, used);
    case FileAllInformation: {
        FILE_ALL_INFORMATION* a = buf;

        RtlZeroMemory(a, *used);
        fill_basic(fcb, ccb, &a->BasicInformation);
        fill_standard(fcb, ccb, &a->StandardInformation);
        a->InternalInformation.IndexNumber.QuadPart = file->ino;
        a->EaInformation.EaSize = e4_ea_size(file);
        a->PositionInformation.CurrentByteOffset = sl->FileObject->CurrentByteOffset;
        a->AlignmentInformation.AlignmentRequirement = fcb->vcb->vdo->AlignmentRequirement;
        return answer_name(fcb, ccb, *used, len, &a->NameInformation, used);
    }
    case FileNetworkOpenInformation:
        fill_network_open(fcb, ccb, buf);
        return STATUS_SUCCESS;
    case FileAttributeTagInformation: {
        FILE_ATTRIBUTE_TAG_INFORMATION* t = buf;

        t->FileAttributes = e4_fcb_attributes(file, ccb);
        t->ReparseTag = file->inode ? e4_reparse_tag(&file->attr) : 0;
        return STATUS_SUCCESS;
    }
    case FileStreamInformation:
        return file->is_volume ? STATUS_INVALID_PARAMETER : e4_stream_list(file, buf, len, used);
    case FileStandardLinkInformation: {
        FILE_STANDARD_LINK_INFORMATION* l = buf;

        l->NumberOfAccessibleLinks = e4_fcb_links(file);
        l->TotalNumberOfLinks = e4_fcb_names(file);
        l->DeletePending = e4_is_going(fcb, ccb);
        l->Directory = file->is_dir || file->leads_to_folder;
        return STATUS_SUCCESS;
    }
    case FileIdInformation: {
        E4_FILE_ID_INFORMATION* i = buf;

        RtlZeroMemory(i, sizeof(*i));
        i->VolumeSerialNumber = fcb->vcb->vpb->SerialNumber;
        RtlCopyMemory(i->FileId.Identifier, &file->ino, sizeof(file->ino));
        return STATUS_SUCCESS;
    }
    case FileStatInformation:
        fill_stat(fcb, ccb, Irp, buf);
        return STATUS_SUCCESS;
    case FileStatLxInformation:
        fill_stat_lx(fcb, ccb, Irp, buf);
        return STATUS_SUCCESS;
    case FileCaseSensitiveInformation:
        if (!file->is_dir)
            return STATUS_INVALID_PARAMETER;
        ((E4_FILE_CASE_SENSITIVE_INFORMATION*)buf)->Flags =
            e4_dir_casefolded(file->inode) ? 0 : E4_FILE_CS_FLAG_CASE_SENSITIVE_DIR;
        return STATUS_SUCCESS;
    case FileCompressionInformation: {
        FILE_COMPRESSION_INFORMATION* c = buf;

        RtlZeroMemory(c, sizeof(*c));
        /* for GetCompressedFileSize, which returns the actual size unless it's a file that can
         * use less space than that */
        c->CompressedFileSize.QuadPart = fcb->base                   ? fcb->header.FileSize.QuadPart
                                         : e4_is_sparse(&file->attr) ? (LONGLONG)e4_fcb_shown_space(file)
                                                                     : (LONGLONG)e4_fcb_shown_size(file);
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS e4_query_info(e4_vcb* vcb, PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);
    FILE_INFORMATION_CLASS class = sl->Parameters.QueryFile.FileInformationClass;
    ULONG len = sl->Parameters.QueryFile.Length, used = least_length(class);
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    e4_fcb* fcb = sl->FileObject ? sl->FileObject->FsContext : NULL;
    e4_fcb* file;
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(vcb);
    if (!fcb || fcb->type != E4_NODE_FCB)
        return e4_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    if (len < used)
        return e4_complete(Irp, STATUS_INFO_LENGTH_MISMATCH, 0);
    /* Windows returns the whole buffer to the program, including any padding. */
    RtlZeroMemory(buf, used);

    file = e4_file_of(fcb);
    if (class == FileHardLinkInformation)
        Status = e4_list_links(file, Irp, buf, len, &used);
    else {
        if (class == FileNameInformation || class == FileNormalizedNameInformation || class == FileAllInformation)
            e4_find_own_name(file, sl->FileObject->FsContext2, Irp, false);
        ExAcquireResourceSharedLite(&file->main, TRUE);
        Status = answer(fcb, Irp, buf, len, &used);
        ExReleaseResourceLite(&file->main);
    }
    return e4_complete(Irp, Status, NT_SUCCESS(Status) || Status == STATUS_BUFFER_OVERFLOW ? used : 0);
}
