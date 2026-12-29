/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Things that are missing from MinGW-w64's DDK headers, or declared differently than in the WDK. */
#ifndef WINEXT4_COMPAT_H
#define WINEXT4_COMPAT_H

/* The kernel's object types. ntoskrnl exports variables such as IoFileObjectType which contain
 * these. MinGW-w64's DDK headers declare them both as dllimport and as POBJECT_TYPE*. This is
 * one level of indirection too many, so *IoFileObjectType returns the first field of the type
 * object. So read the import slots, which contain the addresses of the variables. This was found
 * while working on WinLUKS. */
extern POBJECT_TYPE* __imp_IoFileObjectType;
extern POBJECT_TYPE* __imp_IoDeviceObjectType;
extern POBJECT_TYPE* __imp_PsThreadType;
#define E4_FILE_TYPE   (*__imp_IoFileObjectType)
#define E4_DEVICE_TYPE (*__imp_IoDeviceObjectType)
#define E4_THREAD_TYPE (*__imp_PsThreadType)

#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute 0x40000000
#endif

#ifndef IOCTL_VOLUME_IS_DYNAMIC
#define IOCTL_VOLUME_IS_DYNAMIC CTL_CODE(IOCTL_VOLUME_BASE, 18, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef IOCTL_VOLUME_POST_ONLINE
#define IOCTL_VOLUME_POST_ONLINE CTL_CODE(IOCTL_VOLUME_BASE, 25, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

/* Information classes and structures that are newer than MinGW-w64's DDK headers. */
#ifndef FILE_SUPPORTS_POSIX_UNLINK_RENAME
#define FILE_SUPPORTS_POSIX_UNLINK_RENAME 0x00000400
#endif
#ifndef FILE_SUPPORTS_BLOCK_REFCOUNTING
#define FILE_SUPPORTS_BLOCK_REFCOUNTING 0x08000000
#endif
#ifndef FILE_SUPPORTS_SPARSE_VDL
#define FILE_SUPPORTS_SPARSE_VDL 0x10000000
#endif
#ifndef FILE_SUPPORTS_GHOSTING
#define FILE_SUPPORTS_GHOSTING 0x40000000
#endif

#define IO_REPARSE_TAG_LX_SYMLINK_E4 0xA000001DUL
#define IO_REPARSE_TAG_AF_UNIX_E4    0x80000023UL
#define IO_REPARSE_TAG_LX_FIFO_E4    0x80000024UL
#define IO_REPARSE_TAG_LX_CHR_E4     0x80000025UL
#define IO_REPARSE_TAG_LX_BLK_E4     0x80000026UL

typedef struct {
    UCHAR Identifier[16];
} E4_FILE_ID_128;

typedef struct {
    ULONGLONG VolumeSerialNumber;
    E4_FILE_ID_128 FileId;
} E4_FILE_ID_INFORMATION;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    ULONG ReparsePointTag;
    E4_FILE_ID_128 FileId;
    WCHAR FileName[1];
} E4_FILE_ID_EXTD_DIR_INFORMATION;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    ULONG ReparsePointTag;
    E4_FILE_ID_128 FileId;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    WCHAR FileName[1];
} E4_FILE_ID_EXTD_BOTH_DIR_INFORMATION;

typedef struct {
    ULONG LogicalBytesPerSector;
    ULONG PhysicalBytesPerSectorForAtomicity;
    ULONG PhysicalBytesPerSectorForPerformance;
    ULONG FileSystemEffectivePhysicalBytesPerSectorForAtomicity;
    ULONG Flags;
    ULONG ByteOffsetForSectorAlignment;
    ULONG ByteOffsetForPartitionAlignment;
} E4_FILE_FS_SECTOR_SIZE_INFORMATION;

#define E4_SSINFO_FLAGS_ALIGNED_DEVICE             0x1
#define E4_SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE 0x2

typedef struct {
    LARGE_INTEGER FileId;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG ReparseTag;
    ULONG NumberOfLinks;
    ACCESS_MASK EffectiveAccess;
} E4_FILE_STAT_INFORMATION;

typedef struct {
    LARGE_INTEGER FileId;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG ReparseTag;
    ULONG NumberOfLinks;
    ACCESS_MASK EffectiveAccess;
    ULONG LxFlags;
    ULONG LxUid;
    ULONG LxGid;
    ULONG LxMode;
    ULONG LxDeviceIdMajor;
    ULONG LxDeviceIdMinor;
} E4_FILE_STAT_LX_INFORMATION;

#define E4_LX_FILE_METADATA_HAS_UID       0x1
#define E4_LX_FILE_METADATA_HAS_GID       0x2
#define E4_LX_FILE_METADATA_HAS_MODE      0x4
#define E4_LX_FILE_METADATA_HAS_DEVICE_ID 0x8
#define E4_LX_FILE_CASE_SENSITIVE_DIR     0x10

typedef struct {
    ULONG Flags;
} E4_FILE_CASE_SENSITIVE_INFORMATION;

#define E4_FILE_CS_FLAG_CASE_SENSITIVE_DIR 0x1

#endif
