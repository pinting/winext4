/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Declarations shared by all of the WinExt4 driver. */
#ifndef WINEXT4_H
#define WINEXT4_H

#include <ntifs.h>
#include <ntddk.h>
#include <ntdddisk.h>
#include <ntddstor.h>
#include <ntddvol.h>
#include <mountdev.h>
#include <mountmgr.h>
#include <ntstrsafe.h>
#include <stdint.h>
#include <stdbool.h>

#include "compat.h"
#include "winext4_ioctl.h"
#include "e4.h"

#define E4_TAG 'x4tE'

/* driver-wide state */
/* Push locks. These are exported since Windows 8, but the MinGW headers don't declare them. */
NTKERNELAPI VOID FASTCALL ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
/* Tells filesystem filters that a dismount has completed (ntifs.h, since Windows 8). */
NTKERNELAPI NTSTATUS FsRtlDismountComplete(PDEVICE_OBJECT DeviceObject, NTSTATUS DismountStatus);
NTKERNELAPI VOID FASTCALL ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
NTKERNELAPI VOID FASTCALL ExAcquirePushLockSharedEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
NTKERNELAPI VOID FASTCALL ExReleasePushLockSharedEx(PEX_PUSH_LOCK PushLock, ULONG Flags);

typedef struct {
    PDRIVER_OBJECT drvobj;
    PDEVICE_OBJECT ctldev;          /* \Device\WinExt4, the control device and filesystem device */
    UNICODE_STRING regpath;
    ERESOURCE lock;                 /* protects the global lists */
    volatile LONG mounted;
    volatile LONG volume_devices;
    volatile LONG64 pool_allocations;
    volatile LONG64 pool_bytes;
    volatile LONG64 corruption_errors;
    volatile LONG64 io_errors;
    ULONG self_test_failures;
    LIST_ENTRY vcbs;                /* mounted volumes, sorted by seq (lock) */
    LIST_ENTRY dying;               /* dismounted volumes that are still in use (lock) */
    LONG64 vcb_seq;                 /* number of the last mount (lock) */
    KEVENT reap;                    /* a dismounted volume might have lost its last user */
    LIST_ENTRY voldevs;             /* the provider's volume devices (lock) */
    volatile LONG next_voldev;
    PVOID notify_hidden, notify_disk;
    bool automount;                 /* Parameters\AutoMount */
    uint32_t default_uid, default_gid;
    uint32_t file_mode, dir_mode;   /* modes for new files: Parameters\DefaultFileMode, DefaultDirMode, DefaultUmask */
    bool allow_removable;           /* Parameters\AllowRemovable, also mount volumes on USB and removable disks */
    bool force_readonly;            /* Parameters\ReadOnly, mount all volumes as read-only */
    bool discard;                   /* send TRIM for freed clusters (Parameters\Discard, DisableDeleteNotify) */
    volatile LONG64 trims;          /* number of ranges trimmed since the driver was loaded */
    bool allow_svi;                 /* Parameters\SystemVolumeInformation, whether Windows can create that directory */
    CACHE_MANAGER_CALLBACKS cc_callbacks;
    FAST_IO_DISPATCH fast_io;
    bool shutting_down;
    /* counters for version 2 of winext4_stats */
    volatile LONG64 irp_count[WINEXT4_PERF_MAJORS], irp_ticks[WINEXT4_PERF_MAJORS];
    volatile LONG64 fast_count[4], fast_ticks[4];
    volatile LONG64 dev_count[3], dev_ticks[3], dev_bytes[2];
    volatile LONG64 probe_count[8], probe_ticks[8];
} e4_driver;

/* Profiling probes. E4_PROBE_BEGIN(t); ...; E4_PROBE_END(n, t) adds the time taken by a section
 * to probe n. */
#define E4_PROBE_BEGIN(t) LONG64 t = e4_perf_now()
#define E4_PROBE_END(n, t) e4_perf_add(&g_e4.probe_count[n], &g_e4.probe_ticks[n], t)
static inline LONG64 e4_perf_now(void) { return KeQueryPerformanceCounter(NULL).QuadPart; }
static inline void e4_perf_add(volatile LONG64* count, volatile LONG64* ticks, LONG64 t0) {
    InterlockedIncrement64(count);
    InterlockedAdd64(ticks, e4_perf_now() - t0);
}

extern e4_driver g_e4;

/* log.c */
void e4_log_init(void);
void e4_log_free(void);
void e4_logv(int level, const char* fmt, va_list ap);
void e4_logf(int level, const char* fmt, ...);
NTSTATUS e4_log_read(void* buf, ULONG len, ULONG* written);

#define E4L_ERR  0
#define E4L_WARN 1
#define E4L_INFO 2
#define E4L_DBG  3

#define LOG(...)  e4_logf(E4L_INFO, __VA_ARGS__)
#define WARN(...) e4_logf(E4L_WARN, __VA_ARGS__)
#define ERR(...)  e4_logf(E4L_ERR, __VA_ARGS__)
#ifdef E4_DEBUG
#define DBG(...)  e4_logf(E4L_DBG, __VA_ARGS__)
#else
#define DBG(...)  do { } while (0)
#endif

void e4_set_device_dacl(PDEVICE_OBJECT devobj, bool world_read_attributes);

/* Pool allocations, which are counted so that the tests can find leaks. */
/* The device that the core reads from and writes to, i.e. dev in e4_os_read. */
typedef struct e4_kdev {
    PDEVICE_OBJECT target;      /* top of the volume's device stack */
    PFILE_OBJECT fo;            /* file object to use for IRPs, optional */
    ULONG sector;
    /* Whether to set SL_OVERRIDE_VERIFY_VOLUME. We always do, except on a mounted volume with
     * removable media. There we check the medium if the disk returns STATUS_VERIFY_REQUIRED,
     * using the following fields. */
    BOOLEAN override_verify;
    volatile LONG gone;         /* the medium has been changed or removed, so all I/O fails from now on */
    uint32_t ident;             /* e4_super_ident of the mounted volume */
    KEVENT verify_gate;         /* makes sure that only one thread checks the medium at a time */
    PDEVICE_OBJECT verify_dev[2];   /* devices on which Windows sets DO_VERIFY_VOLUME, with references */
    volatile LONG io_errors;
} e4_kdev;

/* Whether Windows wants us to check the medium. */
static inline bool e4_kdev_doubt(const e4_kdev* d) {
    return !d->override_verify && (((d->verify_dev[0] ? d->verify_dev[0]->Flags : 0) |
                                    (d->verify_dev[1] ? d->verify_dev[1]->Flags : 0)) & DO_VERIFY_VOLUME);
}
bool e4_kdev_same_medium(e4_kdev* d);

void* e4_alloc(POOL_TYPE type, SIZE_T size);
void* e4_zalloc(POOL_TYPE type, SIZE_T size);
void e4_free(void* p);

NTSTATUS e4_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR info);
NTSTATUS e4_status(int err);    /* converts an error from the core to an NTSTATUS */
void e4_lock_global_excl(void);
void e4_lock_global_shared(void);
void e4_unlock_global(void);
void e4_sleep_ms(ULONG ms);
/* The cache and memory managers can raise STATUS_CANT_WAIT from a copy that's allowed to wait.
 * We've seen this for write-through writes when memory is low. The request then has to be run
 * again after releasing all locks, for which FAT and NTFS post it. Returns true, after a pause,
 * if the caller should try again. */
bool e4_cant_wait_retry(NTSTATUS Status, ULONG* tries, ULONG ino, const char* what);
NTSTATUS e4_dev_ioctl(PDEVICE_OBJECT dev, PFILE_OBJECT fo, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen,
                      ULONG_PTR* ret_len);
#define E4_MAX_ASYNC_RUNS 32
#define E4_IO_CHUNK       (1024 * 1024)

typedef struct e4_io_run {
    uint64_t disk_off;
    ULONG mdl_off;
    ULONG len;
} e4_io_run;

struct e4_fcb;

NTSTATUS e4_kdev_mdl_io(e4_kdev* d, UCHAR major, uint64_t off, PMDL orig_mdl, ULONG mdl_off, ULONG len);
NTSTATUS e4_kdev_mdl_io_async(e4_kdev* d, struct e4_fcb* fcb, PIRP orig_irp, PFILE_OBJECT fo, UCHAR major,
                              const e4_io_run* runs, ULONG nruns, uint64_t file_off, ULONG total_len,
                              ULONG_PTR success_info, bool mark_modified, bool update_pos);

/* All device extensions begin with their type. */
#define E4_NODE_VCB     0x34564358  /* filesystem volume device, i.e. a mounted ext4 volume */
#define E4_NODE_VOLDEV  0x34564456  /* the provider's volume device (\Device\WinExt4Volume<n>) */
#define E4_NODE_FCB     0x34464342
#define E4_NODE_CCB     0x34434342

/* The provider's volume devices (provider.c and voldev.c) */

#define E4_VOLDEV_PREFIX L"\\Device\\WinExt4Volume"
#define E4_MAX_DEVNAME 64

typedef struct e4_voldev {
    ULONG type;                         /* E4_NODE_VOLDEV */
    PDEVICE_OBJECT devobj;
    ULONG number;
    UNICODE_STRING devname;
    WCHAR devname_buf[E4_MAX_DEVNAME];
    UNICODE_STRING lower_path;          /* path of the hidden volume or disk that this is on top of */
    PFILE_OBJECT lower_fo;
    PDEVICE_OBJECT lower_dev;           /* top of the lower device stack */
    PDEVICE_OBJECT lower_base;          /* lower_fo->DeviceObject */
    HANDLE lock_handle;                 /* exclusive handle to the lower device */
    uint64_t length;
    ULONG sector_size;
    bool readonly, removable;
    uint8_t uuid[16];
    uint8_t unique_id[24];              /* "WINEXT4:" followed by the UUID */
    ULONG unique_id_len;
    volatile LONG state;                /* 0 for active, 1 for closing, 2 for dead */
    volatile LONG teardown_started;
    volatile LONG no_target_relation;
    bool lettered;          /* whether assigning a drive letter has been attempted (automount enabled) */
    PVOID pnp_notify;
    EX_RUNDOWN_REF rundown;
    void* work;                         /* work item allocated in advance (provider.c) */
    /* This was closed for a removal which can still be cancelled. If it is, this work item opens it
     * again. Has a reference to devobj. */
    void* query;
    bool is_disk;                       /* lower_path is a whole disk */
    LIST_ENTRY list;
} e4_voldev;

void e4_provider_start(void);
void e4_provider_stop(void);
NTSTATUS e4_provider_rescan(void);
NTSTATUS e4_voldev_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
bool e4_is_lower_of_voldev(PDEVICE_OBJECT dev);

/* The filesystem (fsctl.c and the others) */

/* states of a volume device */

enum { VD_ACTIVE = 0, VD_CLOSING = 1, VD_DEAD = 2 };

#define VCB_LOCKED      0x01
#define VCB_DISMOUNTED  0x02
#define VCB_READONLY    0x04
#define VCB_REMOVABLE   0x08
#define VCB_SHUTDOWN    0x10
#define VCB_RAW         0x20        /* locked and written to directly, so we can't use it any more */
#define VCB_POWER       0x40        /* dismounted for a power transition, during which its VPB stays locked */

#define E4_FCB_BUCKETS  1024

struct e4_fcb;

/* Statistics for one processor, returned by FSCTL_FILESYSTEM_GET_STATISTICS. These are for
 * requests that bypassed the cache. */
typedef struct {
    volatile LONG reads, read_bytes, writes, write_bytes;
    ULONG apart[12];                    /* puts each in its own cache line */
} e4_statistics;
#define E4_STATISTICS 64

typedef struct e4_vcb {
    ULONG type;                         /* E4_NODE_VCB */
    PDEVICE_OBJECT vdo;
    PDEVICE_OBJECT target;              /* where the filesystem sends its I/O */
    PDEVICE_OBJECT real;                /* Vpb->RealDevice */
    PVPB vpb;
    e4_kdev kdev;
    struct e4_fs* fs;
    ERESOURCE resource;                 /* protects the FCB table, the list of CCBs and the state */
    /* protects the namespace, taken shared for changes and exclusively for renames */
    ERESOURCE ns;
    /* protects the handles' names (e4_ccb.name), taken shared to read one and exclusively when a
     * rename replaces it (innermost) */
    ERESOURCE name_lock;
    ERESOURCE walk_lock;                /* allows only one e4_fcb_each at a time */
    KEVENT gate;                        /* allows only one dismount or shutdown at a time */
    ERESOURCE ci_lock;                  /* protects the per-directory cache of case-insensitive name hashes */
    LIST_ENTRY ci_dirs;                 /* LRU list of e4_ci_dir */
    ULONG ci_dir_count;
    SIZE_T ci_bytes;
    LIST_ENTRY fcbs;
    LIST_ENTRY fcb_hash[E4_FCB_BUCKETS];
    /* Taken exclusively, along with resource, for changes. Lookups take it shared instead of
     * resource. */
    EX_PUSH_LOCK fcb_hash_lock;
    LIST_ENTRY ccbs;                    /* CCBs of all open file objects (resource) */
    /* Set for a hotplug disk without a write cache policy. A file's data gets written when its
     * handle is closed, and the metadata right after that (e4_commit_soon). For files which stay
     * open, this happens within a second (e4_write_behind). */
    bool quick_removal;
    volatile LONG commit_soon;
    volatile LONG unwritten;            /* there are files with data that hasn't been written yet */
    volatile LONG unpurged;             /* there might be deleted files without handles which still have a section */
    volatile LONG open_files;           /* number of file objects referring to the volume */
    volatile LONG open_handles;
    volatile LONG flags;                /* VCB_*, changed by e4_vcb_set and e4_vcb_clear */
    LONG64 seq;                         /* number of the mount */
    e4_statistics statistics[E4_STATISTICS];
    PVPB spare_vpb;                     /* VPB for the device, for when it's dismounted with files open */
    bool own_vpb;                       /* it has been dismounted, and vpb no longer belongs to the device */
    PFILE_OBJECT locker;
    struct e4_fcb* root_fcb;
    struct e4_fcb* volume_fcb;
    PNOTIFY_SYNC notify_sync;
    LIST_ENTRY notify_list;
    uint8_t uuid[16];
    uint32_t block_size;
    WCHAR label[32];
    USHORT label_len;                   /* in bytes */
    LIST_ENTRY list;                    /* entry in g_e4.vcbs */
} e4_vcb;

static inline void e4_vcb_set(e4_vcb* vcb, LONG f) { InterlockedOr(&vcb->flags, f); }
static inline void e4_vcb_clear(e4_vcb* vcb, LONG f) { InterlockedAnd(&vcb->flags, ~f); }

static inline uint32_t e4_block_bits(const e4_vcb* vcb) {
    uint32_t b = 9;
    while ((1u << b) < vcb->block_size)
        b++;
    return b;
}

/* The xattr of a named stream (stream.c): its name without "user." and the size of the stream. */
typedef struct {
    UCHAR len;
    char name[256];
    uint32_t size;
} e4_stream_name;

typedef struct e4_fcb {
    FSRTL_ADVANCED_FCB_HEADER header;   /* has to be first, as it's used by the cache manager and FsRtl */
    FAST_MUTEX header_mutex;
    SECTION_OBJECT_POINTERS sop;
    ERESOURCE main, paging;
    ULONG type;                         /* E4_NODE_FCB */
    e4_vcb* vcb;
    struct e4_inode* inode;             /* NULL for the volume itself */
    uint32_t ino;
    LONG refs;                          /* file objects plus internal references (vcb resource) */
    LONG handles;
    SHARE_ACCESS share;
    FILE_LOCK lock;
    OPLOCK oplock;
    /* As on disk. attr.size is less than header.FileSize while there's cached data that hasn't been
     * written yet. */
    struct e4_attr attr;
    ULONG attributes;                   /* FILE_ATTRIBUTE_* */
    bool is_dir, is_volume;
    /* this is a symlink to a directory as far as Windows is concerned, i.e. it appears as a
     * directory */
    bool leads_to_folder;
    /* Set by FSCTL_SET_SPARSE or if there are holes on disk. The attribute (e4_is_sparse) is
     * only for the former. Any file that has been extended has holes, and Windows refuses to
     * attach a virtual disk if its file is marked as sparse. */
    bool sparse;
    uint64_t prealloc_end;              /* end of the preallocated space, which gets freed by the last cleanup */
    /* there are no holes in [0, alloc_valid_end), which can only be changed with main held
     * exclusively */
    uint64_t alloc_valid_end;
    /* The file was extended from here to its end (SetEndOfFile) without allocating blocks, or ~0
     * if it wasn't. This doesn't include any holes that already existed, see e4_alloc_grown. */
    uint64_t grown_from;
    /* Amount and range of cached data that its writers haven't written out yet
     * (header.FastMutex), see e4_write_behind. */
    uint64_t behind, behind_from, behind_to;
    /* Time of the last write if this isn't in the inode yet, and otherwise 0, see e4_note_write. */
    volatile LONG64 wrote_mtime, wrote_ctime;
    KSPIN_LOCK async_lock;              /* protects the next four */
    LONG async_io;                      /* number of asynchronous direct and paging I/Os in progress */
    KEVENT async_done;                  /* signalled whenever async_io is 0 */
    LONG paging_writes;                 /* how many of them write cached data */
    KEVENT paging_done;                 /* signalled whenever paging_writes is 0 */
    volatile LONG write_errors;         /* number of those that have failed */
    /* Only for streams, which are deleted when the last handle is closed. For the names of files
     * see names.c. */
    bool delete_pending;
    bool deleted;                       /* the last name has been deleted */
    bool walk_mark;                     /* already visited by e4_fcb_each (walk_lock) */
    LIST_ENTRY ccbs;                    /* for files, the CCBs of their own handles and their streams' (vcb resource) */
    ULONG names_going;                  /* number of names waiting to be deleted */
    uint32_t seen_in[4];                /* directories known to contain a name of this file (links.c) */
    /* for named streams, the FCB of the file, with a reference (inode is NULL in this case) */
    struct e4_fcb* base;
    e4_stream_name stream;              /* the name of the stream, and its size when it was opened (vcb resource) */
    /* for files, the list of named streams in use, and for streams their entry in this (vcb
     * resource) */
    LIST_ENTRY streams;
    LONG stream_handles;                /* for files, the number of handles to all of their streams */
    LIST_ENTRY list;                    /* entry in vcb->fcbs */
    LIST_ENTRY hash_list;               /* entry in vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)] */
} e4_fcb;

typedef struct e4_ccb {
    ULONG type;                         /* E4_NODE_CCB */
    LIST_ENTRY list;                    /* entry in vcb->ccbs */
    LIST_ENTRY of_file;                 /* entry in the file's ccbs, including if this is for one of its streams */
    e4_vcb* vcb;
    e4_fcb* fcb;
    /* path from the root, beginning with and separated by backslashes (name_lock) */
    UNICODE_STRING name;
    ACCESS_MASK granted;                /* access rights that it was opened with */
    bool dot_name;                      /* the last component starts with a dot, so it's hidden */
    uint32_t parent;                    /* directory of the name that was opened, or 0 if unknown */
    UCHAR name8_len;
    char name8[256];                    /* name within that directory, as stored */
    bool by_id;                         /* opened by ID rather than by name */
    bool closed;                        /* the handle has been closed, but the cache or a view still refers to this */
    bool looked_for_name;               /* links.c has already tried to find a name */
    bool delete_on_close;               /* FILE_DELETE_ON_CLOSE */
    /* the name gets deleted when the last handle using it is closed (vcb resource) */
    bool name_going;
    bool posix_delete;                  /* the name gets deleted when this handle is closed, even if there are others */
    bool user_mtime, user_atime, user_ctime; /* these were set explicitly, so cleanup doesn't change them */
    /* the attributes were set explicitly, so writing doesn't add the archive attribute */
    bool user_attributes;
    uint64_t cookie;                    /* position in the directory listing */
    bool enum_started, enum_done;
    UNICODE_STRING pattern;
    bool match_all, pattern_wild;
    bool case_sensitive;
    bool dasd;                          /* the volume was opened for raw access */
    bool manages;                       /* the volume was opened by somebody who's allowed to lock and dismount it */
    ULONG ea_index;                     /* position when listing EAs */
} e4_ccb;

static inline e4_statistics* e4_statistics_here(e4_vcb* vcb) {
    return &vcb->statistics[KeGetCurrentProcessorNumberEx(NULL) % E4_STATISTICS];
}

/* Returns the FCB of the file. Use this for anything that isn't specific to one stream's data. */
static inline e4_fcb* e4_file_of(e4_fcb* fcb) { return fcb->base ? fcb->base : fcb; }
/* Returns the FCB of the named stream that a request is for, or NULL. */
static inline e4_fcb* e4_named_stream(PIRP Irp) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;

    return fcb && fcb->type == E4_NODE_FCB && fcb->base ? fcb : NULL;
}
/* Whether nobody has the file or any of its named streams open. */
static inline bool e4_unused(const e4_fcb* file) { return !file->handles && !file->stream_handles; }

/* Conversion of times */
LONGLONG e4_nt_time(const struct e4_time* t);
void e4_from_nt_time(LONGLONG nt, struct e4_time* t);
void e4_now(struct e4_time* t);
void e4_note_write(e4_fcb* fcb, PFILE_OBJECT fo);
void e4_store_write_time(e4_fcb* fcb);
LONGLONG e4_fcb_mtime(e4_fcb* fcb);
LONGLONG e4_fcb_ctime(e4_fcb* fcb);

/* attrib.c. dot means that the name starts with a dot, which makes the file hidden unless it has
 * attributes of its own. */
ULONG e4_reparse_tag(const struct e4_attr* a);
bool e4_is_folder_link(const struct e4_attr* a);
bool e4_is_dot_name(const WCHAR* name, ULONG chars);
bool e4_is_sparse(const struct e4_attr* a);
bool e4_is_readonly(const struct e4_attr* a);
ULONG e4_file_attributes(const struct e4_attr* a, bool dot);
ULONG e4_fcb_attributes(e4_fcb* fcb, e4_ccb* ccb);
bool e4_may_overwrite(const struct e4_attr* a, ULONG asked);
bool e4_want_readonly(const struct e4_attr* a, ULONG want, struct e4_setattr* sa);
NTSTATUS e4_keep_attributes(e4_fcb* fcb, bool dot, ULONG want);
ULONG e4_new_attributes(const struct e4_attr* dir, bool is_dir, bool dot, ULONG asked);
void e4_keep_archive(e4_fcb* fcb, bool dot);
NTSTATUS e4_keep_sparse(e4_fcb* fcb, bool dot, bool sparse);
uint64_t e4_shown_space(const e4_vcb* vcb, const struct e4_attr* a, uint64_t size, uint64_t reserved);
uint64_t e4_fcb_shown_space(e4_fcb* fcb);
uint64_t e4_fcb_shown_size(e4_fcb* fcb);

/* fcb.c */
NTSTATUS e4_fcb_get(e4_vcb* vcb, uint32_t ino, e4_fcb** out);
NTSTATUS e4_fcb_volume(e4_vcb* vcb, e4_fcb** out);
NTSTATUS e4_fcb_stream(e4_fcb* file, const e4_stream_name* stream, e4_fcb** out);
bool e4_fcb_forget_stream(e4_fcb* file, const e4_stream_name* stream, bool even_open);
void e4_fcb_rename_stream(e4_fcb* fcb, const e4_stream_name* to);
bool e4_fcb_streams_refuse_delete(e4_fcb* file);
void e4_fcb_ref(e4_fcb* fcb);
void e4_fcb_put(e4_fcb* fcb);
/* Calls fn for each FCB that want returns true for. fn gets called with a reference and without
 * any locks. */
void e4_fcb_each(e4_vcb* vcb, bool (*want)(e4_fcb* fcb), void (*fn)(e4_fcb* fcb, void* ctx), void* ctx);
void e4_ccb_set_name(e4_ccb* ccb, WCHAR* buf, USHORT len, USHORT max);

/* read.c. If the IRP is overlapped non-cached I/O, and the file already has direct I/O in
 * progress, this runs fn(vcb, Irp) in a worker thread and marks the IRP as pending. Returns
 * false if this isn't the case, or if it can't be done. */
typedef NTSTATUS (*e4_direct_fn)(e4_vcb* vcb, PIRP Irp);
bool e4_post_direct(e4_vcb* vcb, PIRP Irp, e4_direct_fn fn);

/* paging_write is whether this writes cached data. */
static inline void e4_fcb_async_begin(e4_fcb* fcb, bool paging_write) {
    KIRQL irql;
    KeAcquireSpinLock(&fcb->async_lock, &irql);
    if (++fcb->async_io == 1)
        KeClearEvent(&fcb->async_done);
    if (paging_write && ++fcb->paging_writes == 1)
        KeClearEvent(&fcb->paging_done);
    KeReleaseSpinLock(&fcb->async_lock, irql);
}

static inline void e4_fcb_async_end(e4_fcb* fcb, bool paging_write) {
    KIRQL irql;
    KeAcquireSpinLock(&fcb->async_lock, &irql);
    if (paging_write && --fcb->paging_writes == 0)
        KeSetEvent(&fcb->paging_done, IO_NO_INCREMENT, FALSE);
    if (--fcb->async_io == 0)
        KeSetEvent(&fcb->async_done, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&fcb->async_lock, irql);
}

static inline void e4_fcb_async_drain(e4_fcb* fcb) {
    if (!KeReadStateEvent(&fcb->async_done))
        KeWaitForSingleObject(&fcb->async_done, Executive, KernelMode, FALSE, NULL);
}

/* Number of names on disk. For directories this returns 1, as their link count includes
 * subdirectories, and Windows tools treat a file as hard-linked if NumberOfLinks is more than 1. */
static inline ULONG e4_fcb_names(const e4_fcb* fcb) { return fcb->deleted ? 0 : fcb->is_dir ? 1 : fcb->attr.links; }
/* The link count reported to Windows. As on NTFS, this leaves out names that are about to be
 * deleted. */
static inline ULONG e4_fcb_links(const e4_fcb* fcb) {
    ULONG names = e4_fcb_names(fcb);

    return names > fcb->names_going ? names - fcb->names_going : 0;
}
e4_ccb* e4_ccb_new(void);
bool e4_ccb_attach(e4_ccb* ccb, e4_fcb* fcb);   /* adds it to the VCB's list */
void e4_ccb_free(e4_ccb* ccb);
void e4_fcb_refresh(e4_fcb* fcb);
/* Updates the sizes seen by Windows (in the header) after a file's size has changed. If there's
 * a cache map, extending the file can fail, in which case nothing has been changed. */
NTSTATUS e4_fcb_set_size(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size);
/* Creates a cache map for the file object if it doesn't have one. main has to be held exclusively
 * in that case, except for a stream. */
NTSTATUS e4_init_cache(e4_fcb* fcb, PFILE_OBJECT fo);
void e4_before_section(e4_fcb* fcb);
ULONG e4_ea_size(e4_fcb* fcb);
ULONG e4_ea_size_inode(struct e4_inode* in, bool encrypted, bool locked);
/* space used by its blocks, whereas Windows gets told e4_fcb_shown_space */
uint64_t e4_fcb_alloc_size(e4_fcb* fcb);
NTSTATUS e4_fsd_dir_empty(struct e4_inode* dir);
e4_fcb* e4_fcb_find(e4_vcb* vcb, uint32_t ino);
bool e4_fcb_open_size(e4_vcb* vcb, uint32_t ino, uint64_t* size, LONG* handles);
void e4_fcb_reserve(e4_fcb* fcb, uint64_t end);
/* dirci.c: case-insensitive lookups, with a hash cache of limited size for each directory */
int e4_ci_lookup(e4_vcb* vcb, struct e4_inode* dir, PCUNICODE_STRING want, uint32_t* ino, unsigned* type, WCHAR* found);
void e4_ci_cache_add(e4_vcb* vcb, uint32_t dir_ino, const WCHAR* name, USHORT chars);
void e4_ci_cache_del_utf8(e4_vcb* vcb, uint32_t dir_ino, const char* name, unsigned len);
void e4_ci_cache_invalidate(e4_vcb* vcb, uint32_t dir_ino);
void e4_ci_cache_free(e4_vcb* vcb);

/* links.c: finding the names of files */
void e4_note_directory(e4_fcb* file, uint32_t dir);
void e4_find_own_name(e4_fcb* file, e4_ccb* ccb, PIRP Irp, bool patient);
NTSTATUS e4_list_links(e4_fcb* file, PIRP Irp, void* out, ULONG room, ULONG* used);

/* stream.c: named streams */
enum e4_stream_kind {
    E4_NO_STREAM,       /* the path doesn't have one */
    E4_FILE_DATA,       /* "file::$DATA" */
    E4_NAMED_STREAM,
    E4_FOLDER_ITSELF,   /* "folder::$INDEX_ALLOCATION" */
};
NTSTATUS e4_stream_split(UNICODE_STRING* path, UNICODE_STRING* stream, enum e4_stream_kind* kind);
bool e4_is_stream_attribute(const char* name, unsigned len);
NTSTATUS e4_stream_find(e4_fcb* file, const UNICODE_STRING* stream, e4_stream_name* found);
NTSTATUS e4_stream_make(e4_fcb* file, const UNICODE_STRING* stream, e4_stream_name* made);
NTSTATUS e4_stream_remove(e4_fcb* file, const e4_stream_name* stream);
NTSTATUS e4_stream_remove_all(e4_fcb* file, const UNICODE_STRING* path);
bool e4_stream_any(e4_fcb* file);
NTSTATUS e4_stream_list(e4_fcb* file, void* out, ULONG room, ULONG* used);
NTSTATUS e4_stream_resize(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size);
NTSTATUS e4_stream_read(e4_fcb* fcb, PIRP Irp);
NTSTATUS e4_stream_write(e4_fcb* fcb, PIRP Irp);
NTSTATUS e4_stream_zero(e4_fcb* fcb, PIRP Irp, uint64_t from, uint64_t to);
bool e4_may_change_range(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t start, uint64_t end);
void e4_cut_stream(const UNICODE_STRING* path, USHORT* file_len, UNICODE_STRING* stream);
UNICODE_STRING e4_file_path(const e4_ccb* ccb);
NTSTATUS e4_stream_append(e4_ccb* ccb, const e4_stream_name* stream);
NTSTATUS e4_stream_dispose(e4_fcb* fcb, PFILE_OBJECT fo, e4_ccb* ccb, bool del, bool on_close, bool ignore_readonly);
NTSTATUS e4_stream_rename(e4_fcb* fcb, e4_ccb* ccb, const UNICODE_STRING* to, bool replace);
void e4_stream_cleanup(e4_fcb* fcb, PIRP Irp, e4_ccb* ccb);

/* Changing files (write.c and fileinfo.c) */
NTSTATUS e4_truncate_file(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size);
/* We can't truncate a file while it's mapped (STATUS_USER_MAPPED_FILE). Virus scanners briefly
 * map files after somebody has written to them, and that's no reason to fail. So we try this
 * many times, 10 ms apart and without holding any locks. */
#define MAPPED_TRIES 10
NTSTATUS e4_alloc_grown(e4_fcb* fcb);
void e4_undo_prealloc(e4_fcb* fcb, uint64_t off, uint64_t end);
/* names.c */
void e4_name_goes(e4_fcb* file, const e4_ccb* ccb);
void e4_name_stays(e4_fcb* file, const e4_ccb* ccb);
void e4_name_gone(e4_fcb* file, const e4_ccb* ccb);
bool e4_name_is_going(e4_fcb* file, uint32_t parent, const char* name, unsigned len);
bool e4_name_let_go(e4_fcb* file, e4_ccb* ccb);
bool e4_is_going(const e4_fcb* fcb, const e4_ccb* ccb);

bool e4_let_go(e4_vcb* vcb, e4_fcb* file, PFILE_OBJECT fo, e4_ccb* ccb);
NTSTATUS e4_unlink_name(e4_vcb* vcb, e4_fcb* fcb, uint32_t parent, const char* name, unsigned len);
NTSTATUS e4_flush_cache(e4_fcb* fcb, PLARGE_INTEGER off, ULONG len);
NTSTATUS e4_flush_file(e4_fcb* fcb);
void e4_count_cached(ULONG len);
NTSTATUS e4_write_behind(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, uint64_t len);
NTSTATUS e4_flush_volume(e4_vcb* vcb, bool commit);
NTSTATUS e4_volume_io(e4_vcb* vcb, PIRP Irp, bool write);
void e4_notify(e4_vcb* vcb, const UNICODE_STRING* path, ULONG filter, ULONG action);
void e4_notify_file(e4_vcb* vcb, const e4_ccb* ccb, ULONG filter, ULONG action);
NTSTATUS e4_apply_eas(e4_fcb* fcb, const FILE_FULL_EA_INFORMATION* eas, ULONG len);
bool e4_removable_refused(PDEVICE_OBJECT dev, PFILE_OBJECT fo);
void e4_vcb_label_changed(e4_vcb* vcb);
void e4_tick_start(void);
void e4_purge_unlinked(e4_vcb* vcb);     /* called by the commit thread */
void e4_commit_soon(e4_vcb* vcb);       /* gets done by the commit thread shortly afterwards */
void e4_tick_stop(void);

/* Dispatch routines */
NTSTATUS e4_fsd_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS e4_fs_control(PDEVICE_OBJECT DeviceObject, PIRP Irp);  /* also used for mounting, on the control device */
NTSTATUS e4_fsd_create(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_cleanup(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_close(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_fsd_read(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_fsd_write(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_query_info(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_set_info(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_query_volume(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_set_volume(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_dir_control(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_query_ea(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_set_ea(e4_vcb* vcb, PIRP Irp);
/* objectid.c */
NTSTATUS e4_object_id_fsctl(PIRP Irp, ULONG_PTR* written);
/* security.c */
typedef struct {
    PACCESS_STATE access;               /* from the create, or NULL */
    PSECURITY_SUBJECT_CONTEXT subject;
    KPROCESSOR_MODE mode;
    bool backup;                        /* whether the backup and restore privileges are used */
    bool traverses;                     /* directories on the way aren't checked (SeChangeNotifyPrivilege) */
} e4_caller;
void e4_caller_of_create(e4_caller* c, PIRP Irp);
bool e4_allows(const e4_caller* c, struct e4_inode* inode, ACCESS_MASK want);
bool e4_may_add(const e4_caller* c, struct e4_inode* dir, bool is_dir);
bool e4_may_replace(PIRP Irp, struct e4_inode* dir, struct e4_inode* victim);
NTSTATUS e4_rights(const e4_caller* c, e4_vcb* vcb, struct e4_inode* inode, uint32_t folder, ACCESS_MASK want,
                   ACCESS_MASK also, ACCESS_MASK* granted);
ACCESS_MASK e4_effective_access(e4_fcb* file, e4_ccb* ccb, PIRP Irp);
NTSTATUS e4_sd_for_new(const e4_caller* c, struct e4_inode* dir, bool is_dir, PSECURITY_DESCRIPTOR* out);
int e4_sd_store(struct e4_inode* inode, PSECURITY_DESCRIPTOR sd);
NTSTATUS e4_query_security(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_set_security(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_xattr_status(const e4_fcb* file, int err);
NTSTATUS e4_lock_control(e4_vcb* vcb, PIRP Irp);
/* oplock.c */
#ifndef STATUS_CANNOT_GRANT_REQUESTED_OPLOCK
#define STATUS_CANNOT_GRANT_REQUESTED_OPLOCK ((NTSTATUS)0x8000002E)
#endif
void e4_fast_io_update(e4_fcb* fcb);
NTSTATUS e4_oplock_open(e4_fcb* fcb, PIRP Irp);
NTSTATUS e4_oplock_wait(e4_fcb* fcb, PIRP Irp);
void e4_oplock_news(e4_fcb* fcb, PIRP Irp);
bool e4_oplock_break_handle(e4_fcb* fcb, PIRP Irp, bool wait, bool* underway);
NTSTATUS e4_oplock_fsctl(e4_fcb* fcb, PIRP Irp);
NTSTATUS e4_flush(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_fsd_pnp(e4_vcb* vcb, PIRP Irp);
NTSTATUS e4_get_reparse(e4_fcb* fcb, PIRP Irp, void* out, ULONG outlen, ULONG_PTR* written);
NTSTATUS e4_build_reparse(e4_fcb* fcb, void** out, ULONG* outlen);
NTSTATUS e4_set_reparse(e4_fcb* fcb, e4_ccb* ccb, bool by_stream, const void* data, ULONG len);
NTSTATUS e4_delete_reparse(e4_fcb* fcb, e4_ccb* ccb, const void* data, ULONG len);
bool e4_link_is_folder(e4_vcb* vcb, uint32_t dir, struct e4_inode* link);
void e4_fastio_init(void);
NTSTATUS e4_section_init(PDRIVER_OBJECT DriverObject);
BOOLEAN __stdcall e4_fast_query_open(PIRP Irp, PFILE_NETWORK_OPEN_INFORMATION ni, PDEVICE_OBJECT dev);
void* e4_mdl_address(PMDL mdl);
void* e4_user_buffer(PIRP Irp);

/* Whether a write has to be on the disk before we complete it. Programs can ask for this when they
 * open the file, or with each write to an I/O ring. */
static inline bool e4_is_through(PIRP Irp) {
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(Irp);

    return (sl->FileObject->Flags & FO_WRITE_THROUGH) || (sl->Flags & SL_WRITE_THROUGH);
}
NTSTATUS e4_cc_init(void);

/* mount.c */
NTSTATUS e4_dismount(e4_vcb* vcb);
bool e4_medium_lost(e4_vcb* vcb);
/* Drops a reference in open_files. The volume might no longer exist afterwards. */
void e4_vcb_release(e4_vcb* vcb);
/* Returns the mounted volume after prev with a reference, or the first one if prev is NULL.
 * Drops the reference to prev. */
e4_vcb* e4_vcb_next(e4_vcb* prev);
/* Frees any dismounted volumes that are no longer in use. Returns true if there are some left. */
bool e4_reap(void);
void e4_unlock_on_cleanup(e4_vcb* vcb, PFILE_OBJECT fo);
NTSTATUS e4_volume_fsctl(e4_vcb* vcb, PIRP Irp, ULONG code, bool* handled);
void e4_shutdown_all(void);

/* power.c */
NTSTATUS e4_power_init(void);
bool e4_hibernation_on(void);
ULONG e4_reg_dword_at(PCWSTR key, PCWSTR name, ULONG def);     /* init.c */
bool e4_power_mount_begin(void);
void e4_power_mount_end(void);
NTSTATUS e4_user_fsctl(e4_vcb* vcb, PIRP Irp);

#endif
