/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * WinExt4 driver: shared declarations. */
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
/* push locks (Windows 8 and later export them; MinGW's headers lack the declarations) */
NTKERNELAPI VOID FASTCALL ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
/* tells the file system filters that a dismount is complete (ntifs.h, Windows 8 on) */
NTKERNELAPI NTSTATUS FsRtlDismountComplete(PDEVICE_OBJECT DeviceObject, NTSTATUS DismountStatus);
NTKERNELAPI VOID FASTCALL ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
NTKERNELAPI VOID FASTCALL ExAcquirePushLockSharedEx(PEX_PUSH_LOCK PushLock, ULONG Flags);
NTKERNELAPI VOID FASTCALL ExReleasePushLockSharedEx(PEX_PUSH_LOCK PushLock, ULONG Flags);

typedef struct {
    PDRIVER_OBJECT drvobj;
    PDEVICE_OBJECT ctldev;          /* \Device\WinExt4: control device and file system device */
    UNICODE_STRING regpath;
    ERESOURCE lock;                 /* global lists */
    volatile LONG mounted;
    volatile LONG volume_devices;
    volatile LONG64 pool_allocations;
    volatile LONG64 pool_bytes;
    volatile LONG64 corruption_errors;
    volatile LONG64 io_errors;
    ULONG self_test_failures;
    LIST_ENTRY vcbs;                /* mounted volumes, in the order of their seq (lock) */
    LIST_ENTRY dying;               /* dismounted ones until nothing uses them (lock) */
    LONG64 vcb_seq;                 /* the last mount's number (lock) */
    KEVENT reap;                    /* a dismounted volume may have lost its last user */
    LIST_ENTRY voldevs;             /* volume devices of the provider (lock) */
    volatile LONG next_voldev;
    PVOID notify_hidden, notify_disk;
    bool automount;                 /* Parameters\AutoMount */
    uint32_t default_uid, default_gid;
    uint32_t file_mode, dir_mode;   /* of what's created: Parameters\DefaultFileMode, DefaultDirMode, DefaultUmask */
    bool allow_removable;           /* Parameters\AllowRemovable: volumes on USB and removable disks, too */
    bool force_readonly;            /* Parameters\ReadOnly: every volume read-only */
    bool discard;                   /* freed clusters are TRIMmed (Parameters\Discard, DisableDeleteNotify) */
    volatile LONG64 trims;          /* ranges TRIMmed since load */
    bool allow_svi;                 /* Parameters\SystemVolumeInformation: Windows may make it */
    CACHE_MANAGER_CALLBACKS cc_callbacks;
    FAST_IO_DISPATCH fast_io;
    bool shutting_down;
    /* winext4_stats version 2 counters */
    volatile LONG64 irp_count[WINEXT4_PERF_MAJORS], irp_ticks[WINEXT4_PERF_MAJORS];
    volatile LONG64 fast_count[4], fast_ticks[4];
    volatile LONG64 dev_count[3], dev_ticks[3], dev_bytes[2];
    volatile LONG64 probe_count[8], probe_ticks[8];
} e4_driver;

/* profiling probes: E4_PROBE_BEGIN(t); ...; E4_PROBE_END(n, t) times a section into probe n */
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

/* tracked pool allocations (counted, so the tests see leaks) */
/* the device the core reads and writes (e4_os_read's dev) */
typedef struct e4_kdev {
    PDEVICE_OBJECT target;      /* top of the volume's stack */
    PFILE_OBJECT fo;            /* optional file object for the IRPs */
    ULONG sector;
    /* SL_OVERRIDE_VERIFY_VOLUME: always, but on a mounted volume whose medium can be changed.
     * There the disk's STATUS_VERIFY_REQUIRED is answered by a look at the medium: */
    BOOLEAN override_verify;
    volatile LONG gone;         /* it's another one, or none: nothing is read or written any more */
    uint32_t ident;             /* e4_super_ident of the volume mounted */
    KEVENT verify_gate;         /* one looks at a time */
    PDEVICE_OBJECT verify_dev[2];   /* referenced: where Windows sets DO_VERIFY_VOLUME */
    volatile LONG io_errors;
} e4_kdev;

/* whether Windows wants the medium looked at */
static inline bool e4_kdev_doubt(const e4_kdev* d) {
    return !d->override_verify && (((d->verify_dev[0] ? d->verify_dev[0]->Flags : 0) |
                                    (d->verify_dev[1] ? d->verify_dev[1]->Flags : 0)) & DO_VERIFY_VOLUME);
}
bool e4_kdev_same_medium(e4_kdev* d);

void* e4_alloc(POOL_TYPE type, SIZE_T size);
void* e4_zalloc(POOL_TYPE type, SIZE_T size);
void e4_free(void* p);

NTSTATUS e4_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR info);
NTSTATUS e4_status(int err);    /* core error → NTSTATUS */
void e4_lock_global_excl(void);
void e4_lock_global_shared(void);
void e4_unlock_global(void);
void e4_sleep_ms(ULONG ms);
/* The cache and memory managers can raise STATUS_CANT_WAIT out of a waiting copy (seen
 * under memory pressure, write-through writes): the request runs again with every lock let
 * go first, as FAT and NTFS post it. True (after a pause) while a retry is due. */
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

/* every device extension starts with its type */
#define E4_NODE_VCB     0x34564358  /* file system volume device (the mounted ext4) */
#define E4_NODE_VOLDEV  0x34564456  /* provider volume device (\Device\WinExt4Volume<n>) */
#define E4_NODE_FCB     0x34464342
#define E4_NODE_CCB     0x34434342

/* ------------------------------------------------------------------------
 * The provider's volume devices (provider.c, voldev.c)
 * ------------------------------------------------------------------------ */

#define E4_VOLDEV_PREFIX L"\\Device\\WinExt4Volume"
#define E4_MAX_DEVNAME 64

typedef struct e4_voldev {
    ULONG type;                         /* E4_NODE_VOLDEV */
    PDEVICE_OBJECT devobj;
    ULONG number;
    UNICODE_STRING devname;
    WCHAR devname_buf[E4_MAX_DEVNAME];
    UNICODE_STRING lower_path;          /* the hidden volume or disk it sits on */
    PFILE_OBJECT lower_fo;
    PDEVICE_OBJECT lower_dev;           /* top of the lower stack */
    PDEVICE_OBJECT lower_base;          /* lower_fo->DeviceObject */
    HANDLE lock_handle;                 /* exclusive open of the lower device */
    uint64_t length;
    ULONG sector_size;
    bool readonly, removable;
    uint8_t uuid[16];
    uint8_t unique_id[24];              /* "WINEXT4:" + UUID */
    ULONG unique_id_len;
    volatile LONG state;                /* 0 active, 1 closing, 2 dead */
    volatile LONG teardown_started;
    volatile LONG no_target_relation;
    bool lettered;          /* went through the drive letter step (automount on) */
    PVOID pnp_notify;
    EX_RUNDOWN_REF rundown;
    void* work;                         /* preallocated work item (provider.c) */
    void* query;                        /* closed for a removal that may still be cancelled: the work
                                         * item that opens it again then (has a reference on devobj) */
    bool is_disk;                       /* lower_path is a whole disk's */
    LIST_ENTRY list;
} e4_voldev;

void e4_provider_start(void);
void e4_provider_stop(void);
NTSTATUS e4_voldev_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
bool e4_is_lower_of_voldev(PDEVICE_OBJECT dev);

/* ------------------------------------------------------------------------
 * The file system (fsctl.c and the rest)
 * ------------------------------------------------------------------------ */

/* volume device states */

enum { VD_ACTIVE = 0, VD_CLOSING = 1, VD_DEAD = 2 };

#define VCB_LOCKED      0x01
#define VCB_DISMOUNTED  0x02
#define VCB_READONLY    0x04
#define VCB_REMOVABLE   0x08
#define VCB_SHUTDOWN    0x10
#define VCB_RAW         0x20        /* locked and written to directly: ours no more */
#define VCB_POWER       0x40        /* dismounted for a power transition: its VPB stays locked over it */

#define E4_FCB_BUCKETS  1024

struct e4_fcb;

/* what FSCTL_FILESYSTEM_GET_STATISTICS tells of one processor: requests that went past the cache */
typedef struct {
    volatile LONG reads, read_bytes, writes, write_bytes;
    ULONG apart[12];                    /* (a cache line for each) */
} e4_statistics;
#define E4_STATISTICS 64

typedef struct e4_vcb {
    ULONG type;                         /* E4_NODE_VCB */
    PDEVICE_OBJECT vdo;
    PDEVICE_OBJECT target;              /* where the file system sends its I/O */
    PDEVICE_OBJECT real;                /* Vpb->RealDevice */
    PVPB vpb;
    e4_kdev kdev;
    struct e4_fs* fs;
    ERESOURCE resource;                 /* FCB table, CCB list, state */
    ERESOURCE ns;                       /* the namespace: shared by changes, exclusive by renames */
    ERESOURCE name_lock;                /* the handles' names (e4_ccb.name): shared to read one,
                                         * exclusive for renames to replace it (innermost) */
    ERESOURCE walk_lock;                /* one e4_fcb_each at a time */
    KEVENT gate;                        /* dismounting and shutting down, one at a time */
    ERESOURCE ci_lock;                  /* per-directory CI name-hash cache */
    LIST_ENTRY ci_dirs;                 /* LRU of e4_ci_dir */
    ULONG ci_dir_count;
    SIZE_T ci_bytes;
    LIST_ENTRY fcbs;
    LIST_ENTRY fcb_hash[E4_FCB_BUCKETS];
    EX_PUSH_LOCK fcb_hash_lock;         /* changes take it exclusive (with resource): a
                                         * look takes it shared instead of the resource */
    LIST_ENTRY ccbs;                    /* every open file object's CCB (resource) */
    bool quick_removal;                 /* a hotplug disk without a write cache policy: a file's
                                         * data is written when its handle is closed, and the
                                         * metadata right after (e4_commit_soon); that of files
                                         * that stay open within a second (e4_write_behind) */
    volatile LONG commit_soon;
    volatile LONG unwritten;            /* some file has data that is behind */
    volatile LONG unpurged;             /* deleted files without a handle may have a section still */
    volatile LONG open_files;           /* file objects referencing the volume */
    volatile LONG open_handles;
    volatile LONG flags;                /* VCB_*: e4_vcb_set, e4_vcb_clear */
    LONG64 seq;                         /* the mount's number */
    e4_statistics statistics[E4_STATISTICS];
    PVPB spare_vpb;                     /* for the device when this is dismounted with files open */
    bool own_vpb;                       /* dismounted: vpb isn't the device's any more */
    PFILE_OBJECT locker;
    struct e4_fcb* root_fcb;
    struct e4_fcb* volume_fcb;
    PNOTIFY_SYNC notify_sync;
    LIST_ENTRY notify_list;
    uint8_t uuid[16];
    uint32_t block_size;
    WCHAR label[32];
    USHORT label_len;                   /* bytes */
    LIST_ENTRY list;                    /* g_e4.vcbs */
} e4_vcb;

static inline void e4_vcb_set(e4_vcb* vcb, LONG f) { InterlockedOr(&vcb->flags, f); }
static inline void e4_vcb_clear(e4_vcb* vcb, LONG f) { InterlockedAnd(&vcb->flags, ~f); }

static inline uint32_t e4_block_bits(const e4_vcb* vcb) {
    uint32_t b = 9;
    while ((1u << b) < vcb->block_size)
        b++;
    return b;
}

/* a named stream's attribute (stream.c): its name without "user.", and the size of the stream */
typedef struct {
    UCHAR len;
    char name[256];
    uint32_t size;
} e4_stream_name;

typedef struct e4_fcb {
    FSRTL_ADVANCED_FCB_HEADER header;   /* first: the cache manager and FsRtl look at it */
    FAST_MUTEX header_mutex;
    SECTION_OBJECT_POINTERS sop;
    ERESOURCE main, paging;
    ULONG type;                         /* E4_NODE_FCB */
    e4_vcb* vcb;
    struct e4_inode* inode;             /* NULL for the volume */
    uint32_t ino;
    LONG refs;                          /* file objects + internal references (vcb resource) */
    LONG handles;
    SHARE_ACCESS share;
    FILE_LOCK lock;
    OPLOCK oplock;
    struct e4_attr attr;                /* on disk (attr.size lags header.FileSize while
                                         * cached data isn't written yet) */
    ULONG attributes;                   /* FILE_ATTRIBUTE_* */
    bool is_dir, is_volume;
    bool leads_to_folder;               /* a symlink that is one to a folder for Windows: a folder is what it looks like */
    /* FSCTL_SET_SPARSE or holes on disk. The attribute (e4_is_sparse) is for the first alone: any file made
     * longer has holes, and Windows won't attach a virtual disk whose file is "sparse" */
    bool sparse;
    uint64_t prealloc_end;              /* preallocated tail end (freed on final cleanup) */
    uint64_t alloc_valid_end;           /* [0, alloc_valid_end) has no holes (main held excl to update) */
    /* From here to its end, the file was made longer (SetEndOfFile) without blocks of its own, or nowhere:
     * ~0. Holes that were there before aren't meant: see e4_alloc_grown */
    uint64_t grown_from;
    /* cached data that its writers haven't written out yet, and where it is (header.FastMutex): e4_write_behind */
    uint64_t behind, behind_from, behind_to;
    /* when the file was last written, where the inode doesn't say so yet (0: it does): e4_note_write */
    volatile LONG64 wrote_mtime, wrote_ctime;
    KSPIN_LOCK async_lock;              /* protects async_io + async_done */
    LONG async_io;                      /* in-flight async direct/paging I/Os */
    KEVENT async_done;                  /* signaled whenever async_io == 0 */
    bool delete_pending;                /* a stream's: it goes with its last handle. (A file's names: names.c) */
    bool deleted;                       /* the last name is gone */
    bool walk_mark;                     /* e4_fcb_each has been here (walk_lock) */
    LIST_ENTRY ccbs;                    /* a file's: those of its handles and of its streams' (vcb resource) */
    ULONG names_going;                  /* and how many of its names are to go */
    uint32_t seen_in[4];                /* directories with a name of the file, as far as known (links.c) */
    struct e4_fcb* base;                /* a named stream's: its file's, referenced (inode is NULL then) */
    e4_stream_name stream;              /* and what it is there (vcb resource; size: when it was opened) */
    LIST_ENTRY streams;                 /* a file's: its named streams in use; a stream's: the entry there (vcb resource) */
    LONG stream_handles;                /* a file's: the handles of all those */
    LIST_ENTRY list;                    /* vcb->fcbs */
    LIST_ENTRY hash_list;               /* vcb->fcb_hash[ino & (E4_FCB_BUCKETS - 1)] */
} e4_fcb;

typedef struct e4_ccb {
    ULONG type;                         /* E4_NODE_CCB */
    LIST_ENTRY list;                    /* vcb->ccbs */
    LIST_ENTRY of_file;                 /* the file's ccbs, also if it's for one of its streams */
    e4_vcb* vcb;
    e4_fcb* fcb;
    UNICODE_STRING name;                /* path from the root, \-separated, leading \ (name_lock) */
    ACCESS_MASK granted;                /* what it was opened for */
    bool dot_name;                      /* its last component starts with a dot: hidden */
    uint32_t parent;                    /* the directory of the name opened (0: unknown) */
    UCHAR name8_len;
    char name8[256];                    /* the name in it, as stored */
    bool by_id;                         /* opened by its ID, not by one of its names */
    bool closed;                        /* its handle is: only the cache or a view still refers to it */
    bool looked_for_name;               /* and links.c has looked for one */
    bool delete_on_close;               /* FILE_DELETE_ON_CLOSE */
    bool name_going;                    /* the name goes with the last handle by it (vcb resource) */
    bool posix_delete;                  /* or with this handle, whoever else has one */
    bool user_mtime, user_atime, user_ctime; /* times set explicitly: not touched at cleanup */
    bool user_attributes;               /* and attributes: a write doesn't make "archive" of them */
    uint64_t cookie;                    /* directory enumeration */
    bool enum_started, enum_done;
    UNICODE_STRING pattern;
    bool match_all, pattern_wild;
    bool case_sensitive;
    bool dasd;                          /* volume opened for raw access */
    bool manages;                       /* and by somebody who may lock and dismount it */
    ULONG ea_index;                     /* EA enumeration */
} e4_ccb;

static inline e4_statistics* e4_statistics_here(e4_vcb* vcb) {
    return &vcb->statistics[KeGetCurrentProcessorNumberEx(NULL) % E4_STATISTICS];
}

/* the FCB of the file: what isn't about one stream's data is asked of it */
static inline e4_fcb* e4_file_of(e4_fcb* fcb) { return fcb->base ? fcb->base : fcb; }
/* the FCB of the named stream that a request is for, or NULL */
static inline e4_fcb* e4_named_stream(PIRP Irp) {
    PFILE_OBJECT fo = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    e4_fcb* fcb = fo ? fo->FsContext : NULL;

    return fcb && fcb->type == E4_NODE_FCB && fcb->base ? fcb : NULL;
}
/* nobody has the file open, or one of its named streams */
static inline bool e4_unused(const e4_fcb* file) { return !file->handles && !file->stream_handles; }

/* time conversion */
LONGLONG e4_nt_time(const struct e4_time* t);
void e4_from_nt_time(LONGLONG nt, struct e4_time* t);
void e4_now(struct e4_time* t);
void e4_note_write(e4_fcb* fcb, PFILE_OBJECT fo);
void e4_store_write_time(e4_fcb* fcb);
LONGLONG e4_fcb_mtime(e4_fcb* fcb);
LONGLONG e4_fcb_ctime(e4_fcb* fcb);

/* attrib.c; dot: the name starts with a dot (hidden, unless the file has attributes of its own) */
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
/* fn on every FCB that want accepts, each once, referenced and without locks */
void e4_fcb_each(e4_vcb* vcb, bool (*want)(e4_fcb* fcb), void (*fn)(e4_fcb* fcb, void* ctx), void* ctx);
void e4_ccb_set_name(e4_ccb* ccb, WCHAR* buf, USHORT len, USHORT max);

/* read.c: runs fn(vcb, Irp) in a worker thread if the IRP is overlapped non-cached I/O of a
 * file with direct I/O in flight (the IRP is then pending); false if it isn't, or can't be */
typedef NTSTATUS (*e4_direct_fn)(e4_vcb* vcb, PIRP Irp);
bool e4_post_direct(e4_vcb* vcb, PIRP Irp, e4_direct_fn fn);

static inline void e4_fcb_async_begin(e4_fcb* fcb) {
    KIRQL irql;
    KeAcquireSpinLock(&fcb->async_lock, &irql);
    if (++fcb->async_io == 1)
        KeClearEvent(&fcb->async_done);
    KeReleaseSpinLock(&fcb->async_lock, irql);
}

static inline void e4_fcb_async_end(e4_fcb* fcb) {
    KIRQL irql;
    KeAcquireSpinLock(&fcb->async_lock, &irql);
    if (--fcb->async_io == 0)
        KeSetEvent(&fcb->async_done, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&fcb->async_lock, irql);
}

static inline void e4_fcb_async_drain(e4_fcb* fcb) {
    if (!KeReadStateEvent(&fcb->async_done))
        KeWaitForSingleObject(&fcb->async_done, Executive, KernelMode, FALSE, NULL);
}

/* the names on the disk, one for directories (theirs count subdirectories, and
 * Windows tools take NumberOfLinks > 1 for a hard-linked file) */
static inline ULONG e4_fcb_names(const e4_fcb* fcb) { return fcb->deleted ? 0 : fcb->is_dir ? 1 : fcb->attr.links; }
/* the link count Windows sees: as on NTFS, names that are to go don't count */
static inline ULONG e4_fcb_links(const e4_fcb* fcb) {
    ULONG names = e4_fcb_names(fcb);

    return names > fcb->names_going ? names - fcb->names_going : 0;
}
e4_ccb* e4_ccb_new(void);
void e4_ccb_attach(e4_ccb* ccb, e4_fcb* fcb);   /* onto the VCB's list */
void e4_ccb_free(e4_ccb* ccb);
void e4_fcb_refresh(e4_fcb* fcb);
/* the sizes Windows sees (header) after the file's size changed */
/* (growing can fail, if there's a cache map: nothing changed then) */
NTSTATUS e4_fcb_set_size(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size);
/* a cache map for the file object, if it has none */
NTSTATUS e4_init_cache(e4_fcb* fcb, PFILE_OBJECT fo);
ULONG e4_ea_size(e4_fcb* fcb);
ULONG e4_ea_size_inode(struct e4_inode* in, bool encrypted, bool locked);
uint64_t e4_fcb_alloc_size(e4_fcb* fcb);     /* the blocks it has: Windows is told e4_fcb_shown_space */
NTSTATUS e4_fsd_dir_empty(struct e4_inode* dir);
e4_fcb* e4_fcb_find(e4_vcb* vcb, uint32_t ino);
bool e4_fcb_open_size(e4_vcb* vcb, uint32_t ino, uint64_t* size, LONG* handles);
void e4_fcb_reserve(e4_fcb* fcb, uint64_t end);
/* dirci.c: case-insensitive lookup + bounded per-directory hash cache */
int e4_ci_lookup(e4_vcb* vcb, struct e4_inode* dir, PCUNICODE_STRING want, uint32_t* ino, unsigned* type, WCHAR* found);
void e4_ci_cache_add(e4_vcb* vcb, uint32_t dir_ino, const WCHAR* name, USHORT chars);
void e4_ci_cache_del_utf8(e4_vcb* vcb, uint32_t dir_ino, const char* name, unsigned len);
void e4_ci_cache_invalidate(e4_vcb* vcb, uint32_t dir_ino);
void e4_ci_cache_free(e4_vcb* vcb);

/* links.c: the names of files */
void e4_note_directory(e4_fcb* file, uint32_t dir);
void e4_find_own_name(e4_fcb* file, e4_ccb* ccb, PIRP Irp, bool patient);
NTSTATUS e4_list_links(e4_fcb* file, PIRP Irp, void* out, ULONG room, ULONG* used);

/* stream.c: named streams */
enum e4_stream_kind {
    E4_NO_STREAM,       /* the path has none */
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
void e4_cut_stream(const UNICODE_STRING* path, USHORT* file_len, UNICODE_STRING* stream);
UNICODE_STRING e4_file_path(const e4_ccb* ccb);
NTSTATUS e4_stream_append(e4_ccb* ccb, const e4_stream_name* stream);
NTSTATUS e4_stream_dispose(e4_fcb* fcb, PFILE_OBJECT fo, e4_ccb* ccb, bool del, bool on_close, bool ignore_readonly);
NTSTATUS e4_stream_rename(e4_fcb* fcb, e4_ccb* ccb, const UNICODE_STRING* to, bool replace);
void e4_stream_cleanup(e4_fcb* fcb, PIRP Irp, e4_ccb* ccb);

/* changes (write.c, fileinfo.c) */
NTSTATUS e4_truncate_file(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t size);
/* A mapped file can't be cut (STATUS_USER_MAPPED_FILE). Virus scanners map a file for an instant, after someone has
 * written to it: that's no reason to refuse it, so it's tried again this often, 10 ms apart, with no lock held. */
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
NTSTATUS e4_flush_file(e4_fcb* fcb);
NTSTATUS e4_write_behind(e4_fcb* fcb, PFILE_OBJECT fo, uint64_t off, uint64_t len);
NTSTATUS e4_flush_volume(e4_vcb* vcb, bool commit);
NTSTATUS e4_volume_io(e4_vcb* vcb, PIRP Irp, bool write);
void e4_notify(e4_vcb* vcb, const UNICODE_STRING* path, ULONG filter, ULONG action);
NTSTATUS e4_apply_eas(e4_fcb* fcb, const FILE_FULL_EA_INFORMATION* eas, ULONG len);
bool e4_removable_refused(PDEVICE_OBJECT dev, PFILE_OBJECT fo);
void e4_vcb_label_changed(e4_vcb* vcb);
void e4_tick_start(void);
void e4_purge_unlinked(e4_vcb* vcb);     /* by the commit thread */
void e4_commit_soon(e4_vcb* vcb);       /* by the commit thread, in a moment */
void e4_tick_stop(void);

/* dispatch routines */
NTSTATUS e4_fsd_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS e4_fs_control(PDEVICE_OBJECT DeviceObject, PIRP Irp);  /* also on the control device (mount) */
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
    PACCESS_STATE access;               /* of the create, or NULL */
    PSECURITY_SUBJECT_CONTEXT subject;
    KPROCESSOR_MODE mode;
    bool backup;                        /* the backup and restore privileges count */
    bool traverses;                     /* folders on the way aren't asked (SeChangeNotifyPrivilege) */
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
NTSTATUS e4_cc_init(void);

/* mount.c */
NTSTATUS e4_dismount(e4_vcb* vcb);
bool e4_medium_lost(e4_vcb* vcb);
/* drops a reference in open_files: the volume may be gone then */
void e4_vcb_release(e4_vcb* vcb);
/* the mounted volume after prev (NULL: the first), referenced; prev is released */
e4_vcb* e4_vcb_next(e4_vcb* prev);
/* frees the dismounted volumes that nothing uses any more; whether some remain */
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
