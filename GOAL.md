# WinExt4: design and plan

## 1. Goal

A Windows 10/11 x64 kernel driver, `winext4.sys`, that reads and writes ext4 file systems
safely enough for daily use: every feature in Linux's `EXT4_FEATURE_*_SUPP` masks, metadata
journaling that survives power cuts, automatic drive letters for every ext4 volume Windows
can see, and no helper programs (no Ext2Mgr, no service, no tray tool). It works only with
what Windows provides: the I/O manager, the mount manager, PnP and the cache manager.

It replaces Ext4Fsd (Bo Branten's continuation of Matt Wu's Ext2Fsd, with KaHo Ng's ext4
work). The project began as a refactor of that tree; §2 explains why the result is a
layered rewrite. Ext4Fsd's design, its fixes over twenty years and its authors made this
possible: see [LICENSE](LICENSE) and the README.

The tests run from [volume-drivers](https://github.com/pinting/volume-drivers) (the parent repository): host
unit tests and fuzzing of the ext4 core, and the integration suite in a Windows 11 VM.

## 2. Decisions

**A layered rewrite, not an incremental refactor.** Reading Ext4Fsd showed limits that
can't be fixed locally:

* block numbers are `ULONG` throughout the allocator and the buffer layer
  (`(ULONG)bh->b_blocknr`), so volumes over 16 TiB (4 KiB blocks) are not addressable;
* metadata goes through `CcPinRead` on a volume stream and is written whenever the lazy
  writer chooses: write ordering can't be controlled, so there can be no write-ahead
  journal (Ext4Fsd only replays a journal at mount; its own writes are not journaled);
* a large Linux compatibility shim (wait queues, buffer heads, kmem caches) sits between
  the Windows code and the ext4 code, and 40 NLS code page tables duplicate what UTF-8
  conversion in the kernel already does;
* the FSD layer predates the Windows 10 information classes (POSIX delete and rename,
  `FileId*`, `FileStat*`, case sensitivity) and has no reparse points;
* it needs MSVC SEH and the WDK build system.

So the driver is rebuilt in two layers: a portable **ext4 core** (pure C, no Windows
headers, compiled into the driver and on Linux for unit tests and fuzzing against
e2fsprogs) and a **Windows FSD** on top. Ext4Fsd, Linux and lwext4 code is ported where it
fits (extent tree algorithms, htree, xattr layout, jbd2 recovery, hash functions) and is
credited in the file and in LICENSE.

**ext2 and ext3 volumes are not separate file systems.** "Only ext4" means one driver, one
code path: the ext4 code, as in Linux, where `ext4.ko` mounts ext2 and ext3 volumes as
ext4 volumes with fewer features. Block-mapped (indirect) files are part of ext4 (they
remain on volumes converted from ext3), so the code handles them anyway. Everything
ext2/ext3-specific in Ext4Fsd (the separate ext3 tree, code pages, the hide-files
patterns, the Ext2Mgr IOCTLs, mount-as-uid options) is dropped.

**Toolchain: clang targeting MinGW-w64, CMake + Ninja, like WinLUKS.** The FSD needs
structured exception handling: the cache manager, `ProbeForRead/Write` and
`MmProbeAndLockPages` raise exceptions on I/O errors and bad user buffers. GCC has no
`__try`. Clang compiles real SEH for `x86_64-w64-windows-gnu`, and the MinGW linker
resolves `__C_specific_handler` from ntoskrnl. Verified in the VM before choosing:

* `-fms-extensions` enables `__try/__except/__finally/__leave`;
* `-mllvm -trap-unreachable` is required: without it, an `__except` label that directly
  follows a `noreturn` call (`ExRaiseStatus`) lands on the end of the enclosing
  `__finally` range, and the kernel's `__C_specific_handler` then skips that finally
  block during unwinding (the MSVC target traps unreachable code by default);
* `-Xclang -fasync-exceptions` is required for faults raised by instructions inside a
  `__try` body itself (a bad user pointer dereferenced inline); without it only faults
  inside called functions are caught (the VM bugchecked with 0x1E in that test).

The build uses the MinGW-w64 DDK headers and import libraries; the result is test-signed
with osslsigncode like WinLUKS.

**Volumes Windows doesn't expose get our own volume device (the btrfs model).** Tested
in the VM: Windows creates no visible volume for MBR type 0x83 or GPT Linux-data
partitions (only *hidden* volumes, `GUID_DEVINTERFACE_HIDDEN_VOLUME`), and none at all
for a fixed disk without a partition table. WinBtrfs solves this by watching hidden
volumes and disks and creating a volume device per file system it finds. WinExt4 does the
same, but with WinLUKS's non-PnP volume devices (announced with
`IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION`, torn down on the underlying device's PnP
removal notifications; that code is tested by volume-drivers's F tests) instead of PnP child
devices, which would need a second INF and a signed catalog. The file system then
mounts on that volume device through the normal I/O manager path, and on ordinary
volumes (removable "superfloppies", ext4 in a basic-data partition) directly. Drive
letters come from the mount manager, which remembers them per unique ID: the unique ID is
derived from the ext4 UUID, so a file system keeps its letter across ports and reboots.

**Licence: GPL-2.0.** Ext4Fsd is GPL-2.0 and the Linux code ported (ext4, jbd2, the
Unicode tables) is GPL-2.0-only, so the driver is GPL-2.0-only as a whole; new files are
marked GPL-2.0-or-later where nothing GPL-2.0-only is in them. WinLUKS code (LGPL-2.1+,
same author) may be used under the GPL. WinBtrfs (LGPL-3.0+) is a design reference only:
no code is copied from it.

## 3. Architecture

```
ext4/
  LICENSE  README.md  GOAL.md  Makefile
  src/CMakeLists.txt
  src/core/        ext4 core: portable C, no Windows headers (§3.1)
  src/driver/      the Windows FSD and volume provider (§3.3, §3.4)
  src/include/     winext4_ioctl.h (the control device's IOCTLs, for the test tools)
  src/inf/         winext4.inf
  dist/            build output: winext4.sys, winext4.inf (test-signed)
```

### 3.1 The core (`src/core`)

Everything about the on-disk format, behind a small OS interface (`e4_os.h`: memory,
locks, block I/O, time, logging) that the driver implements with kernel calls and the
host tests with POSIX file I/O.

| File | Role |
|---|---|
| `e4_os.h`, `e4.h` | OS interface; the public core API used by the FSD |
| `ondisk.h` | on-disk structures (superblock, group descriptor, inode, extents, dirents, dx, xattr, jbd2, MMP, orphan file, quota) |
| `crc.c` | crc32c (slice-by-8), crc16 |
| `csum.c` | every checksum: superblock, group descriptor (crc16 and crc32c), inode, bitmaps, extent tail, dirent tail, dx tail, xattr block, MMP, orphan block, jbd2 v2/v3 |
| `super.c` | superblock parse/validate, feature policy (§4), group descriptor table incl. meta_bg, mount/unmount state, s_wtime/s_mtime/s_kbytes_written, error recording (s_state, s_error_*), backup superblock updates on label change |
| `bcache.c` | metadata block cache: 64-bit block numbers, refcounts, hash + LRU, dirty tracking, transaction membership, read-ahead |
| `journal.c` | jbd2 recovery (scan/revoke/replay, csum v2/v3, 64-bit tags, revoke tables) |
| `tx.c` | transactions and the jbd2 writer (descriptor/commit blocks, synchronous checkpoint, journal superblock) |
| `inodew.c`, `namei.c`, `dirw.c` | inode writing and lifecycle; create/link/unlink/rename/setattr; directory entry insertion/removal and htree splits |
| `alloc.c` | block allocator (goal based, contiguous search, flex_bg, bigalloc clusters, uninit_bg initialization), inode allocator (Orlov-like spread for directories), free counts |
| `inode.c` | inode cache, read/write (extra isize, checksums, nanosecond and post-2038 timestamps, i_blocks incl. huge_file), create, delete, truncate |
| `extents.c` | extent tree: lookup, insert, split/merge, remove range, unwritten extents, depth growth/shrink, checksummed tails |
| `indirect.c` | block maps of non-extent files: lookup, allocate, truncate (direct, 1-, 2-, 3-indirect) |
| `map.c` | logical→physical mapping on top of both, allocation with reservation, punch hole, zero range, fallocate |
| `dir.c` | dirent blocks: iterate, lookup, add, remove, rename, empty check, `.`/`..`, filetype, checksum tails, inline directories |
| `htree.c`, `hash.c` | dir_index: lookup, insert with leaf and index splits, 2- and 3-level trees (largedir); legacy, half-MD4, TEA (signed/unsigned) and SipHash hashes |
| `xattr.c` | in-inode and block xattrs, shared blocks (refcount, copy on write), EA inodes (read, write, refcount) |
| `inline.c` | inline_data: read, write, conversion to extents |
| `orphan.c` | orphan list and orphan file: processing at mount, add/remove around multi-transaction truncates and deletes |
| `mmp.c` | multiple-mount protection: check at mount, sequence updates, clean on unmount |
| `quota.c` | quota files (v2 tree format) for user, group and project usage |
| `casefold.c`, `utf8data.h` | casefolding with Linux's normalization tables (bit-exact names and hashes for `+F` directories) |
| `name.c` | name policy shared with the FSD: validation, Windows↔ext4 escapes (§3.5) |

Core rules:

* All block numbers `uint64_t`; inode numbers `uint32_t`; logical blocks `uint32_t`.
* Every structure read from disk is validated before use (bounds, counts, checksums when
  metadata_csum is on). A corrupt structure fails the operation with `E4_ERR_CORRUPT`, is
  recorded in the superblock error fields and the Windows event log, and never panics.
  The core must survive any image (fuzzed with ASan/UBSan on the host).
* Concurrency: per-inode rw lock (mapping and directory contents), allocator lock,
  superblock lock, per-buffer lock for shared blocks (inode tables, bitmaps). Lock order:
  directory inode → child inode → allocator → buffers. The core never calls back into
  the FSD while holding a lock except through the ordered-data hook (below).

### 3.2 Metadata cache and journaling

Metadata never goes through the cache manager. `bcache` reads and writes blocks directly
on the volume device, so the core controls write order:

1. A modifying operation opens a **handle** on the running transaction
   (`e4_tx_begin(fs, credits)`), marks the buffers it changes (`e4_tx_dirty`), and
   closes it (`e4_tx_end`). Handles hold the transaction lock shared.
2. The **commit** (`e4_tick` every 5 s, when the transaction fills a quarter of the
   journal, on flush/fsync, before unmount) takes the lock exclusively only to close the
   transaction, put the quota entries and the superblock into it and copy the dirty
   buffers' contents (a frozen snapshot: the next transaction can modify them
   immediately). It then writes descriptor + data blocks to the journal, points the
   journal superblock at them (FUA), flushes, writes the commit block (FUA), writes the
   copies home (sorted, in runs), flushes, and marks the journal empty. The checkpoint
   is synchronous: the log holds one transaction at a time.
3. **Ordered data by construction**: data blocks are allocated in the paging write path
   (delayed allocation: the FSD reserves space when a file grows, the core allocates
   when the cache manager writes the data), and the data is written while the handle
   that records the allocation is still open. A commit can't close a transaction with
   open handles, so no committed extent ever points at blocks whose data isn't on disk:
   after a crash a file holds old or new data, never stale blocks of another file.
4. No revoke records are needed (one transaction in the log at a time). Clusters freed
   by a transaction are not reused before it commits (per-group pending bitmaps), so
   a crash can't leave a committed structure pointing at overwritten blocks.
5. Without a journal (ext2-style volumes) the commit writes the buffers in place.
6. Mount replays the journal (recovery), then processes orphans; a volume that needs
   recovery is replayed even for a read-only mount (into the cache only, the disk is not
   written) as Linux does with `norecovery` off.
7. The fast-commit area (`fast_commit`) is not replayed: after an unclean Linux shutdown
   with fast commits, the volume comes back in the state of the last full commit
   (consistent; the last fast-committed operations are lost). Recorded in README.

### 3.3 The FSD (`src/driver`)

| File | Role |
|---|---|
| `init.c` | DriverEntry, control device `\Device\WinExt4`, file system registration, registry parameters (no unload: §3.4) |
| `provider.c` | volume provider: PnP notifications (disks, hidden volumes), superblock probe, volume devices and their I/O (pass-through, mountdev IOCTLs, length, partition info), mount manager, drive letters, underlying device removal (§3.4) |
| `mount.c` | mount/verify/dismount, VCB and VPB lifetime, lock/unlock/dismount FSCTLs, PnP on mounted volumes, shutdown |
| `fsd.c` | the mounted volumes' dispatch: top-level IRP, exception filter, dismounted-volume refusal |
| `fcb.c` | FCBs (one per open inode) and CCBs, attributes and times for Windows |
| `create.c` | IRP_MJ_CREATE: path walk through the core, FCB/CCB, share access, oplocks, dispositions, delete on close, symlink reparse, case-insensitive fallback, open by file ID |
| `reparse.c` | reparse data for symlinks (`SYMLINK`, `LX_SYMLINK`) and special files |
| `cleanup.c` | handle and object teardown (cleanup and close); deletion of unlinked files on last close |
| `read.c`, `write.c` | cached, non-cached and paging I/O; cached writes allocate their holes as unwritten extents up front (a full volume or quota fails the write, never the lazy writer), paging writes fill and convert them; write-through; size changes; flush; the commit thread |
| `fileinfo.c`, `setinfo.c` | query and set information, incl. `FileDispositionInformationEx`, `FileRenameInformationEx` (POSIX semantics), links, `FileId*`, `FileStat*`, `FileStatLx*`, case sensitivity |
| `dirctl.c` | directory enumeration (all classes) and change notification |
| `volinfo.c` | volume information (label set writes the superblock) |
| `fsctl.c` | user FSCTLs: reparse points, sparse/zero data/allocated ranges, retrieval pointers, volume bitmap, statistics, oplocks, `FSCTL_IS_VOLUME_DIRTY`, … |
| `ea.c` | extended attributes ↔ `user.*` xattrs; WSL `$LX*` EAs synthesized from uid/gid/mode |
| `security.c` | no stored ACLs: a fixed security descriptor per volume; read-only attribute ↔ mode bits |
| `lock.c`, `fastio.c`, `cache.c`, `flush.c` | byte-range locks, fast I/O, Cc callbacks, flush (fsync: commit + device flush) |
| `os_kernel.c` | the core's OS interface in the kernel |
| `log.c` | debug log ring buffer (read through the control device by the test tools) and event log entries |

### 3.4 Volumes and drive letters

* On load, and as devices arrive, the provider probes hidden volumes, volumes and disks
  without a partition table: superblock magic, sane geometry, feature policy.
* Hidden volumes and partitionless fixed disks with ext4 get a volume device
  `\Device\WinExt4Volume<n>` (`FILE_DEVICE_DISK`, I/O passed to the underlying device),
  announced to the mount manager; the unique ID is `WINEXT4:` + the ext4 UUID.
* If the mount manager didn't restore a letter, the provider uses the letter it remembers
  for the UUID (`IOCTL_MOUNTMGR_CREATE_POINT`), or asks for the next free one
  (`IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER`). The mount manager forgets a volume's points when
  they are deleted at teardown (and a non-PnP volume has to delete them: nothing else tells
  the mount manager it's gone), so WinExt4 remembers letters itself in
  `Parameters\DriveLetters` (UUID → letter, or empty when the letter was removed), written
  when a letter is assigned and at teardown (a letter changed in Disk Management sticks).
  `mountvol /N` (automount off) is respected. Ordinary volumes with ext4 (a basic-data
  partition, a removable superfloppy) get their letter from the mount manager and are
  mounted by the FSD directly.
* The volume device accepts direct opens in every state (the mount manager opens it
  during teardown to find its points); named opens never reach it while a file system is
  mounted, and are refused otherwise.
* The underlying device is opened exclusively for writing by the volume device, so
  nothing else (another file system, raw writers) can write under the mounted ext4.
* Removal: query-remove dismounts cleanly or vetoes (open files); surprise removal fails
  all I/O and tears down asynchronously (WinLUKS' design). Shutdown flushes everything.
* The driver is a file system service started at boot (`SERVICE_SYSTEM_START`, group
  "File System"), installed by `winext4.inf` (right-click Install, or
  `rundll32 setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 winext4.inf`).
  The INF is a legacy INF without `Class`/`ClassGuid`: with a class, Windows 11 imports it
  into the driver store and requires a signed catalog, which can't be made on Linux.
* The driver can't be unloaded: once a file system driver has called
  `IoRegisterFileSystem`, Windows never calls its DriverUnload, even after
  `IoUnregisterFileSystem` (tested: register and unregister in DriverEntry, then stop:
  STOP_PENDING forever). So there is no DriverUnload (`sc stop` fails at once with 1052),
  updates need a restart, and leak checks use the driver's pool counters
  (`IOCTL_WINEXT4_GET_STATS`) instead of an idle unload.

### 3.5 Windows semantics on ext4

* **Names**: ext4 names are bytes; they are UTF-8 to Windows. Invalid UTF-8 bytes map to
  U+DC80..U+DCFF and back (lossless); characters Windows forbids in names (`\ : * ? " < > |`
  and 0x01-0x1F) map to U+F000+c and back (the Cygwin/WSL convention). Names longer
  than 255 bytes in UTF-8 are refused. Lookups are case-sensitive first; a
  case-insensitive open (the Win32 default) falls back to a unique case-insensitive
  match. `FILE_CASE_SENSITIVE_SEARCH` and `FILE_CASE_PRESERVED_NAMES` are reported;
  casefolded (`+F`) directories report case-insensitive per-directory semantics.
* **Times**: atime/mtime/ctime/crtime with nanoseconds and the extra epoch bits
  (1901–2446); ChangeTime ↔ ctime.
* **Attributes**: directory, read-only (no write bit for anyone), hidden (name starts
  with `.`), reparse point (symlinks), sparse (file has holes), archive otherwise.
* **Symlinks**: `IO_REPARSE_TAG_SYMLINK` (relative targets with `/`→`\`; `/mnt/<letter>/…`
  as an absolute symlink to `<LETTER>:\…`, WSL's convention, both ways; other absolute
  targets as `IO_REPARSE_TAG_LX_SYMLINK`); `mklink` creates ext4 file symlinks
  (directory symlinks are refused: a directory can't become a symlink in place). FIFOs, sockets and
  device nodes appear as WSL reparse points (`LX_FIFO`, `AF_UNIX`, `LX_CHR`, `LX_BLK`)
  and can't be opened for data.
* **Hard links** are supported (create, delete, rename keeps links).
* **Owner**: new files get the uid/gid/umask from the volume's registry parameters
  (default 0/0, 0644/0755); WSL can change them through `$LXUID/$LXGID/$LXMOD`.
* **Encryption** (fscrypt): encrypted files and directories are visible by name in
  unencrypted parents and refuse every other access (`STATUS_ACCESS_DENIED`); there's no
  key management on Windows.
* **Verity** files are read-only. **Immutable/append-only** flags are honoured.
* **Durability**: metadata commits every 5 s (Linux' default) and on flush; cached data
  follows the lazy writer. On disks under Windows' *quick removal* policy (the default
  for USB and other hotplug disks), the last handle of a changed file writes its data
  and commits, so pulling the disk after a copy finishes loses nothing (FAT and NTFS
  behave the same there). Shutdown, dismount, safe removal and lock leave the volume
  clean.
* **Windows' own files**: `System Volume Information` isn't made on ext4 volumes (the
  indexer and restore points create it on every writable volume); the
  `SystemVolumeInformation` parameter allows it. `$RECYCLE.BIN` is allowed (Explorer's
  undo of deletes needs it).
* **Parameters** (`HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters`):
  `AutoMount`, `DefaultUid`, `DefaultGid`, `DefaultUmask`, `ReadOnly` (every volume
  read-only), `SystemVolumeInformation`.

## 4. Feature policy

Mount policy: unknown INCOMPAT → refuse; unknown RO_COMPAT → read-only; `s_state` with
errors → mount read-write (Linux's default `errors=continue` for the feature, but the
error is reported in the event log); needs_recovery with an external journal → refuse;
`RO_COMPAT_READONLY` → read-only.

| Feature | Ext4Fsd | WinExt4 | Stage |
|---|---|---|---|
| COMPAT has_journal | replay only | replay + journaled writes | S4 |
| COMPAT ext_attr | partial | RW | S4 |
| COMPAT resize_inode, dir_index, sparse_super2, stable_inodes | yes/partial | RW (never resized) | S2/S4 |
| COMPAT fast_commit | ignored | full journal replay, fc area ignored (§3.2) | S4 |
| COMPAT orphan_file + RO_COMPAT orphan_present | RO | RW, processed at mount | S4 |
| RO_COMPAT sparse_super, large_file, huge_file, dir_nlink, extra_isize | yes | RW | S2/S4 |
| RO_COMPAT gdt_csum, metadata_csum, INCOMPAT csum_seed | yes | RW, verified on read | S2/S4 |
| RO_COMPAT bigalloc | RO | RW | S4 |
| RO_COMPAT quota, project | RO | RW with usage accounting | S4 |
| RO_COMPAT verity | RO | RW, verity files read-only | S4 |
| INCOMPAT filetype, extents, 64bit, flex_bg, meta_bg | yes (32-bit blocks) | RW, 64-bit | S2/S4 |
| INCOMPAT recover | replay | replay | S4 |
| INCOMPAT journal_dev | ? | mount only if clean (no replay possible) | S2 |
| INCOMPAT mmp | refuse | RW with MMP updates | S4 |
| INCOMPAT ea_inode | refuse | RW | S4 |
| INCOMPAT inline_data | refuse | RW (writes convert to extents when needed) | S4 |
| INCOMPAT largedir | refuse | RW (3-level htree) | S4 |
| INCOMPAT encrypt | refuse | RW, encrypted inodes inaccessible | S4 |
| INCOMPAT casefold | refuse | RW, Linux-exact casefold | S4 |
| INCOMPAT compression, dirdata | refuse | refuse (not in Linux either) | – |

## 5. Tests (in volume-drivers)

**Host** (`make check`, no VM):

* `tests/unit/ext4`: the core built for Linux. Images from `mkfs.ext4 -d` over a feature
  matrix (block sizes 1/2/4/64 KiB, inode sizes 128–1024, ext2/ext3-style, 32-bit,
  no metadata_csum, flex_bg off, meta_bg, bigalloc, inline_data, largedir, casefold,
  encrypt, verity, quota+project, mmp, ea_inode, orphan_file, huge files); the core walks
  every tree and compares contents with the source; random operation sequences against an
  in-memory model, `e2fsck -fn` clean after every batch, `debugfs` reads back; crash
  simulation: journal writes cut at every block of a transaction, recovery, fsck clean
  and the committed prefix present; journals written by Linux replayed (made with
  `debugfs jo/jw/jc`).
* `tests/fuzz`: libFuzzer (ASan+UBSan) on mount + walk + read of mutated images, and on
  journal recovery.

**VM** (`make test TEST_FLAGS="--fs ext4"`): the F tests (§4 of volume-drivers's GOAL.md) run on ext4
on plain disks (file systems made on the host with `mkfs.ext4 -d`, checked with
`e2fsck -fn`, read back with `debugfs rdump`), and ext4-specific tests:

| # | Test |
|---|---|
| E1 | Automount: MBR 0x83, GPT Linux, logical partitions, partitionless fixed and removable disks, several ext4 partitions on one disk, ext4 in a basic-data partition: each gets a drive letter by itself; the letter persists across replug and reboot; non-ext4 hidden volumes are left alone |
| E2 | Feature matrix: every image of the host matrix verified from Windows, a tree written, `e2fsck -fn` clean and the host reads it back; read-only and refused features behave per §4 |
| E3 | Names: UTF-8 (CJK, emoji, combining), invalid UTF-8 bytes, Windows-forbidden characters, 255-byte names, `a`/`A` siblings, reserved device names, trailing dots and spaces; round trip both ways |
| E4 | Directories: htree with 100k entries, insert/delete/rename churn, 2- and 3-level trees (largedir), hash collisions, empty-directory checks, inline directories growing out of the inode |
| E5 | Files: holes and unwritten extents made by Linux, holes punched by Windows, files over 4 GiB on 1 KiB blocks (triple indirect), deep extent trees, truncate in all shapes, files at the 16 TiB extent limit (sparse) |
| E6 | Links and special files: symlinks made by Linux (fast/slow, relative/absolute) as reparse points, `mklink` results as Linux symlinks, hard links, FIFOs/devices visible but not openable |
| E7 | Xattrs: `user.*` xattrs as EAs and back, large values (EA inodes), shared xattr blocks |
| E8 | Journal: dirty journals made by Linux replayed at mount; power cuts during metadata storms (the volatile-cache disk of F5) leave a volume `e2fsck -fn` clean with every acknowledged operation |
| E9 | Orphans: orphan lists and orphan files left by Linux are processed; deleting open files |
| E10 | Timestamps: pre-1970, post-2038, the 2446 limit, nanoseconds, crtime |
| E11 | Corruption: flipped bytes in inodes, extent/dir/xattr blocks, group descriptors, journal: errors for the affected files only, no bugcheck, nothing else written; randomized corrupted images mounted and walked in the guest |
| E12 | Features with side tables: quota/project accounting, MMP, bigalloc allocation, casefold lookups and htree hashes, encrypted and verity inodes |
| E13 | Large volumes: over 16 TiB with 64bit (sparse images): structures at both ends, files beyond block 2^32 |

## 6. Stages

Each stage ends with its tests passing and a commit (here and, for the tests, in volume-drivers).

| Stage | Content | Status |
|---|---|---|
| S0 | VM files moved into volume-drivers's `vm/`, the ISO to `windows.iso`; plan (this file) | done |
| S1 | New tree: CMake/clang build of a driver skeleton (load, register, unload), Makefile, INF, LICENSE, README; Ext4Fsd's tree, Ext2Mgr, Ext2Srv and the VS solution removed; volume-drivers: build and the ext4 host side (`internal/fs/ext4.go`) | done |
| S2 | Core, read-only: superblock, groups, inodes, extents, indirect, directories, htree, xattrs, inline data, symlinks, checksums, casefold lookup; host tests over the image matrix; fuzzing | done |
| S3 | FSD, read-only, and the volume provider: mount, create, read, directory enumeration, information classes, volume information, reparse points, automount and drive letters, removal; E1, E2 (read part), F1 (read part) | done |
| S4 | Core, writing: bcache, transactions, jbd2 writing/recovery, allocators, inode lifecycle, extents/indirect writes, directories incl. htree splits, xattrs, inline conversion, orphans, MMP, quota, bigalloc, casefold insert; host model tests, crash simulation | done |
| S5 | FSD, writing: write paths, delayed allocation, create/delete/rename/links, set information, EAs, symlink creation, sparse/zero data, flush, shutdown; all F tests and E tests | done |
| S6 | Hardening: Driver Verifier, IfsTest, winfsp-tests, fsx, power cuts, low resources, large volumes, corrupted images; fix everything found | done |
| S7 | README, LICENSE, final review | done |

## 7. Progress log

* S0: VM files and the ISO moved; the old VM was shut down cleanly first and boots from
  `vm/`. The SEH toolchain was verified in the VM (§2).
* S1: the new tree builds with CMake/clang; the skeleton installs from the INF, starts,
  registers, answers the control device (volume-drivers's `e4diag.exe stats|log`). MinGW quirks:
  `-fgnu89-inline` for the headers' inline functions, the intrinsic guards for
  `InterlockedBitTestAndSet/Reset`, no `ExAllocatePool2`/`IoCreateDeviceSecure` (DACLs are
  set by hand), the object-type import slots (`compat.h`). volume-drivers: `internal/fs/ext4.go`
  (mkfs.ext4 -d, e2fsck -fn, debugfs rdump) passes the host round trip.
  A file system driver can't be unloaded once it registered (§3.4): updates go by
  replacing the file and restarting.
* S2: the read-only core: superblock/feature policy, group descriptors incl. meta_bg,
  bcache, inodes, extents, indirect maps, inline data, xattrs incl. EA inodes,
  linear/inline/htree directories (2 and 3 levels, hash-ordered readdir with resumable
  cookies), Linux's casefold tables, jbd2 recovery (into memory on read-only mounts).
  volume-drivers `tests/unit/ext4`: 30 mkfs profiles walked and compared with the source tree
  (contents, modes, owners, xattrs, timestamps incl. epoch bits, devices, hard links,
  casefolded lookups, journal replay checked against e2fsck's); corrupted images
  walked under ASan/UBSan; `tests/fuzz/fuzz_ext4` (libFuzzer). The kernel build links
  the core with `os_kernel.c` (IRP I/O independent of APCs, ERESOURCE locks);
  `ntoskrnl_extra.def` supplies imports MinGW lacks.
* S3: the read-only FSD (mount/verify/dismount with FastFAT's VPB handling, create with
  reparse points and case-insensitive fallback, cached/non-cached/paging reads, every
  query class Windows tools use, directory enumeration in all classes, EAs, fixed
  security, retrieval pointers/allocated ranges, fast I/O) and the volume provider
  (hidden volumes and partitionless disks; WinLUKS' design: exclusive lower open, RAW
  below, target-device notifications, mount manager). Found by the VM tests: enumeration
  stopped after the first buffer (the core returns 0 both at the end and when the
  callback stops it), the mount manager couldn't open a dying volume device to delete
  its points (stale volumes, letters changing on every plug), Defender's reads of fast
  symlinks walked their target as a block map (the core now refuses block maps of inodes
  without one). volume-drivers: `internal/ext4img` (source trees and profiles shared by the host
  and VM tests), `e4diag walk|volumes`, WinExt4 deployment (install, replace, restart),
  per-test leak checks (no mount, no volume device, no pool allocation left), plain disks
  with partition type 0x83 and the driver's own letters, `Test.FSOnly`; E1 (7 layouts,
  letters across replug), E2 (the 30-image matrix read from Windows identical to the
  host core, disks unchanged), E3 names, E6 links, E11 corrupted images in the guest,
  E14 read-only refusals, E15 safe/surprise removal pass.
* S4: the core writes. Transactions with a synchronous checkpoint (§3.2), allocators
  (uninit groups, flex_bg goals, bigalloc clusters, Orlov-lite), inode lifecycle with
  eviction on last reference, extent/indirect writes, write/truncate/fallocate (keep
  size, punch, zero), htree inserts and splits, xattrs incl. shared-block COW and EA
  inodes, inline-data conversion, orphan list and orphan file, MMP, quota (vfsv1 trees:
  usage per user/group/project, slots made in the handle that introduces an id, limits
  enforced except for id 0). volume-drivers `tests/unit/ext4`: `TestWrites` (random scripts
  against an in-memory model over 31 profiles, e2fsck -fn after each batch, debugfs
  reads back), `TestCrash` (power cuts with a simulated volatile write cache; the
  core's replay, its read-only replay and e2fsck's must agree, e2fsck clean, metadata
  equal to a model state between the last commit and the interrupted operation; a
  dropped flush is caught), `TestQuotaLimits`. Found by them: the orphan file
  checksum covers the physical block number; bigalloc runs reaching into the next
  extent's cluster; zero-range shrinking files; the parent's i_blocks charge for EA
  inode values; v2r1 block limits are in KiB.
* S5: the writable FSD: cached/non-cached/paging writes with unwritten-extent preallocation
  and concurrent direct-IO FUA overwrite fast path, create/overwrite/supersede, POSIX and
  classic delete/rename, hard links, symlink creation (`FSCTL_SET_REPARSE_POINT`), EAs and
  WSL `$LX*` setters, sparse/zero-data/allocation-size FSCTLs, volume label writes, flush,
  clean dismount/shutdown and the periodic commit thread. All F tests (F1, F2, F4, F5, F7,
  F14, F15, F16) and E tests (E1–E15) run against WinExt4 in the Windows 11 VM and verify
  clean with `e2fsck -fn` and host manifest comparison.
* S6: hardening across third-party suites, power cuts, large volumes, corruption, Driver
  Verifier and fuzzing. Fixed bugs uncovered by IfsTest, winfsp-tests and winfstest:
  overwrite sharing and `STATUS_USER_MAPPED_FILE` mapping, allocation shrink and
  `TruncateOnClose` tail-block release, mmap coherency on non-cached writes, POSIX
  delete/rename status on unlinked handles, directory delete change-notification wakeup via
  `FsRtlNotifyFullChangeDirectory(..., fcb, ..., NotifyIrp=NULL)`, `EaSize` in directory
  queries via deadlock-free `e4_ilock_tryshared`, sparse attribute reset on overwrite and
  actual allocated byte reporting, explicit `ChangeTime` preservation across close, and
  refusing `FILE_DELETE_ON_CLOSE` on read-only file creation. Under Driver Verifier
  (`0x209BB`, all 13 non-reboot F/E tests) and low-resources simulation (`0x209BF`, E16 with
  474+ deliberate allocation failures), all 14/14 tests passed with zero bugchecks, zero leaks
  and clean `e2fsck -fn`; fixed `STATUS_WORKING_SET_QUOTA` mapping to `E4_ERR_NOMEM`,
  skipped scanning the 32-block orphan file on clean mounts, replaced `PagedPool` FCB list
  allocations in `purge_all` and `e4_flush_volume` with zero-allocation stack batches, and
  added transient PnP arrival retries in `probe_device`. Host `make check FUZZ_SECONDS=60`
  passed all C/Go unit tests (30 read profiles, 31 write profiles, 13 crash profiles, quota
  limits) and 4 libFuzzer targets (`fuzz_ext4`: 134,892 execs, 0 findings).
* S7: verified clean SPDX headers across all 56 source files and ran the `audit/` copying
  audit (no non-boilerplate matches against WinBtrfs); polished `README.md`, `LICENSE` and
  `GOAL.md`.
