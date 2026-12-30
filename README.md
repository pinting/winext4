# WinExt4

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is with no warranty of any kind!
> It may corrupt your file system! Use at your own risk!
>
> **Under development!**

WinExt4 reads and writes Linux ext2, ext3 and ext4 file systems on Windows 10 and 11 (x64). Plug in
a disk with an ext4 partition and it gets a drive letter like any other volume. There is no helper
program, service or tray tool.

**NTFS vs. LUKS + ext4 on Samsung SSD 970 EVO Plus 1TB NVMe**

![Samsung SSD 970 EVO 1TB WinLUKS and WinExt4](screenshot.png)

## Related projects

WinExt4 is developed as part of [volume-drivers](https://github.com/pinting/volume-drivers), which
holds the tests and the other drivers:

* [WinLUKS](https://github.com/pinting/winluks) (`luks`) opens LUKS1 and LUKS2 containers as Windows volumes.
* [WinBtrfsFork](https://github.com/pinting/winbtrfsfork) (`btrfs`) reads and writes Btrfs. A fork of Mark Harmstone's [WinBtrfs](https://github.com/maharmstone/btrfs).

## Credits

WinExt4 is a rewrite of Ext4Fsd and builds on twenty years of work on ext2, ext3 and ext4 for
Windows:

* Matt Wu created [Ext2Fsd](https://github.com/matt-wu/Ext3Fsd) and maintained it for more than a
  decade.
* Bo Branten carried it on as [Ext4Fsd](https://github.com/bobranten/Ext4Fsd) and added metadata
  checksums, 64-bit jbd2 handling, extended timestamps, support for Windows 10 and 11 and many bug
  fixes.
* KaHo Ng contributed extent trees, htree directories and extended attributes to Ext2Fsd.

Thanks as well to Grzegorz Kostka ([lwext4](https://github.com/gkostka/lwext4)), the Linux ext4 and
jbd2 developers, Theodore Ts'o and the e2fsprogs contributors. Mark Harmstone's
[WinBtrfs](https://github.com/maharmstone/btrfs) was the model for presenting Linux partitions as
Windows volumes with automatic drive letters. [LICENSE](LICENSE) lists every author and project
WinExt4 draws on.

## Features

* Formatting with `mkext4` (see [Formatting](#formatting)).
* Drive letters for MBR `0x83`, GPT Linux and basic data partitions and for disks without
  partitions. Each volume keeps its letter.
* Safe removal and recovery from disks that are pulled out.
* Journaled metadata (jbd2). The journal is replayed at mount.
* Windows' file attributes (hidden, system, archive), named streams, junctions and other reparse
  points, access rights with inheritance and object IDs. They are kept in extended attributes, most of
  them where Samba keeps them. Names that start with a dot are hidden.
* Sparse files, hard links, symlinks, POSIX deletes and renames, case-sensitive and case-insensitive
  lookups, oplocks, `user.*` extended attributes and WSL's `$LX*` attributes.
* TRIM once the journal can't bring freed space back.
* On USB disks set for quick removal, everything written is on the disk within about a second. This
  makes writing to them slower. Other disks aren't affected.
* These ext4 features: 64-bit block numbers (volumes over 16 TiB), extents and block-mapped files,
  `flex_bg`, `meta_bg`, `metadata_csum`, `gdt_csum`, `csum_seed`, `dir_index`, `largedir`,
  `inline_data`, `ext_attr`, `ea_inode`, `bigalloc`, `orphan_file`, `orphan_present`, `mmp`,
  `quota`, `project`, `casefold`, `sparse_super`, `sparse_super2`, `huge_file` and `extra_isize`.

## Limitations

* Volumes on USB and other removable disks aren't mounted unless you allow them with
  `--allow-removable` when installing. If such a disk is pulled out, what isn't written yet is lost.
* While hibernation is on (Windows' default on most machines), volumes are mounted read-only. Linux
  can change a volume while Windows is off and Windows must not go on with what it remembered. Turn
  off hibernation and Fast Startup with `powercfg /h off`, then restart or run
  `fsutil volume dismount X:`.
* If you turn hibernation on later, volumes are dismounted before Windows sleeps, hibernates or shuts
  down. They come back read-only.
* Fast commits (`fast_commit`) aren't replayed. If Linux went down with pending ones, the volume is
  mounted read-only so nothing is lost. Mount it in Linux once or run `e2fsck` on it (WSL works) and
  it mounts read-write again.
* Windows and Linux don't see each other's access rights. Linux goes by owner, mode and POSIX ACLs,
  Windows by the rights that were set in Windows. Files without such rights are open to every user of
  the PC. Only the read-only attribute follows the write permission.
* The access rights that Samba writes by default (versions 2 to 4 of its format) aren't read.
* Streams, reparse points, access rights and extended attributes of a file share about 4 KB. A stream
  that doesn't fit fails with "file too large". On volumes with `ea_inode` (`mkfs.ext4 -O ea_inode`)
  each of them can have 64 KB.
* A symlink made in Linux can be deleted in Windows but not turned into something else.
* Reading a file doesn't change its last access time. That spares the disk.
* Files can't be opened by their object ID or by a short name (8.3). There are no quotas, no change
  journal and no EFS.
* Encrypted files and folders (`encrypt`) are listed but can't be opened. Files with fs-verity
  (`verity`) are read-only.
* Volumes with `compression` or `dirdata` aren't mounted. External journals (`journal_dev`) have to be
  clean. Online resize isn't supported.
* Replacing or uninstalling `winext4.sys` takes a restart because Windows doesn't unload file system
  drivers.

## Building

```bash
sudo apt-get install -y clang lld cmake ninja-build gcc-mingw-w64-x86-64 osslsigncode openssl

make
```

The build uses `clang` targeting MinGW-w64 (for SEH support in kernel mode) and writes the test-signed
driver to `dist`.

## Installing

Copy the contents of `dist` into one folder on the Windows machine (for example `C:\winext4`).

1. Back up the disks you want to use. To try the driver without writing anything, set `ReadOnly` to 1
   after installing (see [Configuration](#configuration)) and restart.
2. If BitLocker protects the system drive, suspend it with `manage-bde -protectors -disable C:`.
   Otherwise changing the boot configuration can trigger BitLocker recovery.
3. Turn off Secure Boot in the firmware settings. Windows doesn't allow test signing while it is on.
4. Turn off hibernation and Fast Startup with `powercfg /h off`.
5. If Microsoft Defender quarantines the driver, exclude it (PowerShell):
   `Add-MpPreference -ExclusionPath C:\opt\bin,C:\Windows\System32\drivers\winext4.sys`
6. Run `install.bat`. It asks for administrator rights if it needs them.

   ```
   install.bat [--uid N] [--file-mode MODE] [--dir-mode MODE] [--allow-removable | --no-removable]
   ```

   It turns on test signing and asks for what the flags don't give. Enter takes the default or keeps
   what is already set:

   | Question | Flag | Default |
   |---|---|---|
   | Linux user and group that own the files you create | `--uid N` | 1000 |
   | Permissions of new files | `--file-mode MODE` | 644 |
   | Permissions of new folders | `--dir-mode MODE` | 755 |
   | Mount USB and other removable disks | `--allow-removable`, `--no-removable` | no |

   The driver and `uninstall-winext4.bat` go to `C:\opt\bin`, which is added to the system `PATH`. The
   installer lets only administrators change that folder and stops if it finds a file there that an
   administrator didn't put there.
7. Restart Windows. `sc query winext4` then shows the driver as `RUNNING` and ext4 partitions get
   drive letters.

For ext4 inside a LUKS container, install [WinLUKS](https://github.com/pinting/winluks) as well and
open the container with it. WinExt4 then mounts the decrypted volume.

To uninstall, run `C:\opt\bin\uninstall-winext4.bat` and restart. Once no test-signed driver is
installed, turn test signing off with `bcdedit /set testsigning off`.

## Formatting

`mkext4` creates an empty ext4 volume. `install.bat` puts it into `C:\opt\bin`. Run it from an elevated
prompt:

```
mkext4 <device> [--label NAME] [--ea-inode] [--yes]
```

| Argument | Meaning |
|---|---|
| `<device>` | A drive (`E:`), partition M of disk N (`diskNpM`) or a disk without partitions (`diskN`) |
| `--label NAME` | Name of the volume, up to 16 bytes in UTF-8 |
| `--ea-inode` | Lets each stream and extended attribute have 64 KB. Linux needs a kernel from 4.13 on |
| `--yes` | Doesn't ask before overwriting the device |

```
C:\> mkext4 disk1p1 --label Games
disk1p1, 931.5 GiB, holds nothing that Windows recognizes.
EVERYTHING ON IT WILL BE LOST. Type YES to go on: YES
```

* Volumes can have 16 MiB to 64 TiB. They use 4 KiB blocks and the usual features of `mkfs.ext4`
  (64-bit, extents, `metadata_csum`, a journal). 1% of the space is reserved for root.
* It refuses the Windows volume, partitions that Windows needs to start, disks that still have
  partitions and volumes with open files.
* Give an ext4 volume that already has a drive letter by its letter. WinExt4 keeps others from opening
  the partition itself.
* On an SSD the whole partition is TRIMmed first.
* To format the inside of a LUKS container, give the drive letter of the open container.
  `winluks format --fs ext4` creates both in one go.

Exit codes: 0 success, 1 usage, 2 nothing was changed, 5 error.

Explorer's Format menu doesn't offer ext4.

## Configuration

The settings are DWORDs in `HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters`. Restart
Windows after changing them.

| Value | Meaning | Default |
|---|---|---|
| `AutoMount` | 0: don't give ext4 partitions drive letters | 1 |
| `AllowRemovable` | 0: leave volumes on USB and other removable disks alone | 1 (`install.bat` asks) |
| `DefaultUid`, `DefaultGid` | Linux user and group of new files | 0 (`install.bat` asks) |
| `DefaultFileMode`, `DefaultDirMode` | Permissions of new files and folders | from `DefaultUmask` (`install.bat` asks) |
| `DefaultUmask` | Used if the two above aren't set | 022 (octal) |
| `ReadOnly` | 1: mount read-only | 0 |
| `Discard` | 0: no TRIM (`fsutil behavior set DisableDeleteNotify 1` turns it off for all file systems) | 1 |
| `SystemVolumeInformation` | 1: let Windows create its `System Volume Information` folder | 0 |

## Licence

GPL-2.0-only, see [LICENSE](LICENSE).
