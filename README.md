# WinExt4

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is, with no warranty of any kind!
> It may corrupt your file system! Use at your own risk!

WinExt4 reads and writes Linux ext4 (as well as ext2 and ext3) file systems on Windows 10
and 11 (x64). Plug in a disk with an ext4 partition and it gets a drive letter like any
other volume. It works through Windows' mount manager, PnP and cache manager directly,
without a separate helper program, service or tray tool.

**NTFS vs. LUKS + ext4 on Samsung SSD 970 EVO Plus 1TB NVMe**

![Samsung SSD 970 EVO 1TB WinLUKS and WinExt4](screenshot.png)

## Related project

WinExt4 is developed and tested as part of [volume-drivers](https://github.com/pinting/volume-drivers): the tests are in
that repository, not in this one. It also holds the other drivers:

* [WinLUKS](https://github.com/pinting/winluks) (`luks`) opens LUKS1 and LUKS2 containers as Windows volumes.
* [WinBtrfs](https://github.com/pinting/winbtrfs) (`btrfs`) reads and writes Btrfs. Mark Harmstone's WinBtrfs, with several parts reworked or rewritten.

## Credits

WinExt4 is a layered rewrite of Ext4Fsd and builds on twenty years of work by the
developers who built and maintained ext2/ext3/ext4 support for Windows:

* Matt Wu created [Ext2Fsd](https://github.com/matt-wu/Ext3Fsd) and maintained it for more
  than a decade, writing the original Windows FSD and ext2/ext3 implementation.
* Bo Branten carried the project forward as [Ext4Fsd](https://github.com/bobranten/Ext4Fsd),
  adding metadata checksums, 64-bit jbd2 handling, extended timestamps, modern Windows 10/11
  compatibility and many bug fixes.
* KaHo Ng contributed ext4 extent trees, htree directories and extended attributes to
  Ext2Fsd.

Thanks as well to Grzegorz Kostka ([lwext4](https://github.com/gkostka/lwext4)), Mark
Harmstone ([WinBtrfs](https://github.com/maharmstone/btrfs), design reference for
presenting Linux partitions as Windows volumes with automatic drive letters), the Linux
ext4/jbd2 developers and Theodore Ts'o and the e2fsprogs contributors. [LICENSE](LICENSE)
lists every author and project WinExt4 draws on.

## Features

* ext4 features: 64-bit block numbers (volumes past 16 TiB), extents and block-mapped
  (indirect) files, `flex_bg`, `meta_bg`, `metadata_csum` / `gdt_csum` / `csum_seed`,
  `dir_index` (2- and 3-level htrees / `largedir`), `inline_data`, `ext_attr` and
  `ea_inode`, `bigalloc`, `orphan_file` / `orphan_present`, `mmp`, `quota` / `project`
  accounting, `casefold` (`+F` directories with Linux normalization tables), `sparse_super` /
  `sparse_super2`, `huge_file`, `extra_isize` (nanosecond and 1901 to 2446 timestamps,
  crtime).
* Metadata journaling: jbd2 journal replay at mount (including in-memory replay on
  read-only mounts) and journaled writes with synchronous checkpoints and ordered-data
  semantics.
* Windows integration: automatic drive letters for MBR `0x83`, GPT Linux-data, basic-data
  and partitionless disks (persisted per UUID), safe and surprise PnP removal, sparse files
  (`FSCTL_SET_SPARSE`, `FSCTL_SET_ZERO_DATA`, `FSCTL_QUERY_ALLOCATED_RANGES`), hard links,
  symlinks (`IO_REPARSE_TAG_SYMLINK` / `IO_REPARSE_TAG_LX_SYMLINK`), POSIX delete/rename,
  case-sensitive and case-insensitive lookups, oplocks on files (shared folders: clients can
  cache), `user.*` extended attributes and WSL `$LX*`
  attributes.
* TRIM: clusters freed by deletes and truncation are discarded once the journal can no
  longer bring them back (as Linux's `discard` mount option does), so SSDs, thin
  provisioning and WinLUKS volumes opened with `--allow-discards` learn about free space.
  Off with the `Discard` parameter set to 0 or system-wide like NTFS
  (`fsutil behavior set DisableDeleteNotify 1`).
* On USB disks set for quick removal, everything written is on the disk within about a second, also
  in files that are still open. That makes writing to them slower; other disks aren't affected.
* Configuration (`HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters`, DWORDs):
  `AutoMount`, `AllowRemovable` (0: leave volumes on USB and other removable disks alone),
  `DefaultUid`, `DefaultGid`, `DefaultFileMode`, `DefaultDirMode` (new files' and folders'
  permissions; without them, `DefaultUmask` counts), `ReadOnly`, `SystemVolumeInformation`,
  `Discard`.

## Limitations

* While hibernation is on (Windows' default on most machines; fast startup needs it too),
  volumes are mounted read-only: Linux can change a volume while Windows is off and Windows
  must not go on with what it remembered. Turn both off with `powercfg /h off`; volumes are
  writable from their next mount (restart or `fsutil volume dismount X:`). Volumes that were
  mounted before hibernation was turned on are dismounted before Windows sleeps, hibernates or
  shuts down. The first access afterwards mounts them again, read-only (test `E18`).
* Fast commits (`fast_commit`) are not replayed. A volume whose journal holds fast commits
  of the transaction Linux was running when it went down (changes it confirmed to `fsync`
  after its last full commit) is recovered in memory only and mounted read-only, so that
  nothing is lost. Once you have mounted it in Linux or run `e2fsck` on it (WSL works), it mounts
  read-write again. Stale fast commits, of older transactions, are ignored, as Linux does.
* ext4 POSIX ACLs are not mapped to Windows ACLs. Volumes present a fixed security
  descriptor and map the read-only attribute to POSIX write permission bits.
* fscrypt-encrypted (`encrypt`) files and directories are listed by name in unencrypted
  parents but refuse access (there is no key management on Windows). fs-verity (`verity`)
  files are read-only.
* The names of a file with several hard links can't be listed (`fsutil hardlink list`,
  `FindFirstFileNameW`): ext4 doesn't store in which directories a file has them.
* `compression` and `dirdata` are refused, external journals (`journal_dev`) mount only
  when clean and online resize is not supported.
* Replacing or uninstalling `winext4.sys` takes a restart, because Windows doesn't unload file
  system drivers.

## Building

```bash
sudo apt-get install -y clang lld cmake ninja-build gcc-mingw-w64-x86-64 osslsigncode openssl
make
```

The build uses `clang` targeting MinGW-w64 (for SEH support in kernel mode) and writes the
test-signed `winext4.sys` and `winext4.inf` to `dist`. Windows must have test signing
enabled to load a test-signed driver; `install.bat` does that.

## Installing

Copy the contents of `dist` (`winext4.sys`, `winext4.inf`, `install.bat`, `uninstall.bat`)
into one folder on the Windows machine (for example `C:\winext4`).

1. Back up the disks you want to use. To try the driver without writing anything, set the
   `ReadOnly` parameter to 1 after installing (see Configuration above) and restart.
2. If BitLocker protects the system drive, suspend it first (`manage-bde -protectors -disable C:`),
   otherwise changing the boot configuration can trigger BitLocker recovery.
3. Turn off Secure Boot in the UEFI firmware settings. Windows doesn't allow test signing
   while Secure Boot is on.
4. Turn off hibernation and Fast Startup (`powercfg /h off` turns off both): WinExt4 mounts
   read-only while hibernation is on.
5. Optionally exclude the install folder and the installed driver from Microsoft Defender so it
   doesn't quarantine the freshly built binary (PowerShell):
   `Add-MpPreference -ExclusionPath C:\opt\bin,C:\Windows\System32\drivers\winext4.sys`
6. Run `install.bat` with a double click or from a prompt. If the prompt isn't elevated, it asks for
   administrator rights:

   ```
   install.bat [--uid N] [--file-mode MODE] [--dir-mode MODE] [--allow-removable | --no-removable]
   ```

   It turns on test signing and asks for what the flags don't give:

   | Question | Flag | Enter means |
   |---|---|---|
   | The Linux user that owns the files you create and their group | `--uid N` | 1000 |
   | The permissions of new files, as `chmod` takes them | `--file-mode MODE` | 644 |
   | The permissions of new folders | `--dir-mode MODE` | 755 |
   | Whether to mount USB and other removable disks, too | `--allow-removable`, `--no-removable` | no |

   Over an existing installation, Enter keeps what is set.

   This copies `winext4.sys`, `winext4.inf` and `uninstall-winext4.bat` to `C:\opt\bin`,
   adds `C:\opt\bin` to the system `PATH` if not already present and installs `winext4.inf`
   (copying `winext4.sys` to `C:\Windows\System32\drivers` and registering the boot-start
   file system driver). The installer lets only administrators change `C:\opt\bin` or rename
   `C:\opt`. It stops if it finds a file there that an administrator didn't put there.
7. Restart Windows so the driver comes up the way it will on every later boot (the test
   suite does the same). After the restart, `sc query winext4` shows the driver as `RUNNING`
   and ext4 partitions get drive letters when they are attached.

For ext4 inside a LUKS container, also install [WinLUKS](https://github.com/pinting/winluks)
and open the container with `winluks open` (or the WinLUKS tray icon); WinExt4 then mounts
the decrypted volume and gives it a drive letter.

To uninstall, run `C:\opt\bin\uninstall-winext4.bat` (or `uninstall.bat` from `dist`) and restart.
It asks for administrator rights, too. Turn test signing off again with
`bcdedit /set testsigning off` once no test-signed driver is installed.

## Licence

GPL-2.0, see [LICENSE](LICENSE).
