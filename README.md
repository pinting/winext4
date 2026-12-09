# WinExt4

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is, with no warranty!
> It may corrupt your file system! Use at your own risk!
> Not affiliated with or endorsed by any company mentioned here.
>
> **WORK IN PROGRESS!**

![Opening a LUKS2 disk containing an ext4 file system on Windows with WinLUKS and WinExt4](screenshot.png)

WinExt4 reads and writes Linux ext4 (as well as ext2 and ext3) file systems on Windows 10
and 11 (x64). Plug in a disk with an ext4 partition and it gets a drive letter like any
other volume. It works through Windows' mount manager, PnP and cache manager directly,
without a separate helper program, service or tray tool. The test suite lives in
[volume-drivers](https://github.com/pinting/volume-drivers).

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
  case-sensitive and case-insensitive lookups, `user.*` extended attributes and WSL `$LX*`
  attributes.
* TRIM: clusters freed by deletes and truncation are discarded once the journal can no
  longer bring them back (as Linux's `discard` mount option does), so SSDs, thin
  provisioning and WinLUKS volumes opened with `--allow-discards` learn about free space.
  Off with the `Discard` parameter set to 0, or system-wide like NTFS
  (`fsutil behavior set DisableDeleteNotify 1`).
* Configuration (`HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters`, DWORDs):
  `AutoMount`, `DefaultUid`, `DefaultGid`, `DefaultUmask`, `ReadOnly`,
  `SystemVolumeInformation`, `Discard`.

## Limitations

* Fast commits (`fast_commit`) are not replayed. A volume whose journal holds fast commits
  of the transaction Linux was running when it went down (changes it confirmed to `fsync`
  after its last full commit) is recovered in memory only and mounted read-only, so that
  nothing is lost: mount it in Linux once, or run `e2fsck` on it (WSL works), and it mounts
  read-write again. Stale fast commits, of older transactions, are ignored, as Linux does.
* ext4 POSIX ACLs are not mapped to Windows ACLs. Volumes present a fixed security
  descriptor and map the read-only attribute to POSIX write permission bits.
* fscrypt-encrypted (`encrypt`) files and directories are listed by name in unencrypted
  parents but refuse access (there is no key management on Windows). fs-verity (`verity`)
  files are read-only.
* `compression` and `dirdata` are refused, external journals (`journal_dev`) mount only
  when clean and online resize is not supported.
* Windows does not unload registered file system drivers, so replacing or uninstalling
  `winext4.sys` requires a reboot.
* Every dismount of an ext4 volume on a volume of another driver (WinLUKS) leaves one
  reference on that volume's device object until the next boot, so the other driver can't
  be unloaded meanwhile (`sc stop winluks` says STOPPED, but the image stays and a new start
  fails). Opening and closing containers is unaffected (a closed container's device object
  holds no keys and no handles), and `winluks install` puts an updated WinLUKS in place for
  the next restart. Measured from WinLUKS: the reference is taken in Windows' teardown of
  the dismounted volume after WinExt4's own handlers have returned; all of WinExt4's file
  objects and volume devices are gone by then. It isn't any minifilter (UCPD, applockerfltr and bfs detached,
  FileInfo kept from attaching, WdFilter not loaded: each alone leaves the count as it
  was), nor the lock/dismount notifications, `FsRtlDismountComplete` or the VPB swap; NTFS,
  exFAT and RAW volumes on WinLUKS don't leave it.

## Building

```bash
sudo apt-get install -y clang lld cmake ninja-build gcc-mingw-w64-x86-64 osslsigncode openssl
make
```

The build uses `clang` targeting MinGW-w64 (for SEH support in kernel mode) and writes the
test-signed `winext4.sys` and `winext4.inf` to `dist/`. Windows must have test signing
enabled (`bcdedit /set testsigning on`) to load a test-signed driver.

## Installing

Copy the contents of `dist/` (`winext4.sys`, `winext4.inf`, `install.bat`, `uninstall.bat`)
into one folder on the Windows machine (for example `C:\winext4`).

1. Back up the disks you want to use. To try the driver without writing anything, set the
   `ReadOnly` parameter to 1 after installing (see Configuration above) and restart.
2. If BitLocker protects the system drive, suspend it first (`manage-bde -protectors -disable C:`),
   otherwise changing the boot configuration can trigger BitLocker recovery.
3. Turn off Secure Boot in the UEFI firmware settings. Windows doesn't allow test signing
   while Secure Boot is on.
4. From an elevated prompt, turn on test signing and restart:

   ```
   bcdedit /set testsigning on
   shutdown /r /t 0
   ```

5. Optionally exclude the install folder and the installed driver from Microsoft Defender so it
   doesn't quarantine the freshly built binary (PowerShell):
   `Add-MpPreference -ExclusionPath C:\opt\bin,C:\Windows\System32\drivers\winext4.sys`
6. Run `install.bat` (double-click or run from a prompt — if not already elevated, it
   automatically requests Administrator privileges via UAC):

   ```
   install.bat
   ```

   This copies `winext4.sys`, `winext4.inf`, and `uninstall-winext4.bat` to `C:\opt\bin`,
   adds `C:\opt\bin` to the system `PATH` if not already present, and installs `winext4.inf`
   (copying `winext4.sys` to `C:\Windows\System32\drivers` and registering the boot-start
   file system driver).
7. Restart Windows so the driver comes up the way it will on every later boot (the test
   suite does the same). After the restart, `sc query winext4` shows the driver as `RUNNING`
   and ext4 partitions get drive letters when they are attached.

For ext4 inside a LUKS container, also install [WinLUKS](https://github.com/pinting/winluks)
and open the container with `winluks open` (or the WinLUKS tray icon); WinExt4 then mounts
the decrypted volume and gives it a drive letter.

To uninstall, run `C:\opt\bin\uninstall-winext4.bat` (or `uninstall.bat` from `dist/` — it
also auto-elevates via UAC) and restart. Turn test signing off again with
`bcdedit /set testsigning off` once no test-signed driver is installed.

## Licence

GPL-2.0, see [LICENSE](LICENSE).
