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

WinExt4 reads and writes Linux ext4 (as well as ext2 and ext3) file systems on Windows 10
and 11 (x64). Plug in a disk with an ext4 partition and it gets a drive letter like any
other volume. It works through Windows' mount manager, PnP and cache manager directly,
without a separate helper program, service, or tray tool. [GOAL.md](GOAL.md) describes the
design and feature matrix. The test suite lives in
[volume-drivers](https://github.com/pinting/volume-drivers).

## Credits

WinExt4 is a layered rewrite of Ext4Fsd and stands directly on twenty years of work by the
developers who built and maintained ext2/ext3/ext4 support for Windows:

* **Matt Wu** created [Ext2Fsd](https://github.com/matt-wu/Ext3Fsd) and maintained it for
  more than a decade, building the original Windows FSD and ext2/ext3 implementation that
  made Linux partitions accessible on Windows.
* **Bo Branten** carried the project forward as [Ext4Fsd](https://github.com/bobranten/Ext4Fsd),
  adding metadata checksums, 64-bit jbd2 handling, extended timestamps, modern Windows 10/11
  compatibility and countless bug fixes.
* **KaHo Ng** contributed ext4 extent trees, htree directories and extended attributes to
  Ext2Fsd.

Thanks as well to **Grzegorz Kostka** ([lwext4](https://github.com/gkostka/lwext4)),
**Mark Harmstone** ([WinBtrfs](https://github.com/maharmstone/btrfs), design reference for
presenting Linux partitions as Windows volumes with automatic drive letters), the Linux
ext4/jbd2 developers and Theodore Ts'o and the e2fsprogs contributors. [LICENSE](LICENSE)
lists every author and project WinExt4 draws on.

## Features

* **ext4 feature support**: 64-bit block numbers (volumes past 16 TiB), extents and
  block-mapped (indirect) files, `flex_bg`, `meta_bg`, `metadata_csum` / `gdt_csum` /
  `csum_seed`, `dir_index` (2- and 3-level htrees / `largedir`), `inline_data`, `ext_attr`
  and `ea_inode`, `bigalloc`, `orphan_file` / `orphan_present`, `mmp`, `quota` / `project`
  accounting, `casefold` (`+F` directories with Linux normalization tables), `sparse_super` /
  `sparse_super2`, `huge_file`, `extra_isize` (nanosecond and 1901–2446 timestamps, crtime).
* **Metadata journaling**: jbd2 journal replay at mount (including in-memory replay on
  read-only mounts) and journaled writes with synchronous checkpoints and ordered-data
  semantics.
* **Windows integration**: automatic drive letters for MBR `0x83`, GPT Linux-data, basic-data
  and partitionless disks (persisted per UUID), safe and surprise PnP removal, sparse files
  (`FSCTL_SET_SPARSE`, `FSCTL_SET_ZERO_DATA`, `FSCTL_QUERY_ALLOCATED_RANGES`), hard links,
  symlinks (`IO_REPARSE_TAG_SYMLINK` / `IO_REPARSE_TAG_LX_SYMLINK`), POSIX delete/rename,
  case-sensitive and case-insensitive lookups, `user.*` extended attributes and WSL `$LX*`
  attributes.
* **Configuration** (`HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters`, DWORDs):
  `AutoMount`, `DefaultUid`, `DefaultGid`, `DefaultUmask`, `ReadOnly`,
  `SystemVolumeInformation`.

## Limitations

* **Fast commits (`fast_commit`)**: the fast-commit area is not replayed; after an unclean
  Linux shutdown with fast commits, recovery falls back to the last full journal commit.
* **Security / ACLs**: ext4 POSIX ACLs are not mapped to Windows ACLs; volumes present a
  fixed security descriptor and map the read-only attribute to POSIX write permission bits.
* **Encryption (`encrypt`) and `verity`**: fscrypt-encrypted files and directories are listed
  by name in unencrypted parents but refuse access (no key management on Windows); fs-verity
  files are read-only.
* **Unsupported features**: `compression` and `dirdata` are refused; external journals
  (`journal_dev`) mount only when clean; online resize is not supported.
* **Driver unload**: Windows does not unload registered file system drivers, so replacing or
  uninstalling `winext4.sys` requires a reboot.

## Building

```bash
sudo apt-get install -y clang lld cmake ninja-build gcc-mingw-w64-x86-64 osslsigncode openssl
make
```

The build uses `clang` targeting MinGW-w64 (for SEH support in kernel mode) and writes the
test-signed `winext4.sys` and `winext4.inf` to `dist/`. Windows must have test signing
enabled (`bcdedit /set testsigning on`) to load a test-signed driver.

## Installing

Right-click `winext4.inf` and choose Install, or run this from an elevated prompt:

```
rundll32 setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 C:\path\to\winext4.inf
```

The driver starts immediately and loads on every boot. To uninstall it, run
`rundll32 setupapi.dll,InstallHinfSection DefaultUninstall.NTamd64 132 C:\path\to\winext4.inf`
and restart.

## Licence

GPL-2.0, see [LICENSE](LICENSE).
