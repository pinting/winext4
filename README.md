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

WinExt4 reads and writes Linux ext4 file systems on Windows 10 and 11 (x64). Plug in a
disk with an ext4 partition and it gets a drive letter like any other volume. It works
through Windows' mount manager and PnP directly, without a separate helper program,
service, or tray tool. [GOAL.md](GOAL.md) describes the design and feature support. The tests are in [volume-drivers](https://github.com/pinting/volume-drivers).

## Credits

WinExt4 is a rewrite of Ext4Fsd and it would not exist without the people who built it:

* Matt Wu wrote Ext2Fsd, the first usable ext2/ext3 driver for Windows and maintained it
  for more than a decade.
* Bo Branten carried it forward as Ext4Fsd, adding metadata checksums, 64-bit jbd2, modern
  timestamps and Windows 10/11 support.
* KaHo Ng contributed ext4 extents, extended attributes and much of the ext4 work in
  Ext2Fsd.

[LICENSE](LICENSE) lists every author and project WinExt4 draws on.

## Building

```bash
sudo apt-get install -y clang cmake ninja-build gcc-mingw-w64-x86-64 osslsigncode openssl
make
```

The build uses clang for the MinGW-w64 target because clang supports the structured
exception handling that a file system driver needs. The resulting driver is test-signed,
so Windows must run with `bcdedit /set testsigning on`.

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
