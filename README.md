# instx

Offline, zero-telemetry, zero-blob OS image flasher, USB restorer, and counterfeit-drive verifier for Windows and Linux.

## Features

- **DD-first hybrid ISO detection:** Inspects image headers in memory (raw or `.gz`, `.xz`, `.zst`, `.zip`) and writes hybrid/raw images using 4096-byte aligned direct I/O (`FILE_FLAG_NO_BUFFERING` on Windows, `O_DIRECT` on Linux) with cold-cache SHA-256 read-back verification.
- **Cross-platform Windows 10/11 ISO support:** Reads official UDF 1.02 ISOs in pure Rust without third-party EFI blobs (`uefi-ntfs.img` or `ntfs_x64.efi`). Splits `install.wim` files over 4 GiB into `.swm` parts with zero recompression, falls back cleanly to dual-partition ESP (FAT32) + Basic Data (exFAT) for solid `install.esd` images over 4 GiB, writes BOM-free `/autounattend.xml` without modifying `boot.wim`, optionally injects driver folders into `/$WinPEDriver$`, and supports opt-in Windows UEFI CA 2023 bootloader swap on 25H2+ (build 26200+) ISOs.
- **1-click Restore USB:** Zeroes the leading 8 MiB and trailing 1 MiB, rebuilds a 1 MiB-aligned MBR (up to 2 TiB) or GPT partition table, formats FAT32 or exFAT in pure Rust, and notifies the OS to remount without replugging.
- **Fast fake-capacity probe:** Tests power-of-2 anchors, 1024 stratified random 4 KiB blocks stamped with keyed `BLAKE3` MACs, and high-to-low write ordering (with an optional `--non-destructive` RAM backup mode) to catch wraparound and limbo drives to 4 KiB precision.
- **Privilege-separated writer:** Unprivileged GUI (`instx-gui`) and CLI (`instx`) delegate all raw block I/O to `instx-writer` over an inbound Named Pipe (`runas` on Windows) or `pkexec` / root stdio (Linux).
- **Zero networking crates:** `deny.toml` enforces bans on HTTP, TLS, socket, and telemetry crates across the dependency tree.

## Comparison

| Capability | instx | Rufus | balenaEtcher | Ventoy |
| :--- | :--- | :--- | :--- | :--- |
| Platforms | Windows + Linux x64 | Windows only | Windows, macOS, Linux | Windows + Linux |
| Telemetry / Network Calls | Zero networking crates, mechanically verified in CI | Optional update check | Analytics / update checks | Optional update check |
| Precompiled Binary Blobs | Zero | Bundles UEFI:NTFS and GRUB/Syslinux blobs | Electron + Chromium runtime | Bundles GRUB/Shim/NTFS/exFAT binaries |
| Hybrid Linux ISOs | DD-first auto-detection | Prompts ISO vs DD mode | Raw DD write | Chainloads ISO from exFAT partition |
| Windows 10/11 ISOs | Pure-Rust UDF + `.swm` split + `autounattend.xml` + `$WinPEDriver$` | Native Windows APIs + UEFI:NTFS + `autounattend.xml` | Not supported for UEFI boot | Boots ISO via custom WIM injection |
| Built-in Restore USB | FAT32 up to 2 TiB / exFAT | Non-bootable format (FAT32/exFAT/NTFS) | Not built-in | Uninstall / reformat option |
| Built-in Counterfeit USB Probe | Fast 3-phase capacity check | Full bad-blocks pass | Not built-in | Not built-in |

## CLI Usage

```sh
# List removable USB/SD drives (system and internal fixed disks are filtered out)
instx list

# Inspect image header and detected flashing mode
instx inspect archlinux.iso

# Flash a hybrid/raw image or a Windows 10/11 ISO with read-back verification
instx write debian.iso /dev/sdb --verify
instx write Win11_25H2_x64.iso \\.\PhysicalDrive2 --verify --local-user admin --disable-bitlocker --skip-privacy --driver-dir C:\Drivers\VMD --ca-2023

# Restore a USB drive to clean single-partition FAT32 or exFAT storage
instx restore /dev/sdb --fs exfat --label CLEAN_USB

# Probe a drive for counterfeit capacity (add --non-destructive to preserve existing data)
instx probe /dev/sdb --non-destructive
```

## Build from Source

Prerequisites: Rust stable toolchain, plus WebKitGTK/GTK development packages on Linux (`build-essential`, `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `pkg-config`).

```sh
cargo build --release --locked
```

Built binaries are written side-by-side in `target/release/` (`instx`, `instx-gui`, `instx-writer`). Keep `instx-writer` in the same directory as `instx` and `instx-gui` for portable use without an installer.

On Linux, install the optional Polkit policy so desktop `pkexec` prompts show the `instx` message:

```sh
sudo install -Dm755 target/release/instx-writer /usr/local/bin/instx-writer
sudo install -Dm644 packaging/linux/org.instx.writer.policy /usr/share/polkit-1/actions/org.instx.writer.policy
```
