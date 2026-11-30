# Changelog

All notable changes to `instx` are documented in this file.

## [0.1.0]

### Features

- Read-only Windows (`SetupAPI`, volume disk extents, `%SystemRoot%` and `PagingFiles` inspection) and Linux (`/sys/block`, `/proc/self/mountinfo`, `/proc/swaps`, `/sys/dev/block/*/slaves`) drive enumeration with hard system-disk and internal fixed-bus lockout (`ensure_target_safe`).
- In-memory 64 KiB image header inspector (`RawDisk`, `IsoHybrid` DD-first default, `WindowsOptical` UDF 1.02) supporting raw images and `.gz`, `.xz`, `.zst`, and `.zip` streams without temporary disk extraction, including partition-table detection and GPT `FirstUsableLBA` bootloader slack checks.
- Bounded synchronous direct-I/O writer (`writer.rs`, `direct_io.rs`) using 4096-byte aligned `AlignedBuf` buffers (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH` on Windows, `O_DIRECT` on Linux), `min(1 MiB, MaximumTransferLength)` transfers, trailing-sector zero padding, SHA-256/SHA-512 checksum verification, and cold-cache SHA-256 read-back verification.
- Windows volume quiescing with RAII automount disable/restore (`IOCTL_MOUNTMGR_SET_AUTO_MOUNT`), `FSCTL_LOCK_VOLUME` / `FSCTL_DISMOUNT_VOLUME` / `IOCTL_VOLUME_OFFLINE`, Controlled Folder Access registry pre-check, and Restart Manager blocking-process attribution on lock errors.
- Cross-platform zero-blob Windows 10/11 UDF 1.02 installer engine (`winiso.rs`) booting from official ISO EFI binaries (`bootx64.efi` / `bootaa64.efi`), zero-recompression `.swm` splitting (`wim.rs`) for non-solid `install.wim` files over 4 GiB, dual-partition FAT32 ESP + exFAT fallback for solid `install.esd` images over 4 GiB, and optional BOM-free `/autounattend.xml` generation (`unattend.rs`) without modifying `boot.wim`.
- One-click Restore USB (`restore.rs`) performing leading 8 MiB and trailing 1 MiB header/backup-GPT zeroing, 1 MiB-aligned MBR (up to 2 TiB) or GPT partitioning, pure-Rust FAT32/exFAT formatting, and OS storage-stack rescan without replugging.
- Fast counterfeit-USB capacity probe (`probe.rs`) writing keyed `BLAKE3` MAC/XOF 4 KiB blocks across power-of-2 anchors, 1024 stratified random blocks, and high-to-low order (plus a 64 MiB upper-quarter burst on >= 16 GiB drives in destructive mode) with optional `--non-destructive` RAM backup/restore.
- Privilege-separated `instx-gui` (Tauri v2) and `instx` (CLI) invoking co-located `instx-writer` over a Windows inbound Named Pipe (`runas`) or Linux `pkexec`/stdio, with clean mid-operation cancellation (`--cancel-pipe`, `SIGTERM`, console/signal handlers) and RAII guard cleanup.
- Self-contained single-file HTML/CSS/JS GUI (`ui/index.html`) featuring Flash, Restore USB, and Verify Capacity tabs, native window file drag-and-drop, and a destructive-action confirmation modal.

### Security, CI, and Packaging

- Dependency policy in `deny.toml` banning HTTP, TLS, socket, and telemetry crates on desktop targets (`x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`), paired with COFF/ELF networking import gates in `.github/workflows/release.yml`.
- File-backed virtual block-device end-to-end integration tests (`crates/instx-core/tests/e2e_virtual_disk.rs`).
- GitHub Actions CI/Release workflows, Linux Polkit policy (`packaging/linux/org.instx.writer.policy`), `.desktop` entry, WinGet manifest template (`packaging/winget/instx.yaml`), and AUR `PKGBUILD` (`packaging/aur/PKGBUILD`).
