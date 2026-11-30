# Security Policy

## Architectural Invariants

- **Zero networking and zero telemetry:** `deny.toml` bans `reqwest`, `ureq`, `hyper`, `curl-sys`, `openssl-sys`, `rustls`, `native-tls`, `socket2`, `mio`, `sentry`, and `opentelemetry`. Release CI mechanically checks COFF import tables (`llvm-readobj --coff-imports`) on `instx-writer.exe` and `instx.exe` to confirm `ws2_32.dll`, `winhttp.dll`, `wininet.dll`, and `urlmon.dll` are absent.
- **Zero opaque binary blobs:** CI enforces that no precompiled executables, libraries, drivers, or EFI modules (`.exe`, `.dll`, `.sys`, `.efi`, `.so`, `.a`, `.dylib`) are tracked in Git. Windows ISO booting relies strictly on the EFI binaries extracted from the user's official Windows ISO.
- **Privilege separation:** `instx-gui` and `instx` run strictly unprivileged. Raw block I/O, formatting, partitioning, and probing execute only inside `instx-writer`.
- **System-disk lockout:** `drives::ensure_target_safe` blocks any disk backing the OS root (`%SystemRoot%` / active Windows pagefiles / `/`, `/boot`, `/boot/efi`, active swap, or LVM/MD/dm-crypt roots) as well as internal fixed buses (NVMe, SATA, SAS, RAID, VirtIO). Target safety is re-checked immediately before opening any write handle.

## Supported Versions

Only the latest release tag and `main` branch receive security fixes.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report issues privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) with:

- Target OS and version, `instx` version or commit hash.
- Exact steps or crafted input (`ISO`, `WIM`, or `IPC` message) needed to reproduce the issue.
- Impact assessment (for example: system-disk filter bypass, elevation argument handling, or memory safety error).
