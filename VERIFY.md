# Verification Guide

Use these commands to verify release archive checksums, SLSA build provenance, embedded dependency SBOMs, and the absence of networking imports on Windows binaries.

## 1. Verify Archive Checksums

Linux / Git Bash:

```sh
sha256sum -c SHA256SUMS.txt
```

Windows PowerShell:

```powershell
Get-Content SHA256SUMS.txt | ForEach-Object {
  $parts = $_ -split '\s+'
  $expected = $parts[0].ToUpperInvariant()
  $file = $parts[1]
  $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToUpperInvariant()
  if ($actual -ne $expected) { throw "Checksum mismatch for $file" }
  Write-Output "OK: $file"
}
```

## 2. Verify GitHub SLSA Build Provenance

Requires GitHub CLI (`gh`):

```sh
gh attestation verify instx-v<version>-windows-x86_64.zip --owner <repo-owner>
gh attestation verify instx-v<version>-linux-x86_64.tar.gz --owner <repo-owner>
gh attestation verify SHA256SUMS.txt --owner <repo-owner>
```

## 3. Audit Embedded Cargo Dependency SBOM

Release binaries are compiled with `cargo auditable`. Verify the embedded crate graph against the RustSec advisory database:

```sh
cargo install cargo-audit
cargo audit bin instx-writer.exe instx.exe instx-gui.exe
```

On Linux:

```sh
cargo audit bin instx-writer instx instx-gui
```

## 4. Verify Zero Networking DLL Imports (Windows)

Inspect the COFF import tables with `llvm-readobj` (from `rustup component add llvm-tools`) and confirm none of `ws2_32.dll`, `winhttp.dll`, `wininet.dll`, or `urlmon.dll` appear:

```powershell
$sysroot = (rustc --print sysroot).Trim()
$readobj = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-msvc\bin\llvm-readobj.exe"
& $readobj --coff-imports instx-writer.exe instx.exe | Select-String -Pattern "ws2_32|winhttp|wininet|urlmon"
```

Zero matches confirms no Windows networking DLLs are imported.

## 5. Verify Cargo.lock Desktop Target Exclusion

Raw `Cargo.lock` records entries across all target platforms referenced by `tauri`, including target-gated mobile and WASM entries (`reqwest`, `hyper`, `mio`, and `socket2` resolved via `tauri`'s non-desktop target gates and `reqwest`/`wasm-bindgen-futures` dependency edges). On desktop targets (`x86_64-pc-windows-msvc` and `x86_64-unknown-linux-gnu`), those edges are inactive and `tokio` is resolved without networking features.

Confirm zero banned crates enter the Windows or Linux desktop dependency trees:

```powershell
cargo tree --workspace --target x86_64-pc-windows-msvc | Select-String -Pattern "reqwest|hyper|mio|socket2"
```

```sh
cargo tree --workspace --target x86_64-unknown-linux-gnu | grep -E "reqwest|hyper|mio|socket2"
```

Both commands must produce zero matches. Running `cargo deny check` also evaluates `deny.toml` strictly against those desktop target triples.
